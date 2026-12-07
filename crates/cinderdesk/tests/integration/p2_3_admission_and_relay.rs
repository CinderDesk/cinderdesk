use bytes::Bytes;
use cinder_core::{
    AdmissionDecision, AdmissionHook, AttemptId, AuthzEvent, CallerIdentity,
    ConnectionRequestContext, MasterKey, PeerRecord, PeerStore, RelayConfig, RelayTicket,
    RevalidationRequest, RuntimeHub, ServerKeys, SignalConfig, generate_opaque_token,
    hash_password, hash_token_sha256,
};
use cinder_proto::pb::{
    IceCandidate, LocalAddr, PunchHoleRequest, PunchHoleSent, RelayResponse, RendezvousMessage,
    RequestRelay, relay_response, rendezvous_message,
};
use cinder_proto::{AddrMangle, FramedStream};
use cinder_relay::{RelayError, RelayState};
use cinder_signal::SignalState;
use cinder_store::{
    CreateTokenInput, CreateUserInput, PolicyAdmissionHook,
    SETTING_ADMISSION_DEFAULT_DEVICE_STATUS, SETTING_ADMISSION_POLICY_MODE, Store,
    SysinfoTelemetry,
};
use serde_json::json;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Deterministic barrier wrapper around `PolicyAdmissionHook` allowing tests to pause
/// immediately before or after a gate's authoritative DB revalidation read.
struct BarrierAdmissionHook {
    inner: PolicyAdmissionHook,
    before_reval: Mutex<Option<Arc<Barrier>>>,
    after_reval: Mutex<Option<Arc<Barrier>>>,
}

impl BarrierAdmissionHook {
    fn new(inner: PolicyAdmissionHook) -> Self {
        Self {
            inner,
            before_reval: Mutex::new(None),
            after_reval: Mutex::new(None),
        }
    }

    fn arm_before_reval(&self, barrier: Arc<Barrier>) {
        *self.before_reval.lock().unwrap() = Some(barrier);
    }

    fn arm_after_reval(&self, barrier: Arc<Barrier>) {
        *self.after_reval.lock().unwrap() = Some(barrier);
    }
}

impl AdmissionHook for BarrierAdmissionHook {
    async fn admit(&self, ctx: &ConnectionRequestContext) -> AdmissionDecision {
        self.inner.admit(ctx).await
    }

    async fn revalidate_principal(&self, req: &RevalidationRequest) -> AdmissionDecision {
        let before = self.before_reval.lock().unwrap().take();
        if let Some(b) = before {
            b.wait().await;
        }
        let decision = self.inner.revalidate_principal(req).await;
        let after = self.after_reval.lock().unwrap().take();
        if let Some(b) = after {
            b.wait().await;
        }
        decision
    }
}

async fn mint_client_token(
    store: &Store,
    user_id: &str,
    expected_tv: i64,
    peer_id: Option<&str>,
    expires_at: OffsetDateTime,
) -> (String, String) {
    let raw = generate_opaque_token();
    let hash = hash_token_sha256(&raw);
    let token_id = store
        .create_access_token(CreateTokenInput {
            user_id: user_id.to_owned(),
            expected_token_version: expected_tv,
            token_hash: hash,
            scope: "client".to_owned(),
            peer_id: peer_id.map(ToOwned::to_owned),
            device_uuid: None,
            device_info_json: None,
            created_ip: Some("127.0.0.1".to_owned()),
            expires_at,
        })
        .await
        .unwrap();
    (raw, token_id)
}

async fn set_setting(store: &Store, key: &str, value: serde_json::Value) {
    store
        .update_system_settings_audited(&[(key.to_owned(), value)], None, Some("test"), None)
        .await
        .unwrap();
}

async fn insert_raw_acl_fixture(
    store: &Store,
    user_direct_id: &str,
    user_via_group_id: &str,
    device_peer_id: &str,
) {
    let dg_id = Uuid::now_v7();
    let ug_id = Uuid::now_v7();
    let acl_direct_id = Uuid::now_v7();
    let acl_group_id = Uuid::now_v7();
    let now_dt = OffsetDateTime::now_utc();
    let now_ms = now_dt.unix_timestamp() * 1000;

    match store {
        Store::Sqlite(sq) => {
            let pool = sq.write_pool();
            sqlx::query(
                "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at)
                 VALUES (?, 'prod-servers', 'prod-servers', ?, ?)",
            )
            .bind(dg_id.to_string())
            .bind(now_ms)
            .bind(now_ms)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO user_groups (id, name, name_norm, created_at, updated_at)
                 VALUES (?, 'sre-team', 'sre-team', ?, ?)",
            )
            .bind(ug_id.to_string())
            .bind(now_ms)
            .bind(now_ms)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES (?, ?)")
                .bind(ug_id.to_string())
                .bind(user_via_group_id)
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES (?, ?, 'user', ?, 'ro')",
            )
            .bind(acl_direct_id.to_string())
            .bind(dg_id.to_string())
            .bind(user_direct_id)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES (?, ?, 'user_group', ?, 'rw')",
            )
            .bind(acl_group_id.to_string())
            .bind(dg_id.to_string())
            .bind(ug_id.to_string())
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("UPDATE devices SET device_group_id = ? WHERE peer_id = ?")
                .bind(dg_id.to_string())
                .bind(device_peer_id)
                .execute(pool)
                .await
                .unwrap();
        }
        Store::Postgres(pg) => {
            let pool = pg.pool();
            let u_direct = Uuid::parse_str(user_direct_id).unwrap();
            let u_grp = Uuid::parse_str(user_via_group_id).unwrap();
            sqlx::query(
                "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at)
                 VALUES ($1, 'prod-servers', 'prod-servers', $2, $3)",
            )
            .bind(dg_id)
            .bind(now_dt)
            .bind(now_dt)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO user_groups (id, name, name_norm, created_at, updated_at)
                 VALUES ($1, 'sre-team', 'sre-team', $2, $3)",
            )
            .bind(ug_id)
            .bind(now_dt)
            .bind(now_dt)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES ($1, $2)")
                .bind(ug_id)
                .bind(u_grp)
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES ($1, $2, 'user', $3, 'ro')",
            )
            .bind(acl_direct_id)
            .bind(dg_id)
            .bind(u_direct)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES ($1, $2, 'user_group', $3, 'rw')",
            )
            .bind(acl_group_id)
            .bind(dg_id)
            .bind(ug_id)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("UPDATE devices SET device_group_id = $1 WHERE peer_id = $2")
                .bind(dg_id)
                .bind(device_peer_id)
                .execute(pool)
                .await
                .unwrap();
        }
    }
}

async fn verify_p2_3_full_suite(store: &Store) {
    let now_dt = OffsetDateTime::now_utc();
    let future_exp = now_dt + TimeDuration::hours(24);
    let past_exp = now_dt - TimeDuration::minutes(5);

    // -----------------------------------------------------------------------
    // 1. Default Device Status across all 4 runtime paths + conflict preservation
    // -----------------------------------------------------------------------
    set_setting(
        store,
        SETTING_ADMISSION_DEFAULT_DEVICE_STATUS,
        json!("pending"),
    )
    .await;

    let mk_peer = |id: &str| PeerRecord {
        peer_id: id.to_owned(),
        binding: None,
        hw_uuid: vec![1, 2, 3, 4],
        pk: vec![7u8; 32],
        last_ip: "10.0.0.1".to_owned(),
        updated_at: OffsetDateTime::now_utc(),
    };
    assert_eq!(
        store.register_peer_pk(mk_peer("700001")).await.unwrap(),
        cinder_core::RegisterPkOutcome::Ok
    );
    assert_eq!(
        store
            .get_device_by_peer_id("700001")
            .await
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );

    store.upsert_peer(mk_peer("700002")).await.unwrap();
    assert_eq!(
        store
            .get_device_by_peer_id("700002")
            .await
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );

    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "700003".to_owned(),
            hostname: Some("host-3".to_owned()),
            os_username: None,
            platform: Some("Linux".to_owned()),
            os: None,
            cpu: None,
            memory: None,
            client_version: None,
            mac_address: None,
            http_last_ip: Some("10.0.0.3".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    assert_eq!(
        store
            .get_device_by_peer_id("700003")
            .await
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );

    store
        .update_heartbeat_telemetry("700004", Some("10.0.0.4"))
        .await
        .unwrap();
    assert_eq!(
        store
            .get_device_by_peer_id("700004")
            .await
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );

    // Manually approve 700001 -> subsequent register_pk & sysinfo MUST preserve "approved"!
    store
        .update_device_admin(
            "700001",
            cinder_store::UpdateDeviceAdminInput {
                status: Some("approved".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    store.register_peer_pk(mk_peer("700001")).await.unwrap();
    store
        .update_heartbeat_telemetry("700001", Some("10.0.0.1"))
        .await
        .unwrap();
    assert_eq!(
        store
            .get_device_by_peer_id("700001")
            .await
            .unwrap()
            .unwrap()
            .status,
        "approved"
    );

    // Corrupt setting fails closed for both device registration and admission!
    match store {
        Store::Sqlite(sq) => {
            sqlx::query("UPDATE system_settings SET value_json = '\"bogus\"' WHERE key = ?")
                .bind(SETTING_ADMISSION_DEFAULT_DEVICE_STATUS)
                .execute(sq.write_pool())
                .await
                .unwrap();
        }
        Store::Postgres(pg) => {
            sqlx::query(
                "UPDATE system_settings SET value_json = '\"bogus\"'::jsonb WHERE key = $1",
            )
            .bind(SETTING_ADMISSION_DEFAULT_DEVICE_STATUS)
            .execute(pg.pool())
            .await
            .unwrap();
        }
    }
    assert!(
        store
            .update_heartbeat_telemetry("700009", None)
            .await
            .is_err(),
        "corrupt admission.default_device_status must fail closed"
    );
    let hook = PolicyAdmissionHook::new(store.clone());
    let corrupt_ctx = ConnectionRequestContext {
        attempt_id: AttemptId::new(),
        caller: CallerIdentity::Anonymous {
            remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50000)),
        },
        target_peer_id: "700001".to_owned(),
        conn_type: 0,
        force_relay: false,
        has_webrtc_offer: false,
        token: None,
        allowed_credential_kind: cinder_core::AllowedCredentialKind::NativeOnly,
    };
    assert!(matches!(
        hook.admit(&corrupt_ctx).await,
        AdmissionDecision::Deny { .. }
    ));

    // Restore valid defaults
    set_setting(
        store,
        SETTING_ADMISSION_DEFAULT_DEVICE_STATUS,
        json!("approved"),
    )
    .await;
    set_setting(store, SETTING_ADMISSION_POLICY_MODE, json!("open")).await;

    // -----------------------------------------------------------------------
    // 2. Full 3D Admission Truth Table
    // -----------------------------------------------------------------------
    let mk_user = |uname: &str, role: &str| CreateUserInput {
        username: uname.to_owned(),
        email: None,
        display_name: None,
        password_hash: Some(hash_password("ValidKey!2026").unwrap()),
        role: role.to_owned(),
        note: None,
    };
    let u_admin = store
        .create_user(mk_user("adm_p23", "admin"))
        .await
        .unwrap();
    let u_op = store
        .create_user(mk_user("op_p23", "operator"))
        .await
        .unwrap();
    let u_owner = store
        .create_user(mk_user("owner_p23", "user"))
        .await
        .unwrap();
    let u_acl_direct = store
        .create_user(mk_user("acl_dir_p23", "user"))
        .await
        .unwrap();
    let u_acl_group = store
        .create_user(mk_user("acl_grp_p23", "user"))
        .await
        .unwrap();
    let u_unauth = store
        .create_user(mk_user("unauth_p23", "user"))
        .await
        .unwrap();

    let (tok_admin, _) = mint_client_token(store, &u_admin.id, 1, None, future_exp).await;
    let (tok_op, _) = mint_client_token(store, &u_op.id, 1, None, future_exp).await;
    let (tok_owner, _) = mint_client_token(store, &u_owner.id, 1, Some("800001"), future_exp).await;
    let (tok_acl_dir, _) = mint_client_token(store, &u_acl_direct.id, 1, None, future_exp).await;
    let (tok_acl_grp, _) = mint_client_token(store, &u_acl_group.id, 1, None, future_exp).await;
    let (tok_unauth, _) = mint_client_token(store, &u_unauth.id, 1, None, future_exp).await;
    let (tok_expired, _) = mint_client_token(store, &u_owner.id, 1, None, past_exp).await;

    // Register approved target device 700010 owned by u_owner + group ACL for u_acl_direct & u_acl_group
    store.register_peer_pk(mk_peer("700010")).await.unwrap();
    store
        .update_device_admin(
            "700010",
            cinder_store::UpdateDeviceAdminInput {
                owner_user_id: Some(Some(u_owner.id.clone())),
                status: Some("approved".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    insert_raw_acl_fixture(store, &u_acl_direct.id, &u_acl_group.id, "700010").await;

    // Register blocked device 700011 and pending device 700012
    store.register_peer_pk(mk_peer("700011")).await.unwrap();
    store
        .update_device_admin(
            "700011",
            cinder_store::UpdateDeviceAdminInput {
                status: Some("blocked".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    store.register_peer_pk(mk_peer("700012")).await.unwrap();
    store
        .update_device_admin(
            "700012",
            cinder_store::UpdateDeviceAdminInput {
                status: Some("pending".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    let check_admit = |target: &str, token: Option<&str>| {
        let ctx = ConnectionRequestContext {
            attempt_id: AttemptId::new(),
            caller: CallerIdentity::Anonymous {
                remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50001)),
            },
            target_peer_id: target.to_owned(),
            conn_type: 0,
            force_relay: false,
            has_webrtc_offer: false,
            token: token.map(ToOwned::to_owned),
            allowed_credential_kind: cinder_core::AllowedCredentialKind::NativeOnly,
        };
        let h = hook.clone();
        async move { h.admit(&ctx).await }
    };

    // Mode: open
    set_setting(store, SETTING_ADMISSION_POLICY_MODE, json!("open")).await;
    assert!(matches!(
        check_admit("700011", Some(&tok_admin)).await,
        AdmissionDecision::Deny { .. }
    ));
    assert!(matches!(
        check_admit("700012", Some(&tok_admin)).await,
        AdmissionDecision::Deny { .. }
    ));
    assert!(matches!(
        check_admit("700010", None).await,
        AdmissionDecision::Allow {
            verified_caller: None
        }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_unauth)).await,
        AdmissionDecision::Allow {
            verified_caller: Some(_)
        }
    ));
    assert!(matches!(
        check_admit("700010", Some("bad-token")).await,
        AdmissionDecision::Deny { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_expired)).await,
        AdmissionDecision::Deny { .. }
    ));

    // Mode: authenticated_only
    set_setting(
        store,
        SETTING_ADMISSION_POLICY_MODE,
        json!("authenticated_only"),
    )
    .await;
    assert!(matches!(
        check_admit("700010", None).await,
        AdmissionDecision::Deny { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_unauth)).await,
        AdmissionDecision::Allow {
            verified_caller: Some(_)
        }
    ));

    // Mode: strict_acl
    set_setting(store, SETTING_ADMISSION_POLICY_MODE, json!("strict_acl")).await;
    assert!(matches!(
        check_admit("700010", None).await,
        AdmissionDecision::Deny { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_admin)).await,
        AdmissionDecision::Allow { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_op)).await,
        AdmissionDecision::Allow { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_owner)).await,
        AdmissionDecision::Allow { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_acl_dir)).await,
        AdmissionDecision::Allow { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_acl_grp)).await,
        AdmissionDecision::Allow { .. }
    ));
    assert!(matches!(
        check_admit("700010", Some(&tok_unauth)).await,
        AdmissionDecision::Deny { .. }
    ));

    // -----------------------------------------------------------------------
    // 3. Same-Account Dual Waiting Tickets (A logout revokes A only; B pairs!)
    //    + Unrelated User B Waiting Ticket Survives Policy Epoch Bumps
    // -----------------------------------------------------------------------
    set_setting(store, SETTING_ADMISSION_POLICY_MODE, json!("strict_acl")).await;
    let (tok_owner_a, tok_owner_a_id) =
        mint_client_token(store, &u_owner.id, 1, Some("800101"), future_exp).await;
    let (tok_owner_b, _tok_owner_b_id) =
        mint_client_token(store, &u_owner.id, 1, Some("800102"), future_exp).await;
    let _ = tok_owner_a;

    let keys = ServerKeys::generate();
    let hub = Arc::new(RuntimeHub::new());
    let barrier_hook = Arc::new(BarrierAdmissionHook::new(PolicyAdmissionHook::new(
        store.clone(),
    )));
    let relay = Arc::new(RelayState::with_admission(
        RelayConfig {
            require_key: true,
            pair_timeout: Duration::from_secs(5),
            arrival_grace: Duration::from_millis(500),
            ..RelayConfig::default()
        },
        keys.clone(),
        Arc::clone(&hub),
        Arc::clone(&barrier_hook) as Arc<dyn cinder_core::RelayAdmissionGate>,
    ));
    let shutdown = CancellationToken::new();

    let AdmissionDecision::Allow {
        verified_caller: Some(vc_owner_a),
    } = check_admit("700010", Some(&tok_owner)).await
    else {
        panic!("expected owner allow");
    };
    let mut vc_a = vc_owner_a.clone();
    vc_a.token_id = tok_owner_a_id.clone();

    let AdmissionDecision::Allow {
        verified_caller: Some(vc_b),
    } = check_admit("700010", Some(&tok_owner_b)).await
    else {
        panic!("expected owner b allow");
    };
    let AdmissionDecision::Allow {
        verified_caller: Some(vc_other_user),
    } = check_admit("700010", Some(&tok_acl_dir)).await
    else {
        panic!("expected acl_dir allow");
    };

    let dev10 = store
        .get_device_by_peer_id("700010")
        .await
        .unwrap()
        .unwrap();
    let binding10 = Some(cinder_core::PeerBinding {
        device_id: dev10.id.clone(),
        binding_version: dev10.peer_id_binding_version,
    });

    let now = Instant::now();
    let uuid_a = "same-user-dev-a".to_owned();
    let uuid_b = "same-user-dev-b".to_owned();
    let uuid_other = "unrelated-user-b".to_owned();

    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_a.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: Some("800101".to_owned()),
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51001)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: Some(vc_a),
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: now,
        expires_at: now + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_b.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: Some("800102".to_owned()),
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51002)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: Some(vc_b),
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: now,
        expires_at: now + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_other.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51003)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: Some(vc_other_user),
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: now,
        expires_at: now + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));

    // Connect first relay leg for A (waits for peer)
    let (client_a1, srv_a1) = tokio::io::duplex(2048);
    let relay_c = Arc::clone(&relay);
    let sh_c = shutdown.clone();
    let leg_a_task = tokio::spawn(async move {
        relay_c
            .handle_stream(
                srv_a1,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 52001)),
                sh_c,
            )
            .await
    });
    let mut framed_a1 = FramedStream::new(client_a1, 65536);
    framed_a1
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "700010".to_owned(),
                uuid: uuid_a.clone(),
                licence_key: keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Revoke ONLY Device A's token -> A's waiting leg wakes up immediately (< 500ms) with UnauthorizedTicket!
    hub.emit_authz(AuthzEvent::TokenRevoked {
        token_id: tok_owner_a_id,
        user_id: u_owner.id.clone(),
    });
    // Also bump policy epoch with SystemPolicyChanged -> B and unrelated user MUST survive!
    hub.emit_authz(AuthzEvent::SystemPolicyChanged);

    let leg_a_res = tokio::time::timeout(Duration::from_millis(500), leg_a_task)
        .await
        .expect("waiting leg A must wake immediately upon targeted ticket cancellation")
        .unwrap();
    assert!(
        matches!(leg_a_res, Err(RelayError::UnauthorizedTicket(_))),
        "expected UnauthorizedTicket for cancelled leg A, got {leg_a_res:?}"
    );

    // Helper to pair two duplex legs on `relay` and verify bidirectional data exchange
    let pair_two_legs =
        |relay: Arc<RelayState>, uuid: String, key_b64: String, sh: CancellationToken| async move {
            let (c1, s1) = tokio::io::duplex(2048);
            let (c2, s2) = tokio::io::duplex(2048);
            let r1 = Arc::clone(&relay);
            let r2 = Arc::clone(&relay);
            let sh1 = sh.clone();
            let sh2 = sh.clone();
            let t1 = tokio::spawn(async move {
                r1.handle_stream(
                    s1,
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 52010)),
                    sh1,
                )
                .await
            });
            let t2 = tokio::spawn(async move {
                r2.handle_stream(
                    s2,
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 52011)),
                    sh2,
                )
                .await
            });
            let mut f1 = FramedStream::new(c1, 65536);
            let mut f2 = FramedStream::new(c2, 65536);
            let req = RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    id: "700010".to_owned(),
                    uuid,
                    licence_key: key_b64,
                    ..Default::default()
                })),
            };
            f1.send_message(&req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            f2.send_message(&req).await.unwrap();
            let (mut raw1, _) = f1.into_raw_parts();
            let (mut raw2, _) = f2.into_raw_parts();
            let _ = raw1.write_all(b"ping").await;
            let mut buf = [0u8; 4];
            let got =
                tokio::time::timeout(Duration::from_millis(400), raw2.read_exact(&mut buf)).await;
            drop(raw1);
            drop(raw2);
            let r1_res = t1.await.unwrap();
            let r2_res = t2.await.unwrap();
            (got.ok().and_then(|r| r.ok()).map(|_| buf), r1_res, r2_res)
        };

    // Device B (same account) AND unrelated user B both pair cleanly!
    let (got_b, _, _) = pair_two_legs(
        Arc::clone(&relay),
        uuid_b,
        keys.public_key_base64().to_owned(),
        shutdown.clone(),
    )
    .await;
    assert_eq!(got_b, Some(*b"ping"));

    let (got_other, _, _) = pair_two_legs(
        Arc::clone(&relay),
        uuid_other,
        keys.public_key_base64().to_owned(),
        shutdown.clone(),
    )
    .await;
    assert_eq!(got_other, Some(*b"ping"));

    // -----------------------------------------------------------------------
    // 4. Out-of-process CLI Revocation (ZERO emit_authz) & 3 Barrier Orderings
    //    across Gate 1 (Path 1), Gate 2 (Path 2), and Gate 3 (Relay pairing)
    //    + Direct-Connect Last Controllable Frames (PunchHoleSent, LocalAddr, ICE)
    // -----------------------------------------------------------------------
    let (signal_raw, mut udp_rx) = SignalState::new(
        SignalConfig {
            require_key: true,
            ..SignalConfig::default()
        },
        keys.clone(),
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::clone(&barrier_hook),
    );
    let signal = Arc::new(signal_raw);

    // Put target host 700010 online in hub via UDP presence
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 41116));
    hub.record_peer_seen_bound("700010", binding10.clone(), host_addr, false);

    // 4A. Gate 3 (Relay pairing): 3 barrier orderings with CLI password reset (NO emit_authz!)
    // Ordering 1: CLI revocation committed BEFORE Gate 3 DB read -> REJECTED!
    let u_cli1 = store
        .create_user(mk_user("cli_g3_1", "admin"))
        .await
        .unwrap();
    let (tok_cli1, _) = mint_client_token(store, &u_cli1.id, 1, None, future_exp).await;
    let AdmissionDecision::Allow {
        verified_caller: Some(vc_cli1),
    } = check_admit("700010", Some(&tok_cli1)).await
    else {
        panic!("allow cli1");
    };
    let uuid_g3_before = "g3-cli-before-read".to_owned();
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_g3_before.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53001)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: Some(vc_cli1),
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    // CLI resets password directly in DB (ZERO emit_authz!) BEFORE Gate 3 read:
    let b_before = Arc::new(Barrier::new(2));
    barrier_hook.arm_before_reval(Arc::clone(&b_before));
    let pair_fut = tokio::spawn({
        let r = Arc::clone(&relay);
        let u = uuid_g3_before.clone();
        let k = keys.public_key_base64().to_owned();
        let s = shutdown.clone();
        async move { pair_two_legs(r, u, k, s).await }
    });
    // Wait until leg 1 reaches Gate 3 right BEFORE DB read, commit CLI reset, then release barrier!
    let reset_h = hash_password("CliReset!2026").unwrap();
    store
        .reset_user_password_admin(&u_cli1.id, &reset_h, false, None)
        .await
        .unwrap();
    b_before.wait().await;
    let (got_g3_before, r1_res, _) = pair_fut.await.unwrap();
    assert!(
        got_g3_before.is_none(),
        "Gate 3 must reject CLI revocation committed before read"
    );
    assert!(matches!(r1_res, Err(RelayError::UnauthorizedTicket(_))));

    // Ordering 2: CLI revocation committed BETWEEN Gate 3 DB read and register_relay_session
    // -> admitted under read snapshot!
    let u_cli2 = store
        .create_user(mk_user("cli_g3_2", "admin"))
        .await
        .unwrap();
    let (tok_cli2, _) = mint_client_token(store, &u_cli2.id, 1, None, future_exp).await;
    let AdmissionDecision::Allow {
        verified_caller: Some(vc_cli2),
    } = check_admit("700010", Some(&tok_cli2)).await
    else {
        panic!("allow cli2");
    };
    let uuid_g3_between = "g3-cli-between-read-and-reg".to_owned();
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_g3_between.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53002)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: Some(vc_cli2),
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    let b_after = Arc::new(Barrier::new(2));
    barrier_hook.arm_after_reval(Arc::clone(&b_after));
    let pair_fut2 = tokio::spawn({
        let r = Arc::clone(&relay);
        let u = uuid_g3_between.clone();
        let k = keys.public_key_base64().to_owned();
        let s = shutdown.clone();
        async move { pair_two_legs(r, u, k, s).await }
    });
    // Wait until Gate 3 DB read completes -> THEN commit CLI reset -> release barrier -> admitted!
    tokio::time::sleep(Duration::from_millis(40)).await;
    store
        .reset_user_password_admin(&u_cli2.id, &reset_h, false, None)
        .await
        .unwrap();
    b_after.wait().await;
    let (got_g3_between, _, _) = pair_fut2.await.unwrap();
    assert_eq!(
        got_g3_between,
        Some(*b"ping"),
        "revocation strictly after Gate 3 DB read is ordered after the admitted pairing"
    );

    // 4B. Gate 1 (Path 1 RequestRelay) with CLI revocation BEFORE Gate 1 DB read -> NO ticket minted!
    let u_g1 = store.create_user(mk_user("cli_g1", "admin")).await.unwrap();
    let (tok_g1, _) = mint_client_token(store, &u_g1.id, 1, None, future_exp).await;
    let b_g1 = Arc::new(Barrier::new(2));
    barrier_hook.arm_before_reval(Arc::clone(&b_g1));
    let sig_g1 = Arc::clone(&signal);
    let g1_uuid = "g1-cli-revoked".to_owned();
    let g1_fut = tokio::spawn({
        let tok = tok_g1.clone();
        let uuid = g1_uuid.clone();
        async move {
            sig_g1
                .handle_request_relay(
                    RequestRelay {
                        id: "700010".to_owned(),
                        uuid,
                        token: tok,
                        ..Default::default()
                    },
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 21), 54001)),
                )
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    store
        .reset_user_password_admin(&u_g1.id, &reset_h, false, None)
        .await
        .unwrap();
    b_g1.wait().await;
    let g1_resp = g1_fut.await.unwrap();
    assert!(
        matches!(
            g1_resp.and_then(|m| m.union),
            Some(rendezvous_message::Union::RelayResponse(RelayResponse { refuse_reason, .. }))
                if !refuse_reason.is_empty()
        ),
        "Gate 1 must refuse Path-1 RequestRelay when CLI revoked before Gate 1 read"
    );
    assert!(!hub.has_active_relay_ticket(&g1_uuid));

    // 4C. Gate 2 (Path 2 host fallback RelayResponse) & Direct-Connect Frames
    //     (PunchHoleSent, LocalAddr, Controller->Host ICE, Host->Controller ICE)
    let u_dir = store
        .create_user(mk_user("cli_dir", "admin"))
        .await
        .unwrap();
    let (tok_dir, _) = mint_client_token(store, &u_dir.id, 1, None, future_exp).await;
    let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 31), 55001));
    let ph_resp = signal
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: "700010".to_owned(),
                licence_key: keys.public_key_base64().to_owned(),
                token: tok_dir,
                webrtc_sdp_offer: "v=0\r\na=fingerprint:sha-256 aa:bb:cc\r\n".to_owned(),
                ..Default::default()
            },
            ctl_addr,
            true,
        )
        .await;
    assert!(
        ph_resp.is_none(),
        "initial PunchHoleRequest should forward to host"
    );
    // Drain the forwarded PunchHole frame sent to host
    let _ = udp_rx.try_recv();

    // Now CLI revokes u_dir (ZERO emit_authz!) -> ALL 4 direct frames + Path 2 RelayResponse MUST drop!
    store
        .reset_user_password_admin(&u_dir.id, &reset_h, false, None)
        .await
        .unwrap();

    // Path 2 fallback RelayResponse -> NO ticket minted, nothing delivered!
    let path2_uuid = "g2-path2-revoked".to_owned();
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                uuid: path2_uuid.clone(),
                union: Some(relay_response::Union::Id("700010".to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    assert!(!hub.has_active_relay_ticket(&path2_uuid));
    assert!(udp_rx.try_recv().is_err());

    // Re-create a fresh intent for each direct frame test (since failed revalidation terminates the intent)
    for (idx, frame_case) in ["punch_hole_sent", "local_addr", "ice_c2h", "ice_h2c"]
        .into_iter()
        .enumerate()
    {
        let u_f = store
            .create_user(mk_user(&format!("cli_{frame_case}"), "admin"))
            .await
            .unwrap();
        let (tok_f, _) = mint_client_token(store, &u_f.id, 1, None, future_exp).await;
        let addr_f = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(198, 51, 100, 40),
            55100 + idx as u16,
        ));
        let r = signal
            .handle_punch_hole_request(
                PunchHoleRequest {
                    id: "700010".to_owned(),
                    licence_key: keys.public_key_base64().to_owned(),
                    token: tok_f,
                    webrtc_sdp_offer: "v=0\r\na=fingerprint:sha-256 11:22:33\r\n".to_owned(),
                    ..Default::default()
                },
                addr_f,
                true,
            )
            .await;
        assert!(r.is_none());
        let _ = udp_rx.try_recv();

        // Out-of-process CLI revocation before frame arrives
        store
            .reset_user_password_admin(&u_f.id, &reset_h, false, None)
            .await
            .unwrap();

        match frame_case {
            "punch_hole_sent" => {
                signal
                    .handle_punch_hole_sent(
                        PunchHoleSent {
                            socket_addr: Bytes::from(AddrMangle::encode(addr_f)),
                            id: "700010".to_owned(),
                            ..Default::default()
                        },
                        host_addr,
                        true,
                    )
                    .await;
            }
            "local_addr" => {
                signal
                    .handle_local_addr_from(
                        LocalAddr {
                            socket_addr: Bytes::from(AddrMangle::encode(addr_f)),
                            id: "700010".to_owned(),
                            local_addr: Bytes::from(AddrMangle::encode(host_addr)),
                            ..Default::default()
                        },
                        Some(host_addr),
                        true,
                    )
                    .await;
            }
            "ice_c2h" => {
                signal
                    .handle_ice_candidate(
                        IceCandidate {
                            id: "700010".to_owned(),
                            session_key: "11:22:33".to_owned(),
                            ..Default::default()
                        },
                        addr_f,
                    )
                    .await;
            }
            "ice_h2c" => {
                signal
                    .handle_ice_candidate(
                        IceCandidate {
                            socket_addr: Bytes::from(AddrMangle::encode(addr_f)),
                            session_key: "11:22:33".to_owned(),
                            ..Default::default()
                        },
                        host_addr,
                    )
                    .await;
            }
            _ => unreachable!(),
        }
        assert!(
            udp_rx.try_recv().is_err(),
            "revoked direct-connect frame '{frame_case}' must be dropped, never forwarded"
        );
    }

    // -----------------------------------------------------------------------
    // 5. Anonymous Open Ticket Tightening (open -> authenticated_only),
    //    Device approved -> pending, and Anonymous Ticket TTL Expiry at Gate 3
    // -----------------------------------------------------------------------
    set_setting(store, SETTING_ADMISSION_POLICY_MODE, json!("open")).await;

    // 5A. Policy tightened open -> authenticated_only before pairing
    let uuid_tighten = "anon-tighten".to_owned();
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_tighten.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 56001)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: None,
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    set_setting(
        store,
        SETTING_ADMISSION_POLICY_MODE,
        json!("authenticated_only"),
    )
    .await;
    let (got_tighten, r_tighten, _) = pair_two_legs(
        Arc::clone(&relay),
        uuid_tighten,
        keys.public_key_base64().to_owned(),
        shutdown.clone(),
    )
    .await;
    assert!(got_tighten.is_none());
    assert!(matches!(r_tighten, Err(RelayError::UnauthorizedTicket(_))));

    // 5B. Anonymous ticket TTL expiry before Gate 3
    set_setting(store, SETTING_ADMISSION_POLICY_MODE, json!("open")).await;
    let uuid_ttl = "anon-ttl-expire".to_owned();
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_ttl.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 56002)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: None,
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_millis(60),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(
        hub.try_claim_relay_ticket(&uuid_ttl).is_none(),
        "expired anonymous ticket must be rejected"
    );

    // 5C. Target device approved -> pending before pairing
    let uuid_pending = "dev-to-pending".to_owned();
    assert!(hub.mint_relay_ticket(RelayTicket {
        relay_uuid: uuid_pending.clone(),
        attempt_id: AttemptId::new(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 56003)),
        target_peer_id: "700010".to_owned(),
        target_binding: binding10.clone(),
        verified_caller: None,
        checked_epoch: hub.policy_epoch(),
        cancel: CancellationToken::new(),
        created_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    store
        .update_device_admin(
            "700010",
            cinder_store::UpdateDeviceAdminInput {
                status: Some("pending".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let (got_pending, r_pending, _) = pair_two_legs(
        Arc::clone(&relay),
        uuid_pending,
        keys.public_key_base64().to_owned(),
        shutdown.clone(),
    )
    .await;
    assert!(got_pending.is_none());
    assert!(matches!(r_pending, Err(RelayError::UnauthorizedTicket(_))));
}

#[tokio::test]
async fn sqlite_p2_3_truth_table_gates_barriers_and_direct_signaling() {
    let file = NamedTempFile::new().unwrap();
    let key = MasterKey::generate();
    let store = Store::connect_sqlite_file(file.path(), key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();

    verify_p2_3_full_suite(&store).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_p2_3_truth_table_gates_barriers_and_direct_signaling() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!("CI requires CINDER_TEST_POSTGRES_URL for postgres_p2_3 test");
        }
        eprintln!(
            "skipping postgres_p2_3_truth_table_gates_barriers_and_direct_signaling: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };

    let test_schema = format!("cinder_p2_3_sig_{}", Uuid::now_v7().simple());
    let key = MasterKey::generate();
    let admin_store = Store::connect_postgres(&base_pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect PG admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated P2-3 schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{test_schema}");
    let store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect isolated P2-3 PG store");
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();

    verify_p2_3_full_suite(&store).await;

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated P2-3 schema");
    admin_store.close().await;
}
