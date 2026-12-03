use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::{Bytes, BytesMut};
use cinder_api::{ApiServer, ApiState, build_router};
use cinder_core::{
    AdminJwtSigner, ApiConfig, AuthzEvent, MasterKey, PeerRecord, PeerStore, RelayConfig, Role,
    RuntimeHub, ServerKeys, ServerSetupInfo, SignalConfig, WEBCLIENT_CORRELATION_META_KEY,
    WsBoxedStream, WsFrameLimitSwitch, WsRelaySessionContext, WsSignalSessionContext,
    WsTransportBridge, hash_password, hash_token_sha256,
};
use cinder_proto::pb::{
    IceCandidate, PunchHoleRequest, PunchHoleSent, RegisterPk, RelayResponse, RendezvousMessage,
    RequestRelay, relay_response, rendezvous_message,
};
use cinder_proto::{
    AddrMangle, Encrypt, FramedStream, KX_VERSION_LATEST, client_respond_key_exchange, verify_id_pk,
};
use cinder_relay::RelayState;
use cinder_signal::SignalState;
use cinder_store::{
    CreateAdminRefreshInput, CreateUserInput, PolicyAdmissionHook, Store, UpdateDeviceAdminInput,
};
use futures_util::{SinkExt as _, StreamExt as _};
use http::StatusCode;
use prost::Message as _;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use uuid::Uuid;

struct TestWsBridge {
    signal_state: Arc<SignalState<Store, PolicyAdmissionHook>>,
    relay_state: Arc<RelayState>,
}

impl WsTransportBridge for TestWsBridge {
    fn handle_ws_signal<'a>(
        &'a self,
        stream: Box<dyn WsBoxedStream>,
        ctx: WsSignalSessionContext,
        shutdown: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), cinder_core::CoreError>> + Send + 'a>,
    > {
        let signal_state = Arc::clone(&self.signal_state);
        Box::pin(async move {
            cinder_signal::handle_ws_signal_stream(signal_state, stream, ctx, shutdown)
                .await
                .map_err(|e| cinder_core::CoreError::KeyIo(std::io::Error::other(e.to_string())))
        })
    }

    fn handle_ws_relay<'a>(
        &'a self,
        stream: Box<dyn WsBoxedStream>,
        ctx: WsRelaySessionContext,
        frame_limit: WsFrameLimitSwitch,
        shutdown: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), cinder_core::CoreError>> + Send + 'a>,
    > {
        let relay_state = Arc::clone(&self.relay_state);
        Box::pin(async move {
            relay_state
                .handle_ws_stream(stream, ctx, frame_limit, shutdown)
                .await
                .map_err(|e| cinder_core::CoreError::KeyIo(std::io::Error::other(e.to_string())))
        })
    }
}

/// Performs client-side RustDesk `KeyExchange v1` (matching `1.5.0` / Web Client) over a raw
/// WebSocket binary stream and returns the bidirectional `Encrypt` codec.
async fn client_complete_kx_v1(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    server_keys: &ServerKeys,
) -> Encrypt {
    let first = ws
        .next()
        .await
        .expect("server must send KeyExchange")
        .expect("valid ws frame");
    let WsMsg::Binary(raw) = first else {
        panic!("expected binary KeyExchange frame");
    };
    let srv_msg = RendezvousMessage::decode(&raw[..]).unwrap();
    let Some(rendezvous_message::Union::KeyExchange(srv_kx)) = srv_msg.union else {
        panic!("expected server KeyExchange");
    };

    let (cli_kx_msg, encrypt, negotiated_ver) =
        client_respond_key_exchange(&srv_kx, &server_keys.verifying_key(), KX_VERSION_LATEST)
            .expect("client_respond_key_exchange v1 must succeed");
    assert_eq!(negotiated_ver, KX_VERSION_LATEST);

    ws.send(WsMsg::Binary(Bytes::from(cli_kx_msg.encode_to_vec())))
        .await
        .unwrap();
    encrypt
}

fn decrypt_ws_frame(enc: &mut Encrypt, raw: &[u8]) -> BytesMut {
    let mut buf = BytesMut::from(raw);
    enc.decrypt_frame_in_place(&mut buf)
        .expect("WS frame decrypt must succeed");
    buf
}

async fn create_web_session_token(
    store: &Store,
    jwt_signer: &AdminJwtSigner,
    user_id: &str,
    username: &str,
    role: Role,
    token_version: i64,
) -> (String, String, String) {
    let raw_refresh = cinder_core::generate_opaque_token();
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let fam_id = Uuid::now_v7().to_string();
    let now = OffsetDateTime::now_utc();
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: user_id.to_owned(),
                token_hash: refresh_hash,
                family_id: Some(fam_id.clone()),
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now,
                created_ip: Some("198.51.100.55".to_owned()),
                expires_at: now + time::Duration::hours(2),
                expected_token_version: token_version,
                prev_refresh_token_hash: None,
            },
            None,
        )
        .await
        .unwrap();
    let now_unix = now.unix_timestamp();
    let jwt = jwt_signer
        .sign(&cinder_core::AdminJwtClaims {
            sub: user_id.to_owned(),
            username: username.to_owned(),
            role: role.as_str().to_owned(),
            tv: token_version,
            iat: now_unix,
            exp: now_unix + 600,
            oid: None,
            fid: Some(fam_id.clone()),
        })
        .unwrap();
    (jwt, raw_refresh, fam_id)
}

async fn run_p3_2_webclient_suite(store: Store) {
    let keys = ServerKeys::generate();
    let master_key = MasterKey::generate();
    let jwt_signer = master_key.admin_jwt_signer().unwrap();
    let hub = Arc::new(RuntimeHub::new());
    let admission = Arc::new(PolicyAdmissionHook::new(store.clone()));
    let shutdown = CancellationToken::new();

    let (signal_state_raw, _udp_rx) = SignalState::new(
        SignalConfig {
            relay_servers: vec!["127.0.0.1:21117".to_owned()],
            ..SignalConfig::default()
        },
        keys.clone(),
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::clone(&admission),
    );
    let signal_state = Arc::new(signal_state_raw);
    let relay_admission: Arc<dyn cinder_core::RelayAdmissionGate> =
        Arc::new(PolicyAdmissionHook::new(store.clone()));
    let relay_state = Arc::new(RelayState::with_admission(
        RelayConfig::default(),
        keys.clone(),
        Arc::clone(&hub),
        relay_admission,
    ));

    let bridge: Arc<dyn WsTransportBridge> = Arc::new(TestWsBridge {
        signal_state: Arc::clone(&signal_state),
        relay_state: Arc::clone(&relay_state),
    });

    let api_cfg = ApiConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        api_port: 0,
        trusted_proxies: vec![IpAddr::V4(Ipv4Addr::LOCALHOST).into()],
        allow_insecure_cookies: true,
        public_web_url: None,
        oidc_allow_private_hosts: Vec::new(),
    };
    let setup_info = ServerSetupInfo {
        public_host: Some("127.0.0.1".to_owned()),
        public_key: keys.public_key_base64().to_owned(),
        nat_port: 21115,
        rendezvous_port: 21116,
        relay_port: 21117,
        api_port: 21114,
        relay_servers: vec!["127.0.0.1:21117".to_owned()],
        always_use_relay: false,
        ..ServerSetupInfo::default()
    };

    let api_state = ApiState::new(
        api_cfg,
        store.clone(),
        Arc::clone(&hub),
        jwt_signer.clone(),
        Duration::from_secs(60),
        setup_info,
        shutdown.clone(),
    )
    .with_ws_bridge(bridge);

    // -----------------------------------------------------------------------
    // Setup users & target approved host device
    // -----------------------------------------------------------------------
    let pw = hash_password("StrongPass!2026").unwrap();
    let admin = store
        .create_user(CreateUserInput {
            username: "p32_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let owner = store
        .create_user(CreateUserInput {
            username: "p32_owner".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw.clone()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let acl_user = store
        .create_user(CreateUserInput {
            username: "p32_acl".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw.clone()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let outsider = store
        .create_user(CreateUserInput {
            username: "p32_outsider".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let host_keys = ServerKeys::generate();
    let target_peer_id = "880001001".to_owned();
    let (_, target_binding) = store
        .register_peer_pk_with_binding(PeerRecord {
            peer_id: target_peer_id.clone(),
            binding: None,
            hw_uuid: b"hw-p32-host-1".to_vec(),
            pk: host_keys.public_key_bytes().to_vec(),
            last_ip: "203.0.113.10".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let dev_group = store
        .create_device_group("p32-ops", None, None)
        .await
        .unwrap();
    store
        .update_device_admin(
            &target_peer_id,
            UpdateDeviceAdminInput {
                owner_user_id: Some(Some(owner.id.clone())),
                device_group_id: Some(Some(dev_group.id.clone())),
                status: Some("approved".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let acl_rec = store
        .upsert_device_group_acl(&dev_group.id, "user", &acl_user.id, "ro", None)
        .await
        .unwrap();

    let (admin_jwt, _admin_ref, _) = create_web_session_token(
        &store,
        &jwt_signer,
        &admin.id,
        &admin.username,
        Role::Admin,
        1,
    )
    .await;
    let (owner_jwt, owner_ref, _) = create_web_session_token(
        &store,
        &jwt_signer,
        &owner.id,
        &owner.username,
        Role::User,
        1,
    )
    .await;
    let (acl_jwt, _acl_ref, _) = create_web_session_token(
        &store,
        &jwt_signer,
        &acl_user.id,
        &acl_user.username,
        Role::User,
        1,
    )
    .await;
    let (outsider_jwt, _out_ref, _) = create_web_session_token(
        &store,
        &jwt_signer,
        &outsider.id,
        &outsider.username,
        Role::User,
        1,
    )
    .await;

    // -----------------------------------------------------------------------
    // 1. Cross-mode unified authorization matrix (open / authenticated_only / strict_acl)
    // -----------------------------------------------------------------------
    let app = build_router(api_state.clone());
    for mode in ["open", "authenticated_only", "strict_acl"] {
        store
            .update_system_settings_audited(
                &[(
                    cinder_store::SETTING_ADMISSION_POLICY_MODE.to_owned(),
                    json!(mode),
                )],
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Outsider MUST be rejected (403) in ALL three modes!
        let resp = app
            .clone()
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {outsider_jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "outsider must be denied in policy_mode={mode}"
        );

        // Owner, ACL user, and Admin MUST succeed with Cache-Control: no-store
        for (label, jwt) in [
            ("owner", &owner_jwt),
            ("acl_user", &acl_jwt),
            ("admin", &admin_jwt),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    http::Request::builder()
                        .method("POST")
                        .uri("/admin/api/webclient/sessions")
                        .header("authorization", format!("Bearer {jwt}"))
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(
                            json!({ "target_peer_id": target_peer_id }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "{label} must be allowed in policy_mode={mode}"
            );
            assert_eq!(
                resp.headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let v: Value = serde_json::from_slice(&body_bytes).unwrap();
            let webclient_token = v["relay_auth_token"].as_str().unwrap();

            // Using webclient token on native `/api/peers` MUST fail with 401!
            let native_resp = app
                .clone()
                .oneshot(
                    http::Request::builder()
                        .method("GET")
                        .uri("/api/peers")
                        .header("authorization", format!("Bearer {webclient_token}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                native_resp.status(),
                StatusCode::UNAUTHORIZED,
                "webclient token must NEVER authenticate native /api/peers"
            );
        }
    }

    // Client-submitted `/api/audit/conn` attempting to spoof reserved correlation key MUST strip it
    store
        .record_conn_audit_with_mode(
            cinder_store::ConnAuditInput {
                conn_id: Some("spoof-1".to_owned()),
                session_id: None,
                client_nonce: Some("nonce-spoof-1".to_owned()),
                conn_type: Some(0),
                action: Some("new".to_owned()),
                source_peer_id: Some("111".to_owned()),
                source_name: None,
                source_ip: Some("198.51.100.1".to_owned()),
                target_peer_id: target_peer_id.clone(),
                target_hw_uuid: None,
                info_json: Some(
                    json!({
                        WEBCLIENT_CORRELATION_META_KEY: "forged-corr-id",
                        "note": "legit"
                    })
                    .to_string(),
                ),
            },
            None,
        )
        .await
        .unwrap();
    let conn_rows = store
        .query_conn_audits(&cinder_store::AuditQueryFilter {
            peer_id: Some(target_peer_id.clone()),
            event_type: None,
            from: None,
            to: None,
            limit: 10,
            offset: 0,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(
        conn_rows.data[0].webclient_correlation_id, None,
        "client-submitted reserved correlation key must be stripped"
    );

    // -----------------------------------------------------------------------
    // 2. Bind real HTTP/WS server & run full live WS <-> TCP mixed relay
    // -----------------------------------------------------------------------
    let api_server = ApiServer::bind(api_state.clone()).await.unwrap();
    let api_addr = api_server.local_addr().unwrap();
    let api_handle = tokio::spawn(api_server.run(shutdown.clone()));

    // Register a simulated native TCP host on SignalState (also verify same-NAT native TCP
    // controller coexistence on 198.51.100.55:40000).
    let (host_sig_client, host_sig_server) = tokio::io::duplex(64 * 1024);
    let host_sig_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 52000));
    let sig_for_host = Arc::clone(&signal_state);
    let sh_for_host = shutdown.clone();
    let host_sig_task = tokio::spawn(async move {
        cinder_signal::handle_tcp_signal_stream(
            sig_for_host,
            host_sig_server,
            host_sig_addr,
            sh_for_host,
        )
        .await
    });

    let mut host_framed = FramedStream::new(host_sig_client, 65536);
    // Consume server-first KeyExchange on host TCP stream, then send RegisterPk (plaintext path)
    let _srv_kx_host = host_framed.recv_message().await.unwrap().unwrap();
    host_framed
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: target_peer_id.clone(),
                uuid: Bytes::from_static(b"hw-p32-host-1"),
                pk: Bytes::copy_from_slice(&host_keys.public_key_bytes()),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _reg_resp = host_framed.recv_message().await.unwrap().unwrap();

    // Register a concurrent native TCP controller on the SAME NAT IP (198.51.100.55:40000)
    let (_nat_ctl_client, nat_ctl_server) = tokio::io::duplex(4096);
    let nat_ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 55), 40000));
    let sig_for_nat = Arc::clone(&signal_state);
    let sh_for_nat = shutdown.clone();
    let _nat_ctl_task = tokio::spawn(async move {
        cinder_signal::handle_tcp_signal_stream(
            sig_for_nat,
            nat_ctl_server,
            nat_ctl_addr,
            sh_for_nat,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Issue WebClient session for owner with IPv4-mapped IPv6 X-Forwarded-For `::ffff:198.51.100.55`
    let issue_resp = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/webclient/sessions")
                .header("authorization", format!("Bearer {owner_jwt}"))
                .header("content-type", "application/json")
                .header("x-forwarded-for", "::ffff:198.51.100.55")
                .extension(axum::extract::ConnectInfo(SocketAddr::V4(
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54321),
                )))
                .body(axum::body::Body::from(
                    json!({ "target_peer_id": target_peer_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_resp.status(), StatusCode::OK);
    let issued_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(issue_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(issued_json["target_online"], true);
    let corr_id = issued_json["session_correlation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sig_ticket = issued_json["ws_signal_ticket"].as_str().unwrap().to_owned();
    let rel_ticket = issued_json["ws_relay_ticket"].as_str().unwrap().to_owned();
    let relay_auth_token = issued_json["relay_auth_token"].as_str().unwrap().to_owned();
    let expected_target_pk = B64
        .decode(issued_json["target_public_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(expected_target_pk, host_keys.public_key_bytes());

    // 2A. Cross-origin WebSocket upgrade MUST be rejected with 403 Forbidden (and NOT consume ticket!)
    let mut bad_origin_req = format!("ws://{api_addr}/ws/id?ticket={sig_ticket}")
        .into_client_request()
        .unwrap();
    bad_origin_req
        .headers_mut()
        .insert("Origin", "https://evil.attacker.example".parse().unwrap());
    let err = tokio_tungstenite::connect_async(bad_origin_req)
        .await
        .unwrap_err();
    assert!(
        format!("{err}").contains("403"),
        "cross-origin WS must return 403, got: {err}"
    );

    // 2B. Valid same-origin WS connect to `/ws/id` succeeds and consumes `sig_ticket`
    let origin = format!("http://{api_addr}");
    let mut sig_req = format!("ws://{api_addr}/ws/id?ticket={sig_ticket}")
        .into_client_request()
        .unwrap();
    sig_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    sig_req
        .headers_mut()
        .insert("X-Forwarded-For", "198.51.100.55".parse().unwrap());
    let (mut ws_sig, _) = tokio_tungstenite::connect_async(sig_req).await.unwrap();

    // Replaying `sig_ticket` MUST fail with 401 Unauthorized
    let mut replay_req = format!("ws://{api_addr}/ws/id?ticket={sig_ticket}")
        .into_client_request()
        .unwrap();
    replay_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    let replay_err = tokio_tungstenite::connect_async(replay_req)
        .await
        .unwrap_err();
    assert!(
        format!("{replay_err}").contains("401"),
        "replayed ticket must return 401, got: {replay_err}"
    );

    // Complete mandatory KeyExchange v1 on `/ws/id`
    let mut sig_enc = client_complete_kx_v1(&mut ws_sig, &keys).await;

    // Send encrypted desktop RequestRelay
    let relay_uuid = Uuid::now_v7().to_string();
    let req_relay = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            id: target_peer_id.clone(),
            uuid: relay_uuid.clone(),
            secure: true,
            conn_type: 0,
            token: relay_auth_token.clone(),
            ..Default::default()
        })),
    };
    let enc_req = sig_enc.encrypt_frame(&req_relay.encode_to_vec()).unwrap();
    ws_sig
        .send(WsMsg::Binary(Bytes::from(enc_req)))
        .await
        .unwrap();

    // Host receives RequestRelay with REAL normalized client IPv4 `198.51.100.55` and port != 40000
    let host_got_msg = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
        .await
        .expect("host must receive RequestRelay")
        .unwrap()
        .unwrap();
    let Some(rendezvous_message::Union::RequestRelay(host_rf)) = host_got_msg.union else {
        panic!("expected RequestRelay at host");
    };
    assert_eq!(host_rf.id, target_peer_id);
    assert_eq!(host_rf.uuid, relay_uuid);
    assert!(
        host_rf.token.is_empty(),
        "caller token must NEVER leak to host"
    );
    let decoded_ctl_addr = AddrMangle::decode(&host_rf.socket_addr);
    assert_eq!(
        decoded_ctl_addr.ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)),
        "host must see real normalized IPv4 client IP for IP whitelist compatibility (R01)"
    );
    assert_ne!(
        decoded_ctl_addr.port(),
        40000,
        "WS allocated port must not collide with active native TCP session"
    );

    // Host replies with official RustDesk 1.5.0 RelayResponse (`uuid: ""`, `relay_server: ""`,
    // matching RustDesk's `initiate = false` default) on a separate response socket ->
    // server matches the unique active WS Path-1 intent, signs IdPk, and delivers to WS (re-audit P1-01)!
    signal_state
        .handle_relay_response(
            RelayResponse {
                socket_addr: host_rf.socket_addr.clone(),
                uuid: String::new(),
                relay_server: String::new(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(target_peer_id.clone())),
                ..Default::default()
            },
            host_sig_addr,
        )
        .await;

    let ws_rr_frame = tokio::time::timeout(Duration::from_secs(2), ws_sig.next())
        .await
        .expect("WS must receive official empty-UUID RelayResponse (re-audit P1-01)")
        .unwrap()
        .unwrap();
    let WsMsg::Binary(rr_enc) = ws_rr_frame else {
        panic!("expected binary RelayResponse");
    };
    let rr_plain = decrypt_ws_frame(&mut sig_enc, &rr_enc);
    let rr_msg = RendezvousMessage::decode(&rr_plain[..]).unwrap();
    let Some(rendezvous_message::Union::RelayResponse(rr)) = rr_msg.union else {
        panic!("expected RelayResponse");
    };
    let Some(relay_response::Union::Pk(signed_id_pk)) = rr.union else {
        panic!("expected server-signed Pk in RelayResponse");
    };
    let id_pk = verify_id_pk(&signed_id_pk, &keys.verifying_key()).unwrap();
    assert_eq!(id_pk.id, target_peer_id);
    assert_eq!(&id_pk.pk[..], host_keys.public_key_bytes().as_slice());

    // Close `/ws/id` and prove late host RelayResponse (both explicit-UUID and empty-UUID)
    // after WS release is cleanly dropped (R01 + re-audit P1-01).
    let _ = ws_sig.close(None).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    signal_state
        .handle_relay_response(
            RelayResponse {
                socket_addr: host_rf.socket_addr.clone(),
                uuid: relay_uuid.clone(),
                relay_server: "127.0.0.1:21117".to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_sig_addr,
        )
        .await;
    signal_state
        .handle_relay_response(
            RelayResponse {
                socket_addr: host_rf.socket_addr.clone(),
                uuid: String::new(),
                relay_server: String::new(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_sig_addr,
        )
        .await;

    // 2C. Connect `/ws/relay?ticket=...` + native TCP host leg -> pair and exchange >64 KiB frame!
    let mut rel_req = format!("ws://{api_addr}/ws/relay?ticket={rel_ticket}")
        .into_client_request()
        .unwrap();
    rel_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    rel_req
        .headers_mut()
        .insert("X-Forwarded-For", "198.51.100.55".parse().unwrap());
    let (mut ws_rel, _) = tokio_tungstenite::connect_async(rel_req).await.unwrap();

    let relay_hs = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            uuid: relay_uuid.clone(),
            licence_key: keys.public_key_base64().to_owned(),
            ..Default::default()
        })),
    };
    ws_rel
        .send(WsMsg::Binary(Bytes::from(relay_hs.encode_to_vec())))
        .await
        .unwrap();

    let (host_rel_client, host_rel_server) = tokio::io::duplex(256 * 1024);
    let rel_for_host = Arc::clone(&relay_state);
    let sh_for_rel = shutdown.clone();
    let host_rel_task = tokio::spawn(async move {
        rel_for_host
            .handle_stream(
                host_rel_server,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 53000)),
                sh_for_rel,
            )
            .await
    });
    let mut host_rel_framed = FramedStream::new(host_rel_client, 16 * 1024 * 1024);
    host_rel_framed.send_message(&relay_hs).await.unwrap();

    // Send 128 KiB video frame host(TCP) -> browser(WS) and small input frame browser(WS) -> host(TCP)
    ws_rel
        .send(WsMsg::Binary(Bytes::from_static(b"key-down-A")))
        .await
        .unwrap();
    let got_input = tokio::time::timeout(Duration::from_secs(2), host_rel_framed.recv_frame())
        .await
        .expect("host must receive WS input")
        .unwrap()
        .unwrap();
    assert_eq!(&got_input[..], b"key-down-A");

    let video_keyframe = vec![0xCDu8; 128 * 1024];
    host_rel_framed
        .send_payload(video_keyframe.clone())
        .await
        .unwrap();
    let got_video = tokio::time::timeout(Duration::from_secs(2), ws_rel.next())
        .await
        .expect("WS must receive 128 KiB keyframe")
        .unwrap()
        .unwrap();
    let WsMsg::Binary(got_video_bytes) = got_video else {
        panic!("expected binary video frame");
    };
    assert_eq!(&got_video_bytes[..], &video_keyframe[..]);

    // Verify active session visible on `/admin/api/sessions` with matching correlation ID
    let sessions_resp = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("GET")
                .uri("/admin/api/sessions")
                .header("authorization", format!("Bearer {admin_jwt}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sessions_resp.status(), StatusCode::OK);
    let sessions_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sessions_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sessions_json["total"], 1);
    assert_eq!(sessions_json["data"][0]["session_correlation_id"], corr_id);
    assert_eq!(sessions_json["data"][0]["actor_user_id"], owner.id);

    // 2D. Live in-process logout MUST immediately terminate the active Web Client relay session!
    let logout_resp = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/auth/logout")
                .header("x-cinder-csrf", "1")
                .header("cookie", format!("cinder_refresh={owner_ref}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::OK);

    // Host relay task must terminate promptly (< 500ms) and record CompletedSession with corr_id!
    tokio::time::timeout(Duration::from_millis(500), host_rel_task)
        .await
        .expect("logout must immediately terminate active Web Client relay session")
        .unwrap()
        .unwrap();

    let completed = hub.drain_completed_sessions();
    assert_eq!(completed.len(), 1);
    assert_eq!(
        completed[0].session_correlation_id.map(|u| u.to_string()),
        Some(corr_id.clone())
    );
    assert_eq!(
        completed[0].actor_user_id.as_deref(),
        Some(owner.id.as_str())
    );
    store
        .record_completed_relay_session(&completed[0])
        .await
        .unwrap();

    // Verify `connection_audits` row carries `actor_user_id` AND `_cinder_webclient_correlation_id`
    let settled_rows = store
        .query_conn_audits(&cinder_store::AuditQueryFilter {
            peer_id: Some(target_peer_id.clone()),
            event_type: None,
            from: None,
            to: None,
            limit: 10,
            offset: 0,
            cursor: None,
        })
        .await
        .unwrap();
    let srv_row = settled_rows
        .data
        .iter()
        .find(|r| r.source == "server_relay")
        .expect("server_relay audit row");
    assert_eq!(srv_row.actor_user_id.as_deref(), Some(owner.id.as_str()));
    assert_eq!(
        srv_row.webclient_correlation_id.as_deref(),
        Some(corr_id.as_str()),
        "server_relay connection_audits must link session_correlation_id"
    );

    // -----------------------------------------------------------------------
    // 3. Forbidden signaling messages & Message::Text rejection on `/ws/id`
    // -----------------------------------------------------------------------
    let issue2 = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/webclient/sessions")
                .header("authorization", format!("Bearer {admin_jwt}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "target_peer_id": target_peer_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let issued2: Value = serde_json::from_slice(
        &axum::body::to_bytes(issue2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let mut bad_sig_req = format!(
        "ws://{api_addr}/ws/id?ticket={}",
        issued2["ws_signal_ticket"].as_str().unwrap()
    )
    .into_client_request()
    .unwrap();
    bad_sig_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    let (mut ws_bad, _) = tokio_tungstenite::connect_async(bad_sig_req).await.unwrap();
    let mut bad_enc = client_complete_kx_v1(&mut ws_bad, &keys).await;

    // v1.1.0: Non-WebRTC PunchHoleRequest (missing token/webrtc:// offer) MUST be refused cleanly,
    // while keeping /ws/id usable for fallback or closing on forbidden RegisterPeer.
    let bad_ph = RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: target_peer_id.clone(),
                ..Default::default()
            },
        )),
    };
    ws_bad
        .send(WsMsg::Binary(Bytes::from(
            bad_enc.encrypt_frame(&bad_ph.encode_to_vec()).unwrap(),
        )))
        .await
        .unwrap();
    let ph_reply = tokio::time::timeout(Duration::from_secs(2), ws_bad.next())
        .await
        .expect("punch refuse reply")
        .unwrap()
        .unwrap();
    let WsMsg::Binary(ph_reply_enc) = ph_reply else {
        panic!("expected PunchHoleResponse refuse binary frame");
    };
    let ph_reply_msg =
        RendezvousMessage::decode(&decrypt_ws_frame(&mut bad_enc, &ph_reply_enc)[..]).unwrap();
    let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = ph_reply_msg.union else {
        panic!("expected PunchHoleResponse refuse");
    };
    assert!(!phr.other_failure.is_empty());

    // Sending forbidden RegisterPk on `/ws/id` MUST be refused & closed!
    let forbidden_msg = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
            id: target_peer_id.clone(),
            ..Default::default()
        })),
    };
    ws_bad
        .send(WsMsg::Binary(Bytes::from(
            bad_enc
                .encrypt_frame(&forbidden_msg.encode_to_vec())
                .unwrap(),
        )))
        .await
        .unwrap();
    let reply_frame = tokio::time::timeout(Duration::from_secs(2), ws_bad.next())
        .await
        .expect("refuse reply")
        .unwrap()
        .unwrap();
    let WsMsg::Binary(reply_enc) = reply_frame else {
        panic!("expected refuse binary frame");
    };
    let reply_plain = decrypt_ws_frame(&mut bad_enc, &reply_enc);
    let reply_msg = RendezvousMessage::decode(&reply_plain[..]).unwrap();
    let Some(rendezvous_message::Union::RelayResponse(rr)) = reply_msg.union else {
        panic!("expected RelayResponse refuse");
    };
    assert!(!rr.refuse_reason.is_empty());

    // Sending Message::Text on `/ws/relay` MUST terminate immediately
    let mut text_rel_req = format!(
        "ws://{api_addr}/ws/relay?ticket={}",
        issued2["ws_relay_ticket"].as_str().unwrap()
    )
    .into_client_request()
    .unwrap();
    text_rel_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    let (mut ws_text, _) = tokio_tungstenite::connect_async(text_rel_req)
        .await
        .unwrap();
    ws_text.send(WsMsg::Text("forbidden".into())).await.unwrap();
    let closed_or_err = tokio::time::timeout(Duration::from_secs(2), ws_text.next())
        .await
        .expect("server must close WS on Message::Text");
    assert!(
        matches!(
            closed_or_err,
            None | Some(Ok(WsMsg::Close(_))) | Some(Err(_))
        ),
        "Message::Text must close connection cleanly, got: {closed_or_err:?}"
    );

    // Also verify post-issuance ACL revocation blocks `/ws/id` RequestRelay (Gate 1)
    let issue3 = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/webclient/sessions")
                .header("authorization", format!("Bearer {acl_jwt}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "target_peer_id": target_peer_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue3.status(), StatusCode::OK);
    let issued3: Value = serde_json::from_slice(
        &axum::body::to_bytes(issue3.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    // Revoke ACL AFTER issuance, BEFORE `/ws/id` RequestRelay!
    store
        .delete_device_group_acl(&dev_group.id, &acl_rec.id, None)
        .await
        .unwrap();
    hub.emit_authz(AuthzEvent::GroupAclChanged {
        device_group_id: Some(dev_group.id.clone()),
        user_group_id: None,
    });
    let mut rev_req = format!(
        "ws://{api_addr}/ws/id?ticket={}",
        issued3["ws_signal_ticket"].as_str().unwrap()
    )
    .into_client_request()
    .unwrap();
    rev_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    let (mut ws_rev, _) = tokio_tungstenite::connect_async(rev_req).await.unwrap();
    let mut rev_enc = client_complete_kx_v1(&mut ws_rev, &keys).await;
    let rev_rf = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            id: target_peer_id.clone(),
            uuid: Uuid::now_v7().to_string(),
            secure: true,
            conn_type: 0,
            token: issued3["relay_auth_token"].as_str().unwrap().to_owned(),
            ..Default::default()
        })),
    };
    ws_rev
        .send(WsMsg::Binary(Bytes::from(
            rev_enc.encrypt_frame(&rev_rf.encode_to_vec()).unwrap(),
        )))
        .await
        .unwrap();
    let rev_reply = tokio::time::timeout(Duration::from_secs(2), ws_rev.next())
        .await
        .expect("revoked ACL must return refuse")
        .unwrap()
        .unwrap();
    let WsMsg::Binary(rev_reply_enc) = rev_reply else {
        panic!("expected refuse binary frame");
    };
    let rev_plain = decrypt_ws_frame(&mut rev_enc, &rev_reply_enc);
    let rev_msg = RendezvousMessage::decode(&rev_plain[..]).unwrap();
    let Some(rendezvous_message::Union::RelayResponse(rr)) = rev_msg.union else {
        panic!("expected RelayResponse refuse");
    };
    assert!(
        rr.refuse_reason.contains("ACL"),
        "revoked ACL must be denied at Gate 1, got: {}",
        rr.refuse_reason
    );

    // -----------------------------------------------------------------------
    // 4. Audit Regression Coverage (#01, #02, #05, #07, #08, #09, #15, #18, #19)
    // -----------------------------------------------------------------------

    // Audit #01: WebClient `relay_auth_token` MUST be rejected on native `PunchHoleRequest`
    // BEFORE creating any signaling intent or forwarding anything to the host!
    let issue_a1 = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/webclient/sessions")
                .header("authorization", format!("Bearer {admin_jwt}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "target_peer_id": target_peer_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_a1.status(), StatusCode::OK);
    let issued_a1: Value = serde_json::from_slice(
        &axum::body::to_bytes(issue_a1.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let wc_tok_a1 = issued_a1["relay_auth_token"].as_str().unwrap().to_owned();
    let native_ph_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 91), 41111));
    let ph_reply = signal_state
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: target_peer_id.clone(),
                licence_key: keys.public_key_base64().to_owned(),
                token: wc_tok_a1,
                ..Default::default()
            },
            native_ph_addr,
            true,
        )
        .await
        .expect("Audit #01: native PunchHoleRequest with webclient token must return denial");
    let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = ph_reply.union else {
        panic!("expected PunchHoleResponse denial");
    };
    assert!(
        phr.other_failure.contains("Web client token"),
        "Audit #01: expected webclient rejection on native PunchHoleRequest, got: {:?}",
        phr
    );
    assert!(
        hub.match_intent(native_ph_addr, Some(&target_peer_id))
            .is_none(),
        "Audit #01: rejected webclient token must never install a native signaling intent"
    );

    // Audit #05: Client IP mismatch between HTTP issuance & WS upgrade rejected (401),
    // while canonical IPv4-mapped IPv6 (`::ffff:198.51.100.77`) matches `198.51.100.77`!
    let issue_ip = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/webclient/sessions")
                .header("authorization", format!("Bearer {admin_jwt}"))
                .header("x-forwarded-for", "198.51.100.77")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(SocketAddr::V4(
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54322),
                )))
                .body(axum::body::Body::from(
                    json!({ "target_peer_id": target_peer_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(issue_ip.status(), StatusCode::OK);
    let issued_ip: Value = serde_json::from_slice(
        &axum::body::to_bytes(issue_ip.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let mut bad_ip_req = format!(
        "ws://{api_addr}/ws/id?ticket={}",
        issued_ip["ws_signal_ticket"].as_str().unwrap()
    )
    .into_client_request()
    .unwrap();
    bad_ip_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    bad_ip_req
        .headers_mut()
        .insert("X-Forwarded-For", "198.51.100.88".parse().unwrap());
    let bad_ip_res = tokio_tungstenite::connect_async(bad_ip_req).await;
    assert!(
        bad_ip_res.is_err(),
        "Audit #05: /ws/id upgrade with changed client IP must fail with 401"
    );
    // IPv4-mapped IPv6 matching the same canonical IPv4 must succeed on /ws/relay!
    let mut mapped_ip_req = format!(
        "ws://{api_addr}/ws/relay?ticket={}",
        issued_ip["ws_relay_ticket"].as_str().unwrap()
    )
    .into_client_request()
    .unwrap();
    mapped_ip_req
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    mapped_ip_req
        .headers_mut()
        .insert("X-Forwarded-For", "::ffff:198.51.100.77".parse().unwrap());
    let (mut ws_mapped, _) = tokio_tungstenite::connect_async(mapped_ip_req)
        .await
        .expect("Audit #05: canonical IPv4-mapped IPv6 must match issued IPv4");
    let _ = ws_mapped.close(None).await;

    // Audit #08: Ticket pool at MAX_PENDING_WS_TICKETS - 1 (4095) expired tickets prunes cleanly
    // instead of returning permanent 503, AND dropping an uncommitted reservation releases slots.
    {
        let pool = cinder_api::WebClientTicketStore::new();
        let dummy_sig_ctx = WsSignalSessionContext {
            session_correlation_id: Uuid::now_v7(),
            real_client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            user_id: admin.id.clone(),
            role: Role::Admin,
            token_version: admin.token_version,
            oidc_identity_id: None,
            oidc_provider_id: None,
            session_family_id: "fam-dummy".to_owned(),
            webclient_token_id: "tok-dummy".to_owned(),
            webclient_token_hash: "hash-dummy".to_owned(),
            bound_target_peer_id: target_peer_id.clone(),
            bound_target_binding: target_binding.clone().unwrap(),
            bound_target_pk: host_keys.public_key_bytes().to_vec(),
        };
        for i in 0..(cinder_api::webclient::MAX_PENDING_WS_TICKETS - 1) {
            pool.insert_expired_signal_ticket_for_test(format!("exp-{i}"), dummy_sig_ctx.clone());
        }
        assert_eq!(
            pool.pending_count(),
            cinder_api::webclient::MAX_PENDING_WS_TICKETS - 1
        );
        let res = pool
            .reserve_two()
            .expect("Audit #08: 4095 expired tickets must prune cleanly before rejecting");
        assert_eq!(pool.pending_count(), 2);
        drop(res);
        assert_eq!(
            pool.pending_count(),
            0,
            "Audit #08: dropping uncommitted reservation must release both slots"
        );
    }

    // Audit #09: WS port range is 10000..=20999 and isolated from native controller_states.
    // Even if a native TCP session occupies the exact same (ip, port), WS & native intents do not
    // overwrite each other, and closed WS relay UUIDs are quarantined separately.
    {
        let same_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 66), 15000));
        let _ = hub.on_tcp_session_registered(same_addr, 7001);
        let _ = hub.on_ws_session_registered(same_addr, 8001);
        let now_i = std::time::Instant::now();
        let ws_intent = hub
            .upsert_ws_intent_checked(cinder_core::IntentUpsertRequest {
                attempt_id: cinder_core::AttemptId::new(),
                controller_addr: same_addr,
                controller_conn_id: Some(8001),
                source_peer_id: None,
                target_peer_id: target_peer_id.clone(),
                target_binding: target_binding.clone(),
                target_pk: host_keys.public_key_bytes().to_vec(),
                verified_caller: None,
                checked_epoch: hub.policy_epoch(),
                now: now_i,
                expires_at: now_i + Duration::from_secs(30),
            })
            .expect("WS intent installs on same_addr");
        let nat_intent = hub
            .upsert_intent_checked(cinder_core::IntentUpsertRequest {
                attempt_id: cinder_core::AttemptId::new(),
                controller_addr: same_addr,
                controller_conn_id: Some(7001),
                source_peer_id: None,
                target_peer_id: target_peer_id.clone(),
                target_binding: target_binding.clone(),
                target_pk: host_keys.public_key_bytes().to_vec(),
                verified_caller: None,
                checked_epoch: hub.policy_epoch(),
                now: now_i,
                expires_at: now_i + Duration::from_secs(30),
            })
            .expect("Native intent installs on same_addr without clobbering WS intent");
        assert!(hub.is_ws_intent_current(same_addr, Some(8001), ws_intent.intent_gen));
        assert!(hub.is_intent_current(same_addr, Some(7001), nat_intent.intent_gen));
        let ws_rel_tok = hub
            .record_ws_outbound_relay_request(
                same_addr,
                Some(8001),
                ws_intent.intent_gen,
                "ws-late-uuid-09",
            )
            .unwrap();
        hub.settle_ws_outbound_relay_request(
            same_addr,
            Some(8001),
            ws_intent.intent_gen,
            ws_rel_tok,
            true,
        );
        let _ = hub.on_ws_session_unregistered(same_addr, 8001);
        assert!(
            hub.is_ws_relay_uuid_quarantined(same_addr, "ws-late-uuid-09"),
            "Audit #09: closed WS session must quarantine its unanswered relay_uuid"
        );
        assert!(
            hub.is_intent_current(same_addr, Some(7001), nat_intent.intent_gen),
            "Audit #09: closing WS session must NEVER affect native TCP intent on same_addr"
        );
        let _ = hub.on_tcp_session_unregistered(same_addr, 7001);
    }

    // Audit #15: 100-character target_peer_id passes length validation (returns 404 NotFound, NOT 400 BadRequest!)
    let long_peer_id = "p".repeat(100);
    let long_resp = build_router(api_state.clone())
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/admin/api/webclient/sessions")
                .header("authorization", format!("Bearer {admin_jwt}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "target_peer_id": long_peer_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        long_resp.status(),
        StatusCode::NOT_FOUND,
        "Audit #15: 100-char target_peer_id must pass validation (and only 404 when unregistered)"
    );

    // Audit #18: Native `NativeBoth` active session cancel token is NOT bound to `RelayTicket.cancel`
    {
        let now_i = std::time::Instant::now();
        let nat_ticket_cancel = CancellationToken::new();
        let nat_uuid = Uuid::now_v7().to_string();
        let nat_ticket = cinder_core::RelayTicket {
            relay_uuid: nat_uuid.clone(),
            attempt_id: cinder_core::AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54321)),
            target_peer_id: target_peer_id.clone(),
            target_binding: target_binding.clone(),
            verified_caller: None,
            checked_epoch: hub.policy_epoch(),
            cancel: nat_ticket_cancel.clone(),
            created_at: now_i,
            expires_at: now_i + Duration::from_secs(30),
            leg_mode: cinder_core::RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        assert_eq!(
            hub.mint_relay_ticket_checked(nat_ticket.clone()),
            cinder_core::MintTicketOutcome::MintedNew
        );
        let parent_cancel = CancellationToken::new();
        let guard = hub.register_relay_session(&nat_ticket, &parent_cancel);
        nat_ticket_cancel.cancel();
        assert!(
            !guard.cancel_token().is_cancelled(),
            "Audit #18: cancelling a NativeBoth RelayTicket must NOT disconnect an active native relay session"
        );
        drop(guard);
    }

    // Audit #19: Non-loopback plaintext POST /admin/api/webclient/sessions is rejected with 403
    // when allow_insecure_cookies == false, and permitted via trusted proxy with X-Forwarded-Proto: https.
    {
        let strict_cfg = ApiConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            api_port: 0,
            trusted_proxies: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)).into()],
            allow_insecure_cookies: false,
            public_web_url: None,
            oidc_allow_private_hosts: Vec::new(),
        };
        let strict_state = ApiState::new(
            strict_cfg,
            store.clone(),
            Arc::clone(&hub),
            jwt_signer.clone(),
            Duration::from_secs(60),
            api_state.setup_info.clone(),
            shutdown.clone(),
        )
        .with_ws_bridge(api_state.ws_bridge.clone().unwrap());

        let mut req_plain = http::Request::builder()
            .method("POST")
            .uri("/admin/api/webclient/sessions")
            .header("authorization", format!("Bearer {admin_jwt}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "target_peer_id": target_peer_id }).to_string(),
            ))
            .unwrap();
        req_plain
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::V4(
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 51234),
            )));
        let plain_resp = build_router(strict_state.clone())
            .oneshot(req_plain)
            .await
            .unwrap();
        assert_eq!(
            plain_resp.status(),
            StatusCode::FORBIDDEN,
            "Audit #19: non-loopback plaintext /admin/api/webclient/sessions must be rejected with 403"
        );

        let mut req_https = http::Request::builder()
            .method("POST")
            .uri("/admin/api/webclient/sessions")
            .header("authorization", format!("Bearer {admin_jwt}"))
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "203.0.113.99")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "target_peer_id": target_peer_id }).to_string(),
            ))
            .unwrap();
        req_https
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::V4(
                SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 5), 51235),
            )));
        let https_resp = build_router(strict_state).oneshot(req_https).await.unwrap();
        assert_eq!(
            https_resp.status(),
            StatusCode::OK,
            "Audit #19: trusted proxy with X-Forwarded-Proto: https must succeed"
        );
    }

    // Audit #02 + #07: Refresh token replay immediately terminates an active paired Web Client
    // relay session EVEN when the WS client is stalled (not reading frames)!
    {
        let (replay_jwt, replay_ref1, _replay_fam) = create_web_session_token(
            &store,
            &jwt_signer,
            &owner.id,
            &owner.username,
            Role::User,
            owner.token_version,
        )
        .await;
        // Rotate once legitimately -> `replay_ref1` is now a stale predecessor in the same family
        let rot_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/refresh")
                    .header("x-cinder-csrf", "1")
                    .header("cookie", format!("cinder_refresh={replay_ref1}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_resp.status(), StatusCode::OK);

        // Issue a Web Client session under this family and pair `/ws/relay` + host leg
        let iss_rep = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {replay_jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(iss_rep.status(), StatusCode::OK);
        let iss_rep_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(iss_rep.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();

        let mut rep_sig_req = format!(
            "ws://{api_addr}/ws/id?ticket={}",
            iss_rep_json["ws_signal_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        rep_sig_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_rep_sig, _) = tokio_tungstenite::connect_async(rep_sig_req).await.unwrap();
        let mut rep_enc = client_complete_kx_v1(&mut ws_rep_sig, &keys).await;

        let rep_uuid = Uuid::now_v7().to_string();
        let rep_rf = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: target_peer_id.clone(),
                uuid: rep_uuid.clone(),
                secure: true,
                conn_type: 0,
                token: iss_rep_json["relay_auth_token"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                ..Default::default()
            })),
        };
        ws_rep_sig
            .send(WsMsg::Binary(Bytes::from(
                rep_enc.encrypt_frame(&rep_rf.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .expect("host must receive RequestRelay for replay test")
            .unwrap()
            .unwrap();

        // Pair `/ws/relay` + host leg, then leave `ws_rep_rel` UNREAD (stalled slow consumer!)
        let mut rep_rel_req = format!(
            "ws://{api_addr}/ws/relay?ticket={}",
            iss_rep_json["ws_relay_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        rep_rel_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_rep_rel, _) = tokio_tungstenite::connect_async(rep_rel_req).await.unwrap();
        let rep_hs = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                uuid: rep_uuid.clone(),
                licence_key: keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        };
        ws_rep_rel
            .send(WsMsg::Binary(Bytes::from(rep_hs.encode_to_vec())))
            .await
            .unwrap();

        let (h_cli, h_srv) = tokio::io::duplex(256 * 1024);
        let rel_s = Arc::clone(&relay_state);
        let sh_s = shutdown.clone();
        let h_task = tokio::spawn(async move {
            rel_s
                .handle_stream(
                    h_srv,
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 53100)),
                    sh_s,
                )
                .await
        });
        let mut h_framed = FramedStream::new(h_cli, 16 * 1024 * 1024);
        h_framed.send_message(&rep_hs).await.unwrap();
        // Queue a 64 KiB frame while WS client intentionally does NOT read yet
        h_framed
            .send_payload(vec![0x5Au8; 64 * 1024])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Present the REPLAYED predecessor refresh cookie `replay_ref1`!
        let replay_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/refresh")
                    .header("x-cinder-csrf", "1")
                    .header("cookie", format!("cinder_refresh={replay_ref1}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            replay_resp.status(),
            StatusCode::UNAUTHORIZED,
            "Audit #02: replayed refresh cookie must be rejected with 401"
        );

        // Active paired relay session MUST terminate immediately (< 1s) even while WS client is stalled!
        tokio::time::timeout(Duration::from_secs(1), h_task)
            .await
            .expect("Audit #02+#07: refresh replay revocation must immediately disconnect active stalled WS relay")
            .unwrap()
            .unwrap();
        drop(ws_rep_rel);
        drop(ws_rep_sig);
    }

    // -----------------------------------------------------------------------
    // 5. Round-2 Re-Audit Regression Coverage (P1-01, P1-02, P1-03, P2-06, P2-09, P3-10)
    // -----------------------------------------------------------------------

    // Re-audit P1-01: Empty-UUID RelayResponse (1.4.1) routes to WS, mismatched non-empty UUID
    // is blocked (no Path-2 fallback), and same-(ip,port) WS+native ambiguity is dropped safely.
    {
        let iss = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {admin_jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(iss.status(), StatusCode::OK);
        let iss_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(iss.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();

        let mut req = format!(
            "ws://{api_addr}/ws/id?ticket={}",
            iss_json["ws_signal_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        req.headers_mut().insert("Origin", origin.parse().unwrap());
        let (mut ws_p1, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let mut enc_p1 = client_complete_kx_v1(&mut ws_p1, &keys).await;

        let p1_uuid = Uuid::now_v7().to_string();
        let p1_rf = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: target_peer_id.clone(),
                uuid: p1_uuid.clone(),
                secure: true,
                conn_type: 0,
                token: iss_json["relay_auth_token"].as_str().unwrap().to_owned(),
                ..Default::default()
            })),
        };
        ws_p1
            .send(WsMsg::Binary(Bytes::from(
                enc_p1.encrypt_frame(&p1_rf.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();
        let host_msg = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .expect("host receives P1-01 RequestRelay")
            .unwrap()
            .unwrap();
        let Some(rendezvous_message::Union::RequestRelay(rf)) = host_msg.union else {
            panic!("expected RequestRelay");
        };
        let ws_addr = AddrMangle::decode(&rf.socket_addr);

        // 5A. Non-empty mismatched UUID must be DROPPED (blocking Path-2 fallback on WS).
        signal_state
            .handle_relay_response(
                RelayResponse {
                    socket_addr: rf.socket_addr.clone(),
                    uuid: "mismatched-non-empty-uuid".to_owned(),
                    relay_server: "127.0.0.1:21117".to_owned(),
                    version: "1.4.1".to_owned(),
                    union: Some(relay_response::Union::Id(target_peer_id.clone())),
                    ..Default::default()
                },
                host_sig_addr,
            )
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws_p1.next())
                .await
                .is_err(),
            "Re-audit P1-01: mismatched non-empty UUID must never route to WS"
        );

        // 5B. Official RustDesk 1.4.1 & 1.5.0 host-ID-less empty-UUID RelayResponse (`union: None`,
        // `uuid: ""`, `relay_server: ""`) delivers cleanly with `union: None` preserved when WS intent is unique!
        for ver in ["1.4.1", "1.5.0"] {
            signal_state
                .handle_relay_response(
                    RelayResponse {
                        socket_addr: rf.socket_addr.clone(),
                        uuid: String::new(),
                        relay_server: String::new(),
                        version: ver.to_owned(),
                        union: None,
                        ..Default::default()
                    },
                    host_sig_addr,
                )
                .await;
            let frame = tokio::time::timeout(Duration::from_secs(2), ws_p1.next())
                .await
                .unwrap_or_else(|_| {
                    panic!("Re-audit P1-01: {ver} host-ID-less empty-UUID RelayResponse must deliver when unique")
                })
                .unwrap()
                .unwrap();
            let WsMsg::Binary(enc_bytes) = frame else {
                panic!("expected binary RelayResponse");
            };
            let plain = decrypt_ws_frame(&mut enc_p1, &enc_bytes);
            let decoded = RendezvousMessage::decode(&plain[..]).unwrap();
            let Some(rendezvous_message::Union::RelayResponse(got_rr)) = decoded.union else {
                panic!("expected RelayResponse");
            };
            assert_eq!(got_rr.version, ver);
            assert!(
                got_rr.union.is_none(),
                "host-ID-less RelayResponse must preserve empty union without forging signed Pk"
            );
        }

        // 5C. Concurrent native Path-1 RequestRelay on identical (ip, port) makes empty-UUID
        // ambiguous -> DROPPED; and closing the native session quarantines empty-UUID replies too.
        let _ = hub.on_tcp_session_registered(ws_addr, 9191);
        let now_i = std::time::Instant::now();
        let nat_amb = hub
            .upsert_intent_checked(cinder_core::IntentUpsertRequest {
                attempt_id: cinder_core::AttemptId::new(),
                controller_addr: ws_addr,
                controller_conn_id: Some(9191),
                source_peer_id: None,
                target_peer_id: target_peer_id.clone(),
                target_binding: target_binding.clone(),
                target_pk: host_keys.public_key_bytes().to_vec(),
                verified_caller: None,
                checked_epoch: hub.policy_epoch(),
                now: now_i,
                expires_at: now_i + Duration::from_secs(30),
            })
            .expect("install native intent on ws_addr");
        let nat_rel_tok = hub
            .record_outbound_relay_request(ws_addr, Some(9191), nat_amb.intent_gen, "nat-amb-uuid")
            .expect("record native Path-1 RequestRelay");
        hub.settle_outbound_relay_request(
            ws_addr,
            Some(9191),
            nat_amb.intent_gen,
            nat_rel_tok,
            true,
        );
        signal_state
            .handle_relay_response(
                RelayResponse {
                    socket_addr: rf.socket_addr.clone(),
                    uuid: String::new(),
                    relay_server: String::new(),
                    version: "1.4.1".to_owned(),
                    union: Some(relay_response::Union::Id(target_peer_id.clone())),
                    ..Default::default()
                },
                host_sig_addr,
            )
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws_p1.next())
                .await
                .is_err(),
            "Re-audit P1-01: ambiguous empty-UUID RelayResponse with both WS & native Path-1 intents must drop"
        );
        let _ = hub.on_tcp_session_unregistered(ws_addr, 9191);
        // Active native quarantine window also conservatively drops empty-UUID on same address:
        signal_state
            .handle_relay_response(
                RelayResponse {
                    socket_addr: rf.socket_addr.clone(),
                    uuid: String::new(),
                    relay_server: String::new(),
                    version: "1.4.1".to_owned(),
                    union: Some(relay_response::Union::Id(target_peer_id.clone())),
                    ..Default::default()
                },
                host_sig_addr,
            )
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws_p1.next())
                .await
                .is_err(),
            "Re-audit P1-01: native empty-UUID quarantine window on same address must drop"
        );
        let _ = ws_p1.close(None).await;
    }

    // Re-audit P1-02: Password re-login (cross-account AND same-account) replacing an existing
    // browser `cinder_refresh` cookie MUST broadcast `FamilyRevoked` and immediately disconnect
    // the replaced family's active paired WebClient relay without touching independent families!
    {
        let extract_refresh_cookie = |resp: &http::Response<axum::body::Body>| -> String {
            resp.headers()
                .get_all(http::header::SET_COOKIE)
                .iter()
                .filter_map(|hv| hv.to_str().ok())
                .find_map(|s| {
                    s.strip_prefix("cinder_refresh=")
                        .and_then(|rest| rest.split(';').next())
                        .map(str::to_owned)
                })
                .expect("Set-Cookie cinder_refresh must be present")
        };

        // Browser 1 logs in as `p32_owner`
        let login1 = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/login")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "username": "p32_owner", "password": "StrongPass!2026" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login1.status(), StatusCode::OK);
        let cookie1 = extract_refresh_cookie(&login1);
        let login1_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(login1.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let jwt1 = login1_json["access_token"].as_str().unwrap().to_owned();

        // Independent Browser 2 also logs in as `p32_owner` (no cookie sent)
        let login2 = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/login")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "username": "p32_owner", "password": "StrongPass!2026" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login2.status(), StatusCode::OK);
        let cookie2 = extract_refresh_cookie(&login2);
        let login2_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(login2.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let jwt2 = login2_json["access_token"].as_str().unwrap().to_owned();

        // Helper closure-style macro/block to open a paired WebClient relay for a JWT
        let mut active_pairs = Vec::new();
        for (idx, jwt) in [&jwt1, &jwt2].into_iter().enumerate() {
            let iss = build_router(api_state.clone())
                .oneshot(
                    http::Request::builder()
                        .method("POST")
                        .uri("/admin/api/webclient/sessions")
                        .header("authorization", format!("Bearer {jwt}"))
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(
                            json!({ "target_peer_id": target_peer_id }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(iss.status(), StatusCode::OK);
            let iss_json: Value = serde_json::from_slice(
                &axum::body::to_bytes(iss.into_body(), 1024 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();

            let mut sig_req = format!(
                "ws://{api_addr}/ws/id?ticket={}",
                iss_json["ws_signal_ticket"].as_str().unwrap()
            )
            .into_client_request()
            .unwrap();
            sig_req
                .headers_mut()
                .insert("Origin", origin.parse().unwrap());
            let (mut ws_s, _) = tokio_tungstenite::connect_async(sig_req).await.unwrap();
            let mut enc_s = client_complete_kx_v1(&mut ws_s, &keys).await;
            let rel_uuid = Uuid::now_v7().to_string();
            let rf_msg = RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    id: target_peer_id.clone(),
                    uuid: rel_uuid.clone(),
                    secure: true,
                    conn_type: 0,
                    token: iss_json["relay_auth_token"].as_str().unwrap().to_owned(),
                    ..Default::default()
                })),
            };
            ws_s.send(WsMsg::Binary(Bytes::from(
                enc_s.encrypt_frame(&rf_msg.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
                .await
                .expect("host receives RequestRelay for P1-02")
                .unwrap()
                .unwrap();

            let mut rel_req = format!(
                "ws://{api_addr}/ws/relay?ticket={}",
                iss_json["ws_relay_ticket"].as_str().unwrap()
            )
            .into_client_request()
            .unwrap();
            rel_req
                .headers_mut()
                .insert("Origin", origin.parse().unwrap());
            let (mut ws_r, _) = tokio_tungstenite::connect_async(rel_req).await.unwrap();
            let hs = RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    uuid: rel_uuid.clone(),
                    licence_key: keys.public_key_base64().to_owned(),
                    ..Default::default()
                })),
            };
            ws_r.send(WsMsg::Binary(Bytes::from(hs.encode_to_vec())))
                .await
                .unwrap();

            let (h_cli, h_srv) = tokio::io::duplex(64 * 1024);
            let rs = Arc::clone(&relay_state);
            let sh = shutdown.clone();
            let h_task = tokio::spawn(async move {
                rs.handle_stream(
                    h_srv,
                    SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(203, 0, 113, 10),
                        53200 + idx as u16,
                    )),
                    sh,
                )
                .await
            });
            let mut h_fr = FramedStream::new(h_cli, 16 * 1024 * 1024);
            h_fr.send_message(&hs).await.unwrap();
            h_fr.send_payload(b"alive-ping".to_vec()).await.unwrap();
            let ping = tokio::time::timeout(Duration::from_secs(2), ws_r.next())
                .await
                .expect("paired relay ping")
                .unwrap()
                .unwrap();
            assert!(matches!(ping, WsMsg::Binary(_)));
            active_pairs.push((ws_s, ws_r, h_fr, h_task));
        }

        let (ws_s1, ws_r1, _h_fr1, h_task1) = active_pairs.remove(0);
        let (ws_s2, ws_r2, _h_fr2, h_task2) = active_pairs.remove(0);

        // Cross-account re-login (`p32_admin` in Browser 1 carrying `cookie1` of `p32_owner`):
        let relogin_cross = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/login")
                    .header("content-type", "application/json")
                    .header("cookie", format!("cinder_refresh={cookie1}"))
                    .body(axum::body::Body::from(
                        json!({ "username": "p32_admin", "password": "StrongPass!2026" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(relogin_cross.status(), StatusCode::OK);

        // Browser 1's active WebClient desktop MUST terminate immediately (< 1s)!
        tokio::time::timeout(Duration::from_secs(1), h_task1)
            .await
            .expect("Re-audit P1-02: cross-account re-login must immediately kill replaced family relay")
            .unwrap()
            .unwrap();
        // Independent Browser 2 MUST remain alive!
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !h_task2.is_finished(),
            "Re-audit P1-02: independent browser family must NOT be disconnected"
        );

        // Same-account re-login (`p32_owner` in Browser 2 carrying `cookie2`):
        let relogin_same = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/login")
                    .header("content-type", "application/json")
                    .header("cookie", format!("cinder_refresh={cookie2}"))
                    .body(axum::body::Body::from(
                        json!({ "username": "p32_owner", "password": "StrongPass!2026" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(relogin_same.status(), StatusCode::OK);
        tokio::time::timeout(Duration::from_secs(1), h_task2)
            .await
            .expect(
                "Re-audit P1-02: same-account re-login must immediately kill replaced family relay",
            )
            .unwrap()
            .unwrap();

        drop((ws_s1, ws_r1, ws_s2, ws_r2));
    }

    // Re-audit P1-03 (native-first arrival + forced Kick drops WS without flushing Close)
    // AND Re-audit P2-06 (clean native EOF with stalled WS client exits within EOF drain deadline).
    {
        // 5D. Native-first arrival + Admin Kick forced abort
        let iss = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {admin_jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let iss_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(iss.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let kick_corr = iss_json["session_correlation_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut sig_req = format!(
            "ws://{api_addr}/ws/id?ticket={}",
            iss_json["ws_signal_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        sig_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_s, _) = tokio_tungstenite::connect_async(sig_req).await.unwrap();
        let mut enc_s = client_complete_kx_v1(&mut ws_s, &keys).await;
        let kick_uuid = Uuid::now_v7().to_string();
        let rf_msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: target_peer_id.clone(),
                uuid: kick_uuid.clone(),
                secure: true,
                conn_type: 0,
                token: iss_json["relay_auth_token"].as_str().unwrap().to_owned(),
                ..Default::default()
            })),
        };
        ws_s.send(WsMsg::Binary(Bytes::from(
            enc_s.encrypt_frame(&rf_msg.encode_to_vec()).unwrap(),
        )))
        .await
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // Native host leg arrives FIRST on relay!
        let hs = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                uuid: kick_uuid.clone(),
                licence_key: keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        };
        let (h_cli, h_srv) = tokio::io::duplex(256 * 1024);
        let rs = Arc::clone(&relay_state);
        let sh = shutdown.clone();
        let h_task = tokio::spawn(async move {
            rs.handle_stream(
                h_srv,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 53300)),
                sh,
            )
            .await
        });
        let mut h_fr = FramedStream::new(h_cli, 16 * 1024 * 1024);
        h_fr.send_message(&hs).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // WS leg arrives SECOND!
        let mut rel_req = format!(
            "ws://{api_addr}/ws/relay?ticket={}",
            iss_json["ws_relay_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        rel_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_r, _) = tokio_tungstenite::connect_async(rel_req).await.unwrap();
        ws_r.send(WsMsg::Binary(Bytes::from(hs.encode_to_vec())))
            .await
            .unwrap();

        h_fr.send_payload(b"pre-kick".to_vec()).await.unwrap();
        let pre = tokio::time::timeout(Duration::from_secs(2), ws_r.next())
            .await
            .expect("native-first paired relay receives pre-kick frame")
            .unwrap()
            .unwrap();
        assert_eq!(pre, WsMsg::Binary(Bytes::from_static(b"pre-kick")));

        // Locate session ID via `/admin/api/sessions` and Kick it!
        let sess_list = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("GET")
                    .uri("/admin/api/sessions")
                    .header("authorization", format!("Bearer {admin_jwt}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let sess_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(sess_list.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let sid = sess_json["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["session_correlation_id"] == kick_corr)
            .expect("active session must appear in /admin/api/sessions")["session_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let kick_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri(format!("/admin/api/sessions/{sid}/kick"))
                    .header("authorization", format!("Bearer {admin_jwt}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(kick_resp.status(), StatusCode::OK);

        tokio::time::timeout(Duration::from_secs(1), h_task)
            .await
            .expect("Re-audit P1-03: Kick must immediately terminate native-first paired relay")
            .unwrap()
            .unwrap();
        // WS client must observe abrupt termination (NOT a graceful Close frame after flush)
        let ws_end = tokio::time::timeout(Duration::from_secs(1), ws_r.next())
            .await
            .expect("Re-audit P1-03: kicked WS client must terminate promptly");
        assert!(
            matches!(ws_end, None | Some(Err(_))),
            "Re-audit P1-03: forced abort must drop ws_sink without sending graceful WS Close, got: {ws_end:?}"
        );
        drop((ws_s, ws_r, h_fr));

        // 5E. Re-audit P2-06: Clean native EOF with stalled WS client exits within EOF drain deadline
        let iss_eof = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {admin_jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let iss_eof_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(iss_eof.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let mut sig_req = format!(
            "ws://{api_addr}/ws/id?ticket={}",
            iss_eof_json["ws_signal_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        sig_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_s_eof, _) = tokio_tungstenite::connect_async(sig_req).await.unwrap();
        let mut enc_eof = client_complete_kx_v1(&mut ws_s_eof, &keys).await;
        let eof_uuid = Uuid::now_v7().to_string();
        let rf_eof = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: target_peer_id.clone(),
                uuid: eof_uuid.clone(),
                secure: true,
                conn_type: 0,
                token: iss_eof_json["relay_auth_token"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                ..Default::default()
            })),
        };
        ws_s_eof
            .send(WsMsg::Binary(Bytes::from(
                enc_eof.encrypt_frame(&rf_eof.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let mut rel_req = format!(
            "ws://{api_addr}/ws/relay?ticket={}",
            iss_eof_json["ws_relay_ticket"].as_str().unwrap()
        )
        .into_client_request()
        .unwrap();
        rel_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_r_eof, _) = tokio_tungstenite::connect_async(rel_req).await.unwrap();
        let hs_eof = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                uuid: eof_uuid.clone(),
                licence_key: keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        };
        ws_r_eof
            .send(WsMsg::Binary(Bytes::from(hs_eof.encode_to_vec())))
            .await
            .unwrap();

        let (h_cli, h_srv) = tokio::io::duplex(256 * 1024);
        let rs = Arc::clone(&relay_state);
        let sh = shutdown.clone();
        let h_eof_task = tokio::spawn(async move {
            rs.handle_stream(
                h_srv,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 53301)),
                sh,
            )
            .await
        });
        let mut h_eof_fr = FramedStream::new(h_cli, 16 * 1024 * 1024);
        h_eof_fr.send_message(&hs_eof).await.unwrap();
        h_eof_fr.send_payload(b"eof-ready".to_vec()).await.unwrap();
        let rdy = tokio::time::timeout(Duration::from_secs(2), ws_r_eof.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(rdy, WsMsg::Binary(Bytes::from_static(b"eof-ready")));

        // Stop reading from `ws_r_eof`, write frames to build backpressure, then send clean EOF!
        let burst = vec![0xEEu8; 64 * 1024];
        for _ in 0..8 {
            if tokio::time::timeout(
                Duration::from_millis(100),
                h_eof_fr.send_payload(burst.clone()),
            )
            .await
            .is_err()
            {
                break;
            }
        }
        drop(h_eof_fr); // clean EOF from host leg

        tokio::time::timeout(Duration::from_secs(4), h_eof_task)
            .await
            .expect("Re-audit P2-06: clean native EOF with stalled WS client must finish within bounded EOF drain timeout")
            .unwrap()
            .unwrap();
        assert_eq!(
            hub.active_sessions().len(),
            0,
            "Re-audit P2-06: active session must be cleaned up promptly after EOF"
        );
        // #13: Drain buffered frames on WS client and assert server writer closes within bounded deadline
        let ws_eof_closed = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(item) = ws_r_eof.next().await {
                match item {
                    Ok(WsMsg::Binary(_)) => continue,
                    Ok(WsMsg::Close(_)) | Err(_) => return true,
                    Ok(_) => continue,
                }
            }
            true
        })
        .await
        .expect("#13: server WS writer must close cleanly within bounded EOF + single 250ms close deadline");
        assert!(ws_eof_closed);
        drop((ws_s_eof, ws_r_eof));
    }

    // Re-audit P2-09: Per-IP unpaired WS concurrency limit is enforced atomically under pruning.
    {
        let ticket_store = Arc::new(cinder_api::WebClientTicketStore::new());
        let target_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));
        let mut held = Vec::new();
        for i in 0..cinder_api::webclient::MAX_UNPAIRED_WS_PER_IP {
            // Interleave dummy IPs that immediately drop so prune runs on every iteration!
            let dummy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 101, (i as u8) + 1));
            let dummy = ticket_store
                .try_acquire_unpaired_ws_with_prune_threshold(dummy_ip, 1)
                .expect("dummy acquire");
            drop(dummy);
            let permit = ticket_store
                .try_acquire_unpaired_ws_with_prune_threshold(target_ip, 1)
                .expect("acquire within MAX_UNPAIRED_WS_PER_IP");
            held.push(permit);
        }
        assert!(
            ticket_store
                .try_acquire_unpaired_ws_with_prune_threshold(target_ip, 1)
                .is_none(),
            "Re-audit P2-09: 9th concurrent permit for same IP must be rejected even under active pruning"
        );
        drop(held);
        assert!(
            ticket_store
                .try_acquire_unpaired_ws_with_prune_threshold(target_ip, 1)
                .is_some(),
            "Re-audit P2-09: permit must become available again after prior guards drop"
        );
    }

    // Re-audit P3-10: Strict RFC 6454 `Origin` rejects path/trailing-slash, while configured
    // `CINDER_PUBLIC_WEB_URL` with deployment subpath still matches bare `scheme://host`.
    {
        let mut path_origin_req = format!("ws://{api_addr}/ws/id?ticket=does-not-matter")
            .into_client_request()
            .unwrap();
        path_origin_req.headers_mut().insert(
            "Origin",
            format!("http://{api_addr}/evil-path").parse().unwrap(),
        );
        let err = tokio_tungstenite::connect_async(path_origin_req)
            .await
            .unwrap_err();
        assert!(
            format!("{err}").contains("403"),
            "Re-audit P3-10: Origin header containing a path must be rejected with 403, got: {err}"
        );

        let mut slash_origin_req = format!("ws://{api_addr}/ws/id?ticket=does-not-matter")
            .into_client_request()
            .unwrap();
        slash_origin_req
            .headers_mut()
            .insert("Origin", format!("http://{api_addr}/").parse().unwrap());
        let err_slash = tokio_tungstenite::connect_async(slash_origin_req)
            .await
            .unwrap_err();
        assert!(
            format!("{err_slash}").contains("403"),
            "Re-audit P3-10: Origin header with trailing slash must be rejected with 403, got: {err_slash}"
        );

        // Configured `public_web_url` with subpath matches bare `Origin: https://desk.example.com`
        let sub_cfg = ApiConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: 0,
            trusted_proxies: Vec::new(),
            allow_insecure_cookies: true,
            public_web_url: Some("https://desk.example.com/cinder/ui".to_owned()),
            oidc_allow_private_hosts: Vec::new(),
        };
        let sub_state = ApiState::new(
            sub_cfg,
            store.clone(),
            Arc::clone(&hub),
            jwt_signer.clone(),
            Duration::from_secs(60),
            api_state.setup_info.clone(),
            shutdown.clone(),
        );
        let mut ok_headers = http::HeaderMap::new();
        ok_headers.insert(
            http::header::ORIGIN,
            "https://desk.example.com".parse().unwrap(),
        );
        assert!(
            cinder_api::webclient::verify_ws_origin(&ok_headers, None, &sub_state).is_ok(),
            "Re-audit P3-10: public_web_url with subpath must accept exact RFC 6454 Origin"
        );
        let mut bad_headers = http::HeaderMap::new();
        bad_headers.insert(
            http::header::ORIGIN,
            "https://desk.example.com/cinder/ui".parse().unwrap(),
        );
        assert!(
            cinder_api::webclient::verify_ws_origin(&bad_headers, None, &sub_state).is_err(),
            "Re-audit P3-10: Origin header echoing subpath must be rejected"
        );
    }

    // v1.1.0: Saved WebClient device passwords (encrypted XChaCha20-Poly1305, per-user isolated)
    // + /ws/id WebRTC P2P signaling (PunchHoleRequest -> PunchHole -> PunchHoleSent -> PunchHoleResponse
    // + bidirectional IceCandidate + seamless RequestRelay fallback on same /ws/id).
    {
        let (owner_jwt_v11, _, _) = create_web_session_token(
            &store,
            &jwt_signer,
            &owner.id,
            &owner.username,
            Role::User,
            owner.token_version,
        )
        .await;
        let (admin_jwt_v11, _, _) = create_web_session_token(
            &store,
            &jwt_signer,
            &admin.id,
            &admin.username,
            Role::Admin,
            admin.token_version,
        )
        .await;

        // Save password for owner on target_peer_id
        let save_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/api/webclient/credentials/{target_peer_id}"))
                    .header("authorization", format!("Bearer {owner_jwt_v11}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "password": "MyFixedHostPassword!1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(save_resp.status(), StatusCode::OK);

        // Update password (verifies AAD row_id re-encryption on ON CONFLICT DO UPDATE)
        let update_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/api/webclient/credentials/{target_peer_id}"))
                    .header("authorization", format!("Bearer {owner_jwt_v11}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "password": "UpdatedHostPassword!2" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_resp.status(), StatusCode::OK);

        // Unauthorized outsider MUST be forbidden from saving credentials for target_peer_id
        let outsider_save = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/api/webclient/credentials/{target_peer_id}"))
                    .header("authorization", format!("Bearer {outsider_jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "password": "stolen" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outsider_save.status(), StatusCode::FORBIDDEN);

        // Owner session issuance returns decrypted saved_password + webrtc_enabled + ice_servers
        let owner_sess = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {owner_jwt_v11}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner_sess.status(), StatusCode::OK);
        let owner_sess_v: Value = serde_json::from_slice(
            &axum::body::to_bytes(owner_sess.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(owner_sess_v["has_saved_password"], json!(true));
        assert_eq!(
            owner_sess_v["saved_password"],
            json!("UpdatedHostPassword!2")
        );
        assert_eq!(owner_sess_v["webrtc_enabled"], json!(true));
        assert!(owner_sess_v["ice_servers"].is_array());

        // Admin MUST NOT see owner's saved password (strict per-user isolation)
        let admin_sess = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/webclient/sessions")
                    .header("authorization", format!("Bearer {admin_jwt_v11}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "target_peer_id": target_peer_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_sess.status(), StatusCode::OK);
        let admin_sess_v: Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_sess.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(admin_sess_v["has_saved_password"], json!(false));
        assert!(admin_sess_v["saved_password"].is_null());

        // Delete owner's saved password and verify cleared
        let del_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/api/webclient/credentials/{target_peer_id}"))
                    .header("authorization", format!("Bearer {owner_jwt_v11}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);
        let del_v: Value = serde_json::from_slice(
            &axum::body::to_bytes(del_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(del_v["deleted"], json!(true));

        // WebRTC P2P signaling over /ws/id (PunchHoleRequest + PunchHoleSent + bidirectional IceCandidate + fallback RequestRelay)
        let rtc_ticket = owner_sess_v["ws_signal_ticket"].as_str().unwrap();
        let rtc_token = owner_sess_v["relay_auth_token"].as_str().unwrap();
        let mut rtc_req = format!("ws://{api_addr}/ws/id?ticket={rtc_ticket}")
            .into_client_request()
            .unwrap();
        rtc_req
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (mut ws_rtc, _) = tokio_tungstenite::connect_async(rtc_req).await.unwrap();
        let mut rtc_enc = client_complete_kx_v1(&mut ws_rtc, &keys).await;

        let sdp_offer = "webrtc://eyJ0eXBlIjoib2ZmZXIiLCJzZHAiOiJ2PTBcclxuIn0=";
        let ph_req = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: target_peer_id.clone(),
                    nat_type: 1,
                    conn_type: 0,
                    token: rtc_token.to_owned(),
                    webrtc_sdp_offer: sdp_offer.to_owned(),
                    ..Default::default()
                },
            )),
        };
        ws_rtc
            .send(WsMsg::Binary(Bytes::from(
                rtc_enc.encrypt_frame(&ph_req.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();

        // Host receives PunchHole with webrtc_sdp_offer intact and token scrubbed
        let host_ph = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .expect("host must receive PunchHole for WebRTC")
            .unwrap()
            .unwrap();
        let Some(rendezvous_message::Union::PunchHole(ph)) = host_ph.union else {
            panic!("expected PunchHole at host, got: {host_ph:?}");
        };
        assert_eq!(ph.webrtc_sdp_offer, sdp_offer);

        // Host sends PunchHoleSent with webrtc_sdp_answer -> WS receives PunchHoleResponse with signed IdPk
        let sdp_answer = "webrtc://eyJ0eXBlIjoiYW5zd2VyIiwic2RwIjoidj0wXHJcbiJ9";
        signal_state
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: ph.socket_addr.clone(),
                    id: target_peer_id.clone(),
                    relay_server: String::new(),
                    nat_type: 1,
                    version: "1.5.3".to_owned(),
                    webrtc_sdp_answer: sdp_answer.to_owned(),
                    ..Default::default()
                },
                host_sig_addr,
                true,
            )
            .await;

        let ws_phr_frame = tokio::time::timeout(Duration::from_secs(2), ws_rtc.next())
            .await
            .expect("WS must receive PunchHoleResponse")
            .unwrap()
            .unwrap();
        let WsMsg::Binary(phr_enc) = ws_phr_frame else {
            panic!("expected binary PunchHoleResponse");
        };
        let phr_msg =
            RendezvousMessage::decode(&decrypt_ws_frame(&mut rtc_enc, &phr_enc)[..]).unwrap();
        let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = phr_msg.union else {
            panic!("expected PunchHoleResponse, got: {phr_msg:?}");
        };
        assert_eq!(phr.webrtc_sdp_answer, sdp_answer);
        let verified_pk = verify_id_pk(&phr.pk, &keys.verifying_key()).unwrap();
        assert_eq!(verified_pk.id, target_peer_id);

        // Browser -> Host IceCandidate
        let session_key = "sha-256 AA:BB:CC:DD";
        let browser_ice = RendezvousMessage {
            union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                id: target_peer_id.clone(),
                socket_addr: Bytes::new(),
                candidate: r#"{"candidate":"candidate:1 1 UDP 2122252543 192.0.2.1 50000 typ host","sdpMid":"0","sdpMLineIndex":0}"#.to_owned(),
                session_key: session_key.to_owned(),
            })),
        };
        ws_rtc
            .send(WsMsg::Binary(Bytes::from(
                rtc_enc.encrypt_frame(&browser_ice.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();
        let host_ice = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .expect("host must receive browser IceCandidate")
            .unwrap()
            .unwrap();
        let Some(rendezvous_message::Union::IceCandidate(hic)) = host_ice.union else {
            panic!("expected IceCandidate at host, got: {host_ice:?}");
        };
        assert_eq!(hic.session_key, session_key);
        assert!(hic.candidate.contains("typ host"));

        // Host -> Browser reverse IceCandidate (host sets empty `id` and mangled controller `socket_addr`)
        signal_state
            .handle_ice_candidate(
                IceCandidate {
                    id: String::new(),
                    socket_addr: ph.socket_addr.clone(),
                    candidate: r#"{"candidate":"candidate:2 1 UDP 2122252543 198.51.100.2 51000 typ srflx","sdpMid":"0","sdpMLineIndex":0}"#.to_owned(),
                    session_key: session_key.to_owned(),
                },
                host_sig_addr,
            )
            .await;
        let ws_ice_frame = tokio::time::timeout(Duration::from_secs(2), ws_rtc.next())
            .await
            .expect("WS must receive host IceCandidate")
            .unwrap()
            .unwrap();
        let WsMsg::Binary(ice_enc) = ws_ice_frame else {
            panic!("expected binary IceCandidate");
        };
        let ice_msg =
            RendezvousMessage::decode(&decrypt_ws_frame(&mut rtc_enc, &ice_enc)[..]).unwrap();
        let Some(rendezvous_message::Union::IceCandidate(wic)) = ice_msg.union else {
            panic!("expected IceCandidate on WS, got: {ice_msg:?}");
        };
        assert_eq!(wic.session_key, session_key);
        assert!(wic.candidate.contains("srflx"));

        // Seamless RequestRelay fallback on the SAME /ws/id connection!
        let fallback_uuid = Uuid::now_v7().to_string();
        let fallback_rr = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: target_peer_id.clone(),
                uuid: fallback_uuid.clone(),
                secure: true,
                conn_type: 0,
                token: rtc_token.to_owned(),
                ..Default::default()
            })),
        };
        ws_rtc
            .send(WsMsg::Binary(Bytes::from(
                rtc_enc.encrypt_frame(&fallback_rr.encode_to_vec()).unwrap(),
            )))
            .await
            .unwrap();
        let host_fb = tokio::time::timeout(Duration::from_secs(2), host_framed.recv_message())
            .await
            .expect("host must receive fallback RequestRelay on same /ws/id")
            .unwrap()
            .unwrap();
        let Some(rendezvous_message::Union::RequestRelay(hfb)) = host_fb.union else {
            panic!("expected fallback RequestRelay at host, got: {host_fb:?}");
        };
        assert_eq!(hfb.uuid, fallback_uuid);

        let _ = ws_rtc.close(None).await;
    }

    let _ = target_binding;
    shutdown.cancel();
    let _ = host_sig_task.await;
    let _ = api_handle.await;
}

#[tokio::test]
async fn sqlite_p3_2_webclient_bridge_and_authz_matrix() {
    let tmp = tempfile::tempdir().unwrap();
    let env = MasterKey::generate().db_envelope().unwrap();
    let store = Store::connect_sqlite_file(&tmp.path().join("p3_2.db"), env)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    run_p3_2_webclient_suite(store).await;
}

#[tokio::test]
async fn postgres_p3_2_webclient_bridge_and_authz_matrix() {
    let require_pg = std::env::var("CI")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            assert!(
                !require_pg,
                "CI=true requires CINDER_TEST_POSTGRES_URL for P3-2 dual-engine suite"
            );
            return;
        }
    };

    // Audit #16: Run every PG invocation inside its own isolated schema and clean up afterwards
    // so the test is 100% repeatable & concurrent-safe on the same PostgreSQL database.
    let schema = format!("p3_2_{}", Uuid::now_v7().simple());
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&base_url)
        .await
        .expect("connect PG admin pool");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin_pool)
        .await
        .expect("create PG schema");

    let sep = if base_url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{base_url}{sep}options=-c%20search_path%3D{schema}");
    let env = MasterKey::generate().db_envelope().unwrap();
    let store = Store::connect_postgres(&scoped_url, env).await.unwrap();
    store.migrate().await.unwrap();
    run_p3_2_webclient_suite(store.clone()).await;

    store.close().await;
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA IF EXISTS {schema} CASCADE"
    )))
    .execute(&admin_pool)
    .await;
    admin_pool.close().await;
}
