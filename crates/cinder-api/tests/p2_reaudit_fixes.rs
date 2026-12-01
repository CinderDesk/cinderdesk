//! Dual-engine (SQLite + PostgreSQL) regression suite for P2 re-audit fixes R01–R04, R09, R10.
//!
//! Runs against SQLite unconditionally and against PostgreSQL inside an isolated temporary schema
//! whenever `CINDER_TEST_POSTGRES_URL` is set (and fails loudly if `CI` is set without it).

use cinder_core::{
    AdmissionDecision, AdmissionHook, AdmissionPolicyMode, AttemptId, CallerIdentity,
    ConnectionRequestContext, MasterKey, RevalidationRequest, VerifiedIdTokenClaims, hash_password,
    hash_token_sha256,
};
use cinder_store::{
    ActorAuthGuard, AuditExportFormat, AuditKind, AuditQueryFilter,
    CompleteForcedPasswordChangeInput, ConnAuditInput, CreateAdminRefreshInput,
    CreateAuthChallengeInput, CreateOidcAuthSessionInput, CreateOidcProviderInput,
    CreateTokenInput, CreateUserInput, FileAuditInput, PolicyAdmissionHook, SecurityAuditInput,
    Store, StoreError, SysinfoTelemetry, UpdateOidcProviderInput, UpdateUserAdminInput,
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use time::{Duration as TimeDuration, OffsetDateTime};
use uuid::Uuid;

async fn setup_sqlite_store() -> (TempDir, Store) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("p2_reaudit.sqlite3");
    let mk = MasterKey::generate();
    let store = Store::connect_sqlite_file(&db_path, mk.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    (dir, store)
}

async fn setup_postgres_store() -> Option<(String, String, Store)> {
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "CI requires CINDER_TEST_POSTGRES_URL so postgres_p2_reaudit_r01_to_r10 never skips"
                );
            }
            return None;
        }
    };
    let schema = format!("cinder_reaudit_{}", Uuid::now_v7().simple());
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .expect("connect PG admin");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin_pool)
        .await
        .expect("create test schema");
    admin_pool.close().await;

    let sep = if base_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_url}{sep}options=-csearch_path%3D{schema}");
    let mk = MasterKey::generate();
    let store = Store::connect_postgres(&pg_url, mk.db_envelope().unwrap())
        .await
        .expect("connect PG store");
    store.migrate().await.expect("migrate PG store");
    Some((base_url, schema, store))
}

async fn cleanup_postgres_schema(base_url: &str, schema: &str, store: Store) {
    store.close().await;
    if let Ok(pool) = PgPoolOptions::new()
        .max_connections(1)
        .connect(base_url)
        .await
    {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE"
        )))
        .execute(&pool)
        .await;
        pool.close().await;
    }
}

async fn run_reaudit_suite(store: &Store) {
    let pw_hash = hash_password("ReauditPass!2026").unwrap();

    // =========================================================================
    // R01: In-transaction actor authorization for Settings PATCH & User PATCH
    //      Verify BOTH orderings:
    //      (A) Demotion commits BEFORE guarded write -> 403, no data mutation, no success audit
    //      (B) Legitimate write commits BEFORE demotion -> Ok, data mutated, success audit written
    // =========================================================================
    let admin_a = store
        .create_user(CreateUserInput {
            username: "r01_admin_a".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let admin_b = store
        .create_user(CreateUserInput {
            username: "r01_admin_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let target_u = store
        .create_user(CreateUserInput {
            username: "r01_target".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "user".to_owned(),
            note: Some("initial-note".to_owned()),
        })
        .await
        .unwrap();

    // Ordering B: Legitimate write authorized BEFORE demotion succeeds & writes audit.
    let guard_a_v1 = ActorAuthGuard {
        user_id: &admin_a.id,
        expected_token_version: admin_a.token_version,
        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
        oidc_identity_id: None,
        session_family_id: None,
    };
    store
        .update_system_settings_audited_guarded(
            &[(
                cinder_store::SETTING_ADMISSION_POLICY_MODE.to_owned(),
                json!("authenticated_only"),
            )],
            Some(&admin_a.id),
            Some(&admin_a.username),
            None,
            Some(guard_a_v1),
        )
        .await
        .expect("R01 Ordering B: authorized settings PATCH before demotion must succeed");
    assert_eq!(
        store.get_admission_policy().await.unwrap().policy_mode,
        AdmissionPolicyMode::AuthenticatedOnly
    );

    let updated_ok = store
        .update_user_admin_guarded(
            &target_u.id,
            UpdateUserAdminInput {
                note: Some(Some("authorized-note".to_owned())),
                ..Default::default()
            },
            Some(SecurityAuditInput {
                event_type: "user.updated",
                actor_user_id: Some(&admin_a.id),
                actor_username: Some(&admin_a.username),
                actor_ip: None,
                target_type: Some("user"),
                target_id: Some(&target_u.id),
                metadata_json: None,
            }),
            Some(guard_a_v1),
        )
        .await
        .expect("R01 Ordering B: authorized user PATCH before demotion must succeed");
    assert_eq!(updated_ok.note.as_deref(), Some("authorized-note"));

    let settings_audits_before = store
        .list_security_audits(Some("settings.updated"), 50)
        .await
        .unwrap()
        .len();
    let user_audits_before = store
        .list_security_audits(Some("user.updated"), 50)
        .await
        .unwrap()
        .len();

    // Admin B demotes Admin A to regular user (bumping token_version).
    let guard_b = ActorAuthGuard {
        user_id: &admin_b.id,
        expected_token_version: admin_b.token_version,
        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
        oidc_identity_id: None,
        session_family_id: None,
    };
    let demoted_a = store
        .update_user_admin_guarded(
            &admin_a.id,
            UpdateUserAdminInput {
                role: Some("user".to_owned()),
                ..Default::default()
            },
            None,
            Some(guard_b),
        )
        .await
        .unwrap();
    assert_eq!(demoted_a.role, "user");
    assert!(demoted_a.token_version > admin_a.token_version);

    // Ordering A: Admin A's in-flight requests using stale guard (or even updated tv with role=user)
    // MUST be rejected with Forbidden, leaving settings/users/audits completely untouched.
    let err_settings = store
        .update_system_settings_audited_guarded(
            &[(
                cinder_store::SETTING_ADMISSION_POLICY_MODE.to_owned(),
                json!("open"),
            )],
            Some(&admin_a.id),
            Some(&admin_a.username),
            None,
            Some(guard_a_v1),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_settings, StoreError::Forbidden(_)));
    assert_eq!(
        store.get_admission_policy().await.unwrap().policy_mode,
        AdmissionPolicyMode::AuthenticatedOnly,
        "R01: rejected settings PATCH must not alter admission policy"
    );

    let err_user = store
        .update_user_admin_guarded(
            &target_u.id,
            UpdateUserAdminInput {
                note: Some(Some("hijacked-note".to_owned())),
                ..Default::default()
            },
            Some(SecurityAuditInput {
                event_type: "user.updated",
                actor_user_id: Some(&admin_a.id),
                actor_username: Some(&admin_a.username),
                actor_ip: None,
                target_type: Some("user"),
                target_id: Some(&target_u.id),
                metadata_json: None,
            }),
            Some(guard_a_v1),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_user, StoreError::Forbidden(_)));
    assert_eq!(
        store
            .get_user_by_id(&target_u.id)
            .await
            .unwrap()
            .unwrap()
            .note
            .as_deref(),
        Some("authorized-note"),
        "R01: rejected user PATCH must not alter target user"
    );
    assert_eq!(
        store
            .list_security_audits(Some("settings.updated"), 50)
            .await
            .unwrap()
            .len(),
        settings_audits_before,
        "R01: rejected settings PATCH must not emit success audit"
    );
    assert_eq!(
        store
            .list_security_audits(Some("user.updated"), 50)
            .await
            .unwrap()
            .len(),
        user_audits_before,
        "R01: rejected user PATCH must not emit success audit"
    );

    // =========================================================================
    // R02: Admission final decision re-samples current wall-clock time AFTER
    //      snapshot read for both direct signaling (`admit`) and relay pairing
    //      (`revalidate_principal`).
    // =========================================================================
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "880000001".to_owned(),
            hostname: Some("r02-target".to_owned()),
            os_username: None,
            platform: Some("Linux".to_owned()),
            os: None,
            cpu: None,
            memory: None,
            client_version: None,
            mac_address: None,
            http_last_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    store
        .update_device_admin(
            "880000001",
            cinder_store::UpdateDeviceAdminInput {
                status: Some("approved".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    let raw_tok = "r02-short-lived-client-token";
    let short_exp = OffsetDateTime::now_utc() + TimeDuration::milliseconds(220);
    store
        .create_access_token(CreateTokenInput {
            user_id: admin_b.id.clone(),
            expected_token_version: admin_b.token_version,
            token_hash: hash_token_sha256(raw_tok),
            scope: "client".to_owned(),
            peer_id: Some("880000001".to_owned()),
            device_uuid: None,
            device_info_json: None,
            created_ip: None,
            expires_at: short_exp,
        })
        .await
        .unwrap();

    let hook = PolicyAdmissionHook::new(store.clone());
    let ctx = ConnectionRequestContext {
        attempt_id: AttemptId::new(),
        caller: CallerIdentity::Anonymous {
            remote_addr: "198.51.100.2:50000".parse().unwrap(),
        },
        target_peer_id: "880000001".to_owned(),
        conn_type: 0,
        force_relay: false,
        has_webrtc_offer: false,
        token: Some(raw_tok.to_owned()),
        allowed_credential_kind: cinder_core::AllowedCredentialKind::NativeOnly,
    };

    // Valid before expiry -> Allow on both admit and revalidate_principal.
    let vc = match hook.admit(&ctx).await {
        AdmissionDecision::Allow {
            verified_caller: Some(vc),
        } => vc,
        other => panic!("R02: expected Allow before expiry, got {other:?}"),
    };
    let reval_ok = hook
        .revalidate_principal(&RevalidationRequest {
            target_peer_id: "880000001".to_owned(),
            target_binding: None,
            verified_caller: Some(vc.clone()),
        })
        .await;
    assert!(
        matches!(reval_ok, AdmissionDecision::Allow { .. }),
        "R02: revalidation before expiry must allow"
    );

    // Cross expiry boundary -> both admit and revalidate_principal MUST deny (even if
    // `verified_caller.token_expires_at` was omitted on the request and only DB carries it).
    tokio::time::sleep(std::time::Duration::from_millis(280)).await;
    assert!(
        matches!(hook.admit(&ctx).await, AdmissionDecision::Deny { .. }),
        "R02: admit after token expiry must deny"
    );
    let mut vc_without_cached_exp = vc;
    vc_without_cached_exp.token_expires_at = None;
    let reval_expired = hook
        .revalidate_principal(&RevalidationRequest {
            target_peer_id: "880000001".to_owned(),
            target_binding: None,
            verified_caller: Some(vc_without_cached_exp),
        })
        .await;
    assert!(
        matches!(reval_expired, AdmissionDecision::Deny { .. }),
        "R02: revalidate_principal must deny using fresh post-read wall-clock time"
    );

    // =========================================================================
    // R03 + R05: OIDC provider `token_endpoint_auth_method` persistence &
    //            lock-acquired expiry check on Web/Native callbacks + claim.
    // =========================================================================
    let prov = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "R03R05IdP".to_owned(),
                issuer_url: "https://idp.r05.example.com".to_owned(),
                client_id: "r05-client".to_owned(),
                client_secret: "r05-secret".to_owned(),
                token_endpoint_auth_method: Some("client_secret_post".to_owned()),
                scopes: None,
                auto_register: true,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        prov.token_endpoint_auth_method.as_deref(),
        Some("client_secret_post")
    );
    let fetched_prov = store
        .get_oidc_provider_with_secret(&prov.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fetched_prov.provider.token_endpoint_auth_method.as_deref(),
        Some("client_secret_post")
    );

    let expired_web_code = hash_token_sha256("r03-web-short");
    store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash: expired_web_code.clone(),
            provider_id: prov.id.clone(),
            state: "r03-state-web".to_owned(),
            nonce: "r03-nonce-web".to_owned(),
            pkce_verifier_plain: "r03-pkce-web".to_owned(),
            flow_purpose: "web_login".to_owned(),
            browser_nonce_hash: None,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            link_user_id: None,
            link_expected_token_version: None,
            link_refresh_family_id: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::milliseconds(80),
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let err_web_exp = store
        .complete_web_oidc_login(
            &expired_web_code,
            &prov.id,
            &VerifiedIdTokenClaims {
                iss: "https://idp.r05.example.com".to_owned(),
                sub: "r03-ghost-sub".to_owned(),
                email: None,
                email_verified: false,
                preferred_username: Some("r03_ghost".to_owned()),
                name: None,
            },
            &hash_token_sha256("r03-ref"),
            OffsetDateTime::now_utc() + TimeDuration::days(1),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_web_exp, StoreError::Forbidden(_)));
    assert!(
        store
            .get_user_by_username("r03_ghost")
            .await
            .unwrap()
            .is_none(),
        "R03: expired OIDC callback must not commit a JIT user"
    );

    // =========================================================================
    // R04: 80-hop legacy NULL-family refresh chain + cycle safety
    // =========================================================================
    let r04_user = store
        .create_user(CreateUserInput {
            username: "r04_chain_user".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Build an 80-hop chain where generations 0..79 have `family_id = NULL` (unbackfilled legacy)
    // and generation 80 is active with `family_id = 'promoted-fam-80'`.
    let chain_len = 81usize;
    let ids: Vec<Uuid> = (0..chain_len).map(|_| Uuid::now_v7()).collect();
    let hashes: Vec<String> = (0..chain_len)
        .map(|i| hash_token_sha256(&format!("r04-gen-{i}")))
        .collect();
    let now_utc = OffsetDateTime::now_utc();
    let future_utc = now_utc + TimeDuration::days(7);

    match store {
        Store::Sqlite(s) => {
            let now_ms = now_utc.unix_timestamp() * 1000;
            let fut_ms = future_utc.unix_timestamp() * 1000;
            for i in 0..chain_len {
                let is_leaf = i + 1 == chain_len;
                let fam: Option<&str> = if is_leaf {
                    Some("promoted-fam-80")
                } else {
                    None
                };
                let next_id: Option<String> = if is_leaf {
                    None
                } else {
                    Some(ids[i + 1].to_string())
                };
                let revoked_at: Option<i64> = if is_leaf { None } else { Some(now_ms) };
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id,
                        auth_method, expires_at, revoked_at, created_at
                     ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, 'password', ?, ?, ?)",
                )
                .bind(ids[i].to_string())
                .bind(&r04_user.id)
                .bind(&hashes[i])
                .bind(fam)
                .bind(next_id)
                .bind(fut_ms)
                .bind(revoked_at)
                .bind(now_ms)
                .execute(s.write_pool())
                .await
                .unwrap();
            }
            // Also insert a 2-node cycle to verify cycle termination
            let cyc_a = Uuid::now_v7().to_string();
            let cyc_b = Uuid::now_v7().to_string();
            for (cid, next, h) in [
                (&cyc_a, &cyc_b, hash_token_sha256("r04-cyc-a")),
                (&cyc_b, &cyc_a, hash_token_sha256("r04-cyc-b")),
            ] {
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id,
                        auth_method, expires_at, created_at
                     ) VALUES (?, ?, ?, 'admin_refresh', NULL, ?, 'password', ?, ?)",
                )
                .bind(cid)
                .bind(&r04_user.id)
                .bind(h)
                .bind(next)
                .bind(fut_ms)
                .bind(now_ms)
                .execute(s.write_pool())
                .await
                .unwrap();
            }
        }
        Store::Postgres(p) => {
            let uid = Uuid::parse_str(&r04_user.id).unwrap();
            for i in 0..chain_len {
                let is_leaf = i + 1 == chain_len;
                let fam: Option<&str> = if is_leaf {
                    Some("promoted-fam-80")
                } else {
                    None
                };
                let next_id: Option<String> = if is_leaf {
                    None
                } else {
                    Some(ids[i + 1].to_string())
                };
                let revoked_at: Option<OffsetDateTime> = if is_leaf { None } else { Some(now_utc) };
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id,
                        auth_method, expires_at, revoked_at, created_at
                     ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, 'password', $6, $7, $8)",
                )
                .bind(ids[i])
                .bind(uid)
                .bind(&hashes[i])
                .bind(fam)
                .bind(next_id)
                .bind(future_utc)
                .bind(revoked_at)
                .bind(now_utc)
                .execute(p.pool())
                .await
                .unwrap();
            }
            let cyc_a = Uuid::now_v7();
            let cyc_b = Uuid::now_v7();
            for (cid, next, h) in [
                (cyc_a, cyc_b.to_string(), hash_token_sha256("r04-cyc-a")),
                (cyc_b, cyc_a.to_string(), hash_token_sha256("r04-cyc-b")),
            ] {
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id,
                        auth_method, expires_at, created_at
                     ) VALUES ($1, $2, $3, 'admin_refresh', NULL, $4, 'password', $5, $6)",
                )
                .bind(cid)
                .bind(uid)
                .bind(h)
                .bind(next)
                .bind(future_utc)
                .bind(now_utc)
                .execute(p.pool())
                .await
                .unwrap();
            }
        }
    }

    // Revoking from generation 0 (80 hops behind active leaf!) MUST revoke the entire family!
    assert!(
        store
            .revoke_admin_refresh_family_by_hash(&hashes[0])
            .await
            .unwrap()
    );
    let leaf_rot = store
        .rotate_admin_refresh_token(
            &hashes[chain_len - 1],
            &hash_token_sha256("r04-leaf-next"),
            None,
            future_utc,
        )
        .await;
    assert!(
        leaf_rot.is_err(),
        "R04: active leaf 80 hops downstream MUST be revoked when revoking from gen 0"
    );

    // Cycle revocation terminates cleanly and revokes both nodes.
    assert!(
        store
            .revoke_admin_refresh_family_by_hash(&hash_token_sha256("r04-cyc-a"))
            .await
            .unwrap()
    );

    // =========================================================================
    // R09: SQL pre-check blocks oversized rows before decoding while preserving
    //      exact-boundary (`== max_bytes`) legal exports.
    // =========================================================================
    store
        .record_file_audit(FileAuditInput {
            target_peer_id: "990000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1".to_owned()),
            client_nonce: Some("r09-small-file".to_owned()),
            source_peer_id: None,
            source_ip: Some("198.51.100.1".to_owned()),
            direction: 1,
            is_file: true,
            path: "/tmp/small.txt".to_owned(),
            files_json: None,
        })
        .await
        .unwrap();

    let small_filter = AuditQueryFilter {
        peer_id: Some("990000001".to_owned()),
        ..Default::default()
    };
    let baseline = store
        .export_audits_snapshot(
            AuditKind::Files,
            &small_filter,
            AuditExportFormat::Csv,
            64 * 1024,
            100,
        )
        .await
        .unwrap();
    let exact_len = baseline.body.len();
    assert!(exact_len > 0);

    // Exact boundary (`== exact_len`) MUST succeed!
    let exact_ok = store
        .export_audits_snapshot(
            AuditKind::Files,
            &small_filter,
            AuditExportFormat::Csv,
            exact_len,
            100,
        )
        .await
        .expect("R09: exact-boundary export must succeed");
    assert_eq!(exact_ok.body.len(), exact_len);

    // 1 byte below exact boundary MUST fail with PayloadTooLarge.
    let under_err = store
        .export_audits_snapshot(
            AuditKind::Files,
            &small_filter,
            AuditExportFormat::Csv,
            exact_len - 1,
            100,
        )
        .await
        .unwrap_err();
    assert!(matches!(under_err, StoreError::PayloadTooLarge(_)));

    // Oversized historical file row is rejected in SQL pre-check before streaming.
    store
        .record_file_audit(FileAuditInput {
            target_peer_id: "990000002".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("2".to_owned()),
            client_nonce: Some("r09-huge-file".to_owned()),
            source_peer_id: None,
            source_ip: Some("198.51.100.2".to_owned()),
            direction: 1,
            is_file: true,
            path: format!("/tmp/{}", "A".repeat(16_384)),
            files_json: None,
        })
        .await
        .unwrap();
    let huge_err = store
        .export_audits_snapshot(
            AuditKind::Files,
            &AuditQueryFilter {
                peer_id: Some("990000002".to_owned()),
                ..Default::default()
            },
            AuditExportFormat::Json,
            4096,
            100,
        )
        .await
        .unwrap_err();
    assert!(matches!(huge_err, StoreError::PayloadTooLarge(_)));

    // =========================================================================
    // R10: Non-SSO browser account switch atomicity (password/MFA login &
    //      forced password change must NOT revoke prior session on failure).
    // =========================================================================
    let user_a = store
        .create_user(CreateUserInput {
            username: "r10_user_a".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let user_b = store
        .create_user(CreateUserInput {
            username: "r10_user_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let hash_a1 = hash_token_sha256("r10-a-refresh-1");
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: user_a.id.clone(),
                expected_token_version: user_a.token_version,
                token_hash: hash_a1.clone(),
                family_id: None,
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now_utc,
                created_ip: None,
                expires_at: future_utc,
                prev_refresh_token_hash: None,
            },
            None,
        )
        .await
        .unwrap();

    // Failed login switch (stale token_version for user_b) MUST keep user_a's session alive!
    let failed_switch = store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: user_b.id.clone(),
                expected_token_version: user_b.token_version + 99,
                token_hash: hash_token_sha256("r10-b-failed"),
                family_id: None,
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now_utc,
                created_ip: None,
                expires_at: future_utc,
                prev_refresh_token_hash: Some(hash_a1.clone()),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(failed_switch, StoreError::Forbidden(_)));

    // Failed forced-password-change switch (bad challenge) MUST also keep user_a's session alive!
    let failed_fpw = store
        .complete_forced_password_change(CompleteForcedPasswordChangeInput {
            challenge_token_hash: hash_token_sha256("nonexistent-challenge"),
            new_password_hash: pw_hash.clone(),
            new_refresh_token_hash: hash_token_sha256("r10-fpw-failed"),
            new_refresh_expires_at: future_utc,
            actor_ip: None,
            prev_refresh_token_hash: Some(hash_a1.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(failed_fpw, StoreError::Forbidden(_)));

    // Verify user_a's session is STILL alive and rotates cleanly!
    let hash_a2 = hash_token_sha256("r10-a-refresh-2");
    let rotated_a = store
        .rotate_admin_refresh_token(&hash_a1, &hash_a2, None, future_utc)
        .await
        .expect("R10: prior session must remain refreshable after failed switch attempts");
    assert_eq!(rotated_a.id, user_a.id);

    // Valid switch to user_b MUST succeed AND atomically revoke user_a's family!
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: user_b.id.clone(),
                expected_token_version: user_b.token_version,
                token_hash: hash_token_sha256("r10-b-ok"),
                family_id: None,
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now_utc,
                created_ip: None,
                expires_at: future_utc,
                prev_refresh_token_hash: Some(hash_a2.clone()),
            },
            None,
        )
        .await
        .expect("R10: valid account switch must commit");

    assert!(
        store
            .rotate_admin_refresh_token(
                &hash_a2,
                &hash_token_sha256("r10-a-after-switch"),
                None,
                future_utc
            )
            .await
            .is_err(),
        "R10: prior browser refresh family MUST be revoked once new session commits"
    );

    // Also verify valid forced-password-change switch revokes prior session atomically!
    let hash_b_active = hash_token_sha256("r10-b-ok");
    let fpw_user = store
        .create_user_with_options(
            CreateUserInput {
                username: "r10_fpw_user".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pw_hash.clone()),
                role: "user".to_owned(),
                note: None,
            },
            true,
            None,
            None,
        )
        .await
        .unwrap();
    let fpw_ch_hash = hash_token_sha256("r10-fpw-valid-ch");
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: cinder_store::AuthChallengePurpose::WebForcePwChange,
            token_hash: fpw_ch_hash.clone(),
            user_id: fpw_user.id.clone(),
            expected_token_version: fpw_user.token_version,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .unwrap();
    store
        .complete_forced_password_change(CompleteForcedPasswordChangeInput {
            challenge_token_hash: fpw_ch_hash,
            new_password_hash: hash_password("NewStrongPass!99").unwrap(),
            new_refresh_token_hash: hash_token_sha256("r10-fpw-ok"),
            new_refresh_expires_at: future_utc,
            actor_ip: None,
            prev_refresh_token_hash: Some(hash_b_active.clone()),
        })
        .await
        .expect("R10: valid forced password change switch must commit");
    assert!(
        store
            .rotate_admin_refresh_token(
                &hash_b_active,
                &hash_token_sha256("r10-b-after-fpw"),
                None,
                future_utc
            )
            .await
            .is_err(),
        "R10: prior browser refresh family MUST be revoked once forced password change commits"
    );

    // =========================================================================
    // A01: In-transaction actor authorization for Group/ACL & OIDC Provider writes
    //      Verify BOTH orderings (authorized before demotion vs rejected after demotion).
    // =========================================================================
    let a01_admin = store
        .create_user(CreateUserInput {
            username: "a01_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let a01_guard_v1 = ActorAuthGuard {
        user_id: &a01_admin.id,
        expected_token_version: a01_admin.token_version,
        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
        oidc_identity_id: None,
        session_family_id: None,
    };

    // Ordering B: Authorized group, ACL, and OIDC writes before demotion succeed.
    let dg = store
        .create_device_group_guarded(
            "a01-dg",
            None,
            Some(SecurityAuditInput {
                event_type: "device_group.created",
                actor_user_id: Some(&a01_admin.id),
                actor_username: Some(&a01_admin.username),
                actor_ip: None,
                target_type: Some("device_group"),
                target_id: None,
                metadata_json: None,
            }),
            Some(a01_guard_v1),
        )
        .await
        .expect("A01 Ordering B: authorized device group create must succeed");
    let acl = store
        .upsert_device_group_acl_guarded(
            &dg.id,
            "user",
            &target_u.id,
            "ro",
            Some(SecurityAuditInput {
                event_type: "device_group.acl_upserted",
                actor_user_id: Some(&a01_admin.id),
                actor_username: Some(&a01_admin.username),
                actor_ip: None,
                target_type: Some("device_group_acl"),
                target_id: None,
                metadata_json: None,
            }),
            Some(a01_guard_v1),
        )
        .await
        .expect("A01 Ordering B: authorized device group ACL upsert must succeed");
    assert_eq!(acl.permission, "ro");

    let a01_prov = store
        .create_oidc_provider_guarded(
            CreateOidcProviderInput {
                name: "A01GuardIdP".to_owned(),
                issuer_url: "https://idp.a01.example.com".to_owned(),
                client_id: "a01-client".to_owned(),
                client_secret: "a01-secret".to_owned(),
                token_endpoint_auth_method: Some("client_secret_post".to_owned()),
                scopes: None,
                auto_register: false,
                is_enabled: true,
            },
            Some(SecurityAuditInput {
                event_type: "oidc.provider_created",
                actor_user_id: Some(&a01_admin.id),
                actor_username: Some(&a01_admin.username),
                actor_ip: None,
                target_type: Some("oidc_provider"),
                target_id: None,
                metadata_json: None,
            }),
            Some(a01_guard_v1),
        )
        .await
        .expect("A01 Ordering B: authorized OIDC provider create must succeed");

    let acl_audits_before = store
        .list_security_audits(Some("device_group.acl_upserted"), 100)
        .await
        .unwrap()
        .len();
    let oidc_upd_audits_before = store
        .list_security_audits(Some("oidc.provider_updated"), 100)
        .await
        .unwrap()
        .len();

    // Admin B demotes a01_admin to regular user.
    store
        .update_user_admin_guarded(
            &a01_admin.id,
            UpdateUserAdminInput {
                role: Some("user".to_owned()),
                ..Default::default()
            },
            None,
            Some(guard_b),
        )
        .await
        .unwrap();

    // Ordering A: Demoted admin's stale guard MUST fail with Forbidden on group ACL & OIDC writes,
    // leaving data untouched and emitting zero success audits.
    let err_acl = store
        .upsert_device_group_acl_guarded(
            &dg.id,
            "user",
            &target_u.id,
            "full",
            Some(SecurityAuditInput {
                event_type: "device_group.acl_upserted",
                actor_user_id: Some(&a01_admin.id),
                actor_username: Some(&a01_admin.username),
                actor_ip: None,
                target_type: Some("device_group_acl"),
                target_id: None,
                metadata_json: None,
            }),
            Some(a01_guard_v1),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_acl, StoreError::Forbidden(_)));
    let acls_after = store.list_device_group_acls(&dg.id).await.unwrap();
    assert_eq!(acls_after.len(), 1);
    assert_eq!(
        acls_after[0].permission, "ro",
        "A01: rejected ACL upsert must not escalate permission"
    );

    let err_oidc_upd = store
        .update_oidc_provider_guarded(
            &a01_prov.id,
            UpdateOidcProviderInput {
                auto_register: Some(true),
                ..Default::default()
            },
            Some(SecurityAuditInput {
                event_type: "oidc.provider_updated",
                actor_user_id: Some(&a01_admin.id),
                actor_username: Some(&a01_admin.username),
                actor_ip: None,
                target_type: Some("oidc_provider"),
                target_id: Some(&a01_prov.id),
                metadata_json: None,
            }),
            Some(a01_guard_v1),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_oidc_upd, StoreError::Forbidden(_)));
    let err_oidc_del = store
        .delete_oidc_provider_guarded(&a01_prov.id, None, Some(a01_guard_v1))
        .await
        .unwrap_err();
    assert!(matches!(err_oidc_del, StoreError::Forbidden(_)));
    let prov_after = store
        .get_oidc_provider_with_secret(&a01_prov.id)
        .await
        .unwrap()
        .expect("A01: rejected OIDC delete must not delete provider");
    assert!(
        !prov_after.provider.auto_register,
        "A01: rejected OIDC update must not mutate provider"
    );
    assert_eq!(
        store
            .list_security_audits(Some("device_group.acl_upserted"), 100)
            .await
            .unwrap()
            .len(),
        acl_audits_before
    );
    assert_eq!(
        store
            .list_security_audits(Some("oidc.provider_updated"), 100)
            .await
            .unwrap()
            .len(),
        oidc_upd_audits_before
    );

    // =========================================================================
    // A03: OIDC merged (client_secret, token_endpoint_auth_method) validation
    // =========================================================================
    // Creating with client_secret_basic + empty secret must fail.
    let err_create_empty = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "A03BadCreate".to_owned(),
                issuer_url: "https://idp.a03bad.example.com".to_owned(),
                client_id: "a03-bad".to_owned(),
                client_secret: String::new(),
                token_endpoint_auth_method: Some("client_secret_basic".to_owned()),
                scopes: None,
                auto_register: false,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_create_empty, StoreError::Validation(_)));

    // Two-step attack: provider has `client_secret_post` + secret; clearing secret alone MUST fail!
    let err_clear_secret = store
        .update_oidc_provider(
            &a01_prov.id,
            UpdateOidcProviderInput {
                client_secret: Some(String::new()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_clear_secret, StoreError::Validation(_)),
        "A03: clearing client_secret while token_endpoint_auth_method=client_secret_post must be rejected"
    );
    assert_eq!(
        store
            .get_oidc_provider_with_secret(&a01_prov.id)
            .await
            .unwrap()
            .unwrap()
            .client_secret,
        "a01-secret"
    );

    // Atomic transition to public PKCE (`token_endpoint_auth_method = "none"` + empty secret) MUST succeed!
    let (pub_prov, _) = store
        .update_oidc_provider(
            &a01_prov.id,
            UpdateOidcProviderInput {
                client_secret: Some(String::new()),
                token_endpoint_auth_method: Some(Some("none".to_owned())),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("A03: atomic switch to public PKCE (`none` + empty secret) must succeed");
    assert!(!pub_prov.has_client_secret);
    assert_eq!(pub_prov.token_endpoint_auth_method.as_deref(), Some("none"));

    // Switching public provider back to `client_secret_basic` without a secret MUST fail!
    let err_back_to_basic = store
        .update_oidc_provider(
            &a01_prov.id,
            UpdateOidcProviderInput {
                token_endpoint_auth_method: Some(Some("client_secret_basic".to_owned())),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_back_to_basic, StoreError::Validation(_)));

    // =========================================================================
    // A05: File CSV export pre-check MUST NOT count unexported `client_nonce`
    // =========================================================================
    let long_nonce = "N".repeat(350);
    store
        .record_file_audit(FileAuditInput {
            target_peer_id: "990000505".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("5".to_owned()),
            client_nonce: Some(long_nonce),
            source_peer_id: None,
            source_ip: Some("198.51.100.5".to_owned()),
            direction: 0,
            is_file: true,
            path: "/a.txt".to_owned(),
            files_json: None,
        })
        .await
        .unwrap();
    let a05_filter = AuditQueryFilter {
        peer_id: Some("990000505".to_owned()),
        ..Default::default()
    };
    let a05_base = store
        .export_audits_snapshot(
            AuditKind::Files,
            &a05_filter,
            AuditExportFormat::Csv,
            64 * 1024,
            100,
        )
        .await
        .unwrap();
    let a05_exact = a05_base.body.len();
    assert!(
        a05_exact < 350,
        "A05 precondition: CSV output ({a05_exact} B) must be smaller than 350B unexported client_nonce"
    );
    let a05_exact_ok = store
        .export_audits_snapshot(
            AuditKind::Files,
            &a05_filter,
            AuditExportFormat::Csv,
            a05_exact,
            100,
        )
        .await
        .expect("A05: exact-boundary CSV export with large unexported client_nonce must succeed");
    assert_eq!(a05_exact_ok.body.len(), a05_exact);
    let a05_under = store
        .export_audits_snapshot(
            AuditKind::Files,
            &a05_filter,
            AuditExportFormat::Csv,
            a05_exact - 1,
            100,
        )
        .await
        .unwrap_err();
    assert!(matches!(a05_under, StoreError::PayloadTooLarge(_)));

    // =========================================================================
    // A06: Security audit export minifies SQLite metadata_json in SQL and
    //      pre-checks all exported text columns (including target_type/actor_ip)
    // =========================================================================
    let pretty_meta = format!("{{\n{}\n\"ok\": true\n}}", " ".repeat(4096));
    store
        .record_security_audit(SecurityAuditInput {
            event_type: "a06.pretty_json",
            actor_user_id: None,
            actor_username: Some("a06_actor"),
            actor_ip: Some("198.51.100.6"),
            target_type: Some("device"),
            target_id: Some("dev-1"),
            metadata_json: Some(&pretty_meta),
        })
        .await
        .unwrap();
    let a06_pretty_res = store
        .export_audits_snapshot(
            AuditKind::Security,
            &AuditQueryFilter {
                event_type: Some("a06.pretty_json".to_owned()),
                ..Default::default()
            },
            AuditExportFormat::Json,
            1024,
            100,
        )
        .await
        .expect("A06: pretty-printed 4KB-whitespace JSON must compact cleanly within 1KB budget");
    assert!(a06_pretty_res.body.len() < 512);
    let a06_parsed: serde_json::Value = serde_json::from_slice(&a06_pretty_res.body).unwrap();
    assert_eq!(a06_parsed[0]["metadata_json"], json!({ "ok": true }));

    let huge_target_type = "T".repeat(12_000);
    store
        .record_security_audit(SecurityAuditInput {
            event_type: "a06.huge_target_type",
            actor_user_id: None,
            actor_username: Some("a06_actor"),
            actor_ip: Some("198.51.100.6"),
            target_type: Some(&huge_target_type),
            target_id: Some("dev-2"),
            metadata_json: None,
        })
        .await
        .unwrap();
    for fmt in [AuditExportFormat::Csv, AuditExportFormat::Json] {
        let err_huge_tt = store
            .export_audits_snapshot(
                AuditKind::Security,
                &AuditQueryFilter {
                    event_type: Some("a06.huge_target_type".to_owned()),
                    ..Default::default()
                },
                fmt,
                4096,
                100,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_huge_tt, StoreError::PayloadTooLarge(_)),
            "A06: oversized target_type must fail with PayloadTooLarge for {fmt:?}"
        );
    }

    // =========================================================================
    // A07 Regression: `observed_*` signaling hints must satisfy the existing
    // SQLite & PostgreSQL `CHECK (relay_mode IN ('p2p','relay','webrtc','unknown'))`
    // constraint while preserving `observed_signaling` without client spoofing.
    // =========================================================================
    type A07CheckCase<'a> = (
        &'a str,
        Option<&'a str>,
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
    );
    let check_cases: &[A07CheckCase<'_>] = &[
        (
            "a07-obs-webrtc",
            Some("observed_webrtc"),
            "unknown",
            Some("observed_webrtc"),
            Some(r#"{"ip":"198.51.100.71"}"#),
        ),
        (
            "a07-obs-udp",
            Some("observed_udp"),
            "unknown",
            Some("observed_udp"),
            None,
        ),
        (
            "a07-obs-tcp",
            Some("observed_tcp"),
            "unknown",
            Some("observed_tcp"),
            Some("non-json-raw-info"),
        ),
        (
            "a07-obs-lan",
            Some("observed_lan"),
            "unknown",
            Some("observed_lan"),
            Some(r#"[1,2,3]"#),
        ),
        ("a07-relay", Some("relay"), "relay", None, None),
        ("a07-p2p", Some("p2p"), "p2p", None, None),
        ("a07-webrtc", Some("webrtc"), "webrtc", None, None),
        ("a07-unknown", Some("unknown"), "unknown", None, None),
        ("a07-none", None, "unknown", None, None),
        (
            "a07-unrecognized",
            Some("udp_direct"),
            "unknown",
            None,
            None,
        ),
        (
            "a07-spoof-attempt",
            None,
            "unknown",
            None,
            Some(r#"{"ip":"198.51.100.99","_cinder_observed_signaling":"observed_webrtc"}"#),
        ),
    ];

    for (idx, (nonce, mode, _exp_relay, _exp_obs, info_json)) in check_cases.iter().enumerate() {
        let inserted = store
            .record_conn_audit_with_mode(
                ConnAuditInput {
                    target_peer_id: "a07-check-peer".to_owned(),
                    target_hw_uuid: None,
                    conn_id: Some(format!("a07-conn-{idx}")),
                    session_id: Some(format!("a07-sess-{idx}")),
                    client_nonce: Some((*nonce).to_owned()),
                    conn_type: Some(0),
                    action: Some("new".to_owned()),
                    source_peer_id: Some("a07-src-peer".to_owned()),
                    source_name: Some("tester".to_owned()),
                    source_ip: Some("198.51.100.71".to_owned()),
                    info_json: info_json.map(str::to_owned),
                },
                *mode,
            )
            .await
            .unwrap_or_else(|e| panic!("A07 CHECK regression failed for mode={mode:?}: {e}"));
        assert!(inserted, "expected fresh insert for {nonce}");
    }

    let listed = store
        .list_conn_audits(Some("a07-check-peer"), 50)
        .await
        .unwrap();
    let queried = store
        .query_conn_audits(&AuditQueryFilter {
            peer_id: Some("a07-check-peer".to_owned()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap();
    let exported_json = store
        .export_audits_snapshot(
            AuditKind::Connections,
            &AuditQueryFilter {
                peer_id: Some("a07-check-peer".to_owned()),
                ..Default::default()
            },
            AuditExportFormat::Json,
            1024 * 1024,
            100,
        )
        .await
        .unwrap();
    let exported_rows: Vec<serde_json::Value> =
        serde_json::from_slice(&exported_json.body).unwrap();
    let exported_csv = store
        .export_audits_snapshot(
            AuditKind::Connections,
            &AuditQueryFilter {
                peer_id: Some("a07-check-peer".to_owned()),
                ..Default::default()
            },
            AuditExportFormat::Csv,
            1024 * 1024,
            100,
        )
        .await
        .unwrap();
    assert_eq!(listed.len(), check_cases.len());
    assert_eq!(queried.data.len(), check_cases.len());
    assert_eq!(exported_rows.len(), check_cases.len());
    assert_eq!(exported_csv.row_count, check_cases.len());

    for (nonce, _mode, exp_relay, exp_obs, _info_json) in check_cases {
        let l = listed
            .iter()
            .find(|r| r.client_nonce.as_deref() == Some(*nonce))
            .unwrap_or_else(|| panic!("missing listed row {nonce}"));
        assert_eq!(l.relay_mode.as_deref(), Some(*exp_relay), "list {nonce}");
        assert_eq!(
            l.observed_signaling.as_deref(),
            *exp_obs,
            "list observed_signaling {nonce}"
        );

        let q = queried
            .data
            .iter()
            .find(|r| r.client_nonce.as_deref() == Some(*nonce))
            .unwrap_or_else(|| panic!("missing queried row {nonce}"));
        assert_eq!(q.relay_mode.as_deref(), Some(*exp_relay), "query {nonce}");
        assert_eq!(
            q.observed_signaling.as_deref(),
            *exp_obs,
            "query observed_signaling {nonce}"
        );

        let j = exported_rows
            .iter()
            .find(|r| r["client_nonce"].as_str() == Some(*nonce))
            .unwrap_or_else(|| panic!("missing JSON export row {nonce}"));
        assert_eq!(j["relay_mode"].as_str(), Some(*exp_relay), "export {nonce}");
        assert_eq!(
            j.get("observed_signaling").and_then(|v| v.as_str()),
            *exp_obs,
            "export observed_signaling {nonce}"
        );
    }
}

#[tokio::test]
async fn sqlite_p2_reaudit_r01_to_r10() {
    let (_dir, store) = setup_sqlite_store().await;
    run_reaudit_suite(&store).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_p2_reaudit_r01_to_r10() {
    let Some((base_url, schema, store)) = setup_postgres_store().await else {
        eprintln!("skipping postgres_p2_reaudit_r01_to_r10 (CINDER_TEST_POSTGRES_URL not set)");
        return;
    };
    run_reaudit_suite(&store).await;
    cleanup_postgres_schema(&base_url, &schema, store).await;
}
