//! P3-1 Dual-Engine Remediation Regression Suite (`N09`, `N15`, `P1-04`, `P1-06`, `P2-01`).
//!
//! Runs identical assertions on SQLite and (when `CINDER_TEST_POSTGRES_URL` is configured, or
//! failing closed under `CI=true`) on PostgreSQL 16.

use cinder_core::{
    MasterKey, PeerRecord, PeerStore, base32_decode, generate_totp_secret, hash_password,
    hash_token_sha256, totp_code_at_step,
};
use cinder_store::{
    ActorAuthGuard, AddAbPeerInput, AuditExportFormat, AuditKind, AuditQueryFilter,
    AuthChallengePurpose, ConfirmTotpSetupInput, CreateAdminRefreshInput, CreateAuthChallengeInput,
    CreateOidcProviderInput, CreateTokenInput, CreateUserInput, DisableTotpInput, MfaVerifyOutcome,
    RegenerateTotpRecoveryCodesInput, SecurityAuditInput, Store, StoreError,
    UpdateDeviceAdminInput, VerifyMfaChallengeInput, WriteAuthGuard,
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::Barrier;
use uuid::Uuid;

struct PgTestEnv {
    store: Store,
    admin_pool: sqlx::PgPool,
    schema: String,
    envelope: cinder_core::CryptoEnvelope,
}

impl PgTestEnv {
    async fn cleanup(self) {
        self.store.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.schema
        )))
        .execute(&self.admin_pool)
        .await;
        self.admin_pool.close().await;
    }
}

async fn setup_sqlite_store() -> (Store, NamedTempFile, cinder_core::CryptoEnvelope) {
    let tmp = NamedTempFile::new().expect("temp sqlite");
    let mk = MasterKey::generate();
    let env = mk.db_envelope().expect("db envelope");
    let store = Store::connect_sqlite_file(tmp.path(), env.clone())
        .await
        .expect("connect sqlite");
    store.migrate().await.expect("migrate sqlite");
    (store, tmp, env)
}

async fn setup_postgres_store() -> Option<PgTestEnv> {
    let require_pg = std::env::var("CI")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            assert!(
                !require_pg,
                "CI=true requires CINDER_TEST_POSTGRES_URL for P3-1 dual-engine suite"
            );
            return None;
        }
    };
    let schema = format!("p3_1_{}", Uuid::now_v7().simple());
    let admin_pool = PgPoolOptions::new()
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
    let mk = MasterKey::generate();
    let envelope = mk.db_envelope().expect("db envelope");
    let store = Store::connect_postgres(&scoped_url, envelope.clone())
        .await
        .expect("connect PG store");
    store.migrate().await.expect("migrate PG store");
    Some(PgTestEnv {
        store,
        admin_pool,
        schema,
        envelope,
    })
}

async fn verify_p3_1_contracts(store: &Store, envelope: &cinder_core::CryptoEnvelope) {
    let pw_hash = hash_password("StrongP3!Pass99").expect("hash pw");
    let admin = store
        .create_user(CreateUserInput {
            username: "p3_admin".to_owned(),
            email: Some("p3_admin@example.com".to_owned()),
            display_name: Some("P3 Admin".to_owned()),
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // -----------------------------------------------------------------------
    // 1. N09 + P1-04: Password & OIDC ActorAuthGuard enforce live family & OIDC state
    // -----------------------------------------------------------------------
    let pw_fam = Uuid::now_v7().to_string();
    let pw_refresh_hash = hash_token_sha256("p3-pw-refresh-1");
    let now = OffsetDateTime::now_utc();
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: admin.id.clone(),
                expected_token_version: admin.token_version,
                token_hash: pw_refresh_hash.clone(),
                family_id: Some(pw_fam.clone()),
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now,
                created_ip: Some("198.51.100.10".to_owned()),
                expires_at: now + TimeDuration::days(7),
                prev_refresh_token_hash: None,
            },
            None,
        )
        .await
        .unwrap();

    // Active password family passes ActorAuthGuard (including personal AB & group creation)
    let pw_guard = ActorAuthGuard {
        user_id: &admin.id,
        expected_token_version: admin.token_version,
        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
        oidc_identity_id: None,
        session_family_id: Some(&pw_fam),
    };
    let ab_guid = store
        .get_or_create_personal_ab_guarded(&admin, Some(pw_guard))
        .await
        .expect("active password family must pass personal AB guard");
    assert!(!ab_guid.is_empty());

    // Logout revokes password family -> subsequent check_admin_session_liveness & ActorAuthGuard reject!
    let revoked = store
        .revoke_admin_refresh_family_by_hash(&pw_refresh_hash)
        .await
        .unwrap();
    assert!(revoked);
    let liveness = store
        .check_admin_session_liveness(&admin.id, None, Some(&pw_fam))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !liveness.oidc_family_alive,
        "password session family must report not alive after logout"
    );
    let denied_after_logout = store
        .create_user_group_guarded("post-logout-grp", None, None, Some(pw_guard))
        .await;
    assert!(
        matches!(denied_after_logout, Err(StoreError::Forbidden(_))),
        "N09: revoked password family must fail ActorAuthGuard, got {denied_after_logout:?}"
    );

    // OIDC provider + identity linked -> guarded writes succeed while active, fail immediately once disabled
    let provider = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "p3-oidc".to_owned(),
                issuer_url: "https://idp.example.com".to_owned(),
                client_id: "cid".to_owned(),
                client_secret: "csec".to_owned(),
                token_endpoint_auth_method: Some("client_secret_basic".to_owned()),
                scopes: Some("openid profile email".to_owned()),
                auto_register: false,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap();
    let ident_id = Uuid::now_v7().to_string();
    match store {
        Store::Sqlite(s) => {
            sqlx::query(
                "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
                 VALUES (?, ?, ?, 'sub-p3-admin', 'p3_admin@example.com', 1700000000000)",
            )
            .bind(&ident_id)
            .bind(&admin.id)
            .bind(&provider.id)
            .execute(s.write_pool())
            .await
            .unwrap();
        }
        Store::Postgres(p) => {
            sqlx::query(
                "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, 'sub-p3-admin', 'p3_admin@example.com', NOW())",
            )
            .bind(&ident_id)
            .bind(&admin.id)
            .bind(&provider.id)
            .execute(p.pool())
            .await
            .unwrap();
        }
    }

    let oidc_fam = Uuid::now_v7().to_string();
    let oidc_refresh_hash = hash_token_sha256("p3-oidc-refresh-1");
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: admin.id.clone(),
                expected_token_version: admin.token_version,
                token_hash: oidc_refresh_hash,
                family_id: Some(oidc_fam.clone()),
                auth_method: "oidc".to_owned(),
                oidc_identity_id: Some(ident_id.clone()),
                family_authenticated_at: now,
                created_ip: Some("198.51.100.11".to_owned()),
                expires_at: now + TimeDuration::days(7),
                prev_refresh_token_hash: None,
            },
            None,
        )
        .await
        .unwrap();

    let oidc_guard = ActorAuthGuard {
        user_id: &admin.id,
        expected_token_version: admin.token_version,
        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
        oidc_identity_id: Some(&ident_id),
        session_family_id: Some(&oidc_fam),
    };
    let ok_grp = store
        .create_user_group_guarded("oidc-active-grp", None, None, Some(oidc_guard))
        .await
        .expect("active OIDC guard must allow group creation");
    assert_eq!(ok_grp.name, "oidc-active-grp");

    // Unlink identity using guarded path (allowed while active), then same OIDC guard MUST fail!
    let unlinked = store
        .unlink_user_identity_guarded(&admin.id, &ident_id, None, Some(oidc_guard))
        .await
        .expect("unlink with active OIDC guard must succeed");
    assert!(unlinked);
    let denied_after_unlink = store
        .create_user_group_guarded("oidc-revoked-grp", None, None, Some(oidc_guard))
        .await;
    assert!(
        matches!(denied_after_unlink, Err(StoreError::Forbidden(_))),
        "N09: unlinked OIDC identity must fail ActorAuthGuard, got {denied_after_unlink:?}"
    );

    // -----------------------------------------------------------------------
    // 2. N15 / P2-01: Salted one-way Argon2id TOTP recovery codes full lifecycle
    // -----------------------------------------------------------------------
    let totp_user = store
        .create_user(CreateUserInput {
            username: "p3_totp".to_owned(),
            email: Some("p3_totp@example.com".to_owned()),
            display_name: None,
            password_hash: Some(pw_hash.clone()),
            role: "operator".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let setup_id = Uuid::now_v7().to_string();
    let b32_secret = generate_totp_secret();
    store
        .begin_totp_setup(
            &totp_user.id,
            totp_user.token_version,
            &setup_id,
            &b32_secret,
            OffsetDateTime::now_utc() + TimeDuration::minutes(10),
        )
        .await
        .unwrap();
    let secret_raw = base32_decode(&b32_secret).unwrap();
    let live_code = totp_code_at_step(&secret_raw, OffsetDateTime::now_utc().unix_timestamp() / 30);
    let (session_after_confirm, recovery_codes) = store
        .confirm_totp_setup(ConfirmTotpSetupInput {
            user_id: totp_user.id.clone(),
            expected_token_version: totp_user.token_version,
            setup_id,
            totp_code: live_code,
            new_refresh_token_hash: hash_token_sha256("p3-totp-refresh-1"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: None,
            actor_ip: Some("198.51.100.20".to_owned()),
        })
        .await
        .unwrap();
    assert_eq!(recovery_codes.len(), 10);

    // Confirm DB stores ONLY `totp_recovery_codes_hashes`, NEVER plaintext/AEAD `totp_recovery_codes_enc`
    let (has_hashes, has_legacy_enc): (bool, bool) = match store {
        Store::Sqlite(s) => {
            let (h, e): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT totp_recovery_codes_hashes, totp_recovery_codes_enc FROM users WHERE id = ?",
            )
            .bind(&totp_user.id)
            .fetch_one(s.read_pool())
            .await
            .unwrap();
            (h.is_some(), e.is_some())
        }
        Store::Postgres(p) => {
            let (h, e): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT totp_recovery_codes_hashes::text, totp_recovery_codes_enc FROM users WHERE id = $1::uuid",
            )
            .bind(&totp_user.id)
            .fetch_one(p.pool())
            .await
            .unwrap();
            (h.is_some(), e.is_some())
        }
    };
    assert!(has_hashes, "newly enrolled TOTP must store salted hashes");
    assert!(
        !has_legacy_enc,
        "newly enrolled TOTP must NOT populate legacy AEAD recovery column"
    );

    // Redeem code[0] via MFA challenge -> succeeds once, replay rejected, code[1] disables TOTP!
    let ch1 = hash_token_sha256("p3-mfa-ch-1");
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebMfa,
            token_hash: ch1.clone(),
            user_id: totp_user.id.clone(),
            expected_token_version: session_after_confirm.user.token_version,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .unwrap();
    let out1 = store
        .verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: ch1,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: recovery_codes[0].clone(),
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: Some("198.51.100.20".to_owned()),
        })
        .await
        .unwrap();
    assert!(matches!(
        out1,
        MfaVerifyOutcome::Verified {
            used_recovery_code: true,
            ..
        }
    ));

    // Replay code[0] on fresh challenge -> InvalidCode!
    let ch2 = hash_token_sha256("p3-mfa-ch-2");
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebMfa,
            token_hash: ch2.clone(),
            user_id: totp_user.id.clone(),
            expected_token_version: session_after_confirm.user.token_version,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .unwrap();
    let out2 = store
        .verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: ch2,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: recovery_codes[0].clone(),
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: Some("198.51.100.20".to_owned()),
        })
        .await
        .unwrap();
    assert!(matches!(out2, MfaVerifyOutcome::InvalidCode));

    // P2-01: Self-disable TOTP using hashed recovery code[1] succeeds and clears BOTH columns!
    store
        .disable_totp(DisableTotpInput {
            user_id: totp_user.id.clone(),
            expected_token_version: session_after_confirm.user.token_version,
            code: recovery_codes[1].clone(),
            new_refresh_token_hash: hash_token_sha256("p3-totp-refresh-2"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: None,
            actor_ip: Some("198.51.100.20".to_owned()),
        })
        .await
        .expect("self-disable TOTP with hashed recovery code must succeed");

    let (hashes_after_disable, enc_after_disable): (bool, bool) = match store {
        Store::Sqlite(s) => {
            let (h, e): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT totp_recovery_codes_hashes, totp_recovery_codes_enc FROM users WHERE id = ?",
            )
            .bind(&totp_user.id)
            .fetch_one(s.read_pool())
            .await
            .unwrap();
            (h.is_some(), e.is_some())
        }
        Store::Postgres(p) => {
            let (h, e): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT totp_recovery_codes_hashes::text, totp_recovery_codes_enc FROM users WHERE id = $1::uuid",
            )
            .bind(&totp_user.id)
            .fetch_one(p.pool())
            .await
            .unwrap();
            (h.is_some(), e.is_some())
        }
    };
    assert!(!hashes_after_disable && !enc_after_disable);

    // Lazy migration & batch migration from legacy AEAD `totp_recovery_codes_enc`
    let legacy_codes = vec![
        "AAAA-2222".to_owned(),
        "BBBB-3333".to_owned(),
        "CCCC-4444".to_owned(),
    ];
    let legacy_enc = envelope
        .encrypt(
            "users",
            &totp_user.id,
            "totp_recovery_codes_enc",
            &serde_json::to_vec(&legacy_codes).unwrap(),
        )
        .unwrap();
    let legacy_secret_enc = envelope
        .encrypt(
            "users",
            &totp_user.id,
            "totp_secret_enc",
            b32_secret.as_bytes(),
        )
        .unwrap();
    match store {
        Store::Sqlite(s) => {
            sqlx::query(
                "UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_recovery_codes_enc = ?, totp_recovery_codes_hashes = NULL WHERE id = ?",
            )
            .bind(&legacy_secret_enc)
            .bind(&legacy_enc)
            .bind(&totp_user.id)
            .execute(s.write_pool())
            .await
            .unwrap();
        }
        Store::Postgres(p) => {
            sqlx::query(
                "UPDATE users SET totp_enabled = TRUE, totp_secret_enc = $1, totp_recovery_codes_enc = $2, totp_recovery_codes_hashes = NULL WHERE id = $3::uuid",
            )
            .bind(&legacy_secret_enc)
            .bind(&legacy_enc)
            .bind(&totp_user.id)
            .execute(p.pool())
            .await
            .unwrap();
        }
    }
    let migrated_count = store.migrate_legacy_recovery_codes().await.unwrap();
    assert_eq!(migrated_count, 1);

    // -----------------------------------------------------------------------
    // 3. N15 / P1-06: Security audit export `128 x 1e-100` counterexample passes at 8,192 B
    // -----------------------------------------------------------------------
    let exp_array: Vec<serde_json::Value> = (0..128).map(|_| json!(1e-100_f64)).collect();
    let meta_str = serde_json::to_string(&json!({ "vals": exp_array })).unwrap();
    store
        .record_security_audit(SecurityAuditInput {
            event_type: "p1_06.exp_counterexample",
            actor_user_id: Some(&admin.id),
            actor_username: Some(&admin.username),
            actor_ip: Some("198.51.100.30"),
            target_type: Some("test"),
            target_id: Some("exp"),
            metadata_json: Some(&meta_str),
        })
        .await
        .unwrap();

    let exp_filter = AuditQueryFilter {
        event_type: Some("p1_06.exp_counterexample".to_owned()),
        ..Default::default()
    };
    let exported_json = store
        .export_audits_snapshot(
            AuditKind::Security,
            &exp_filter,
            AuditExportFormat::Json,
            8192,
            100,
        )
        .await
        .expect("P1-06: 128 x 1e-100 JSON export must NOT false-positive 413 at 8,192 B");
    assert_eq!(exported_json.row_count, 1);
    assert!(exported_json.body.len() <= 8192);

    let exported_csv = store
        .export_audits_snapshot(
            AuditKind::Security,
            &exp_filter,
            AuditExportFormat::Csv,
            8192,
            100,
        )
        .await
        .expect("P1-06: 128 x 1e-100 CSV export must NOT false-positive 413 at 8,192 B");
    assert_eq!(exported_csv.row_count, 1);
    assert!(exported_csv.body.len() <= 8192);

    // -----------------------------------------------------------------------
    // 4. Audit #03, #04, #14 & Concurrent Same-Recovery-Code Race
    // -----------------------------------------------------------------------
    let audit_user = store
        .create_user(CreateUserInput {
            username: "p3_audit_totp".to_owned(),
            email: Some("p3_audit_totp@example.com".to_owned()),
            display_name: Some("Audit TOTP User".to_owned()),
            password_hash: Some(pw_hash.clone()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Create a password refresh session, enroll TOTP, then test:
    // (a) Audit #03: revoking the password session family blocks confirm_totp_setup / disable_totp / regenerate
    let dead_fam = Uuid::now_v7().to_string();
    let dead_ref_hash = hash_token_sha256("p3-audit03-dead-ref");
    let live_fam = Uuid::now_v7().to_string();
    let live_ref_hash = hash_token_sha256("p3-audit03-live-ref");
    let t_now = OffsetDateTime::now_utc();
    for (fam, th) in [(&dead_fam, &dead_ref_hash), (&live_fam, &live_ref_hash)] {
        store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: audit_user.id.clone(),
                    expected_token_version: audit_user.token_version,
                    token_hash: th.clone(),
                    family_id: Some(fam.clone()),
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: t_now,
                    created_ip: Some("198.51.100.70".to_owned()),
                    expires_at: t_now + TimeDuration::days(7),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();
    }
    assert!(
        store
            .revoke_admin_refresh_family_by_hash(&dead_ref_hash)
            .await
            .unwrap()
    );

    let setup_id = Uuid::now_v7().to_string();
    let sec_b32 = generate_totp_secret();
    let sec_raw = base32_decode(&sec_b32).unwrap();
    store
        .begin_totp_setup(
            &audit_user.id,
            audit_user.token_version,
            &setup_id,
            &sec_b32,
            t_now + TimeDuration::minutes(10),
        )
        .await
        .unwrap();
    let cur_step = OffsetDateTime::now_utc().unix_timestamp() / 30;
    let code_now = totp_code_at_step(&sec_raw, cur_step);

    // Audit #03: confirm_totp_setup with revoked password family MUST fail with Forbidden!
    let err_confirm = store
        .confirm_totp_setup(ConfirmTotpSetupInput {
            user_id: audit_user.id.clone(),
            expected_token_version: audit_user.token_version,
            setup_id: setup_id.clone(),
            totp_code: code_now.clone(),
            new_refresh_token_hash: hash_token_sha256("p3-audit03-should-fail"),
            new_refresh_expires_at: t_now + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: Some(dead_fam.clone()),
            actor_ip: Some("198.51.100.70".to_owned()),
        })
        .await
        .expect_err("Audit #03: revoked password session family must block confirm_totp_setup");
    assert!(matches!(err_confirm, StoreError::Forbidden(_)));

    // Confirm with the LIVE password family succeeds!
    let (confirmed_sess, orig_codes) = store
        .confirm_totp_setup(ConfirmTotpSetupInput {
            user_id: audit_user.id.clone(),
            expected_token_version: audit_user.token_version,
            setup_id,
            totp_code: code_now,
            new_refresh_token_hash: hash_token_sha256("p3-audit03-confirmed-ref"),
            new_refresh_expires_at: t_now + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: Some(live_fam),
            actor_ip: Some("198.51.100.70".to_owned()),
        })
        .await
        .expect("live password session family must confirm TOTP");
    let enrolled_user = confirmed_sess.user;
    let active_fam = confirmed_sess.family_id;

    // Audit #14: Regenerate recovery codes using next TOTP step (+1 within skew window) keeps TOTP secret alive
    // while invalidating old recovery codes!
    let step_plus_1 = OffsetDateTime::now_utc().unix_timestamp() / 30 + 1;
    let code_plus_1 = totp_code_at_step(&sec_raw, step_plus_1);
    let regen_codes = store
        .regenerate_totp_recovery_codes(RegenerateTotpRecoveryCodesInput {
            user_id: enrolled_user.id.clone(),
            expected_token_version: enrolled_user.token_version,
            totp_code: code_plus_1,
            current_session_oid: None,
            current_session_fid: Some(active_fam.clone()),
            actor_ip: Some("198.51.100.70".to_owned()),
        })
        .await
        .expect("Audit #14: regenerate_totp_recovery_codes must succeed with valid TOTP code");
    assert_eq!(regen_codes.len(), 10);
    assert_ne!(regen_codes[0], orig_codes[0]);

    // Old recovery code MUST be rejected on MFA verify
    let ch_old_hash = hash_token_sha256("p3-audit14-ch-old");
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebMfa,
            token_hash: ch_old_hash.clone(),
            user_id: enrolled_user.id.clone(),
            expected_token_version: enrolled_user.token_version,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .unwrap();
    let old_res = store
        .verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: ch_old_hash,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: orig_codes[0].clone(),
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: Some("198.51.100.70".to_owned()),
        })
        .await
        .unwrap();
    assert!(
        matches!(old_res, MfaVerifyOutcome::InvalidCode),
        "Audit #14: old recovery code must be rejected after regeneration"
    );

    // Concurrent same-recovery-code race: 2 distinct active challenges racing with regen_codes[0] -> strictly 1 succeeds!
    let ch_r1 = hash_token_sha256("p3-race-rec-1");
    let ch_r2 = hash_token_sha256("p3-race-rec-2");
    for ch in [&ch_r1, &ch_r2] {
        store
            .create_auth_challenge(CreateAuthChallengeInput {
                purpose: AuthChallengePurpose::WebMfa,
                token_hash: ch.clone(),
                user_id: enrolled_user.id.clone(),
                expected_token_version: enrolled_user.token_version,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
            })
            .await
            .unwrap();
    }
    let race_barrier = Arc::new(Barrier::new(2));
    let s_r1 = store.clone();
    let b_r1 = Arc::clone(&race_barrier);
    let c_r1 = regen_codes[0].clone();
    let t_r1 = tokio::spawn(async move {
        b_r1.wait().await;
        s_r1.verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: ch_r1,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: c_r1,
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: None,
        })
        .await
    });
    let s_r2 = store.clone();
    let b_r2 = Arc::clone(&race_barrier);
    let c_r2 = regen_codes[0].clone();
    let t_r2 = tokio::spawn(async move {
        b_r2.wait().await;
        s_r2.verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: ch_r2,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: c_r2,
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: None,
        })
        .await
    });
    let (res_r1, res_r2) = tokio::join!(t_r1, t_r2);
    let ok_count = [res_r1.unwrap(), res_r2.unwrap()]
        .into_iter()
        .filter(|r| {
            matches!(
                r,
                Ok(MfaVerifyOutcome::Verified {
                    used_recovery_code: true,
                    ..
                })
            )
        })
        .count();
    assert_eq!(
        ok_count, 1,
        "concurrent same-recovery-code redemption must succeed strictly ONCE"
    );

    // Audit #03: revoking active_fam now MUST block disable_totp too!
    assert!(
        store
            .revoke_admin_refresh_family_by_hash(&hash_token_sha256("p3-audit03-confirmed-ref"))
            .await
            .unwrap()
    );
    let err_disable = store
        .disable_totp(DisableTotpInput {
            user_id: enrolled_user.id.clone(),
            expected_token_version: enrolled_user.token_version,
            code: regen_codes[1].clone(),
            new_refresh_token_hash: hash_token_sha256("p3-audit03-disable-fail"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: Some(active_fam.clone()),
            actor_ip: None,
        })
        .await
        .expect_err("Audit #03: revoked password session family must block disable_totp");
    assert!(matches!(err_disable, StoreError::Forbidden(_)));

    // Audit #04: Revoked admin family blocks personal AB peer/tag writes & update_device_with_principal_guarded,
    // AND revoked client bearer token blocks get_or_create_personal_ab_with_guard & add_ab_peer_guarded!
    let ab_guid = store
        .get_or_create_personal_ab(&enrolled_user)
        .await
        .unwrap();
    let revoked_admin_guard = ActorAuthGuard {
        user_id: &enrolled_user.id,
        expected_token_version: enrolled_user.token_version,
        allowed_roles: ActorAuthGuard::ANY_ROLE,
        oidc_identity_id: None,
        session_family_id: Some(&active_fam),
    };
    let mk_ab_peer = |pid: &str| AddAbPeerInput {
        peer_id: pid.to_owned(),
        alias: None,
        username: None,
        hostname: None,
        platform: None,
        password_hash: None,
        password_plain: None,
        force_always_relay: false,
        rdp_port: None,
        rdp_username: None,
        note: None,
        tags: Vec::new(),
    };
    let ab_err = store
        .add_ab_peer_guarded(
            &enrolled_user,
            &ab_guid,
            mk_ab_peer("555111222"),
            Some(WriteAuthGuard::Admin(revoked_admin_guard)),
        )
        .await
        .expect_err("Audit #04: revoked admin family must block add_ab_peer_guarded");
    assert!(matches!(ab_err, StoreError::Forbidden(_)));

    let tag_err = store
        .add_ab_tag_guarded(
            &enrolled_user,
            &ab_guid,
            "blocked-tag",
            1234,
            Some(WriteAuthGuard::Admin(revoked_admin_guard)),
        )
        .await
        .expect_err("Audit #04: revoked admin family must block add_ab_tag_guarded");
    assert!(matches!(tag_err, StoreError::Forbidden(_)));

    // Register a device and verify revoked admin family blocks update_device_with_principal_guarded
    store
        .register_peer_pk_with_binding(PeerRecord {
            peer_id: "555333444".to_owned(),
            binding: None,
            hw_uuid: vec![9; 16],
            pk: vec![7; 32],
            last_ip: "198.51.100.71".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let dev_err = store
        .update_device_with_principal_guarded(
            None,
            Some(revoked_admin_guard),
            "555333444",
            UpdateDeviceAdminInput {
                alias: Some(Some("hijacked".to_owned())),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err(
            "Audit #04: revoked admin family must block update_device_with_principal_guarded",
        );
    assert!(matches!(dev_err, StoreError::Forbidden(_)));

    // Native client bearer token revocation blocks Client API AB creation & writes
    let cli_tok_hash = hash_token_sha256("p3-audit04-client-tok");
    store
        .create_access_token(CreateTokenInput {
            user_id: enrolled_user.id.clone(),
            expected_token_version: enrolled_user.token_version,
            token_hash: cli_tok_hash.clone(),
            scope: "client".to_owned(),
            peer_id: Some("555333444".to_owned()),
            device_uuid: None,
            device_info_json: None,
            created_ip: Some("198.51.100.71".to_owned()),
            expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
        })
        .await
        .unwrap();
    let cli_guard = WriteAuthGuard::ClientToken {
        user_id: &enrolled_user.id,
        token_hash: &cli_tok_hash,
    };
    store
        .add_ab_peer_guarded(
            &enrolled_user,
            &ab_guid,
            mk_ab_peer("555999000"),
            Some(cli_guard),
        )
        .await
        .expect("live client bearer token must succeed on add_ab_peer_guarded");
    assert!(store.revoke_token_by_hash(&cli_tok_hash).await.unwrap());
    let cli_ab_err = store
        .get_or_create_personal_ab_with_guard(&enrolled_user, Some(cli_guard))
        .await
        .expect_err(
            "Audit #04: revoked client token must block get_or_create_personal_ab_with_guard",
        );
    assert!(matches!(cli_ab_err, StoreError::Forbidden(_)));
    let cli_write_err = store
        .add_ab_peer_guarded(
            &enrolled_user,
            &ab_guid,
            mk_ab_peer("555999001"),
            Some(cli_guard),
        )
        .await
        .expect_err("Audit #04: revoked client token must block add_ab_peer_guarded");
    assert!(matches!(cli_write_err, StoreError::Forbidden(_)));

    // -----------------------------------------------------------------------
    // Re-audit P2-05: begin_totp_setup_guarded rejects revoked family without overwriting
    // pending setup, AND disable_totp rejects revoked family BEFORE mutating mfa_failed_attempts.
    // -----------------------------------------------------------------------
    let p205_before = store
        .get_user_by_id(&enrolled_user.id)
        .await
        .unwrap()
        .unwrap();
    let failed_before = p205_before.mfa_failed_attempts;
    let bad_code_revoked_err = store
        .disable_totp(DisableTotpInput {
            user_id: enrolled_user.id.clone(),
            expected_token_version: enrolled_user.token_version,
            code: "000000".to_owned(), // intentionally invalid code!
            new_refresh_token_hash: hash_token_sha256("p205-disable-invalid-code"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: Some(active_fam.clone()),
            actor_ip: None,
        })
        .await
        .expect_err("Re-audit P2-05: revoked family must reject disable_totp before code check");
    assert!(matches!(bad_code_revoked_err, StoreError::Forbidden(_)));
    let p205_after = store
        .get_user_by_id(&enrolled_user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        p205_after.mfa_failed_attempts, failed_before,
        "Re-audit P2-05: revoked session must NEVER increment mfa_failed_attempts"
    );

    let p205_user = store
        .create_user(CreateUserInput {
            username: "p205_totp_setup_user".to_owned(),
            email: Some("p205@example.com".to_owned()),
            display_name: None,
            password_hash: Some(hash_password("StrongP205!Pass99").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let p205_fam = Uuid::now_v7().to_string();
    let p205_ref_hash = hash_token_sha256("p205-setup-refresh");
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: p205_user.id.clone(),
                expected_token_version: p205_user.token_version,
                token_hash: p205_ref_hash.clone(),
                family_id: Some(p205_fam.clone()),
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: OffsetDateTime::now_utc(),
                created_ip: Some("198.51.100.72".to_owned()),
                expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
                prev_refresh_token_hash: None,
            },
            None,
        )
        .await
        .unwrap();
    let p205_guard = ActorAuthGuard {
        user_id: &p205_user.id,
        expected_token_version: p205_user.token_version,
        allowed_roles: ActorAuthGuard::ANY_ROLE,
        oidc_identity_id: None,
        session_family_id: Some(&p205_fam),
    };
    let setup_id_1 = Uuid::now_v7().to_string();
    let secret_1 = generate_totp_secret();
    store
        .begin_totp_setup_guarded(
            &p205_user.id,
            p205_user.token_version,
            &setup_id_1,
            &secret_1,
            OffsetDateTime::now_utc() + TimeDuration::minutes(10),
            Some(p205_guard),
        )
        .await
        .expect("live family must allow begin_totp_setup_guarded");
    assert!(
        store
            .revoke_admin_refresh_family_by_hash(&p205_ref_hash)
            .await
            .unwrap()
    );
    let setup_id_2 = Uuid::now_v7().to_string();
    let secret_2 = generate_totp_secret();
    let setup_err = store
        .begin_totp_setup_guarded(
            &p205_user.id,
            p205_user.token_version,
            &setup_id_2,
            &secret_2,
            OffsetDateTime::now_utc() + TimeDuration::minutes(10),
            Some(p205_guard),
        )
        .await
        .expect_err("Re-audit P2-05: revoked family must fail begin_totp_setup_guarded");
    assert!(matches!(setup_err, StoreError::Forbidden(_)));
    // Prove `setup_id_1` / `secret_1` was NOT overwritten by confirming it with a fresh live session!
    let p205_fam2 = Uuid::now_v7().to_string();
    store
        .create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: p205_user.id.clone(),
                expected_token_version: p205_user.token_version,
                token_hash: hash_token_sha256("p205-setup-refresh-2"),
                family_id: Some(p205_fam2.clone()),
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: OffsetDateTime::now_utc(),
                created_ip: Some("198.51.100.72".to_owned()),
                expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
                prev_refresh_token_hash: None,
            },
            None,
        )
        .await
        .unwrap();
    let secret_1_bytes = base32_decode(&secret_1).unwrap();
    let step_now = OffsetDateTime::now_utc().unix_timestamp() / 30;
    let code_1 = totp_code_at_step(&secret_1_bytes, step_now);
    let _ = store
        .confirm_totp_setup(ConfirmTotpSetupInput {
            user_id: p205_user.id.clone(),
            expected_token_version: p205_user.token_version,
            setup_id: setup_id_1.clone(),
            totp_code: code_1,
            new_refresh_token_hash: hash_token_sha256("p205-confirmed-refresh"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: Some(p205_fam2),
            actor_ip: None,
        })
        .await
        .expect("Re-audit P2-05: original setup_id_1 must remain intact and confirmable after revoked overwrite attempt");

    // -----------------------------------------------------------------------
    // Re-audit P2-08: TOTP recovery-code regeneration & disable validate cheap code format
    // BEFORE Argon2 AND share the global Argon2 concurrency budget (`login_rate_limiter`).
    // -----------------------------------------------------------------------
    {
        use cinder_api::rate_limit::PasswordLoginRateLimiter;
        use cinder_api::{ApiState, build_router};
        use cinder_core::{AdminJwtClaims, ApiConfig, RuntimeHub, ServerSetupInfo};
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::Duration;
        use tower::ServiceExt as _;

        let mk = MasterKey::generate();
        let jwt_signer = mk.admin_jwt_signer().unwrap();
        let hub = Arc::new(RuntimeHub::new());
        let shutdown = tokio_util::sync::CancellationToken::new();
        let limiter = PasswordLoginRateLimiter::new_with_limits(
            5,
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(60),
            20,
            Duration::from_secs(60),
            50,
            Duration::from_secs(60),
            1, // single global Argon2 concurrency slot
        );
        let api_state = ApiState::new(
            ApiConfig {
                bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                api_port: 0,
                trusted_proxies: Vec::new(),
                allow_insecure_cookies: true,
                public_web_url: None,
                oidc_allow_private_hosts: Vec::new(),
            },
            store.clone(),
            hub,
            jwt_signer.clone(),
            Duration::from_secs(60),
            ServerSetupInfo {
                public_host: Some("127.0.0.1".to_owned()),
                public_key: "dummy".to_owned(),
                nat_port: 21115,
                rendezvous_port: 21116,
                relay_port: 21117,
                api_port: 21114,
                relay_servers: Vec::new(),
                always_use_relay: false,
                ..ServerSetupInfo::default()
            },
            shutdown,
        )
        .with_login_rate_limiter(limiter);

        let live_fam = Uuid::now_v7().to_string();
        store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: enrolled_user.id.clone(),
                    expected_token_version: enrolled_user.token_version,
                    token_hash: hash_token_sha256("p208-live-ref"),
                    family_id: Some(live_fam.clone()),
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: OffsetDateTime::now_utc(),
                    created_ip: Some("127.0.0.1".to_owned()),
                    expires_at: OffsetDateTime::now_utc() + TimeDuration::hours(1),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let jwt = jwt_signer
            .sign(&AdminJwtClaims {
                sub: enrolled_user.id.clone(),
                username: enrolled_user.username.clone(),
                role: enrolled_user.role.clone(),
                tv: enrolled_user.token_version,
                iat: now_unix,
                exp: now_unix + 600,
                oid: None,
                fid: Some(live_fam),
            })
            .unwrap();

        // Exhaust the single Argon2 concurrency slot
        let held_argon2 = api_state
            .login_rate_limiter
            .try_acquire_argon2_permit()
            .expect("must acquire sole Argon2 permit");

        // Malformed TOTP code MUST fail cheap validation with 400 BEFORE touching Argon2 permit!
        let bad_fmt_resp = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/totp/recovery-codes/regenerate")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "current_password": "wrong", "totp_code": "bad" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bad_fmt_resp.status(),
            http::StatusCode::BAD_REQUEST,
            "Re-audit P2-08: malformed totp_code must return 400 before Argon2 permit"
        );

        // Well-formed 6-digit code MUST hit 429 while Argon2 semaphore is saturated!
        let sat_regen = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/totp/recovery-codes/regenerate")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "current_password": "wrong", "totp_code": "123456" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            sat_regen.status(),
            http::StatusCode::TOO_MANY_REQUESTS,
            "Re-audit P2-08: saturated Argon2 pool must shed recovery-codes/regenerate with 429"
        );

        // Same cheap-check-first + Argon2 saturation guard for `/admin/api/auth/totp/disable`
        let empty_disable = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/totp/disable")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "current_password": "wrong", "code": "" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            empty_disable.status(),
            http::StatusCode::BAD_REQUEST,
            "Re-audit P2-08: empty disable code must return 400 before Argon2 permit"
        );
        let sat_disable = build_router(api_state.clone())
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/totp/disable")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "current_password": "wrong", "code": "123456" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            sat_disable.status(),
            http::StatusCode::TOO_MANY_REQUESTS,
            "Re-audit P2-08: saturated Argon2 pool must shed totp/disable with 429"
        );

        // Release Argon2 permit -> wrong password now runs Argon2 and returns 400
        drop(held_argon2);
        let freed_regen = build_router(api_state)
            .oneshot(
                http::Request::builder()
                    .method("POST")
                    .uri("/admin/api/auth/totp/recovery-codes/regenerate")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "current_password": "wrong", "totp_code": "123456" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(freed_regen.status(), http::StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn p3_1_remediation_sqlite() {
    let (store, _tmp, envelope) = setup_sqlite_store().await;
    verify_p3_1_contracts(&store, &envelope).await;
    store.close().await;
}

#[tokio::test]
async fn p3_1_remediation_postgres_and_n09_barrier_concurrency() {
    let Some(env) = setup_postgres_store().await else {
        return;
    };
    verify_p3_1_contracts(&env.store, &env.envelope).await;

    // P1-04 / N09 PG barrier concurrency: 25 rounds racing logout/rotate against guarded writes
    // sharing the same refresh family_id (verifying L0 -> L0.5 -> L1 -> L2 has zero 40P01 deadlocks).
    let pw_hash = hash_password("StrongP3!Barrier99").unwrap();
    let admin = env
        .store
        .create_user(CreateUserInput {
            username: "p3_barrier_admin".to_owned(),
            email: Some("p3_barrier@example.com".to_owned()),
            display_name: None,
            password_hash: Some(pw_hash),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    for round in 0..25 {
        let fam = Uuid::now_v7().to_string();
        let tok_hash = hash_token_sha256(&format!("p3-barrier-tok-{round}"));
        let now = OffsetDateTime::now_utc();
        env.store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: admin.id.clone(),
                    expected_token_version: admin.token_version,
                    token_hash: tok_hash.clone(),
                    family_id: Some(fam.clone()),
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: now,
                    created_ip: Some("198.51.100.40".to_owned()),
                    expires_at: now + TimeDuration::days(7),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let store_a = env.store.clone();
        let b_a = Arc::clone(&barrier);
        let t_a = tok_hash.clone();
        let logout_task = tokio::spawn(async move {
            b_a.wait().await;
            store_a.revoke_admin_refresh_family_by_hash(&t_a).await
        });

        let store_b = env.store.clone();
        let b_b = Arc::clone(&barrier);
        let uid_b = admin.id.clone();
        let tv_b = admin.token_version;
        let fam_b = fam.clone();
        let write_task = tokio::spawn(async move {
            b_b.wait().await;
            let guard = ActorAuthGuard {
                user_id: &uid_b,
                expected_token_version: tv_b,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: None,
                session_family_id: Some(&fam_b),
            };
            store_b
                .create_user_group_guarded(&format!("barrier-grp-{round}"), None, None, Some(guard))
                .await
        });

        let (logout_res, write_res) = tokio::join!(logout_task, write_task);
        assert!(
            logout_res.unwrap().expect("logout must not deadlock"),
            "round {round}: logout must revoke session"
        );
        match write_res.unwrap() {
            Ok(_) | Err(StoreError::Forbidden(_)) => {}
            Err(other) => panic!("round {round}: unexpected error (possible deadlock): {other:?}"),
        }
    }

    // N09 deterministic dual-ordering + persisted side-effect verification on dual-entry AB writes
    let ab_guid = env.store.get_or_create_personal_ab(&admin).await.unwrap();
    for round in 0..10 {
        let fam = Uuid::now_v7().to_string();
        let tok_hash = hash_token_sha256(&format!("p3-ab-barrier-tok-{round}"));
        let now = OffsetDateTime::now_utc();
        env.store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: admin.id.clone(),
                    expected_token_version: admin.token_version,
                    token_hash: tok_hash.clone(),
                    family_id: Some(fam.clone()),
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: now,
                    created_ip: Some("198.51.100.41".to_owned()),
                    expires_at: now + TimeDuration::days(7),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();

        let peer_id = format!("770000{round:03}");
        let barrier = Arc::new(Barrier::new(2));
        let s_a = env.store.clone();
        let b_a = Arc::clone(&barrier);
        let t_a = tok_hash.clone();
        let revoke_t = tokio::spawn(async move {
            b_a.wait().await;
            s_a.revoke_admin_refresh_family_by_hash(&t_a).await
        });

        let s_b = env.store.clone();
        let b_b = Arc::clone(&barrier);
        let admin_b = admin.clone();
        let ab_b = ab_guid.clone();
        let fam_b = fam.clone();
        let pid_b = peer_id.clone();
        let ab_write_t = tokio::spawn(async move {
            b_b.wait().await;
            let guard = ActorAuthGuard {
                user_id: &admin_b.id,
                expected_token_version: admin_b.token_version,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: None,
                session_family_id: Some(&fam_b),
            };
            s_b.add_ab_peer_guarded(
                &admin_b,
                &ab_b,
                AddAbPeerInput {
                    peer_id: pid_b,
                    alias: None,
                    username: None,
                    hostname: None,
                    platform: None,
                    password_hash: None,
                    password_plain: None,
                    force_always_relay: false,
                    rdp_port: None,
                    rdp_username: None,
                    note: None,
                    tags: Vec::new(),
                },
                Some(WriteAuthGuard::Admin(guard)),
            )
            .await
        });

        let (rev_res, ab_res) = tokio::join!(revoke_t, ab_write_t);
        assert!(rev_res.unwrap().expect("revoke must not deadlock"));
        let persisted = env
            .store
            .list_ab_peers(&admin, &ab_guid, 1, 100)
            .await
            .unwrap()
            .data
            .into_iter()
            .any(|p| p.peer_id == peer_id);
        match ab_res.unwrap() {
            Ok(_) => assert!(
                persisted,
                "N09 round {round}: Ok write-before-revoke must persist peer"
            ),
            Err(StoreError::Forbidden(_)) => assert!(
                !persisted,
                "N09 round {round}: Forbidden revoke-before-write must NOT persist peer"
            ),
            Err(other) => panic!("N09 round {round}: unexpected error: {other:?}"),
        }
    }

    // #11 lock-wait-crossing-expiry: refresh session expires WHILE guarded write waits for
    // `FOR KEY SHARE` on `admin_refresh_tokens`; post-lock `expires_at > NOW()` re-check MUST fail!
    {
        let exp_fam = Uuid::now_v7().to_string();
        let exp_tok_hash = hash_token_sha256("p3-lock-wait-expiry-tok");
        let now = OffsetDateTime::now_utc();
        env.store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: admin.id.clone(),
                    expected_token_version: admin.token_version,
                    token_hash: exp_tok_hash,
                    family_id: Some(exp_fam.clone()),
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: now,
                    created_ip: Some("198.51.100.42".to_owned()),
                    expires_at: now + TimeDuration::milliseconds(250),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();

        // Hold an exclusive L2 `users FOR UPDATE` lock while the session is still unexpired so
        // the guarded write blocks on `L2 users FOR KEY SHARE` across the expiry boundary!
        let mut lock_tx = env.admin_pool.begin().await.expect("begin lock tx");
        let admin_uuid = Uuid::parse_str(&admin.id).expect("admin uuid");
        let locked_id: (Uuid,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT id FROM {}.users WHERE id = $1 FOR UPDATE",
            env.schema
        )))
        .bind(admin_uuid)
        .fetch_one(&mut *lock_tx)
        .await
        .expect("lock user row");
        assert_eq!(locked_id.0, admin_uuid);

        // Launch guarded write while the session is still unexpired (it blocks on FOR KEY SHARE)
        let store_w = env.store.clone();
        let uid_w = admin.id.clone();
        let tv_w = admin.token_version;
        let fam_w = exp_fam.clone();
        let waiting_write = tokio::spawn(async move {
            let guard = ActorAuthGuard {
                user_id: &uid_w,
                expected_token_version: tv_w,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: None,
                session_family_id: Some(&fam_w),
            };
            store_w
                .create_user_group_guarded("lock-wait-expired-grp", None, None, Some(guard))
                .await
        });

        // Wait past the 250ms expiry while holding the lock, then release it
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        lock_tx.commit().await.expect("commit lock tx");

        let wait_err = waiting_write
            .await
            .unwrap()
            .expect_err("#11: session expiring during FOR KEY SHARE wait must fail closed");
        assert!(
            matches!(wait_err, StoreError::Forbidden(_)),
            "#11: expected Forbidden after lock-wait-crossing-expiry, got: {wait_err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // N09 Deterministic Dual-Ordering Matrix (PG16):
    // Explicitly fix BOTH commit orders (revocation-before-write vs write-before-revocation)
    // across logout, rotate/replay, OIDC provider disable, OIDC identity unlink, and dual-entry
    // personal address book (admin + native client), verifying writes, audit logs, and derived
    // `webclient` tokens.
    // -----------------------------------------------------------------------
    {
        let target_peer = "779900111".to_owned();
        env.store
            .register_peer_pk_with_binding(PeerRecord {
                peer_id: target_peer.clone(),
                binding: None,
                hw_uuid: vec![0x77; 16],
                pk: vec![0x88; 32],
                last_ip: "198.51.100.99".to_owned(),
                updated_at: OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        env.store
            .update_device_admin(
                &target_peer,
                UpdateDeviceAdminInput {
                    status: Some("approved".to_owned()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();

        let mk_ab = |pid: &str| AddAbPeerInput {
            peer_id: pid.to_owned(),
            alias: None,
            username: None,
            hostname: None,
            platform: None,
            password_hash: None,
            password_plain: None,
            force_always_relay: false,
            rdp_port: None,
            rdp_username: None,
            note: None,
            tags: Vec::new(),
        };

        // 1. Password logout: Order A (logout commits first) & Order B (write commits first)
        for order_write_first in [false, true] {
            let fam = Uuid::now_v7().to_string();
            let ref_hash = hash_token_sha256(&format!("n09-logout-order-{order_write_first}"));
            let now = OffsetDateTime::now_utc();
            env.store
                .create_admin_refresh_session(
                    CreateAdminRefreshInput {
                        user_id: admin.id.clone(),
                        expected_token_version: admin.token_version,
                        token_hash: ref_hash.clone(),
                        family_id: Some(fam.clone()),
                        auth_method: "password".to_owned(),
                        oidc_identity_id: None,
                        family_authenticated_at: now,
                        created_ip: Some("198.51.100.51".to_owned()),
                        expires_at: now + TimeDuration::hours(2),
                        prev_refresh_token_hash: None,
                    },
                    None,
                )
                .await
                .unwrap();

            let guard = ActorAuthGuard {
                user_id: &admin.id,
                expected_token_version: admin.token_version,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: None,
                session_family_id: Some(&fam),
            };
            let wc_tok_hash = hash_token_sha256(&format!("n09-logout-wc-{order_write_first}"));
            env.store
                .issue_webclient_session_guarded(
                    &guard,
                    cinder_store::IssueWebClientSessionInput {
                        target_peer_id: target_peer.clone(),
                        session_correlation_id: Uuid::now_v7(),
                        token_hash: wc_tok_hash.clone(),
                        expires_at: now + TimeDuration::minutes(5),
                        client_ip: "198.51.100.51".to_owned(),
                    },
                )
                .await
                .unwrap();

            let grp_name = format!("n09-logout-grp-{order_write_first}");
            let audit_meta = format!(r#"{{"group_name":"{grp_name}"}}"#);
            let family_lock_key = cinder_store::PgStore::refresh_family_lock_key(&fam);
            let poll_advisory_counts = |pool: sqlx::PgPool, lock_key: i64| async move {
                let classid = ((lock_key >> 32) & 0xFFFF_FFFF) as i32;
                let objid = (lock_key & 0xFFFF_FFFF) as i32;
                let (granted, waiting): (i64, i64) = sqlx::query_as(
                    "SELECT
                        COUNT(*) FILTER (WHERE granted),
                        COUNT(*) FILTER (WHERE NOT granted)
                     FROM pg_locks
                     WHERE locktype = 'advisory'
                       AND objsubid = 1
                       AND classid = $1::oid
                       AND objid = $2::oid",
                )
                .bind(classid)
                .bind(objid)
                .fetch_one(&pool)
                .await
                .unwrap();
                (granted, waiting)
            };

            let store_a = env.store.clone();
            let store_b = env.store.clone();
            let admin_id_owned = admin.id.clone();
            let admin_username_owned = admin.username.clone();
            let admin_tv = admin.token_version;
            let fam_owned = fam.clone();
            let ref_hash_owned = ref_hash.clone();
            let grp_name_owned = grp_name.clone();
            let audit_meta_owned = audit_meta.clone();

            if !order_write_first {
                // Overlapping Order 1 (Revoke acquires L0.5 FIRST, Write overlaps and blocks on L0.5):
                // Hold row lock on `access_tokens` so `revoke` acquires L0.5 then pauses before commit.
                let mut gate_tx = env.admin_pool.begin().await.unwrap();
                let _: (Uuid,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT id FROM {}.access_tokens WHERE token_hash = $1 FOR UPDATE",
                    env.schema
                )))
                .bind(&ref_hash)
                .fetch_one(&mut *gate_tx)
                .await
                .unwrap();

                let revoke_task = tokio::spawn(async move {
                    store_a
                        .revoke_admin_refresh_family_by_hash(&ref_hash_owned)
                        .await
                });

                // Wait until `revoke_task` holds L0.5 advisory lock (paused on gate_tx row lock)
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let (granted, _) =
                        poll_advisory_counts(env.admin_pool.clone(), family_lock_key).await;
                    if granted >= 1 {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for revoke_task to acquire L0.5 advisory lock"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }

                // Now spawn `write_task` while `revoke_task` holds L0.5; verify it genuinely blocks on L0.5
                let write_task = tokio::spawn(async move {
                    let g = ActorAuthGuard {
                        user_id: &admin_id_owned,
                        expected_token_version: admin_tv,
                        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                        oidc_identity_id: None,
                        session_family_id: Some(&fam_owned),
                    };
                    let a = SecurityAuditInput {
                        event_type: "group.created",
                        actor_user_id: Some(&admin_id_owned),
                        actor_username: Some(&admin_username_owned),
                        actor_ip: Some("198.51.100.51"),
                        target_type: Some("user_group"),
                        target_id: None,
                        metadata_json: Some(&audit_meta_owned),
                    };
                    store_b
                        .create_user_group_guarded(&grp_name_owned, None, Some(a), Some(g))
                        .await
                });

                loop {
                    let (granted, waiting) =
                        poll_advisory_counts(env.admin_pool.clone(), family_lock_key).await;
                    if granted >= 1 && waiting >= 1 {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for write_task to block on L0.5 advisory lock"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }

                // Release gate so revoke commits first and write wakes up immediately after
                gate_tx.rollback().await.unwrap();
                assert!(revoke_task.await.unwrap().unwrap());
                let err = write_task
                    .await
                    .unwrap()
                    .expect_err("N09 overlapping logout-first must block guarded write");
                assert!(matches!(err, StoreError::Forbidden(_)));
                assert!(
                    !env.store
                        .list_user_groups()
                        .await
                        .unwrap()
                        .into_iter()
                        .any(|g| g.name == grp_name)
                );
                let audit_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {}.security_audit_logs
                     WHERE event_type = 'group.created' AND metadata_json = $1::jsonb",
                    env.schema
                )))
                .bind(&audit_meta)
                .fetch_one(&env.admin_pool)
                .await
                .unwrap();
                assert_eq!(
                    audit_count, 0,
                    "N09 logout-first rejected write must emit 0 audit rows"
                );
            } else {
                // Overlapping Order 2 (Write acquires L0.5 FIRST, Revoke overlaps and blocks on L0.5):
                // Hold row lock on `users` (L2) so `write` acquires L0.5 then pauses before commit.
                let mut gate_tx = env.admin_pool.begin().await.unwrap();
                let _: (Uuid,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT id FROM {}.users WHERE id = $1::uuid FOR UPDATE",
                    env.schema
                )))
                .bind(&admin.id)
                .fetch_one(&mut *gate_tx)
                .await
                .unwrap();

                let write_task = tokio::spawn(async move {
                    let g = ActorAuthGuard {
                        user_id: &admin_id_owned,
                        expected_token_version: admin_tv,
                        allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                        oidc_identity_id: None,
                        session_family_id: Some(&fam_owned),
                    };
                    let a = SecurityAuditInput {
                        event_type: "group.created",
                        actor_user_id: Some(&admin_id_owned),
                        actor_username: Some(&admin_username_owned),
                        actor_ip: Some("198.51.100.51"),
                        target_type: Some("user_group"),
                        target_id: None,
                        metadata_json: Some(&audit_meta_owned),
                    };
                    store_b
                        .create_user_group_guarded(&grp_name_owned, None, Some(a), Some(g))
                        .await
                });

                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let (granted, _) =
                        poll_advisory_counts(env.admin_pool.clone(), family_lock_key).await;
                    if granted >= 1 {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for write_task to acquire L0.5 advisory lock"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }

                let revoke_task = tokio::spawn(async move {
                    store_a
                        .revoke_admin_refresh_family_by_hash(&ref_hash_owned)
                        .await
                });

                loop {
                    let (granted, waiting) =
                        poll_advisory_counts(env.admin_pool.clone(), family_lock_key).await;
                    if granted >= 1 && waiting >= 1 {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for revoke_task to block on L0.5 advisory lock"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }

                // Release gate so write commits first and revoke wakes up immediately after
                gate_tx.rollback().await.unwrap();
                write_task
                    .await
                    .unwrap()
                    .expect("N09 overlapping write-first must commit cleanly");
                assert!(revoke_task.await.unwrap().unwrap());
                assert!(
                    env.store
                        .list_user_groups()
                        .await
                        .unwrap()
                        .into_iter()
                        .any(|g| g.name == grp_name)
                );
                let audit_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {}.security_audit_logs
                     WHERE event_type = 'group.created' AND metadata_json = $1::jsonb",
                    env.schema
                )))
                .bind(&audit_meta)
                .fetch_one(&env.admin_pool)
                .await
                .unwrap();
                assert_eq!(
                    audit_count, 1,
                    "N09 write-first committed write must emit exactly 1 audit row"
                );
                let post_meta = format!(r#"{{"group_name":"{grp_name}-post"}}"#);
                let post_audit = SecurityAuditInput {
                    event_type: "group.created",
                    actor_user_id: Some(&admin.id),
                    actor_username: Some(&admin.username),
                    actor_ip: Some("198.51.100.51"),
                    target_type: Some("user_group"),
                    target_id: None,
                    metadata_json: Some(&post_meta),
                };
                let err2 = env
                    .store
                    .create_user_group_guarded(
                        &format!("{grp_name}-post"),
                        None,
                        Some(post_audit),
                        Some(guard),
                    )
                    .await
                    .expect_err("N09 post-logout write must fail");
                assert!(matches!(err2, StoreError::Forbidden(_)));
                let post_audit_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {}.security_audit_logs
                     WHERE event_type = 'group.created' AND metadata_json = $1::jsonb",
                    env.schema
                )))
                .bind(&post_meta)
                .fetch_one(&env.admin_pool)
                .await
                .unwrap();
                assert_eq!(post_audit_count, 0);
            }
            // Derived webclient token MUST be revoked by family logout in both orderings
            let wc_revoked: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT revoked_at IS NOT NULL FROM {}.access_tokens WHERE token_hash = $1",
                env.schema
            )))
            .bind(&wc_tok_hash)
            .fetch_one(&env.admin_pool)
            .await
            .unwrap();
            assert!(
                wc_revoked,
                "N09: derived webclient token must be revoked alongside refresh family"
            );
        }

        // 2. Rotate + Replay revocation: valid rotation keeps family alive, replay revokes family & derived token
        {
            let fam = Uuid::now_v7().to_string();
            let tok1 = hash_token_sha256("n09-rot-1");
            let tok2 = hash_token_sha256("n09-rot-2");
            let tok3 = hash_token_sha256("n09-rot-3");
            let now = OffsetDateTime::now_utc();
            env.store
                .create_admin_refresh_session(
                    CreateAdminRefreshInput {
                        user_id: admin.id.clone(),
                        expected_token_version: admin.token_version,
                        token_hash: tok1.clone(),
                        family_id: Some(fam.clone()),
                        auth_method: "password".to_owned(),
                        oidc_identity_id: None,
                        family_authenticated_at: now,
                        created_ip: Some("198.51.100.52".to_owned()),
                        expires_at: now + TimeDuration::hours(2),
                        prev_refresh_token_hash: None,
                    },
                    None,
                )
                .await
                .unwrap();
            let guard = ActorAuthGuard {
                user_id: &admin.id,
                expected_token_version: admin.token_version,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: None,
                session_family_id: Some(&fam),
            };
            let wc_hash = hash_token_sha256("n09-rot-wc");
            env.store
                .issue_webclient_session_guarded(
                    &guard,
                    cinder_store::IssueWebClientSessionInput {
                        target_peer_id: target_peer.clone(),
                        session_correlation_id: Uuid::now_v7(),
                        token_hash: wc_hash.clone(),
                        expires_at: now + TimeDuration::minutes(5),
                        client_ip: "198.51.100.52".to_owned(),
                    },
                )
                .await
                .unwrap();
            // Legitimate rotation succeeds and keeps family + write alive
            let _ = env
                .store
                .rotate_admin_refresh_session(
                    &tok1,
                    &tok2,
                    Some("198.51.100.52"),
                    now + TimeDuration::hours(2),
                )
                .await
                .expect("legitimate rotate must succeed");
            env.store
                .add_ab_peer_guarded(
                    &admin,
                    &ab_guid,
                    mk_ab("771100001"),
                    Some(WriteAuthGuard::Admin(guard)),
                )
                .await
                .expect("write after legitimate rotate must succeed");
            // Replay of tok1 revokes entire family + derived webclient token
            let rep_err = env
                .store
                .rotate_admin_refresh_session(
                    &tok1,
                    &tok3,
                    Some("198.51.100.52"),
                    now + TimeDuration::hours(2),
                )
                .await
                .expect_err("replayed refresh token must fail");
            assert!(matches!(rep_err, StoreError::RefreshFamilyRevoked { .. }));
            let post_rep = env
                .store
                .add_ab_peer_guarded(
                    &admin,
                    &ab_guid,
                    mk_ab("771100002"),
                    Some(WriteAuthGuard::Admin(guard)),
                )
                .await
                .expect_err("write after replay revocation must fail");
            assert!(matches!(post_rep, StoreError::Forbidden(_)));
            let wc_revoked: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT revoked_at IS NOT NULL FROM {}.access_tokens WHERE token_hash = $1",
                env.schema
            )))
            .bind(&wc_hash)
            .fetch_one(&env.admin_pool)
            .await
            .unwrap();
            assert!(wc_revoked);
        }

        // 3. OIDC Provider disable & Identity unlink dual-ordering + Native Client AB guard
        {
            let oidc_prov = env
                .store
                .create_oidc_provider(
                    CreateOidcProviderInput {
                        name: "n09-dual-idp".to_owned(),
                        issuer_url: "https://idp.n09.example.com".to_owned(),
                        client_id: "n09-client".to_owned(),
                        client_secret: "n09-secret".to_owned(),
                        token_endpoint_auth_method: Some("client_secret_basic".to_owned()),
                        scopes: Some("openid profile email".to_owned()),
                        auto_register: false,
                        is_enabled: true,
                    },
                    None,
                )
                .await
                .unwrap();
            let linked_id = Uuid::now_v7().to_string();
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO {}.user_identities (id, user_id, provider_id, subject, email, created_at)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, 'n09-sub-1', 'admin@n09.example.com', NOW())",
                env.schema
            )))
            .bind(&linked_id)
            .bind(&admin.id)
            .bind(&oidc_prov.id)
            .execute(&env.admin_pool)
            .await
            .unwrap();
            let oidc_fam = Uuid::now_v7().to_string();
            let now = OffsetDateTime::now_utc();
            env.store
                .create_admin_refresh_session(
                    CreateAdminRefreshInput {
                        user_id: admin.id.clone(),
                        expected_token_version: admin.token_version,
                        token_hash: hash_token_sha256("n09-oidc-ref-1"),
                        family_id: Some(oidc_fam.clone()),
                        auth_method: "oidc".to_owned(),
                        oidc_identity_id: Some(linked_id.clone()),
                        family_authenticated_at: now,
                        created_ip: Some("198.51.100.53".to_owned()),
                        expires_at: now + TimeDuration::hours(2),
                        prev_refresh_token_hash: None,
                    },
                    None,
                )
                .await
                .unwrap();
            let oidc_guard = ActorAuthGuard {
                user_id: &admin.id,
                expected_token_version: admin.token_version,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: Some(&linked_id),
                session_family_id: Some(&oidc_fam),
            };
            // Write-first succeeds while provider enabled
            env.store
                .add_ab_peer_guarded(
                    &admin,
                    &ab_guid,
                    mk_ab("771200001"),
                    Some(WriteAuthGuard::Admin(oidc_guard)),
                )
                .await
                .expect("OIDC write-first before provider disable must succeed");
            // Disable provider -> subsequent write blocked!
            env.store
                .update_oidc_provider(
                    &oidc_prov.id,
                    cinder_store::UpdateOidcProviderInput {
                        is_enabled: Some(false),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap();
            let dis_err = env
                .store
                .add_ab_peer_guarded(
                    &admin,
                    &ab_guid,
                    mk_ab("771200002"),
                    Some(WriteAuthGuard::Admin(oidc_guard)),
                )
                .await
                .expect_err("N09: disabled OIDC provider must block guarded write");
            assert!(matches!(dis_err, StoreError::Forbidden(_)));

            // Re-enable provider -> old revoked `oidc_fam` stays permanently revoked; create a
            // fresh live OIDC family `oidc_fam2` to test identity unlink dual-ordering!
            env.store
                .update_oidc_provider(
                    &oidc_prov.id,
                    cinder_store::UpdateOidcProviderInput {
                        is_enabled: Some(true),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap();
            let oidc_fam2 = Uuid::now_v7().to_string();
            env.store
                .create_admin_refresh_session(
                    CreateAdminRefreshInput {
                        user_id: admin.id.clone(),
                        expected_token_version: admin.token_version,
                        token_hash: hash_token_sha256("n09-oidc-ref-2"),
                        family_id: Some(oidc_fam2.clone()),
                        auth_method: "oidc".to_owned(),
                        oidc_identity_id: Some(linked_id.clone()),
                        family_authenticated_at: now,
                        created_ip: Some("198.51.100.53".to_owned()),
                        expires_at: now + TimeDuration::hours(2),
                        prev_refresh_token_hash: None,
                    },
                    None,
                )
                .await
                .unwrap();
            let oidc_guard2 = ActorAuthGuard {
                user_id: &admin.id,
                expected_token_version: admin.token_version,
                allowed_roles: ActorAuthGuard::ADMIN_ONLY,
                oidc_identity_id: Some(&linked_id),
                session_family_id: Some(&oidc_fam2),
            };
            // Identity unlink dual-ordering: write-first succeeds before unlink, post-unlink fails
            env.store
                .add_ab_peer_guarded(
                    &admin,
                    &ab_guid,
                    mk_ab("771200003"),
                    Some(WriteAuthGuard::Admin(oidc_guard2)),
                )
                .await
                .expect("N09: write-first before OIDC identity unlink must succeed");
            assert!(
                env.store
                    .unlink_user_identity_guarded(&admin.id, &linked_id, None, Some(oidc_guard2))
                    .await
                    .unwrap()
            );
            let unl_err = env
                .store
                .add_ab_peer_guarded(
                    &admin,
                    &ab_guid,
                    mk_ab("771200004"),
                    Some(WriteAuthGuard::Admin(oidc_guard2)),
                )
                .await
                .expect_err("N09: unlinked OIDC identity must block guarded write");
            assert!(matches!(unl_err, StoreError::Forbidden(_)));

            // Native Client personal AB dual-ordering (write-first vs revoke-first)
            let native_tok = hash_token_sha256("n09-native-ab-tok");
            env.store
                .create_access_token(CreateTokenInput {
                    user_id: admin.id.clone(),
                    expected_token_version: admin.token_version,
                    token_hash: native_tok.clone(),
                    scope: "client".to_owned(),
                    peer_id: Some("779900112".to_owned()),
                    device_uuid: None,
                    device_info_json: None,
                    created_ip: Some("198.51.100.54".to_owned()),
                    expires_at: now + TimeDuration::hours(2),
                })
                .await
                .unwrap();
            let native_guard = WriteAuthGuard::ClientToken {
                user_id: &admin.id,
                token_hash: &native_tok,
            };
            env.store
                .add_ab_peer_guarded(&admin, &ab_guid, mk_ab("771300001"), Some(native_guard))
                .await
                .expect("native write-first must succeed");
            assert!(env.store.revoke_token_by_hash(&native_tok).await.unwrap());
            let nat_err = env
                .store
                .add_ab_peer_guarded(&admin, &ab_guid, mk_ab("771300002"), Some(native_guard))
                .await
                .expect_err("native revoke-first must block guarded AB write");
            assert!(matches!(nat_err, StoreError::Forbidden(_)));
        }
    }

    env.cleanup().await;
}
