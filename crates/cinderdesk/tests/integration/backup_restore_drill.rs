//! Isolated clean-node Backup & Restore Disaster Recovery Drill (SQLite + PostgreSQL 16).
//!
//! Verifies end-to-end backup and clean-node restore of the same batch of database + keys:
//! 1. Independent backup artifact:
//!    - SQLite: hot `VACUUM INTO` snapshot file + `id_ed25519` + `master.key`.
//!    - PostgreSQL 16: standalone `pg_dump --format=custom --no-owner --no-privileges` `.dump` file
//!      + `id_ed25519` + `master.key` (matching `README.md`), followed by `DROP DATABASE` on the
//!        source database BEFORE restoring into a brand-new blank database via `pg_restore`.
//! 2. Restored node presents the exact pre-backup Ed25519 public key (`id_ed25519`).
//! 3. Existing clients retain cryptographic trust (`verify_id_pk` against pre-backup verifying key).
//! 4. Stored `master.key` canary verifies cleanly (`CanaryCheckStatus::Verified`) and opening the
//!    restored database with a wrong `MasterKey` fails closed (`Mismatch`).
//! 5. `_sqlx_migrations`, devices, personal/shared address books, tags, `address_book_rules` ACLs,
//!    connection & security audits, and historical AEAD-encrypted credentials (`password_enc`)
//!    survive cleanly and decrypt to the exact pre-backup plaintext.

use cinder_core::{
    MasterKey, PeerRecord, PeerStore, ServerKeys, base32_decode, hash_password, hash_token_sha256,
    totp_code_at_step,
};
use cinder_proto::{sign_id_pk, verify_id_pk};
use cinder_store::{
    AddAbPeerInput, AuthChallengePurpose, CanaryCheckStatus, ConfirmTotpSetupInput, ConnAuditInput,
    CreateAuthChallengeInput, CreateOidcAuthSessionInput, CreateOidcProviderInput, CreateUserInput,
    MfaVerifyOutcome, SecurityAuditInput, Store, VerifyMfaChallengeInput,
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::process::Command;
use tempfile::TempDir;
use time::{Duration as TimeDuration, OffsetDateTime};
use uuid::Uuid;

const HISTORICAL_PEER_ID: &str = "880000777";
const HISTORICAL_PK: [u8; 32] = [0x7Au8; 32];
const HISTORICAL_SECRET_PLAINTEXT: &str = "Dr-Historical-Secret-Ciphertext-v0.1!";
const HISTORICAL_TAG_NAME: &str = "prod-vault";
const HISTORICAL_TAG_COLOR: i64 = 0xFF00_AA55;
const HISTORICAL_CONN_ID: &str = "dr-conn-audit-001";
const HISTORICAL_SEC_EVENT: &str = "dr_pre_backup_marker";
const DR_TOTP_SECRET_BASE32: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const DR_OIDC_CLIENT_SECRET: &str = "Dr-Oidc-Client-Secret-Confidential-2026!";
const DR_PKCE_VERIFIER: &str = "Dr-Pkce-Verifier-Secret-0123456789abcdefABCDEF";
const DR_OIDC_STATE: &str = "dr-pending-oidc-state-001";

struct SeededDrFixture {
    personal_ab_guid: String,
    shared_ab_guid: String,
    oidc_provider_id: String,
    user_group_id: String,
    device_group_id: String,
    totp_recovery_code: String,
}

async fn seed_pre_backup_state(store: &Store) -> SeededDrFixture {
    store.migrate().await.expect("source migrate");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("init master-key canary");

    let operator = store
        .create_user(CreateUserInput {
            username: "dr_operator".to_owned(),
            email: Some("dr@fixture.invalid".to_owned()),
            display_name: Some("DR Operator".to_owned()),
            password_hash: Some(hash_password("DrOperator!Strong2026").unwrap()),
            role: "user".to_owned(),
            note: Some("Pre-backup historical user".to_owned()),
        })
        .await
        .expect("create dr_operator");

    let viewer = store
        .create_user(CreateUserInput {
            username: "dr_viewer".to_owned(),
            email: Some("viewer@fixture.invalid".to_owned()),
            display_name: Some("DR Viewer".to_owned()),
            password_hash: None,
            role: "user".to_owned(),
            note: Some("Pre-backup ACL viewer".to_owned()),
        })
        .await
        .expect("create dr_viewer");

    let _ = store
        .register_peer_pk(PeerRecord {
            peer_id: HISTORICAL_PEER_ID.to_owned(),
            binding: None,
            hw_uuid: b"hw-dr-historical-777".to_vec(),
            pk: HISTORICAL_PK.to_vec(),
            last_ip: "198.51.100.77".to_owned(),
            updated_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .expect("register historical device");

    let personal_ab_guid = store
        .get_or_create_personal_ab(&operator)
        .await
        .expect("create personal address book");

    store
        .add_ab_tag(
            &operator,
            &personal_ab_guid,
            HISTORICAL_TAG_NAME,
            HISTORICAL_TAG_COLOR,
        )
        .await
        .expect("add historical address book tag");

    store
        .add_ab_peer(
            &operator,
            &personal_ab_guid,
            AddAbPeerInput {
                peer_id: HISTORICAL_PEER_ID.to_owned(),
                alias: Some("Historical Vault Host".to_owned()),
                username: Some("ops".to_owned()),
                hostname: Some("vault-node-01".to_owned()),
                platform: Some("Linux".to_owned()),
                password_plain: Some(HISTORICAL_SECRET_PLAINTEXT.to_owned()),
                password_hash: None,
                force_always_relay: true,
                rdp_port: None,
                rdp_username: None,
                note: Some("Encrypted historical sample".to_owned()),
                tags: vec![HISTORICAL_TAG_NAME.to_owned()],
            },
        )
        .await
        .expect("add encrypted historical address-book peer");

    // Seed a shared address book + ACL rule granting `dr_viewer` read-only access (rule = 1)
    let shared_ab_uuid = Uuid::now_v7();
    let rule_uuid = Uuid::now_v7();
    let shared_ab_guid = shared_ab_uuid.to_string();
    match store {
        Store::Sqlite(sq) => {
            let now_ms = cinder_core::to_unix_timestamp_millis(time::OffsetDateTime::now_utc());
            sqlx::query(
                "INSERT INTO address_books (id, kind, owner_user_id, name, note, created_at, updated_at)
                 VALUES (?, 'shared', ?, 'DR Shared Fleet', 'ACL backup check', ?, ?)",
            )
            .bind(&shared_ab_guid)
            .bind(&operator.id)
            .bind(now_ms)
            .bind(now_ms)
            .execute(sq.write_pool())
            .await
            .expect("insert sqlite shared address book");

            sqlx::query(
                "INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule)
                 VALUES (?, ?, 'user', ?, 1)",
            )
            .bind(rule_uuid.to_string())
            .bind(&shared_ab_guid)
            .bind(&viewer.id)
            .execute(sq.write_pool())
            .await
            .expect("insert sqlite address book ACL rule");
        }
        Store::Postgres(pg) => {
            let now = time::OffsetDateTime::now_utc();
            let op_uid = Uuid::parse_str(&operator.id).expect("operator uuid");
            let vw_uid = Uuid::parse_str(&viewer.id).expect("viewer uuid");
            sqlx::query(
                "INSERT INTO address_books (id, kind, owner_user_id, name, note, created_at, updated_at)
                 VALUES ($1, 'shared', $2, 'DR Shared Fleet', 'ACL backup check', $3, $4)",
            )
            .bind(shared_ab_uuid)
            .bind(op_uid)
            .bind(now)
            .bind(now)
            .execute(pg.pool())
            .await
            .expect("insert postgres shared address book");

            sqlx::query(
                "INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule)
                 VALUES ($1, $2, 'user', $3, 1)",
            )
            .bind(rule_uuid)
            .bind(shared_ab_uuid)
            .bind(vw_uid)
            .execute(pg.pool())
            .await
            .expect("insert postgres address book ACL rule");
        }
    }

    // Seed connection audit + security audit rows
    let recorded = store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: HISTORICAL_PEER_ID.to_owned(),
            target_hw_uuid: Some(b"hw-dr-historical-777".to_vec()),
            conn_id: Some(HISTORICAL_CONN_ID.to_owned()),
            session_id: None,
            client_nonce: Some("dr-nonce-001".to_owned()),
            conn_type: Some(0),
            action: Some("new".to_owned()),
            source_peer_id: Some("999000111".to_owned()),
            source_name: Some("ops-workstation".to_owned()),
            source_ip: Some("203.0.113.55".to_owned()),
            info_json: Some("{\"dr\":true}".to_owned()),
        })
        .await
        .expect("record historical conn audit");
    assert!(recorded);

    store
        .record_security_audit(SecurityAuditInput {
            event_type: HISTORICAL_SEC_EVENT,
            actor_user_id: Some(&operator.id),
            actor_username: Some(&operator.username),
            actor_ip: Some("203.0.113.55"),
            target_type: Some("device"),
            target_id: Some(HISTORICAL_PEER_ID),
            metadata_json: Some("{\"drill\":\"backup_restore\"}"),
        })
        .await
        .expect("record historical security audit");

    // N07: Seed P2 encrypted secrets (TOTP seed + recovery codes, OIDC client secret,
    // PKCE verifier), user/device groups + ACLs, and system_settings.
    store
        .ensure_default_system_settings()
        .await
        .expect("ensure default system settings");
    store
        .update_system_settings_audited(
            &[
                ("admission.policy_mode".to_owned(), json!("strict_acl")),
                ("audit.retention_days".to_owned(), json!(90)),
                (
                    "auth.password_policy".to_owned(),
                    json!({
                        "min_length": 14,
                        "max_length": 128,
                        "min_char_classes": 4,
                        "forbid_username": true,
                        "reject_common_passwords": true
                    }),
                ),
            ],
            None,
            None,
            None,
        )
        .await
        .expect("update P2 system settings");

    // Enroll TOTP on `operator` (writes encrypted `totp_secret_enc` & `totp_recovery_codes_enc`)
    let totp_setup_id = Uuid::now_v7().to_string();
    store
        .begin_totp_setup(
            &operator.id,
            operator.token_version,
            &totp_setup_id,
            DR_TOTP_SECRET_BASE32,
            OffsetDateTime::now_utc() + TimeDuration::minutes(10),
        )
        .await
        .expect("begin TOTP setup");
    let totp_raw = base32_decode(DR_TOTP_SECRET_BASE32).expect("decode DR TOTP base32");
    let totp_code = totp_code_at_step(&totp_raw, OffsetDateTime::now_utc().unix_timestamp() / 30);
    let (_totp_sess, recovery_codes) = store
        .confirm_totp_setup(ConfirmTotpSetupInput {
            user_id: operator.id.clone(),
            expected_token_version: operator.token_version,
            setup_id: totp_setup_id,
            totp_code,
            new_refresh_token_hash: hash_token_sha256("dr-totp-confirm-refresh"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(7),
            current_session_oid: None,
            current_session_fid: None,
            actor_ip: Some("203.0.113.55".to_owned()),
        })
        .await
        .expect("confirm TOTP setup");
    assert!(!recovery_codes.is_empty());

    // Create OIDC provider (encrypted `client_secret_enc`) + pending session (encrypted `pkce_verifier_enc`)
    let oidc_provider = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "DR Corp SSO".to_owned(),
                issuer_url: "https://idp.dr-drill.invalid".to_owned(),
                client_id: "dr-client-id".to_owned(),
                client_secret: DR_OIDC_CLIENT_SECRET.to_owned(),
                token_endpoint_auth_method: Some("client_secret_basic".to_owned()),
                scopes: Some("openid email profile".to_owned()),
                auto_register: false,
                is_enabled: true,
            },
            None,
        )
        .await
        .expect("create DR OIDC provider");

    store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash: hash_token_sha256("dr-pending-oidc-code"),
            provider_id: oidc_provider.id.clone(),
            state: DR_OIDC_STATE.to_owned(),
            nonce: "dr-pending-oidc-nonce".to_owned(),
            pkce_verifier_plain: DR_PKCE_VERIFIER.to_owned(),
            flow_purpose: "web_login".to_owned(),
            browser_nonce_hash: Some(hash_token_sha256("dr-browser-nonce")),
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            link_user_id: None,
            link_expected_token_version: None,
            link_refresh_family_id: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::hours(1),
        })
        .await
        .expect("create DR pending OIDC auth session");

    // Seed P2 user group, membership, device group, and device group ACL
    let user_group = store
        .create_user_group("DR Ops Group", Some("P2 group backup drill"), None)
        .await
        .expect("create DR user group");
    assert!(
        store
            .add_user_group_member(&user_group.id, &viewer.id, None)
            .await
            .expect("add viewer to DR user group")
    );
    let device_group = store
        .create_device_group("DR Prod Fleet", Some("P2 device group backup drill"), None)
        .await
        .expect("create DR device group");
    store
        .upsert_device_group_acl(&device_group.id, "user_group", &user_group.id, "full", None)
        .await
        .expect("upsert DR device group ACL");

    SeededDrFixture {
        personal_ab_guid,
        shared_ab_guid,
        oidc_provider_id: oidc_provider.id,
        user_group_id: user_group.id,
        device_group_id: device_group.id,
        totp_recovery_code: recovery_codes[0].clone(),
    }
}

async fn verify_clean_restored_node(
    dst_dir: &std::path::Path,
    restored_db_url: &str,
    expected_keys: &ServerKeys,
    fixture: &SeededDrFixture,
    engine: &str,
    method: &str,
) {
    let expected_pub_key_b64 = expected_keys.public_key_base64();
    let expected_verifying_key = expected_keys.verifying_key();

    // 1. Restored ServerKeys match expected public key and preserve existing client trust
    let (restored_keys, keys_created) =
        ServerKeys::load_or_generate(dst_dir).expect("load restored server keys");
    assert!(
        !keys_created,
        "clean restored node must load restored id_ed25519 instead of generating a new keypair"
    );
    assert_eq!(
        restored_keys.public_key_base64(),
        expected_pub_key_b64,
        "restored node public key must match pre-backup public key"
    );
    let fresh_sig = sign_id_pk(HISTORICAL_PEER_ID, &HISTORICAL_PK, &restored_keys);
    let verified = verify_id_pk(&fresh_sig, &expected_verifying_key)
        .expect("existing client with pre-backup public key must trust restored node signatures");
    assert_eq!(verified.id, HISTORICAL_PEER_ID);
    assert_eq!(verified.pk.as_ref(), &HISTORICAL_PK);

    // 2. Restored MasterKey loads without auto-generation & passes read-only canary verification
    let (restored_mk, mk_created) = MasterKey::load_or_generate_checked(None, dst_dir, false)
        .expect("load restored master key");
    assert!(!mk_created);
    let restored_env = restored_mk.db_envelope().expect("restored db envelope");

    let readonly_status =
        Store::verify_master_key_canary_readonly(restored_db_url, Some(&restored_env))
            .await
            .expect("readonly canary check");
    assert_eq!(
        readonly_status,
        CanaryCheckStatus::Verified,
        "restored DB canary must verify cleanly with restored master.key"
    );

    // Negative fail-closed check: wrong MasterKey MUST fail with Mismatch
    let wrong_env = MasterKey::generate().db_envelope().unwrap();
    let wrong_status = Store::verify_master_key_canary_readonly(restored_db_url, Some(&wrong_env))
        .await
        .expect("readonly wrong-key check");
    assert!(
        matches!(wrong_status, CanaryCheckStatus::Mismatch(_)),
        "wrong master key must fail closed with Mismatch, got {wrong_status:?}"
    );

    // 3. Connect restored Store, verify `_sqlx_migrations` survived before idempotent migrate()
    let store = Store::connect(restored_db_url, restored_env)
        .await
        .expect("connect restored store");
    let migrations_before: i64 = match &store {
        Store::Sqlite(sq) => sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(sq.read_pool())
            .await
            .expect("query sqlite _sqlx_migrations"),
        Store::Postgres(pg) => sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(pg.pool())
            .await
            .expect("query postgres _sqlx_migrations"),
    };
    assert!(
        migrations_before >= 1,
        "_sqlx_migrations history must survive restore intact before running migrate()"
    );
    store.migrate().await.expect("restored idempotent migrate");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("restored canary check");

    // 4. Verify historical device, tags, ACLs, audits, and ciphertext decryption
    let dev = store
        .get_device_by_peer_id(HISTORICAL_PEER_ID)
        .await
        .expect("query historical device")
        .expect("historical device must survive restore");
    assert_eq!(dev.pk.as_deref(), Some(HISTORICAL_PK.as_slice()));
    assert_eq!(dev.peer_id_binding_version, 1);

    let operator = store
        .get_user_by_username("dr_operator")
        .await
        .expect("query dr_operator")
        .expect("dr_operator must survive restore");
    let viewer = store
        .get_user_by_username("dr_viewer")
        .await
        .expect("query dr_viewer")
        .expect("dr_viewer must survive restore");

    let tags = store
        .list_ab_tags(&operator, &fixture.personal_ab_guid)
        .await
        .expect("list restored address book tags");
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].name, HISTORICAL_TAG_NAME);
    assert_eq!(tags[0].color, HISTORICAL_TAG_COLOR);

    let peers = store
        .list_ab_peers(&operator, &fixture.personal_ab_guid, 1, 10)
        .await
        .expect("list restored address book peers");
    assert_eq!(peers.total, 1);
    assert_eq!(peers.data.len(), 1);
    assert_eq!(peers.data[0].peer_id, HISTORICAL_PEER_ID);
    assert_eq!(
        peers.data[0].password, HISTORICAL_SECRET_PLAINTEXT,
        "historical encrypted password_enc must decrypt to exact pre-backup plaintext"
    );
    assert_eq!(peers.data[0].tags, vec![HISTORICAL_TAG_NAME.to_owned()]);
    assert!(peers.data[0].force_always_relay);

    let acl_rule = store
        .authorize_ab_access(&viewer, &fixture.shared_ab_guid)
        .await
        .expect("dr_viewer ACL rule on shared address book must survive restore");
    assert_eq!(acl_rule, 1);

    let conn_audits = store
        .list_conn_audits(Some(HISTORICAL_PEER_ID), 10)
        .await
        .expect("list restored connection audits");
    assert_eq!(conn_audits.len(), 1);
    assert_eq!(conn_audits[0].conn_id.as_deref(), Some(HISTORICAL_CONN_ID));

    let sec_audits = store
        .list_security_audits(Some(HISTORICAL_SEC_EVENT), 10)
        .await
        .expect("list restored security audits");
    assert_eq!(sec_audits.len(), 1);
    assert_eq!(sec_audits[0].event_type, HISTORICAL_SEC_EVENT);

    // 5. N07: Verify P2 ciphertexts (TOTP seed, OIDC client secret, PKCE verifier),
    //    user/device groups, ACLs, and system_settings survived restore and decrypt cleanly.
    assert!(
        operator.totp_enabled,
        "restored operator must retain totp_enabled = true"
    );
    let mfa_ch_hash = hash_token_sha256("dr-restored-totp-verify");
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebMfa,
            token_hash: mfa_ch_hash.clone(),
            user_id: operator.id.clone(),
            expected_token_version: operator.token_version,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .expect("create restored MFA verify challenge");
    let totp_raw = base32_decode(DR_TOTP_SECRET_BASE32).expect("decode DR TOTP base32");
    let live_totp = totp_code_at_step(
        &totp_raw,
        OffsetDateTime::now_utc().unix_timestamp() / 30 + 1,
    );
    let mfa_out = store
        .verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: mfa_ch_hash,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: live_totp,
            allow_recovery_code: false,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: Some("203.0.113.55".to_owned()),
        })
        .await
        .expect("verify restored TOTP seed decryption");
    assert!(
        matches!(mfa_out, MfaVerifyOutcome::Verified { .. }),
        "restored encrypted TOTP seed must decrypt and validate live code, got {mfa_out:?}"
    );

    // M06: Also verify encrypted `totp_recovery_codes_enc` decrypts and redeems cleanly after restore.
    let rec_ch_hash = hash_token_sha256("dr-restored-recovery-verify");
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebMfa,
            token_hash: rec_ch_hash.clone(),
            user_id: operator.id.clone(),
            expected_token_version: operator.token_version,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .expect("create restored recovery-code verify challenge");
    let rec_out = store
        .verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: rec_ch_hash,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: fixture.totp_recovery_code.clone(),
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: Some("203.0.113.55".to_owned()),
        })
        .await
        .expect("verify restored TOTP recovery code decryption");
    assert!(
        matches!(
            rec_out,
            MfaVerifyOutcome::Verified {
                used_recovery_code: true,
                ..
            }
        ),
        "restored encrypted TOTP recovery codes must decrypt and redeem cleanly, got {rec_out:?}"
    );

    let restored_oidc = store
        .get_oidc_provider_with_secret(&fixture.oidc_provider_id)
        .await
        .expect("query restored OIDC provider")
        .expect("OIDC provider must survive restore");
    assert_eq!(
        restored_oidc.client_secret, DR_OIDC_CLIENT_SECRET,
        "restored OIDC client_secret_enc must decrypt to exact pre-backup plaintext"
    );

    let restored_oidc_sess = store
        .get_pending_oidc_session_by_state(DR_OIDC_STATE, &["web_login"])
        .await
        .expect("query restored pending OIDC session")
        .expect("pending OIDC session must survive restore");
    assert_eq!(
        restored_oidc_sess.pkce_verifier_plain, DR_PKCE_VERIFIER,
        "restored PKCE verifier must decrypt to exact pre-backup plaintext"
    );

    let members = store
        .list_user_group_members(&fixture.user_group_id)
        .await
        .expect("list restored user group members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].user_id, viewer.id);

    let acls = store
        .list_device_group_acls(&fixture.device_group_id)
        .await
        .expect("list restored device group ACLs");
    assert_eq!(acls.len(), 1);
    assert_eq!(acls[0].principal_type, "user_group");
    assert_eq!(acls[0].principal_id, fixture.user_group_id);
    assert_eq!(acls[0].permission, "full");

    let settings = store
        .get_system_settings_whitelisted(&[
            "admission.policy_mode",
            "audit.retention_days",
            "auth.password_policy",
        ])
        .await
        .expect("read restored system_settings");
    assert_eq!(
        settings
            .get("admission.policy_mode")
            .and_then(|v| v.as_str()),
        Some("strict_acl")
    );
    assert_eq!(
        settings
            .get("audit.retention_days")
            .and_then(|v| v.as_i64()),
        Some(90)
    );
    assert_eq!(
        settings
            .get("auth.password_policy")
            .and_then(|v| v.get("min_length"))
            .and_then(|v| v.as_u64()),
        Some(14)
    );

    store.close().await;
    eprintln!(
        "[BACKUP-RESTORE DRILL] PASS engine={engine} method={method} migrations={migrations_before} pub_key={expected_pub_key_b64} canary=Verified acl=1 tags=1 conn_audits=1 sec_audits=1 p2_secrets_decrypted=true p2_groups_acls_settings=true client_trust_preserved=true wrong_key_rejected=true"
    );
}

fn replace_pg_url_database(base_url: &str, new_db: &str) -> String {
    let (without_query, query_suffix) = match base_url.split_once('?') {
        Some((head, q)) => (head, format!("?{q}")),
        None => (base_url, String::new()),
    };
    let scheme_end = without_query
        .find("://")
        .map(|i| i + 3)
        .expect("valid postgres URL with ://");
    let slash_idx = without_query[scheme_end..]
        .find('/')
        .map(|i| scheme_end + i)
        .unwrap_or(without_query.len());
    format!("{}/{new_db}{query_suffix}", &without_query[..slash_idx])
}

#[tokio::test]
async fn sqlite_isolated_clean_node_backup_and_restore_drill() {
    let src_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();

    // --- Source node ---
    let (src_keys, keys_created) = ServerKeys::load_or_generate(src_dir.path()).unwrap();
    assert!(keys_created);

    let (src_mk, mk_created) = MasterKey::load_or_generate(None, src_dir.path()).unwrap();
    assert!(mk_created);
    let src_db_path = src_dir.path().join("cinderdesk.db");
    let src_store = Store::connect_sqlite_file(&src_db_path, src_mk.db_envelope().unwrap())
        .await
        .unwrap();
    let fixture = seed_pre_backup_state(&src_store).await;

    // Confirm historical password is stored as ciphertext (not plaintext) in SQLite before backup
    let (raw_enc,): (String,) =
        sqlx::query_as("SELECT password_enc FROM address_book_peers WHERE peer_id = ?")
            .bind(HISTORICAL_PEER_ID)
            .fetch_one(src_store.as_sqlite().unwrap().read_pool())
            .await
            .unwrap();
    assert!(
        !raw_enc.contains(HISTORICAL_SECRET_PLAINTEXT),
        "password_enc on disk must be ciphertext, never plaintext"
    );

    // Perform real SQLite hot backup (`VACUUM INTO`, matching README runbook) + key bundle backup
    let backup_db_path = backup_dir.path().join("cinderdesk.db");
    let backup_sql = format!(
        "VACUUM INTO '{}'",
        backup_db_path.to_str().unwrap().replace('\'', "''")
    );
    sqlx::query(sqlx::AssertSqlSafe(backup_sql))
        .execute(src_store.as_sqlite().unwrap().write_pool())
        .await
        .expect("SQLite VACUUM INTO hot backup");
    src_store.close().await;

    for fname in ["id_ed25519", "id_ed25519.pub", "master.key"] {
        std::fs::copy(src_dir.path().join(fname), backup_dir.path().join(fname)).unwrap();
    }

    // Destroy source directory before restore to prove restore only uses backup artifacts
    drop(src_dir);

    // --- Clean isolated target node ---
    let dst_db_path = dst_dir.path().join("cinderdesk.db");
    std::fs::copy(&backup_db_path, &dst_db_path).unwrap();
    for fname in ["id_ed25519", "id_ed25519.pub", "master.key"] {
        std::fs::copy(backup_dir.path().join(fname), dst_dir.path().join(fname)).unwrap();
    }

    verify_clean_restored_node(
        dst_dir.path(),
        dst_db_path.to_str().unwrap(),
        &src_keys,
        &fixture,
        "sqlite",
        "vacuum_into+drop_src",
    )
    .await;
}

#[tokio::test]
async fn postgres_isolated_clean_node_backup_and_restore_drill() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!(
                "CI requires CINDER_TEST_POSTGRES_URL so postgres_isolated_clean_node_backup_and_restore_drill never skips"
            );
        }
        eprintln!(
            "skipping postgres_isolated_clean_node_backup_and_restore_drill: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };

    let src_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();

    let suffix = Uuid::now_v7().simple().to_string();
    let src_db = format!("cinder_dr_src_{suffix}");
    let dst_db = format!("cinder_dr_dst_{suffix}");
    let src_url = replace_pg_url_database(&base_pg_url, &src_db);
    let dst_url = replace_pg_url_database(&base_pg_url, &dst_db);

    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_pg_url)
        .await
        .expect("connect PG admin");

    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {src_db}")))
        .execute(&admin_pool)
        .await
        .expect("create isolated source PG database");

    // --- Source PG node ---
    let (src_keys, _) = ServerKeys::load_or_generate(src_dir.path()).unwrap();
    let (src_mk, _) = MasterKey::load_or_generate(None, src_dir.path()).unwrap();

    let src_store = Store::connect_postgres(&src_url, src_mk.db_envelope().unwrap())
        .await
        .expect("connect PG src store");
    let fixture = seed_pre_backup_state(&src_store).await;

    // Confirm ciphertext on PG before pg_dump
    let (raw_enc,): (String,) =
        sqlx::query_as("SELECT password_enc FROM address_book_peers WHERE peer_id = $1")
            .bind(HISTORICAL_PEER_ID)
            .fetch_one(src_store.as_postgres().unwrap().pool())
            .await
            .unwrap();
    assert!(
        !raw_enc.contains(HISTORICAL_SECRET_PLAINTEXT),
        "PG password_enc must be ciphertext before pg_dump"
    );
    src_store.close().await;

    // 1. Export standalone backup artifact using real `pg_dump --format=custom` (matching README runbook)
    let dump_path = backup_dir.path().join("cinderdesk_pg16.dump");
    let dump_out = Command::new("pg_dump")
        .arg("--format=custom")
        .arg("--no-owner")
        .arg("--no-privileges")
        .arg("--file")
        .arg(&dump_path)
        .arg(&src_url)
        .output()
        .expect("execute pg_dump (install matching PostgreSQL 16 client)");
    assert!(
        dump_out.status.success(),
        "pg_dump failed (status={}): stdout={} stderr={}",
        dump_out.status,
        String::from_utf8_lossy(&dump_out.stdout),
        String::from_utf8_lossy(&dump_out.stderr),
    );

    // Inspect custom dump catalog & decoded SQL stream to verify schema/migrations and zero plaintext secret
    let list_out = Command::new("pg_restore")
        .arg("--list")
        .arg(&dump_path)
        .output()
        .expect("execute pg_restore --list");
    assert!(
        list_out.status.success(),
        "pg_restore --list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let toc = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        toc.contains("_sqlx_migrations"),
        "pg_dump archive must include _sqlx_migrations history"
    );
    assert!(
        toc.contains("address_book_rules") && toc.contains("address_book_tags"),
        "pg_dump archive must include ACLs and tags schema/data"
    );
    let sql_preview = Command::new("pg_restore")
        .arg("--no-owner")
        .arg("--no-privileges")
        .arg("--file=-")
        .arg(&dump_path)
        .output()
        .expect("decode pg_dump archive to SQL for plaintext check");
    assert!(sql_preview.status.success());
    let decoded_sql = String::from_utf8_lossy(&sql_preview.stdout);
    assert!(
        !decoded_sql.contains(HISTORICAL_SECRET_PLAINTEXT),
        "pg_dump archive must NEVER contain plaintext historical password"
    );
    assert!(
        !decoded_sql.contains(DR_TOTP_SECRET_BASE32),
        "pg_dump archive must NEVER contain plaintext TOTP seed"
    );
    assert!(
        !decoded_sql.contains(DR_OIDC_CLIENT_SECRET),
        "pg_dump archive must NEVER contain plaintext OIDC client secret"
    );
    assert!(
        !decoded_sql.contains(DR_PKCE_VERIFIER),
        "pg_dump archive must NEVER contain plaintext PKCE verifier"
    );
    assert!(
        !decoded_sql.contains(&fixture.totp_recovery_code),
        "pg_dump archive must NEVER contain plaintext TOTP recovery code"
    );

    for fname in ["id_ed25519", "id_ed25519.pub", "master.key"] {
        std::fs::copy(src_dir.path().join(fname), backup_dir.path().join(fname)).unwrap();
    }

    // 2. Completely DROP source database & source key directory BEFORE restoring so clean-node
    //    recovery is guaranteed to read ONLY from the standalone backup artifacts!
    drop(src_dir);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {src_db} WITH (FORCE)"
    )))
    .execute(&admin_pool)
    .await
    .expect("drop source PG database before restore");

    // 3. Create brand-new BLANK target database and restore solely via `pg_restore` + backed-up keys
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {dst_db}")))
        .execute(&admin_pool)
        .await
        .expect("create blank target PG database");

    let restore_out = Command::new("pg_restore")
        .arg("--no-owner")
        .arg("--no-privileges")
        .arg("--exit-on-error")
        .arg("--dbname")
        .arg(&dst_url)
        .arg(&dump_path)
        .output()
        .expect("execute pg_restore (install matching PostgreSQL 16 client)");
    assert!(
        restore_out.status.success(),
        "pg_restore failed (status={}): stdout={} stderr={}",
        restore_out.status,
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr),
    );

    for fname in ["id_ed25519", "id_ed25519.pub", "master.key"] {
        std::fs::copy(backup_dir.path().join(fname), dst_dir.path().join(fname)).unwrap();
    }

    // 4. Verify clean restored PG node
    verify_clean_restored_node(
        dst_dir.path(),
        &dst_url,
        &src_keys,
        &fixture,
        "postgres",
        "pg_dump_custom+drop_src_db+pg_restore_blank_db",
    )
    .await;

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {dst_db} WITH (FORCE)"
    )))
    .execute(&admin_pool)
    .await
    .expect("drop target DR database");
    admin_pool.close().await;
}
