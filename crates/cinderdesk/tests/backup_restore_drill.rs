//! Isolated clean-node Backup & Restore Disaster Recovery Drill (SQLite + PostgreSQL 16).
//!
//! Verifies end-to-end backup and clean-node restore of the same batch of database + keys:
//! 1. Restored node presents the exact pre-backup Ed25519 public key (`id_ed25519`).
//! 2. Existing clients retain cryptographic trust (`verify_id_pk` against pre-backup verifying key).
//! 3. Stored `master.key` canary verifies cleanly (`CanaryCheckStatus::Verified`).
//! 4. Historical AEAD-encrypted credential (`address_book_peers.password_enc`) decrypts to exact
//!    pre-backup plaintext (and is confirmed non-plaintext on disk).
//! 5. Opening the restored database with a wrong `MasterKey` fails closed (`Mismatch`).

use cinder_core::{MasterKey, PeerRecord, PeerStore, ServerKeys};
use cinder_proto::{sign_id_pk, verify_id_pk};
use cinder_store::{AddAbPeerInput, CanaryCheckStatus, CreateUserInput, Store};
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use uuid::Uuid;

const HISTORICAL_PEER_ID: &str = "880000777";
const HISTORICAL_PK: [u8; 32] = [0x7Au8; 32];
const HISTORICAL_SECRET_PLAINTEXT: &str = "Dr-Historical-Secret-Ciphertext-v0.1!";

async fn seed_pre_backup_state(store: &Store) -> String {
    store.migrate().await.expect("source migrate");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("init master-key canary");

    let user = store
        .create_user(CreateUserInput {
            username: "dr_operator".to_owned(),
            email: Some("dr@fixture.invalid".to_owned()),
            display_name: Some("DR Operator".to_owned()),
            password_hash: None,
            role: "user".to_owned(),
            note: Some("Pre-backup historical user".to_owned()),
        })
        .await
        .expect("create dr_operator");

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

    let ab_guid = store
        .get_or_create_personal_ab(&user)
        .await
        .expect("create personal address book");

    store
        .add_ab_peer(
            &user,
            &ab_guid,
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
                tags: Vec::new(),
            },
        )
        .await
        .expect("add encrypted historical address-book peer");

    ab_guid
}

async fn verify_clean_restored_node(
    dst_dir: &std::path::Path,
    restored_db_url: &str,
    expected_keys: &ServerKeys,
    ab_guid: &str,
    engine: &str,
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

    // 3. Connect restored Store, verify migration & canary, verify historical device & ciphertext
    let store = Store::connect(restored_db_url, restored_env)
        .await
        .expect("connect restored store");
    store.migrate().await.expect("restored migrate");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("restored canary check");

    let dev = store
        .get_device_by_peer_id(HISTORICAL_PEER_ID)
        .await
        .expect("query historical device")
        .expect("historical device must survive restore");
    assert_eq!(dev.pk.as_deref(), Some(HISTORICAL_PK.as_slice()));
    assert_eq!(dev.peer_id_binding_version, 1);

    let user = store
        .get_user_by_username("dr_operator")
        .await
        .expect("query dr_operator")
        .expect("dr_operator must survive restore");
    let peers = store
        .list_ab_peers(&user, ab_guid, 1, 10)
        .await
        .expect("list restored address book peers");
    assert_eq!(peers.total, 1);
    assert_eq!(peers.data.len(), 1);
    assert_eq!(peers.data[0].peer_id, HISTORICAL_PEER_ID);
    assert_eq!(
        peers.data[0].password, HISTORICAL_SECRET_PLAINTEXT,
        "historical encrypted password_enc must decrypt to exact pre-backup plaintext"
    );
    assert!(peers.data[0].force_always_relay);

    store.close().await;
    eprintln!(
        "[BACKUP-RESTORE DRILL] PASS engine={engine} pub_key={expected_pub_key_b64} canary=Verified historical_ciphertext_decrypted=true client_trust_preserved=true wrong_key_rejected=true"
    );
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
    let ab_guid = seed_pre_backup_state(&src_store).await;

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
        &ab_guid,
        "sqlite",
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
    let dst_dir = TempDir::new().unwrap();
    let src_schema = format!("cinder_dr_src_{}", Uuid::now_v7().simple());
    let dst_schema = format!("cinder_dr_dst_{}", Uuid::now_v7().simple());

    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_pg_url)
        .await
        .expect("connect PG admin");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {src_schema}")))
        .execute(&admin_pool)
        .await
        .expect("create src schema");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {dst_schema}")))
        .execute(&admin_pool)
        .await
        .expect("create dst schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let src_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{src_schema}");
    let dst_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{dst_schema}");

    // --- Source PG node ---
    let (src_keys, _) = ServerKeys::load_or_generate(src_dir.path()).unwrap();
    let (src_mk, _) = MasterKey::load_or_generate(None, src_dir.path()).unwrap();

    let src_store = Store::connect_postgres(&src_url, src_mk.db_envelope().unwrap())
        .await
        .expect("connect PG src store");
    let ab_guid = seed_pre_backup_state(&src_store).await;

    // Confirm ciphertext on PG before backup
    let (raw_enc,): (String,) =
        sqlx::query_as("SELECT password_enc FROM address_book_peers WHERE peer_id = $1")
            .bind(HISTORICAL_PEER_ID)
            .fetch_one(src_store.as_postgres().unwrap().pool())
            .await
            .unwrap();
    assert!(!raw_enc.contains(HISTORICAL_SECRET_PLAINTEXT));
    src_store.close().await;

    // Simulate clean-node PG backup & restore: initialize dst schema & copy exact table rows from src
    let dst_seed = Store::connect_postgres(&dst_url, src_mk.db_envelope().unwrap())
        .await
        .expect("connect PG dst schema");
    dst_seed.migrate().await.expect("initialize dst schema");
    dst_seed.close().await;

    for table in [
        "system_settings",
        "users",
        "devices",
        "address_books",
        "address_book_peers",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {dst_schema}.{table} SELECT * FROM {src_schema}.{table}"
        )))
        .execute(&admin_pool)
        .await
        .unwrap_or_else(|e| panic!("restore PG table {table}: {e}"));
    }

    for fname in ["id_ed25519", "id_ed25519.pub", "master.key"] {
        std::fs::copy(src_dir.path().join(fname), dst_dir.path().join(fname)).unwrap();
    }

    // --- Verify clean restored PG node ---
    verify_clean_restored_node(dst_dir.path(), &dst_url, &src_keys, &ab_guid, "postgres").await;

    for schema in [&src_schema, &dst_schema] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin_pool)
            .await
            .expect("drop DR schema");
    }
    admin_pool.close().await;
}
