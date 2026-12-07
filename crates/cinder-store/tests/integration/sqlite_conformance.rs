use cinder_core::{MasterKey, hash_password};
use cinder_core::{from_unix_timestamp_millis, to_unix_timestamp_millis};
use cinder_store::sqlite::{dt_to_ms, ms_to_dt};
use cinder_store::{
    ConnAuditInput, CreateUserInput, FileAuditInput, SqliteStore, SysinfoTelemetry,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use uuid::Uuid;

async fn temp_store() -> (NamedTempFile, SqliteStore) {
    let file = NamedTempFile::new().unwrap();
    let mk = MasterKey::generate();
    let store = SqliteStore::connect_file(file.path(), mk.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    (file, store)
}

#[tokio::test]
async fn subsecond_epoch_ms_timestamps_roundtrip_precisely() {
    let (_file, store) = temp_store().await;
    let exact_ms: i64 = 1_732_089_600_123;
    let dt = from_unix_timestamp_millis(exact_ms);
    assert_eq!(dt_to_ms(dt), exact_ms);
    assert_eq!(ms_to_dt(exact_ms), dt);

    let uid = Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO users (
            id, username, username_norm, role, is_active, totp_enabled, token_version,
            created_at, updated_at
         ) VALUES (?, 'subsec', 'subsec', 'user', 1, 0, 1, ?, ?)",
    )
    .bind(&uid)
    .bind(exact_ms)
    .bind(exact_ms)
    .execute(store.write_pool())
    .await
    .unwrap();

    let fetched = store.get_user_by_id(&uid).await.unwrap().unwrap();
    assert_eq!(to_unix_timestamp_millis(fetched.created_at), exact_ms);
    assert_eq!(fetched.created_at.millisecond(), 123);
}

#[tokio::test]
async fn normalized_case_folding_rejects_ascii_and_unicode_duplicates() {
    let (_file, store) = temp_store().await;

    store
        .create_user(CreateUserInput {
            username: "I".to_owned(),
            email: Some("Ärger@Example.COM".to_owned()),
            display_name: None,
            password_hash: Some(hash_password("pw1").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // ASCII I vs i rejected
    let dup_ascii = store
        .create_user(CreateUserInput {
            username: "i".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await;
    assert!(matches!(
        dup_ascii,
        Err(cinder_store::StoreError::Conflict(_))
    ));

    // Unicode Ä vs ä in email rejected
    let dup_unicode_email = store
        .create_user(CreateUserInput {
            username: "other".to_owned(),
            email: Some("ärger@example.com".to_owned()),
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await;
    assert!(matches!(
        dup_unicode_email,
        Err(cinder_store::StoreError::Conflict(_))
    ));

    // Unicode Ä vs ä in username rejected
    store
        .create_user(CreateUserInput {
            username: "Ärger".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let dup_unicode_user = store
        .create_user(CreateUserInput {
            username: "ärger".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await;
    assert!(matches!(
        dup_unicode_user,
        Err(cinder_store::StoreError::Conflict(_))
    ));
}

#[tokio::test]
async fn sqlite_constraints_reject_duplicate_everyone_rule_and_cross_ab_tagging() {
    let (_file, store) = temp_store().await;
    let now = dt_to_ms(OffsetDateTime::now_utc());
    let ab1 = Uuid::now_v7().to_string();
    let ab2 = Uuid::now_v7().to_string();

    for (ab_id, name) in [(&ab1, "Shared-1"), (&ab2, "Shared-2")] {
        sqlx::query(
            "INSERT INTO address_books (id, kind, name, created_at, updated_at)
             VALUES (?, 'shared', ?, ?, ?)",
        )
        .bind(ab_id)
        .bind(name)
        .bind(now)
        .bind(now)
        .execute(store.write_pool())
        .await
        .unwrap();
    }

    // First 'everyone' rule succeeds; second 'everyone' rule on same AB MUST fail partial unique index!
    sqlx::query(
        "INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule)
         VALUES (?, ?, 'everyone', NULL, 1)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(&ab1)
    .execute(store.write_pool())
    .await
    .unwrap();

    let dup_everyone = sqlx::query(
        "INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule)
         VALUES (?, ?, 'everyone', NULL, 2)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(&ab1)
    .execute(store.write_pool())
    .await;
    assert!(
        dup_everyone.is_err(),
        "duplicate everyone rule must be rejected by partial unique index"
    );

    // Cross-AB tagging: peer belongs to ab1, tag belongs to ab2 -> MUST fail composite FK!
    let peer_row_id = Uuid::now_v7().to_string();
    let tag_in_ab2_id = Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO address_book_peers (id, ab_id, peer_id, created_at, updated_at)
         VALUES (?, ?, '200000001', ?, ?)",
    )
    .bind(&peer_row_id)
    .bind(&ab1)
    .bind(now)
    .bind(now)
    .execute(store.write_pool())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO address_book_tags (id, ab_id, name, color, created_at)
         VALUES (?, ?, 'foreign-tag', 4280391411, ?)",
    )
    .bind(&tag_in_ab2_id)
    .bind(&ab2)
    .bind(now)
    .execute(store.write_pool())
    .await
    .unwrap();

    let cross_tag = sqlx::query(
        "INSERT INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id)
         VALUES (?, ?, ?)",
    )
    .bind(&ab1)
    .bind(&peer_row_id)
    .bind(&tag_in_ab2_id)
    .execute(store.write_pool())
    .await;
    assert!(
        cross_tag.is_err(),
        "cross-AB tag association must be rejected by composite foreign key"
    );
}

#[tokio::test]
async fn unattended_sysinfo_never_overwrites_admin_ownership_or_status() {
    let (_file, store) = temp_store().await;
    let owner = store
        .create_user(CreateUserInput {
            username: "alice".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let group_id = Uuid::now_v7().to_string();
    let now = dt_to_ms(OffsetDateTime::now_utc());
    sqlx::query(
        "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at)
         VALUES (?, 'Engineering', 'engineering', ?, ?)",
    )
    .bind(&group_id)
    .bind(now)
    .bind(now)
    .execute(store.write_pool())
    .await
    .unwrap();

    // Initial telemetry creates device row without setting signaling identity (`hw_uuid`/`last_ip`)
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "500000001".to_owned(),
            hostname: Some("old-host".to_owned()),
            os_username: Some("root".to_owned()),
            platform: Some("Linux".to_owned()),
            os: Some("Linux / Debian 13".to_owned()),
            cpu: Some("x86_64".to_owned()),
            memory: Some("1GB".to_owned()),
            client_version: Some("1.5.0".to_owned()),
            mac_address: Some("aa:bb:cc:dd:ee:01".to_owned()),
            http_last_ip: Some("198.51.100.1".to_owned()),
            info_json: Some("{\"hostname\":\"old-host\"}".to_owned()),
        })
        .await
        .unwrap();

    // Admin assigns owner, group, alias, status, note
    store
        .assign_device_admin_metadata(
            "500000001",
            Some(&owner.id),
            Some(&group_id),
            Some("Prod Bastion"),
            "approved",
            Some("Managed by SecOps"),
        )
        .await
        .unwrap();

    // Signaling registers verified hw_uuid, pk, and signaling last_ip from a different egress IP (F03)
    let pk = vec![0xAB; 32];
    let reg = store
        .register_peer_pk_atomic(cinder_core::PeerRecord {
            peer_id: "500000001".to_owned(),
            binding: None,
            hw_uuid: b"hw-1".to_vec(),
            pk: pk.clone(),
            last_ip: "203.0.113.50".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    assert_eq!(reg, cinder_core::RegisterPkOutcome::Ok);

    // Subsequent unauthenticated sysinfo updates hardware/version/http_last_ip ONLY
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "500000001".to_owned(),
            hostname: Some("new-host".to_owned()),
            os_username: Some("unattended".to_owned()),
            platform: Some("Linux".to_owned()),
            os: Some("Linux / Debian 13.1".to_owned()),
            cpu: Some("x86_64".to_owned()),
            memory: Some("2GB".to_owned()),
            client_version: Some("1.5.3".to_owned()),
            mac_address: Some("aa:bb:cc:dd:ee:02".to_owned()),
            http_last_ip: Some("198.51.100.2".to_owned()),
            info_json: Some("{\"hostname\":\"new-host\"}".to_owned()),
        })
        .await
        .unwrap();

    let dev = store
        .get_device_by_peer_id("500000001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev.hostname.as_deref(), Some("new-host"));
    assert_eq!(dev.client_version.as_deref(), Some("1.5.3"));
    assert_eq!(dev.http_last_ip.as_deref(), Some("198.51.100.2"));
    assert_eq!(dev.last_ip.as_deref(), Some("203.0.113.50"));
    // Admin-controlled fields and signaling hw_uuid/pk MUST remain untouched
    assert_eq!(dev.owner_user_id.as_deref(), Some(owner.id.as_str()));
    assert_eq!(dev.device_group_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(dev.alias.as_deref(), Some("Prod Bastion"));
    assert_eq!(dev.status, "approved");
    assert_eq!(dev.note.as_deref(), Some("Managed by SecOps"));
    assert_eq!(dev.hw_uuid.as_deref(), Some(&b"hw-1"[..]));
    assert_eq!(dev.pk.as_deref(), Some(pk.as_slice()));
}

#[tokio::test]
async fn audit_unknown_conn_type_and_nonce_idempotency_across_restart() {
    let file = NamedTempFile::new().unwrap();
    let mk = MasterKey::generate();
    let env = mk.db_envelope().unwrap();

    let store1 = SqliteStore::connect_file(file.path(), env.clone())
        .await
        .unwrap();
    store1.migrate().await.unwrap();

    let inserted = store1
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "600000001".to_owned(),
            target_hw_uuid: Some(b"hw-600".to_vec()),
            conn_id: Some("42".to_owned()),
            session_id: Some("0".to_owned()),
            client_nonce: Some("nonce-early-new-1".to_owned()),
            conn_type: None, // Early action=new before login!
            action: Some("new".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: Some("203.0.113.5".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    assert!(inserted);

    let file_inserted = store1
        .record_file_audit(FileAuditInput {
            target_peer_id: "600000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("42".to_owned()),
            client_nonce: Some("file-nonce-1".to_owned()),
            source_peer_id: Some("100000009".to_owned()),
            source_ip: Some("203.0.113.5".to_owned()),
            direction: 1,
            is_file: true,
            path: "/tmp/report.pdf".to_owned(),
            files_json: Some("{\"files\":[[\"\",1024]]}".to_owned()),
        })
        .await
        .unwrap();
    assert!(file_inserted);

    // Simulate server restart by closing and reopening the SQLite file
    store1.close().await;
    let store2 = SqliteStore::connect_file(file.path(), env).await.unwrap();

    // Replaying exact same nonces after restart MUST deduplicate (return false)
    assert!(
        !store2
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "600000001".to_owned(),
                target_hw_uuid: Some(b"hw-600".to_vec()),
                conn_id: Some("42".to_owned()),
                session_id: Some("0".to_owned()),
                client_nonce: Some("nonce-early-new-1".to_owned()),
                conn_type: None,
                action: Some("new".to_owned()),
                source_peer_id: None,
                source_name: None,
                source_ip: Some("203.0.113.5".to_owned()),
                info_json: None,
            })
            .await
            .unwrap()
    );
    assert!(
        !store2
            .record_file_audit(FileAuditInput {
                target_peer_id: "600000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("42".to_owned()),
                client_nonce: Some("file-nonce-1".to_owned()),
                source_peer_id: Some("100000009".to_owned()),
                source_ip: Some("203.0.113.5".to_owned()),
                direction: 1,
                is_file: true,
                path: "/tmp/report.pdf".to_owned(),
                files_json: None,
            })
            .await
            .unwrap()
    );

    // A second legitimate event with a different nonce MUST be stored
    assert!(
        store2
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "600000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("42".to_owned()),
                session_id: Some("99".to_owned()),
                client_nonce: Some("nonce-login-2".to_owned()),
                conn_type: Some(0),
                action: None,
                source_peer_id: Some("100000009".to_owned()),
                source_name: Some("operator-pc".to_owned()),
                source_ip: Some("203.0.113.5".to_owned()),
                info_json: None,
            })
            .await
            .unwrap()
    );

    let conn_rows = store2
        .list_conn_audits(Some("600000001"), 10)
        .await
        .unwrap();
    assert_eq!(conn_rows.len(), 2);
    let early = conn_rows
        .iter()
        .find(|r| r.client_nonce.as_deref() == Some("nonce-early-new-1"))
        .unwrap();
    assert_eq!(early.conn_type, None);
    assert_eq!(early.action.as_deref(), Some("new"));
    assert_eq!(early.bytes_tx, None);

    let file_rows = store2
        .list_file_audits(Some("600000001"), 10)
        .await
        .unwrap();
    assert_eq!(file_rows.len(), 1);
    assert_eq!(file_rows[0].path, "/tmp/report.pdf");
}

#[tokio::test]
async fn import_hbbs_sqlite_is_idempotent_and_protects_conflicting_pk() {
    let (_target_file, store) = temp_store().await;

    // Create an authentic upstream hbbs db_v2.sqlite3 fixture
    let legacy_file = NamedTempFile::new().unwrap();
    let legacy_opts = SqliteConnectOptions::new()
        .filename(legacy_file.path())
        .create_if_missing(true);
    let legacy_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(legacy_opts)
        .await
        .unwrap();

    sqlx::query(
        "CREATE TABLE peer (
            guid BLOB PRIMARY KEY NOT NULL,
            id VARCHAR(100) NOT NULL,
            uuid BLOB NOT NULL,
            pk BLOB NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            user BLOB,
            status TINYINT,
            note VARCHAR(300),
            info VARCHAR(1024) NOT NULL
         )",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();

    let guid1 = Uuid::new_v4().as_bytes().to_vec();
    let pk1 = vec![0x11u8; 32];
    sqlx::query(
        "INSERT INTO peer (guid, id, uuid, pk, status, note, info)
         VALUES (?, '700000001', ?, ?, 1, 'migrated-peer', '{\"ip\":\"198.51.100.7\"}')",
    )
    .bind(&guid1)
    .bind(b"legacy-hw-uuid-1".as_slice())
    .bind(&pk1)
    .execute(&legacy_pool)
    .await
    .unwrap();

    // First import inserts 1 row
    let s1 = store
        .import_hbbs_sqlite(legacy_file.path(), false)
        .await
        .unwrap();
    assert_eq!(s1.inserted, 1);
    assert_eq!(s1.skipped_unchanged, 0);
    assert_eq!(s1.skipped_pk_conflict, 0);

    let dev = store
        .get_device_by_peer_id("700000001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev.legacy_guid.as_deref(), Some(guid1.as_slice()));
    assert_eq!(dev.pk.as_deref(), Some(pk1.as_slice()));
    assert_eq!(dev.last_ip.as_deref(), Some("198.51.100.7"));

    // Second identical import is strictly idempotent
    let s2 = store
        .import_hbbs_sqlite(legacy_file.path(), false)
        .await
        .unwrap();
    assert_eq!(s2.inserted, 0);
    assert_eq!(s2.updated, 0);
    assert_eq!(s2.skipped_unchanged, 1);

    // Mutate PK in source db_v2.sqlite3 -> default import skips & reports conflict
    let pk_new = vec![0x22u8; 32];
    sqlx::query("UPDATE peer SET pk = ? WHERE id = '700000001'")
        .bind(&pk_new)
        .execute(&legacy_pool)
        .await
        .unwrap();

    let s3 = store
        .import_hbbs_sqlite(legacy_file.path(), false)
        .await
        .unwrap();
    assert_eq!(s3.skipped_pk_conflict, 1);
    assert_eq!(s3.conflict_peer_ids, vec!["700000001"]);
    assert_eq!(
        store
            .get_device_by_peer_id("700000001")
            .await
            .unwrap()
            .unwrap()
            .pk
            .as_deref(),
        Some(pk1.as_slice())
    );

    // Explicit overwrite_pk = true updates the PK
    let s4 = store
        .import_hbbs_sqlite(legacy_file.path(), true)
        .await
        .unwrap();
    assert_eq!(s4.updated, 1);
    assert_eq!(
        store
            .get_device_by_peer_id("700000001")
            .await
            .unwrap()
            .unwrap()
            .pk
            .as_deref(),
        Some(pk_new.as_slice())
    );
    legacy_pool.close().await;
}

#[tokio::test]
async fn f05_server_relay_audit_is_idempotent_by_session_id() {
    use cinder_core::{AttemptId, CompletedSession, SessionId};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    let (_file, store) = temp_store().await;

    let session_1 = CompletedSession {
        session_id: SessionId::new(),
        attempt_id: AttemptId::new(),
        relay_uuid: "relay-f05-1".to_owned(),
        source_peer_id: Some("111000111".to_owned()),
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 50000)),
        target_peer_id: "222000222".to_owned(),
        started_at: OffsetDateTime::now_utc() - time::Duration::seconds(10),
        closed_at: OffsetDateTime::now_utc(),
        bytes_tx: 1024,
        bytes_rx: 512,
        kicked: false,
        session_correlation_id: None,
        actor_user_id: None,
    };

    // Duplicate DB writes of the exact same session_id are strictly idempotent
    store
        .record_completed_relay_session(&session_1)
        .await
        .unwrap();
    store
        .record_completed_relay_session(&session_1)
        .await
        .unwrap();
    let rows = store.list_conn_audits(Some("222000222"), 20).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].bytes_tx, Some(1024));
    assert_eq!(rows[0].bytes_rx, Some(512));

    // Distinct session_id inserts cleanly and is also idempotent on retry
    let synthetic = CompletedSession {
        session_id: SessionId::new(),
        attempt_id: AttemptId::new(),
        relay_uuid: "relay-f05-2".to_owned(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 2), 50001)),
        target_peer_id: "222000222".to_owned(),
        started_at: OffsetDateTime::now_utc() - time::Duration::seconds(5),
        closed_at: OffsetDateTime::now_utc(),
        bytes_tx: 4096,
        bytes_rx: 2048,
        kicked: false,
        session_correlation_id: None,
        actor_user_id: None,
    };
    store
        .record_completed_relay_session(&synthetic)
        .await
        .unwrap();
    store
        .record_completed_relay_session(&synthetic)
        .await
        .unwrap();
    let rows2 = store.list_conn_audits(Some("222000222"), 20).await.unwrap();
    assert_eq!(rows2.len(), 2);
}

#[tokio::test]
async fn f06_wrong_master_key_fails_loud_and_concurrent_key_creation_converges() {
    use cinder_core::ServerKeys;
    use cinder_store::{AddAbPeerInput, StoreError};

    let file = NamedTempFile::new().unwrap();
    let key_a = MasterKey::generate();
    let key_b = MasterKey::generate();

    // 1. Initialize DB with Key A, verify canary, write encrypted AB password
    let store_a = SqliteStore::connect_file(file.path(), key_a.db_envelope().unwrap())
        .await
        .unwrap();
    store_a.migrate().await.unwrap();
    store_a.verify_or_init_master_key_canary().await.unwrap();

    let user = store_a
        .create_user(CreateUserInput {
            username: "f06user".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let ab_guid = store_a.get_or_create_personal_ab(&user).await.unwrap();
    store_a
        .add_ab_peer(
            &user,
            &ab_guid,
            AddAbPeerInput {
                peer_id: "600000001".to_owned(),
                alias: Some("SecretBox".to_owned()),
                username: None,
                hostname: None,
                platform: None,
                password_hash: None,
                password_plain: Some("ultra-secret-pw".to_owned()),
                force_always_relay: false,
                rdp_port: None,
                rdp_username: None,
                note: None,
                tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    store_a.close().await;

    // 2. Reopen with WRONG Key B -> canary verification MUST fail AND list_ab_peers MUST fail (never return "")
    let store_b = SqliteStore::connect_file(file.path(), key_b.db_envelope().unwrap())
        .await
        .unwrap();
    let canary_err = store_b
        .verify_or_init_master_key_canary()
        .await
        .unwrap_err();
    assert!(matches!(canary_err, StoreError::Crypto(_)));

    let list_err = store_b
        .list_ab_peers(&user, &ab_guid, 1, 50)
        .await
        .unwrap_err();
    assert!(matches!(list_err, StoreError::Core(_)));
    store_b.close().await;

    // 3. Reopen with ORIGINAL Key A -> canary passes and original password decrypts intact
    let store_a2 = SqliteStore::connect_file(file.path(), key_a.db_envelope().unwrap())
        .await
        .unwrap();
    store_a2.verify_or_init_master_key_canary().await.unwrap();
    let peers = store_a2
        .list_ab_peers(&user, &ab_guid, 1, 50)
        .await
        .unwrap();
    assert_eq!(peers.data[0].password, "ultra-secret-pw");
    store_a2.close().await;

    // 4. Missing master.key on existing DB refuses auto-generation
    let tmp_dir = tempfile::tempdir().unwrap();
    assert!(MasterKey::load_or_generate_checked(None, tmp_dir.path(), false).is_err());

    // 5. Concurrent first-start key generation converges on one single MasterKey & ServerKeys
    let conc_dir = tempfile::tempdir().unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = conc_dir.path().to_path_buf();
        handles.push(std::thread::spawn(move || {
            let (mk, _) = MasterKey::load_or_generate(None, &p).unwrap();
            let (sk, _) = ServerKeys::load_or_generate(&p).unwrap();
            (mk.db_envelope().unwrap(), sk.public_key_base64().to_owned())
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let first_pub = &results[0].1;
    let ct = results[0].0.encrypt("t", "1", "c", b"converged").unwrap();
    for (env, pub_key) in &results {
        assert_eq!(pub_key, first_pub);
        let pt = env.decrypt("t", "1", "c", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"converged");
    }
}

#[tokio::test]
async fn f07_import_hbbs_supports_guid_peer_rename_and_isolates_identity_conflicts() {
    let (_target_file, store) = temp_store().await;
    let owner = store
        .create_user(CreateUserInput {
            username: "f07owner".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Snapshot 1: peer_1 (GUID G1) and peer_2 (GUID G2)
    let src_file = NamedTempFile::new().unwrap();
    let src_opts = SqliteConnectOptions::new()
        .filename(src_file.path())
        .create_if_missing(true);
    let src_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(src_opts)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE peer (
            guid blob primary key not null,
            id varchar(100) not null,
            uuid blob not null,
            pk blob not null,
            created_at datetime not null default(current_timestamp),
            user blob,
            status tinyint,
            note varchar(300),
            info text not null
        )",
    )
    .execute(&src_pool)
    .await
    .unwrap();

    let g1 = vec![0xA1u8; 16];
    let g2 = vec![0xA2u8; 16];
    let pk1 = vec![0x11u8; 32];
    let pk2 = vec![0x22u8; 32];

    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, 'initial-note', '{\"ip\":\"10.0.0.1\"}')")
        .bind(&g1).bind("700000001").bind(&b"u1"[..]).bind(&pk1)
        .execute(&src_pool).await.unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, '', '{\"ip\":\"10.0.0.2\"}')")
        .bind(&g2).bind("700000002").bind(&b"u2"[..]).bind(&pk2)
        .execute(&src_pool).await.unwrap();

    let s1 = store
        .import_hbbs_sqlite(src_file.path(), false)
        .await
        .unwrap();
    assert_eq!(s1.inserted, 2);

    // Admin attaches metadata to 700000001
    let before = store
        .get_device_by_peer_id("700000001")
        .await
        .unwrap()
        .unwrap();
    store
        .assign_device_admin_metadata(
            "700000001",
            Some(&owner.id),
            None,
            Some("KeepMyAlias"),
            "approved",
            Some("AdminNote"),
        )
        .await
        .unwrap();

    // Snapshot 2:
    // - G1 is renamed in upstream from 700000001 -> 799999999
    // - Add a third peer G3 = 700000003
    // - Add a conflicting row whose guid=G2 but peer_id=700000003? Let's test real identity conflict:
    //   insert 700000004 (G4) into target, then in source have guid=G2 with id=700000004 (two different target rows!)
    sqlx::query("UPDATE peer SET id = '799999999' WHERE guid = ?")
        .bind(&g1)
        .execute(&src_pool)
        .await
        .unwrap();
    let g3 = vec![0xA3u8; 16];
    let pk3 = vec![0x33u8; 32];
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, 'third', '{\"ip\":\"10.0.0.3\"}')")
        .bind(&g3).bind("700000003").bind(&b"u3"[..]).bind(&pk3)
        .execute(&src_pool).await.unwrap();

    // Create device 700000004 in target with distinct guid G4, then point G2 at 700000004 in source
    let g4 = vec![0xA4u8; 16];
    let now_i64 = dt_to_ms(OffsetDateTime::now_utc());
    sqlx::query("INSERT INTO devices (id, legacy_guid, peer_id, created_at, updated_at) VALUES (?, ?, '700000004', ?, ?)")
        .bind(Uuid::now_v7().to_string()).bind(&g4).bind(now_i64).bind(now_i64)
        .execute(store.write_pool()).await.unwrap();
    sqlx::query("UPDATE peer SET id = '700000004' WHERE guid = ?")
        .bind(&g2)
        .execute(&src_pool)
        .await
        .unwrap();

    let s2 = store
        .import_hbbs_sqlite(src_file.path(), false)
        .await
        .unwrap();
    assert_eq!(s2.renamed, 1, "F07: G1 rename must succeed cleanly");
    assert_eq!(
        s2.inserted, 1,
        "F07: G3 must still be imported without batch rollback"
    );
    assert_eq!(
        s2.skipped_identity_conflict, 1,
        "F07: G2/700000004 split conflict reported"
    );
    assert_eq!(s2.conflict_peer_ids, vec!["700000004".to_owned()]);

    // Renamed peer preserves internal ID, owner, alias, and admin note
    assert!(
        store
            .get_device_by_peer_id("700000001")
            .await
            .unwrap()
            .is_none()
    );
    let after = store
        .get_device_by_peer_id("799999999")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(after.owner_user_id.as_deref(), Some(owner.id.as_str()));
    assert_eq!(after.alias.as_deref(), Some("KeepMyAlias"));
    assert_eq!(after.note.as_deref(), Some("AdminNote"));

    // Re-importing identical snapshot 2 is stable (zero renames, zero updates)
    let s3 = store
        .import_hbbs_sqlite(src_file.path(), false)
        .await
        .unwrap();
    assert_eq!(s3.renamed, 0);
    assert_eq!(s3.updated, 0);
    assert_eq!(s3.inserted, 0);
    assert_eq!(s3.skipped_unchanged, 2);
    assert_eq!(s3.skipped_identity_conflict, 1);

    src_pool.close().await;
}

#[tokio::test]
async fn f09_concurrent_first_register_pk_allows_at_most_one_binding() {
    use cinder_core::{PeerRecord, RegisterPkOutcome};

    let (_file, store) = temp_store().await;
    let s1 = store.clone();
    let s2 = store.clone();

    let r1 = PeerRecord {
        peer_id: "800000001".to_owned(),
        binding: None,
        hw_uuid: b"hw-alpha".to_vec(),
        pk: vec![0xAA; 32],
        last_ip: "198.51.100.1".to_owned(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let r2 = PeerRecord {
        peer_id: "800000001".to_owned(),
        binding: None,
        hw_uuid: b"hw-beta".to_vec(),
        pk: vec![0xBB; 32],
        last_ip: "198.51.100.2".to_owned(),
        updated_at: OffsetDateTime::now_utc(),
    };

    let (res1, res2) = tokio::join!(
        s1.register_peer_pk_atomic(r1.clone()),
        s2.register_peer_pk_atomic(r2.clone())
    );
    let o1 = res1.unwrap();
    let o2 = res2.unwrap();
    assert_ne!(
        o1, o2,
        "F09: strictly one conflicting concurrent binding may succeed"
    );
    assert!(o1 == RegisterPkOutcome::Ok || o2 == RegisterPkOutcome::Ok);

    let stored = store
        .get_device_by_peer_id("800000001")
        .await
        .unwrap()
        .unwrap();
    if o1 == RegisterPkOutcome::Ok {
        assert_eq!(stored.hw_uuid.as_deref(), Some(&b"hw-alpha"[..]));
    } else {
        assert_eq!(stored.hw_uuid.as_deref(), Some(&b"hw-beta"[..]));
    }
}

#[tokio::test]
async fn f11_stale_presence_batch_never_regresses_timestamps_or_ip() {
    use cinder_core::{DirtyPresence, PeerRecord};

    let (_file, store) = temp_store().await;
    let t_new = OffsetDateTime::now_utc();
    let t_old = t_new - time::Duration::seconds(30);

    let (_, binding) = store
        .register_peer_pk_atomic_bound(PeerRecord {
            peer_id: "810000001".to_owned(),
            binding: None,
            hw_uuid: b"hw-f11".to_vec(),
            pk: vec![0xCC; 32],
            last_ip: "203.0.113.99".to_owned(),
            updated_at: t_new,
        })
        .await
        .unwrap();

    // Delayed presence batch with older timestamp and older IP MUST NOT overwrite fresher state
    let affected = store
        .flush_presence_batch(&[DirtyPresence {
            peer_id: "810000001".to_owned(),
            binding,
            last_ip: "198.51.100.1".to_owned(),
            last_seen_utc: t_old,
        }])
        .await
        .unwrap();
    assert_eq!(affected, 0);

    let dev = store
        .get_device_by_peer_id("810000001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev.last_ip.as_deref(), Some("203.0.113.99"));
    assert_eq!(dt_to_ms(dev.last_seen_at.unwrap()), dt_to_ms(t_new));
}

#[tokio::test]
async fn f13_f14_and_shared_ab_precedence_user_over_group_over_everyone() {
    use cinder_store::{AddAbPeerInput, StoreError};

    let (_file, store) = temp_store().await;

    // F13: client_report new -> close correlates opened_at & duration_ms
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "820000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("conn-77".to_owned()),
            session_id: Some("sess-77".to_owned()),
            client_nonce: Some("nonce-open-77".to_owned()),
            conn_type: None,
            action: Some("new".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: Some("203.0.113.7".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "820000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("conn-77".to_owned()),
            session_id: Some("sess-77".to_owned()),
            client_nonce: Some("nonce-close-77".to_owned()),
            conn_type: None,
            action: Some("close".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();

    let audits = store.list_conn_audits(Some("820000001"), 10).await.unwrap();
    assert_eq!(audits.len(), 2);
    let close_row = audits
        .iter()
        .find(|a| a.action.as_deref() == Some("close"))
        .unwrap();
    assert!(close_row.closed_at.is_some());
    assert!(
        close_row.duration_ms.unwrap() >= 10,
        "F13: close audit must compute non-zero duration_ms from correlated open event"
    );

    // F14: Same-server AB peer reflects fresh device telemetry while preserving user alias/note
    let user = store
        .create_user(CreateUserInput {
            username: "f14user".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let ab_guid = store.get_or_create_personal_ab(&user).await.unwrap();
    store
        .add_ab_peer(
            &user,
            &ab_guid,
            AddAbPeerInput {
                peer_id: "830000001".to_owned(),
                alias: Some("MyCustomAlias".to_owned()),
                username: Some("stale-user".to_owned()),
                hostname: Some("stale-host".to_owned()),
                platform: Some("Linux".to_owned()),
                password_hash: None,
                password_plain: None,
                force_always_relay: false,
                rdp_port: None,
                rdp_username: None,
                note: Some("MyNote".to_owned()),
                tags: vec!["ops".to_owned()],
            },
        )
        .await
        .unwrap();

    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "830000001".to_owned(),
            hostname: Some("fresh-mac-studio".to_owned()),
            os_username: Some("fresh-alice".to_owned()),
            platform: Some("macOS".to_owned()),
            os: Some("macOS 15".to_owned()),
            cpu: None,
            memory: None,
            client_version: Some("1.5.3".to_owned()),
            mac_address: None,
            http_last_ip: None,
            info_json: None,
        })
        .await
        .unwrap();

    let page = store.list_ab_peers(&user, &ab_guid, 1, 50).await.unwrap();
    assert!(page.data[0].same_server);
    assert_eq!(page.data[0].hostname, "fresh-mac-studio");
    assert_eq!(page.data[0].username, "fresh-alice");
    assert_eq!(page.data[0].platform, "macOS");
    assert_eq!(page.data[0].alias, "MyCustomAlias");
    assert_eq!(page.data[0].note, "MyNote");
    assert_eq!(page.data[0].tags, vec!["ops".to_owned()]);

    // Shared AB authorization precedence: User (1=RO) overrides UserGroup (2=RW) and Everyone (2=RW)
    let now_ms_val = dt_to_ms(OffsetDateTime::now_utc());
    let shared_ab = Uuid::now_v7().to_string();
    let ug_id = Uuid::now_v7().to_string();
    sqlx::query("INSERT INTO user_groups (id, name, name_norm, created_at, updated_at) VALUES (?, 'Ops', 'ops', ?, ?)")
        .bind(&ug_id).bind(now_ms_val).bind(now_ms_val)
        .execute(store.write_pool()).await.unwrap();
    sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES (?, ?)")
        .bind(&ug_id)
        .bind(&user.id)
        .execute(store.write_pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO address_books (id, kind, name, created_at, updated_at) VALUES (?, 'shared', 'SharedOps', ?, ?)")
        .bind(&shared_ab).bind(now_ms_val).bind(now_ms_val)
        .execute(store.write_pool()).await.unwrap();
    // Everyone = 2 (RW), Group = 2 (RW), explicit User = 1 (RO)
    sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES (?, ?, 'everyone', NULL, 2)")
        .bind(Uuid::now_v7().to_string())
        .bind(&shared_ab)
        .execute(store.write_pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES (?, ?, 'user_group', ?, 2)")
        .bind(Uuid::now_v7().to_string())
        .bind(&shared_ab)
        .bind(&ug_id)
        .execute(store.write_pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES (?, ?, 'user', ?, 1)")
        .bind(Uuid::now_v7().to_string())
        .bind(&shared_ab)
        .bind(&user.id)
        .execute(store.write_pool())
        .await
        .unwrap();

    assert_eq!(
        store.authorize_ab_access(&user, &shared_ab).await.unwrap(),
        1
    );
    let shared_profiles = store.list_shared_ab_profiles(&user, 1, 50).await.unwrap();
    assert_eq!(shared_profiles.total, 1);
    assert_eq!(shared_profiles.data[0].rule, 1);
    let write_err = store
        .add_ab_tag(&user, &shared_ab, "forbidden-write", 4_280_391_411)
        .await
        .unwrap_err();
    assert!(matches!(write_err, StoreError::Forbidden(_)));
}

#[tokio::test]
async fn m2_audit_f02_f03_f07_f13_and_m2_02_store_regressions() {
    use cinder_core::{PeerRecord, RegisterPkOutcome};
    use cinder_store::{CreateTokenInput, StoreError, UpdateUserAdminInput};

    // 1. F02 + F03: Pre-0003 legacy DB with leaked password in info_json and unverified HTTP hw_uuid
    let db_file = NamedTempFile::new().unwrap();
    let opts = SqliteConnectOptions::new()
        .filename(db_file.path())
        .create_if_missing(true);
    let raw_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    // Apply only 0001 + 0002 to simulate an existing M1 database before upgrading to 0003
    let m1_migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(vec![
            sqlx::migrate::Migration::new(
                1,
                std::borrow::Cow::Borrowed("initial_schema"),
                sqlx::migrate::MigrationType::Simple,
                sqlx::SqlSafeStr::into_sql_str(include_str!(
                    "../../../../migrations/sqlite/0001_initial_schema.sql"
                )),
                false,
            ),
            sqlx::migrate::Migration::new(
                2,
                std::borrow::Cow::Borrowed("m1_audit_hardening"),
                sqlx::migrate::MigrationType::Simple,
                sqlx::SqlSafeStr::into_sql_str(include_str!(
                    "../../../../migrations/sqlite/0002_m1_audit_hardening.sql"
                )),
                false,
            ),
        ]),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    m1_migrator.run(&raw_pool).await.unwrap();

    let now = dt_to_ms(OffsetDateTime::now_utc());
    // Row A: Legacy HTTP-only row with leaked password in info_json + spoofed hw_uuid (pk IS NULL)
    sqlx::query(
        "INSERT INTO devices (id, peer_id, hw_uuid, pk, info_json, created_at, updated_at)
         VALUES (?, '900000001', ?, NULL, ?, ?, ?)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(&b"spoofed-http-uuid"[..])
    .bind(r#"{"cpu":"M4","password":"leaked-secret","hash":"leaked-hash","hostname":"mac1"}"#)
    .bind(now)
    .bind(now)
    .execute(&raw_pool)
    .await
    .unwrap();

    // Row B: Legitimate signaling-verified device with real 32-byte pk (MUST preserve hw_uuid!)
    sqlx::query(
        "INSERT INTO devices (id, peer_id, hw_uuid, pk, info_json, created_at, updated_at)
         VALUES (?, '900000002', ?, ?, ?, ?, ?)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(&b"real-signaling-uuid"[..])
    .bind(vec![0x55u8; 32])
    .bind(r#"{"password":"only-secret"}"#)
    .bind(now)
    .bind(now)
    .execute(&raw_pool)
    .await
    .unwrap();
    raw_pool.close().await;

    // Upgrade via SqliteStore::migrate() (applies 0003_m2_audit_hardening.sql)
    let key = MasterKey::generate();
    let store = SqliteStore::connect_file(db_file.path(), key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let dev_a = store
        .get_device_by_peer_id("900000001")
        .await
        .unwrap()
        .unwrap();
    // F02: secret keys scrubbed while safe allowlisted fields preserved
    let info_a = dev_a.info_json.unwrap();
    assert_eq!(info_a["cpu"], "M4");
    assert_eq!(info_a["hostname"], "mac1");
    assert!(info_a.get("password").is_none());
    assert!(info_a.get("hash").is_none());
    // F03: unverified HTTP hw_uuid cleared so real signaling registration succeeds!
    assert!(dev_a.hw_uuid.is_none());
    let reg_a = store
        .register_peer_pk_atomic(PeerRecord {
            peer_id: "900000001".to_owned(),
            binding: None,
            hw_uuid: b"real-device-uuid".to_vec(),
            pk: vec![0x11u8; 32],
            last_ip: "198.51.100.1".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    assert_eq!(reg_a, RegisterPkOutcome::Ok);

    // Legitimate verified device B kept its hw_uuid and had secret-only info_json scrubbed to NULL
    let dev_b = store
        .get_device_by_peer_id("900000002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev_b.hw_uuid.as_deref(), Some(&b"real-signaling-uuid"[..]));
    assert!(dev_b.info_json.is_none());
    let spoof_b = store
        .register_peer_pk_atomic(PeerRecord {
            peer_id: "900000002".to_owned(),
            binding: None,
            hw_uuid: b"attacker-uuid".to_vec(),
            pk: vec![0x22u8; 32],
            last_ip: "198.51.100.2".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    assert_eq!(spoof_b, RegisterPkOutcome::UuidMismatch);

    // 2. F07: Existing peer_id with legacy_guid G1 MUST NOT merge with new incoming legacy_guid G2
    let src_hbbs = NamedTempFile::new().unwrap();
    let hbbs_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(src_hbbs.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, user BLOB, status INTEGER, note TEXT, info TEXT)",
    )
    .execute(&hbbs_pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, '900000077', ?, ?, 1, 'old', '{\"ip\":\"10.0.0.1\"}')")
        .bind(&b"guid-original-01"[..])
        .bind(&b"hw-old"[..])
        .bind(vec![0x33u8; 32])
        .execute(&hbbs_pool)
        .await
        .unwrap();
    let first = store
        .import_hbbs_sqlite(src_hbbs.path(), false)
        .await
        .unwrap();
    assert_eq!(first.inserted, 1);

    // Replace source row with a DIFFERENT guid reusing the exact same peer_id
    sqlx::query("DELETE FROM peer")
        .execute(&hbbs_pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, '900000077', ?, ?, 1, 'new', '{\"ip\":\"10.0.0.9\"}')")
        .bind(&b"guid-different-02"[..])
        .bind(&b"hw-new"[..])
        .bind(vec![0x33u8; 32]) // even identical/missing pk must not merge two distinct GUIDs!
        .execute(&hbbs_pool)
        .await
        .unwrap();
    hbbs_pool.close().await;

    let second = store
        .import_hbbs_sqlite(src_hbbs.path(), true)
        .await
        .unwrap();
    assert_eq!(second.skipped_identity_conflict, 1);
    assert_eq!(second.updated, 0);
    let kept = store
        .get_device_by_peer_id("900000077")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.legacy_guid.as_deref(), Some(&b"guid-original-01"[..]));
    assert_eq!(kept.hw_uuid.as_deref(), Some(&b"hw-old"[..]));

    // 3. F13: Close event with reused conn_id when prior row is already closed MUST NOT fabricate duration
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "900000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1".to_owned()),
            session_id: None,
            client_nonce: Some("n-open-1".to_owned()),
            conn_type: Some(0),
            action: Some("new".to_owned()),
            source_peer_id: Some("111".to_owned()),
            source_name: None,
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "900000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1".to_owned()),
            session_id: None,
            client_nonce: Some("n-close-1".to_owned()),
            conn_type: Some(0),
            action: Some("close".to_owned()),
            source_peer_id: Some("111".to_owned()),
            source_name: None,
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    // Orphaned close reusing conn_id="1" after restart (no open row exists)
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "900000001".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1".to_owned()),
            session_id: None,
            client_nonce: Some("n-close-orphan".to_owned()),
            conn_type: Some(0),
            action: Some("close".to_owned()),
            source_peer_id: Some("222".to_owned()),
            source_name: None,
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    let audits = store.list_conn_audits(Some("900000001"), 10).await.unwrap();
    let orphan = audits
        .iter()
        .find(|a| a.client_nonce.as_deref() == Some("n-close-orphan"))
        .unwrap();
    assert!(
        orphan.duration_ms.is_none(),
        "F13: orphaned close must leave duration_ms NULL rather than matching historical closed row"
    );

    // 4. M2-02: Stale token_version at token issuance MUST be rejected after password change
    let user = store
        .create_user(CreateUserInput {
            username: "raceuser".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("OldPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let old_tv = user.token_version;
    // Concurrent password change bumps token_version
    let updated = store
        .update_user_admin(
            &user.id,
            UpdateUserAdminInput {
                password_hash: Some(hash_password("NewPass!456").unwrap()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(updated.token_version > old_tv);

    let admin_err = store
        .create_admin_refresh_token(
            &user.id,
            old_tv,
            "hash-stale-refresh",
            None,
            OffsetDateTime::now_utc() + time::Duration::days(1),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(admin_err, StoreError::Forbidden(_)));

    let client_err = store
        .create_access_token(CreateTokenInput {
            user_id: user.id.clone(),
            expected_token_version: old_tv,
            token_hash: "hash-stale-client".to_owned(),
            scope: "client".to_owned(),
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            created_ip: None,
            expires_at: OffsetDateTime::now_utc() + time::Duration::days(1),
        })
        .await
        .unwrap_err();
    assert!(matches!(client_err, StoreError::Forbidden(_)));

    store.close().await;
}

#[tokio::test]
async fn conn_audit_with_mode_and_device_enrichment_roundtrip() {
    use cinder_store::{AuditQueryFilter, Store};

    let (_file, sqlite) = temp_store().await;
    let store = Store::Sqlite(sqlite);

    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "123117386".to_owned(),
            hostname: Some("MacBookPro".to_owned()),
            os_username: Some("nie".to_owned()),
            platform: Some("Mac OS".to_owned()),
            os: Some("macOS 15".to_owned()),
            cpu: Some("Apple M3".to_owned()),
            memory: Some("24GB".to_owned()),
            client_version: Some("1.4.6".to_owned()),
            mac_address: None,
            http_last_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "185669937".to_owned(),
            hostname: Some("workstation-01".to_owned()),
            os_username: Some("nie".to_owned()),
            platform: Some("Mac OS".to_owned()),
            os: Some("macOS 15".to_owned()),
            cpu: Some("Apple M4".to_owned()),
            memory: Some("16GB".to_owned()),
            client_version: Some("1.4.6".to_owned()),
            mac_address: None,
            http_last_ip: None,
            info_json: None,
        })
        .await
        .unwrap();

    // Assign alias on source to verify COALESCE(NULLIF(alias, ''), hostname)
    if let Store::Sqlite(ref s) = store {
        s.assign_device_admin_metadata("123117386", None, None, Some("Nie MBP"), "approved", None)
            .await
            .unwrap();
    }

    let inserted = store
        .record_conn_audit_with_mode(
            ConnAuditInput {
                target_peer_id: "185669937".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("77".to_owned()),
                session_id: Some("998877".to_owned()),
                client_nonce: Some("nonce-webrtc-1".to_owned()),
                conn_type: Some(0),
                action: None,
                source_peer_id: Some("123117386".to_owned()),
                source_name: Some("nie".to_owned()),
                source_ip: Some("203.0.113.85".to_owned()),
                info_json: None,
            },
            Some("webrtc"),
        )
        .await
        .unwrap();
    assert!(inserted);

    let page = store
        .query_conn_audits(&AuditQueryFilter {
            peer_id: Some("185669937".to_owned()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.data.len(), 1);
    assert_eq!(page.data[0].relay_mode.as_deref(), Some("webrtc"));
    assert_eq!(page.data[0].source_hostname.as_deref(), Some("Nie MBP"));
    assert_eq!(
        page.data[0].target_hostname.as_deref(),
        Some("workstation-01")
    );
    assert_eq!(page.data[0].target_platform.as_deref(), Some("Mac OS"));
}

#[tokio::test]
async fn p0_07_webclient_session_handles_null_pk_without_500_and_enforces_acl_first() {
    use cinder_store::{ActorAuthGuard, IssueWebClientSessionInput, StoreError, SysinfoTelemetry};
    use uuid::Uuid;

    let (_file, store) = temp_store().await;

    let admin = store
        .create_user(CreateUserInput {
            username: "p007_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some("hash".to_owned()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let regular = store
        .create_user(CreateUserInput {
            username: "p007_user".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some("hash".to_owned()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let (_, admin_fid) = store
        .create_admin_refresh_token(
            &admin.id,
            admin.token_version,
            "p007-admin-rt",
            None,
            OffsetDateTime::now_utc() + time::Duration::hours(1),
            None,
        )
        .await
        .unwrap();
    let (_, user_fid) = store
        .create_admin_refresh_token(
            &regular.id,
            regular.token_version,
            "p007-user-rt",
            None,
            OffsetDateTime::now_utc() + time::Duration::hours(1),
            None,
        )
        .await
        .unwrap();

    // Device inserted purely via sysinfo has `pk IS NULL` and default `status = 'approved'`.
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "900700001".to_owned(),
            hostname: Some("null-pk-host".to_owned()),
            os_username: None,
            platform: Some("Linux".to_owned()),
            os: None,
            cpu: None,
            memory: None,
            client_version: None,
            mac_address: None,
            http_last_ip: Some("198.51.100.7".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();

    // Unapproved device with valid pk
    store
        .register_peer_pk_atomic(cinder_core::PeerRecord {
            peer_id: "900700002".to_owned(),
            binding: None,
            hw_uuid: b"hw-p007-2".to_vec(),
            pk: vec![0x42; 32],
            last_ip: "198.51.100.8".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let dev2 = store
        .get_device_by_peer_id("900700002")
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE devices SET status = 'pending' WHERE id = ?")
        .bind(&dev2.id)
        .execute(store.write_pool())
        .await
        .unwrap();

    let admin_guard = ActorAuthGuard {
        user_id: &admin.id,
        expected_token_version: admin.token_version,
        allowed_roles: ActorAuthGuard::ANY_ROLE,
        oidc_identity_id: None,
        session_family_id: Some(&admin_fid),
    };
    let user_guard = ActorAuthGuard {
        user_id: &regular.id,
        expected_token_version: regular.token_version,
        allowed_roles: ActorAuthGuard::ANY_ROLE,
        oidc_identity_id: None,
        session_family_id: Some(&user_fid),
    };

    let make_input = |peer_id: &str, hash: &str| IssueWebClientSessionInput {
        target_peer_id: peer_id.to_owned(),
        token_hash: hash.to_owned(),
        expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
        client_ip: "198.51.100.20".to_owned(),
        session_correlation_id: Uuid::now_v7(),
    };

    // 1. Admin requesting null-pk device gets Validation (400), NOT Sqlx UnexpectedNull (500)!
    let err_null_pk = store
        .issue_webclient_session_guarded(&admin_guard, make_input("900700001", "tok-1"))
        .await
        .expect_err("null pk must fail with Validation");
    assert!(
        matches!(err_null_pk, StoreError::Validation(_)),
        "P0-07: expected StoreError::Validation on null pk, got {err_null_pk:?}"
    );

    // 2. Unprivileged Role::User gets identical ACL Forbidden for nonexistent, pending, and null-pk devices!
    for (peer_id, hash) in [
        ("900799999", "tok-u1"),
        ("900700002", "tok-u2"),
        ("900700001", "tok-u3"),
    ] {
        let err = store
            .issue_webclient_session_guarded(&user_guard, make_input(peer_id, hash))
            .await
            .expect_err("unprivileged user must be rejected");
        assert!(
            matches!(err, StoreError::Forbidden(ref msg) if msg.contains("ACL")),
            "P0-07: Role::User must receive uniform ACL Forbidden for {peer_id}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn wave2_p1_12_p1_13_p1_14_and_perf_02_05_regressions() {
    use cinder_core::{CompletedSession, PeerRecord, SessionId};
    use cinder_store::{
        ActorAuthGuard, CreateOidcProviderInput, CreateTokenInput, StoreError, SysinfoTelemetry,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use uuid::Uuid;

    let (_file, store) = temp_store().await;

    // 1. P1-12: assign_device_admin_metadata bumps authz.device_identity_version
    store
        .register_peer_pk_atomic(PeerRecord {
            peer_id: "920100001".to_owned(),
            binding: None,
            hw_uuid: b"hw-w2-1".to_vec(),
            pk: vec![0x51; 32],
            last_ip: "198.51.100.1".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    let v_before: i64 = sqlx::query_scalar(
        "SELECT COALESCE(CAST(value_json AS INTEGER), 0) FROM system_settings WHERE key = 'authz.device_identity_version'",
    )
    .fetch_optional(store.read_pool())
    .await
    .unwrap()
    .unwrap_or(0);
    store
        .assign_device_admin_metadata("920100001", None, None, Some("lab-1"), "approved", None)
        .await
        .unwrap();
    let v_after: i64 = sqlx::query_scalar(
        "SELECT COALESCE(CAST(value_json AS INTEGER), 0) FROM system_settings WHERE key = 'authz.device_identity_version'",
    )
    .fetch_one(store.read_pool())
    .await
    .unwrap();
    assert!(
        v_after > v_before,
        "P1-12: assign_device_admin_metadata must bump device_identity_version ({v_before} -> {v_after})"
    );

    // 2. P1-13: authenticate_client_token enforces must_change_password and OIDC provider liveness
    let admin = store
        .create_user(CreateUserInput {
            username: "w2_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some("hash".to_owned()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let oidc_provider = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "w2-idp".to_owned(),
                issuer_url: "https://idp.example.test".to_owned(),
                client_id: "cid".to_owned(),
                client_secret: "csecret".to_owned(),
                token_endpoint_auth_method: None,
                scopes: None,
                auto_register: true,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap();
    let identity_id = Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
         VALUES (?, ?, ?, 'sub-w2', 'w2@example.test', ?)",
    )
    .bind(&identity_id)
    .bind(&admin.id)
    .bind(&oidc_provider.id)
    .bind(dt_to_ms(OffsetDateTime::now_utc()))
    .execute(store.write_pool())
    .await
    .unwrap();

    let pw_hash = "w2-pw-token-hash";
    let oidc_hash = "w2-oidc-token-hash";
    let exp = OffsetDateTime::now_utc() + time::Duration::hours(1);
    store
        .create_access_token(CreateTokenInput {
            user_id: admin.id.clone(),
            expected_token_version: admin.token_version,
            token_hash: pw_hash.to_owned(),
            scope: "client".to_owned(),
            peer_id: Some("920100001".to_owned()),
            device_uuid: None,
            device_info_json: None,
            created_ip: None,
            expires_at: exp,
        })
        .await
        .unwrap();
    let oidc_tok_id = store
        .create_access_token(CreateTokenInput {
            user_id: admin.id.clone(),
            expected_token_version: admin.token_version,
            token_hash: oidc_hash.to_owned(),
            scope: "client".to_owned(),
            peer_id: Some("920100001".to_owned()),
            device_uuid: None,
            device_info_json: None,
            created_ip: None,
            expires_at: exp,
        })
        .await
        .unwrap();
    sqlx::query("UPDATE access_tokens SET auth_method = 'oidc', oidc_identity_id = ? WHERE id = ?")
        .bind(&identity_id)
        .bind(&oidc_tok_id)
        .execute(store.write_pool())
        .await
        .unwrap();

    // Force password change: password token MUST be rejected, OIDC token stays valid while IdP enabled
    sqlx::query("UPDATE users SET must_change_password = 1 WHERE id = ?")
        .bind(&admin.id)
        .execute(store.write_pool())
        .await
        .unwrap();
    assert!(
        store
            .authenticate_client_token(pw_hash)
            .await
            .unwrap()
            .is_none(),
        "P1-13: password client token must be rejected when must_change_password=1"
    );
    assert!(
        store
            .authenticate_client_token(oidc_hash)
            .await
            .unwrap()
            .is_some(),
        "P1-13: OIDC client token remains valid while IdP is enabled"
    );
    // Disabling IdP MUST immediately invalidate OIDC client token
    sqlx::query("UPDATE oidc_providers SET is_enabled = 0 WHERE id = ?")
        .bind(&oidc_provider.id)
        .execute(store.write_pool())
        .await
        .unwrap();
    assert!(
        store
            .authenticate_client_token(oidc_hash)
            .await
            .unwrap()
            .is_none(),
        "P1-13: OIDC client token must be rejected when IdP is disabled"
    );

    // P1-13: Shared AB guarded writes reject revoked refresh family
    sqlx::query("UPDATE users SET must_change_password = 0 WHERE id = ?")
        .bind(&admin.id)
        .execute(store.write_pool())
        .await
        .unwrap();
    let (_, fid) = store
        .create_admin_refresh_token(
            &admin.id,
            admin.token_version,
            "w2-admin-refresh-hash",
            None,
            exp,
            None,
        )
        .await
        .unwrap();
    let guard = ActorAuthGuard {
        user_id: &admin.id,
        expected_token_version: admin.token_version,
        allowed_roles: ActorAuthGuard::ANY_ROLE,
        oidc_identity_id: None,
        session_family_id: Some(&fid),
    };
    let ab = store
        .create_shared_ab_guarded(&admin, "Wave2 AB", None, None, Some(guard))
        .await
        .unwrap();
    // Revoke the refresh family -> guarded write MUST fail with Forbidden (stale session)
    sqlx::query("UPDATE access_tokens SET revoked_at = ? WHERE family_id = ?")
        .bind(dt_to_ms(OffsetDateTime::now_utc()))
        .bind(&fid)
        .execute(store.write_pool())
        .await
        .unwrap();
    let revoked_err = store
        .update_shared_ab_meta_guarded(&admin, &ab.guid, Some("Renamed"), None, None, Some(guard))
        .await
        .expect_err("revoked session family must block shared AB write");
    assert!(
        matches!(revoked_err, StoreError::Forbidden(_)),
        "P1-13: expected Forbidden for revoked family on shared AB write, got {revoked_err:?}"
    );

    // 3. P1-14: LIKE escaping, JSON NUL stripping, and >100 byte peer_id validation
    store
        .create_user(CreateUserInput {
            username: "CORP\\alice_100%".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    store
        .create_user(CreateUserInput {
            username: "CORP_bob_other".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let matched_page = store
        .list_users_admin(Some("CORP\\alice_100%"), 1, 20)
        .await
        .unwrap();
    assert_eq!(matched_page.total, 1);
    assert_eq!(matched_page.data[0].username, "CORP\\alice_100%");

    // NUL byte in sysinfo JSON is stripped cleanly; oversized peer_id fails with Validation
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "920100001".to_owned(),
            hostname: Some("host-w2".to_owned()),
            os_username: None,
            platform: None,
            os: None,
            cpu: None,
            memory: None,
            client_version: None,
            mac_address: None,
            http_last_ip: None,
            info_json: Some("{\"note\":\"abc\\u0000def\"}".to_owned()),
        })
        .await
        .unwrap();
    let huge_peer = "9".repeat(101);
    let err_peer = store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: huge_peer,
            hostname: None,
            os_username: None,
            platform: None,
            os: None,
            cpu: None,
            memory: None,
            client_version: None,
            mac_address: None,
            http_last_ip: None,
            info_json: None,
        })
        .await
        .expect_err("peer_id > 100 bytes must fail validation");
    assert!(matches!(err_peer, StoreError::Validation(_)));

    // 4. PERF-02 / PERF-05: New v8 indexes exist and batch relay session persistence is idempotent
    let idx_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN (
            'idx_user_identities_user_id',
            'idx_device_group_acls_principal',
            'idx_ab_rules_principal_lookup',
            'idx_oidc_auth_sessions_resolved_token',
            'idx_access_tokens_scope_revoked',
            'idx_conn_audits_unclosed_opened',
            'idx_conn_audits_opened_id'
        )",
    )
    .fetch_one(store.read_pool())
    .await
    .unwrap();
    assert_eq!(
        idx_count, 7,
        "PERF-02: all v8 performance indexes must exist"
    );

    let now = OffsetDateTime::now_utc();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)), 21117);
    let corr_id = Uuid::now_v7();
    let batch_sessions = vec![
        CompletedSession {
            session_id: SessionId::new(),
            attempt_id: cinder_core::AttemptId::new(),
            relay_uuid: "w2-relay-1".to_owned(),
            source_peer_id: Some("920100001".to_owned()),
            source_remote_addr: addr,
            target_peer_id: "920100002".to_owned(),
            started_at: now - time::Duration::seconds(5),
            closed_at: now,
            bytes_tx: 1024,
            bytes_rx: 2048,
            kicked: false,
            session_correlation_id: Some(corr_id),
            actor_user_id: Some(admin.id.clone()),
        },
        CompletedSession {
            session_id: SessionId::new(),
            attempt_id: cinder_core::AttemptId::new(),
            relay_uuid: "w2-relay-2".to_owned(),
            source_peer_id: Some("920100001".to_owned()),
            source_remote_addr: addr,
            target_peer_id: "920100002".to_owned(),
            started_at: now - time::Duration::seconds(3),
            closed_at: now,
            bytes_tx: 512,
            bytes_rx: 768,
            kicked: false,
            session_correlation_id: None,
            actor_user_id: None,
        },
    ];
    store
        .record_completed_relay_sessions_batch(&batch_sessions)
        .await
        .unwrap();
    // Retry exact same batch -> idempotent no-op (no duplicate rows, no error)
    store
        .record_completed_relay_sessions_batch(&batch_sessions)
        .await
        .unwrap();
    let stored_sessions = store.list_conn_audits(Some("920100002"), 20).await.unwrap();
    assert_eq!(stored_sessions.len(), 2);
}

#[tokio::test]
async fn v1_0_1_close_audit_seals_pre_auth_session_zero_new_row() {
    let (_file, store) = temp_store().await;

    // 1. Pre-auth `action = "new"` with `session_id = "0"` (standard RustDesk Desktop lifecycle)
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "185669937".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1308".to_owned()),
            session_id: Some("0".to_owned()),
            client_nonce: Some("nonce-1308-new".to_owned()),
            conn_type: Some(0),
            action: Some("new".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: Some("203.0.113.10".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();

    // 2. Authenticated stage row with real `session_id`
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "185669937".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1308".to_owned()),
            session_id: Some("17775246068720078710".to_owned()),
            client_nonce: Some("nonce-1308-auth".to_owned()),
            conn_type: Some(0),
            action: Some(String::new()),
            source_peer_id: Some("271429826".to_owned()),
            source_name: Some("nie".to_owned()),
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();

    // 3. Close event with real `session_id`
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "185669937".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("1308".to_owned()),
            session_id: Some("17775246068720078710".to_owned()),
            client_nonce: Some("nonce-1308-close".to_owned()),
            conn_type: Some(0),
            action: Some("close".to_owned()),
            source_peer_id: Some("271429826".to_owned()),
            source_name: Some("nie".to_owned()),
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();

    let rows = store.list_conn_audits(Some("185669937"), 10).await.unwrap();
    assert_eq!(rows.len(), 3);
    for row in &rows {
        assert!(
            row.closed_at.is_some(),
            "all lifecycle rows including pre-auth session_id=0 new row must be sealed on close (action={:?}, sid={:?})",
            row.action,
            row.session_id
        );
    }
}
