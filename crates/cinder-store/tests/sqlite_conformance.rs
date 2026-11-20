use chrono::{DateTime, Utc};
use cinder_core::{MasterKey, hash_password};
use cinder_store::sqlite::{dt_to_ms, ms_to_dt};
use cinder_store::{
    ConnAuditInput, CreateUserInput, FileAuditInput, SqliteStore, SysinfoTelemetry,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tempfile::NamedTempFile;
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
    let dt = DateTime::from_timestamp_millis(exact_ms).unwrap();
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
    assert_eq!(fetched.created_at.timestamp_millis(), exact_ms);
    assert_eq!(fetched.created_at.timestamp_subsec_millis(), 123);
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
    let now = dt_to_ms(Utc::now());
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
    let now = dt_to_ms(Utc::now());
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

    // Initial telemetry creates device row
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "500000001".to_owned(),
            hw_uuid: Some(b"hw-1".to_vec()),
            hostname: Some("old-host".to_owned()),
            os_username: Some("root".to_owned()),
            platform: Some("Linux".to_owned()),
            os: Some("Linux / Debian 13".to_owned()),
            cpu: Some("x86_64".to_owned()),
            memory: Some("1GB".to_owned()),
            client_version: Some("1.5.0".to_owned()),
            last_ip: Some("198.51.100.1".to_owned()),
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

    // Subsequent unauthenticated sysinfo updates hardware/version/IP ONLY
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "500000001".to_owned(),
            hw_uuid: Some(b"spoofed-hw".to_vec()),
            hostname: Some("new-host".to_owned()),
            os_username: Some("unattended".to_owned()),
            platform: Some("Linux".to_owned()),
            os: Some("Linux / Debian 13.1".to_owned()),
            cpu: Some("x86_64".to_owned()),
            memory: Some("2GB".to_owned()),
            client_version: Some("1.5.3".to_owned()),
            last_ip: Some("198.51.100.2".to_owned()),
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
    assert_eq!(dev.last_ip.as_deref(), Some("198.51.100.2"));
    // Admin-controlled fields and original hw_uuid MUST remain untouched
    assert_eq!(dev.owner_user_id.as_deref(), Some(owner.id.as_str()));
    assert_eq!(dev.device_group_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(dev.alias.as_deref(), Some("Prod Bastion"));
    assert_eq!(dev.status, "approved");
    assert_eq!(dev.note.as_deref(), Some("Managed by SecOps"));
    assert_eq!(dev.hw_uuid.as_deref(), Some(&b"hw-1"[..]));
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
