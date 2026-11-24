//! Dual-engine legacy-fixture upgrade + contract verification suite.
//!
//! Seeds sanitized schema-v1 databases (`0001_initial_schema.sql` + committed SQL fixtures)
//! on BOTH SQLite (`v1 -> v4`) and PostgreSQL 16 (`v1 -> v2`), runs `Store::migrate()`,
//! records exact starting/target migration versions, and verifies that migrated historical
//! devices, authorizations, normal pagination, overflow pagination (`total` preserved, empty
//! list, 0 tag queries), and page-scoped tag fetching produce identical expected results.

use cinder_core::MasterKey;
use cinder_store::Store;
use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::borrow::Cow;
use tempfile::NamedTempFile;
use uuid::Uuid;

const LEGACY_ADMIN_ID: &str = "01900000-0000-7000-8000-000000000001";
const LEGACY_USER_ID: &str = "01900000-0000-7000-8000-000000000002";
const LEGACY_GROUP_ID: &str = "01900000-0000-7000-8000-000000000010";
const LEGACY_AB_ID: &str = "01900000-0000-7000-8000-000000000020";

const SQLITE_V1_SCHEMA: &str = include_str!("../../../migrations/sqlite/0001_initial_schema.sql");
const SQLITE_V1_FIXTURE: &str = include_str!("fixtures/sqlite_legacy_v1_fixture.sql");

const PG_V1_SCHEMA: &str = include_str!("../../../migrations/postgres/0001_initial_schema.sql");
const PG_V1_FIXTURE: &str = include_str!("fixtures/postgres_legacy_v1_fixture.sql");

async fn assert_upgraded_fixture_contracts(store: &Store, start_ver: i64, migrated_ver: i64) {
    // 1. Verify migrated users & role integrity
    let admin = store
        .get_user_by_id(LEGACY_ADMIN_ID)
        .await
        .unwrap()
        .expect("migrated legacy_admin must exist");
    let user = store
        .get_user_by_id(LEGACY_USER_ID)
        .await
        .unwrap()
        .expect("migrated legacy_user must exist");
    assert_eq!(admin.username, "legacy_admin");
    assert_eq!(admin.role, "admin");
    assert_eq!(user.username, "legacy_user");
    assert_eq!(user.role, "user");
    assert_eq!(user.token_version, 2);

    // 2. Verify migrated devices, PKs, MAC addresses, and backfilled peer_id_binding_version == 1
    let d1 = store
        .get_device_by_peer_id("700000001")
        .await
        .unwrap()
        .expect("device 700000001");
    let d2 = store
        .get_device_by_peer_id("700000002")
        .await
        .unwrap()
        .expect("device 700000002");
    let d3 = store
        .get_device_by_peer_id("700000003")
        .await
        .unwrap()
        .expect("device 700000003");
    assert_eq!(d1.owner_user_id.as_deref(), Some(LEGACY_USER_ID));
    assert_eq!(d1.mac_address.as_deref(), Some("aa:bb:cc:00:00:01"));
    assert_eq!(d1.peer_id_binding_version, 1);
    assert_eq!(d1.pk.as_deref(), Some([0x11u8; 32].as_slice()));

    assert_eq!(d2.device_group_id.as_deref(), Some(LEGACY_GROUP_ID));
    assert_eq!(d2.mac_address.as_deref(), Some("aa:bb:cc:00:00:02"));
    assert_eq!(d2.peer_id_binding_version, 1);
    assert_eq!(d2.pk.as_deref(), Some([0x22u8; 32].as_slice()));

    assert_eq!(d3.owner_user_id.as_deref(), Some(LEGACY_ADMIN_ID));
    assert_eq!(d3.mac_address.as_deref(), Some("aa:bb:cc:00:00:03"));
    assert_eq!(d3.peer_id_binding_version, 1);
    assert_eq!(d3.pk.as_deref(), Some([0x33u8; 32].as_slice()));

    // 3. Verify migrated device authorization + pagination + overflow page
    // `legacy_user` sees owned (700000001) + group-ACL (700000002) ONLY (NOT admin's 700000003).
    let user_peers_p1 = store
        .list_accessible_peers(&user, 1, 1, None)
        .await
        .unwrap();
    assert_eq!(user_peers_p1.total, 2);
    assert_eq!(user_peers_p1.data.len(), 1);
    let user_peers_p2 = store
        .list_accessible_peers(&user, 2, 1, None)
        .await
        .unwrap();
    assert_eq!(user_peers_p2.total, 2);
    assert_eq!(user_peers_p2.data.len(), 1);
    let mut visible_ids = vec![
        user_peers_p1.data[0].peer_id.clone(),
        user_peers_p2.data[0].peer_id.clone(),
    ];
    visible_ids.sort();
    assert_eq!(visible_ids, vec!["700000001", "700000002"]);

    // Overflow page for device listing preserves `total == 2` and returns empty data.
    let user_peers_overflow = store
        .list_accessible_peers(&user, 99, 10, None)
        .await
        .unwrap();
    assert_eq!(user_peers_overflow.total, 2);
    assert!(user_peers_overflow.data.is_empty());

    // Admin sees all 3 devices with overflow page preserving `total == 3`.
    let admin_peers_p1 = store
        .list_accessible_peers(&admin, 1, 2, None)
        .await
        .unwrap();
    assert_eq!(admin_peers_p1.total, 3);
    assert_eq!(admin_peers_p1.data.len(), 2);
    let admin_peers_overflow = store
        .list_accessible_peers(&admin, 50, 2, None)
        .await
        .unwrap();
    assert_eq!(admin_peers_overflow.total, 3);
    assert!(admin_peers_overflow.data.is_empty());

    // 4. Verify migrated shared address book authorization (`rule == 1` read-only for legacy_user)
    let rule = store
        .authorize_ab_access(&user, LEGACY_AB_ID)
        .await
        .unwrap();
    assert_eq!(rule, 1, "legacy_user must retain read-only (rule=1) ACL");

    // 5. Verify migrated address book normal pagination, deterministic ordering & page-scoped tags
    let (q0, r0) = store.ab_tag_query_stats();
    let ab_p1 = store
        .list_ab_peers(&user, LEGACY_AB_ID, 1, 2)
        .await
        .unwrap();
    let (q1, r1) = store.ab_tag_query_stats();
    assert_eq!(ab_p1.total, 5);
    assert_eq!(ab_p1.data.len(), 2);
    assert_eq!(ab_p1.data[0].peer_id, "700000001");
    assert_eq!(ab_p1.data[0].tags, vec!["db", "prod"]);
    assert_eq!(ab_p1.data[1].peer_id, "700000002");
    assert_eq!(ab_p1.data[1].tags, vec!["edge"]);
    assert_eq!(
        q1 - q0,
        1,
        "page 1 must execute exactly 1 page-scoped tag query"
    );
    assert_eq!(
        r1 - r0,
        3,
        "page 1 must fetch ONLY the 3 tag rows belonging to page-1 peers (not all 6)"
    );

    let (q2_before, r2_before) = store.ab_tag_query_stats();
    let ab_p2 = store
        .list_ab_peers(&user, LEGACY_AB_ID, 2, 2)
        .await
        .unwrap();
    let (q2_after, r2_after) = store.ab_tag_query_stats();
    assert_eq!(ab_p2.total, 5);
    assert_eq!(ab_p2.data.len(), 2);
    assert_eq!(ab_p2.data[0].peer_id, "700000003");
    assert_eq!(ab_p2.data[0].tags, vec!["prod"]);
    assert!(ab_p2.data[0].force_always_relay);
    assert_eq!(ab_p2.data[1].peer_id, "700000004");
    assert_eq!(ab_p2.data[1].tags, vec!["db", "edge"]);
    assert_eq!(q2_after - q2_before, 1);
    assert_eq!(r2_after - r2_before, 3);

    let ab_p3 = store
        .list_ab_peers(&user, LEGACY_AB_ID, 3, 2)
        .await
        .unwrap();
    assert_eq!(ab_p3.total, 5);
    assert_eq!(ab_p3.data.len(), 1);
    assert_eq!(ab_p3.data[0].peer_id, "700000005");
    assert!(ab_p3.data[0].tags.is_empty());

    // Overflow page on migrated address book: preserves `total == 5`, empty list, 0 tag queries/rows!
    let (qo_before, ro_before) = store.ab_tag_query_stats();
    let ab_overflow = store
        .list_ab_peers(&user, LEGACY_AB_ID, 99, 2)
        .await
        .unwrap();
    let (qo_after, ro_after) = store.ab_tag_query_stats();
    assert_eq!(ab_overflow.total, 5);
    assert!(ab_overflow.data.is_empty());
    assert_eq!(qo_after - qo_before, 0, "overflow page must skip tag query");
    assert_eq!(
        ro_after - ro_before,
        0,
        "overflow page must fetch 0 tag rows"
    );

    eprintln!(
        "[LEGACY FIXTURE MIGRATION] PASS engine={} start_version={} migrated_version={} devices=3 ab_peers=5 page1_tag_rows=3 overflow_tag_queries=0",
        store.engine_name(),
        start_ver,
        migrated_ver
    );
}

#[tokio::test]
async fn sqlite_legacy_v1_fixture_migrates_to_v4_and_matches_contracts() {
    let file = NamedTempFile::new().unwrap();

    // Step 1: Seed authentic SQLite schema version 1 + legacy fixture rows
    let opts = SqliteConnectOptions::new()
        .filename(file.path())
        .create_if_missing(true)
        .foreign_keys(true);
    let seed_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();
    let v1_migrator = Migrator {
        migrations: Cow::Owned(vec![Migration::new(
            1,
            Cow::Borrowed("initial_schema"),
            MigrationType::Simple,
            SQLITE_V1_SCHEMA.into_sql_str(),
            false,
        )]),
        ..Migrator::DEFAULT
    };
    v1_migrator.run(&seed_pool).await.unwrap();
    sqlx::raw_sql(SQLITE_V1_FIXTURE)
        .execute(&seed_pool)
        .await
        .unwrap();
    let (start_ver,): (i64,) =
        sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&seed_pool)
            .await
            .unwrap();
    assert_eq!(
        start_ver, 1,
        "SQLite legacy fixture must start at schema v1"
    );
    seed_pool.close().await;

    // Step 2: Open with current Store, run full upgrade migration (v1 -> v4), verify contracts
    let mk = MasterKey::generate();
    let store = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let (migrated_ver,): (i64,) =
        sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(store.as_sqlite().unwrap().read_pool())
            .await
            .unwrap();
    assert_eq!(
        migrated_ver, 4,
        "SQLite store must upgrade fixture to schema v4"
    );

    assert_upgraded_fixture_contracts(&store, start_ver, migrated_ver).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_legacy_v1_fixture_migrates_to_v2_and_matches_contracts() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!(
                "CI requires CINDER_TEST_POSTGRES_URL so postgres_legacy_v1_fixture_migrates_to_v2_and_matches_contracts never skips"
            );
        }
        eprintln!(
            "skipping postgres_legacy_v1_fixture_migrates_to_v2_and_matches_contracts: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };

    let test_schema = format!("cinder_legfix_{}", Uuid::now_v7().simple());
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_pg_url)
        .await
        .expect("connect PG admin");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(&admin_pool)
        .await
        .expect("create legacy fixture schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{test_schema}");

    // Step 1: Seed authentic PostgreSQL schema version 1 + legacy fixture rows
    let seed_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&pg_url)
        .await
        .expect("connect PG seed pool");
    let v1_migrator = Migrator {
        migrations: Cow::Owned(vec![Migration::new(
            1,
            Cow::Borrowed("initial_schema"),
            MigrationType::Simple,
            PG_V1_SCHEMA.into_sql_str(),
            false,
        )]),
        ..Migrator::DEFAULT
    };
    v1_migrator.run(&seed_pool).await.unwrap();
    sqlx::raw_sql(PG_V1_FIXTURE)
        .execute(&seed_pool)
        .await
        .unwrap();
    let (start_ver,): (i64,) =
        sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations WHERE success = TRUE")
            .fetch_one(&seed_pool)
            .await
            .unwrap();
    assert_eq!(start_ver, 1, "PG legacy fixture must start at schema v1");
    seed_pool.close().await;

    // Step 2: Open with current Store, run full upgrade migration (v1 -> v2), verify contracts
    let mk = MasterKey::generate();
    let store = Store::connect_postgres(&pg_url, mk.db_envelope().unwrap())
        .await
        .expect("connect PG store");
    store.migrate().await.expect("migrate PG legacy fixture");

    let (migrated_ver,): (i64,) =
        sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations WHERE success = TRUE")
            .fetch_one(store.as_postgres().unwrap().pool())
            .await
            .unwrap();
    assert_eq!(
        migrated_ver, 2,
        "PG store must upgrade fixture to schema v2"
    );

    assert_upgraded_fixture_contracts(&store, start_ver, migrated_ver).await;

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(&admin_pool)
    .await
    .expect("drop legacy fixture schema");
    admin_pool.close().await;
}
