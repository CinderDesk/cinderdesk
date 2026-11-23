use chrono::{DateTime, Duration, Utc};
use cinder_core::{
    AttemptId, CompletedSession, DirtyPresence, MasterKey, PeerRecord, Principal,
    RegisterPkOutcome, Role, SessionId, hash_password,
};
use cinder_store::{
    AddAbPeerInput, ConnAuditInput, CreateTokenInput, CreateUserInput, ExpectedDeviceBinding,
    PgLeaderLock, PgLockMonitorOutcome, SecurityAuditInput, Store, StoreError, SysinfoTelemetry,
    UpdateDeviceAdminInput, UpdateUserAdminInput,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct AbTagMetricsRecorder {
    tag_queries: AtomicU64,
    tag_rows_fetched: AtomicU64,
}

struct AtomicCounterHandle(&'static AtomicU64);

impl metrics::CounterFn for AtomicCounterHandle {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }
    fn absolute(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }
}

impl metrics::Recorder for &'static AbTagMetricsRecorder {
    fn describe_counter(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }
    fn register_counter(
        &self,
        key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Counter {
        match key.name() {
            "cinder_store_ab_tag_queries_total" => {
                metrics::Counter::from_arc(Arc::new(AtomicCounterHandle(&self.tag_queries)))
            }
            "cinder_store_ab_tag_rows_fetched_total" => {
                metrics::Counter::from_arc(Arc::new(AtomicCounterHandle(&self.tag_rows_fetched)))
            }
            _ => metrics::Counter::noop(),
        }
    }
    fn register_gauge(
        &self,
        _key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

fn ab_tag_metrics() -> &'static AbTagMetricsRecorder {
    static RECORDER: OnceLock<AbTagMetricsRecorder> = OnceLock::new();
    let rec = RECORDER.get_or_init(|| AbTagMetricsRecorder {
        tag_queries: AtomicU64::new(0),
        tag_rows_fetched: AtomicU64::new(0),
    });
    let _ = metrics::set_global_recorder(rec);
    rec
}

async fn run_dual_engine_conformance(store: &Store, master_key: &MasterKey) {
    store.migrate().await.expect("migrate");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("canary init");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("canary re-verify");
    store.health_check().await.expect("health check");

    // 1. Sub-second timestamp roundtrip precision
    let precise_ts = DateTime::parse_from_rfc3339("2026-11-21T08:15:30.789Z")
        .unwrap()
        .with_timezone(&Utc);
    let p1 = PeerRecord {
        peer_id: "500000001".to_owned(),
        binding: None,
        hw_uuid: b"hw-dual-01".to_vec(),
        pk: vec![0x11; 32],
        last_ip: "198.51.100.11".to_owned(),
        updated_at: precise_ts,
    };
    let (p1_outcome, p1_binding) = store.register_peer_pk_atomic_bound(p1).await.unwrap();
    assert_eq!(p1_outcome, RegisterPkOutcome::Ok);
    assert!(p1_binding.is_some());
    let dev1 = store
        .get_device_by_peer_id("500000001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        dev1.last_seen_at.unwrap().timestamp_millis(),
        precise_ts.timestamp_millis()
    );

    // 1b. S3: One-time bootstrap admin on fresh empty DB
    let bootstrap_s3 = store
        .ensure_bootstrap_admin("boot_s3_admin", "BootstrapPass!123")
        .await
        .unwrap()
        .expect("S3: first bootstrap on empty DB must create admin");
    assert_eq!(bootstrap_s3.role, "admin");
    assert!(bootstrap_s3.is_active);
    assert!(
        store
            .ensure_bootstrap_admin("boot_s3_admin", "DifferentPass!456")
            .await
            .unwrap()
            .is_none(),
        "S3: second bootstrap call must be a no-op"
    );

    // 2. Unicode + ASCII case-folding normalized uniqueness (`Admin` vs `admin`, `Älice` vs `älice`)
    let admin = store
        .create_user(CreateUserInput {
            username: "Admin".to_owned(),
            email: Some("Admin@Example.com".to_owned()),
            display_name: Some("Root Admin".to_owned()),
            password_hash: Some(hash_password("Pass!123456").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // S3: Rotate password, disable, then delete bootstrap admin (now that `admin` is also active);
    // restarting with bootstrap env vars MUST NOT overwrite, re-enable, or recreate it!
    let rotated_hash = hash_password("RotatedPass!789").unwrap();
    let disabled_boot = store
        .update_user_admin(
            &bootstrap_s3.id,
            UpdateUserAdminInput {
                is_active: Some(false),
                password_hash: Some(rotated_hash),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(!disabled_boot.is_active);
    assert!(
        store
            .ensure_bootstrap_admin("boot_s3_admin", "BootstrapPass!123")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .get_user_by_id(&bootstrap_s3.id)
            .await
            .unwrap()
            .expect("bootstrap user still present")
            .is_active
    );
    let deleted_boot_id = store
        .delete_user_admin(&bootstrap_s3.id, Some(&admin.id), None)
        .await
        .unwrap();
    assert_eq!(deleted_boot_id, bootstrap_s3.id);
    assert!(
        store
            .ensure_bootstrap_admin("boot_s3_admin", "BootstrapPass!123")
            .await
            .unwrap()
            .is_none(),
        "S3: deleted bootstrap admin must never be recreated on restart"
    );
    assert!(
        store
            .get_user_by_username("boot_s3_admin")
            .await
            .unwrap()
            .is_none()
    );

    let dup_ascii = store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(dup_ascii, StoreError::Conflict(_)));

    let alice = store
        .create_user(CreateUserInput {
            username: "alice".to_owned(),
            email: Some("Älice@example.com".to_owned()),
            display_name: Some("Alice".to_owned()),
            password_hash: Some(hash_password("Pass!123456").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let dup_unicode_email = store
        .create_user(CreateUserInput {
            username: "alice2".to_owned(),
            email: Some("älice@example.com".to_owned()),
            display_name: None,
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(dup_unicode_email, StoreError::Conflict(_)));

    // 3. Last active admin protection (cannot demote, disable, or delete last active admin)
    assert!(matches!(
        store
            .update_user_admin(
                &admin.id,
                UpdateUserAdminInput {
                    is_active: Some(false),
                    ..Default::default()
                },
                None
            )
            .await
            .unwrap_err(),
        StoreError::Conflict(_)
    ));
    assert!(matches!(
        store
            .delete_user_admin(&admin.id, None, None)
            .await
            .unwrap_err(),
        StoreError::Conflict(_)
    ));

    // 4. Concurrent first RegisterPk: strictly ONE conflicting binding may succeed (F09)
    let s1 = store.clone();
    let s2 = store.clone();
    let (r1, r2) = tokio::join!(
        s1.register_peer_pk_atomic(PeerRecord {
            peer_id: "500000002".to_owned(),
            binding: None,
            hw_uuid: b"hw-alpha".to_vec(),
            pk: vec![0xAA; 32],
            last_ip: "198.51.100.21".to_owned(),
            updated_at: Utc::now(),
        }),
        s2.register_peer_pk_atomic(PeerRecord {
            peer_id: "500000002".to_owned(),
            binding: None,
            hw_uuid: b"hw-beta".to_vec(),
            pk: vec![0xBB; 32],
            last_ip: "198.51.100.22".to_owned(),
            updated_at: Utc::now(),
        })
    );
    let o1 = r1.unwrap();
    let o2 = r2.unwrap();
    assert_ne!(o1, o2);
    assert!(o1 == RegisterPkOutcome::Ok || o2 == RegisterPkOutcome::Ok);

    // 5. Unattended sysinfo never overwrites admin ownership/alias/status & monotonic presence (F03, F11)
    let (updated_dev, prev_owner) = store
        .update_device_admin(
            "500000001",
            UpdateDeviceAdminInput {
                alias: Some(Some("Studio Mac".to_owned())),
                owner_user_id: Some(Some(alice.id.clone())),
                status: Some("approved".to_owned()),
                note: Some(Some("prod".to_owned())),
                ..Default::default()
            },
            Some(SecurityAuditInput {
                event_type: "device.updated",
                actor_user_id: Some(&admin.id),
                actor_username: Some(&admin.username),
                actor_ip: Some("127.0.0.1"),
                target_type: Some("device"),
                target_id: Some("500000001"),
                metadata_json: None,
            }),
        )
        .await
        .unwrap();
    assert!(prev_owner.is_none());
    assert_eq!(
        updated_dev.owner_user_id.as_deref(),
        Some(alice.id.as_str())
    );
    assert_eq!(updated_dev.alias.as_deref(), Some("Studio Mac"));

    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "500000001".to_owned(),
            hostname: Some("studio-mac.local".to_owned()),
            os_username: Some("alice".to_owned()),
            platform: Some("macOS".to_owned()),
            os: Some("macOS 15".to_owned()),
            cpu: Some("Apple M4".to_owned()),
            memory: Some("32 GB".to_owned()),
            client_version: Some("1.5.3".to_owned()),
            mac_address: Some("aa:bb:cc:dd:ee:11".to_owned()),
            http_last_ip: Some("203.0.113.44".to_owned()),
            info_json: Some(r#"{"cpu":"Apple M4","mac":"aa:bb:cc:dd:ee:11"}"#.to_owned()),
        })
        .await
        .unwrap();
    let after_sys = store
        .get_device_by_peer_id("500000001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_sys.owner_user_id.as_deref(), Some(alice.id.as_str()));
    assert_eq!(after_sys.alias.as_deref(), Some("Studio Mac"));
    assert_eq!(after_sys.last_ip.as_deref(), Some("198.51.100.11"));
    assert_eq!(after_sys.http_last_ip.as_deref(), Some("203.0.113.44"));
    assert_eq!(after_sys.mac_address.as_deref(), Some("aa:bb:cc:dd:ee:11"));

    // Delayed presence batch older than last_seen_at must not regress
    let regressed = store
        .flush_presence_batch(&[DirtyPresence {
            peer_id: "500000001".to_owned(),
            binding: p1_binding.clone(),
            last_ip: "10.0.0.1".to_owned(),
            last_seen_utc: precise_ts - Duration::seconds(60),
        }])
        .await
        .unwrap();
    assert_eq!(regressed, 0);

    // Delayed presence batch with stale binding_version MUST NOT overwrite even with fresher ts!
    let stale_binding = p1_binding.as_ref().map(|b| cinder_core::PeerBinding {
        device_id: b.device_id.clone(),
        binding_version: b.binding_version + 99,
    });
    let mismatched_binding_rows = store
        .flush_presence_batch(&[DirtyPresence {
            peer_id: "500000001".to_owned(),
            binding: stale_binding,
            last_ip: "10.0.0.9".to_owned(),
            last_seen_utc: Utc::now() + Duration::seconds(60),
        }])
        .await
        .unwrap();
    assert_eq!(
        mismatched_binding_rows, 0,
        "R01: mismatched binding_version must never update device row"
    );

    // Unbounded owned peer set
    let owned = store.list_owned_peer_ids(&alice.id).await.unwrap();
    assert!(owned.contains("500000001"));
    assert!(!owned.contains("500000002"));

    // 6. Personal Address Book + AEAD password roundtrip + F14 live telemetry join + 101 pagination
    let ab_guid = store.get_or_create_personal_ab(&alice).await.unwrap();
    store
        .add_ab_peer(
            &alice,
            &ab_guid,
            AddAbPeerInput {
                peer_id: "500000001".to_owned(),
                alias: Some("My Studio".to_owned()),
                username: Some("stale-user".to_owned()),
                hostname: Some("stale-host".to_owned()),
                platform: Some("Linux".to_owned()),
                password_hash: None,
                password_plain: Some("SuperSecret!42".to_owned()),
                force_always_relay: true,
                rdp_port: None,
                rdp_username: None,
                note: Some("primary".to_owned()),
                tags: vec!["work".to_owned(), "mac".to_owned()],
            },
        )
        .await
        .unwrap();
    let ab_page = store.list_ab_peers(&alice, &ab_guid, 1, 50).await.unwrap();
    assert_eq!(ab_page.total, 1);
    assert_eq!(ab_page.data[0].password, "SuperSecret!42");
    assert_eq!(ab_page.data[0].hostname, "studio-mac.local"); // F14 live telemetry wins
    assert_eq!(ab_page.data[0].username, "alice");
    assert_eq!(ab_page.data[0].platform, "macOS");
    assert_eq!(ab_page.data[0].alias, "My Studio"); // user alias preserved
    assert!(ab_page.data[0].same_server);
    assert_eq!(ab_page.data[0].tags, vec!["mac", "work"]);

    // Real 101-contact pagination parity on BOTH SQLite and PostgreSQL
    for i in 1..=100u32 {
        store
            .add_ab_peer(
                &alice,
                &ab_guid,
                AddAbPeerInput {
                    peer_id: format!("59000{:04}", i),
                    alias: Some(format!("Node {i}")),
                    username: None,
                    hostname: None,
                    platform: None,
                    password_hash: None,
                    password_plain: None,
                    force_always_relay: false,
                    rdp_port: None,
                    rdp_username: None,
                    note: None,
                    tags: vec![],
                },
            )
            .await
            .unwrap();
    }
    let ab_p1 = store.list_ab_peers(&alice, &ab_guid, 1, 100).await.unwrap();
    let ab_p2 = store.list_ab_peers(&alice, &ab_guid, 2, 100).await.unwrap();
    assert_eq!(ab_p1.total, 101);
    assert_eq!(ab_p1.data.len(), 100);
    assert_eq!(ab_p2.total, 101);
    assert_eq!(ab_p2.data.len(), 1);
    // Clean up extra 100 contacts so subsequent assertions see clean state
    let cleanup_ids: Vec<String> = (1..=100u32).map(|i| format!("59000{:04}", i)).collect();
    store
        .delete_ab_peers(&alice, &ab_guid, &cleanup_ids)
        .await
        .unwrap();
    assert_eq!(
        store
            .list_ab_peers(&alice, &ab_guid, 1, 50)
            .await
            .unwrap()
            .total,
        1
    );

    // 7. DB constraints: duplicate `everyone` rule & cross-AB tagging MUST be rejected on BOTH engines
    let shared_ab_id = Uuid::now_v7();
    let other_ab_id = Uuid::now_v7();
    let now = Utc::now();
    match store {
        Store::Sqlite(sq) => {
            let now_ms = now.timestamp_millis();
            for ab in [shared_ab_id, other_ab_id] {
                sqlx::query("INSERT INTO address_books (id, kind, name, created_at, updated_at) VALUES (?, 'shared', 'Shared', ?, ?)")
                    .bind(ab.to_string()).bind(now_ms).bind(now_ms)
                    .execute(sq.write_pool()).await.unwrap();
            }
            sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES (?, ?, 'everyone', NULL, 2)")
                .bind(Uuid::now_v7().to_string()).bind(shared_ab_id.to_string())
                .execute(sq.write_pool()).await.unwrap();
            let dup_everyone = sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES (?, ?, 'everyone', NULL, 1)")
                .bind(Uuid::now_v7().to_string()).bind(shared_ab_id.to_string())
                .execute(sq.write_pool()).await;
            assert!(dup_everyone.is_err(), "duplicate everyone rule must fail");

            let peer_row = Uuid::now_v7().to_string();
            let other_tag = Uuid::now_v7().to_string();
            sqlx::query("INSERT INTO address_book_peers (id, ab_id, peer_id, created_at, updated_at) VALUES (?, ?, '999000111', ?, ?)")
                .bind(&peer_row).bind(shared_ab_id.to_string()).bind(now_ms).bind(now_ms)
                .execute(sq.write_pool()).await.unwrap();
            sqlx::query("INSERT INTO address_book_tags (id, ab_id, name, created_at) VALUES (?, ?, 'foreign', ?)")
                .bind(&other_tag).bind(other_ab_id.to_string()).bind(now_ms)
                .execute(sq.write_pool()).await.unwrap();
            let cross_tag = sqlx::query(
                "INSERT INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id) VALUES (?, ?, ?)",
            )
            .bind(shared_ab_id.to_string())
            .bind(&peer_row)
            .bind(&other_tag)
            .execute(sq.write_pool())
            .await;
            assert!(
                cross_tag.is_err(),
                "cross-AB tagging must fail composite FK"
            );

            // User > Everyone precedence (explicit user RO=1 overrides everyone RW=2)
            sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES (?, ?, 'user', ?, 1)")
                .bind(Uuid::now_v7().to_string()).bind(shared_ab_id.to_string()).bind(&alice.id)
                .execute(sq.write_pool()).await.unwrap();
        }
        Store::Postgres(pg) => {
            for ab in [shared_ab_id, other_ab_id] {
                sqlx::query("INSERT INTO address_books (id, kind, name, created_at, updated_at) VALUES ($1, 'shared', 'Shared', $2, $3)")
                    .bind(ab).bind(now).bind(now)
                    .execute(pg.pool()).await.unwrap();
            }
            sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES ($1, $2, 'everyone', NULL, 2)")
                .bind(Uuid::now_v7()).bind(shared_ab_id)
                .execute(pg.pool()).await.unwrap();
            let dup_everyone = sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES ($1, $2, 'everyone', NULL, 1)")
                .bind(Uuid::now_v7()).bind(shared_ab_id)
                .execute(pg.pool()).await;
            assert!(dup_everyone.is_err(), "duplicate everyone rule must fail");

            let peer_row = Uuid::now_v7();
            let other_tag = Uuid::now_v7();
            sqlx::query("INSERT INTO address_book_peers (id, ab_id, peer_id, created_at, updated_at) VALUES ($1, $2, '999000111', $3, $4)")
                .bind(peer_row).bind(shared_ab_id).bind(now).bind(now)
                .execute(pg.pool()).await.unwrap();
            sqlx::query("INSERT INTO address_book_tags (id, ab_id, name, created_at) VALUES ($1, $2, 'foreign', $3)")
                .bind(other_tag).bind(other_ab_id).bind(now)
                .execute(pg.pool()).await.unwrap();
            let cross_tag = sqlx::query("INSERT INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id) VALUES ($1, $2, $3)")
                .bind(shared_ab_id).bind(peer_row).bind(other_tag)
                .execute(pg.pool()).await;
            assert!(
                cross_tag.is_err(),
                "cross-AB tagging must fail composite FK"
            );

            let alice_uid = Uuid::parse_str(&alice.id).unwrap();
            sqlx::query("INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES ($1, $2, 'user', $3, 1)")
                .bind(Uuid::now_v7()).bind(shared_ab_id).bind(alice_uid)
                .execute(pg.pool()).await.unwrap();
        }
    }
    assert_eq!(
        store
            .authorize_ab_access(&alice, &shared_ab_id.to_string())
            .await
            .unwrap(),
        1
    );

    // 8. Audits: F05 server_relay idempotency & F13 orphaned close leaves duration_ms=None
    let sid = SessionId::new();
    let sess = CompletedSession {
        session_id: sid,
        attempt_id: AttemptId::new(),
        relay_uuid: "relay-dual-1".to_owned(),
        source_peer_id: None,
        source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 4444)),
        target_peer_id: "500000001".to_owned(),
        started_at: Utc::now() - Duration::seconds(5),
        closed_at: Utc::now(),
        bytes_tx: 4096,
        bytes_rx: 8192,
        kicked: false,
    };
    store.record_completed_relay_session(&sess).await.unwrap();
    store.record_completed_relay_session(&sess).await.unwrap(); // idempotent retry
    let relay_rows: Vec<_> = store
        .list_conn_audits(Some("500000001"), 20)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.session_id.as_deref() == Some(&sid.to_string()))
        .collect();
    assert_eq!(relay_rows.len(), 1);

    assert!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("99".to_owned()),
                session_id: None,
                client_nonce: Some("orphan-close-nonce".to_owned()),
                conn_type: None,
                action: Some("close".to_owned()),
                source_peer_id: None,
                source_name: None,
                source_ip: None,
                info_json: None,
            })
            .await
            .unwrap()
    );
    let orphan = store
        .list_conn_audits(Some("500000001"), 20)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.client_nonce.as_deref() == Some("orphan-close-nonce"))
        .unwrap();
    assert!(orphan.duration_ms.is_none());

    // 9. Rotating admin refresh token replay detection + M2-02 stale token_version rejection
    let (_, _) = store
        .create_admin_refresh_token(
            &alice.id,
            alice.token_version,
            "rt-hash-1",
            Some("127.0.0.1"),
            Utc::now() + Duration::days(7),
            None,
        )
        .await
        .unwrap();
    let rotated_user = store
        .rotate_admin_refresh_token(
            "rt-hash-1",
            "rt-hash-2",
            Some("127.0.0.1"),
            Utc::now() + Duration::days(7),
        )
        .await
        .unwrap();
    assert_eq!(rotated_user.id, alice.id);
    // Replay of rt-hash-1 revokes whole family including rt-hash-2!
    assert!(matches!(
        store
            .rotate_admin_refresh_token(
                "rt-hash-1",
                "rt-hash-3",
                None,
                Utc::now() + Duration::days(7)
            )
            .await
            .unwrap_err(),
        StoreError::Forbidden(_)
    ));
    assert!(matches!(
        store
            .rotate_admin_refresh_token(
                "rt-hash-2",
                "rt-hash-4",
                None,
                Utc::now() + Duration::days(7)
            )
            .await
            .unwrap_err(),
        StoreError::Forbidden(_)
    ));

    // Stale expected_token_version rejected after password change
    let old_tv = alice.token_version;
    let updated_alice = store
        .update_user_admin(
            &alice.id,
            UpdateUserAdminInput {
                password_hash: Some(hash_password("BrandNew!999").unwrap()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(updated_alice.token_version > old_tv);
    assert!(matches!(
        store
            .create_access_token(CreateTokenInput {
                user_id: alice.id.clone(),
                expected_token_version: old_tv,
                token_hash: "client-stale".to_owned(),
                scope: "client".to_owned(),
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                created_ip: None,
                expires_at: Utc::now() + Duration::days(1),
            })
            .await
            .unwrap_err(),
        StoreError::Forbidden(_)
    ));

    // 9.5 F13 multi-stage audit close + reused conn_id orphan close + N14 conn_type range validation
    assert!(matches!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("oor-1".to_owned()),
                session_id: None,
                client_nonce: Some("nonce-oor-1".to_owned()),
                conn_type: Some(100_000),
                action: Some("new".to_owned()),
                source_peer_id: None,
                source_name: None,
                source_ip: None,
                info_json: None,
            })
            .await
            .unwrap_err(),
        StoreError::Validation(_)
    ));
    assert!(matches!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("oor-2".to_owned()),
                session_id: None,
                client_nonce: Some("nonce-oor-2".to_owned()),
                conn_type: Some(-100_000),
                action: Some("new".to_owned()),
                source_peer_id: None,
                source_name: None,
                source_ip: None,
                info_json: None,
            })
            .await
            .unwrap_err(),
        StoreError::Validation(_)
    ));

    // Multi-stage open (`new` + classified stage row) then `close`, then reused `conn_id` orphan `close`
    assert!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("reuse-7".to_owned()),
                session_id: None,
                client_nonce: Some("reuse-n1".to_owned()),
                conn_type: None,
                action: Some("new".to_owned()),
                source_peer_id: Some("777000111".to_owned()),
                source_name: None,
                source_ip: Some("10.0.0.5".to_owned()),
                info_json: None,
            })
            .await
            .unwrap()
    );
    assert!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("reuse-7".to_owned()),
                session_id: None,
                client_nonce: Some("reuse-n2".to_owned()),
                conn_type: Some(0),
                action: Some("auth".to_owned()),
                source_peer_id: Some("777000111".to_owned()),
                source_name: None,
                source_ip: Some("10.0.0.5".to_owned()),
                info_json: None,
            })
            .await
            .unwrap()
    );
    assert!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("reuse-7".to_owned()),
                session_id: None,
                client_nonce: Some("reuse-n3".to_owned()),
                conn_type: Some(0),
                action: Some("close".to_owned()),
                source_peer_id: Some("777000111".to_owned()),
                source_name: None,
                source_ip: Some("10.0.0.5".to_owned()),
                info_json: None,
            })
            .await
            .unwrap()
    );
    // Reused conn_id where opening packet was lost: MUST NOT correlate with leftover `auth` row!
    assert!(
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000001".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("reuse-7".to_owned()),
                session_id: None,
                client_nonce: Some("reuse-n4-orphan".to_owned()),
                conn_type: Some(0),
                action: Some("close".to_owned()),
                source_peer_id: Some("777000111".to_owned()),
                source_name: None,
                source_ip: Some("10.0.0.5".to_owned()),
                info_json: None,
            })
            .await
            .unwrap()
    );
    let audits_500 = store.list_conn_audits(Some("500000001"), 50).await.unwrap();
    let orphan_close = audits_500
        .iter()
        .find(|a| a.client_nonce.as_deref() == Some("reuse-n4-orphan"))
        .expect("orphan close persisted");
    assert_eq!(
        orphan_close.duration_ms, None,
        "F13: orphan close on reused conn_id must not pick up leftover stage row"
    );

    // 10. hbbs SQLite import idempotency + F07 GUID rename & conflict isolation into BOTH engines!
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
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, '500000099', ?, ?, 1, 'imported', '{\"ip\":\"10.1.2.3\"}')")
        .bind(&b"dual-guid-01"[..])
        .bind(&b"dual-hw-01"[..])
        .bind(vec![0x77u8; 32])
        .execute(&hbbs_pool)
        .await
        .unwrap();
    hbbs_pool.close().await;

    let first_imp = store
        .import_hbbs_sqlite(src_hbbs.path(), false)
        .await
        .unwrap();
    assert_eq!(first_imp.inserted, 1);
    let second_imp = store
        .import_hbbs_sqlite(src_hbbs.path(), false)
        .await
        .unwrap();
    assert_eq!(second_imp.skipped_unchanged, 1);

    // Second import DB exercising F07:
    // - Row A: same GUID `dual-guid-01` renamed to `500000199` (MUST rename cleanly!)
    // - Row B: DIFFERENT GUID `dual-guid-impostor` reusing existing peer_id `500000199` (MUST skip as identity conflict!)
    // - Row C: unrelated brand-new peer `500000299` (MUST still insert cleanly!)
    let src_hbbs2 = NamedTempFile::new().unwrap();
    let hbbs_pool2 = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(src_hbbs2.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, user BLOB, status INTEGER, note TEXT, info TEXT)",
    )
    .execute(&hbbs_pool2)
    .await
    .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, '500000199', ?, ?, 1, 'renamed', '{\"ip\":\"10.1.2.4\"}')")
        .bind(&b"dual-guid-01"[..])
        .bind(&b"dual-hw-01"[..])
        .bind(vec![0x77u8; 32])
        .execute(&hbbs_pool2)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, '500000199', ?, ?, 1, 'impostor', '{\"ip\":\"10.9.9.9\"}')")
        .bind(&b"dual-guid-impostor"[..])
        .bind(&b"dual-hw-bad"[..])
        .bind(vec![0x88u8; 32])
        .execute(&hbbs_pool2)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, '500000299', ?, ?, 1, 'unrelated', '{\"ip\":\"10.1.2.5\"}')")
        .bind(&b"dual-guid-02"[..])
        .bind(&b"dual-hw-02"[..])
        .bind(vec![0x99u8; 32])
        .execute(&hbbs_pool2)
        .await
        .unwrap();
    hbbs_pool2.close().await;

    let rename_imp = store
        .import_hbbs_sqlite(src_hbbs2.path(), false)
        .await
        .unwrap();
    assert_eq!(rename_imp.renamed, 1, "F07 GUID rename must succeed");
    assert_eq!(
        rename_imp.skipped_identity_conflict, 1,
        "F07 distinct GUID reusing public ID must be rejected as identity conflict"
    );
    assert_eq!(
        rename_imp.inserted, 1,
        "unrelated peer in same batch must still succeed"
    );
    assert!(
        store
            .get_device_by_peer_id("500000099")
            .await
            .unwrap()
            .is_none()
    );
    let renamed_dev = store
        .get_device_by_peer_id("500000199")
        .await
        .unwrap()
        .expect("renamed peer present");
    assert_eq!(
        renamed_dev.legacy_guid.as_deref(),
        Some(&b"dual-guid-01"[..])
    );
    assert!(
        store
            .get_device_by_peer_id("500000299")
            .await
            .unwrap()
            .is_some()
    );

    // 11. Admin overview counts, Fleet search parity (M2-11), F13 cross-session conn_id, & P1-1 identity version
    let admin_principal = Principal {
        user_id: admin.id.clone(),
        username: admin.username.clone(),
        display_name: admin.display_name.clone(),
        email: admin.email.clone(),
        role: Role::Admin,
        token_version: admin.token_version,
    };
    let counts = store.device_summary_counts(&admin_principal).await.unwrap();
    assert!(counts.total >= 3);
    let sec_audits = store
        .list_security_audits(Some("device.updated"), 10)
        .await
        .unwrap();
    assert!(!sec_audits.is_empty());

    // P1-1: Verify rename bumped cross-process device identity version (> 0)
    assert!(
        store.get_device_identity_version().await.unwrap() >= 1,
        "P1-1: rename / ownership update must bump cross-process authz.device_identity_version"
    );

    // M2-11: Fleet search MUST match `os` and `http_last_ip` identically in COUNT and SELECT
    store
        .update_sysinfo_telemetry(cinder_store::SysinfoTelemetry {
            peer_id: "500000888".to_owned(),
            hostname: Some("search-host".to_owned()),
            os_username: Some("ops".to_owned()),
            platform: Some("Linux".to_owned()),
            os: Some("Debian Bookworm 12.9".to_owned()),
            cpu: None,
            memory: None,
            client_version: None,
            mac_address: Some("11:22:33:44:55:66".to_owned()),
            http_last_ip: Some("198.51.100.77".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    let by_os = store
        .list_devices_admin(&admin_principal, Some("bookworm"), None, 1, 50)
        .await
        .unwrap();
    assert_eq!(by_os.total, 1);
    assert_eq!(by_os.data.len(), 1);
    assert_eq!(by_os.data[0].peer_id, "500000888");
    let by_http_ip = store
        .list_devices_admin(&admin_principal, Some("198.51.100.77"), None, 1, 50)
        .await
        .unwrap();
    assert_eq!(by_http_ip.total, 1);
    assert_eq!(by_http_ip.data.len(), 1);
    assert_eq!(by_http_ip.data[0].peer_id, "500000888");

    // F13: Cross-session conn_id reuse MUST respect session_id and never cross-seal S2 when S1 closes late
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "500000888".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("9090".to_owned()),
            session_id: Some("S1".to_owned()),
            client_nonce: Some("f13-s1-open".to_owned()),
            conn_type: None,
            action: Some("new".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: Some("10.0.0.1".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "500000888".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("9090".to_owned()),
            session_id: Some("S2".to_owned()),
            client_nonce: Some("f13-s2-open".to_owned()),
            conn_type: None,
            action: Some("new".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: Some("10.0.0.2".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    // S1 closes AFTER S2 opened
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "500000888".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("9090".to_owned()),
            session_id: Some("S1".to_owned()),
            client_nonce: Some("f13-s1-close".to_owned()),
            conn_type: None,
            action: Some("close".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    let f13_rows = store.list_conn_audits(Some("500000888"), 20).await.unwrap();
    let s1_open = f13_rows
        .iter()
        .find(|r| r.session_id.as_deref() == Some("S1") && r.action.as_deref() == Some("new"))
        .expect("S1 open row");
    let s2_open = f13_rows
        .iter()
        .find(|r| r.session_id.as_deref() == Some("S2") && r.action.as_deref() == Some("new"))
        .expect("S2 open row");
    assert!(
        s1_open.closed_at.is_some() && s1_open.duration_ms.unwrap_or(0) >= 60,
        "F13: S1 close must correlate with S1 open (~70ms), got {:?}",
        s1_open.duration_ms
    );
    assert!(
        s2_open.closed_at.is_none(),
        "F13: S1 close MUST NOT prematurely seal concurrent session S2"
    );
    // Now S2 closes cleanly later
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    store
        .record_conn_audit(ConnAuditInput {
            target_peer_id: "500000888".to_owned(),
            target_hw_uuid: None,
            conn_id: Some("9090".to_owned()),
            session_id: Some("S2".to_owned()),
            client_nonce: Some("f13-s2-close".to_owned()),
            conn_type: None,
            action: Some("close".to_owned()),
            source_peer_id: None,
            source_name: None,
            source_ip: None,
            info_json: None,
        })
        .await
        .unwrap();
    let f13_rows_after = store.list_conn_audits(Some("500000888"), 20).await.unwrap();
    let s2_open_after = f13_rows_after
        .iter()
        .find(|r| r.session_id.as_deref() == Some("S2") && r.action.as_deref() == Some("new"))
        .expect("S2 open row after close");
    assert!(
        s2_open_after.closed_at.is_some() && s2_open_after.duration_ms.unwrap_or(0) >= 45,
        "F13: S2 close must compute S2's own duration (~55ms), got {:?}",
        s2_open_after.duration_ms
    );

    // 14. R06: Legacy NULL-family refresh roots & split replacement chains (SQLite + PostgreSQL)
    {
        let admin_fresh = store.get_user_by_id(&admin.id).await.unwrap().unwrap();
        let alice_fresh = store.get_user_by_id(&alice.id).await.unwrap().unwrap();
        // Control: normal non-null family + another user must remain untouched
        let (_, normal_fam) = store
            .create_admin_refresh_token(
                &admin_fresh.id,
                admin_fresh.token_version,
                "r06-normal-tok",
                Some("127.0.0.1"),
                Utc::now() + Duration::days(7),
                None,
            )
            .await
            .unwrap();
        let (_, other_user_fam) = store
            .create_admin_refresh_token(
                &alice_fresh.id,
                alice_fresh.token_version,
                "r06-alice-tok",
                Some("127.0.0.1"),
                Utc::now() + Duration::days(7),
                None,
            )
            .await
            .unwrap();
        assert_ne!(normal_fam, other_user_fam);

        // Case A: Legacy NULL-family root rotated first time -> family_id MUST equal root.id
        // so generation 1, generation 2+, and concurrent revocations use the exact same lock key!
        let null_root_id = Uuid::now_v7();
        let exp_dt = Utc::now() + Duration::days(7);
        let now_dt = Utc::now();
        match store {
            Store::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, expires_at, created_at
                     ) VALUES (?, ?, ?, 'admin_refresh', NULL, ?, ?)",
                )
                .bind(null_root_id.to_string())
                .bind(&admin.id)
                .bind("r06-null-root-1")
                .bind(exp_dt.timestamp_millis())
                .bind(now_dt.timestamp_millis())
                .execute(sq.write_pool())
                .await
                .unwrap();
            }
            Store::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, expires_at, created_at
                     ) VALUES ($1, $2, $3, 'admin_refresh', NULL, $4, $5)",
                )
                .bind(null_root_id)
                .bind(Uuid::parse_str(&admin.id).unwrap())
                .bind("r06-null-root-1")
                .bind(exp_dt)
                .bind(now_dt)
                .execute(pg.pool())
                .await
                .unwrap();
            }
        }
        store
            .rotate_admin_refresh_token(
                "r06-null-root-1",
                "r06-null-gen2",
                Some("127.0.0.1"),
                exp_dt,
            )
            .await
            .expect("legacy NULL root first rotation must succeed");
        // Verify promoted family_id == null_root_id.to_string()
        let promoted_fam: Option<String> = match store {
            Store::Sqlite(sq) => sqlx::query_scalar(
                "SELECT family_id FROM access_tokens WHERE token_hash = 'r06-null-gen2'",
            )
            .fetch_one(sq.read_pool())
            .await
            .unwrap(),
            Store::Postgres(pg) => sqlx::query_scalar(
                "SELECT family_id FROM access_tokens WHERE token_hash = 'r06-null-gen2'",
            )
            .fetch_one(pg.pool())
            .await
            .unwrap(),
        };
        assert_eq!(
            promoted_fam.as_deref(),
            Some(null_root_id.to_string().as_str()),
            "R06: legacy NULL root must promote its own stable id as family_id"
        );

        // Interleave gen2 rotation and root revocation concurrently -> no refreshable descendant!
        let s_rot = store.clone();
        let s_rev = store.clone();
        let (rot_res, rev_res) = tokio::join!(
            s_rot.rotate_admin_refresh_token(
                "r06-null-gen2",
                "r06-null-gen3",
                Some("127.0.0.1"),
                exp_dt
            ),
            s_rev.revoke_admin_refresh_family_by_hash("r06-null-root-1"),
        );
        assert!(rev_res.is_ok());
        // If gen2 happened before revoke, revoke MUST have killed gen3; if revoke ran first, gen2 failed!
        let gen3_try = store
            .rotate_admin_refresh_token("r06-null-gen3", "r06-null-gen4", Some("127.0.0.1"), exp_dt)
            .await;
        assert!(
            gen3_try.is_err(),
            "R06: no descendant of revoked legacy NULL root may remain refreshable (gen2={rot_res:?})"
        );
        // Verify gen2 is also unrefreshable
        let gen2_retry = store
            .rotate_admin_refresh_token(
                "r06-null-gen2",
                "r06-null-gen2b",
                Some("127.0.0.1"),
                exp_dt,
            )
            .await;
        assert!(gen2_retry.is_err());

        // Case B: Pre-existing split historical chain (NULL ancestor already replaced_by a child
        // with a different or NULL family_id) -> revoking ancestor MUST revoke descendant chain!
        let hist_root = Uuid::now_v7();
        let hist_child = Uuid::now_v7();
        let hist_leaf = Uuid::now_v7();
        let hist_child_fam = Uuid::now_v7().to_string();
        match store {
            Store::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id, revoked_at, expires_at, created_at
                     ) VALUES (?, ?, 'r06-hist-root', 'admin_refresh', NULL, ?, ?, ?, ?)",
                )
                .bind(hist_root.to_string())
                .bind(&admin.id)
                .bind(hist_child.to_string())
                .bind(now_dt.timestamp_millis())
                .bind(exp_dt.timestamp_millis())
                .bind(now_dt.timestamp_millis())
                .execute(sq.write_pool())
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id, revoked_at, expires_at, created_at
                     ) VALUES (?, ?, 'r06-hist-child', 'admin_refresh', ?, ?, ?, ?, ?)",
                )
                .bind(hist_child.to_string())
                .bind(&admin.id)
                .bind(&hist_child_fam)
                .bind(hist_leaf.to_string())
                .bind(now_dt.timestamp_millis())
                .bind(exp_dt.timestamp_millis())
                .bind(now_dt.timestamp_millis())
                .execute(sq.write_pool())
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id, revoked_at, expires_at, created_at
                     ) VALUES (?, ?, 'r06-hist-leaf', 'admin_refresh', ?, NULL, NULL, ?, ?)",
                )
                .bind(hist_leaf.to_string())
                .bind(&admin.id)
                .bind(&hist_child_fam)
                .bind(exp_dt.timestamp_millis())
                .bind(now_dt.timestamp_millis())
                .execute(sq.write_pool())
                .await
                .unwrap();
            }
            Store::Postgres(pg) => {
                let admin_uid = Uuid::parse_str(&admin.id).unwrap();
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id, revoked_at, expires_at, created_at
                     ) VALUES ($1, $2, 'r06-hist-root', 'admin_refresh', NULL, $3, $4, $5, $6)",
                )
                .bind(hist_root)
                .bind(admin_uid)
                .bind(hist_child.to_string())
                .bind(now_dt)
                .bind(exp_dt)
                .bind(now_dt)
                .execute(pg.pool())
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id, revoked_at, expires_at, created_at
                     ) VALUES ($1, $2, 'r06-hist-child', 'admin_refresh', $3, $4, $5, $6, $7)",
                )
                .bind(hist_child)
                .bind(admin_uid)
                .bind(&hist_child_fam)
                .bind(hist_leaf.to_string())
                .bind(now_dt)
                .bind(exp_dt)
                .bind(now_dt)
                .execute(pg.pool())
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO access_tokens (
                        id, user_id, token_hash, scope, family_id, replaced_by_id, revoked_at, expires_at, created_at
                     ) VALUES ($1, $2, 'r06-hist-leaf', 'admin_refresh', $3, NULL, NULL, $4, $5)",
                )
                .bind(hist_leaf)
                .bind(admin_uid)
                .bind(&hist_child_fam)
                .bind(exp_dt)
                .bind(now_dt)
                .execute(pg.pool())
                .await
                .unwrap();
            }
        }
        // Replay or revoke on the replaced NULL ancestor MUST revoke the live descendant leaf!
        let replay_err = store
            .rotate_admin_refresh_token("r06-hist-root", "r06-hist-evil", Some("127.0.0.1"), exp_dt)
            .await
            .unwrap_err();
        assert!(matches!(replay_err, StoreError::Forbidden(_)));
        let leaf_err = store
            .rotate_admin_refresh_token(
                "r06-hist-leaf",
                "r06-hist-leaf2",
                Some("127.0.0.1"),
                exp_dt,
            )
            .await;
        assert!(
            leaf_err.is_err(),
            "R06: live descendant of replaced NULL ancestor must be revoked"
        );

        // Unrelated normal family for same user AND other user's family MUST remain valid!
        store
            .rotate_admin_refresh_token(
                "r06-normal-tok",
                "r06-normal-tok-2",
                Some("127.0.0.1"),
                exp_dt,
            )
            .await
            .expect("R06: unrelated family of same user must remain valid");
        store
            .rotate_admin_refresh_token(
                "r06-alice-tok",
                "r06-alice-tok-2",
                Some("127.0.0.1"),
                exp_dt,
            )
            .await
            .expect("R06: other user's family must remain valid");
    }

    // 15. R07: Session-less connection_audits concurrency & conn_id reuse never seals later sessions
    {
        // Ambiguous sessionless: 2 stage rows without 'new' -> close keeps duration unknown
        for n in ["r07-amb-1", "r07-amb-2"] {
            store
                .record_conn_audit(ConnAuditInput {
                    target_peer_id: "500000977".to_owned(),
                    target_hw_uuid: None,
                    conn_id: Some("conn-amb".to_owned()),
                    session_id: None,
                    client_nonce: Some(n.to_owned()),
                    conn_type: Some(0),
                    action: Some("file".to_owned()),
                    source_peer_id: Some("ctl-1".to_owned()),
                    source_name: None,
                    source_ip: None,
                    info_json: None,
                })
                .await
                .unwrap();
        }
        store
            .record_conn_audit(ConnAuditInput {
                target_peer_id: "500000977".to_owned(),
                target_hw_uuid: None,
                conn_id: Some("conn-amb".to_owned()),
                session_id: None,
                client_nonce: Some("r07-amb-close".to_owned()),
                conn_type: Some(0),
                action: Some("close".to_owned()),
                source_peer_id: Some("ctl-1".to_owned()),
                source_name: None,
                source_ip: None,
                info_json: None,
            })
            .await
            .unwrap();
        let amb_rows = store.list_conn_audits(Some("500000977"), 10).await.unwrap();
        let amb_close = amb_rows
            .iter()
            .find(|r| r.action.as_deref() == Some("close"))
            .unwrap();
        assert!(
            amb_close.duration_ms.is_none(),
            "R07: ambiguous multi-stage sessionless close must keep duration unknown"
        );

        // Concurrent close + immediate conn_id reuse (new session) on the same target/conn_id:
        // Outcome must match a valid serial order (either close ran before new -> new stays open;
        // or new ran before close -> 2 open 'new' rows so close leaves duration unknown and seals neither!)
        for iter in 0..8 {
            let pid = format!("5000097{iter:02}");
            store
                .record_conn_audit(ConnAuditInput {
                    target_peer_id: pid.clone(),
                    target_hw_uuid: None,
                    conn_id: Some("reuse-42".to_owned()),
                    session_id: None,
                    client_nonce: Some(format!("r07-open1-{iter}")),
                    conn_type: None,
                    action: Some("new".to_owned()),
                    source_peer_id: Some("ctl-1".to_owned()),
                    source_name: None,
                    source_ip: None,
                    info_json: None,
                })
                .await
                .unwrap();

            let s_close = store.clone();
            let s_reuse = store.clone();
            let pid_c = pid.clone();
            let pid_r = pid.clone();
            let (c_res, r_res) = tokio::join!(
                s_close.record_conn_audit(ConnAuditInput {
                    target_peer_id: pid_c,
                    target_hw_uuid: None,
                    conn_id: Some("reuse-42".to_owned()),
                    session_id: None,
                    client_nonce: Some(format!("r07-close1-{iter}")),
                    conn_type: Some(0),
                    action: Some("close".to_owned()),
                    source_peer_id: Some("ctl-1".to_owned()),
                    source_name: None,
                    source_ip: None,
                    info_json: None,
                }),
                s_reuse.record_conn_audit(ConnAuditInput {
                    target_peer_id: pid_r,
                    target_hw_uuid: None,
                    conn_id: Some("reuse-42".to_owned()),
                    session_id: None,
                    client_nonce: Some(format!("r07-open2-{iter}")),
                    conn_type: None,
                    action: Some("new".to_owned()),
                    source_peer_id: Some("ctl-2".to_owned()),
                    source_name: None,
                    source_ip: None,
                    info_json: None,
                }),
            );
            assert!(c_res.unwrap());
            assert!(r_res.unwrap());

            let rows = store.list_conn_audits(Some(&pid), 10).await.unwrap();
            let open2 = rows
                .iter()
                .find(|r| r.source_peer_id.as_deref() == Some("ctl-2"))
                .expect("second session open row");
            assert!(
                open2.closed_at.is_none(),
                "R07: subsequent reused-conn_id session row MUST NEVER be falsely sealed by prior close (iter={iter}, rows={rows:?})"
            );
        }
    }

    // --- S1: Stale Device Detail PATCH/DELETE rejects reassigned peer_id on both engines ---
    {
        let pid = "777000111";
        let (out_a, _) = store
            .register_peer_pk_atomic_bound(PeerRecord {
                peer_id: pid.to_owned(),
                binding: None,
                hw_uuid: b"s1-hw-device-a".to_vec(),
                pk: vec![0x11; 32],
                last_ip: "198.51.100.11".to_owned(),
                updated_at: Utc::now(),
            })
            .await
            .unwrap();
        assert_eq!(out_a, RegisterPkOutcome::Ok);
        let dev_a = store.get_device_by_peer_id(pid).await.unwrap().unwrap();
        assert_eq!(dev_a.peer_id_binding_version, 1);

        // Delete Device A and register Device B on the reused peer_id
        let (deleted_a, _) = store
            .delete_device_admin(
                pid,
                ExpectedDeviceBinding {
                    device_id: Some(dev_a.id.clone()),
                    binding_version: Some(dev_a.peer_id_binding_version),
                },
                None,
            )
            .await
            .unwrap();
        assert!(deleted_a);

        let (out_b, _) = store
            .register_peer_pk_atomic_bound(PeerRecord {
                peer_id: pid.to_owned(),
                binding: None,
                hw_uuid: b"s1-hw-device-b".to_vec(),
                pk: vec![0x22; 32],
                last_ip: "198.51.100.22".to_owned(),
                updated_at: Utc::now(),
            })
            .await
            .unwrap();
        assert_eq!(out_b, RegisterPkOutcome::Ok);
        let dev_b = store.get_device_by_peer_id(pid).await.unwrap().unwrap();
        assert_ne!(dev_b.id, dev_a.id);

        // Stale PATCH carrying Device A's id MUST fail with Conflict and leave Device B untouched
        assert!(matches!(
            store
                .update_device_admin(
                    pid,
                    UpdateDeviceAdminInput {
                        alias: Some(Some("ShouldNotApplyToB".to_owned())),
                        expected_device_id: Some(dev_a.id.clone()),
                        expected_binding_version: Some(dev_a.peer_id_binding_version),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap_err(),
            StoreError::Conflict(_)
        ));
        // Stale DELETE carrying Device A's id MUST fail with Conflict and leave Device B intact
        assert!(matches!(
            store
                .delete_device_admin(
                    pid,
                    ExpectedDeviceBinding {
                        device_id: Some(dev_a.id.clone()),
                        binding_version: Some(dev_a.peer_id_binding_version),
                    },
                    None,
                )
                .await
                .unwrap_err(),
            StoreError::Conflict(_)
        ));
        let b_after_stale = store.get_device_by_peer_id(pid).await.unwrap().unwrap();
        assert_eq!(b_after_stale.id, dev_b.id);
        assert!(b_after_stale.alias.is_none());

        // Matching PATCH & DELETE with Device B's (id, binding_version) MUST succeed
        let (updated_b, _) = store
            .update_device_admin(
                pid,
                UpdateDeviceAdminInput {
                    alias: Some(Some("Device B Legit".to_owned())),
                    expected_device_id: Some(dev_b.id.clone()),
                    expected_binding_version: Some(dev_b.peer_id_binding_version),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(updated_b.alias.as_deref(), Some("Device B Legit"));

        let (deleted_b, _) = store
            .delete_device_admin(
                pid,
                ExpectedDeviceBinding {
                    device_id: Some(dev_b.id.clone()),
                    binding_version: Some(dev_b.peer_id_binding_version),
                },
                None,
            )
            .await
            .unwrap();
        assert!(deleted_b);
    }

    // --- S3-B: Upgraded pre-marker DB with existing user(s) & deleted bootstrap admin ---
    // Simulate a pre-S3 database where `auth.bootstrap_admin_completed` was never written and the
    // original bootstrap admin was already deleted while other users exist: bootstrap MUST write
    // the marker and return Ok(None) without resurrecting the deleted bootstrap account.
    {
        if let Some(sq) = store.as_sqlite() {
            sqlx::query("DELETE FROM system_settings WHERE key = 'auth.bootstrap_admin_completed'")
                .execute(sq.write_pool())
                .await
                .unwrap();
        } else if let Some(pg) = store.as_postgres() {
            sqlx::query("DELETE FROM system_settings WHERE key = 'auth.bootstrap_admin_completed'")
                .execute(pg.pool())
                .await
                .unwrap();
        }

        assert!(
            store
                .ensure_bootstrap_admin("boot_s3_admin", "BootstrapPass!123")
                .await
                .unwrap()
                .is_none(),
            "S3-B: upgraded DB with existing users must never recreate a previously deleted bootstrap admin"
        );
        assert!(
            store
                .get_user_by_username("boot_s3_admin")
                .await
                .unwrap()
                .is_none()
        );
        // Verify the marker was persisted back to system_settings
        let marker_count: i64 = if let Some(sq) = store.as_sqlite() {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM system_settings WHERE key = 'auth.bootstrap_admin_completed'",
            )
            .fetch_one(sq.write_pool())
            .await
            .unwrap()
        } else if let Some(pg) = store.as_postgres() {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM system_settings WHERE key = 'auth.bootstrap_admin_completed'",
            )
            .fetch_one(pg.pool())
            .await
            .unwrap()
        } else {
            0
        };
        assert_eq!(
            marker_count, 1,
            "S3-B: ensure_bootstrap_admin must backfill auth.bootstrap_admin_completed on upgraded DB"
        );
    }

    // --- #10: Relay audit duration_ms clamps backward wall-clock jumps to 0 on both engines ---
    {
        let t_base = Utc::now();
        for (label, delta_ms, expected_dur) in [
            ("forward", 2500i64, 2500i64),
            ("equal", 0i64, 0i64),
            ("backward", -5000i64, 0i64),
        ] {
            let pid = format!("88800{label}");
            let started_at = t_base;
            let closed_at = t_base + Duration::milliseconds(delta_ms);
            store
                .record_completed_relay_session(&CompletedSession {
                    session_id: SessionId::new(),
                    attempt_id: AttemptId::new(),
                    relay_uuid: format!("dur-{label}"),
                    source_peer_id: Some("ctl-dur".to_owned()),
                    source_remote_addr: SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(198, 51, 100, 9),
                        41000,
                    )),
                    target_peer_id: pid.clone(),
                    started_at,
                    closed_at,
                    bytes_tx: 100,
                    bytes_rx: 200,
                    kicked: false,
                })
                .await
                .unwrap();
            let rows = store.list_conn_audits(Some(&pid), 5).await.unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0].duration_ms,
                Some(expected_dur),
                "#10: relay audit duration mismatch for {label}"
            );
            assert_eq!(
                rows[0].opened_at.timestamp_millis(),
                started_at.timestamp_millis()
            );
            assert_eq!(
                rows[0].closed_at.unwrap().timestamp_millis(),
                closed_at.timestamp_millis()
            );
        }
    }

    // --- Stage 1 Dual-Engine Conformance: Item C (Device-Group ACL parity), Item D (Checked
    // Pagination), Stable Admin User Ordering, and Perf #1 (Page-Scoped AB Tag Batch Query) ---
    {
        let pwd = hash_password("Stage1Pass!123").unwrap();
        let u_owner = store
            .create_user(CreateUserInput {
                username: "s1_acl_owner".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pwd.clone()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let u_direct = store
            .create_user(CreateUserInput {
                username: "s1_acl_direct".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pwd.clone()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let u_group = store
            .create_user(CreateUserInput {
                username: "s1_acl_group".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pwd.clone()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let u_none = store
            .create_user(CreateUserInput {
                username: "s1_acl_none".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pwd.clone()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();

        // Register 4 distinct devices with predictable peer_id ordering:
        // 810000001 -> owned by u_owner (approved)
        // 810000002 -> in DG-Personal (direct user ACL to u_direct, approved)
        // 810000003 -> in DG-Group (user_group ACL to u_group, approved)
        // 810000004 -> in DG-Personal (blocked, for status_filter parity)
        let acl_peers = [
            ("810000001", b"hw-s1-01".as_slice(), 0xA1u8),
            ("810000002", b"hw-s1-02".as_slice(), 0xA2u8),
            ("810000003", b"hw-s1-03".as_slice(), 0xA3u8),
            ("810000004", b"hw-s1-04".as_slice(), 0xA4u8),
        ];
        for (pid, hw, pk_byte) in acl_peers {
            let (out, _) = store
                .register_peer_pk_atomic_bound(PeerRecord {
                    peer_id: pid.to_owned(),
                    binding: None,
                    hw_uuid: hw.to_vec(),
                    pk: vec![pk_byte; 32],
                    last_ip: "198.51.100.81".to_owned(),
                    updated_at: Utc::now(),
                })
                .await
                .unwrap();
            assert_eq!(out, RegisterPkOutcome::Ok);
        }
        store
            .update_device_admin(
                "810000001",
                UpdateDeviceAdminInput {
                    owner_user_id: Some(Some(u_owner.id.clone())),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        store
            .update_device_admin(
                "810000004",
                UpdateDeviceAdminInput {
                    status: Some("blocked".to_owned()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();

        // Seed device groups, user group, membership, ACLs, and device group bindings on both engines.
        let dg_personal_id = Uuid::now_v7();
        let dg_group_id = Uuid::now_v7();
        let ug_ops_id = Uuid::now_v7();
        let acl_direct_id = Uuid::now_v7();
        let acl_group_id = Uuid::now_v7();
        let now_utc = Utc::now();
        let now_ms = now_utc.timestamp_millis();

        if let Some(sq) = store.as_sqlite() {
            sqlx::query(
                "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(dg_personal_id.to_string())
            .bind("Beta Personal Group")
            .bind("beta personal group")
            .bind(now_ms)
            .bind(now_ms)
            .execute(sq.write_pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(dg_group_id.to_string())
            .bind("alpha Ops Group")
            .bind("alpha ops group")
            .bind(now_ms)
            .bind(now_ms)
            .execute(sq.write_pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO user_groups (id, name, name_norm, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(ug_ops_id.to_string())
            .bind("Ops Team")
            .bind("ops team")
            .bind(now_ms)
            .bind(now_ms)
            .execute(sq.write_pool())
            .await
            .unwrap();
            sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES (?, ?)")
                .bind(ug_ops_id.to_string())
                .bind(&u_group.id)
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES (?, ?, 'user', ?, 'ro')",
            )
            .bind(acl_direct_id.to_string())
            .bind(dg_personal_id.to_string())
            .bind(&u_direct.id)
            .execute(sq.write_pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES (?, ?, 'user_group', ?, 'rw')",
            )
            .bind(acl_group_id.to_string())
            .bind(dg_group_id.to_string())
            .bind(ug_ops_id.to_string())
            .execute(sq.write_pool())
            .await
            .unwrap();
            sqlx::query("UPDATE devices SET device_group_id = ? WHERE peer_id IN ('810000002', '810000004')")
                .bind(dg_personal_id.to_string())
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query("UPDATE devices SET device_group_id = ? WHERE peer_id = '810000003'")
                .bind(dg_group_id.to_string())
                .execute(sq.write_pool())
                .await
                .unwrap();
        } else if let Some(pg) = store.as_postgres() {
            let u_direct_uid = Uuid::parse_str(&u_direct.id).unwrap();
            let u_group_uid = Uuid::parse_str(&u_group.id).unwrap();
            sqlx::query(
                "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(dg_personal_id)
            .bind("Beta Personal Group")
            .bind("beta personal group")
            .bind(now_utc)
            .bind(now_utc)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(dg_group_id)
            .bind("alpha Ops Group")
            .bind("alpha ops group")
            .bind(now_utc)
            .bind(now_utc)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO user_groups (id, name, name_norm, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(ug_ops_id)
            .bind("Ops Team")
            .bind("ops team")
            .bind(now_utc)
            .bind(now_utc)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES ($1, $2)")
                .bind(ug_ops_id)
                .bind(u_group_uid)
                .execute(pg.pool())
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES ($1, $2, 'user', $3, 'ro')",
            )
            .bind(acl_direct_id)
            .bind(dg_personal_id)
            .bind(u_direct_uid)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
                 VALUES ($1, $2, 'user_group', $3, 'rw')",
            )
            .bind(acl_group_id)
            .bind(dg_group_id)
            .bind(ug_ops_id)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query("UPDATE devices SET device_group_id = $1 WHERE peer_id IN ('810000002', '810000004')")
                .bind(dg_personal_id)
                .execute(pg.pool())
                .await
                .unwrap();
            sqlx::query("UPDATE devices SET device_group_id = $1 WHERE peer_id = '810000003'")
                .bind(dg_group_id)
                .execute(pg.pool())
                .await
                .unwrap();
        }

        // 1. Owner sees own device only
        let owner_peers = store
            .list_accessible_peers(&u_owner, 1, 10, None)
            .await
            .unwrap();
        assert_eq!(owner_peers.total, 1);
        assert_eq!(
            owner_peers
                .data
                .iter()
                .map(|d| d.peer_id.as_str())
                .collect::<Vec<_>>(),
            vec!["810000001"]
        );

        // 2. Direct device-group ACL user sees both devices in DG-Personal (ordered by peer_id ASC),
        //    respects pagination page 1 / page 2 / status_filter, and cannot see other devices.
        let direct_all = store
            .list_accessible_peers(&u_direct, 1, 10, None)
            .await
            .unwrap();
        assert_eq!(
            direct_all.total, 2,
            "C: direct device-group ACL must include total=2"
        );
        assert_eq!(
            direct_all
                .data
                .iter()
                .map(|d| d.peer_id.as_str())
                .collect::<Vec<_>>(),
            vec!["810000002", "810000004"]
        );
        let direct_p1 = store
            .list_accessible_peers(&u_direct, 1, 1, None)
            .await
            .unwrap();
        let direct_p2 = store
            .list_accessible_peers(&u_direct, 2, 1, None)
            .await
            .unwrap();
        let direct_p3 = store
            .list_accessible_peers(&u_direct, 3, 1, None)
            .await
            .unwrap();
        assert_eq!(
            (direct_p1.total, direct_p1.data[0].peer_id.as_str()),
            (2, "810000002")
        );
        assert_eq!(
            (direct_p2.total, direct_p2.data[0].peer_id.as_str()),
            (2, "810000004")
        );
        assert_eq!((direct_p3.total, direct_p3.data.len()), (2, 0));

        let direct_active = store
            .list_accessible_peers(&u_direct, 1, 10, Some(1))
            .await
            .unwrap();
        assert_eq!(direct_active.total, 1);
        assert_eq!(direct_active.data[0].peer_id, "810000002");
        let direct_blocked = store
            .list_accessible_peers(&u_direct, 1, 10, Some(0))
            .await
            .unwrap();
        assert_eq!(direct_blocked.total, 1);
        assert_eq!(direct_blocked.data[0].peer_id, "810000004");

        // 3. User-group device-group ACL user sees DG-Group device and group
        let group_peers = store
            .list_accessible_peers(&u_group, 1, 10, None)
            .await
            .unwrap();
        assert_eq!(
            group_peers.total, 1,
            "C: user_group ACL must expose DG-Group device"
        );
        assert_eq!(group_peers.data[0].peer_id, "810000003");
        let group_dgs = store
            .list_accessible_device_groups(&u_group, 1, 10)
            .await
            .unwrap();
        assert_eq!(group_dgs.total, 1);
        assert_eq!(group_dgs.data[0].name, "alpha Ops Group");

        // 4. Unprivileged user sees 0 devices and 0 groups
        let none_peers = store
            .list_accessible_peers(&u_none, 1, 10, None)
            .await
            .unwrap();
        assert_eq!(none_peers.total, 0);
        assert!(none_peers.data.is_empty());
        let none_dgs = store
            .list_accessible_device_groups(&u_none, 1, 10)
            .await
            .unwrap();
        assert_eq!(none_dgs.total, 0);

        // 5. Admin device-groups & peers ordering is deterministic (`name_norm ASC`, `peer_id ASC`)
        let admin_dgs = store
            .list_accessible_device_groups(&admin, 1, 10)
            .await
            .unwrap();
        assert_eq!(
            admin_dgs
                .data
                .iter()
                .map(|g| g.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha Ops Group", "Beta Personal Group"],
            "device groups must sort case-insensitively by name_norm ASC on both engines"
        );
        let admin_peers = store
            .list_accessible_peers(&admin, 1, 200, None)
            .await
            .unwrap();
        let peer_ids: Vec<&str> = admin_peers
            .data
            .iter()
            .map(|d| d.peer_id.as_str())
            .collect();
        let mut sorted_peer_ids = peer_ids.clone();
        sorted_peer_ids.sort_unstable();
        assert_eq!(
            peer_ids, sorted_peer_ids,
            "list_accessible_peers must sort deterministically by peer_id ASC on both engines"
        );

        // 6. Revoke ACL and user_group membership -> visibility drops immediately to 0
        if let Some(sq) = store.as_sqlite() {
            sqlx::query("DELETE FROM device_group_acls WHERE id = ?")
                .bind(acl_direct_id.to_string())
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query("DELETE FROM user_group_members WHERE user_group_id = ? AND user_id = ?")
                .bind(ug_ops_id.to_string())
                .bind(&u_group.id)
                .execute(sq.write_pool())
                .await
                .unwrap();
        } else if let Some(pg) = store.as_postgres() {
            let u_group_uid = Uuid::parse_str(&u_group.id).unwrap();
            sqlx::query("DELETE FROM device_group_acls WHERE id = $1")
                .bind(acl_direct_id)
                .execute(pg.pool())
                .await
                .unwrap();
            sqlx::query("DELETE FROM user_group_members WHERE user_group_id = $1 AND user_id = $2")
                .bind(ug_ops_id)
                .bind(u_group_uid)
                .execute(pg.pool())
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .list_accessible_peers(&u_direct, 1, 10, None)
                .await
                .unwrap()
                .total,
            0
        );
        assert_eq!(
            store
                .list_accessible_peers(&u_group, 1, 10, None)
                .await
                .unwrap()
                .total,
            0
        );

        // 7. Reverse creation-vs-username ordering fixture for `list_users_admin`:
        //    `ord_a_early` is created strictly BEFORE `ord_z_late`, so `created_at DESC` would put
        //    `ord_z_late` first while `username_norm ASC` puts `ord_a_early` first on BOTH engines.
        let _u_ord_a = store
            .create_user(CreateUserInput {
                username: "s1_ord_a_early".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pwd.clone()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let _u_ord_z = store
            .create_user(CreateUserInput {
                username: "s1_ord_z_late".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(pwd.clone()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let ord_p1 = store.list_users_admin(Some("s1_ord_"), 1, 1).await.unwrap();
        let ord_p2 = store.list_users_admin(Some("s1_ord_"), 2, 1).await.unwrap();
        assert_eq!(ord_p1.total, 2);
        assert_eq!(ord_p1.data[0].username, "s1_ord_a_early");
        assert_eq!(ord_p2.data[0].username, "s1_ord_z_late");

        // 8. Item D: Huge / boundary `u64` pagination pages never error or wrap negative on either engine
        let admin_principal = Principal {
            user_id: admin.id.clone(),
            username: admin.username.clone(),
            email: admin.email.clone(),
            display_name: admin.display_name.clone(),
            role: Role::Admin,
            token_version: admin.token_version,
        };
        let huge_pages = [
            (i64::MAX as u64) / 200 + 1,
            (i64::MAX as u64) / 200 + 2,
            u64::MAX,
        ];
        for huge in huge_pages {
            let p_users = store.list_users_admin(None, huge, 200).await.unwrap();
            assert!(p_users.total >= 2);
            assert!(
                p_users.data.is_empty(),
                "D: huge page {huge} must return empty users page"
            );

            let p_devs = store
                .list_devices_admin(&admin_principal, None, None, huge, 5000)
                .await
                .unwrap();
            assert!(p_devs.total >= 4);
            assert!(
                p_devs.data.is_empty(),
                "D: huge page {huge} must return empty devices page"
            );

            let p_peers = store
                .list_accessible_peers(&admin, huge, 200, None)
                .await
                .unwrap();
            assert!(p_peers.total >= 4);
            assert!(
                p_peers.data.is_empty(),
                "D: huge page {huge} must return empty peers page"
            );

            let p_dgs = store
                .list_accessible_device_groups(&admin, huge, 200)
                .await
                .unwrap();
            assert!(p_dgs.total >= 2);
            assert!(
                p_dgs.data.is_empty(),
                "D: huge page {huge} must return empty groups page"
            );

            let p_acc_u = store
                .list_accessible_users(&admin, huge, 200)
                .await
                .unwrap();
            assert!(p_acc_u.total >= 2);
            assert!(
                p_acc_u.data.is_empty(),
                "D: huge page {huge} must return empty acc users page"
            );
        }

        // 9. Perf #1: Page-scoped AB tag batch query loads constant rows for page 1 as AB grows,
        //    preserves alphabetical tag ordering, and skips tag query on empty pages.
        let ab_metrics = ab_tag_metrics();
        let ab_guid = store.get_or_create_personal_ab(&u_owner).await.unwrap();
        for (idx, (pid, tags)) in [
            ("819000001", vec!["zeta".to_owned(), "alpha".to_owned()]),
            ("819000002", vec!["mid".to_owned()]),
        ]
        .into_iter()
        .enumerate()
        {
            store
                .add_ab_peer(
                    &u_owner,
                    &ab_guid,
                    AddAbPeerInput {
                        peer_id: pid.to_owned(),
                        alias: Some(format!("Page1 Peer {idx}")),
                        username: None,
                        hostname: None,
                        platform: None,
                        password_hash: None,
                        password_plain: None,
                        force_always_relay: false,
                        rdp_port: None,
                        rdp_username: None,
                        note: None,
                        tags,
                    },
                )
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let q_before_small = ab_metrics.tag_queries.load(Ordering::Relaxed);
        let r_before_small = ab_metrics.tag_rows_fetched.load(Ordering::Relaxed);
        let small_p1 = store.list_ab_peers(&u_owner, &ab_guid, 1, 2).await.unwrap();
        let q_delta_small = ab_metrics.tag_queries.load(Ordering::Relaxed) - q_before_small;
        let r_delta_small = ab_metrics.tag_rows_fetched.load(Ordering::Relaxed) - r_before_small;
        assert_eq!(small_p1.total, 2);
        assert_eq!(small_p1.data[0].tags, vec!["alpha", "zeta"]);
        assert_eq!(small_p1.data[1].tags, vec!["mid"]);
        assert_eq!(q_delta_small, 1);
        assert_eq!(r_delta_small, 3);

        // Grow AB with 20 additional peers on later pages, each carrying 3 tags (+60 tag rows).
        for i in 0..20u32 {
            store
                .add_ab_peer(
                    &u_owner,
                    &ab_guid,
                    AddAbPeerInput {
                        peer_id: format!("8190001{i:02}"),
                        alias: Some(format!("Later Peer {i}")),
                        username: None,
                        hostname: None,
                        platform: None,
                        password_hash: None,
                        password_plain: None,
                        force_always_relay: false,
                        rdp_port: None,
                        rdp_username: None,
                        note: None,
                        tags: vec![
                            "extra-c".to_owned(),
                            "extra-a".to_owned(),
                            "extra-b".to_owned(),
                        ],
                    },
                )
                .await
                .unwrap();
        }

        let q_before_large = ab_metrics.tag_queries.load(Ordering::Relaxed);
        let r_before_large = ab_metrics.tag_rows_fetched.load(Ordering::Relaxed);
        let large_p1 = store.list_ab_peers(&u_owner, &ab_guid, 1, 2).await.unwrap();
        let q_delta_large = ab_metrics.tag_queries.load(Ordering::Relaxed) - q_before_large;
        let r_delta_large = ab_metrics.tag_rows_fetched.load(Ordering::Relaxed) - r_before_large;
        assert_eq!(large_p1.total, 22);
        assert_eq!(large_p1.data[0].tags, vec!["alpha", "zeta"]);
        assert_eq!(large_p1.data[1].tags, vec!["mid"]);
        assert_eq!(q_delta_large, 1);
        assert_eq!(
            r_delta_large, 3,
            "Perf #1: page-1 tag rows fetched must stay constant (3), not grow with other pages (63)"
        );

        // Empty page & overflow page must skip the tag query completely (0 queries, 0 rows)
        for empty_page in [99u64, u64::MAX] {
            let q_before_empty = ab_metrics.tag_queries.load(Ordering::Relaxed);
            let r_before_empty = ab_metrics.tag_rows_fetched.load(Ordering::Relaxed);
            let empty_res = store
                .list_ab_peers(&u_owner, &ab_guid, empty_page, 2)
                .await
                .unwrap();
            assert_eq!(empty_res.total, 22);
            assert!(empty_res.data.is_empty());
            assert_eq!(
                ab_metrics.tag_queries.load(Ordering::Relaxed) - q_before_empty,
                0,
                "Perf #1: empty/overflow AB page {empty_page} must skip tag query"
            );
            assert_eq!(
                ab_metrics.tag_rows_fetched.load(Ordering::Relaxed) - r_before_empty,
                0
            );
        }
    }

    // Verify historical encrypted secret remains readable with shared master_key
    let fresh_env = master_key.db_envelope().unwrap();
    assert!(
        fresh_env
            .encrypt("test", "1", "col", b"ok")
            .unwrap()
            .starts_with("v1:")
    );
}

async fn verify_concurrent_bootstrap_admin_race(store: &Store) {
    // S3: Racing `ensure_bootstrap_admin` with a concurrent `create_user` on the same username
    // must NEVER fail with a PostgreSQL aborted-transaction error (`25P02`), must leave strictly
    // 1 user row, and must persist `auth.bootstrap_admin_completed`.
    let pwd_hash = hash_password("ConcurrentPass!123").unwrap();
    for round in 0..6u32 {
        if let Some(sq) = store.as_sqlite() {
            sqlx::query("DELETE FROM users")
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query("DELETE FROM system_settings WHERE key = 'auth.bootstrap_admin_completed'")
                .execute(sq.write_pool())
                .await
                .unwrap();
        } else if let Some(pg) = store.as_postgres() {
            sqlx::query("DELETE FROM users")
                .execute(pg.pool())
                .await
                .unwrap();
            sqlx::query("DELETE FROM system_settings WHERE key = 'auth.bootstrap_admin_completed'")
                .execute(pg.pool())
                .await
                .unwrap();
        }

        let s_boot = store.clone();
        let s_cli = store.clone();
        let hash_cli = pwd_hash.clone();
        let (boot_res, cli_res) = tokio::join!(
            s_boot.ensure_bootstrap_admin("race_boot_admin", "BootstrapPass!123"),
            s_cli.create_user(CreateUserInput {
                username: "race_boot_admin".to_owned(),
                email: None,
                display_name: Some(format!("CLI Race {round}")),
                password_hash: Some(hash_cli),
                role: "admin".to_owned(),
                note: None,
            })
        );

        let boot_created = boot_res
            .unwrap_or_else(|e| panic!("S3 round {round}: ensure_bootstrap_admin must not error on concurrent create_user: {e}"));
        match cli_res {
            Ok(_) => {}
            Err(StoreError::Conflict(_)) => {
                assert!(
                    boot_created.is_some(),
                    "S3 round {round}: if CLI create_user hit Conflict, bootstrap must have created the user"
                );
            }
            Err(other) => panic!("S3 round {round}: unexpected create_user error: {other}"),
        }

        assert!(
            store
                .get_user_by_username("race_boot_admin")
                .await
                .unwrap()
                .is_some(),
            "S3 round {round}: race_boot_admin must exist after concurrent bootstrap"
        );
        // Subsequent call must be a clean no-op
        assert!(
            store
                .ensure_bootstrap_admin("race_boot_admin", "BootstrapPass!123")
                .await
                .unwrap()
                .is_none(),
            "S3 round {round}: marker must be persisted even after concurrent conflict"
        );
    }
}

#[tokio::test]
async fn sqlite_dual_engine_conformance() {
    let file = NamedTempFile::new().unwrap();
    let master_key = MasterKey::generate();
    let store = Store::connect_sqlite_file(file.path(), master_key.db_envelope().unwrap())
        .await
        .unwrap();
    run_dual_engine_conformance(&store, &master_key).await;
    store.close().await;

    let race_file = NamedTempFile::new().unwrap();
    let race_store =
        Store::connect_sqlite_file(race_file.path(), master_key.db_envelope().unwrap())
            .await
            .unwrap();
    race_store.migrate().await.unwrap();
    verify_concurrent_bootstrap_admin_race(&race_store).await;
    race_store.close().await;
}

/// F02: Official `SqliteStore::migrate()` seamlessly covers ALL three real starting states
/// (M1 at 0002, M2 with legacy 0003 checksum `786711c8603fa266...`, M3 with new 0003 checksum)
/// and restarts cleanly, while strictly rejecting unknown/tampered 0003 checksums.
#[tokio::test]
async fn sqlite_migration_0003_preserves_legacy_mac_and_scrubs_secrets() {
    const LEGACY_M2_0003_SQL: &str = concat!(
        "-- CinderDesk SQLite Incremental Migration 0003 (M2 Audit Hardening)\n",
        "-- Preserves 0001 and 0002 immutability for seamless upgrade of existing databases.\n",
        "\n",
        "-- F02: Scrub legacy pre-hardening devices.info_json rows to strict hardware/OS allowlist only.\n",
        "UPDATE devices\n",
        "SET info_json = (\n",
        "    SELECT CASE\n",
        "        WHEN COUNT(*) = 0 THEN NULL\n",
        "        ELSE json_group_object(\n",
        "            key,\n",
        "            CASE WHEN type IN ('object', 'array') THEN json(value) ELSE value END\n",
        "        )\n",
        "    END\n",
        "    FROM json_each(devices.info_json)\n",
        "    WHERE key IN ('cpu', 'memory', 'os', 'hostname', 'username', 'version', 'serial', 'platform')\n",
        ")\n",
        "WHERE info_json IS NOT NULL\n",
        "  AND json_valid(info_json)\n",
        "  AND json_type(info_json) = 'object';\n",
        "\n",
        "UPDATE devices\n",
        "SET info_json = NULL\n",
        "WHERE info_json IS NOT NULL\n",
        "  AND (NOT json_valid(info_json) OR json_type(info_json) != 'object');\n",
        "\n",
        "-- F03: Clear unverified hw_uuid left by pre-F03 unauthenticated HTTP sysinfo on rows that never\n",
        "-- completed signaling RegisterPk (pk IS NULL) and were not imported from native hbbs (legacy_guid IS NULL).\n",
        "UPDATE devices\n",
        "SET hw_uuid = NULL\n",
        "WHERE pk IS NULL\n",
        "  AND legacy_guid IS NULL\n",
        "  AND hw_uuid IS NOT NULL;\n",
    );

    // Path 1: Upgrade from M1 (applied 0001 + 0002 via official sqlx Migrator) -> preserves MAC + scrubs secret
    {
        let file = NamedTempFile::new().unwrap();
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(file.path())
            .create_if_missing(true);
        let raw_pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        let m1_migrator = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(vec![
                sqlx::migrate::Migration::new(
                    1,
                    std::borrow::Cow::Borrowed("initial_schema"),
                    sqlx::migrate::MigrationType::Simple,
                    sqlx::SqlSafeStr::into_sql_str(include_str!(
                        "../../../migrations/sqlite/0001_initial_schema.sql"
                    )),
                    false,
                ),
                sqlx::migrate::Migration::new(
                    2,
                    std::borrow::Cow::Borrowed("m1_audit_hardening"),
                    sqlx::migrate::MigrationType::Simple,
                    sqlx::SqlSafeStr::into_sql_str(include_str!(
                        "../../../migrations/sqlite/0002_m1_audit_hardening.sql"
                    )),
                    false,
                ),
            ]),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        m1_migrator.run(&raw_pool).await.unwrap();
        sqlx::query(
            "INSERT INTO devices (id, peer_id, mac_address, info_json, status, created_at, updated_at)
             VALUES ('dev-f02', '999000111', NULL,
                     '{\"cpu\":\"Apple M3\",\"mac\":\"AA:BB:CC:DD:EE:FF\",\"preset-address-book-password\":\"leak-me\"}',
                     'approved', 1000, 1000)",
        )
        .execute(&raw_pool)
        .await
        .unwrap();
        raw_pool.close().await;

        let mk = MasterKey::generate();
        let store = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
            .await
            .unwrap();
        store
            .migrate()
            .await
            .expect("M1 (0002) -> new 0003 upgrade");
        let dev = store
            .get_device_by_peer_id("999000111")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dev.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        let parsed = dev.info_json.as_ref().unwrap();
        assert_eq!(parsed["cpu"], "Apple M3");
        assert_eq!(parsed["mac"], "AA:BB:CC:DD:EE:FF");
        assert!(parsed.get("preset-address-book-password").is_none());
        store.close().await;

        // Restart against upgraded DB (Path 3: already at new 0003) MUST succeed
        let store_restart = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
            .await
            .unwrap();
        store_restart
            .migrate()
            .await
            .expect("restart at new 0003 must succeed");
        store_restart.close().await;
    }

    // Path 2: Existing M2 database that already ran LEGACY 0003 (`56679d0`) MUST upgrade & restart cleanly!
    {
        let file = NamedTempFile::new().unwrap();
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(file.path())
            .create_if_missing(true);
        let raw_pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        let legacy_m2_migrator = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(vec![
                sqlx::migrate::Migration::new(
                    1,
                    std::borrow::Cow::Borrowed("initial_schema"),
                    sqlx::migrate::MigrationType::Simple,
                    sqlx::SqlSafeStr::into_sql_str(include_str!(
                        "../../../migrations/sqlite/0001_initial_schema.sql"
                    )),
                    false,
                ),
                sqlx::migrate::Migration::new(
                    2,
                    std::borrow::Cow::Borrowed("m1_audit_hardening"),
                    sqlx::migrate::MigrationType::Simple,
                    sqlx::SqlSafeStr::into_sql_str(include_str!(
                        "../../../migrations/sqlite/0002_m1_audit_hardening.sql"
                    )),
                    false,
                ),
                sqlx::migrate::Migration::new(
                    3,
                    std::borrow::Cow::Borrowed("m2_audit_hardening"),
                    sqlx::migrate::MigrationType::Simple,
                    sqlx::SqlSafeStr::into_sql_str(LEGACY_M2_0003_SQL),
                    false,
                ),
            ]),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        legacy_m2_migrator.run(&raw_pool).await.unwrap();
        // Seed representative rows with MAC addresses inside info_json to verify backfill on upgrade
        let now_ms = Utc::now().timestamp_millis();
        sqlx::query(
            "INSERT INTO devices (id, peer_id, mac_address, info_json, created_at, updated_at)
             VALUES (?, '888000111', NULL, '{\"cpu\":\"Intel\",\"mac\":\"11:22:33:44:55:66\"}', ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(now_ms)
        .bind(now_ms)
        .execute(&raw_pool)
        .await
        .unwrap();
        raw_pool.close().await;

        let mk = MasterKey::generate();
        let store = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
            .await
            .unwrap();
        store
            .migrate()
            .await
            .expect("F02: DB with legacy M2 0003 checksum MUST upgrade cleanly");
        let migrated_dev = store
            .get_device_by_peer_id("888000111")
            .await
            .unwrap()
            .expect("representative device row preserved");
        assert_eq!(
            migrated_dev.mac_address.as_deref(),
            Some("11:22:33:44:55:66"),
            "F02: legacy 0003 upgrade must backfill preserved MAC from info_json"
        );
        store.close().await;

        let store2 = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
            .await
            .unwrap();
        store2
            .migrate()
            .await
            .expect("F02: second restart after reconciling legacy 0003 MUST succeed");
        store2.close().await;
    }

    // Path 4: Unknown/tampered 0003 checksum MUST still be strictly rejected with VersionMismatch(3)
    // and leave existing data & migration ledger untouched!
    {
        let file = NamedTempFile::new().unwrap();
        let mk = MasterKey::generate();
        let store = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
            .await
            .unwrap();
        store.migrate().await.unwrap();
        store
            .upsert_peer_record(PeerRecord {
                peer_id: "888000222".to_owned(),
                binding: None,
                hw_uuid: b"keep-me".to_vec(),
                pk: vec![0x77; 32],
                last_ip: "198.51.100.88".to_owned(),
                updated_at: Utc::now(),
            })
            .await
            .unwrap();
        store.close().await;

        let tampered_checksum = [0xABu8; 48];
        let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(file.path());
        let raw_pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::query("UPDATE _sqlx_migrations SET checksum = ? WHERE version = 3")
            .bind(tampered_checksum.as_slice())
            .execute(&raw_pool)
            .await
            .unwrap();
        raw_pool.close().await;

        let tampered_store = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
            .await
            .unwrap();
        let err = tampered_store
            .migrate()
            .await
            .expect_err("F02: unknown/tampered migration 0003 checksum MUST still be rejected");
        assert!(
            matches!(
                err,
                StoreError::Migrate(sqlx::migrate::MigrateError::VersionMismatch(3))
            ),
            "F02: expected MigrateError::VersionMismatch(3), got: {err:?}"
        );
        // Existing data and migration ledger must remain unchanged
        let dev = tampered_store
            .get_device_by_peer_id("888000222")
            .await
            .unwrap()
            .expect("existing device row must remain untouched");
        assert_eq!(dev.last_ip.as_deref(), Some("198.51.100.88"));
        let ledger_checksum: Vec<u8> =
            sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 3")
                .fetch_one(tampered_store.as_sqlite().unwrap().read_pool())
                .await
                .unwrap();
        assert_eq!(
            ledger_checksum.as_slice(),
            tampered_checksum.as_slice(),
            "F02: unknown checksum in _sqlx_migrations must not be modified on rejection"
        );
        tampered_store.close().await;
    }
}

fn with_pg_search_path(base_url: &str, schema: &str) -> String {
    let without_fragment = base_url.split('#').next().unwrap_or(base_url);
    let sep = if without_fragment.contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{without_fragment}{sep}options=-csearch_path%3D{schema}")
}

async fn assert_pg_current_schema(store: &Store, expected_schema: &str) {
    let pg = store.as_postgres().expect("pg store");
    let (actual,): (Option<String>,) = sqlx::query_as("SELECT current_schema()")
        .fetch_one(pg.pool())
        .await
        .expect("query current_schema()");
    assert_eq!(
        actual.as_deref(),
        Some(expected_schema),
        "N13: PostgreSQL connection MUST be strictly isolated to schema '{expected_schema}' before any migration or write"
    );
}

/// Runs the identical conformance suite, PostgreSQL concurrency regression matrix
/// (N01, N02, N03, N07, N09, N10), and forced PG leader-lock drop failover drill
/// inside an isolated temporary schema (N13 — never touches `public`!) when
/// `CINDER_TEST_POSTGRES_URL` is configured.
#[tokio::test]
async fn postgres_dual_engine_conformance_and_failover_drill() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!(
                "CI requires CINDER_TEST_POSTGRES_URL so PostgreSQL conformance never silently skips"
            );
        }
        eprintln!("skipping postgres conformance (set CINDER_TEST_POSTGRES_URL to enable)");
        return;
    };

    // N13: Create a dedicated random-named schema so we NEVER drop or touch `public`.
    let test_schema = format!("cinder_test_{}", Uuid::now_v7().simple());
    let admin_store =
        Store::connect_postgres(&base_pg_url, MasterKey::generate().db_envelope().unwrap())
            .await
            .expect("connect postgres admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated test schema");

    let pg_url = with_pg_search_path(&base_pg_url, &test_schema);
    let master_key = MasterKey::generate();
    let store = Store::connect_postgres(&pg_url, master_key.db_envelope().unwrap())
        .await
        .expect("connect postgres isolated schema");
    assert_pg_current_schema(&store, &test_schema).await;

    run_dual_engine_conformance(&store, &master_key).await;

    // --- S3: Concurrent ensure_bootstrap_admin vs create_user on PostgreSQL 16 ---
    {
        let s3_schema = format!("cinder_s3_{}", Uuid::now_v7().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {s3_schema}")))
            .execute(admin_pg.pool())
            .await
            .unwrap();
        let s3_url = with_pg_search_path(&base_pg_url, &s3_schema);
        let s3_store = Store::connect_postgres(&s3_url, master_key.db_envelope().unwrap())
            .await
            .unwrap();
        assert_pg_current_schema(&s3_store, &s3_schema).await;
        s3_store.migrate().await.unwrap();
        verify_concurrent_bootstrap_admin_race(&s3_store).await;
        s3_store.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {s3_schema} CASCADE"
        )))
        .execute(admin_pg.pool())
        .await
        .unwrap();
    }

    // --- N01: Empty-schema concurrent mismatched-key canary init + NULL canary rejection ---
    {
        let n01_schema = format!("cinder_n01_{}", Uuid::now_v7().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {n01_schema}")))
            .execute(admin_pg.pool())
            .await
            .unwrap();
        let n01_url = with_pg_search_path(&base_pg_url, &n01_schema);
        let key_a = MasterKey::generate();
        let key_b = MasterKey::generate();
        let store_a = Store::connect_postgres(&n01_url, key_a.db_envelope().unwrap())
            .await
            .unwrap();
        assert_pg_current_schema(&store_a, &n01_schema).await;
        let store_b = Store::connect_postgres(&n01_url, key_b.db_envelope().unwrap())
            .await
            .unwrap();
        assert_pg_current_schema(&store_b, &n01_schema).await;
        store_a.migrate().await.unwrap();

        let (res_a, res_b) = tokio::join!(
            store_a.verify_or_init_master_key_canary(),
            store_b.verify_or_init_master_key_canary()
        );
        assert!(
            res_a.is_ok() ^ res_b.is_ok(),
            "N01: exactly one key must win empty-DB canary init and the mismatched key MUST fail: a={res_a:?}, b={res_b:?}"
        );

        // Same key concurrent re-verify succeeds for winner
        let winner = if res_a.is_ok() { &store_a } else { &store_b };
        let (r1, r2) = tokio::join!(
            winner.verify_or_init_master_key_canary(),
            winner.verify_or_init_master_key_canary()
        );
        assert!(r1.is_ok() && r2.is_ok());

        // Abnormal SQL NULL canary row MUST be rejected
        sqlx::query(
            "UPDATE system_settings SET value_json = NULL WHERE key = 'security.master_key_canary'",
        )
        .execute(winner.as_postgres().unwrap().pool())
        .await
        .unwrap();
        assert!(matches!(
            winner.verify_or_init_master_key_canary().await,
            Err(StoreError::Crypto(_))
        ));

        store_a.close().await;
        store_b.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {n01_schema} CASCADE"
        )))
        .execute(admin_pg.pool())
        .await
        .unwrap();
    }

    // --- N02: Cross-generation concurrent refresh rotation vs replay/logout ---
    {
        let n02_user = store
            .create_user(CreateUserInput {
                username: "n02_concurrent".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(hash_password("Pass!1234").unwrap()),
                role: "admin".to_owned(),
                note: None,
            })
            .await
            .unwrap();

        for iter in 0..8u32 {
            let t1 = format!("n02-t1-{iter}");
            let t2 = format!("n02-t2-{iter}");
            let t3 = format!("n02-t3-{iter}");
            let t4 = format!("n02-t4-{iter}");
            store
                .create_admin_refresh_token(
                    &n02_user.id,
                    n02_user.token_version,
                    &t1,
                    None,
                    Utc::now() + Duration::days(7),
                    None,
                )
                .await
                .unwrap();
            // Advance T1 -> T2
            store
                .rotate_admin_refresh_token(&t1, &t2, None, Utc::now() + Duration::days(7))
                .await
                .unwrap();

            // Race T2 -> T3 rotation against T1 replay (even iters) or T1 logout (odd iters)
            let s1 = store.clone();
            let s2 = store.clone();
            let t1_c = t1.clone();
            let t2_c = t2.clone();
            let t3_c = t3.clone();
            let (rot_res, rev_res) = if iter % 2 == 0 {
                let (a, b) = tokio::join!(
                    s1.rotate_admin_refresh_token(
                        &t2_c,
                        &t3_c,
                        None,
                        Utc::now() + Duration::days(7)
                    ),
                    s2.rotate_admin_refresh_token(
                        &t1_c,
                        "n02-replay-out",
                        None,
                        Utc::now() + Duration::days(7)
                    ),
                );
                assert!(matches!(b, Err(StoreError::Forbidden(_))));
                (a.is_ok(), true)
            } else {
                let (a, b) = tokio::join!(
                    s1.rotate_admin_refresh_token(
                        &t2_c,
                        &t3_c,
                        None,
                        Utc::now() + Duration::days(7)
                    ),
                    s2.revoke_admin_refresh_family_by_hash(&t1_c),
                );
                assert!(b.is_ok());
                (a.is_ok(), true)
            };
            assert!(rev_res);
            // Regardless of which transaction committed first, once both finish, T3 MUST NOT be usable!
            if rot_res {
                let after = store
                    .rotate_admin_refresh_token(&t3, &t4, None, Utc::now() + Duration::days(7))
                    .await;
                assert!(
                    matches!(after, Err(StoreError::Forbidden(_))),
                    "N02: descendant T3 survived concurrent cross-generation revocation on iter {iter}: {after:?}"
                );
            }
        }
    }

    // --- N03: Online import vs concurrent first-time signaling registration ---
    {
        for iter in 0..4u32 {
            let pid = format!("58800000{iter}");
            let hbbs_file = NamedTempFile::new().unwrap();
            let hbbs_pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(hbbs_file.path())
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
            let imp_guid = format!("n03-guid-{iter}").into_bytes();
            let imp_hw = format!("n03-imp-hw-{iter}").into_bytes();
            let imp_pk = vec![0x33u8; 32];
            sqlx::query(
                "INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, 'imp', '{\"ip\":\"10.3.3.1\"}')",
            )
            .bind(&imp_guid)
            .bind(&pid)
            .bind(&imp_hw)
            .bind(&imp_pk)
            .execute(&hbbs_pool)
            .await
            .unwrap();
            let extra_pid = format!("58899900{iter}");
            sqlx::query(
                "INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, 'extra', '{\"ip\":\"10.3.3.2\"}')",
            )
            .bind(format!("n03-extra-{iter}").into_bytes())
            .bind(&extra_pid)
            .bind(format!("n03-extra-hw-{iter}").into_bytes())
            .bind(vec![0x44u8; 32])
            .execute(&hbbs_pool)
            .await
            .unwrap();
            hbbs_pool.close().await;

            let sig_hw = format!("n03-sig-hw-{iter}").into_bytes();
            let sig_pk = vec![0x55u8; 32];
            let s1 = store.clone();
            let s2 = store.clone();
            let p_path = hbbs_file.path().to_path_buf();
            let rec = PeerRecord {
                peer_id: pid.clone(),
                binding: None,
                hw_uuid: sig_hw.clone(),
                pk: sig_pk.clone(),
                last_ip: "198.51.100.77".to_owned(),
                updated_at: Utc::now(),
            };

            let (imp_res, reg_res) = tokio::join!(
                s1.import_hbbs_sqlite(&p_path, false),
                s2.register_peer_pk_atomic(rec),
            );
            let imp_summary = imp_res.expect("N03: online import must never abort batch");
            let reg_outcome = reg_res.expect("N03: signaling register must not error");
            // Unrelated row MUST always be imported
            assert!(
                store
                    .get_device_by_peer_id(&extra_pid)
                    .await
                    .unwrap()
                    .is_some(),
                "N03: unrelated row in import batch must be preserved"
            );
            // Final row MUST be internally consistent (either full import identity OR full signaling identity)
            let dev = store.get_device_by_peer_id(&pid).await.unwrap().unwrap();
            let is_clean_import = dev.pk.as_deref() == Some(imp_pk.as_slice())
                && dev.hw_uuid.as_deref() == Some(imp_hw.as_slice())
                && dev.legacy_guid.as_deref() == Some(imp_guid.as_slice())
                && reg_outcome == RegisterPkOutcome::UuidMismatch;
            let is_clean_signal = dev.pk.as_deref() == Some(sig_pk.as_slice())
                && dev.hw_uuid.as_deref() == Some(sig_hw.as_slice())
                && dev.legacy_guid.is_none()
                && imp_summary.skipped_pk_conflict == 1;
            assert!(
                is_clean_import || is_clean_signal,
                "N03: inconsistent mixed binding! dev={dev:?}, reg={reg_outcome:?}, imp={imp_summary:?}"
            );
        }
    }

    // --- N09: Concurrent logins for the SAME user must NOT deadlock ---
    {
        let n09_user = store
            .create_user(CreateUserInput {
                username: "n09_same_user".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(hash_password("Pass!1234").unwrap()),
                role: "admin".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let mut handles = Vec::new();
        for i in 0..8u32 {
            let s = store.clone();
            let uid = n09_user.id.clone();
            let tv = n09_user.token_version;
            handles.push(tokio::spawn(async move {
                s.create_admin_refresh_token(
                    &uid,
                    tv,
                    &format!("n09-admin-{i}"),
                    None,
                    Utc::now() + Duration::days(1),
                    None,
                )
                .await
                .map(|_| ())
            }));
            let s2 = store.clone();
            let uid2 = n09_user.id.clone();
            handles.push(tokio::spawn(async move {
                s2.create_access_token(CreateTokenInput {
                    user_id: uid2,
                    expected_token_version: tv,
                    token_hash: format!("n09-client-{i}"),
                    scope: "client".to_owned(),
                    peer_id: None,
                    device_uuid: None,
                    device_info_json: None,
                    created_ip: None,
                    expires_at: Utc::now() + Duration::days(1),
                })
                .await
                .map(|_| ())
            }));
        }
        for h in handles {
            h.await
                .unwrap()
                .expect("N09: concurrent same-user login must not deadlock");
        }
    }

    // --- N10: Concurrent saves of distinct contacts sharing a brand-new tag ---
    {
        let n10_user = store
            .create_user(CreateUserInput {
                username: "n10_tagger".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(hash_password("Pass!1234").unwrap()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let ab_guid = store.get_or_create_personal_ab(&n10_user).await.unwrap();
        let mut handles = Vec::new();
        for i in 0..6u32 {
            let s = store.clone();
            let u = n10_user.clone();
            let g = ab_guid.clone();
            handles.push(tokio::spawn(async move {
                s.add_ab_peer(
                    &u,
                    &g,
                    AddAbPeerInput {
                        peer_id: format!("59900000{i}"),
                        alias: Some(format!("Peer {i}")),
                        username: None,
                        hostname: None,
                        platform: None,
                        password_hash: None,
                        password_plain: None,
                        force_always_relay: false,
                        rdp_port: None,
                        rdp_username: None,
                        note: None,
                        tags: vec!["concurrent-brand-new-tag".to_owned()],
                    },
                )
                .await
            }));
        }
        for h in handles {
            h.await
                .unwrap()
                .expect("N10: concurrent new shared tag must succeed for every contact");
        }
        let tags = store.list_ab_tags(&n10_user, &ab_guid).await.unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].name, "concurrent-brand-new-tag");

        // N10 (multi-tag reverse order): Two contacts sharing multiple brand-new tags in opposite
        // input order MUST both succeed with zero deadlocks and no duplicate associations.
        let mut rev_handles = Vec::new();
        for i in 0..8u32 {
            let s = store.clone();
            let u = n10_user.clone();
            let g = ab_guid.clone();
            let tags_input = if i % 2 == 0 {
                vec![
                    "rev-tag-alpha".to_owned(),
                    "rev-tag-beta".to_owned(),
                    "rev-tag-gamma".to_owned(),
                    "rev-tag-alpha".to_owned(),
                ]
            } else {
                vec![
                    "rev-tag-gamma".to_owned(),
                    "rev-tag-beta".to_owned(),
                    "rev-tag-alpha".to_owned(),
                ]
            };
            rev_handles.push(tokio::spawn(async move {
                s.add_ab_peer(
                    &u,
                    &g,
                    AddAbPeerInput {
                        peer_id: format!("59910000{i}"),
                        alias: Some(format!("RevPeer {i}")),
                        username: None,
                        hostname: None,
                        platform: None,
                        password_hash: None,
                        password_plain: None,
                        force_always_relay: false,
                        rdp_port: None,
                        rdp_username: None,
                        note: None,
                        tags: tags_input,
                    },
                )
                .await
            }));
        }
        for h in rev_handles {
            h.await
                .unwrap()
                .expect("N10: reverse-order multi-tag concurrent save must not deadlock");
        }
        let all_tags = store.list_ab_tags(&n10_user, &ab_guid).await.unwrap();
        assert_eq!(all_tags.len(), 4);
    }

    // --- N03: Concurrent HTTP telemetry creation vs online import merges cleanly ---
    {
        let hbbs_src = NamedTempFile::new().unwrap();
        let src_opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(hbbs_src.path())
            .create_if_missing(true);
        let src_pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(src_opts)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE peer (guid BLOB, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)",
        )
        .execute(&src_pool)
        .await
        .unwrap();
        for i in 0..10u32 {
            sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
                .bind(format!("n03-tel-guid-{i:02}").as_bytes())
                .bind(format!("5890000{i:02}"))
                .bind(format!("n03-tel-uuid-{i:02}").as_bytes())
                .bind([0x77u8; 32].as_slice())
                .execute(&src_pool)
                .await
                .unwrap();
        }
        src_pool.close().await;

        let s_imp = store.clone();
        let src_path = hbbs_src.path().to_path_buf();
        let imp_task =
            tokio::spawn(async move { s_imp.import_hbbs_sqlite(&src_path, false).await });
        let s_tel = store.clone();
        let tel_task = tokio::spawn(async move {
            for i in 0..10u32 {
                s_tel
                    .update_heartbeat_telemetry(&format!("5890000{i:02}"), Some("198.51.100.55"))
                    .await
                    .unwrap();
            }
        });
        let (imp_res, tel_res) = tokio::join!(imp_task, tel_task);
        tel_res.unwrap();
        let summary = imp_res.unwrap().unwrap();
        assert_eq!(
            summary.skipped_identity_conflict, 0,
            "N03: concurrent HTTP telemetry row creation must merge, never skip as identity conflict"
        );
        assert_eq!(summary.inserted + summary.updated, 10);
    }

    // --- N07: Planned shutdown keeps PG lock until explicit release_lock cancellation ---
    {
        let planned_key = 0x4349_4E44_4552_7778i64;
        let lock_a = PgLeaderLock::acquire_with_key(&pg_url, planned_key)
            .await
            .expect("node A acquires planned lock");
        let on_lock_lost = CancellationToken::new();
        let release_lock = CancellationToken::new();
        let monitor = lock_a.spawn_monitor_with_interval(
            on_lock_lost.clone(),
            release_lock.clone(),
            std::time::Duration::from_millis(100),
        );
        // Simulate Phase A root shutdown cancellation WITHOUT cancelling release_lock yet
        on_lock_lost.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        // Standby MUST STILL be blocked while Phase A/B are running!
        assert!(matches!(
            PgLeaderLock::acquire_with_key(&pg_url, planned_key).await,
            Err(StoreError::Conflict(_))
        ));
        // Now Phase B finishes -> trigger release_lock
        release_lock.cancel();
        let planned_outcome = monitor.await.unwrap();
        assert_eq!(
            planned_outcome,
            PgLockMonitorOutcome::ReleasedCleanly,
            "#7: planned shutdown unlock must report confirmed ReleasedCleanly"
        );
        let lock_b = PgLeaderLock::acquire_with_key(&pg_url, planned_key)
            .await
            .expect("N07: standby acquires lock immediately after Phase B releases it");
        lock_b.release().await.unwrap();
    }

    // --- Forced PG Leader Lock Drop Failover Drill (ARCHITECTURE.md §8 M3 Exit Gate) ---
    let lock_key = 0x4349_4E44_4552_7777i64;
    let mut node_a_lock = PgLeaderLock::acquire_with_key(&pg_url, lock_key)
        .await
        .expect("node A acquires leader lock");
    let node_a_pid = node_a_lock.backend_pid().await.expect("node A pid");

    // Standby Node B MUST fail immediately while Node A holds the lock
    let node_b_blocked = PgLeaderLock::acquire_with_key(&pg_url, lock_key).await;
    assert!(
        matches!(node_b_blocked, Err(StoreError::Conflict(_))),
        "standby must not acquire lock while primary holds it"
    );

    let node_a_shutdown = CancellationToken::new();
    let node_a_release = CancellationToken::new();
    let monitor_handle = node_a_lock.spawn_monitor_with_interval(
        node_a_shutdown.clone(),
        node_a_release.clone(),
        std::time::Duration::from_millis(200),
    );

    let t0 = std::time::Instant::now();
    // Simulate sudden network/lock connection drop via pg_terminate_backend(node_a_pid)
    let pg = store.as_postgres().expect("pg store");
    let (terminated,): (bool,) = sqlx::query_as("SELECT pg_terminate_backend($1)")
        .bind(node_a_pid)
        .fetch_one(pg.pool())
        .await
        .expect("terminate lock backend");
    assert!(terminated);

    // Node A MUST trigger fail-closed shutdown well within the <=10s bounded overlap window!
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        node_a_shutdown.cancelled(),
    )
    .await
    .expect("Node A must cancel fail-closed after lock drop");
    let failover_elapsed = t0.elapsed();
    assert!(
        failover_elapsed <= std::time::Duration::from_secs(5),
        "fail-closed cancellation took {:?}",
        failover_elapsed
    );
    let loss_outcome = monitor_handle.await.unwrap();
    assert_eq!(
        loss_outcome,
        PgLockMonitorOutcome::AlreadyLost,
        "#7: terminated lock backend must report AlreadyLost"
    );

    // Standby Node B acquires lock immediately AND decrypts historical secrets with shared MasterKey
    let node_b_lock = PgLeaderLock::acquire_with_key(&pg_url, lock_key)
        .await
        .expect("Node B acquires leader lock after Node A drop");
    let standby_store = Store::connect_postgres(&pg_url, master_key.db_envelope().unwrap())
        .await
        .expect("standby connect");
    standby_store
        .verify_or_init_master_key_canary()
        .await
        .expect("standby verifies shared master key canary");
    let alice = standby_store
        .get_user_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let ab_guid = standby_store
        .get_or_create_personal_ab(&alice)
        .await
        .unwrap();
    let peers = standby_store
        .list_ab_peers(&alice, &ab_guid, 1, 10)
        .await
        .unwrap();
    assert_eq!(peers.data[0].password, "SuperSecret!42");

    node_b_lock.release().await.expect("release node B lock");
    standby_store.close().await;
    store.close().await;

    // N13: Clean up ONLY our isolated temporary schema
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated test schema");
    admin_store.close().await;
}
