use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use cinder_api::{ApiState, build_router};
use cinder_core::{
    ApiConfig, AuthzEvent, MasterKey, PeerRecord, RegisterPkOutcome, RuntimeHub, ServerSetupInfo,
    hash_password,
};
use cinder_store::{CreateUserInput, Store, UpdateUserAdminInput};
use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct SseQueryMetricsRecorder {
    identity_queries: AtomicU64,
    peer_record_queries: AtomicU64,
    session_reval_queries: AtomicU64,
}

struct SseAtomicCounter(&'static AtomicU64);

impl metrics::CounterFn for SseAtomicCounter {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }
    fn absolute(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }
}

impl metrics::Recorder for &'static SseQueryMetricsRecorder {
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
            "cinder_sse_db_identity_version_queries_total" => {
                metrics::Counter::from_arc(Arc::new(SseAtomicCounter(&self.identity_queries)))
            }
            "cinder_sse_db_peer_record_queries_total" => {
                metrics::Counter::from_arc(Arc::new(SseAtomicCounter(&self.peer_record_queries)))
            }
            "cinder_sse_db_session_reval_queries_total" => {
                metrics::Counter::from_arc(Arc::new(SseAtomicCounter(&self.session_reval_queries)))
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

fn sse_query_metrics() -> &'static SseQueryMetricsRecorder {
    static REC: OnceLock<SseQueryMetricsRecorder> = OnceLock::new();
    let rec = REC.get_or_init(|| SseQueryMetricsRecorder {
        identity_queries: AtomicU64::new(0),
        peer_record_queries: AtomicU64::new(0),
        session_reval_queries: AtomicU64::new(0),
    });
    let _ = metrics::set_global_recorder(rec);
    rec
}

async fn req_full(
    router: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: String,
) -> (StatusCode, HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        b = b.header(*k, *v);
    }
    if !body.is_empty() && !has_ct {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    let req = b.body(Body::from(body)).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn perf2_multi_subscriber_sse_1_5_10_benchmark_and_security() {
    let rec = sse_query_metrics();
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = Store::connect_sqlite_file(tmp.path(), key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.verify_or_init_master_key_canary().await.unwrap();

    store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: Some("admin@example.com".to_owned()),
            display_name: Some("ADMIN".to_owned()),
            password_hash: Some(hash_password("Pass!123456").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let user_a = store
        .create_user(CreateUserInput {
            username: "sse_bench_user".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("UserPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let hub = Arc::new(RuntimeHub::new());
    let state = ApiState::new(
        ApiConfig::default(),
        store.clone(),
        Arc::clone(&hub),
        key.admin_jwt_signer().unwrap(),
        Duration::from_secs(90),
        ServerSetupInfo {
            public_host: Some("rd.example.com".to_owned()),
            public_key: "TEST_PUBLIC_KEY_BASE64".to_owned(),
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port: 21117,
            api_port: 21114,
            relay_servers: vec!["rd.example.com:21117".to_owned()],
            always_use_relay: false,
            ..ServerSetupInfo::default()
        },
        CancellationToken::new(),
    );
    let router = build_router(state);

    let (st, _, login_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "admin", "password": "Pass!123456"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_jwt = serde_json::from_str::<Value>(&login_raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, u_login_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "sse_bench_user", "password": "UserPass!123"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let user_jwt = serde_json::from_str::<Value>(&u_login_raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Register 100 bound devices; assign first 2 to user_a
    let mut bindings = Vec::with_capacity(100);
    for i in 0..100u32 {
        let pid = format!("880000{i:03}");
        let (out, binding) = store
            .register_peer_pk_atomic_bound(PeerRecord {
                peer_id: pid.clone(),
                binding: None,
                hw_uuid: format!("hw-sse-bench-{i:03}").into_bytes(),
                pk: vec![(i as u8).wrapping_add(1); 32],
                last_ip: "198.51.100.200".to_owned(),
                updated_at: OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        assert_eq!(out, RegisterPkOutcome::Ok);
        let b = binding.expect("binding");
        if i < 2 {
            store
                .assign_device_admin_metadata(&pid, Some(&user_a.id), None, None, "approved", None)
                .await
                .unwrap();
        }
        bindings.push((pid, b));
    }

    let open_sse = |jwt: String| {
        let r = router.clone();
        async move {
            let t0 = Instant::now();
            let (st, _, t_raw) = req_full(
                &r,
                Method::POST,
                "/admin/api/events/ticket",
                Some(&jwt),
                &[],
                String::new(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let ticket = serde_json::from_str::<Value>(&t_raw).unwrap()["ticket"]
                .as_str()
                .unwrap()
                .to_owned();
            let resp = r
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("/admin/api/events?ticket={ticket}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut stream = resp.into_body().into_data_stream();
            let hello = tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(String::from_utf8_lossy(&hello).contains("event: hello"));
            (stream, t0.elapsed())
        }
    };

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 200), 21116));
    for sub_count in [1usize, 5usize, 10usize] {
        let mut streams = Vec::with_capacity(sub_count);
        for _ in 0..sub_count {
            let (s, _) = open_sse(admin_jwt.clone()).await;
            streams.push(s);
        }

        let id_before = rec.identity_queries.load(Ordering::Relaxed);
        let pr_before = rec.peer_record_queries.load(Ordering::Relaxed);
        let reval_before = rec.session_reval_queries.load(Ordering::Relaxed);
        let t_start = Instant::now();

        let mut handles = Vec::with_capacity(sub_count);
        for mut s in streams {
            handles.push(tokio::spawn(async move {
                let mut seen = 0usize;
                let mut frame_latencies_us = Vec::with_capacity(200);
                let mut last_ts = Instant::now();
                while seen < 200 {
                    let chunk = tokio::time::timeout(Duration::from_secs(15), s.next())
                        .await
                        .expect("SSE timeout")
                        .expect("SSE closed early")
                        .expect("SSE body err");
                    let txt = String::from_utf8_lossy(&chunk);
                    let inc = txt.matches("\"peer.online\"").count()
                        + txt.matches("\"peer.offline\"").count();
                    if inc > 0 {
                        seen += inc;
                        let now = Instant::now();
                        frame_latencies_us.push(now.duration_since(last_ts).as_micros() as u64);
                        last_ts = now;
                    }
                }
                (seen, frame_latencies_us)
            }));
        }

        for (pid, b) in &bindings {
            hub.record_peer_seen_bound(pid, Some(b.clone()), addr, true);
        }
        for (pid, b) in &bindings {
            hub.mark_peer_offline_bound(pid, Some(b), true, Some(addr));
        }

        let mut all_lat_us = Vec::new();
        for h in handles {
            let (seen, lats) = h.await.unwrap();
            assert_eq!(seen, 200);
            all_lat_us.extend(lats);
        }
        let elapsed = t_start.elapsed();
        let id_q = rec.identity_queries.load(Ordering::Relaxed) - id_before;
        let pr_q = rec.peer_record_queries.load(Ordering::Relaxed) - pr_before;
        let reval_q = rec.session_reval_queries.load(Ordering::Relaxed) - reval_before;
        let total_q = id_q + pr_q + reval_q;

        all_lat_us.sort_unstable();
        let p95_us = all_lat_us[(all_lat_us.len() * 95 / 100).min(all_lat_us.len() - 1)];

        let t_rec = Instant::now();
        let (_rec_stream, _) = open_sse(admin_jwt.clone()).await;
        let (st_snap, _, _) = req_full(
            &router,
            Method::GET,
            "/admin/api/presence/snapshot",
            Some(&admin_jwt),
            &[],
            String::new(),
        )
        .await;
        assert_eq!(st_snap, StatusCode::OK);
        let rec_elapsed = t_rec.elapsed();

        println!(
            "[SSE BENCH subs={sub_count}] events=200 id_ver_queries={id_q} peer_rec_queries={pr_q} session_reval_queries={reval_q} total_db_queries={total_q} elapsed={:.2}ms frame_gap_p95={}us reconnect={:.2}ms",
            elapsed.as_secs_f64() * 1000.0,
            p95_us,
            rec_elapsed.as_secs_f64() * 1000.0,
        );
        if sub_count == 10 {
            // Strict in-flight-only singleflight (zero post-completion cache window):
            // 10 concurrent subscribers must still achieve substantial DB query coalescing (< 3,000 total).
            assert!(
                total_q < 3_000,
                "Perf #2: 10-subscriber in-flight SSE coalescing expected <3000 total DB queries vs 4000 baseline, got {total_q}"
            );
        }
    }

    // Seed a legacy-guid imported device so out-of-process rename bumps device_identity_version
    let hbbs_seed = NamedTempFile::new().unwrap();
    {
        let p_seed = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_seed.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p_seed)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"perf2-ren-guid".as_slice())
            .bind("880000888")
            .bind(b"hw-sse-rename-888".as_slice())
            .bind([0x88u8; 32].as_slice())
            .execute(&p_seed)
            .await
            .unwrap();
        p_seed.close().await;
    }
    store
        .import_hbbs_sqlite(hbbs_seed.path(), false)
        .await
        .unwrap();
    let old_b = store
        .get_peer_record("880000888")
        .await
        .unwrap()
        .unwrap()
        .binding
        .expect("seeded rename peer binding");

    // Verify mixed admin + non-admin concurrent subscribers receive strictly scoped sets
    let owned_check = store.list_owned_peer_bindings(&user_a.id).await.unwrap();
    assert_eq!(
        owned_check.get(&bindings[0].0),
        Some(&bindings[0].1),
        "user_a must own bindings[0]"
    );

    let (mut admin_s, _) = open_sse(admin_jwt.clone()).await;
    let (mut user_s, _) = open_sse(user_jwt.clone()).await;

    hub.record_peer_seen_bound(&bindings[0].0, Some(bindings[0].1.clone()), addr, true);
    hub.record_peer_seen_bound(&bindings[50].0, Some(bindings[50].1.clone()), addr, true);

    let a1 = tokio::time::timeout(Duration::from_secs(2), admin_s.next())
        .await
        .expect("admin_s a1 timeout")
        .unwrap()
        .unwrap();
    let a2 = tokio::time::timeout(Duration::from_secs(2), admin_s.next())
        .await
        .expect("admin_s a2 timeout")
        .unwrap()
        .unwrap();
    let a_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&a1),
        String::from_utf8_lossy(&a2)
    );
    assert!(a_combined.contains("880000000") && a_combined.contains("880000050"));

    let u1 = tokio::time::timeout(Duration::from_secs(2), user_s.next())
        .await
        .expect("user_s u1 timeout")
        .unwrap()
        .unwrap();
    let u1_str = String::from_utf8_lossy(&u1);
    assert!(
        u1_str.contains("880000000"),
        "non-admin must receive owned peer: {u1_str}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(120), user_s.next())
            .await
            .is_err(),
        "non-admin MUST NOT receive unowned peer 880000050"
    );

    // Revoke user_a -> stream closes immediately
    store
        .update_user_admin(
            &user_a.id,
            UpdateUserAdminInput {
                is_active: Some(false),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    hub.emit_authz(AuthzEvent::UserChanged {
        user_id: user_a.id.clone(),
        token_version: user_a.token_version + 1,
        is_active: false,
        role: "user".to_owned(),
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(2), user_s.next())
            .await
            .unwrap()
            .is_none(),
        "revoked user SSE stream must close immediately"
    );

    // Controlled P2 freshness regression:
    // Open TWO admin streams (admin_s1 and admin_s2). Emit ONE event `seq = S` for `880000888`.
    // 1) `admin_s1` polls and receives `880000888` FIRST (completing its verification for `seq = S`).
    // 2) BEFORE `admin_s2` polls `seq = S`, commit out-of-process `import_hbbs_sqlite` renaming
    //    `880000888 -> 880000999` (bumping `device_identity_version` & changing `peer_id`).
    // 3) `admin_s2` now polls the EXACT SAME old `seq = S`: with strict in-flight-only singleflight
    //    (zero post-completion cache window), `admin_s2` MUST NOT reuse `admin_s1`'s stale result —
    //    it MUST emit `resync` and MUST drop stale `880000888`!
    // 4) Emit a NEW event `seq = S+1` for renamed `880000999` with its new binding -> both streams
    //    converge cleanly on `880000999`.
    let (mut admin_s1, _) = open_sse(admin_jwt.clone()).await;
    let (mut admin_s2, _) = open_sse(admin_jwt.clone()).await;

    hub.record_peer_seen_bound("880000888", Some(old_b.clone()), addr, true);

    // Step 1: admin_s1 consumes seq = S BEFORE rename commits
    let s1_before = tokio::time::timeout(Duration::from_secs(2), admin_s1.next())
        .await
        .expect("admin_s1 pre-rename event")
        .unwrap()
        .unwrap();
    let s1_before_str = String::from_utf8_lossy(&s1_before);
    assert!(
        s1_before_str.contains("880000888") && s1_before_str.contains("\"peer.online\""),
        "admin_s1 must receive pre-rename 880000888: {s1_before_str}"
    );

    // Step 2: Commit out-of-process rename `880000888 -> 880000999` BEFORE admin_s2 polls seq = S
    let hbbs_tmp = NamedTempFile::new().unwrap();
    {
        let p_imp = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_tmp.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p_imp)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"perf2-ren-guid".as_slice())
            .bind("880000999")
            .bind(b"hw-sse-rename-888".as_slice())
            .bind([0x88u8; 32].as_slice())
            .execute(&p_imp)
            .await
            .unwrap();
        p_imp.close().await;
    }
    store
        .import_hbbs_sqlite(hbbs_tmp.path(), false)
        .await
        .unwrap();

    // Step 3: admin_s2 now polls the EXACT SAME old seq = S -> MUST emit `resync`, NEVER stale 880000888!
    let s2_after = tokio::time::timeout(Duration::from_secs(2), admin_s2.next())
        .await
        .expect("admin_s2 post-rename resync on same old seq")
        .unwrap()
        .unwrap();
    let s2_after_str = String::from_utf8_lossy(&s2_after);
    assert!(
        s2_after_str.contains("event: resync") && !s2_after_str.contains("880000888"),
        "P2 freshness: second subscriber polling same old seq after rename MUST resync and drop stale binding: {s2_after_str}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(120), admin_s2.next())
            .await
            .is_err(),
        "P2 freshness: stale 880000888 frame must not follow resync on admin_s2"
    );

    // Step 4: New event seq = S+1 for renamed `880000999` with authoritative new binding succeeds on both!
    let new_b = store
        .get_peer_record("880000999")
        .await
        .unwrap()
        .unwrap()
        .binding
        .expect("renamed 880000999 binding");
    hub.record_peer_seen_bound("880000999", Some(new_b), addr, true);

    // admin_s1 sees resync (its identity_version bumped) followed by 880000999
    let s1_r = tokio::time::timeout(Duration::from_secs(2), admin_s1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&s1_r).contains("event: resync"));
    let s1_new = tokio::time::timeout(Duration::from_secs(2), admin_s1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&s1_new).contains("880000999"));

    // admin_s2 already synced identity_version on step 3 -> directly receives 880000999
    let s2_new = tokio::time::timeout(Duration::from_secs(2), admin_s2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&s2_new).contains("880000999"));

    // Also verify original admin_s (subscribed throughout) sees resync + valid 880000999, NEVER stale 880000888!
    let mut admin_s_frames = String::new();
    while let Ok(Some(Ok(chunk))) =
        tokio::time::timeout(Duration::from_millis(120), admin_s.next()).await
    {
        admin_s_frames.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(
        admin_s_frames.contains("event: resync"),
        "admin_s must receive resync on identity_version bump: {admin_s_frames}"
    );
    assert!(
        admin_s_frames.contains("880000999"),
        "admin_s must receive valid renamed 880000999: {admin_s_frames}"
    );
    assert!(
        !admin_s_frames.contains("880000888"),
        "admin_s MUST NEVER receive stale 880000888 after rename: {admin_s_frames}"
    );
    let _ = old_b;

    store.close().await;
}
