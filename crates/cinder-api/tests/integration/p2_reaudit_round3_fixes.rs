//! Dual-engine (SQLite + PostgreSQL) regression suite for P2 Round 3 audit fixes:
//! N01, N02 (PG barrier concurrency), N05, N06, N08, N10, N11, N13.

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use cinder_api::rate_limit::PasswordLoginRateLimiter;
use cinder_api::{ApiState, build_router};
use cinder_core::{
    ApiConfig, MasterKey, Principal, Role, RuntimeHub, ServerSetupInfo, VerifiedIdTokenClaims,
    hash_password, hash_token_sha256,
};
use cinder_store::{
    AddAbPeerInput, AuditExportFormat, AuditKind, AuditQueryFilter, CreateAdminRefreshInput,
    CreateOidcAuthSessionInput, CreateOidcProviderInput, CreateUserInput, SecurityAuditInput,
    Store, StoreError, SysinfoTelemetry, UpdateDeviceAdminInput, UpdateUserAdminInput,
};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_sqlite_store() -> (TempDir, Store) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("p2_round3.sqlite3");
    let mk = MasterKey::generate();
    let store = Store::connect_sqlite_file(&db_path, mk.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();
    (dir, store)
}

async fn setup_postgres_store() -> Option<(String, String, Store)> {
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "CI requires CINDER_TEST_POSTGRES_URL so postgres_p2_round3_fixes never skips"
                );
            }
            return None;
        }
    };
    let schema = format!("cinder_r3_{}", Uuid::now_v7().simple());
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .expect("connect PG admin");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin_pool)
        .await
        .expect("create PG schema");
    admin_pool.close().await;

    let sep = if base_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_url}{sep}options=-csearch_path%3D{schema}");
    let mk = MasterKey::generate();
    let store = Store::connect_postgres(&pg_url, mk.db_envelope().unwrap())
        .await
        .expect("connect PG store");
    store.migrate().await.expect("migrate PG store");
    store.ensure_default_system_settings().await.unwrap();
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
            "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"
        )))
        .execute(&pool)
        .await;
        pool.close().await;
    }
}

fn build_app_with_limiter(
    store: Store,
    allow_insecure_cookies: bool,
    limiter: PasswordLoginRateLimiter,
) -> axum::Router {
    let mk = MasterKey::generate();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = ApiConfig {
        public_web_url: Some("https://rd.example.com".to_owned()),
        allow_insecure_cookies,
        trusted_proxies: vec![cinder_core::TrustedProxyNet::from_ip(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))],
        ..ApiConfig::default()
    };
    let state = ApiState::new(
        cfg,
        store,
        hub,
        mk.admin_jwt_signer().unwrap(),
        Duration::from_secs(90),
        ServerSetupInfo {
            public_host: Some("rd.example.com".to_owned()),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port: 21117,
            api_port: 21114,
            relay_servers: vec!["rd.example.com:21117".to_owned()],
            always_use_relay: false,
            ..ServerSetupInfo::default()
        },
        CancellationToken::new(),
    )
    .with_alarm_rate_limit(3, Duration::from_secs(60))
    .with_login_rate_limiter(limiter);
    build_router(state)
}

fn build_app(store: Store, allow_insecure_cookies: bool) -> axum::Router {
    build_app_with_limiter(
        store,
        allow_insecure_cookies,
        PasswordLoginRateLimiter::new(
            3,
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(120),
            10,
            Duration::from_secs(60),
        ),
    )
}

async fn send_req_with_ip(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    host: Option<&str>,
    forwarded_for: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(h) = host {
        builder = builder.header(header::HOST, h);
    }
    if let Some(xff) = forwarded_for {
        builder = builder.header("x-forwarded-for", xff);
    }
    let mut req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    if forwarded_for.is_some() {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678))));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    host: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    send_req_with_ip(app, method, uri, bearer, host, None, body).await
}

async fn run_dual_engine_round3_suite(store: &Store) {
    let app = build_app(store.clone(), true);

    let admin = store
        .create_user(CreateUserInput {
            username: "r3_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("SuperStrongAdmin!2026").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Login as admin
    let (st_login, _, body_login) = send_req(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({
            "username": "r3_admin",
            "password": "SuperStrongAdmin!2026"
        })),
    )
    .await;
    assert_eq!(st_login, StatusCode::OK, "admin login: {body_login}");
    let login_json: Value = serde_json::from_str(&body_login).unwrap();
    let admin_jwt = login_json["access_token"].as_str().unwrap().to_owned();

    // =========================================================================
    // N01: Temporary password cannot bypass long-term password policy on all 3 paths
    // =========================================================================
    // Set strict 16-char, 4-class long-term policy
    let (st_pol, _, body_pol) = send_req(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        None,
        Some(json!({
            "auth.password_policy": {
                "min_length": 16,
                "max_length": 128,
                "min_char_classes": 4,
                "forbid_username": true,
                "reject_common_passwords": true
            }
        })),
    )
    .await;
    assert_eq!(st_pol, StatusCode::OK, "patch policy: {body_pol}");

    let victim = store
        .create_user(CreateUserInput {
            username: "r3_victim".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("ValidLongTerm#Pass2026!").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Path 1: reset-password with generate_temporary=true & must_change_password=false -> 400
    let (st_bad_reset, _, body_bad_reset) = send_req(
        &app,
        Method::POST,
        &format!("/admin/api/users/{}/reset-password", victim.id),
        Some(&admin_jwt),
        None,
        Some(json!({
            "generate_temporary": true,
            "must_change_password": false
        })),
    )
    .await;
    assert_eq!(
        st_bad_reset,
        StatusCode::BAD_REQUEST,
        "N01 path 1 must reject generate_temporary + must_change_password=false: {body_bad_reset}"
    );

    // Legit temporary reset (must_change_password defaults to true) -> 200
    let (st_ok_reset, _, body_ok_reset) = send_req(
        &app,
        Method::POST,
        &format!("/admin/api/users/{}/reset-password", victim.id),
        Some(&admin_jwt),
        None,
        Some(json!({ "generate_temporary": true })),
    )
    .await;
    assert_eq!(st_ok_reset, StatusCode::OK, "temp reset: {body_ok_reset}");
    assert!(
        store
            .get_user_by_id(&victim.id)
            .await
            .unwrap()
            .unwrap()
            .must_change_password
    );

    // Path 2: PATCH /users/{id} with {"must_change_password": false} and NO new password -> 400
    let (st_clear_flag, _, body_clear_flag) = send_req(
        &app,
        Method::PATCH,
        &format!("/admin/api/users/{}", victim.id),
        Some(&admin_jwt),
        None,
        Some(json!({ "must_change_password": false })),
    )
    .await;
    assert_eq!(
        st_clear_flag,
        StatusCode::BAD_REQUEST,
        "N01 path 2 must forbid clearing must_change_password without long-term password: {body_clear_flag}"
    );
    assert!(
        store
            .get_user_by_id(&victim.id)
            .await
            .unwrap()
            .unwrap()
            .must_change_password,
        "must_change_password must remain true after rejected PATCH"
    );

    // Positive control: PATCH with a compliant long-term password + must_change_password=false -> 200
    let (st_valid_lt, _, body_valid_lt) = send_req(
        &app,
        Method::PATCH,
        &format!("/admin/api/users/{}", victim.id),
        Some(&admin_jwt),
        None,
        Some(json!({
            "password": "AnotherStrong#LongTerm99!",
            "must_change_password": false
        })),
    )
    .await;
    assert_eq!(
        st_valid_lt,
        StatusCode::OK,
        "valid long-term PATCH should succeed: {body_valid_lt}"
    );
    assert!(
        !store
            .get_user_by_id(&victim.id)
            .await
            .unwrap()
            .unwrap()
            .must_change_password
    );

    // Path 3: Concurrent tier mismatch (caller validated against temporary tier `Some(true)` before
    // user concurrently completed forced password change flipping row to `false`) -> Conflict!
    let err_race = store
        .update_user_admin(
            &victim.id,
            UpdateUserAdminInput {
                password_hash: Some(hash_password("abcDEF23").unwrap()),
                must_change_password: None,
                password_validated_for_must_change: Some(true),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("N01 path 3 must reject temporary-validated password when locked row has must_change=false");
    assert!(
        matches!(err_race, StoreError::Conflict(_)),
        "expected Conflict, got {err_race:?}"
    );

    // =========================================================================
    // N05: SQLite & PG parity for non-JSON audit info & >100-byte peer_id
    // =========================================================================
    let (st_conn_plain, _, body_conn_plain) = send_req(
        &app,
        Method::POST,
        "/api/audit/conn",
        None,
        None,
        Some(json!({
            "id": "900111222",
            "conn_id": "n05-conn-1",
            "action": "new",
            "info": "plain non-json text payload"
        })),
    )
    .await;
    assert_eq!(
        st_conn_plain,
        StatusCode::OK,
        "conn audit plain info: {body_conn_plain}"
    );
    assert_eq!(body_conn_plain, "");

    let (st_file_plain, _, body_file_plain) = send_req(
        &app,
        Method::POST,
        "/api/audit/file",
        None,
        None,
        Some(json!({
            "id": "900111222",
            "conn_id": "n05-file-1",
            "path": "/tmp/report.txt",
            "info": "plain non-json file info"
        })),
    )
    .await;
    assert_eq!(
        st_file_plain,
        StatusCode::OK,
        "file audit plain info: {body_file_plain}"
    );
    assert_eq!(body_file_plain, "");

    let long_peer = "p".repeat(101);
    for (uri, payload) in [
        (
            "/api/login",
            json!({ "username": "r3_admin", "password": "SuperStrongAdmin!2026", "id": long_peer }),
        ),
        (
            "/api/oidc/auth",
            json!({ "op": "oidc/nonexistent", "id": long_peer }),
        ),
        (
            "/api/audit/conn",
            json!({ "id": "900111222", "peer": [long_peer, "src"] }),
        ),
        (
            "/api/audit/file",
            json!({ "id": "900111222", "peer_id": long_peer, "path": "/a" }),
        ),
        ("/api/audit/alarm", json!({ "id": long_peer, "typ": 1 })),
    ] {
        let (st_long, _, body_long) =
            send_req(&app, Method::POST, uri, None, None, Some(payload)).await;
        assert_eq!(
            st_long,
            StatusCode::BAD_REQUEST,
            "N05: >100-byte peer_id on {uri} must return 400 on both engines, got {st_long}: {body_long}"
        );
    }

    // =========================================================================
    // N06 + M03 + M04: Official client audit endpoints ALWAYS return empty 200 OK,
    //                  truncate/summarize oversized fields, drop rate-limited alarms
    //                  silently without DB bloat, and strip JSON NUL (\u0000) bytes
    // =========================================================================
    let huge_info = "A".repeat(18 * 1024);
    let huge_path = "/".repeat(5 * 1024);

    let (st_conn_huge, _, body_conn_huge) = send_req(
        &app,
        Method::POST,
        "/api/audit/conn",
        None,
        None,
        Some(json!({
            "id": "900111223",
            "conn_id": "m03-conn-huge",
            "info": { "ip": "198.51.100.77", "blob": huge_info }
        })),
    )
    .await;
    assert_eq!(st_conn_huge, StatusCode::OK);
    assert_eq!(body_conn_huge, "");

    let (st_file_huge, _, body_file_huge) = send_req(
        &app,
        Method::POST,
        "/api/audit/file",
        None,
        None,
        Some(json!({
            "id": "900111223",
            "conn_id": "m03-file-huge",
            "path": huge_path,
            "info": { "ip": "198.51.100.88", "files": [["a.bin", 1], ["b.bin", 2]], "blob": huge_info }
        })),
    )
    .await;
    assert_eq!(st_file_huge, StatusCode::OK);
    assert_eq!(body_file_huge, "");
    let file_rows = store.list_file_audits(Some("900111223"), 10).await.unwrap();
    assert_eq!(file_rows.len(), 1);
    assert!(
        file_rows[0].path.len() <= 4 * 1024,
        "M03: persisted file audit path must be truncated <= 4 KiB"
    );
    assert!(file_rows[0].path.ends_with("...[truncated]"));
    assert_eq!(
        file_rows[0].source_ip.as_deref(),
        Some("198.51.100.88"),
        "M03: connecting IP must be extracted before truncating oversized info"
    );

    // M04: JSON strings containing \u0000 must succeed with 200 on BOTH SQLite and PG JSONB
    for (uri, payload) in [
        (
            "/api/audit/conn",
            json!({ "id": "900111224", "conn_id": "m04-nul-conn", "info": { "msg": "hi\u{0000}nul" } }),
        ),
        (
            "/api/audit/file",
            json!({ "id": "900111224", "conn_id": "m04-nul-file", "path": "/tmp/a\u{0000}b", "info": "raw\u{0000}text" }),
        ),
        (
            "/api/audit/alarm",
            json!({ "id": "900111224", "typ": 1, "info": { "key\u{0000}x": "val\u{0000}y" } }),
        ),
    ] {
        let (st_nul, _, body_nul) =
            send_req(&app, Method::POST, uri, None, None, Some(payload)).await;
        assert_eq!(
            st_nul,
            StatusCode::OK,
            "M04: NUL byte in {uri} must return 200 on both SQLite and PG, got {st_nul}: {body_nul}"
        );
        assert_eq!(body_nul, "");
    }

    // Use a fresh router for alarm truncation + silent rate-limit drop test (limit = 3)
    let alarm_app = build_app(store.clone(), true);
    let alarms_before = store
        .list_security_audits(Some("client.alarm"), 50)
        .await
        .unwrap()
        .len();
    let (st_alarm_huge, _, body_alarm_huge) = send_req(
        &alarm_app,
        Method::POST,
        "/api/audit/alarm",
        None,
        None,
        Some(json!({ "id": "900111225", "typ": 1, "info": huge_info })),
    )
    .await;
    assert_eq!(st_alarm_huge, StatusCode::OK);
    assert_eq!(body_alarm_huge, "");
    let alarms_after_huge = store
        .list_security_audits(Some("client.alarm"), 50)
        .await
        .unwrap();
    assert_eq!(alarms_after_huge.len(), alarms_before + 1);
    let latest_meta = alarms_after_huge[0].metadata_json.as_ref().unwrap();
    assert_eq!(latest_meta["info"]["truncated"], json!(true));
    assert!(
        latest_meta.to_string().len() < 1024,
        "M03: oversized alarm info must be persisted as a compact truncated summary"
    );

    // 2 more alarms succeed (reaching limit=3); 4th and 5th return empty 200 OK AND are dropped from DB
    for _ in 0..2 {
        let (st_ok, _, body_ok) = send_req(
            &alarm_app,
            Method::POST,
            "/api/audit/alarm",
            None,
            None,
            Some(json!({ "id": "900111225", "typ": 1, "info": { "ok": true } })),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(body_ok, "");
    }
    let count_at_limit = store
        .list_security_audits(Some("client.alarm"), 50)
        .await
        .unwrap()
        .len();
    assert_eq!(count_at_limit, alarms_before + 3);

    for _ in 0..2 {
        let (st_drop, _, body_drop) = send_req(
            &alarm_app,
            Method::POST,
            "/api/audit/alarm",
            None,
            None,
            Some(json!({ "id": "900111225", "typ": 1, "info": { "ok": true } })),
        )
        .await;
        assert_eq!(
            st_drop,
            StatusCode::OK,
            "M03: rate-limited /api/audit/alarm must return empty 200 OK so clients do not retry-storm"
        );
        assert_eq!(body_drop, "");
    }
    assert_eq!(
        store
            .list_security_audits(Some("client.alarm"), 50)
            .await
            .unwrap()
            .len(),
        count_at_limit,
        "M03: rate-limited alarms must be dropped without persisting to DB"
    );

    // =========================================================================
    // N08 + M01: Uniform errors, atomic concurrent burst throttling, Argon2 cap,
    //            and per-(username, ip) lockout isolation (no cross-IP account DoS)
    // =========================================================================
    let disabled_user = store
        .create_user(CreateUserInput {
            username: "r3_disabled".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("DisabledPass!2026").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    store
        .update_user_admin(
            &disabled_user.id,
            UpdateUserAdminInput {
                is_active: Some(false),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    for endpoint in ["/admin/api/auth/login", "/api/login"] {
        let login_app = build_app(store.clone(), true);
        let attacker_ip = "198.51.100.10";
        let legit_ip = "203.0.113.20";

        let (st_dis, _, body_dis) = send_req_with_ip(
            &login_app,
            Method::POST,
            endpoint,
            None,
            None,
            Some(attacker_ip),
            Some(json!({ "username": "r3_disabled", "password": "DisabledPass!2026" })),
        )
        .await;
        assert_eq!(st_dis, StatusCode::UNAUTHORIZED);
        let dis_err: Value = serde_json::from_str(&body_dis).unwrap();
        assert_eq!(
            dis_err["error"], "Invalid username or password",
            "N08: disabled account on {endpoint} must not leak 'Account is disabled'"
        );

        let (st_no, _, body_no) = send_req_with_ip(
            &login_app,
            Method::POST,
            endpoint,
            None,
            None,
            Some(attacker_ip),
            Some(json!({ "username": "r3_no_such_user", "password": "WrongPassword123!" })),
        )
        .await;
        assert_eq!(st_no, StatusCode::UNAUTHORIZED);
        let no_err: Value = serde_json::from_str(&body_no).unwrap();
        assert_eq!(no_err["error"], dis_err["error"]);

        // M01a: 12 CONCURRENT wrong-password requests for `r3_victim` from attacker_ip (pair limit=3).
        // Atomic slot reservation MUST admit at most 3 into Argon2 and reject >= 9 with 429!
        let burst = 12usize;
        let barrier = Arc::new(Barrier::new(burst));
        let mut handles = Vec::with_capacity(burst);
        for _ in 0..burst {
            let app_clone = login_app.clone();
            let b = Arc::clone(&barrier);
            let ep = endpoint.to_owned();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let (st, _, _) = send_req_with_ip(
                    &app_clone,
                    Method::POST,
                    &ep,
                    None,
                    None,
                    Some(attacker_ip),
                    Some(json!({ "username": "r3_victim", "password": "WrongPassword!" })),
                )
                .await;
                st
            }));
        }
        let mut count_401 = 0usize;
        let mut count_429 = 0usize;
        for h in handles {
            match h.await.unwrap() {
                StatusCode::UNAUTHORIZED => count_401 += 1,
                StatusCode::TOO_MANY_REQUESTS => count_429 += 1,
                other => {
                    panic!("M01 unexpected status during concurrent burst on {endpoint}: {other}")
                }
            }
        }
        assert!(
            count_401 <= 3,
            "M01: concurrent burst on {endpoint} bypassed pair limit=3 (got {count_401} x 401, {count_429} x 429)"
        );
        assert!(
            count_429 >= burst - 3,
            "M01: concurrent burst on {endpoint} must throttle excess requests with 429 (got {count_429})"
        );

        // Attacker IP is now locked out on `r3_victim` -> 429 even with correct password
        let (st_attacker_locked, _, _) = send_req_with_ip(
            &login_app,
            Method::POST,
            endpoint,
            None,
            None,
            Some(attacker_ip),
            Some(json!({ "username": "r3_victim", "password": "AnotherStrong#LongTerm99!" })),
        )
        .await;
        assert_eq!(
            st_attacker_locked,
            StatusCode::TOO_MANY_REQUESTS,
            "M01: attacker IP must remain locked out on {endpoint}"
        );

        // M01b: Legitimate user from a DIFFERENT IP MUST still succeed with the right password!
        let (st_legit_ok, _, body_legit_ok) = send_req_with_ip(
            &login_app,
            Method::POST,
            endpoint,
            None,
            None,
            Some(legit_ip),
            Some(json!({ "username": "r3_victim", "password": "AnotherStrong#LongTerm99!" })),
        )
        .await;
        assert_eq!(
            st_legit_ok,
            StatusCode::OK,
            "M01: attacker lockout from {attacker_ip} must NOT lock out legitimate login from {legit_ip} on {endpoint}: {body_legit_ok}"
        );
    }

    // M01c: Global Argon2 concurrency semaphore sheds excess simultaneous random-username floods
    let cap_app = build_app_with_limiter(
        store.clone(),
        true,
        PasswordLoginRateLimiter::new_with_limits(
            5,
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(120),
            20,
            Duration::from_secs(60),
            50,
            Duration::from_secs(60),
            2, // strict max 2 concurrent Argon2 verifications
        ),
    );
    let flood = 12usize;
    let flood_barrier = Arc::new(Barrier::new(flood));
    let mut flood_handles = Vec::with_capacity(flood);
    for idx in 0..flood {
        let app_clone = cap_app.clone();
        let b = Arc::clone(&flood_barrier);
        flood_handles.push(tokio::spawn(async move {
            b.wait().await;
            let (st, _, _) = send_req_with_ip(
                &app_clone,
                Method::POST,
                "/admin/api/auth/login",
                None,
                None,
                Some(&format!("198.51.101.{idx}")),
                Some(
                    json!({ "username": format!("rand_user_{idx}"), "password": "WrongPassword!" }),
                ),
            )
            .await;
            st
        }));
    }
    let mut flood_429 = 0usize;
    for h in flood_handles {
        if h.await.unwrap() == StatusCode::TOO_MANY_REQUESTS {
            flood_429 += 1;
        }
    }
    assert!(
        flood_429 >= 1,
        "M01: global Argon2 concurrency cap (2) must shed simultaneous random-username flood with 429"
    );

    // =========================================================================
    // N10: Regular user PATCH device gets 403 Forbidden before owner/group 404,
    //      and assign_device_admin_metadata checks affected rows on both engines
    // =========================================================================
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "900555666".to_owned(),
            hostname: Some("n10-host".to_owned()),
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
    let victim_live = store.get_user_by_id(&victim.id).await.unwrap().unwrap();
    let regular_principal = Principal {
        user_id: victim_live.id.clone(),
        username: victim_live.username.clone(),
        display_name: victim_live.display_name.clone(),
        email: victim_live.email.clone(),
        role: Role::User,
        token_version: victim_live.token_version,
    };
    let bogus_uuid = Uuid::now_v7().to_string();
    let err_owner_probe = store
        .update_device_with_principal(
            Some(&regular_principal),
            "900555666",
            UpdateDeviceAdminInput {
                owner_user_id: Some(Some(bogus_uuid.clone())),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("N10: regular user probing nonexistent owner UUID must fail");
    assert!(
        matches!(err_owner_probe, StoreError::Forbidden(_)),
        "N10: expected Forbidden (403) not NotFound (404), got {err_owner_probe:?}"
    );
    let err_group_probe = store
        .update_device_with_principal(
            Some(&regular_principal),
            "900555666",
            UpdateDeviceAdminInput {
                device_group_id: Some(Some(bogus_uuid)),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("N10: regular user probing nonexistent group UUID must fail");
    assert!(
        matches!(err_group_probe, StoreError::Forbidden(_)),
        "N10: expected Forbidden (403) not NotFound (404), got {err_group_probe:?}"
    );

    let err_assign_missing = store
        .assign_device_admin_metadata("nonexistent-peer-n10", None, None, None, "approved", None)
        .await
        .expect_err("N10: assign_device_admin_metadata must fail on missing peer");
    assert!(
        matches!(err_assign_missing, StoreError::NotFound(_)),
        "N10: expected NotFound, got {err_assign_missing:?}"
    );

    // =========================================================================
    // N11: Security audit CSV export shows `<uuid> (deleted)` matching JSON & UI
    // =========================================================================
    let temp_actor = store
        .create_user(CreateUserInput {
            username: "n11_ephemeral".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("TempActor!2026").unwrap()),
            role: "operator".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    store
        .record_security_audit(SecurityAuditInput {
            event_type: "n11.deleted_actor_check",
            actor_user_id: Some(&temp_actor.id),
            actor_username: Some(&temp_actor.username),
            actor_ip: Some("203.0.113.11"),
            target_type: Some("device"),
            target_id: Some("900555666"),
            metadata_json: Some("{\"check\":\"n11\"}"),
        })
        .await
        .unwrap();
    let deleted_id = store
        .delete_user_admin(&temp_actor.id, None, None)
        .await
        .unwrap();
    assert_eq!(deleted_id, temp_actor.id);

    let filter = AuditQueryFilter {
        event_type: Some("n11.deleted_actor_check".to_owned()),
        ..Default::default()
    };
    let csv_res = store
        .export_audits_snapshot(
            AuditKind::Security,
            &filter,
            AuditExportFormat::Csv,
            1024 * 1024,
            100,
        )
        .await
        .unwrap();
    let json_res = store
        .export_audits_snapshot(
            AuditKind::Security,
            &filter,
            AuditExportFormat::Json,
            1024 * 1024,
            100,
        )
        .await
        .unwrap();
    let expected_display = format!("{} (deleted)", temp_actor.id);
    let csv_str = String::from_utf8(csv_res.body).unwrap();
    let json_vals: Vec<Value> = serde_json::from_slice(&json_res.body).unwrap();
    assert_eq!(json_vals[0]["actor_display"], expected_display);
    assert!(
        csv_str.contains(&expected_display),
        "N11: CSV export must display '{expected_display}' for deleted user, got:\n{csv_str}"
    );
    assert!(
        !csv_str.contains(",n11_ephemeral,"),
        "N11: CSV export must not fall back to raw deleted username:\n{csv_str}"
    );

    // =========================================================================
    // N13: IPv6 `[::1]:21114` Host cookie parsing + SPA security headers
    // =========================================================================
    let strict_cookie_app = build_app(store.clone(), false);
    let (st_v6, hdr_v6, _) = send_req(
        &strict_cookie_app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some("[::1]:21114"),
        Some(json!({
            "username": "r3_admin",
            "password": "SuperStrongAdmin!2026"
        })),
    )
    .await;
    assert_eq!(st_v6, StatusCode::OK);
    let cookie_v6 = hdr_v6
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        !cookie_v6.contains("Secure"),
        "N13: Host [::1]:21114 loopback must not force Secure cookie, got: {cookie_v6}"
    );

    let (st_remote, hdr_remote, _) = send_req(
        &strict_cookie_app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some("console.example.com"),
        Some(json!({
            "username": "r3_admin",
            "password": "SuperStrongAdmin!2026"
        })),
    )
    .await;
    assert_eq!(st_remote, StatusCode::OK);
    let cookie_remote = hdr_remote
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        cookie_remote.contains("Secure"),
        "N13: Remote host must enforce Secure cookie, got: {cookie_remote}"
    );

    let (st_spa, hdr_spa, _) =
        send_req(&strict_cookie_app, Method::GET, "/", None, None, None).await;
    if st_spa == StatusCode::OK {
        assert_eq!(
            hdr_spa
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            hdr_spa
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            hdr_spa
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert!(hdr_spa.contains_key(header::CONTENT_SECURITY_POLICY));
    }

    // =========================================================================
    // N13 (admin CSRF): /admin/api/auth/refresh & /admin/api/auth/logout require
    //                   non-empty custom `X-Cinder-Csrf` header; missing/blank
    //                   must return 403 WITHOUT rotating or revoking the cookie.
    // =========================================================================
    let csrf_cookie_pair = cookie_remote
        .split(';')
        .next()
        .expect("refresh cookie pair")
        .trim()
        .to_owned();

    // Missing header on refresh -> 403 Forbidden
    let req_ref_no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/refresh")
        .header(header::HOST, "console.example.com")
        .header(header::COOKIE, &csrf_cookie_pair)
        .body(Body::empty())
        .unwrap();
    let resp_ref_no_csrf = strict_cookie_app
        .clone()
        .oneshot(req_ref_no_csrf)
        .await
        .unwrap();
    assert_eq!(resp_ref_no_csrf.status(), StatusCode::FORBIDDEN);

    // Blank header on refresh -> 403 Forbidden
    let req_ref_blank_csrf = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/refresh")
        .header(header::HOST, "console.example.com")
        .header(header::COOKIE, &csrf_cookie_pair)
        .header("x-cinder-csrf", "   ")
        .body(Body::empty())
        .unwrap();
    let resp_ref_blank_csrf = strict_cookie_app
        .clone()
        .oneshot(req_ref_blank_csrf)
        .await
        .unwrap();
    assert_eq!(resp_ref_blank_csrf.status(), StatusCode::FORBIDDEN);

    // Missing header on logout -> 403 Forbidden (must NOT revoke the refresh cookie!)
    let req_logout_no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/logout")
        .header(header::HOST, "console.example.com")
        .header(header::COOKIE, &csrf_cookie_pair)
        .body(Body::empty())
        .unwrap();
    let resp_logout_no_csrf = strict_cookie_app
        .clone()
        .oneshot(req_logout_no_csrf)
        .await
        .unwrap();
    assert_eq!(resp_logout_no_csrf.status(), StatusCode::FORBIDDEN);

    // Valid X-Cinder-Csrf on refresh -> 200 OK (proves failed CSRF attempts did not consume/revoke cookie)
    let req_ref_ok = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/refresh")
        .header(header::HOST, "console.example.com")
        .header(header::COOKIE, &csrf_cookie_pair)
        .header("x-cinder-csrf", "1")
        .body(Body::empty())
        .unwrap();
    let resp_ref_ok = strict_cookie_app.clone().oneshot(req_ref_ok).await.unwrap();
    assert_eq!(resp_ref_ok.status(), StatusCode::OK);
    let rotated_cookie_pair = resp_ref_ok
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .expect("rotated cookie")
        .trim()
        .to_owned();

    // Valid X-Cinder-Csrf on logout -> 200 OK and revokes rotated family
    let req_logout_ok = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/logout")
        .header(header::HOST, "console.example.com")
        .header(header::COOKIE, &rotated_cookie_pair)
        .header("x-cinder-csrf", "1")
        .body(Body::empty())
        .unwrap();
    let resp_logout_ok = strict_cookie_app
        .clone()
        .oneshot(req_logout_ok)
        .await
        .unwrap();
    assert_eq!(resp_logout_ok.status(), StatusCode::OK);

    let req_ref_after_logout = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/refresh")
        .header(header::HOST, "console.example.com")
        .header(header::COOKIE, &rotated_cookie_pair)
        .header("x-cinder-csrf", "1")
        .body(Body::empty())
        .unwrap();
    let resp_ref_after_logout = strict_cookie_app
        .clone()
        .oneshot(req_ref_after_logout)
        .await
        .unwrap();
    assert_eq!(resp_ref_after_logout.status(), StatusCode::UNAUTHORIZED);

    // =========================================================================
    // N14: Deleting a user deletes their `personal` address book (and its peers)
    //      while keeping `shared` address books they created intact.
    // =========================================================================
    let n14_user = store
        .create_user(CreateUserInput {
            username: "n14_ab_owner".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("StrongAbOwner!2026").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let personal_guid = store.get_or_create_personal_ab(&n14_user).await.unwrap();
    store
        .add_ab_peer(
            &n14_user,
            &personal_guid,
            AddAbPeerInput {
                peer_id: "914000001".to_owned(),
                alias: Some("Personal Secret Box".to_owned()),
                username: None,
                hostname: None,
                platform: None,
                password_hash: None,
                password_plain: Some("top-secret-peer-pw".to_owned()),
                force_always_relay: false,
                rdp_port: None,
                rdp_username: None,
                note: None,
                tags: vec!["private".to_owned()],
            },
        )
        .await
        .unwrap();

    let shared_ab = store
        .create_shared_ab(&n14_user, "N14 Team Shared Book", None, None)
        .await
        .unwrap();
    store
        .add_ab_peer(
            &n14_user,
            &shared_ab.guid,
            AddAbPeerInput {
                peer_id: "914000002".to_owned(),
                alias: Some("Team Server".to_owned()),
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

    store
        .delete_user_admin_guarded(&n14_user.id, None, None, None)
        .await
        .unwrap();

    // Personal address book & its peers MUST be gone (admin inspecting by GUID gets NotFound).
    let personal_after = store.list_ab_peers(&admin, &personal_guid, 1, 50).await;
    assert!(
        matches!(personal_after, Err(StoreError::NotFound(_))),
        "N14: deleted user's personal address book must be removed, got: {personal_after:?}"
    );

    // Shared address book & its peer MUST survive intact!
    let shared_peers_after = store
        .list_ab_peers(&admin, &shared_ab.guid, 1, 50)
        .await
        .expect("N14: shared address book created by deleted user must survive");
    assert_eq!(shared_peers_after.total, 1);
    assert_eq!(shared_peers_after.data[0].peer_id, "914000002");

    let _ = admin;
}

#[tokio::test]
async fn sqlite_p2_round3_fixes() {
    let (_dir, store) = setup_sqlite_store().await;
    run_dual_engine_round3_suite(&store).await;
}

#[tokio::test]
async fn postgres_p2_round3_fixes_and_n02_concurrency() {
    let Some((base_url, schema, store)) = setup_postgres_store().await else {
        eprintln!(
            "skipping postgres_p2_round3_fixes_and_n02_concurrency (CINDER_TEST_POSTGRES_URL not set)"
        );
        return;
    };

    run_dual_engine_round3_suite(&store).await;

    // =========================================================================
    // N02: PostgreSQL barrier concurrency test (25 rounds rotate vs create,
    //      25 rounds rotate vs OIDC callback carrying the same prior refresh family)
    // =========================================================================
    let user = store
        .create_user(CreateUserInput {
            username: "n02_pg_race".to_owned(),
            email: Some("n02@example.com".to_owned()),
            display_name: None,
            password_hash: Some(hash_password("RaceStrong!2026").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let oidc_prov = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "N02RaceIdP".to_owned(),
                issuer_url: "https://idp-n02.example.com".to_owned(),
                client_id: "n02-client".to_owned(),
                client_secret: "n02-secret".to_owned(),
                token_endpoint_auth_method: Some("client_secret_basic".to_owned()),
                scopes: Some("openid email".to_owned()),
                auto_register: true,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap();

    let now = OffsetDateTime::now_utc();
    for round in 0..25u32 {
        let old_hash = hash_token_sha256(&format!("n02-create-old-{round}"));
        let rot_hash = hash_token_sha256(&format!("n02-create-rot-{round}"));
        let new_hash = hash_token_sha256(&format!("n02-create-new-{round}"));
        store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: user.id.clone(),
                    expected_token_version: user.token_version,
                    token_hash: old_hash.clone(),
                    family_id: None,
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: now,
                    created_ip: Some("127.0.0.1".to_owned()),
                    expires_at: now + TimeDuration::days(1),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let s1 = store.clone();
        let b1 = Arc::clone(&barrier);
        let oh1 = old_hash.clone();
        let t_rot = tokio::spawn(async move {
            b1.wait().await;
            s1.rotate_admin_refresh_session(&oh1, &rot_hash, None, now + TimeDuration::days(1))
                .await
        });

        let s2 = store.clone();
        let b2 = Arc::clone(&barrier);
        let uid2 = user.id.clone();
        let tv2 = user.token_version;
        let t_create = tokio::spawn(async move {
            b2.wait().await;
            s2.create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: uid2,
                    expected_token_version: tv2,
                    token_hash: new_hash,
                    family_id: None,
                    auth_method: "password".to_owned(),
                    oidc_identity_id: None,
                    family_authenticated_at: now,
                    created_ip: Some("127.0.0.1".to_owned()),
                    expires_at: now + TimeDuration::days(1),
                    prev_refresh_token_hash: Some(old_hash),
                },
                None,
            )
            .await
        });

        let (r_rot, r_create) = tokio::join!(t_rot, t_create);
        let r_rot = r_rot.unwrap();
        let r_create = r_create.unwrap();
        if let Err(ref e) = r_rot {
            assert!(
                !matches!(e, StoreError::Sqlx(_)),
                "N02 round {round}: rotate vs create hit SQL error / deadlock: {e:?}"
            );
        }
        assert!(
            r_create.is_ok(),
            "N02 round {round}: create_admin_refresh_session must succeed without deadlock: {r_create:?}"
        );
    }

    // Provision and link an OIDC user once upfront so every barrier round contends on the EXACT
    // same `users` row (`FOR SHARE` vs `FOR UPDATE`), same OIDC provider (`L1`), and same refresh family!
    let init_code_hash = hash_token_sha256("n02-oidc-init-code");
    store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash: init_code_hash.clone(),
            provider_id: oidc_prov.id.clone(),
            state: "n02-init-state".to_owned(),
            nonce: "n02-init-nonce".to_owned(),
            pkce_verifier_plain: "n02-pkce-init-secret-token-0123456789abcdef".to_owned(),
            flow_purpose: "web_login".to_owned(),
            browser_nonce_hash: None,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            link_user_id: None,
            link_expected_token_version: None,
            link_refresh_family_id: None,
            expires_at: now + TimeDuration::minutes(10),
        })
        .await
        .unwrap();
    let oidc_init = store
        .complete_web_oidc_login(
            &init_code_hash,
            &oidc_prov.id,
            &VerifiedIdTokenClaims {
                iss: "https://idp-n02.example.com".to_owned(),
                sub: "n02-sub-user".to_owned(),
                email: Some("n02-oidc@example.com".to_owned()),
                email_verified: true,
                preferred_username: Some("n02_oidc_race".to_owned()),
                name: None,
            },
            &hash_token_sha256("n02-oidc-init-refresh"),
            now + TimeDuration::days(1),
            None,
            Some("127.0.0.1"),
        )
        .await
        .unwrap();
    let oidc_user = oidc_init.user;
    let oidc_identity_id = oidc_init.oidc_identity_id;

    for round in 0..25u32 {
        let old_hash = hash_token_sha256(&format!("n02-oidc-old-{round}"));
        let rot_hash = hash_token_sha256(&format!("n02-oidc-rot-{round}"));
        let new_hash = hash_token_sha256(&format!("n02-oidc-new-{round}"));
        let code_hash = hash_token_sha256(&format!("n02-oidc-code-{round}"));
        store
            .create_admin_refresh_session(
                CreateAdminRefreshInput {
                    user_id: oidc_user.id.clone(),
                    expected_token_version: oidc_user.token_version,
                    token_hash: old_hash.clone(),
                    family_id: None,
                    auth_method: "oidc".to_owned(),
                    oidc_identity_id: oidc_identity_id.clone(),
                    family_authenticated_at: now,
                    created_ip: Some("127.0.0.1".to_owned()),
                    expires_at: now + TimeDuration::days(1),
                    prev_refresh_token_hash: None,
                },
                None,
            )
            .await
            .unwrap();
        store
            .create_oidc_auth_session(CreateOidcAuthSessionInput {
                code_hash: code_hash.clone(),
                provider_id: oidc_prov.id.clone(),
                state: format!("n02-state-{round}"),
                nonce: format!("n02-nonce-{round}"),
                pkce_verifier_plain: format!("n02-pkce-verifier-secret-token-{round}-0123456789"),
                flow_purpose: "web_login".to_owned(),
                browser_nonce_hash: None,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                link_user_id: None,
                link_expected_token_version: None,
                link_refresh_family_id: None,
                expires_at: now + TimeDuration::minutes(10),
            })
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let s1 = store.clone();
        let b1 = Arc::clone(&barrier);
        let oh1 = old_hash.clone();
        let t_rot = tokio::spawn(async move {
            b1.wait().await;
            s1.rotate_admin_refresh_session(&oh1, &rot_hash, None, now + TimeDuration::days(1))
                .await
        });

        let s2 = store.clone();
        let b2 = Arc::clone(&barrier);
        let pid2 = oidc_prov.id.clone();
        let oh2 = old_hash.clone();
        let t_oidc = tokio::spawn(async move {
            b2.wait().await;
            // M02: Argument order is (prev_refresh_token_hash, actor_ip) so OIDC truly acquires
            // the refresh family advisory lock BEFORE L1/L2 and revokes `old_hash` atomically!
            s2.complete_web_oidc_login(
                &code_hash,
                &pid2,
                &VerifiedIdTokenClaims {
                    iss: "https://idp-n02.example.com".to_owned(),
                    sub: "n02-sub-user".to_owned(),
                    email: Some("n02-oidc@example.com".to_owned()),
                    email_verified: true,
                    preferred_username: Some("n02_oidc_race".to_owned()),
                    name: None,
                },
                &new_hash,
                now + TimeDuration::days(1),
                Some(&oh2),
                Some("127.0.0.1"),
            )
            .await
        });

        let (r_rot, r_oidc) = tokio::join!(t_rot, t_oidc);
        let r_rot = r_rot.unwrap();
        let r_oidc = r_oidc.unwrap();
        if let Err(ref e) = r_rot {
            assert!(
                !matches!(e, StoreError::Sqlx(_)),
                "N02 round {round}: rotate vs oidc hit SQL error / deadlock: {e:?}"
            );
        }
        assert!(
            r_oidc.is_ok(),
            "N02 round {round}: complete_web_oidc_login must succeed without deadlock: {r_oidc:?}"
        );
        // Verify `old_hash` (and any rotated child in that family) was actually revoked by OIDC!
        let post_rot = store
            .rotate_admin_refresh_session(
                &old_hash,
                &hash_token_sha256(&format!("n02-oidc-post-{round}")),
                None,
                now + TimeDuration::days(1),
            )
            .await
            .expect_err("M02: prior refresh family must be revoked after OIDC login");
        assert!(matches!(
            post_rot,
            StoreError::Forbidden(_) | StoreError::RefreshFamilyRevoked { .. }
        ));
    }

    cleanup_postgres_schema(&base_url, &schema, store).await;
}
