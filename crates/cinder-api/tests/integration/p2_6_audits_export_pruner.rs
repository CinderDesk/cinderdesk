use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use cinder_api::{ApiState, build_router};
use cinder_core::{
    ApiConfig, MasterKey, RuntimeHub, ServerSetupInfo, hash_password, hash_token_sha256,
};
use cinder_store::{CreateUserInput, FileAuditInput, SecurityAuditInput, Store, dt_to_us};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn build_test_app(
    store: Store,
    max_export_bytes: Option<usize>,
    max_export_rows: Option<usize>,
) -> (ApiState, axum::Router) {
    let key = MasterKey::generate();
    let hub = Arc::new(RuntimeHub::new());
    let mut state = ApiState::new(
        ApiConfig {
            allow_insecure_cookies: true,
            ..ApiConfig::default()
        },
        store,
        hub,
        key.admin_jwt_signer().expect("jwt signer"),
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
    if let (Some(b), Some(r)) = (max_export_bytes, max_export_rows) {
        state = state.with_audit_export_limits(b, r);
    }
    let router = build_router(state.clone());
    (state, router)
}

async fn setup_sqlite_store() -> (NamedTempFile, Store) {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = Store::connect_sqlite_file(tmp.path(), key.db_envelope().expect("env"))
        .await
        .expect("connect sqlite");
    store.migrate().await.expect("migrate sqlite");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("canary");
    store
        .ensure_default_system_settings()
        .await
        .expect("default settings");
    (tmp, store)
}

async fn setup_postgres_store() -> Option<(Store, String, String, String)> {
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!("CI requires CINDER_TEST_POSTGRES_URL so p2_6 PG tests never silently skip");
            }
            return None;
        }
    };
    let schema = format!("p2_6_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = sqlx::PgPool::connect(&base_url)
        .await
        .expect("connect pg admin pool");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin_pool)
        .await
        .expect("create pg test schema");
    admin_pool.close().await;

    let sep = if base_url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{base_url}{sep}options=-csearch_path%3D{schema}");
    let key = MasterKey::generate();
    let store = Store::connect(&scoped_url, key.db_envelope().expect("env"))
        .await
        .expect("connect pg");
    store.migrate().await.expect("migrate pg");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("canary");
    store
        .ensure_default_system_settings()
        .await
        .expect("default settings");
    Some((store, scoped_url, base_url, schema))
}

async fn teardown_postgres_schema(base_url: &str, schema: &str) {
    if let Ok(pool) = sqlx::PgPool::connect(base_url).await {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"
        )))
        .execute(&pool)
        .await;
        pool.close().await;
    }
}

async fn send_raw(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body")
        .to_vec();
    (status, headers, bytes)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let (st, hdrs, bytes) = send_raw(app, method, uri, bearer, body).await;
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (st, hdrs, val)
}

async fn login_jwt(app: &axum::Router, username: &str, password: &str) -> String {
    let (st, _, body) = send_json(
        app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {body}");
    body["access_token"].as_str().expect("jwt").to_owned()
}

/// Shared P2-6 end-to-end API, RBAC, export, settings, and retention tests (SQLite & PG16).
async fn run_p2_6_api_and_export_suite(store: Store) {
    let (state, app) = build_test_app(store.clone(), None, None).await;

    let _admin = store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: Some("admin@example.com".to_owned()),
            display_name: None,
            password_hash: Some(hash_password("StrongAdmin!99").expect("hash")),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .expect("admin");
    let _op = store
        .create_user(CreateUserInput {
            username: "op1".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("StrongOp!9999").expect("hash")),
            role: "operator".to_owned(),
            note: None,
        })
        .await
        .expect("op");
    let _regular = store
        .create_user(CreateUserInput {
            username: "alice".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("StrongUser!99").expect("hash")),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .expect("user");
    let doomed = store
        .create_user(CreateUserInput {
            username: "deleted_bob".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("StrongBob!999").expect("hash")),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .expect("doomed");

    let admin_jwt = login_jwt(&app, "admin", "StrongAdmin!99").await;
    let op_jwt = login_jwt(&app, "op1", "StrongOp!9999").await;
    let user_jwt = login_jwt(&app, "alice", "StrongUser!99").await;

    // 1. Seed security audits (active user, deleted user, anonymous) + file audits (with formula injection!)
    store
        .record_security_audit(SecurityAuditInput {
            event_type: "custom.deleted_actor",
            actor_user_id: Some(&doomed.id),
            actor_username: Some("deleted_bob"),
            actor_ip: Some("10.0.0.1"),
            target_type: Some("device"),
            target_id: Some("=CMD('calc')"),
            metadata_json: Some(r#"{"note":"hello, \"world\""}"#),
        })
        .await
        .unwrap();
    store
        .record_security_audit(SecurityAuditInput {
            event_type: "custom.anon_actor",
            actor_user_id: None,
            actor_username: None,
            actor_ip: None,
            target_type: None,
            target_id: None,
            metadata_json: None,
        })
        .await
        .unwrap();
    // Delete `doomed` user -> audit display MUST show `<id> (deleted)`
    let deleted_id = store
        .delete_user_admin(&doomed.id, Some("admin"), None)
        .await
        .unwrap();
    assert_eq!(deleted_id, doomed.id);

    for idx in 0..5 {
        let path = match idx {
            0 => "=SUM(A1:A2)",
            1 => "+2+2",
            2 => "-1+3",
            3 => "@HYPERLINK(\"http://evil\")",
            _ => "/tmp/hello, \"quoted\"\nfile.txt",
        };
        store
            .record_file_audit(FileAuditInput {
                conn_id: Some(format!("c-{idx}")),
                client_nonce: Some(format!("n-{idx}")),
                source_peer_id: Some("100001".to_owned()),
                source_ip: Some("10.0.0.2".to_owned()),
                target_peer_id: "900001".to_owned(),
                target_hw_uuid: None,
                direction: 0,
                is_file: true,
                path: path.to_owned(),
                files_json: None,
            })
            .await
            .unwrap();
    }

    // 2. RBAC: admin & operator allowed (200), regular user forbidden (403)
    for ep in [
        "/admin/api/audits/connections",
        "/admin/api/audits/files",
        "/admin/api/audits/security",
        "/admin/api/audits/files/export?format=csv",
    ] {
        assert_eq!(
            send_raw(&app, Method::GET, ep, Some(&admin_jwt), None)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            send_raw(&app, Method::GET, ep, Some(&op_jwt), None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            send_raw(&app, Method::GET, ep, Some(&user_jwt), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }

    // 3. Invalid parameter combinations -> 400
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/audits/files?from=2026-12-01T00:00:00Z&to=2026-01-01T00:00:00Z",
            Some(&admin_jwt),
            None,
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/audits/files?cursor_time_us=1700000000000000",
            Some(&admin_jwt),
            None,
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/audits/files?cursor_time_us=1700000000000000&cursor_id=abc&current=2",
            Some(&admin_jwt),
            None,
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/audits/bogus/export?format=csv",
            Some(&admin_jwt),
            None,
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/audits/files/export?format=xml",
            Some(&admin_jwt),
            None,
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // 4. Verify deleted actor `<id> (deleted)` & Anonymous display
    let (st, _, sec_del) = send_json(
        &app,
        Method::GET,
        "/admin/api/audits/security?event_type=custom.deleted_actor",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sec_del["data"][0]["actor_display"],
        format!("{} (deleted)", doomed.id)
    );
    let (st, _, sec_anon) = send_json(
        &app,
        Method::GET,
        "/admin/api/audits/security?event_type=custom.anon_actor",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sec_anon["data"][0]["actor_display"], "Anonymous");

    // 5. Cursor pagination across file_audits (pageSize=2) matches single full query row-for-row
    let (_, _, full_files) = send_json(
        &app,
        Method::GET,
        "/admin/api/audits/files?pageSize=100",
        Some(&admin_jwt),
        None,
    )
    .await;
    let full_ids: Vec<String> = full_files["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(full_ids.len(), 5);

    let mut paged_ids = Vec::new();
    let mut cursor: Option<(i64, String)> = None;
    loop {
        let uri = match &cursor {
            Some((tus, cid)) => {
                format!("/admin/api/audits/files?pageSize=2&cursor_time_us={tus}&cursor_id={cid}")
            }
            None => "/admin/api/audits/files?pageSize=2".to_owned(),
        };
        let (st, _, pg) = send_json(&app, Method::GET, &uri, Some(&admin_jwt), None).await;
        assert_eq!(st, StatusCode::OK);
        for row in pg["data"].as_array().unwrap() {
            paged_ids.push(row["id"].as_str().unwrap().to_owned());
        }
        if pg["next_cursor"].is_null() {
            break;
        }
        cursor = Some((
            pg["next_cursor"]["time_us"].as_i64().unwrap(),
            pg["next_cursor"]["id"].as_str().unwrap().to_owned(),
        ));
    }
    assert_eq!(
        paged_ids, full_ids,
        "cursor pagination must match full query row-for-row"
    );

    // 6. Export CSV formula-injection guard + JSON export + audit.exported recording
    let (st, hdrs, csv_bytes) = send_raw(
        &app,
        Method::GET,
        "/admin/api/audits/files/export?format=csv",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let csv_text = String::from_utf8(csv_bytes).expect("utf8 csv");
    assert!(csv_text.contains("'=SUM(A1:A2)"));
    assert!(csv_text.contains("'+2+2"));
    assert!(csv_text.contains("'-1+3"));
    assert!(csv_text.contains("\"'@HYPERLINK(\"\"http://evil\"\")\""));
    assert!(csv_text.contains("\"/tmp/hello, \"\"quoted\"\"\nfile.txt\""));

    let (st, _, json_bytes) = send_raw(
        &app,
        Method::GET,
        "/admin/api/audits/files/export?format=json",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let parsed_json: Value = serde_json::from_slice(&json_bytes).expect("valid json array");
    assert_eq!(parsed_json.as_array().unwrap().len(), 5);

    // 7. Bounded 413 test: exact limit (5 rows) -> 200; limit 4 rows -> 413 with ZERO new audit.exported!
    let (_, _, exports_before) = send_json(
        &app,
        Method::GET,
        "/admin/api/audits/security?event_type=audit.exported",
        Some(&admin_jwt),
        None,
    )
    .await;
    let before_count = exports_before["total"].as_u64().unwrap();

    let (_, app_exact) = build_test_app(store.clone(), Some(1024 * 1024), Some(5)).await;
    let admin_jwt_exact = login_jwt(&app_exact, "admin", "StrongAdmin!99").await;
    let (st, _, _) = send_raw(
        &app_exact,
        Method::GET,
        "/admin/api/audits/files/export?format=csv",
        Some(&admin_jwt_exact),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "exact max_rows=5 must succeed with 200");

    let (_, app_over) = build_test_app(store.clone(), Some(1024 * 1024), Some(4)).await;
    let admin_jwt_over = login_jwt(&app_over, "admin", "StrongAdmin!99").await;
    let (st, _, _) = send_raw(
        &app_over,
        Method::GET,
        "/admin/api/audits/files/export?format=csv",
        Some(&admin_jwt_over),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::PAYLOAD_TOO_LARGE,
        "row 5 > max_rows=4 must return 413"
    );

    let (_, _, exports_after) = send_json(
        &app,
        Method::GET,
        "/admin/api/audits/security?event_type=audit.exported",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(
        exports_after["total"].as_u64().unwrap(),
        before_count + 1,
        "only the 200 export (not the 413) should record audit.exported"
    );

    // 8. Export concurrency semaphore: saturating all 4 permits returns 429 on 5th export
    let permits: Vec<_> = (0..4)
        .map(|_| {
            state
                .audit_export_semaphore
                .clone()
                .try_acquire_owned()
                .unwrap()
        })
        .collect();
    let (st, _, _) = send_raw(
        &app,
        Method::GET,
        "/admin/api/audits/files/export?format=csv",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    drop(permits);

    // 9. `audit.retention_days` settings validation: 0..=3650 valid, <0 or >3650 rejected 400
    for bad in [json!(-1), json!(3651), json!("90"), json!(true)] {
        let (st, _, _) = send_json(
            &app,
            Method::PATCH,
            "/admin/api/settings",
            Some(&admin_jwt),
            Some(json!({ "audit.retention_days": bad })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad}");
    }
    for good in [0, 30, 3650] {
        let (st, _, body) = send_json(
            &app,
            Method::PATCH,
            "/admin/api/settings",
            Some(&admin_jwt),
            Some(json!({ "audit.retention_days": good })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["audit.retention_days"], good);
    }
}

#[tokio::test]
async fn p2_6_sqlite_audits_export_and_pruner_comprehensive() {
    let (tmp, store) = setup_sqlite_store().await;
    run_p2_6_api_and_export_suite(store.clone()).await;

    // Now test pruner edge cases directly on SQLite:
    // - retention_days=0 stops audit pruning but STILL prunes expired tokens, legacy NULL chains,
    //   auth_challenges, and oidc_auth_sessions(code_hash)
    // - retention_days=10 prunes closed >10d, keeps unclosed 20d (< max(10,30)=30d), prunes unclosed 35d
    let raw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", tmp.path().display()))
        .await
        .expect("raw sqlite");
    let now = OffsetDateTime::now_utc();
    let now_ms = dt_to_us(now) / 1_000;
    let day_ms: i64 = 86_400 * 1_000;
    let hour_ms: i64 = 3_600 * 1_000;

    let admin = store.get_user_by_username("admin").await.unwrap().unwrap();

    // Insert connection_audits:
    // (a) closed 15d ago (should be pruned when retention=10, kept when retention=0)
    // (b) unclosed 20d ago (should SURVIVE retention=10 because max(10,30)=30d!)
    // (c) unclosed 35d ago (should be pruned when retention=10)
    for (id, opened, closed) in [
        (
            "00000000-0000-7000-8000-000000000001",
            now_ms - 16 * day_ms,
            Some(now_ms - 15 * day_ms),
        ),
        (
            "00000000-0000-7000-8000-000000000002",
            now_ms - 20 * day_ms,
            None,
        ),
        (
            "00000000-0000-7000-8000-000000000003",
            now_ms - 35 * day_ms,
            None,
        ),
    ] {
        sqlx::query(
            "INSERT INTO connection_audits (id, source, target_peer_id, opened_at, closed_at)
             VALUES (?, 'server_relay', '900999', ?, ?)",
        )
        .bind(id)
        .bind(opened)
        .bind(closed)
        .execute(&raw_pool)
        .await
        .unwrap();
    }

    // Insert housekeeping targets:
    // - expired client token (> 24h)
    // - dead refresh family (3 rows > 30d old, testing batch_size = 2 multi-batch drain)
    // - active refresh family (old revoked row + 1 live row -> MUST NOT be deleted!)
    // - legacy family_id IS NULL dead chain (2 nodes > 30d -> MUST be deleted)
    // - legacy family_id IS NULL live chain (node1 revoked 40d -> replaced_by node2 active -> BOTH survive!)
    // - expired auth_challenge (> 24h)
    // - expired oidc_auth_session (> 24h, PK = code_hash)
    let insert_tok = |id: &str,
                      scope: &str,
                      fam: Option<&str>,
                      rep: Option<&str>,
                      exp: i64,
                      rev: Option<i64>| {
        let pool = raw_pool.clone();
        let uid = admin.id.clone();
        let id = id.to_owned();
        let scope = scope.to_owned();
        let fam = fam.map(ToOwned::to_owned);
        let rep = rep.map(ToOwned::to_owned);
        async move {
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, expires_at, revoked_at, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(&uid)
            .bind(hash_token_sha256(&id))
            .bind(&scope)
            .bind(fam)
            .bind(rep)
            .bind(exp)
            .bind(rev)
            .bind(now_ms - 60 * day_ms)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    insert_tok(
        "tok-client-exp",
        "client",
        None,
        None,
        now_ms - 48 * hour_ms,
        None,
    )
    .await;
    insert_tok(
        "tok-dead-fam-1",
        "admin_refresh",
        Some("fam-dead"),
        Some("tok-dead-fam-2"),
        now_ms - 40 * day_ms,
        Some(now_ms - 45 * day_ms),
    )
    .await;
    insert_tok(
        "tok-dead-fam-2",
        "admin_refresh",
        Some("fam-dead"),
        Some("tok-dead-fam-3"),
        now_ms - 35 * day_ms,
        Some(now_ms - 40 * day_ms),
    )
    .await;
    insert_tok(
        "tok-dead-fam-3",
        "admin_refresh",
        Some("fam-dead"),
        None,
        now_ms - 32 * day_ms,
        Some(now_ms - 35 * day_ms),
    )
    .await;

    insert_tok(
        "tok-live-fam-old",
        "admin_refresh",
        Some("fam-live"),
        Some("tok-live-fam-cur"),
        now_ms - 40 * day_ms,
        Some(now_ms - 40 * day_ms),
    )
    .await;
    insert_tok(
        "tok-live-fam-cur",
        "admin_refresh",
        Some("fam-live"),
        None,
        now_ms + 10 * day_ms,
        None,
    )
    .await;

    insert_tok(
        "tok-legacy-dead-1",
        "admin_refresh",
        None,
        Some("tok-legacy-dead-2"),
        now_ms - 50 * day_ms,
        Some(now_ms - 50 * day_ms),
    )
    .await;
    insert_tok(
        "tok-legacy-dead-2",
        "admin_refresh",
        None,
        None,
        now_ms - 40 * day_ms,
        Some(now_ms - 40 * day_ms),
    )
    .await;

    insert_tok(
        "tok-legacy-live-1",
        "admin_refresh",
        None,
        Some("tok-legacy-live-2"),
        now_ms - 50 * day_ms,
        Some(now_ms - 50 * day_ms),
    )
    .await;
    insert_tok(
        "tok-legacy-live-2",
        "admin_refresh",
        None,
        None,
        now_ms + 10 * day_ms,
        None,
    )
    .await;

    sqlx::query(
        "INSERT INTO auth_challenges (id, purpose, token_hash, user_id, expected_token_version, expires_at, created_at)
         VALUES ('ch-exp', 'web_mfa', ?, ?, 1, ?, ?)",
    )
    .bind(hash_token_sha256("ch-exp"))
    .bind(&admin.id)
    .bind(now_ms - 48 * hour_ms)
    .bind(now_ms - 50 * hour_ms)
    .execute(&raw_pool)
    .await
    .unwrap();

    // Create dummy oidc_provider for oidc_auth_sessions FK
    sqlx::query(
        "INSERT INTO oidc_providers (id, name, issuer_url, client_id, client_secret_enc, auto_register, is_enabled, created_at, updated_at)
         VALUES ('prov-prune', 'PruneIdp', 'https://idp.example.com', 'cid', 'enc', 0, 1, ?, ?)",
    )
    .bind(now_ms)
    .bind(now_ms)
    .execute(&raw_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_auth_sessions (code_hash, provider_id, state, nonce, flow_purpose, status, expires_at, created_at)
         VALUES ('hash-oidc-exp', 'prov-prune', 'st-exp', 'nc-exp', 'client_login', 'failed', ?, ?)",
    )
    .bind(now_ms - 48 * hour_ms)
    .bind(now_ms - 50 * hour_ms)
    .execute(&raw_pool)
    .await
    .unwrap();

    // Run 1: set audit.retention_days = 0 -> ZERO audit rows deleted, ALL dead housekeeping pruned!
    store
        .update_system_settings_audited(
            &[("audit.retention_days".to_owned(), json!(0))],
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let sum0 = store.run_prune_cycle(now, 2, &cancel).await.unwrap();
    assert!(sum0.stopped_by_retention_zero);
    assert_eq!(sum0.connection_audits_deleted, 0);
    assert_eq!(sum0.file_audits_deleted, 0);
    assert_eq!(sum0.security_audits_deleted, 0);
    assert_eq!(
        sum0.access_tokens_deleted, 6,
        "1 client + 3 dead fam + 2 dead legacy chain"
    );
    assert_eq!(sum0.auth_challenges_deleted, 1);
    assert_eq!(sum0.oidc_auth_sessions_deleted, 1);

    // Active family & active legacy chain MUST survive completely!
    let (surviving_live,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM access_tokens WHERE id IN ('tok-live-fam-old', 'tok-live-fam-cur', 'tok-legacy-live-1', 'tok-legacy-live-2')",
    )
    .fetch_one(&raw_pool)
    .await
    .unwrap();
    assert_eq!(
        surviving_live, 4,
        "active family and live legacy chain must survive"
    );

    // Run 2: set audit.retention_days = 10 -> closed 15d & unclosed 35d deleted, unclosed 20d SURVIVES!
    store
        .update_system_settings_audited(
            &[("audit.retention_days".to_owned(), json!(10))],
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let sum10 = store.run_prune_cycle(now, 2, &cancel).await.unwrap();
    assert!(!sum10.stopped_by_retention_zero);
    assert_eq!(sum10.connection_audits_deleted, 2);
    let (remaining_conn,): (String,) = sqlx::query_as("SELECT id FROM connection_audits")
        .fetch_one(&raw_pool)
        .await
        .unwrap();
    assert_eq!(
        remaining_conn, "00000000-0000-7000-8000-000000000002",
        "unclosed 20d row must survive max(10,30)=30d window"
    );

    raw_pool.close().await;
    store.close().await;
}

#[tokio::test]
async fn p2_6_postgres_microsecond_cursor_export_and_pruner() {
    let Some((store, scoped_url, base_url, schema)) = setup_postgres_store().await else {
        eprintln!(
            "skipping p2_6_postgres_microsecond_cursor_export_and_pruner (CINDER_TEST_POSTGRES_URL not set)"
        );
        return;
    };

    run_p2_6_api_and_export_suite(store.clone()).await;

    // PostgreSQL-specific same-millisecond different-microsecond cursor test!
    // Timestamps: .123900 (id = 0000...0001), .123400 (id = ffff...ffff), .122000 (id = 5555...5555)
    // Notice ID order != time order! Cursor pagination with pageSize=1 MUST walk all 3 without losing a single row!
    let pool = sqlx::PgPool::connect(&scoped_url).await.expect("pg pool");
    let t_high = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_123_900_000).unwrap();
    let t_mid = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_123_400_000).unwrap();
    let t_low = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_122_000_000).unwrap();
    let u_high = uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    let u_mid = uuid::Uuid::parse_str("ffffffff-ffff-4fff-8fff-ffffffffffff").unwrap();
    let u_low = uuid::Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();

    for (u, ts) in [(u_high, t_high), (u_mid, t_mid), (u_low, t_low)] {
        sqlx::query(
            "INSERT INTO connection_audits (id, source, target_peer_id, opened_at)
             VALUES ($1, 'server_relay', 'us-cursor-peer', $2)",
        )
        .bind(u)
        .bind(ts)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (_, app) = build_test_app(store.clone(), None, None).await;
    let admin_jwt = login_jwt(&app, "admin", "StrongAdmin!99").await;

    let mut walked = Vec::new();
    let mut cursor: Option<(i64, String)> = None;
    loop {
        let uri = match &cursor {
            Some((tus, cid)) => format!(
                "/admin/api/audits/connections?peer_id=us-cursor-peer&pageSize=1&cursor_time_us={tus}&cursor_id={cid}"
            ),
            None => "/admin/api/audits/connections?peer_id=us-cursor-peer&pageSize=1".to_owned(),
        };
        let (st, _, pg) = send_json(&app, Method::GET, &uri, Some(&admin_jwt), None).await;
        assert_eq!(st, StatusCode::OK);
        for row in pg["data"].as_array().unwrap() {
            walked.push(row["id"].as_str().unwrap().to_owned());
        }
        if pg["next_cursor"].is_null() {
            break;
        }
        cursor = Some((
            pg["next_cursor"]["time_us"].as_i64().unwrap(),
            pg["next_cursor"]["id"].as_str().unwrap().to_owned(),
        ));
    }
    assert_eq!(
        walked,
        vec![u_high.to_string(), u_mid.to_string(), u_low.to_string()],
        "PG microsecond cursor must never drop rows within the same millisecond"
    );

    // N07: Exercise PG retention & housekeeping assertions on real seeded data (parity with SQLite)
    sqlx::query("DELETE FROM connection_audits")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM file_audits")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM security_audit_logs")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM access_tokens")
        .execute(&pool)
        .await
        .unwrap();

    let admin_user = store
        .get_user_by_username("admin")
        .await
        .unwrap()
        .expect("admin user");
    let admin_uid = uuid::Uuid::parse_str(&admin_user.id).unwrap();
    let now = OffsetDateTime::now_utc();
    let day = time::Duration::days(1);
    let hour = time::Duration::hours(1);

    let u_closed_15d = uuid::Uuid::now_v7();
    let u_unclosed_20d = uuid::Uuid::now_v7();
    let u_unclosed_35d = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO connection_audits (id, source, target_peer_id, opened_at, closed_at)
         VALUES ($1, 'client_report', 'pg-prune', $2, $3)",
    )
    .bind(u_closed_15d)
    .bind(now - 15 * day)
    .bind(now - 15 * day)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connection_audits (id, source, target_peer_id, opened_at, closed_at)
         VALUES ($1, 'client_report', 'pg-prune', $2, NULL)",
    )
    .bind(u_unclosed_20d)
    .bind(now - 20 * day)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connection_audits (id, source, target_peer_id, opened_at, closed_at)
         VALUES ($1, 'client_report', 'pg-prune', $2, NULL)",
    )
    .bind(u_unclosed_35d)
    .bind(now - 35 * day)
    .execute(&pool)
    .await
    .unwrap();

    // Dead refresh token family vs active refresh token family + expired challenge
    let tok_dead_1 = uuid::Uuid::now_v7();
    let tok_dead_2 = uuid::Uuid::now_v7();
    let tok_live_old = uuid::Uuid::now_v7();
    let tok_live_cur = uuid::Uuid::now_v7();
    for (tid, fam, replaced_by, exp, rev) in [
        (
            tok_dead_1,
            Some("pg-fam-dead"),
            Some(tok_dead_2.to_string()),
            now - 40 * day,
            Some(now - 40 * day),
        ),
        (
            tok_dead_2,
            Some("pg-fam-dead"),
            None,
            now - 35 * day,
            Some(now - 35 * day),
        ),
        (
            tok_live_old,
            Some("pg-fam-live"),
            Some(tok_live_cur.to_string()),
            now - 40 * day,
            Some(now - 40 * day),
        ),
        (
            tok_live_cur,
            Some("pg-fam-live"),
            None,
            now + 10 * day,
            None,
        ),
    ] {
        sqlx::query(
            "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, expires_at, revoked_at, created_at)
             VALUES ($1, $2, $3, 'admin_refresh', $4, $5, 'password', $6, $7, $8)",
        )
        .bind(tid)
        .bind(admin_uid)
        .bind(hash_token_sha256(&tid.to_string()))
        .bind(fam)
        .bind(replaced_by)
        .bind(exp)
        .bind(rev)
        .bind(now - 45 * day)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO auth_challenges (id, purpose, token_hash, user_id, expected_token_version, expires_at, created_at)
         VALUES ($1, 'web_mfa', $2, $3, 1, $4, $5)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(hash_token_sha256("pg-ch-exp"))
    .bind(admin_uid)
    .bind(now - 48 * hour)
    .bind(now - 50 * hour)
    .execute(&pool)
    .await
    .unwrap();

    // Run 1: audit.retention_days = 0 -> ZERO audit rows deleted, dead housekeeping pruned, live family survives
    store
        .update_system_settings_audited(
            &[("audit.retention_days".to_owned(), json!(0))],
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let sum0 = store
        .run_prune_cycle(now, 50, &cancel)
        .await
        .expect("pg prune cycle retention=0");
    assert!(sum0.stopped_by_retention_zero);
    assert_eq!(sum0.connection_audits_deleted, 0);
    assert_eq!(sum0.access_tokens_deleted, 2);
    assert_eq!(sum0.auth_challenges_deleted, 1);

    let (live_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM access_tokens WHERE family_id = 'pg-fam-live'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(live_count, 2, "live PG refresh family must survive pruner");

    // Run 2: audit.retention_days = 10 -> closed 15d & unclosed 35d deleted, unclosed 20d survives
    store
        .update_system_settings_audited(
            &[("audit.retention_days".to_owned(), json!(10))],
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let sum10 = store
        .run_prune_cycle(now, 50, &cancel)
        .await
        .expect("pg prune cycle retention=10");
    assert!(!sum10.stopped_by_retention_zero);
    assert_eq!(sum10.connection_audits_deleted, 2);
    let (remaining_conn,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM connection_audits")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        remaining_conn, u_unclosed_20d,
        "PG unclosed 20d row must survive max(10,30)=30d window"
    );

    pool.close().await;
    store.close().await;
    teardown_postgres_schema(&base_url, &schema).await;
}
