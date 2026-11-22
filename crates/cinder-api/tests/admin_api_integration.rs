use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use cinder_api::{ApiState, build_router};
use cinder_core::{ApiConfig, MasterKey, RuntimeHub, ServerSetupInfo, hash_password};
use cinder_store::{CreateUserInput, Store, SysinfoTelemetry};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn setup_admin_env() -> (NamedTempFile, Store, Arc<RuntimeHub>, axum::Router) {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = Store::connect_sqlite_file(tmp.path(), key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.verify_or_init_master_key_canary().await.unwrap();

    for (username, role) in [
        ("admin", "admin"),
        ("operator1", "operator"),
        ("alice", "user"),
    ] {
        store
            .create_user(CreateUserInput {
                username: username.to_owned(),
                email: Some(format!("{username}@example.com")),
                display_name: Some(username.to_uppercase()),
                password_hash: Some(hash_password("Pass!123456").unwrap()),
                role: role.to_owned(),
                note: None,
            })
            .await
            .unwrap();
    }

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
        },
        CancellationToken::new(),
    );
    let router = build_router(state);
    (tmp, store, hub, router)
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
    for (k, v) in extra_headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Body::from(body)).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

fn extract_cookie_pair(headers: &HeaderMap) -> String {
    let raw = headers
        .get(header::SET_COOKIE)
        .expect("expected Set-Cookie header")
        .to_str()
        .unwrap();
    raw.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn admin_auth_rotating_refresh_replay_detection_and_token_version_revocation() {
    let (_tmp, store, _hub, router) = setup_admin_env().await;

    // 1. Login over remote HTTPS domain -> Secure flag MUST be set on refresh cookie
    let (status, headers, body) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "cudev.ztoy.me")],
        json!({"username": "admin", "password": "Pass!123456"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let set_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Secure"));

    let login_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(login_json["kind"], "authenticated");
    let jwt1 = login_json["access_token"].as_str().unwrap().to_owned();
    let cookie1 = extract_cookie_pair(&headers);

    // 2. GET /admin/api/auth/me works with JWT
    let (status, _, body) = req_full(
        &router,
        Method::GET,
        "/admin/api/auth/me",
        Some(&jwt1),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["username"],
        "admin"
    );

    // 3. Refresh rotates cookie1 -> cookie2
    let (status, headers2, body2) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("host", "cudev.ztoy.me"), ("cookie", &cookie1)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body2).unwrap()["kind"],
        "authenticated"
    );
    let cookie2 = extract_cookie_pair(&headers2);
    assert_ne!(cookie1, cookie2);

    // 4. Replay of rotated cookie1 MUST trigger family-wide revocation!
    let (status, _, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("host", "cudev.ztoy.me"), ("cookie", &cookie1)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Now even the newer cookie2 from the same compromised family MUST be rejected!
    let (status, _, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("host", "cudev.ztoy.me"), ("cookie", &cookie2)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Unknown /admin/api/* route returns JSON 404 (never SPA HTML)
    let (status, _, body) = req_full(
        &router,
        Method::GET,
        "/admin/api/does-not-exist",
        Some(&jwt1),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"],
        "Not found"
    );

    store.close().await;
}

#[tokio::test]
async fn admin_rbac_sse_single_use_ticket_snapshot_and_crud_lifecycle() {
    let (_tmp, store, hub, router) = setup_admin_env().await;

    // Seed two devices and mark one online in RuntimeHub
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "100100100".to_owned(),
            hostname: Some("workstation-a".to_owned()),
            os_username: Some("alice".to_owned()),
            platform: Some("macOS".to_owned()),
            os: Some("macOS 15".to_owned()),
            cpu: None,
            memory: None,
            client_version: Some("1.5.3".to_owned()),
            mac_address: None,
            http_last_ip: Some("198.51.100.10".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    let alice = store.get_user_by_username("alice").await.unwrap().unwrap();
    store
        .assign_device_admin_metadata(
            "100100100",
            Some(&alice.id),
            None,
            Some("Alice Mac"),
            "approved",
            None,
        )
        .await
        .unwrap();
    hub.record_peer_seen(
        "100100100",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 21116)),
        false,
    );

    let login_as = |u: &'static str| {
        let r = router.clone();
        async move {
            let (st, _, body) = req_full(
                &r,
                Method::POST,
                "/admin/api/auth/login",
                None,
                &[("host", "localhost:21114")],
                json!({"username": u, "password": "Pass!123456"}).to_string(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            serde_json::from_str::<Value>(&body).unwrap()["access_token"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };

    let admin_jwt = login_as("admin").await;
    let op_jwt = login_as("operator1").await;
    let user_jwt = login_as("alice").await;

    // 1. RBAC enforcement
    let (st, _, _) = req_full(
        &router,
        Method::GET,
        "/admin/api/users",
        Some(&user_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = req_full(
        &router,
        Method::DELETE,
        "/admin/api/devices/100100100",
        Some(&op_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Operator CAN edit device metadata
    let (st, _, body) = req_full(
        &router,
        Method::PATCH,
        "/admin/api/devices/100100100",
        Some(&op_jwt),
        &[],
        json!({"alias": "Alice Studio", "note": "updated by op"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["alias"],
        "Alice Studio"
    );

    // 2. Linearized presence snapshot
    let (st, _, body) = req_full(
        &router,
        Method::GET,
        "/admin/api/presence/snapshot",
        Some(&admin_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap: Value = serde_json::from_str(&body).unwrap();
    assert!(snap["snapshot_seq"].as_u64().unwrap() >= 1);
    assert_eq!(snap["items"][0]["peer_id"], "100100100");
    assert_eq!(snap["items"][0]["online"], true);

    // 3. Single-use SSE ticket: 1st use succeeds with text/event-stream + X-Accel-Buffering: no;
    //    2nd replay of the exact same ticket returns 401!
    let (st, _, body) = req_full(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&admin_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ticket = serde_json::from_str::<Value>(&body).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let sse_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/admin/api/events?ticket={ticket}"))
        .body(Body::empty())
        .unwrap();
    let sse_resp = router.clone().oneshot(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("x-accel-buffering")
            .unwrap()
            .to_str()
            .unwrap(),
        "no"
    );
    assert!(
        sse_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/event-stream")
    );
    drop(sse_resp);

    // Replaying the consumed ticket MUST return 401!
    let (st, _, _) = req_full(
        &router,
        Method::GET,
        &format!("/admin/api/events?ticket={ticket}"),
        None,
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Setup info & Personal AB & Admin User creation + token_version revocation
    let (st, _, body) = req_full(
        &router,
        Method::GET,
        "/admin/api/setup",
        Some(&user_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["public_key"],
        "TEST_PUBLIC_KEY_BASE64"
    );

    let (st, _, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/ab/personal/peers",
        Some(&user_jwt),
        &[],
        json!({"peer_id": "100100100", "alias": "MyMac", "tags": ["work"]}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, body) = req_full(
        &router,
        Method::GET,
        "/admin/api/ab/personal",
        Some(&user_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ab: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ab["total"], 1);
    assert_eq!(ab["peers"][0]["alias"], "MyMac");

    // Admin disables alice -> alice's existing JWT is immediately rejected via token_version/is_active!
    let (st, _, _) = req_full(
        &router,
        Method::PATCH,
        &format!("/admin/api/users/{}", alice.id),
        Some(&admin_jwt),
        &[],
        json!({"is_active": false}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = req_full(
        &router,
        Method::GET,
        "/admin/api/auth/me",
        Some(&user_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    store.close().await;
}

#[tokio::test]
async fn embedded_spa_serves_index_fallback_and_preserves_api_json_404() {
    let (_tmp, store, _hub, router) = setup_admin_env().await;

    // 1. Root `/` serves embedded SPA `index.html` with `Cache-Control: no-cache`
    let (status, headers, body) =
        req_full(&router, Method::GET, "/", None, &[], String::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-cache"
    );
    assert!(body.contains("<div id=\"root\">"));

    // 2. Client-side SPA route fallback (`/devices/123456789`) serves `index.html`
    let (status, headers, body) = req_full(
        &router,
        Method::GET,
        "/devices/123456789",
        None,
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(body.contains("<div id=\"root\">"));

    // 3. Missing hashed asset under `/assets/` returns 404 (never SPA HTML)
    let (status, _, _) = req_full(
        &router,
        Method::GET,
        "/assets/does-not-exist.js",
        None,
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 4. Unknown `/api/*` and `/admin/api/*` paths ALWAYS return JSON 404 (never SPA HTML)
    for path in ["/api/nonexistent", "/admin/api/nonexistent"] {
        let (status, headers, body) =
            req_full(&router, Method::GET, path, None, &[], String::new()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "expected 404 for {path}");
        assert!(
            headers
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/json"),
            "expected JSON content-type for {path}"
        );
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["error"], "Not found");
    }

    store.close().await;
}

#[tokio::test]
async fn m2_audit_sse_authz_revocation_ownership_null_clear_overview_ab_dto_and_tls_guard() {
    use axum::extract::ConnectInfo;
    use futures_util::StreamExt;

    let (_tmp, store, hub, router) = setup_admin_env().await;

    // Seed two devices: 100100101 owned by alice, 100100102 unowned
    let alice = store.get_user_by_username("alice").await.unwrap().unwrap();
    for pid in ["100100101", "100100102"] {
        store
            .update_sysinfo_telemetry(SysinfoTelemetry {
                peer_id: pid.to_owned(),
                hostname: Some(format!("host-{pid}")),
                os_username: None,
                platform: Some("Linux".to_owned()),
                os: None,
                cpu: None,
                memory: None,
                client_version: Some("1.5.3".to_owned()),
                mac_address: None,
                http_last_ip: None,
                info_json: None,
            })
            .await
            .unwrap();
    }
    store
        .assign_device_admin_metadata(
            "100100101",
            Some(&alice.id),
            None,
            Some("Alice Box"),
            "approved",
            Some("keep this note"),
        )
        .await
        .unwrap();

    // Mark BOTH peers online
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 21116));
    hub.record_peer_seen("100100101", addr, false);
    hub.record_peer_seen("100100102", addr, false);

    // 1. M2-07: Non-loopback plaintext remote login MUST be rejected with 403 Forbidden
    let mut remote_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header("host", "cudev.ztoy.me")
        .body(Body::from(
            json!({"username": "admin", "password": "Pass!123456"}).to_string(),
        ))
        .unwrap();
    remote_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(203, 0, 113, 55),
            54321,
        ))));
    let remote_resp = router.clone().oneshot(remote_req).await.unwrap();
    assert_eq!(remote_resp.status(), StatusCode::FORBIDDEN);

    // Loopback login (local dev or same-host TLS reverse proxy) succeeds
    let login = |u: &'static str| {
        let r = router.clone();
        async move {
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .header("host", "localhost:21114")
                .body(Body::from(
                    json!({"username": u, "password": "Pass!123456"}).to_string(),
                ))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    54322,
                ))));
            let resp = r.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()["access_token"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let admin_jwt = login("admin").await;
    let alice_jwt = login("alice").await;

    // 2. M2-09: Overview online_devices is scoped to alice's owned devices (1), while admin sees 2
    let (_, _, admin_ov) = req_full(
        &router,
        Method::GET,
        "/admin/api/overview",
        Some(&admin_jwt),
        &[],
        String::new(),
    )
    .await;
    let (_, _, alice_ov) = req_full(
        &router,
        Method::GET,
        "/admin/api/overview",
        Some(&alice_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&admin_ov).unwrap()["online_devices"],
        2
    );
    assert_eq!(
        serde_json::from_str::<Value>(&alice_ov).unwrap()["online_devices"],
        1
    );

    // 3. M2-03: Personal AB Admin endpoint strips plaintext password & hash
    let (st, _, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/ab/personal/peers",
        Some(&alice_jwt),
        &[],
        json!({"peer_id": "100100101", "alias": "SecretPeer", "password": "MyClearPassword!"})
            .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, ab_body) = req_full(
        &router,
        Method::GET,
        "/admin/api/ab/personal",
        Some(&alice_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ab_json: Value = serde_json::from_str(&ab_body).unwrap();
    let peer0 = &ab_json["peers"][0];
    assert_eq!(peer0["has_password"], true);
    assert!(peer0.get("password").is_none());
    assert!(peer0.get("hash").is_none());
    assert!(!ab_body.contains("MyClearPassword!"));

    // 4. M2-10 & M2-13: Explicit JSON `null` clears alias while omitted `note` is preserved,
    //    and atomic security audit is recorded in the same transaction.
    let (st, _, patch_body) = req_full(
        &router,
        Method::PATCH,
        "/admin/api/devices/100100101",
        Some(&admin_jwt),
        &[],
        json!({"alias": null}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patched: Value = serde_json::from_str(&patch_body).unwrap();
    assert!(patched["alias"].is_null());
    assert_eq!(patched["note"], "keep this note");

    let (_, _, sec_body) = req_full(
        &router,
        Method::GET,
        "/admin/api/audits/security?limit=20",
        Some(&admin_jwt),
        &[],
        String::new(),
    )
    .await;
    assert!(sec_body.contains("device.updated"));

    // 5. M2-01: Live SSE stream reacts immediately to ownership reassignment AND account deactivation
    let (_, _, ticket_body) = req_full(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&alice_jwt),
        &[],
        String::new(),
    )
    .await;
    let ticket = serde_json::from_str::<Value>(&ticket_body).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let sse_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/api/events?ticket={ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut body_stream = sse_resp.into_body().into_data_stream();

    // First frame MUST be `event: hello` with `boot_id`
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_str = String::from_utf8_lossy(&first_chunk);
    assert!(first_str.contains("event: hello"));
    assert!(first_str.contains("boot_id"));

    // Admin revokes alice's ownership of 100100101 (`owner_user_id: null`)
    let (st, _, cleared_owner) = req_full(
        &router,
        Method::PATCH,
        "/admin/api/devices/100100101",
        Some(&admin_jwt),
        &[],
        json!({"owner_user_id": null}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(serde_json::from_str::<Value>(&cleared_owner).unwrap()["owner_user_id"].is_null());

    // Alice's live SSE stream MUST receive `event: resync` (`ownership_changed`)
    let resync_chunk = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resync_str = String::from_utf8_lossy(&resync_chunk);
    assert!(resync_str.contains("event: resync"));
    assert!(resync_str.contains("ownership_changed"));

    // Subsequent offline event for 100100101 MUST NOT be delivered to alice
    hub.mark_peer_offline("100100101");
    let unexpected = tokio::time::timeout(Duration::from_millis(120), body_stream.next()).await;
    assert!(
        unexpected.is_err(),
        "alice must not receive events for a device after ownership removal"
    );

    // Admin disables alice -> live SSE stream MUST terminate immediately (EOF)
    let (st, _, _) = req_full(
        &router,
        Method::PATCH,
        &format!("/admin/api/users/{}", alice.id),
        Some(&admin_jwt),
        &[],
        json!({"is_active": false}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let eof = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap();
    assert!(
        eof.is_none(),
        "deactivated user's live SSE stream must close immediately"
    );

    store.close().await;
}

#[tokio::test]
async fn internal_metrics_endpoint_renders_prometheus_and_enforces_optional_bearer_token() {
    use cinder_api::{build_metrics_router, install_prometheus_recorder};

    let handle = install_prometheus_recorder().expect("install prometheus recorder");
    let (_tmp, store, hub, public_router) = setup_admin_env().await;

    // Generate live HTTP + Hub metrics
    let (st, _, _) = req_full(
        &public_router,
        Method::GET,
        "/healthz",
        None,
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    hub.record_peer_seen(
        "555000111",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21116)),
        false,
    );

    // Public router MUST NOT expose Prometheus metrics on /metrics (serves SPA fallback HTML instead)
    let (_, pub_headers, pub_body) = req_full(
        &public_router,
        Method::GET,
        "/metrics",
        None,
        &[],
        String::new(),
    )
    .await;
    assert!(
        pub_headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(!pub_body.contains("cinder_http_requests_total"));

    // Dedicated internal metrics router with bearer token enforcement
    let metrics_router = build_metrics_router(handle, Some("secret-scrape-token".to_owned()));
    let (unauth_st, _, _) = req_full(
        &metrics_router,
        Method::GET,
        "/metrics",
        None,
        &[],
        String::new(),
    )
    .await;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);

    let (ok_st, ok_headers, ok_body) = req_full(
        &metrics_router,
        Method::GET,
        "/metrics",
        Some("secret-scrape-token"),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK);
    assert!(
        ok_headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/plain")
    );
    assert!(ok_body.contains("cinder_http_requests_total"));
    assert!(ok_body.contains("cinder_peers_online"));

    store.close().await;
}

/// M2-01: Out-of-order concurrent ownership transfers (A -> B -> C committed in DB,
/// but notifications arrive out of order: B -> C first, then A -> B) MUST NOT re-add
/// the transferred device to intermediate owner B's live SSE stream.
#[tokio::test]
async fn sse_out_of_order_ownership_transfers_reload_authoritative_db_state() {
    use chrono::Utc;
    use cinder_core::{AuthzEvent, PeerRecord};
    use futures_util::StreamExt;

    let (_tmp, store, hub, router) = setup_admin_env().await;

    let user_a = store
        .create_user(CreateUserInput {
            username: "owner_a".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("UserPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let user_b = store
        .create_user(CreateUserInput {
            username: "owner_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("UserPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let user_c = store
        .create_user(CreateUserInput {
            username: "owner_c".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("UserPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    store
        .upsert_peer_record(PeerRecord {
            peer_id: "100200300".to_owned(),
            hw_uuid: b"hw-abc".to_vec(),
            pk: vec![0x31; 32],
            last_ip: "10.0.0.10".to_owned(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("100200300", Some(&user_b.id), None, None, "approved", None)
        .await
        .unwrap();

    // User B signs in and opens live SSE stream
    let (st, _, b_body) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({"username": "owner_b", "password": "UserPass!123"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let b_jwt = serde_json::from_str::<Value>(&b_body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, ticket_body) = req_full(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&b_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ticket = serde_json::from_str::<Value>(&ticket_body).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let resp = router
        .clone()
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
    let mut body_stream = resp.into_body().into_data_stream();

    // Consume hello
    let hello = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&hello).contains("event: hello"));

    // Final committed owner in DB is user_c (after A -> B -> C)
    store
        .assign_device_admin_metadata("100200300", Some(&user_c.id), None, None, "approved", None)
        .await
        .unwrap();

    // Deliver broadcasts OUT OF ORDER: B -> C arrives first, stale A -> B arrives SECOND!
    hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
        peer_id: "100200300".to_owned(),
        prev_owner_user_id: Some(user_b.id.clone()),
        next_owner_user_id: Some(user_c.id.clone()),
    });
    hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
        peer_id: "100200300".to_owned(),
        prev_owner_user_id: Some(user_a.id.clone()),
        next_owner_user_id: Some(user_b.id.clone()),
    });

    // Consume both resync frames
    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&frame).contains("ownership_changed"));
    }

    // Subsequent presence event for 100200300 MUST NOT leak to user B despite stale A -> B arriving last!
    hub.record_peer_seen(
        "100200300",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21116)),
        false,
    );
    let leaked = tokio::time::timeout(Duration::from_millis(150), body_stream.next()).await;
    assert!(
        leaked.is_err(),
        "M2-01: out-of-order A->B event must NOT re-add device owned by C to B's SSE stream"
    );

    store.close().await;
}

/// P1-1: Online out-of-process `import-hbbs` rename updates a regular user's live SSE stream
/// without requiring any in-process AuthzEvent: the user MUST NOT receive presence/IP of another
/// device that reuses the old peer_id, and MUST receive presence of their renamed device's new peer_id.
#[tokio::test]
async fn sse_live_stream_respects_out_of_process_import_hbbs_rename() {
    use cinder_core::{PeerRecord, PeerStore};
    use futures_util::StreamExt;

    let (_tmp, store, hub, router) = setup_admin_env().await;
    let user_a = store
        .create_user(CreateUserInput {
            username: "p1_owner_a".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Seed an imported peer owned by user_a with legacy_guid = "p1-guid-01", peer_id = "700100001"
    let hbbs_v1 = tempfile::NamedTempFile::new().unwrap();
    let opts1 = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(hbbs_v1.path())
        .create_if_missing(true);
    let p1 = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts1)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p1)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"p1-guid-01".as_slice())
        .bind("700100001")
        .bind(b"p1-uuid-01".as_slice())
        .bind([0x11u8; 32].as_slice())
        .execute(&p1)
        .await
        .unwrap();
    p1.close().await;
    store
        .import_hbbs_sqlite(hbbs_v1.path(), false)
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("700100001", Some(&user_a.id), None, None, "approved", None)
        .await
        .unwrap();

    // User A logs in and opens a live SSE stream
    let (status, _, login_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "p1_owner_a", "password": "Pass!1234"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let login_body: Value = serde_json::from_str(&login_raw).unwrap();
    let token_a = login_body["access_token"].as_str().unwrap().to_owned();

    let (status, _, ticket_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&token_a),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ticket_body: Value = serde_json::from_str(&ticket_raw).unwrap();
    let ticket = ticket_body["ticket"].as_str().unwrap().to_owned();

    let resp = router
        .clone()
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
    let mut body_stream = resp.into_body().into_data_stream();

    let hello = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&hello).contains("event: hello"));

    // Simulate separate CLI `cinderdesk import-hbbs` renaming 700100001 -> 700200002 (NO in-memory AuthzEvent!)
    let hbbs_v2 = tempfile::NamedTempFile::new().unwrap();
    let opts2 = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(hbbs_v2.path())
        .create_if_missing(true);
    let p2 = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts2)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p2)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"p1-guid-01".as_slice())
        .bind("700200002")
        .bind(b"p1-uuid-01".as_slice())
        .bind([0x11u8; 32].as_slice())
        .execute(&p2)
        .await
        .unwrap();
    p2.close().await;
    let rename_summary = store
        .import_hbbs_sqlite(hbbs_v2.path(), false)
        .await
        .unwrap();
    assert_eq!(rename_summary.renamed, 1);

    // Another unrelated device (owned by user_b) takes over old peer_id 700100001.
    // First record old Device A's observation before rename/re-creation to test P2-1 snapshot & flush isolation!
    let user_b = store
        .create_user(CreateUserInput {
            username: "p1_owner_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let stale_old_obs_time = chrono::Utc::now() - chrono::Duration::seconds(5);
    // Ensure a 2ms gap so new device created_at > stale_old_obs_time
    store
        .upsert_peer(PeerRecord {
            peer_id: "700100001".to_owned(),
            hw_uuid: b"other-device".to_vec(),
            pk: vec![0x99; 32],
            last_ip: "203.0.113.99".to_owned(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("700100001", Some(&user_b.id), None, None, "approved", None)
        .await
        .unwrap();

    // P2-1: A delayed presence flush from BEFORE Device B's row creation MUST NOT overwrite Device B's IP!
    let stale_updated = store
        .flush_presence_batch(&[(
            "700100001".to_owned(),
            "192.0.2.10".to_owned(),
            stale_old_obs_time,
        )])
        .await
        .unwrap();
    assert_eq!(
        stale_updated, 0,
        "P2-1: delayed flush predating new device created_at must not overwrite reused peer_id"
    );
    let dev_b_after_flush = store
        .get_device_by_peer_id("700100001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev_b_after_flush.last_ip.as_deref(), Some("203.0.113.99"));

    // Now the other device comes online on 700100001 with IP 203.0.113.99
    hub.record_peer_seen(
        "700100001",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 21116)),
        false,
    );

    // User A's existing stream receives a `resync` (to clear stale online count in UI)
    // and MUST NEVER leak old peer_id 700100001's new status or IP 203.0.113.99!
    let resync_evt = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .expect("P2-1: live SSE stream should emit resync when owned set changed")
        .unwrap()
        .unwrap();
    let resync_str = String::from_utf8_lossy(&resync_evt);
    assert!(
        resync_str.contains("event: resync") && resync_str.contains("ownership_changed"),
        "expected ownership_changed resync frame, got: {resync_str}"
    );
    assert!(
        !resync_str.contains("203.0.113.99") && !resync_str.contains("700100001"),
        "P1-1: resync frame MUST NOT leak reused peer_id or other device's IP: {resync_str}"
    );
    let leaked = tokio::time::timeout(Duration::from_millis(150), body_stream.next()).await;
    assert!(
        leaked.is_err(),
        "P1-1: live SSE stream MUST NOT leak old peer_id 700100001 presence after online import-hbbs rename"
    );

    // User A's renamed device 700200002 comes online -> MUST be delivered on the SAME live stream!
    hub.record_peer_seen(
        "700200002",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 21116)),
        false,
    );
    let renamed_evt = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .expect("P1-1: live SSE stream must receive renamed device 700200002")
        .unwrap()
        .unwrap();
    let payload = String::from_utf8_lossy(&renamed_evt);
    assert!(
        payload.contains("700200002"),
        "expected 700200002 in {payload}"
    );
    assert!(
        payload.contains("198.51.100.42"),
        "expected new device IP in {payload}"
    );

    // P2-1: Verify snapshot isolation when an old peer goes offline, is renamed away, and a new
    // user's device reuses the old peer_id without having sent a heartbeat yet.
    let (status, _, login_b_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "p1_owner_b", "password": "Pass!1234"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token_b = serde_json::from_str::<Value>(&login_b_raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    // Mark 700100001 offline in hub -> snapshot MUST NOT leak stale offline IP to owner B
    hub.mark_peer_offline("700100001");
    let (status, _, snap_b_raw) = req_full(
        &router,
        Method::GET,
        "/admin/api/presence/snapshot",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let snap_b: Value = serde_json::from_str(&snap_b_raw).unwrap();
    assert!(
        snap_b["items"].as_array().unwrap().is_empty(),
        "P2-1: offline stale peer presence must not appear in regular user snapshot: {snap_b}"
    );

    store.close().await;
}

/// P1-2 & M2-11: Direct account switch via `/admin/api/auth/login` revokes the prior refresh cookie
/// family, rejected refresh returns 401 without blindly emitting `Set-Cookie: Max-Age=0`, and
/// `/admin/api/ab/personal` clamps `pageSize` consistently to 200.
#[tokio::test]
async fn direct_login_revokes_prior_refresh_family_and_ab_page_size_matches_store() {
    let (_tmp, store, _hub, router) = setup_admin_env().await;
    store
        .create_user(CreateUserInput {
            username: "switch_user_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("PassB!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // 1. User A (admin) logs in -> cookie_a
    let (status, headers_a, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "admin", "password": "Pass!123456"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie_a = extract_cookie_pair(&headers_a);

    // 2. Same browser directly visits /login as User B (carrying cookie_a without calling /logout)
    let (status, headers_b, body_b_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost"), ("cookie", &cookie_a)],
        json!({"username": "switch_user_b", "password": "PassB!1234"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie_b = extract_cookie_pair(&headers_b);
    let body_b: Value = serde_json::from_str(&body_b_raw).unwrap();
    let token_b = body_b["access_token"].as_str().unwrap().to_owned();

    // 3. Old cookie_a MUST be revoked (401) AND the 401 response MUST NOT emit Set-Cookie clearing cookie_b
    let (status, headers_stale, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("host", "localhost"), ("cookie", &cookie_a)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers_stale.get(header::SET_COOKIE).is_none(),
        "P1-2: rejected refresh must not emit Set-Cookie Max-Age=0 that would wipe a newer login's cookie"
    );

    // 4. New cookie_b MUST still refresh cleanly as User B
    let (status, _, refresh_b_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("host", "localhost"), ("cookie", &cookie_b)],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let refresh_b: Value = serde_json::from_str(&refresh_b_raw).unwrap();
    assert_eq!(refresh_b["user"]["username"], "switch_user_b");

    // 5. M2-11: /admin/api/ab/personal?pageSize=500 MUST clamp and echo pageSize=200
    let (status, _, ab_raw) = req_full(
        &router,
        Method::GET,
        "/admin/api/ab/personal?current=1&pageSize=500",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ab_body: Value = serde_json::from_str(&ab_raw).unwrap();
    assert_eq!(ab_body["pageSize"], 200);

    store.close().await;
}

/// P1-1 / P2-1 (PostgreSQL): End-to-end live SSE stream rename + snapshot + flush isolation
/// verified directly against PostgreSQL inside an isolated schema when `CINDER_TEST_POSTGRES_URL` is set.
#[tokio::test]
async fn sse_live_stream_respects_out_of_process_import_hbbs_rename_postgres() {
    use cinder_core::{PeerRecord, PeerStore};
    use futures_util::StreamExt;

    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        eprintln!("skipping PG SSE rename test (set CINDER_TEST_POSTGRES_URL to enable)");
        return;
    };

    let test_schema = format!("cinder_api_sse_{}", uuid::Uuid::now_v7().simple());
    let admin_store =
        Store::connect_postgres(&base_pg_url, MasterKey::generate().db_envelope().unwrap())
            .await
            .expect("connect pg admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated api sse schema");

    let without_frag = base_pg_url.split('#').next().unwrap_or(&base_pg_url);
    let sep = if without_frag.contains('?') { '&' } else { '?' };
    let pg_url = format!("{without_frag}{sep}options=-csearch_path%3D{test_schema}");

    let key = MasterKey::generate();
    let store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect pg isolated schema");
    let (actual_schema,): (Option<String>,) = sqlx::query_as("SELECT current_schema()")
        .fetch_one(store.as_postgres().expect("pg").pool())
        .await
        .unwrap();
    assert_eq!(actual_schema.as_deref(), Some(test_schema.as_str()));

    store.migrate().await.unwrap();
    store.verify_or_init_master_key_canary().await.unwrap();

    let user_a = store
        .create_user(CreateUserInput {
            username: "pg_sse_owner_a".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let user_b = store
        .create_user(CreateUserInput {
            username: "pg_sse_owner_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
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
        },
        CancellationToken::new(),
    );
    let router = build_router(state);

    // Seed imported peer 800100001 owned by user_a
    let hbbs_v1 = tempfile::NamedTempFile::new().unwrap();
    let p1 = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(hbbs_v1.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p1)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"pg-sse-guid-01".as_slice())
        .bind("800100001")
        .bind(b"pg-sse-uuid-01".as_slice())
        .bind([0x22u8; 32].as_slice())
        .execute(&p1)
        .await
        .unwrap();
    p1.close().await;
    store
        .import_hbbs_sqlite(hbbs_v1.path(), false)
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("800100001", Some(&user_a.id), None, None, "approved", None)
        .await
        .unwrap();

    // User A opens live SSE stream
    let (status, _, login_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "pg_sse_owner_a", "password": "Pass!1234"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token_a = serde_json::from_str::<Value>(&login_raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _, ticket_raw) = req_full(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&token_a),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ticket = serde_json::from_str::<Value>(&ticket_raw).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let resp = router
        .clone()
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
    let mut body_stream = resp.into_body().into_data_stream();
    let hello = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&hello).contains("event: hello"));

    // Separate PG connection simulates out-of-process CLI `import-hbbs` renaming 800100001 -> 800200002
    let cli_store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .unwrap();
    let hbbs_v2 = tempfile::NamedTempFile::new().unwrap();
    let p2 = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(hbbs_v2.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p2)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"pg-sse-guid-01".as_slice())
        .bind("800200002")
        .bind(b"pg-sse-uuid-01".as_slice())
        .bind([0x22u8; 32].as_slice())
        .execute(&p2)
        .await
        .unwrap();
    p2.close().await;
    let rename_summary = cli_store
        .import_hbbs_sqlite(hbbs_v2.path(), false)
        .await
        .unwrap();
    assert_eq!(rename_summary.renamed, 1);
    cli_store.close().await;

    // Device B (owned by user_b) reuses 800100001 and comes online
    store
        .upsert_peer(PeerRecord {
            peer_id: "800100001".to_owned(),
            hw_uuid: b"pg-other-device".to_vec(),
            pk: vec![0x88; 32],
            last_ip: "203.0.113.88".to_owned(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("800100001", Some(&user_b.id), None, None, "approved", None)
        .await
        .unwrap();
    hub.record_peer_seen(
        "800100001",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 88), 21116)),
        false,
    );

    // User A gets resync (no leak of 800100001 or 203.0.113.88), then receives renamed 800200002!
    let resync_evt = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resync_str = String::from_utf8_lossy(&resync_evt);
    assert!(resync_str.contains("event: resync"));
    assert!(!resync_str.contains("203.0.113.88") && !resync_str.contains("800100001"));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), body_stream.next())
            .await
            .is_err(),
        "P1-1 PG: must not leak old peer_id 800100001"
    );

    hub.record_peer_seen(
        "800200002",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 88), 21116)),
        false,
    );
    let renamed_evt = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .expect("P1-1 PG: must deliver renamed device 800200002")
        .unwrap()
        .unwrap();
    let payload = String::from_utf8_lossy(&renamed_evt);
    assert!(payload.contains("800200002") && payload.contains("198.51.100.88"));

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated api sse schema");
    admin_store.close().await;
}
