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
            ..ServerSetupInfo::default()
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
        &[("host", "rd.example.test")],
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
        &[
            ("host", "rd.example.test"),
            ("cookie", &cookie1),
            ("x-cinder-csrf", "1"),
        ],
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
        &[
            ("host", "rd.example.test"),
            ("cookie", &cookie1),
            ("x-cinder-csrf", "1"),
        ],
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
        &[
            ("host", "rd.example.test"),
            ("cookie", &cookie2),
            ("x-cinder-csrf", "1"),
        ],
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

async fn record_bound_peer_seen(hub: &RuntimeHub, store: &Store, peer_id: &str, addr: SocketAddr) {
    let binding = store
        .get_peer_record(peer_id)
        .await
        .unwrap()
        .and_then(|r| r.binding);
    hub.record_peer_seen_bound(peer_id, binding, addr, false);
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
    record_bound_peer_seen(
        &hub,
        &store,
        "100100100",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 21116)),
    )
    .await;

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
    let setup_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(setup_json["public_key"], "TEST_PUBLIC_KEY_BASE64");
    assert_eq!(setup_json["stun_mode"], "builtin");
    assert!(setup_json["stun_servers"].is_array());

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
    record_bound_peer_seen(&hub, &store, "100100101", addr).await;
    record_bound_peer_seen(&hub, &store, "100100102", addr).await;

    // 1. M2-07: Non-loopback plaintext remote login MUST be rejected with 403 Forbidden
    let mut remote_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header("host", "rd.example.test")
        .header(header::CONTENT_TYPE, "application/json")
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
                .header(header::CONTENT_TYPE, "application/json")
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
    let admin_ov_json = serde_json::from_str::<Value>(&admin_ov).unwrap();
    let alice_ov_json = serde_json::from_str::<Value>(&alice_ov).unwrap();
    assert_eq!(admin_ov_json["online_devices"], 2);
    assert_eq!(alice_ov_json["online_devices"], 1);
    assert_eq!(admin_ov_json["storage_engine"], "sqlite");
    assert!(
        admin_ov_json["server_version"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
    assert!(admin_ov_json["uptime_secs"].is_u64());
    assert_eq!(admin_ov_json["active_relay_bytes_tx"], 0);
    assert_eq!(admin_ov_json["active_relay_bytes_rx"], 0);
    assert!(alice_ov_json["storage_engine"].is_null());
    assert_eq!(alice_ov_json["active_relay_bytes_tx"], 0);
    assert_eq!(alice_ov_json["active_relay_bytes_rx"], 0);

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
    use cinder_core::{AuthzEvent, PeerRecord};
    use futures_util::StreamExt;
    use time::OffsetDateTime;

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
            binding: None,
            hw_uuid: b"hw-abc".to_vec(),
            pk: vec![0x31; 32],
            last_ip: "10.0.0.10".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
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
    record_bound_peer_seen(
        &hub,
        &store,
        "100200300",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21116)),
    )
    .await;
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

    let old_a_binding = store
        .get_peer_record("700200002")
        .await
        .unwrap()
        .and_then(|r| r.binding)
        .map(|b| cinder_core::PeerBinding {
            device_id: b.device_id,
            binding_version: b.binding_version - 1,
        });
    let stale_old_obs_time = time::OffsetDateTime::now_utc();
    store
        .upsert_peer(PeerRecord {
            peer_id: "700100001".to_owned(),
            binding: None,
            hw_uuid: b"other-device".to_vec(),
            pk: vec![0x99; 32],
            last_ip: "203.0.113.99".to_owned(),
            updated_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("700100001", Some(&user_b.id), None, None, "approved", None)
        .await
        .unwrap();

    // P2-1 / R01: A delayed presence flush carrying Device A's old binding MUST NOT overwrite
    // Device B's IP even with the exact same/newer timestamp!
    let stale_updated = store
        .flush_presence_batch(&[cinder_core::DirtyPresence {
            peer_id: "700100001".to_owned(),
            binding: old_a_binding,
            last_ip: "192.0.2.10".to_owned(),
            last_seen_utc: stale_old_obs_time,
        }])
        .await
        .unwrap();
    assert_eq!(
        stale_updated, 0,
        "R01: delayed flush with previous holder binding must not overwrite reused peer_id"
    );
    let dev_b_after_flush = store
        .get_device_by_peer_id("700100001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev_b_after_flush.last_ip.as_deref(), Some("203.0.113.99"));

    // Now the other device comes online on 700100001 with IP 203.0.113.99
    record_bound_peer_seen(
        &hub,
        &store,
        "700100001",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 21116)),
    )
    .await;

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
    record_bound_peer_seen(
        &hub,
        &store,
        "700200002",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 21116)),
    )
    .await;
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
        &[
            ("host", "localhost"),
            ("cookie", &cookie_a),
            ("x-cinder-csrf", "1"),
        ],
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
        &[
            ("host", "localhost"),
            ("cookie", &cookie_b),
            ("x-cinder-csrf", "1"),
        ],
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
            ..ServerSetupInfo::default()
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
            binding: None,
            hw_uuid: b"pg-other-device".to_vec(),
            pk: vec![0x88; 32],
            last_ip: "203.0.113.88".to_owned(),
            updated_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("800100001", Some(&user_b.id), None, None, "approved", None)
        .await
        .unwrap();
    record_bound_peer_seen(
        &hub,
        &store,
        "800100001",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 88), 21116)),
    )
    .await;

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

    record_bound_peer_seen(
        &hub,
        &store,
        "800200002",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 88), 21116)),
    )
    .await;
    let renamed_evt = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .expect("P1-1 PG: must deliver renamed device 800200002")
        .unwrap()
        .unwrap();
    let payload = String::from_utf8_lossy(&renamed_evt);
    assert!(payload.contains("800200002") && payload.contains("198.51.100.88"));

    // R01 on PostgreSQL 16: Pre-existing Device B takes over Device A's vacated peer_id while
    // Device A's observation is STILL online and pending delayed flush!
    verify_r01_existing_device_peer_id_takeover(&store, &hub, &router).await;

    // #2 (P1) & S1 (P2) on PostgreSQL 16: real REST DELETE user with non-canonical uppercase/
    // unhyphenated UUID enforces self-delete guard and immediately revokes live SSE session
    // metadata delivery; stale Device Detail PATCH/DELETE receives 409 Conflict!
    verify_p1_delete_user_sse_revocation_and_s1_device_cas(&store, &hub, &router, true).await;

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated api sse schema");
    admin_store.close().await;
}

/// R01 shared verifier (executed on BOTH SQLite and PostgreSQL 16):
/// Two owners + two PRE-EXISTING device rows (old `created_at`). Device A is actively online on
/// `710000001` with a queued dirty presence flush. Out-of-process `import-hbbs` moves A to
/// `710000099` and moves pre-existing B (`710000002`) onto `710000001`.
/// Verifies: before B's first heartbeat, B sees ZERO online items, ZERO overview count, NEVER sees
/// A's IP, and delayed flush from A (even with identical/newer timestamp and NULL `last_seen_at`)
/// affects 0 rows; after B's first heartbeat, B sees ONLY B's IP/status across snapshot, overview,
/// SSE, and DB while A never sees B.
async fn verify_r01_existing_device_peer_id_takeover(
    store: &Store,
    hub: &Arc<RuntimeHub>,
    router: &axum::Router,
) {
    use futures_util::StreamExt;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    let owner_a = store
        .create_user(CreateUserInput {
            username: "r01_owner_a".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let owner_b = store
        .create_user(CreateUserInput {
            username: "r01_owner_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Seed TWO pre-existing devices via hbbs import (so BOTH rows have old `created_at` and NULL `last_seen_at`)
    let hbbs_init = NamedTempFile::new().unwrap();
    let p_init = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(hbbs_init.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p_init)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"r01-guid-a".as_slice())
        .bind("710000001")
        .bind(b"r01-uuid-a".as_slice())
        .bind([0xA1u8; 32].as_slice())
        .execute(&p_init)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"r01-guid-b".as_slice())
        .bind("710000002")
        .bind(b"r01-uuid-b".as_slice())
        .bind([0xB2u8; 32].as_slice())
        .execute(&p_init)
        .await
        .unwrap();
    p_init.close().await;
    store
        .import_hbbs_sqlite(hbbs_init.path(), false)
        .await
        .unwrap();

    store
        .assign_device_admin_metadata("710000001", Some(&owner_a.id), None, None, "approved", None)
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("710000002", Some(&owner_b.id), None, None, "approved", None)
        .await
        .unwrap();

    // Clear any prior dirty presence entries on shared test hubs before recording Device A.
    let _ = hub.drain_dirty_presence();
    // Device A heartbeats on 710000001 (stays ONLINE in RuntimeHub & queued in dirty_peers!)
    let dev_a_old_binding = store
        .get_peer_record("710000001")
        .await
        .unwrap()
        .unwrap()
        .binding
        .expect("Device A initial binding");
    hub.record_peer_seen_bound(
        "710000001",
        Some(dev_a_old_binding.clone()),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 21116)),
        false,
    );
    let delayed_dirty_a = hub.drain_dirty_presence();
    assert_eq!(delayed_dirty_a.len(), 1);

    // Log in as owner_b and open SSE stream BEFORE takeover
    let (st, _, login_b_raw) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "r01_owner_b", "password": "Pass!1234"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token_b = serde_json::from_str::<Value>(&login_b_raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, ticket_b_raw) = req_full(
        router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ticket_b = serde_json::from_str::<Value>(&ticket_b_raw).unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let sse_resp_b = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/api/events?ticket={ticket_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut stream_b = sse_resp_b.into_body().into_data_stream();
    let hello_b = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&hello_b).contains("event: hello"));

    // Now rename Device A (710000001 -> 710000099) and rename PRE-EXISTING Device B (710000002 -> 710000001)!
    let hbbs_swap = NamedTempFile::new().unwrap();
    let p_swap = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(hbbs_swap.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p_swap)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"r01-guid-a".as_slice())
        .bind("710000099")
        .bind(b"r01-uuid-a".as_slice())
        .bind([0xA1u8; 32].as_slice())
        .execute(&p_swap)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"r01-guid-b".as_slice())
        .bind("710000001")
        .bind(b"r01-uuid-b".as_slice())
        .bind([0xB2u8; 32].as_slice())
        .execute(&p_swap)
        .await
        .unwrap();
    p_swap.close().await;
    let swap_summary = store
        .import_hbbs_sqlite(hbbs_swap.path(), false)
        .await
        .unwrap();
    assert_eq!(swap_summary.renamed, 2);

    // 1. Device A is STILL ONLINE in hub on 710000001, yet owner_b's snapshot & overview MUST NOT see A!
    let (st, _, snap_b_raw) = req_full(
        router,
        Method::GET,
        "/admin/api/presence/snapshot",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap_b: Value = serde_json::from_str(&snap_b_raw).unwrap();
    assert!(
        snap_b["items"].as_array().unwrap().is_empty(),
        "R01: owner B must NOT see Device A's still-online observation after existing-row takeover: {snap_b}"
    );

    let (st, _, ov_b_raw) = req_full(
        router,
        Method::GET,
        "/admin/api/overview",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ov_b: Value = serde_json::from_str(&ov_b_raw).unwrap();
    assert_eq!(
        ov_b["online_devices"], 0,
        "R01: owner B overview online_devices must be 0 before B's first heartbeat: {ov_b}"
    );

    // 2. Delayed flush of A's dirty presence (even with NULL last_seen_at on B and same/newer ts!)
    // MUST affect 0 rows and NEVER write 192.0.2.11 onto Device B!
    let flushed_stale = store.flush_presence_batch(&delayed_dirty_a).await.unwrap();
    assert_eq!(
        flushed_stale, 0,
        "R01: delayed flush with Device A's binding must affect 0 rows after Device B took 710000001"
    );
    let dev_b_row = store
        .get_device_by_peer_id("710000001")
        .await
        .unwrap()
        .unwrap();
    assert!(
        dev_b_row.last_ip.is_none(),
        "R01: Device B's DB row must NOT receive Device A's IP: {:?}",
        dev_b_row.last_ip
    );

    // 3. Device B sends its FIRST valid heartbeat with B's fresh binding and IP 198.51.100.22
    record_bound_peer_seen(
        hub,
        store,
        "710000001",
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 22), 21116)),
    )
    .await;

    // Owner B's live SSE receives resync + B's own online event (198.51.100.22, never 192.0.2.11)
    let b_evt1 = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&b_evt1).contains("event: resync"));
    let b_evt2 = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let b_evt2_str = String::from_utf8_lossy(&b_evt2);
    assert!(
        b_evt2_str.contains("710000001") && b_evt2_str.contains("198.51.100.22"),
        "R01: owner B SSE must receive B's own observation: {b_evt2_str}"
    );
    assert!(!b_evt2_str.contains("192.0.2.11"));

    // Owner B's snapshot & overview now show ONLY B's observation (count == 1)
    let (_, _, snap_b2_raw) = req_full(
        router,
        Method::GET,
        "/admin/api/presence/snapshot",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    let snap_b2: Value = serde_json::from_str(&snap_b2_raw).unwrap();
    let items_b2 = snap_b2["items"].as_array().unwrap();
    assert_eq!(items_b2.len(), 1);
    assert_eq!(items_b2[0]["peer_id"], "710000001");
    assert_eq!(items_b2[0]["last_ip"], "198.51.100.22");

    let (_, _, ov_b2_raw) = req_full(
        router,
        Method::GET,
        "/admin/api/overview",
        Some(&token_b),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&ov_b2_raw).unwrap()["online_devices"],
        1
    );

    // Flushing B's dirty presence updates Device B cleanly with 198.51.100.22
    let dirty_b = hub.drain_dirty_presence();
    assert_eq!(store.flush_presence_batch(&dirty_b).await.unwrap(), 1);
    let dev_b_final = store
        .get_device_by_peer_id("710000001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev_b_final.last_ip.as_deref(), Some("198.51.100.22"));
}

#[tokio::test]
async fn sqlite_r01_existing_device_peer_id_takeover_isolates_presence_and_flushes() {
    let (_tmp, store, hub, router) = setup_admin_env().await;
    verify_r01_existing_device_peer_id_takeover(&store, &hub, &router).await;
    store.close().await;
}

/// R02: When an SSE stream emits `resync` and defers a pending presence event, revoking the
/// user account OR transferring/renaming the device away before the next poll MUST prevent
/// delivery of the pending frame.
#[tokio::test]
async fn sse_r02_pending_event_after_resync_blocks_revoked_and_retransferred_users() {
    use cinder_core::AuthzEvent;
    use cinder_store::UpdateUserAdminInput;
    use futures_util::StreamExt;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    let (_tmp, store, hub, router) = setup_admin_env().await;
    let user_a = store
        .create_user(CreateUserInput {
            username: "r02_user_a".to_owned(),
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
            username: "r02_user_b".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Import two devices owned by user_a
    let hbbs1 = NamedTempFile::new().unwrap();
    let p1 = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(hbbs1.path())
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
        .execute(&p1)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"r02-guid-1".as_slice())
        .bind("720000001")
        .bind(b"r02-uuid-1".as_slice())
        .bind([0xC1u8; 32].as_slice())
        .execute(&p1)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
        .bind(b"r02-guid-2".as_slice())
        .bind("720000002")
        .bind(b"r02-uuid-2".as_slice())
        .bind([0xC2u8; 32].as_slice())
        .execute(&p1)
        .await
        .unwrap();
    p1.close().await;
    store.import_hbbs_sqlite(hbbs1.path(), false).await.unwrap();
    store
        .assign_device_admin_metadata("720000001", Some(&user_a.id), None, None, "approved", None)
        .await
        .unwrap();
    store
        .assign_device_admin_metadata("720000002", Some(&user_a.id), None, None, "approved", None)
        .await
        .unwrap();

    // Helper: open SSE stream for user_a and consume `hello`
    let open_user_a_stream = || {
        let r = router.clone();
        async move {
            let (st, _, login_raw) = req_full(
                &r,
                Method::POST,
                "/admin/api/auth/login",
                None,
                &[("host", "localhost")],
                json!({"username": "r02_user_a", "password": "Pass!1234"}).to_string(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let jwt = serde_json::from_str::<Value>(&login_raw).unwrap()["access_token"]
                .as_str()
                .unwrap()
                .to_owned();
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
            let mut s = resp.into_body().into_data_stream();
            let hello = tokio::time::timeout(Duration::from_secs(2), s.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(String::from_utf8_lossy(&hello).contains("event: hello"));
            s
        }
    };

    // Sub-case 1: Ownership lost between `resync` and pending event delivery -> MUST NOT deliver pending IP!
    {
        let mut stream_a = open_user_a_stream().await;

        // Rename 720000001 -> 720000011 (triggers identity_version bump, still owned by user_a)
        let hbbs_r1 = NamedTempFile::new().unwrap();
        let p = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_r1.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"r02-guid-1".as_slice())
            .bind("720000011")
            .bind(b"r02-uuid-1".as_slice())
            .bind([0xC1u8; 32].as_slice())
            .execute(&p)
            .await
            .unwrap();
        p.close().await;
        store
            .import_hbbs_sqlite(hbbs_r1.path(), false)
            .await
            .unwrap();

        // Trigger PeerOnline on 720000011 -> stream emits `resync` and queues pending PeerOnline!
        record_bound_peer_seen(
            &hub,
            &store,
            "720000011",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 71), 21116)),
        )
        .await;
        let resync = tokio::time::timeout(Duration::from_secs(2), stream_a.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resync).contains("event: resync"));

        // BEFORE next poll: transfer 720000011 away to user_b!
        store
            .assign_device_admin_metadata(
                "720000011",
                Some(&user_b.id),
                None,
                None,
                "approved",
                None,
            )
            .await
            .unwrap();
        hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
            peer_id: "720000011".to_owned(),
            prev_owner_user_id: Some(user_a.id.clone()),
            next_owner_user_id: Some(user_b.id.clone()),
        });

        // Next frame may be a clean `resync`, but MUST NEVER contain 720000011's IP 198.51.100.71!
        while let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(120), stream_a.next()).await
        {
            let s = String::from_utf8_lossy(&chunk);
            assert!(
                !s.contains("198.51.100.71") && !s.contains("peer.online"),
                "R02: revoked device owner MUST NOT receive deferred pending frame: {s}"
            );
        }
    }

    // Sub-case 2: Account deactivated between `resync` and pending event delivery -> MUST close without sending!
    {
        let mut stream_a = open_user_a_stream().await;

        // Rename 720000002 -> 720000022 (triggers identity_version bump, still owned by user_a)
        let hbbs_r2 = NamedTempFile::new().unwrap();
        let p = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_r2.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"r02-guid-2".as_slice())
            .bind("720000022")
            .bind(b"r02-uuid-2".as_slice())
            .bind([0xC2u8; 32].as_slice())
            .execute(&p)
            .await
            .unwrap();
        p.close().await;
        store
            .import_hbbs_sqlite(hbbs_r2.path(), false)
            .await
            .unwrap();

        record_bound_peer_seen(
            &hub,
            &store,
            "720000022",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 72), 21116)),
        )
        .await;
        let resync = tokio::time::timeout(Duration::from_secs(2), stream_a.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resync).contains("event: resync"));

        // BEFORE next poll: deactivate user_a in DB AND emit UserChanged!
        let updated = store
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
            user_id: updated.id,
            token_version: updated.token_version,
            is_active: updated.is_active,
            role: updated.role,
        });

        // Next poll MUST close the stream (`None`) with ZERO pending presence data delivered!
        let next = tokio::time::timeout(Duration::from_secs(2), stream_a.next())
            .await
            .expect("stream must terminate promptly after user deactivation");
        assert!(
            next.is_none(),
            "R02: deactivated user MUST NOT receive deferred pending frame: {:?}",
            next.map(|r| r.map(|b| String::from_utf8_lossy(&b).into_owned()))
        );
    }

    store.close().await;
}

/// #2 (P1) + S1 (P2) shared dual-engine REST verifier (SQLite & PostgreSQL 16):
/// - Real REST `DELETE /admin/api/users/{id}` (including uppercase and unhyphenated UUIDs on PG)
///   blocks self-deletion (`409 Conflict`), enforces last-admin protection, AND immediately
///   terminates existing high-privilege SSE streams so NO subsequent `SessionOpened`/`SessionClosed`
///   metadata is delivered.
/// - Real REST `GET/PATCH/DELETE /admin/api/devices/{peer_id}` exposes `binding_version` and
///   rejects stale `(expected_device_id, expected_binding_version)` with `409 Conflict` after
///   `peer_id` reuse without modifying or deleting the new device B.
async fn verify_p1_delete_user_sse_revocation_and_s1_device_cas(
    store: &Store,
    hub: &Arc<RuntimeHub>,
    router: &axum::Router,
    test_non_canonical_uuid: bool,
) {
    use cinder_core::{AttemptId, RelayTicket};
    use futures_util::StreamExt;

    let admin_actor = store
        .create_user(CreateUserInput {
            username: "p1_admin_actor".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let admin_target = store
        .create_user(CreateUserInput {
            username: "p1_admin_target".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!1234").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let (st, _, actor_login) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "p1_admin_actor", "password": "Pass!1234"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let actor_jwt = serde_json::from_str::<Value>(&actor_login).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, target_login) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "localhost")],
        json!({"username": "p1_admin_target", "password": "Pass!1234"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let target_jwt = serde_json::from_str::<Value>(&target_login).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Self-delete check MUST reject even with uppercase/unhyphenated UUID on PG!
    let self_delete_path = if test_non_canonical_uuid {
        format!(
            "/admin/api/users/{}",
            admin_target.id.replace('-', "").to_uppercase()
        )
    } else {
        format!("/admin/api/users/{}", admin_target.id)
    };
    let (st, _, _) = req_full(
        router,
        Method::DELETE,
        &self_delete_path,
        Some(&target_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "#2: self-delete must be blocked even with non-canonical UUID path"
    );

    // Open live SSE stream for admin_target (high-privilege subscriber to SessionOpened/Closed)
    let (st, _, t_raw) = req_full(
        router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&target_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ticket = serde_json::from_str::<Value>(&t_raw).unwrap()["ticket"]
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
    let mut target_stream = resp.into_body().into_data_stream();
    let hello = tokio::time::timeout(Duration::from_secs(2), target_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&hello).contains("event: hello"));

    // Real REST delete of admin_target by admin_actor using UPPERCASE UUID on PG!
    let delete_target_path = if test_non_canonical_uuid {
        format!("/admin/api/users/{}", admin_target.id.to_uppercase())
    } else {
        format!("/admin/api/users/{}", admin_target.id)
    };
    let (st, _, _) = req_full(
        router,
        Method::DELETE,
        &delete_target_path,
        Some(&actor_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "#2: admin delete must succeed");

    // Immediately open and close a real relay session on hub -> admin_target MUST receive ZERO
    // post-deletion `session` events and its stream MUST terminate cleanly!
    let now = std::time::Instant::now();
    let guard = hub.register_relay_session(
        &RelayTicket {
            relay_uuid: "p1-post-delete-secret-session".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: Some("990001".to_owned()),
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(198, 51, 100, 99),
                50000,
            )),
            target_peer_id: "990002".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: tokio_util::sync::CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: cinder_core::RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        },
        &tokio_util::sync::CancellationToken::new(),
    );
    drop(guard);

    let next_chunk = tokio::time::timeout(Duration::from_secs(2), target_stream.next())
        .await
        .expect("#2: deleted user SSE stream must close promptly");
    assert!(
        next_chunk.is_none(),
        "#2: deleted admin MUST NOT receive post-deletion session metadata: {:?}",
        next_chunk.map(|r| r.map(|b| String::from_utf8_lossy(&b).into_owned()))
    );

    // --- S1 REST check: Device Detail exposes `binding_version` and rejects stale PATCH/DELETE ---
    let pid = "778000111";
    store
        .register_peer_pk_atomic_bound(cinder_core::PeerRecord {
            peer_id: pid.to_owned(),
            binding: None,
            hw_uuid: b"s1-rest-hw-a".to_vec(),
            pk: vec![0x31; 32],
            last_ip: "198.51.100.31".to_owned(),
            updated_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    let (st, _, dev_a_raw) = req_full(
        router,
        Method::GET,
        &format!("/admin/api/devices/{pid}"),
        Some(&actor_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dev_a_json: Value = serde_json::from_str(&dev_a_raw).unwrap();
    let dev_a_id = dev_a_json["id"].as_str().unwrap().to_owned();
    let dev_a_bv = dev_a_json["binding_version"].as_i64().unwrap();

    // Delete A cleanly with its matching CAS params and register B on the same peer_id
    let (st, _, _) = req_full(
        router,
        Method::DELETE,
        &format!(
            "/admin/api/devices/{pid}?expected_device_id={dev_a_id}&expected_binding_version={dev_a_bv}"
        ),
        Some(&actor_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    store
        .register_peer_pk_atomic_bound(cinder_core::PeerRecord {
            peer_id: pid.to_owned(),
            binding: None,
            hw_uuid: b"s1-rest-hw-b".to_vec(),
            pk: vec![0x32; 32],
            last_ip: "198.51.100.32".to_owned(),
            updated_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

    // Stale PATCH from A's detail page MUST return 409 Conflict and leave B unmodified
    let (st, _, _) = req_full(
        router,
        Method::PATCH,
        &format!("/admin/api/devices/{pid}"),
        Some(&actor_jwt),
        &[],
        json!({
            "alias": "WrongAliasFromStaleA",
            "expected_device_id": dev_a_id,
            "expected_binding_version": dev_a_bv,
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "S1: stale PATCH must return 409");

    // Stale DELETE from A's detail page MUST return 409 Conflict and keep B alive
    let (st, _, _) = req_full(
        router,
        Method::DELETE,
        &format!(
            "/admin/api/devices/{pid}?expected_device_id={dev_a_id}&expected_binding_version={dev_a_bv}"
        ),
        Some(&actor_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "S1: stale DELETE must return 409");

    // Fresh GET shows B untouched, and PATCH with B's (id, binding_version) succeeds
    let (st, _, dev_b_raw) = req_full(
        router,
        Method::GET,
        &format!("/admin/api/devices/{pid}"),
        Some(&actor_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dev_b_json: Value = serde_json::from_str(&dev_b_raw).unwrap();
    assert!(dev_b_json["alias"].is_null());
    let dev_b_id = dev_b_json["id"].as_str().unwrap().to_owned();
    let dev_b_bv = dev_b_json["binding_version"].as_i64().unwrap();
    assert_ne!(dev_b_id, dev_a_id);

    let (st, _, patched_b_raw) = req_full(
        router,
        Method::PATCH,
        &format!("/admin/api/devices/{pid}"),
        Some(&actor_jwt),
        &[],
        json!({
            "alias": "DeviceBConfirmed",
            "expected_device_id": dev_b_id,
            "expected_binding_version": dev_b_bv,
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&patched_b_raw).unwrap()["alias"],
        "DeviceBConfirmed"
    );
    let _ = admin_actor.id;
}

#[tokio::test]
async fn sqlite_p1_delete_user_sse_revocation_and_s1_device_cas() {
    let (_tmp, store, hub, router) = setup_admin_env().await;
    verify_p1_delete_user_sse_revocation_and_s1_device_cas(&store, &hub, &router, false).await;
    store.close().await;
}

/// D1 dual-engine (SQLite + PostgreSQL 16) verifier:
/// - Out-of-storage-range epoch milliseconds (SQLite) return a diagnostic 500 instead of silently
///   fabricating 1970-01-01.
/// - Storage-representable negative-year historical rows (both SQLite negative ms and PG `BC`
///   `TIMESTAMPTZ`) return a diagnostic 500 on device DTO, connection audit, and security audit
///   endpoints without panicking/aborting inside `serde_json::json!` and without emitting bare
///   Unix seconds.
/// - Healthy endpoints continue serving `200 OK` immediately afterward.
async fn verify_d1_anomalous_historical_timestamps(
    store: &Store,
    hub: &RuntimeHub,
    router: &axum::Router,
) {
    // Log in as admin to obtain a real Bearer JWT
    let (st, _, login_body) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("content-type", "application/json")],
        json!({ "username": "admin", "password": "Pass!123456" }).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "admin login: {login_body}");
    let jwt = serde_json::from_str::<Value>(&login_body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let good_pid = "890000001";
    let neg_pid = "890000003";
    let neg_sec_event = "d1_neg_year_event";

    // Seed one healthy device + healthy conn audit + one device whose timestamp we will corrupt
    for pid in [good_pid, neg_pid] {
        let _ = store
            .register_peer_pk_atomic(cinder_core::PeerRecord {
                peer_id: pid.to_owned(),
                binding: None,
                hw_uuid: format!("hw-d1-{pid}").into_bytes(),
                pk: vec![0x61; 32],
                last_ip: "198.51.100.89".to_owned(),
                updated_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
    }
    store
        .record_conn_audit(cinder_store::ConnAuditInput {
            target_peer_id: good_pid.to_owned(),
            target_hw_uuid: None,
            conn_id: Some("d1-good-conn".to_owned()),
            session_id: None,
            client_nonce: Some("d1-good-nonce".to_owned()),
            conn_type: Some(0),
            action: Some("new".to_owned()),
            source_peer_id: Some("890999001".to_owned()),
            source_name: Some("good-ctl".to_owned()),
            source_ip: Some("203.0.113.89".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    store
        .record_conn_audit(cinder_store::ConnAuditInput {
            target_peer_id: neg_pid.to_owned(),
            target_hw_uuid: None,
            conn_id: Some("d1-neg-conn".to_owned()),
            session_id: None,
            client_nonce: Some("d1-neg-nonce".to_owned()),
            conn_type: Some(0),
            action: Some("new".to_owned()),
            source_peer_id: Some("890999003".to_owned()),
            source_name: Some("neg-ctl".to_owned()),
            source_ip: Some("203.0.113.89".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    store
        .record_security_audit(cinder_store::SecurityAuditInput {
            event_type: neg_sec_event,
            actor_user_id: None,
            actor_username: Some("admin"),
            actor_ip: Some("203.0.113.89"),
            target_type: Some("device"),
            target_id: Some(neg_pid),
            metadata_json: Some("{\"d1\":true}"),
        })
        .await
        .unwrap();

    match store {
        Store::Sqlite(sq) => {
            // 1. Out-of-storage-range epoch ms (`i64::MAX`) on a separate peer
            let oob_pid = "890000002";
            let _ = store
                .register_peer_pk_atomic(cinder_core::PeerRecord {
                    peer_id: oob_pid.to_owned(),
                    binding: None,
                    hw_uuid: b"hw-d1-oob".to_vec(),
                    pk: vec![0x62; 32],
                    last_ip: "198.51.100.89".to_owned(),
                    updated_at: time::OffsetDateTime::now_utc(),
                })
                .await
                .unwrap();
            store
                .record_conn_audit(cinder_store::ConnAuditInput {
                    target_peer_id: oob_pid.to_owned(),
                    target_hw_uuid: None,
                    conn_id: Some("d1-oob-conn".to_owned()),
                    session_id: None,
                    client_nonce: Some("d1-oob-nonce".to_owned()),
                    conn_type: Some(0),
                    action: Some("new".to_owned()),
                    source_peer_id: None,
                    source_name: None,
                    source_ip: None,
                    info_json: None,
                })
                .await
                .unwrap();
            sqlx::query("UPDATE devices SET last_seen_at = ? WHERE peer_id = ?")
                .bind(i64::MAX)
                .bind(oob_pid)
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query("UPDATE connection_audits SET opened_at = ? WHERE target_peer_id = ?")
                .bind(i64::MAX)
                .bind(oob_pid)
                .execute(sq.write_pool())
                .await
                .unwrap();

            for uri in [
                format!("/admin/api/devices/{oob_pid}"),
                format!("/admin/api/audits/connections?peer_id={oob_pid}"),
            ] {
                let (st, _, body) =
                    req_full(router, Method::GET, &uri, Some(&jwt), &[], String::new()).await;
                assert_eq!(
                    st,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "D1 SQLite out-of-range row on {uri} must return 500, got {st} {body}"
                );
                assert!(
                    !body.contains("1970-01-01"),
                    "must never fabricate 1970: {body}"
                );
            }

            // 2. Storage-representable negative year (-0001) on `neg_pid` & `neg_sec_event`
            let neg_ms = cinder_core::MIN_RFC3339_UNIX_MS - 86_400_000;
            sqlx::query("UPDATE devices SET last_seen_at = ? WHERE peer_id = ?")
                .bind(neg_ms)
                .bind(neg_pid)
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query("UPDATE connection_audits SET opened_at = ? WHERE target_peer_id = ?")
                .bind(neg_ms)
                .bind(neg_pid)
                .execute(sq.write_pool())
                .await
                .unwrap();
            sqlx::query("UPDATE security_audit_logs SET created_at = ? WHERE event_type = ?")
                .bind(neg_ms)
                .bind(neg_sec_event)
                .execute(sq.write_pool())
                .await
                .unwrap();
        }
        Store::Postgres(pg) => {
            // Storage-valid PG `TIMESTAMPTZ` BC date (negative ISO year -0001)
            sqlx::query(
                "UPDATE devices SET last_seen_at = '0002-01-01 00:00:00+00 BC'::timestamptz WHERE peer_id = $1",
            )
            .bind(neg_pid)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query(
                "UPDATE connection_audits SET opened_at = '0002-01-01 00:00:00+00 BC'::timestamptz WHERE target_peer_id = $1",
            )
            .bind(neg_pid)
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query(
                "UPDATE security_audit_logs SET created_at = '0002-01-01 00:00:00+00 BC'::timestamptz WHERE event_type = $1",
            )
            .bind(neg_sec_event)
            .execute(pg.pool())
            .await
            .unwrap();
        }
    }

    // All 3 Admin read endpoints MUST return diagnostic 500 without panicking/aborting,
    // without fabricating 1970, and without emitting bare Unix seconds!
    for uri in [
        format!("/admin/api/devices/{neg_pid}"),
        format!("/admin/api/audits/connections?peer_id={neg_pid}"),
        format!("/admin/api/audits/security?event_type={neg_sec_event}"),
    ] {
        let (st, _, body) =
            req_full(router, Method::GET, &uri, Some(&jwt), &[], String::new()).await;
        assert_eq!(
            st,
            StatusCode::INTERNAL_SERVER_ERROR,
            "D1 negative-year historical row on {uri} must return 500 without panic, got {st} {body}"
        );
        let err_json: Value = serde_json::from_str(&body).expect("500 response must be valid JSON");
        assert!(err_json["error"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(!body.contains("1970-01-01"));
    }

    // Process remains healthy and continues serving valid devices & audits with RFC 3339 timestamps
    let (st, _, good_dev_body) = req_full(
        router,
        Method::GET,
        &format!("/admin/api/devices/{good_pid}"),
        Some(&jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "healthy device after D1 500: {good_dev_body}"
    );
    let good_dev: Value = serde_json::from_str(&good_dev_body).unwrap();
    assert!(
        cinder_core::parse_rfc3339(good_dev["created_at"].as_str().unwrap()).is_ok(),
        "healthy device created_at must be valid RFC 3339"
    );

    let (st, _, good_aud_body) = req_full(
        router,
        Method::GET,
        &format!("/admin/api/audits/connections?peer_id={good_pid}"),
        Some(&jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "healthy audit after D1 500: {good_aud_body}"
    );
    let good_aud: Value = serde_json::from_str(&good_aud_body).unwrap();
    assert_eq!(good_aud["total"], 1);

    // -----------------------------------------------------------------------
    // D1a: Mutating auth (login/refresh) & admin PATCH rollback atomicity
    // -----------------------------------------------------------------------
    // 1) Create an operator user (`d1a_op`), sign them in so they hold an active
    //    refresh cookie and an active SSE stream, then corrupt `created_at` to a
    //    non-RFC3339 BC/out-of-range value.
    let d1a_op = store
        .create_user(CreateUserInput {
            username: "d1a_op".to_owned(),
            email: Some("d1a_op@example.com".to_owned()),
            display_name: Some("D1a Operator".to_owned()),
            password_hash: Some(hash_password("Pass!123456").unwrap()),
            role: "operator".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let (st_op_login, op_login_headers, _) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("content-type", "application/json")],
        json!({ "username": "d1a_op", "password": "Pass!123456" }).to_string(),
    )
    .await;
    assert_eq!(st_op_login, StatusCode::OK);
    let op_refresh_cookie = extract_cookie_pair(&op_login_headers);

    let (st_admin_login2, admin_headers2, _) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("content-type", "application/json")],
        json!({ "username": "admin", "password": "Pass!123456" }).to_string(),
    )
    .await;
    assert_eq!(st_admin_login2, StatusCode::OK);
    let admin_refresh_cookie = extract_cookie_pair(&admin_headers2);

    // Corrupt `d1a_op.created_at` to a negative/BC year (or out-of-range ms in SQLite)
    match store {
        Store::Sqlite(sq) => {
            // Year -0002 UTC in milliseconds (decodable by `time`, rejected by RFC 3339 formatter)
            let neg_ms = -62_230_291_200_000_i64;
            sqlx::query("UPDATE users SET created_at = ? WHERE id = ?")
                .bind(neg_ms)
                .bind(&d1a_op.id)
                .execute(sq.write_pool())
                .await
                .unwrap();
        }
        Store::Postgres(pg) => {
            let op_uid = uuid::Uuid::parse_str(&d1a_op.id).unwrap();
            sqlx::query(
                "UPDATE users SET created_at = '0002-01-01 00:00:00+00 BC'::timestamptz WHERE id = $1",
            )
            .bind(op_uid)
            .execute(pg.pool())
            .await
            .unwrap();
        }
    }

    // 1a) Login as `d1a_op` while carrying admin's valid refresh cookie MUST fail 500
    //     BEFORE revoking admin's prior cookie family or inserting any new token.
    let (st_bad_login, bad_login_headers, bad_login_body) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[
            ("content-type", "application/json"),
            ("cookie", &admin_refresh_cookie),
        ],
        json!({ "username": "d1a_op", "password": "Pass!123456" }).to_string(),
    )
    .await;
    assert_eq!(
        st_bad_login,
        StatusCode::INTERNAL_SERVER_ERROR,
        "D1a login on BC user must return 500: {bad_login_body}"
    );
    assert!(
        bad_login_headers.get("set-cookie").is_none(),
        "failed D1a login must not emit Set-Cookie"
    );
    // Admin's existing refresh cookie MUST still be intact and rotatable!
    let (st_admin_ref, _, admin_ref_body) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("cookie", &admin_refresh_cookie), ("x-cinder-csrf", "1")],
        String::new(),
    )
    .await;
    assert_eq!(
        st_admin_ref,
        StatusCode::OK,
        "prior admin refresh cookie must remain valid after failed D1a login: {admin_ref_body}"
    );

    // 1b) Refresh as `d1a_op` MUST return 500 AND roll back WITHOUT consuming `op_refresh_cookie`.
    let (st_bad_ref, bad_ref_headers, bad_ref_body) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("cookie", &op_refresh_cookie), ("x-cinder-csrf", "1")],
        String::new(),
    )
    .await;
    assert_eq!(
        st_bad_ref,
        StatusCode::INTERNAL_SERVER_ERROR,
        "D1a refresh on BC user must return 500: {bad_ref_body}"
    );
    assert!(
        bad_ref_headers.get("set-cookie").is_none(),
        "failed D1a refresh must not emit Set-Cookie"
    );

    // 1c) PATCH `d1a_op` (attempting disable + demote) MUST return 500, roll back
    //     atomically so DB state remains `is_active = true, role = 'operator'`, and emit
    //     NO spurious `AuthzEvent::UserChanged` for the rolled-back mutation.
    let mut authz_rx = hub.subscribe_authz();
    let (st_bad_patch_u, _, bad_patch_u_body) = req_full(
        router,
        Method::PATCH,
        &format!("/admin/api/users/{}", d1a_op.id),
        Some(&jwt),
        &[("content-type", "application/json")],
        json!({ "is_active": false, "role": "user" }).to_string(),
    )
    .await;
    assert_eq!(
        st_bad_patch_u,
        StatusCode::INTERNAL_SERVER_ERROR,
        "D1a PATCH on BC user must return 500: {bad_patch_u_body}"
    );
    assert!(
        authz_rx.try_recv().is_err(),
        "rolled-back D1a user PATCH must not emit AuthzEvent"
    );
    let op_after_failed_patch = store
        .get_user_by_id(&d1a_op.id)
        .await
        .unwrap()
        .expect("d1a_op still exists");
    assert!(
        op_after_failed_patch.is_active && op_after_failed_patch.role == "operator",
        "D1a failed user PATCH must have rolled back completely, got active={} role={}",
        op_after_failed_patch.is_active,
        op_after_failed_patch.role
    );

    // SQLite-only extra check: out-of-range i64::MAX millisecond in `users.created_at`
    // (fails `try_into()` decoding) MUST ALSO roll back refresh & PATCH cleanly.
    if let Store::Sqlite(sq) = store {
        sqlx::query("UPDATE users SET created_at = ? WHERE id = ?")
            .bind(i64::MAX)
            .bind(&d1a_op.id)
            .execute(sq.write_pool())
            .await
            .unwrap();
        let (st_oor_ref, _, _) = req_full(
            router,
            Method::POST,
            "/admin/api/auth/refresh",
            None,
            &[("cookie", &op_refresh_cookie), ("x-cinder-csrf", "1")],
            String::new(),
        )
        .await;
        assert_eq!(st_oor_ref, StatusCode::INTERNAL_SERVER_ERROR);

        let (st_oor_patch, _, _) = req_full(
            router,
            Method::PATCH,
            &format!("/admin/api/users/{}", d1a_op.id),
            Some(&jwt),
            &[("content-type", "application/json")],
            json!({ "is_active": false, "role": "user" }).to_string(),
        )
        .await;
        assert_eq!(st_oor_patch, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            authz_rx.try_recv().is_err(),
            "rolled-back out-of-range SQLite PATCH must not emit AuthzEvent"
        );
        let (active_flag, role_raw): (i64, String) =
            sqlx::query_as("SELECT is_active, role FROM users WHERE id = ?")
                .bind(&d1a_op.id)
                .fetch_one(sq.read_pool())
                .await
                .unwrap();
        assert_eq!((active_flag, role_raw.as_str()), (1, "operator"));
    }

    // 1d) PATCH anomalous device `neg_pid` MUST return 500 and roll back alias/status changes.
    let (st_bad_patch_d, _, bad_patch_d_body) = req_full(
        router,
        Method::PATCH,
        &format!("/admin/api/devices/{neg_pid}"),
        Some(&jwt),
        &[("content-type", "application/json")],
        json!({ "alias": "should-rollback", "status": "blocked" }).to_string(),
    )
    .await;
    assert_eq!(
        st_bad_patch_d,
        StatusCode::INTERNAL_SERVER_ERROR,
        "D1a PATCH on BC device must return 500: {bad_patch_d_body}"
    );
    let neg_dev_after = store
        .get_device_by_peer_id(neg_pid)
        .await
        .unwrap()
        .expect("neg_pid device still exists");
    assert_ne!(
        neg_dev_after.alias.as_deref(),
        Some("should-rollback"),
        "D1a failed device PATCH must have rolled back alias"
    );
    assert_eq!(
        neg_dev_after.status, "approved",
        "D1a failed device PATCH must have rolled back status"
    );

    // 1e) Now repair `d1a_op.created_at` to a valid RFC 3339 timestamp: the EXACT same
    //     unconsumed `op_refresh_cookie` MUST still rotate cleanly with 200 OK!
    match store {
        Store::Sqlite(sq) => {
            sqlx::query("UPDATE users SET created_at = ? WHERE id = ?")
                .bind(1_735_689_600_000_i64)
                .bind(&d1a_op.id)
                .execute(sq.write_pool())
                .await
                .unwrap();
        }
        Store::Postgres(pg) => {
            let op_uid = uuid::Uuid::parse_str(&d1a_op.id).unwrap();
            sqlx::query(
                "UPDATE users SET created_at = '2025-01-01 00:00:00+00'::timestamptz WHERE id = $1",
            )
            .bind(op_uid)
            .execute(pg.pool())
            .await
            .unwrap();
        }
    }
    let (st_recovered_ref, _, recovered_ref_body) = req_full(
        router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("cookie", &op_refresh_cookie), ("x-cinder-csrf", "1")],
        String::new(),
    )
    .await;
    assert_eq!(
        st_recovered_ref,
        StatusCode::OK,
        "unconsumed refresh cookie must still succeed after timestamp repair: {recovered_ref_body}"
    );

    // 1f) Once repaired, PATCH succeeds 200 OK, persists disable/demote, AND emits `UserChanged`
    //     immediately for live SSE enforcement.
    let (st_ok_patch, _, ok_patch_body) = req_full(
        router,
        Method::PATCH,
        &format!("/admin/api/users/{}", d1a_op.id),
        Some(&jwt),
        &[("content-type", "application/json")],
        json!({ "is_active": false, "role": "user" }).to_string(),
    )
    .await;
    assert_eq!(
        st_ok_patch,
        StatusCode::OK,
        "repaired user PATCH must succeed: {ok_patch_body}"
    );
    match authz_rx.try_recv().expect("UserChanged emitted on commit") {
        cinder_core::AuthzEvent::UserChanged {
            user_id,
            is_active,
            role,
            ..
        } => {
            assert_eq!(user_id, d1a_op.id);
            assert!(!is_active);
            assert_eq!(role, "user");
        }
        other => panic!("expected UserChanged, got {other:?}"),
    }
}

#[tokio::test]
async fn sqlite_d1_anomalous_historical_timestamps_fail_cleanly_without_panic_or_1970() {
    let (_tmp, store, hub, router) = setup_admin_env().await;
    verify_d1_anomalous_historical_timestamps(&store, &hub, &router).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_d1_anomalous_historical_timestamps_fail_cleanly_without_panic_or_1970() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!(
                "CI requires CINDER_TEST_POSTGRES_URL so postgres_d1_anomalous_historical_timestamps never skips"
            );
        }
        eprintln!(
            "skipping postgres_d1_anomalous_historical_timestamps: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };
    let test_schema = format!("cinder_d1_{}", uuid::Uuid::now_v7().simple());
    let key = MasterKey::generate();
    let admin_store = Store::connect_postgres(&base_pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect PG admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated D1 schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{test_schema}");
    let store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect PG D1 store");
    store.migrate().await.expect("migrate PG D1 schema");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("init PG canary");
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

    verify_d1_anomalous_historical_timestamps(&store, &hub, &router).await;
    eprintln!("[PG16 D1 ANOMALOUS TIMESTAMPS] PASS on isolated schema {test_schema}");

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated D1 schema");
    admin_store.close().await;
}

/// Shared dual-engine P2-2 regression suite:
/// - Typed Settings whitelist & internal-key isolation (`403`/`400` whole-batch fail-closed + atomic audit)
/// - Tiered password policy, self-service change-password (all 3 roles, wrong current, same pw, CAS, OIDC-only)
/// - Forced first-login password rotation (Web challenge contract, replay/purpose/expiry, Client 403 w/ & w/o PUBLIC_WEB_URL)
/// - Admin `reset-password` temporary generator & refresh revocation on `must_change_password`
/// - Active SSE DB revalidation catching out-of-process CLI password resets on idle & active streams
async fn verify_p2_2_settings_password_rotation_and_sse_revalidation(
    store: &Store,
    key: &MasterKey,
) {
    use cinder_core::{hash_token_sha256, validate_public_web_url};
    use cinder_store::{AuthChallengePurpose, CreateAuthChallengeInput, StoreError};
    use futures_util::StreamExt;
    use time::{Duration as TimeDuration, OffsetDateTime};

    async fn req_json(
        router: &axum::Router,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: String,
    ) -> (StatusCode, HeaderMap, Value) {
        let (st, hdrs, raw) = req_full(router, method, uri, bearer, extra_headers, body).await;
        let parsed = serde_json::from_str(&raw).unwrap_or(Value::Null);
        (st, hdrs, parsed)
    }

    // 0. Validate CINDER_PUBLIC_WEB_URL rules
    assert_eq!(
        validate_public_web_url("https://rd.example.com/").unwrap(),
        "https://rd.example.com"
    );
    assert_eq!(
        validate_public_web_url("http://127.0.0.1:21114/").unwrap(),
        "http://127.0.0.1:21114"
    );
    assert!(validate_public_web_url("http://rd.example.com").is_err());
    assert!(validate_public_web_url("https://user:pass@rd.example.com").is_err());
    assert!(validate_public_web_url("https://rd.example.com?x=1").is_err());

    // 1. Fresh DB bootstrap rejects weak password without writing completion marker
    assert!(matches!(
        store.ensure_bootstrap_admin("boot_admin", "password").await,
        Err(StoreError::Core(cinder_core::CoreError::Validation(_)))
    ));
    assert_eq!(store.count_users().await.unwrap(), 0);
    assert!(
        store
            .get_system_setting("auth.bootstrap_admin_completed")
            .await
            .unwrap()
            .is_none()
    );

    // Valid bootstrap succeeds, and subsequent bootstrap with weak password skips cleanly
    let boot = store
        .ensure_bootstrap_admin("admin", "BootKey!2026")
        .await
        .unwrap()
        .expect("fresh bootstrap must create admin");
    assert_eq!(boot.role, "admin");
    assert!(!boot.must_change_password);
    assert!(boot.password_changed_at.is_some());
    assert!(
        store
            .ensure_bootstrap_admin("admin", "weak")
            .await
            .unwrap()
            .is_none(),
        "already-initialized DB must skip bootstrap even if env has weak password"
    );

    // Create operator + regular user + pure OIDC user (password_hash = None)
    let _op = store
        .create_user(CreateUserInput {
            username: "op1".to_owned(),
            email: Some("op1@example.com".to_owned()),
            display_name: Some("Op 1".to_owned()),
            password_hash: Some(hash_password("OpPass!2026").unwrap()),
            role: "operator".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let _user = store
        .create_user(CreateUserInput {
            username: "user1".to_owned(),
            email: Some("user1@example.com".to_owned()),
            display_name: Some("User 1".to_owned()),
            password_hash: Some(hash_password("UserPass!2026").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let oidc_only = store
        .create_user(CreateUserInput {
            username: "oidc_user".to_owned(),
            email: Some("oidc@example.com".to_owned()),
            display_name: Some("OIDC User".to_owned()),
            password_hash: None,
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Build two routers sharing store: one WITHOUT public_web_url and one WITH public_web_url
    let hub = Arc::new(RuntimeHub::new());
    let mut state_no_url = ApiState::new(
        ApiConfig::default(),
        store.clone(),
        Arc::clone(&hub),
        key.admin_jwt_signer().unwrap(),
        Duration::from_secs(90),
        ServerSetupInfo::default(),
        CancellationToken::new(),
    );
    state_no_url.sse_revalidation_interval = Duration::from_millis(120);
    state_no_url.sse_revalidation_timeout = Duration::from_millis(500);
    state_no_url.sse_revalidation_min_gap = Duration::from_millis(80);
    let router = build_router(state_no_url);

    let state_with_url = ApiState::new(
        ApiConfig {
            public_web_url: Some("https://rd.example.com".to_owned()),
            ..ApiConfig::default()
        },
        store.clone(),
        Arc::clone(&hub),
        key.admin_jwt_signer().unwrap(),
        Duration::from_secs(90),
        ServerSetupInfo::default(),
        CancellationToken::new(),
    );
    let router_with_url = build_router(state_with_url);

    // Login as admin, operator, user
    let (st_adm, _hdrs_adm, body_adm) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({ "username": "admin", "password": "BootKey!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_adm, StatusCode::OK);
    let admin_jwt = body_adm["access_token"].as_str().unwrap().to_owned();

    let (st_op, _, body_op) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({ "username": "op1", "password": "OpPass!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_op, StatusCode::OK);
    let op_jwt = body_op["access_token"].as_str().unwrap().to_owned();

    let (st_u, hdrs_u, body_u) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({ "username": "user1", "password": "UserPass!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_u, StatusCode::OK);
    let user_jwt = body_u["access_token"].as_str().unwrap().to_owned();
    let user_cookie = extract_cookie_pair(&hdrs_u);

    // 2. Typed Settings RBAC & internal-key isolation
    let (st_op_get, _, _) = req_json(
        &router,
        Method::GET,
        "/admin/api/settings",
        Some(&op_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st_op_get, StatusCode::FORBIDDEN);
    let (st_u_patch, _, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/settings",
        Some(&user_jwt),
        &[],
        json!({ "auth.password_policy": { "min_length": 10, "max_length": 128, "min_char_classes": 2, "forbid_username": true, "reject_common_passwords": true } }).to_string(),
    )
    .await;
    assert_eq!(st_u_patch, StatusCode::FORBIDDEN);

    // Internal keys MUST be rejected 403 even when bundled with a valid key (whole batch fails closed)
    for internal_key in [
        "security.master_key_canary",
        "authz.device_identity_version",
        "auth.bootstrap_admin_completed",
    ] {
        let (st_int, _, _) = req_json(
            &router,
            Method::PATCH,
            "/admin/api/settings",
            Some(&admin_jwt),
            &[],
            json!({
                "auth.password_policy": { "min_length": 12, "max_length": 128, "min_char_classes": 3, "forbid_username": true, "reject_common_passwords": true },
                internal_key: "tampered"
            })
            .to_string(),
        )
        .await;
        assert_eq!(
            st_int,
            StatusCode::FORBIDDEN,
            "internal key {internal_key} must return 403"
        );
    }
    // Verify valid key from rejected mixed batch was NOT written
    let (st_get_set, _, set_body) = req_json(
        &router,
        Method::GET,
        "/admin/api/settings",
        Some(&admin_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st_get_set, StatusCode::OK);
    assert_eq!(set_body["auth.password_policy"]["min_length"], 8);

    // Unknown key & invalid bounds return 400
    let (st_unk, _, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        &[],
        json!({ "unknown.key": 123 }).to_string(),
    )
    .await;
    assert_eq!(st_unk, StatusCode::BAD_REQUEST);
    let (st_bad_pol, _, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        &[],
        json!({ "auth.password_policy": { "min_length": 7, "max_length": 128, "min_char_classes": 2, "forbid_username": true, "reject_common_passwords": true } }).to_string(),
    )
    .await;
    assert_eq!(st_bad_pol, StatusCode::BAD_REQUEST);

    // Valid PATCH persists policy + writes `settings.updated` audit in the same tx
    let (st_ok_pol, _, pol_body) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        &[],
        json!({ "auth.password_policy": { "min_length": 10, "max_length": 128, "min_char_classes": 3, "forbid_username": true, "reject_common_passwords": true } }).to_string(),
    )
    .await;
    assert_eq!(st_ok_pol, StatusCode::OK);
    assert_eq!(pol_body["auth.password_policy"]["min_length"], 10);
    assert_eq!(pol_body["auth.password_policy"]["min_char_classes"], 3);
    let audits = store
        .list_security_audits(Some("settings.updated"), 10)
        .await
        .unwrap();
    assert!(
        !audits.is_empty(),
        "PATCH /settings must atomically record settings.updated audit"
    );

    // 3. Self-service password change (regular user): wrong current -> 400; same pw -> 400; weak -> 400; valid -> 200 + revokes old tokens
    let (st_client_pre, _, client_pre) = req_json(
        &router,
        Method::POST,
        "/api/login",
        None,
        &[],
        json!({ "username": "user1", "password": "UserPass!2026", "id": "880000011" }).to_string(),
    )
    .await;
    assert_eq!(st_client_pre, StatusCode::OK);
    let old_client_bearer = client_pre["access_token"].as_str().unwrap().to_owned();

    let (st_wrong_cur, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/change-password",
        Some(&user_jwt),
        &[],
        json!({ "current_password": "WrongPassword!1", "new_password": "NewUserPass!99" })
            .to_string(),
    )
    .await;
    assert_eq!(st_wrong_cur, StatusCode::BAD_REQUEST);

    let (st_same_pw, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/change-password",
        Some(&user_jwt),
        &[],
        json!({ "current_password": "UserPass!2026", "new_password": "UserPass!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_same_pw, StatusCode::BAD_REQUEST);

    // Violates active 10-char / 3-class policy
    let (st_weak_pw, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/change-password",
        Some(&user_jwt),
        &[],
        json!({ "current_password": "UserPass!2026", "new_password": "short123A" }).to_string(),
    )
    .await;
    assert_eq!(st_weak_pw, StatusCode::BAD_REQUEST);

    // Valid self-service change succeeds and revokes old JWT, old refresh cookie, and old client bearer!
    let (st_chg, hdrs_chg, body_chg) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/change-password",
        Some(&user_jwt),
        &[],
        json!({ "current_password": "UserPass!2026", "new_password": "BrandNewKey!2026" })
            .to_string(),
    )
    .await;
    assert_eq!(st_chg, StatusCode::OK);
    assert_eq!(body_chg["kind"], "authenticated");
    let new_user_jwt = body_chg["access_token"].as_str().unwrap().to_owned();
    assert!(
        hdrs_chg.get(header::SET_COOKIE).is_some(),
        "must issue new refresh cookie"
    );

    // Old JWT, old refresh cookie, and old client bearer MUST all be rejected 401
    let (st_old_jwt, _, _) = req_json(
        &router,
        Method::GET,
        "/admin/api/auth/me",
        Some(&user_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st_old_jwt, StatusCode::UNAUTHORIZED);
    let (st_old_ref, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("cookie", &user_cookie), ("x-cinder-csrf", "1")],
        String::new(),
    )
    .await;
    assert_eq!(st_old_ref, StatusCode::UNAUTHORIZED);
    let (st_old_cli, _, _) = req_json(
        &router,
        Method::POST,
        "/api/currentUser",
        Some(&old_client_bearer),
        &[],
        json!({ "id": "880000011" }).to_string(),
    )
    .await;
    assert_eq!(st_old_cli, StatusCode::UNAUTHORIZED);

    // New JWT works immediately
    let (st_new_me, _, me_body) = req_json(
        &router,
        Method::GET,
        "/admin/api/auth/me",
        Some(&new_user_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st_new_me, StatusCode::OK);
    assert_eq!(me_body["must_change_password"], false);
    assert!(me_body["password_changed_at"].as_str().is_some());

    // Pure OIDC account cannot call change-password (returns 400)
    let (_, oidc_fid) = store
        .create_admin_refresh_token(
            &oidc_only.id,
            oidc_only.token_version,
            "p1-13-oidc-only-rt-hash",
            None,
            OffsetDateTime::now_utc() + time::Duration::hours(1),
            None,
        )
        .await
        .unwrap();
    let oidc_jwt = key
        .admin_jwt_signer()
        .unwrap()
        .sign(&cinder_core::AdminJwtClaims {
            sub: oidc_only.id.clone(),
            username: oidc_only.username.clone(),
            role: oidc_only.role.clone(),
            tv: oidc_only.token_version,
            iat: OffsetDateTime::now_utc().unix_timestamp(),
            exp: OffsetDateTime::now_utc().unix_timestamp() + 900,
            oid: None,
            fid: Some(oidc_fid),
        })
        .unwrap();
    let (st_oidc_chg, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/change-password",
        Some(&oidc_jwt),
        &[],
        json!({ "current_password": "anything", "new_password": "LongEnough!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_oidc_chg, StatusCode::BAD_REQUEST);

    // 4. Forced first-login password rotation (Admin create defaults must_change_password=true)
    let (st_create_temp, _, created_temp) = req_json(
        &router,
        Method::POST,
        "/admin/api/users",
        Some(&admin_jwt),
        &[],
        json!({
            "username": "newbie",
            "password": "kestrelm",
            "role": "user"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_create_temp, StatusCode::CREATED);
    assert_eq!(created_temp["must_change_password"], true);
    assert!(created_temp["password_changed_at"].is_null());
    let newbie_id = created_temp["id"].as_str().unwrap().to_owned();

    // Client login MUST return 403 WITHOUT URL when PUBLIC_WEB_URL is unset, and WITH URL when set
    let (st_cli_no_url, _, body_cli_no_url) = req_json(
        &router,
        Method::POST,
        "/api/login",
        None,
        &[],
        json!({ "username": "newbie", "password": "kestrelm", "id": "880000022" }).to_string(),
    )
    .await;
    assert_eq!(st_cli_no_url, StatusCode::FORBIDDEN);
    assert!(!body_cli_no_url["error"].as_str().unwrap().contains("http"));

    let (st_cli_url, _, body_cli_url) = req_json(
        &router_with_url,
        Method::POST,
        "/api/login",
        None,
        &[],
        json!({ "username": "newbie", "password": "kestrelm", "id": "880000022" }).to_string(),
    )
    .await;
    assert_eq!(st_cli_url, StatusCode::FORBIDDEN);
    assert!(
        body_cli_url["error"]
            .as_str()
            .unwrap()
            .contains("https://rd.example.com/login")
    );

    // Web login issues opaque challenge token (NO cookie, NO JWT)
    let (st_web_ch1, hdrs_ch1, body_ch1) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({ "username": "newbie", "password": "kestrelm" }).to_string(),
    )
    .await;
    assert_eq!(st_web_ch1, StatusCode::OK);
    assert_eq!(body_ch1["kind"], "password_change_required");
    assert!(hdrs_ch1.get(header::SET_COOKIE).is_none());
    let ch1 = body_ch1["challenge_token"].as_str().unwrap().to_owned();

    // Mint a sibling challenge BEFORE completion to verify it gets invalidated upon completion
    let (_, _, body_ch2) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({ "username": "newbie", "password": "kestrelm" }).to_string(),
    )
    .await;
    let ch2 = body_ch2["challenge_token"].as_str().unwrap().to_owned();

    // Wrong-purpose challenge (`web_mfa`) and expired challenge MUST be rejected 401
    let mfa_raw = "wrong-purpose-challenge-token";
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebMfa,
            token_hash: hash_token_sha256(mfa_raw),
            user_id: newbie_id.clone(),
            expected_token_version: 1,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .unwrap();
    let (st_wrong_purp, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/complete-password-change",
        None,
        &[],
        json!({ "challenge_token": mfa_raw, "new_password": "StrongNewbie!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_wrong_purp, StatusCode::UNAUTHORIZED);

    let exp_raw = "expired-challenge-token";
    store
        .create_auth_challenge(CreateAuthChallengeInput {
            purpose: AuthChallengePurpose::WebForcePwChange,
            token_hash: hash_token_sha256(exp_raw),
            user_id: newbie_id.clone(),
            expected_token_version: 1,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            expires_at: OffsetDateTime::now_utc() - TimeDuration::seconds(5),
        })
        .await
        .unwrap();
    let (st_exp_ch, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/complete-password-change",
        None,
        &[],
        json!({ "challenge_token": exp_raw, "new_password": "StrongNewbie!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_exp_ch, StatusCode::UNAUTHORIZED);

    // Same password or weak password fails 400 WITHOUT consuming ch1
    let (st_ch_weak, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/complete-password-change",
        None,
        &[],
        json!({ "challenge_token": ch1, "new_password": "kestrelm" }).to_string(),
    )
    .await;
    assert_eq!(st_ch_weak, StatusCode::BAD_REQUEST);

    // Valid completion succeeds 200 and sets cookie + clears must_change_password
    let (st_comp, hdrs_comp, body_comp) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/complete-password-change",
        None,
        &[],
        json!({ "challenge_token": ch1, "new_password": "StrongPass!2026" }).to_string(),
    )
    .await;
    assert_eq!(st_comp, StatusCode::OK);
    assert_eq!(body_comp["kind"], "authenticated");
    assert_eq!(body_comp["user"]["must_change_password"], false);
    assert!(body_comp["user"]["password_changed_at"].as_str().is_some());
    let newbie_cookie = extract_cookie_pair(&hdrs_comp);

    // Replaying ch1 OR sibling ch2 MUST fail 401
    for replay in [&ch1, &ch2] {
        let (st_rep, _, _) = req_json(
            &router,
            Method::POST,
            "/admin/api/auth/complete-password-change",
            None,
            &[],
            json!({ "challenge_token": replay, "new_password": "AnotherStrong!2026" }).to_string(),
        )
        .await;
        assert_eq!(st_rep, StatusCode::UNAUTHORIZED);
    }

    // Client login now succeeds 200 with new password
    let (st_cli_ok, _, _) = req_json(
        &router,
        Method::POST,
        "/api/login",
        None,
        &[],
        json!({ "username": "newbie", "password": "StrongPass!2026", "id": "880000022" })
            .to_string(),
    )
    .await;
    assert_eq!(st_cli_ok, StatusCode::OK);

    // 5. Admin reset-password generates 8-char temporary password, flips must_change_password=true, revokes cookie
    let (st_rst, _, body_rst) = req_json(
        &router,
        Method::POST,
        &format!("/admin/api/users/{newbie_id}/reset-password"),
        Some(&admin_jwt),
        &[],
        json!({ "generate_temporary": true }).to_string(),
    )
    .await;
    assert_eq!(st_rst, StatusCode::OK);
    let temp_pw = body_rst["temporary_password"]
        .as_str()
        .expect("generated temp password");
    assert_eq!(temp_pw.chars().count(), 8);
    assert_eq!(body_rst["user"]["must_change_password"], true);
    assert!(body_rst["user"]["password_changed_at"].is_null());

    // Old refresh cookie MUST fail 401 after reset
    let (st_ref_after_rst, _, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[("cookie", &newbie_cookie), ("x-cinder-csrf", "1")],
        String::new(),
    )
    .await;
    assert_eq!(st_ref_after_rst, StatusCode::UNAUTHORIZED);

    // 6. Active SSE DB revalidation catches out-of-process CLI password reset (idle stream + active stream)
    let (st_t1, _, body_t1) = req_json(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&op_jwt),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st_t1, StatusCode::OK);
    let ticket1 = body_t1["ticket"].as_str().unwrap();
    let sse_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/api/events?ticket={ticket1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_stream = sse_resp.into_body().into_data_stream();

    // Read initial `hello` frame
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("hello frame timeout")
        .expect("hello frame present")
        .unwrap();
    assert!(
        std::str::from_utf8(&first_chunk)
            .unwrap()
            .contains("event: hello")
    );

    // Read one idle keepalive proving the periodic DB check is active and passes while valid
    let keepalive_chunk = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("keepalive timeout")
        .expect("keepalive present")
        .unwrap();
    assert!(
        std::str::from_utf8(&keepalive_chunk)
            .unwrap()
            .contains("keepalive")
    );

    // Out-of-process CLI password reset on `op1` (directly via Store, ZERO in-process AuthzEvent emitted!)
    let op_user = store.get_user_by_username("op1").await.unwrap().unwrap();
    let cli_hash = hash_password("CliResetOp!2026").unwrap();
    store
        .reset_user_password_admin(&op_user.id, &cli_hash, false, None)
        .await
        .unwrap();

    // Idle SSE stream MUST close promptly on the next periodic revalidation tick!
    let closed_idle = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match sse_stream.next().await {
                None => break true,
                Some(Ok(bytes)) => {
                    let s = std::str::from_utf8(&bytes).unwrap_or("");
                    assert!(
                        !s.contains("event: presence"),
                        "idle revoked stream must never emit business frames: {s}"
                    );
                }
                Some(Err(_)) => break true,
            }
        }
    })
    .await
    .expect("idle SSE stream must close promptly after out-of-process CLI password reset");
    assert!(closed_idle);
}

#[tokio::test]
async fn sqlite_p2_2_settings_password_rotation_and_sse_revalidation() {
    let file = NamedTempFile::new().unwrap();
    let key = MasterKey::generate();
    let store = Store::connect_sqlite_file(file.path(), key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();

    verify_p2_2_settings_password_rotation_and_sse_revalidation(&store, &key).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_p2_2_settings_password_rotation_and_sse_revalidation() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!("CI requires CINDER_TEST_POSTGRES_URL for postgres_p2_2 test");
        }
        eprintln!(
            "skipping postgres_p2_2_settings_password_rotation_and_sse_revalidation: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };

    let test_schema = format!("cinder_p2_2_{}", uuid::Uuid::now_v7().simple());
    let key = MasterKey::generate();
    let admin_store = Store::connect_postgres(&base_pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect PG admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated P2-2 schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{test_schema}");
    let store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect isolated P2-2 PG store");
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();

    verify_p2_2_settings_password_rotation_and_sse_revalidation(&store, &key).await;

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated P2-2 schema");
    admin_store.close().await;
}

// ---------------------------------------------------------------------------
// P2-3: Admission Settings, Live Relay Kick RBAC, Single-Winner Concurrency,
// Natural Close Winner, and Audit Write Failure Degradation (SQLite + PG16)
// ---------------------------------------------------------------------------

async fn verify_p2_3_admission_settings_and_live_kick(store: &Store, key: &MasterKey) {
    use cinder_core::{AttemptId, RelayTicket, RuntimeEvent};

    async fn req_json(
        router: &axum::Router,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let raw = body.map(|v| v.to_string()).unwrap_or_default();
        let (st, _, text) = req_full(router, method, uri, bearer, &[], raw).await;
        let parsed = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        (st, parsed)
    }

    let hub = Arc::new(RuntimeHub::new());
    let state = ApiState::new(
        ApiConfig::default(),
        store.clone(),
        Arc::clone(&hub),
        key.admin_jwt_signer().unwrap(),
        Duration::from_secs(90),
        ServerSetupInfo::default(),
        CancellationToken::new(),
    );
    let app = build_router(state);

    let admin_pw = "BootKey!2026";
    let op_pw = "OpKickKey!2026";
    let user_pw = "UserKey!2026";

    store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: None,
            display_name: Some("Admin".to_owned()),
            password_hash: Some(hash_password(admin_pw).unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    store
        .create_user(CreateUserInput {
            username: "op_kick".to_owned(),
            email: None,
            display_name: Some("Operator".to_owned()),
            password_hash: Some(hash_password(op_pw).unwrap()),
            role: "operator".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    store
        .create_user(CreateUserInput {
            username: "regular_u".to_owned(),
            email: None,
            display_name: Some("Regular".to_owned()),
            password_hash: Some(hash_password(user_pw).unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let (st, admin_login) = req_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some(json!({ "username": "admin", "password": admin_pw })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_jwt = admin_login["access_token"].as_str().unwrap().to_owned();

    let (st, op_login) = req_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some(json!({ "username": "op_kick", "password": op_pw })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let op_jwt = op_login["access_token"].as_str().unwrap().to_owned();

    let (st, user_login) = req_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some(json!({ "username": "regular_u", "password": user_pw })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let user_jwt = user_login["access_token"].as_str().unwrap().to_owned();

    // 1. Admission Settings GET/PATCH + validation + SystemPolicyChanged epoch bump
    let (st, settings) = req_json(
        &app,
        Method::GET,
        "/admin/api/settings",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(settings["admission.policy_mode"], "open");
    assert_eq!(settings["admission.default_device_status"], "approved");

    let (st, _) = req_json(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        Some(json!({ "admission.policy_mode": "invalid_mode" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = req_json(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        Some(json!({ "admission.default_device_status": "blocked" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let epoch_before = hub.policy_epoch();
    let (st, updated_settings) = req_json(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&admin_jwt),
        Some(json!({
            "admission.policy_mode": "strict_acl",
            "admission.default_device_status": "pending",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated_settings["admission.policy_mode"], "strict_acl");
    assert_eq!(
        updated_settings["admission.default_device_status"],
        "pending"
    );
    assert!(
        hub.policy_epoch() > epoch_before,
        "PATCH admission policy must bump hub policy_epoch"
    );

    // Helper to spawn a live duplex relay pump registered on `hub`
    let spawn_live_session = |hub: Arc<RuntimeHub>, relay_uuid: &str, target: &str| {
        let now = std::time::Instant::now();
        let ticket = RelayTicket {
            relay_uuid: relay_uuid.to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: Some("100001".to_owned()),
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54001)),
            target_peer_id: target.to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: hub.policy_epoch(),
            cancel: tokio_util::sync::CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: cinder_core::RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        let parent_cancel = tokio_util::sync::CancellationToken::new();
        let guard = hub.register_relay_session(&ticket, &parent_cancel);
        let sid = guard.session_id();
        let (client_a, server_a) = tokio::io::duplex(4096);
        let (client_b, server_b) = tokio::io::duplex(4096);
        let cancel = guard.cancel_token().clone();
        let task = tokio::spawn(async move {
            let (mut ra, mut wa) = tokio::io::split(server_a);
            let (mut rb, mut wb) = tokio::io::split(server_b);
            let mut ba = [0u8; 256];
            let mut bb = [0u8; 256];
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = tokio::io::AsyncReadExt::read(&mut ra, &mut ba) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = tokio::io::AsyncWriteExt::write_all(&mut wb, &ba[..n]).await;
                            }
                        }
                    }
                    res = tokio::io::AsyncReadExt::read(&mut rb, &mut bb) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = tokio::io::AsyncWriteExt::write_all(&mut wa, &bb[..n]).await;
                            }
                        }
                    }
                }
            }
            drop(guard);
        });
        (sid, client_a, client_b, task)
    };

    // 2. Active session visible with `can_kick: true`, RBAC enforces `user -> 403`,
    //    concurrent double Kick has exact single winner (1x 200 + 1x 404), 1 audit, EOF < 500ms!
    let mut event_rx = hub.subscribe();
    let (sid1, mut leg_a1, mut leg_b1, task1) =
        spawn_live_session(Arc::clone(&hub), "kick-race-1", "200001");

    let (st, list_body) = req_json(
        &app,
        Method::GET,
        "/admin/api/sessions",
        Some(&op_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_body["total"], 1);
    assert_eq!(list_body["data"][0]["can_kick"], true);

    // Regular user MUST get 403 Forbidden
    let (st, _) = req_json(
        &app,
        Method::POST,
        &format!("/admin/api/sessions/{sid1}/kick"),
        Some(&user_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Invalid UUID -> 400 Bad Request
    let (st, _) = req_json(
        &app,
        Method::POST,
        "/admin/api/sessions/not-a-uuid/kick",
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Concurrent double Kick (admin vs operator)
    let t_kick_start = std::time::Instant::now();
    let path1 = format!("/admin/api/sessions/{sid1}/kick");
    let (res_a, res_b) = tokio::join!(
        req_json(&app, Method::POST, &path1, Some(&admin_jwt), None),
        req_json(&app, Method::POST, &path1, Some(&op_jwt), None),
    );
    let statuses = [res_a.0, res_b.0];
    assert!(
        (statuses[0] == StatusCode::OK && statuses[1] == StatusCode::NOT_FOUND)
            || (statuses[0] == StatusCode::NOT_FOUND && statuses[1] == StatusCode::OK),
        "concurrent double kick must have exact single winner (200 + 404), got {statuses:?}"
    );
    let winner_body = if res_a.0 == StatusCode::OK {
        res_a.1
    } else {
        res_b.1
    };
    assert_eq!(winner_body["kicked"], true);
    assert_eq!(winner_body["audit_recorded"], true);

    // Both duplex legs MUST observe EOF well within 500ms!
    let mut buf_a = [0u8; 16];
    let mut buf_b = [0u8; 16];
    let n_a = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut leg_a1, &mut buf_a),
    )
    .await
    .expect("leg A EOF within 500ms")
    .unwrap();
    let n_b = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut leg_b1, &mut buf_b),
    )
    .await
    .expect("leg B EOF within 500ms")
    .unwrap();
    assert_eq!(n_a, 0);
    assert_eq!(n_b, 0);
    assert!(t_kick_start.elapsed() < Duration::from_millis(500));
    task1.await.unwrap();

    // Verify `SessionClosed.kicked == true` and exactly 1 `session.kicked` security audit row
    let mut saw_closed_kicked = false;
    while let Ok(ev) = event_rx.try_recv() {
        if let RuntimeEvent::SessionClosed {
            session_id, kicked, ..
        } = ev.event
            && session_id == sid1
        {
            assert!(
                kicked,
                "kicked session MUST emit SessionClosed.kicked == true"
            );
            saw_closed_kicked = true;
        }
    }
    assert!(saw_closed_kicked);
    let kick_audits = store
        .list_security_audits(Some("session.kicked"), 50)
        .await
        .unwrap();
    assert_eq!(
        kick_audits.len(),
        1,
        "concurrent double kick MUST record exactly 1 session.kicked audit"
    );

    // 3. Natural close wins -> subsequent Kick returns 404, SessionClosed.kicked == false, 0 new audits
    let (sid2, leg_a2, leg_b2, task2) =
        spawn_live_session(Arc::clone(&hub), "natural-close-2", "200002");
    drop(leg_a2);
    drop(leg_b2);
    task2.await.unwrap();

    let (st, _) = req_json(
        &app,
        Method::POST,
        &format!("/admin/api/sessions/{sid2}/kick"),
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let mut saw_natural_closed = false;
    while let Ok(ev) = event_rx.try_recv() {
        if let RuntimeEvent::SessionClosed {
            session_id, kicked, ..
        } = ev.event
            && session_id == sid2
        {
            assert!(
                !kicked,
                "natural close MUST emit SessionClosed.kicked == false"
            );
            saw_natural_closed = true;
        }
    }
    assert!(saw_natural_closed);
    let kick_audits2 = store
        .list_security_audits(Some("session.kicked"), 50)
        .await
        .unwrap();
    assert_eq!(kick_audits2.len(), 1);

    // 4. Audit DB write failure degradation: Kick STILL cancels relay (< 500ms EOF),
    //    returns 200 { kicked: true, audit_recorded: false }, 0 additional audit rows,
    //    and SessionClosed.kicked == true!
    match store {
        Store::Sqlite(sq) => {
            sqlx::query(
                "CREATE TRIGGER fail_kick_audit
                 BEFORE INSERT ON security_audit_logs
                 WHEN NEW.event_type = 'session.kicked'
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated audit failure');
                 END;",
            )
            .execute(sq.write_pool())
            .await
            .unwrap();
        }
        Store::Postgres(pg) => {
            sqlx::query(
                "CREATE OR REPLACE FUNCTION fail_kick_audit_fn() RETURNS trigger AS $$
                 BEGIN
                     IF NEW.event_type = 'session.kicked' THEN
                         RAISE EXCEPTION 'simulated audit failure';
                     END IF;
                     RETURN NEW;
                 END;
                 $$ LANGUAGE plpgsql;",
            )
            .execute(pg.pool())
            .await
            .unwrap();
            sqlx::query(
                "CREATE TRIGGER fail_kick_audit
                 BEFORE INSERT ON security_audit_logs
                 FOR EACH ROW EXECUTE FUNCTION fail_kick_audit_fn();",
            )
            .execute(pg.pool())
            .await
            .unwrap();
        }
    }

    let (sid3, mut leg_a3, mut leg_b3, task3) =
        spawn_live_session(Arc::clone(&hub), "kick-audit-fail-3", "200003");
    let (st, fail_body) = req_json(
        &app,
        Method::POST,
        &format!("/admin/api/sessions/{sid3}/kick"),
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fail_body["kicked"], true);
    assert_eq!(fail_body["audit_recorded"], false);

    // Relay legs MUST still close immediately (< 500ms)!
    let n_a3 = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut leg_a3, &mut buf_a),
    )
    .await
    .expect("degraded kick leg A EOF within 500ms")
    .unwrap();
    let n_b3 = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut leg_b3, &mut buf_b),
    )
    .await
    .expect("degraded kick leg B EOF within 500ms")
    .unwrap();
    assert_eq!(n_a3, 0);
    assert_eq!(n_b3, 0);
    task3.await.unwrap();

    let mut saw_degraded_kicked = false;
    while let Ok(ev) = event_rx.try_recv() {
        if let RuntimeEvent::SessionClosed {
            session_id, kicked, ..
        } = ev.event
            && session_id == sid3
        {
            assert!(
                kicked,
                "audit-degraded kick MUST still emit SessionClosed.kicked == true"
            );
            saw_degraded_kicked = true;
        }
    }
    assert!(saw_degraded_kicked);
    let kick_audits3 = store
        .list_security_audits(Some("session.kicked"), 50)
        .await
        .unwrap();
    assert_eq!(
        kick_audits3.len(),
        1,
        "audit failure trigger must produce zero extra session.kicked rows"
    );
}

#[tokio::test]
async fn sqlite_p2_3_admission_settings_and_live_kick_audit_contracts() {
    let file = NamedTempFile::new().unwrap();
    let key = MasterKey::generate();
    let store = Store::connect_sqlite_file(file.path(), key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();

    verify_p2_3_admission_settings_and_live_kick(&store, &key).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_p2_3_admission_settings_and_live_kick_audit_contracts() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!("CI requires CINDER_TEST_POSTGRES_URL for postgres_p2_3 test");
        }
        eprintln!(
            "skipping postgres_p2_3_admission_settings_and_live_kick_audit_contracts: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };

    let test_schema = format!("cinder_p2_3_{}", uuid::Uuid::now_v7().simple());
    let key = MasterKey::generate();
    let admin_store = Store::connect_postgres(&base_pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect PG admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated P2-3 schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{test_schema}");
    let store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect isolated P2-3 PG store");
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();

    verify_p2_3_admission_settings_and_live_kick(&store, &key).await;

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated P2-3 schema");
    admin_store.close().await;
}

#[tokio::test]
async fn r4_p1_01_setup_endpoint_surfaces_stun_mode_and_servers() {
    for (mode, servers, expected_mode) in [
        (
            cinder_core::StunMode::Builtin,
            vec!["stun:rd.example.com:21116".to_owned()],
            "builtin",
        ),
        (cinder_core::StunMode::Disabled, vec![], "disabled"),
        (
            cinder_core::StunMode::Custom,
            vec![
                "stun:turn.corp.internal:3478".to_owned(),
                "turn:turn.corp.internal:3478".to_owned(),
            ],
            "custom",
        ),
    ] {
        let tmp = NamedTempFile::new().unwrap();
        let key = MasterKey::generate();
        let store = Store::connect_sqlite_file(tmp.path(), key.db_envelope().unwrap())
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let hub = Arc::new(RuntimeHub::new());
        let jwt = key.admin_jwt_signer().unwrap();
        store
            .create_user(CreateUserInput {
                username: "setup_admin".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(hash_password("SetupTestPass123!").unwrap()),
                role: "admin".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let state = ApiState::new(
            ApiConfig::default(),
            store.clone(),
            hub,
            jwt,
            Duration::from_secs(90),
            ServerSetupInfo {
                public_host: Some("rd.example.com".to_owned()),
                public_key: "PUBKEY".to_owned(),
                nat_port: 21115,
                rendezvous_port: 21116,
                relay_port: 21117,
                api_port: 21114,
                relay_servers: vec!["rd.example.com:21117".to_owned()],
                always_use_relay: false,
                stun_mode: mode,
                stun_servers: servers.clone(),
            },
            CancellationToken::new(),
        );
        let router = build_router(state);
        let (login_st, _, login_body) = req_full(
            &router,
            Method::POST,
            "/admin/api/auth/login",
            None,
            &[],
            json!({"username": "setup_admin", "password": "SetupTestPass123!"}).to_string(),
        )
        .await;
        assert_eq!(login_st, StatusCode::OK);
        let token = serde_json::from_str::<Value>(&login_body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st, _, body) = req_full(
            &router,
            Method::GET,
            "/admin/api/setup",
            Some(&token),
            &[],
            String::new(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["stun_mode"], expected_mode);
        assert_eq!(payload["stun_servers"], json!(servers));
        store.close().await;
    }
}

#[tokio::test]
async fn v1_0_1_stun_settings_hot_reload_and_setup_sync() {
    let tmp = NamedTempFile::new().unwrap();
    let master_key = MasterKey::generate();
    let store = Store::connect_sqlite_file(tmp.path(), master_key.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.ensure_default_system_settings().await.unwrap();
    store
        .create_user(CreateUserInput {
            username: "stun_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("StunAdminPass123!").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let hub = Arc::new(RuntimeHub::new());
    hub.set_stun_settings(cinder_core::StunSettingsConfig {
        mode: cinder_core::StunMode::Builtin,
        ice_servers: Vec::new(),
    });
    let state = ApiState::new(
        ApiConfig::default(),
        store.clone(),
        Arc::clone(&hub),
        master_key.admin_jwt_signer().unwrap(),
        Duration::from_secs(90),
        ServerSetupInfo {
            public_host: Some("rd.example.com".to_owned()),
            public_key: "PUBKEY".to_owned(),
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port: 21117,
            api_port: 21114,
            relay_servers: vec!["rd.example.com:21117".to_owned()],
            always_use_relay: false,
            stun_mode: cinder_core::StunMode::Builtin,
            stun_servers: vec!["stun:rd.example.com:21116".to_owned()],
        },
        CancellationToken::new(),
    );
    let app = build_router(state);

    let (st, _, login_body) = req_full(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[],
        json!({"username": "stun_admin", "password": "StunAdminPass123!"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = serde_json::from_str::<Value>(&login_body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Default GET /admin/api/settings reports builtin + empty custom servers
    let (st, _, body) = req_full(
        &app,
        Method::GET,
        "/admin/api/settings",
        Some(&token),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cur: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cur["stun.mode"], "builtin");
    assert_eq!(cur["stun.ice_servers"], json!([]));
    assert_eq!(hub.stun_mode(), cinder_core::StunMode::Builtin);

    // 2. Switching to custom with no servers is rejected 400 before writing
    let (st, _, _) = req_full(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&token),
        &[],
        json!({"stun.mode": "custom"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(hub.stun_mode(), cinder_core::StunMode::Builtin);

    // 3. Hot-disable STUN -> hub updates immediately and /admin/api/setup reflects disabled + []
    let (st, _, body) = req_full(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&token),
        &[],
        json!({"stun.mode": "disabled"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patched: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patched["stun.mode"], "disabled");
    assert_eq!(hub.stun_mode(), cinder_core::StunMode::Disabled);

    let (st, _, body) = req_full(
        &app,
        Method::GET,
        "/admin/api/setup",
        Some(&token),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let setup: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(setup["stun_mode"], "disabled");
    assert_eq!(setup["stun_servers"], json!([]));

    // 4. Switch to custom with a TURN credential URL -> persisted, hub updated, /setup redacts password
    let (st, _, body) = req_full(
        &app,
        Method::PATCH,
        "/admin/api/settings",
        Some(&token),
        &[],
        json!({
            "stun.mode": "custom",
            "stun.ice_servers": [
                "stun:stun.corp.internal:3478",
                "turn:alice:supersecret@turn.corp.internal:3478?transport=tcp"
            ]
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patched: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patched["stun.mode"], "custom");
    assert_eq!(hub.stun_mode(), cinder_core::StunMode::Custom);

    let (st, _, body) = req_full(
        &app,
        Method::GET,
        "/admin/api/setup",
        Some(&token),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let setup: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(setup["stun_mode"], "custom");
    assert_eq!(
        setup["stun_servers"],
        json!([
            "stun:stun.corp.internal:3478",
            "turn:turn.corp.internal:3478?transport=tcp"
        ])
    );

    store.close().await;
}

#[tokio::test]
async fn admin_session_cookie_policy_defaults_persistence_and_absolute_cap() {
    let (_tmp, store, _hub, router) = setup_admin_env().await;

    // 1. Default login issues a browser session cookie (NO Max-Age) with HttpOnly + SameSite=Lax + Secure
    let (status, headers, body) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[("host", "rd.example.test")],
        json!({"username": "admin", "password": "Pass!123456"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let set_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Secure"));
    assert!(
        !set_cookie.contains("Max-Age="),
        "default session policy must issue a session-only cookie without Max-Age: {set_cookie}"
    );

    let login_json: Value = serde_json::from_str(&body).unwrap();
    let token = login_json["access_token"].as_str().unwrap().to_owned();
    let cookie1 = extract_cookie_pair(&headers);

    // 2. GET /admin/api/settings returns hardened defaults (8h idle, 24h max, non-persistent)
    let (st, _, s_body) = req_full(
        &router,
        Method::GET,
        "/admin/api/settings",
        Some(&token),
        &[],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let settings: Value = serde_json::from_str(&s_body).unwrap();
    assert_eq!(
        settings["auth.session_policy"],
        json!({
            "idle_timeout_minutes": 480,
            "max_session_hours": 24,
            "persistent_cookie": false
        })
    );

    // 3. Invalid session policy (idle > max) is rejected with 400
    let (st, _, _) = req_full(
        &router,
        Method::PATCH,
        "/admin/api/settings",
        Some(&token),
        &[],
        json!({
            "auth.session_policy": {
                "idle_timeout_minutes": 180,
                "max_session_hours": 2,
                "persistent_cookie": true
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Updating to persistent_cookie=true with 60m idle / 12h max emits bounded Max-Age on refresh
    let (st, _, patched_body) = req_full(
        &router,
        Method::PATCH,
        "/admin/api/settings",
        Some(&token),
        &[],
        json!({
            "auth.session_policy": {
                "idle_timeout_minutes": 60,
                "max_session_hours": 12,
                "persistent_cookie": true
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patched: Value = serde_json::from_str(&patched_body).unwrap();
    assert_eq!(patched["auth.session_policy"]["persistent_cookie"], true);
    assert_eq!(patched["auth.session_policy"]["idle_timeout_minutes"], 60);
    assert_eq!(patched["auth.session_policy"]["max_session_hours"], 12);

    let (st, headers2, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[
            ("host", "rd.example.test"),
            ("cookie", &cookie1),
            ("x-cinder-csrf", "1"),
        ],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let set_cookie2 = headers2.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(
        set_cookie2.contains("Max-Age=3600") || set_cookie2.contains("Max-Age=3599"),
        "persistent cookie Max-Age must be clamped to 60m idle timeout: {set_cookie2}"
    );
    let cookie2 = extract_cookie_pair(&headers2);

    // 5. Absolute max_session_hours cap rejects refresh even when token expires_at is still in future
    let sqlite = match &store {
        Store::Sqlite(s) => s,
        Store::Postgres(_) => unreachable!(),
    };
    let thirteen_hours_ago_ms = (time::OffsetDateTime::now_utc() - time::Duration::hours(13))
        .unix_timestamp_nanos()
        / 1_000_000;
    sqlx::query(
        "UPDATE access_tokens SET family_authenticated_at = ? WHERE scope = 'admin_refresh'",
    )
    .bind(thirteen_hours_ago_ms as i64)
    .execute(sqlite.write_pool())
    .await
    .unwrap();

    let (st, _, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        &[
            ("host", "rd.example.test"),
            ("cookie", &cookie2),
            ("x-cinder-csrf", "1"),
        ],
        String::new(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "refresh must fail once family_authenticated_at exceeds max_session_hours"
    );

    // 6. Logout always clears cookie with Max-Age=0 and Expires=Thu, 01 Jan 1970
    let (st, logout_hdrs, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/logout",
        None,
        &[("host", "rd.example.test"), ("x-cinder-csrf", "1")],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let clear_cookie = logout_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(clear_cookie.contains("Max-Age=0"));
    assert!(clear_cookie.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));

    store.close().await;
}

#[tokio::test]
async fn admin_devices_surface_client_health_for_incomplete_legacy_and_key_error_peers() {
    let (_tmp, store, hub, router) = setup_admin_env().await;

    // 1. Peer registered only via :21116 (no HTTP sysinfo/heartbeat) -> incomplete_config
    let now = time::OffsetDateTime::now_utc();
    for (peer_id, seed) in [
        ("300000001", 0x11u8),
        ("300000002", 0x22u8),
        ("300000003", 0x33u8),
        ("300000004", 0x44u8),
    ] {
        store
            .register_peer_pk_atomic(cinder_core::PeerRecord {
                peer_id: peer_id.to_owned(),
                binding: None,
                hw_uuid: vec![seed; 16],
                pk: vec![seed; 32],
                last_ip: "198.51.100.10".to_owned(),
                updated_at: now,
            })
            .await
            .unwrap();
    }

    // 2. Peer 300000002: observed legacy 1.2.3 version -> unsupported_version (min 1.4.1)
    hub.record_peer_observed_version("300000002", "1.2.3");

    // 3. Peer 300000003: has healthy sysinfo, then hit a relay key_mismatch -> key_or_protocol_error
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "300000003".to_owned(),
            hostname: Some("relay-key-box".to_owned()),
            os_username: Some("ops".to_owned()),
            platform: Some("Linux".to_owned()),
            os: Some("Linux / Ubuntu".to_owned()),
            cpu: None,
            memory: None,
            client_version: Some("1.5.3".to_owned()),
            mac_address: None,
            http_last_ip: Some("198.51.100.10".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();
    hub.record_peer_diagnostic_error(
        "300000003",
        "key_mismatch",
        Some("Relay key mismatch".to_owned()),
    );

    // 4. Peer 300000004: complete 1.5.3 telemetry -> healthy
    store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id: "300000004".to_owned(),
            hostname: Some("healthy-box".to_owned()),
            os_username: Some("alice".to_owned()),
            platform: Some("Windows".to_owned()),
            os: Some("Windows 11".to_owned()),
            cpu: None,
            memory: None,
            client_version: Some("1.5.3".to_owned()),
            mac_address: None,
            http_last_ip: Some("198.51.100.10".to_owned()),
            info_json: None,
        })
        .await
        .unwrap();

    let (st, _, login_body) = req_full(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        &[
            ("host", "localhost:21114"),
            ("content-type", "application/json"),
        ],
        json!({"username": "admin", "password": "Pass!123456"}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_jwt = serde_json::from_str::<Value>(&login_body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, list_body) = req_full(
        &router,
        Method::GET,
        "/admin/api/devices?current=1&pageSize=50",
        Some(&admin_jwt),
        &[("host", "localhost:21114")],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let parsed: Value = serde_json::from_str(&list_body).unwrap();
    let rows = parsed["data"].as_array().unwrap();
    let find_row = |pid: &str| {
        rows.iter()
            .find(|r| r["peer_id"].as_str() == Some(pid))
            .unwrap_or_else(|| panic!("missing device {pid}"))
    };

    let r1 = find_row("300000001");
    assert_eq!(r1["client_health"], "incomplete_config");
    assert_eq!(r1["client_health_code"], "missing_telemetry");

    let r2 = find_row("300000002");
    assert_eq!(r2["client_health"], "unsupported_version");
    assert_eq!(r2["client_health_code"], "version_below_baseline");
    assert_eq!(r2["client_health_min_version"], "1.4.1");
    assert_eq!(r2["observed_client_version"], "1.2.3");

    let r3 = find_row("300000003");
    assert_eq!(r3["client_health"], "key_or_protocol_error");
    assert_eq!(r3["client_health_code"], "key_mismatch");
    assert!(r3["last_diagnostic_error_at"].as_str().is_some());

    let r4 = find_row("300000004");
    assert_eq!(r4["client_health"], "healthy");
    assert!(r4.get("client_health_code").is_none());

    // 5. Adding an alias in admin's personal address book surfaces `ab_alias` on fleet list/search
    //    AND personal AB returns live device status + `can_connect_browser` for accessible devices.
    let (st, _, _) = req_full(
        &router,
        Method::POST,
        "/admin/api/ab/personal/peers",
        Some(&admin_jwt),
        &[
            ("host", "localhost:21114"),
            ("content-type", "application/json"),
        ],
        json!({
            "peer_id": "300000004",
            "alias": "Office MacBook",
            "tags": ["work"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, search_body) = req_full(
        &router,
        Method::GET,
        "/admin/api/devices?search=Office&current=1&pageSize=20",
        Some(&admin_jwt),
        &[("host", "localhost:21114")],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let search_parsed: Value = serde_json::from_str(&search_body).unwrap();
    let search_rows = search_parsed["data"].as_array().unwrap();
    assert_eq!(search_rows.len(), 1);
    assert_eq!(search_rows[0]["peer_id"], "300000004");
    assert_eq!(search_rows[0]["ab_alias"], "Office MacBook");

    let (st, _, ab_body) = req_full(
        &router,
        Method::GET,
        "/admin/api/ab/personal?current=1&pageSize=20",
        Some(&admin_jwt),
        &[("host", "localhost:21114")],
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ab_parsed: Value = serde_json::from_str(&ab_body).unwrap();
    let ab_peers = ab_parsed["peers"].as_array().unwrap();
    assert_eq!(ab_peers.len(), 1);
    assert_eq!(ab_peers[0]["peer_id"], "300000004");
    assert_eq!(ab_peers[0]["device_status"], "approved");
    assert_eq!(ab_peers[0]["client_health"], "healthy");
    assert_eq!(ab_peers[0]["can_connect_browser"], true);
    assert_eq!(ab_peers[0]["device_hostname"], "healthy-box");

    store.close().await;
}
