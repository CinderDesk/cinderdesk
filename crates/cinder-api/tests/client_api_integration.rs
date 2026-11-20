use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use cinder_api::{ApiState, build_router};
use cinder_core::{ApiConfig, MasterKey, RuntimeHub, ServerSetupInfo, hash_password};
use cinder_store::{CreateUserInput, SqliteStore};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn open_store(path: &std::path::Path, key: &MasterKey) -> SqliteStore {
    let store = SqliteStore::connect_file(path, key.db_envelope().expect("envelope"))
        .await
        .expect("connect sqlite");
    store.migrate().await.expect("migrate sqlite");
    store
}

fn test_api_state(store: SqliteStore, key: &MasterKey) -> ApiState {
    ApiState::new(
        ApiConfig::default(),
        store,
        Arc::new(RuntimeHub::new()),
        key.admin_jwt_signer().expect("jwt signer"),
        Duration::from_secs(90),
        ServerSetupInfo::default(),
        CancellationToken::new(),
    )
}

async fn send_req(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: String,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let req = builder.body(Body::from(body)).expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body");
    (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
}

#[tokio::test]
async fn health_ready_and_api_404_contract() {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = open_store(tmp.path(), &key).await;
    let router = build_router(test_api_state(store.clone(), &key));

    let (status, body) =
        send_req(&router, Method::GET, "/healthz", None, None, String::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["status"],
        "ok"
    );

    let (status, body) = send_req(&router, Method::GET, "/readyz", None, None, String::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["status"],
        "ready"
    );

    let (status, body) = send_req(
        &router,
        Method::GET,
        "/api/login-options",
        None,
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!([]));

    let (status, body) = send_req(
        &router,
        Method::GET,
        "/api/does-not-exist",
        None,
        None,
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
async fn client_auth_ab_101_pagination_sysinfo_and_audit_restart_persistence() {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = open_store(tmp.path(), &key).await;

    let admin_pw_hash = hash_password("S3cur3-P@ss!").expect("hash");
    let admin = store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: Some("admin@example.com".to_owned()),
            display_name: Some("Admin User".to_owned()),
            password_hash: Some(admin_pw_hash),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .expect("create admin");

    let router = build_router(test_api_state(store.clone(), &key));

    // 1. Login WITHOUT Content-Type: application/json (official Flutter user_model.dart sends text/plain!)
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/login",
        None,
        Some("text/plain; charset=utf-8"),
        json!({
            "username": "admin",
            "password": "S3cur3-P@ss!",
            "id": "185669937",
            "uuid": "dGVzdC11dWlk",
            "deviceInfo": { "os": "macos", "type": "client", "name": "MacBook" }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    let login_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(login_json["type"], "access_token");
    assert_eq!(login_json["user"]["name"], "admin");
    assert_eq!(login_json["user"]["is_admin"], true);
    let token = login_json["access_token"].as_str().unwrap().to_owned();

    // 2. currentUser with Bearer token
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/currentUser",
        Some(&token),
        Some("application/json"),
        json!({"id": "185669937", "uuid": "dGVzdC11dWlk"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["name"],
        "admin"
    );

    // 3. Personal AB auto-provisioning + empty shared profiles + settings
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/ab/settings",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["max_peer_one_ab"],
        0
    );

    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/ab/personal",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let guid = serde_json::from_str::<Value>(&body).unwrap()["guid"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!guid.is_empty());

    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/ab/shared/profiles?current=1&pageSize=100",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let shared_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(shared_json["total"], 0);
    assert_eq!(shared_json["data"].as_array().unwrap().len(), 0);

    // 4. Add 101 contacts to verify multi-page pagination (100 + 1) and empty-body 200 contract
    for i in 1..=101u32 {
        let peer_id = format!("200000{:03}", i);
        let (status, body) = send_req(
            &router,
            Method::POST,
            &format!("/api/ab/peer/add/{guid}"),
            Some(&token),
            Some("application/json"),
            json!({
                "id": peer_id,
                "alias": format!("Host-{i:03}"),
                "username": "ops",
                "hostname": format!("srv-{i:03}"),
                "platform": "Linux",
                "password": if i == 1 { "top-secret-rd" } else { "" },
                "forceAlwaysRelay": if i == 1 { "true" } else { "false" },
                "tags": if i <= 2 { json!(["prod"]) } else { json!([]) }
            })
            .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty(), "ab peer add must return empty body");
    }

    // Page 1 (100 items)
    let (status, body) = send_req(
        &router,
        Method::POST,
        &format!("/api/ab/peers?ab={guid}&current=1&pageSize=100"),
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page1: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page1["total"], 101);
    assert_eq!(page1["data"].as_array().unwrap().len(), 100);
    assert_eq!(page1["data"][0]["id"], "200000001");
    assert_eq!(page1["data"][0]["password"], "top-secret-rd");
    assert_eq!(page1["data"][0]["forceAlwaysRelay"], "true");
    assert_eq!(page1["data"][0]["tags"], json!(["prod"]));

    // Page 2 (1 item)
    let (status, body) = send_req(
        &router,
        Method::POST,
        &format!("/api/ab/peers?ab={guid}&current=2&pageSize=100"),
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page2: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page2["total"], 101);
    assert_eq!(page2["data"].as_array().unwrap().len(), 1);
    assert_eq!(page2["data"][0]["id"], "200000101");

    // Tag list returns raw JSON array + tag CRUD returns empty body 200
    let (status, body) = send_req(
        &router,
        Method::POST,
        &format!("/api/ab/tags/{guid}"),
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tags_arr: Value = serde_json::from_str(&body).unwrap();
    assert!(tags_arr.is_array());
    assert_eq!(tags_arr[0]["name"], "prod");

    let (status, body) = send_req(
        &router,
        Method::PUT,
        &format!("/api/ab/tag/rename/{guid}"),
        Some(&token),
        Some("application/json"),
        json!({"old": "prod", "new": "production"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    let (status, body) = send_req(
        &router,
        Method::PUT,
        &format!("/api/ab/peer/update/{guid}"),
        Some(&token),
        Some("application/json"),
        json!({"id": "200000001", "alias": "Primary-DB", "note": "critical"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    let (status, body) = send_req(
        &router,
        Method::DELETE,
        &format!("/api/ab/peer/{guid}"),
        Some(&token),
        Some("application/json"),
        json!(["200000101"]).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    // 5. Unattended sysinfo & ownership protection + plain text "SYSINFO_UPDATED"
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "uuid": "aG9zdC11dWlk",
            "hostname": "initial-host",
            "username": "root",
            "os": "Linux / Debian 13",
            "cpu": "x86_64",
            "memory": "16GB",
            "version": "1.5.3"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "SYSINFO_UPDATED");

    // Admin assigns ownership/alias/note
    store
        .assign_device_admin_metadata(
            "999888777",
            Some(&admin.id),
            None,
            Some("Finance-Box"),
            "approved",
            Some("Managed"),
        )
        .await
        .expect("assign metadata");

    // Subsequent unauthenticated sysinfo updates telemetry ONLY
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "hostname": "renamed-host",
            "version": "1.5.4"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "SYSINFO_UPDATED");

    let dev = store
        .get_device_by_peer_id("999888777")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dev.hostname.as_deref(), Some("renamed-host"));
    assert_eq!(dev.client_version.as_deref(), Some("1.5.4"));
    assert_eq!(dev.owner_user_id.as_deref(), Some(admin.id.as_str()));
    assert_eq!(dev.alias.as_deref(), Some("Finance-Box"));
    assert_eq!(dev.note.as_deref(), Some("Managed"));

    // Fleet GET /api/peers returns the device
    let (status, body) = send_req(
        &router,
        Method::GET,
        "/api/peers?current=1&pageSize=50",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let peers_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(peers_json["total"], 1);
    assert_eq!(peers_json["data"][0]["id"], "999888777");
    assert_eq!(peers_json["data"][0]["user_name"], "admin");

    // 6. Audit conn (early action=new with conn_type=NULL) + file + alarm
    let early_audit_payload = json!({
        "id": "999888777",
        "conn_id": 42,
        "session_id": "sess-99",
        "action": "new",
        "ip": "203.0.113.10",
        "nonce": "nonce-early-42"
    })
    .to_string();
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/audit/conn",
        None,
        Some("application/json"),
        early_audit_payload.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty(), "audit/conn must return empty body");

    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/audit/file",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "peer_id": "185669937",
            "conn_id": 42,
            "type": 1,
            "is_file": true,
            "path": "/tmp/report.pdf",
            "nonce": "nonce-file-1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/audit/alarm",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "typ": 1,
            "conn_id": 42,
            "info": {"message": "scope check"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    // 7. Reopen SQLite DB (simulating full server restart) and verify persistence + nonce dedup!
    store.close().await;
    let store2 = open_store(tmp.path(), &key).await;
    let router2 = build_router(test_api_state(store2.clone(), &key));

    // Replay same audit/conn nonce after restart -> 200 empty body, ZERO duplicate rows
    let (status, body) = send_req(
        &router2,
        Method::POST,
        "/api/audit/conn",
        None,
        Some("application/json"),
        early_audit_payload,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    let conn_audits = store2
        .list_conn_audits(Some("999888777"), 20)
        .await
        .unwrap();
    assert_eq!(conn_audits.len(), 1);
    assert_eq!(conn_audits[0].conn_type, None);
    assert_eq!(conn_audits[0].action.as_deref(), Some("new"));

    // Address book survives restart with decrypted password and renamed tag
    let (status, body) = send_req(
        &router2,
        Method::POST,
        &format!("/api/ab/peers?ab={guid}&current=1&pageSize=100"),
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let after_restart: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(after_restart["total"], 100); // 101 - 1 deleted
    assert_eq!(after_restart["data"][0]["alias"], "Primary-DB");
    assert_eq!(after_restart["data"][0]["password"], "top-secret-rd");
    assert_eq!(after_restart["data"][0]["tags"], json!(["production"]));

    // 8. Logout revokes token -> subsequent currentUser returns 401
    let (status, body) = send_req(
        &router2,
        Method::POST,
        "/api/logout",
        Some(&token),
        Some("application/json"),
        json!({}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({}));

    let (status, _) = send_req(
        &router2,
        Method::POST,
        "/api/currentUser",
        Some(&token),
        Some("application/json"),
        json!({}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    store2.close().await;
}

#[tokio::test]
async fn f02_f12_f15_sysinfo_secret_scrub_peers_status_filter_and_file_audit_ip() {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = open_store(tmp.path(), &key).await;

    let admin_pw_hash = hash_password("Audit!Pass123").expect("hash");
    store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(admin_pw_hash),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .expect("create admin");

    let router = build_router(test_api_state(store.clone(), &key));

    // Login
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/login",
        None,
        Some("text/plain"),
        json!({"username": "admin", "password": "Audit!Pass123"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = serde_json::from_str::<Value>(&body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // F02: POST /api/sysinfo with preset-address-book-password MUST NOT store the secret in info_json
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "910000001",
            "hostname": "prod-node-1",
            "username": "ops",
            "os": "Linux / Debian 13",
            "version": "1.5.3",
            "preset-address-book-password": "SUPER_SECRET_PRESET_PW_DO_NOT_STORE",
            "unknown-secret-field": "ALSO_SCRUBBED"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "SYSINFO_UPDATED");

    let dev = store
        .get_device_by_peer_id("910000001")
        .await
        .unwrap()
        .unwrap();
    let info_str = dev.info_json.unwrap().to_string();
    assert!(!info_str.contains("SUPER_SECRET_PRESET_PW_DO_NOT_STORE"));
    assert!(!info_str.contains("preset-address-book-password"));
    assert!(!info_str.contains("ALSO_SCRUBBED"));
    assert!(info_str.contains("prod-node-1"));

    // F12: Create a second device and mark it blocked; verify /api/peers?status=1 excludes it
    let (status, _) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({"id": "910000002", "hostname": "blocked-node"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    store
        .assign_device_admin_metadata("910000002", None, None, None, "blocked", None)
        .await
        .unwrap();

    let (status, body) = send_req(
        &router,
        Method::GET,
        "/api/peers?current=1&pageSize=100&status=1",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let active_peers: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(active_peers["total"], 1);
    assert_eq!(active_peers["data"].as_array().unwrap().len(), 1);
    assert_eq!(active_peers["data"][0]["id"], "910000001");

    let (status, body) = send_req(
        &router,
        Method::GET,
        "/api/peers?current=1&pageSize=100&status=0",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let blocked_peers: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(blocked_peers["total"], 1);
    assert_eq!(blocked_peers["data"][0]["id"], "910000002");

    // F15: POST /api/audit/file extracts connecting peer IP from `info.ip`, NEVER reporter HTTP IP
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/audit/file",
        None,
        Some("application/json"),
        json!({
            "id": "910000001",
            "peer_id": "185669937",
            "conn_id": 99,
            "type": 1,
            "is_file": true,
            "path": "/etc/hosts",
            "info": json!({"ip": "198.51.100.77", "name": "ctrl", "num": 1, "files": []}).to_string(),
            "nonce": "nonce-f15-1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    // Without info.ip -> source_ip MUST be None (never polluted by reporter HTTP IP)
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/audit/file",
        None,
        Some("application/json"),
        json!({
            "id": "910000001",
            "peer_id": "185669937",
            "conn_id": 100,
            "type": 0,
            "is_file": true,
            "path": "/tmp/a.txt",
            "info": json!({"name": "ctrl", "num": 1, "files": []}).to_string(),
            "nonce": "nonce-f15-2"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());

    let file_audits = store.list_file_audits(Some("910000001"), 10).await.unwrap();
    assert_eq!(file_audits.len(), 2);
    let with_ip = file_audits
        .iter()
        .find(|f| f.client_nonce.as_deref() == Some("nonce-f15-1"))
        .unwrap();
    assert_eq!(with_ip.source_ip.as_deref(), Some("198.51.100.77"));

    let without_ip = file_audits
        .iter()
        .find(|f| f.client_nonce.as_deref() == Some("nonce-f15-2"))
        .unwrap();
    assert_eq!(without_ip.source_ip, None);

    store.close().await;
}
