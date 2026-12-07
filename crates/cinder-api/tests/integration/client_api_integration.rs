use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use cinder_api::{ApiState, build_router};
use cinder_core::{ApiConfig, MasterKey, RuntimeHub, ServerSetupInfo, hash_password};
use cinder_store::{CreateUserInput, Store};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn open_store(path: &std::path::Path, key: &MasterKey) -> Store {
    let store = Store::connect_sqlite_file(path, key.db_envelope().expect("envelope"))
        .await
        .expect("connect sqlite");
    store.migrate().await.expect("migrate sqlite");
    store
}

fn test_api_state(store: Store, key: &MasterKey) -> ApiState {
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

    // 5. Unattended sysinfo & ownership protection + plain text "SYSINFO_UPDATED" (R2-P1-06: requires signaling-registered hw_uuid)
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "uuid": "aG9zdC11dWlk",
            "hostname": "ghost-before-register"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body, "ID_NOT_FOUND",
        "R2-P1-06: /api/sysinfo must reject unregistered peer without creating a ghost device"
    );
    assert!(
        store
            .get_device_by_peer_id("999888777")
            .await
            .unwrap()
            .is_none()
    );

    // Simulate `:21116` RegisterPk binding hw_uuid = b"host-uuid" (base64: "aG9zdC11dWlk")
    store
        .register_peer_pk_atomic(cinder_core::PeerRecord {
            peer_id: "999888777".to_owned(),
            binding: None,
            hw_uuid: b"host-uuid".to_vec(),
            pk: vec![7u8; 32],
            last_ip: "127.0.0.1".to_owned(),
            updated_at: time::OffsetDateTime::now_utc(),
        })
        .await
        .unwrap();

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

    // Subsequent sysinfo with mismatched/missing uuid MUST NOT overwrite telemetry
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "hostname": "spoofed-host"
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ID_NOT_FOUND");

    // Subsequent sysinfo with matching uuid updates telemetry ONLY
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "999888777",
            "uuid": "aG9zdC11dWlk",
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

    // Register signaling identities before POST /api/sysinfo (R2-P1-06)
    for (pid, hw) in [("910000001", b"hw-910-1"), ("910000002", b"hw-910-2")] {
        store
            .register_peer_pk_atomic(cinder_core::PeerRecord {
                peer_id: pid.to_owned(),
                binding: None,
                hw_uuid: hw.to_vec(),
                pk: vec![8u8; 32],
                last_ip: "127.0.0.1".to_owned(),
                updated_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
    }

    // F02: POST /api/sysinfo with preset-address-book-password MUST NOT store the secret in info_json
    let (status, body) = send_req(
        &router,
        Method::POST,
        "/api/sysinfo",
        None,
        Some("application/json"),
        json!({
            "id": "910000001",
            "uuid": "aHctOTEwLTE=",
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
        json!({"id": "910000002", "uuid": "aHctOTEwLTI=", "hostname": "blocked-node"}).to_string(),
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

async fn verify_client_api_peers_acl_and_pagination(store: &Store, router: &axum::Router) {
    use cinder_core::{PeerRecord, RegisterPkOutcome};
    use time::OffsetDateTime;
    use uuid::Uuid;

    let pwd = hash_password("ApiAclPass!123").unwrap();
    let u_owner = store
        .create_user(CreateUserInput {
            username: "api_acl_owner".to_owned(),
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
            username: "api_acl_direct".to_owned(),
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
            username: "api_acl_group".to_owned(),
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
            username: "api_acl_none".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(pwd),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    for (pid, hw, pk_b) in [
        ("940000001", b"hw-api-acl-1".as_slice(), 0xB1u8),
        ("940000002", b"hw-api-acl-2".as_slice(), 0xB2u8),
        ("940000003", b"hw-api-acl-3".as_slice(), 0xB3u8),
    ] {
        let (out, _) = store
            .register_peer_pk_atomic_bound(PeerRecord {
                peer_id: pid.to_owned(),
                binding: None,
                hw_uuid: hw.to_vec(),
                pk: vec![pk_b; 32],
                last_ip: "198.51.100.94".to_owned(),
                updated_at: OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        assert_eq!(out, RegisterPkOutcome::Ok);
    }
    store
        .assign_device_admin_metadata("940000001", Some(&u_owner.id), None, None, "approved", None)
        .await
        .unwrap();

    let dg_direct_id = Uuid::now_v7();
    let dg_group_id = Uuid::now_v7();
    let ug_id = Uuid::now_v7();
    let acl_direct_id = Uuid::now_v7();
    let acl_group_id = Uuid::now_v7();
    let now_utc = OffsetDateTime::now_utc();
    let now_ms = cinder_core::to_unix_timestamp_millis(now_utc);

    if let Some(sq) = store.as_sqlite() {
        sqlx::query("INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
            .bind(dg_direct_id.to_string()).bind("API Direct DG").bind("api direct dg").bind(now_ms).bind(now_ms)
            .execute(sq.write_pool()).await.unwrap();
        sqlx::query("INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
            .bind(dg_group_id.to_string()).bind("API Group DG").bind("api group dg").bind(now_ms).bind(now_ms)
            .execute(sq.write_pool()).await.unwrap();
        sqlx::query("INSERT INTO user_groups (id, name, name_norm, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
            .bind(ug_id.to_string()).bind("API Ops UG").bind("api ops ug").bind(now_ms).bind(now_ms)
            .execute(sq.write_pool()).await.unwrap();
        sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES (?, ?)")
            .bind(ug_id.to_string())
            .bind(&u_group.id)
            .execute(sq.write_pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission) VALUES (?, ?, 'user', ?, 'ro')")
            .bind(acl_direct_id.to_string()).bind(dg_direct_id.to_string()).bind(&u_direct.id)
            .execute(sq.write_pool()).await.unwrap();
        sqlx::query("INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission) VALUES (?, ?, 'user_group', ?, 'rw')")
            .bind(acl_group_id.to_string()).bind(dg_group_id.to_string()).bind(ug_id.to_string())
            .execute(sq.write_pool()).await.unwrap();
        sqlx::query("UPDATE devices SET device_group_id = ? WHERE peer_id = '940000002'")
            .bind(dg_direct_id.to_string())
            .execute(sq.write_pool())
            .await
            .unwrap();
        sqlx::query("UPDATE devices SET device_group_id = ? WHERE peer_id = '940000003'")
            .bind(dg_group_id.to_string())
            .execute(sq.write_pool())
            .await
            .unwrap();
    } else if let Some(pg) = store.as_postgres() {
        let u_direct_uid = Uuid::parse_str(&u_direct.id).unwrap();
        let u_group_uid = Uuid::parse_str(&u_group.id).unwrap();
        sqlx::query("INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(dg_direct_id).bind("API Direct DG").bind("api direct dg").bind(now_utc).bind(now_utc)
            .execute(pg.pool()).await.unwrap();
        sqlx::query("INSERT INTO device_groups (id, name, name_norm, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(dg_group_id).bind("API Group DG").bind("api group dg").bind(now_utc).bind(now_utc)
            .execute(pg.pool()).await.unwrap();
        sqlx::query("INSERT INTO user_groups (id, name, name_norm, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(ug_id).bind("API Ops UG").bind("api ops ug").bind(now_utc).bind(now_utc)
            .execute(pg.pool()).await.unwrap();
        sqlx::query("INSERT INTO user_group_members (user_group_id, user_id) VALUES ($1, $2)")
            .bind(ug_id)
            .bind(u_group_uid)
            .execute(pg.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission) VALUES ($1, $2, 'user', $3, 'ro')")
            .bind(acl_direct_id).bind(dg_direct_id).bind(u_direct_uid)
            .execute(pg.pool()).await.unwrap();
        sqlx::query("INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission) VALUES ($1, $2, 'user_group', $3, 'rw')")
            .bind(acl_group_id).bind(dg_group_id).bind(ug_id)
            .execute(pg.pool()).await.unwrap();
        sqlx::query("UPDATE devices SET device_group_id = $1 WHERE peer_id = '940000002'")
            .bind(dg_direct_id)
            .execute(pg.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE devices SET device_group_id = $1 WHERE peer_id = '940000003'")
            .bind(dg_group_id)
            .execute(pg.pool())
            .await
            .unwrap();
    }

    let login = |username: &str| {
        let r = router.clone();
        let u = username.to_owned();
        async move {
            let (st, raw) = send_req(
                &r,
                Method::POST,
                "/api/login",
                None,
                Some("application/json"),
                json!({
                    "username": u,
                    "password": "ApiAclPass!123",
                    "id": "999000001",
                    "uuid": format!("cli-uuid-{u}"),
                })
                .to_string(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            serde_json::from_str::<Value>(&raw).unwrap()["access_token"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };

    let tok_owner = login("api_acl_owner").await;
    let tok_direct = login("api_acl_direct").await;
    let tok_group = login("api_acl_group").await;
    let tok_none = login("api_acl_none").await;

    for (tok, expected_ids, label) in [
        (&tok_owner, vec!["940000001"], "owner"),
        (&tok_direct, vec!["940000002"], "direct_acl"),
        (&tok_group, vec!["940000003"], "group_acl"),
        (&tok_none, vec![], "unprivileged"),
    ] {
        let (st, body) = send_req(
            router,
            Method::GET,
            "/api/peers?current=1&pageSize=100",
            Some(tok),
            None,
            String::new(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "GET /api/peers failed for {label}");
        let j: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            j["total"],
            expected_ids.len() as u64,
            "total mismatch for {label}"
        );
        let got: Vec<&str> = j["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(got, expected_ids, "peer IDs mismatch for {label}");
    }

    // Item D: Huge u64 page number through HTTP GET /api/peers returns 200 with real total and empty data
    let (st, body) = send_req(
        router,
        Method::GET,
        &format!("/api/peers?current={}&pageSize=200", u64::MAX),
        Some(&tok_direct),
        None,
        String::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let huge: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(huge["total"], 1);
    assert!(huge["data"].as_array().unwrap().is_empty());
    let _ = u_none.id;
}

#[tokio::test]
async fn client_api_peers_acl_and_pagination_overflow_sqlite() {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = open_store(tmp.path(), &key).await;
    let router = build_router(test_api_state(store.clone(), &key));
    verify_client_api_peers_acl_and_pagination(&store, &router).await;
    store.close().await;
}

#[tokio::test]
async fn client_api_peers_acl_and_pagination_overflow_postgres() {
    let Ok(base_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        println!("skipping PG client_api ACL test (set CINDER_TEST_POSTGRES_URL to enable)");
        return;
    };
    let key = MasterKey::generate();
    let admin_store = Store::connect_postgres(&base_url, key.db_envelope().unwrap())
        .await
        .expect("connect admin pg");
    let admin_pg = admin_store.as_postgres().expect("pg");
    let schema = format!("cinder_capi_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create schema");
    let sep = if base_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_url}{sep}options=-csearch_path%3D{schema}");

    let store = Store::connect_postgres(&pg_url, key.db_envelope().unwrap())
        .await
        .expect("connect scoped pg");
    store.migrate().await.expect("pg migrate");
    store
        .verify_or_init_master_key_canary()
        .await
        .expect("pg canary");

    let hub = Arc::new(RuntimeHub::new());
    let state = ApiState::new(
        ApiConfig::default(),
        store.clone(),
        hub,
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

    verify_client_api_peers_acl_and_pagination(&store, &router).await;
    println!("[PG16 CLIENT API ACL & PAGINATION SUITE] PASS on isolated schema {schema}");

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(admin_pg.pool())
        .await
        .expect("drop schema");
    admin_store.close().await;
}

#[tokio::test]
async fn audit_conn_with_hub_observed_signaling_hints_never_violates_check_constraint() {
    let tmp = NamedTempFile::new().unwrap();
    let key = MasterKey::generate();
    let store = open_store(tmp.path(), &key).await;
    let state = test_api_state(store.clone(), &key);
    let hub = state.hub.clone();
    let router = build_router(state);

    let hints = [
        (
            "198.51.100.11",
            cinder_core::TransportHintKind::WebRtc,
            "observed_webrtc",
        ),
        (
            "198.51.100.12",
            cinder_core::TransportHintKind::UdpDirect,
            "observed_udp",
        ),
        (
            "198.51.100.13",
            cinder_core::TransportHintKind::TcpDirect,
            "observed_tcp",
        ),
        (
            "198.51.100.14",
            cinder_core::TransportHintKind::LanDirect,
            "observed_lan",
        ),
    ];

    for (idx, (ip, kind, expected_obs)) in hints.iter().enumerate() {
        let parsed_ip: std::net::IpAddr = ip.parse().unwrap();
        hub.record_transport_hint("888777666", Some(parsed_ip), *kind);

        let payload = json!({
            "id": "888777666",
            "conn_id": 100 + idx,
            "session_id": format!("sess-hint-{idx}"),
            "action": "new",
            "ip": ip,
            "info": {"client_ip": ip},
            "nonce": format!("nonce-hint-{idx}")
        })
        .to_string();

        let (status, body) = send_req(
            &router,
            Method::POST,
            "/api/audit/conn",
            None,
            Some("application/json"),
            payload,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "POST /api/audit/conn must succeed for {expected_obs}, got body={body}"
        );
        assert!(body.is_empty());
    }

    let audits = store.list_conn_audits(Some("888777666"), 20).await.unwrap();
    assert_eq!(audits.len(), hints.len());
    for (idx, (_, _, expected_obs)) in hints.iter().enumerate() {
        let nonce = format!("nonce-hint-{idx}");
        let row = audits
            .iter()
            .find(|r| r.client_nonce.as_deref() == Some(nonce.as_str()))
            .expect("audit row present");
        assert_eq!(row.relay_mode.as_deref(), Some("unknown"));
        assert_eq!(row.observed_signaling.as_deref(), Some(*expected_obs));
    }

    store.close().await;
}

#[tokio::test]
async fn v1_1_1_webclient_webrtc_attribution_and_stale_audit_sealing() {
    let tmp = NamedTempFile::new().expect("tempfile");
    let key = MasterKey::generate();
    let store = open_store(tmp.path(), &key).await;
    let state = test_api_state(store.clone(), &key);
    let hub = state.hub.clone();
    let router = build_router(state);

    let admin = store
        .create_user(CreateUserInput {
            username: "wc_audit_admin".to_owned(),
            password_hash: Some(hash_password("StrongPass!2026").unwrap()),
            display_name: Some("Audit Admin".to_owned()),
            email: None,
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // 1. Server-issued WebClient session -> direct WebRTC P2P (no /ws/relay leg)
    let corr_id = uuid::Uuid::now_v7();
    let derived_sid = cinder_core::derive_webclient_session_id(corr_id).to_string();
    hub.register_webclient_issued_session("185669937".to_owned(), admin.id.clone(), corr_id);

    let (st, body) = send_req(
        &router,
        Method::POST,
        "/api/audit/conn",
        None,
        Some("application/json"),
        json!({
            "id": "185669937",
            "conn_id": 900,
            "session_id": derived_sid,
            "type": 0,
            "peer": ["cinderdesk-web", "Audit Admin"],
            "nonce": "nonce-wc-webrtc-1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body={body}");

    // 2. Spoofed `cinderdesk-web` with bogus session_id -> MUST NOT get actor or correlation_id or relay
    let (st_spoof, _) = send_req(
        &router,
        Method::POST,
        "/api/audit/conn",
        None,
        Some("application/json"),
        json!({
            "id": "185669937",
            "conn_id": 901,
            "session_id": "999999999999",
            "type": 0,
            "peer": ["cinderdesk-web", "Fake Admin"],
            "nonce": "nonce-wc-spoof-1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_spoof, StatusCode::OK);

    let audits = store.list_conn_audits(Some("185669937"), 20).await.unwrap();
    let verified_row = audits
        .iter()
        .find(|r| r.client_nonce.as_deref() == Some("nonce-wc-webrtc-1"))
        .expect("verified WebClient WebRTC audit row");
    assert_eq!(
        verified_row.actor_user_id.as_deref(),
        Some(admin.id.as_str())
    );
    assert_eq!(
        verified_row.webclient_correlation_id.as_deref(),
        Some(corr_id.to_string().as_str())
    );
    assert_eq!(verified_row.relay_mode.as_deref(), Some("webrtc"));

    let spoof_row = audits
        .iter()
        .find(|r| r.client_nonce.as_deref() == Some("nonce-wc-spoof-1"))
        .expect("spoofed audit row");
    assert!(spoof_row.actor_user_id.is_none());
    assert!(spoof_row.webclient_correlation_id.is_none());
    assert_eq!(spoof_row.relay_mode.as_deref(), Some("unknown"));

    // 3. Backdate `conn_id = 900` by 10 minutes, then submit a smaller `conn_id = 10` (host restart)
    //    -> `conn_id = 900` MUST be auto-sealed!
    sqlx::query(
        "UPDATE connection_audits SET opened_at = opened_at - 600000 WHERE conn_id = '900'",
    )
    .execute(store.as_sqlite().unwrap().write_pool())
    .await
    .unwrap();
    let (st_restart, _) = send_req(
        &router,
        Method::POST,
        "/api/audit/conn",
        None,
        Some("application/json"),
        json!({
            "id": "185669937",
            "conn_id": 10,
            "session_id": "0",
            "action": "new",
            "ip": "198.51.100.77",
            "nonce": "nonce-restart-10"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_restart, StatusCode::OK);

    let after_restart = store.list_conn_audits(Some("185669937"), 20).await.unwrap();
    let old_900 = after_restart
        .iter()
        .find(|r| r.client_nonce.as_deref() == Some("nonce-wc-webrtc-1"))
        .unwrap();
    assert!(
        old_900.closed_at.is_some(),
        "host conn_id reset (900 -> 10) must automatically seal stale unclosed row"
    );

    // 4. Backdate `conn_id = 901` by 10 minutes and run `seal_stale_unclosed_client_audits`
    //    with `185669937` offline -> MUST seal `901`!
    sqlx::query(
        "UPDATE connection_audits SET opened_at = opened_at - 600000 WHERE conn_id = '901'",
    )
    .execute(store.as_sqlite().unwrap().write_pool())
    .await
    .unwrap();
    let sealed = store
        .seal_stale_unclosed_client_audits(&[], &[], true)
        .await
        .unwrap();
    assert!(
        sealed >= 1,
        "offline-host stale sweep must seal unclosed row 901"
    );

    let after_sweep = store.list_conn_audits(Some("185669937"), 20).await.unwrap();
    let old_901 = after_sweep
        .iter()
        .find(|r| r.client_nonce.as_deref() == Some("nonce-wc-spoof-1"))
        .unwrap();
    assert!(
        old_901.closed_at.is_some(),
        "stale offline-host audit row must be sealed"
    );

    store.close().await;
}
