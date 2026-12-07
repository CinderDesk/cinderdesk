use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use cinder_api::{ApiState, build_router};
use cinder_core::{
    ApiConfig, MasterKey, PeerRecord, PeerStore, Principal, Role, RuntimeHub, ServerSetupInfo,
    hash_password,
};
use cinder_store::{AddAbPeerInput, CreateUserInput, Store, UpdateDeviceAdminInput};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn build_test_app(store: Store) -> (Arc<RuntimeHub>, axum::Router) {
    let key = MasterKey::generate();
    let hub = Arc::new(RuntimeHub::new());
    let state = ApiState::new(
        ApiConfig::default(),
        store,
        Arc::clone(&hub),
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
    let router = build_router(state);
    (hub, router)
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
    (tmp, store)
}

async fn setup_postgres_store() -> Option<(Store, String, String)> {
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!("CI requires CINDER_TEST_POSTGRES_URL so p2_4 PG tests never silently skip");
            }
            return None;
        }
    };
    let schema = format!("p2_4_{}", uuid::Uuid::new_v4().simple());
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
    Some((store, base_url, schema))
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

async fn create_seed_users(store: &Store) -> (String, String, String, String) {
    let mut ids = Vec::new();
    for (username, role) in [
        ("admin", "admin"),
        ("op1", "operator"),
        ("alice", "user"),
        ("bob", "user"),
    ] {
        let u = store
            .create_user(CreateUserInput {
                username: username.to_owned(),
                email: Some(format!("{username}@example.com")),
                display_name: Some(username.to_uppercase()),
                password_hash: Some(hash_password("Pass!123456").expect("hash")),
                role: role.to_owned(),
                note: None,
            })
            .await
            .expect("create user");
        ids.push(u.id);
    }
    (
        ids[0].clone(),
        ids[1].clone(),
        ids[2].clone(),
        ids[3].clone(),
    )
}

async fn req_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost");
    if let Some(tok) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let raw = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            v.to_string()
        }
        None => String::new(),
    };
    let req = b.body(Body::from(raw)).expect("build req");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body");
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn admin_login(router: &axum::Router, username: &str) -> String {
    let (st, val) = req_json(
        router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        Some(json!({ "username": username, "password": "Pass!123456" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "admin login for {username}: {val}");
    val["access_token"].as_str().expect("token").to_owned()
}

async fn client_login(router: &axum::Router, username: &str) -> String {
    let (st, val) = req_json(
        router,
        Method::POST,
        "/api/login",
        None,
        Some(json!({ "username": username, "password": "Pass!123456" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "client login for {username}: {val}");
    val["access_token"]
        .as_str()
        .expect("client token")
        .to_owned()
}

async fn next_sse_chunk(body: &mut axum::body::BodyDataStream) -> Option<String> {
    match tokio::time::timeout(Duration::from_secs(2), body.next()).await {
        Ok(Some(Ok(bytes))) => Some(String::from_utf8_lossy(&bytes).to_string()),
        _ => None,
    }
}

async fn run_p2_4_full_suite(store: Store) {
    let (_admin_id, _op_id, alice_id, bob_id) = create_seed_users(&store).await;
    let (hub, router) = build_test_app(store.clone()).await;

    let admin_jwt = admin_login(&router, "admin").await;
    let op_jwt = admin_login(&router, "op1").await;
    let alice_jwt = admin_login(&router, "alice").await;
    let bob_jwt = admin_login(&router, "bob").await;

    let admin_client_tok = client_login(&router, "admin").await;
    let alice_client_tok = client_login(&router, "alice").await;
    let bob_client_tok = client_login(&router, "bob").await;

    // -----------------------------------------------------------------------
    // 1. 3-Role RBAC Matrix for Groups, Members & Device ACLs
    // -----------------------------------------------------------------------
    let (st, ug1) = req_json(
        &router,
        Method::POST,
        "/admin/api/user-groups",
        Some(&admin_jwt),
        Some(json!({ "name": "SRE-RO", "note": "read only" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "admin create ug1: {ug1}");
    let ug1_id = ug1["id"].as_str().unwrap().to_owned();

    let (st, ug2) = req_json(
        &router,
        Method::POST,
        "/admin/api/user-groups",
        Some(&admin_jwt),
        Some(json!({ "name": "SRE-RW" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ug2_id = ug2["id"].as_str().unwrap().to_owned();

    let (st, ug3) = req_json(
        &router,
        Method::POST,
        "/admin/api/user-groups",
        Some(&admin_jwt),
        Some(json!({ "name": "SRE-FULL" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ug3_id = ug3["id"].as_str().unwrap().to_owned();

    let (st, dg1) = req_json(
        &router,
        Method::POST,
        "/admin/api/device-groups",
        Some(&admin_jwt),
        Some(json!({ "name": "Prod-Fleet" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "admin create dg1: {dg1}");
    let dg1_id = dg1["id"].as_str().unwrap().to_owned();

    // Operator: read-only on all group/ACL endpoints, 403 on mutations
    for get_uri in [
        "/admin/api/user-groups".to_owned(),
        format!("/admin/api/user-groups/{ug1_id}/members"),
        "/admin/api/device-groups".to_owned(),
        format!("/admin/api/device-groups/{dg1_id}/acls"),
    ] {
        let (st, _) = req_json(&router, Method::GET, &get_uri, Some(&op_jwt), None).await;
        assert_eq!(st, StatusCode::OK, "operator GET {get_uri}");
        let (st, _) = req_json(&router, Method::GET, &get_uri, Some(&alice_jwt), None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "regular user GET {get_uri}");
    }

    for (method, uri, body) in [
        (
            Method::POST,
            "/admin/api/user-groups".to_owned(),
            Some(json!({ "name": "Nope" })),
        ),
        (
            Method::PATCH,
            format!("/admin/api/user-groups/{ug1_id}"),
            Some(json!({ "name": "Nope2" })),
        ),
        (
            Method::DELETE,
            format!("/admin/api/user-groups/{ug1_id}"),
            None,
        ),
        (
            Method::POST,
            format!("/admin/api/user-groups/{ug1_id}/members"),
            Some(json!({ "user_id": alice_id })),
        ),
        (
            Method::POST,
            "/admin/api/device-groups".to_owned(),
            Some(json!({ "name": "NopeDG" })),
        ),
        (
            Method::PUT,
            format!("/admin/api/device-groups/{dg1_id}/acls"),
            Some(
                json!({ "principal_type": "user", "principal_id": alice_id, "permission": "full" }),
            ),
        ),
    ] {
        let (st, _) = req_json(&router, method.clone(), &uri, Some(&op_jwt), body.clone()).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "operator {method} {uri}");
        let (st, _) = req_json(&router, method.clone(), &uri, Some(&alice_jwt), body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "user {method} {uri}");
    }

    // Register peer 700000001 and verify operator can assign it to existing dg1
    let (_, binding_1) = store
        .register_peer_pk_with_binding(PeerRecord {
            peer_id: "700000001".to_owned(),
            hw_uuid: vec![1, 2, 3, 4],
            pk: vec![9; 32],
            last_ip: "10.0.0.10".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
            binding: None,
        })
        .await
        .expect("register peer");
    let binding_1 = binding_1.expect("binding");

    let (st, patched) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&op_jwt),
        Some(json!({ "device_group_id": dg1_id, "status": "pending" })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "operator assign device to group: {patched}"
    );
    assert_eq!(patched["device_group_id"], dg1_id);
    assert_eq!(patched["status"], "pending");

    // -----------------------------------------------------------------------
    // 2. Explicit Numeric ACL Levels (ro=1 < rw=2 < full=3), Priority & Field-Level PATCH
    // -----------------------------------------------------------------------
    // Add alice to ug1(ro), ug2(rw), ug3(full)
    for (ug_id, perm) in [(&ug1_id, "ro"), (&ug2_id, "rw"), (&ug3_id, "full")] {
        let (st, _) = req_json(
            &router,
            Method::POST,
            &format!("/admin/api/user-groups/{ug_id}/members"),
            Some(&admin_jwt),
            Some(json!({ "user_id": alice_id })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let (st, _) = req_json(
            &router,
            Method::PUT,
            &format!("/admin/api/device-groups/{dg1_id}/acls"),
            Some(&admin_jwt),
            Some(json!({ "principal_type": "user_group", "principal_id": ug_id, "permission": perm })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Notice alphabetically 'rw' > 'ro' > 'full', but numerically full(3) > rw(2) > ro(1)!
    let (st, dev_view) = req_json(
        &router,
        Method::GET,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dev_view["effective_permission"], "full");

    // With full: alice can update alias/note and pending <-> approved
    let (st, updated) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "alias": "App-01", "note": "by alice", "status": "approved" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "alice full patch: {updated}");
    assert_eq!(updated["alias"], "App-01");
    assert_eq!(updated["status"], "approved");

    // With full: alice CANNOT set blocked, CANNOT change owner or device_group_id
    // Mixing allowed + forbidden rejects entire batch atomically!
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "alias": "ShouldNotApply", "status": "blocked" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "alias": "ShouldNotApply2", "device_group_id": null })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, check) = req_json(
        &router,
        Method::GET,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        check["alias"], "App-01",
        "mixed forbidden batch must not mutate alias"
    );

    // If admin blocks the device, alice (even with full) CANNOT unblock it!
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&admin_jwt),
        Some(json!({ "status": "blocked" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "status": "approved" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Restore to pending
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&admin_jwt),
        Some(json!({ "status": "pending" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Direct user ACL overrides user_group ACL: give alice direct 'ro' while groups have 'full'
    let (st, direct_acl) = req_json(
        &router,
        Method::PUT,
        &format!("/admin/api/device-groups/{dg1_id}/acls"),
        Some(&admin_jwt),
        Some(json!({ "principal_type": "user", "principal_id": alice_id, "permission": "ro" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let direct_acl_id = direct_acl["id"].as_str().unwrap().to_owned();

    let (st, dev_ro) = req_json(
        &router,
        Method::GET,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dev_ro["effective_permission"], "ro");
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "alias": "DeniedUnderRo" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Owner default rw=2: MAX(owner default 2, direct user ACL ro=1) = rw(2)!
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&admin_jwt),
        Some(json!({ "owner_user_id": alice_id })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, dev_owner_rw) = req_json(
        &router,
        Method::GET,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dev_owner_rw["effective_permission"], "rw");
    // rw allows alias/note, rejects status!
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "alias": "OwnerRwEdit" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&alice_jwt),
        Some(json!({ "alias": "ShouldNotApply3", "status": "approved" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Remove direct 'ro' ACL & clear owner -> alice reverts to group MAX (full)
    let (st, _) = req_json(
        &router,
        Method::DELETE,
        &format!("/admin/api/device-groups/{dg1_id}/acls/{direct_acl_id}"),
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/devices/700000001",
        Some(&admin_jwt),
        Some(json!({ "owner_user_id": null, "status": "approved" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // -----------------------------------------------------------------------
    // 3. Full-Surface Regular-User Device Visibility Convergence (incl. Live SSE)
    // -----------------------------------------------------------------------
    // Mark peer 700000001 online in RuntimeHub
    let peer_addr: std::net::SocketAddr = "10.0.0.10:21116".parse().unwrap();
    hub.record_peer_seen_bound("700000001", Some(binding_1.clone()), peer_addr, false);

    // Before bob has ACL: bob sees 0 devices across list, overview, snapshot, client /api/peers
    let (st, bob_devs) = req_json(
        &router,
        Method::GET,
        "/admin/api/devices",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_devs["total"], 0);
    let (st, bob_ov) = req_json(
        &router,
        Method::GET,
        "/admin/api/overview",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_ov["devices"]["total"], 0);
    assert_eq!(bob_ov["online_devices"], 0);
    let (st, bob_snap) = req_json(
        &router,
        Method::GET,
        "/admin/api/presence/snapshot",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_snap["items"].as_array().unwrap().len(), 0);
    let (st, bob_client_peers) = req_json(
        &router,
        Method::GET,
        "/api/peers",
        Some(&bob_client_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_client_peers["total"], 0);

    // Open live SSE stream for bob BEFORE granting ACL
    let (st, ticket_val) = req_json(
        &router,
        Method::POST,
        "/admin/api/events/ticket",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_ticket = ticket_val["ticket"].as_str().unwrap().to_owned();
    let sse_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/api/events?ticket={bob_ticket}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut bob_sse = sse_resp.into_body().into_data_stream();
    let hello = next_sse_chunk(&mut bob_sse).await.expect("hello");
    assert!(hello.contains("event: hello"), "got {hello}");

    // Grant bob access by adding bob to ug1 (which has 'ro' on dg1!)
    let (st, _) = req_json(
        &router,
        Method::POST,
        &format!("/admin/api/user-groups/{ug1_id}/members"),
        Some(&admin_jwt),
        Some(json!({ "user_id": bob_id })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Live SSE immediately emits resync (acl_changed)!
    let resync_evt = next_sse_chunk(&mut bob_sse)
        .await
        .expect("resync after acl grant");
    assert!(
        resync_evt.contains("event: resync") && resync_evt.contains("acl_changed"),
        "expected acl_changed resync, got: {resync_evt}"
    );

    // Now bob sees 700000001 across ALL surfaces!
    let (st, bob_devs) = req_json(
        &router,
        Method::GET,
        "/admin/api/devices",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_devs["total"], 1);
    let (st, bob_ov) = req_json(
        &router,
        Method::GET,
        "/admin/api/overview",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_ov["devices"]["total"], 1);
    assert_eq!(bob_ov["online_devices"], 1);
    let (st, bob_snap) = req_json(
        &router,
        Method::GET,
        "/admin/api/presence/snapshot",
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_snap["items"].as_array().unwrap().len(), 1);
    let (st, bob_client_peers) = req_json(
        &router,
        Method::GET,
        "/api/peers",
        Some(&bob_client_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_client_peers["total"], 1);

    // Emit peer offline -> bob's SSE receives it!
    hub.mark_peer_offline_bound("700000001", Some(&binding_1), false, Some(peer_addr));
    let offline_evt = next_sse_chunk(&mut bob_sse).await.expect("peer offline");
    assert!(offline_evt.contains("peer.offline") && offline_evt.contains("700000001"));

    // Revoke bob's membership -> SSE emits resync and stops forwarding peer events!
    let (st, _) = req_json(
        &router,
        Method::DELETE,
        &format!("/admin/api/user-groups/{ug1_id}/members/{bob_id}"),
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let resync_evt2 = next_sse_chunk(&mut bob_sse)
        .await
        .expect("resync after acl revoke");
    assert!(resync_evt2.contains("event: resync"));

    // -----------------------------------------------------------------------
    // 4. Shared AB Lifecycle, LEFT JOIN Rule Fixes, Tag PATCH & 4-Tier Disambiguation
    // -----------------------------------------------------------------------
    // Personal tag PATCH (rename + color + duplicate 409)
    let (st, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/ab/personal/tags",
        Some(&alice_jwt),
        Some(json!({ "name": "Prod" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = req_json(
        &router,
        Method::POST,
        "/admin/api/ab/personal/tags",
        Some(&alice_jwt),
        Some(json!({ "name": "Staging" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, patched_tag) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/ab/personal/tags/Prod",
        Some(&alice_jwt),
        Some(json!({ "name": "Production", "color": 123456 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "patch personal tag: {patched_tag}");
    assert_eq!(patched_tag["tag"]["name"], "Production");
    assert_eq!(patched_tag["tag"]["color"], 123456);
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        "/admin/api/ab/personal/tags/Production",
        Some(&alice_jwt),
        Some(json!({ "name": "Staging" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Alice creates a shared AB with 0 rules -> owner AND admin MUST see it with rule=3!
    let (st, ab1) = req_json(
        &router,
        Method::POST,
        "/admin/api/ab/shared",
        Some(&alice_jwt),
        Some(json!({ "name": "Ops Shared", "note": "team book" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create shared ab: {ab1}");
    let ab1_guid = ab1["guid"].as_str().unwrap().to_owned();
    assert_eq!(ab1["rule"], 3);
    assert_eq!(ab1["is_owner"], true);
    assert_eq!(ab1["can_manage_rules"], true);

    // Client /api/ab/shared/profiles for owner (alice) & admin with 0 rules -> rule=3!
    for (label, tok) in [("alice", &alice_client_tok), ("admin", &admin_client_tok)] {
        let (st, profs) = req_json(
            &router,
            Method::POST,
            "/api/ab/shared/profiles",
            Some(tok),
            Some(json!({ "current": 1, "pageSize": 50 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{label} shared profiles: {profs}");
        assert_eq!(profs["total"], 1, "{label} must see 0-rule book");
        assert_eq!(profs["data"][0]["guid"], ab1_guid);
        assert_eq!(profs["data"][0]["rule"], 3, "{label} must get rule=3");
    }

    // Add everyone=1 (ro) rule -> owner & admin STILL get rule=3 (not degraded to 1)!
    let (st, _) = req_json(
        &router,
        Method::PUT,
        &format!("/admin/api/ab/shared/{ab1_guid}/rules"),
        Some(&alice_jwt),
        Some(json!({ "principal_type": "everyone", "rule": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for (label, tok) in [("alice", &alice_client_tok), ("admin", &admin_client_tok)] {
        let (st, profs) = req_json(
            &router,
            Method::POST,
            "/api/ab/shared/profiles",
            Some(tok),
            Some(json!({ "current": 1, "pageSize": 50 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            profs["data"][0]["rule"], 3,
            "{label} stays rule=3 with everyone=1"
        );
    }

    // Add peer with password -> Admin API masks password (`has_password: true`, no plaintext)
    let (st, _) = req_json(
        &router,
        Method::POST,
        &format!("/admin/api/ab/shared/{ab1_guid}/peers"),
        Some(&alice_jwt),
        Some(json!({ "peer_id": "888000111", "alias": "Jumpbox", "password": "SuperSecretHostPassword!" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, detail) = req_json(
        &router,
        Method::GET,
        &format!("/admin/api/ab/shared/{ab1_guid}"),
        Some(&alice_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail["peers"][0]["has_password"], true);
    assert!(detail["peers"][0].get("password").is_none());

    // Bob gets everyone=1 (ro): cannot add peer (403); upgrade bob via direct user rule=3 (full)
    let (st, _) = req_json(
        &router,
        Method::POST,
        &format!("/admin/api/ab/shared/{ab1_guid}/peers"),
        Some(&bob_jwt),
        Some(json!({ "peer_id": "888000222" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = req_json(
        &router,
        Method::PUT,
        &format!("/admin/api/ab/shared/{ab1_guid}/rules"),
        Some(&alice_jwt),
        Some(json!({ "principal_type": "user", "principal_id": bob_id, "rule": 3 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Bob with rule=3 CAN rename/note the book, but CANNOT manage rules (403) and CANNOT delete book (403)!
    let (st, renamed) = req_json(
        &router,
        Method::PATCH,
        &format!("/admin/api/ab/shared/{ab1_guid}"),
        Some(&bob_jwt),
        Some(json!({ "name": "Ops Shared Renamed", "note": "edited by full" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bob rule=3 rename: {renamed}");
    assert_eq!(renamed["name"], "Ops Shared Renamed");
    let (st, _) = req_json(
        &router,
        Method::GET,
        &format!("/admin/api/ab/shared/{ab1_guid}/rules"),
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = req_json(
        &router,
        Method::DELETE,
        &format!("/admin/api/ab/shared/{ab1_guid}"),
        Some(&bob_jwt),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Collision disambiguation in client /api/ab/shared/profiles (reserved + duplicate names)
    let mut created_guids = Vec::new();
    for name in ["My address book", "Legacy address book", "Team", "Team"] {
        let (st, created) = req_json(
            &router,
            Method::POST,
            "/admin/api/ab/shared",
            Some(&alice_jwt),
            Some(json!({ "name": name })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        created_guids.push(created["guid"].as_str().unwrap().to_owned());
    }
    let (st, profs) = req_json(
        &router,
        Method::POST,
        "/api/ab/shared/profiles",
        Some(&alice_client_tok),
        Some(json!({ "current": 1, "pageSize": 50 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let items = profs["data"].as_array().unwrap();
    let names: std::collections::HashSet<&str> =
        items.iter().map(|x| x["name"].as_str().unwrap()).collect();
    assert_eq!(
        names.len(),
        items.len(),
        "all disambiguated names must be unique: {items:?}"
    );
    assert!(!names.contains("My address book"));
    assert!(!names.contains("Legacy address book"));

    // Demoting/disabling bob preserves user row, owned books & rules
    let (st, bob_book) = req_json(
        &router,
        Method::POST,
        "/admin/api/ab/shared",
        Some(&bob_jwt),
        Some(json!({ "name": "Bob Owned Book" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bob_book_guid = bob_book["guid"].as_str().unwrap().to_owned();
    let (st, _) = req_json(
        &router,
        Method::PATCH,
        &format!("/admin/api/users/{bob_id}"),
        Some(&admin_jwt),
        Some(json!({ "is_active": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, admin_sees_bob_book) = req_json(
        &router,
        Method::GET,
        &format!("/admin/api/ab/shared/{bob_book_guid}"),
        Some(&admin_jwt),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "disabling user preserves owned shared AB: {admin_sees_bob_book}"
    );
    assert_eq!(admin_sees_bob_book["book"]["owner_user_id"], bob_id);

    // -----------------------------------------------------------------------
    // 5. Real Multi-Task Concurrency & 7-Level Lock Order Stress Tests
    //    (Zero deadlocks, clean outcomes, in-tx authz recheck on AB & Device writes)
    // -----------------------------------------------------------------------
    // 5A: Concurrent "device owner/group mixed PATCH <-> delete user"
    for round in 0..8 {
        let u = store
            .create_user(CreateUserInput {
                username: format!("race_user_{round}"),
                email: None,
                display_name: None,
                password_hash: Some(hash_password("Pass!123456").unwrap()),
                role: "user".to_owned(),
                note: None,
            })
            .await
            .unwrap();
        let peer = format!("710000{round:03}");
        store
            .register_peer_pk(PeerRecord {
                peer_id: peer.clone(),
                hw_uuid: vec![round as u8; 4],
                pk: vec![(round + 10) as u8; 32],
                last_ip: "10.1.0.1".to_owned(),
                updated_at: OffsetDateTime::now_utc(),
                binding: None,
            })
            .await
            .unwrap();
        store
            .update_device_admin(
                &peer,
                UpdateDeviceAdminInput {
                    owner_user_id: Some(Some(u.id.clone())),
                    device_group_id: Some(Some(dg1_id.clone())),
                    ..UpdateDeviceAdminInput::default()
                },
                None,
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let s1 = store.clone();
        let s2 = store.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let uid_clone = u.id.clone();
        let peer_clone = peer.clone();
        let dg_clone = dg1_id.clone();

        let t1 = tokio::spawn(async move {
            b1.wait().await;
            s1.update_device_with_principal(
                None,
                &peer_clone,
                UpdateDeviceAdminInput {
                    owner_user_id: Some(Some(uid_clone)),
                    device_group_id: Some(Some(dg_clone)),
                    alias: Some(Some("RacePatched".to_owned())),
                    ..UpdateDeviceAdminInput::default()
                },
                None,
            )
            .await
        });
        let uid_del = u.id.clone();
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            s2.delete_user_admin(&uid_del, None, None).await
        });

        let (r1, r2) = tokio::join!(t1, t2);
        let r1 = r1.expect("task 1 no panic");
        let r2 = r2.expect("task 2 no panic");
        assert!(r2.is_ok(), "delete_user_admin round {round} failed: {r2:?}");
        // Patch either committed before delete, got NotFound (user deleted), or Conflict (retry exhausted) — NEVER Sqlx deadlock!
        if let Err(err) = r1 {
            assert!(
                matches!(
                    err,
                    cinder_store::StoreError::NotFound(_) | cinder_store::StoreError::Conflict(_)
                ),
                "unexpected error on concurrent device patch <-> delete user: {err:?}"
            );
        }
    }

    // 5B: Concurrent "delete user_group <-> upsert polymorphic rules (device_group_acl + shared_ab_rule)"
    let alice_user = store.get_user_by_id(&alice_id).await.unwrap().unwrap();
    for round in 0..8 {
        let g = store
            .create_user_group(&format!("RaceGrp-{round}"), None, None)
            .await
            .unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let s1 = store.clone();
        let s2 = store.clone();
        let s3 = store.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let b3 = Arc::clone(&barrier);
        let gid1 = g.id.clone();
        let gid2 = g.id.clone();
        let gid3 = g.id.clone();
        let dg_c = dg1_id.clone();
        let ab_c = ab1_guid.clone();
        let alice_c = alice_user.clone();

        let t1 = tokio::spawn(async move {
            b1.wait().await;
            s1.upsert_device_group_acl(&dg_c, "user_group", &gid1, "rw", None)
                .await
        });
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            s2.upsert_shared_ab_rule(&alice_c, &ab_c, "user_group", Some(&gid2), 2, None)
                .await
        });
        let t3 = tokio::spawn(async move {
            b3.wait().await;
            s3.delete_user_group(&gid3, None).await
        });

        let (r1, r2, r3) = tokio::join!(t1, t2, t3);
        let r1 = r1.expect("t1");
        let r2 = r2.expect("t2");
        let r3 = r3.expect("t3");
        assert!(r3.is_ok(), "delete_user_group failed: {r3:?}");
        if let Err(err) = r1 {
            assert!(
                matches!(err, cinder_store::StoreError::NotFound(_)),
                "unexpected error on device ACL race: {err:?}"
            );
        }
        if let Err(err) = r2 {
            assert!(
                matches!(err, cinder_store::StoreError::NotFound(_)),
                "unexpected error on shared AB rule race: {err:?}"
            );
        }
        // After delete_user_group completes, ZERO orphaned rules may reference g.id!
        let remaining_acls = store.list_device_group_acls(&dg1_id).await.unwrap();
        assert!(
            remaining_acls.iter().all(|a| a.principal_id != g.id),
            "orphaned device_group_acl remained after delete_user_group"
        );
        let remaining_rules = store
            .list_shared_ab_rules(&alice_user, &ab1_guid)
            .await
            .unwrap();
        assert!(
            remaining_rules
                .iter()
                .all(|r| r.principal_id.as_deref() != Some(g.id.as_str())),
            "orphaned address_book_rule remained after delete_user_group"
        );
    }

    // 5C (Reaudit v5 §二.2): Concurrent "Shared AB content write <-> remove_user_group_member"
    // AND "Regular user device PATCH <-> revoke device_group ACL"
    let charlie = store
        .create_user(CreateUserInput {
            username: "charlie".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("Pass!123456").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let charlie_principal = Principal {
        user_id: charlie.id.clone(),
        username: charlie.username.clone(),
        display_name: None,
        email: None,
        role: Role::User,
        token_version: charlie.token_version,
    };

    let race_ab = store
        .create_shared_ab(&alice_user, "InTxRecheckBook", None, None)
        .await
        .unwrap();
    for round in 0..8 {
        let g = store
            .create_user_group(&format!("InTxGrp-{round}"), None, None)
            .await
            .unwrap();
        store
            .add_user_group_member(&g.id, &charlie.id, None)
            .await
            .unwrap();
        store
            .upsert_shared_ab_rule(
                &alice_user,
                &race_ab.guid,
                "user_group",
                Some(&g.id),
                2,
                None,
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let s1 = store.clone();
        let s2 = store.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let ab_g = race_ab.guid.clone();
        let ch = charlie.clone();
        let gid = g.id.clone();
        let cid = charlie.id.clone();
        let peer_tag = format!("99000{round:04}");
        let peer_tag_c = peer_tag.clone();

        let t_write = tokio::spawn(async move {
            b1.wait().await;
            s1.add_ab_peer(
                &ch,
                &ab_g,
                AddAbPeerInput {
                    peer_id: peer_tag_c,
                    alias: Some("RacePeer".to_owned()),
                    username: None,
                    hostname: None,
                    platform: None,
                    password_hash: None,
                    password_plain: None,
                    force_always_relay: false,
                    rdp_port: None,
                    rdp_username: None,
                    note: None,
                    tags: Vec::new(),
                },
            )
            .await
        });
        let t_revoke = tokio::spawn(async move {
            b2.wait().await;
            s2.remove_user_group_member(&gid, &cid, None).await
        });

        let (rw, rr) = tokio::join!(t_write, t_revoke);
        let rw = rw.expect("t_write");
        let rr = rr.expect("t_revoke");
        assert!(rr.is_ok(), "remove_user_group_member failed: {rr:?}");
        if let Err(err) = &rw {
            assert!(
                matches!(err, cinder_store::StoreError::Forbidden(_)),
                "revoked AB write must fail with Forbidden, got: {err:?}"
            );
        }
        // After revoke completes, a subsequent write MUST ALWAYS fail with Forbidden!
        let after = store
            .add_ab_peer(
                &charlie,
                &race_ab.guid,
                AddAbPeerInput {
                    peer_id: format!("99999{round:04}"),
                    alias: None,
                    username: None,
                    hostname: None,
                    platform: None,
                    password_hash: None,
                    password_plain: None,
                    force_always_relay: false,
                    rdp_port: None,
                    rdp_username: None,
                    note: None,
                    tags: Vec::new(),
                },
            )
            .await;
        assert!(
            matches!(after, Err(cinder_store::StoreError::Forbidden(_))),
            "post-revoke AB write must be Forbidden, got: {after:?}"
        );
        let _ = store.delete_user_group(&g.id, None).await;
    }

    // Regular user device PATCH <-> revoke device_group ACL
    for round in 0..8 {
        let acl = store
            .upsert_device_group_acl(&dg1_id, "user", &charlie.id, "rw", None)
            .await
            .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let s1 = store.clone();
        let s2 = store.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let cp = charlie_principal.clone();
        let dg_c = dg1_id.clone();
        let acl_id = acl.id.clone();

        let t_patch = tokio::spawn(async move {
            b1.wait().await;
            s1.update_device_with_principal(
                Some(&cp),
                "700000001",
                UpdateDeviceAdminInput {
                    note: Some(Some(format!("race-note-{round}"))),
                    ..UpdateDeviceAdminInput::default()
                },
                None,
            )
            .await
        });
        let t_revoke = tokio::spawn(async move {
            b2.wait().await;
            s2.delete_device_group_acl(&dg_c, &acl_id, None).await
        });

        let (rp, rr) = tokio::join!(t_patch, t_revoke);
        let rp = rp.expect("t_patch");
        let rr = rr.expect("t_revoke");
        assert!(rr.is_ok(), "delete_device_group_acl failed: {rr:?}");
        if let Err(err) = &rp {
            assert!(
                matches!(
                    err,
                    cinder_store::StoreError::Forbidden(_) | cinder_store::StoreError::Conflict(_)
                ),
                "revoked device patch must fail with Forbidden/Conflict, got: {err:?}"
            );
        }
        // Subsequent patch after revoke MUST be Forbidden!
        let after = store
            .update_device_with_principal(
                Some(&charlie_principal),
                "700000001",
                UpdateDeviceAdminInput {
                    note: Some(Some("must-fail".to_owned())),
                    ..UpdateDeviceAdminInput::default()
                },
                None,
            )
            .await;
        assert!(
            matches!(after, Err(cinder_store::StoreError::Forbidden(_))),
            "post-revoke device patch must be Forbidden, got: {after:?}"
        );
    }
}

#[tokio::test]
async fn sqlite_p2_4_groups_acl_shared_ab_and_concurrency() {
    let (_tmp, store) = setup_sqlite_store().await;
    run_p2_4_full_suite(store).await;
}

#[tokio::test]
async fn postgres_p2_4_groups_acl_shared_ab_and_concurrency() {
    let Some((store, base_url, schema)) = setup_postgres_store().await else {
        eprintln!(
            "skipping postgres_p2_4_groups_acl_shared_ab_and_concurrency (CINDER_TEST_POSTGRES_URL not set)"
        );
        return;
    };
    run_p2_4_full_suite(store.clone()).await;
    store.close().await;
    teardown_postgres_schema(&base_url, &schema).await;
}
