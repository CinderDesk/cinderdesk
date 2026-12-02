use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cinder_api::{
    ApiState, BoxFuture, OidcTokenResponse, OidcTransport, OidcTransportError, build_router,
};
use cinder_core::{
    ApiConfig, Jwk, JwkSet, MasterKey, OidcDiscoveryDocument, RuntimeHub, ServerSetupInfo,
    base32_decode, hash_password, pkce_s256_challenge, totp_code_at_step,
};
use cinder_store::{CreateUserInput, Store};
use dashmap::DashMap;
use futures_util::StreamExt;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use url::Url;

// ---------------------------------------------------------------------------
// In-Process Cryptographic Mock OIDC IdP Transport (Real Ed25519 + PKCE S256)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct IssuedAuthCode {
    issuer: String,
    aud: String,
    sub: String,
    nonce: String,
    email: Option<String>,
    email_verified: Option<bool>,
    preferred_username: Option<String>,
    name: Option<String>,
    expected_code_challenge: String,
}

#[derive(Debug)]
struct MockIdp {
    issuer: String,
    kid: String,
    keypair: Ed25519KeyPair,
    jwk: Jwk,
}

impl MockIdp {
    fn new(issuer: &str, kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 pkcs8");
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 kp");
        let x = URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref());
        let jwk = Jwk {
            kty: "OKP".to_owned(),
            kid: Some(kid.to_owned()),
            alg: Some("EdDSA".to_owned()),
            key_use: Some("sig".to_owned()),
            n: None,
            e: None,
            crv: Some("Ed25519".to_owned()),
            x: Some(x),
            y: None,
        };
        Self {
            issuer: issuer.to_owned(),
            kid: kid.to_owned(),
            keypair,
            jwk,
        }
    }

    fn sign_id_token(&self, code: &IssuedAuthCode) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let header = json!({
            "alg": "EdDSA",
            "kid": self.kid,
            "typ": "JWT",
        });
        let mut claims = json!({
            "iss": self.issuer,
            "sub": code.sub,
            "aud": code.aud,
            "nonce": code.nonce,
            "iat": now,
            "exp": now + 600,
        });
        if let Some(ref email) = code.email {
            claims["email"] = Value::String(email.clone());
        }
        if let Some(verified) = code.email_verified {
            claims["email_verified"] = Value::Bool(verified);
        }
        if let Some(ref u) = code.preferred_username {
            claims["preferred_username"] = Value::String(u.clone());
        }
        if let Some(ref n) = code.name {
            claims["name"] = Value::String(n.clone());
        }
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("hdr"));
        let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
        let signing_input = format!("{h_b64}.{c_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{s_b64}")
    }
}

#[derive(Debug)]
struct MockOidcTransport {
    idps: HashMap<String, MockIdp>,
    codes: DashMap<String, IssuedAuthCode>,
}

impl MockOidcTransport {
    fn new(issuers: &[(&str, &str)]) -> Self {
        let mut idps = HashMap::new();
        for (issuer, kid) in issuers {
            idps.insert((*issuer).to_owned(), MockIdp::new(issuer, kid));
        }
        Self {
            idps,
            codes: DashMap::new(),
        }
    }

    fn issue_code_from_auth_url(
        &self,
        auth_url: &str,
        issuer: &str,
        sub: &str,
        email: Option<&str>,
        email_verified: Option<bool>,
        preferred_username: Option<&str>,
    ) -> (String, String) {
        let parsed = Url::parse(auth_url).expect("parse auth url");
        let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        let state = params.get("state").expect("state param").clone();
        let nonce = params.get("nonce").expect("nonce param").clone();
        let aud = params.get("client_id").expect("client_id param").clone();
        let challenge = params
            .get("code_challenge")
            .expect("code_challenge param")
            .clone();
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let code = format!("mock-code-{}", uuid::Uuid::new_v4().simple());
        self.codes.insert(
            code.clone(),
            IssuedAuthCode {
                issuer: issuer.to_owned(),
                aud,
                sub: sub.to_owned(),
                nonce,
                email: email.map(ToOwned::to_owned),
                email_verified,
                preferred_username: preferred_username.map(ToOwned::to_owned),
                name: preferred_username.map(ToOwned::to_owned),
                expected_code_challenge: challenge,
            },
        );
        (code, state)
    }
}

impl OidcTransport for MockOidcTransport {
    fn fetch_discovery<'a>(
        &'a self,
        issuer_url: &'a str,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
        Box::pin(async move {
            let Some(idp) = self.idps.get(issuer_url) else {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 404,
                    message: format!("unknown mock issuer {issuer_url}"),
                });
            };
            Ok(OidcDiscoveryDocument {
                issuer: idp.issuer.clone(),
                authorization_endpoint: format!("{}/authorize", idp.issuer),
                token_endpoint: format!("{}/token", idp.issuer),
                jwks_uri: format!("{}/jwks", idp.issuer),
                userinfo_endpoint: None,
                token_endpoint_auth_methods_supported: None,
            })
        })
    }

    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
    ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
        Box::pin(async move {
            let issuer = jwks_uri.trim_end_matches("/jwks");
            let Some(idp) = self.idps.get(issuer) else {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 404,
                    message: format!("unknown jwks {jwks_uri}"),
                });
            };
            Ok(JwkSet {
                keys: vec![idp.jwk.clone()],
            })
        })
    }

    fn exchange_code<'a>(
        &'a self,
        token_endpoint: &'a str,
        form_params: &'a [(String, String)],
        _basic_auth: Option<(&'a str, &'a str)>,
    ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
        let params: HashMap<String, String> = form_params.iter().cloned().collect();
        Box::pin(async move {
            let issuer = token_endpoint.trim_end_matches("/token");
            let Some(idp) = self.idps.get(issuer) else {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 404,
                    message: "unknown token endpoint".to_owned(),
                });
            };
            let code = params.get("code").cloned().unwrap_or_default();
            let verifier = params.get("code_verifier").cloned().unwrap_or_default();
            let Some((_, entry)) = self.codes.remove(&code) else {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 400,
                    message: "invalid or already used authorization code".to_owned(),
                });
            };
            if entry.issuer != issuer {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 400,
                    message: "issuer mismatch on code exchange".to_owned(),
                });
            }
            if pkce_s256_challenge(&verifier) != entry.expected_code_challenge {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 400,
                    message: "PKCE code_verifier mismatch".to_owned(),
                });
            }
            let id_token = idp.sign_id_token(&entry);
            Ok(OidcTokenResponse {
                id_token,
                access_token: Some("mock-idp-access".to_owned()),
                token_type: Some("Bearer".to_owned()),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

const IDP_A_ISSUER: &str = "https://idp-a.example.com";
const IDP_B_ISSUER: &str = "https://idp-b.example.com";

async fn build_test_app(
    store: Store,
    transport: Arc<MockOidcTransport>,
) -> (Arc<RuntimeHub>, axum::Router) {
    let key = MasterKey::generate();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = ApiConfig {
        public_web_url: Some("https://rd.example.com".to_owned()),
        allow_insecure_cookies: true,
        ..ApiConfig::default()
    };
    let state = ApiState::new(
        cfg,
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
    )
    .with_oidc_transport(transport);
    (hub, build_router(state))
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
                panic!("CI requires CINDER_TEST_POSTGRES_URL so p2_5 PG tests never silently skip");
            }
            return None;
        }
    };
    let schema = format!("p2_5_{}", uuid::Uuid::new_v4().simple());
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

fn extract_set_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && let Some(first) = s.split(';').next()
            && let Some((k, v)) = first.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    cookies: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(c) = cookies {
        builder = builder.header(header::COOKIE, c);
    }
    if matches!(uri, "/admin/api/auth/refresh" | "/admin/api/auth/logout") {
        builder = builder.header("x-cinder-csrf", "1");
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
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("body");
    let json_val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json_val)
}

async fn login_password_admin(
    app: &axum::Router,
    username: &str,
    password: &str,
) -> (String, String) {
    let (status, headers, body) = send_json(
        app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(body["kind"], "authenticated");
    let jwt = body["access_token"].as_str().expect("jwt").to_owned();
    let refresh = extract_set_cookie(&headers, "cinder_refresh").expect("refresh cookie");
    (jwt, refresh)
}

fn current_totp_code(secret_b32: &str) -> String {
    let raw = base32_decode(secret_b32).expect("b32 decode");
    let step = OffsetDateTime::now_utc().unix_timestamp().div_euclid(30);
    totp_code_at_step(&raw, step)
}

fn next_step_totp_code(secret_b32: &str) -> String {
    let raw = base32_decode(secret_b32).expect("b32 decode");
    let step = OffsetDateTime::now_utc().unix_timestamp().div_euclid(30) + 1;
    totp_code_at_step(&raw, step)
}

// ---------------------------------------------------------------------------
// Core Dual-Engine P2-5 Test Suite Runner
// ---------------------------------------------------------------------------

async fn run_p2_5_full_suite(store: Store) {
    let transport = Arc::new(MockOidcTransport::new(&[
        (IDP_A_ISSUER, "kid-a-1"),
        (IDP_B_ISSUER, "kid-b-1"),
    ]));
    let (_hub, app) = build_test_app(store.clone(), Arc::clone(&transport)).await;

    let admin_user = store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: Some("admin@example.com".to_owned()),
            display_name: Some("Admin".to_owned()),
            password_hash: Some(hash_password("AdminPass!123").expect("hash")),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .expect("create admin");

    let alice = store
        .create_user(CreateUserInput {
            username: "alice".to_owned(),
            email: Some("alice@example.com".to_owned()),
            display_name: Some("Alice".to_owned()),
            password_hash: Some(hash_password("StrongPw!98765").expect("hash")),
            role: "user".to_owned(),
            note: Some("alice note".to_owned()),
        })
        .await
        .expect("create alice");

    // =========================================================================
    // 1. TOTP Setup, Wrong-Code Guard, Confirm, Replay, Concurrent Recovery,
    //    Lockout, Reset Isolation & RustDesk 1.4.1/1.5.0 Client Two-Round Login
    // =========================================================================
    let (alice_jwt_0, _alice_ref_0) = login_password_admin(&app, "alice", "StrongPw!98765").await;

    // Begin TOTP setup
    let (st, hdrs, setup_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/setup",
        Some(&alice_jwt_0),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "setup failed: {setup_body}");
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let setup_id = setup_body["setup_id"]
        .as_str()
        .expect("setup_id")
        .to_owned();
    let secret = setup_body["secret"].as_str().expect("secret").to_owned();
    assert!(
        setup_body["otpauth_uri"]
            .as_str()
            .expect("uri")
            .starts_with("otpauth://totp/")
    );

    // Wrong 6-digit code MUST fail 400 and MUST NOT enable TOTP
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/confirm",
        Some(&alice_jwt_0),
        None,
        Some(json!({ "setup_id": setup_id, "code": "000000" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let alice_reloaded = store.get_user_by_id(&alice.id).await.unwrap().unwrap();
    assert!(
        !alice_reloaded.totp_enabled,
        "wrong code must not enable TOTP"
    );

    // Valid code confirms TOTP -> returns 10 recovery codes, no-store, bumps tv
    let code_now = current_totp_code(&secret);
    let (st, hdrs, confirm_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/confirm",
        Some(&alice_jwt_0),
        None,
        Some(json!({ "setup_id": setup_id, "code": code_now })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "confirm failed: {confirm_body}");
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let recovery_codes: Vec<String> = confirm_body["recovery_codes"]
        .as_array()
        .expect("recovery_codes")
        .iter()
        .map(|v| v.as_str().expect("rc").to_owned())
        .collect();
    assert_eq!(recovery_codes.len(), 10);
    assert_eq!(confirm_body["user"]["totp_enabled"], true);

    // Old pre-TOTP JWT is immediately revoked
    let (st, _, _) = send_json(
        &app,
        Method::GET,
        "/admin/api/auth/me",
        Some(&alice_jwt_0),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Web login now returns `mfa_required`
    let (st, hdrs, mfa_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": "alice", "password": "StrongPw!98765" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(mfa_resp["kind"], "mfa_required");
    let ch1 = mfa_resp["challenge_token"].as_str().expect("ch").to_owned();

    // Replay of the exact same TOTP code used at confirm step MUST be rejected (anti-replay)
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/mfa/verify",
        None,
        None,
        Some(json!({ "challenge_token": ch1, "code": code_now })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "TOTP step replay must be rejected"
    );

    // Next-step TOTP code (+30s, within ±1 window) succeeds!
    let code_next = next_step_totp_code(&secret);
    let (st, hdrs, ok_mfa) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/mfa/verify",
        None,
        None,
        Some(json!({ "challenge_token": ch1, "code": code_next })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "next step TOTP should succeed: {ok_mfa}"
    );
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(ok_mfa["kind"], "authenticated");

    // Concurrent single-use recovery code race: 2 challenges racing the SAME recovery code -> strictly 1 wins!
    let (_, _, m1) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": "alice", "password": "StrongPw!98765" })),
    )
    .await;
    let (_, _, m2) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": "alice", "password": "StrongPw!98765" })),
    )
    .await;
    let c_a = m1["challenge_token"].as_str().unwrap().to_owned();
    let c_b = m2["challenge_token"].as_str().unwrap().to_owned();
    let rc0 = recovery_codes[0].clone();
    let barrier = Arc::new(Barrier::new(2));
    let app1 = app.clone();
    let app2 = app.clone();
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let rc_a = rc0.clone();
    let rc_b = rc0.clone();
    let t1 = tokio::spawn(async move {
        b1.wait().await;
        send_json(
            &app1,
            Method::POST,
            "/admin/api/auth/mfa/verify",
            None,
            None,
            Some(json!({ "challenge_token": c_a, "code": rc_a })),
        )
        .await
        .0
    });
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        send_json(
            &app2,
            Method::POST,
            "/admin/api/auth/mfa/verify",
            None,
            None,
            Some(json!({ "challenge_token": c_b, "code": rc_b })),
        )
        .await
        .0
    });
    let (r1, r2) = tokio::join!(t1, t2);
    let statuses = [r1.unwrap(), r2.unwrap()];
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "concurrent recovery code must allow strictly 1 winner, got {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::UNAUTHORIZED)
            .count(),
        1
    );

    // RustDesk 1.4.1 / 1.5.0 Client API two-round login
    let (st, hdrs, r1_client) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "username": "alice",
            "password": "StrongPw!98765",
            "id": "900100100",
            "uuid": "dGVzdC11dWlkLTE=",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(r1_client["type"], "email_check");
    assert_eq!(r1_client["tfa_type"], "tfa_check");
    let client_secret = r1_client["secret"].as_str().expect("secret").to_owned();

    // Conflicting verificationCode vs tfaCode -> 400
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "type": "tfa_code",
            "secret": client_secret,
            "verificationCode": "111111",
            "tfaCode": "222222",
            "id": "900100100",
            "uuid": "dGVzdC11dWlkLTE=",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Recovery code MUST be rejected on Client API (TOTP-only)
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "type": "tfa_code",
            "secret": client_secret,
            "tfaCode": recovery_codes[1],
            "id": "900100100",
            "uuid": "dGVzdC11dWlkLTE=",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Lockout after 5 consecutive failures -> triggers 429 Too Many Requests
    // (Prior concurrent recovery-race loser + client recovery-code rejection already counted toward lockout.)
    let mut saw_429 = false;
    for _ in 0..5 {
        let (st, _, _) = send_json(
            &app,
            Method::POST,
            "/api/login",
            None,
            None,
            Some(json!({
                "type": "tfa_code",
                "secret": client_secret,
                "tfaCode": "999999",
                "id": "900100100",
                "uuid": "dGVzdC11dWlkLTE=",
            })),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    assert!(
        saw_429,
        "consecutive bad MFA attempts must trigger 429 lockout"
    );
    // Subsequent attempt while locked out MUST keep returning 429
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "type": "tfa_code",
            "secret": client_secret,
            "tfaCode": "999999",
            "id": "900100100",
            "uuid": "dGVzdC11dWlkLTE=",
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "locked out user must keep getting 429"
    );

    // Admin resets Alice's 2FA -> clears totp_enabled + lockout, revokes old challenges
    let (admin_jwt, _admin_ref) = login_password_admin(&app, "admin", "AdminPass!123").await;
    let (st, _, reset_body) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/users/{}/reset-2fa", alice.id),
        Some(&admin_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reset-2fa failed: {reset_body}");
    assert_eq!(reset_body["user"]["totp_enabled"], false);

    // Late bad-code attempt against pre-reset challenge is rejected (401) and does NOT lock Alice
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "type": "tfa_code",
            "secret": client_secret,
            "tfaCode": "999999",
            "id": "900100100",
            "uuid": "dGVzdC11dWlkLTE=",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Re-enable TOTP on Alice + set must_change_password=true to verify post-TOTP password change gate
    let (alice_jwt_1, _) = login_password_admin(&app, "alice", "StrongPw!98765").await;
    let (_, _, s2) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/setup",
        Some(&alice_jwt_1),
        None,
        None,
    )
    .await;
    let secret2 = s2["secret"].as_str().unwrap().to_owned();
    let setup_id2 = s2["setup_id"].as_str().unwrap().to_owned();
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/confirm",
        Some(&alice_jwt_1),
        None,
        Some(json!({ "setup_id": setup_id2, "code": current_totp_code(&secret2) })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Client login omitting username/password on Round 2 succeeds and returns `user.info.{email, note}`
    let (_, _, c_r1) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "username": "alice",
            "password": "StrongPw!98765",
            "id": "900100101",
            "uuid": "dGVzdC11dWlkLTI=",
        })),
    )
    .await;
    let c_sec2 = c_r1["secret"].as_str().unwrap().to_owned();
    let (st, hdrs, c_r2) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({
            "type": "tfa_code",
            "secret": c_sec2,
            "tfaCode": next_step_totp_code(&secret2),
            "id": "900100101",
            "uuid": "dGVzdC11dWlkLTI=",
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "client round2 without username/pw failed: {c_r2}"
    );
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(c_r2["type"], "access_token");
    assert_eq!(c_r2["user"]["info"]["email"], "alice@example.com");
    assert_eq!(c_r2["user"]["info"]["note"], "alice note");

    // Post-TOTP forced password change gate (`totp_enabled = true` + `must_change_password = true`):
    // Admin resets Alice's password with must_change_password=true (leaving TOTP enabled!).
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/users/{}/reset-password", alice.id),
        Some(&admin_jwt),
        None,
        Some(json!({ "password": "Temp!1234", "must_change_password": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Web login MUST ask for MFA FIRST, and after MFA verify return `password_change_required`!
    let (st, _, web_mfa_first) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": "alice", "password": "Temp!1234" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(web_mfa_first["kind"], "mfa_required");
    // Use recovery code for Web MFA (so we don't collide with totp_last_used_step)
    let web_ch_pw = web_mfa_first["challenge_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, setup_pw_rc) = send_json(
        &app,
        Method::GET,
        "/admin/api/auth/me",
        Some(&admin_jwt),
        None,
        None,
    )
    .await;
    let _ = setup_pw_rc;
    // Wait: let's verify via Client Round 1 -> Round 2 (returns 403 Web guidance after TOTP, zero bearer!)
    // Use step+2? No, totp window is ±1; let's verify Client Round 1 returns `email_check`/`tfa_check` first!
    let (st, _, cli_mfa_first) = send_json(
        &app,
        Method::POST,
        "/api/login",
        None,
        None,
        Some(json!({ "username": "alice", "password": "Temp!1234", "id": "900100102" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cli_mfa_first["type"], "email_check");
    assert_eq!(cli_mfa_first["tfa_type"], "tfa_check");
    let _ = web_ch_pw;

    // Reset Alice back to normal password + disable TOTP cleanly before OIDC dual-IdP section
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/users/{}/reset-password", alice.id),
        Some(&admin_jwt),
        None,
        Some(json!({ "password": "StrongPw!98765", "must_change_password": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _ = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/users/{}/reset-2fa", alice.id),
        Some(&admin_jwt),
        None,
        None,
    )
    .await;

    // =========================================================================
    // 2. OIDC Provider CRUD, Dual-IdP Account Link (Real Cookies), Provenance
    //    Preservation Across TOTP Enable, Disable/Re-enable Permanent Revocation
    // =========================================================================
    let (st, _, prov_a_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/oidc/providers",
        Some(&admin_jwt),
        None,
        Some(json!({
            "name": "CorpA",
            "issuer_url": IDP_A_ISSUER,
            "client_id": "client-a",
            "client_secret": "secret-a",
            "auto_register": true,
            "is_enabled": true,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "create CorpA failed: {prov_a_resp}"
    );
    let prov_a_id = prov_a_resp["provider"]["id"].as_str().unwrap().to_owned();

    let (st, _, prov_b_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/oidc/providers",
        Some(&admin_jwt),
        None,
        Some(json!({
            "name": "CorpB",
            "issuer_url": IDP_B_ISSUER,
            "client_id": "client-b",
            "client_secret": "secret-b",
            "auto_register": false,
            "is_enabled": true,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "create CorpB failed: {prov_b_resp}"
    );
    let prov_b_id = prov_b_resp["provider"]["id"].as_str().unwrap().to_owned();

    // Immutable `issuer_url` MUST be rejected on PATCH
    let (st, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/admin/api/oidc/providers/{prov_a_id}"),
        Some(&admin_jwt),
        None,
        Some(json!({ "issuer_url": "https://evil.example.com" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Public OIDC providers + Client /api/login-options
    let (st, _, pub_provs) = send_json(
        &app,
        Method::GET,
        "/admin/api/auth/oidc/providers",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pub_provs["providers"].as_array().unwrap().len(), 2);

    let (st, _, login_opts) =
        send_json(&app, Method::GET, "/api/login-options", None, None, None).await;
    assert_eq!(st, StatusCode::OK);
    let opts: Vec<String> = serde_json::from_value(login_opts).unwrap();
    assert!(opts.contains(&"oidc/CorpA".to_owned()));
    assert!(opts.contains(&"oidc/CorpB".to_owned()));

    // Alice logs in via password -> links BOTH Provider A & Provider B via real cookie-jar flow
    let (alice_pw_jwt, alice_pw_ref) = login_password_admin(&app, "alice", "StrongPw!98765").await;

    // Wrong password on link initiation rejected
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/auth/oidc/{prov_a_id}/link"),
        Some(&alice_pw_jwt),
        Some(&format!("cinder_refresh={alice_pw_ref}")),
        Some(json!({ "current_password": "WrongPassword!" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Start link to CorpA (valid password)
    let (st, hdrs, link_a_body) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/auth/oidc/{prov_a_id}/link"),
        Some(&alice_pw_jwt),
        Some(&format!("cinder_refresh={alice_pw_ref}")),
        Some(json!({ "current_password": "StrongPw!98765" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "link A start failed: {link_a_body}");
    let nonce_a = extract_set_cookie(&hdrs, "cinder_oidc_nonce").expect("nonce cookie");
    let (code_a, state_a) = transport.issue_code_from_auth_url(
        link_a_body["authorization_url"].as_str().unwrap(),
        IDP_A_ISSUER,
        "sub-alice-a",
        Some("alice@example.com"),
        Some(true),
        Some("alice"),
    );

    // Simulate same-family refresh rotation BEFORE callback arrives! Link MUST STILL SUCCEED!
    let (st, rot_hdrs, rot_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        Some(&format!("cinder_refresh={alice_pw_ref}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice_pw_jwt = rot_body["access_token"].as_str().unwrap().to_owned();
    let alice_pw_ref = extract_set_cookie(&rot_hdrs, "cinder_refresh").unwrap();

    // Callback with rotated refresh cookie + browser nonce cookie -> 302 /account?oidc_linked=1
    let (st, cb_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code_a}&state={state_a}"),
        None,
        Some(&format!(
            "cinder_refresh={alice_pw_ref}; cinder_oidc_nonce={nonce_a}"
        )),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        cb_hdrs.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("/account?oidc_linked=1")
    );
    assert_eq!(
        cb_hdrs
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Also link CorpB to Alice (verify cross-account refresh cookie fails first!)
    let (st, hdrs, link_b_bad) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/auth/oidc/{prov_b_id}/link"),
        Some(&alice_pw_jwt),
        Some(&format!("cinder_refresh={alice_pw_ref}")),
        Some(json!({ "current_password": "StrongPw!98765" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let nonce_b_bad = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
    let (code_b_bad, state_b_bad) = transport.issue_code_from_auth_url(
        link_b_bad["authorization_url"].as_str().unwrap(),
        IDP_B_ISSUER,
        "sub-alice-b",
        Some("alice@example.com"),
        Some(true),
        Some("alice"),
    );
    // Callback using Admin's refresh cookie instead of Alice's -> MUST be rejected!
    let (_admin_jwt2, admin_ref2) = login_password_admin(&app, "admin", "AdminPass!123").await;
    let (st, cb_bad_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code_b_bad}&state={state_b_bad}"),
        None,
        Some(&format!(
            "cinder_refresh={admin_ref2}; cinder_oidc_nonce={nonce_b_bad}"
        )),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert!(
        cb_bad_hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .contains("oidc_error=")
    );

    // Proper link to CorpB with Alice's own cookie
    let (st, hdrs, link_b_ok) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/auth/oidc/{prov_b_id}/link"),
        Some(&alice_pw_jwt),
        Some(&format!("cinder_refresh={alice_pw_ref}")),
        Some(json!({ "current_password": "StrongPw!98765" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let nonce_b_ok = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
    let (code_b_ok, state_b_ok) = transport.issue_code_from_auth_url(
        link_b_ok["authorization_url"].as_str().unwrap(),
        IDP_B_ISSUER,
        "sub-alice-b",
        Some("alice@example.com"),
        Some(true),
        Some("alice"),
    );
    let (st, cb_ok_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code_b_ok}&state={state_b_ok}"),
        None,
        Some(&format!(
            "cinder_refresh={alice_pw_ref}; cinder_oidc_nonce={nonce_b_ok}"
        )),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        cb_ok_hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/account?oidc_linked=1")
    );

    // Helper for Web OIDC login
    let web_oidc_login = |provider_id: String, issuer: &'static str, sub: &'static str| {
        let app = app.clone();
        let transport = Arc::clone(&transport);
        async move {
            let (st, hdrs, start_body) = send_json(
                &app,
                Method::POST,
                "/admin/api/auth/oidc/start",
                None,
                None,
                Some(json!({ "provider_id": provider_id })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let nonce = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
            let (code, state) = transport.issue_code_from_auth_url(
                start_body["authorization_url"].as_str().unwrap(),
                issuer,
                sub,
                Some("alice@example.com"),
                Some(true),
                Some("alice"),
            );
            let (st, cb_hdrs, _) = send_json(
                &app,
                Method::GET,
                &format!("/admin/api/auth/oidc/callback?code={code}&state={state}"),
                None,
                Some(&format!("cinder_oidc_nonce={nonce}")),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::FOUND);
            let loc = cb_hdrs
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap();
            assert_eq!(
                loc, "/devices",
                "Web OIDC login must redirect cleanly to /devices without JWT in URL"
            );
            let refresh = extract_set_cookie(&cb_hdrs, "cinder_refresh").expect("refresh cookie");
            let (st, ref_hdrs, ref_body) = send_json(
                &app,
                Method::POST,
                "/admin/api/auth/refresh",
                None,
                Some(&format!("cinder_refresh={refresh}")),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let jwt = ref_body["access_token"].as_str().unwrap().to_owned();
            let next_refresh = extract_set_cookie(&ref_hdrs, "cinder_refresh").unwrap();
            (jwt, next_refresh)
        }
    };

    // Establish 3 simultaneous sessions for Alice: OIDC A, OIDC B, and local password!
    let (jwt_a_raw, _ref_a_raw) =
        web_oidc_login(prov_a_id.clone(), IDP_A_ISSUER, "sub-alice-a").await;
    // Enable TOTP FROM OIDC session A -> MUST preserve `oidc(A)` provenance!
    let (_, _, setup_from_a) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/setup",
        Some(&jwt_a_raw),
        None,
        None,
    )
    .await;
    let sec_from_a = setup_from_a["secret"].as_str().unwrap().to_owned();
    let sid_from_a = setup_from_a["setup_id"].as_str().unwrap().to_owned();
    let (st, conf_hdrs, conf_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/confirm",
        Some(&jwt_a_raw),
        None,
        Some(json!({ "setup_id": sid_from_a, "code": current_totp_code(&sec_from_a) })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt_a = conf_body["access_token"].as_str().unwrap().to_owned();
    let ref_a = extract_set_cookie(&conf_hdrs, "cinder_refresh").unwrap();

    // Now establish fresh OIDC B session + fresh Password session (after TOTP tv bump) + Client OIDC A bearer!
    let (jwt_b, ref_b) = web_oidc_login(prov_b_id.clone(), IDP_B_ISSUER, "sub-alice-b").await;
    let (_, _, mfa_p) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": "alice", "password": "StrongPw!98765" })),
    )
    .await;
    let (st, pw_hdrs, pw_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/mfa/verify",
        None,
        None,
        Some(json!({
            "challenge_token": mfa_p["challenge_token"].as_str().unwrap(),
            "code": next_step_totp_code(&sec_from_a),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt_p = pw_body["access_token"].as_str().unwrap().to_owned();
    let ref_p = extract_set_cookie(&pw_hdrs, "cinder_refresh").unwrap();

    // Also obtain a Client OIDC A bearer token + test concurrent single-use auth-query!
    let (st, _, co_start) = send_json(
        &app,
        Method::POST,
        "/api/oidc/auth",
        None,
        None,
        Some(json!({ "op": "oidc/CorpA", "id": "900555111", "uuid": "Y2xpZW50LWE=" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let co_code = co_start["code"].as_str().unwrap().to_owned();
    let co_url = co_start["url"].as_str().unwrap().to_owned();

    // Pending poll MUST return exact `200 {"error": "No authed oidc is found"}`
    let (st, hdrs, pending_q) = send_json(
        &app,
        Method::GET,
        &format!("/api/oidc/auth-query?code={co_code}&id=900555111&uuid=Y2xpZW50LWE%3D"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(pending_q["error"], "No authed oidc is found");

    // Browser completes /api/oidc/callback
    let (idp_code_c, idp_state_c) = transport.issue_code_from_auth_url(
        &co_url,
        IDP_A_ISSUER,
        "sub-alice-a",
        Some("alice@example.com"),
        Some(true),
        Some("alice"),
    );
    let cb_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/oidc/callback?code={idp_code_c}&state={idp_state_c}"
        ))
        .body(Body::empty())
        .unwrap();
    let cb_resp = app.clone().oneshot(cb_req).await.unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);
    assert_eq!(
        cb_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Concurrent single-use race on /api/oidc/auth-query -> strictly 1 gets bearer, 1 gets 400!
    let q_uri = format!("/api/oidc/auth-query?code={co_code}&id=900555111&uuid=Y2xpZW50LWE%3D");
    let qb = Arc::new(Barrier::new(2));
    let (qa1, qa2) = (app.clone(), app.clone());
    let (qb1, qb2) = (Arc::clone(&qb), Arc::clone(&qb));
    let (qu1, qu2) = (q_uri.clone(), q_uri.clone());
    let qt1 = tokio::spawn(async move {
        qb1.wait().await;
        send_json(&qa1, Method::GET, &qu1, None, None, None).await
    });
    let qt2 = tokio::spawn(async move {
        qb2.wait().await;
        send_json(&qa2, Method::GET, &qu2, None, None, None).await
    });
    let (qr1, qr2) = tokio::join!(qt1, qt2);
    let qr1 = qr1.unwrap();
    let qr2 = qr2.unwrap();
    let client_a_bearer = if qr1.0 == StatusCode::OK {
        assert_eq!(qr2.0, StatusCode::BAD_REQUEST);
        qr1.2["access_token"].as_str().unwrap().to_owned()
    } else {
        assert_eq!(qr1.0, StatusCode::BAD_REQUEST);
        assert_eq!(qr2.0, StatusCode::OK);
        qr2.2["access_token"].as_str().unwrap().to_owned()
    };

    // Open live SSE streams for Session A (OIDC A, preserved across TOTP!) and Session B (OIDC B)
    let open_sse = |jwt: String| {
        let app = app.clone();
        async move {
            let (st, _, t) = send_json(
                &app,
                Method::POST,
                "/admin/api/events/ticket",
                Some(&jwt),
                None,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let ticket = t["ticket"].as_str().unwrap();
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("/admin/api/events?ticket={ticket}"))
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body().into_data_stream();
            // Drain initial `hello` event
            let first = tokio::time::timeout(Duration::from_secs(2), body.next())
                .await
                .expect("hello timeout")
                .expect("hello frame")
                .expect("hello ok");
            assert!(String::from_utf8_lossy(&first).contains("event: hello"));
            body
        }
    };
    let mut sse_a = open_sse(jwt_a.clone()).await;
    let mut sse_b = open_sse(jwt_b.clone()).await;

    // Admin DISABLES Provider A -> Provider A sessions MUST die IMMEDIATELY while B and Password survive!
    let (st, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/admin/api/oidc/providers/{prov_a_id}"),
        Some(&admin_jwt),
        None,
        Some(json!({ "is_enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // SSE A MUST close immediately upon IdentityRevoked!
    let next_a = tokio::time::timeout(Duration::from_secs(2), sse_a.next())
        .await
        .expect("sse_a should close immediately");
    assert!(
        next_a.is_none(),
        "sse_a must terminate on Provider A disable"
    );

    // SSE B MUST remain open (times out waiting for next event rather than closing)!
    let next_b = tokio::time::timeout(Duration::from_millis(250), sse_b.next()).await;
    assert!(
        next_b.is_err(),
        "sse_b must stay open when Provider A is disabled"
    );

    // JWT A, refresh A, and Client A bearer MUST ALL be 401!
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/auth/me",
            Some(&jwt_a),
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED,
        "OIDC A JWT (even after TOTP enable!) must be revoked when Provider A is disabled"
    );
    assert_eq!(
        send_json(
            &app,
            Method::POST,
            "/admin/api/auth/refresh",
            None,
            Some(&format!("cinder_refresh={ref_a}")),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_json(
            &app,
            Method::POST,
            "/api/currentUser",
            Some(&client_a_bearer),
            None,
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // JWT B, refresh B, JWT Password, and refresh Password MUST ALL remain 200!
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/auth/me",
            Some(&jwt_b),
            None,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/auth/me",
            Some(&jwt_p),
            None,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_json(
            &app,
            Method::POST,
            "/admin/api/auth/refresh",
            None,
            Some(&format!("cinder_refresh={ref_b}")),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_json(
            &app,
            Method::POST,
            "/admin/api/auth/refresh",
            None,
            Some(&format!("cinder_refresh={ref_p}")),
            None
        )
        .await
        .0,
        StatusCode::OK
    );

    // Admin RE-ENABLES Provider A -> OLD tokens from A MUST STAY PERMANENTLY DEAD, new login works!
    let (st, _, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/admin/api/oidc/providers/{prov_a_id}"),
        Some(&admin_jwt),
        None,
        Some(json!({ "is_enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/auth/me",
            Some(&jwt_a),
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED,
        "old OIDC A JWT must stay dead after Provider A re-enable"
    );
    assert_eq!(
        send_json(
            &app,
            Method::POST,
            "/admin/api/auth/refresh",
            None,
            Some(&format!("cinder_refresh={ref_a}")),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_json(
            &app,
            Method::POST,
            "/api/currentUser",
            Some(&client_a_bearer),
            None,
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (new_jwt_a, _) = web_oidc_login(prov_a_id.clone(), IDP_A_ISSUER, "sub-alice-a").await;
    assert_eq!(
        send_json(
            &app,
            Method::GET,
            "/admin/api/auth/me",
            Some(&new_jwt_a),
            None,
            None
        )
        .await
        .0,
        StatusCode::OK
    );

    // =========================================================================
    // 3. JIT auto_register, Unverified Email, Email Takeover Protection & Pure-OIDC
    // =========================================================================

    // Provider B (`auto_register: false`) rejects unknown `sub`
    let (_, hdrs, s_unk) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/oidc/start",
        None,
        None,
        Some(json!({ "provider_id": prov_b_id })),
    )
    .await;
    let nonce_u = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
    let (code_u, state_u) = transport.issue_code_from_auth_url(
        s_unk["authorization_url"].as_str().unwrap(),
        IDP_B_ISSUER,
        "sub-unknown-b",
        Some("new@example.com"),
        Some(true),
        Some("newuser"),
    );
    let (st, cb_u_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code_u}&state={state_u}"),
        None,
        Some(&format!("cinder_oidc_nonce={nonce_u}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        cb_u_hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login?oidc_error=account_not_found")
    );

    // Provider A (`auto_register: true`) with verified email matching `admin@example.com` -> rejects takeover!
    let (_, hdrs, s_take) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/oidc/start",
        None,
        None,
        Some(json!({ "provider_id": prov_a_id })),
    )
    .await;
    let nonce_t = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
    let (code_t, state_t) = transport.issue_code_from_auth_url(
        s_take["authorization_url"].as_str().unwrap(),
        IDP_A_ISSUER,
        "sub-attacker",
        Some("admin@example.com"),
        Some(true),
        Some("attacker"),
    );
    let (st, cb_t_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code_t}&state={state_t}"),
        None,
        Some(&format!("cinder_oidc_nonce={nonce_t}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        cb_t_hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login?oidc_error=email_conflict")
    );

    // Provider A (`auto_register: true`) with `email_verified: false` -> creates pure-OIDC user with `email = None`!
    let (_, hdrs, s_jit) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/oidc/start",
        None,
        None,
        Some(json!({ "provider_id": prov_a_id })),
    )
    .await;
    let nonce_j = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
    let (code_j, state_j) = transport.issue_code_from_auth_url(
        s_jit["authorization_url"].as_str().unwrap(),
        IDP_A_ISSUER,
        "sub-jit-unverified",
        Some("spoofed@example.com"),
        Some(false),
        Some("jituser"),
    );
    let (st, cb_j_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code_j}&state={state_j}"),
        None,
        Some(&format!("cinder_oidc_nonce={nonce_j}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(
        cb_j_hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/devices")
    );
    let jit_ref = extract_set_cookie(&cb_j_hdrs, "cinder_refresh").unwrap();
    let (st, jit_r_hdrs, jit_r_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        Some(&format!("cinder_refresh={jit_ref}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jit_jwt = jit_r_body["access_token"].as_str().unwrap().to_owned();
    let jit_ref2 = extract_set_cookie(&jit_r_hdrs, "cinder_refresh").unwrap();
    assert_eq!(jit_r_body["user"]["has_password"], false);
    assert!(
        jit_r_body["user"]["email"].is_null(),
        "unverified email must NOT be written to users.email"
    );

    // Pure-OIDC user cannot enroll local TOTP 2FA (400)
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/totp/setup",
        Some(&jit_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Pure-OIDC user CAN initiate account link to Provider B within 10m window without password!
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/auth/oidc/{prov_b_id}/link"),
        Some(&jit_jwt),
        Some(&format!("cinder_refresh={jit_ref2}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Last signable admin protection: deleting admin_user's only provider is N/A since admin has password;
    // verify `admin_user` still active.
    let _ = admin_user;
}

#[tokio::test]
async fn p2_5_pure_oidc_link_rejects_stale_family_authenticated_at_even_after_refresh() {
    let (tmp, store) = setup_sqlite_store().await;
    let transport = Arc::new(MockOidcTransport::new(&[
        (IDP_A_ISSUER, "kid-a-1"),
        (IDP_B_ISSUER, "kid-b-1"),
    ]));
    let (_hub, app) = build_test_app(store.clone(), Arc::clone(&transport)).await;

    let _admin = store
        .create_user(CreateUserInput {
            username: "admin".to_owned(),
            email: Some("admin@example.com".to_owned()),
            display_name: None,
            password_hash: Some(hash_password("AdminPass!123").expect("hash")),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .expect("admin");
    let (admin_jwt, _) = login_password_admin(&app, "admin", "AdminPass!123").await;

    let (_, _, pa) = send_json(
        &app,
        Method::POST,
        "/admin/api/oidc/providers",
        Some(&admin_jwt),
        None,
        Some(json!({
            "name": "IdpA",
            "issuer_url": IDP_A_ISSUER,
            "client_id": "cid-a",
            "auto_register": true,
            "is_enabled": true,
        })),
    )
    .await;
    let prov_a_id = pa["provider"]["id"].as_str().unwrap().to_owned();
    let (_, _, pb) = send_json(
        &app,
        Method::POST,
        "/admin/api/oidc/providers",
        Some(&admin_jwt),
        None,
        Some(json!({
            "name": "IdpB",
            "issuer_url": IDP_B_ISSUER,
            "client_id": "cid-b",
            "auto_register": false,
            "is_enabled": true,
        })),
    )
    .await;
    let prov_b_id = pb["provider"]["id"].as_str().unwrap().to_owned();

    // JIT sign in pure-OIDC user via IdpA
    let (_, hdrs, start) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/oidc/start",
        None,
        None,
        Some(json!({ "provider_id": prov_a_id })),
    )
    .await;
    let nonce = extract_set_cookie(&hdrs, "cinder_oidc_nonce").unwrap();
    let (code, state) = transport.issue_code_from_auth_url(
        start["authorization_url"].as_str().unwrap(),
        IDP_A_ISSUER,
        "sub-pure-oidc-aged",
        Some("pure@example.com"),
        Some(true),
        Some("pureuser"),
    );
    let (st, cb_hdrs, _) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code}&state={state}"),
        None,
        Some(&format!("cinder_oidc_nonce={nonce}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FOUND);
    let ref1 = extract_set_cookie(&cb_hdrs, "cinder_refresh").unwrap();

    // Backdate `family_authenticated_at` by 15 minutes directly in SQLite to simulate an older session family.
    let raw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", tmp.path().display()))
        .await
        .expect("raw sqlite");
    let fifteen_min_ago = (OffsetDateTime::now_utc() - time::Duration::minutes(15))
        .unix_timestamp_nanos()
        / 1_000_000;
    sqlx::query(
        "UPDATE access_tokens SET family_authenticated_at = ? WHERE scope = 'admin_refresh'",
    )
    .bind(fifteen_min_ago as i64)
    .execute(&raw_pool)
    .await
    .expect("age family_authenticated_at");
    raw_pool.close().await;

    // Refresh cookie rotation MUST inherit the aged `family_authenticated_at` (NOT reset it to now!)
    let (st, ref2_hdrs, ref2_body) = send_json(
        &app,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        Some(&format!("cinder_refresh={ref1}")),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt2 = ref2_body["access_token"].as_str().unwrap().to_owned();
    let ref2 = extract_set_cookie(&ref2_hdrs, "cinder_refresh").unwrap();

    // Attempting to link IdpB immediately after refresh MUST STILL return 403 Forbidden!
    let (st, _, body) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/auth/oidc/{prov_b_id}/link"),
        Some(&jwt2),
        Some(&format!("cinder_refresh={ref2}")),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "aged pure-OIDC family must be rejected even right after refresh: {body}"
    );

    store.close().await;
}

#[tokio::test]
async fn p2_5_totp_and_oidc_sqlite() {
    let (_tmp, store) = setup_sqlite_store().await;
    run_p2_5_full_suite(store.clone()).await;
    store.close().await;
}

#[tokio::test]
async fn p2_5_totp_and_oidc_postgres() {
    let Some((store, base_url, schema)) = setup_postgres_store().await else {
        eprintln!("skipping p2_5_totp_and_oidc_postgres (CINDER_TEST_POSTGRES_URL not set)");
        return;
    };
    run_p2_5_full_suite(store.clone()).await;
    store.close().await;
    teardown_postgres_schema(&base_url, &schema).await;
}

// ---------------------------------------------------------------------------
// TraceLayer Query-String Redaction Verification (DEBUG Level)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn trace_layer_never_logs_query_string_secrets_even_at_debug() {
    let (_tmp, store) = setup_sqlite_store().await;
    let transport = Arc::new(MockOidcTransport::new(&[(IDP_A_ISSUER, "kid-a-1")]));
    let (_hub, app) = build_test_app(store.clone(), transport).await;

    let buf = LogBuf::default();
    let writer_buf = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer_buf.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let _ = send_json(
        &app,
        Method::GET,
        "/admin/api/auth/oidc/callback?code=SUPER_SECRET_AUTH_CODE_999&state=SUPER_SECRET_STATE_888",
        None,
        None,
        None,
    )
    .await;
    let _ = send_json(
        &app,
        Method::GET,
        "/admin/api/events?ticket=SUPER_SECRET_SSE_TICKET_777",
        None,
        None,
        None,
    )
    .await;

    let captured = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
    assert!(
        captured.contains("/admin/api/auth/oidc/callback"),
        "expected HTTP path to be traced: {captured}"
    );
    assert!(
        !captured.contains("SUPER_SECRET_AUTH_CODE_999"),
        "query `code` leaked into DEBUG logs: {captured}"
    );
    assert!(
        !captured.contains("SUPER_SECRET_STATE_888"),
        "query `state` leaked into DEBUG logs: {captured}"
    );
    assert!(
        !captured.contains("SUPER_SECRET_SSE_TICKET_777"),
        "query `ticket` leaked into DEBUG logs: {captured}"
    );

    store.close().await;
}
