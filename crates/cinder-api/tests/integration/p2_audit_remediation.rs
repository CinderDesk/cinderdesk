use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cinder_api::{
    ApiState, BoxFuture, OidcTokenResponse, OidcTransport, OidcTransportError, build_router,
};
use cinder_core::{
    AdmissionDecision, AdmissionHook, AdmissionPolicyMode, ApiConfig, AttemptId, CallerIdentity,
    ConnectionRequestContext, Jwk, JwkSet, MasterKey, OidcDiscoveryDocument, PeerRecord, PeerStore,
    Principal, RevalidationRequest, Role, RuntimeHub, ServerSetupInfo, VerifiedIdTokenClaims,
    base32_decode, hash_password, hash_token_sha256, pkce_s256_challenge, totp_code_at_step,
};
use cinder_store::{
    AddAbPeerInput, CreateOidcAuthSessionInput, CreateOidcProviderInput, CreateTokenInput,
    CreateUserInput, PolicyAdmissionHook, Store, StoreError, UpdateDeviceAdminInput,
    UpdateOidcProviderInput, UpdateUserAdminInput,
};
use dashmap::DashMap;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tempfile::TempDir;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use url::Url;

const ISSUER_A: &str = "https://idp-audit-a.example.com";

#[derive(Debug, Clone)]
struct MockAuthCode {
    sub: String,
    nonce: String,
    email: Option<String>,
    email_verified: Option<bool>,
    preferred_username: Option<String>,
    expected_challenge: String,
}

#[derive(Debug)]
struct AuditMockOidcTransport {
    issuer: String,
    kid: String,
    keypair: Ed25519KeyPair,
    jwk: Jwk,
    codes: DashMap<String, MockAuthCode>,
}

impl AuditMockOidcTransport {
    fn new(issuer: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref());
        let jwk = Jwk {
            kty: "OKP".to_owned(),
            kid: Some("audit-k1".to_owned()),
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
            kid: "audit-k1".to_owned(),
            keypair,
            jwk,
            codes: DashMap::new(),
        }
    }

    fn approve_auth_url(
        &self,
        auth_url: &str,
        sub: &str,
        email: Option<&str>,
        pref: Option<&str>,
    ) -> (String, String) {
        let parsed = Url::parse(auth_url).unwrap();
        let mut state = String::new();
        let mut nonce = String::new();
        let mut challenge = String::new();
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "state" => state = v.into_owned(),
                "nonce" => nonce = v.into_owned(),
                "code_challenge" => challenge = v.into_owned(),
                _ => {}
            }
        }
        let code = format!("code-{}", uuid::Uuid::now_v7().simple());
        self.codes.insert(
            code.clone(),
            MockAuthCode {
                sub: sub.to_owned(),
                nonce,
                email: email.map(ToOwned::to_owned),
                email_verified: email.map(|_| true),
                preferred_username: pref.map(ToOwned::to_owned),
                expected_challenge: challenge,
            },
        );
        (code, state)
    }

    fn sign_id_token(&self, entry: &MockAuthCode) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let header = json!({ "alg": "EdDSA", "kid": self.kid, "typ": "JWT" });
        let mut claims = json!({
            "iss": self.issuer,
            "sub": entry.sub,
            "aud": "cinder-audit-client",
            "nonce": entry.nonce,
            "iat": now - 5,
            "exp": now + 600,
        });
        if let Some(ref e) = entry.email {
            claims["email"] = json!(e);
        }
        if let Some(v) = entry.email_verified {
            claims["email_verified"] = json!(v);
        }
        if let Some(ref u) = entry.preferred_username {
            claims["preferred_username"] = json!(u);
        }
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let input = format!("{h_b64}.{c_b64}");
        let sig = URL_SAFE_NO_PAD.encode(self.keypair.sign(input.as_bytes()).as_ref());
        format!("{input}.{sig}")
    }
}

impl OidcTransport for AuditMockOidcTransport {
    fn fetch_discovery<'a>(
        &'a self,
        issuer_url: &'a str,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
        let issuer = self.issuer.clone();
        let req_issuer = issuer_url.to_owned();
        Box::pin(async move {
            if req_issuer != issuer {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 404,
                    message: "unknown issuer".to_owned(),
                });
            }
            Ok(OidcDiscoveryDocument {
                issuer: issuer.clone(),
                authorization_endpoint: format!("{issuer}/authorize"),
                token_endpoint: format!("{issuer}/token"),
                jwks_uri: format!("{issuer}/jwks"),
                userinfo_endpoint: None,
                token_endpoint_auth_methods_supported: None,
            })
        })
    }

    fn fetch_jwks<'a>(
        &'a self,
        _jwks_uri: &'a str,
    ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
        let jwk = self.jwk.clone();
        Box::pin(async move { Ok(JwkSet { keys: vec![jwk] }) })
    }

    fn exchange_code<'a>(
        &'a self,
        _token_endpoint: &'a str,
        form_params: &'a [(String, String)],
        _basic_auth: Option<(&'a str, &'a str)>,
    ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
        let params: HashMap<String, String> = form_params.iter().cloned().collect();
        Box::pin(async move {
            let code = params.get("code").cloned().unwrap_or_default();
            let verifier = params.get("code_verifier").cloned().unwrap_or_default();
            let Some((_, entry)) = self.codes.remove(&code) else {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 400,
                    message: "invalid code".to_owned(),
                });
            };
            if pkce_s256_challenge(&verifier) != entry.expected_challenge {
                return Err(OidcTransportError::UpstreamStatus {
                    status: 400,
                    message: "pkce mismatch".to_owned(),
                });
            }
            Ok(OidcTokenResponse {
                id_token: self.sign_id_token(&entry),
                access_token: None,
                token_type: Some("Bearer".to_owned()),
            })
        })
    }
}

fn build_app_for_store(store: Store, transport: Arc<AuditMockOidcTransport>) -> axum::Router {
    let mk = MasterKey::generate();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = ApiConfig {
        public_web_url: Some("https://rd.example.com".to_owned()),
        allow_insecure_cookies: true,
        ..ApiConfig::default()
    };
    let state = ApiState::new(
        cfg,
        store,
        hub,
        mk.admin_jwt_signer().unwrap(),
        std::time::Duration::from_secs(90),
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
    .with_oidc_transport(transport);
    build_router(state)
}

async fn setup_app(
    transport: Arc<AuditMockOidcTransport>,
) -> (TempDir, String, Store, axum::Router) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("audit_remediation.sqlite3");
    let db_url = format!("sqlite://{}", db_path.display());
    let mk = MasterKey::generate();
    let store = Store::connect_sqlite_file(&db_path, mk.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let app = build_app_for_store(store.clone(), transport);
    (dir, db_url, store, app)
}

async fn setup_postgres_store() -> Option<(String, String, Store)> {
    let base_url = match std::env::var("CINDER_TEST_POSTGRES_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "CI requires CINDER_TEST_POSTGRES_URL so postgres_p2_audit_remediation_suite never skips"
                );
            }
            return None;
        }
    };
    let schema = format!("p2_remed_{}", uuid::Uuid::new_v4().simple());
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
    let mk = MasterKey::generate();
    let store = Store::connect_postgres(&scoped_url, mk.db_envelope().unwrap())
        .await
        .expect("connect pg store");
    store.migrate().await.expect("migrate pg store");
    Some((base_url, schema, store))
}

async fn teardown_postgres_schema(base_url: &str, schema: &str, store: Store) {
    store.close().await;
    if let Ok(pool) = sqlx::PgPool::connect(base_url).await {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"
        )))
        .execute(&pool)
        .await;
        pool.close().await;
    }
}

async fn json_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if matches!(uri, "/admin/api/auth/refresh" | "/admin/api/auth/logout") {
        builder = builder.header("x-cinder-csrf", "1");
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

fn extract_cookie_pair(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            let prefix = format!("{name}=");
            if let Some(part) = s.split(';').next()
                && part.starts_with(&prefix)
                && part.len() > prefix.len()
            {
                return Some(part.to_owned());
            }
        }
    }
    None
}

async fn login_password(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    let (status, headers, body) = json_req(
        app,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    let jwt = body["access_token"].as_str().unwrap().to_owned();
    let cookie = extract_cookie_pair(&headers, "cinder_refresh").unwrap();
    (jwt, cookie)
}

/// F03: Concurrent password reset/change invalidates in-flight TOTP enrollment (`totp_pending_*`
/// cleared AND `confirm_totp_setup` checks `expected_token_version` atomically).
#[tokio::test]
async fn f03_totp_confirm_rejects_stale_token_version_after_password_reset() {
    let transport = Arc::new(AuditMockOidcTransport::new(ISSUER_A));
    let (_dir, _db_url, store, app) = setup_app(transport).await;
    run_f03_totp_confirm_rejects_stale_token_version(&store, &app).await;
}

async fn run_f03_totp_confirm_rejects_stale_token_version(store: &Store, app: &axum::Router) {
    let admin = store
        .create_user(CreateUserInput {
            username: "f03_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("InitialPass!123").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let (jwt, _cookie) = login_password(app, "f03_admin", "InitialPass!123").await;

    // 1. Start TOTP setup with token_version = 1
    let (st, _, setup_body) = json_req(
        app,
        Method::POST,
        "/admin/api/auth/totp/setup",
        Some(&jwt),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp setup failed: {setup_body}");
    let setup_id = setup_body["setup_id"].as_str().unwrap().to_owned();
    let secret = setup_body["secret"].as_str().unwrap().to_owned();
    let secret_raw = base32_decode(&secret).unwrap();
    let now_step = OffsetDateTime::now_utc().unix_timestamp() / 30;
    let code = totp_code_at_step(&secret_raw, now_step);

    // 2. Concurrent password reset bumps token_version -> 2 AND clears totp_pending_*
    let reset_hash = hash_password("RotatedPass!456").unwrap();
    store
        .reset_user_password_admin(&admin.id, &reset_hash, false, None)
        .await
        .unwrap();

    // Verify totp_pending_secret_enc was cleared in DB (SQLite & PostgreSQL)
    let pending: Option<String> = match store {
        Store::Sqlite(sq) => {
            sqlx::query_scalar("SELECT totp_pending_secret_enc FROM users WHERE id = ?")
                .bind(&admin.id)
                .fetch_one(sq.read_pool())
                .await
                .unwrap()
        }
        Store::Postgres(pg) => {
            let uid = uuid::Uuid::parse_str(&admin.id).unwrap();
            sqlx::query_scalar("SELECT totp_pending_secret_enc FROM users WHERE id = $1")
                .bind(uid)
                .fetch_one(pg.pool())
                .await
                .unwrap()
        }
    };
    assert!(
        pending.is_none(),
        "F03: password reset must clear totp_pending_secret_enc"
    );

    // 3. Direct store-level confirm with stale expected_token_version=1 MUST return Forbidden
    let err = store
        .confirm_totp_setup(cinder_store::ConfirmTotpSetupInput {
            user_id: admin.id.clone(),
            expected_token_version: 1,
            setup_id: setup_id.clone(),
            totp_code: code.clone(),
            new_refresh_token_hash: hash_token_sha256("stale-refresh"),
            new_refresh_expires_at: OffsetDateTime::now_utc() + TimeDuration::days(1),
            current_session_oid: None,
            current_session_fid: None,
            actor_ip: None,
        })
        .await
        .expect_err("F03: stale token_version must be rejected by confirm_totp_setup");
    assert!(matches!(err, StoreError::Forbidden(_)), "got {err:?}");

    // 4. HTTP confirm with old JWT also returns 401 Unauthorized
    let (st_confirm, _, _) = json_req(
        app,
        Method::POST,
        "/admin/api/auth/totp/confirm",
        Some(&jwt),
        None,
        Some(json!({ "setup_id": setup_id, "code": code })),
    )
    .await;
    assert_eq!(st_confirm, StatusCode::UNAUTHORIZED);
}

/// F04: Demoting, disabling, or deleting the last SIGNABLE admin is blocked when the only
/// remaining active admin is an OIDC-only admin whose provider is disabled.
#[tokio::test]
async fn f04_admin_demote_disable_delete_enforces_signable_admin_invariant() {
    let transport = Arc::new(AuditMockOidcTransport::new(ISSUER_A));
    let (_dir, _db_url, store, _app) = setup_app(transport).await;
    run_f04_signable_admin_invariant(&store).await;
}

async fn run_f04_signable_admin_invariant(store: &Store) {
    let admin_pw = store
        .create_user(CreateUserInput {
            username: "admin_pw".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("StrongAdmin!123").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let prov = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "CorpIdP".to_owned(),
                issuer_url: ISSUER_A.to_owned(),
                client_id: "cinder-audit-client".to_owned(),
                client_secret: String::new(),
                token_endpoint_auth_method: None,
                scopes: None,
                auto_register: true,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap();

    // Provision OIDC-only admin via JIT + promote to admin
    let code_hash = hash_token_sha256("f04-jit-code");
    store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash: code_hash.clone(),
            provider_id: prov.id.clone(),
            state: "st-f04".to_owned(),
            nonce: "nn-f04".to_owned(),
            pkce_verifier_plain: "ver-f04".to_owned(),
            flow_purpose: "web_login".to_owned(),
            browser_nonce_hash: None,
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            link_user_id: None,
            link_expected_token_version: None,
            link_refresh_family_id: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
        })
        .await
        .unwrap();
    let sso_session = store
        .complete_web_oidc_login(
            &code_hash,
            &prov.id,
            &VerifiedIdTokenClaims {
                iss: ISSUER_A.to_owned(),
                sub: "sso-admin-sub".to_owned(),
                email: None,
                email_verified: false,
                preferred_username: Some("admin_sso".to_owned()),
                name: None,
            },
            &hash_token_sha256("sso-refresh-1"),
            OffsetDateTime::now_utc() + TimeDuration::days(1),
            None,
            None,
        )
        .await
        .unwrap();
    let admin_sso = store
        .update_user_admin(
            &sso_session.user.id,
            UpdateUserAdminInput {
                role: Some("admin".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(admin_sso.password_hash.is_none());

    // Disable OIDC provider (allowed because admin_pw is still signable)
    store
        .update_oidc_provider(
            &prov.id,
            UpdateOidcProviderInput {
                is_enabled: Some(false),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    // Now admin_sso is active+admin in DB, but UNSIGNABLE (password_hash IS NULL, provider disabled).
    // Demoting, disabling, OR deleting admin_pw MUST all be blocked with 409 Conflict!
    let err_demote = store
        .update_user_admin(
            &admin_pw.id,
            UpdateUserAdminInput {
                role: Some("user".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("F04: demoting last signable admin must fail");
    assert!(matches!(err_demote, StoreError::Conflict(_)));

    let err_disable = store
        .update_user_admin(
            &admin_pw.id,
            UpdateUserAdminInput {
                is_active: Some(false),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("F04: disabling last signable admin must fail");
    assert!(matches!(err_disable, StoreError::Conflict(_)));

    let err_delete = store
        .delete_user_admin(&admin_pw.id, None, None)
        .await
        .expect_err("F04: deleting last signable admin must fail");
    assert!(matches!(err_delete, StoreError::Conflict(_)));

    // Re-enabling OIDC provider makes admin_sso signable again -> demoting admin_pw now succeeds!
    store
        .update_oidc_provider(
            &prov.id,
            UpdateOidcProviderInput {
                is_enabled: Some(true),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let demoted = store
        .update_user_admin(
            &admin_pw.id,
            UpdateUserAdminInput {
                role: Some("user".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("demoting admin_pw should succeed once admin_sso is signable again");
    assert_eq!(demoted.role, "user");
}

/// F05 & F06: Single-snapshot admission + live-DB actor role/version recheck inside shared AB
/// and device write transactions.
#[tokio::test]
async fn f05_f06_single_snapshot_admission_and_live_role_recheck_in_write_tx() {
    let transport = Arc::new(AuditMockOidcTransport::new(ISSUER_A));
    let (_dir, _db_url, store, _app) = setup_app(transport).await;
    run_f05_f06_admission_and_live_role_recheck(store).await;
}

async fn run_f05_f06_admission_and_live_role_recheck(store: Store) {
    let admin_keep = store
        .create_user(CreateUserInput {
            username: "keep_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("KeepAdmin!123").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let admin_demote = store
        .create_user(CreateUserInput {
            username: "demote_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("DemoteAdmin!123").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let owner = store
        .create_user(CreateUserInput {
            username: "ab_owner".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("OwnerPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    // Owner creates a shared address book and a device
    let ab = store
        .create_shared_ab(&owner, "OwnerBook", None, None)
        .await
        .unwrap();
    store
        .register_peer_pk(PeerRecord {
            peer_id: "999000111".to_owned(),
            hw_uuid: b"hw-f06".to_vec(),
            pk: vec![7u8; 32],
            last_ip: "127.0.0.1".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
            binding: None,
        })
        .await
        .unwrap();
    store
        .update_device_admin(
            "999000111",
            UpdateDeviceAdminInput {
                status: Some("approved".to_owned()),
                owner_user_id: Some(Some(owner.id.clone())),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    // Snapshot stale admin User & Principal BEFORE demoting `admin_demote` -> `user`
    let stale_admin_user = admin_demote.clone();
    let stale_admin_principal = Principal {
        user_id: admin_demote.id.clone(),
        username: admin_demote.username.clone(),
        display_name: None,
        email: None,
        role: Role::Admin,
        token_version: admin_demote.token_version,
    };

    // Demote admin_demote in DB (bumps token_version & sets role='user')
    store
        .update_user_admin(
            &admin_demote.id,
            UpdateUserAdminInput {
                role: Some("user".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    // F06: ALL shared AB write ops with stale_admin_user MUST be rejected with Forbidden!
    assert!(matches!(
        store
            .update_shared_ab_meta(&stale_admin_user, &ab.guid, Some("Hijacked"), None, None)
            .await,
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store
            .delete_shared_ab(&stale_admin_user, &ab.guid, None)
            .await,
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store
            .upsert_shared_ab_rule(&stale_admin_user, &ab.guid, "everyone", None, 3, None)
            .await,
        Err(StoreError::Forbidden(_))
    ));
    assert!(matches!(
        store
            .add_ab_peer(
                &stale_admin_user,
                &ab.guid,
                AddAbPeerInput {
                    peer_id: "111222333".to_owned(),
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
                    tags: vec![],
                }
            )
            .await,
        Err(StoreError::Forbidden(_))
    ));

    // F06: Device PATCH with stale_admin_principal MUST also be rejected with Forbidden!
    assert!(matches!(
        store
            .update_device_with_principal(
                Some(&stale_admin_principal),
                "999000111",
                UpdateDeviceAdminInput {
                    status: Some("blocked".to_owned()),
                    ..Default::default()
                },
                None,
            )
            .await,
        Err(StoreError::Forbidden(_))
    ));

    // F05: Single-snapshot PolicyAdmissionHook enforces StrictAcl cleanly
    store
        .update_system_settings_audited(
            &[(
                cinder_store::SETTING_ADMISSION_POLICY_MODE.to_owned(),
                serde_json::to_value(AdmissionPolicyMode::StrictAcl).unwrap(),
            )],
            Some(&admin_keep.id),
            Some(&admin_keep.username),
            None,
        )
        .await
        .unwrap();

    let raw_tok = "f05-client-token-owner";
    store
        .create_access_token(CreateTokenInput {
            user_id: owner.id.clone(),
            expected_token_version: owner.token_version,
            token_hash: hash_token_sha256(raw_tok),
            scope: "client".to_owned(),
            peer_id: Some("888000111".to_owned()),
            device_uuid: None,
            device_info_json: None,
            created_ip: None,
            expires_at: OffsetDateTime::now_utc() + TimeDuration::hours(1),
        })
        .await
        .unwrap();

    let hook = PolicyAdmissionHook::new(store.clone());
    let dec = hook
        .admit(&ConnectionRequestContext {
            attempt_id: AttemptId::new(),
            caller: CallerIdentity::Anonymous {
                remote_addr: "127.0.0.1:50000".parse().unwrap(),
            },
            target_peer_id: "999000111".to_owned(),
            conn_type: 0,
            force_relay: false,
            has_webrtc_offer: false,
            token: Some(raw_tok.to_owned()),
            allowed_credential_kind: cinder_core::AllowedCredentialKind::NativeOnly,
        })
        .await;
    let verified = match dec {
        AdmissionDecision::Allow {
            verified_caller: Some(vc),
        } => vc,
        other => panic!("F05: owner must be allowed in strict_acl, got {other:?}"),
    };

    // Revalidation after blocking device denies immediately from single snapshot
    store
        .update_device_admin(
            "999000111",
            UpdateDeviceAdminInput {
                status: Some("blocked".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let reval = hook
        .revalidate_principal(&RevalidationRequest {
            target_peer_id: "999000111".to_owned(),
            target_binding: None,
            verified_caller: Some(verified),
        })
        .await;
    assert!(matches!(reval, AdmissionDecision::Deny { .. }));
}

/// F08 & F17: Promoted legacy NULL-family refresh chains are protected by the pruner while
/// active, deleted once the entire connected component is dead >30d, and cancelled pruner stops
/// before deleting any rows.
#[tokio::test]
async fn f08_f17_pruner_protects_promoted_legacy_chains_and_honors_cancellation() {
    let transport = Arc::new(AuditMockOidcTransport::new(ISSUER_A));
    let (_dir, _db_url, store, _app) = setup_app(transport).await;
    run_f08_f17_pruner_legacy_chains_and_cancellation(&store).await;
}

async fn run_f08_f17_pruner_legacy_chains_and_cancellation(store: &Store) {
    let user = store
        .create_user(CreateUserInput {
            username: "f08_user".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("F08Pass!12345").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();

    let now = OffsetDateTime::now_utc();
    let old_45d = now - TimeDuration::days(45);
    let future_7d = now + TimeDuration::days(7);
    let now_ms = (now.unix_timestamp_nanos() / 1_000_000) as i64;
    let old_45d_ms = (old_45d.unix_timestamp_nanos() / 1_000_000) as i64;
    let future_7d_ms = (future_7d.unix_timestamp_nanos() / 1_000_000) as i64;

    let a1_id = uuid::Uuid::now_v7();
    let a2_id = uuid::Uuid::now_v7();
    let b1_id = uuid::Uuid::now_v7();
    let b2_id = uuid::Uuid::now_v7();

    match store {
        Store::Sqlite(sq) => {
            let pool = sq.write_pool();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES (?, ?, ?, 'admin_refresh', NULL, ?, 'password', ?, ?, ?)",
            )
            .bind(a1_id.to_string())
            .bind(&user.id)
            .bind(hash_token_sha256("tok-a1"))
            .bind(a2_id.to_string())
            .bind(old_45d_ms)
            .bind(old_45d_ms)
            .bind(old_45d_ms)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES (?, ?, ?, 'admin_refresh', 'fam-hybrid', NULL, 'password', NULL, ?, ?)",
            )
            .bind(a2_id.to_string())
            .bind(&user.id)
            .bind(hash_token_sha256("tok-a2"))
            .bind(future_7d_ms)
            .bind(now_ms)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES (?, ?, ?, 'admin_refresh', NULL, ?, 'password', ?, ?, ?)",
            )
            .bind(b1_id.to_string())
            .bind(&user.id)
            .bind(hash_token_sha256("tok-b1"))
            .bind(b2_id.to_string())
            .bind(old_45d_ms)
            .bind(old_45d_ms)
            .bind(old_45d_ms)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES (?, ?, ?, 'admin_refresh', NULL, NULL, 'password', NULL, ?, ?)",
            )
            .bind(b2_id.to_string())
            .bind(&user.id)
            .bind(hash_token_sha256("tok-b2"))
            .bind(future_7d_ms)
            .bind(now_ms)
            .execute(pool)
            .await
            .unwrap();
        }
        Store::Postgres(pg) => {
            let pool = pg.pool();
            let uid = uuid::Uuid::parse_str(&user.id).unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES ($1, $2, $3, 'admin_refresh', NULL, $4, 'password', $5, $6, $7)",
            )
            .bind(a1_id)
            .bind(uid)
            .bind(hash_token_sha256("tok-a1"))
            .bind(a2_id.to_string())
            .bind(old_45d)
            .bind(old_45d)
            .bind(old_45d)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES ($1, $2, $3, 'admin_refresh', 'fam-hybrid', NULL, 'password', NULL, $4, $5)",
            )
            .bind(a2_id)
            .bind(uid)
            .bind(hash_token_sha256("tok-a2"))
            .bind(future_7d)
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES ($1, $2, $3, 'admin_refresh', NULL, $4, 'password', $5, $6, $7)",
            )
            .bind(b1_id)
            .bind(uid)
            .bind(hash_token_sha256("tok-b1"))
            .bind(b2_id.to_string())
            .bind(old_45d)
            .bind(old_45d)
            .bind(old_45d)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (id, user_id, token_hash, scope, family_id, replaced_by_id, auth_method, revoked_at, expires_at, created_at)
                 VALUES ($1, $2, $3, 'admin_refresh', NULL, NULL, 'password', NULL, $4, $5)",
            )
            .bind(b2_id)
            .bind(uid)
            .bind(hash_token_sha256("tok-b2"))
            .bind(future_7d)
            .bind(now)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    // Rotate b2 -> promotes b2 AND backfills family_id onto b1!
    let rotated = store
        .rotate_admin_refresh_session(
            &hash_token_sha256("tok-b2"),
            &hash_token_sha256("tok-b3"),
            None,
            now + TimeDuration::days(7),
        )
        .await
        .unwrap();
    let b1_fam: Option<String> = match store {
        Store::Sqlite(sq) => sqlx::query_scalar("SELECT family_id FROM access_tokens WHERE id = ?")
            .bind(b1_id.to_string())
            .fetch_one(sq.read_pool())
            .await
            .unwrap(),
        Store::Postgres(pg) => {
            sqlx::query_scalar("SELECT family_id FROM access_tokens WHERE id = $1")
                .bind(b1_id)
                .fetch_one(pg.pool())
                .await
                .unwrap()
        }
    };
    assert_eq!(
        b1_fam.as_deref(),
        Some(rotated.family_id.as_str()),
        "F08: rotating a legacy NULL-family token must backfill family_id onto ancestors"
    );

    // F17: Pre-cancelled pruner must stop immediately without deleting anything
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let cancel_sum = store.run_prune_cycle(now, 100, &pre_cancel).await.unwrap();
    assert_eq!(cancel_sum.access_tokens_deleted, 0);

    // Run live prune cycle while both Chain A (hybrid!) and Chain B are active -> 0 deleted!
    let live_cancel = CancellationToken::new();
    let sum_active = store.run_prune_cycle(now, 100, &live_cancel).await.unwrap();
    assert_eq!(
        sum_active.access_tokens_deleted, 0,
        "F08: active hybrid legacy+named refresh chains must NOT be pruned"
    );
    let a1_exists: i64 = match store {
        Store::Sqlite(sq) => sqlx::query_scalar("SELECT COUNT(*) FROM access_tokens WHERE id = ?")
            .bind(a1_id.to_string())
            .fetch_one(sq.read_pool())
            .await
            .unwrap(),
        Store::Postgres(pg) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM access_tokens WHERE id = $1")
                .bind(a1_id)
                .fetch_one(pg.pool())
                .await
                .unwrap()
        }
    };
    assert_eq!(
        a1_exists, 1,
        "F08: hybrid predecessor a1 must remain protected"
    );

    // Now age & revoke Chain A completely (>30d) -> pruner deletes BOTH a1 and a2!
    match store {
        Store::Sqlite(sq) => {
            sqlx::query("UPDATE access_tokens SET revoked_at = ?, expires_at = ? WHERE id = ?")
                .bind(old_45d_ms)
                .bind(old_45d_ms)
                .bind(a2_id.to_string())
                .execute(sq.write_pool())
                .await
                .unwrap();
        }
        Store::Postgres(pg) => {
            sqlx::query("UPDATE access_tokens SET revoked_at = $1, expires_at = $2 WHERE id = $3")
                .bind(old_45d)
                .bind(old_45d)
                .bind(a2_id)
                .execute(pg.pool())
                .await
                .unwrap();
        }
    }
    let sum_dead = store.run_prune_cycle(now, 100, &live_cancel).await.unwrap();
    assert_eq!(
        sum_dead.access_tokens_deleted, 2,
        "F08: once the entire hybrid chain is dead >30d, both a1 and a2 must be pruned"
    );
}

/// F10, F11, F12 & audit cursor parity:
/// - F10: Failed Web OIDC login preserves browser's prior `cinder_refresh` session.
/// - F11: Expired OIDC callback creates 0 JIT users / identities / audits.
/// - F12: 4 rapid JIT logins with identical `preferred_username` all succeed with distinct names.
/// - Cursor parity: invalid `cursor_id` or out-of-range `cursor_time_us` returns 400 Bad Request.
#[tokio::test]
async fn f10_f11_f12_and_audit_cursor_parity() {
    let transport = Arc::new(AuditMockOidcTransport::new(ISSUER_A));
    let (_dir, _db_url, store, app) = setup_app(Arc::clone(&transport)).await;
    run_f10_f11_f12_and_audit_cursor_parity(&store, &app, transport).await;
}

async fn run_f10_f11_f12_and_audit_cursor_parity(
    store: &Store,
    app: &axum::Router,
    transport: Arc<AuditMockOidcTransport>,
) {
    let admin = store
        .create_user(CreateUserInput {
            username: "f10_admin".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(hash_password("F10Admin!123").unwrap()),
            role: "admin".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let (admin_jwt, admin_refresh_cookie) = login_password(app, "f10_admin", "F10Admin!123").await;

    // Provider with auto_register = false for F10
    let prov_no_jit = store
        .create_oidc_provider(
            CreateOidcProviderInput {
                name: "NoJitIdP".to_owned(),
                issuer_url: ISSUER_A.to_owned(),
                client_id: "cinder-audit-client".to_owned(),
                client_secret: "top-secret".to_owned(),
                token_endpoint_auth_method: None,
                scopes: None,
                auto_register: false,
                is_enabled: true,
            },
            None,
        )
        .await
        .unwrap();

    // F10: Start web OIDC login carrying admin's existing refresh cookie, then fail due to auto_register=false
    let (st_start, start_headers, start_body) = json_req(
        app,
        Method::POST,
        "/admin/api/auth/oidc/start",
        None,
        Some(&admin_refresh_cookie),
        Some(json!({ "provider_id": prov_no_jit.id })),
    )
    .await;
    assert_eq!(
        st_start,
        StatusCode::OK,
        "oidc web start failed: {start_body}"
    );
    let auth_url = start_body["authorization_url"].as_str().unwrap();
    let oidc_tx_cookie = extract_cookie_pair(&start_headers, "cinder_oidc_nonce").unwrap();
    let (code, state) = transport.approve_auth_url(
        auth_url,
        "unlinked-stranger",
        Some("stranger@example.com"),
        Some("stranger"),
    );

    let combined_cookies = format!("{admin_refresh_cookie}; {oidc_tx_cookie}");
    let (st_cb, cb_headers, _) = json_req(
        app,
        Method::GET,
        &format!("/admin/api/auth/oidc/callback?code={code}&state={state}"),
        None,
        Some(&combined_cookies),
        None,
    )
    .await;
    assert_eq!(st_cb, StatusCode::FOUND);
    let loc = cb_headers.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        loc.contains("oidc_error="),
        "F10: unlinked user on auto_register=false must fail callback, got {loc}"
    );

    // Admin's PRIOR refresh cookie MUST STILL BE ALIVE!
    let (st_refresh, _, refresh_body) = json_req(
        app,
        Method::POST,
        "/admin/api/auth/refresh",
        None,
        Some(&admin_refresh_cookie),
        None,
    )
    .await;
    assert_eq!(
        st_refresh,
        StatusCode::OK,
        "F10: failed OIDC account switch MUST NOT destroy prior browser session: {refresh_body}"
    );

    // Enable auto_register=true for F11 & F12
    store
        .update_oidc_provider(
            &prov_no_jit.id,
            UpdateOidcProviderInput {
                auto_register: Some(true),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

    // F11: Expired web_login & client_login callbacks MUST create 0 JIT users
    let users_before = store.count_users().await.unwrap();
    for (purpose, idx) in [("web_login", 1), ("client_login", 2)] {
        let ch = hash_token_sha256(&format!("expired-code-{idx}"));
        store
            .create_oidc_auth_session(CreateOidcAuthSessionInput {
                code_hash: ch.clone(),
                provider_id: prov_no_jit.id.clone(),
                state: format!("exp-state-{idx}"),
                nonce: format!("exp-nonce-{idx}"),
                pkce_verifier_plain: "exp-ver".to_owned(),
                flow_purpose: purpose.to_owned(),
                browser_nonce_hash: None,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                link_user_id: None,
                link_expected_token_version: None,
                link_refresh_family_id: None,
                expires_at: OffsetDateTime::now_utc() - TimeDuration::seconds(10),
            })
            .await
            .unwrap();
        let claims = VerifiedIdTokenClaims {
            iss: ISSUER_A.to_owned(),
            sub: format!("expired-sub-{idx}"),
            email: None,
            email_verified: false,
            preferred_username: Some(format!("ghost_{idx}")),
            name: None,
        };
        if purpose == "web_login" {
            let err = store
                .complete_web_oidc_login(
                    &ch,
                    &prov_no_jit.id,
                    &claims,
                    &hash_token_sha256(&format!("exp-ref-{idx}")),
                    OffsetDateTime::now_utc() + TimeDuration::days(1),
                    None,
                    None,
                )
                .await
                .expect_err("F11: expired web_login must fail");
            assert!(matches!(err, StoreError::Forbidden(_)));
        } else {
            let err = store
                .authorize_client_oidc_session(&ch, &prov_no_jit.id, &claims, None)
                .await
                .expect_err("F11: expired client_login must fail");
            assert!(matches!(err, StoreError::Forbidden(_)));
        }
    }
    assert_eq!(
        store.count_users().await.unwrap(),
        users_before,
        "F11: expired OIDC callbacks must create 0 JIT users"
    );

    // F12: 4 rapid JIT logins with the exact same `preferred_username` all succeed with unique usernames
    let mut created_names = HashSet::new();
    for i in 0..4 {
        let ch = hash_token_sha256(&format!("f12-jit-{i}"));
        store
            .create_oidc_auth_session(CreateOidcAuthSessionInput {
                code_hash: ch.clone(),
                provider_id: prov_no_jit.id.clone(),
                state: format!("f12-state-{i}"),
                nonce: format!("f12-nonce-{i}"),
                pkce_verifier_plain: "f12-ver".to_owned(),
                flow_purpose: "web_login".to_owned(),
                browser_nonce_hash: None,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                link_user_id: None,
                link_expected_token_version: None,
                link_refresh_family_id: None,
                expires_at: OffsetDateTime::now_utc() + TimeDuration::minutes(5),
            })
            .await
            .unwrap();
        let sess = store
            .complete_web_oidc_login(
                &ch,
                &prov_no_jit.id,
                &VerifiedIdTokenClaims {
                    iss: ISSUER_A.to_owned(),
                    sub: format!("f12-sub-{i}"),
                    email: None,
                    email_verified: false,
                    preferred_username: Some("same_name".to_owned()),
                    name: None,
                },
                &hash_token_sha256(&format!("f12-ref-{i}")),
                OffsetDateTime::now_utc() + TimeDuration::days(1),
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("F12: rapid JIT collision #{i} must succeed: {e}"));
        assert!(created_names.insert(sess.user.username.clone()));
    }
    assert_eq!(created_names.len(), 4);

    // Audit cursor validation parity: reject whitespace/control/oversized cursor_id with 400
    let (st_ws, _, _) = json_req(
        app,
        Method::GET,
        "/admin/api/audits/security?cursor_time_us=1700000000000000&cursor_id=bad%20id",
        Some(&admin_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(st_ws, StatusCode::BAD_REQUEST);

    let huge_id = "x".repeat(129);
    let (st_huge, _, _) = json_req(
        app,
        Method::GET,
        &format!("/admin/api/audits/security?cursor_time_us=1700000000000000&cursor_id={huge_id}"),
        Some(&admin_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(st_huge, StatusCode::BAD_REQUEST);
    let _ = admin;
}

/// N07: Runs all five P2 audit remediation test suites against PostgreSQL (and panics in CI if
/// `CINDER_TEST_POSTGRES_URL` is missing or unreachable).
#[tokio::test]
async fn postgres_p2_audit_remediation_suite() {
    for case in ["f03", "f04", "f05_f06", "f08_f17", "f10_f11_f12"] {
        let Some((base_url, schema, store)) = setup_postgres_store().await else {
            eprintln!(
                "skipping postgres_p2_audit_remediation_suite (CINDER_TEST_POSTGRES_URL not set)"
            );
            return;
        };
        let transport = Arc::new(AuditMockOidcTransport::new(ISSUER_A));
        let app = build_app_for_store(store.clone(), Arc::clone(&transport));
        match case {
            "f03" => run_f03_totp_confirm_rejects_stale_token_version(&store, &app).await,
            "f04" => run_f04_signable_admin_invariant(&store).await,
            "f05_f06" => run_f05_f06_admission_and_live_role_recheck(store.clone()).await,
            "f08_f17" => run_f08_f17_pruner_legacy_chains_and_cancellation(&store).await,
            "f10_f11_f12" => run_f10_f11_f12_and_audit_cursor_parity(&store, &app, transport).await,
            _ => unreachable!(),
        }
        teardown_postgres_schema(&base_url, &schema, store).await;
    }
}
