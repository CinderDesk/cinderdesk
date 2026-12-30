use crate::error::ApiError;
use crate::extract::{ClientAuth, LenientJson, MaybeConnectInfo, extract_client_ip};
use crate::oidc_client::build_oidc_authorization_url;
use crate::rate_limit::{
    MAX_LOGIN_PASSWORD_BYTES, MAX_LOGIN_USERNAME_BYTES, PasswordLoginRateLimiter,
};
use crate::server::{ApiState, api_not_found, apply_no_store_headers};
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use cinder_core::{
    generate_opaque_token, generate_pkce_verifier, hash_token_sha256, pkce_s256_challenge,
};
use cinder_store::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, AuthChallengePurpose,
    ClientOidcQueryOutcome, ConnAuditInput, CreateAuthChallengeInput, CreateOidcAuthSessionInput,
    CreateTokenInput, Device, FileAuditInput, MfaVerifyOutcome, SecurityAuditInput,
    SysinfoTelemetry, UpdateAbPeerInput, User, VerifyMfaChallengeInput,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tracing::{debug, warn};

const CLIENT_TOKEN_TTL_DAYS: i64 = 30;
const CLIENT_TFA_CHALLENGE_TTL_SECS: i64 = 300;
const CLIENT_OIDC_SESSION_TTL_SECS: i64 = 600;
const DEFAULT_TAG_COLOR: i64 = 4_280_391_411;

pub fn client_api_router() -> Router<ApiState> {
    Router::new()
        // Public client release manifest & mirror metadata for `/downloads`
        .route(
            "/client-releases",
            get(crate::client_releases::get_public_client_releases),
        )
        // Authentication
        .route("/login-options", get(login_options))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/currentUser", post(current_user))
        // Native RustDesk OIDC SSO
        .route("/oidc/auth", post(oidc_auth))
        .route("/oidc/callback", get(oidc_callback))
        .route("/oidc/auth-query", get(oidc_auth_query))
        // Unattended host telemetry
        .route("/heartbeat", post(heartbeat))
        .route("/sysinfo", post(sysinfo))
        .route("/sysinfo_ver", post(sysinfo_ver))
        // Fleet discovery
        .route("/device-group/accessible", get(device_groups_accessible))
        .route("/users", get(list_users))
        .route("/peers", get(list_peers))
        // Modern GUID-scoped address books
        .route("/ab/settings", post(ab_settings))
        .route("/ab/personal", post(ab_personal))
        .route("/ab/shared/profiles", post(ab_shared_profiles))
        .route("/ab/peers", post(ab_peers))
        .route("/ab/tags/{guid}", post(ab_tags))
        .route("/ab/peer/add/{guid}", post(ab_peer_add))
        .route("/ab/peer/update/{guid}", put(ab_peer_update))
        .route("/ab/peer/{guid}", delete(ab_peer_delete))
        .route("/ab/tag/add/{guid}", post(ab_tag_add))
        .route("/ab/tag/rename/{guid}", put(ab_tag_rename))
        .route("/ab/tag/update/{guid}", put(ab_tag_update))
        .route("/ab/tag/{guid}", delete(ab_tag_delete))
        // Host audits
        .route("/audit/conn", post(audit_conn))
        .route("/audit/file", post(audit_file))
        .route("/audit/alarm", post(audit_alarm))
        // Always return JSON 404 for unknown /api/* routes (never SPA HTML)
        .fallback(api_not_found)
}

// ---------------------------------------------------------------------------
// Wire DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct UserPayloadInfo {
    email: String,
    note: String,
}

#[derive(Debug, Serialize)]
struct UserPayload {
    name: String,
    display_name: String,
    email: String,
    note: String,
    info: UserPayloadInfo,
    avatar: String,
    status: i32,
    is_admin: bool,
}

impl From<&User> for UserPayload {
    fn from(u: &User) -> Self {
        let email = u.email.clone().unwrap_or_default();
        let note = u.note.clone().unwrap_or_default();
        Self {
            name: u.username.clone(),
            display_name: u.display_name.clone().unwrap_or_default(),
            info: UserPayloadInfo {
                email: email.clone(),
                note: note.clone(),
            },
            email,
            note,
            avatar: String::new(),
            status: i32::from(u.is_active),
            is_admin: u.is_admin(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "type")]
    login_type: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default, rename = "verificationCode")]
    verification_code: Option<String>,
    #[serde(default, rename = "tfaCode")]
    tfa_code: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default, rename = "deviceInfo")]
    device_info: Option<Value>,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    #[serde(rename = "type")]
    response_type: &'static str,
    access_token: String,
    user: UserPayload,
}

#[derive(Debug, Deserialize)]
struct HeartbeatRequest {
    id: String,
    #[serde(default)]
    uuid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SysinfoRequest {
    id: String,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    cpu: Option<String>,
    #[serde(default)]
    memory: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    mac: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PageQuery {
    #[serde(default = "default_current")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

#[derive(Debug, Deserialize)]
struct PeersQuery {
    #[serde(default = "default_current")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
    #[serde(default)]
    status: Option<i32>,
}

#[derive(Debug, Deserialize)]
struct AbPeersQuery {
    ab: String,
    #[serde(default = "default_current")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

fn default_current() -> u64 {
    1
}

fn default_page_size() -> u64 {
    100
}

#[derive(Debug, Serialize)]
struct PagedResponse<T> {
    total: u64,
    data: Vec<T>,
}

#[derive(Debug, Serialize)]
struct DeviceGroupResponse {
    name: String,
}

#[derive(Debug, Serialize)]
struct FleetPeerInfo {
    username: String,
    os: String,
    device_name: String,
}

#[derive(Debug, Serialize)]
struct FleetPeerResponse {
    id: String,
    info: FleetPeerInfo,
    status: i32,
    user: String,
    user_name: String,
    device_group_name: String,
    note: String,
}

impl From<Device> for FleetPeerResponse {
    fn from(d: Device) -> Self {
        let status = match d.status.as_str() {
            "blocked" => 0,
            _ => 1,
        };
        Self {
            id: d.peer_id,
            info: FleetPeerInfo {
                username: d.os_username.unwrap_or_default(),
                os: d.os.unwrap_or_default(),
                device_name: d.hostname.unwrap_or_default(),
            },
            status,
            user: d.owner_user_id.unwrap_or_default(),
            user_name: d.owner_username.unwrap_or_default(),
            device_group_name: d.device_group_name.unwrap_or_default(),
            note: d.note.unwrap_or_default(),
        }
    }
}

#[derive(Debug, Serialize)]
struct AbSettingsResponse {
    max_peer_one_ab: u64,
}

#[derive(Debug, Serialize)]
struct AbPersonalResponse {
    guid: String,
}

#[derive(Debug, Serialize)]
struct AbProfileResponse {
    guid: String,
    name: String,
    owner: String,
    note: String,
    rule: i32,
}

impl From<AddressBookProfile> for AbProfileResponse {
    fn from(p: AddressBookProfile) -> Self {
        Self {
            guid: p.guid,
            name: p.name,
            owner: p.owner,
            note: p.note.unwrap_or_default(),
            rule: p.rule,
        }
    }
}

#[derive(Debug, Serialize)]
struct AbPeerResponse {
    id: String,
    hash: String,
    password: String,
    username: String,
    hostname: String,
    platform: String,
    alias: String,
    tags: Vec<String>,
    #[serde(rename = "forceAlwaysRelay")]
    force_always_relay: &'static str,
    #[serde(rename = "rdpPort")]
    rdp_port: String,
    #[serde(rename = "rdpUsername")]
    rdp_username: String,
    note: String,
    same_server: bool,
}

impl From<AddressBookPeer> for AbPeerResponse {
    fn from(p: AddressBookPeer) -> Self {
        Self {
            id: p.peer_id,
            hash: p.hash,
            password: p.password,
            username: p.username,
            hostname: p.hostname,
            platform: p.platform,
            alias: p.alias,
            tags: p.tags,
            // Official `Peer.fromJson` checks `json['forceAlwaysRelay'] == 'true'`.
            force_always_relay: if p.force_always_relay {
                "true"
            } else {
                "false"
            },
            rdp_port: p.rdp_port,
            rdp_username: p.rdp_username,
            note: p.note,
            same_server: p.same_server,
        }
    }
}

#[derive(Debug, Deserialize)]
struct AbPeerWriteRequest {
    id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(
        default,
        rename = "forceAlwaysRelay",
        alias = "force_always_relay",
        deserialize_with = "deserialize_opt_bool_or_str"
    )]
    force_always_relay: Option<bool>,
    #[serde(default, rename = "rdpPort", alias = "rdp_port")]
    rdp_port: Option<String>,
    #[serde(default, rename = "rdpUsername", alias = "rdp_username")]
    rdp_username: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct AbTagUpsertRequest {
    name: String,
    #[serde(default)]
    color: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AbTagRenameRequest {
    old: String,
    new: String,
}

#[derive(Debug, Deserialize)]
struct ConnAuditRequest {
    id: String,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    conn_id: Option<Value>,
    #[serde(default)]
    session_id: Option<Value>,
    #[serde(default)]
    nonce: Option<Value>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default, rename = "type")]
    conn_type: Option<i32>,
    #[serde(default)]
    peer: Option<Vec<String>>,
    #[serde(default)]
    info: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct FileAuditRequest {
    id: String,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    conn_id: Option<Value>,
    #[serde(default)]
    nonce: Option<Value>,
    #[serde(default, rename = "type")]
    direction: Option<i32>,
    #[serde(default)]
    is_file: Option<bool>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    info: Option<Value>,
    #[serde(default)]
    ip: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AlarmAuditRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    typ: Option<i64>,
    #[serde(default)]
    conn_id: Option<Value>,
    #[serde(default)]
    nonce: Option<Value>,
    #[serde(default)]
    info: Option<Value>,
}

// ---------------------------------------------------------------------------
// Authentication Handlers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ClientOidcAuthRequest {
    op: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default, rename = "deviceInfo")]
    device_info: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct ClientOidcCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClientOidcAuthQuery {
    code: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
}

async fn login_options(State(state): State<ApiState>) -> Result<Json<Vec<String>>, ApiError> {
    if state
        .config
        .public_web_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Ok(Json(Vec::new()));
    }
    let providers = state.store.list_enabled_oidc_providers().await?;
    let options = providers
        .into_iter()
        .map(|p| format!("oidc/{}", p.name))
        .collect();
    Ok(Json(options))
}

async fn oidc_auth(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<ClientOidcAuthRequest>,
) -> Result<Response, ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let ip_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .unauth_client_rate_limiter
        .check_and_record(&ip_key)
        .is_err()
    {
        return Err(ApiError::TooManyRequests(
            "Too many OIDC requests from this IP; please retry later".to_owned(),
        ));
    }
    if req.uuid.as_deref().is_some_and(|u| u.len() > 128) {
        return Err(ApiError::BadRequest(
            "uuid exceeds maximum length".to_owned(),
        ));
    }
    let public_web_url = state
        .config
        .public_web_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest(
                "CINDER_PUBLIC_WEB_URL must be configured to use OIDC SSO".to_owned(),
            )
        })?;

    let peer_id = validate_optional_peer_id(req.id, "peer id")?;

    let raw_op = req.op.trim();
    let provider_name = raw_op.strip_prefix("oidc/").unwrap_or(raw_op).trim();
    if provider_name.is_empty() {
        return Err(ApiError::BadRequest(
            "missing OIDC provider name in op".to_owned(),
        ));
    }

    let pws = state
        .store
        .get_enabled_oidc_provider_by_name(provider_name)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("OIDC provider '{provider_name}' not found")))?;

    let discovery = state
        .oidc_client
        .get_discovery(&pws.provider.issuer_url)
        .await
        .map_err(|e| ApiError::BadRequest(format!("OIDC discovery failed: {e}")))?;

    let raw_code = generate_opaque_token();
    let code_hash = hash_token_sha256(&raw_code);
    let state_tok = generate_opaque_token();
    let nonce = generate_opaque_token();
    let pkce_verifier = generate_pkce_verifier();
    let code_challenge = pkce_s256_challenge(&pkce_verifier);
    let device_uuid = decode_optional_uuid(req.uuid.as_deref());
    let device_info_json = req
        .device_info
        .as_ref()
        .map(Value::to_string)
        .filter(|s| s.len() <= 4096);
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(CLIENT_OIDC_SESSION_TTL_SECS);

    state
        .store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash,
            provider_id: pws.provider.id.clone(),
            state: state_tok.clone(),
            nonce: nonce.clone(),
            pkce_verifier_plain: pkce_verifier,
            flow_purpose: "client_login".to_owned(),
            browser_nonce_hash: None,
            peer_id,
            device_uuid,
            device_info_json,
            link_user_id: None,
            link_expected_token_version: None,
            link_refresh_family_id: None,
            expires_at,
        })
        .await?;

    let redirect_uri = format!("{}/api/oidc/callback", public_web_url.trim_end_matches('/'));
    let scopes = pws
        .provider
        .scopes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openid email profile");
    let authorization_url = build_oidc_authorization_url(
        &discovery.authorization_endpoint,
        &pws.provider.client_id,
        &redirect_uri,
        scopes,
        &state_tok,
        &nonce,
        &code_challenge,
    )
    .map_err(|e| ApiError::BadRequest(format!("invalid OIDC authorization endpoint: {e}")))?;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "code": raw_code,
            "url": authorization_url,
        })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_client_oidc_html(status: StatusCode, title: &str, message: &str) -> Response {
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title></head><body style=\"font-family:system-ui,sans-serif;max-width:480px;margin:4rem auto;padding:1.5rem;background:#0e1116;color:#e6edf3;border:1px solid #30363d;border-radius:12px;\"><h2 style=\"margin-top:0;\">{}</h2><p style=\"color:#9aa4b2;\">{}</p></body></html>",
        escape_html(title),
        escape_html(title),
        escape_html(message),
    );
    let mut resp = (status, Html(body)).into_response();
    apply_no_store_headers(&mut resp);
    resp
}

async fn oidc_callback(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Query(query): Query<ClientOidcCallbackQuery>,
) -> Response {
    let Some(raw_state) = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return render_client_oidc_html(
            StatusCode::BAD_REQUEST,
            "Sign-In Failed",
            "Missing OIDC state parameter.",
        );
    };

    let session = match state
        .store
        .get_pending_oidc_session_by_state(raw_state, &["client_login"])
        .await
    {
        Ok(Some(s)) => s,
        _ => {
            return render_client_oidc_html(
                StatusCode::BAD_REQUEST,
                "Sign-In Failed",
                "This OIDC sign-in session is invalid or has expired. Please start sign-in again from the RustDesk client.",
            );
        }
    };

    if let Some(idp_err) = query
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let reason = match query.error_description.as_deref() {
            Some(desc) if !desc.trim().is_empty() => format!("{idp_err}: {}", desc.trim()),
            _ => idp_err.to_owned(),
        };
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, &reason)
            .await;
        return render_client_oidc_html(
            StatusCode::BAD_REQUEST,
            "Sign-In Denied",
            "The identity provider declined the sign-in request.",
        );
    }

    let Some(auth_code) = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, "missing authorization code")
            .await;
        return render_client_oidc_html(
            StatusCode::BAD_REQUEST,
            "Sign-In Failed",
            "Missing authorization code from identity provider.",
        );
    };

    let Some(public_web_url) = state
        .config
        .public_web_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, "public_web_url not configured")
            .await;
        return render_client_oidc_html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Sign-In Failed",
            "Server OIDC callback URL is not configured.",
        );
    };

    let pws = match state
        .store
        .get_oidc_provider_with_secret(&session.provider_id)
        .await
    {
        Ok(Some(p)) if p.provider.is_enabled => p,
        _ => {
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, "OIDC provider disabled or removed")
                .await;
            return render_client_oidc_html(
                StatusCode::BAD_REQUEST,
                "Sign-In Failed",
                "This OIDC provider is no longer enabled.",
            );
        }
    };

    let discovery = match state
        .oidc_client
        .get_discovery(&pws.provider.issuer_url)
        .await
    {
        Ok(d) => d,
        Err(err) => {
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, &err.to_string())
                .await;
            return render_client_oidc_html(
                StatusCode::BAD_GATEWAY,
                "Sign-In Failed",
                "Failed to contact the identity provider.",
            );
        }
    };

    let redirect_uri = format!("{}/api/oidc/callback", public_web_url.trim_end_matches('/'));
    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let secret_opt = if pws.client_secret.is_empty() {
        None
    } else {
        Some(pws.client_secret.as_str())
    };

    let claims = match state
        .oidc_client
        .exchange_and_verify_id_token_with_auth_method(
            &discovery,
            &pws.provider.client_id,
            secret_opt,
            pws.provider.token_endpoint_auth_method.as_deref(),
            &redirect_uri,
            auth_code,
            &session.pkce_verifier_plain,
            &pws.provider.issuer_url,
            &session.nonce,
            now_unix,
        )
        .await
    {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, provider_id = %pws.provider.id, "client OIDC token verification failed");
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, &err.to_string())
                .await;
            return render_client_oidc_html(
                StatusCode::BAD_REQUEST,
                "Sign-In Failed",
                "Identity token verification failed.",
            );
        }
    };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    match state
        .store
        .authorize_client_oidc_session(
            &session.code_hash,
            &pws.provider.id,
            &claims,
            client_ip.as_deref(),
        )
        .await
    {
        Ok(_) => render_client_oidc_html(
            StatusCode::OK,
            "Sign-In Complete",
            "Authentication succeeded. You may close this window and return to the RustDesk client.",
        ),
        Err(err) => {
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, &err.to_string())
                .await;
            render_client_oidc_html(
                StatusCode::FORBIDDEN,
                "Sign-In Not Permitted",
                "Your identity could not be authorized for a CinderDesk account. Contact your administrator.",
            )
        }
    }
}

async fn oidc_auth_query(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Query(query): Query<ClientOidcAuthQuery>,
) -> Result<Response, ApiError> {
    let raw_code = query.code.trim();
    if raw_code.is_empty() {
        return Err(ApiError::BadRequest("missing code parameter".to_owned()));
    }

    let code_hash = hash_token_sha256(raw_code);
    let peer_id_owned = validate_optional_peer_id(query.id, "peer id")?;
    let peer_id = peer_id_owned.as_deref();
    let device_uuid = decode_optional_uuid(query.uuid.as_deref());
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);

    let raw_token = generate_opaque_token();
    let token_hash = hash_token_sha256(&raw_token);
    let expires_at = OffsetDateTime::now_utc() + Duration::days(CLIENT_TOKEN_TTL_DAYS);

    let outcome = state
        .store
        .query_client_oidc_session(
            &code_hash,
            peer_id,
            device_uuid.as_deref(),
            &token_hash,
            expires_at,
            client_ip.as_deref(),
        )
        .await?;

    let mut resp = match outcome {
        ClientOidcQueryOutcome::Pending => (
            StatusCode::OK,
            Json(json!({ "error": "No authed oidc is found" })),
        )
            .into_response(),
        ClientOidcQueryOutcome::Authenticated(user) => (
            StatusCode::OK,
            Json(LoginResponse {
                response_type: "access_token",
                access_token: raw_token,
                user: UserPayload::from(user.as_ref()),
            }),
        )
            .into_response(),
        ClientOidcQueryOutcome::Failed(reason) => {
            debug!(reason = %reason, "client OIDC auth-query returned failure");
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "OIDC authentication failed" })),
            )
                .into_response()
        }
        ClientOidcQueryOutcome::Expired => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "OIDC sign-in session expired" })),
        )
            .into_response(),
        ClientOidcQueryOutcome::AlreadyConsumed => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "OIDC sign-in session already consumed" })),
        )
            .into_response(),
    };
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

fn forced_password_change_error(state: &ApiState) -> ApiError {
    let msg = match state.config.public_web_url.as_deref() {
        Some(base) => format!(
            "Password change required before signing in. Please sign in at {base}/login to set a new password."
        ),
        None => "Password change required before signing in. Please sign in to the CinderDesk Web Console to set a new password.".to_owned(),
    };
    ApiError::Forbidden(msg)
}

async fn login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<LoginRequest>,
) -> Result<Response, ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let peer_id = validate_optional_peer_id(req.id, "peer id")?;
    let device_uuid = decode_optional_uuid(req.uuid.as_deref());
    let device_info_json = req
        .device_info
        .as_ref()
        .map(Value::to_string)
        .filter(|s| s.len() <= 4096);

    // P2-5 Round 2: TOTP verification (`type: "email_code" | "tfa_code"` or non-empty `secret`).
    let secret_opt = req
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_tfa_round2 = matches!(req.login_type.as_deref(), Some("email_code" | "tfa_code"))
        || secret_opt.is_some();

    if is_tfa_round2 {
        let raw_secret = secret_opt.ok_or_else(|| {
            ApiError::BadRequest("missing challenge secret for 2FA verification".to_owned())
        })?;
        let vc = req
            .verification_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tc = req
            .tfa_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let code = match (vc, tc) {
            (Some(a), Some(b)) if a != b => {
                return Err(ApiError::BadRequest(
                    "verificationCode and tfaCode must match when both are provided".to_owned(),
                ));
            }
            (Some(a), _) | (None, Some(a)) => a.to_owned(),
            (None, None) => {
                return Err(ApiError::BadRequest(
                    "verificationCode or tfaCode is required".to_owned(),
                ));
            }
        };

        let expected_username = req
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let challenge_hash = hash_token_sha256(raw_secret);
        let outcome = match state
            .store
            .verify_mfa_challenge(VerifyMfaChallengeInput {
                token_hash: challenge_hash,
                expected_purpose: AuthChallengePurpose::ClientTfa,
                code,
                allow_recovery_code: false,
                expected_username,
                expected_peer_id: peer_id.clone(),
                expected_device_uuid: device_uuid.clone(),
                actor_ip: client_ip.clone(),
            })
            .await
        {
            Ok(o) => o,
            Err(cinder_store::StoreError::NotFound(_))
            | Err(cinder_store::StoreError::Forbidden(_)) => {
                return Err(ApiError::Unauthorized(
                    "Invalid or expired 2FA challenge".to_owned(),
                ));
            }
            Err(err) => return Err(ApiError::from(err)),
        };

        let (user, challenge) = match outcome {
            MfaVerifyOutcome::Verified {
                user, challenge, ..
            } => (*user, *challenge),
            MfaVerifyOutcome::InvalidCode => {
                return Err(ApiError::Unauthorized(
                    "Invalid 2FA verification code".to_owned(),
                ));
            }
            MfaVerifyOutcome::LockedOut { locked_until } => {
                let secs = (locked_until - OffsetDateTime::now_utc())
                    .whole_seconds()
                    .max(1);
                return Err(ApiError::TooManyRequests(format!(
                    "Too many failed 2FA attempts; try again in {secs} seconds"
                )));
            }
        };

        // Post-TOTP forced password change gate: NEVER issue a client bearer token.
        if user.must_change_password {
            return Err(forced_password_change_error(&state));
        }

        let raw_token = generate_opaque_token();
        let token_hash = hash_token_sha256(&raw_token);
        let expires_at = OffsetDateTime::now_utc() + Duration::days(CLIENT_TOKEN_TTL_DAYS);

        match state
            .store
            .create_access_token(CreateTokenInput {
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                token_hash,
                scope: "client".to_owned(),
                peer_id: peer_id.or(challenge.peer_id),
                device_uuid: device_uuid.or(challenge.device_uuid),
                device_info_json: device_info_json.or(challenge.device_info_json),
                created_ip: client_ip.clone(),
                expires_at,
            })
            .await
        {
            Ok(_) => {}
            Err(cinder_store::StoreError::Forbidden(_)) => {
                return Err(ApiError::Unauthorized(
                    "Account credentials or status changed during login".to_owned(),
                ));
            }
            Err(err) => return Err(ApiError::from(err)),
        }

        let audit_meta = json!({ "mfa": "totp" }).to_string();
        let _ = state
            .store
            .record_security_audit(SecurityAuditInput {
                event_type: "auth.client_login",
                actor_user_id: Some(&user.id),
                actor_username: Some(&user.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user.id),
                metadata_json: Some(&audit_meta),
            })
            .await;

        let mut resp = (
            StatusCode::OK,
            Json(LoginResponse {
                response_type: "access_token",
                access_token: raw_token,
                user: UserPayload::from(&user),
            }),
        )
            .into_response();
        apply_no_store_headers(&mut resp);
        return Ok(resp);
    }

    // Round 1: Username + Password authentication (N08 + P0-05: bounded + rate-limited + constant-time Argon2).
    let username = req.username.as_deref().map(str::trim).unwrap_or("");
    let password_plain = req.password.unwrap_or_default();
    if username.is_empty()
        || password_plain.is_empty()
        || username.len() > MAX_LOGIN_USERNAME_BYTES
        || password_plain.len() > MAX_LOGIN_PASSWORD_BYTES
    {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    }

    let attempt_permit = match state
        .login_rate_limiter
        .try_begin_attempt(username, client_ip.as_deref())
    {
        Ok(permit) => permit,
        Err(retry_secs) => {
            return Err(ApiError::TooManyRequests(format!(
                "Too many failed login attempts; try again in {retry_secs} seconds"
            )));
        }
    };

    let user_opt = match state.store.get_user_by_username(username).await {
        Ok(u) => u,
        Err(err) => {
            attempt_permit.abort();
            return Err(ApiError::from(err));
        }
    };
    let (candidate_user, hash_to_verify, can_authenticate) = match user_opt {
        Some(u) if u.is_active && u.password_hash.is_some() => {
            let h = u.password_hash.clone().unwrap_or_default();
            (Some(u), h, true)
        }
        _ => (
            None,
            crate::rate_limit::dummy_password_hash().to_owned(),
            false,
        ),
    };

    let verified = match PasswordLoginRateLimiter::verify_password_with_login_permit(
        password_plain,
        hash_to_verify,
        &attempt_permit,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            attempt_permit.abort();
            return Err(ApiError::Internal(e));
        }
    };

    let Some(user) = candidate_user.filter(|_| can_authenticate && verified) else {
        attempt_permit.fail();
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    };
    attempt_permit.succeed();

    // P2-5 Round 1 -> Challenge for TOTP-enabled users (precedes must_change_password!).
    if user.totp_enabled {
        let raw_challenge = generate_opaque_token();
        let challenge_hash = hash_token_sha256(&raw_challenge);
        let challenge_exp =
            OffsetDateTime::now_utc() + Duration::seconds(CLIENT_TFA_CHALLENGE_TTL_SECS);
        state
            .store
            .create_auth_challenge(CreateAuthChallengeInput {
                purpose: AuthChallengePurpose::ClientTfa,
                token_hash: challenge_hash,
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                peer_id,
                device_uuid,
                device_info_json,
                expires_at: challenge_exp,
            })
            .await?;

        let mut resp = (
            StatusCode::OK,
            Json(json!({
                "type": "email_check",
                "tfa_type": "tfa_check",
                "secret": raw_challenge,
            })),
        )
            .into_response();
        apply_no_store_headers(&mut resp);
        return Ok(resp);
    }

    // P2-2: Enforce forced first-login password change on RustDesk client login.
    if user.must_change_password {
        return Err(forced_password_change_error(&state));
    }

    let raw_token = generate_opaque_token();
    let token_hash = hash_token_sha256(&raw_token);
    let expires_at = OffsetDateTime::now_utc() + Duration::days(CLIENT_TOKEN_TTL_DAYS);

    match state
        .store
        .create_access_token(CreateTokenInput {
            user_id: user.id.clone(),
            expected_token_version: user.token_version,
            token_hash,
            scope: "client".to_owned(),
            peer_id,
            device_uuid,
            device_info_json,
            created_ip: client_ip.clone(),
            expires_at,
        })
        .await
    {
        Ok(_) => {}
        Err(cinder_store::StoreError::Forbidden(_)) => {
            return Err(ApiError::Unauthorized(
                "Account credentials or status changed during login".to_owned(),
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    }

    let _ = state
        .store
        .record_security_audit(SecurityAuditInput {
            event_type: "auth.client_login",
            actor_user_id: Some(&user.id),
            actor_username: Some(&user.username),
            actor_ip: client_ip.as_deref(),
            target_type: Some("user"),
            target_id: Some(&user.id),
            metadata_json: None,
        })
        .await;

    let mut resp = (
        StatusCode::OK,
        Json(LoginResponse {
            response_type: "access_token",
            access_token: raw_token,
            user: UserPayload::from(&user),
        }),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

async fn logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: ClientAuth,
) -> Result<Json<Value>, ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    if let Some((token_id, user_id)) = state
        .store
        .revoke_token_by_hash_returning(&auth.token_hash)
        .await?
    {
        state
            .hub
            .emit_authz(cinder_core::AuthzEvent::TokenRevoked { token_id, user_id });
    }
    let _ = state
        .store
        .record_security_audit(SecurityAuditInput {
            event_type: "auth.client_logout",
            actor_user_id: Some(&auth.auth.user.id),
            actor_username: Some(&auth.auth.user.username),
            actor_ip: client_ip.as_deref(),
            target_type: Some("token"),
            target_id: Some(&auth.auth.token_id),
            metadata_json: None,
        })
        .await;
    Ok(Json(json!({})))
}

async fn current_user(auth: ClientAuth) -> Json<UserPayload> {
    Json(UserPayload::from(&auth.auth.user))
}

// ---------------------------------------------------------------------------
// Unattended Host Telemetry Handlers
// ---------------------------------------------------------------------------

fn cap_telemetry_opt(v: Option<String>) -> Option<String> {
    const MAX_TELEMETRY_FIELD_BYTES: usize = 256;
    clean_opt(v).map(|s| {
        if s.len() <= MAX_TELEMETRY_FIELD_BYTES {
            s
        } else {
            let mut end = MAX_TELEMETRY_FIELD_BYTES;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            s[..end].to_owned()
        }
    })
}

async fn heartbeat(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<HeartbeatRequest>,
) -> Result<Json<Value>, ApiError> {
    let peer_id = req.id.trim();
    if peer_id.is_empty() || peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let ip_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .unauth_client_rate_limiter
        .check_and_record(&ip_key)
        .is_err()
    {
        return Err(ApiError::TooManyRequests(
            "Too many heartbeat requests from this IP".to_owned(),
        ));
    }

    // F03 + R2-P1-06: Only update an existing signaling-registered device matching `hw_uuid`;
    // never insert ghost devices or overwrite telemetry without proving hardware UUID ownership.
    if let Some(hw_uuid) = decode_optional_uuid(req.uuid.as_deref()) {
        let _ = state
            .store
            .update_heartbeat_telemetry_verified(peer_id, &hw_uuid, client_ip.as_deref())
            .await?;
    }
    debug!(peer_id, "processed HTTP /api/heartbeat");
    Ok(Json(json!({})))
}

async fn sysinfo(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<SysinfoRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let peer_id = req.id.trim().to_owned();
    if peer_id.is_empty() || peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let ip_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .unauth_client_rate_limiter
        .check_and_record(&ip_key)
        .is_err()
    {
        return Err(ApiError::TooManyRequests(
            "Too many sysinfo requests from this IP".to_owned(),
        ));
    }
    // R2-P1-06: Require signaling-registered `hw_uuid` match so unauthenticated callers cannot
    // insert ghost devices or overwrite online host metadata. Returning `"ID_NOT_FOUND"` matches
    // upstream RustDesk `hbbs_http/sync.rs` (retains dirty flag and retries after `:21116` RegisterPk).
    let Some(hw_uuid) = decode_optional_uuid(req.uuid.as_deref()) else {
        return Ok((StatusCode::OK, "ID_NOT_FOUND"));
    };
    let hostname = cap_telemetry_opt(req.hostname);
    let os_username = cap_telemetry_opt(req.username);
    let os = cap_telemetry_opt(req.os);
    let cpu = cap_telemetry_opt(req.cpu);
    let memory = cap_telemetry_opt(req.memory);
    let client_version = cap_telemetry_opt(req.version);
    let mac = cap_telemetry_opt(req.mac);
    let platform =
        cap_telemetry_opt(req.platform).or_else(|| os.as_deref().and_then(infer_platform));

    // F02: Persist ONLY an explicit allowlist of non-sensitive telemetry fields into `info_json`.
    // Never serialize raw request JSON (which may carry `preset-address-book-password`).
    let mut sanitized_info = serde_json::Map::new();
    if let Some(v) = &hostname {
        sanitized_info.insert("hostname".to_owned(), json!(v));
    }
    if let Some(v) = &os_username {
        sanitized_info.insert("username".to_owned(), json!(v));
    }
    if let Some(v) = &platform {
        sanitized_info.insert("platform".to_owned(), json!(v));
    }
    if let Some(v) = &os {
        sanitized_info.insert("os".to_owned(), json!(v));
    }
    if let Some(v) = &cpu {
        sanitized_info.insert("cpu".to_owned(), json!(v));
    }
    if let Some(v) = &memory {
        sanitized_info.insert("memory".to_owned(), json!(v));
    }
    if let Some(v) = &client_version {
        sanitized_info.insert("version".to_owned(), json!(v));
    }
    if let Some(v) = &mac {
        sanitized_info.insert("mac".to_owned(), json!(v));
    }
    let info_json = if sanitized_info.is_empty() {
        None
    } else {
        Some(Value::Object(sanitized_info).to_string())
    };

    let observed_ver = client_version.clone();
    let matched = state
        .store
        .update_sysinfo_telemetry_verified(
            SysinfoTelemetry {
                peer_id: peer_id.clone(),
                hostname,
                os_username,
                platform,
                os,
                cpu,
                memory,
                client_version,
                mac_address: mac,
                http_last_ip: client_ip,
                info_json,
            },
            &hw_uuid,
        )
        .await?;

    // Exact plain-text contract verified in RustDesk `src/hbbs_http/sync.rs:213`.
    if matched {
        if let Some(ver) = observed_ver.as_deref() {
            state.hub.record_peer_observed_version(&peer_id, ver);
            if cinder_core::is_client_version_below_baseline(ver) {
                state.hub.record_peer_diagnostic_error(
                    &peer_id,
                    "unsupported_version",
                    Some(ver.to_owned()),
                );
            } else {
                state.hub.clear_peer_diagnostic_error(&peer_id);
            }
        }
        Ok((StatusCode::OK, "SYSINFO_UPDATED"))
    } else {
        Ok((StatusCode::OK, "ID_NOT_FOUND"))
    }
}

async fn sysinfo_ver() -> (StatusCode, &'static str) {
    (StatusCode::OK, "")
}

// ---------------------------------------------------------------------------
// Fleet Discovery Handlers
// ---------------------------------------------------------------------------

async fn device_groups_accessible(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Query(query): Query<PageQuery>,
) -> Result<Json<PagedResponse<DeviceGroupResponse>>, ApiError> {
    let page = state
        .store
        .list_accessible_device_groups(&auth.auth.user, query.current, query.page_size)
        .await?;
    Ok(Json(PagedResponse {
        total: page.total,
        data: page
            .data
            .into_iter()
            .map(|g| DeviceGroupResponse { name: g.name })
            .collect(),
    }))
}

async fn list_users(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Query(query): Query<PageQuery>,
) -> Result<Json<PagedResponse<UserPayload>>, ApiError> {
    let page = state
        .store
        .list_accessible_users(&auth.auth.user, query.current, query.page_size)
        .await?;
    Ok(Json(PagedResponse {
        total: page.total,
        data: page.data.iter().map(UserPayload::from).collect(),
    }))
}

async fn list_peers(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Query(query): Query<PeersQuery>,
) -> Result<Json<PagedResponse<FleetPeerResponse>>, ApiError> {
    let page = state
        .store
        .list_accessible_peers(
            &auth.auth.user,
            query.current,
            query.page_size,
            query.status,
        )
        .await?;
    Ok(Json(PagedResponse {
        total: page.total,
        data: page.data.into_iter().map(FleetPeerResponse::from).collect(),
    }))
}

// ---------------------------------------------------------------------------
// Modern GUID-Scoped Address Book Handlers (/api/ab/*)
// ---------------------------------------------------------------------------

async fn ab_settings(_auth: ClientAuth) -> Json<AbSettingsResponse> {
    Json(AbSettingsResponse { max_peer_one_ab: 0 })
}

async fn ab_personal(
    State(state): State<ApiState>,
    auth: ClientAuth,
) -> Result<Json<AbPersonalResponse>, ApiError> {
    let guid = state
        .store
        .get_or_create_personal_ab_with_guard(&auth.auth.user, Some(auth.write_guard()))
        .await?;
    Ok(Json(AbPersonalResponse { guid }))
}

async fn ab_shared_profiles(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Query(query): Query<PageQuery>,
) -> Result<Json<PagedResponse<AbProfileResponse>>, ApiError> {
    let page = state
        .store
        .list_shared_ab_profiles(&auth.auth.user, query.current, query.page_size)
        .await?;
    Ok(Json(PagedResponse {
        total: page.total,
        data: page.data.into_iter().map(AbProfileResponse::from).collect(),
    }))
}

async fn ab_peers(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Query(query): Query<AbPeersQuery>,
) -> Result<Json<PagedResponse<AbPeerResponse>>, ApiError> {
    let page = state
        .store
        .list_ab_peers(&auth.auth.user, &query.ab, query.current, query.page_size)
        .await?;
    Ok(Json(PagedResponse {
        total: page.total,
        data: page.data.into_iter().map(AbPeerResponse::from).collect(),
    }))
}

async fn ab_tags(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
) -> Result<Json<Vec<AddressBookTag>>, ApiError> {
    let tags = state.store.list_ab_tags(&auth.auth.user, &guid).await?;
    Ok(Json(tags))
}

async fn ab_peer_add(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(req): LenientJson<AbPeerWriteRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let peer_id = req.id.trim().to_owned();
    if peer_id.is_empty() || peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }
    state
        .store
        .add_ab_peer_guarded(
            &auth.auth.user,
            &guid,
            AddAbPeerInput {
                peer_id,
                alias: req.alias,
                username: req.username,
                hostname: req.hostname,
                platform: req.platform,
                password_hash: req.hash,
                password_plain: req.password,
                force_always_relay: req.force_always_relay.unwrap_or(false),
                rdp_port: req.rdp_port,
                rdp_username: req.rdp_username,
                note: req.note,
                tags: req.tags.unwrap_or_default(),
            },
            Some(auth.write_guard()),
        )
        .await?;
    // Official `ab_model.dart:2004` requires `200 OK` with an EMPTY body `""`.
    Ok((StatusCode::OK, ""))
}

async fn ab_peer_update(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(req): LenientJson<AbPeerWriteRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let peer_id = req.id.trim().to_owned();
    if peer_id.is_empty() || peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }
    state
        .store
        .update_ab_peer_guarded(
            &auth.auth.user,
            &guid,
            UpdateAbPeerInput {
                peer_id,
                alias: req.alias,
                username: req.username,
                hostname: req.hostname,
                platform: req.platform,
                password_hash: req.hash,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                rdp_port: req.rdp_port,
                rdp_username: req.rdp_username,
                note: req.note,
                tags: req.tags,
            },
            Some(auth.write_guard()),
        )
        .await?;
    Ok((StatusCode::OK, ""))
}

async fn ab_peer_delete(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(peer_ids): LenientJson<Vec<String>>,
) -> Result<(StatusCode, &'static str), ApiError> {
    state
        .store
        .delete_ab_peers_guarded(&auth.auth.user, &guid, &peer_ids, Some(auth.write_guard()))
        .await?;
    Ok((StatusCode::OK, ""))
}

async fn ab_tag_add(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(req): LenientJson<AbTagUpsertRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    state
        .store
        .add_ab_tag_guarded(
            &auth.auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(DEFAULT_TAG_COLOR),
            Some(auth.write_guard()),
        )
        .await?;
    Ok((StatusCode::OK, ""))
}

async fn ab_tag_rename(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(req): LenientJson<AbTagRenameRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    state
        .store
        .rename_ab_tag_guarded(
            &auth.auth.user,
            &guid,
            &req.old,
            &req.new,
            Some(auth.write_guard()),
        )
        .await?;
    Ok((StatusCode::OK, ""))
}

async fn ab_tag_update(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(req): LenientJson<AbTagUpsertRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    state
        .store
        .update_ab_tag_color_guarded(
            &auth.auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(DEFAULT_TAG_COLOR),
            Some(auth.write_guard()),
        )
        .await?;
    Ok((StatusCode::OK, ""))
}

async fn ab_tag_delete(
    State(state): State<ApiState>,
    auth: ClientAuth,
    Path(guid): Path<String>,
    LenientJson(names): LenientJson<Vec<String>>,
) -> Result<(StatusCode, &'static str), ApiError> {
    state
        .store
        .delete_ab_tags_guarded(&auth.auth.user, &guid, &names, Some(auth.write_guard()))
        .await?;
    Ok((StatusCode::OK, ""))
}

// ---------------------------------------------------------------------------
// Host Audit Ingestion Handlers (/api/audit/*)
// ---------------------------------------------------------------------------

const MAX_AUDIT_INFO_BYTES: usize = 16 * 1024;
const MAX_AUDIT_PATH_BYTES: usize = 4 * 1024;
const MAX_AUDIT_SHORT_FIELD_BYTES: usize = 256;

fn validate_optional_peer_id(raw: Option<String>, field: &str) -> Result<Option<String>, ApiError> {
    match raw {
        Some(s) => {
            let sanitized = s.replace('\0', "");
            let trimmed = sanitized.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.len() > 100 {
                Err(ApiError::BadRequest(format!(
                    "invalid {field}: exceeds maximum length of 100 bytes"
                )))
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        None => Ok(None),
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn sanitize_and_cap_opt(
    val: Option<String>,
    max_bytes: usize,
    endpoint: &'static str,
    field: &'static str,
) -> Option<String> {
    let raw = val?;
    let no_nul = if raw.contains('\0') {
        raw.replace('\0', "")
    } else {
        raw
    };
    let trimmed = no_nul.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() > max_bytes {
        metrics::counter!(
            "cinder_audit_fields_truncated_total",
            "endpoint" => endpoint,
            "field" => field
        )
        .increment(1);
        Some(truncate_utf8_bytes(trimmed, max_bytes))
    } else {
        Some(trimmed.to_owned())
    }
}

fn cap_audit_path(raw: String) -> String {
    let clean = if raw.contains('\0') {
        raw.replace('\0', "")
    } else {
        raw
    };
    if clean.len() <= MAX_AUDIT_PATH_BYTES {
        return clean;
    }
    metrics::counter!(
        "cinder_audit_fields_truncated_total",
        "endpoint" => "file",
        "field" => "path"
    )
    .increment(1);
    const SUFFIX: &str = "...[truncated]";
    let prefix_budget = MAX_AUDIT_PATH_BYTES.saturating_sub(SUFFIX.len());
    let mut out = truncate_utf8_bytes(&clean, prefix_budget);
    out.push_str(SUFFIX);
    out
}

fn extract_file_count_from_audit_info(raw_val: Option<&Value>) -> Option<usize> {
    let val = raw_val?;
    match val {
        Value::Object(map) => map.get("files").and_then(Value::as_array).map(Vec::len),
        Value::Array(arr) => Some(arr.len()),
        Value::String(s) => {
            let parsed = serde_json::from_str::<Value>(s.trim()).ok()?;
            match parsed {
                Value::Object(map) => map.get("files").and_then(Value::as_array).map(Vec::len),
                Value::Array(arr) => Some(arr.len()),
                _ => None,
            }
        }
        _ => None,
    }
}

fn cap_audit_info_json(
    raw_json_str: Option<String>,
    raw_value: Option<&Value>,
    extracted_ip: Option<&str>,
    endpoint: &'static str,
) -> Option<String> {
    let s = raw_json_str?;
    if s.len() <= MAX_AUDIT_INFO_BYTES {
        return Some(s);
    }
    metrics::counter!(
        "cinder_audit_fields_truncated_total",
        "endpoint" => endpoint,
        "field" => "info"
    )
    .increment(1);
    let mut summary = serde_json::Map::new();
    summary.insert("truncated".to_owned(), Value::Bool(true));
    summary.insert("original_bytes".to_owned(), json!(s.len()));
    if let Some(ip) = extracted_ip {
        summary.insert("ip".to_owned(), Value::String(ip.to_owned()));
    }
    if let Some(count) = extract_file_count_from_audit_info(raw_value) {
        summary.insert("files_count".to_owned(), json!(count));
    }
    Some(Value::Object(summary).to_string())
}

async fn audit_conn(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<ConnAuditRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let ip_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .unauth_client_rate_limiter
        .check_and_record(&ip_key)
        .is_err()
    {
        return Err(ApiError::TooManyRequests(
            "Too many audit requests from this IP".to_owned(),
        ));
    }
    let target_peer_id = req.id.replace('\0', "").trim().to_owned();
    if target_peer_id.is_empty() || target_peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }

    let (source_peer_id_raw, source_name_raw) = match req.peer {
        Some(items) => (
            items.first().cloned().filter(|s| !s.is_empty()),
            items.get(1).cloned().filter(|s| !s.is_empty()),
        ),
        None => (None, None),
    };
    let source_peer_id = validate_optional_peer_id(source_peer_id_raw, "source peer id")?;
    // Strictly preserve the connecting peer IP reported by the host (never substitute
    // the reporting host's own HTTP egress address).
    let source_ip =
        sanitize_and_cap_opt(clean_opt(req.ip), MAX_AUDIT_SHORT_FIELD_BYTES, "conn", "ip");
    let conn_id = sanitize_and_cap_opt(
        value_to_opt_string(req.conn_id),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "conn",
        "conn_id",
    );
    let session_id = sanitize_and_cap_opt(
        value_to_opt_string(req.session_id),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "conn",
        "session_id",
    );
    let client_nonce = sanitize_and_cap_opt(
        value_to_opt_string(req.nonce),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "conn",
        "nonce",
    );
    let action = sanitize_and_cap_opt(
        clean_opt(req.action),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "conn",
        "action",
    );
    let source_name = sanitize_and_cap_opt(
        source_name_raw,
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "conn",
        "source_name",
    );
    // M03: Truncate/summarize oversized `info` while returning empty `200 OK` so official clients
    // never enter an infinite retry loop.
    let info_ip = extract_ip_from_audit_info(req.info.as_ref());
    let info_json = cap_audit_info_json(
        value_to_opt_json_string(req.info.clone()),
        req.info.as_ref(),
        info_ip.as_deref(),
        "conn",
    );

    if let Some(ct) = req.conn_type
        && i16::try_from(ct).is_err()
    {
        return Err(ApiError::BadRequest(format!(
            "invalid conn_type out of range: {ct}"
        )));
    }

    // v1.1.1: Verify server-issued WebClient session identity when the host reports
    // `source_peer_id = "cinderdesk-web"`, so WebRTC P2P browser sessions (no `/ws/relay` leg)
    // still get authenticated `actor_user_id`, `_cinder_webclient_correlation_id`, and
    // `relay_mode = "webrtc"` instead of falling back to unverified `unknown`/`Anonymous`.
    let verified_wc_session = if action.as_deref() != Some("close")
        && source_peer_id.as_deref() == Some("cinderdesk-web")
    {
        session_id.as_deref().and_then(|sid| {
            state
                .hub
                .lookup_webclient_issued_session(&target_peer_id, sid)
        })
    } else {
        None
    };

    // R4-P1-04: Official RustDesk `action="close"` reports carry no `ip`/`peer`; transport
    // negotiation only happens at connection open, so never infer transport on `close`.
    let inferred_mode = if action.as_deref() == Some("close") {
        None
    } else {
        state.hub.infer_recent_transport_mode_with_webclient(
            &target_peer_id,
            source_ip.as_deref(),
            source_peer_id.as_deref(),
            verified_wc_session.as_ref().map(|wc| wc.correlation_id),
        )
    };

    let wc_actor_user_id = verified_wc_session
        .as_ref()
        .map(|wc| wc.actor_user_id.clone());
    let wc_correlation_str = verified_wc_session
        .as_ref()
        .map(|wc| wc.correlation_id.to_string());

    state
        .store
        .record_conn_audit_with_context(
            ConnAuditInput {
                target_peer_id,
                target_hw_uuid: decode_optional_uuid(req.uuid.as_deref()),
                conn_id,
                session_id,
                client_nonce,
                conn_type: req.conn_type,
                action,
                source_peer_id,
                source_name,
                source_ip,
                info_json,
            },
            inferred_mode,
            wc_actor_user_id.as_deref(),
            wc_correlation_str.as_deref(),
        )
        .await?;

    // Official `connection.rs:1702` treats any non-empty 2xx body as an error and retries.
    Ok((StatusCode::OK, ""))
}

async fn audit_file(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<FileAuditRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let ip_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .unauth_client_rate_limiter
        .check_and_record(&ip_key)
        .is_err()
    {
        return Err(ApiError::TooManyRequests(
            "Too many audit requests from this IP".to_owned(),
        ));
    }
    let target_peer_id = req.id.replace('\0', "").trim().to_owned();
    if target_peer_id.is_empty() || target_peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }
    let source_peer_id = validate_optional_peer_id(req.peer_id, "source peer id")?;
    // F15: Official RustDesk `connection.rs:1598` embeds the connecting peer IP inside
    // `info` (JSON string or object) under `"ip"`. Extract BEFORE truncating oversized `info`.
    let source_ip = sanitize_and_cap_opt(
        clean_opt(req.ip).or_else(|| extract_ip_from_audit_info(req.info.as_ref())),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "file",
        "ip",
    );
    let conn_id = sanitize_and_cap_opt(
        value_to_opt_string(req.conn_id),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "file",
        "conn_id",
    );
    let client_nonce = sanitize_and_cap_opt(
        value_to_opt_string(req.nonce),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "file",
        "nonce",
    );
    // M03: Truncate oversized `path` and summarize oversized `info` (preserving `files_count` + `ip`)
    // instead of returning 413 so legitimate large directory transfers persist cleanly and stop retrying.
    let path = cap_audit_path(req.path.unwrap_or_default());
    let files_json = cap_audit_info_json(
        value_to_opt_json_string(req.info.clone()),
        req.info.as_ref(),
        source_ip.as_deref(),
        "file",
    );

    state
        .store
        .record_file_audit(FileAuditInput {
            target_peer_id,
            target_hw_uuid: decode_optional_uuid(req.uuid.as_deref()),
            conn_id,
            client_nonce,
            source_peer_id,
            source_ip,
            direction: req.direction.unwrap_or(0),
            is_file: req.is_file.unwrap_or(true),
            path,
            files_json,
        })
        .await?;

    Ok((StatusCode::OK, ""))
}

async fn audit_alarm(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<AlarmAuditRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let target_peer_id = validate_optional_peer_id(req.id, "peer id")?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let rate_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .alarm_rate_limiter
        .check_and_record(&rate_key)
        .is_err()
    {
        // M03: Drop rate-limited anonymous alarms silently with empty `200 OK` so official
        // clients behind shared NAT do not retry-storm, while preventing DB / export bloat.
        metrics::counter!(
            "cinder_audit_alarm_dropped_total",
            "reason" => "rate_limited"
        )
        .increment(1);
        debug!(rate_key, "dropped rate-limited client alarm audit");
        return Ok((StatusCode::OK, ""));
    }

    let conn_id = sanitize_and_cap_opt(
        value_to_opt_string(req.conn_id),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "alarm",
        "conn_id",
    );
    let nonce = sanitize_and_cap_opt(
        value_to_opt_string(req.nonce),
        MAX_AUDIT_SHORT_FIELD_BYTES,
        "alarm",
        "nonce",
    );
    let info_val = match req.info {
        Some(v) => {
            let serialized = v.to_string();
            if serialized.len() > MAX_AUDIT_INFO_BYTES {
                metrics::counter!(
                    "cinder_audit_fields_truncated_total",
                    "endpoint" => "alarm",
                    "field" => "info"
                )
                .increment(1);
                Some(json!({
                    "truncated": true,
                    "original_bytes": serialized.len(),
                }))
            } else {
                Some(v)
            }
        }
        None => None,
    };

    let metadata = json!({
        "typ": req.typ,
        "conn_id": conn_id,
        "nonce": nonce,
        "info": info_val,
    });
    let metadata_str = metadata.to_string();
    if let Err(err) = state
        .store
        .record_security_audit(SecurityAuditInput {
            event_type: "client.alarm",
            actor_user_id: None,
            actor_username: None,
            actor_ip: client_ip.as_deref(),
            target_type: Some("device"),
            target_id: target_peer_id.as_deref(),
            metadata_json: Some(&metadata_str),
        })
        .await
    {
        warn!(error = %err, "failed to persist client alarm audit");
        return Err(ApiError::from(err));
    }

    Ok((StatusCode::OK, ""))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn decode_optional_uuid(raw: Option<&str>) -> Option<Vec<u8>> {
    // R2-P1-06: Cap raw client UUID string to <= 128 bytes across login/oidc/sysinfo/heartbeat/audits.
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    BASE64_STD
        .decode(trimmed)
        .or_else(|_| BASE64_URL.decode(trimmed))
        .ok()
        .or_else(|| Some(trimmed.as_bytes().to_vec()))
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn value_to_opt_string(value: Option<Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        other => Some(other.to_string()),
    }
}

fn value_to_opt_json_string(value: Option<Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        other => Some(other.to_string()),
    }
}

fn extract_ip_from_audit_info(info: Option<&Value>) -> Option<String> {
    match info? {
        Value::Object(map) => map
            .get("ip")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        Value::String(raw) => serde_json::from_str::<Value>(raw).ok().and_then(|v| {
            v.get("ip")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        }),
        _ => None,
    }
}

fn infer_platform(os: &str) -> Option<String> {
    let lower = os.to_ascii_lowercase();
    if lower.contains("windows") {
        Some("Windows".to_owned())
    } else if lower.contains("mac") || lower.contains("darwin") {
        Some("macOS".to_owned())
    } else if lower.contains("linux") || lower.contains("ubuntu") || lower.contains("debian") {
        Some("Linux".to_owned())
    } else if lower.contains("android") {
        Some("Android".to_owned())
    } else if lower.contains("ios") || lower.contains("iphone") || lower.contains("ipad") {
        Some("iOS".to_owned())
    } else {
        None
    }
}

fn deserialize_opt_bool_or_str<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" | "" => Ok(Some(false)),
            other => Err(serde::de::Error::custom(format!(
                "invalid boolean string '{other}'"
            ))),
        },
        Some(Value::Number(n)) => Ok(Some(n.as_i64().unwrap_or(0) != 0)),
        Some(other) => Err(serde::de::Error::custom(format!(
            "unexpected forceAlwaysRelay value: {other}"
        ))),
    }
}
