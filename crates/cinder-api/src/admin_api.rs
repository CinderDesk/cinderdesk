use crate::error::ApiError;
use crate::extract::{LenientJson, MaybeConnectInfo, extract_client_ip};
use crate::server::{ApiState, SseTicket, api_not_found};
use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, COOKIE, HOST, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use cinder_core::{
    AdminAction, AdminJwtClaims, AuthzEvent, PeerBinding, Principal, Role, RuntimeEvent,
    generate_opaque_token, hash_password, hash_token_sha256, verify_password,
};
use cinder_store::{
    AddAbPeerInput, AddressBookPeer, CreateUserInput, Device, ExpectedDeviceBinding,
    SecurityAuditInput, UpdateAbPeerInput, UpdateDeviceAdminInput, UpdateUserAdminInput, User,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tracing::{debug, warn};

const ADMIN_JWT_TTL_SECS: i64 = 900; // 15 minutes
const ADMIN_REFRESH_TTL_DAYS: i64 = 30;
const SSE_TICKET_TTL: Duration = Duration::from_secs(30);
const REFRESH_COOKIE_NAME: &str = "cinder_refresh";

pub fn admin_api_router() -> Router<ApiState> {
    Router::new()
        // Authentication
        .route("/auth/login", post(auth_login))
        .route("/auth/refresh", post(auth_refresh))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/me", get(auth_me))
        // Real-time linearized snapshot & single-use ticket SSE
        .route("/presence/snapshot", get(presence_snapshot))
        .route("/events/ticket", post(issue_sse_ticket))
        .route("/events", get(events_stream))
        // Overview & Setup Guide
        .route("/overview", get(overview))
        .route("/setup", get(setup_info))
        // Fleet Devices CRUD
        .route("/devices", get(list_devices))
        .route(
            "/devices/{peer_id}",
            get(get_device).patch(update_device).delete(delete_device),
        )
        // Users CRUD (Admin only)
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", patch(update_user).delete(delete_user))
        // Personal Address Book (authenticated user's own AB)
        .route("/ab/personal", get(get_personal_ab))
        .route("/ab/personal/peers", post(add_personal_ab_peer))
        .route(
            "/ab/personal/peers/{peer_id}",
            patch(update_personal_ab_peer).delete(delete_personal_ab_peer),
        )
        .route("/ab/personal/tags", post(add_personal_ab_tag))
        .route("/ab/personal/tags/{name}", delete(delete_personal_ab_tag))
        // Read-only Live Sessions & Audits (M2 strictly read-only)
        .route("/sessions", get(list_sessions))
        .route("/audits/connections", get(list_conn_audits))
        .route("/audits/security", get(list_security_audits))
        // Explicit JSON 404 fallback on /admin/api/* (never falls through to SPA HTML)
        .fallback(api_not_found)
}

// ---------------------------------------------------------------------------
// Principal Extractor & RBAC Enforcement
// ---------------------------------------------------------------------------

pub struct AdminAuth {
    pub principal: Principal,
    pub user: User,
}

impl AdminAuth {
    fn require(&self, state: &ApiState, action: AdminAction) -> Result<(), ApiError> {
        if state.authorizer.authorize(&self.principal, action) {
            Ok(())
        } else {
            Err(ApiError::Forbidden("insufficient permissions".to_owned()))
        }
    }
}

impl FromRequestParts<ApiState> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        let raw_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Unauthorized("missing authorization header".to_owned()))?;

        let token = raw_header
            .strip_prefix("Bearer ")
            .or_else(|| raw_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::Unauthorized("invalid bearer token".to_owned()))?;

        let claims = state
            .jwt_signer
            .verify(token)
            .map_err(|_| ApiError::Unauthorized("invalid or expired access token".to_owned()))?;

        let user = state
            .store
            .get_user_by_id(&claims.sub)
            .await?
            .ok_or_else(|| ApiError::Unauthorized("account no longer exists".to_owned()))?;

        if !user.is_active || user.token_version != claims.tv {
            return Err(ApiError::Unauthorized(
                "session has been revoked; please sign in again".to_owned(),
            ));
        }

        let role = Role::parse(&user.role)
            .ok_or_else(|| ApiError::Unauthorized("invalid account role".to_owned()))?;

        let principal = Principal {
            user_id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            role,
            token_version: user.token_version,
        };

        Ok(Self { principal, user })
    }
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AdminLoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AdminLoginResponse {
    Authenticated {
        access_token: String,
        expires_in: i64,
        user: Box<AdminUserDto>,
    },
    #[allow(dead_code)]
    MfaRequired { challenge_token: String },
}

#[derive(Debug, Serialize)]
struct AdminUserDto {
    id: String,
    username: String,
    display_name: Option<String>,
    email: Option<String>,
    role: String,
    is_active: bool,
    totp_enabled: bool,
    note: Option<String>,
    last_login_at: Option<String>,
    created_at: String,
}

fn format_db_timestamp_field(dt: OffsetDateTime, field: &str) -> Result<String, ApiError> {
    cinder_core::try_format_rfc3339(dt).map_err(|err| {
        warn!(%field, error = %err, "database timestamp cannot be formatted as RFC 3339");
        ApiError::Internal(format!(
            "database timestamp in '{field}' cannot be formatted as RFC 3339"
        ))
    })
}

fn format_opt_db_timestamp_field(
    dt: Option<OffsetDateTime>,
    field: &str,
) -> Result<Option<String>, ApiError> {
    dt.map(|v| format_db_timestamp_field(v, field)).transpose()
}

impl TryFrom<&User> for AdminUserDto {
    type Error = ApiError;

    fn try_from(u: &User) -> Result<Self, ApiError> {
        Ok(Self {
            id: u.id.clone(),
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            email: u.email.clone(),
            role: u.role.clone(),
            is_active: u.is_active,
            totp_enabled: u.totp_enabled,
            note: u.note.clone(),
            last_login_at: format_opt_db_timestamp_field(u.last_login_at, "users.last_login_at")?,
            created_at: format_db_timestamp_field(u.created_at, "users.created_at")?,
        })
    }
}

#[derive(Debug, Serialize)]
struct AdminDeviceDto {
    id: String,
    peer_id: String,
    binding_version: i64,
    alias: Option<String>,
    hostname: Option<String>,
    os_username: Option<String>,
    platform: Option<String>,
    os: Option<String>,
    cpu: Option<String>,
    memory: Option<String>,
    client_version: Option<String>,
    last_ip: Option<String>,
    http_last_ip: Option<String>,
    status: String,
    owner_user_id: Option<String>,
    owner_username: Option<String>,
    device_group_id: Option<String>,
    device_group_name: Option<String>,
    note: Option<String>,
    last_seen_at: Option<String>,
    http_last_seen_at: Option<String>,
    created_at: String,
    updated_at: String,
}

impl TryFrom<Device> for AdminDeviceDto {
    type Error = ApiError;

    fn try_from(d: Device) -> Result<Self, ApiError> {
        Ok(Self {
            id: d.id,
            peer_id: d.peer_id,
            binding_version: d.peer_id_binding_version,
            alias: d.alias,
            hostname: d.hostname,
            os_username: d.os_username,
            platform: d.platform,
            os: d.os,
            cpu: d.cpu,
            memory: d.memory,
            client_version: d.client_version,
            last_ip: d.last_ip,
            http_last_ip: d.http_last_ip,
            status: d.status,
            owner_user_id: d.owner_user_id,
            owner_username: d.owner_username,
            device_group_id: d.device_group_id,
            device_group_name: d.device_group_name,
            note: d.note,
            last_seen_at: format_opt_db_timestamp_field(d.last_seen_at, "devices.last_seen_at")?,
            http_last_seen_at: format_opt_db_timestamp_field(
                d.http_last_seen_at,
                "devices.http_last_seen_at",
            )?,
            created_at: format_db_timestamp_field(d.created_at, "devices.created_at")?,
            updated_at: format_db_timestamp_field(d.updated_at, "devices.updated_at")?,
        })
    }
}

#[derive(Debug, Deserialize)]
struct DevicesListQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_page")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

#[derive(Debug, Deserialize)]
struct UsersListQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default = "default_page")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

#[derive(Debug, Deserialize)]
struct AuditsQuery {
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default = "default_audit_limit")]
    limit: u64,
}

#[derive(Debug, Deserialize)]
struct SseTicketQuery {
    ticket: String,
}

fn default_page() -> u64 {
    1
}

fn default_page_size() -> u64 {
    100
}

fn default_audit_limit() -> u64 {
    100
}

#[derive(Debug, Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    #[serde(default = "default_user_role")]
    role: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

fn default_user_role() -> String {
    "user".to_owned()
}

/// Distinguishes absent JSON keys (`None`), explicit `null` (`Some(None)`), and concrete values (`Some(Some(T))`)
/// for PATCH endpoints so clients can clear nullable columns such as `alias`, `note`, or `owner_user_id` (M2-10).
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize)]
struct AdminAbPeerDto {
    id: String,
    peer_id: String,
    alias: String,
    username: String,
    hostname: String,
    platform: String,
    has_password: bool,
    force_always_relay: bool,
    rdp_port: String,
    rdp_username: String,
    note: String,
    tags: Vec<String>,
    same_server: bool,
}

impl From<AddressBookPeer> for AdminAbPeerDto {
    fn from(p: AddressBookPeer) -> Self {
        Self {
            id: p.id,
            peer_id: p.peer_id,
            alias: p.alias,
            username: p.username,
            hostname: p.hostname,
            platform: p.platform,
            has_password: !p.password.is_empty() || !p.hash.is_empty(),
            force_always_relay: p.force_always_relay,
            rdp_port: p.rdp_port,
            rdp_username: p.rdp_username,
            note: p.note,
            tags: p.tags,
            same_server: p.same_server,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PersonalAbQuery {
    #[serde(default = "default_page")]
    current: u64,
    #[serde(
        default = "default_ab_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

fn default_ab_page_size() -> u64 {
    200
}

#[derive(Debug, Deserialize)]
struct UpdateUserRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    email: Option<Option<String>>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    note: Option<Option<String>>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateDeviceRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    alias: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    owner_user_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    device_group_id: Option<Option<String>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    note: Option<Option<String>>,
    #[serde(default)]
    expected_device_id: Option<String>,
    #[serde(default)]
    expected_binding_version: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct DeleteDeviceQuery {
    #[serde(default)]
    expected_device_id: Option<String>,
    #[serde(default)]
    expected_binding_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AdminAddAbPeerRequest {
    peer_id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    force_always_relay: bool,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AdminUpdateAbPeerRequest {
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    force_always_relay: Option<bool>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct AdminAddTagRequest {
    name: String,
    #[serde(default)]
    color: Option<i64>,
}

// ---------------------------------------------------------------------------
// Auth Handlers (JWT + Rotating HttpOnly Refresh Cookie)
// ---------------------------------------------------------------------------

async fn auth_login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<AdminLoginRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let username = req.username.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    }

    let user = state
        .store
        .get_user_by_username(username)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("Invalid username or password".to_owned()))?;

    if !user.is_active {
        return Err(ApiError::Unauthorized("Account is disabled".to_owned()));
    }

    let Some(stored_hash) = user.password_hash.clone() else {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    };

    let password_plain = req.password;
    let verified =
        tokio::task::spawn_blocking(move || verify_password(&password_plain, &stored_hash))
            .await
            .map_err(|e| ApiError::Internal(format!("password verification task failed: {e}")))?;

    if !verified {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    // P1-2 / P2-2: If this browser already carries a refresh cookie from a previous account/session
    // (direct account switch via /login without explicit logout), revoke that prior token family
    // BEFORE issuing the new session and propagate any DB error fail-closed (`Ok(false)` simply
    // means no active prior row existed).
    if let Some(prev_raw) = extract_cookie(&headers, REFRESH_COOKIE_NAME) {
        let prev_hash = hash_token_sha256(&prev_raw);
        state
            .store
            .revoke_admin_refresh_family_by_hash(&prev_hash)
            .await?;
    }

    let raw_refresh = generate_opaque_token();
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let refresh_exp = OffsetDateTime::now_utc() + TimeDuration::days(ADMIN_REFRESH_TTL_DAYS);

    match state
        .store
        .create_admin_refresh_token(
            &user.id,
            user.token_version,
            &refresh_hash,
            client_ip.as_deref(),
            refresh_exp,
            Some(SecurityAuditInput {
                event_type: "auth.admin_login",
                actor_user_id: Some(&user.id),
                actor_username: Some(&user.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user.id),
                metadata_json: None,
            }),
        )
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

    let access_token = sign_user_jwt(&state, &user)?;
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie(&raw_refresh, ADMIN_REFRESH_TTL_DAYS * 86_400, secure_cookie);

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(AdminUserDto::try_from(&user)?),
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let raw_old = extract_cookie(&headers, REFRESH_COOKIE_NAME)
        .ok_or_else(|| ApiError::Unauthorized("missing refresh cookie".to_owned()))?;
    let old_hash = hash_token_sha256(&raw_old);

    let raw_new = generate_opaque_token();
    let new_hash = hash_token_sha256(&raw_new);
    let new_exp = OffsetDateTime::now_utc() + TimeDuration::days(ADMIN_REFRESH_TTL_DAYS);
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);

    let user = match state
        .store
        .rotate_admin_refresh_token(&old_hash, &new_hash, client_ip.as_deref(), new_exp)
        .await
    {
        Ok(u) => u,
        Err(cinder_store::StoreError::NotFound(_))
        | Err(cinder_store::StoreError::Forbidden(_)) => {
            // P1-2: Do NOT blindly emit `Set-Cookie: Max-Age=0` on a rejected refresh.
            // If another tab just logged in as a new principal while this stale refresh was
            // in flight, clearing the cookie here would wipe the new principal's valid session.
            return Err(ApiError::Unauthorized(
                "invalid or revoked refresh session".to_owned(),
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let access_token = sign_user_jwt(&state, &user)?;
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie(&raw_new, ADMIN_REFRESH_TTL_DAYS * 86_400, secure_cookie);

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(AdminUserDto::try_from(&user)?),
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
) -> Result<Response, ApiError> {
    if let Some(raw) = extract_cookie(&headers, REFRESH_COOKIE_NAME) {
        let hash = hash_token_sha256(&raw);
        // M2-13: Never silently report logout success if DB revocation failed.
        state
            .store
            .revoke_admin_refresh_family_by_hash(&hash)
            .await?;
    }

    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let clear = build_refresh_cookie("", 0, secure_cookie);
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_me(auth: AdminAuth) -> Result<Json<AdminUserDto>, ApiError> {
    Ok(Json(AdminUserDto::try_from(&auth.user)?))
}

// ---------------------------------------------------------------------------
// Real-Time Presence Snapshot + Single-Use Ticket SSE
// ---------------------------------------------------------------------------

async fn presence_snapshot(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let mut snapshot = state.hub.presence_snapshot(state.presence_ttl);

    // R01: Strictly match live observations against immutable `(device_id, binding_version)`
    // bindings from DB so a reused public `peer_id` (whether newly created OR renamed from an
    // existing device row) can NEVER expose a previous device's IP or online state.
    if auth.principal.is_operator_or_admin() {
        let active_bindings = state.store.list_all_peer_bindings().await?;
        snapshot.items.retain(|i| match &i.binding {
            Some(b) => active_bindings.get(&i.peer_id) == Some(b),
            None => true,
        });
    } else {
        let owned_bindings = state
            .store
            .list_owned_peer_bindings(&auth.principal.user_id)
            .await?;
        snapshot.items.retain(|i| {
            i.online
                && i.binding
                    .as_ref()
                    .is_some_and(|b| owned_bindings.get(&i.peer_id) == Some(b))
        });
    }

    Ok(Json(json!({
        "boot_id": snapshot.boot_id,
        "snapshot_seq": snapshot.snapshot_seq,
        "items": snapshot.items,
    })))
}

async fn issue_sse_ticket(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let now = Instant::now();
    // Lazily prune expired SSE tickets.
    state.sse_tickets.retain(|_, v| v.expires_at > now);

    let ticket = generate_opaque_token();
    state.sse_tickets.insert(
        ticket.clone(),
        SseTicket {
            user_id: auth.principal.user_id,
            role: auth.principal.role,
            token_version: auth.principal.token_version,
            expires_at: now + SSE_TICKET_TTL,
        },
    );

    Ok(Json(json!({
        "ticket": ticket,
        "expires_in": SSE_TICKET_TTL.as_secs(),
    })))
}

async fn events_stream(
    State(state): State<ApiState>,
    Query(query): Query<SseTicketQuery>,
) -> Result<Response, ApiError> {
    let now = Instant::now();
    // Single-use atomic consumption: prevents native EventSource replay loops.
    let Some((_, ticket)) = state.sse_tickets.remove(&query.ticket) else {
        return Err(ApiError::Unauthorized(
            "invalid, expired, or already-used SSE ticket".to_owned(),
        ));
    };
    if ticket.expires_at <= now {
        return Err(ApiError::Unauthorized("SSE ticket expired".to_owned()));
    }

    // M2-01: Subscribe to BOTH presence and authz channels BEFORE loading authoritative
    // account & ownership state from DB so no concurrent demotion/transfer falls in the setup gap.
    let rx = state.hub.subscribe();
    let authz_rx = state.hub.subscribe_authz();

    // M2-01: Re-validate account status, role, and token_version at ticket consumption time.
    let current_user = state
        .store
        .get_user_by_id(&ticket.user_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("user account no longer exists".to_owned()))?;
    if !current_user.is_active
        || current_user.token_version != ticket.token_version
        || Role::parse(&current_user.role) != Some(ticket.role)
    {
        return Err(ApiError::Unauthorized(
            "SSE ticket invalidated by account or permission change".to_owned(),
        ));
    }

    let is_operator_or_admin = matches!(ticket.role, Role::Admin | Role::Operator);
    // P1-1 / R01: Capture cross-process device identity version BEFORE loading owned bindings
    // so any concurrent out-of-process rename (e.g. `cinderdesk import-hbbs`) forces a reload.
    let initial_identity_version = state.store.get_device_identity_version().await?;
    let owned_bindings: Option<HashMap<String, PeerBinding>> = if is_operator_or_admin {
        None
    } else {
        Some(
            state
                .store
                .list_owned_peer_bindings(&ticket.user_id)
                .await?,
        )
    };

    let shutdown = state.shutdown.clone();
    let store = state.store.clone();
    let sse_coalescer = Arc::clone(&state.sse_coalescer);
    let boot_id = state.hub.boot_id().to_owned();
    let stream_user_id = ticket.user_id;
    let stream_role = ticket.role;
    let stream_tv = ticket.token_version;

    struct SseConnGuard;
    impl Drop for SseConnGuard {
        fn drop(&mut self) {
            metrics::gauge!("cinder_sse_connections_active").decrement(1.0);
        }
    }
    metrics::gauge!("cinder_sse_connections_active").increment(1.0);

    struct StreamCtx {
        rx: tokio::sync::broadcast::Receiver<cinder_core::SequencedEvent>,
        authz_rx: tokio::sync::broadcast::Receiver<AuthzEvent>,
        shutdown: tokio_util::sync::CancellationToken,
        store: cinder_store::Store,
        sse_coalescer: Arc<crate::sse_coalesce::SseEventCoalescer>,
        boot_id: String,
        user_id: String,
        role: Role,
        token_version: i64,
        is_op: bool,
        owned_bindings: Option<HashMap<String, PeerBinding>>,
        identity_version: i64,
        pending_event: Option<cinder_core::SequencedEvent>,
        sent_hello: bool,
        _conn_guard: SseConnGuard,
    }

    impl StreamCtx {
        /// P1-1 / R01: Verifies whether an out-of-process write (such as online `import-hbbs`
        /// renaming a device's public `peer_id`) bumped `authz.device_identity_version`, reloading
        /// authoritative `(device_id, binding_version)` bindings from DB before filtering events.
        /// When `coalesce_seq` is `Some(seq)`, concurrent live SSE subscribers share one DB lookup
        /// per event sequence while keeping per-user binding reloads and fail-closed errors intact.
        /// Returns `Ok(true)` if this user's owned bindings changed so the stream emits `resync`.
        async fn sync_owned_if_identity_changed(
            &mut self,
            coalesce_seq: Option<u64>,
        ) -> Result<bool, ()> {
            let current_ver = match coalesce_seq {
                Some(seq) => self
                    .sse_coalescer
                    .get_device_identity_version(seq, &self.store)
                    .await
                    .map_err(|_| ())?,
                None => {
                    metrics::counter!("cinder_sse_db_identity_version_queries_total").increment(1);
                    match self.store.get_device_identity_version().await {
                        Ok(v) => v,
                        Err(err) => {
                            warn!(
                                error = %err,
                                user_id = %self.user_id,
                                "failed to check device_identity_version for SSE; closing stream fail-closed"
                            );
                            return Err(());
                        }
                    }
                }
            };
            if current_ver != self.identity_version {
                if let Some(ref mut map) = self.owned_bindings {
                    match self.store.list_owned_peer_bindings(&self.user_id).await {
                        Ok(fresh_owned) => {
                            let changed = *map != fresh_owned;
                            *map = fresh_owned;
                            self.identity_version = current_ver;
                            return Ok(changed);
                        }
                        Err(err) => {
                            warn!(
                                error = %err,
                                user_id = %self.user_id,
                                "failed to reload SSE owned_bindings after identity version bump; closing stream fail-closed"
                            );
                            return Err(());
                        }
                    }
                } else {
                    self.identity_version = current_ver;
                    return Ok(true);
                }
            }
            Ok(false)
        }

        async fn is_peer_event_allowed(
            &self,
            coalesce_seq: Option<u64>,
            peer_id: &str,
            binding: Option<&PeerBinding>,
        ) -> Result<bool, ()> {
            if let Some(ref map) = self.owned_bindings {
                Ok(binding.is_some_and(|b| map.get(peer_id) == Some(b)))
            } else if let Some(b) = binding {
                match coalesce_seq {
                    Some(seq) => {
                        let current_binding = self
                            .sse_coalescer
                            .get_peer_binding(seq, peer_id, &self.store)
                            .await
                            .map_err(|_| ())?;
                        Ok(current_binding.as_ref() == Some(b))
                    }
                    None => {
                        metrics::counter!("cinder_sse_db_peer_record_queries_total").increment(1);
                        match self.store.get_peer_record(peer_id).await {
                            Ok(Some(rec)) => Ok(rec.binding.as_ref() == Some(b)),
                            Ok(None) => Ok(false),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    user_id = %self.user_id,
                                    "failed to verify peer binding for operator SSE; closing stream fail-closed"
                                );
                                Err(())
                            }
                        }
                    }
                }
            } else {
                Ok(true)
            }
        }

        /// R02: Before emitting any deferred event after `resync`, check shutdown, drain all
        /// pending `authz_rx` notifications, re-verify the user account in DB, and reload any
        /// further device-identity changes fail-closed.
        async fn verify_before_pending_delivery(&mut self) -> Result<bool, ()> {
            if self.shutdown.is_cancelled() {
                return Err(());
            }
            let mut ownership_changed = false;
            loop {
                match self.authz_rx.try_recv() {
                    Ok(AuthzEvent::UserChanged {
                        user_id,
                        token_version,
                        is_active,
                        role,
                    }) => {
                        if user_id == self.user_id
                            && (!is_active
                                || token_version != self.token_version
                                || Role::parse(&role) != Some(self.role))
                        {
                            debug!(
                                user_id = %self.user_id,
                                "closing live SSE stream before pending frame after account/permission change"
                            );
                            return Err(());
                        }
                    }
                    Ok(AuthzEvent::DeviceOwnershipChanged {
                        peer_id,
                        prev_owner_user_id,
                        next_owner_user_id,
                    }) => {
                        if let Some(ref mut map) = self.owned_bindings {
                            let was_mine =
                                prev_owner_user_id.as_deref() == Some(self.user_id.as_str());
                            let is_mine =
                                next_owner_user_id.as_deref() == Some(self.user_id.as_str());
                            if was_mine || is_mine || map.contains_key(&peer_id) {
                                let latest_ver = self
                                    .store
                                    .get_device_identity_version()
                                    .await
                                    .unwrap_or(self.identity_version);
                                match self.store.list_owned_peer_bindings(&self.user_id).await {
                                    Ok(fresh_owned) => {
                                        if *map != fresh_owned {
                                            ownership_changed = true;
                                        }
                                        *map = fresh_owned;
                                        self.identity_version = latest_ver;
                                    }
                                    Err(err) => {
                                        warn!(
                                            error = %err,
                                            user_id = %self.user_id,
                                            "failed to reload SSE owned_bindings before pending delivery; closing stream fail-closed"
                                        );
                                        return Err(());
                                    }
                                }
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Lagged(skipped)) => {
                        warn!(
                            skipped,
                            user_id = %self.user_id,
                            "SSE authz channel lagged before pending delivery; closing stream fail-closed"
                        );
                        return Err(());
                    }
                    Err(TryRecvError::Closed) => return Err(()),
                }
            }

            // Authoritative DB check catches even out-of-process deactivation or demotion.
            match self.store.get_user_by_id(&self.user_id).await {
                Ok(Some(user))
                    if user.is_active
                        && user.token_version == self.token_version
                        && Role::parse(&user.role) == Some(self.role) => {}
                Ok(_) => {
                    debug!(
                        user_id = %self.user_id,
                        "closing live SSE stream before pending frame: user revoked or demoted"
                    );
                    return Err(());
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        user_id = %self.user_id,
                        "failed to re-verify user before pending SSE delivery; closing fail-closed"
                    );
                    return Err(());
                }
            }

            if self.sync_owned_if_identity_changed(None).await? {
                ownership_changed = true;
            }
            Ok(ownership_changed)
        }
    }

    fn encode_presence_sse(seq_evt: &cinder_core::SequencedEvent) -> Option<Event> {
        let seq = seq_evt.seq;
        match &seq_evt.event {
            RuntimeEvent::PeerOnline {
                peer_id,
                last_ip,
                observed_at,
                ..
            } => {
                let data = json!({
                    "seq": seq,
                    "type": "peer.online",
                    "peer_id": peer_id,
                    "last_ip": last_ip,
                    "observed_at": cinder_core::format_rfc3339(*observed_at),
                });
                Some(
                    Event::default()
                        .event("presence")
                        .id(seq.to_string())
                        .data(data.to_string()),
                )
            }
            RuntimeEvent::PeerOffline {
                peer_id,
                observed_at,
                ..
            } => {
                let data = json!({
                    "seq": seq,
                    "type": "peer.offline",
                    "peer_id": peer_id,
                    "observed_at": cinder_core::format_rfc3339(*observed_at),
                });
                Some(
                    Event::default()
                        .event("presence")
                        .id(seq.to_string())
                        .data(data.to_string()),
                )
            }
            _ => None,
        }
    }

    let ctx = StreamCtx {
        rx,
        authz_rx,
        shutdown,
        store,
        sse_coalescer,
        boot_id,
        user_id: stream_user_id,
        role: stream_role,
        token_version: stream_tv,
        is_op: is_operator_or_admin,
        owned_bindings,
        identity_version: initial_identity_version,
        pending_event: None,
        sent_hello: false,
        _conn_guard: SseConnGuard,
    };

    let stream = futures_util::stream::unfold(ctx, move |mut ctx| async move {
        if !ctx.sent_hello {
            ctx.sent_hello = true;
            let ev = Event::default()
                .event("hello")
                .data(json!({ "boot_id": ctx.boot_id }).to_string());
            return Some((Ok::<Event, Infallible>(ev), ctx));
        }
        loop {
            if let Some(pending) = ctx.pending_event.take() {
                let Ok(ownership_changed_again) = ctx.verify_before_pending_delivery().await else {
                    return None;
                };
                let allowed = match &pending.event {
                    RuntimeEvent::PeerOnline {
                        peer_id, binding, ..
                    }
                    | RuntimeEvent::PeerOffline {
                        peer_id, binding, ..
                    } => match ctx
                        .is_peer_event_allowed(None, peer_id, binding.as_ref())
                        .await
                    {
                        Ok(ok) => ok,
                        Err(()) => return None,
                    },
                    _ => false,
                };
                if !allowed {
                    if ownership_changed_again {
                        let resync = Event::default()
                            .event("resync")
                            .data(json!({ "reason": "ownership_changed" }).to_string());
                        return Some((Ok(resync), ctx));
                    }
                    continue;
                }
                if ownership_changed_again {
                    ctx.pending_event = Some(pending);
                    let resync = Event::default()
                        .event("resync")
                        .data(json!({ "reason": "ownership_changed" }).to_string());
                    return Some((Ok(resync), ctx));
                }
                if let Some(ev) = encode_presence_sse(&pending) {
                    return Some((Ok::<Event, Infallible>(ev), ctx));
                }
                continue;
            }
            tokio::select! {
                biased;
                () = ctx.shutdown.cancelled() => {
                    return None;
                }
                authz = ctx.authz_rx.recv() => {
                    match authz {
                        Ok(AuthzEvent::UserChanged { user_id, token_version, is_active, role }) => {
                            if user_id == ctx.user_id
                                && (!is_active
                                    || token_version != ctx.token_version
                                    || Role::parse(&role) != Some(ctx.role))
                            {
                                debug!(user_id = %ctx.user_id, "closing live SSE stream after account/permission change");
                                return None;
                            }
                        }
                        Ok(AuthzEvent::DeviceOwnershipChanged { peer_id, prev_owner_user_id, next_owner_user_id }) => {
                            if let Some(ref mut map) = ctx.owned_bindings {
                                let was_mine = prev_owner_user_id.as_deref() == Some(ctx.user_id.as_str());
                                let is_mine = next_owner_user_id.as_deref() == Some(ctx.user_id.as_str());
                                // M2-01 / R01: Reload authoritative ownership bindings from DB so
                                // out-of-order transfers can never re-add a revoked device or stale binding.
                                if was_mine || is_mine || map.contains_key(&peer_id) {
                                    let latest_ver =
                                        ctx.store.get_device_identity_version().await.unwrap_or(ctx.identity_version);
                                    match ctx.store.list_owned_peer_bindings(&ctx.user_id).await {
                                        Ok(fresh_owned) => {
                                            *map = fresh_owned;
                                            ctx.identity_version = latest_ver;
                                        }
                                        Err(err) => {
                                            warn!(
                                                error = %err,
                                                user_id = %ctx.user_id,
                                                "failed to reload SSE owned_bindings; closing stream fail-closed"
                                            );
                                            return None;
                                        }
                                    }
                                    let ev = Event::default()
                                        .event("resync")
                                        .data(json!({ "reason": "ownership_changed", "peer_id": peer_id }).to_string());
                                    return Some((Ok(ev), ctx));
                                }
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            warn!(skipped, user_id = %ctx.user_id, "SSE authz channel lagged; closing stream fail-closed");
                            return None;
                        }
                        Err(RecvError::Closed) => {
                            return None;
                        }
                    }
                }
                recv = ctx.rx.recv() => {
                    match recv {
                        Ok(seq_evt) => {
                            let seq = seq_evt.seq;
                            match &seq_evt.event {
                                RuntimeEvent::PeerOnline { peer_id, binding, .. }
                                | RuntimeEvent::PeerOffline { peer_id, binding, .. } => {
                                    let Ok(owned_changed) = ctx.sync_owned_if_identity_changed(Some(seq)).await else {
                                        return None;
                                    };
                                    let Ok(allowed) = ctx
                                        .is_peer_event_allowed(Some(seq), peer_id, binding.as_ref())
                                        .await
                                    else {
                                        return None;
                                    };
                                    if !allowed {
                                        if owned_changed {
                                            let resync = Event::default()
                                                .event("resync")
                                                .data(json!({ "reason": "ownership_changed" }).to_string());
                                            return Some((Ok(resync), ctx));
                                        }
                                        continue;
                                    }
                                    if owned_changed {
                                        // R02: Store raw event with binding metadata and re-check
                                        // revocation + ownership before delivering on the next poll.
                                        ctx.pending_event = Some(seq_evt);
                                        let resync = Event::default()
                                            .event("resync")
                                            .data(json!({ "reason": "ownership_changed" }).to_string());
                                        return Some((Ok(resync), ctx));
                                    }
                                    if let Some(ev) = encode_presence_sse(&seq_evt) {
                                        return Some((Ok(ev), ctx));
                                    }
                                    continue;
                                }
                                RuntimeEvent::SessionOpened {
                                    session_id,
                                    attempt_id,
                                    relay_uuid,
                                    source_peer_id,
                                    source_remote_addr,
                                    target_peer_id,
                                    can_kick: _,
                                    started_at,
                                } => {
                                    if !ctx.is_op {
                                        continue;
                                    }
                                    let data = json!({
                                        "seq": seq,
                                        "type": "session.opened",
                                        "session_id": session_id.to_string(),
                                        "attempt_id": attempt_id.to_string(),
                                        "relay_uuid": relay_uuid,
                                        "source_peer_id": source_peer_id,
                                        "source_ip": source_remote_addr.ip().to_string(),
                                        "target_peer_id": target_peer_id,
                                        // Match M2 read-only REST contract (`can_kick: false`).
                                        "can_kick": false,
                                        "started_at": cinder_core::format_rfc3339(*started_at),
                                    });
                                    let ev = Event::default()
                                        .event("session")
                                        .id(seq.to_string())
                                        .data(data.to_string());
                                    return Some((Ok(ev), ctx));
                                }
                                RuntimeEvent::SessionClosed {
                                    session_id,
                                    attempt_id,
                                    relay_uuid,
                                    source_peer_id,
                                    source_remote_addr,
                                    target_peer_id,
                                    bytes_tx,
                                    bytes_rx,
                                    kicked,
                                    closed_at,
                                } => {
                                    if !ctx.is_op {
                                        continue;
                                    }
                                    let data = json!({
                                        "seq": seq,
                                        "type": "session.closed",
                                        "session_id": session_id.to_string(),
                                        "attempt_id": attempt_id.to_string(),
                                        "relay_uuid": relay_uuid,
                                        "source_peer_id": source_peer_id,
                                        "source_ip": source_remote_addr.ip().to_string(),
                                        "target_peer_id": target_peer_id,
                                        "bytes_tx": bytes_tx,
                                        "bytes_rx": bytes_rx,
                                        "kicked": kicked,
                                        "closed_at": cinder_core::format_rfc3339(*closed_at),
                                    });
                                    let ev = Event::default()
                                        .event("session")
                                        .id(seq.to_string())
                                        .data(data.to_string());
                                    return Some((Ok(ev), ctx));
                                }
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            warn!(skipped, "SSE client lagged; emitting resync event");
                            let ev = Event::default()
                                .event("resync")
                                .data(json!({ "reason": "lagged", "skipped": skipped }).to_string());
                            return Some((Ok(ev), ctx));
                        }
                        Err(RecvError::Closed) => {
                            return None;
                        }
                    }
                }
            }
        }
    });

    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("keepalive"),
    );

    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Overview & Setup Guide
// ---------------------------------------------------------------------------

async fn overview(State(state): State<ApiState>, auth: AdminAuth) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadOverview)?;
    let device_counts = state.store.device_summary_counts(&auth.principal).await?;
    let snapshot = state.hub.presence_snapshot(state.presence_ttl);
    // M2-09 / R01: Match online observations strictly by immutable `(device_id, binding_version)`.
    let online_devices = if auth.principal.is_operator_or_admin() {
        let active_bindings = state.store.list_all_peer_bindings().await?;
        snapshot
            .items
            .iter()
            .filter(|p| {
                p.online
                    && match &p.binding {
                        Some(b) => active_bindings.get(&p.peer_id) == Some(b),
                        None => true,
                    }
            })
            .count() as u64
    } else {
        let owned_bindings = state
            .store
            .list_owned_peer_bindings(&auth.principal.user_id)
            .await?;
        snapshot
            .items
            .iter()
            .filter(|p| {
                p.online
                    && p.binding
                        .as_ref()
                        .is_some_and(|b| owned_bindings.get(&p.peer_id) == Some(b))
            })
            .count() as u64
    };
    let active_sessions = if auth.principal.is_operator_or_admin() {
        state.hub.active_sessions().len() as u64
    } else {
        0
    };
    let users_total = if auth.principal.is_admin() {
        Some(state.store.count_users().await?)
    } else {
        None
    };

    Ok(Json(json!({
        "devices": device_counts,
        "online_devices": online_devices,
        "active_sessions": active_sessions,
        "users_total": users_total,
        "boot_id": snapshot.boot_id,
        "snapshot_seq": snapshot.snapshot_seq,
    })))
}

async fn setup_info(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadSetup)?;
    Ok(Json(json!({
        "public_host": state.setup_info.public_host,
        "public_key": state.setup_info.public_key,
        "nat_port": state.setup_info.nat_port,
        "rendezvous_port": state.setup_info.rendezvous_port,
        "relay_port": state.setup_info.relay_port,
        "api_port": state.setup_info.api_port,
        "relay_servers": state.setup_info.relay_servers,
        "always_use_relay": state.setup_info.always_use_relay,
    })))
}

// ---------------------------------------------------------------------------
// Fleet Devices CRUD
// ---------------------------------------------------------------------------

async fn list_devices(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<DevicesListQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let page = state
        .store
        .list_devices_admin(
            &auth.principal,
            query.search.as_deref(),
            query.status.as_deref(),
            query.current,
            query.page_size,
        )
        .await?;
    let items: Vec<AdminDeviceDto> = page
        .data
        .into_iter()
        .map(AdminDeviceDto::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "total": page.total,
        "data": items,
    })))
}

async fn get_device(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
) -> Result<Json<AdminDeviceDto>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let dev = state
        .store
        .get_device_by_peer_id(&peer_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("device {peer_id}")))?;
    if !auth.principal.is_operator_or_admin()
        && dev.owner_user_id.as_deref() != Some(auth.principal.user_id.as_str())
    {
        return Err(ApiError::Forbidden(
            "cannot inspect another user's device".to_owned(),
        ));
    }
    Ok(Json(AdminDeviceDto::try_from(dev)?))
}

async fn update_device(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    LenientJson(req): LenientJson<UpdateDeviceRequest>,
) -> Result<Json<AdminDeviceDto>, ApiError> {
    auth.require(&state, AdminAction::WriteDevice)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let (updated, prev_owner) = state
        .store
        .update_device_admin(
            &peer_id,
            UpdateDeviceAdminInput {
                alias: req.alias,
                owner_user_id: req.owner_user_id,
                device_group_id: req.device_group_id,
                status: req.status,
                note: req.note,
                expected_device_id: req.expected_device_id,
                expected_binding_version: req.expected_binding_version,
            },
            Some(SecurityAuditInput {
                event_type: "device.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device"),
                target_id: Some(&peer_id),
                metadata_json: None,
            }),
        )
        .await?;
    if prev_owner != updated.owner_user_id {
        state.hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
            peer_id: updated.peer_id.clone(),
            prev_owner_user_id: prev_owner,
            next_owner_user_id: updated.owner_user_id.clone(),
        });
    }
    Ok(Json(AdminDeviceDto::try_from(updated)?))
}

async fn delete_device(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    Query(query): Query<DeleteDeviceQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::DeleteDevice)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let (deleted, prev_owner) = state
        .store
        .delete_device_admin(
            &peer_id,
            ExpectedDeviceBinding {
                device_id: query.expected_device_id,
                binding_version: query.expected_binding_version,
            },
            Some(SecurityAuditInput {
                event_type: "device.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device"),
                target_id: Some(&peer_id),
                metadata_json: None,
            }),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("device {peer_id}")));
    }
    if prev_owner.is_some() {
        state.hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
            peer_id,
            prev_owner_user_id: prev_owner,
            next_owner_user_id: None,
        });
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Users CRUD (Admin only)
// ---------------------------------------------------------------------------

async fn list_users(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<UsersListQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadUsers)?;
    let page = state
        .store
        .list_users_admin(query.search.as_deref(), query.current, query.page_size)
        .await?;
    let data: Vec<AdminUserDto> = page
        .data
        .iter()
        .map(AdminUserDto::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "total": page.total,
        "data": data,
    })))
}

async fn create_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    LenientJson(req): LenientJson<CreateUserRequest>,
) -> Result<(StatusCode, Json<AdminUserDto>), ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    if req.password.len() < 8 {
        return Err(ApiError::BadRequest(
            "password must be at least 8 characters".to_owned(),
        ));
    }
    let pw = req.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&pw))
        .await
        .map_err(|e| ApiError::Internal(format!("password hash task failed: {e}")))?
        .map_err(|e| ApiError::Internal(format!("password hash failed: {e}")))?;

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "username": req.username, "role": req.role }).to_string();
    let created = state
        .store
        .create_user_with_audit(
            CreateUserInput {
                username: req.username,
                email: req.email,
                display_name: req.display_name,
                password_hash: Some(password_hash),
                role: req.role,
                note: req.note,
            },
            Some(SecurityAuditInput {
                event_type: "user.created",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
        )
        .await?;

    Ok((StatusCode::CREATED, Json(AdminUserDto::try_from(&created)?)))
}

async fn update_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(user_id): Path<String>,
    LenientJson(req): LenientJson<UpdateUserRequest>,
) -> Result<Json<AdminUserDto>, ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    let password_hash = match req.password.filter(|s| !s.is_empty()) {
        Some(pw) => {
            if pw.len() < 8 {
                return Err(ApiError::BadRequest(
                    "password must be at least 8 characters".to_owned(),
                ));
            }
            let h = tokio::task::spawn_blocking(move || hash_password(&pw))
                .await
                .map_err(|e| ApiError::Internal(format!("password hash task failed: {e}")))?
                .map_err(|e| ApiError::Internal(format!("password hash failed: {e}")))?;
            Some(h)
        }
        None => None,
    };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let updated = state
        .store
        .update_user_admin(
            &user_id,
            UpdateUserAdminInput {
                email: req.email,
                display_name: req.display_name,
                role: req.role,
                is_active: req.is_active,
                note: req.note,
                password_hash,
            },
            Some(SecurityAuditInput {
                event_type: "user.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user_id),
                metadata_json: None,
            }),
        )
        .await?;

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: updated.id.clone(),
        token_version: updated.token_version,
        is_active: updated.is_active,
        role: updated.role.clone(),
    });

    Ok(Json(AdminUserDto::try_from(&updated)?))
}

async fn delete_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    // #2: Resolve canonical DB user identity inside `delete_user_admin` so self-delete
    // protection, audit logs, and live SSE `AuthzEvent::UserChanged` revocation always
    // compare against the exact canonical user ID (even for uppercase/unhyphenated PG UUIDs).
    let canonical_user_id = state
        .store
        .delete_user_admin(
            &user_id,
            Some(&auth.principal.user_id),
            Some(SecurityAuditInput {
                event_type: "user.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user_id),
                metadata_json: None,
            }),
        )
        .await?;
    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: canonical_user_id,
        token_version: i64::MAX,
        is_active: false,
        role: String::new(),
    });
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Personal Address Book (authenticated user's own AB)
// ---------------------------------------------------------------------------

async fn get_personal_ab(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<PersonalAbQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state.store.get_or_create_personal_ab(&auth.user).await?;
    let page = query.current.max(1);
    // M2-11: Match the storage layer's 200-row ceiling so response `pageSize` and SQL offset
    // always agree for every API caller.
    let page_size = query.page_size.clamp(1, 200);
    let peers = state
        .store
        .list_ab_peers(&auth.user, &guid, page, page_size)
        .await?;
    let tags = state.store.list_ab_tags(&auth.user, &guid).await?;
    // M2-03: Strip decrypted peer passwords and hashes from Admin Web Console responses.
    let dto_peers: Vec<AdminAbPeerDto> = peers.data.into_iter().map(AdminAbPeerDto::from).collect();
    Ok(Json(json!({
        "guid": guid,
        "total": peers.total,
        "current": page,
        "pageSize": page_size,
        "peers": dto_peers,
        "tags": tags,
    })))
}

async fn add_personal_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    LenientJson(req): LenientJson<AdminAddAbPeerRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state.store.get_or_create_personal_ab(&auth.user).await?;
    state
        .store
        .add_ab_peer(
            &auth.user,
            &guid,
            AddAbPeerInput {
                peer_id: req.peer_id,
                alias: req.alias,
                username: req.username,
                hostname: req.hostname,
                platform: req.platform,
                password_hash: None,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                rdp_port: None,
                rdp_username: None,
                note: req.note,
                tags: req.tags,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn update_personal_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    LenientJson(req): LenientJson<AdminUpdateAbPeerRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state.store.get_or_create_personal_ab(&auth.user).await?;
    state
        .store
        .update_ab_peer(
            &auth.user,
            &guid,
            UpdateAbPeerInput {
                peer_id,
                alias: req.alias,
                note: req.note,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                tags: req.tags,
                ..UpdateAbPeerInput::default()
            },
        )
        .await?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_personal_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state.store.get_or_create_personal_ab(&auth.user).await?;
    state
        .store
        .delete_ab_peers(&auth.user, &guid, &[peer_id])
        .await?;
    Ok(Json(json!({ "deleted": true })))
}

async fn add_personal_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    LenientJson(req): LenientJson<AdminAddTagRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state.store.get_or_create_personal_ab(&auth.user).await?;
    state
        .store
        .add_ab_tag(
            &auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(4_280_391_411),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn delete_personal_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state.store.get_or_create_personal_ab(&auth.user).await?;
    state
        .store
        .delete_ab_tags(&auth.user, &guid, &[name])
        .await?;
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Read-Only Sessions & Audits (M2 Strictly Read-Only)
// ---------------------------------------------------------------------------

async fn list_sessions(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadSessions)?;
    let active: Vec<Value> = state
        .hub
        .active_sessions()
        .into_iter()
        .map(|s| {
            json!({
                "session_id": s.session_id.to_string(),
                "attempt_id": s.attempt_id.to_string(),
                "relay_uuid": s.relay_uuid,
                "source_peer_id": s.source_peer_id,
                "source_ip": s.source_remote_addr.ip().to_string(),
                "target_peer_id": s.target_peer_id,
                "started_at": cinder_core::format_rfc3339(s.started_at),
                "bytes_tx": s.bytes_tx.load(std::sync::atomic::Ordering::Relaxed),
                "bytes_rx": s.bytes_rx.load(std::sync::atomic::Ordering::Relaxed),
                "can_kick": false, // M2 strictly read-only; live kick activated in Phase 2
            })
        })
        .collect();
    Ok(Json(json!({ "total": active.len(), "data": active })))
}

async fn list_conn_audits(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<AuditsQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadAudits)?;
    let rows = state
        .store
        .list_conn_audits(query.peer_id.as_deref(), query.limit)
        .await?;
    // D1: Serialize fallibly so unformattable historical timestamps (e.g. negative-year PG BC
    // rows) return a diagnostic 500 error instead of panicking/aborting inside `serde_json::json!`.
    let total = rows.len();
    let data = serde_json::to_value(&rows).map_err(|err| {
        warn!(error = %err, "failed to serialize connection audit rows");
        ApiError::Internal(
            "connection audit row contains an unformattable RFC 3339 timestamp".to_owned(),
        )
    })?;
    Ok(Json(json!({ "total": total, "data": data })))
}

async fn list_security_audits(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<AuditsQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadAudits)?;
    let rows = state
        .store
        .list_security_audits(query.event_type.as_deref(), query.limit)
        .await?;
    let total = rows.len();
    let data = serde_json::to_value(&rows).map_err(|err| {
        warn!(error = %err, "failed to serialize security audit rows");
        ApiError::Internal(
            "security audit row contains an unformattable RFC 3339 timestamp".to_owned(),
        )
    })?;
    Ok(Json(json!({ "total": total, "data": data })))
}

// ---------------------------------------------------------------------------
// Helpers (JWT + Cookie TLS Contract)
// ---------------------------------------------------------------------------

fn sign_user_jwt(state: &ApiState, user: &User) -> Result<String, ApiError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = AdminJwtClaims {
        sub: user.id.clone(),
        username: user.username.clone(),
        role: user.role.clone(),
        tv: user.token_version,
        iat: now,
        exp: now + ADMIN_JWT_TTL_SECS,
    };
    state
        .jwt_signer
        .sign(&claims)
        .map_err(|e| ApiError::Internal(format!("failed to sign JWT: {e}")))
}

/// M2-07: Enforces TLS/loopback boundary on Admin credential exchange (`/admin/api/auth/login`
/// and `/admin/api/auth/refresh`) when bound to a non-loopback interface.
fn ensure_secure_admin_auth_transport(
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
    state: &ApiState,
) -> Result<(), ApiError> {
    if state.config.allow_insecure_cookies {
        return Ok(());
    }
    let Some(addr) = peer_addr else {
        // In-memory unit tests without TCP ConnectInfo.
        return Ok(());
    };
    let ip = addr.ip();
    if ip.is_loopback() {
        return Ok(());
    }
    if state.config.trusted_proxies.contains(&ip)
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
    {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "Admin authentication requires HTTPS via a trusted reverse proxy or loopback; refusing plaintext remote auth unless --allow-insecure-cookies is explicitly enabled".to_owned(),
    ))
}

fn should_set_secure_cookie(
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
    state: &ApiState,
) -> bool {
    if state.config.allow_insecure_cookies {
        return false;
    }

    let trusted_proxy = peer_addr
        .map(|a| a.ip().is_loopback() || state.config.trusted_proxies.contains(&a.ip()))
        .unwrap_or(false);

    if trusted_proxy
        && let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        && proto.eq_ignore_ascii_case("https")
    {
        return true;
    }

    // Plain HTTP on localhost/127.0.0.1 works cleanly for local dev; remote domains require Secure.
    if let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
        let host_no_port = host.split(':').next().unwrap_or(host);
        if host_no_port.eq_ignore_ascii_case("localhost")
            || host_no_port == "127.0.0.1"
            || host_no_port == "[::1]"
        {
            return false;
        }
    } else if peer_addr.is_some_and(|a| a.ip().is_loopback()) {
        return false;
    }

    debug!("enforcing Secure flag on admin refresh cookie for non-localhost origin");
    true
}

fn build_refresh_cookie(value: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{REFRESH_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/admin/api/auth; Max-Age={max_age_secs}{secure_attr}"
    )
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let mut parts = pair.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (parts.next(), parts.next())
                && k.trim() == name
            {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}
