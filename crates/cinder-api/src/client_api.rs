use crate::error::ApiError;
use crate::extract::{ClientAuth, LenientJson, MaybeConnectInfo, extract_client_ip};
use crate::server::{ApiState, api_not_found};
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use cinder_core::{generate_opaque_token, hash_token_sha256, verify_password};
use cinder_store::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, ConnAuditInput,
    CreateTokenInput, Device, FileAuditInput, SecurityAuditInput, SysinfoTelemetry,
    UpdateAbPeerInput, User,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tracing::{debug, warn};

const CLIENT_TOKEN_TTL_DAYS: i64 = 30;
const DEFAULT_TAG_COLOR: i64 = 4_280_391_411;

pub fn client_api_router() -> Router<ApiState> {
    Router::new()
        // Authentication
        .route("/login-options", get(login_options))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/currentUser", post(current_user))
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
struct UserPayload {
    name: String,
    display_name: String,
    email: String,
    note: String,
    avatar: String,
    status: i32,
    is_admin: bool,
}

impl From<&User> for UserPayload {
    fn from(u: &User) -> Self {
        Self {
            name: u.username.clone(),
            display_name: u.display_name.clone().unwrap_or_default(),
            email: u.email.clone().unwrap_or_default(),
            note: u.note.clone().unwrap_or_default(),
            avatar: String::new(),
            status: i32::from(u.is_active),
            is_admin: u.is_admin(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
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
}

#[derive(Debug, Deserialize)]
struct SysinfoRequest {
    id: String,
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

async fn login_options() -> Json<Vec<String>> {
    Json(Vec::new())
}

async fn login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    LenientJson(req): LenientJson<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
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

    let raw_token = generate_opaque_token();
    let token_hash = hash_token_sha256(&raw_token);
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let device_uuid = decode_optional_uuid(req.uuid.as_deref());
    let device_info_json = req.device_info.as_ref().map(Value::to_string);
    let expires_at = OffsetDateTime::now_utc() + Duration::days(CLIENT_TOKEN_TTL_DAYS);

    match state
        .store
        .create_access_token(CreateTokenInput {
            user_id: user.id.clone(),
            expected_token_version: user.token_version,
            token_hash,
            scope: "client".to_owned(),
            peer_id: req.id.filter(|s| !s.trim().is_empty()),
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

    Ok(Json(LoginResponse {
        response_type: "access_token",
        access_token: raw_token,
        user: UserPayload::from(&user),
    }))
}

async fn logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: ClientAuth,
) -> Result<Json<Value>, ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    state.store.revoke_token_by_hash(&auth.token_hash).await?;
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

    // F03: Record HTTP telemetry only (`http_last_ip` / `http_last_seen_at`),
    // never touching signaling identity (`hw_uuid`, `pk`, `last_ip`) or RuntimeHub online status.
    state
        .store
        .update_heartbeat_telemetry(peer_id, client_ip.as_deref())
        .await?;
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
    let hostname = clean_opt(req.hostname);
    let os_username = clean_opt(req.username);
    let os = clean_opt(req.os);
    let cpu = clean_opt(req.cpu);
    let memory = clean_opt(req.memory);
    let client_version = clean_opt(req.version);
    let mac = clean_opt(req.mac);
    let platform = clean_opt(req.platform).or_else(|| os.as_deref().and_then(infer_platform));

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

    state
        .store
        .update_sysinfo_telemetry(SysinfoTelemetry {
            peer_id,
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
        })
        .await?;

    // Exact plain-text contract verified in RustDesk `src/hbbs_http/sync.rs:213`.
    Ok((StatusCode::OK, "SYSINFO_UPDATED"))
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
        .get_or_create_personal_ab(&auth.auth.user)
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
    state
        .store
        .add_ab_peer(
            &auth.auth.user,
            &guid,
            AddAbPeerInput {
                peer_id: req.id,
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
    state
        .store
        .update_ab_peer(
            &auth.auth.user,
            &guid,
            UpdateAbPeerInput {
                peer_id: req.id,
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
        .delete_ab_peers(&auth.auth.user, &guid, &peer_ids)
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
        .add_ab_tag(
            &auth.auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(DEFAULT_TAG_COLOR),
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
        .rename_ab_tag(&auth.auth.user, &guid, &req.old, &req.new)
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
        .update_ab_tag_color(
            &auth.auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(DEFAULT_TAG_COLOR),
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
        .delete_ab_tags(&auth.auth.user, &guid, &names)
        .await?;
    Ok((StatusCode::OK, ""))
}

// ---------------------------------------------------------------------------
// Host Audit Ingestion Handlers (/api/audit/*)
// ---------------------------------------------------------------------------

async fn audit_conn(
    State(state): State<ApiState>,
    LenientJson(req): LenientJson<ConnAuditRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let target_peer_id = req.id.trim().to_owned();
    if target_peer_id.is_empty() || target_peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }

    let (source_peer_id, source_name) = match req.peer {
        Some(items) => (
            items.first().cloned().filter(|s| !s.is_empty()),
            items.get(1).cloned().filter(|s| !s.is_empty()),
        ),
        None => (None, None),
    };
    // Strictly preserve the connecting peer IP reported by the host (never substitute
    // the reporting host's own HTTP egress address).
    let source_ip = clean_opt(req.ip);

    if let Some(ct) = req.conn_type
        && i16::try_from(ct).is_err()
    {
        return Err(ApiError::BadRequest(format!(
            "invalid conn_type out of range: {ct}"
        )));
    }

    state
        .store
        .record_conn_audit(ConnAuditInput {
            target_peer_id,
            target_hw_uuid: decode_optional_uuid(req.uuid.as_deref()),
            conn_id: value_to_opt_string(req.conn_id),
            session_id: value_to_opt_string(req.session_id),
            client_nonce: value_to_opt_string(req.nonce),
            conn_type: req.conn_type,
            action: clean_opt(req.action),
            source_peer_id,
            source_name,
            source_ip,
            info_json: value_to_opt_json_string(req.info),
        })
        .await?;

    // Official `connection.rs:1702` treats any non-empty 2xx body as an error and retries.
    Ok((StatusCode::OK, ""))
}

async fn audit_file(
    State(state): State<ApiState>,
    LenientJson(req): LenientJson<FileAuditRequest>,
) -> Result<(StatusCode, &'static str), ApiError> {
    let target_peer_id = req.id.trim().to_owned();
    if target_peer_id.is_empty() || target_peer_id.len() > 100 {
        return Err(ApiError::BadRequest("invalid peer id".to_owned()));
    }
    // F15: Official RustDesk `connection.rs:1598` embeds the connecting peer IP inside
    // `info` (JSON string or object) under `"ip"`. Never fall back to the reporting host's HTTP IP.
    let source_ip = clean_opt(req.ip).or_else(|| extract_ip_from_audit_info(req.info.as_ref()));

    state
        .store
        .record_file_audit(FileAuditInput {
            target_peer_id,
            target_hw_uuid: decode_optional_uuid(req.uuid.as_deref()),
            conn_id: value_to_opt_string(req.conn_id),
            client_nonce: value_to_opt_string(req.nonce),
            source_peer_id: clean_opt(req.peer_id),
            source_ip,
            direction: req.direction.unwrap_or(0),
            is_file: req.is_file.unwrap_or(true),
            path: req.path.unwrap_or_default(),
            files_json: value_to_opt_json_string(req.info),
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
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let target_peer_id = clean_opt(req.id);
    let metadata = json!({
        "typ": req.typ,
        "conn_id": value_to_opt_string(req.conn_id),
        "nonce": value_to_opt_string(req.nonce),
        "info": req.info,
    });
    if let Err(err) = state
        .store
        .record_security_audit(SecurityAuditInput {
            event_type: "client.alarm",
            actor_user_id: None,
            actor_username: None,
            actor_ip: client_ip.as_deref(),
            target_type: Some("device"),
            target_id: target_peer_id.as_deref(),
            metadata_json: Some(&metadata.to_string()),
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
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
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
