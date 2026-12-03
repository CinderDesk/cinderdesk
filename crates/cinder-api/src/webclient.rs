use crate::admin_api::{AdminAuth, ensure_secure_admin_auth_transport};
use crate::error::ApiError;
use crate::extract::{MaybeConnectInfo, extract_client_ip, forwarded_proto_is_https};
use crate::server::{ApiState, apply_no_store_headers};
use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cinder_core::{
    WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES, WS_RELAY_PAIRED_MAX_FRAME_BYTES, WS_SIGNAL_MAX_FRAME_BYTES,
    WsFrameLimitSwitch, WsRelaySessionContext, WsSignalSessionContext, WsTransportBridge,
    generate_opaque_token, hash_token_sha256,
};
use cinder_proto::{WsFramedBridgeStream, WsInboundSender};
use cinder_store::{ActorAuthGuard, IssueWebClientSessionInput};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;
use uuid::Uuid;

pub const MAX_PENDING_WS_TICKETS: usize = 4096;
pub const WS_TICKET_TTL: Duration = Duration::from_secs(30);
pub const WEBCLIENT_TOKEN_TTL_SECS: i64 = 300;
pub const MAX_UNPAIRED_WS_PER_IP: usize = 32;
const WS_CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_millis(250);
const WS_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
struct WsSignalTicket {
    ctx: WsSignalSessionContext,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct WsRelayTicket {
    ctx: WsRelaySessionContext,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct TicketPoolInner {
    signal_tickets: HashMap<String, WsSignalTicket>,
    relay_tickets: HashMap<String, WsRelayTicket>,
    reserved_slots: usize,
}

/// RAII reservation of 2 pending ticket slots (1 signal + 1 relay) held across the DB
/// issuance transaction so capacity is enforced atomically BEFORE writing a `webclient` token
/// row and automatically released if DB issuance fails (audit #08).
pub struct ReservedTicketSlots<'a> {
    store: &'a WebClientTicketStore,
    committed: bool,
}

impl ReservedTicketSlots<'_> {
    #[must_use]
    pub fn commit(
        mut self,
        signal_ctx: WsSignalSessionContext,
        relay_ctx: WsRelaySessionContext,
    ) -> (String, String) {
        let sig_ticket = generate_opaque_token();
        let rel_ticket = generate_opaque_token();
        let expires_at = Instant::now() + WS_TICKET_TTL;

        let mut inner = self.store.pool.lock().unwrap_or_else(|e| e.into_inner());
        inner.reserved_slots = inner.reserved_slots.saturating_sub(2);
        inner.signal_tickets.insert(
            sig_ticket.clone(),
            WsSignalTicket {
                ctx: signal_ctx,
                expires_at,
            },
        );
        inner.relay_tickets.insert(
            rel_ticket.clone(),
            WsRelayTicket {
                ctx: relay_ctx,
                expires_at,
            },
        );
        self.committed = true;
        (sig_ticket, rel_ticket)
    }
}

impl Drop for ReservedTicketSlots<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut inner = self.store.pool.lock().unwrap_or_else(|e| e.into_inner());
            inner.reserved_slots = inner.reserved_slots.saturating_sub(2);
        }
    }
}

/// Bounded in-memory store for single-use WebSocket signaling/relay tickets and per-IP
/// unpaired WebSocket concurrency guards (P3-2 §3.4, audit #08).
#[derive(Debug, Default)]
pub struct WebClientTicketStore {
    pool: Mutex<TicketPoolInner>,
    unpaired_ws_per_ip: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
}

impl WebClientTicketStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically prunes expired tickets whenever `live + reserved + 2 > MAX_PENDING_WS_TICKETS`
    /// and reserves 2 slots before any DB token insertion occurs (audit #08).
    pub fn reserve_two(&self) -> Result<ReservedTicketSlots<'_>, ApiError> {
        let now = Instant::now();
        let mut inner = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if inner.signal_tickets.len() + inner.relay_tickets.len() + inner.reserved_slots + 2
            > MAX_PENDING_WS_TICKETS
        {
            inner.signal_tickets.retain(|_, v| v.expires_at > now);
            inner.relay_tickets.retain(|_, v| v.expires_at > now);
        }
        if inner.signal_tickets.len() + inner.relay_tickets.len() + inner.reserved_slots + 2
            > MAX_PENDING_WS_TICKETS
        {
            return Err(ApiError::ServiceUnavailable(
                "Web Client ticket pool is temporarily full".to_owned(),
            ));
        }
        inner.reserved_slots += 2;
        Ok(ReservedTicketSlots {
            store: self,
            committed: false,
        })
    }

    pub fn issue_tickets(
        &self,
        signal_ctx: WsSignalSessionContext,
        relay_ctx: WsRelaySessionContext,
    ) -> Result<(String, String), ApiError> {
        let reservation = self.reserve_two()?;
        Ok(reservation.commit(signal_ctx, relay_ctx))
    }

    /// Test helper: inserts a pre-expired signal ticket to exercise boundary pruning at
    /// `MAX_PENDING_WS_TICKETS - 1` (audit #08).
    pub fn insert_expired_signal_ticket_for_test(&self, key: String, ctx: WsSignalSessionContext) {
        let mut inner = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        inner.signal_tickets.insert(
            key,
            WsSignalTicket {
                ctx,
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        );
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        let inner = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        inner.signal_tickets.len() + inner.relay_tickets.len() + inner.reserved_slots
    }

    #[must_use]
    pub fn consume_signal_ticket(&self, raw: &str) -> Option<WsSignalSessionContext> {
        let entry = {
            let mut inner = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            inner.signal_tickets.remove(raw)?
        };
        if Instant::now() < entry.expires_at {
            Some(entry.ctx)
        } else {
            None
        }
    }

    #[must_use]
    pub fn consume_relay_ticket(&self, raw: &str) -> Option<WsRelaySessionContext> {
        let entry = {
            let mut inner = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            inner.relay_tickets.remove(raw)?
        };
        if Instant::now() < entry.expires_at {
            Some(entry.ctx)
        } else {
            None
        }
    }

    pub fn try_acquire_unpaired_ws(&self, ip: IpAddr) -> Option<OwnedSemaphorePermit> {
        self.try_acquire_unpaired_ws_with_prune_threshold(ip, 8192)
    }

    /// Acquires one per-IP unpaired WebSocket slot, pruning idle entries atomically under the
    /// same lock whenever the tracked IP count exceeds `prune_threshold` (re-audit P2-09).
    pub fn try_acquire_unpaired_ws_with_prune_threshold(
        &self,
        ip: IpAddr,
        prune_threshold: usize,
    ) -> Option<OwnedSemaphorePermit> {
        let canonical = ip.to_canonical();
        let mut map = self
            .unpaired_ws_per_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() > prune_threshold {
            map.retain(|_, sem| {
                Arc::strong_count(sem) > 1 || sem.available_permits() < MAX_UNPAIRED_WS_PER_IP
            });
        }
        let sem = map
            .entry(canonical)
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_UNPAIRED_WS_PER_IP)))
            .clone();
        sem.try_acquire_owned().ok()
    }
}

#[derive(Debug, PartialEq, Eq)]
struct NormalizedOrigin {
    scheme: String,
    host: String,
    port: u16,
}

/// Parses a strict RFC 6454 §7.1 `Origin` serialization (`scheme://host[:port]`) with no
/// path, query, fragment, backslash, or userinfo (re-audit P3-10).
fn parse_origin_header(raw: &str) -> Option<NormalizedOrigin> {
    let trimmed = raw.trim();
    let (scheme, authority) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return None;
    }
    parse_public_web_url(trimmed)
}

/// Parses a configured `CINDER_PUBLIC_WEB_URL` (which may include a deployment path prefix,
/// e.g. `https://desk.example.com/cinder`) into its origin `(scheme, host, port)`.
fn parse_public_web_url(raw: &str) -> Option<NormalizedOrigin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some(NormalizedOrigin { scheme, host, port })
}

fn effective_request_scheme(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[cinder_core::TrustedProxyNet],
) -> &'static str {
    if forwarded_proto_is_https(headers, peer_addr, trusted_proxies) {
        return "https";
    }
    "http"
}

/// Validates WebSocket `Origin` strictly per P3-2 §3.2.1:
/// - Missing or malformed `Origin` (including any path/query/fragment/userinfo) is rejected (`403`).
/// - When `CINDER_PUBLIC_WEB_URL` is configured, `Origin` must match its exact `scheme://host[:port]`.
/// - Otherwise, `Origin` must match the request's `Host` and effective scheme (honoring
///   `X-Forwarded-Proto` ONLY when the direct peer IP is in `trusted_proxies`).
pub fn verify_ws_origin(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    state: &ApiState,
) -> Result<(), ApiError> {
    let raw_origin = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Forbidden("Missing Origin header".to_owned()))?;
    let actual = parse_origin_header(raw_origin)
        .ok_or_else(|| ApiError::Forbidden("Invalid Origin header".to_owned()))?;

    let expected = if let Some(ref public_url) = state.config.public_web_url {
        parse_public_web_url(public_url)
            .ok_or_else(|| ApiError::Internal("invalid configured public_web_url".to_owned()))?
    } else {
        let raw_host = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::Forbidden("Missing Host header".to_owned()))?;
        let scheme = effective_request_scheme(headers, peer_addr, &state.config.trusted_proxies);
        parse_origin_header(&format!("{scheme}://{raw_host}"))
            .ok_or_else(|| ApiError::Forbidden("Invalid Host header".to_owned()))?
    };

    if actual != expected {
        return Err(ApiError::Forbidden(
            "Cross-origin WebSocket connection denied".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct CreateWebClientSessionRequest {
    pub target_peer_id: String,
}

/// `POST /admin/api/webclient/sessions`
///
/// Issues a short-lived target-bound `webclient` relay token + two single-use 30s WebSocket
/// tickets (`/ws/id` and `/ws/relay`) under the unified strict Web ACL permission table.
pub async fn create_webclient_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<CreateWebClientSessionRequest>,
) -> Result<Response, ApiError> {
    // Audit #19: Enforce TLS/loopback boundary on WebClient session credential issuance.
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    if state.ws_bridge.is_none() {
        return Err(ApiError::ServiceUnavailable(
            "Web Client WebSocket bridge is not enabled on this server".to_owned(),
        ));
    }

    let target_peer_id = req.target_peer_id.trim();
    // Audit #15: Align with native RegisterPk and DB VARCHAR(100) limit (1..=100 bytes).
    if target_peer_id.is_empty() || target_peer_id.len() > 100 {
        return Err(ApiError::BadRequest(
            "target_peer_id must be between 1 and 100 characters".to_owned(),
        ));
    }

    // Audit #08: Atomically reserve 2 ticket slots BEFORE committing any DB webclient token row.
    let ticket_reservation = state.webclient_tickets.reserve_two()?;

    let real_client_ip: IpAddr =
        extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies)
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client_ip_str = real_client_ip.to_string();

    let session_correlation_id = Uuid::now_v7();
    let raw_relay_token = generate_opaque_token();
    let token_hash = hash_token_sha256(&raw_relay_token);
    let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(WEBCLIENT_TOKEN_TTL_SECS);

    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let issued = state
        .store
        .issue_webclient_session_guarded(
            &guard,
            IssueWebClientSessionInput {
                target_peer_id: target_peer_id.to_owned(),
                session_correlation_id,
                token_hash: token_hash.clone(),
                expires_at,
                client_ip: client_ip_str,
            },
        )
        .await?;

    let signal_ctx = WsSignalSessionContext {
        session_correlation_id,
        real_client_ip,
        user_id: issued.actor_user_id.clone(),
        role: issued.actor_role,
        token_version: issued.actor_token_version,
        oidc_identity_id: issued.oidc_identity_id.clone(),
        oidc_provider_id: issued.oidc_provider_id.clone(),
        session_family_id: issued.session_family_id.clone(),
        webclient_token_id: issued.token_id.clone(),
        webclient_token_hash: token_hash,
        bound_target_peer_id: issued.target_peer_id.clone(),
        bound_target_binding: issued.target_binding.clone(),
        bound_target_pk: issued.target_pk.clone(),
    };
    let relay_ctx = WsRelaySessionContext {
        session_correlation_id,
        real_client_ip,
        user_id: issued.actor_user_id,
        oidc_identity_id: issued.oidc_identity_id,
        session_family_id: issued.session_family_id,
        webclient_token_id: issued.token_id,
        bound_target_peer_id: issued.target_peer_id.clone(),
    };

    let (ws_signal_ticket, ws_relay_ticket) = ticket_reservation.commit(signal_ctx, relay_ctx);

    // v1.1.1: Register server-issued WebClient session anchor so direct WebRTC P2P browser
    // sessions (which bypass `/ws/relay`) still receive verified actor attribution & transport
    // classification when the remote host submits `/api/audit/conn`.
    state.hub.register_webclient_issued_session(
        issued.target_peer_id.clone(),
        auth.principal.user_id.clone(),
        session_correlation_id,
    );

    let target_online = state
        .hub
        .get_peer_presence(&issued.target_peer_id)
        .is_some_and(|p| {
            p.online
                && p.last_seen_mono.elapsed() < state.presence_ttl
                && p.binding.as_ref() == Some(&issued.target_binding)
        });

    let live_stun = state.hub.stun_settings();
    let effective_ice = cinder_core::resolve_effective_ice_servers(
        live_stun.mode,
        state.setup_info.public_host.as_deref(),
        state.setup_info.rendezvous_port,
        &live_stun.ice_servers,
    )
    .unwrap_or_default();
    let rtc_ice_servers: Vec<serde_json::Value> = effective_ice
        .iter()
        .map(|raw| ice_url_to_rtc_ice_server(raw))
        .collect();

    let saved_password = state
        .store
        .get_webclient_saved_password(&auth.principal.user_id, &issued.target_peer_id)
        .await?;

    let body = json!({
        "session_correlation_id": session_correlation_id.to_string(),
        "ws_signal_path": "/ws/id",
        "ws_relay_path": "/ws/relay",
        "ws_signal_ticket": ws_signal_ticket,
        "ws_relay_ticket": ws_relay_ticket,
        "relay_auth_token": raw_relay_token,
        "server_public_key": state.setup_info.public_key,
        "target_peer_id": issued.target_peer_id,
        "target_public_key": B64.encode(&issued.target_pk),
        "target_hostname": issued.target_hostname,
        "target_platform": issued.target_platform,
        "target_online": target_online,
        "webrtc_enabled": !state.setup_info.always_use_relay,
        "ice_servers": rtc_ice_servers,
        "has_saved_password": saved_password.is_some(),
        "saved_password": saved_password,
        "ticket_expires_in_secs": WS_TICKET_TTL.as_secs(),
        "token_expires_in_secs": WEBCLIENT_TOKEN_TTL_SECS,
    });

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

/// Converts a validated `stun:` / `stuns:` / `turn:` / `turns:` URL into a W3C `RTCIceServer`
/// JSON object, extracting embedded `user:pass@` TURN credentials into `username`/`credential`.
fn ice_url_to_rtc_ice_server(raw: &str) -> serde_json::Value {
    if let Some((scheme, rest)) = raw.split_once(':') {
        let clean_rest = rest.strip_prefix("//").unwrap_or(rest);
        let (authority, query) = match clean_rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (clean_rest, None),
        };
        if let Some((userinfo, host)) = authority.rsplit_once('@') {
            let clean_url = match query {
                Some(q) => format!("{scheme}:{host}?{q}"),
                None => format!("{scheme}:{host}"),
            };
            let (username, credential) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (userinfo, ""),
            };
            return json!({
                "urls": clean_url,
                "username": username,
                "credential": credential,
            });
        }
    }
    json!({ "urls": raw })
}

#[derive(Debug, Deserialize)]
pub struct SaveWebClientCredentialReq {
    pub password: String,
}

/// `PUT /admin/api/webclient/credentials/{peer_id}` — Encrypts and saves the calling user's
/// fixed connection password for `peer_id` via `XChaCha20-Poly1305` (`MasterKey`).
pub async fn save_webclient_credential(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    Json(req): Json<SaveWebClientCredentialReq>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    let peer_id = peer_id.trim();
    // Verify the calling user has access to this device before storing a credential.
    let device = state.store.get_device_by_peer_id(peer_id).await?;
    let Some(dev) = device else {
        return Err(ApiError::NotFound(format!("device '{peer_id}' not found")));
    };
    if !matches!(
        auth.principal.role,
        cinder_core::Role::Admin | cinder_core::Role::Operator
    ) {
        let owns = dev.owner_user_id.as_deref() == Some(auth.principal.user_id.as_str());
        let has_acl = match dev.device_group_id.as_deref() {
            Some(dg_id) => {
                state
                    .store
                    .user_has_device_acl_access(&auth.principal.user_id, dg_id)
                    .await?
            }
            None => false,
        };
        if !owns && !has_acl {
            return Err(ApiError::Forbidden(
                "not authorized to store credentials for this device".to_owned(),
            ));
        }
    }
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    state
        .store
        .upsert_webclient_saved_password_guarded(&guard, peer_id, &req.password)
        .await?;
    let mut resp = (StatusCode::OK, Json(json!({ "saved": true }))).into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

/// `DELETE /admin/api/webclient/credentials/{peer_id}` — Deletes the calling user's saved
/// WebClient connection password for `peer_id`.
pub async fn delete_webclient_credential(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let deleted = state
        .store
        .delete_webclient_saved_password_guarded(&guard, peer_id.trim())
        .await?;
    let mut resp = (StatusCode::OK, Json(json!({ "deleted": deleted }))).into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct WsTicketQuery {
    pub ticket: Option<String>,
}

/// `GET /ws/id?ticket=...` — Browser Web Client encrypted signaling WebSocket endpoint.
pub async fn ws_signal_upgrade(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Query(query): Query<WsTicketQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // Audit #19: Enforce TLS/loopback transport boundary on WebSocket ticket upgrade.
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    verify_ws_origin(&headers, peer_addr, &state)?;
    let Some(bridge) = state.ws_bridge.clone() else {
        return Err(ApiError::ServiceUnavailable(
            "Web Client WebSocket bridge unavailable".to_owned(),
        ));
    };

    let client_ip: IpAddr = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let Some(unpaired_permit) = state.webclient_tickets.try_acquire_unpaired_ws(client_ip) else {
        return Err(ApiError::TooManyRequests(
            "Too many concurrent WebSocket handshakes from this IP".to_owned(),
        ));
    };

    let raw_ticket = query
        .ticket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("Missing WebSocket ticket".to_owned()))?;
    let ctx = state
        .webclient_tickets
        .consume_signal_ticket(raw_ticket)
        .ok_or_else(|| ApiError::Unauthorized("Invalid or expired WebSocket ticket".to_owned()))?;

    // Audit #05: Bind WS upgrade IP strictly to the normalized IP recorded at HTTP issuance so
    // a stolen/proxied ticket cannot spoof another IP into host IP whitelists or audits.
    if client_ip != ctx.real_client_ip.to_canonical() {
        return Err(ApiError::Unauthorized(
            "Client IP changed; please re-issue Web Client session".to_owned(),
        ));
    }

    let shutdown = state.shutdown.clone();
    Ok(ws
        .max_message_size(WS_SIGNAL_MAX_FRAME_BYTES)
        .max_frame_size(WS_SIGNAL_MAX_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = unpaired_permit;
            run_ws_signal_connection(socket, bridge, ctx, shutdown).await;
        }))
}

/// `GET /ws/relay?ticket=...` — Browser Web Client relay data-plane WebSocket endpoint.
pub async fn ws_relay_upgrade(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Query(query): Query<WsTicketQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // Audit #19: Enforce TLS/loopback transport boundary on WebSocket ticket upgrade.
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    verify_ws_origin(&headers, peer_addr, &state)?;
    let Some(bridge) = state.ws_bridge.clone() else {
        return Err(ApiError::ServiceUnavailable(
            "Web Client WebSocket bridge unavailable".to_owned(),
        ));
    };

    let client_ip: IpAddr = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let Some(unpaired_permit) = state.webclient_tickets.try_acquire_unpaired_ws(client_ip) else {
        return Err(ApiError::TooManyRequests(
            "Too many concurrent WebSocket handshakes from this IP".to_owned(),
        ));
    };

    let raw_ticket = query
        .ticket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("Missing WebSocket ticket".to_owned()))?;
    let ctx = state
        .webclient_tickets
        .consume_relay_ticket(raw_ticket)
        .ok_or_else(|| ApiError::Unauthorized("Invalid or expired WebSocket ticket".to_owned()))?;

    // Audit #05: Require canonical IP match between HTTP session issuance and /ws/relay upgrade.
    if client_ip != ctx.real_client_ip.to_canonical() {
        return Err(ApiError::Unauthorized(
            "Client IP changed; please re-issue Web Client session".to_owned(),
        ));
    }

    let shutdown = state.shutdown.clone();
    Ok(ws
        .max_message_size(WS_RELAY_PAIRED_MAX_FRAME_BYTES)
        .max_frame_size(WS_RELAY_PAIRED_MAX_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            run_ws_relay_connection(socket, bridge, ctx, unpaired_permit, shutdown).await;
        }))
}

struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

async fn run_ws_signal_connection(
    socket: WebSocket,
    bridge: Arc<dyn WsTransportBridge>,
    ctx: WsSignalSessionContext,
    shutdown: CancellationToken,
) {
    let conn_cancel = shutdown.child_token();
    let _unwind_guard = CancelOnDrop(conn_cancel.clone());
    let frame_limit = WsFrameLimitSwitch::new(WS_SIGNAL_MAX_FRAME_BYTES);
    let (stream, inbound_tx, outbound_rx, _sem) =
        WsFramedBridgeStream::channel_pair(frame_limit.clone(), conn_cancel.clone());

    let (reader_task, writer_task) = spawn_ws_io_tasks(
        socket,
        inbound_tx,
        outbound_rx,
        frame_limit.clone(),
        conn_cancel.clone(),
    );

    let correlation_id = ctx.session_correlation_id;
    if let Err(err) = bridge
        .handle_ws_signal(Box::new(stream), ctx, conn_cancel.clone())
        .await
    {
        debug!(%correlation_id, error = %err, "/ws/id session ended with error");
    }

    // `stream` (and its `outbound_tx`) is now dropped; arm the bounded EOF drain deadline so a
    // stalled browser cannot pin `writer_task` indefinitely while flushing final `RelayResponse`
    // frames and WS `Close` (re-audit P2-06).
    frame_limit.notify_eof();
    let _ = writer_task.await;
    conn_cancel.cancel();
    let _ = reader_task.await;
}

async fn run_ws_relay_connection(
    socket: WebSocket,
    bridge: Arc<dyn WsTransportBridge>,
    ctx: WsRelaySessionContext,
    unpaired_permit: OwnedSemaphorePermit,
    shutdown: CancellationToken,
) {
    let conn_cancel = shutdown.child_token();
    let _unwind_guard = CancelOnDrop(conn_cancel.clone());
    let frame_limit = WsFrameLimitSwitch::new(WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES);
    frame_limit.attach_unpaired_guard(unpaired_permit);

    let (stream, inbound_tx, outbound_rx, _sem) =
        WsFramedBridgeStream::channel_pair(frame_limit.clone(), conn_cancel.clone());

    let (reader_task, writer_task) = spawn_ws_io_tasks(
        socket,
        inbound_tx,
        outbound_rx,
        frame_limit.clone(),
        conn_cancel.clone(),
    );

    let correlation_id = ctx.session_correlation_id;
    let bridge_res = bridge
        .handle_ws_relay(Box::new(stream), ctx, frame_limit, conn_cancel.clone())
        .await;
    if let Err(err) = bridge_res {
        debug!(%correlation_id, error = %err, "/ws/relay session ended with error");
        conn_cancel.cancel();
    }

    // When WS arrives as the second relay leg, `handle_ws_relay` hands `stream` to the
    // waiting first-leg task and returns `Ok(())` immediately while `pump_bidirectional`
    // continues using `stream`. Wait for `writer_task` (which ends as soon as `stream`'s
    // `outbound_tx` drops on pump exit, EOF, Kick, revocation, or shutdown), then cancel
    // `reader_task` so neither arrival order prematurely tears down a paired session.
    let _ = writer_task.await;
    conn_cancel.cancel();
    let _ = reader_task.await;
}

fn spawn_ws_io_tasks(
    socket: WebSocket,
    inbound_tx: WsInboundSender,
    mut outbound_rx: tokio::sync::mpsc::Receiver<cinder_proto::WsOutboundFrame>,
    frame_limit: WsFrameLimitSwitch,
    conn_cancel: CancellationToken,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let (mut ws_sink, mut ws_stream) = socket.split();

    let abort_outbound = frame_limit.outbound_abort_token().clone();
    let eof_token = frame_limit.eof_token().clone();
    let reader_cancel = conn_cancel.clone();
    let reader_abort = abort_outbound.clone();
    let reader_task = tokio::spawn(async move {
        loop {
            let next_msg = tokio::select! {
                biased;
                () = reader_cancel.cancelled() => break,
                () = reader_abort.cancelled() => break,
                msg = ws_stream.next() => msg,
            };
            let Some(msg_res) = next_msg else {
                break;
            };
            match msg_res {
                Ok(Message::Binary(data)) => {
                    let max_len = frame_limit.max_frame_bytes();
                    if data.len() > max_len {
                        warn!(
                            len = data.len(),
                            max_len, "closing WebSocket: binary frame exceeds active stage limit"
                        );
                        let _ = inbound_tx
                            .send_error(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("binary frame {} exceeds max {max_len}", data.len()),
                            ))
                            .await;
                        break;
                    }
                    // Audit #10: Enforce 24 MiB inbound byte budget with cancel-aware wait.
                    if !inbound_tx.send_payload(data, &reader_cancel).await {
                        break;
                    }
                }
                Ok(Message::Text(_)) => {
                    warn!("closing WebSocket: forbidden text frame received");
                    let _ = inbound_tx
                        .send_error(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WebSocket text frames are forbidden",
                        ))
                        .await;
                    break;
                }
                Ok(Message::Close(_)) => break,
                Ok(Message::Ping(_) | Message::Pong(_)) => {}
                Err(err) => {
                    let _ = inbound_tx
                        .send_error(io::Error::other(format!("websocket read error: {err}")))
                        .await;
                    break;
                }
            }
        }
    });

    let writer_cancel = conn_cancel;
    let writer_task = tokio::spawn(async move {
        let mut force_aborted = false;
        let mut eof_deadline: Option<tokio::time::Instant> = None;

        'writer: loop {
            if eof_deadline.is_none() && eof_token.is_cancelled() {
                eof_deadline = Some(tokio::time::Instant::now() + WS_EOF_DRAIN_TIMEOUT);
            }

            // Audit #07 / re-audit P1-03 & P2-06: Immediately abort queued outbound writes when
            // Kick, revocation, idle timeout, or I/O error triggers `abort_outbound`, and enforce
            // a bounded drain deadline once clean EOF (`eof_token`) arrives so a stalled WS peer
            // cannot pin `writer_task` or byte permits indefinitely.
            let next_frame = match eof_deadline {
                Some(deadline) => {
                    tokio::select! {
                        biased;
                        () = writer_cancel.cancelled() => {
                            force_aborted = true;
                            break 'writer;
                        }
                        () = abort_outbound.cancelled() => {
                            force_aborted = true;
                            break 'writer;
                        }
                        () = tokio::time::sleep_until(deadline) => {
                            force_aborted = true;
                            break 'writer;
                        }
                        frame = outbound_rx.recv() => frame,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        () = writer_cancel.cancelled() => {
                            force_aborted = true;
                            break 'writer;
                        }
                        () = abort_outbound.cancelled() => {
                            force_aborted = true;
                            break 'writer;
                        }
                        () = eof_token.cancelled() => {
                            eof_deadline = Some(tokio::time::Instant::now() + WS_EOF_DRAIN_TIMEOUT);
                            continue 'writer;
                        }
                        frame = outbound_rx.recv() => frame,
                    }
                }
            };
            let Some(frame) = next_frame else {
                break 'writer;
            };

            let send_fut = ws_sink.send(Message::Binary(frame.payload));
            tokio::pin!(send_fut);
            let send_res = loop {
                if eof_deadline.is_none() && eof_token.is_cancelled() {
                    eof_deadline = Some(tokio::time::Instant::now() + WS_EOF_DRAIN_TIMEOUT);
                }
                match eof_deadline {
                    Some(deadline) => {
                        tokio::select! {
                            biased;
                            () = writer_cancel.cancelled() => {
                                force_aborted = true;
                                break 'writer;
                            }
                            () = abort_outbound.cancelled() => {
                                force_aborted = true;
                                break 'writer;
                            }
                            () = tokio::time::sleep_until(deadline) => {
                                force_aborted = true;
                                break 'writer;
                            }
                            res = &mut send_fut => break res,
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            () = writer_cancel.cancelled() => {
                                force_aborted = true;
                                break 'writer;
                            }
                            () = abort_outbound.cancelled() => {
                                force_aborted = true;
                                break 'writer;
                            }
                            () = eof_token.cancelled() => {
                                eof_deadline = Some(tokio::time::Instant::now() + WS_EOF_DRAIN_TIMEOUT);
                            }
                            res = &mut send_fut => break res,
                        }
                    }
                }
            };
            // Explicitly hold `_permit` until `ws_sink.send` completes (Stage 4 budget).
            drop(frame._permit);
            if send_res.is_err() {
                force_aborted = true;
                break 'writer;
            }
        }

        // Re-audit P1-03: On forced abort (Kick, revocation, shutdown, EOF drain timeout, or write
        // error), drop `ws_sink` WITHOUT calling `send(Close)` / `close()`, because tungstenite's
        // close path flushes pending buffered application frames first.
        if force_aborted || writer_cancel.is_cancelled() || abort_outbound.is_cancelled() {
            drop(ws_sink);
        } else {
            let now = tokio::time::Instant::now();
            let close_deadline = match eof_deadline {
                Some(deadline) => deadline.min(now + WS_CLOSE_FLUSH_TIMEOUT),
                None => now + WS_CLOSE_FLUSH_TIMEOUT,
            };
            if close_deadline > now
                && tokio::time::timeout_at(close_deadline, ws_sink.send(Message::Close(None)))
                    .await
                    .is_ok()
            {
                let _ = tokio::time::timeout_at(close_deadline, ws_sink.close()).await;
            }
            drop(ws_sink);
        }
        // Drain any residual queued frames so all byte semaphore permits return immediately.
        outbound_rx.close();
        while outbound_rx.try_recv().is_ok() {}
    });

    (reader_task, writer_task)
}
