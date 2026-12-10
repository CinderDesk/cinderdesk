use crate::admin_api::admin_api_router;
use crate::client_api::client_api_router;
use crate::client_releases::ClientReleaseManifestCache;
use crate::error::ApiError;
use crate::oidc_client::{OidcClient, OidcTransport};
use crate::rate_limit::{FixedWindowRateLimiter, PasswordLoginRateLimiter};
use crate::spa::serve_spa;
use crate::sse_coalesce::SseEventCoalescer;
use crate::webclient::{WebClientTicketStore, ws_relay_upgrade, ws_signal_upgrade};
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, HeaderValue, PRAGMA};
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use cinder_core::{
    AdminJwtSigner, ApiConfig, Authorizer, DefaultAuthorizer, Role, RuntimeHub, ServerSetupInfo,
    WsTransportBridge,
};
use cinder_store::{AUDIT_EXPORT_MAX_BYTES, AUDIT_EXPORT_MAX_ROWS, Store};
use dashmap::DashMap;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CONCURRENT_AUDIT_EXPORTS: usize = 4;

#[derive(Debug, Clone)]
pub struct SseTicket {
    pub user_id: String,
    pub role: Role,
    pub token_version: i64,
    pub oid: Option<String>,
    pub fid: Option<String>,
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct ApiState {
    pub config: ApiConfig,
    pub store: Store,
    pub hub: Arc<RuntimeHub>,
    pub jwt_signer: AdminJwtSigner,
    pub authorizer: Arc<dyn Authorizer>,
    pub sse_tickets: Arc<DashMap<String, SseTicket>>,
    pub sse_user_counts: Arc<DashMap<String, usize>>,
    pub sse_coalescer: Arc<SseEventCoalescer>,
    pub oidc_client: Arc<OidcClient>,
    pub presence_ttl: Duration,
    pub setup_info: ServerSetupInfo,
    pub shutdown: CancellationToken,
    /// Interval for active DB revalidation on idle SSE streams (default: 15s).
    pub sse_revalidation_interval: Duration,
    /// Timeout for a single SSE DB revalidation query before fail-closed disconnect (default: 2s).
    pub sse_revalidation_timeout: Duration,
    /// Minimum gap between business-frame DB revalidations on active SSE streams (default: 1s).
    pub sse_revalidation_min_gap: Duration,
    /// Concurrency semaphore bounding simultaneous audit snapshot exports (default: 4).
    pub audit_export_semaphore: Arc<Semaphore>,
    /// Maximum audit export body size in bytes before aborting with 413 (default: 32 MiB).
    pub audit_export_max_bytes: usize,
    /// Maximum audit export row count before aborting with 413 (default: 50,000).
    pub audit_export_max_rows: usize,
    /// Per-IP rate limiter for anonymous `/api/audit/alarm` ingestion (N06).
    pub alarm_rate_limiter: Arc<FixedWindowRateLimiter>,
    /// Per-IP rate limiter for unauthenticated client telemetry/audit/OIDC endpoints (P1-16).
    pub unauth_client_rate_limiter: Arc<FixedWindowRateLimiter>,
    /// Per-account exponential backoff & per-IP failure limiter for password logins (N08).
    pub login_rate_limiter: Arc<PasswordLoginRateLimiter>,
    /// Bounded single-use WebSocket ticket store & per-IP unpaired handshake limiter (P3-2).
    pub webclient_tickets: Arc<WebClientTicketStore>,
    /// In-memory TTL cache for external RustDesk client release manifests (`latest.json`).
    pub release_manifest_cache: Arc<ClientReleaseManifestCache>,
    /// Optional zero-cycle bridge into live `SignalState` and `RelayState` for `/ws/id` & `/ws/relay`.
    pub ws_bridge: Option<Arc<dyn WsTransportBridge>>,
}

impl ApiState {
    #[must_use]
    pub fn new(
        config: ApiConfig,
        store: Store,
        hub: Arc<RuntimeHub>,
        jwt_signer: AdminJwtSigner,
        presence_ttl: Duration,
        setup_info: ServerSetupInfo,
        shutdown: CancellationToken,
    ) -> Self {
        hub.init_stun_settings_if_unset(cinder_core::StunSettingsConfig {
            mode: setup_info.stun_mode,
            ice_servers: setup_info.stun_servers.clone(),
        });
        if hub.public_web_url().is_none() && config.public_web_url.is_some() {
            hub.set_public_web_url(config.public_web_url.clone());
        }
        let oidc_client = Arc::new(OidcClient::new_default_or_unavailable(
            config.oidc_allow_private_hosts.clone(),
        ));
        let release_manifest_cache = Arc::new(ClientReleaseManifestCache::new(
            config.oidc_allow_private_hosts.clone(),
        ));
        Self {
            config,
            store,
            hub,
            jwt_signer,
            authorizer: Arc::new(DefaultAuthorizer),
            sse_tickets: Arc::new(DashMap::new()),
            sse_user_counts: Arc::new(DashMap::new()),
            sse_coalescer: Arc::new(SseEventCoalescer::new()),
            oidc_client,
            presence_ttl,
            setup_info,
            shutdown,
            sse_revalidation_interval: Duration::from_secs(15),
            sse_revalidation_timeout: Duration::from_secs(2),
            sse_revalidation_min_gap: Duration::from_secs(1),
            audit_export_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_AUDIT_EXPORTS)),
            audit_export_max_bytes: AUDIT_EXPORT_MAX_BYTES,
            audit_export_max_rows: AUDIT_EXPORT_MAX_ROWS,
            alarm_rate_limiter: Arc::new(FixedWindowRateLimiter::new(30, Duration::from_secs(60))),
            unauth_client_rate_limiter: Arc::new(FixedWindowRateLimiter::new(
                600,
                Duration::from_secs(60),
            )),
            login_rate_limiter: Arc::new(PasswordLoginRateLimiter::default()),
            webclient_tickets: Arc::new(WebClientTicketStore::new()),
            release_manifest_cache,
            ws_bridge: None,
        }
    }

    #[must_use]
    pub fn with_ws_bridge(mut self, bridge: Arc<dyn WsTransportBridge>) -> Self {
        self.ws_bridge = Some(bridge);
        self
    }

    #[must_use]
    pub fn with_oidc_transport(mut self, transport: Arc<dyn OidcTransport>) -> Self {
        self.oidc_client = Arc::new(OidcClient::with_transport(transport));
        self
    }

    #[must_use]
    pub fn with_audit_export_limits(mut self, max_bytes: usize, max_rows: usize) -> Self {
        self.audit_export_max_bytes = max_bytes;
        self.audit_export_max_rows = max_rows;
        self
    }

    #[must_use]
    pub fn with_alarm_rate_limit(mut self, max_requests: u32, window: Duration) -> Self {
        self.alarm_rate_limiter = Arc::new(FixedWindowRateLimiter::new(max_requests, window));
        self
    }

    #[must_use]
    pub fn with_login_rate_limiter(mut self, limiter: PasswordLoginRateLimiter) -> Self {
        self.login_rate_limiter = Arc::new(limiter);
        self
    }
}

pub fn apply_no_store_headers(resp: &mut Response) {
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

async fn apply_admin_no_store(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    // P2-08: Guarantee `Cache-Control: no-store` on every `/admin/api/*` response by construction
    // (skipping SSE streams which set their own `no-cache` header).
    if !resp.headers().contains_key(CACHE_CONTROL) {
        apply_no_store_headers(&mut resp);
    }
    resp
}

pub fn build_router(state: ApiState) -> Router {
    let trace_layer = TraceLayer::new_for_http().make_span_with(|request: &Request<Body>| {
        tracing::info_span!(
            "http_request",
            method = %request.method(),
            path = %request.uri().path(),
            version = ?request.version(),
        )
    });
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/ws/id", get(ws_signal_upgrade))
        .route("/ws/relay", get(ws_relay_upgrade))
        .nest("/api", client_api_router())
        .nest(
            "/admin/api",
            admin_api_router().layer(middleware::from_fn(apply_admin_no_store)),
        )
        .fallback(serve_spa)
        .layer(middleware::from_fn(record_http_metrics))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(trace_layer)
        .with_state(state)
}

async fn record_http_metrics(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    let surface = if path.starts_with("/admin/api") {
        "admin_api"
    } else if path.starts_with("/api") {
        "client_api"
    } else if path.starts_with("/ws/") {
        "webclient_ws"
    } else if path == "/healthz" || path == "/readyz" {
        "health"
    } else {
        "spa"
    };
    let resp = next.run(req).await;
    let status_class = match resp.status().as_u16() {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    };
    metrics::counter!(
        "cinder_http_requests_total",
        "surface" => surface,
        "status" => status_class
    )
    .increment(1);
    resp
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn readyz(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    state
        .store
        .health_check()
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("database not ready: {e}")))?;
    Ok(Json(json!({ "status": "ready" })))
}

pub struct ApiServer {
    listener: TcpListener,
    router: Router,
}

impl ApiServer {
    pub async fn bind(state: ApiState) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind(state.config.bind_addr()).await?;
        let local_addr = listener.local_addr()?;
        info!(%local_addr, "cinder-api listening on HTTP");
        let router = build_router(state);
        Ok(Self { listener, router })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.listener.local_addr()
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<(), std::io::Error> {
        let make_svc = self
            .router
            .into_make_service_with_connect_info::<SocketAddr>();
        let shutdown_signal = shutdown.clone();
        let serve_fut = std::future::IntoFuture::into_future(
            axum::serve(self.listener, make_svc).with_graceful_shutdown(async move {
                shutdown_signal.cancelled().await;
                info!("cinder-api stopping HTTP listener");
            }),
        );
        tokio::pin!(serve_fut);

        // P2-07: Bound post-shutdown HTTP drain to 1750ms so a TCP ZeroWindow slow SSE
        // client can never stall graceful shutdown past the Phase A budget.
        tokio::select! {
            res = &mut serve_fut => res,
            () = shutdown.cancelled() => {
                match tokio::time::timeout(Duration::from_millis(1750), serve_fut).await {
                    Ok(res) => res,
                    Err(_) => {
                        tracing::warn!("cinder-api graceful HTTP drain exceeded 1750ms; forcing close");
                        Ok(())
                    }
                }
            }
        }
    }
}

pub(crate) async fn api_not_found() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "Not found" })))
}
