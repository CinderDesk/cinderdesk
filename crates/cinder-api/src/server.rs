use crate::admin_api::admin_api_router;
use crate::client_api::client_api_router;
use crate::error::ApiError;
use crate::spa::serve_spa;
use crate::sse_coalesce::SseEventCoalescer;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use cinder_core::{
    AdminJwtSigner, ApiConfig, Authorizer, DefaultAuthorizer, Role, RuntimeHub, ServerSetupInfo,
};
use cinder_store::Store;
use dashmap::DashMap;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SseTicket {
    pub user_id: String,
    pub role: Role,
    pub token_version: i64,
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
    pub sse_coalescer: Arc<SseEventCoalescer>,
    pub presence_ttl: Duration,
    pub setup_info: ServerSetupInfo,
    pub shutdown: CancellationToken,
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
        Self {
            config,
            store,
            hub,
            jwt_signer,
            authorizer: Arc::new(DefaultAuthorizer),
            sse_tickets: Arc::new(DashMap::new()),
            sse_coalescer: Arc::new(SseEventCoalescer::new()),
            presence_ttl,
            setup_info,
            shutdown,
        }
    }
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .nest("/api", client_api_router())
        .nest("/admin/api", admin_api_router())
        .fallback(serve_spa)
        .layer(middleware::from_fn(record_http_metrics))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn record_http_metrics(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    let surface = if path.starts_with("/admin/api") {
        "admin_api"
    } else if path.starts_with("/api") {
        "client_api"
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
        axum::serve(self.listener, make_svc)
            .with_graceful_shutdown(async move {
                shutdown.cancelled().await;
                info!("cinder-api stopping HTTP listener");
            })
            .await
    }
}

pub(crate) async fn api_not_found() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "Not found" })))
}
