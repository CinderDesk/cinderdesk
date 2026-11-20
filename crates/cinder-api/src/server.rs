use crate::client_api::client_api_router;
use crate::error::ApiError;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use cinder_core::{ApiConfig, RuntimeHub};
use cinder_store::SqliteStore;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct ApiState {
    pub config: ApiConfig,
    pub store: SqliteStore,
    pub hub: Arc<RuntimeHub>,
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .nest("/api", client_api_router())
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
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
    pub async fn bind(
        config: ApiConfig,
        store: SqliteStore,
        hub: Arc<RuntimeHub>,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind(config.bind_addr()).await?;
        let local_addr = listener.local_addr()?;
        info!(%local_addr, "cinder-api listening on HTTP");
        let router = build_router(ApiState { config, store, hub });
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
