use axum::Router;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use cinder_core::MetricsConfig;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::net::SocketAddr;
use std::sync::OnceLock;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;

static PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Installs the global Prometheus `metrics` recorder idempotently (safe to call from tests or `serve`).
pub fn install_prometheus_recorder() -> Result<PrometheusHandle, String> {
    if let Some(existing) = PROMETHEUS_HANDLE.get() {
        return Ok(existing.clone());
    }
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .map_err(|e| format!("failed to install Prometheus metrics recorder: {e}"))?;
    let _ = PROMETHEUS_HANDLE.set(handle.clone());
    Ok(handle)
}

#[derive(Clone)]
struct MetricsState {
    handle: PrometheusHandle,
    bearer_token: Option<String>,
}

pub fn build_metrics_router(handle: PrometheusHandle, bearer_token: Option<String>) -> Router {
    let state = MetricsState {
        handle,
        bearer_token,
    };
    Router::new()
        .route("/metrics", get(serve_metrics))
        .with_state(state)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // P3-04: Compare fixed-length SHA-256 digests so secret length is never leaked by timing.
    let ha = cinder_core::hash_token_sha256(&String::from_utf8_lossy(a));
    let hb = cinder_core::hash_token_sha256(&String::from_utf8_lossy(b));
    let mut diff = 0u8;
    for (&x, &y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

async fn serve_metrics(State(state): State<MetricsState>, headers: HeaderMap) -> Response {
    if let Some(expected) = state.bearer_token.as_deref()
        && !expected.is_empty()
    {
        let presented = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        if !constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        }
    }

    let body = state.handle.render();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

/// Dedicated internal HTTP listener serving Prometheus `/metrics` on `127.0.0.1:9090` by default.
pub struct MetricsServer {
    listener: TcpListener,
    router: Router,
}

impl MetricsServer {
    pub async fn bind(
        config: &MetricsConfig,
        handle: PrometheusHandle,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind(config.bind_addr()).await?;
        let local_addr = listener.local_addr()?;
        info!(%local_addr, "cinder-metrics listening on internal HTTP (/metrics)");
        let router = build_metrics_router(handle, config.bearer_token.clone());
        Ok(Self { listener, router })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.listener.local_addr()
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<(), std::io::Error> {
        axum::serve(self.listener, self.router)
            .with_graceful_shutdown(async move {
                shutdown.cancelled().await;
                info!("cinder-metrics stopping internal HTTP listener");
            })
            .await
    }
}
