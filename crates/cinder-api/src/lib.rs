#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod admin_api;
pub mod client_api;
pub mod client_releases;
pub mod error;
pub mod extract;
pub mod metrics_server;
pub mod oidc_client;
pub mod rate_limit;
pub mod server;
pub mod spa;
pub mod sse_coalesce;
pub mod webclient;

pub use error::ApiError;
pub use metrics_server::{MetricsServer, build_metrics_router, install_prometheus_recorder};
pub use oidc_client::{
    BoxFuture, OidcClient, OidcClientError, OidcTokenResponse, OidcTransport, OidcTransportError,
};
pub use server::{ApiServer, ApiState, SseTicket, apply_no_store_headers, build_router};
pub use webclient::WebClientTicketStore;
