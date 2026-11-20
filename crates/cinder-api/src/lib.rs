#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod client_api;
pub mod error;
pub mod extract;
pub mod server;

pub use error::ApiError;
pub use server::{ApiServer, ApiState, build_router};
