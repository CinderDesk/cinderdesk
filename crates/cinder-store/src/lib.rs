#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod error;
pub mod models;
pub mod pagination;
pub mod postgres;
pub mod sqlite;
pub mod store;

pub use error::StoreError;
pub use models::*;
pub use pagination::{SqlPagination, resolve_pagination};
pub use postgres::{PG_LEADER_LOCK_KEY, PgLeaderLock, PgLockMonitorOutcome, PgStore};
pub use sqlite::SqliteStore;
pub use store::Store;
