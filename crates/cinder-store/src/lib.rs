#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

macro_rules! sql_user_cols {
    () => {
        "id, username, email, display_name, password_hash, role, is_active, totp_enabled, \
         must_change_password, password_changed_at, totp_last_used_step, mfa_failed_attempts, \
         mfa_locked_until, token_version, note, last_login_at, created_at, updated_at"
    };
}

pub mod admission;
pub mod audit_export;
pub mod error;
pub mod models;
pub mod pagination;
pub mod postgres;
pub(crate) mod recovery_hash;
pub mod sqlite;
pub mod store;

pub use admission::PolicyAdmissionHook;
pub use error::StoreError;
pub use models::*;
pub use pagination::{SqlPagination, resolve_pagination};
pub use postgres::{PG_LEADER_LOCK_KEY, PgLeaderLock, PgLockMonitorOutcome, PgStore};
pub use sqlite::SqliteStore;
pub use store::Store;
