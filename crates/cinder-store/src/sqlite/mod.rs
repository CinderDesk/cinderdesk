pub mod address_books;
pub mod audits;
pub mod devices;
pub mod users;

use crate::error::StoreError;
use crate::models::WalCheckpointReport;
use chrono::{DateTime, Utc};
use cinder_core::{CoreError, CryptoEnvelope, PeerRecord, PeerStore};
use sqlx::SqlitePool;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use std::borrow::Cow;
use std::path::Path;
use std::time::Duration;
use tracing::info;

fn sqlite_migrator() -> Migrator {
    Migrator {
        migrations: Cow::Owned(vec![Migration::new(
            1,
            Cow::Borrowed("initial_schema"),
            MigrationType::Simple,
            Cow::Borrowed(include_str!(
                "../../../../migrations/sqlite/0001_initial_schema.sql"
            )),
            false,
        )]),
        ..Migrator::DEFAULT
    }
}

/// Explicit epoch-millisecond conversion (SQLite `INTEGER` timestamp contract).
#[must_use]
pub fn dt_to_ms(dt: DateTime<Utc>) -> i64 {
    dt.timestamp_millis()
}

/// Explicit epoch-millisecond decoding preserving sub-second millisecond precision.
#[must_use]
pub fn ms_to_dt(ms: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::UNIX_EPOCH)
}

#[must_use]
pub fn now_ms() -> i64 {
    dt_to_ms(Utc::now())
}

/// Native SQLite storage engine with split read/write pools over WAL mode and
/// explicit `BEGIN IMMEDIATE` write transactions to structurally eliminate
/// `SQLITE_BUSY_SNAPSHOT`.
#[derive(Clone)]
pub struct SqliteStore {
    write_pool: SqlitePool,
    read_pool: SqlitePool,
    envelope: CryptoEnvelope,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

impl SqliteStore {
    /// Opens a SQLite database file with split `write_pool(max=1)` and `read_pool(max=4, read_only=true)`.
    pub async fn connect_file(
        db_path: &Path,
        envelope: CryptoEnvelope,
    ) -> Result<Self, StoreError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let write_opts = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true)
            .pragma("temp_store", "MEMORY");

        let write_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(write_opts)
            .await?;

        let read_opts = SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);

        let read_pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(read_opts)
            .await?;

        Ok(Self {
            write_pool,
            read_pool,
            envelope,
        })
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlite_migrator().run(&self.write_pool).await?;
        info!("SQLite migrations up to date");
        Ok(())
    }

    /// Starts an immediate write transaction (`BEGIN IMMEDIATE`) on the single-writer pool,
    /// preventing mid-transaction lock upgrade deadlocks (`SQLITE_BUSY_SNAPSHOT`).
    pub async fn begin_write(&self) -> Result<sqlx::Transaction<'_, sqlx::Sqlite>, StoreError> {
        let tx = self.write_pool.begin_with("BEGIN IMMEDIATE").await?;
        Ok(tx)
    }

    #[must_use]
    pub fn read_pool(&self) -> &SqlitePool {
        &self.read_pool
    }

    #[must_use]
    pub fn write_pool(&self) -> &SqlitePool {
        &self.write_pool
    }

    #[must_use]
    pub fn envelope(&self) -> &CryptoEnvelope {
        &self.envelope
    }

    pub async fn health_check(&self) -> Result<(), StoreError> {
        let _: (i64,) = sqlx::query_as("SELECT 1")
            .fetch_one(&self.read_pool)
            .await?;
        Ok(())
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` during Phase B shutdown and returns
    /// `(busy, log_frames, checkpointed_frames)` so callers can log partial/busy
    /// checkpoints separately from committed transaction durability.
    pub async fn wal_checkpoint_truncate(&self) -> Result<WalCheckpointReport, StoreError> {
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
                .fetch_one(&self.write_pool)
                .await?;
        Ok(WalCheckpointReport {
            busy,
            log_frames,
            checkpointed_frames,
        })
    }

    pub async fn close(&self) {
        self.read_pool.close().await;
        self.write_pool.close().await;
    }
}

pub(crate) fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            db_err.is_unique_violation()
                || db_err.code().as_deref() == Some("2067")
                || db_err.code().as_deref() == Some("1555")
        }
        _ => false,
    }
}

impl PeerStore for SqliteStore {
    async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>, CoreError> {
        self.get_peer_record(peer_id)
            .await
            .map_err(|e| CoreError::Store(e.to_string()))
    }

    async fn upsert_peer(&self, record: PeerRecord) -> Result<(), CoreError> {
        self.upsert_peer_record(record)
            .await
            .map_err(|e| CoreError::Store(e.to_string()))
    }
}
