pub mod address_books;
pub mod admin;
pub mod audits;
pub mod devices;
pub mod users;

use crate::error::StoreError;
use crate::models::{CanaryCheckStatus, WalCheckpointReport};
use chrono::{DateTime, Utc};
use cinder_core::{CoreError, CryptoEnvelope, PeerRecord, PeerStore, RegisterPkOutcome};
use sqlx::SqlitePool;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use std::borrow::Cow;
use std::path::Path;
use std::time::Duration;
use tracing::info;

const MASTER_KEY_CANARY_KEY: &str = "security.master_key_canary";
const MASTER_KEY_CANARY_PLAINTEXT: &[u8] = b"cinderdesk-master-key-check-v1";
pub(crate) const DEVICE_IDENTITY_VERSION_KEY: &str = "authz.device_identity_version";

pub(crate) async fn bump_device_identity_version_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    now: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO system_settings (key, value_json, updated_at)
         VALUES (?, '1', ?)
         ON CONFLICT (key) DO UPDATE SET
             value_json = CAST(COALESCE(CAST(system_settings.value_json AS INTEGER), 0) + 1 AS TEXT),
             updated_at = excluded.updated_at",
    )
    .bind(DEVICE_IDENTITY_VERSION_KEY)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn sqlite_migrator() -> Migrator {
    Migrator {
        migrations: Cow::Owned(vec![
            Migration::new(
                1,
                Cow::Borrowed("initial_schema"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!(
                    "../../../../migrations/sqlite/0001_initial_schema.sql"
                )),
                false,
            ),
            Migration::new(
                2,
                Cow::Borrowed("m1_audit_hardening"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!(
                    "../../../../migrations/sqlite/0002_m1_audit_hardening.sql"
                )),
                false,
            ),
            Migration::new(
                3,
                Cow::Borrowed("m2_audit_hardening"),
                MigrationType::Simple,
                Cow::Borrowed(include_str!(
                    "../../../../migrations/sqlite/0003_m2_audit_hardening.sql"
                )),
                false,
            ),
        ]),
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

    fn verify_canary_raw_json(envelope: &CryptoEnvelope, raw_json: &str) -> Result<(), StoreError> {
        let parsed: serde_json::Value = serde_json::from_str(raw_json)
            .map_err(|e| StoreError::Crypto(format!("invalid master key canary JSON: {e}")))?;
        let enc = parsed
            .get("ct")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                StoreError::Crypto("missing ciphertext in master key canary".to_owned())
            })?;
        let pt = envelope
            .decrypt("system_settings", MASTER_KEY_CANARY_KEY, "value_json", enc)
            .map_err(|e| {
                StoreError::Crypto(format!(
                    "master key does not match existing database canary: {e}"
                ))
            })?;
        if pt.as_slice() != MASTER_KEY_CANARY_PLAINTEXT {
            return Err(StoreError::Crypto(
                "master key canary verification failed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies that the active `MasterKey` matches the database's encrypted canary (F06, N01).
    ///
    /// - If `security.master_key_canary` exists in `system_settings`, decrypts and checks it;
    ///   returns `Err(StoreError::Crypto)` immediately on mismatch or NULL value to prevent mixed-key corruption.
    /// - If no canary exists yet (fresh DB or upgrade from pre-canary M1 DB), validates any
    ///   existing encrypted `address_book_peers.password_enc` rows before initializing the canary.
    pub async fn verify_or_init_master_key_canary(&self) -> Result<(), StoreError> {
        let mut tx = self.begin_write().await?;
        let existing: Option<(Option<String>,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = ?")
                .bind(MASTER_KEY_CANARY_KEY)
                .fetch_optional(&mut *tx)
                .await?;

        match existing {
            Some((Some(raw_json),)) => {
                Self::verify_canary_raw_json(&self.envelope, &raw_json)?;
                tx.commit().await?;
                return Ok(());
            }
            Some((None,)) => {
                tx.rollback().await?;
                return Err(StoreError::Crypto(
                    "master key canary row exists with NULL value_json".to_owned(),
                ));
            }
            None => {}
        }

        // Pre-canary DB upgrade safety check: verify any existing encrypted peer passwords first.
        let sample_peer: Option<(String, String)> = sqlx::query_as(
            "SELECT id, password_enc FROM address_book_peers
             WHERE password_enc IS NOT NULL AND password_enc != ''
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((row_id, enc)) = sample_peer {
            self.envelope
                .decrypt("address_book_peers", &row_id, "password_enc", &enc)
                .map_err(|e| {
                    StoreError::Crypto(format!(
                        "master key cannot decrypt existing address book credentials: {e}"
                    ))
                })?;
        }

        let canary_enc = self.envelope.encrypt(
            "system_settings",
            MASTER_KEY_CANARY_KEY,
            "value_json",
            MASTER_KEY_CANARY_PLAINTEXT,
        )?;
        let canary_json = serde_json::json!({ "v": 1, "ct": canary_enc }).to_string();
        let now = now_ms();
        sqlx::query("INSERT INTO system_settings (key, value_json, updated_at) VALUES (?, ?, ?)")
            .bind(MASTER_KEY_CANARY_KEY)
            .bind(&canary_json)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_device_identity_version(&self) -> Result<i64, StoreError> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT COALESCE(CAST(value_json AS INTEGER), 0)
             FROM system_settings
             WHERE key = ?",
        )
        .bind(DEVICE_IDENTITY_VERSION_KEY)
        .fetch_optional(&self.read_pool)
        .await?;
        Ok(row.map_or(0, |(v,)| v))
    }

    /// Strictly read-only SQLite health & master-key canary check for `cinderdesk doctor` (N08).
    /// Never creates files, never enables WAL, and never mutates an empty directory.
    pub async fn verify_master_key_canary_readonly(
        db_path: &Path,
        envelope: Option<&CryptoEnvelope>,
    ) -> Result<CanaryCheckStatus, StoreError> {
        if db_path.exists() && !db_path.is_file() {
            return Err(StoreError::Validation(format!(
                "SQLite database path '{}' exists but is not a regular file",
                db_path.display()
            )));
        }
        if !db_path.is_file() {
            return Ok(CanaryCheckStatus::Uninitialized);
        }

        let read_opts = SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(true)
            .create_if_missing(false)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(read_opts)
            .await?;

        let _: (i64,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await?;

        let has_settings: Option<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'system_settings'",
        )
        .fetch_optional(&pool)
        .await?;
        if has_settings.is_none() {
            pool.close().await;
            return Ok(CanaryCheckStatus::Uninitialized);
        }

        let canary_row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = ?")
                .bind(MASTER_KEY_CANARY_KEY)
                .fetch_optional(&pool)
                .await?;

        let result = match canary_row {
            Some((Some(raw_json),)) => match envelope {
                None => Ok(CanaryCheckStatus::MissingMasterKey),
                Some(env) => match Self::verify_canary_raw_json(env, &raw_json) {
                    Ok(()) => Ok(CanaryCheckStatus::Verified),
                    Err(err) => Ok(CanaryCheckStatus::Mismatch(err.to_string())),
                },
            },
            Some((None,)) => Ok(CanaryCheckStatus::Mismatch(
                "master key canary row exists with NULL value_json".to_owned(),
            )),
            None => {
                let has_ab_peers: Option<(String,)> = sqlx::query_as(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'address_book_peers'",
                )
                .fetch_optional(&pool)
                .await?;
                let sample_peer: Option<(String, String)> = if has_ab_peers.is_some() {
                    sqlx::query_as(
                        "SELECT id, password_enc FROM address_book_peers
                         WHERE password_enc IS NOT NULL AND password_enc != ''
                         LIMIT 1",
                    )
                    .fetch_optional(&pool)
                    .await?
                } else {
                    None
                };
                match sample_peer {
                    None => Ok(CanaryCheckStatus::Uninitialized),
                    Some((row_id, enc)) => match envelope {
                        None => Ok(CanaryCheckStatus::MissingMasterKey),
                        Some(env) => {
                            match env.decrypt("address_book_peers", &row_id, "password_enc", &enc) {
                                Ok(_) => Ok(CanaryCheckStatus::Verified),
                                Err(err) => Ok(CanaryCheckStatus::Mismatch(format!(
                                    "master key cannot decrypt existing address book credentials: {err}"
                                ))),
                            }
                        }
                    },
                }
            }
        };

        pool.close().await;
        result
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

    async fn register_peer_pk(&self, record: PeerRecord) -> Result<RegisterPkOutcome, CoreError> {
        self.register_peer_pk_atomic(record)
            .await
            .map_err(|e| CoreError::Store(e.to_string()))
    }
}
