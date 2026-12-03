pub mod address_books;
pub mod admin;
pub mod audits;
pub mod devices;
pub mod groups;
pub mod oidc;
pub mod pruner;
pub mod settings;
pub mod totp;
pub mod users;

use crate::error::StoreError;
use crate::models::{CanaryCheckStatus, WalCheckpointReport};
use cinder_core::{
    CoreError, CryptoEnvelope, PeerBinding, PeerRecord, PeerStore, RegisterPkOutcome,
    from_unix_timestamp_millis, to_unix_timestamp_millis, try_from_unix_timestamp_millis,
};
use sqlx::SqlitePool;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use time::OffsetDateTime;
use tracing::info;

const MASTER_KEY_CANARY_KEY: &str = "security.master_key_canary";
const MASTER_KEY_CANARY_PLAINTEXT: &[u8] = b"cinderdesk-master-key-check-v1";
pub(crate) const DEVICE_IDENTITY_VERSION_KEY: &str = "authz.device_identity_version";
pub(crate) const BOOTSTRAP_ADMIN_COMPLETED_KEY: &str = "auth.bootstrap_admin_completed";

/// Exact SHA-384 digest of the pre-v0.1 M2 (`56679d0`) `0003_m2_audit_hardening.sql`.
/// Recognized explicitly in `SqliteStore::migrate()` so existing M2 databases upgrade
/// cleanly to the MAC-preserving 0003 while any unknown/tampered checksum is still rejected.
const LEGACY_M2_0003_CHECKSUM: [u8; 48] = [
    0x78, 0x67, 0x11, 0xc8, 0x60, 0x3f, 0xa2, 0x66, 0x11, 0xf1, 0x18, 0x3c, 0x6b, 0x7a, 0x69, 0xfb,
    0x4f, 0xd9, 0x6c, 0x70, 0xf3, 0x53, 0x0e, 0x3a, 0x8c, 0x07, 0xb5, 0xd3, 0x9b, 0x44, 0xdd, 0xa6,
    0xcb, 0x8f, 0x06, 0x44, 0x45, 0x34, 0x9d, 0x66, 0xa9, 0x1d, 0x4d, 0x37, 0xdb, 0x08, 0x1f, 0x1b,
];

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
    use sqlx::SqlSafeStr;
    Migrator {
        migrations: Cow::Owned(vec![
            Migration::new(
                1,
                Cow::Borrowed("initial_schema"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0001_initial_schema.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                2,
                Cow::Borrowed("m1_audit_hardening"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0002_m1_audit_hardening.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                3,
                Cow::Borrowed("m2_audit_hardening"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0003_m2_audit_hardening.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                4,
                Cow::Borrowed("m3_binding_version"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0004_m3_binding_version.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                5,
                Cow::Borrowed("p2_security_and_auth"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0005_p2_security_and_auth.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                6,
                Cow::Borrowed("oidc_token_auth_method"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0006_oidc_token_auth_method.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                7,
                Cow::Borrowed("p3_recovery_hashes_and_webclient_tokens"),
                MigrationType::Simple,
                include_str!(
                    "../../../../migrations/sqlite/0007_p3_recovery_hashes_and_webclient_tokens.sql"
                )
                .into_sql_str(),
                false,
            ),
            Migration::new(
                8,
                Cow::Borrowed("v1_performance_indexes"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0008_v1_performance_indexes.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                9,
                Cow::Borrowed("webclient_saved_passwords"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0009_webclient_saved_passwords.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                10,
                Cow::Borrowed("seal_stale_audit_rows"),
                MigrationType::Simple,
                include_str!("../../../../migrations/sqlite/0010_seal_stale_audit_rows.sql")
                    .into_sql_str(),
                false,
            ),
        ]),
        ..Migrator::DEFAULT
    }
}

/// Explicit epoch-millisecond conversion (SQLite `INTEGER` timestamp contract).
#[must_use]
pub fn dt_to_ms(dt: OffsetDateTime) -> i64 {
    to_unix_timestamp_millis(dt)
}

/// Explicit epoch-millisecond decoding preserving sub-second millisecond precision.
#[must_use]
pub fn ms_to_dt(ms: i64) -> OffsetDateTime {
    from_unix_timestamp_millis(ms)
}

/// Checked SQLite epoch-millisecond decoding that returns a field-scoped diagnostic
/// [`StoreError::CorruptData`] instead of silently substituting 1970 on out-of-range rows (D1).
pub fn try_ms_to_dt(ms: i64, field: &str) -> Result<OffsetDateTime, StoreError> {
    try_from_unix_timestamp_millis(ms).map_err(|err| {
        StoreError::CorruptData(format!("invalid SQLite timestamp in '{field}': {err}"))
    })
}

/// Checked optional SQLite epoch-millisecond decoding (D1).
pub fn try_opt_ms_to_dt(
    ms: Option<i64>,
    field: &str,
) -> Result<Option<OffsetDateTime>, StoreError> {
    ms.map(|v| try_ms_to_dt(v, field)).transpose()
}

#[must_use]
pub fn now_ms() -> i64 {
    dt_to_ms(OffsetDateTime::now_utc())
}

/// Native SQLite storage engine with split read/write pools over WAL mode and
/// explicit `BEGIN IMMEDIATE` write transactions to structurally eliminate
/// `SQLITE_BUSY_SNAPSHOT`.
#[derive(Clone)]
pub struct SqliteStore {
    write_pool: SqlitePool,
    read_pool: SqlitePool,
    envelope: CryptoEnvelope,
    pub(crate) ab_tag_queries: Arc<AtomicU64>,
    pub(crate) ab_tag_rows_fetched: Arc<AtomicU64>,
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
            .pragma("temp_store", "MEMORY")
            .pragma("journal_size_limit", "67108864");

        let write_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(write_opts)
            .await?;

        let read_opts = SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true)
            .pragma("temp_store", "MEMORY");

        let read_pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(read_opts)
            .await?;

        Ok(Self {
            write_pool,
            read_pool,
            envelope,
            ab_tag_queries: Arc::new(AtomicU64::new(0)),
            ab_tag_rows_fetched: Arc::new(AtomicU64::new(0)),
        })
    }

    #[must_use]
    pub fn ab_tag_query_stats(&self) -> (u64, u64) {
        (
            self.ab_tag_queries.load(Ordering::Relaxed),
            self.ab_tag_rows_fetched.load(Ordering::Relaxed),
        )
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        let migrator = sqlite_migrator();
        self.reconcile_legacy_m2_0003_checksum(&migrator).await?;
        migrator.run(&self.write_pool).await?;
        info!("SQLite migrations up to date");
        Ok(())
    }

    /// F02: Upgrades databases that already applied the pre-v0.1 M2 (`56679d0`) version of
    /// migration `0003` (identified strictly by its exact 48-byte SHA-384 digest) to the
    /// MAC-preserving `0003` digest, while leaving any unknown/tampered checksum untouched
    /// so `sqlx::Migrator` rejects it with `VersionMismatch(3)`.
    async fn reconcile_legacy_m2_0003_checksum(
        &self,
        migrator: &Migrator,
    ) -> Result<(), StoreError> {
        let Some(new_m3) = migrator.migrations.iter().find(|m| m.version == 3) else {
            return Ok(());
        };
        let mut tx = self.begin_write().await?;
        let has_table: Option<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
        )
        .fetch_optional(&mut *tx)
        .await?;
        if has_table.is_none() {
            tx.rollback().await?;
            return Ok(());
        }

        let applied: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT checksum FROM _sqlx_migrations WHERE version = 3 AND success = 1",
        )
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((stored_checksum,)) = applied
            && stored_checksum.as_slice() == LEGACY_M2_0003_CHECKSUM.as_slice()
        {
            // Backfill any remaining JSON MAC into mac_address (idempotent no-op if already scrubbed).
            sqlx::query(
                "UPDATE devices
                 SET mac_address = json_extract(info_json, '$.mac')
                 WHERE (mac_address IS NULL OR TRIM(mac_address) = '')
                   AND info_json IS NOT NULL
                   AND json_valid(info_json)
                   AND json_type(info_json) = 'object'
                   AND json_type(info_json, '$.mac') = 'text'
                   AND TRIM(json_extract(info_json, '$.mac')) != ''",
            )
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE _sqlx_migrations
                 SET checksum = ?
                 WHERE version = 3 AND checksum = ?",
            )
            .bind(new_m3.checksum.as_ref())
            .bind(LEGACY_M2_0003_CHECKSUM.as_slice())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            info!("reconciled legacy pre-v0.1 M2 migration 0003 checksum to MAC-preserving 0003");
        } else {
            tx.rollback().await?;
        }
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
        self.wal_checkpoint_truncate_bounded(Duration::from_millis(500))
            .await
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` with an explicit bounded SQLite `busy_timeout`
    /// on the write connection so a long-running reader holding WAL frames cannot block the
    /// single write connection for 5s and starve `pool.close()` during shutdown (#8).
    pub async fn wal_checkpoint_truncate_bounded(
        &self,
        busy_timeout: Duration,
    ) -> Result<WalCheckpointReport, StoreError> {
        let mut conn = self.write_pool.acquire().await?;
        let ms = busy_timeout.as_millis().clamp(1, 5_000) as u64;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("PRAGMA busy_timeout = {ms}")))
            .execute(&mut *conn)
            .await;
        let res: Result<(i64, i64, i64), sqlx::Error> =
            sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
                .fetch_one(&mut *conn)
                .await;
        let _ = sqlx::query("PRAGMA busy_timeout = 5000")
            .execute(&mut *conn)
            .await;
        let (busy, log_frames, checkpointed_frames) = res?;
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

    async fn register_peer_pk_with_binding(
        &self,
        record: PeerRecord,
    ) -> Result<(RegisterPkOutcome, Option<PeerBinding>), CoreError> {
        self.register_peer_pk_atomic_bound(record)
            .await
            .map_err(|e| CoreError::Store(e.to_string()))
    }
}
