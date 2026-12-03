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
use crate::models::CanaryCheckStatus;
use cinder_core::{
    CoreError, CryptoEnvelope, PeerBinding, PeerRecord, PeerStore, RegisterPkOutcome,
};
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};
use std::borrow::Cow;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

const MASTER_KEY_CANARY_KEY: &str = "security.master_key_canary";
const MASTER_KEY_CANARY_PLAINTEXT: &[u8] = b"cinderdesk-master-key-check-v1";
pub(crate) const DEVICE_IDENTITY_VERSION_KEY: &str = "authz.device_identity_version";
pub(crate) const BOOTSTRAP_ADMIN_COMPLETED_KEY: &str = "auth.bootstrap_admin_completed";

/// Explicit outcome returned by [`PgLeaderLock::spawn_monitor`] so shutdown orchestration
/// distinguishes confirmed PostgreSQL unlock from prior lock loss, SQL failure, or timeout (#7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgLockMonitorOutcome {
    /// `SELECT pg_advisory_unlock(...)` returned `true` on the dedicated lock session.
    ReleasedCleanly,
    /// Periodic lock heartbeat observed lock loss or connection error before planned release.
    AlreadyLost,
    /// `SELECT pg_advisory_unlock(...)` returned `false` (session no longer held the lock).
    UnlockNotHeld,
    /// `SELECT pg_advisory_unlock(...)` returned a SQL/connection error.
    UnlockSqlError(String),
    /// `SELECT pg_advisory_unlock(...)` timed out before database confirmation.
    UnlockTimedOut,
}

pub(crate) async fn bump_device_identity_version_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    now: OffsetDateTime,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO system_settings (key, value_json, updated_at)
         VALUES ($1, '1'::jsonb, $2)
         ON CONFLICT (key) DO UPDATE SET
             value_json = to_jsonb(COALESCE((system_settings.value_json #>> '{}')::bigint, 0) + 1),
             updated_at = EXCLUDED.updated_at",
    )
    .bind(DEVICE_IDENTITY_VERSION_KEY)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Deterministic 64-bit PostgreSQL session advisory lock key (`"CINDER\0\x01"`),
/// split into `(class_id: i32, obj_id: i32)` for PostgreSQL's kernel-segregated two-argument
/// advisory lock keyspace (`objsubid = 2`), physically isolated from all single-argument
/// `bigint` transaction advisory locks (`objsubid = 1`) (P0-03).
pub const PG_LEADER_LOCK_KEY: i64 = 0x4349_4E44_4552_0001;
const PG_LEADER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const PG_LEADER_QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// Splits a 64-bit leader lock key into `(class_id, obj_id)` for PostgreSQL two-argument
/// advisory lock functions (`pg_try_advisory_lock(int4, int4)` / `objsubid = 2`).
#[inline]
pub(crate) const fn split_leader_lock_key(lock_key: i64) -> (i32, i32) {
    ((lock_key >> 32) as i32, (lock_key & 0xFFFF_FFFF) as i32)
}

/// Explicit high-byte namespaces for PostgreSQL transaction advisory locks (`objsubid = 1`).
///
/// Computing keys in Rust via `SHA-256(namespace || payload)` with the high byte fixed to the
/// layer discriminant eliminates both cross-layer collisions and algebraic inversion attacks
/// against PostgreSQL's non-cryptographic `hashtextextended` (P0-03).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PgXactLockNamespace {
    AdminGuard = 0x01,
    RefreshFamily = 0x02,
    MasterKeyCanary = 0x03,
    AuditSessionless = 0x04,
    PeerId = 0x06,
}

/// Computes a non-invertible, namespace-segregated 64-bit PostgreSQL transaction advisory lock key.
pub(crate) fn pg_xact_lock_key(ns: PgXactLockNamespace, payload: &str) -> i64 {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update([ns as u8]);
    hasher.update(payload.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes[0] = ns as u8;
    bytes[1..8].copy_from_slice(&digest[..7]);
    i64::from_be_bytes(bytes)
}

/// Acquires a namespace-segregated PostgreSQL transaction advisory lock (`objsubid = 1`).
pub(crate) async fn pg_xact_lock_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ns: PgXactLockNamespace,
    payload: &str,
) -> Result<(), StoreError> {
    let lock_key = pg_xact_lock_key(ns, payload);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Acquires the L0 `admin_guard` transaction advisory lock (`PgXactLockNamespace::AdminGuard`).
pub(crate) async fn lock_admin_guard_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), StoreError> {
    pg_xact_lock_tx(tx, PgXactLockNamespace::AdminGuard, "admin_guard").await
}

fn pg_migrator() -> Migrator {
    use sqlx::SqlSafeStr;
    Migrator {
        migrations: Cow::Owned(vec![
            Migration::new(
                1,
                Cow::Borrowed("initial_schema"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0001_initial_schema.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                2,
                Cow::Borrowed("m3_binding_version"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0002_m3_binding_version.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                3,
                Cow::Borrowed("p2_security_and_auth"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0003_p2_security_and_auth.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                4,
                Cow::Borrowed("oidc_token_auth_method"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0004_oidc_token_auth_method.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                5,
                Cow::Borrowed("p3_recovery_hashes_and_webclient_tokens"),
                MigrationType::Simple,
                include_str!(
                    "../../../../migrations/postgres/0005_p3_recovery_hashes_and_webclient_tokens.sql"
                )
                .into_sql_str(),
                false,
            ),
            Migration::new(
                6,
                Cow::Borrowed("v1_performance_indexes"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0006_v1_performance_indexes.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                7,
                Cow::Borrowed("webclient_saved_passwords"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0007_webclient_saved_passwords.sql")
                    .into_sql_str(),
                false,
            ),
            Migration::new(
                8,
                Cow::Borrowed("seal_stale_audit_rows"),
                MigrationType::Simple,
                include_str!("../../../../migrations/postgres/0008_seal_stale_audit_rows.sql")
                    .into_sql_str(),
                false,
            ),
        ]),
        ..Migrator::DEFAULT
    }
}

pub(crate) fn parse_uuid(raw: &str, field: &str) -> Result<Uuid, StoreError> {
    Uuid::parse_str(raw.trim())
        .map_err(|_| StoreError::Validation(format!("invalid UUID for {field}: '{raw}'")))
}

pub(crate) fn is_pg_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => {
            db_err.is_unique_violation() || db_err.code().as_deref() == Some("23505")
        }
        _ => false,
    }
}

/// Dedicated, non-pooled PostgreSQL connection holding the single-active-node
/// session advisory lock (`ARCHITECTURE.md` §1 & §8 M3).
pub struct PgLeaderLock {
    conn: PgConnection,
    lock_key: i64,
}

impl std::fmt::Debug for PgLeaderLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgLeaderLock")
            .field("lock_key", &self.lock_key)
            .finish_non_exhaustive()
    }
}

impl PgLeaderLock {
    /// Opens a dedicated non-pooled PostgreSQL connection and atomically attempts
    /// `pg_try_advisory_lock(class_id, obj_id)` (`objsubid = 2`). Fails immediately if another
    /// active node holds it.
    pub async fn acquire(database_url: &str) -> Result<Self, StoreError> {
        Self::acquire_with_key(database_url, PG_LEADER_LOCK_KEY).await
    }

    pub async fn acquire_with_key(database_url: &str, lock_key: i64) -> Result<Self, StoreError> {
        let (class_id, obj_id) = split_leader_lock_key(lock_key);
        let opts = PgConnectOptions::from_str(database_url)?;
        let mut conn = PgConnection::connect_with(&opts).await?;
        let (acquired,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1, $2)")
            .bind(class_id)
            .bind(obj_id)
            .fetch_one(&mut conn)
            .await?;
        if !acquired {
            let _ = conn.close().await;
            return Err(StoreError::Conflict(
                "another active CinderDesk instance already holds the PostgreSQL leader lock"
                    .to_owned(),
            ));
        }
        metrics::gauge!("cinder_pg_leader_lock_held").set(1.0);
        info!(
            lock_key,
            class_id, obj_id, "acquired PostgreSQL leader advisory lock"
        );
        Ok(Self { conn, lock_key })
    }

    /// Returns the PostgreSQL backend PID holding this dedicated lock connection
    /// (useful for failover drills and `cinderdesk doctor`).
    pub async fn backend_pid(&mut self) -> Result<i32, StoreError> {
        let (pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
            .fetch_one(&mut self.conn)
            .await?;
        Ok(pid)
    }

    /// Strictly read-only probe checking whether the leader lock is currently available in
    /// `pg_locks` (`objsubid = 2`) without ever acquiring or contending for the lock (P0-04).
    pub async fn probe(database_url: &str) -> Result<bool, StoreError> {
        Self::probe_with_key(database_url, PG_LEADER_LOCK_KEY).await
    }

    pub async fn probe_with_key(database_url: &str, lock_key: i64) -> Result<bool, StoreError> {
        let (class_id, obj_id) = split_leader_lock_key(lock_key);
        let opts = PgConnectOptions::from_str(database_url)?;
        let mut conn =
            tokio::time::timeout(PG_LEADER_QUERY_TIMEOUT, PgConnection::connect_with(&opts))
                .await
                .map_err(|_| {
                    StoreError::Conflict(
                        "PostgreSQL leader lock probe connection timed out".to_owned(),
                    )
                })??;
        let check = tokio::time::timeout(
            PG_LEADER_QUERY_TIMEOUT,
            sqlx::query_as::<_, (bool,)>(
                "SELECT NOT EXISTS(
                     SELECT 1
                     FROM pg_locks
                     WHERE locktype = 'advisory'
                       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                       AND granted = TRUE
                       AND classid = ($1::int4)::oid
                       AND objid = ($2::int4)::oid
                       AND objsubid = 2
                 )",
            )
            .bind(class_id)
            .bind(obj_id)
            .fetch_one(&mut conn),
        )
        .await;
        let _ = conn.close().await;
        match check {
            Ok(Ok((available,))) => Ok(available),
            Ok(Err(err)) => Err(StoreError::Sqlx(err)),
            Err(_) => Err(StoreError::Conflict(
                "PostgreSQL leader lock probe query timed out".to_owned(),
            )),
        }
    }

    /// Synchronously verifies that this dedicated connection still holds the advisory lock
    /// in `pg_locks` before serving traffic (N07 startup observation window protection).
    pub async fn verify_held(&mut self) -> Result<(), StoreError> {
        let (class_id, obj_id) = split_leader_lock_key(self.lock_key);
        let check = tokio::time::timeout(
            PG_LEADER_QUERY_TIMEOUT,
            sqlx::query_as::<_, (bool,)>(
                "SELECT EXISTS(
                     SELECT 1
                     FROM pg_locks
                     WHERE locktype = 'advisory'
                       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                       AND pid = pg_backend_pid()
                       AND granted = TRUE
                       AND classid = ($1::int4)::oid
                       AND objid = ($2::int4)::oid
                       AND objsubid = 2
                 )",
            )
            .bind(class_id)
            .bind(obj_id)
            .fetch_one(&mut self.conn),
        )
        .await;

        match check {
            Ok(Ok((true,))) => {
                metrics::gauge!("cinder_pg_leader_lock_held").set(1.0);
                Ok(())
            }
            Ok(Ok((false,))) => {
                metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                Err(StoreError::Conflict(
                    "PostgreSQL leader advisory lock lost during startup".to_owned(),
                ))
            }
            Ok(Err(err)) => {
                metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                Err(StoreError::Sqlx(err))
            }
            Err(_) => {
                metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                Err(StoreError::Conflict(
                    "PostgreSQL leader advisory lock verification timed out during startup"
                        .to_owned(),
                ))
            }
        }
    }

    /// Explicitly unlocks and closes the dedicated connection cleanly.
    pub async fn release(mut self) -> Result<(), StoreError> {
        let (class_id, obj_id) = split_leader_lock_key(self.lock_key);
        let res: Result<(bool,), sqlx::Error> = sqlx::query_as("SELECT pg_advisory_unlock($1, $2)")
            .bind(class_id)
            .bind(obj_id)
            .fetch_one(&mut self.conn)
            .await;
        metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
        let _ = self.conn.close().await;
        let _ = res?;
        Ok(())
    }

    /// Spawns a 5-second fail-closed heartbeat monitor.
    ///
    /// - If the dedicated connection drops, times out (>3s), or no longer holds the advisory lock
    ///   in `pg_locks`, it IMMEDIATELY triggers `on_lock_lost.cancel()` so this node stops admitting
    ///   connections and exits fail-closed.
    /// - On planned graceful shutdown, the caller triggers `release_lock.cancel()` ONLY AFTER
    ///   Phase A ingress/relay drain and Phase B final persistence flush complete (N07).
    pub fn spawn_monitor(
        self,
        on_lock_lost: CancellationToken,
        release_lock: CancellationToken,
    ) -> JoinHandle<PgLockMonitorOutcome> {
        self.spawn_monitor_with_interval(on_lock_lost, release_lock, PG_LEADER_HEARTBEAT_INTERVAL)
    }

    pub fn spawn_monitor_with_interval(
        mut self,
        on_lock_lost: CancellationToken,
        release_lock: CancellationToken,
        interval: Duration,
    ) -> JoinHandle<PgLockMonitorOutcome> {
        tokio::spawn(async move {
            let (class_id, obj_id) = split_leader_lock_key(self.lock_key);
            metrics::gauge!("cinder_pg_leader_lock_held").set(1.0);
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await; // consume initial tick

            loop {
                tokio::select! {
                    () = release_lock.cancelled() => {
                        info!("releasing PostgreSQL leader advisory lock after Phase B completion");
                        let unlock_res = tokio::time::timeout(
                            Duration::from_secs(2),
                            sqlx::query_as::<_, (bool,)>("SELECT pg_advisory_unlock($1, $2)")
                                .bind(class_id)
                                .bind(obj_id)
                                .fetch_one(&mut self.conn),
                        )
                        .await;
                        metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                        let _ = self.conn.close().await;
                        return match unlock_res {
                            Ok(Ok((true,))) => PgLockMonitorOutcome::ReleasedCleanly,
                            Ok(Ok((false,))) => {
                                warn!(
                                    lock_key = self.lock_key,
                                    "pg_advisory_unlock returned false during planned shutdown handoff"
                                );
                                PgLockMonitorOutcome::UnlockNotHeld
                            }
                            Ok(Err(err)) => {
                                warn!(
                                    error = %err,
                                    lock_key = self.lock_key,
                                    "pg_advisory_unlock failed during planned shutdown handoff"
                                );
                                PgLockMonitorOutcome::UnlockSqlError(err.to_string())
                            }
                            Err(_) => {
                                warn!(
                                    lock_key = self.lock_key,
                                    "pg_advisory_unlock timed out during planned shutdown handoff"
                                );
                                PgLockMonitorOutcome::UnlockTimedOut
                            }
                        };
                    }
                    _ = ticker.tick() => {
                        let check = tokio::time::timeout(
                            PG_LEADER_QUERY_TIMEOUT,
                            sqlx::query_as::<_, (bool,)>(
                                "SELECT EXISTS(
                                     SELECT 1
                                     FROM pg_locks
                                     WHERE locktype = 'advisory'
                                       AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                                       AND pid = pg_backend_pid()
                                       AND granted = TRUE
                                       AND classid = ($1::int4)::oid
                                       AND objid = ($2::int4)::oid
                                       AND objsubid = 2
                                 )",
                            )
                            .bind(class_id)
                            .bind(obj_id)
                            .fetch_one(&mut self.conn),
                        )
                        .await;

                        match check {
                            Ok(Ok((true,))) => {
                                metrics::gauge!("cinder_pg_leader_lock_held").set(1.0);
                            }
                            Ok(Ok((false,))) => {
                                error!(
                                    lock_key = self.lock_key,
                                    "CRITICAL: PostgreSQL leader advisory lock lost; triggering fail-closed shutdown"
                                );
                                metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                                on_lock_lost.cancel();
                                let _ = self.conn.close().await;
                                return PgLockMonitorOutcome::AlreadyLost;
                            }
                            Ok(Err(err)) => {
                                error!(
                                    error = %err,
                                    lock_key = self.lock_key,
                                    "CRITICAL: PostgreSQL leader lock connection error; triggering fail-closed shutdown"
                                );
                                metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                                on_lock_lost.cancel();
                                let _ = self.conn.close().await;
                                return PgLockMonitorOutcome::AlreadyLost;
                            }
                            Err(_) => {
                                warn!(
                                    lock_key = self.lock_key,
                                    "CRITICAL: PostgreSQL leader lock heartbeat timed out; triggering fail-closed shutdown"
                                );
                                metrics::gauge!("cinder_pg_leader_lock_held").set(0.0);
                                on_lock_lost.cancel();
                                let _ = self.conn.close().await;
                                return PgLockMonitorOutcome::AlreadyLost;
                            }
                        }
                    }
                }
            }
        })
    }
}

/// Native PostgreSQL storage backend (`tls-rustls-ring-webpki`, zero `openssl-sys`).
#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
    envelope: CryptoEnvelope,
    database_url: String,
    pub(crate) ab_tag_queries: Arc<AtomicU64>,
    pub(crate) ab_tag_rows_fetched: Arc<AtomicU64>,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStore").finish_non_exhaustive()
    }
}

impl PgStore {
    pub async fn connect(database_url: &str, envelope: CryptoEnvelope) -> Result<Self, StoreError> {
        let opts = PgConnectOptions::from_str(database_url)?;
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(5))
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    sqlx::query("SET lock_timeout = '5000ms'")
                        .execute(&mut *conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(opts)
            .await?;

        Ok(Self {
            pool,
            envelope,
            database_url: database_url.to_owned(),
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

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    #[must_use]
    pub fn envelope(&self) -> &CryptoEnvelope {
        &self.envelope
    }

    /// Returns the deterministic 64-bit PostgreSQL `RefreshFamily` advisory lock key (`objsubid = 1`)
    /// matching `PgStore::lock_refresh_family_tx` (R2-P0-02).
    #[must_use]
    pub fn refresh_family_lock_key(family_id: &str) -> i64 {
        pg_xact_lock_key(PgXactLockNamespace::RefreshFamily, family_id)
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        // R2-P1-07: Run DDL migrations on a dedicated connection with `lock_timeout = '0'` and
        // close it afterward so large-table index builds never fail under the 5000ms runtime
        // pool lock_timeout and the modified session is never returned to the pool.
        let mut conn = self.pool.acquire().await?.detach();
        sqlx::query("SET lock_timeout = '0'")
            .execute(&mut conn)
            .await?;
        let res = pg_migrator().run(&mut conn).await;
        let _ = conn.close().await;
        res?;
        info!("PostgreSQL migrations up to date");
        Ok(())
    }

    pub async fn acquire_leader_lock(&self) -> Result<PgLeaderLock, StoreError> {
        PgLeaderLock::acquire(&self.database_url).await
    }

    pub async fn get_device_identity_version(&self) -> Result<i64, StoreError> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT COALESCE((value_json #>> '{}')::bigint, 0)
             FROM system_settings
             WHERE key = $1",
        )
        .bind(DEVICE_IDENTITY_VERSION_KEY)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map_or(0, |(v,)| v))
    }

    fn verify_canary_json(
        envelope: &CryptoEnvelope,
        parsed: &serde_json::Value,
    ) -> Result<(), StoreError> {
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
    /// Serialized across concurrent empty-DB initializers via a transaction advisory lock;
    /// rejects corrupt/NULL canary rows and always verifies the persisted canary on conflict.
    pub async fn verify_or_init_master_key_canary(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        pg_xact_lock_tx(
            &mut tx,
            PgXactLockNamespace::MasterKeyCanary,
            "master_key_canary",
        )
        .await?;

        let existing: Option<(Option<serde_json::Value>,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = $1 FOR UPDATE")
                .bind(MASTER_KEY_CANARY_KEY)
                .fetch_optional(&mut *tx)
                .await?;

        match existing {
            Some((Some(parsed),)) => {
                Self::verify_canary_json(&self.envelope, &parsed)?;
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

        let sample_peer: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, password_enc FROM address_book_peers
             WHERE password_enc IS NOT NULL AND password_enc != ''
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((row_id, enc)) = sample_peer {
            self.envelope
                .decrypt(
                    "address_book_peers",
                    &row_id.to_string(),
                    "password_enc",
                    &enc,
                )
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
        let canary_json = serde_json::json!({ "v": 1, "ct": canary_enc });
        let now = OffsetDateTime::now_utc();
        let inserted = sqlx::query(
            "INSERT INTO system_settings (key, value_json, updated_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(MASTER_KEY_CANARY_KEY)
        .bind(&canary_json)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            let persisted: Option<(Option<serde_json::Value>,)> =
                sqlx::query_as("SELECT value_json FROM system_settings WHERE key = $1")
                    .bind(MASTER_KEY_CANARY_KEY)
                    .fetch_optional(&mut *tx)
                    .await?;
            match persisted {
                Some((Some(parsed),)) => Self::verify_canary_json(&self.envelope, &parsed)?,
                Some((None,)) => {
                    tx.rollback().await?;
                    return Err(StoreError::Crypto(
                        "master key canary row exists with NULL value_json".to_owned(),
                    ));
                }
                None => {
                    tx.rollback().await?;
                    return Err(StoreError::Crypto(
                        "master key canary disappeared during initialization".to_owned(),
                    ));
                }
            }
        }

        tx.commit().await?;
        Ok(())
    }

    /// Read-only master-key canary verification for `cinderdesk doctor` (N08).
    /// Never runs migrations, never writes rows, and never modifies database state.
    pub async fn verify_master_key_canary_readonly(
        database_url: &str,
        envelope: Option<&CryptoEnvelope>,
    ) -> Result<CanaryCheckStatus, StoreError> {
        let opts = PgConnectOptions::from_str(database_url)?;
        let mut conn = PgConnection::connect_with(&opts).await?;

        let (has_settings,): (bool,) =
            sqlx::query_as("SELECT to_regclass('system_settings') IS NOT NULL")
                .fetch_one(&mut conn)
                .await?;
        if !has_settings {
            let _ = conn.close().await;
            return Ok(CanaryCheckStatus::Uninitialized);
        }

        let canary_row: Option<(Option<serde_json::Value>,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = $1")
                .bind(MASTER_KEY_CANARY_KEY)
                .fetch_optional(&mut conn)
                .await?;

        match canary_row {
            Some((Some(parsed),)) => {
                let _ = conn.close().await;
                let Some(env) = envelope else {
                    return Ok(CanaryCheckStatus::MissingMasterKey);
                };
                match Self::verify_canary_json(env, &parsed) {
                    Ok(()) => Ok(CanaryCheckStatus::Verified),
                    Err(err) => Ok(CanaryCheckStatus::Mismatch(err.to_string())),
                }
            }
            Some((None,)) => {
                let _ = conn.close().await;
                Ok(CanaryCheckStatus::Mismatch(
                    "master key canary row exists with NULL value_json".to_owned(),
                ))
            }
            None => {
                let (has_ab_peers,): (bool,) =
                    sqlx::query_as("SELECT to_regclass('address_book_peers') IS NOT NULL")
                        .fetch_one(&mut conn)
                        .await?;
                let sample_peer: Option<(Uuid, String)> = if has_ab_peers {
                    sqlx::query_as(
                        "SELECT id, password_enc FROM address_book_peers
                         WHERE password_enc IS NOT NULL AND password_enc != ''
                         LIMIT 1",
                    )
                    .fetch_optional(&mut conn)
                    .await?
                } else {
                    None
                };
                let _ = conn.close().await;

                let Some((row_id, enc)) = sample_peer else {
                    return Ok(CanaryCheckStatus::Uninitialized);
                };
                let Some(env) = envelope else {
                    return Ok(CanaryCheckStatus::MissingMasterKey);
                };
                match env.decrypt(
                    "address_book_peers",
                    &row_id.to_string(),
                    "password_enc",
                    &enc,
                ) {
                    Ok(_) => Ok(CanaryCheckStatus::Verified),
                    Err(err) => Ok(CanaryCheckStatus::Mismatch(format!(
                        "master key cannot decrypt existing address book credentials: {err}"
                    ))),
                }
            }
        }
    }

    pub async fn health_check(&self) -> Result<(), StoreError> {
        let _: (i32,) = sqlx::query_as("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

impl PeerStore for PgStore {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_03_xact_lock_namespaces_are_mathematically_disjoint_from_each_other_and_leader_lock() {
        let admin = pg_xact_lock_key(PgXactLockNamespace::AdminGuard, "same");
        let refresh = pg_xact_lock_key(PgXactLockNamespace::RefreshFamily, "same");
        let canary = pg_xact_lock_key(PgXactLockNamespace::MasterKeyCanary, "same");
        let audit = pg_xact_lock_key(PgXactLockNamespace::AuditSessionless, "same");
        let peer = pg_xact_lock_key(PgXactLockNamespace::PeerId, "same");

        assert_eq!(
            (admin.to_be_bytes())[0],
            PgXactLockNamespace::AdminGuard as u8
        );
        assert_eq!(
            (refresh.to_be_bytes())[0],
            PgXactLockNamespace::RefreshFamily as u8
        );
        assert_eq!(
            (canary.to_be_bytes())[0],
            PgXactLockNamespace::MasterKeyCanary as u8
        );
        assert_eq!(
            (audit.to_be_bytes())[0],
            PgXactLockNamespace::AuditSessionless as u8
        );
        assert_eq!((peer.to_be_bytes())[0], PgXactLockNamespace::PeerId as u8);

        // Even the high byte cannot match PG_LEADER_LOCK_KEY's high byte (0x43),
        // AND PgLeaderLock additionally uses PostgreSQL's kernel-segregated two-arg keyspace (objsubid=2).
        let leader_hi = PG_LEADER_LOCK_KEY.to_be_bytes()[0];
        for key in [admin, refresh, canary, audit, peer] {
            assert_ne!(key.to_be_bytes()[0], leader_hi);
        }

        let (class_id, obj_id) = split_leader_lock_key(PG_LEADER_LOCK_KEY);
        assert_eq!(class_id, 0x4349_4E44_u32 as i32);
        assert_eq!(obj_id, 0x4552_0001_u32 as i32);
    }
}
