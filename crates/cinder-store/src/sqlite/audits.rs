use crate::error::StoreError;
use crate::models::{
    ConnAuditInput, ConnectionAuditRecord, FileAuditInput, FileAuditRecord, SecurityAuditInput,
};
use crate::sqlite::{SqliteStore, dt_to_ms, is_unique_violation, ms_to_dt, now_ms};
use cinder_core::CompletedSession;
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use uuid::Uuid;

#[derive(Debug)]
struct ConnAuditRow {
    id: String,
    conn_id: Option<String>,
    session_id: Option<String>,
    relay_uuid: Option<String>,
    client_nonce: Option<String>,
    source: String,
    conn_type: Option<i64>,
    action: Option<String>,
    source_peer_id: Option<String>,
    source_name: Option<String>,
    source_ip: Option<String>,
    target_peer_id: String,
    actor_user_id: Option<String>,
    relay_mode: Option<String>,
    bytes_tx: Option<i64>,
    bytes_rx: Option<i64>,
    opened_at: i64,
    closed_at: Option<i64>,
    duration_ms: Option<i64>,
}

impl<'r> FromRow<'r, SqliteRow> for ConnAuditRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            conn_id: row.try_get("conn_id")?,
            session_id: row.try_get("session_id")?,
            relay_uuid: row.try_get("relay_uuid")?,
            client_nonce: row.try_get("client_nonce")?,
            source: row.try_get("source")?,
            conn_type: row.try_get("conn_type")?,
            action: row.try_get("action")?,
            source_peer_id: row.try_get("source_peer_id")?,
            source_name: row.try_get("source_name")?,
            source_ip: row.try_get("source_ip")?,
            target_peer_id: row.try_get("target_peer_id")?,
            actor_user_id: row.try_get("actor_user_id")?,
            relay_mode: row.try_get("relay_mode")?,
            bytes_tx: row.try_get("bytes_tx")?,
            bytes_rx: row.try_get("bytes_rx")?,
            opened_at: row.try_get("opened_at")?,
            closed_at: row.try_get("closed_at")?,
            duration_ms: row.try_get("duration_ms")?,
        })
    }
}

impl From<ConnAuditRow> for ConnectionAuditRecord {
    fn from(r: ConnAuditRow) -> Self {
        Self {
            id: r.id,
            conn_id: r.conn_id,
            session_id: r.session_id,
            relay_uuid: r.relay_uuid,
            client_nonce: r.client_nonce,
            source: r.source,
            conn_type: r.conn_type.map(|v| v as i32),
            action: r.action,
            source_peer_id: r.source_peer_id,
            source_name: r.source_name,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            actor_user_id: r.actor_user_id,
            relay_mode: r.relay_mode,
            bytes_tx: r.bytes_tx,
            bytes_rx: r.bytes_rx,
            opened_at: ms_to_dt(r.opened_at),
            closed_at: r.closed_at.map(ms_to_dt),
            duration_ms: r.duration_ms,
        }
    }
}

#[derive(Debug)]
struct FileAuditRow {
    id: String,
    conn_id: Option<String>,
    client_nonce: Option<String>,
    source_peer_id: Option<String>,
    source_ip: Option<String>,
    target_peer_id: String,
    direction: i64,
    is_file: i64,
    path: String,
    created_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for FileAuditRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            conn_id: row.try_get("conn_id")?,
            client_nonce: row.try_get("client_nonce")?,
            source_peer_id: row.try_get("source_peer_id")?,
            source_ip: row.try_get("source_ip")?,
            target_peer_id: row.try_get("target_peer_id")?,
            direction: row.try_get("direction")?,
            is_file: row.try_get("is_file")?,
            path: row.try_get("path")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl From<FileAuditRow> for FileAuditRecord {
    fn from(r: FileAuditRow) -> Self {
        Self {
            id: r.id,
            conn_id: r.conn_id,
            client_nonce: r.client_nonce,
            source_peer_id: r.source_peer_id,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            direction: r.direction as i32,
            is_file: r.is_file != 0,
            path: r.path,
            created_at: ms_to_dt(r.created_at),
        }
    }
}

impl SqliteStore {
    /// Persists a client-reported connection audit event (`/api/audit/conn`).
    ///
    /// - Preserves `conn_type = NULL` for early `action = "new"` events prior to login.
    /// - Enforces strict idempotency on `(target_peer_id, client_nonce)` across retries/restarts.
    /// - Correlates `action = "close"` events against the matching prior open event for
    ///   `(target_peer_id, conn_id)` to populate accurate `opened_at`, `closed_at`, and `duration_ms` (F13).
    /// - Returns `Ok(true)` if newly inserted, `Ok(false)` if deduplicated by `client_nonce`.
    pub async fn record_conn_audit(&self, input: ConnAuditInput) -> Result<bool, StoreError> {
        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        let is_close = input.action.as_deref() == Some("close");
        // N14: Enforce consistent i16 range validation across both SQLite and PostgreSQL.
        let conn_type_i64 = match input.conn_type {
            Some(v) => {
                let checked = i16::try_from(v).map_err(|_| {
                    StoreError::Validation(format!("conn_type out of valid i16 range: {v}"))
                })?;
                Some(i64::from(checked))
            }
            None => None,
        };

        let mut tx = self.begin_write().await?;

        let mut opened_at = now;
        let mut closed_at = if is_close { Some(now) } else { None };
        let mut duration_ms: Option<i64> = None;
        let mut correlated_open_id: Option<String> = None;
        let close_sid = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut should_seal_sessionless = false;

        if is_close && let Some(cid) = input.conn_id.as_deref() {
            // F13: Honor session_id when present so concurrent/overlapping sessions reusing the
            // same conn_id never cross-correlate or seal each other. For session-less closes,
            // only match session_id IS NULL rows and leave duration unknown if multiple
            // concurrent unclosed 'new' openings make matching ambiguous.
            let prior: Option<(String, i64)> = if let Some(sid) = close_sid {
                sqlx::query_as(
                    "SELECT id, opened_at
                     FROM connection_audits
                     WHERE source = 'client_report'
                       AND target_peer_id = ?
                       AND conn_id = ?
                       AND session_id = ?
                       AND COALESCE(action, '') != 'close'
                       AND closed_at IS NULL
                     ORDER BY CASE WHEN action = 'new' THEN 0 ELSE 1 END ASC,
                              opened_at DESC
                     LIMIT 1",
                )
                .bind(&input.target_peer_id)
                .bind(cid)
                .bind(sid)
                .fetch_optional(&mut *tx)
                .await?
            } else {
                let (open_new_count, open_total_count): (i64, i64) = sqlx::query_as(
                    "SELECT COALESCE(SUM(CASE WHEN action = 'new' THEN 1 ELSE 0 END), 0),
                            COUNT(*)
                     FROM connection_audits
                     WHERE source = 'client_report'
                       AND target_peer_id = ?
                       AND conn_id = ?
                       AND session_id IS NULL
                       AND COALESCE(action, '') != 'close'
                       AND closed_at IS NULL",
                )
                .bind(&input.target_peer_id)
                .bind(cid)
                .fetch_one(&mut *tx)
                .await?;

                // F13: Leave duration unknown when multiple unclosed 'new' openings exist,
                // OR when no 'new' opening exists and multiple unclosed stage rows cannot be
                // reliably distinguished.
                if open_new_count > 1 || (open_new_count == 0 && open_total_count > 1) {
                    None
                } else {
                    should_seal_sessionless = true;
                    sqlx::query_as(
                        "SELECT id, opened_at
                         FROM connection_audits
                         WHERE source = 'client_report'
                           AND target_peer_id = ?
                           AND conn_id = ?
                           AND session_id IS NULL
                           AND COALESCE(action, '') != 'close'
                           AND closed_at IS NULL
                         ORDER BY CASE WHEN action = 'new' THEN 0 ELSE 1 END ASC,
                                  opened_at DESC
                         LIMIT 1",
                    )
                    .bind(&input.target_peer_id)
                    .bind(cid)
                    .fetch_optional(&mut *tx)
                    .await?
                }
            };

            if let Some((orig_id, orig_opened_at)) = prior {
                opened_at = orig_opened_at;
                closed_at = Some(now);
                duration_ms = Some(now.saturating_sub(orig_opened_at));
                correlated_open_id = Some(orig_id);
            }
        }

        let res = sqlx::query(
            "INSERT INTO connection_audits (
                id, conn_id, session_id, client_nonce, source, conn_type, action,
                source_peer_id, source_name, source_ip, target_peer_id, target_hw_uuid,
                actor_user_id, relay_mode, bytes_tx, bytes_rx, opened_at, closed_at, duration_ms, info_json
             ) VALUES (?, ?, ?, ?, 'client_report', ?, ?, ?, ?, ?, ?, ?, NULL, 'unknown', NULL, NULL, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&input.conn_id)
        .bind(&input.session_id)
        .bind(&input.client_nonce)
        .bind(conn_type_i64)
        .bind(&input.action)
        .bind(&input.source_peer_id)
        .bind(&input.source_name)
        .bind(&input.source_ip)
        .bind(&input.target_peer_id)
        .bind(&input.target_hw_uuid)
        .bind(opened_at)
        .bind(closed_at)
        .bind(duration_ms)
        .bind(&input.info_json)
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                if let (Some(orig_id), Some(c_at), Some(dur)) =
                    (correlated_open_id, closed_at, duration_ms)
                {
                    sqlx::query(
                        "UPDATE connection_audits
                         SET closed_at = ?, duration_ms = ?
                         WHERE id = ? AND closed_at IS NULL",
                    )
                    .bind(c_at)
                    .bind(dur)
                    .bind(&orig_id)
                    .execute(&mut *tx)
                    .await?;
                }
                // F13: Seal remaining unclosed stage rows belonging strictly to the SAME session
                // (never touching other concurrent sessions sharing the same conn_id).
                if is_close && let (Some(cid), Some(c_at)) = (input.conn_id.as_deref(), closed_at) {
                    if let Some(sid) = close_sid {
                        sqlx::query(
                            "UPDATE connection_audits
                             SET closed_at = ?
                             WHERE source = 'client_report'
                               AND target_peer_id = ?
                               AND conn_id = ?
                               AND session_id = ?
                               AND COALESCE(action, '') != 'close'
                               AND closed_at IS NULL
                               AND id != ?",
                        )
                        .bind(c_at)
                        .bind(&input.target_peer_id)
                        .bind(cid)
                        .bind(sid)
                        .bind(&id)
                        .execute(&mut *tx)
                        .await?;
                    } else if should_seal_sessionless {
                        sqlx::query(
                            "UPDATE connection_audits
                             SET closed_at = ?
                             WHERE source = 'client_report'
                               AND target_peer_id = ?
                               AND conn_id = ?
                               AND session_id IS NULL
                               AND COALESCE(action, '') != 'close'
                               AND closed_at IS NULL
                               AND id != ?",
                        )
                        .bind(c_at)
                        .bind(&input.target_peer_id)
                        .bind(cid)
                        .bind(&id)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                tx.commit().await?;
                Ok(true)
            }
            Err(err) if is_unique_violation(&err) => {
                // Duplicate (target_peer_id, client_nonce) retry — idempotent no-op.
                tx.rollback().await?;
                Ok(false)
            }
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    /// Persists a server-observed completed relay session from `RuntimeHub`.
    ///
    /// Idempotency (F05): deduplicated via `idx_conn_audits_server_session_unique` on `session_id`
    /// so retries after transient storage errors or restarts never duplicate rows.
    pub async fn record_completed_relay_session(
        &self,
        session: &CompletedSession,
    ) -> Result<(), StoreError> {
        let id = Uuid::now_v7().to_string();
        let opened_at = dt_to_ms(session.started_at);
        let closed_at = dt_to_ms(session.closed_at);
        let duration_ms = closed_at.saturating_sub(opened_at);
        let source_ip = session.source_remote_addr.ip().to_string();

        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "INSERT INTO connection_audits (
                id, session_id, relay_uuid, source, conn_type, action,
                source_peer_id, source_ip, target_peer_id, actor_user_id,
                relay_mode, bytes_tx, bytes_rx, opened_at, closed_at, duration_ms
             ) VALUES (?, ?, ?, 'server_relay', NULL, 'close', ?, ?, ?, NULL, 'relay', ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(session.session_id.to_string())
        .bind(&session.relay_uuid)
        .bind(&session.source_peer_id)
        .bind(&source_ip)
        .bind(&session.target_peer_id)
        .bind(session.bytes_tx as i64)
        .bind(session.bytes_rx as i64)
        .bind(opened_at)
        .bind(closed_at)
        .bind(duration_ms)
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                tx.commit().await?;
                Ok(())
            }
            Err(err) if is_unique_violation(&err) => {
                tx.rollback().await?;
                Ok(())
            }
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    /// Persists a client-reported file transfer audit (`/api/audit/file`) idempotently.
    pub async fn record_file_audit(&self, input: FileAuditInput) -> Result<bool, StoreError> {
        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        let direction = if input.direction == 1 { 1i64 } else { 0i64 };

        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "INSERT INTO file_audits (
                id, conn_id, client_nonce, source_peer_id, source_ip,
                target_peer_id, target_hw_uuid, actor_user_id,
                direction, is_file, path, files_json, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&input.conn_id)
        .bind(&input.client_nonce)
        .bind(&input.source_peer_id)
        .bind(&input.source_ip)
        .bind(&input.target_peer_id)
        .bind(&input.target_hw_uuid)
        .bind(direction)
        .bind(i64::from(input.is_file))
        .bind(&input.path)
        .bind(&input.files_json)
        .bind(now)
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                tx.commit().await?;
                Ok(true)
            }
            Err(err) if is_unique_violation(&err) => {
                tx.rollback().await?;
                Ok(false)
            }
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    pub(crate) async fn insert_security_audit_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        input: SecurityAuditInput<'_>,
    ) -> Result<(), StoreError> {
        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        sqlx::query(
            "INSERT INTO security_audit_logs (
                id, event_type, actor_user_id, actor_username, actor_ip,
                target_type, target_id, metadata_json, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(input.event_type)
        .bind(input.actor_user_id)
        .bind(input.actor_username)
        .bind(input.actor_ip)
        .bind(input.target_type)
        .bind(input.target_id)
        .bind(input.metadata_json)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub async fn record_security_audit(
        &self,
        input: SecurityAuditInput<'_>,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin_write().await?;
        Self::insert_security_audit_tx(&mut tx, input).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_conn_audits(
        &self,
        target_peer_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<ConnectionAuditRecord>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        let rows: Vec<ConnAuditRow> = match target_peer_id {
            Some(pid) => {
                sqlx::query_as(
                    "SELECT id, conn_id, session_id, relay_uuid, client_nonce, source,
                            conn_type, action, source_peer_id, source_name, source_ip,
                            target_peer_id, actor_user_id, relay_mode, bytes_tx, bytes_rx,
                            opened_at, closed_at, duration_ms
                     FROM connection_audits
                     WHERE target_peer_id = ?
                     ORDER BY opened_at DESC
                     LIMIT ?",
                )
                .bind(pid)
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT id, conn_id, session_id, relay_uuid, client_nonce, source,
                            conn_type, action, source_peer_id, source_name, source_ip,
                            target_peer_id, actor_user_id, relay_mode, bytes_tx, bytes_rx,
                            opened_at, closed_at, duration_ms
                     FROM connection_audits
                     ORDER BY opened_at DESC
                     LIMIT ?",
                )
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn list_file_audits(
        &self,
        target_peer_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<FileAuditRecord>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        let rows: Vec<FileAuditRow> = match target_peer_id {
            Some(pid) => {
                sqlx::query_as(
                    "SELECT id, conn_id, client_nonce, source_peer_id, source_ip,
                            target_peer_id, direction, is_file, path, created_at
                     FROM file_audits
                     WHERE target_peer_id = ?
                     ORDER BY created_at DESC
                     LIMIT ?",
                )
                .bind(pid)
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT id, conn_id, client_nonce, source_peer_id, source_ip,
                            target_peer_id, direction, is_file, path, created_at
                     FROM file_audits
                     ORDER BY created_at DESC
                     LIMIT ?",
                )
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
