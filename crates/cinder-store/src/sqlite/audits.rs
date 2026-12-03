use crate::audit_export::{
    BoundedAuditWriter, CONN_CSV_HEADERS, FILE_CSV_HEADERS, SECURITY_CSV_HEADERS,
};
use crate::error::StoreError;
use crate::models::{
    AuditCursor, AuditExportFormat, AuditExportResult, AuditKind, AuditPage, AuditQueryFilter,
    ConnAuditInput, ConnectionAuditRecord, FileAuditInput, FileAuditRecord, SecurityAuditInput,
    SecurityAuditRecord, dt_to_us, encode_conn_audit_info_sqlite, format_audit_actor_display,
    sanitize_observed_signaling, split_conn_audit_relay_mode, validate_opt_peer_id,
    validate_peer_id,
};
use crate::sqlite::admin::SecurityAuditRow;
use crate::sqlite::{
    SqliteStore, dt_to_ms, is_unique_violation, now_ms, try_ms_to_dt, try_opt_ms_to_dt,
};
use cinder_core::CompletedSession;
use futures_util::TryStreamExt;
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, QueryBuilder, Row, Sqlite};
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
    source_hostname: Option<String>,
    source_name: Option<String>,
    source_ip: Option<String>,
    target_peer_id: String,
    target_hostname: Option<String>,
    target_platform: Option<String>,
    actor_user_id: Option<String>,
    resolved_actor_username: Option<String>,
    relay_mode: Option<String>,
    observed_signaling: Option<String>,
    webclient_correlation_id: Option<String>,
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
            source_hostname: row.try_get("source_hostname").ok().flatten(),
            source_name: row.try_get("source_name")?,
            source_ip: row.try_get("source_ip")?,
            target_peer_id: row.try_get("target_peer_id")?,
            target_hostname: row.try_get("target_hostname").ok().flatten(),
            target_platform: row.try_get("target_platform").ok().flatten(),
            actor_user_id: row.try_get("actor_user_id")?,
            resolved_actor_username: row.try_get("resolved_actor_username").ok().flatten(),
            relay_mode: row.try_get("relay_mode")?,
            observed_signaling: row.try_get("observed_signaling").ok().flatten(),
            webclient_correlation_id: row.try_get("webclient_correlation_id").ok().flatten(),
            bytes_tx: row.try_get("bytes_tx")?,
            bytes_rx: row.try_get("bytes_rx")?,
            opened_at: row.try_get("opened_at")?,
            closed_at: row.try_get("closed_at")?,
            duration_ms: row.try_get("duration_ms")?,
        })
    }
}

impl TryFrom<ConnAuditRow> for ConnectionAuditRecord {
    type Error = StoreError;

    fn try_from(r: ConnAuditRow) -> Result<Self, StoreError> {
        let actor_display = format_audit_actor_display(
            r.resolved_actor_username.as_deref(),
            r.actor_user_id.as_deref(),
            None,
        );
        Ok(Self {
            id: r.id,
            conn_id: r.conn_id,
            session_id: r.session_id,
            relay_uuid: r.relay_uuid,
            client_nonce: r.client_nonce,
            source: r.source,
            conn_type: r.conn_type.map(|v| v as i32),
            action: r.action,
            source_peer_id: r.source_peer_id,
            source_hostname: r.source_hostname,
            source_name: r.source_name,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            target_hostname: r.target_hostname,
            target_platform: r.target_platform,
            actor_user_id: r.actor_user_id,
            actor_display: Some(actor_display),
            relay_mode: r.relay_mode,
            observed_signaling: sanitize_observed_signaling(r.observed_signaling),
            webclient_correlation_id: r.webclient_correlation_id,
            bytes_tx: r.bytes_tx,
            bytes_rx: r.bytes_rx,
            opened_at: try_ms_to_dt(r.opened_at, "connection_audits.opened_at")?,
            closed_at: try_opt_ms_to_dt(r.closed_at, "connection_audits.closed_at")?,
            duration_ms: r.duration_ms,
        })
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
    actor_user_id: Option<String>,
    resolved_actor_username: Option<String>,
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
            actor_user_id: row.try_get("actor_user_id").ok().flatten(),
            resolved_actor_username: row.try_get("resolved_actor_username").ok().flatten(),
            direction: row.try_get("direction")?,
            is_file: row.try_get("is_file")?,
            path: row.try_get("path")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl TryFrom<FileAuditRow> for FileAuditRecord {
    type Error = StoreError;

    fn try_from(r: FileAuditRow) -> Result<Self, StoreError> {
        let actor_display = format_audit_actor_display(
            r.resolved_actor_username.as_deref(),
            r.actor_user_id.as_deref(),
            None,
        );
        Ok(Self {
            id: r.id,
            conn_id: r.conn_id,
            client_nonce: r.client_nonce,
            source_peer_id: r.source_peer_id,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            actor_user_id: r.actor_user_id,
            actor_display: Some(actor_display),
            direction: r.direction as i32,
            is_file: r.is_file != 0,
            path: r.path,
            created_at: try_ms_to_dt(r.created_at, "file_audits.created_at")?,
        })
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
        self.record_conn_audit_with_mode(input, None).await
    }

    pub async fn record_conn_audit_with_mode(
        &self,
        input: ConnAuditInput,
        relay_mode: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.record_conn_audit_with_context(input, relay_mode, None, None)
            .await
    }

    pub async fn record_conn_audit_with_context(
        &self,
        input: ConnAuditInput,
        relay_mode: Option<&str>,
        actor_user_id: Option<&str>,
        webclient_correlation_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        validate_peer_id(&input.target_peer_id)?;
        validate_opt_peer_id(input.source_peer_id.as_deref())?;
        let (effective_relay_mode, observed_signaling) = split_conn_audit_relay_mode(relay_mode);
        let stored_info_json = encode_conn_audit_info_sqlite(
            input.info_json.as_deref(),
            observed_signaling,
            webclient_correlation_id,
        );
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
        let mut correlated_opened_at: Option<i64> = None;
        let close_sid = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut sessionless_seal_ids: Vec<String> = Vec::new();

        if is_close && let Some(cid) = input.conn_id.as_deref() {
            // F13 / R07: Honor session_id when present so concurrent/overlapping sessions reusing
            // the same conn_id never cross-correlate or seal each other. For session-less closes,
            // fetch the exact candidate set once, leave duration unknown if ambiguous, and seal
            // strictly the correlated IDs from that snapshot.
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
                let candidates: Vec<(String, Option<String>, i64)> = sqlx::query_as(
                    "SELECT id, action, opened_at
                     FROM connection_audits
                     WHERE source = 'client_report'
                       AND target_peer_id = ?
                       AND conn_id = ?
                       AND session_id IS NULL
                       AND COALESCE(action, '') != 'close'
                       AND closed_at IS NULL
                     ORDER BY CASE WHEN action = 'new' THEN 0 ELSE 1 END ASC,
                              opened_at DESC",
                )
                .bind(&input.target_peer_id)
                .bind(cid)
                .fetch_all(&mut *tx)
                .await?;

                let open_total_count = candidates.len();
                let open_new_count = candidates
                    .iter()
                    .filter(|(_, action, _)| action.as_deref() == Some("new"))
                    .count();

                if open_new_count > 1 || (open_new_count == 0 && open_total_count > 1) {
                    None
                } else if let Some((first_id, _, first_opened_at)) = candidates.first() {
                    sessionless_seal_ids = candidates
                        .iter()
                        .skip(1)
                        .map(|(row_id, _, _)| row_id.clone())
                        .collect();
                    Some((first_id.clone(), *first_opened_at))
                } else {
                    None
                }
            };

            if let Some((orig_id, orig_opened_at)) = prior {
                opened_at = orig_opened_at;
                closed_at = Some(now);
                duration_ms = Some(now.saturating_sub(orig_opened_at).max(0));
                correlated_open_id = Some(orig_id);
                correlated_opened_at = Some(orig_opened_at);
            }
        }

        let res = sqlx::query(
            "INSERT INTO connection_audits (
                id, conn_id, session_id, client_nonce, source, conn_type, action,
                source_peer_id, source_name, source_ip, target_peer_id, target_hw_uuid,
                actor_user_id, relay_mode, bytes_tx, bytes_rx, opened_at, closed_at, duration_ms, info_json
             ) VALUES (?, ?, ?, ?, 'client_report', ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)",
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
        .bind(actor_user_id)
        .bind(effective_relay_mode)
        .bind(opened_at)
        .bind(closed_at)
        .bind(duration_ms)
        .bind(&stored_info_json)
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                // v1.1.1: If a host restarts without sending `close`, its monotonic numeric
                // `conn_id` resets to a lower value. Seal any >60s older unclosed rows on the
                // same `target_peer_id` whose numeric `conn_id` is strictly greater.
                if !is_close
                    && let Some(new_cid) = input
                        .conn_id
                        .as_deref()
                        .and_then(|s| s.trim().parse::<i64>().ok())
                        .filter(|&v| v > 0)
                {
                    let cutoff = now.saturating_sub(60_000);
                    sqlx::query(
                        "UPDATE connection_audits
                         SET closed_at = ?
                         WHERE source = 'client_report'
                           AND target_peer_id = ?
                           AND closed_at IS NULL
                           AND opened_at < ?
                           AND conn_id IS NOT NULL
                           AND conn_id != ''
                           AND conn_id NOT GLOB '*[^0-9]*'
                           AND CAST(conn_id AS INTEGER) > ?",
                    )
                    .bind(now)
                    .bind(&input.target_peer_id)
                    .bind(cutoff)
                    .bind(new_cid)
                    .execute(&mut *tx)
                    .await?;
                }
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
                        // Also seal the correlated pre-auth `action = 'new'` row (whose RustDesk
                        // client reports `session_id = "0"` or NULL before authentication) on the
                        // exact same `(target_peer_id, conn_id)` within a bounded handshake window
                        // so page-boundary splits never leave an unclosed phantom active row.
                        if let Some(orig_opened_at) = correlated_opened_at {
                            let window_start = orig_opened_at.saturating_sub(180_000);
                            let window_end = orig_opened_at.saturating_add(5_000);
                            sqlx::query(
                                "UPDATE connection_audits
                                 SET closed_at = ?
                                 WHERE source = 'client_report'
                                   AND target_peer_id = ?
                                   AND conn_id = ?
                                   AND action = 'new'
                                   AND (session_id IS NULL OR session_id = '' OR session_id = '0')
                                   AND closed_at IS NULL
                                   AND opened_at >= ?
                                   AND opened_at <= ?
                                   AND id != ?",
                            )
                            .bind(c_at)
                            .bind(&input.target_peer_id)
                            .bind(cid)
                            .bind(window_start)
                            .bind(window_end)
                            .bind(&id)
                            .execute(&mut *tx)
                            .await?;
                        }
                    } else if !sessionless_seal_ids.is_empty() {
                        for seal_id in &sessionless_seal_ids {
                            sqlx::query(
                                "UPDATE connection_audits
                                 SET closed_at = ?
                                 WHERE id = ? AND closed_at IS NULL",
                            )
                            .bind(c_at)
                            .bind(seal_id)
                            .execute(&mut *tx)
                            .await?;
                        }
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
        let duration_ms = closed_at.saturating_sub(opened_at).max(0);
        let source_ip = session.source_remote_addr.ip().to_string();

        let info_json = session.session_correlation_id.map(|cid| {
            serde_json::json!({
                cinder_core::WEBCLIENT_CORRELATION_META_KEY: cid.to_string()
            })
            .to_string()
        });

        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "INSERT INTO connection_audits (
                id, session_id, relay_uuid, source, conn_type, action,
                source_peer_id, source_ip, target_peer_id, actor_user_id,
                relay_mode, bytes_tx, bytes_rx, info_json, opened_at, closed_at, duration_ms
             ) VALUES (?, ?, ?, 'server_relay', NULL, 'close', ?, ?, ?, ?, 'relay', ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(session.session_id.to_string())
        .bind(&session.relay_uuid)
        .bind(&session.source_peer_id)
        .bind(&source_ip)
        .bind(&session.target_peer_id)
        .bind(&session.actor_user_id)
        .bind(session.bytes_tx as i64)
        .bind(session.bytes_rx as i64)
        .bind(&info_json)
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

    /// Persists a batch of server-observed completed relay sessions using chunked multi-row
    /// `INSERT ... ON CONFLICT (session_id) DO NOTHING` transactions (PERF-05).
    pub async fn record_completed_relay_sessions_batch(
        &self,
        sessions: &[CompletedSession],
    ) -> Result<(), StoreError> {
        if sessions.is_empty() {
            return Ok(());
        }
        const BATCH_CHUNK: usize = 250;
        for chunk in sessions.chunks(BATCH_CHUNK) {
            let mut tx = self.begin_write().await?;
            let mut qb = QueryBuilder::<Sqlite>::new(
                "INSERT INTO connection_audits (
                    id, session_id, relay_uuid, source, conn_type, action,
                    source_peer_id, source_ip, target_peer_id, actor_user_id,
                    relay_mode, bytes_tx, bytes_rx, info_json, opened_at, closed_at, duration_ms
                 ) ",
            );
            qb.push_values(chunk, |mut b, session| {
                let id = Uuid::now_v7().to_string();
                let opened_at = dt_to_ms(session.started_at);
                let closed_at = dt_to_ms(session.closed_at);
                let duration_ms = closed_at.saturating_sub(opened_at).max(0);
                let source_ip = session.source_remote_addr.ip().to_string();
                let info_json = session.session_correlation_id.map(|cid| {
                    serde_json::json!({
                        cinder_core::WEBCLIENT_CORRELATION_META_KEY: cid.to_string()
                    })
                    .to_string()
                });
                b.push_bind(id)
                    .push_bind(session.session_id.to_string())
                    .push_bind(&session.relay_uuid)
                    .push("'server_relay'")
                    .push("NULL")
                    .push("'close'")
                    .push_bind(&session.source_peer_id)
                    .push_bind(source_ip)
                    .push_bind(&session.target_peer_id)
                    .push_bind(&session.actor_user_id)
                    .push("'relay'")
                    .push_bind(session.bytes_tx as i64)
                    .push_bind(session.bytes_rx as i64)
                    .push_bind(info_json)
                    .push_bind(opened_at)
                    .push_bind(closed_at)
                    .push_bind(duration_ms);
            });
            qb.push(
                " ON CONFLICT (session_id) WHERE source = 'server_relay' AND session_id IS NOT NULL DO NOTHING",
            );
            qb.build().execute(&mut *tx).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    /// Persists a client-reported file transfer audit (`/api/audit/file`) idempotently.
    pub async fn record_file_audit(&self, input: FileAuditInput) -> Result<bool, StoreError> {
        validate_peer_id(&input.target_peer_id)?;
        validate_opt_peer_id(input.source_peer_id.as_deref())?;
        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        let direction = if input.direction == 1 { 1i64 } else { 0i64 };

        let files_json = crate::models::encode_audit_json_sqlite(input.files_json.as_deref());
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
        .bind(&files_json)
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
        let meta_json = crate::models::encode_audit_json_sqlite(input.metadata_json);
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
        .bind(&meta_json)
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
                    "SELECT a.id, a.conn_id, a.session_id, a.relay_uuid, a.client_nonce, a.source,
                            a.conn_type, a.action, a.source_peer_id, a.source_name, a.source_ip,
                            a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                            a.relay_mode,
                            CASE
                                WHEN a.info_json IS NOT NULL
                                     AND json_valid(a.info_json)
                                     AND json_type(a.info_json) = 'object'
                                     AND json_type(a.info_json, '$._cinder_observed_signaling') = 'text'
                                THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_observed_signaling'), 1, 32), '')
                                ELSE NULL
                            END AS observed_signaling,
                            CASE
                                WHEN a.info_json IS NOT NULL
                                     AND json_valid(a.info_json)
                                     AND json_type(a.info_json) = 'object'
                                     AND json_type(a.info_json, '$._cinder_webclient_correlation_id') = 'text'
                                THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_webclient_correlation_id'), 1, 64), '')
                                ELSE NULL
                            END AS webclient_correlation_id,
                            a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
                     FROM connection_audits a
                     LEFT JOIN users u ON u.id = a.actor_user_id
                     WHERE a.target_peer_id = ?
                     ORDER BY a.opened_at DESC, a.id DESC
                     LIMIT ?",
                )
                .bind(pid)
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT a.id, a.conn_id, a.session_id, a.relay_uuid, a.client_nonce, a.source,
                            a.conn_type, a.action, a.source_peer_id, a.source_name, a.source_ip,
                            a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                            a.relay_mode,
                            CASE
                                WHEN a.info_json IS NOT NULL
                                     AND json_valid(a.info_json)
                                     AND json_type(a.info_json) = 'object'
                                     AND json_type(a.info_json, '$._cinder_observed_signaling') = 'text'
                                THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_observed_signaling'), 1, 32), '')
                                ELSE NULL
                            END AS observed_signaling,
                            CASE
                                WHEN a.info_json IS NOT NULL
                                     AND json_valid(a.info_json)
                                     AND json_type(a.info_json) = 'object'
                                     AND json_type(a.info_json, '$._cinder_webclient_correlation_id') = 'text'
                                THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_webclient_correlation_id'), 1, 64), '')
                                ELSE NULL
                            END AS webclient_correlation_id,
                            a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
                     FROM connection_audits a
                     LEFT JOIN users u ON u.id = a.actor_user_id
                     ORDER BY a.opened_at DESC, a.id DESC
                     LIMIT ?",
                )
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
        };
        rows.into_iter().map(TryInto::try_into).collect()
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
                    "SELECT a.id, a.conn_id, a.client_nonce, a.source_peer_id, a.source_ip,
                            a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                            a.direction, a.is_file, a.path, a.created_at
                     FROM file_audits a
                     LEFT JOIN users u ON u.id = a.actor_user_id
                     WHERE a.target_peer_id = ?
                     ORDER BY a.created_at DESC, a.id DESC
                     LIMIT ?",
                )
                .bind(pid)
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT a.id, a.conn_id, a.client_nonce, a.source_peer_id, a.source_ip,
                            a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                            a.direction, a.is_file, a.path, a.created_at
                     FROM file_audits a
                     LEFT JOIN users u ON u.id = a.actor_user_id
                     ORDER BY a.created_at DESC, a.id DESC
                     LIMIT ?",
                )
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
        };
        rows.into_iter().map(TryInto::try_into).collect()
    }

    fn push_sqlite_audit_filters(
        qb: &mut QueryBuilder<Sqlite>,
        time_col: &'static str,
        filter: &AuditQueryFilter,
        peer_col: Option<&'static str>,
        event_col: Option<&'static str>,
        include_cursor: bool,
    ) {
        let mut has_where = false;
        let mut push_cond = |qb: &mut QueryBuilder<Sqlite>| {
            if !has_where {
                qb.push(" WHERE ");
                has_where = true;
            } else {
                qb.push(" AND ");
            }
        };

        if let (Some(col), Some(pid)) = (
            peer_col,
            filter
                .peer_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            push_cond(qb);
            qb.push(col).push(" = ").push_bind(pid.to_owned());
        }

        if let (Some(col), Some(et)) = (
            event_col,
            filter
                .event_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            push_cond(qb);
            qb.push(col).push(" = ").push_bind(et.to_owned());
        }

        if let Some(from) = filter.from {
            let from_ms = (dt_to_us(from) + 999).div_euclid(1_000);
            push_cond(qb);
            qb.push(time_col).push(" >= ").push_bind(from_ms);
        }

        if let Some(to) = filter.to {
            let to_ms = dt_to_us(to).div_euclid(1_000);
            push_cond(qb);
            qb.push(time_col).push(" <= ").push_bind(to_ms);
        }

        if include_cursor && let Some(ref cursor) = filter.cursor {
            push_cond(qb);
            if cursor.time_us.rem_euclid(1_000) == 0 {
                let cursor_ms = cursor.time_us.div_euclid(1_000);
                // PERF-03: Row-value comparison allows SQLite to use the composite `(time DESC, id DESC)` index.
                qb.push("(")
                    .push(time_col)
                    .push(", a.id) < (")
                    .push_bind(cursor_ms)
                    .push(", ")
                    .push_bind(cursor.id.clone())
                    .push(")");
            } else {
                let floor_ms = cursor.time_us.div_euclid(1_000);
                qb.push(time_col).push(" <= ").push_bind(floor_ms);
            }
        }
    }

    fn validate_sqlite_cursor(filter: &AuditQueryFilter) -> Result<(), StoreError> {
        if let Some(ref cursor) = filter.cursor {
            crate::models::us_to_dt(cursor.time_us)?;
            let id = cursor.id.trim();
            if id.is_empty()
                || id.len() > 128
                || id.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(StoreError::Validation("invalid audit cursor id".to_owned()));
            }
        }
        Ok(())
    }

    pub async fn query_conn_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<ConnectionAuditRecord>, StoreError> {
        Self::validate_sqlite_cursor(filter)?;
        let limit = filter.limit.clamp(1, 500) as usize;
        let mut tx = self.read_pool.begin().await?;

        let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM connection_audits a");
        Self::push_sqlite_audit_filters(
            &mut count_qb,
            "a.opened_at",
            filter,
            Some("a.target_peer_id"),
            None,
            false,
        );
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&mut *tx).await?;

        let mut qb = QueryBuilder::<Sqlite>::new(
            "SELECT a.id, a.conn_id, a.session_id, a.relay_uuid, a.client_nonce, a.source,
                    a.conn_type, a.action, a.source_peer_id,
                    COALESCE(NULLIF(sd.alias, ''), sd.hostname) AS source_hostname,
                    a.source_name, a.source_ip, a.target_peer_id,
                    COALESCE(NULLIF(td.alias, ''), td.hostname) AS target_hostname,
                    td.platform AS target_platform,
                    a.actor_user_id, u.username AS resolved_actor_username,
                    a.relay_mode,
                    CASE
                        WHEN a.info_json IS NOT NULL
                             AND json_valid(a.info_json)
                             AND json_type(a.info_json) = 'object'
                             AND json_type(a.info_json, '$._cinder_observed_signaling') = 'text'
                        THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_observed_signaling'), 1, 32), '')
                        ELSE NULL
                    END AS observed_signaling,
                    CASE
                        WHEN a.info_json IS NOT NULL
                             AND json_valid(a.info_json)
                             AND json_type(a.info_json) = 'object'
                             AND json_type(a.info_json, '$._cinder_webclient_correlation_id') = 'text'
                        THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_webclient_correlation_id'), 1, 64), '')
                        ELSE NULL
                    END AS webclient_correlation_id,
                    a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
             FROM connection_audits a
             LEFT JOIN users u ON u.id = a.actor_user_id
             LEFT JOIN devices sd ON sd.peer_id = a.source_peer_id
             LEFT JOIN devices td ON td.peer_id = a.target_peer_id",
        );
        Self::push_sqlite_audit_filters(
            &mut qb,
            "a.opened_at",
            filter,
            Some("a.target_peer_id"),
            None,
            true,
        );
        qb.push(" ORDER BY a.opened_at DESC, a.id DESC LIMIT ")
            .push_bind((limit + 1) as i64);
        if filter.cursor.is_none() && filter.offset > 0 {
            qb.push(" OFFSET ").push_bind(filter.offset as i64);
        }

        let rows: Vec<ConnAuditRow> = qb.build_query_as().fetch_all(&mut *tx).await?;
        tx.rollback().await?;

        let mut items: Vec<ConnectionAuditRecord> = rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items.last().map(|r| AuditCursor {
                time_us: dt_to_us(r.opened_at),
                id: r.id.clone(),
            })
        } else {
            None
        };

        Ok(AuditPage {
            total: u64::try_from(total).unwrap_or(0),
            data: items,
            next_cursor,
        })
    }

    pub async fn query_file_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<FileAuditRecord>, StoreError> {
        Self::validate_sqlite_cursor(filter)?;
        let limit = filter.limit.clamp(1, 500) as usize;
        let mut tx = self.read_pool.begin().await?;

        let mut count_qb = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM file_audits a");
        Self::push_sqlite_audit_filters(
            &mut count_qb,
            "a.created_at",
            filter,
            Some("a.target_peer_id"),
            None,
            false,
        );
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&mut *tx).await?;

        let mut qb = QueryBuilder::<Sqlite>::new(
            "SELECT a.id, a.conn_id, a.client_nonce, a.source_peer_id, a.source_ip,
                    a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                    a.direction, a.is_file, a.path, a.created_at
             FROM file_audits a
             LEFT JOIN users u ON u.id = a.actor_user_id",
        );
        Self::push_sqlite_audit_filters(
            &mut qb,
            "a.created_at",
            filter,
            Some("a.target_peer_id"),
            None,
            true,
        );
        qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ")
            .push_bind((limit + 1) as i64);
        if filter.cursor.is_none() && filter.offset > 0 {
            qb.push(" OFFSET ").push_bind(filter.offset as i64);
        }

        let rows: Vec<FileAuditRow> = qb.build_query_as().fetch_all(&mut *tx).await?;
        tx.rollback().await?;

        let mut items: Vec<FileAuditRecord> = rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items.last().map(|r| AuditCursor {
                time_us: dt_to_us(r.created_at),
                id: r.id.clone(),
            })
        } else {
            None
        };

        Ok(AuditPage {
            total: u64::try_from(total).unwrap_or(0),
            data: items,
            next_cursor,
        })
    }

    pub async fn query_security_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<SecurityAuditRecord>, StoreError> {
        Self::validate_sqlite_cursor(filter)?;
        let limit = filter.limit.clamp(1, 500) as usize;
        let mut tx = self.read_pool.begin().await?;

        let mut count_qb =
            QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM security_audit_logs a");
        Self::push_sqlite_audit_filters(
            &mut count_qb,
            "a.created_at",
            filter,
            None,
            Some("a.event_type"),
            false,
        );
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&mut *tx).await?;

        let mut qb = QueryBuilder::<Sqlite>::new(
            "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                    u.username AS resolved_actor_username, a.actor_ip,
                    a.target_type, a.target_id, a.metadata_json, a.created_at
             FROM security_audit_logs a
             LEFT JOIN users u ON u.id = a.actor_user_id",
        );
        Self::push_sqlite_audit_filters(
            &mut qb,
            "a.created_at",
            filter,
            None,
            Some("a.event_type"),
            true,
        );
        qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ")
            .push_bind((limit + 1) as i64);
        if filter.cursor.is_none() && filter.offset > 0 {
            qb.push(" OFFSET ").push_bind(filter.offset as i64);
        }

        let rows: Vec<SecurityAuditRow> = qb.build_query_as().fetch_all(&mut *tx).await?;
        tx.rollback().await?;

        let mut items: Vec<SecurityAuditRecord> = rows
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items.last().map(|r| AuditCursor {
                time_us: dt_to_us(r.created_at),
                id: r.id.clone(),
            })
        } else {
            None
        };

        Ok(AuditPage {
            total: u64::try_from(total).unwrap_or(0),
            data: items,
            next_cursor,
        })
    }

    pub async fn export_audits_snapshot(
        &self,
        kind: AuditKind,
        filter: &AuditQueryFilter,
        format: AuditExportFormat,
        max_bytes: usize,
        max_rows: usize,
    ) -> Result<AuditExportResult, StoreError> {
        let headers = match kind {
            AuditKind::Connections => CONN_CSV_HEADERS,
            AuditKind::Files => FILE_CSV_HEADERS,
            AuditKind::Security => SECURITY_CSV_HEADERS,
        };
        let mut writer = BoundedAuditWriter::new(format, headers, max_bytes, max_rows)?;
        let mut tx = self.read_pool.begin().await?;

        let max_rows_probe = i64::try_from(max_rows.saturating_add(1)).unwrap_or(i64::MAX);
        let max_bytes_i64 = i64::try_from(max_bytes).unwrap_or(i64::MAX);

        let res: Result<(), StoreError> = match kind {
            AuditKind::Connections => {
                // R09 / A05: Pre-check raw row byte lower-bounds inside SQL strictly for columns
                // actually emitted in the requested format so unexported columns (e.g. `relay_uuid`
                // and `client_nonce` in CSV) never trigger false 413s or allocate in Rust memory.
                let mut pre_qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Sqlite>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 length(CAST(COALESCE(a.source_name, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_ip, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_peer_id, '') AS BLOB))
                                 + length(CAST(a.target_peer_id AS BLOB))
                                 + length(CAST(COALESCE(a.conn_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.session_id, '') AS BLOB))
                                 + length(CAST(a.source AS BLOB))
                                 + length(CAST(COALESCE(a.action, '') AS BLOB))
                                 + length(CAST(COALESCE(a.relay_mode, '') AS BLOB))
                             ) AS row_bytes
                             FROM connection_audits a",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Sqlite>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 length(CAST(COALESCE(a.source_name, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_ip, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_peer_id, '') AS BLOB))
                                 + length(CAST(a.target_peer_id AS BLOB))
                                 + length(CAST(COALESCE(a.conn_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.session_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.relay_uuid, '') AS BLOB))
                                 + length(CAST(COALESCE(a.client_nonce, '') AS BLOB))
                                 + length(CAST(a.source AS BLOB))
                                 + length(CAST(COALESCE(a.action, '') AS BLOB))
                                 + length(CAST(COALESCE(a.relay_mode, '') AS BLOB))
                                 + length(CAST(COALESCE(a.actor_user_id, '') AS BLOB))
                             ) AS row_bytes
                             FROM connection_audits a",
                    ),
                };
                Self::push_sqlite_audit_filters(
                    &mut pre_qb,
                    "a.opened_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                );
                pre_qb.push(" ORDER BY a.opened_at DESC, a.id DESC LIMIT ");
                pre_qb.push_bind(max_rows_probe);
                pre_qb.push(") sub WHERE sub.row_bytes > ");
                pre_qb.push_bind(max_bytes_i64);
                pre_qb.push(" LIMIT 1");
                if pre_qb
                    .build_query_scalar::<i64>()
                    .fetch_optional(&mut *tx)
                    .await?
                    .is_some()
                {
                    let _ = tx.rollback().await;
                    return Err(StoreError::PayloadTooLarge(format!(
                        "audit export exceeded maximum size limit ({max_bytes} bytes)"
                    )));
                }

                let mut qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Sqlite>::new(
                        "SELECT a.id, a.conn_id, a.session_id, NULL AS relay_uuid, NULL AS client_nonce,
                                a.source, a.conn_type, a.action, a.source_peer_id, a.source_name,
                                a.source_ip, a.target_peer_id,
                                CASE WHEN NULLIF(u.username, '') IS NOT NULL THEN NULL ELSE substr(a.actor_user_id, 1, 64) END AS actor_user_id,
                                u.username AS resolved_actor_username,
                                a.relay_mode, NULL AS observed_signaling,
                                a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
                         FROM connection_audits a
                         LEFT JOIN users u ON u.id = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Sqlite>::new(
                        "SELECT a.id, a.conn_id, a.session_id, a.relay_uuid, a.client_nonce, a.source,
                                a.conn_type, a.action, a.source_peer_id, sd.hostname AS source_hostname,
                                a.source_name, a.source_ip, a.target_peer_id, td.hostname AS target_hostname,
                                td.platform AS target_platform, a.actor_user_id, u.username AS resolved_actor_username,
                                a.relay_mode,
                                CASE
                                    WHEN a.info_json IS NOT NULL
                                         AND json_valid(a.info_json)
                                         AND json_type(a.info_json) = 'object'
                                         AND json_type(a.info_json, '$._cinder_observed_signaling') = 'text'
                                    THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_observed_signaling'), 1, 32), '')
                                    ELSE NULL
                                END AS observed_signaling,
                                CASE
                                    WHEN a.info_json IS NOT NULL
                                         AND json_valid(a.info_json)
                                         AND json_type(a.info_json) = 'object'
                                         AND json_type(a.info_json, '$._cinder_webclient_correlation_id') = 'text'
                                    THEN NULLIF(substr(json_extract(a.info_json, '$._cinder_webclient_correlation_id'), 1, 64), '')
                                    ELSE NULL
                                END AS webclient_correlation_id,
                                a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
                         FROM connection_audits a
                         LEFT JOIN users u ON u.id = a.actor_user_id
                         LEFT JOIN devices sd ON sd.peer_id = a.source_peer_id
                         LEFT JOIN devices td ON td.peer_id = a.target_peer_id",
                    ),
                };
                Self::push_sqlite_audit_filters(
                    &mut qb,
                    "a.opened_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                );
                qb.push(" ORDER BY a.opened_at DESC, a.id DESC LIMIT ");
                qb.push_bind(max_rows_probe);
                let mut stream = qb.build_query_as::<ConnAuditRow>().fetch(&mut *tx);
                let mut loop_res = Ok(());
                while let Some(row) = stream.try_next().await? {
                    let rec: ConnectionAuditRecord = row.try_into()?;
                    if let Err(err) = writer.push_conn_row(&rec) {
                        loop_res = Err(err);
                        break;
                    }
                }
                drop(stream);
                loop_res
            }
            AuditKind::Files => {
                // A05: `file_audits` CSV omits `client_nonce`, so CSV precheck & SELECT exclude it
                // while JSON precheck & SELECT include every emitted field.
                let mut pre_qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Sqlite>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 length(CAST(a.path AS BLOB))
                                 + length(CAST(COALESCE(a.conn_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_peer_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_ip, '') AS BLOB))
                                 + length(CAST(a.target_peer_id AS BLOB))
                             ) AS row_bytes
                             FROM file_audits a",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Sqlite>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 length(CAST(a.path AS BLOB))
                                 + length(CAST(COALESCE(a.conn_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.client_nonce, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_peer_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.source_ip, '') AS BLOB))
                                 + length(CAST(a.target_peer_id AS BLOB))
                                 + length(CAST(COALESCE(a.actor_user_id, '') AS BLOB))
                             ) AS row_bytes
                             FROM file_audits a",
                    ),
                };
                Self::push_sqlite_audit_filters(
                    &mut pre_qb,
                    "a.created_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                );
                pre_qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ");
                pre_qb.push_bind(max_rows_probe);
                pre_qb.push(") sub WHERE sub.row_bytes > ");
                pre_qb.push_bind(max_bytes_i64);
                pre_qb.push(" LIMIT 1");
                if pre_qb
                    .build_query_scalar::<i64>()
                    .fetch_optional(&mut *tx)
                    .await?
                    .is_some()
                {
                    let _ = tx.rollback().await;
                    return Err(StoreError::PayloadTooLarge(format!(
                        "audit export exceeded maximum size limit ({max_bytes} bytes)"
                    )));
                }

                let mut qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Sqlite>::new(
                        "SELECT a.id, a.conn_id, NULL AS client_nonce, a.source_peer_id, a.source_ip,
                                a.target_peer_id,
                                CASE WHEN NULLIF(u.username, '') IS NOT NULL THEN NULL ELSE substr(a.actor_user_id, 1, 64) END AS actor_user_id,
                                u.username AS resolved_actor_username,
                                a.direction, a.is_file, a.path, a.created_at
                         FROM file_audits a
                         LEFT JOIN users u ON u.id = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Sqlite>::new(
                        "SELECT a.id, a.conn_id, a.client_nonce, a.source_peer_id, a.source_ip,
                                a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                                a.direction, a.is_file, a.path, a.created_at
                         FROM file_audits a
                         LEFT JOIN users u ON u.id = a.actor_user_id",
                    ),
                };
                Self::push_sqlite_audit_filters(
                    &mut qb,
                    "a.created_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                );
                qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ");
                qb.push_bind(max_rows_probe);
                let mut stream = qb.build_query_as::<FileAuditRow>().fetch(&mut *tx);
                let mut loop_res = Ok(());
                while let Some(row) = stream.try_next().await? {
                    let rec: FileAuditRecord = row.try_into()?;
                    if let Err(err) = writer.push_file_row(&rec) {
                        loop_res = Err(err);
                        break;
                    }
                }
                drop(stream);
                loop_res
            }
            AuditKind::Security => {
                // R09 / A05 / A06:
                // - Compute exact minified JSON byte lengths in SQLite AND project `json(a.metadata_json)`
                //   in the SELECT so multi-KB pretty-printed whitespace never enters driver memory.
                // - Cover all exported text columns (`event_type`, `actor_ip`, `target_type`,
                //   `target_id`, plus format-specific `actor_username`/`actor_user_id`) strictly
                //   matching the requested output format.
                let mut pre_qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Sqlite>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 length(CAST(a.event_type AS BLOB))
                                 + CASE
                                     WHEN NULLIF(u.username, '') IS NULL AND NULLIF(a.actor_user_id, '') IS NULL
                                     THEN length(CAST(COALESCE(a.actor_username, '') AS BLOB))
                                     ELSE 0
                                   END
                                 + length(CAST(COALESCE(a.actor_ip, '') AS BLOB))
                                 + length(CAST(COALESCE(a.target_type, '') AS BLOB))
                                 + length(CAST(COALESCE(a.target_id, '') AS BLOB))
                                 + CASE
                                     WHEN a.metadata_json IS NULL THEN 0
                                     WHEN json_valid(a.metadata_json) THEN length(CAST(json(a.metadata_json) AS BLOB))
                                     ELSE 0
                                   END
                             ) AS row_bytes
                             FROM security_audit_logs a
                             LEFT JOIN users u ON u.id = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Sqlite>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 length(CAST(a.event_type AS BLOB))
                                 + length(CAST(COALESCE(a.actor_user_id, '') AS BLOB))
                                 + length(CAST(COALESCE(a.actor_username, '') AS BLOB))
                                 + length(CAST(COALESCE(a.actor_ip, '') AS BLOB))
                                 + length(CAST(COALESCE(a.target_type, '') AS BLOB))
                                 + length(CAST(COALESCE(a.target_id, '') AS BLOB))
                                 + CASE
                                     WHEN a.metadata_json IS NULL THEN 0
                                     WHEN json_valid(a.metadata_json) THEN length(CAST(json(a.metadata_json) AS BLOB))
                                     ELSE 0
                                   END
                             ) AS row_bytes
                             FROM security_audit_logs a",
                    ),
                };
                Self::push_sqlite_audit_filters(
                    &mut pre_qb,
                    "a.created_at",
                    filter,
                    None,
                    Some("a.event_type"),
                    false,
                );
                pre_qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ");
                pre_qb.push_bind(max_rows_probe);
                pre_qb.push(") sub WHERE sub.row_bytes > ");
                pre_qb.push_bind(max_bytes_i64);
                pre_qb.push(" LIMIT 1");
                if pre_qb
                    .build_query_scalar::<i64>()
                    .fetch_optional(&mut *tx)
                    .await?
                    .is_some()
                {
                    let _ = tx.rollback().await;
                    return Err(StoreError::PayloadTooLarge(format!(
                        "audit export exceeded maximum size limit ({max_bytes} bytes)"
                    )));
                }

                let mut qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Sqlite>::new(
                        "SELECT a.id, a.event_type,
                                CASE
                                    WHEN NULLIF(u.username, '') IS NOT NULL
                                    THEN NULL
                                    ELSE substr(a.actor_user_id, 1, 64)
                                END AS actor_user_id,
                                CASE
                                    WHEN NULLIF(u.username, '') IS NOT NULL OR NULLIF(a.actor_user_id, '') IS NOT NULL
                                    THEN NULL
                                    ELSE a.actor_username
                                END AS actor_username,
                                u.username AS resolved_actor_username, a.actor_ip,
                                a.target_type, a.target_id,
                                CASE
                                    WHEN a.metadata_json IS NOT NULL AND json_valid(a.metadata_json)
                                    THEN json(a.metadata_json)
                                    ELSE NULL
                                END AS metadata_json,
                                a.created_at
                         FROM security_audit_logs a
                         LEFT JOIN users u ON u.id = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Sqlite>::new(
                        "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                                u.username AS resolved_actor_username, a.actor_ip,
                                a.target_type, a.target_id,
                                CASE
                                    WHEN a.metadata_json IS NOT NULL AND json_valid(a.metadata_json)
                                    THEN json(a.metadata_json)
                                    ELSE NULL
                                END AS metadata_json,
                                a.created_at
                         FROM security_audit_logs a
                         LEFT JOIN users u ON u.id = a.actor_user_id",
                    ),
                };
                Self::push_sqlite_audit_filters(
                    &mut qb,
                    "a.created_at",
                    filter,
                    None,
                    Some("a.event_type"),
                    false,
                );
                qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ");
                qb.push_bind(max_rows_probe);
                let mut stream = qb.build_query_as::<SecurityAuditRow>().fetch(&mut *tx);
                let mut loop_res = Ok(());
                while let Some(row) = stream.try_next().await? {
                    let rec: SecurityAuditRecord = row.try_into()?;
                    if let Err(err) = writer.push_security_row(&rec) {
                        loop_res = Err(err);
                        break;
                    }
                }
                drop(stream);
                loop_res
            }
        };

        let _ = tx.rollback().await;
        res?;
        writer.finish()
    }

    /// Seals zombie unclosed `client_report` connection audits whose host crashed, rebooted,
    /// went offline, or left an orphan pre-auth `action = 'new'` handshake without sending `close`.
    pub async fn seal_stale_unclosed_client_audits(
        &self,
        online_peer_ids: &[String],
        active_relay_targets: &[String],
        seal_offline_hosts: bool,
    ) -> Result<u64, StoreError> {
        use std::collections::HashSet;

        let now = now_ms();
        let preauth_cutoff = now.saturating_sub(10 * 60 * 1000); // 10 minutes
        let offline_cutoff = now.saturating_sub(5 * 60 * 1000); // 5 minutes
        let max_age_cutoff = now.saturating_sub(24 * 60 * 60 * 1000); // 24 hours

        type StaleAuditRow = (String, String, Option<String>, Option<String>, i64);
        let rows: Vec<StaleAuditRow> = sqlx::query_as(
            "SELECT id, target_peer_id, action, session_id, opened_at
             FROM connection_audits
             WHERE source = 'client_report'
               AND closed_at IS NULL
               AND opened_at < ?
             ORDER BY opened_at ASC
             LIMIT 500",
        )
        .bind(offline_cutoff)
        .fetch_all(&self.read_pool)
        .await?;

        if rows.is_empty() {
            return Ok(0);
        }

        let online_set: HashSet<&str> = online_peer_ids.iter().map(String::as_str).collect();
        let active_relay_set: HashSet<&str> =
            active_relay_targets.iter().map(String::as_str).collect();

        let mut to_seal: Vec<(String, i64)> = Vec::new();
        for (id, target_peer_id, action, session_id, opened_at) in rows {
            let is_preauth_new = action.as_deref() == Some("new")
                && session_id
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(|s| s.is_empty() || s == "0");
            if is_preauth_new && opened_at < preauth_cutoff {
                to_seal.push((id, opened_at));
                continue;
            }
            if active_relay_set.contains(target_peer_id.as_str()) {
                continue;
            }
            if opened_at < max_age_cutoff
                || (seal_offline_hosts
                    && opened_at < offline_cutoff
                    && !online_set.contains(target_peer_id.as_str()))
            {
                to_seal.push((id, now));
            }
        }

        if to_seal.is_empty() {
            return Ok(0);
        }

        let mut tx = self.begin_write().await?;
        let mut sealed = 0u64;
        for (row_id, close_ts) in to_seal {
            let r = sqlx::query(
                "UPDATE connection_audits
                 SET closed_at = ?
                 WHERE id = ? AND closed_at IS NULL",
            )
            .bind(close_ts)
            .bind(&row_id)
            .execute(&mut *tx)
            .await?;
            sealed += r.rows_affected();
        }
        tx.commit().await?;
        Ok(sealed)
    }
}
