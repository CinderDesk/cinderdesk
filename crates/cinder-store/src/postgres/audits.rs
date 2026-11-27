use crate::audit_export::{
    BoundedAuditWriter, CONN_CSV_HEADERS, FILE_CSV_HEADERS, SECURITY_CSV_HEADERS,
};
use crate::error::StoreError;
use crate::models::{
    AuditCursor, AuditExportFormat, AuditExportResult, AuditKind, AuditPage, AuditQueryFilter,
    ConnAuditInput, ConnectionAuditRecord, FileAuditInput, FileAuditRecord, SecurityAuditInput,
    SecurityAuditRecord, dt_to_us, encode_conn_audit_info_postgres, format_audit_actor_display,
    sanitize_observed_signaling, split_conn_audit_relay_mode, us_to_dt,
};
use crate::postgres::admin::PgSecurityAuditRow;
use crate::postgres::{PgStore, is_pg_unique_violation};
use cinder_core::CompletedSession;
use futures_util::TryStreamExt;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Postgres, QueryBuilder, Row};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
struct PgConnAuditRow {
    id: Uuid,
    conn_id: Option<String>,
    session_id: Option<String>,
    relay_uuid: Option<String>,
    client_nonce: Option<String>,
    source: String,
    conn_type: Option<i16>,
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
    bytes_tx: Option<i64>,
    bytes_rx: Option<i64>,
    opened_at: OffsetDateTime,
    closed_at: Option<OffsetDateTime>,
    duration_ms: Option<i64>,
}

impl<'r> FromRow<'r, PgRow> for PgConnAuditRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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
            bytes_tx: row.try_get("bytes_tx")?,
            bytes_rx: row.try_get("bytes_rx")?,
            opened_at: row.try_get("opened_at")?,
            closed_at: row.try_get("closed_at")?,
            duration_ms: row.try_get("duration_ms")?,
        })
    }
}

impl From<PgConnAuditRow> for ConnectionAuditRecord {
    fn from(r: PgConnAuditRow) -> Self {
        let actor_display = format_audit_actor_display(
            r.resolved_actor_username.as_deref(),
            r.actor_user_id.as_deref(),
            None,
        );
        Self {
            id: r.id.to_string(),
            conn_id: r.conn_id,
            session_id: r.session_id,
            relay_uuid: r.relay_uuid,
            client_nonce: r.client_nonce,
            source: r.source,
            conn_type: r.conn_type.map(i32::from),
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
            bytes_tx: r.bytes_tx,
            bytes_rx: r.bytes_rx,
            opened_at: r.opened_at,
            closed_at: r.closed_at,
            duration_ms: r.duration_ms,
        }
    }
}

#[derive(Debug)]
struct PgFileAuditRow {
    id: Uuid,
    conn_id: Option<String>,
    client_nonce: Option<String>,
    source_peer_id: Option<String>,
    source_ip: Option<String>,
    target_peer_id: String,
    actor_user_id: Option<String>,
    resolved_actor_username: Option<String>,
    direction: i16,
    is_file: bool,
    path: String,
    created_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgFileAuditRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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

impl From<PgFileAuditRow> for FileAuditRecord {
    fn from(r: PgFileAuditRow) -> Self {
        let actor_display = format_audit_actor_display(
            r.resolved_actor_username.as_deref(),
            r.actor_user_id.as_deref(),
            None,
        );
        Self {
            id: r.id.to_string(),
            conn_id: r.conn_id,
            client_nonce: r.client_nonce,
            source_peer_id: r.source_peer_id,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            actor_user_id: r.actor_user_id,
            actor_display: Some(actor_display),
            direction: i32::from(r.direction),
            is_file: r.is_file,
            path: r.path,
            created_at: r.created_at,
        }
    }
}

impl PgStore {
    pub async fn record_conn_audit(&self, input: ConnAuditInput) -> Result<bool, StoreError> {
        self.record_conn_audit_with_mode(input, None).await
    }

    pub async fn record_conn_audit_with_mode(
        &self,
        input: ConnAuditInput,
        relay_mode: Option<&str>,
    ) -> Result<bool, StoreError> {
        let (effective_relay_mode, observed_signaling) = split_conn_audit_relay_mode(relay_mode);
        let id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let is_close = input.action.as_deref() == Some("close");
        // N14: Enforce consistent i16 range validation across both SQLite and PostgreSQL.
        let conn_type_i16 = match input.conn_type {
            Some(v) => Some(i16::try_from(v).map_err(|_| {
                StoreError::Validation(format!("conn_type out of valid i16 range: {v}"))
            })?),
            None => None,
        };
        let info_val: Option<Value> =
            encode_conn_audit_info_postgres(input.info_json.as_deref(), observed_signaling);

        let mut tx = self.pool.begin().await?;
        let mut opened_at = now;
        let mut closed_at = if is_close { Some(now) } else { None };
        let mut duration_ms: Option<i64> = None;
        let mut correlated_open_id: Option<Uuid> = None;
        let close_sid = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut sessionless_seal_ids: Vec<Uuid> = Vec::new();

        // R07: Serialize all session-less (`session_id IS NULL`) client_report writes sharing
        // the same `(target_peer_id, conn_id)` so concurrent open/classify/close commits observe
        // a strict serializable order and a close never seals later reused-conn_id rows.
        if close_sid.is_none()
            && let Some(cid) = input.conn_id.as_deref()
        {
            let lock_key = format!(
                "cinderdesk:audit_sessionless:{}:{}",
                input.target_peer_id, cid
            );
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(&lock_key)
                .execute(&mut *tx)
                .await?;
        }

        if is_close && let Some(cid) = input.conn_id.as_deref() {
            let prior: Option<(Uuid, OffsetDateTime)> = if let Some(sid) = close_sid {
                sqlx::query_as(
                    "SELECT id, opened_at
                     FROM connection_audits
                     WHERE source = 'client_report'
                       AND target_peer_id = $1
                       AND conn_id = $2
                       AND session_id = $3
                       AND COALESCE(action, '') != 'close'
                       AND closed_at IS NULL
                     ORDER BY CASE WHEN action = 'new' THEN 0 ELSE 1 END ASC,
                              opened_at DESC
                     LIMIT 1
                     FOR UPDATE",
                )
                .bind(&input.target_peer_id)
                .bind(cid)
                .bind(sid)
                .fetch_optional(&mut *tx)
                .await?
            } else {
                // Single-snapshot `FOR UPDATE` fetch of the exact candidate set; count ambiguity
                // and collect the exact IDs to seal from this single locked set (R07).
                let candidates: Vec<(Uuid, Option<String>, OffsetDateTime)> = sqlx::query_as(
                    "SELECT id, action, opened_at
                     FROM connection_audits
                     WHERE source = 'client_report'
                       AND target_peer_id = $1
                       AND conn_id = $2
                       AND session_id IS NULL
                       AND COALESCE(action, '') != 'close'
                       AND closed_at IS NULL
                     ORDER BY CASE WHEN action = 'new' THEN 0 ELSE 1 END ASC,
                              opened_at DESC
                     FOR UPDATE",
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
                        .map(|(row_id, _, _)| *row_id)
                        .collect();
                    Some((*first_id, *first_opened_at))
                } else {
                    None
                }
            };

            if let Some((orig_id, orig_opened_at)) = prior {
                opened_at = orig_opened_at;
                closed_at = Some(now);
                duration_ms = Some(
                    i64::try_from((now - orig_opened_at).whole_milliseconds().max(0))
                        .unwrap_or(i64::MAX),
                );
                correlated_open_id = Some(orig_id);
            }
        }

        let res = sqlx::query(
            "INSERT INTO connection_audits (
                id, conn_id, session_id, client_nonce, source, conn_type, action,
                source_peer_id, source_name, source_ip, target_peer_id, target_hw_uuid,
                actor_user_id, relay_mode, bytes_tx, bytes_rx, opened_at, closed_at, duration_ms, info_json
             ) VALUES ($1, $2, $3, $4, 'client_report', $5, $6, $7, $8, $9, $10, $11, NULL, $12, NULL, NULL, $13, $14, $15, $16)",
        )
        .bind(id)
        .bind(&input.conn_id)
        .bind(&input.session_id)
        .bind(&input.client_nonce)
        .bind(conn_type_i16)
        .bind(&input.action)
        .bind(&input.source_peer_id)
        .bind(&input.source_name)
        .bind(&input.source_ip)
        .bind(&input.target_peer_id)
        .bind(&input.target_hw_uuid)
        .bind(effective_relay_mode)
        .bind(opened_at)
        .bind(closed_at)
        .bind(duration_ms)
        .bind(&info_val)
        .execute(&mut *tx)
        .await;

        match res {
            Ok(_) => {
                if let (Some(orig_id), Some(c_at), Some(dur)) =
                    (correlated_open_id, closed_at, duration_ms)
                {
                    sqlx::query(
                        "UPDATE connection_audits
                         SET closed_at = $1, duration_ms = $2
                         WHERE id = $3 AND closed_at IS NULL",
                    )
                    .bind(c_at)
                    .bind(dur)
                    .bind(orig_id)
                    .execute(&mut *tx)
                    .await?;
                }
                // F13: Seal remaining unclosed stage rows belonging strictly to the SAME session
                // (never touching other concurrent sessions sharing the same conn_id).
                if is_close && let (Some(cid), Some(c_at)) = (input.conn_id.as_deref(), closed_at) {
                    if let Some(sid) = close_sid {
                        sqlx::query(
                            "UPDATE connection_audits
                             SET closed_at = $1
                             WHERE source = 'client_report'
                               AND target_peer_id = $2
                               AND conn_id = $3
                               AND session_id = $4
                               AND COALESCE(action, '') != 'close'
                               AND closed_at IS NULL
                               AND id != $5",
                        )
                        .bind(c_at)
                        .bind(&input.target_peer_id)
                        .bind(cid)
                        .bind(sid)
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                    } else if !sessionless_seal_ids.is_empty() {
                        sqlx::query(
                            "UPDATE connection_audits
                             SET closed_at = $1
                             WHERE id = ANY($2)
                               AND closed_at IS NULL",
                        )
                        .bind(c_at)
                        .bind(&sessionless_seal_ids)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                tx.commit().await?;
                Ok(true)
            }
            Err(err) if is_pg_unique_violation(&err) => {
                tx.rollback().await?;
                Ok(false)
            }
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    pub async fn record_completed_relay_session(
        &self,
        session: &CompletedSession,
    ) -> Result<(), StoreError> {
        let id = Uuid::now_v7();
        let duration_ms = i64::try_from(
            (session.closed_at - session.started_at)
                .whole_milliseconds()
                .max(0),
        )
        .unwrap_or(i64::MAX);
        let source_ip = session.source_remote_addr.ip().to_string();

        let res = sqlx::query(
            "INSERT INTO connection_audits (
                id, session_id, relay_uuid, source, conn_type, action,
                source_peer_id, source_ip, target_peer_id, actor_user_id,
                relay_mode, bytes_tx, bytes_rx, opened_at, closed_at, duration_ms
             ) VALUES ($1, $2, $3, 'server_relay', NULL, 'close', $4, $5, $6, NULL, 'relay', $7, $8, $9, $10, $11)",
        )
        .bind(id)
        .bind(session.session_id.to_string())
        .bind(&session.relay_uuid)
        .bind(&session.source_peer_id)
        .bind(&source_ip)
        .bind(&session.target_peer_id)
        .bind(session.bytes_tx as i64)
        .bind(session.bytes_rx as i64)
        .bind(session.started_at)
        .bind(session.closed_at)
        .bind(duration_ms)
        .execute(&self.pool)
        .await;

        match res {
            Ok(_) => Ok(()),
            Err(err) if is_pg_unique_violation(&err) => Ok(()),
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    pub async fn record_file_audit(&self, input: FileAuditInput) -> Result<bool, StoreError> {
        let id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let direction: i16 = if input.direction == 1 { 1 } else { 0 };
        let files_val: Option<Value> =
            crate::models::normalize_audit_json_value(input.files_json.as_deref());

        let res = sqlx::query(
            "INSERT INTO file_audits (
                id, conn_id, client_nonce, source_peer_id, source_ip,
                target_peer_id, target_hw_uuid, actor_user_id,
                direction, is_file, path, files_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $9, $10, $11, $12)",
        )
        .bind(id)
        .bind(&input.conn_id)
        .bind(&input.client_nonce)
        .bind(&input.source_peer_id)
        .bind(&input.source_ip)
        .bind(&input.target_peer_id)
        .bind(&input.target_hw_uuid)
        .bind(direction)
        .bind(input.is_file)
        .bind(&input.path)
        .bind(&files_val)
        .bind(now)
        .execute(&self.pool)
        .await;

        match res {
            Ok(_) => Ok(true),
            Err(err) if is_pg_unique_violation(&err) => Ok(false),
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    pub(crate) async fn insert_security_audit_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        input: SecurityAuditInput<'_>,
    ) -> Result<(), StoreError> {
        let id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let meta_val: Option<Value> = input
            .metadata_json
            .and_then(|s| serde_json::from_str(s).ok());
        sqlx::query(
            "INSERT INTO security_audit_logs (
                id, event_type, actor_user_id, actor_username, actor_ip,
                target_type, target_id, metadata_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(id)
        .bind(input.event_type)
        .bind(input.actor_user_id)
        .bind(input.actor_username)
        .bind(input.actor_ip)
        .bind(input.target_type)
        .bind(input.target_id)
        .bind(&meta_val)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub async fn record_security_audit(
        &self,
        input: SecurityAuditInput<'_>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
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
        let rows: Vec<PgConnAuditRow> = match target_peer_id {
            Some(pid) => {
                sqlx::query_as(
                    "SELECT id, conn_id, session_id, relay_uuid, client_nonce, source,
                            conn_type, action, source_peer_id, source_name, source_ip,
                            target_peer_id, actor_user_id, relay_mode,
                            CASE
                                WHEN jsonb_typeof(info_json) = 'object'
                                     AND jsonb_typeof(info_json->'_cinder_observed_signaling') = 'string'
                                THEN NULLIF(left(info_json->>'_cinder_observed_signaling', 32), '')
                                ELSE NULL
                            END AS observed_signaling,
                            bytes_tx, bytes_rx, opened_at, closed_at, duration_ms
                     FROM connection_audits
                     WHERE target_peer_id = $1
                     ORDER BY opened_at DESC
                     LIMIT $2",
                )
                .bind(pid)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT id, conn_id, session_id, relay_uuid, client_nonce, source,
                            conn_type, action, source_peer_id, source_name, source_ip,
                            target_peer_id, actor_user_id, relay_mode,
                            CASE
                                WHEN jsonb_typeof(info_json) = 'object'
                                     AND jsonb_typeof(info_json->'_cinder_observed_signaling') = 'string'
                                THEN NULLIF(left(info_json->>'_cinder_observed_signaling', 32), '')
                                ELSE NULL
                            END AS observed_signaling,
                            bytes_tx, bytes_rx, opened_at, closed_at, duration_ms
                     FROM connection_audits
                     ORDER BY opened_at DESC
                     LIMIT $1",
                )
                .bind(limit)
                .fetch_all(&self.pool)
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
        let rows: Vec<PgFileAuditRow> = match target_peer_id {
            Some(pid) => {
                sqlx::query_as(
                    "SELECT id, conn_id, client_nonce, source_peer_id, source_ip,
                            target_peer_id, direction, is_file, path, created_at
                     FROM file_audits
                     WHERE target_peer_id = $1
                     ORDER BY created_at DESC
                     LIMIT $2",
                )
                .bind(pid)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT id, conn_id, client_nonce, source_peer_id, source_ip,
                            target_peer_id, direction, is_file, path, created_at
                     FROM file_audits
                     ORDER BY created_at DESC
                     LIMIT $1",
                )
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows.into_iter().map(Into::into).collect())
    }

    fn push_pg_audit_filters(
        qb: &mut QueryBuilder<Postgres>,
        time_col: &'static str,
        filter: &AuditQueryFilter,
        peer_col: Option<&'static str>,
        event_col: Option<&'static str>,
        include_cursor: bool,
    ) -> Result<(), StoreError> {
        let mut has_where = false;
        let mut push_cond = |qb: &mut QueryBuilder<Postgres>| {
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
            push_cond(qb);
            qb.push(time_col).push(" >= ").push_bind(from);
        }

        if let Some(to) = filter.to {
            push_cond(qb);
            qb.push(time_col).push(" <= ").push_bind(to);
        }

        if include_cursor && let Some(ref cursor) = filter.cursor {
            let cursor_dt = us_to_dt(cursor.time_us)?;
            let cursor_uuid = Uuid::parse_str(cursor.id.trim())
                .map_err(|_| StoreError::Validation("invalid audit cursor id".to_owned()))?;
            push_cond(qb);
            qb.push("(")
                .push(time_col)
                .push(", a.id) < (")
                .push_bind(cursor_dt)
                .push(", ")
                .push_bind(cursor_uuid)
                .push(")");
        }

        Ok(())
    }

    pub async fn query_conn_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<ConnectionAuditRecord>, StoreError> {
        let limit = filter.limit.clamp(1, 500) as usize;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let mut count_qb =
            QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM connection_audits a");
        Self::push_pg_audit_filters(
            &mut count_qb,
            "a.opened_at",
            filter,
            Some("a.target_peer_id"),
            None,
            false,
        )?;
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&mut *tx).await?;

        let mut qb = QueryBuilder::<Postgres>::new(
            "SELECT a.id, a.conn_id, a.session_id, a.relay_uuid, a.client_nonce, a.source,
                    a.conn_type, a.action, a.source_peer_id,
                    COALESCE(NULLIF(sd.alias, ''), sd.hostname) AS source_hostname,
                    a.source_name, a.source_ip, a.target_peer_id,
                    COALESCE(NULLIF(td.alias, ''), td.hostname) AS target_hostname,
                    td.platform AS target_platform,
                    a.actor_user_id, u.username AS resolved_actor_username,
                    a.relay_mode,
                    CASE
                        WHEN jsonb_typeof(a.info_json) = 'object'
                             AND jsonb_typeof(a.info_json->'_cinder_observed_signaling') = 'string'
                        THEN NULLIF(left(a.info_json->>'_cinder_observed_signaling', 32), '')
                        ELSE NULL
                    END AS observed_signaling,
                    a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
             FROM connection_audits a
             LEFT JOIN users u ON u.id::text = a.actor_user_id
             LEFT JOIN devices sd ON sd.peer_id = a.source_peer_id
             LEFT JOIN devices td ON td.peer_id = a.target_peer_id",
        );
        Self::push_pg_audit_filters(
            &mut qb,
            "a.opened_at",
            filter,
            Some("a.target_peer_id"),
            None,
            true,
        )?;
        qb.push(" ORDER BY a.opened_at DESC, a.id DESC LIMIT ")
            .push_bind((limit + 1) as i64);
        if filter.cursor.is_none() && filter.offset > 0 {
            qb.push(" OFFSET ").push_bind(filter.offset as i64);
        }

        let rows: Vec<PgConnAuditRow> = qb.build_query_as().fetch_all(&mut *tx).await?;
        tx.rollback().await?;

        let mut items: Vec<ConnectionAuditRecord> = rows.into_iter().map(Into::into).collect();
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
        let limit = filter.limit.clamp(1, 500) as usize;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let mut count_qb = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM file_audits a");
        Self::push_pg_audit_filters(
            &mut count_qb,
            "a.created_at",
            filter,
            Some("a.target_peer_id"),
            None,
            false,
        )?;
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&mut *tx).await?;

        let mut qb = QueryBuilder::<Postgres>::new(
            "SELECT a.id, a.conn_id, a.client_nonce, a.source_peer_id, a.source_ip,
                    a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                    a.direction, a.is_file, a.path, a.created_at
             FROM file_audits a
             LEFT JOIN users u ON u.id::text = a.actor_user_id",
        );
        Self::push_pg_audit_filters(
            &mut qb,
            "a.created_at",
            filter,
            Some("a.target_peer_id"),
            None,
            true,
        )?;
        qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ")
            .push_bind((limit + 1) as i64);
        if filter.cursor.is_none() && filter.offset > 0 {
            qb.push(" OFFSET ").push_bind(filter.offset as i64);
        }

        let rows: Vec<PgFileAuditRow> = qb.build_query_as().fetch_all(&mut *tx).await?;
        tx.rollback().await?;

        let mut items: Vec<FileAuditRecord> = rows.into_iter().map(Into::into).collect();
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
        let limit = filter.limit.clamp(1, 500) as usize;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let mut count_qb =
            QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM security_audit_logs a");
        Self::push_pg_audit_filters(
            &mut count_qb,
            "a.created_at",
            filter,
            None,
            Some("a.event_type"),
            false,
        )?;
        let (total,): (i64,) = count_qb.build_query_as().fetch_one(&mut *tx).await?;

        let mut qb = QueryBuilder::<Postgres>::new(
            "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                    u.username AS resolved_actor_username, a.actor_ip,
                    a.target_type, a.target_id, a.metadata_json, a.created_at
             FROM security_audit_logs a
             LEFT JOIN users u ON u.id::text = a.actor_user_id",
        );
        Self::push_pg_audit_filters(
            &mut qb,
            "a.created_at",
            filter,
            None,
            Some("a.event_type"),
            true,
        )?;
        qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ")
            .push_bind((limit + 1) as i64);
        if filter.cursor.is_none() && filter.offset > 0 {
            qb.push(" OFFSET ").push_bind(filter.offset as i64);
        }

        let rows: Vec<PgSecurityAuditRow> = qb.build_query_as().fetch_all(&mut *tx).await?;
        tx.rollback().await?;

        let mut items: Vec<SecurityAuditRecord> = rows.into_iter().map(Into::into).collect();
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
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let max_rows_probe = i64::try_from(max_rows.saturating_add(1)).unwrap_or(i64::MAX);
        let max_bytes_i64 = i64::try_from(max_bytes).unwrap_or(i64::MAX);
        // JSONB `::text` inserts at most one space after `:` and `,` (<= 1.5x compact JSON).
        // Using 2x headroom guarantees exact-boundary legal exports (`== max_bytes`) never false-positive
        // while rejecting oversized historical JSONB rows in SQL before driver decoding (R09).
        let max_jsonb_bytes_i64 = max_bytes_i64.saturating_mul(2);

        let res: Result<(), StoreError> = match kind {
            AuditKind::Connections => {
                // R09 / A05: Pre-check raw row byte lower-bounds inside SQL strictly for columns
                // emitted in the requested format so unexported columns (e.g. `relay_uuid` and
                // `client_nonce` in CSV) never cause false 413s or materialize in Rust memory.
                let mut pre_qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Postgres>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 octet_length(COALESCE(a.source_name, ''))
                                 + octet_length(COALESCE(a.source_ip, ''))
                                 + octet_length(COALESCE(a.source_peer_id, ''))
                                 + octet_length(a.target_peer_id)
                                 + octet_length(COALESCE(a.conn_id, ''))
                                 + octet_length(COALESCE(a.session_id, ''))
                                 + octet_length(a.source)
                                 + octet_length(COALESCE(a.action, ''))
                                 + octet_length(COALESCE(a.relay_mode, ''))
                             )::bigint AS row_bytes
                             FROM connection_audits a",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Postgres>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 octet_length(COALESCE(a.source_name, ''))
                                 + octet_length(COALESCE(a.source_ip, ''))
                                 + octet_length(COALESCE(a.source_peer_id, ''))
                                 + octet_length(a.target_peer_id)
                                 + octet_length(COALESCE(a.conn_id, ''))
                                 + octet_length(COALESCE(a.session_id, ''))
                                 + octet_length(COALESCE(a.relay_uuid, ''))
                                 + octet_length(COALESCE(a.client_nonce, ''))
                                 + octet_length(a.source)
                                 + octet_length(COALESCE(a.action, ''))
                                 + octet_length(COALESCE(a.relay_mode, ''))
                                 + octet_length(COALESCE(a.actor_user_id, ''))
                             )::bigint AS row_bytes
                             FROM connection_audits a",
                    ),
                };
                Self::push_pg_audit_filters(
                    &mut pre_qb,
                    "a.opened_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                )?;
                pre_qb.push(" ORDER BY a.opened_at DESC, a.id DESC LIMIT ");
                pre_qb.push_bind(max_rows_probe);
                pre_qb.push(") sub WHERE sub.row_bytes > ");
                pre_qb.push_bind(max_bytes_i64);
                pre_qb.push(" LIMIT 1");
                if pre_qb
                    .build_query_scalar::<i32>()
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
                    AuditExportFormat::Csv => QueryBuilder::<Postgres>::new(
                        "SELECT a.id, a.conn_id, a.session_id, NULL::text AS relay_uuid, NULL::text AS client_nonce,
                                a.source, a.conn_type, a.action, a.source_peer_id, a.source_name,
                                a.source_ip, a.target_peer_id,
                                CASE WHEN NULLIF(u.username, '') IS NOT NULL THEN NULL ELSE left(a.actor_user_id, 64) END AS actor_user_id,
                                u.username AS resolved_actor_username,
                                a.relay_mode, NULL::text AS observed_signaling,
                                a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
                         FROM connection_audits a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Postgres>::new(
                        "SELECT a.id, a.conn_id, a.session_id, a.relay_uuid, a.client_nonce, a.source,
                                a.conn_type, a.action, a.source_peer_id, a.source_name, a.source_ip,
                                a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                                a.relay_mode,
                                CASE
                                    WHEN jsonb_typeof(a.info_json) = 'object'
                                         AND jsonb_typeof(a.info_json->'_cinder_observed_signaling') = 'string'
                                    THEN NULLIF(left(a.info_json->>'_cinder_observed_signaling', 32), '')
                                    ELSE NULL
                                END AS observed_signaling,
                                a.bytes_tx, a.bytes_rx, a.opened_at, a.closed_at, a.duration_ms
                         FROM connection_audits a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                };
                Self::push_pg_audit_filters(
                    &mut qb,
                    "a.opened_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                )?;
                qb.push(" ORDER BY a.opened_at DESC, a.id DESC");
                let mut stream = qb.build_query_as::<PgConnAuditRow>().fetch(&mut *tx);
                let mut loop_res = Ok(());
                while let Some(row) = stream.try_next().await? {
                    let rec: ConnectionAuditRecord = row.into();
                    if let Err(err) = writer.push_conn_row(&rec) {
                        loop_res = Err(err);
                        break;
                    }
                }
                drop(stream);
                loop_res
            }
            AuditKind::Files => {
                // A05: `file_audits` CSV omits `client_nonce`, so CSV precheck & SELECT exclude it.
                let mut pre_qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Postgres>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 octet_length(a.path)
                                 + octet_length(COALESCE(a.conn_id, ''))
                                 + octet_length(COALESCE(a.source_peer_id, ''))
                                 + octet_length(COALESCE(a.source_ip, ''))
                                 + octet_length(a.target_peer_id)
                             )::bigint AS row_bytes
                             FROM file_audits a",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Postgres>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 octet_length(a.path)
                                 + octet_length(COALESCE(a.conn_id, ''))
                                 + octet_length(COALESCE(a.client_nonce, ''))
                                 + octet_length(COALESCE(a.source_peer_id, ''))
                                 + octet_length(COALESCE(a.source_ip, ''))
                                 + octet_length(a.target_peer_id)
                                 + octet_length(COALESCE(a.actor_user_id, ''))
                             )::bigint AS row_bytes
                             FROM file_audits a",
                    ),
                };
                Self::push_pg_audit_filters(
                    &mut pre_qb,
                    "a.created_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                )?;
                pre_qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ");
                pre_qb.push_bind(max_rows_probe);
                pre_qb.push(") sub WHERE sub.row_bytes > ");
                pre_qb.push_bind(max_bytes_i64);
                pre_qb.push(" LIMIT 1");
                if pre_qb
                    .build_query_scalar::<i32>()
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
                    AuditExportFormat::Csv => QueryBuilder::<Postgres>::new(
                        "SELECT a.id, a.conn_id, NULL::text AS client_nonce, a.source_peer_id, a.source_ip,
                                a.target_peer_id,
                                CASE WHEN NULLIF(u.username, '') IS NOT NULL THEN NULL ELSE left(a.actor_user_id, 64) END AS actor_user_id,
                                u.username AS resolved_actor_username,
                                a.direction, a.is_file, a.path, a.created_at
                         FROM file_audits a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Postgres>::new(
                        "SELECT a.id, a.conn_id, a.client_nonce, a.source_peer_id, a.source_ip,
                                a.target_peer_id, a.actor_user_id, u.username AS resolved_actor_username,
                                a.direction, a.is_file, a.path, a.created_at
                         FROM file_audits a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                };
                Self::push_pg_audit_filters(
                    &mut qb,
                    "a.created_at",
                    filter,
                    Some("a.target_peer_id"),
                    None,
                    false,
                )?;
                qb.push(" ORDER BY a.created_at DESC, a.id DESC");
                let mut stream = qb.build_query_as::<PgFileAuditRow>().fetch(&mut *tx);
                let mut loop_res = Ok(());
                while let Some(row) = stream.try_next().await? {
                    let rec: FileAuditRecord = row.into();
                    if let Err(err) = writer.push_file_row(&rec) {
                        loop_res = Err(err);
                        break;
                    }
                }
                drop(stream);
                loop_res
            }
            AuditKind::Security => {
                // R09 / A05 / A06: Cover ALL exported text columns (`event_type`, `actor_ip`,
                // `target_type`, `target_id`, plus format-specific `actor_username`/`actor_user_id`)
                // matching the requested output format and bound `metadata_json::text`.
                let mut pre_qb = match format {
                    AuditExportFormat::Csv => QueryBuilder::<Postgres>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 octet_length(a.event_type)
                                 + CASE
                                     WHEN NULLIF(u.username, '') IS NULL AND NULLIF(a.actor_user_id, '') IS NULL
                                     THEN octet_length(COALESCE(a.actor_username, ''))
                                     ELSE 0
                                   END
                                 + octet_length(COALESCE(a.actor_ip, ''))
                                 + octet_length(COALESCE(a.target_type, ''))
                                 + octet_length(COALESCE(a.target_id, ''))
                             )::bigint AS text_bytes,
                             octet_length(COALESCE(a.metadata_json::text, ''))::bigint AS meta_bytes
                             FROM security_audit_logs a
                             LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Postgres>::new(
                        "SELECT 1 FROM (
                             SELECT (
                                 octet_length(a.event_type)
                                 + octet_length(COALESCE(a.actor_user_id, ''))
                                 + octet_length(COALESCE(a.actor_username, ''))
                                 + octet_length(COALESCE(a.actor_ip, ''))
                                 + octet_length(COALESCE(a.target_type, ''))
                                 + octet_length(COALESCE(a.target_id, ''))
                             )::bigint AS text_bytes,
                             octet_length(COALESCE(a.metadata_json::text, ''))::bigint AS meta_bytes
                             FROM security_audit_logs a",
                    ),
                };
                Self::push_pg_audit_filters(
                    &mut pre_qb,
                    "a.created_at",
                    filter,
                    None,
                    Some("a.event_type"),
                    false,
                )?;
                pre_qb.push(" ORDER BY a.created_at DESC, a.id DESC LIMIT ");
                pre_qb.push_bind(max_rows_probe);
                pre_qb.push(") sub WHERE sub.text_bytes > ");
                pre_qb.push_bind(max_bytes_i64);
                pre_qb.push(" OR sub.meta_bytes > ");
                pre_qb.push_bind(max_jsonb_bytes_i64);
                pre_qb.push(" LIMIT 1");
                if pre_qb
                    .build_query_scalar::<i32>()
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
                    AuditExportFormat::Csv => QueryBuilder::<Postgres>::new(
                        "SELECT a.id, a.event_type,
                                CASE
                                    WHEN NULLIF(u.username, '') IS NOT NULL
                                    THEN NULL
                                    ELSE left(a.actor_user_id, 64)
                                END AS actor_user_id,
                                CASE
                                    WHEN NULLIF(u.username, '') IS NOT NULL OR NULLIF(a.actor_user_id, '') IS NOT NULL
                                    THEN NULL
                                    ELSE a.actor_username
                                END AS actor_username,
                                u.username AS resolved_actor_username, a.actor_ip,
                                a.target_type, a.target_id, a.metadata_json, a.created_at
                         FROM security_audit_logs a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                    AuditExportFormat::Json => QueryBuilder::<Postgres>::new(
                        "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                                u.username AS resolved_actor_username, a.actor_ip,
                                a.target_type, a.target_id, a.metadata_json, a.created_at
                         FROM security_audit_logs a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id",
                    ),
                };
                Self::push_pg_audit_filters(
                    &mut qb,
                    "a.created_at",
                    filter,
                    None,
                    Some("a.event_type"),
                    false,
                )?;
                qb.push(" ORDER BY a.created_at DESC, a.id DESC");
                let mut stream = qb.build_query_as::<PgSecurityAuditRow>().fetch(&mut *tx);
                let mut loop_res = Ok(());
                while let Some(row) = stream.try_next().await? {
                    let rec: SecurityAuditRecord = row.into();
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
}
