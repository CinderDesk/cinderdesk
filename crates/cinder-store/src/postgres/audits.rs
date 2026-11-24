use crate::error::StoreError;
use crate::models::{
    ConnAuditInput, ConnectionAuditRecord, FileAuditInput, FileAuditRecord, SecurityAuditInput,
};
use crate::postgres::{PgStore, is_pg_unique_violation};
use cinder_core::CompletedSession;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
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
    source_name: Option<String>,
    source_ip: Option<String>,
    target_peer_id: String,
    actor_user_id: Option<String>,
    relay_mode: Option<String>,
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

impl From<PgConnAuditRow> for ConnectionAuditRecord {
    fn from(r: PgConnAuditRow) -> Self {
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
            source_name: r.source_name,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            actor_user_id: r.actor_user_id,
            relay_mode: r.relay_mode,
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
            direction: row.try_get("direction")?,
            is_file: row.try_get("is_file")?,
            path: row.try_get("path")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl From<PgFileAuditRow> for FileAuditRecord {
    fn from(r: PgFileAuditRow) -> Self {
        Self {
            id: r.id.to_string(),
            conn_id: r.conn_id,
            client_nonce: r.client_nonce,
            source_peer_id: r.source_peer_id,
            source_ip: r.source_ip,
            target_peer_id: r.target_peer_id,
            direction: i32::from(r.direction),
            is_file: r.is_file,
            path: r.path,
            created_at: r.created_at,
        }
    }
}

impl PgStore {
    pub async fn record_conn_audit(&self, input: ConnAuditInput) -> Result<bool, StoreError> {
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
        let info_val: Option<Value> = input
            .info_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());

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
             ) VALUES ($1, $2, $3, $4, 'client_report', $5, $6, $7, $8, $9, $10, $11, NULL, 'unknown', NULL, NULL, $12, $13, $14, $15)",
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
        let files_val: Option<Value> = input
            .files_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());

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
                            target_peer_id, actor_user_id, relay_mode, bytes_tx, bytes_rx,
                            opened_at, closed_at, duration_ms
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
                            target_peer_id, actor_user_id, relay_mode, bytes_tx, bytes_rx,
                            opened_at, closed_at, duration_ms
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
}
