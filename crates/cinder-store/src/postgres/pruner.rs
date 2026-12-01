use crate::error::StoreError;
use crate::models::{
    AUDIT_PRUNE_BATCH_SIZE, MAX_AUDIT_RETENTION_DAYS, PruneSummary, SETTING_AUDIT_RETENTION_DAYS,
};
use crate::postgres::PgStore;
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use tokio_util::sync::CancellationToken;
use tracing::warn;

impl PgStore {
    async fn begin_prune_batch_tx(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<sqlx::Transaction<'_, sqlx::Postgres>>, StoreError> {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let mut tx = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(None),
            res = self.pool.begin() => res?,
        };
        if cancel.is_cancelled() {
            let _ = tx.rollback().await;
            return Ok(None);
        }
        // Transaction-local 2s statement timeout: never pollutes pooled connections.
        let timeout_res = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let _ = tx.rollback().await;
                return Ok(None);
            }
            res = sqlx::query("SET LOCAL statement_timeout = '2000ms'").execute(&mut *tx) => res,
        };
        timeout_res?;
        if cancel.is_cancelled() {
            let _ = tx.rollback().await;
            return Ok(None);
        }
        Ok(Some(tx))
    }

    async fn read_retention_days_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<u32, StoreError> {
        let row: Option<(Option<Value>,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = $1")
                .bind(SETTING_AUDIT_RETENTION_DAYS)
                .fetch_optional(&mut **tx)
                .await?;
        let Some((Some(val),)) = row else {
            return Ok(0);
        };
        let Some(days) = val.as_i64() else {
            return Ok(0);
        };
        if days <= 0 || days > i64::from(MAX_AUDIT_RETENTION_DAYS) {
            return Ok(0);
        }
        Ok(days as u32)
    }

    async fn prune_connection_audits_stage(
        &self,
        now: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        // Pass 1a: closed connection_audits (uses partial index `idx_conn_audits_closed_at`)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let retention_days = Self::read_retention_days_tx(&mut tx).await?;
            summary.retention_days = retention_days;
            if retention_days == 0 {
                summary.stopped_by_retention_zero = true;
                tx.rollback().await?;
                return Ok(());
            }
            if cancel.is_cancelled() {
                tx.rollback().await?;
                return Ok(());
            }
            let closed_cutoff = now - Duration::days(i64::from(retention_days));
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM connection_audits
                     WHERE closed_at IS NOT NULL AND closed_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM connection_audits a
                 USING doomed d
                 WHERE a.id = d.id",
            )
            .bind(closed_cutoff)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.connection_audits_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }

        // Pass 1b: unclosed connection_audits (uses partial index `idx_conn_audits_unclosed_opened`)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let retention_days = Self::read_retention_days_tx(&mut tx).await?;
            summary.retention_days = retention_days;
            if retention_days == 0 {
                summary.stopped_by_retention_zero = true;
                tx.rollback().await?;
                return Ok(());
            }
            if cancel.is_cancelled() {
                tx.rollback().await?;
                return Ok(());
            }
            let unclosed_cutoff = now - Duration::days(i64::from(retention_days.max(30)));
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM connection_audits
                     WHERE closed_at IS NULL AND opened_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM connection_audits a
                 USING doomed d
                 WHERE a.id = d.id",
            )
            .bind(unclosed_cutoff)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.connection_audits_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }

        Ok(())
    }

    async fn prune_file_audits_stage(
        &self,
        now: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let retention_days = Self::read_retention_days_tx(&mut tx).await?;
            summary.retention_days = retention_days;
            if retention_days == 0 {
                summary.stopped_by_retention_zero = true;
                tx.rollback().await?;
                break;
            }
            if cancel.is_cancelled() {
                tx.rollback().await?;
                return Ok(());
            }
            let cutoff = now - Duration::days(i64::from(retention_days));
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM file_audits
                     WHERE created_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM file_audits a
                 USING doomed d
                 WHERE a.id = d.id",
            )
            .bind(cutoff)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.file_audits_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    async fn prune_security_audits_stage(
        &self,
        now: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let retention_days = Self::read_retention_days_tx(&mut tx).await?;
            summary.retention_days = retention_days;
            if retention_days == 0 {
                summary.stopped_by_retention_zero = true;
                tx.rollback().await?;
                break;
            }
            if cancel.is_cancelled() {
                tx.rollback().await?;
                return Ok(());
            }
            let cutoff = now - Duration::days(i64::from(retention_days));
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM security_audit_logs
                     WHERE created_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM security_audit_logs a
                 USING doomed d
                 WHERE a.id = d.id",
            )
            .bind(cutoff)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.security_audits_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    async fn prune_oidc_auth_sessions_stage(
        &self,
        cutoff_24h: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT code_hash FROM oidc_auth_sessions
                     WHERE expires_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM oidc_auth_sessions s
                 USING doomed d
                 WHERE s.code_hash = d.code_hash",
            )
            .bind(cutoff_24h)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.oidc_auth_sessions_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    async fn prune_auth_challenges_stage(
        &self,
        cutoff_24h: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM auth_challenges
                     WHERE expires_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM auth_challenges c
                 USING doomed d
                 WHERE c.id = d.id",
            )
            .bind(cutoff_24h)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.auth_challenges_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    async fn prune_non_refresh_tokens_stage(
        &self,
        cutoff_24h: OffsetDateTime,
        cutoff_7d: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        // Pass A: expired non-refresh tokens (uses `idx_access_tokens_scope_exp`)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM access_tokens
                     WHERE scope IN ('client', 'admin_pat')
                       AND expires_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM access_tokens t
                 USING doomed d
                 WHERE t.id = d.id",
            )
            .bind(cutoff_24h)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.access_tokens_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }

        // Pass B: revoked non-refresh tokens (uses partial index `idx_access_tokens_scope_revoked`)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let res = sqlx::query(
                "WITH doomed AS (
                     SELECT id FROM access_tokens
                     WHERE scope IN ('client', 'admin_pat')
                       AND revoked_at IS NOT NULL
                       AND revoked_at < $1
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM access_tokens t
                 USING doomed d
                 WHERE t.id = d.id",
            )
            .bind(cutoff_7d)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.access_tokens_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }

        Ok(())
    }

    async fn prune_admin_refresh_tokens_stage(
        &self,
        now: OffsetDateTime,
        cutoff_30d: OffsetDateTime,
        batch: i64,
        cancel: &CancellationToken,
        summary: &mut PruneSummary,
    ) -> Result<(), StoreError> {
        // Unified `admin_refresh` family & legacy chain pruning (F08):
        // Expands connected components across BOTH `family_id` (via linear star-hub edges)
        // AND bidirectional `replaced_by_id` links, protecting promoted legacy chains until
        // the entire connected component is dead for >= 30 days.
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(());
            };
            let res = sqlx::query(
                "WITH RECURSIVE
                 all_refresh AS (
                     SELECT id::text AS id_txt, id, family_id, replaced_by_id, revoked_at, expires_at
                     FROM access_tokens
                     WHERE scope = 'admin_refresh'
                 ),
                 fam_hub(family_id, hub_id) AS (
                     SELECT family_id, MIN(id_txt)
                     FROM all_refresh
                     WHERE family_id IS NOT NULL
                     GROUP BY family_id
                 ),
                 edges(a, b) AS (
                     SELECT id_txt, replaced_by_id FROM all_refresh WHERE replaced_by_id IS NOT NULL
                     UNION
                     SELECT replaced_by_id, id_txt FROM all_refresh WHERE replaced_by_id IS NOT NULL
                     UNION
                     SELECT r.id_txt, h.hub_id
                     FROM all_refresh r
                     JOIN fam_hub h ON h.family_id = r.family_id
                     WHERE r.id_txt != h.hub_id
                     UNION
                     SELECT h.hub_id, r.id_txt
                     FROM all_refresh r
                     JOIN fam_hub h ON h.family_id = r.family_id
                     WHERE r.id_txt != h.hub_id
                 ),
                 live_seeds(id_txt) AS (
                     SELECT id_txt FROM all_refresh
                     WHERE (revoked_at IS NULL AND expires_at >= $1)
                        OR COALESCE(revoked_at, expires_at) >= $2
                 ),
                 protected(id_txt) AS (
                     SELECT id_txt FROM live_seeds
                     UNION
                     SELECT e.b FROM edges e JOIN protected p ON e.a = p.id_txt
                 ),
                 doomed AS (
                     SELECT t.id FROM access_tokens t
                     WHERE t.id IN (
                         SELECT r.id FROM all_refresh r
                         WHERE r.id_txt NOT IN (SELECT id_txt FROM protected)
                     )
                     LIMIT $3
                     FOR UPDATE OF t SKIP LOCKED
                 )
                 DELETE FROM access_tokens t
                 USING doomed d
                 WHERE t.id = d.id",
            )
            .bind(now)
            .bind(cutoff_30d)
            .bind(batch)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let n = res.rows_affected();
            summary.access_tokens_deleted += n;
            if (n as i64) < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    /// Runs one complete pruning cycle on PostgreSQL with per-batch `SET LOCAL statement_timeout = '2000ms'`,
    /// cancellation-aware transaction acquisition (F17), per-batch `audit.retention_days` re-read,
    /// unified cross-format refresh-chain protection (F08), `FOR UPDATE SKIP LOCKED` non-blocking batch
    /// selection, split index-friendly predicates, FK-first ordering (`oidc_auth_sessions` before
    /// `access_tokens`), and per-stage error isolation (PERF-01).
    pub async fn run_prune_cycle(
        &self,
        now: OffsetDateTime,
        batch_size: i64,
        cancel: &CancellationToken,
    ) -> Result<PruneSummary, StoreError> {
        let batch = batch_size.clamp(1, AUDIT_PRUNE_BATCH_SIZE);
        let mut summary = PruneSummary::default();
        let mut stage_successes = 0usize;
        let mut first_err: Option<StoreError> = None;

        macro_rules! run_stage {
            ($name:literal, $fut:expr) => {
                if cancel.is_cancelled() {
                    return Ok(summary);
                }
                match $fut.await {
                    Ok(()) => stage_successes += 1,
                    Err(err) => {
                        warn!(
                            stage = $name,
                            error = %err,
                            "postgres prune stage failed; continuing remaining stages"
                        );
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            };
        }

        // 1. Connection audits
        run_stage!(
            "connection_audits",
            self.prune_connection_audits_stage(now, batch, cancel, &mut summary)
        );

        // 2. File audits
        if !summary.stopped_by_retention_zero {
            run_stage!(
                "file_audits",
                self.prune_file_audits_stage(now, batch, cancel, &mut summary)
            );
        }

        // 3. Security audit logs
        if !summary.stopped_by_retention_zero {
            run_stage!(
                "security_audit_logs",
                self.prune_security_audits_stage(now, batch, cancel, &mut summary)
            );
        }

        // 4. Housekeeping (ALWAYS runs regardless of `audit.retention_days == 0`)
        let cutoff_24h = now - Duration::hours(24);
        let cutoff_7d = now - Duration::days(7);
        let cutoff_30d = now - Duration::days(30);

        // 4a. Expired `oidc_auth_sessions` FIRST (PERF-01: clears referencing rows before deleting
        // `access_tokens` so `ON DELETE SET NULL` scans minimal rows).
        run_stage!(
            "oidc_auth_sessions",
            self.prune_oidc_auth_sessions_stage(cutoff_24h, batch, cancel, &mut summary)
        );

        // 4b. Expired `auth_challenges` (> 24h)
        run_stage!(
            "auth_challenges",
            self.prune_auth_challenges_stage(cutoff_24h, batch, cancel, &mut summary)
        );

        // 4c. Non-refresh access_tokens (`client`, `admin_pat`)
        run_stage!(
            "access_tokens_non_refresh",
            self.prune_non_refresh_tokens_stage(cutoff_24h, cutoff_7d, batch, cancel, &mut summary)
        );

        // 4d. Unified `admin_refresh` family & legacy chain pruning (F08)
        run_stage!(
            "access_tokens_admin_refresh",
            self.prune_admin_refresh_tokens_stage(now, cutoff_30d, batch, cancel, &mut summary)
        );

        if stage_successes == 0
            && let Some(err) = first_err
        {
            return Err(err);
        }
        Ok(summary)
    }
}
