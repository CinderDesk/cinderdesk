use crate::error::StoreError;
use crate::models::{
    AUDIT_PRUNE_BATCH_SIZE, MAX_AUDIT_RETENTION_DAYS, PruneSummary, SETTING_AUDIT_RETENTION_DAYS,
};
use crate::sqlite::{SqliteStore, dt_to_ms};
use time::{Duration, OffsetDateTime};
use tokio_util::sync::CancellationToken;

impl SqliteStore {
    async fn begin_prune_batch_tx(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<sqlx::Transaction<'_, sqlx::Sqlite>>, StoreError> {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let tx = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(None),
            res = self.begin_write() => res?,
        };
        if cancel.is_cancelled() {
            let _ = tx.rollback().await;
            return Ok(None);
        }
        Ok(Some(tx))
    }

    async fn read_retention_days_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ) -> Result<u32, StoreError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = ?")
                .bind(SETTING_AUDIT_RETENTION_DAYS)
                .fetch_optional(&mut **tx)
                .await?;
        let Some((raw,)) = row else {
            return Ok(0);
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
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

    /// Runs one complete pruning cycle across audit tables (respecting `audit.retention_days`,
    /// re-read at the start of every batch transaction) and housekeeping tables (`access_tokens`,
    /// `auth_challenges`, `oidc_auth_sessions`, which always run regardless of `retention_days=0`).
    pub async fn run_prune_cycle(
        &self,
        now: OffsetDateTime,
        batch_size: i64,
        cancel: &CancellationToken,
    ) -> Result<PruneSummary, StoreError> {
        let batch = batch_size.clamp(1, AUDIT_PRUNE_BATCH_SIZE);
        let mut summary = PruneSummary::default();

        // 1. Connection audits (closed < retention_days; unclosed < max(retention_days, 30)d)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(summary);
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
                return Ok(summary);
            }
            let closed_cutoff = dt_to_ms(now - Duration::days(i64::from(retention_days)));
            let unclosed_cutoff = dt_to_ms(now - Duration::days(i64::from(retention_days.max(30))));
            let res = sqlx::query(
                "DELETE FROM connection_audits
                 WHERE id IN (
                     SELECT id FROM connection_audits
                     WHERE (closed_at IS NOT NULL AND closed_at < ?)
                        OR (closed_at IS NULL AND opened_at < ?)
                     LIMIT ?
                 )",
            )
            .bind(closed_cutoff)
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

        // 2. File audits (only if not stopped by retention_days == 0)
        if !summary.stopped_by_retention_zero {
            loop {
                let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                    return Ok(summary);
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
                    return Ok(summary);
                }
                let cutoff = dt_to_ms(now - Duration::days(i64::from(retention_days)));
                let res = sqlx::query(
                    "DELETE FROM file_audits
                     WHERE id IN (
                         SELECT id FROM file_audits
                         WHERE created_at < ?
                         LIMIT ?
                     )",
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
        }

        // 3. Security audit logs (only if not stopped by retention_days == 0)
        if !summary.stopped_by_retention_zero {
            loop {
                let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                    return Ok(summary);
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
                    return Ok(summary);
                }
                let cutoff = dt_to_ms(now - Duration::days(i64::from(retention_days)));
                let res = sqlx::query(
                    "DELETE FROM security_audit_logs
                     WHERE id IN (
                         SELECT id FROM security_audit_logs
                         WHERE created_at < ?
                         LIMIT ?
                     )",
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
        }

        // 4. Housekeeping (ALWAYS runs even when audit.retention_days == 0)
        let now_ms_val = dt_to_ms(now);
        let cutoff_24h = dt_to_ms(now - Duration::hours(24));
        let cutoff_7d = dt_to_ms(now - Duration::days(7));
        let cutoff_30d = dt_to_ms(now - Duration::days(30));

        // 4a. Non-refresh access_tokens (`client`, `admin_pat`)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(summary);
            };
            let res = sqlx::query(
                "DELETE FROM access_tokens
                 WHERE id IN (
                     SELECT id FROM access_tokens
                     WHERE scope IN ('client', 'admin_pat')
                       AND (expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?))
                     LIMIT ?
                 )",
            )
            .bind(cutoff_24h)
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

        // 4b. Unified `admin_refresh` family & legacy chain pruning (F08):
        // Computes connected components across BOTH `family_id` (via linear star-hub edges)
        // AND bidirectional `replaced_by_id` links, so half-promoted legacy NULL-family rows
        // connected to a still-active or <30d named family are ALWAYS protected until the
        // entire connected component is dead for >= 30 days.
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(summary);
            };
            let res = sqlx::query(
                "WITH RECURSIVE
                 all_refresh AS (
                     SELECT id, family_id, replaced_by_id, revoked_at, expires_at
                     FROM access_tokens
                     WHERE scope = 'admin_refresh'
                 ),
                 fam_hub(family_id, hub_id) AS (
                     SELECT family_id, MIN(id)
                     FROM all_refresh
                     WHERE family_id IS NOT NULL
                     GROUP BY family_id
                 ),
                 edges(a, b) AS (
                     SELECT id, replaced_by_id FROM all_refresh WHERE replaced_by_id IS NOT NULL
                     UNION
                     SELECT replaced_by_id, id FROM all_refresh WHERE replaced_by_id IS NOT NULL
                     UNION
                     SELECT r.id, h.hub_id
                     FROM all_refresh r
                     JOIN fam_hub h ON h.family_id = r.family_id
                     WHERE r.id != h.hub_id
                     UNION
                     SELECT h.hub_id, r.id
                     FROM all_refresh r
                     JOIN fam_hub h ON h.family_id = r.family_id
                     WHERE r.id != h.hub_id
                 ),
                 live_seeds(id) AS (
                     SELECT id FROM all_refresh
                     WHERE (revoked_at IS NULL AND expires_at >= ?)
                        OR COALESCE(revoked_at, expires_at) >= ?
                 ),
                 protected(id) AS (
                     SELECT id FROM live_seeds
                     UNION
                     SELECT e.b FROM edges e JOIN protected p ON e.a = p.id
                 )
                 DELETE FROM access_tokens
                 WHERE id IN (
                     SELECT r.id FROM all_refresh r
                     WHERE r.id NOT IN (SELECT id FROM protected)
                     LIMIT ?
                 )",
            )
            .bind(now_ms_val)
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

        // 4c. Expired `auth_challenges` (> 24h past expires_at)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(summary);
            };
            let res = sqlx::query(
                "DELETE FROM auth_challenges
                 WHERE id IN (
                     SELECT id FROM auth_challenges
                     WHERE expires_at < ?
                     LIMIT ?
                 )",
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

        // 4d. Expired `oidc_auth_sessions` (> 24h past expires_at, keyed by PK `code_hash`)
        loop {
            let Some(mut tx) = self.begin_prune_batch_tx(cancel).await? else {
                return Ok(summary);
            };
            let res = sqlx::query(
                "DELETE FROM oidc_auth_sessions
                 WHERE code_hash IN (
                     SELECT code_hash FROM oidc_auth_sessions
                     WHERE expires_at < ?
                     LIMIT ?
                 )",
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

        Ok(summary)
    }
}
