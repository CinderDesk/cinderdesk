use crate::error::StoreError;
use crate::models::{
    CreateAdminRefreshInput, Device, DeviceSummaryCounts, ExpectedDeviceBinding,
    IssueWebClientSessionInput, IssuedWebClientSession, Page, RotatedAdminSession,
    SecurityAuditInput, SecurityAuditRecord, UpdateDeviceAdminInput, UpdateUserAdminInput, User,
};
use crate::postgres::devices::PgDeviceJoinedRow;
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use cinder_core::{PeerBinding, Principal, normalize_identifier};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use std::collections::{BTreeSet, HashMap, HashSet};
use time::{Duration as TimeDuration, OffsetDateTime};
use uuid::Uuid;

#[derive(Debug)]
pub(crate) struct PgAdminUserRow {
    id: Uuid,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    password_hash: Option<String>,
    role: String,
    is_active: bool,
    totp_enabled: bool,
    must_change_password: bool,
    password_changed_at: Option<OffsetDateTime>,
    totp_last_used_step: Option<i64>,
    mfa_failed_attempts: i32,
    mfa_locked_until: Option<OffsetDateTime>,
    token_version: i64,
    note: Option<String>,
    last_login_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgAdminUserRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            username: row.try_get("username")?,
            email: row.try_get("email")?,
            display_name: row.try_get("display_name")?,
            password_hash: row.try_get("password_hash")?,
            role: row.try_get("role")?,
            is_active: row.try_get("is_active")?,
            totp_enabled: row.try_get("totp_enabled")?,
            must_change_password: row.try_get("must_change_password")?,
            password_changed_at: row.try_get("password_changed_at")?,
            totp_last_used_step: row.try_get("totp_last_used_step")?,
            mfa_failed_attempts: row.try_get("mfa_failed_attempts")?,
            mfa_locked_until: row.try_get("mfa_locked_until")?,
            token_version: row.try_get("token_version")?,
            note: row.try_get("note")?,
            last_login_at: row.try_get("last_login_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl From<PgAdminUserRow> for User {
    fn from(r: PgAdminUserRow) -> Self {
        Self {
            id: r.id.to_string(),
            username: r.username,
            email: r.email,
            display_name: r.display_name,
            password_hash: r.password_hash,
            role: r.role,
            is_active: r.is_active,
            totp_enabled: r.totp_enabled,
            must_change_password: r.must_change_password,
            password_changed_at: r.password_changed_at,
            totp_last_used_step: r.totp_last_used_step,
            mfa_failed_attempts: r.mfa_failed_attempts,
            mfa_locked_until: r.mfa_locked_until,
            token_version: r.token_version,
            note: r.note,
            last_login_at: r.last_login_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug)]
struct PgRefreshTokenRow {
    id: Uuid,
    user_id: Uuid,
    family_id: Option<String>,
    replaced_by_id: Option<String>,
    auth_method: String,
    oidc_identity_id: Option<Uuid>,
    family_authenticated_at: Option<OffsetDateTime>,
    expires_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgRefreshTokenRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            family_id: row.try_get("family_id")?,
            replaced_by_id: row.try_get("replaced_by_id")?,
            auth_method: row.try_get("auth_method")?,
            oidc_identity_id: row.try_get("oidc_identity_id")?,
            family_authenticated_at: row.try_get("family_authenticated_at")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

#[derive(Debug)]
pub(crate) struct PgSecurityAuditRow {
    id: Uuid,
    event_type: String,
    actor_user_id: Option<String>,
    actor_username: Option<String>,
    resolved_actor_username: Option<String>,
    actor_ip: Option<String>,
    target_type: Option<String>,
    target_id: Option<String>,
    metadata_json: Option<Value>,
    created_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgSecurityAuditRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            event_type: row.try_get("event_type")?,
            actor_user_id: row.try_get("actor_user_id")?,
            actor_username: row.try_get("actor_username")?,
            resolved_actor_username: row.try_get("resolved_actor_username").ok().flatten(),
            actor_ip: row.try_get("actor_ip")?,
            target_type: row.try_get("target_type")?,
            target_id: row.try_get("target_id")?,
            metadata_json: row.try_get("metadata_json")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl From<PgSecurityAuditRow> for SecurityAuditRecord {
    fn from(r: PgSecurityAuditRow) -> Self {
        let actor_display = crate::models::format_audit_actor_display(
            r.resolved_actor_username.as_deref(),
            r.actor_user_id.as_deref(),
            r.actor_username.as_deref(),
        );
        Self {
            id: r.id.to_string(),
            event_type: r.event_type,
            actor_user_id: r.actor_user_id,
            actor_username: r.actor_username,
            actor_display: Some(actor_display),
            actor_ip: r.actor_ip,
            target_type: r.target_type,
            target_id: r.target_id,
            metadata_json: r.metadata_json,
            created_at: r.created_at,
        }
    }
}

impl PgStore {
    pub async fn create_admin_refresh_token(
        &self,
        user_id: &str,
        expected_token_version: i64,
        token_hash: &str,
        created_ip: Option<&str>,
        expires_at: OffsetDateTime,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(String, String), StoreError> {
        self.create_admin_refresh_session(
            CreateAdminRefreshInput {
                user_id: user_id.to_owned(),
                expected_token_version,
                token_hash: token_hash.to_owned(),
                family_id: None,
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: OffsetDateTime::now_utc(),
                created_ip: created_ip.map(ToOwned::to_owned),
                expires_at,
                prev_refresh_token_hash: None,
            },
            audit,
        )
        .await
    }

    pub async fn create_admin_refresh_session(
        &self,
        input: CreateAdminRefreshInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(String, String), StoreError> {
        let (id, fid, _) = self
            .create_admin_refresh_session_with_revocations(input, audit)
            .await?;
        Ok((id, fid))
    }

    pub async fn create_admin_refresh_session_with_revocations(
        &self,
        input: CreateAdminRefreshInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<
        (
            String,
            String,
            Option<crate::models::RevokedRefreshFamilies>,
        ),
        StoreError,
    > {
        let uid = parse_uuid(&input.user_id, "user_id")?;
        let oid_uuid = input
            .oidc_identity_id
            .as_deref()
            .map(|s| parse_uuid(s, "oidc_identity_id"))
            .transpose()?;
        let id = Uuid::now_v7();
        let family_id = input
            .family_id
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let now = OffsetDateTime::now_utc();

        // R10: Pre-read optional prior browser refresh cookie so its family advisory lock can be
        // acquired BEFORE L2 users (matching F10 lock order) and revoked atomically on commit.
        let prev_hint: Option<(Uuid, Uuid, Option<String>)> = if let Some(ref prev_hash) =
            input.prev_refresh_token_hash
            && prev_hash != &input.token_hash
        {
            sqlx::query_as(
                "SELECT id, user_id, family_id FROM access_tokens
                     WHERE token_hash = $1 AND scope = 'admin_refresh'",
            )
            .bind(prev_hash)
            .fetch_optional(&self.pool)
            .await?
        } else {
            None
        };
        let mut tx = self.pool.begin().await?;
        let prev_lock_key = if let Some((prev_id, prev_uid, ref prev_fam)) = prev_hint {
            Some(
                Self::lock_refresh_chain_families_pg_tx(
                    &mut tx,
                    prev_id,
                    prev_uid,
                    prev_fam.as_deref(),
                )
                .await?,
            )
        } else {
            None
        };

        // N09: Acquire FOR NO KEY UPDATE upfront so concurrent logins for the same user
        // do not deadlock upgrading from FOR SHARE on the subsequent UPDATE last_login_at.
        let state: Option<(bool, i64)> = sqlx::query_as(
            "SELECT is_active, token_version FROM users WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        match state {
            Some((true, tv)) if tv == input.expected_token_version => {}
            _ => {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "user credentials or status changed during login".to_owned(),
                ));
            }
        }

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(id)
        .bind(uid)
        .bind(&input.token_hash)
        .bind(&family_id)
        .bind(&input.auth_method)
        .bind(oid_uuid)
        .bind(input.family_authenticated_at)
        .bind(&input.created_ip)
        .bind(now)
        .bind(input.expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE users SET last_login_at = $1, updated_at = GREATEST(updated_at, $2) WHERE id = $3",
        )
        .bind(now)
        .bind(now)
        .bind(uid)
        .execute(&mut *tx)
        .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        // R10 + Reaudit #02: Atomically revoke prior browser refresh family right before commit
        // and return the revoked `(user_id, family_ids)` so active WebClient sessions terminate.
        let mut revoked_prev_families = None;
        if let (Some((prev_id, prev_uid, prev_fam)), Some(ref locked_key)) =
            (prev_hint, prev_lock_key)
        {
            let (_, families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                prev_id,
                prev_uid,
                prev_fam.as_deref(),
                locked_key,
                now,
            )
            .await?;
            if !families.is_empty() {
                revoked_prev_families = Some(crate::models::RevokedRefreshFamilies {
                    user_id: prev_uid.to_string(),
                    family_ids: families,
                });
            }
        }

        tx.commit().await?;
        Ok((id.to_string(), family_id, revoked_prev_families))
    }

    pub(crate) async fn lock_refresh_family_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        lock_id: &str,
    ) -> Result<(), StoreError> {
        crate::postgres::pg_xact_lock_tx(
            tx,
            crate::postgres::PgXactLockNamespace::RefreshFamily,
            lock_id,
        )
        .await
    }

    async fn collect_refresh_chain_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        root_id: Uuid,
        user_id: Uuid,
    ) -> Result<(HashSet<Uuid>, BTreeSet<String>), StoreError> {
        let mut chain_ids: HashSet<Uuid> = HashSet::new();
        let mut families: BTreeSet<String> = BTreeSet::new();
        chain_ids.insert(root_id);

        // R04: Deduplicated (`UNION`, cycle-safe, unbounded depth) connected-component traversal
        // across bidirectional `replaced_by_id` edges and shared `family_id`, matching pruner
        // reachability so arbitrarily long historical chains revoke completely from any predecessor.
        let rows: Vec<(Uuid, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE
             user_refresh AS (
                 SELECT id, id::text AS id_txt, family_id, replaced_by_id
                 FROM access_tokens
                 WHERE user_id = $2 AND scope = 'admin_refresh'
             ),
             chain(id, id_txt, family_id, replaced_by_id) AS (
                 SELECT id, id_txt, family_id, replaced_by_id
                 FROM user_refresh
                 WHERE id = $1
                 UNION
                 SELECT t.id, t.id_txt, t.family_id, t.replaced_by_id
                 FROM user_refresh t
                 JOIN chain c
                   ON t.id_txt = c.replaced_by_id
                   OR t.replaced_by_id = c.id_txt
                   OR (c.family_id IS NOT NULL AND t.family_id = c.family_id)
             )
             SELECT id, family_id FROM chain",
        )
        .bind(root_id)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await?;
        for (id, fam) in rows {
            chain_ids.insert(id);
            if let Some(f) = fam {
                families.insert(f);
            }
        }

        Ok((chain_ids, families))
    }

    /// Acquires advisory locks on the initial family (and any pre-existing split historical
    /// chain families) in strictly ascending `i64` advisory lock key order BEFORE any L1/L2 row
    /// lock, looping to convergence (using a savepoint to re-order if a newly discovered family
    /// has a smaller lock key than an already-held lock) (N02 + P1-11 + R2-P1-07).
    pub(crate) async fn lock_refresh_chain_families_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        root_id: Uuid,
        user_id: Uuid,
        known_family_id: Option<&str>,
    ) -> Result<BTreeSet<String>, StoreError> {
        let initial_lock_id = known_family_id
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| root_id.to_string());
        let mut locked: BTreeSet<String> = BTreeSet::new();
        let mut locked_max_key: Option<i64> = None;
        let mut discovered: BTreeSet<String> = BTreeSet::new();
        discovered.insert(initial_lock_id);

        sqlx::query("SAVEPOINT sp_refresh_chain_l05")
            .execute(&mut **tx)
            .await?;

        loop {
            let (_chain_ids, fresh_fams) =
                Self::collect_refresh_chain_pg_tx(tx, root_id, user_id).await?;
            discovered.extend(fresh_fams);
            let mut pending: Vec<(i64, String)> = discovered
                .iter()
                .filter(|f| !locked.contains(*f))
                .map(|f| (PgStore::refresh_family_lock_key(f), f.clone()))
                .collect();
            if pending.is_empty() {
                break;
            }
            pending.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            // R2-P1-07: If convergence discovered a key strictly smaller than an already-held
            // advisory lock, roll back to the savepoint (releasing held L0.5 locks cleanly) and
            // re-acquire the full discovered set in strictly ascending `i64` key order!
            if let (Some(max_held), Some((min_new, _))) = (locked_max_key, pending.first())
                && *min_new < max_held
            {
                sqlx::query("ROLLBACK TO SAVEPOINT sp_refresh_chain_l05")
                    .execute(&mut **tx)
                    .await?;
                locked.clear();
                locked_max_key = None;
                let mut all_sorted: Vec<(i64, String)> = discovered
                    .iter()
                    .map(|f| (PgStore::refresh_family_lock_key(f), f.clone()))
                    .collect();
                all_sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                for (key, fam) in all_sorted {
                    Self::lock_refresh_family_tx(tx, &fam).await?;
                    locked.insert(fam);
                    locked_max_key = Some(key);
                }
                continue;
            }
            for (key, fam) in pending {
                Self::lock_refresh_family_tx(tx, &fam).await?;
                locked.insert(fam);
                locked_max_key = Some(key);
            }
        }
        sqlx::query("RELEASE SAVEPOINT sp_refresh_chain_l05")
            .execute(&mut **tx)
            .await?;
        Ok(locked)
    }

    /// Revokes an admin refresh token family AND any verified `replaced_by_id` ancestor/descendant
    /// chain strictly scoped to `(user_id, scope = 'admin_refresh')` using an `ORDER BY id ASC
    /// FOR NO KEY UPDATE` CTE without acquiring any `L0.5` advisory locks after `L1/L2` (R06 + N02 + P1-11).
    pub(crate) async fn revoke_refresh_chain_with_families_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        root_id: Uuid,
        user_id: Uuid,
        known_family_id: Option<&str>,
        already_locked_families: &BTreeSet<String>,
        now: OffsetDateTime,
    ) -> Result<(u64, Vec<String>), StoreError> {
        let (chain_ids, mut families) =
            Self::collect_refresh_chain_pg_tx(tx, root_id, user_id).await?;
        if let Some(fam) = known_family_id {
            families.insert(fam.to_owned());
        }
        families.extend(already_locked_families.iter().cloned());

        let fam_list: Vec<String> = families.into_iter().collect();
        let id_list: Vec<Uuid> = chain_ids.into_iter().collect();
        let affected = if fam_list.is_empty() && id_list.is_empty() {
            0
        } else {
            sqlx::query(
                "WITH doomed AS (
                     SELECT id
                     FROM access_tokens
                     WHERE user_id = $2
                       AND revoked_at IS NULL
                       AND (
                           (family_id = ANY($3)
                            AND (scope = 'admin_refresh'
                                 OR (scope = 'client' AND client_kind = 'webclient')))
                           OR (id = ANY($4) AND scope = 'admin_refresh')
                       )
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE access_tokens t
                 SET revoked_at = $1
                 FROM doomed d
                 WHERE t.id = d.id",
            )
            .bind(now)
            .bind(user_id)
            .bind(&fam_list)
            .bind(&id_list)
            .execute(&mut **tx)
            .await?
            .rows_affected()
        };
        Ok((affected, fam_list))
    }

    pub async fn rotate_admin_refresh_token(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: OffsetDateTime,
    ) -> Result<User, StoreError> {
        self.rotate_admin_refresh_session(
            old_token_hash,
            new_token_hash,
            created_ip,
            new_expires_at,
        )
        .await
        .map(|s| s.user)
        .map_err(|e| match e {
            StoreError::RefreshFamilyRevoked { message, .. } => StoreError::Forbidden(message),
            other => other,
        })
    }

    pub async fn rotate_admin_refresh_session(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: OffsetDateTime,
    ) -> Result<RotatedAdminSession, StoreError> {
        self.rotate_admin_refresh_session_inner(
            old_token_hash,
            new_token_hash,
            created_ip,
            new_expires_at,
            None,
        )
        .await
        .map(|(session, _)| session)
    }

    pub async fn rotate_admin_refresh_session_with_policy(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        idle_timeout_secs: i64,
        max_session_secs: i64,
    ) -> Result<(RotatedAdminSession, OffsetDateTime), StoreError> {
        let fallback_exp =
            OffsetDateTime::now_utc() + TimeDuration::seconds(idle_timeout_secs.max(1));
        self.rotate_admin_refresh_session_inner(
            old_token_hash,
            new_token_hash,
            created_ip,
            fallback_exp,
            Some((idle_timeout_secs.max(1), max_session_secs.max(1))),
        )
        .await
    }

    async fn rotate_admin_refresh_session_inner(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        mut new_expires_at: OffsetDateTime,
        policy_limits: Option<(i64, i64)>,
    ) -> Result<(RotatedAdminSession, OffsetDateTime), StoreError> {
        let now = OffsetDateTime::now_utc();
        let new_id = Uuid::now_v7();

        let mut tx = self.pool.begin().await?;
        // N02: Lightweight lookup to identify (user_id, family_id, auth_method, oidc_identity_id)
        // before acquiring locks in strict global deadlock-free order:
        // refresh_family advisory lock(s) ASC -> L1 oidc_providers FOR KEY SHARE -> L2 users FOR SHARE -> token FOR UPDATE.
        // Matches `create_admin_refresh_session`, `complete_forced_password_change`, and `complete_web_oidc_login`.
        type PgRefreshHintRow = (Uuid, Uuid, Option<String>, String, Option<Uuid>);
        let hint: Option<PgRefreshHintRow> = sqlx::query_as(
            "SELECT id, user_id, family_id, auth_method, oidc_identity_id
             FROM access_tokens
             WHERE token_hash = $1 AND scope = 'admin_refresh'",
        )
        .bind(old_token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((hint_id, hint_user_id, hint_family_id, hint_auth_method, hint_oid)) = hint else {
            tx.rollback().await?;
            return Err(StoreError::NotFound("refresh token not found".to_owned()));
        };

        // L0.5 -> L1 -> L2: Lock refresh chain families to convergence BEFORE L1/L2.
        let locked_families = Self::lock_refresh_chain_families_pg_tx(
            &mut tx,
            hint_id,
            hint_user_id,
            hint_family_id.as_deref(),
        )
        .await?;

        // L1: For OIDC refresh, pre-lock the provider row FOR KEY SHARE before L2 users.
        let mut oidc_provider_enabled = true;
        if hint_auth_method == "oidc" {
            if let Some(oid_uuid) = hint_oid {
                let prov: Option<(bool,)> = sqlx::query_as(
                    "SELECT p.is_enabled
                     FROM user_identities ui
                     INNER JOIN oidc_providers p ON p.id = ui.provider_id
                     WHERE ui.id = $1 AND ui.user_id = $2
                     FOR KEY SHARE OF p",
                )
                .bind(oid_uuid)
                .bind(hint_user_id)
                .fetch_optional(&mut *tx)
                .await?;
                oidc_provider_enabled = matches!(prov, Some((true,)));
            } else {
                oidc_provider_enabled = false;
            }
        }

        // L2: Lock user row (consistent with update_user_admin: users -> access_tokens)
        // so concurrent password reset / deactivation cannot race with token issuance.
        let user_row: Option<PgAdminUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1 FOR SHARE"
        ))
        .bind(hint_user_id)
        .fetch_optional(&mut *tx)
        .await?;

        // Re-read token row under the family-level advisory lock so cross-generation
        // rotation, replay revocation, and logout are strictly serialized.
        let row: Option<PgRefreshTokenRow> = sqlx::query_as(
            "SELECT id, user_id, family_id, replaced_by_id, auth_method, oidc_identity_id,
                    family_authenticated_at, expires_at, revoked_at, created_at
             FROM access_tokens
             WHERE token_hash = $1 AND scope = 'admin_refresh'
             FOR UPDATE",
        )
        .bind(old_token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(tok) = row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound("refresh token not found".to_owned()));
        };

        if tok.revoked_at.is_some() || tok.replaced_by_id.is_some() {
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                tok.id,
                tok.user_id,
                tok.family_id.as_deref(),
                &locked_families,
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id.to_string(),
                family_ids: revoked_families,
                message: "refresh token reuse detected; session family revoked".to_owned(),
            });
        }

        if tok.expires_at <= now {
            sqlx::query("UPDATE access_tokens SET revoked_at = $1 WHERE id = $2")
                .bind(now)
                .bind(tok.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden("refresh token expired".to_owned()));
        }

        if let Some((idle_secs, max_secs)) = policy_limits {
            let fam_auth = tok.family_authenticated_at.unwrap_or(tok.created_at);
            let idle_deadline = tok.created_at + TimeDuration::seconds(idle_secs);
            let abs_deadline = fam_auth + TimeDuration::seconds(max_secs);
            if now >= idle_deadline || now >= abs_deadline {
                sqlx::query("UPDATE access_tokens SET revoked_at = $1 WHERE id = $2")
                    .bind(now)
                    .bind(tok.id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                return Err(StoreError::Forbidden("refresh session expired".to_owned()));
            }
            let sliding_exp = now + TimeDuration::seconds(idle_secs);
            new_expires_at = sliding_exp.min(abs_deadline);
        }

        let Some(user_row) = user_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("user no longer exists".to_owned()));
        };
        if !user_row.is_active {
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                tok.id,
                tok.user_id,
                tok.family_id.as_deref(),
                &locked_families,
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id.to_string(),
                family_ids: revoked_families,
                message: "user account is disabled".to_owned(),
            });
        }

        // P2-2: Password-origin refresh sessions MUST be revoked when `must_change_password = true`.
        if tok.auth_method == "password" && user_row.must_change_password {
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                tok.id,
                tok.user_id,
                tok.family_id.as_deref(),
                &locked_families,
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id.to_string(),
                family_ids: revoked_families,
                message: "password change required; session family revoked".to_owned(),
            });
        }

        if tok.auth_method == "oidc" && (!oidc_provider_enabled || tok.oidc_identity_id.is_none()) {
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                tok.id,
                tok.user_id,
                tok.family_id.as_deref(),
                &locked_families,
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id.to_string(),
                family_ids: revoked_families,
                message: "OIDC identity or provider is no longer active".to_owned(),
            });
        }

        // D1a: Validate RFC 3339 wire formattability BEFORE consuming or rotating the old refresh
        // token so a BC/anomalous timestamp never consumes a valid session without delivering the
        // replacement cookie.
        let user: User = user_row.into();
        if let Err(err) = user.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        // R06 + F08: For legacy NULL-family roots, promote the stable root `tok.id` as `family_id`
        // AND backfill all historical `replaced_by_id` ancestors in the same transaction so every
        // generation shares one unified family identity for both revocation and retention pruning.
        let promoted_legacy = tok.family_id.is_none();
        let family_id = tok.family_id.unwrap_or_else(|| tok.id.to_string());
        let family_authenticated_at = tok.family_authenticated_at.unwrap_or(tok.created_at);

        if promoted_legacy {
            // R04: Cycle-safe `UNION` traversal without a 64-hop cutoff so arbitrarily long
            // legacy NULL-family chains backfill every ancestor into the promoted family.
            sqlx::query(
                "WITH RECURSIVE ancestors(id) AS (
                     SELECT id
                     FROM access_tokens
                     WHERE id = $1 AND user_id = $2 AND scope = 'admin_refresh'
                     UNION
                     SELECT t.id
                     FROM access_tokens t
                     JOIN ancestors a ON t.replaced_by_id = a.id::text
                     WHERE t.user_id = $2
                       AND t.scope = 'admin_refresh'
                 ),
                 locked AS (
                     SELECT id FROM access_tokens
                     WHERE id IN (SELECT id FROM ancestors)
                       AND family_id IS NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE access_tokens t
                 SET family_id = $3
                 FROM locked
                 WHERE t.id = locked.id",
            )
            .bind(tok.id)
            .bind(tok.user_id)
            .bind(&family_id)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "UPDATE access_tokens
             SET family_id = COALESCE(family_id, $1), revoked_at = $2, replaced_by_id = $3, last_used_at = $4
             WHERE id = $5",
        )
        .bind(&family_id)
        .bind(now)
        .bind(new_id.to_string())
        .bind(now)
        .bind(tok.id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(new_id)
        .bind(tok.user_id)
        .bind(new_token_hash)
        .bind(&family_id)
        .bind(&tok.auth_method)
        .bind(tok.oidc_identity_id)
        .bind(family_authenticated_at)
        .bind(created_ip)
        .bind(now)
        .bind(new_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((
            RotatedAdminSession {
                user,
                auth_method: tok.auth_method,
                oidc_identity_id: tok.oidc_identity_id.map(|u| u.to_string()),
                family_id,
                family_authenticated_at,
                revoked_prev_families: None,
            },
            new_expires_at,
        ))
    }

    /// P1-11: Strict 8-level lock order `L0.5 (converged refresh_family ASC) -> L1 (oidc_providers
    /// FOR KEY SHARE ASC) -> L2 (users FOR SHARE) -> access_tokens (ORDER BY id ASC FOR NO KEY UPDATE)`
    /// preventing `40P01` deadlocks against concurrent OIDC provider deletion, identity unlinking,
    /// password reset, and refresh rotation.
    async fn revoke_admin_refresh_family_by_hash_inner(
        &self,
        token_hash: &str,
    ) -> Result<Option<(Uuid, u64, Vec<String>)>, StoreError> {
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        let hint: Option<(Uuid, Uuid, Option<String>)> = sqlx::query_as(
            "SELECT id, user_id, family_id FROM access_tokens
             WHERE token_hash = $1 AND scope = 'admin_refresh'",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((id, user_id, family_id)) = hint else {
            tx.rollback().await?;
            return Ok(None);
        };

        // L0.5: Converged advisory locks on all reachable refresh families (ASC).
        let locked_families =
            Self::lock_refresh_chain_families_pg_tx(&mut tx, id, user_id, family_id.as_deref())
                .await?;

        // L1: Pre-lock any OIDC providers linked to this user FOR KEY SHARE in ASC id order
        // so concurrent `delete_oidc_provider_guarded` / `unlink_user_identity_guarded`
        // (`ON DELETE SET NULL` on `access_tokens`) can never invert lock order.
        let _: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT p.id
             FROM oidc_providers p
             WHERE p.id IN (SELECT provider_id FROM user_identities WHERE user_id = $1)
             ORDER BY p.id ASC
             FOR KEY SHARE OF p",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        // L2: Lock user row FOR SHARE before touching `access_tokens`.
        let _: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE id = $1 FOR SHARE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;

        let current_family_id: Option<String> =
            sqlx::query_scalar("SELECT family_id FROM access_tokens WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .flatten();

        let effective_family = current_family_id.or(family_id);
        let (affected, families) = Self::revoke_refresh_chain_with_families_tx(
            &mut tx,
            id,
            user_id,
            effective_family.as_deref(),
            &locked_families,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(Some((user_id, affected, families)))
    }

    pub async fn revoke_admin_refresh_family_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<bool, StoreError> {
        Ok(self
            .revoke_admin_refresh_family_by_hash_inner(token_hash)
            .await?
            .is_some_and(|(_, affected, _)| affected > 0))
    }

    pub async fn count_users(&self) -> Result<u64, StoreError> {
        let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;
        Ok(total.max(0) as u64)
    }

    pub async fn list_users_admin(
        &self,
        search: Option<&str>,
        current: u64,
        page_size: u64,
    ) -> Result<Page<User>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);

        let search_pat = search.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
            format!(
                "%{}%",
                crate::models::escape_like_literal(&normalize_identifier(s))
            )
        });

        let (total, rows) = match search_pat {
            Some(pat) => {
                let (t,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM users
                     WHERE username_norm LIKE $1 ESCAPE '\\'
                        OR COALESCE(email_norm, '') LIKE $2 ESCAPE '\\'
                        OR LOWER(COALESCE(display_name, '')) LIKE $3 ESCAPE '\\'",
                )
                .bind(&pat)
                .bind(&pat)
                .bind(&pat)
                .fetch_one(&self.pool)
                .await?;
                let Some(offset) = pagination.offset else {
                    return Ok(Page {
                        total: t.max(0) as u64,
                        data: Vec::new(),
                    });
                };
                let r: Vec<PgAdminUserRow> = sqlx::query_as(concat!(
                    "SELECT ",
                    sql_user_cols!(),
                    " FROM users
                     WHERE username_norm LIKE $1 ESCAPE '\\'
                        OR COALESCE(email_norm, '') LIKE $2 ESCAPE '\\'
                        OR LOWER(COALESCE(display_name, '')) LIKE $3 ESCAPE '\\'
                     ORDER BY username_norm ASC
                     LIMIT $4 OFFSET $5"
                ))
                .bind(&pat)
                .bind(&pat)
                .bind(&pat)
                .bind(pagination.limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await?;
                (t, r)
            }
            None => {
                let (t,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
                    .fetch_one(&self.pool)
                    .await?;
                let Some(offset) = pagination.offset else {
                    return Ok(Page {
                        total: t.max(0) as u64,
                        data: Vec::new(),
                    });
                };
                let r: Vec<PgAdminUserRow> = sqlx::query_as(concat!(
                    "SELECT ",
                    sql_user_cols!(),
                    " FROM users
                     ORDER BY username_norm ASC
                     LIMIT $1 OFFSET $2"
                ))
                .bind(pagination.limit)
                .bind(offset)
                .fetch_all(&self.pool)
                .await?;
                (t, r)
            }
        };

        Ok(Page {
            total: total.max(0) as u64,
            data: rows.into_iter().map(Into::into).collect(),
        })
    }

    /// Acquires `L1` (`oidc_providers FOR KEY SHARE`) for an OIDC actor guard when `L0.5` has
    /// already been acquired (N09 + P1-04).
    pub(crate) async fn lock_actor_oidc_l1_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        guard: crate::models::ActorAuthGuard<'_>,
        already_locked_provider: Option<Uuid>,
    ) -> Result<(), StoreError> {
        if let Some(oid) = guard.oidc_identity_id {
            if guard.session_family_id.is_none() {
                return Err(StoreError::Forbidden(
                    "OIDC session missing family identifier; please sign in again".to_owned(),
                ));
            }
            let Ok(actor_uid) = Uuid::parse_str(guard.user_id.trim()) else {
                return Err(StoreError::Forbidden("account no longer exists".to_owned()));
            };
            let Ok(oid_uuid) = Uuid::parse_str(oid.trim()) else {
                return Err(StoreError::Forbidden(
                    "OIDC session or provider has been revoked; please sign in again".to_owned(),
                ));
            };
            let prov_id: Option<(Uuid,)> = sqlx::query_as(
                "SELECT provider_id FROM user_identities WHERE id = $1 AND user_id = $2",
            )
            .bind(oid_uuid)
            .bind(actor_uid)
            .fetch_optional(&mut **tx)
            .await?;
            let Some((pid,)) = prov_id else {
                return Err(StoreError::Forbidden(
                    "OIDC session or provider has been revoked; please sign in again".to_owned(),
                ));
            };
            if already_locked_provider != Some(pid) {
                let enabled: Option<(bool,)> = sqlx::query_as(
                    "SELECT is_enabled FROM oidc_providers WHERE id = $1 FOR KEY SHARE",
                )
                .bind(pid)
                .fetch_optional(&mut **tx)
                .await?;
                if !matches!(enabled, Some((true,))) {
                    return Err(StoreError::Forbidden(
                        "OIDC session or provider has been revoked; please sign in again"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Acquires `L0.5` (`refresh_family` advisory lock) and `L1` (`oidc_providers FOR KEY SHARE`)
    /// for `guard` BEFORE any `L2 users` row lock so all guarded writes obey the strict 8-level
    /// acyclic lock hierarchy (`L0 -> L0.5 -> L1 -> L2 -> ... -> leaf`, N09 + P1-04).
    pub(crate) async fn lock_actor_pre_l2_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        guard: crate::models::ActorAuthGuard<'_>,
        already_locked_provider: Option<Uuid>,
    ) -> Result<(), StoreError> {
        if let Some(fid) = guard.session_family_id {
            Self::lock_refresh_family_tx(tx, fid).await?;
        }
        Self::lock_actor_oidc_l1_pg_tx(tx, guard, already_locked_provider).await
    }

    /// Verifies leaf `user_identities` / `oidc_providers` / `access_tokens` family liveness after
    /// `L0.5`, `L1`, and `L2` locks are already held (N09 + P1-04).
    pub(crate) async fn verify_actor_session_leaf_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor_uid: Uuid,
        guard: crate::models::ActorAuthGuard<'_>,
    ) -> Result<(), StoreError> {
        let now = OffsetDateTime::now_utc();
        match (guard.oidc_identity_id, guard.session_family_id) {
            (Some(_), None) => {
                return Err(StoreError::Forbidden(
                    "OIDC session missing family identifier; please sign in again".to_owned(),
                ));
            }
            (Some(oid), Some(fid)) => {
                let Ok(oid_uuid) = Uuid::parse_str(oid.trim()) else {
                    return Err(StoreError::Forbidden(
                        "OIDC session or provider has been revoked; please sign in again"
                            .to_owned(),
                    ));
                };
                let alive: Option<(i32,)> = sqlx::query_as(
                    "SELECT 1
                     FROM user_identities ui
                     INNER JOIN oidc_providers p ON p.id = ui.provider_id
                     INNER JOIN access_tokens t
                       ON t.user_id = ui.user_id
                      AND t.oidc_identity_id = ui.id
                      AND t.family_id = $1
                     WHERE ui.id = $2
                       AND ui.user_id = $3
                       AND p.is_enabled = TRUE
                       AND t.scope = 'admin_refresh'
                       AND t.revoked_at IS NULL
                       AND t.expires_at > $4
                     LIMIT 1",
                )
                .bind(fid)
                .bind(oid_uuid)
                .bind(actor_uid)
                .bind(now)
                .fetch_optional(&mut **tx)
                .await?;
                if alive.is_none() {
                    return Err(StoreError::Forbidden(
                        "OIDC session or provider has been revoked; please sign in again"
                            .to_owned(),
                    ));
                }
            }
            (None, Some(fid)) => {
                let alive: Option<(i32,)> = sqlx::query_as(
                    "SELECT 1
                     FROM access_tokens t
                     WHERE t.user_id = $1
                       AND t.family_id = $2
                       AND t.scope = 'admin_refresh'
                       AND t.revoked_at IS NULL
                       AND t.expires_at > $3
                     LIMIT 1",
                )
                .bind(actor_uid)
                .bind(fid)
                .bind(now)
                .fetch_optional(&mut **tx)
                .await?;
                if alive.is_none() {
                    return Err(StoreError::Forbidden(
                        "session family has been revoked; please sign in again".to_owned(),
                    ));
                }
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Locks `L2 users (id = actor_uid) FOR KEY SHARE` and verifies live `(is_active, role,
    /// token_version)` plus session/OIDC leaf liveness when the caller has ALREADY acquired
    /// `L0.5`/`L1` locks in canonical order.
    pub(crate) async fn verify_actor_guard_l2_and_leaf_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        guard: crate::models::ActorAuthGuard<'_>,
    ) -> Result<Uuid, StoreError> {
        let Ok(actor_uid) = Uuid::parse_str(guard.user_id.trim()) else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        let row: Option<(bool, String, i64)> = sqlx::query_as(
            "SELECT is_active, role, token_version FROM users WHERE id = $1 FOR KEY SHARE",
        )
        .bind(actor_uid)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((is_active, role, token_version)) = row else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        if !is_active || token_version != guard.expected_token_version {
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        if !guard.allowed_roles.contains(&role.as_str()) {
            return Err(StoreError::Forbidden("insufficient permissions".to_owned()));
        }
        Self::verify_actor_session_leaf_pg_tx(tx, actor_uid, guard).await?;
        Ok(actor_uid)
    }

    /// Full standalone actor guard (`L0.5 -> L1 -> L2 -> leaf`) for write transactions that have
    /// not yet acquired `L1`/`L2` locks (R01 + N09).
    pub(crate) async fn verify_actor_guard_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        guard: crate::models::ActorAuthGuard<'_>,
    ) -> Result<Uuid, StoreError> {
        Self::lock_actor_pre_l2_pg_tx(tx, guard, None).await?;
        Self::verify_actor_guard_l2_and_leaf_pg_tx(tx, guard).await
    }

    /// Locks `(actor_uid, target_uid)` in canonical `L0.5 -> L1 -> L2 users (id ASC)` order
    /// (`actor_uid FOR KEY SHARE`, `target_uid FOR UPDATE`, or a single `FOR UPDATE` when equal)
    /// and verifies the live actor guard before the caller reads or mutates `target_uid` (R01 + N09).
    pub(crate) async fn lock_actor_and_target_users_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        guard: crate::models::ActorAuthGuard<'_>,
        target_uid: Uuid,
    ) -> Result<(), StoreError> {
        let Ok(actor_uid) = Uuid::parse_str(guard.user_id.trim()) else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        Self::lock_actor_pre_l2_pg_tx(tx, guard, None).await?;
        if actor_uid == target_uid {
            let row: Option<(bool, String, i64)> = sqlx::query_as(
                "SELECT is_active, role, token_version FROM users WHERE id = $1 FOR UPDATE",
            )
            .bind(target_uid)
            .fetch_optional(&mut **tx)
            .await?;
            let Some((is_active, role, token_version)) = row else {
                return Err(StoreError::Forbidden("account no longer exists".to_owned()));
            };
            if !is_active || token_version != guard.expected_token_version {
                return Err(StoreError::Forbidden(
                    "account status or credentials changed; please sign in again".to_owned(),
                ));
            }
            if !guard.allowed_roles.contains(&role.as_str()) {
                return Err(StoreError::Forbidden("insufficient permissions".to_owned()));
            }
            Self::verify_actor_session_leaf_pg_tx(tx, actor_uid, guard).await?;
            return Ok(());
        }
        if actor_uid < target_uid {
            Self::verify_actor_guard_l2_and_leaf_pg_tx(tx, guard).await?;
            let _: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                    .bind(target_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
        } else {
            let _: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                    .bind(target_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
            Self::verify_actor_guard_l2_and_leaf_pg_tx(tx, guard).await?;
        }
        Ok(())
    }

    pub async fn update_user_admin(
        &self,
        user_id: &str,
        input: UpdateUserAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        self.update_user_admin_guarded(user_id, input, audit, None)
            .await
    }

    pub async fn update_user_admin_guarded(
        &self,
        user_id: &str,
        input: UpdateUserAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<User, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // Serialize admin-role / active-admin invariant checks across concurrent mutations.
        crate::postgres::lock_admin_guard_tx(&mut tx).await?;

        if let Some(guard) = actor_guard {
            Self::lock_actor_and_target_users_pg_tx(&mut tx, guard, uid).await?;
        }

        let existing: Option<PgAdminUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1 FOR UPDATE"
        ))
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(cur) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };

        let next_role = match input.role {
            Some(ref r) => {
                if !matches!(r.as_str(), "admin" | "operator" | "user") {
                    tx.rollback().await?;
                    return Err(StoreError::Validation(format!("invalid role '{r}'")));
                }
                r.clone()
            }
            None => cur.role.clone(),
        };
        let next_active = input.is_active.unwrap_or(cur.is_active);
        let cur_must_change = cur.must_change_password;
        let next_must_change = input.must_change_password.unwrap_or(cur_must_change);
        let flipped_must_change_true = !cur_must_change && next_must_change;

        // N01: Enforce password policy tier inside the row-locked transaction.
        if input.password_hash.is_some() {
            if let Some(validated_for_must_change) = input.password_validated_for_must_change {
                if validated_for_must_change != next_must_change {
                    tx.rollback().await?;
                    return Err(StoreError::Conflict(
                        "user must_change_password state changed concurrently; retry password update"
                            .to_owned(),
                    ));
                }
            } else if cur_must_change && !next_must_change {
                tx.rollback().await?;
                return Err(StoreError::Validation(
                    "clearing must_change_password requires a new password validated against the long-term password policy"
                        .to_owned(),
                ));
            }
        } else if cur.password_hash.is_some() && cur_must_change && !next_must_change {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "cannot clear must_change_password without setting a new password that satisfies the password policy"
                    .to_owned(),
            ));
        }

        let losing_admin =
            cur.role == "admin" && cur.is_active && (next_role != "admin" || !next_active);
        if losing_admin {
            let (other_admins,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users u
                 WHERE u.role = 'admin' AND u.is_active = TRUE AND u.id != $1
                   AND (
                       u.password_hash IS NOT NULL
                       OR EXISTS (
                           SELECT 1 FROM user_identities ui
                           INNER JOIN oidc_providers p ON p.id = ui.provider_id
                           WHERE ui.user_id = u.id AND p.is_enabled = TRUE
                       )
                   )",
            )
            .bind(uid)
            .fetch_one(&mut *tx)
            .await?;
            if other_admins == 0 {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "cannot demote or disable the last active administrator".to_owned(),
                ));
            }
        }

        let next_email = match input.email {
            Some(opt) => opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.email.clone(),
        };
        let next_email_norm = next_email.as_deref().map(normalize_identifier);
        let next_display_name = match input.display_name {
            Some(opt) => opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.display_name.clone(),
        };
        let next_note = match input.note {
            Some(opt) => opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.note.clone(),
        };
        let password_changed = input.password_hash.is_some();
        let next_password_hash = input.password_hash.or(cur.password_hash);
        let next_password_changed_at = if password_changed {
            if next_must_change { None } else { Some(now) }
        } else {
            cur.password_changed_at
        };
        let bump_token_version = password_changed
            || next_role != cur.role
            || next_active != cur.is_active
            || flipped_must_change_true;
        let next_token_version = if bump_token_version {
            cur.token_version.saturating_add(1)
        } else {
            cur.token_version
        };

        let res = sqlx::query(
            "UPDATE users
             SET email = $1, email_norm = $2, display_name = $3, password_hash = $4,
                 role = $5, is_active = $6, must_change_password = $7, password_changed_at = $8,
                 totp_pending_secret_enc = CASE WHEN $9 THEN NULL ELSE totp_pending_secret_enc END,
                 totp_pending_setup_id = CASE WHEN $9 THEN NULL ELSE totp_pending_setup_id END,
                 totp_pending_expires_at = CASE WHEN $9 THEN NULL ELSE totp_pending_expires_at END,
                 token_version = $10, note = $11, updated_at = $12
             WHERE id = $13",
        )
        .bind(&next_email)
        .bind(&next_email_norm)
        .bind(&next_display_name)
        .bind(&next_password_hash)
        .bind(&next_role)
        .bind(next_active)
        .bind(next_must_change)
        .bind(next_password_changed_at)
        .bind(bump_token_version)
        .bind(next_token_version)
        .bind(&next_note)
        .bind(now)
        .bind(uid)
        .execute(&mut *tx)
        .await;

        if let Err(err) = res {
            if is_pg_unique_violation(&err) {
                tx.rollback().await?;
                return Err(StoreError::Conflict("email already exists".to_owned()));
            }
            return Err(StoreError::Sqlx(err));
        }

        if bump_token_version {
            sqlx::query(
                "WITH locked AS (
                     SELECT id FROM access_tokens
                     WHERE user_id = $2 AND revoked_at IS NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE access_tokens t SET revoked_at = $1
                 FROM locked
                 WHERE t.id = locked.id",
            )
            .bind(now)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        }

        let canonical_id = uid.to_string();
        if let Some(mut audit_input) = audit {
            audit_input.target_id = Some(&canonical_id);
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated: PgAdminUserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1"
        ))
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;

        // D1a: Validate RFC 3339 wire formattability BEFORE committing so BC/anomalous timestamps
        // roll back atomically rather than committing and returning 500.
        let user: User = updated.into();
        if let Err(err) = user.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        tx.commit().await?;
        Ok(user)
    }

    pub async fn delete_user_admin(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<String, StoreError> {
        self.delete_user_admin_guarded(user_id, forbid_self_user_id, audit, None)
            .await
    }

    pub async fn delete_user_admin_guarded(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<String, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let mut tx = self.pool.begin().await?;
        crate::postgres::lock_admin_guard_tx(&mut tx).await?;

        if let Some(guard) = actor_guard {
            Self::lock_actor_and_target_users_pg_tx(&mut tx, guard, uid).await?;
        }

        let existing: Option<(Uuid, String, bool)> =
            sqlx::query_as("SELECT id, role, is_active FROM users WHERE id = $1 FOR UPDATE")
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((row_uid, role, is_active)) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let canonical_id = row_uid.to_string();

        if forbid_self_user_id.is_some_and(|actor| {
            actor == canonical_id || Uuid::parse_str(actor.trim()).ok() == Some(row_uid)
        }) {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "cannot delete your own currently signed-in account".to_owned(),
            ));
        }

        if role == "admin" && is_active {
            let (other_admins,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users u
                 WHERE u.role = 'admin' AND u.is_active = TRUE AND u.id != $1
                   AND (
                       u.password_hash IS NOT NULL
                       OR EXISTS (
                           SELECT 1 FROM user_identities ui
                           INNER JOIN oidc_providers p ON p.id = ui.provider_id
                           WHERE ui.user_id = u.id AND p.is_enabled = TRUE
                       )
                   )",
            )
            .bind(row_uid)
            .fetch_one(&mut *tx)
            .await?;
            if other_admins == 0 {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "cannot delete the last active administrator".to_owned(),
                ));
            }
        }

        // L4: Lock associated/owned address_books in id ASC order before deleting polymorphic rules.
        let _locked_abs: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM address_books
             WHERE id IN (
                 SELECT ab_id FROM address_book_rules
                 WHERE principal_type = 'user' AND principal_id = $1
                 UNION
                 SELECT id FROM address_books WHERE owner_user_id = $1
             )
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(row_uid)
        .fetch_all(&mut *tx)
        .await?;

        // L5: Lock associated device_groups in id ASC order before deleting polymorphic ACLs.
        let _locked_dgs: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM device_groups
             WHERE id IN (
                 SELECT device_group_id FROM device_group_acls
                 WHERE principal_type = 'user' AND principal_id = $1
             )
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(row_uid)
        .fetch_all(&mut *tx)
        .await?;

        sqlx::query(
            "DELETE FROM address_book_rules WHERE principal_type = 'user' AND principal_id = $1",
        )
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;
        // N14: Remove the user's personal address book (already locked at L4 above; cascades
        // encrypted peers & tags) while keeping shared address books intact.
        sqlx::query("DELETE FROM address_books WHERE kind = 'personal' AND owner_user_id = $1")
            .bind(row_uid)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM device_group_acls WHERE principal_type = 'user' AND principal_id = $1",
        )
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(row_uid)
            .execute(&mut *tx)
            .await?;
        crate::postgres::bump_device_identity_version_tx(&mut tx, OffsetDateTime::now_utc())
            .await?;
        if let Some(mut audit_input) = audit {
            audit_input.target_id = Some(&canonical_id);
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(canonical_id)
    }

    pub async fn list_owned_peer_ids(&self, user_id: &str) -> Result<HashSet<String>, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Ok(HashSet::new());
        };
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT peer_id FROM devices WHERE owner_user_id = $1")
                .bind(uid)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    pub async fn list_owned_peer_bindings(
        &self,
        user_id: &str,
    ) -> Result<HashMap<String, PeerBinding>, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Ok(HashMap::new());
        };
        let rows: Vec<(String, Uuid, i64)> = sqlx::query_as(
            "SELECT peer_id, id, peer_id_binding_version FROM devices WHERE owner_user_id = $1",
        )
        .bind(uid)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(peer_id, device_id, binding_version)| {
                (
                    peer_id,
                    PeerBinding {
                        device_id: device_id.to_string(),
                        binding_version,
                    },
                )
            })
            .collect())
    }

    pub async fn list_accessible_peer_bindings(
        &self,
        user_id: &str,
    ) -> Result<HashMap<String, PeerBinding>, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Ok(HashMap::new());
        };
        let rows: Vec<(String, Uuid, i64)> = sqlx::query_as(
            "SELECT d.peer_id, d.id, d.peer_id_binding_version
             FROM devices d
             WHERE d.owner_user_id = $1
                OR d.device_group_id IN (
                    SELECT a.device_group_id FROM device_group_acls a
                    WHERE (a.principal_type = 'user' AND a.principal_id = $1)
                       OR (a.principal_type = 'user_group' AND a.principal_id IN (
                           SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $1
                       ))
                )",
        )
        .bind(uid)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(peer_id, device_id, binding_version)| {
                (
                    peer_id,
                    PeerBinding {
                        device_id: device_id.to_string(),
                        binding_version,
                    },
                )
            })
            .collect())
    }

    pub async fn list_all_peer_bindings(&self) -> Result<HashMap<String, PeerBinding>, StoreError> {
        let rows: Vec<(String, Uuid, i64)> =
            sqlx::query_as("SELECT peer_id, id, peer_id_binding_version FROM devices")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(peer_id, device_id, binding_version)| {
                (
                    peer_id,
                    PeerBinding {
                        device_id: device_id.to_string(),
                        binding_version,
                    },
                )
            })
            .collect())
    }

    pub async fn device_summary_counts(
        &self,
        principal: &Principal,
    ) -> Result<DeviceSummaryCounts, StoreError> {
        let rows: Vec<(String, i64)> = if principal.is_operator_or_admin() {
            sqlx::query_as("SELECT status, COUNT(*) FROM devices GROUP BY status")
                .fetch_all(&self.pool)
                .await?
        } else {
            let uid = parse_uuid(&principal.user_id, "principal.user_id")?;
            sqlx::query_as(
                "SELECT d.status, COUNT(*) FROM devices d
                 WHERE d.owner_user_id = $1
                    OR d.device_group_id IN (
                        SELECT a.device_group_id FROM device_group_acls a
                        WHERE (a.principal_type = 'user' AND a.principal_id = $1)
                           OR (a.principal_type = 'user_group' AND a.principal_id IN (
                               SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $1
                           ))
                    )
                 GROUP BY d.status",
            )
            .bind(uid)
            .fetch_all(&self.pool)
            .await?
        };

        let mut counts = DeviceSummaryCounts::default();
        for (status, n) in rows {
            let v = n.max(0) as u64;
            counts.total += v;
            match status.as_str() {
                "approved" => counts.approved += v,
                "pending" => counts.pending += v,
                "blocked" => counts.blocked += v,
                _ => {}
            }
        }
        Ok(counts)
    }

    pub async fn list_devices_admin(
        &self,
        principal: &Principal,
        search: Option<&str>,
        status: Option<&str>,
        current: u64,
        page_size: u64,
    ) -> Result<Page<Device>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 5000);
        let is_op = principal.is_operator_or_admin();
        let is_admin = principal.is_admin();
        let uid = parse_uuid(&principal.user_id, "principal.user_id")?;

        let search_pat = search.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
            format!(
                "%{}%",
                crate::models::escape_like_literal(&s.to_lowercase())
            )
        });
        let status_filter = status
            .map(str::trim)
            .filter(|s| matches!(*s, "approved" | "pending" | "blocked"));

        let (total,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM devices d
             WHERE (
                 $1
                 OR d.owner_user_id = $2
                 OR d.device_group_id IN (
                     SELECT a.device_group_id FROM device_group_acls a
                     WHERE (a.principal_type = 'user' AND a.principal_id = $2)
                        OR (a.principal_type = 'user_group' AND a.principal_id IN (
                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                        ))
                 )
             )
               AND ($3::text IS NULL OR d.status = $3)
               AND (
                   $4::text IS NULL
                   OR LOWER(d.peer_id) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.alias, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.hostname, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.os_username, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.last_ip, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.http_last_ip, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.os, '')) LIKE $4 ESCAPE '\\'
                   OR EXISTS (
                       SELECT 1 FROM address_book_peers ap
                       JOIN address_books ab ON ab.id = ap.ab_id
                       WHERE ap.peer_id = d.peer_id
                         AND LOWER(COALESCE(ap.alias, '')) LIKE $4 ESCAPE '\\'
                         AND (
                             (ab.kind = 'personal' AND ab.owner_user_id = $2)
                             OR (
                                 ab.kind = 'shared'
                                 AND (
                                     $5
                                     OR ab.owner_user_id = $2
                                     OR EXISTS (
                                         SELECT 1 FROM address_book_rules r
                                         WHERE r.ab_id = ab.id
                                           AND (
                                               r.principal_type = 'everyone'
                                               OR (r.principal_type = 'user' AND r.principal_id = $2)
                                               OR (r.principal_type = 'user_group' AND r.principal_id IN (
                                                   SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                                               ))
                                           )
                                     )
                                 )
                             )
                         )
                   )
               )",
        )
        .bind(is_op)
        .bind(uid)
        .bind(status_filter)
        .bind(&search_pat)
        .bind(is_admin)
        .fetch_one(&self.pool)
        .await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        let rows: Vec<PgDeviceJoinedRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE (
                 $1
                 OR d.owner_user_id = $2
                 OR d.device_group_id IN (
                     SELECT a.device_group_id FROM device_group_acls a
                     WHERE (a.principal_type = 'user' AND a.principal_id = $2)
                        OR (a.principal_type = 'user_group' AND a.principal_id IN (
                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                        ))
                 )
             )
               AND ($3::text IS NULL OR d.status = $3)
               AND (
                   $4::text IS NULL
                   OR LOWER(d.peer_id) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.alias, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.hostname, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.os_username, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.last_ip, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.http_last_ip, '')) LIKE $4 ESCAPE '\\'
                   OR LOWER(COALESCE(d.os, '')) LIKE $4 ESCAPE '\\'
                   OR EXISTS (
                       SELECT 1 FROM address_book_peers ap
                       JOIN address_books ab ON ab.id = ap.ab_id
                       WHERE ap.peer_id = d.peer_id
                         AND LOWER(COALESCE(ap.alias, '')) LIKE $4 ESCAPE '\\'
                         AND (
                             (ab.kind = 'personal' AND ab.owner_user_id = $2)
                             OR (
                                 ab.kind = 'shared'
                                 AND (
                                     $5
                                     OR ab.owner_user_id = $2
                                     OR EXISTS (
                                         SELECT 1 FROM address_book_rules r
                                         WHERE r.ab_id = ab.id
                                           AND (
                                               r.principal_type = 'everyone'
                                               OR (r.principal_type = 'user' AND r.principal_id = $2)
                                               OR (r.principal_type = 'user_group' AND r.principal_id IN (
                                                   SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                                               ))
                                           )
                                     )
                                 )
                             )
                         )
                   )
               )
             ORDER BY COALESCE(d.last_seen_at, d.http_last_seen_at, d.created_at) DESC, d.peer_id ASC
             LIMIT $6 OFFSET $7",
        )
        .bind(is_op)
        .bind(uid)
        .bind(status_filter)
        .bind(&search_pat)
        .bind(is_admin)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(Page {
            total: total.max(0) as u64,
            data: rows.into_iter().map(Into::into).collect(),
        })
    }

    pub async fn resolve_visible_ab_aliases(
        &self,
        principal: &Principal,
        peer_ids: &[String],
    ) -> Result<HashMap<String, String>, StoreError> {
        let mut out = HashMap::new();
        if peer_ids.is_empty() {
            return Ok(out);
        }
        let uid = parse_uuid(&principal.user_id, "principal.user_id")?;
        let is_admin = principal.is_admin();
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT ap.peer_id, ap.alias
             FROM address_book_peers ap
             JOIN address_books ab ON ab.id = ap.ab_id
             WHERE ap.peer_id = ANY($1::text[])
               AND BTRIM(COALESCE(ap.alias, '')) <> ''
               AND (
                   (ab.kind = 'personal' AND ab.owner_user_id = $2)
                   OR (
                       ab.kind = 'shared'
                       AND (
                           $3
                           OR ab.owner_user_id = $2
                           OR EXISTS (
                               SELECT 1 FROM address_book_rules r
                               WHERE r.ab_id = ab.id
                                 AND (
                                     r.principal_type = 'everyone'
                                     OR (r.principal_type = 'user' AND r.principal_id = $2)
                                     OR (r.principal_type = 'user_group' AND r.principal_id IN (
                                         SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                                     ))
                                 )
                           )
                       )
                   )
               )
             ORDER BY CASE WHEN ab.kind = 'personal' THEN 0 ELSE 1 END ASC,
                      ap.updated_at DESC,
                      ap.id ASC",
        )
        .bind(peer_ids)
        .bind(uid)
        .bind(is_admin)
        .fetch_all(&self.pool)
        .await?;
        for (pid, alias) in rows {
            let trimmed = alias.trim();
            if !trimmed.is_empty() {
                out.entry(pid).or_insert_with(|| trimmed.to_owned());
            }
        }
        Ok(out)
    }

    pub async fn list_accessible_devices_by_peer_ids(
        &self,
        principal: &Principal,
        peer_ids: &[String],
    ) -> Result<HashMap<String, Device>, StoreError> {
        let mut out = HashMap::new();
        if peer_ids.is_empty() {
            return Ok(out);
        }
        let is_op = principal.is_operator_or_admin();
        let uid = parse_uuid(&principal.user_id, "principal.user_id")?;
        let rows: Vec<PgDeviceJoinedRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE d.peer_id = ANY($1::text[])
               AND (
                   $2
                   OR d.owner_user_id = $3
                   OR d.device_group_id IN (
                       SELECT a.device_group_id FROM device_group_acls a
                       WHERE (a.principal_type = 'user' AND a.principal_id = $3)
                          OR (a.principal_type = 'user_group' AND a.principal_id IN (
                              SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $3
                          ))
                   )
               )",
        )
        .bind(peer_ids)
        .bind(is_op)
        .bind(uid)
        .fetch_all(&self.pool)
        .await?;
        for row in rows {
            let dev: Device = row.into();
            out.insert(dev.peer_id.clone(), dev);
        }
        Ok(out)
    }

    /// Verifies either an Admin JWT `ActorAuthGuard` (`L0.5 -> L1 -> L2 -> leaf`) or a live
    /// native RustDesk Client API bearer token (`L1 -> L2 -> access_tokens FOR SHARE`) inside the
    /// active PostgreSQL write transaction (audit #04).
    pub(crate) async fn verify_write_guard_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        guard: crate::models::WriteAuthGuard<'_>,
    ) -> Result<(), StoreError> {
        match guard {
            crate::models::WriteAuthGuard::Admin(admin_guard) => {
                let _ = Self::verify_actor_guard_pg_tx(tx, admin_guard).await?;
                Ok(())
            }
            crate::models::WriteAuthGuard::ClientToken {
                user_id,
                token_hash,
            } => {
                let expected_uid = parse_uuid(user_id, "user_id")?;
                // Lightweight pre-read hint for lock ordering (L1 oidc_providers -> L2 users -> access_tokens).
                let hint: Option<(Uuid, Uuid, String, Option<Uuid>)> = sqlx::query_as(
                    "SELECT id, user_id, auth_method, oidc_identity_id
                     FROM access_tokens
                     WHERE token_hash = $1 AND scope = 'client' AND client_kind = 'native'",
                )
                .bind(token_hash)
                .fetch_optional(&mut **tx)
                .await?;
                let Some((tok_id, tok_uid, auth_method, oidc_identity_id)) = hint else {
                    return Err(StoreError::Forbidden(
                        "client access token is invalid or revoked".to_owned(),
                    ));
                };
                if tok_uid != expected_uid {
                    return Err(StoreError::Forbidden(
                        "client access token is invalid or revoked".to_owned(),
                    ));
                }
                // L1: Lock OIDC provider FOR KEY SHARE if OIDC-origin token.
                if auth_method == "oidc" {
                    let Some(oid) = oidc_identity_id else {
                        return Err(StoreError::Forbidden(
                            "OIDC identity or provider is disabled".to_owned(),
                        ));
                    };
                    let prov: Option<(bool,)> = sqlx::query_as(
                        "SELECT p.is_enabled
                         FROM user_identities ui
                         INNER JOIN oidc_providers p ON p.id = ui.provider_id
                         WHERE ui.id = $1 AND ui.user_id = $2
                         FOR KEY SHARE OF p",
                    )
                    .bind(oid)
                    .bind(tok_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
                    if !matches!(prov, Some((true,))) {
                        return Err(StoreError::Forbidden(
                            "OIDC identity or provider is disabled".to_owned(),
                        ));
                    }
                }
                // L2: Lock user FOR KEY SHARE.
                let u_row: Option<(bool, bool)> = sqlx::query_as(
                    "SELECT is_active, must_change_password FROM users WHERE id = $1 FOR KEY SHARE",
                )
                .bind(tok_uid)
                .fetch_optional(&mut **tx)
                .await?;
                let Some((is_active, must_change_pw)) = u_row else {
                    return Err(StoreError::Forbidden("account no longer exists".to_owned()));
                };
                if !is_active || (auth_method == "password" && must_change_pw) {
                    return Err(StoreError::Forbidden(
                        "client access token is revoked, expired, or account disabled".to_owned(),
                    ));
                }
                // Leaf: Lock access_tokens row FOR SHARE and verify live unrevoked & unexpired.
                let tok_row: Option<(Option<OffsetDateTime>, Option<OffsetDateTime>)> =
                    sqlx::query_as(
                        "SELECT expires_at, revoked_at FROM access_tokens WHERE id = $1 FOR SHARE",
                    )
                    .bind(tok_id)
                    .fetch_optional(&mut **tx)
                    .await?;
                let now = OffsetDateTime::now_utc();
                let Some((expires_at, revoked_at)) = tok_row else {
                    return Err(StoreError::Forbidden(
                        "client access token is invalid or revoked".to_owned(),
                    ));
                };
                if revoked_at.is_some() || expires_at.is_some_and(|exp| exp <= now) {
                    return Err(StoreError::Forbidden(
                        "client access token is revoked, expired, or account disabled".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub async fn update_device_admin(
        &self,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>), StoreError> {
        let (device, prev_owner, _prev_group) = self
            .update_device_with_principal(None, peer_id, input, audit)
            .await?;
        Ok((device, prev_owner))
    }

    pub async fn update_device_with_principal(
        &self,
        principal: Option<&Principal>,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>, Option<String>), StoreError> {
        self.update_device_with_principal_guarded(principal, None, peer_id, input, audit)
            .await
    }

    /// Updates a device in strict 8-level deadlock-free lock order:
    /// `L0.5 refresh_family -> L1 oidc_providers -> L2 users (id ASC FOR KEY SHARE) -> L5 device_groups (id ASC FOR SHARE) -> L6 devices (FOR UPDATE OF d)`.
    /// Never back-locks L5 or L2 while holding L6; retries up to 3 times if concurrent
    /// ownership/group changes move the device outside the pre-locked set, then returns `409 Conflict`.
    pub async fn update_device_with_principal_guarded(
        &self,
        principal: Option<&Principal>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>, Option<String>), StoreError> {
        // F06: Always parse and lock the actor user (for ALL roles) in L2 so a concurrent
        // demotion, deactivation, or token_version bump cannot be bypassed by a stale Principal.
        let actor_check: Option<(Uuid, i64)> = match principal {
            Some(p) => Some((
                parse_uuid(&p.user_id, "principal.user_id")?,
                p.token_version,
            )),
            None => None,
        };
        let guard_actor_uid: Option<Uuid> = match actor_guard {
            Some(g) => Some(parse_uuid(g.user_id, "actor_guard.user_id")?),
            None => None,
        };
        let requested_owner_uid_res: Result<Option<Uuid>, StoreError> =
            match input.owner_user_id.as_ref() {
                Some(Some(s)) if !s.trim().is_empty() => parse_uuid(s, "owner_user_id").map(Some),
                _ => Ok(None),
            };
        let requested_group_uid_res: Result<Option<Uuid>, StoreError> =
            match input.device_group_id.as_ref() {
                Some(Some(s)) if !s.trim().is_empty() => parse_uuid(s, "device_group_id").map(Some),
                _ => Ok(None),
            };
        let requested_owner_uid_hint = requested_owner_uid_res.as_ref().ok().copied().flatten();
        let requested_group_uid_hint = requested_group_uid_res.as_ref().ok().copied().flatten();

        // Pre-read current (owner_user_id, device_group_id) hint without holding locks.
        let hint: Option<(Option<Uuid>, Option<Uuid>)> =
            sqlx::query_as("SELECT owner_user_id, device_group_id FROM devices WHERE peer_id = $1")
                .bind(peer_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((mut hint_owner, mut hint_group)) = hint else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("device {peer_id}")));
        };

        for _attempt in 0..3 {
            let now = OffsetDateTime::now_utc();
            let mut tx = self.pool.begin().await?;

            // L0.5 -> L1 before L2 users.
            if let Some(guard) = actor_guard {
                Self::lock_actor_pre_l2_pg_tx(&mut tx, guard, None).await?;
            }

            // L2: Lock all involved users in id ASC order with FOR KEY SHARE.
            let mut user_ids = BTreeSet::new();
            if let Some((actor_uid, _)) = actor_check {
                user_ids.insert(actor_uid);
            }
            if let Some(g_uid) = guard_actor_uid {
                user_ids.insert(g_uid);
            }
            if let Some(u) = hint_owner {
                user_ids.insert(u);
            }
            if let Some(u) = requested_owner_uid_hint {
                user_ids.insert(u);
            }
            let locked_user_rows: HashMap<Uuid, (bool, String, i64)> = if !user_ids.is_empty() {
                let ids: Vec<Uuid> = user_ids.into_iter().collect();
                let rows: Vec<(Uuid, bool, String, i64)> = sqlx::query_as(
                    "SELECT id, is_active, role, token_version FROM users WHERE id = ANY($1) ORDER BY id ASC FOR KEY SHARE",
                )
                .bind(&ids)
                .fetch_all(&mut *tx)
                .await?;
                rows.into_iter()
                    .map(|(id, active, role, tv)| (id, (active, role, tv)))
                    .collect()
            } else {
                HashMap::new()
            };

            if let (Some(guard), Some(g_uid)) = (actor_guard, guard_actor_uid) {
                let Some((is_active, live_role, live_tv)) = locked_user_rows.get(&g_uid) else {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden("account no longer exists".to_owned()));
                };
                if !*is_active || *live_tv != guard.expected_token_version {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden(
                        "account status or credentials changed; please sign in again".to_owned(),
                    ));
                }
                if !guard.allowed_roles.contains(&live_role.as_str()) {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden("insufficient permissions".to_owned()));
                }
                Self::verify_actor_session_leaf_pg_tx(&mut tx, g_uid, guard).await?;
            }

            let actor_live_regular_uid: Option<Uuid> = if let Some((actor_uid, expected_tv)) =
                actor_check
            {
                let Some((is_active, live_role, live_tv)) = locked_user_rows.get(&actor_uid) else {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden("account no longer exists".to_owned()));
                };
                if !*is_active || *live_tv != expected_tv {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden(
                        "account status or credentials changed; please sign in again".to_owned(),
                    ));
                }
                if matches!(live_role.as_str(), "admin" | "operator") {
                    None
                } else {
                    Some(actor_uid)
                }
            } else {
                None
            };

            // L5: Lock all involved device_groups in id ASC order with FOR SHARE.
            let mut group_ids = BTreeSet::new();
            if let Some(g) = hint_group {
                group_ids.insert(g);
            }
            if let Some(g) = requested_group_uid_hint {
                group_ids.insert(g);
            }
            let locked_groups: HashSet<Uuid> = if !group_ids.is_empty() {
                let ids: Vec<Uuid> = group_ids.into_iter().collect();
                let rows: Vec<(Uuid,)> = sqlx::query_as(
                    "SELECT id FROM device_groups WHERE id = ANY($1) ORDER BY id ASC FOR SHARE",
                )
                .bind(&ids)
                .fetch_all(&mut *tx)
                .await?;
                rows.into_iter().map(|(id,)| id).collect()
            } else {
                HashSet::new()
            };

            // L6: Lock target device row FOR UPDATE OF d.
            let existing: Option<PgDeviceJoinedRow> = sqlx::query_as(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 WHERE d.peer_id = $1
                 FOR UPDATE OF d",
            )
            .bind(peer_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(cur_row) = existing else {
                tx.rollback().await?;
                return Err(StoreError::NotFound(format!("device {peer_id}")));
            };
            let cur: Device = cur_row.into();
            let cur_owner_uid = cur
                .owner_user_id
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok());
            let cur_group_uid = cur
                .device_group_id
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok());

            // Verify actual locked (owner, group) are covered by our pre-locked sets.
            // Never back-lock L2/L5 while holding L6!
            let owner_covered = cur_owner_uid.is_none_or(|u| locked_user_rows.contains_key(&u));
            let group_covered = cur_group_uid.is_none_or(|g| locked_groups.contains(&g));
            if !owner_covered || !group_covered {
                tx.rollback().await?;
                hint_owner = cur_owner_uid;
                hint_group = cur_group_uid;
                continue;
            }

            // N10: Check regular-user authorization BEFORE validating owner/group existence or
            // admin-only field values so regular users receive 403 Forbidden (parity with SQLite)
            // and cannot probe user/group UUID existence via 404.
            if let Some(req_uid) = actor_live_regular_uid {
                let perm = Self::effective_device_permission_tx(
                    &mut tx,
                    req_uid,
                    cur_owner_uid,
                    cur_group_uid,
                )
                .await?;
                if let Err(err) = input.validate_regular_user_patch(perm, &cur.status) {
                    tx.rollback().await?;
                    return Err(err);
                }
            }

            let requested_owner_uid = match requested_owner_uid_res {
                Ok(v) => v,
                Err(err) => {
                    tx.rollback().await?;
                    return Err(err);
                }
            };
            let requested_group_uid = match requested_group_uid_res {
                Ok(v) => v,
                Err(err) => {
                    tx.rollback().await?;
                    return Err(err);
                }
            };
            if let Some(req_owner) = requested_owner_uid
                && !locked_user_rows.contains_key(&req_owner)
            {
                tx.rollback().await?;
                return Err(StoreError::NotFound(format!("user {req_owner}")));
            }
            if let Some(req_group) = requested_group_uid
                && !locked_groups.contains(&req_group)
            {
                tx.rollback().await?;
                return Err(StoreError::NotFound(format!("device group {req_group}")));
            }
            if let Some(ref st) = input.status
                && !matches!(st.as_str(), "approved" | "pending" | "blocked")
            {
                tx.rollback().await?;
                return Err(StoreError::Validation(format!(
                    "invalid device status '{st}'"
                )));
            }

            if let Some(ref exp_id) = input.expected_device_id
                && &cur.id != exp_id
            {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "device identity changed (peer_id now belongs to a different device); reload and retry".to_owned(),
                ));
            }
            if let Some(exp_ver) = input.expected_binding_version
                && cur.peer_id_binding_version != exp_ver
            {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "device peer_id binding changed; reload and retry".to_owned(),
                ));
            }
            let cur_uid = parse_uuid(&cur.id, "device_id")?;
            let prev_owner = cur.owner_user_id.clone();
            let prev_group = cur.device_group_id.clone();

            let next_alias = match input.alias.as_ref() {
                Some(opt) => opt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                None => cur.alias,
            };
            let next_owner = match input.owner_user_id.as_ref() {
                Some(opt) => opt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                None => cur.owner_user_id,
            };
            let next_owner_uid = match next_owner.as_deref() {
                Some(s) => Some(parse_uuid(s, "owner_user_id")?),
                None => None,
            };
            let next_group = match input.device_group_id.as_ref() {
                Some(opt) => opt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                None => cur.device_group_id,
            };
            let next_group_uid = match next_group.as_deref() {
                Some(s) => Some(parse_uuid(s, "device_group_id")?),
                None => None,
            };
            let next_status = input.status.clone().unwrap_or(cur.status);
            let next_note = match input.note.as_ref() {
                Some(opt) => opt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                None => cur.note,
            };

            sqlx::query(
                "UPDATE devices
                 SET alias = $1, owner_user_id = $2, device_group_id = $3, status = $4, note = $5,
                     updated_at = GREATEST(updated_at, $6)
                 WHERE id = $7 AND peer_id = $8 AND peer_id_binding_version = $9",
            )
            .bind(&next_alias)
            .bind(next_owner_uid)
            .bind(next_group_uid)
            .bind(&next_status)
            .bind(&next_note)
            .bind(now)
            .bind(cur_uid)
            .bind(peer_id)
            .bind(cur.peer_id_binding_version)
            .execute(&mut *tx)
            .await?;

            if next_owner != prev_owner || next_group != prev_group {
                crate::postgres::bump_device_identity_version_tx(&mut tx, now).await?;
            }

            if let Some(audit_input) = audit.clone() {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }

            let updated_row: PgDeviceJoinedRow = sqlx::query_as(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 WHERE d.peer_id = $1",
            )
            .bind(peer_id)
            .fetch_one(&mut *tx)
            .await?;

            // D1a: Validate RFC 3339 wire formattability BEFORE committing.
            let device: Device = updated_row.into();
            if let Err(err) = device.validate_rfc3339_timestamps() {
                tx.rollback().await?;
                return Err(err);
            }

            tx.commit().await?;
            return Ok((device, prev_owner, prev_group));
        }

        Err(StoreError::Conflict(
            "concurrent device ownership or group modification; reload and retry".to_owned(),
        ))
    }

    pub async fn delete_device_admin(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        self.delete_device_admin_guarded(peer_id, expected, audit, None)
            .await
    }

    pub async fn delete_device_admin_guarded(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            // Canonical lock order: L2 users (FOR KEY SHARE) -> L6 devices (FOR UPDATE).
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let existing: Option<(Uuid, i64, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, peer_id_binding_version, owner_user_id FROM devices WHERE peer_id = $1 FOR UPDATE",
        )
        .bind(peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((row_uid, binding_ver, prev_owner)) = existing else {
            tx.rollback().await?;
            return Ok((false, None));
        };
        let row_id = row_uid.to_string();
        if let Some(ref exp_id) = expected.device_id
            && &row_id != exp_id
        {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "device identity changed (peer_id now belongs to a different device); reload and retry".to_owned(),
            ));
        }
        if let Some(exp_ver) = expected.binding_version
            && binding_ver != exp_ver
        {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "device peer_id binding changed; reload and retry".to_owned(),
            ));
        }
        let res = sqlx::query(
            "DELETE FROM devices WHERE id = $1 AND peer_id = $2 AND peer_id_binding_version = $3",
        )
        .bind(row_uid)
        .bind(peer_id)
        .bind(binding_ver)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() > 0 {
            crate::postgres::bump_device_identity_version_tx(&mut tx, OffsetDateTime::now_utc())
                .await?;
            if let Some(audit_input) = audit.clone() {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }
        }
        tx.commit().await?;
        Ok((res.rows_affected() > 0, prev_owner.map(|u| u.to_string())))
    }

    /// P3-2: Single `READ COMMITTED` PostgreSQL write transaction following strict 8-level lock
    /// order (`L0.5 refresh_family -> L1 oidc_providers -> L2 users`) to atomically verify live
    /// session/OIDC liveness, device `approved` status & immutable binding, and strict Web ACL,
    /// then insert a `client_kind = 'webclient'` token + `webclient.session_issued` security audit.
    pub async fn issue_webclient_session_guarded(
        &self,
        guard: &crate::models::ActorAuthGuard<'_>,
        input: IssueWebClientSessionInput,
    ) -> Result<IssuedWebClientSession, StoreError> {
        let Some(family_id) = guard.session_family_id.filter(|s| !s.trim().is_empty()) else {
            return Err(StoreError::Forbidden(
                "Web session missing refresh family identifier".to_owned(),
            ));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        // Audit #17: Explicitly enforce READ COMMITTED (resilient to custom PG default_transaction_isolation)
        // and evaluate device metadata + ACL membership in a single atomic MVCC SQL statement below.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;

        // L0.5 (refresh_family) -> L1 (oidc_providers) -> L2 (users) + leaf verification
        let actor_uid = Self::verify_actor_guard_pg_tx(&mut tx, *guard).await?;
        let actor_row: Option<(String, String)> =
            sqlx::query_as("SELECT role, username FROM users WHERE id = $1")
                .bind(actor_uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((actor_role_str, actor_username)) = actor_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        let Some(actor_role) = cinder_core::Role::parse(&actor_role_str) else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("invalid actor role".to_owned()));
        };

        let oidc_identity_uuid = guard
            .oidc_identity_id
            .and_then(|s| Uuid::parse_str(s.trim()).ok());
        let oidc_provider_id: Option<String> = if let Some(oid_uuid) = oidc_identity_uuid {
            let pid: Option<Uuid> = sqlx::query_scalar(
                "SELECT provider_id FROM user_identities WHERE id = $1 AND user_id = $2",
            )
            .bind(oid_uuid)
            .bind(actor_uid)
            .fetch_optional(&mut *tx)
            .await?;
            pid.map(|u| u.to_string())
        } else {
            None
        };

        type PgDevRow = (
            Uuid,
            i64,
            String,
            Option<Uuid>,
            Option<Vec<u8>>,
            Option<String>,
            Option<String>,
            bool,
        );
        let dev: Option<PgDevRow> = sqlx::query_as(
            "SELECT d.id, d.peer_id_binding_version, d.status, d.owner_user_id,
                    d.pk, d.hostname, d.platform,
                    EXISTS (
                        SELECT 1
                        FROM device_group_acls a
                        WHERE d.device_group_id IS NOT NULL
                          AND a.device_group_id = d.device_group_id
                          AND (
                              (a.principal_type = 'user' AND a.principal_id = $2)
                              OR (a.principal_type = 'user_group' AND a.principal_id IN (
                                  SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                              ))
                          )
                    ) AS has_device_acl
             FROM devices d
             WHERE d.peer_id = $1",
        )
        .bind(&input.target_peer_id)
        .bind(actor_uid)
        .fetch_optional(&mut *tx)
        .await?;
        let is_privileged = matches!(
            actor_role,
            cinder_core::Role::Admin | cinder_core::Role::Operator
        );
        let Some((
            dev_uuid,
            binding_version,
            status,
            owner_uid,
            pk_opt,
            hostname,
            platform,
            has_device_acl,
        )) = dev
        else {
            tx.rollback().await?;
            // P0-07: Prevent unprivileged Role::User from enumerating peer_id existence.
            if is_privileged {
                return Err(StoreError::NotFound("Target device not found".to_owned()));
            }
            return Err(StoreError::Forbidden(
                "Access denied by device ACL policy".to_owned(),
            ));
        };

        // P0-07: Strict Web Client ACL MUST run BEFORE revealing approval or public-key state.
        let acl_allowed = is_privileged || owner_uid == Some(actor_uid) || has_device_acl;
        if !acl_allowed {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "Access denied by device ACL policy".to_owned(),
            ));
        }

        if status != "approved" {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "Target device is not approved".to_owned(),
            ));
        }
        let Some(pk) = pk_opt.filter(|bytes| bytes.len() == 32) else {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "Target device does not have a valid 32-byte public key".to_owned(),
            ));
        };

        let token_uuid = Uuid::now_v7();
        let token_id = token_uuid.to_string();
        let dev_id = dev_uuid.to_string();
        let auth_method = if oidc_identity_uuid.is_some() {
            "oidc"
        } else {
            "password"
        };
        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                created_ip, last_used_at, expires_at, created_at,
                client_kind, bound_target_peer_id, bound_target_device_id, bound_target_binding_version
             ) VALUES ($1, $2, $3, 'client', $4, $5, $6, $7, $8, $9, $10, 'webclient', $11, $12, $13)",
        )
        .bind(token_uuid)
        .bind(actor_uid)
        .bind(&input.token_hash)
        .bind(family_id)
        .bind(auth_method)
        .bind(oidc_identity_uuid)
        .bind(&input.client_ip)
        .bind(now)
        .bind(input.expires_at)
        .bind(now)
        .bind(&input.target_peer_id)
        .bind(dev_uuid)
        .bind(binding_version)
        .execute(&mut *tx)
        .await?;

        let meta = serde_json::json!({
            "session_correlation_id": input.session_correlation_id.to_string(),
            "device_id": dev_id,
            "binding_version": binding_version,
            "token_id": token_id,
        })
        .to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "webclient.session_issued",
                actor_user_id: Some(guard.user_id),
                actor_username: Some(&actor_username),
                actor_ip: Some(&input.client_ip),
                target_type: Some("device"),
                target_id: Some(&input.target_peer_id),
                metadata_json: Some(&meta),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(IssuedWebClientSession {
            token_id,
            actor_user_id: guard.user_id.to_owned(),
            actor_role,
            actor_token_version: guard.expected_token_version,
            oidc_identity_id: guard.oidc_identity_id.map(str::to_owned),
            oidc_provider_id,
            session_family_id: family_id.to_owned(),
            target_peer_id: input.target_peer_id,
            target_binding: PeerBinding {
                device_id: dev_id,
                binding_version,
            },
            target_pk: pk,
            target_hostname: hostname,
            target_platform: platform,
        })
    }

    pub async fn revoke_admin_refresh_family_by_hash_with_info(
        &self,
        token_hash: &str,
    ) -> Result<Option<(String, Vec<String>)>, StoreError> {
        let Some((user_id, affected, families)) = self
            .revoke_admin_refresh_family_by_hash_inner(token_hash)
            .await?
        else {
            return Ok(None);
        };
        if (affected > 0 || !families.is_empty()) && !families.is_empty() {
            Ok(Some((user_id.to_string(), families)))
        } else {
            Ok(None)
        }
    }

    pub async fn list_security_audits(
        &self,
        event_type: Option<&str>,
        limit: u64,
    ) -> Result<Vec<SecurityAuditRecord>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        let rows: Vec<PgSecurityAuditRow> =
            match event_type.map(str::trim).filter(|s| !s.is_empty()) {
                Some(et) => {
                    sqlx::query_as(
                        "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                                u.username AS resolved_actor_username, a.actor_ip,
                                a.target_type, a.target_id, a.metadata_json, a.created_at
                         FROM security_audit_logs a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id
                         WHERE a.event_type = $1
                         ORDER BY a.created_at DESC, a.id DESC
                         LIMIT $2",
                    )
                    .bind(et)
                    .bind(limit)
                    .fetch_all(&self.pool)
                    .await?
                }
                None => {
                    sqlx::query_as(
                        "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                                u.username AS resolved_actor_username, a.actor_ip,
                                a.target_type, a.target_id, a.metadata_json, a.created_at
                         FROM security_audit_logs a
                         LEFT JOIN users u ON u.id::text = a.actor_user_id
                         ORDER BY a.created_at DESC, a.id DESC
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
