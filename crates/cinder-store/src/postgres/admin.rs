use crate::error::StoreError;
use crate::models::{
    Device, DeviceSummaryCounts, ExpectedDeviceBinding, Page, SecurityAuditInput,
    SecurityAuditRecord, UpdateDeviceAdminInput, UpdateUserAdminInput, User,
};
use crate::postgres::devices::PgDeviceJoinedRow;
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use cinder_core::{PeerBinding, Principal, normalize_identifier};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use std::collections::{BTreeSet, HashMap, HashSet};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
struct PgAdminUserRow {
    id: Uuid,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    password_hash: Option<String>,
    role: String,
    is_active: bool,
    totp_enabled: bool,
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
    expires_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
}

impl<'r> FromRow<'r, PgRow> for PgRefreshTokenRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            family_id: row.try_get("family_id")?,
            replaced_by_id: row.try_get("replaced_by_id")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
        })
    }
}

#[derive(Debug)]
struct PgSecurityAuditRow {
    id: Uuid,
    event_type: String,
    actor_user_id: Option<String>,
    actor_username: Option<String>,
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
        Self {
            id: r.id.to_string(),
            event_type: r.event_type,
            actor_user_id: r.actor_user_id,
            actor_username: r.actor_username,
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
        let uid = parse_uuid(user_id, "user_id")?;
        let id = Uuid::now_v7();
        let family_id = Uuid::now_v7().to_string();
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        // N09: Acquire FOR NO KEY UPDATE upfront so concurrent logins for the same user
        // do not deadlock upgrading from FOR SHARE on the subsequent UPDATE last_login_at.
        let state: Option<(bool, i64)> = sqlx::query_as(
            "SELECT is_active, token_version FROM users WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        match state {
            Some((true, tv)) if tv == expected_token_version => {}
            _ => {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "user credentials or status changed during login".to_owned(),
                ));
            }
        }

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, created_ip,
                last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(uid)
        .bind(token_hash)
        .bind(&family_id)
        .bind(created_ip)
        .bind(now)
        .bind(expires_at)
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

        tx.commit().await?;
        Ok((id.to_string(), family_id))
    }

    async fn lock_refresh_family_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        lock_id: &str,
    ) -> Result<(), StoreError> {
        let family_lock_key = format!("cinderdesk:refresh_family:{lock_id}");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&family_lock_key)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    async fn collect_refresh_chain_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        root_id: Uuid,
        user_id: Uuid,
    ) -> Result<(HashSet<Uuid>, BTreeSet<String>), StoreError> {
        let mut chain_ids: HashSet<Uuid> = HashSet::new();
        let mut families: BTreeSet<String> = BTreeSet::new();
        chain_ids.insert(root_id);

        let down: Vec<(Uuid, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE chain(id, family_id, replaced_by_id, depth) AS (
                 SELECT id, family_id, replaced_by_id, 0
                 FROM access_tokens
                 WHERE id = $1 AND user_id = $2 AND scope = 'admin_refresh'
                 UNION ALL
                 SELECT t.id, t.family_id, t.replaced_by_id, c.depth + 1
                 FROM access_tokens t
                 JOIN chain c ON t.id::text = c.replaced_by_id
                 WHERE c.depth < 64
                   AND t.user_id = $2
                   AND t.scope = 'admin_refresh'
             )
             SELECT id, family_id FROM chain",
        )
        .bind(root_id)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await?;
        for (id, fam) in down {
            chain_ids.insert(id);
            if let Some(f) = fam {
                families.insert(f);
            }
        }

        let up: Vec<(Uuid, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE chain(id, family_id, depth) AS (
                 SELECT id, family_id, 0
                 FROM access_tokens
                 WHERE id = $1 AND user_id = $2 AND scope = 'admin_refresh'
                 UNION ALL
                 SELECT t.id, t.family_id, c.depth + 1
                 FROM access_tokens t
                 JOIN chain c ON t.replaced_by_id = c.id::text
                 WHERE c.depth < 64
                   AND t.user_id = $2
                   AND t.scope = 'admin_refresh'
             )
             SELECT id, family_id FROM chain",
        )
        .bind(root_id)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await?;
        for (id, fam) in up {
            chain_ids.insert(id);
            if let Some(f) = fam {
                families.insert(f);
            }
        }

        Ok((chain_ids, families))
    }

    /// Revokes an admin refresh token family AND any verified `replaced_by_id` ancestor/descendant
    /// chain strictly scoped to `(user_id, scope = 'admin_refresh')` while serializing on every
    /// discovered family lock key (R06).
    async fn revoke_refresh_chain_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        root_id: Uuid,
        user_id: Uuid,
        known_family_id: Option<&str>,
        already_locked_id: &str,
        now: OffsetDateTime,
    ) -> Result<u64, StoreError> {
        let mut locked: HashSet<String> = HashSet::new();
        locked.insert(already_locked_id.to_owned());

        let (mut chain_ids, mut families) =
            Self::collect_refresh_chain_pg_tx(tx, root_id, user_id).await?;
        if let Some(fam) = known_family_id {
            families.insert(fam.to_owned());
        }

        // Acquire advisory locks on any newly discovered distinct family IDs (only possible for
        // pre-existing split historical chains), then re-scan once under those locks so no
        // concurrent descendant rotation slips through under READ COMMITTED.
        let extra_locks: Vec<String> = families
            .iter()
            .filter(|f| !locked.contains(*f))
            .cloned()
            .collect();
        if !extra_locks.is_empty() {
            for fam in &extra_locks {
                Self::lock_refresh_family_tx(tx, fam).await?;
                locked.insert(fam.clone());
            }
            let (fresh_ids, fresh_fams) =
                Self::collect_refresh_chain_pg_tx(tx, root_id, user_id).await?;
            chain_ids.extend(fresh_ids);
            families.extend(fresh_fams);
        }

        let mut affected = 0u64;
        if !families.is_empty() {
            let fam_list: Vec<String> = families.into_iter().collect();
            affected += sqlx::query(
                "UPDATE access_tokens SET revoked_at = $1
                 WHERE family_id = ANY($2)
                   AND user_id = $3
                   AND scope = 'admin_refresh'
                   AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(&fam_list)
            .bind(user_id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        }
        let id_list: Vec<Uuid> = chain_ids.into_iter().collect();
        if !id_list.is_empty() {
            affected += sqlx::query(
                "UPDATE access_tokens SET revoked_at = $1
                 WHERE id = ANY($2)
                   AND user_id = $3
                   AND scope = 'admin_refresh'
                   AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(&id_list)
            .bind(user_id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        }
        Ok(affected)
    }

    pub async fn rotate_admin_refresh_token(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: OffsetDateTime,
    ) -> Result<User, StoreError> {
        let now = OffsetDateTime::now_utc();
        let new_id = Uuid::now_v7();

        let mut tx = self.pool.begin().await?;
        // N02: Lightweight lookup to identify (user_id, family_id) before acquiring locks
        // in strict deadlock-free order: users FOR SHARE -> refresh_family advisory lock -> token FOR UPDATE.
        let hint: Option<(Uuid, Uuid, Option<String>)> = sqlx::query_as(
            "SELECT id, user_id, family_id
             FROM access_tokens
             WHERE token_hash = $1 AND scope = 'admin_refresh'",
        )
        .bind(old_token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((hint_id, hint_user_id, hint_family_id)) = hint else {
            tx.rollback().await?;
            return Err(StoreError::NotFound("refresh token not found".to_owned()));
        };

        // Lock user row first (consistent with update_user_admin: users -> access_tokens)
        // so concurrent password reset / deactivation cannot race with token issuance.
        let user_row: Option<PgAdminUserRow> = sqlx::query_as(
            "SELECT id, username, email, display_name, password_hash, role, is_active,
                    totp_enabled, token_version, note, last_login_at, created_at, updated_at
             FROM users WHERE id = $1 FOR SHARE",
        )
        .bind(hint_user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let initial_lock_id = hint_family_id
            .as_deref()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| hint_id.to_string());
        Self::lock_refresh_family_tx(&mut tx, &initial_lock_id).await?;

        // Re-read token row under the family-level advisory lock so cross-generation
        // rotation, replay revocation, and logout are strictly serialized.
        let row: Option<PgRefreshTokenRow> = sqlx::query_as(
            "SELECT id, user_id, family_id, replaced_by_id, expires_at, revoked_at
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
            Self::revoke_refresh_chain_tx(
                &mut tx,
                tok.id,
                tok.user_id,
                tok.family_id.as_deref(),
                &initial_lock_id,
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "refresh token reuse detected; session family revoked".to_owned(),
            ));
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

        let Some(user_row) = user_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("user no longer exists".to_owned()));
        };
        if !user_row.is_active {
            Self::revoke_refresh_chain_tx(
                &mut tx,
                tok.id,
                tok.user_id,
                tok.family_id.as_deref(),
                &initial_lock_id,
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden("user account is disabled".to_owned()));
        }

        // R06: For legacy NULL-family roots, promote the stable root `tok.id` as `family_id`
        // so generation 1, generation 2+, and concurrent revocations all hash the exact same
        // `cinderdesk:refresh_family:<root_id>` advisory lock key.
        let family_id = tok.family_id.unwrap_or_else(|| tok.id.to_string());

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
                id, user_id, token_hash, scope, family_id, created_ip,
                last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, $6, $7, $8)",
        )
        .bind(new_id)
        .bind(tok.user_id)
        .bind(new_token_hash)
        .bind(&family_id)
        .bind(created_ip)
        .bind(now)
        .bind(new_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(user_row.into())
    }

    pub async fn revoke_admin_refresh_family_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<bool, StoreError> {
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
            return Ok(false);
        };

        // N02 / R06: Serialize family revocation with any in-flight cross-generation rotation,
        // re-read `family_id` inside the lock, and walk verified `replaced_by_id` chains strictly
        // within `(user_id, scope = 'admin_refresh')` while locking any discovered family keys.
        let initial_lock_id = family_id
            .as_deref()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| id.to_string());
        Self::lock_refresh_family_tx(&mut tx, &initial_lock_id).await?;

        let current_family_id: Option<String> =
            sqlx::query_scalar("SELECT family_id FROM access_tokens WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .flatten();

        let effective_family = current_family_id.or(family_id);
        let affected = Self::revoke_refresh_chain_tx(
            &mut tx,
            id,
            user_id,
            effective_family.as_deref(),
            &initial_lock_id,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(affected > 0)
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

        let search_pat = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", normalize_identifier(s)));

        let (total, rows) = match search_pat {
            Some(pat) => {
                let (t,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM users
                     WHERE username_norm LIKE $1
                        OR COALESCE(email_norm, '') LIKE $2
                        OR LOWER(COALESCE(display_name, '')) LIKE $3",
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
                let r: Vec<PgAdminUserRow> = sqlx::query_as(
                    "SELECT id, username, email, display_name, password_hash, role, is_active,
                            totp_enabled, token_version, note, last_login_at, created_at, updated_at
                     FROM users
                     WHERE username_norm LIKE $1
                        OR COALESCE(email_norm, '') LIKE $2
                        OR LOWER(COALESCE(display_name, '')) LIKE $3
                     ORDER BY username_norm ASC
                     LIMIT $4 OFFSET $5",
                )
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
                let r: Vec<PgAdminUserRow> = sqlx::query_as(
                    "SELECT id, username, email, display_name, password_hash, role, is_active,
                            totp_enabled, token_version, note, last_login_at, created_at, updated_at
                     FROM users
                     ORDER BY username_norm ASC
                     LIMIT $1 OFFSET $2",
                )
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

    pub async fn update_user_admin(
        &self,
        user_id: &str,
        input: UpdateUserAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // Serialize admin-role / active-admin invariant checks across concurrent mutations.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('cinderdesk:admin_guard', 0))")
            .execute(&mut *tx)
            .await?;

        let existing: Option<PgAdminUserRow> = sqlx::query_as(
            "SELECT id, username, email, display_name, password_hash, role, is_active,
                    totp_enabled, token_version, note, last_login_at, created_at, updated_at
             FROM users WHERE id = $1 FOR UPDATE",
        )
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

        let losing_admin =
            cur.role == "admin" && cur.is_active && (next_role != "admin" || !next_active);
        if losing_admin {
            let (other_admins,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE AND id != $1",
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
        let bump_token_version =
            password_changed || next_role != cur.role || next_active != cur.is_active;
        let next_token_version = if bump_token_version {
            cur.token_version.saturating_add(1)
        } else {
            cur.token_version
        };

        let res = sqlx::query(
            "UPDATE users
             SET email = $1, email_norm = $2, display_name = $3, password_hash = $4,
                 role = $5, is_active = $6, token_version = $7, note = $8, updated_at = $9
             WHERE id = $10",
        )
        .bind(&next_email)
        .bind(&next_email_norm)
        .bind(&next_display_name)
        .bind(&next_password_hash)
        .bind(&next_role)
        .bind(next_active)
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

        if !next_active || password_changed {
            sqlx::query(
                "UPDATE access_tokens SET revoked_at = $1
                 WHERE user_id = $2 AND revoked_at IS NULL",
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

        let updated: PgAdminUserRow = sqlx::query_as(
            "SELECT id, username, email, display_name, password_hash, role, is_active,
                    totp_enabled, token_version, note, last_login_at, created_at, updated_at
             FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(updated.into())
    }

    pub async fn delete_user_admin(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<String, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('cinderdesk:admin_guard', 0))")
            .execute(&mut *tx)
            .await?;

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
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE AND id != $1",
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

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(row_uid)
            .execute(&mut *tx)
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
                "SELECT status, COUNT(*) FROM devices
                 WHERE owner_user_id = $1
                 GROUP BY status",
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
        let uid = if is_op {
            Uuid::nil()
        } else {
            parse_uuid(&principal.user_id, "principal.user_id")?
        };

        let search_pat = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));
        let status_filter = status
            .map(str::trim)
            .filter(|s| matches!(*s, "approved" | "pending" | "blocked"));

        let (total,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM devices d
             WHERE ($1 OR d.owner_user_id = $2)
               AND ($3::text IS NULL OR d.status = $3)
               AND (
                   $4::text IS NULL
                   OR LOWER(d.peer_id) LIKE $4
                   OR LOWER(COALESCE(d.alias, '')) LIKE $4
                   OR LOWER(COALESCE(d.hostname, '')) LIKE $4
                   OR LOWER(COALESCE(d.os_username, '')) LIKE $4
                   OR LOWER(COALESCE(d.last_ip, '')) LIKE $4
                   OR LOWER(COALESCE(d.http_last_ip, '')) LIKE $4
                   OR LOWER(COALESCE(d.os, '')) LIKE $4
               )",
        )
        .bind(is_op)
        .bind(uid)
        .bind(status_filter)
        .bind(&search_pat)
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
             WHERE ($1 OR d.owner_user_id = $2)
               AND ($3::text IS NULL OR d.status = $3)
               AND (
                   $4::text IS NULL
                   OR LOWER(d.peer_id) LIKE $4
                   OR LOWER(COALESCE(d.alias, '')) LIKE $4
                   OR LOWER(COALESCE(d.hostname, '')) LIKE $4
                   OR LOWER(COALESCE(d.os_username, '')) LIKE $4
                   OR LOWER(COALESCE(d.last_ip, '')) LIKE $4
                   OR LOWER(COALESCE(d.http_last_ip, '')) LIKE $4
                   OR LOWER(COALESCE(d.os, '')) LIKE $4
               )
             ORDER BY COALESCE(d.last_seen_at, d.http_last_seen_at, d.created_at) DESC, d.peer_id ASC
             LIMIT $5 OFFSET $6",
        )
        .bind(is_op)
        .bind(uid)
        .bind(status_filter)
        .bind(&search_pat)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(Page {
            total: total.max(0) as u64,
            data: rows.into_iter().map(Into::into).collect(),
        })
    }

    pub async fn update_device_admin(
        &self,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>), StoreError> {
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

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

        let next_alias = match input.alias {
            Some(opt) => opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.alias,
        };
        let next_owner = match input.owner_user_id {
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
        let next_group = match input.device_group_id {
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
        let next_status = match input.status {
            Some(st) => {
                if !matches!(st.as_str(), "approved" | "pending" | "blocked") {
                    tx.rollback().await?;
                    return Err(StoreError::Validation(format!(
                        "invalid device status '{st}'"
                    )));
                }
                st
            }
            None => cur.status,
        };
        let next_note = match input.note {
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

        if next_owner != prev_owner {
            crate::postgres::bump_device_identity_version_tx(&mut tx, now).await?;
        }

        if let Some(audit_input) = audit {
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

        tx.commit().await?;
        Ok((updated_row.into(), prev_owner))
    }

    pub async fn delete_device_admin(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        let mut tx = self.pool.begin().await?;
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
            if let Some(audit_input) = audit {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }
        }
        tx.commit().await?;
        Ok((res.rows_affected() > 0, prev_owner.map(|u| u.to_string())))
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
                        "SELECT id, event_type, actor_user_id, actor_username, actor_ip,
                            target_type, target_id, metadata_json, created_at
                     FROM security_audit_logs
                     WHERE event_type = $1
                     ORDER BY created_at DESC
                     LIMIT $2",
                    )
                    .bind(et)
                    .bind(limit)
                    .fetch_all(&self.pool)
                    .await?
                }
                None => {
                    sqlx::query_as(
                        "SELECT id, event_type, actor_user_id, actor_username, actor_ip,
                            target_type, target_id, metadata_json, created_at
                     FROM security_audit_logs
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
