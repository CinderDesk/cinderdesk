use crate::error::StoreError;
use crate::models::{
    Device, DeviceSummaryCounts, ExpectedDeviceBinding, Page, SecurityAuditInput,
    SecurityAuditRecord, UpdateDeviceAdminInput, UpdateUserAdminInput, User,
};
use crate::sqlite::{
    SqliteStore, dt_to_ms, is_unique_violation, now_ms, try_ms_to_dt, try_opt_ms_to_dt,
};
use cinder_core::{PeerBinding, Principal, normalize_identifier};
use serde_json::Value;
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
struct AdminUserRow {
    id: String,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    password_hash: Option<String>,
    role: String,
    is_active: i64,
    totp_enabled: i64,
    token_version: i64,
    note: Option<String>,
    last_login_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AdminUserRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl TryFrom<AdminUserRow> for User {
    type Error = StoreError;

    fn try_from(r: AdminUserRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: r.id,
            username: r.username,
            email: r.email,
            display_name: r.display_name,
            password_hash: r.password_hash,
            role: r.role,
            is_active: r.is_active != 0,
            totp_enabled: r.totp_enabled != 0,
            token_version: r.token_version,
            note: r.note,
            last_login_at: try_opt_ms_to_dt(r.last_login_at, "users.last_login_at")?,
            created_at: try_ms_to_dt(r.created_at, "users.created_at")?,
            updated_at: try_ms_to_dt(r.updated_at, "users.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct RefreshTokenRow {
    id: String,
    user_id: String,
    family_id: Option<String>,
    replaced_by_id: Option<String>,
    expires_at: i64,
    revoked_at: Option<i64>,
}

impl<'r> FromRow<'r, SqliteRow> for RefreshTokenRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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
struct AdminDeviceRow {
    id: String,
    legacy_guid: Option<Vec<u8>>,
    peer_id: String,
    peer_id_binding_version: i64,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    owner_user_id: Option<String>,
    owner_username: Option<String>,
    device_group_id: Option<String>,
    device_group_name: Option<String>,
    alias: Option<String>,
    hostname: Option<String>,
    os_username: Option<String>,
    platform: Option<String>,
    os: Option<String>,
    cpu: Option<String>,
    memory: Option<String>,
    client_version: Option<String>,
    last_ip: Option<String>,
    http_last_ip: Option<String>,
    mac_address: Option<String>,
    info_json: Option<String>,
    status: String,
    note: Option<String>,
    last_seen_at: Option<i64>,
    http_last_seen_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AdminDeviceRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            legacy_guid: row.try_get("legacy_guid")?,
            peer_id: row.try_get("peer_id")?,
            peer_id_binding_version: row.try_get("peer_id_binding_version")?,
            hw_uuid: row.try_get("hw_uuid")?,
            pk: row.try_get("pk")?,
            owner_user_id: row.try_get("owner_user_id")?,
            owner_username: row.try_get("owner_username")?,
            device_group_id: row.try_get("device_group_id")?,
            device_group_name: row.try_get("device_group_name")?,
            alias: row.try_get("alias")?,
            hostname: row.try_get("hostname")?,
            os_username: row.try_get("os_username")?,
            platform: row.try_get("platform")?,
            os: row.try_get("os")?,
            cpu: row.try_get("cpu")?,
            memory: row.try_get("memory")?,
            client_version: row.try_get("client_version")?,
            last_ip: row.try_get("last_ip")?,
            http_last_ip: row.try_get("http_last_ip")?,
            mac_address: row.try_get("mac_address")?,
            info_json: row.try_get("info_json")?,
            status: row.try_get("status")?,
            note: row.try_get("note")?,
            last_seen_at: row.try_get("last_seen_at")?,
            http_last_seen_at: row.try_get("http_last_seen_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl TryFrom<AdminDeviceRow> for Device {
    type Error = StoreError;

    fn try_from(r: AdminDeviceRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: r.id,
            legacy_guid: r.legacy_guid,
            peer_id: r.peer_id,
            peer_id_binding_version: r.peer_id_binding_version,
            hw_uuid: r.hw_uuid,
            pk: r.pk,
            owner_user_id: r.owner_user_id,
            owner_username: r.owner_username,
            device_group_id: r.device_group_id,
            device_group_name: r.device_group_name,
            alias: r.alias,
            hostname: r.hostname,
            os_username: r.os_username,
            platform: r.platform,
            os: r.os,
            cpu: r.cpu,
            memory: r.memory,
            client_version: r.client_version,
            last_ip: r.last_ip,
            http_last_ip: r.http_last_ip,
            mac_address: r.mac_address,
            info_json: r
                .info_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok()),
            status: r.status,
            note: r.note,
            last_seen_at: try_opt_ms_to_dt(r.last_seen_at, "devices.last_seen_at")?,
            http_last_seen_at: try_opt_ms_to_dt(r.http_last_seen_at, "devices.http_last_seen_at")?,
            created_at: try_ms_to_dt(r.created_at, "devices.created_at")?,
            updated_at: try_ms_to_dt(r.updated_at, "devices.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct SecurityAuditRow {
    id: String,
    event_type: String,
    actor_user_id: Option<String>,
    actor_username: Option<String>,
    actor_ip: Option<String>,
    target_type: Option<String>,
    target_id: Option<String>,
    metadata_json: Option<String>,
    created_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for SecurityAuditRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl TryFrom<SecurityAuditRow> for SecurityAuditRecord {
    type Error = StoreError;

    fn try_from(r: SecurityAuditRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: r.id,
            event_type: r.event_type,
            actor_user_id: r.actor_user_id,
            actor_username: r.actor_username,
            actor_ip: r.actor_ip,
            target_type: r.target_type,
            target_id: r.target_id,
            metadata_json: r
                .metadata_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok()),
            created_at: try_ms_to_dt(r.created_at, "security_audit_logs.created_at")?,
        })
    }
}

impl SqliteStore {
    // -----------------------------------------------------------------------
    // Rotating Admin Refresh Tokens (family_id / replaced_by_id reuse defense)
    // -----------------------------------------------------------------------

    pub async fn create_admin_refresh_token(
        &self,
        user_id: &str,
        expected_token_version: i64,
        token_hash: &str,
        created_ip: Option<&str>,
        expires_at: OffsetDateTime,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(String, String), StoreError> {
        let id = Uuid::now_v7().to_string();
        let family_id = Uuid::now_v7().to_string();
        let now = now_ms();
        let exp_ms = dt_to_ms(expires_at);

        let mut tx = self.begin_write().await?;
        // M2-02: Atomically verify account is still active and token_version matches verified password.
        let state: Option<(i64, i64)> =
            sqlx::query_as("SELECT is_active, token_version FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        match state {
            Some((is_active, tv)) if is_active != 0 && tv == expected_token_version => {}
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
             ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(user_id)
        .bind(token_hash)
        .bind(&family_id)
        .bind(created_ip)
        .bind(now)
        .bind(exp_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE users SET last_login_at = ?, updated_at = MAX(updated_at, ?) WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        tx.commit().await?;
        Ok((id, family_id))
    }

    /// Revokes an admin refresh token family AND any verified `replaced_by_id` ancestor/descendant
    /// chain strictly scoped to the same `(user_id, scope = 'admin_refresh')` (R06).
    async fn revoke_refresh_chain_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        root_id: &str,
        user_id: &str,
        known_family_id: Option<&str>,
        now: i64,
    ) -> Result<u64, StoreError> {
        let mut chain_ids: HashSet<String> = HashSet::new();
        let mut families: HashSet<String> = HashSet::new();
        chain_ids.insert(root_id.to_owned());
        if let Some(fam) = known_family_id {
            families.insert(fam.to_owned());
        }

        let down: Vec<(String, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE chain(id, family_id, replaced_by_id, depth) AS (
                 SELECT id, family_id, replaced_by_id, 0
                 FROM access_tokens
                 WHERE id = ? AND user_id = ? AND scope = 'admin_refresh'
                 UNION ALL
                 SELECT t.id, t.family_id, t.replaced_by_id, c.depth + 1
                 FROM access_tokens t
                 JOIN chain c ON t.id = c.replaced_by_id
                 WHERE c.depth < 64
                   AND t.user_id = ?
                   AND t.scope = 'admin_refresh'
             )
             SELECT id, family_id FROM chain",
        )
        .bind(root_id)
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await?;
        for (id, fam) in down {
            chain_ids.insert(id);
            if let Some(f) = fam {
                families.insert(f);
            }
        }

        let up: Vec<(String, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE chain(id, family_id, depth) AS (
                 SELECT id, family_id, 0
                 FROM access_tokens
                 WHERE id = ? AND user_id = ? AND scope = 'admin_refresh'
                 UNION ALL
                 SELECT t.id, t.family_id, c.depth + 1
                 FROM access_tokens t
                 JOIN chain c ON t.replaced_by_id = c.id
                 WHERE c.depth < 64
                   AND t.user_id = ?
                   AND t.scope = 'admin_refresh'
             )
             SELECT id, family_id FROM chain",
        )
        .bind(root_id)
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await?;
        for (id, fam) in up {
            chain_ids.insert(id);
            if let Some(f) = fam {
                families.insert(f);
            }
        }

        let mut affected = 0u64;
        for fam in &families {
            affected += sqlx::query(
                "UPDATE access_tokens SET revoked_at = ?
                 WHERE family_id = ? AND user_id = ? AND scope = 'admin_refresh' AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(fam)
            .bind(user_id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        }
        for id in &chain_ids {
            affected += sqlx::query(
                "UPDATE access_tokens SET revoked_at = ?
                 WHERE id = ? AND user_id = ? AND scope = 'admin_refresh' AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(id)
            .bind(user_id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        }
        Ok(affected)
    }

    /// Atomically rotates an admin refresh token.
    ///
    /// Security invariant: if a previously rotated or revoked refresh token is presented
    /// again (replay/theft), the ENTIRE `family_id` (and any legacy replacement chain) is
    /// immediately revoked and `Forbidden` is returned.
    pub async fn rotate_admin_refresh_token(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: OffsetDateTime,
    ) -> Result<User, StoreError> {
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();
        let new_exp_ms = dt_to_ms(new_expires_at);

        let mut tx = self.begin_write().await?;
        let row: Option<RefreshTokenRow> = sqlx::query_as(
            "SELECT id, user_id, family_id, replaced_by_id, expires_at, revoked_at
             FROM access_tokens
             WHERE token_hash = ? AND scope = 'admin_refresh'",
        )
        .bind(old_token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(tok) = row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound("refresh token not found".to_owned()));
        };

        // Replay detection: already revoked or already replaced -> revoke whole family & chain!
        if tok.revoked_at.is_some() || tok.replaced_by_id.is_some() {
            Self::revoke_refresh_chain_tx(
                &mut tx,
                &tok.id,
                &tok.user_id,
                tok.family_id.as_deref(),
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "refresh token reuse detected; session family revoked".to_owned(),
            ));
        }

        if tok.expires_at <= now {
            sqlx::query("UPDATE access_tokens SET revoked_at = ? WHERE id = ?")
                .bind(now)
                .bind(&tok.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden("refresh token expired".to_owned()));
        }

        let user_row: Option<AdminUserRow> = sqlx::query_as(
            "SELECT id, username, email, display_name, password_hash, role, is_active,
                    totp_enabled, token_version, note, last_login_at, created_at, updated_at
             FROM users WHERE id = ?",
        )
        .bind(&tok.user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(user_row) = user_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("user no longer exists".to_owned()));
        };
        if user_row.is_active == 0 {
            Self::revoke_refresh_chain_tx(
                &mut tx,
                &tok.id,
                &tok.user_id,
                tok.family_id.as_deref(),
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden("user account is disabled".to_owned()));
        }

        // R06: For legacy NULL-family roots, promote the stable root `tok.id` as `family_id`
        // so every generation and concurrent revocation derives the exact same family identity.
        let family_id = tok.family_id.unwrap_or_else(|| tok.id.clone());

        sqlx::query(
            "UPDATE access_tokens
             SET family_id = COALESCE(family_id, ?), revoked_at = ?, replaced_by_id = ?, last_used_at = ?
             WHERE id = ?",
        )
        .bind(&family_id)
        .bind(now)
        .bind(&new_id)
        .bind(now)
        .bind(&tok.id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, created_ip,
                last_used_at, expires_at, created_at
             ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, ?, ?, ?)",
        )
        .bind(&new_id)
        .bind(&tok.user_id)
        .bind(new_token_hash)
        .bind(&family_id)
        .bind(created_ip)
        .bind(now)
        .bind(new_exp_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        user_row.try_into()
    }

    pub async fn revoke_admin_refresh_family_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let found: Option<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT id, user_id, family_id FROM access_tokens
             WHERE token_hash = ? AND scope = 'admin_refresh'",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((id, user_id, family_id)) = found else {
            tx.rollback().await?;
            return Ok(false);
        };

        Self::revoke_refresh_chain_tx(&mut tx, &id, &user_id, family_id.as_deref(), now).await?;
        tx.commit().await?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Admin Users CRUD
    // -----------------------------------------------------------------------

    pub async fn count_users(&self) -> Result<u64, StoreError> {
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.read_pool)
            .await?;
        Ok(count.max(0) as u64)
    }

    pub async fn list_users_admin(
        &self,
        search: Option<&str>,
        current: u64,
        page_size: u64,
    ) -> Result<Page<User>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);
        let pattern = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));

        let (total, rows): (i64, Vec<AdminUserRow>) = match pattern {
            Some(pat) => {
                let (t,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM users
                     WHERE username_norm LIKE ? OR COALESCE(email_norm, '') LIKE ?
                        OR LOWER(COALESCE(display_name, '')) LIKE ?",
                )
                .bind(&pat)
                .bind(&pat)
                .bind(&pat)
                .fetch_one(&self.read_pool)
                .await?;
                let Some(offset) = pagination.offset else {
                    return Ok(Page {
                        total: t.max(0) as u64,
                        data: Vec::new(),
                    });
                };

                let r: Vec<AdminUserRow> = sqlx::query_as(
                    "SELECT id, username, email, display_name, password_hash, role, is_active,
                            totp_enabled, token_version, note, last_login_at, created_at, updated_at
                     FROM users
                     WHERE username_norm LIKE ? OR COALESCE(email_norm, '') LIKE ?
                        OR LOWER(COALESCE(display_name, '')) LIKE ?
                     ORDER BY username_norm ASC
                     LIMIT ? OFFSET ?",
                )
                .bind(&pat)
                .bind(&pat)
                .bind(&pat)
                .bind(pagination.limit)
                .bind(offset)
                .fetch_all(&self.read_pool)
                .await?;
                (t, r)
            }
            None => {
                let (t,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
                    .fetch_one(&self.read_pool)
                    .await?;
                let Some(offset) = pagination.offset else {
                    return Ok(Page {
                        total: t.max(0) as u64,
                        data: Vec::new(),
                    });
                };
                let r: Vec<AdminUserRow> = sqlx::query_as(
                    "SELECT id, username, email, display_name, password_hash, role, is_active,
                            totp_enabled, token_version, note, last_login_at, created_at, updated_at
                     FROM users
                     ORDER BY username_norm ASC
                     LIMIT ? OFFSET ?",
                )
                .bind(pagination.limit)
                .bind(offset)
                .fetch_all(&self.read_pool)
                .await?;
                (t, r)
            }
        };

        Ok(Page {
            total: total.max(0) as u64,
            data: rows
                .into_iter()
                .map(TryInto::try_into)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    pub async fn update_user_admin(
        &self,
        user_id: &str,
        input: UpdateUserAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;

        let existing: Option<AdminUserRow> = sqlx::query_as(
            "SELECT id, username, email, display_name, password_hash, role, is_active,
                    totp_enabled, token_version, note, last_login_at, created_at, updated_at
             FROM users WHERE id = ?",
        )
        .bind(user_id)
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
        let next_active = input.is_active.unwrap_or(cur.is_active != 0);

        // Protect against removing or disabling the last active admin account.
        let losing_admin =
            cur.role == "admin" && cur.is_active != 0 && (next_role != "admin" || !next_active);
        if losing_admin {
            let (other_admins,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
            )
            .bind(user_id)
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
            password_changed || next_role != cur.role || next_active != (cur.is_active != 0);
        let next_token_version = if bump_token_version {
            cur.token_version.saturating_add(1)
        } else {
            cur.token_version
        };

        let res = sqlx::query(
            "UPDATE users
             SET email = ?, email_norm = ?, display_name = ?, password_hash = ?,
                 role = ?, is_active = ?, token_version = ?, note = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&next_email)
        .bind(&next_email_norm)
        .bind(&next_display_name)
        .bind(&next_password_hash)
        .bind(&next_role)
        .bind(i64::from(next_active))
        .bind(next_token_version)
        .bind(&next_note)
        .bind(now)
        .bind(user_id)
        .execute(&mut *tx)
        .await;

        if let Err(err) = res {
            if is_unique_violation(&err) {
                tx.rollback().await?;
                return Err(StoreError::Conflict("email already exists".to_owned()));
            }
            return Err(StoreError::Sqlx(err));
        }

        if !next_active || password_changed {
            sqlx::query(
                "UPDATE access_tokens SET revoked_at = ?
                 WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        }

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated: AdminUserRow = sqlx::query_as(
            "SELECT id, username, email, display_name, password_hash, role, is_active,
                    totp_enabled, token_version, note, last_login_at, created_at, updated_at
             FROM users WHERE id = ?",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        updated.try_into()
    }

    pub async fn delete_user_admin(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<String, StoreError> {
        let mut tx = self.begin_write().await?;
        let existing: Option<(String, String, i64)> =
            sqlx::query_as("SELECT id, role, is_active FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((canonical_id, role, is_active)) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };

        if forbid_self_user_id.is_some_and(|actor| actor == canonical_id) {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "cannot delete your own currently signed-in account".to_owned(),
            ));
        }

        if role == "admin" && is_active != 0 {
            let (other_admins,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
            )
            .bind(&canonical_id)
            .fetch_one(&mut *tx)
            .await?;
            if other_admins == 0 {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "cannot delete the last active administrator".to_owned(),
                ));
            }
        }

        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(&canonical_id)
            .execute(&mut *tx)
            .await?;
        if let Some(mut audit_input) = audit {
            audit_input.target_id = Some(&canonical_id);
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(canonical_id)
    }

    /// Unbounded set of `peer_id`s owned by `user_id` for authorization filtering
    /// across overview, presence snapshots, and SSE streams (M2-09 / M2-11).
    pub async fn list_owned_peer_ids(&self, user_id: &str) -> Result<HashSet<String>, StoreError> {
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT peer_id FROM devices WHERE owner_user_id = ?")
                .bind(user_id)
                .fetch_all(&self.read_pool)
                .await?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    /// Returns `(peer_id -> PeerBinding)` for every device owned by `user_id` so presence
    /// snapshots, overview counts, and SSE streams verify immutable `(device_id, binding_version)`
    /// identity rather than mutable `peer_id` or `created_at` (R01).
    pub async fn list_owned_peer_bindings(
        &self,
        user_id: &str,
    ) -> Result<HashMap<String, PeerBinding>, StoreError> {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT peer_id, id, peer_id_binding_version FROM devices WHERE owner_user_id = ?",
        )
        .bind(user_id)
        .fetch_all(&self.read_pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(peer_id, device_id, binding_version)| {
                (
                    peer_id,
                    PeerBinding {
                        device_id,
                        binding_version,
                    },
                )
            })
            .collect())
    }

    /// Returns `(peer_id -> PeerBinding)` for all devices so operator/admin presence snapshots
    /// and overview counts also exclude stale observations from previous holders of a reused `peer_id`.
    pub async fn list_all_peer_bindings(&self) -> Result<HashMap<String, PeerBinding>, StoreError> {
        let rows: Vec<(String, String, i64)> =
            sqlx::query_as("SELECT peer_id, id, peer_id_binding_version FROM devices")
                .fetch_all(&self.read_pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(peer_id, device_id, binding_version)| {
                (
                    peer_id,
                    PeerBinding {
                        device_id,
                        binding_version,
                    },
                )
            })
            .collect())
    }

    // -----------------------------------------------------------------------
    // Admin Fleet Devices CRUD & Summary
    // -----------------------------------------------------------------------

    pub async fn device_summary_counts(
        &self,
        principal: &Principal,
    ) -> Result<DeviceSummaryCounts, StoreError> {
        let rows: Vec<(String, i64)> = if principal.is_operator_or_admin() {
            sqlx::query_as("SELECT status, COUNT(*) FROM devices GROUP BY status")
                .fetch_all(&self.read_pool)
                .await?
        } else {
            sqlx::query_as(
                "SELECT status, COUNT(*) FROM devices
                 WHERE owner_user_id = ?
                 GROUP BY status",
            )
            .bind(&principal.user_id)
            .fetch_all(&self.read_pool)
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

        let search_pat = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));
        let status_filter = status
            .map(str::trim)
            .filter(|s| matches!(*s, "approved" | "pending" | "blocked"));

        let owner_clause = if principal.is_operator_or_admin() {
            "1 = 1"
        } else {
            "d.owner_user_id = ?"
        };
        let status_clause = if status_filter.is_some() {
            "d.status = ?"
        } else {
            "1 = 1"
        };
        let search_clause = if search_pat.is_some() {
            "(LOWER(d.peer_id) LIKE ? OR LOWER(COALESCE(d.alias, '')) LIKE ? OR LOWER(COALESCE(d.hostname, '')) LIKE ? OR LOWER(COALESCE(d.os_username, '')) LIKE ? OR LOWER(COALESCE(d.last_ip, '')) LIKE ? OR LOWER(COALESCE(d.http_last_ip, '')) LIKE ? OR LOWER(COALESCE(d.os, '')) LIKE ?)"
        } else {
            "1 = 1"
        };

        let count_sql = format!(
            "SELECT COUNT(*) FROM devices d WHERE ({owner_clause}) AND ({status_clause}) AND ({search_clause})"
        );
        let mut count_q = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(count_sql));
        if !principal.is_operator_or_admin() {
            count_q = count_q.bind(&principal.user_id);
        }
        if let Some(st) = status_filter {
            count_q = count_q.bind(st);
        }
        if let Some(pat) = &search_pat {
            for _ in 0..7 {
                count_q = count_q.bind(pat);
            }
        }
        let (total,) = count_q.fetch_one(&self.read_pool).await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        let list_sql = format!(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE ({owner_clause}) AND ({status_clause}) AND ({search_clause})
             ORDER BY COALESCE(d.last_seen_at, d.http_last_seen_at, d.created_at) DESC, d.peer_id ASC
             LIMIT ? OFFSET ?"
        );
        let mut list_q = sqlx::query_as::<_, AdminDeviceRow>(sqlx::AssertSqlSafe(list_sql));
        if !principal.is_operator_or_admin() {
            list_q = list_q.bind(&principal.user_id);
        }
        if let Some(st) = status_filter {
            list_q = list_q.bind(st);
        }
        if let Some(pat) = &search_pat {
            for _ in 0..7 {
                list_q = list_q.bind(pat);
            }
        }
        list_q = list_q.bind(pagination.limit).bind(offset);
        let rows = list_q.fetch_all(&self.read_pool).await?;

        Ok(Page {
            total: total.max(0) as u64,
            data: rows
                .into_iter()
                .map(TryInto::try_into)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    pub async fn update_device_admin(
        &self,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>), StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;

        let existing: Option<AdminDeviceRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE d.peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(cur_row) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("device {peer_id}")));
        };
        let cur: Device = cur_row.try_into()?;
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
        let next_group = match input.device_group_id {
            Some(opt) => opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.device_group_id,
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
             SET alias = ?, owner_user_id = ?, device_group_id = ?, status = ?, note = ?,
                 updated_at = MAX(updated_at, ?)
             WHERE id = ? AND peer_id = ? AND peer_id_binding_version = ?",
        )
        .bind(&next_alias)
        .bind(&next_owner)
        .bind(&next_group)
        .bind(&next_status)
        .bind(&next_note)
        .bind(now)
        .bind(&cur.id)
        .bind(peer_id)
        .bind(cur.peer_id_binding_version)
        .execute(&mut *tx)
        .await?;

        if next_owner != prev_owner {
            crate::sqlite::bump_device_identity_version_tx(&mut tx, now).await?;
        }

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated_row: AdminDeviceRow = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE d.peer_id = ?",
        )
        .bind(peer_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((updated_row.try_into()?, prev_owner))
    }

    pub async fn delete_device_admin(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        let mut tx = self.begin_write().await?;
        let existing: Option<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT id, peer_id_binding_version, owner_user_id FROM devices WHERE peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((row_id, binding_ver, prev_owner)) = existing else {
            tx.rollback().await?;
            return Ok((false, None));
        };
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
            "DELETE FROM devices WHERE id = ? AND peer_id = ? AND peer_id_binding_version = ?",
        )
        .bind(&row_id)
        .bind(peer_id)
        .bind(binding_ver)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() > 0 {
            crate::sqlite::bump_device_identity_version_tx(&mut tx, now_ms()).await?;
            if let Some(audit_input) = audit {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }
        }
        tx.commit().await?;
        Ok((res.rows_affected() > 0, prev_owner))
    }

    // -----------------------------------------------------------------------
    // Read-Only Security Audits Query
    // -----------------------------------------------------------------------

    pub async fn list_security_audits(
        &self,
        event_type: Option<&str>,
        limit: u64,
    ) -> Result<Vec<SecurityAuditRecord>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        let rows: Vec<SecurityAuditRow> = match event_type.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(et) => {
                sqlx::query_as(
                    "SELECT id, event_type, actor_user_id, actor_username, actor_ip,
                            target_type, target_id, metadata_json, created_at
                     FROM security_audit_logs
                     WHERE event_type = ?
                     ORDER BY created_at DESC
                     LIMIT ?",
                )
                .bind(et)
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT id, event_type, actor_user_id, actor_username, actor_ip,
                            target_type, target_id, metadata_json, created_at
                     FROM security_audit_logs
                     ORDER BY created_at DESC
                     LIMIT ?",
                )
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
        };
        rows.into_iter().map(TryInto::try_into).collect()
    }
}
