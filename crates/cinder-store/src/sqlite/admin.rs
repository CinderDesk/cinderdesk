use crate::error::StoreError;
use crate::models::{
    CreateAdminRefreshInput, Device, DeviceSummaryCounts, ExpectedDeviceBinding,
    IssueWebClientSessionInput, IssuedWebClientSession, Page, RotatedAdminSession,
    SecurityAuditInput, SecurityAuditRecord, UpdateDeviceAdminInput, UpdateUserAdminInput, User,
};
use crate::sqlite::{
    SqliteStore, dt_to_ms, is_unique_violation, ms_to_dt, now_ms, try_ms_to_dt, try_opt_ms_to_dt,
};
use cinder_core::{PeerBinding, Principal, normalize_identifier};
use serde_json::Value;
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
pub(crate) struct AdminUserRow {
    id: String,
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    password_hash: Option<String>,
    role: String,
    is_active: i64,
    totp_enabled: i64,
    must_change_password: i64,
    password_changed_at: Option<i64>,
    totp_last_used_step: Option<i64>,
    mfa_failed_attempts: i64,
    mfa_locked_until: Option<i64>,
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
            must_change_password: r.must_change_password != 0,
            password_changed_at: try_opt_ms_to_dt(
                r.password_changed_at,
                "users.password_changed_at",
            )?,
            totp_last_used_step: r.totp_last_used_step,
            mfa_failed_attempts: i32::try_from(r.mfa_failed_attempts).unwrap_or(i32::MAX),
            mfa_locked_until: try_opt_ms_to_dt(r.mfa_locked_until, "users.mfa_locked_until")?,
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
    auth_method: String,
    oidc_identity_id: Option<String>,
    family_authenticated_at: Option<i64>,
    expires_at: i64,
    revoked_at: Option<i64>,
    created_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for RefreshTokenRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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
pub(crate) struct SecurityAuditRow {
    id: String,
    event_type: String,
    actor_user_id: Option<String>,
    actor_username: Option<String>,
    resolved_actor_username: Option<String>,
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
            resolved_actor_username: row.try_get("resolved_actor_username").ok().flatten(),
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
        let actor_display = crate::models::format_audit_actor_display(
            r.resolved_actor_username.as_deref(),
            r.actor_user_id.as_deref(),
            r.actor_username.as_deref(),
        );
        Ok(Self {
            id: r.id,
            event_type: r.event_type,
            actor_user_id: r.actor_user_id,
            actor_username: r.actor_username,
            actor_display: Some(actor_display),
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
        let id = Uuid::now_v7().to_string();
        let family_id = input
            .family_id
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let now = now_ms();
        let exp_ms = dt_to_ms(input.expires_at);
        let fam_auth_ms = dt_to_ms(input.family_authenticated_at);

        let mut tx = self.begin_write().await?;
        // M2-02: Atomically verify account is still active and token_version matches verified password.
        let state: Option<(i64, i64)> =
            sqlx::query_as("SELECT is_active, token_version FROM users WHERE id = ?")
                .bind(&input.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        match state {
            Some((is_active, tv)) if is_active != 0 && tv == input.expected_token_version => {}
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
             ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&input.user_id)
        .bind(&input.token_hash)
        .bind(&family_id)
        .bind(&input.auth_method)
        .bind(&input.oidc_identity_id)
        .bind(fam_auth_ms)
        .bind(&input.created_ip)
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
        .bind(&input.user_id)
        .execute(&mut *tx)
        .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        // R10 + Reaudit #02: Atomically revoke any prior browser refresh family inside the same
        // committing transaction and return the revoked `(user_id, family_ids)` so the HTTP layer
        // can broadcast `AuthzEvent::FamilyRevoked` for active WebClient sessions.
        let mut revoked_prev_families = None;
        if let Some(ref prev_hash) = input.prev_refresh_token_hash
            && prev_hash != &input.token_hash
        {
            let prev: Option<(String, String, Option<String>)> = sqlx::query_as(
                "SELECT id, user_id, family_id FROM access_tokens
                 WHERE token_hash = ? AND scope = 'admin_refresh'",
            )
            .bind(prev_hash)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((prev_id, prev_uid, prev_fam)) = prev {
                let (_, families) = Self::revoke_refresh_chain_with_families_tx(
                    &mut tx,
                    &prev_id,
                    &prev_uid,
                    prev_fam.as_deref(),
                    now,
                )
                .await?;
                if !families.is_empty() {
                    revoked_prev_families = Some(crate::models::RevokedRefreshFamilies {
                        user_id: prev_uid,
                        family_ids: families,
                    });
                }
            }
        }

        tx.commit().await?;
        Ok((id, family_id, revoked_prev_families))
    }

    /// Revokes an admin refresh token family AND any verified `replaced_by_id` ancestor/descendant
    /// chain strictly scoped to the same `(user_id, scope = 'admin_refresh')` (R06).
    pub(crate) async fn revoke_refresh_chain_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        root_id: &str,
        user_id: &str,
        known_family_id: Option<&str>,
        now: i64,
    ) -> Result<u64, StoreError> {
        let (affected, _) =
            Self::revoke_refresh_chain_with_families_tx(tx, root_id, user_id, known_family_id, now)
                .await?;
        Ok(affected)
    }

    pub(crate) async fn revoke_refresh_chain_with_families_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        root_id: &str,
        user_id: &str,
        known_family_id: Option<&str>,
        now: i64,
    ) -> Result<(u64, Vec<String>), StoreError> {
        let mut chain_ids: HashSet<String> = HashSet::new();
        let mut families: HashSet<String> = HashSet::new();
        chain_ids.insert(root_id.to_owned());
        if let Some(fam) = known_family_id {
            families.insert(fam.to_owned());
        }

        // R04: Deduplicated (`UNION`, cycle-safe, unbounded depth) connected-component traversal
        // across bidirectional `replaced_by_id` edges and shared `family_id`, matching pruner
        // reachability so arbitrarily long historical chains revoke completely from any predecessor.
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE
             user_refresh AS (
                 SELECT id, family_id, replaced_by_id
                 FROM access_tokens
                 WHERE user_id = ? AND scope = 'admin_refresh'
             ),
             chain(id, family_id, replaced_by_id) AS (
                 SELECT id, family_id, replaced_by_id
                 FROM user_refresh
                 WHERE id = ?
                 UNION
                 SELECT t.id, t.family_id, t.replaced_by_id
                 FROM user_refresh t
                 JOIN chain c
                   ON t.id = c.replaced_by_id
                   OR t.replaced_by_id = c.id
                   OR (c.family_id IS NOT NULL AND t.family_id = c.family_id)
             )
             SELECT id, family_id FROM chain",
        )
        .bind(user_id)
        .bind(root_id)
        .fetch_all(&mut **tx)
        .await?;
        for (id, fam) in rows {
            chain_ids.insert(id);
            if let Some(f) = fam {
                families.insert(f);
            }
        }

        let mut affected = 0u64;
        let mut sorted_families: Vec<String> = families.into_iter().collect();
        sorted_families.sort();
        for fam in &sorted_families {
            affected += sqlx::query(
                "UPDATE access_tokens SET revoked_at = ?
                 WHERE family_id = ?
                   AND user_id = ?
                   AND (scope = 'admin_refresh' OR (scope = 'client' AND client_kind = 'webclient'))
                   AND revoked_at IS NULL",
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
        Ok((affected, sorted_families))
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

    /// Rotates a refresh session while enforcing both sliding idle timeout (`idle_timeout_secs`
    /// since the rotated token's `created_at`) and hard absolute session lifetime
    /// (`max_session_secs` since `family_authenticated_at`), clamping the next token's expiration
    /// to `min(now + idle_timeout, family_authenticated_at + max_session_lifetime)`.
    pub async fn rotate_admin_refresh_session_with_policy(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        idle_timeout_secs: i64,
        max_session_secs: i64,
    ) -> Result<(RotatedAdminSession, OffsetDateTime), StoreError> {
        let fallback_exp =
            OffsetDateTime::now_utc() + time::Duration::seconds(idle_timeout_secs.max(1));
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
        new_expires_at: OffsetDateTime,
        policy_limits: Option<(i64, i64)>,
    ) -> Result<(RotatedAdminSession, OffsetDateTime), StoreError> {
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();
        let mut new_exp_ms = dt_to_ms(new_expires_at);

        let mut tx = self.begin_write().await?;
        let row: Option<RefreshTokenRow> = sqlx::query_as(
            "SELECT id, user_id, family_id, replaced_by_id, auth_method, oidc_identity_id,
                    family_authenticated_at, expires_at, revoked_at, created_at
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
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                &tok.id,
                &tok.user_id,
                tok.family_id.as_deref(),
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id,
                family_ids: revoked_families,
                message: "refresh token reuse detected; session family revoked".to_owned(),
            });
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

        if let Some((idle_secs, max_secs)) = policy_limits {
            let fam_auth_ms = tok.family_authenticated_at.unwrap_or(tok.created_at);
            let idle_deadline = tok
                .created_at
                .saturating_add(idle_secs.saturating_mul(1000));
            let abs_deadline = fam_auth_ms.saturating_add(max_secs.saturating_mul(1000));
            if now >= idle_deadline || now >= abs_deadline {
                sqlx::query("UPDATE access_tokens SET revoked_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(&tok.id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                return Err(StoreError::Forbidden("refresh session expired".to_owned()));
            }
            let sliding_exp = now.saturating_add(idle_secs.saturating_mul(1000));
            new_exp_ms = sliding_exp.min(abs_deadline);
        }

        let user_row: Option<AdminUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = ?"
        ))
        .bind(&tok.user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(user_row) = user_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("user no longer exists".to_owned()));
        };
        if user_row.is_active == 0 {
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                &tok.id,
                &tok.user_id,
                tok.family_id.as_deref(),
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id,
                family_ids: revoked_families,
                message: "user account is disabled".to_owned(),
            });
        }

        // P2-2: Password-origin refresh sessions MUST be revoked when `must_change_password = true`.
        if tok.auth_method == "password" && user_row.must_change_password != 0 {
            let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                &mut tx,
                &tok.id,
                &tok.user_id,
                tok.family_id.as_deref(),
                now,
            )
            .await?;
            tx.commit().await?;
            return Err(StoreError::RefreshFamilyRevoked {
                user_id: tok.user_id,
                family_ids: revoked_families,
                message: "password change required; session family revoked".to_owned(),
            });
        }

        // P2-5/§2.4 invariant: OIDC refresh requires bound identity & enabled provider.
        if tok.auth_method == "oidc" {
            let valid_oidc = if let Some(ref oid_id) = tok.oidc_identity_id {
                let active: Option<(i64,)> = sqlx::query_as(
                    "SELECT p.is_enabled
                     FROM user_identities ui
                     INNER JOIN oidc_providers p ON p.id = ui.provider_id
                     WHERE ui.id = ? AND ui.user_id = ?",
                )
                .bind(oid_id)
                .bind(&tok.user_id)
                .fetch_optional(&mut *tx)
                .await?;
                matches!(active, Some((enabled,)) if enabled != 0)
            } else {
                false
            };
            if !valid_oidc {
                let (_, revoked_families) = Self::revoke_refresh_chain_with_families_tx(
                    &mut tx,
                    &tok.id,
                    &tok.user_id,
                    tok.family_id.as_deref(),
                    now,
                )
                .await?;
                tx.commit().await?;
                return Err(StoreError::RefreshFamilyRevoked {
                    user_id: tok.user_id,
                    family_ids: revoked_families,
                    message: "OIDC identity or provider is no longer active".to_owned(),
                });
            }
        }

        // D1a: Decode and validate the user snapshot BEFORE consuming or rotating the old refresh
        // token so a corrupt/non-RFC3339 timestamp never consumes a valid session without delivering
        // the replacement cookie.
        let user: User = match user_row.try_into() {
            Ok(u) => u,
            Err(err) => {
                tx.rollback().await?;
                return Err(err);
            }
        };
        if let Err(err) = user.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        // R06 + F08: For legacy NULL-family roots, promote the stable root `tok.id` as `family_id`
        // AND backfill all historical `replaced_by_id` ancestors in the same transaction so every
        // generation shares one unified family identity for both revocation and retention pruning.
        let promoted_legacy = tok.family_id.is_none();
        let family_id = tok.family_id.unwrap_or_else(|| tok.id.clone());
        let fam_auth_ms = tok.family_authenticated_at.unwrap_or(tok.created_at);
        let family_authenticated_at = ms_to_dt(fam_auth_ms);

        if promoted_legacy {
            // R04: Cycle-safe `UNION` traversal without a 64-hop cutoff so arbitrarily long
            // legacy NULL-family chains backfill every ancestor into the promoted family.
            sqlx::query(
                "WITH RECURSIVE ancestors(id) AS (
                     SELECT id
                     FROM access_tokens
                     WHERE id = ? AND user_id = ? AND scope = 'admin_refresh'
                     UNION
                     SELECT t.id
                     FROM access_tokens t
                     JOIN ancestors a ON t.replaced_by_id = a.id
                     WHERE t.user_id = ?
                       AND t.scope = 'admin_refresh'
                 )
                 UPDATE access_tokens
                 SET family_id = ?
                 WHERE id IN (SELECT id FROM ancestors)
                   AND family_id IS NULL",
            )
            .bind(&tok.id)
            .bind(&tok.user_id)
            .bind(&tok.user_id)
            .bind(&family_id)
            .execute(&mut *tx)
            .await?;
        }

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
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&new_id)
        .bind(&tok.user_id)
        .bind(new_token_hash)
        .bind(&family_id)
        .bind(&tok.auth_method)
        .bind(&tok.oidc_identity_id)
        .bind(fam_auth_ms)
        .bind(created_ip)
        .bind(now)
        .bind(new_exp_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        let effective_exp = ms_to_dt(new_exp_ms);
        Ok((
            RotatedAdminSession {
                user,
                auth_method: tok.auth_method,
                oidc_identity_id: tok.oidc_identity_id,
                family_id,
                family_authenticated_at,
                revoked_prev_families: None,
            },
            effective_exp,
        ))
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
        let pattern = search.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
            format!(
                "%{}%",
                crate::models::escape_like_literal(&s.to_lowercase())
            )
        });

        let (total, rows): (i64, Vec<AdminUserRow>) = match pattern {
            Some(pat) => {
                let (t,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM users
                     WHERE username_norm LIKE ? ESCAPE '\\' OR COALESCE(email_norm, '') LIKE ? ESCAPE '\\'
                        OR LOWER(COALESCE(display_name, '')) LIKE ? ESCAPE '\\'",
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

                let r: Vec<AdminUserRow> = sqlx::query_as(concat!(
                    "SELECT ",
                    sql_user_cols!(),
                    " FROM users
                     WHERE username_norm LIKE ? ESCAPE '\\' OR COALESCE(email_norm, '') LIKE ? ESCAPE '\\'
                        OR LOWER(COALESCE(display_name, '')) LIKE ? ESCAPE '\\'
                     ORDER BY username_norm ASC
                     LIMIT ? OFFSET ?"
                ))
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
                let r: Vec<AdminUserRow> = sqlx::query_as(concat!(
                    "SELECT ",
                    sql_user_cols!(),
                    " FROM users
                     ORDER BY username_norm ASC
                     LIMIT ? OFFSET ?"
                ))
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

    /// Re-verifies a Web Console actor's live `(is_active, role, token_version)` plus optional
    /// OIDC identity/provider and refresh-session family liveness inside an active `BEGIN IMMEDIATE`
    /// write transaction (R01 + N09).
    pub(crate) async fn verify_actor_guard_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        guard: crate::models::ActorAuthGuard<'_>,
    ) -> Result<(), StoreError> {
        let row: Option<(i64, String, i64)> =
            sqlx::query_as("SELECT is_active, role, token_version FROM users WHERE id = ?")
                .bind(guard.user_id)
                .fetch_optional(&mut **tx)
                .await?;
        let Some((is_active, role, token_version)) = row else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        if is_active == 0 || token_version != guard.expected_token_version {
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        if !guard.allowed_roles.contains(&role.as_str()) {
            return Err(StoreError::Forbidden("insufficient permissions".to_owned()));
        }
        let now = now_ms();
        match (guard.oidc_identity_id, guard.session_family_id) {
            (Some(_), None) => {
                return Err(StoreError::Forbidden(
                    "OIDC session missing family identifier; please sign in again".to_owned(),
                ));
            }
            (Some(oid), Some(fid)) => {
                let alive: Option<(i64,)> = sqlx::query_as(
                    "SELECT 1
                     FROM user_identities ui
                     INNER JOIN oidc_providers p ON p.id = ui.provider_id
                     INNER JOIN access_tokens t
                       ON t.user_id = ui.user_id
                      AND t.oidc_identity_id = ui.id
                      AND t.family_id = ?
                     WHERE ui.id = ?
                       AND ui.user_id = ?
                       AND p.is_enabled = 1
                       AND t.scope = 'admin_refresh'
                       AND t.revoked_at IS NULL
                       AND t.expires_at > ?
                     LIMIT 1",
                )
                .bind(fid)
                .bind(oid)
                .bind(guard.user_id)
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
                let alive: Option<(i64,)> = sqlx::query_as(
                    "SELECT 1
                     FROM access_tokens t
                     WHERE t.user_id = ?
                       AND t.family_id = ?
                       AND t.scope = 'admin_refresh'
                       AND t.revoked_at IS NULL
                       AND t.expires_at > ?
                     LIMIT 1",
                )
                .bind(guard.user_id)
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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        let existing: Option<AdminUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = ?"
        ))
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
        let cur_must_change = cur.must_change_password != 0;
        let next_must_change = input.must_change_password.unwrap_or(cur_must_change);
        let flipped_must_change_true = !cur_must_change && next_must_change;

        // N01: Enforce password policy tier inside the write transaction.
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

        // F04: Protect against removing or disabling the last signable active admin account
        // (matching OIDC provider disable/delete/unlink semantics).
        let losing_admin =
            cur.role == "admin" && cur.is_active != 0 && (next_role != "admin" || !next_active);
        if losing_admin {
            let (other_admins,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users u
                 WHERE u.role = 'admin' AND u.is_active = 1 AND u.id != ?
                   AND (
                       u.password_hash IS NOT NULL
                       OR EXISTS (
                           SELECT 1 FROM user_identities ui
                           INNER JOIN oidc_providers p ON p.id = ui.provider_id
                           WHERE ui.user_id = u.id AND p.is_enabled = 1
                       )
                   )",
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
        let next_password_changed_at = if password_changed {
            if next_must_change { None } else { Some(now) }
        } else {
            cur.password_changed_at
        };
        let bump_token_version = password_changed
            || next_role != cur.role
            || next_active != (cur.is_active != 0)
            || flipped_must_change_true;
        let next_token_version = if bump_token_version {
            cur.token_version.saturating_add(1)
        } else {
            cur.token_version
        };

        let res = sqlx::query(
            "UPDATE users
             SET email = ?, email_norm = ?, display_name = ?, password_hash = ?,
                 role = ?, is_active = ?, must_change_password = ?, password_changed_at = ?,
                 totp_pending_secret_enc = CASE WHEN ? != 0 THEN NULL ELSE totp_pending_secret_enc END,
                 totp_pending_setup_id = CASE WHEN ? != 0 THEN NULL ELSE totp_pending_setup_id END,
                 totp_pending_expires_at = CASE WHEN ? != 0 THEN NULL ELSE totp_pending_expires_at END,
                 token_version = ?, note = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&next_email)
        .bind(&next_email_norm)
        .bind(&next_display_name)
        .bind(&next_password_hash)
        .bind(&next_role)
        .bind(i64::from(next_active))
        .bind(i64::from(next_must_change))
        .bind(next_password_changed_at)
        .bind(i64::from(bump_token_version))
        .bind(i64::from(bump_token_version))
        .bind(i64::from(bump_token_version))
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

        if bump_token_version {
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

        let updated: AdminUserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = ?"
        ))
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        // D1a: Complete all fallible model decoding & RFC 3339 wire validation BEFORE committing
        // so an anomalous timestamp rolls back atomically instead of committing without emitting
        // `AuthzEvent::UserChanged` or returning a 500 after a committed mutation.
        let user: User = match updated.try_into() {
            Ok(u) => u,
            Err(err) => {
                tx.rollback().await?;
                return Err(err);
            }
        };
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
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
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
                "SELECT COUNT(*) FROM users u
                 WHERE u.role = 'admin' AND u.is_active = 1 AND u.id != ?
                   AND (
                       u.password_hash IS NOT NULL
                       OR EXISTS (
                           SELECT 1 FROM user_identities ui
                           INNER JOIN oidc_providers p ON p.id = ui.provider_id
                           WHERE ui.user_id = u.id AND p.is_enabled = 1
                       )
                   )",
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

        sqlx::query(
            "DELETE FROM address_book_rules WHERE principal_type = 'user' AND principal_id = ?",
        )
        .bind(&canonical_id)
        .execute(&mut *tx)
        .await?;
        // N14: Remove the user's personal address book (cascading its encrypted peers & tags)
        // while keeping shared address books intact (`owner_user_id` becomes NULL on user delete).
        sqlx::query("DELETE FROM address_books WHERE kind = 'personal' AND owner_user_id = ?")
            .bind(&canonical_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM device_group_acls WHERE principal_type = 'user' AND principal_id = ?",
        )
        .bind(&canonical_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(&canonical_id)
            .execute(&mut *tx)
            .await?;
        crate::sqlite::bump_device_identity_version_tx(&mut tx, now_ms()).await?;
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

    /// Returns `(peer_id -> PeerBinding)` for every device accessible to `user_id`
    /// (either owned directly OR reachable via `device_group_acls` for `user` / `user_group`).
    pub async fn list_accessible_peer_bindings(
        &self,
        user_id: &str,
    ) -> Result<HashMap<String, PeerBinding>, StoreError> {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT d.peer_id, d.id, d.peer_id_binding_version
             FROM devices d
             WHERE d.owner_user_id = ?
                OR d.device_group_id IN (
                    SELECT a.device_group_id FROM device_group_acls a
                    WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                       OR (a.principal_type = 'user_group' AND a.principal_id IN (
                           SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                       ))
                )",
        )
        .bind(user_id)
        .bind(user_id)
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
                "SELECT d.status, COUNT(*) FROM devices d
                 WHERE d.owner_user_id = ?
                    OR d.device_group_id IN (
                        SELECT a.device_group_id FROM device_group_acls a
                        WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                           OR (a.principal_type = 'user_group' AND a.principal_id IN (
                               SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                           ))
                    )
                 GROUP BY d.status",
            )
            .bind(&principal.user_id)
            .bind(&principal.user_id)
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

        let search_pat = search.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
            format!(
                "%{}%",
                crate::models::escape_like_literal(&s.to_lowercase())
            )
        });
        let status_filter = status
            .map(str::trim)
            .filter(|s| matches!(*s, "approved" | "pending" | "blocked"));

        let owner_clause = if principal.is_operator_or_admin() {
            "1 = 1"
        } else {
            "(d.owner_user_id = ? OR d.device_group_id IN (
                SELECT a.device_group_id FROM device_group_acls a
                WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                   OR (a.principal_type = 'user_group' AND a.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                   ))
            ))"
        };
        let status_clause = if status_filter.is_some() {
            "d.status = ?"
        } else {
            "1 = 1"
        };
        let search_clause = if search_pat.is_some() {
            "(LOWER(d.peer_id) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(d.alias, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(d.hostname, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(d.os_username, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(d.last_ip, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(d.http_last_ip, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(d.os, '')) LIKE ? ESCAPE '\\' OR EXISTS (
                SELECT 1 FROM address_book_peers ap
                JOIN address_books ab ON ab.id = ap.ab_id
                WHERE ap.peer_id = d.peer_id
                  AND LOWER(COALESCE(ap.alias, '')) LIKE ? ESCAPE '\\'
                  AND (
                      (ab.kind = 'personal' AND ab.owner_user_id = ?)
                      OR (
                          ab.kind = 'shared'
                          AND (
                              ? = 1
                              OR ab.owner_user_id = ?
                              OR EXISTS (
                                  SELECT 1 FROM address_book_rules r
                                  WHERE r.ab_id = ab.id
                                    AND (
                                        r.principal_type = 'everyone'
                                        OR (r.principal_type = 'user' AND r.principal_id = ?)
                                        OR (r.principal_type = 'user_group' AND r.principal_id IN (
                                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                                        ))
                                    )
                              )
                          )
                      )
                  )
            ))"
        } else {
            "1 = 1"
        };

        let is_admin_flag: i64 = i64::from(principal.is_admin());
        let count_sql = format!(
            "SELECT COUNT(*) FROM devices d WHERE ({owner_clause}) AND ({status_clause}) AND ({search_clause})"
        );
        let mut count_q = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(count_sql));
        if !principal.is_operator_or_admin() {
            count_q = count_q
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.user_id);
        }
        if let Some(st) = status_filter {
            count_q = count_q.bind(st);
        }
        if let Some(pat) = &search_pat {
            for _ in 0..8 {
                count_q = count_q.bind(pat);
            }
            count_q = count_q
                .bind(&principal.user_id)
                .bind(is_admin_flag)
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.user_id);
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
            list_q = list_q
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.user_id);
        }
        if let Some(st) = status_filter {
            list_q = list_q.bind(st);
        }
        if let Some(pat) = &search_pat {
            for _ in 0..8 {
                list_q = list_q.bind(pat);
            }
            list_q = list_q
                .bind(&principal.user_id)
                .bind(is_admin_flag)
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.user_id);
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

    /// Resolves non-empty aliases for `peer_ids` from address books visible to `principal`
    /// (personal address book takes precedence over shared address books).
    pub async fn resolve_visible_ab_aliases(
        &self,
        principal: &Principal,
        peer_ids: &[String],
    ) -> Result<HashMap<String, String>, StoreError> {
        let mut out = HashMap::new();
        if peer_ids.is_empty() {
            return Ok(out);
        }
        let is_admin_flag: i64 = i64::from(principal.is_admin());
        for chunk in peer_ids.chunks(400) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT ap.peer_id, ap.alias
                 FROM address_book_peers ap
                 JOIN address_books ab ON ab.id = ap.ab_id
                 WHERE ap.peer_id IN ({placeholders})
                   AND TRIM(COALESCE(ap.alias, '')) <> ''
                   AND (
                       (ab.kind = 'personal' AND ab.owner_user_id = ?)
                       OR (
                           ab.kind = 'shared'
                           AND (
                               ? = 1
                               OR ab.owner_user_id = ?
                               OR EXISTS (
                                   SELECT 1 FROM address_book_rules r
                                   WHERE r.ab_id = ab.id
                                     AND (
                                         r.principal_type = 'everyone'
                                         OR (r.principal_type = 'user' AND r.principal_id = ?)
                                         OR (r.principal_type = 'user_group' AND r.principal_id IN (
                                             SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                                         ))
                                     )
                               )
                           )
                       )
                   )
                 ORDER BY CASE WHEN ab.kind = 'personal' THEN 0 ELSE 1 END ASC,
                          ap.updated_at DESC,
                          ap.id ASC"
            );
            let mut q = sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(sql));
            for pid in chunk {
                q = q.bind(pid);
            }
            q = q
                .bind(&principal.user_id)
                .bind(is_admin_flag)
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.user_id);
            let rows = q.fetch_all(&self.read_pool).await?;
            for (pid, alias) in rows {
                let trimmed = alias.trim();
                if !trimmed.is_empty() {
                    out.entry(pid).or_insert_with(|| trimmed.to_owned());
                }
            }
        }
        Ok(out)
    }

    /// Loads managed devices matching `peer_ids` that `principal` is authorized to view,
    /// enforcing the exact same ownership/group ACL boundary as `list_devices_admin`.
    pub async fn list_accessible_devices_by_peer_ids(
        &self,
        principal: &Principal,
        peer_ids: &[String],
    ) -> Result<HashMap<String, Device>, StoreError> {
        let mut out = HashMap::new();
        if peer_ids.is_empty() {
            return Ok(out);
        }
        let owner_clause = if principal.is_operator_or_admin() {
            "1 = 1"
        } else {
            "(d.owner_user_id = ? OR d.device_group_id IN (
                SELECT a.device_group_id FROM device_group_acls a
                WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                   OR (a.principal_type = 'user_group' AND a.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                   ))
            ))"
        };
        for chunk in peer_ids.chunks(400) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 WHERE d.peer_id IN ({placeholders}) AND ({owner_clause})"
            );
            let mut q = sqlx::query_as::<_, AdminDeviceRow>(sqlx::AssertSqlSafe(sql));
            for pid in chunk {
                q = q.bind(pid);
            }
            if !principal.is_operator_or_admin() {
                q = q
                    .bind(&principal.user_id)
                    .bind(&principal.user_id)
                    .bind(&principal.user_id);
            }
            let rows = q.fetch_all(&self.read_pool).await?;
            for row in rows {
                let dev: Device = row.try_into()?;
                out.insert(dev.peer_id.clone(), dev);
            }
        }
        Ok(out)
    }

    /// Verifies either an Admin JWT `ActorAuthGuard` or a live native RustDesk Client API
    /// bearer token inside the active SQLite write transaction (audit #04).
    pub(crate) async fn verify_write_guard_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        guard: crate::models::WriteAuthGuard<'_>,
    ) -> Result<(), StoreError> {
        match guard {
            crate::models::WriteAuthGuard::Admin(admin_guard) => {
                Self::verify_actor_guard_tx(tx, admin_guard).await
            }
            crate::models::WriteAuthGuard::ClientToken {
                user_id,
                token_hash,
            } => {
                let now = now_ms();
                type TokRow = (
                    String,
                    String,
                    Option<String>,
                    Option<i64>,
                    Option<i64>,
                    i64,
                    i64,
                );
                let row: Option<TokRow> = sqlx::query_as(
                    "SELECT t.user_id, t.auth_method, t.oidc_identity_id, t.expires_at,
                            t.revoked_at, u.is_active, u.must_change_password
                     FROM access_tokens t
                     INNER JOIN users u ON u.id = t.user_id
                     WHERE t.token_hash = ? AND t.scope = 'client' AND t.client_kind = 'native'",
                )
                .bind(token_hash)
                .fetch_optional(&mut **tx)
                .await?;
                let Some((
                    tok_uid,
                    auth_method,
                    oidc_identity_id,
                    expires_at,
                    revoked_at,
                    is_active,
                    must_change_pw,
                )) = row
                else {
                    return Err(StoreError::Forbidden(
                        "client access token is invalid or revoked".to_owned(),
                    ));
                };
                if tok_uid != user_id
                    || revoked_at.is_some()
                    || expires_at.is_some_and(|exp| exp <= now)
                    || is_active == 0
                    || (auth_method == "password" && must_change_pw != 0)
                {
                    return Err(StoreError::Forbidden(
                        "client access token is revoked, expired, or account disabled".to_owned(),
                    ));
                }
                if auth_method == "oidc" {
                    let Some(oid) = oidc_identity_id else {
                        return Err(StoreError::Forbidden(
                            "OIDC identity or provider is disabled".to_owned(),
                        ));
                    };
                    let prov: Option<(i64,)> = sqlx::query_as(
                        "SELECT p.is_enabled
                         FROM user_identities ui
                         INNER JOIN oidc_providers p ON p.id = ui.provider_id
                         WHERE ui.id = ? AND ui.user_id = ?",
                    )
                    .bind(&oid)
                    .bind(&tok_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
                    if !matches!(prov, Some((1,))) {
                        return Err(StoreError::Forbidden(
                            "OIDC identity or provider is disabled".to_owned(),
                        ));
                    }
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

    /// Updates a device inside a `BEGIN IMMEDIATE` write transaction. When `principal` is a
    /// regular `user`, re-evaluates effective device permission inside the locked transaction
    /// and enforces strict field-level ACL rules before mutating any row.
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

    pub async fn update_device_with_principal_guarded(
        &self,
        principal: Option<&Principal>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>, Option<String>), StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;

        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        // F06: Always re-verify the live DB actor (is_active, role, token_version) inside the
        // write transaction rather than trusting the caller's pre-authenticated Principal role.
        let actor_live_is_op_or_admin = if let Some(p) = principal {
            let actor_row: Option<(i64, String, i64)> =
                sqlx::query_as("SELECT is_active, role, token_version FROM users WHERE id = ?")
                    .bind(&p.user_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            let Some((is_active, live_role, live_tv)) = actor_row else {
                tx.rollback().await?;
                return Err(StoreError::Forbidden("account no longer exists".to_owned()));
            };
            if is_active == 0 || live_tv != p.token_version {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "account status or credentials changed; please sign in again".to_owned(),
                ));
            }
            matches!(live_role.as_str(), "admin" | "operator")
        } else {
            true
        };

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

        if let Some(p) = principal
            && !actor_live_is_op_or_admin
        {
            let perm = Self::effective_device_permission_tx(
                &mut tx,
                &p.user_id,
                cur.owner_user_id.as_deref(),
                cur.device_group_id.as_deref(),
            )
            .await?;
            if let Err(err) = input.validate_regular_user_patch(perm, &cur.status) {
                tx.rollback().await?;
                return Err(err);
            }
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
        let prev_owner = cur.owner_user_id.clone();
        let prev_group = cur.device_group_id.clone();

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
        if let Some(ref owner_id) = next_owner
            && next_owner != prev_owner
        {
            let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE id = ?")
                .bind(owner_id)
                .fetch_optional(&mut *tx)
                .await?;
            if exists.is_none() {
                tx.rollback().await?;
                return Err(StoreError::NotFound(format!("user {owner_id}")));
            }
        }
        if let Some(ref group_id) = next_group
            && next_group != prev_group
        {
            let exists: Option<(String,)> =
                sqlx::query_as("SELECT id FROM device_groups WHERE id = ?")
                    .bind(group_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            if exists.is_none() {
                tx.rollback().await?;
                return Err(StoreError::NotFound(format!("device group {group_id}")));
            }
        }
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

        if next_owner != prev_owner || next_group != prev_group {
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

        // D1a: Complete fallible model decoding & RFC 3339 wire validation BEFORE committing.
        let device: Device = match updated_row.try_into() {
            Ok(d) => d,
            Err(err) => {
                tx.rollback().await?;
                return Err(err);
            }
        };
        if let Err(err) = device.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        tx.commit().await?;
        Ok((device, prev_owner, prev_group))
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
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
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

    /// P3-2: Atomically validates the Web actor's live session family & OIDC liveness, target
    /// device `approved` status, immutable `(device_id, peer_id_binding_version, pk)`, and strict
    /// Web ACL, then inserts a `client_kind = 'webclient'` token + `webclient.session_issued`
    /// security audit in a single SQLite write transaction.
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
        let now = now_ms();
        let expires_at_ms = dt_to_ms(input.expires_at);
        let mut tx = self.begin_write().await?;

        Self::verify_actor_guard_tx(&mut tx, *guard).await?;
        let actor_row: Option<(String, String)> =
            sqlx::query_as("SELECT role, username FROM users WHERE id = ?")
                .bind(guard.user_id)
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

        let oidc_provider_id: Option<String> = if let Some(oid) = guard.oidc_identity_id {
            sqlx::query_scalar(
                "SELECT provider_id FROM user_identities WHERE id = ? AND user_id = ?",
            )
            .bind(oid)
            .bind(guard.user_id)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };

        type DevRow = (
            String,
            i64,
            String,
            Option<String>,
            Option<String>,
            Option<Vec<u8>>,
            Option<String>,
            Option<String>,
        );
        let dev: Option<DevRow> = sqlx::query_as(
            "SELECT id, peer_id_binding_version, status, owner_user_id, device_group_id, pk, hostname, platform
             FROM devices WHERE peer_id = ?",
        )
        .bind(&input.target_peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let is_privileged = matches!(
            actor_role,
            cinder_core::Role::Admin | cinder_core::Role::Operator
        );
        let Some((
            dev_id,
            binding_version,
            status,
            owner_user_id,
            device_group_id,
            pk_opt,
            hostname,
            platform,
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
        let acl_allowed = if is_privileged || owner_user_id.as_deref() == Some(guard.user_id) {
            true
        } else if let Some(ref dgid) = device_group_id {
            let acl_row: Option<(i64,)> = sqlx::query_as(
                "SELECT 1
                     FROM device_group_acls a
                     WHERE a.device_group_id = ?
                       AND (
                           (a.principal_type = 'user' AND a.principal_id = ?)
                           OR (a.principal_type = 'user_group' AND a.principal_id IN (
                               SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                           ))
                       )
                     LIMIT 1",
            )
            .bind(dgid)
            .bind(guard.user_id)
            .bind(guard.user_id)
            .fetch_optional(&mut *tx)
            .await?;
            acl_row.is_some()
        } else {
            false
        };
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

        let token_id = Uuid::now_v7().to_string();
        let auth_method = if guard.oidc_identity_id.is_some() {
            "oidc"
        } else {
            "password"
        };
        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                created_ip, last_used_at, expires_at, created_at,
                client_kind, bound_target_peer_id, bound_target_device_id, bound_target_binding_version
             ) VALUES (?, ?, ?, 'client', ?, ?, ?, ?, ?, ?, ?, 'webclient', ?, ?, ?)",
        )
        .bind(&token_id)
        .bind(guard.user_id)
        .bind(&input.token_hash)
        .bind(family_id)
        .bind(auth_method)
        .bind(guard.oidc_identity_id)
        .bind(&input.client_ip)
        .bind(now)
        .bind(expires_at_ms)
        .bind(now)
        .bind(&input.target_peer_id)
        .bind(&dev_id)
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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let tok: Option<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT id, user_id, family_id FROM access_tokens
             WHERE token_hash = ? AND scope = 'admin_refresh'",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((id, user_id, family_id)) = tok else {
            tx.rollback().await?;
            return Ok(None);
        };
        let (affected, families) = Self::revoke_refresh_chain_with_families_tx(
            &mut tx,
            &id,
            &user_id,
            family_id.as_deref(),
            now,
        )
        .await?;
        tx.commit().await?;
        if (affected > 0 || !families.is_empty()) && !families.is_empty() {
            Ok(Some((user_id, families)))
        } else {
            Ok(None)
        }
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
                    "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                            u.username AS resolved_actor_username, a.actor_ip,
                            a.target_type, a.target_id, a.metadata_json, a.created_at
                     FROM security_audit_logs a
                     LEFT JOIN users u ON u.id = a.actor_user_id
                     WHERE a.event_type = ?
                     ORDER BY a.created_at DESC, a.id DESC
                     LIMIT ?",
                )
                .bind(et)
                .bind(limit)
                .fetch_all(&self.read_pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT a.id, a.event_type, a.actor_user_id, a.actor_username,
                            u.username AS resolved_actor_username, a.actor_ip,
                            a.target_type, a.target_id, a.metadata_json, a.created_at
                     FROM security_audit_logs a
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
}
