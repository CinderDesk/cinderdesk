use crate::error::StoreError;
use crate::models::{
    ClientOidcQueryOutcome, CreateOidcAuthSessionInput, CreateOidcProviderInput,
    OidcAuthSessionRecord, OidcProviderRecord, OidcProviderRevocationResult,
    OidcProviderWithSecret, RefreshCookieLinkInfo, RotatedAdminSession, SecurityAuditInput,
    UpdateOidcProviderInput, User, UserIdentityRecord,
};
use crate::postgres::admin::PgAdminUserRow;
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use crate::sqlite::oidc::sanitize_jit_username_base;
use cinder_core::{VerifiedIdTokenClaims, normalize_identifier};
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use time::OffsetDateTime;
use uuid::Uuid;

const SQL_USER_COLS: &str = "id, username, email, display_name, password_hash, role, is_active,
     totp_enabled, must_change_password, password_changed_at, totp_last_used_step,
     mfa_failed_attempts, mfa_locked_until, token_version, note, last_login_at,
     created_at, updated_at";

#[derive(Debug)]
struct PgOidcProviderRow {
    id: Uuid,
    name: String,
    issuer_url: String,
    client_id: String,
    client_secret_enc: String,
    token_endpoint_auth_method: Option<String>,
    scopes: Option<String>,
    auto_register: bool,
    is_enabled: bool,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgOidcProviderRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            issuer_url: row.try_get("issuer_url")?,
            client_id: row.try_get("client_id")?,
            client_secret_enc: row.try_get("client_secret_enc")?,
            token_endpoint_auth_method: row.try_get("token_endpoint_auth_method").ok().flatten(),
            scopes: row.try_get("scopes")?,
            auto_register: row.try_get("auto_register")?,
            is_enabled: row.try_get("is_enabled")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl From<PgOidcProviderRow> for OidcProviderRecord {
    fn from(r: PgOidcProviderRow) -> Self {
        Self {
            id: r.id.to_string(),
            name: r.name,
            issuer_url: r.issuer_url,
            client_id: r.client_id,
            has_client_secret: !r.client_secret_enc.is_empty(),
            token_endpoint_auth_method: r.token_endpoint_auth_method,
            scopes: r.scopes,
            auto_register: r.auto_register,
            is_enabled: r.is_enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug)]
struct PgUserIdentityRow {
    id: Uuid,
    user_id: Uuid,
    provider_id: Uuid,
    provider_name: String,
    subject: String,
    email: Option<String>,
    created_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgUserIdentityRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            provider_id: row.try_get("provider_id")?,
            provider_name: row.try_get("provider_name")?,
            subject: row.try_get("subject")?,
            email: row.try_get("email")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl PgStore {
    pub async fn list_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>, StoreError> {
        let rows: Vec<PgOidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers
             ORDER BY name ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn list_enabled_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>, StoreError> {
        let rows: Vec<PgOidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers
             WHERE is_enabled = TRUE
             ORDER BY name ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn get_oidc_provider_with_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<OidcProviderWithSecret>, StoreError> {
        let Ok(pid) = Uuid::parse_str(provider_id.trim()) else {
            return Ok(None);
        };
        let row: Option<PgOidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers WHERE id = $1",
        )
        .bind(pid)
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let id_str = r.id.to_string();
        let secret = if r.client_secret_enc.is_empty() {
            String::new()
        } else {
            let pt = self.envelope.decrypt(
                "oidc_providers",
                &id_str,
                "client_secret_enc",
                &r.client_secret_enc,
            )?;
            String::from_utf8(pt.to_vec())
                .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 client_secret: {e}")))?
        };
        Ok(Some(OidcProviderWithSecret {
            provider: r.into(),
            client_secret: secret,
        }))
    }

    pub async fn get_enabled_oidc_provider_by_name(
        &self,
        name: &str,
    ) -> Result<Option<OidcProviderWithSecret>, StoreError> {
        let row: Option<PgOidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers WHERE name = $1 AND is_enabled = TRUE",
        )
        .bind(name.trim())
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let id_str = r.id.to_string();
        let secret = if r.client_secret_enc.is_empty() {
            String::new()
        } else {
            let pt = self.envelope.decrypt(
                "oidc_providers",
                &id_str,
                "client_secret_enc",
                &r.client_secret_enc,
            )?;
            String::from_utf8(pt.to_vec())
                .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 client_secret: {e}")))?
        };
        Ok(Some(OidcProviderWithSecret {
            provider: r.into(),
            client_secret: secret,
        }))
    }

    pub async fn create_oidc_provider(
        &self,
        input: CreateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<OidcProviderRecord, StoreError> {
        self.create_oidc_provider_guarded(input, audit, None).await
    }

    pub async fn create_oidc_provider_guarded(
        &self,
        input: CreateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<OidcProviderRecord, StoreError> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(StoreError::Validation(
                "provider name must be 1..=64 characters".to_owned(),
            ));
        }
        let client_id = input.client_id.trim();
        if client_id.is_empty() {
            return Err(StoreError::Validation(
                "client_id must not be empty".to_owned(),
            ));
        }
        let auth_method = crate::models::normalize_oidc_token_auth_method(
            input.token_endpoint_auth_method.as_deref(),
        )
        .map_err(StoreError::Validation)?;
        if matches!(
            auth_method.as_deref(),
            Some("client_secret_basic" | "client_secret_post")
        ) && input.client_secret.is_empty()
        {
            return Err(StoreError::Validation(
                "client_secret is required when token_endpoint_auth_method is 'client_secret_basic' or 'client_secret_post'; provide a client_secret or switch to 'none' or 'auto'"
                    .to_owned(),
            ));
        }
        let id = Uuid::now_v7();
        let id_str = id.to_string();
        let now = OffsetDateTime::now_utc();
        let secret_enc = if input.client_secret.is_empty() {
            String::new()
        } else {
            self.envelope.encrypt(
                "oidc_providers",
                &id_str,
                "client_secret_enc",
                input.client_secret.as_bytes(),
            )?
        };
        let clean_scopes = input
            .scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            crate::postgres::lock_admin_guard_tx(&mut tx).await?;
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO oidc_providers (
                id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                scopes, auto_register, is_enabled, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(id)
        .bind(name)
        .bind(input.issuer_url.trim())
        .bind(client_id)
        .bind(&secret_enc)
        .bind(&auth_method)
        .bind(&clean_scopes)
        .bind(input.auto_register)
        .bind(input.is_enabled)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "OIDC provider name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&id_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(OidcProviderRecord {
            id: id_str,
            name: name.to_owned(),
            issuer_url: input.issuer_url.trim().to_owned(),
            client_id: client_id.to_owned(),
            has_client_secret: !secret_enc.is_empty(),
            token_endpoint_auth_method: auth_method,
            scopes: clean_scopes,
            auto_register: input.auto_register,
            is_enabled: input.is_enabled,
            created_at: now,
            updated_at: now,
        })
    }

    /// Strict 7-level lock order: `L0 ADMIN_GUARD_LOCK -> L1 oidc_providers FOR UPDATE -> L2 actor FOR KEY SHARE`.
    pub async fn update_oidc_provider(
        &self,
        provider_id: &str,
        input: UpdateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(OidcProviderRecord, OidcProviderRevocationResult), StoreError> {
        self.update_oidc_provider_guarded(provider_id, input, audit, None)
            .await
    }

    pub async fn update_oidc_provider_guarded(
        &self,
        provider_id: &str,
        input: UpdateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<(OidcProviderRecord, OidcProviderRevocationResult), StoreError> {
        let Ok(pid) = Uuid::parse_str(provider_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // L0: ADMIN_GUARD_LOCK when guarded or disabling (serializes admin role / provider changes)
        if actor_guard.is_some() || input.is_enabled == Some(false) {
            crate::postgres::lock_admin_guard_tx(&mut tx).await?;
        }
        // L0.5: actor refresh_family advisory lock BEFORE L1/L2 (N09 + P1-04)
        if let Some(guard) = actor_guard
            && let Some(fid) = guard.session_family_id
        {
            Self::lock_refresh_family_tx(&mut tx, fid).await?;
        }

        // L1: oidc_providers FOR UPDATE (and actor OIDC provider FOR KEY SHARE if different; safe under L0)
        let cur: Option<PgOidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers WHERE id = $1 FOR UPDATE",
        )
        .bind(pid)
        .fetch_optional(&mut *tx)
        .await?;
        // L1(actor provider if != pid) -> L2 -> leaf
        if let Some(guard) = actor_guard {
            Self::lock_actor_oidc_l1_pg_tx(&mut tx, guard, Some(pid)).await?;
            Self::verify_actor_guard_l2_and_leaf_pg_tx(&mut tx, guard).await?;
        }
        let Some(cur) = cur else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
        };
        let id_str = cur.id.to_string();

        let next_name = match input.name {
            Some(ref n) => {
                let t = n.trim();
                if t.is_empty() || t.len() > 64 {
                    tx.rollback().await?;
                    return Err(StoreError::Validation(
                        "provider name must be 1..=64 characters".to_owned(),
                    ));
                }
                t.to_owned()
            }
            None => cur.name.clone(),
        };
        let next_client_id = match input.client_id {
            Some(ref c) => {
                let t = c.trim();
                if t.is_empty() {
                    tx.rollback().await?;
                    return Err(StoreError::Validation(
                        "client_id must not be empty".to_owned(),
                    ));
                }
                t.to_owned()
            }
            None => cur.client_id.clone(),
        };
        let next_secret_enc = match input.client_secret {
            Some(ref s) => {
                if s.is_empty() {
                    String::new()
                } else {
                    self.envelope.encrypt(
                        "oidc_providers",
                        &id_str,
                        "client_secret_enc",
                        s.as_bytes(),
                    )?
                }
            }
            None => cur.client_secret_enc.clone(),
        };
        let next_auth_method = match input.token_endpoint_auth_method {
            Some(opt) => match crate::models::normalize_oidc_token_auth_method(opt.as_deref()) {
                Ok(v) => v,
                Err(msg) => {
                    tx.rollback().await?;
                    return Err(StoreError::Validation(msg));
                }
            },
            None => cur.token_endpoint_auth_method.clone(),
        };
        // A03: Reject merged combinations that require a client_secret when secret is empty.
        if matches!(
            next_auth_method.as_deref(),
            Some("client_secret_basic" | "client_secret_post")
        ) && next_secret_enc.is_empty()
        {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "client_secret is required when token_endpoint_auth_method is 'client_secret_basic' or 'client_secret_post'; provide a client_secret or switch to 'none' or 'auto'"
                    .to_owned(),
            ));
        }
        let next_scopes = match input.scopes {
            Some(opt) => opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.scopes.clone(),
        };
        let next_auto_register = input.auto_register.unwrap_or(cur.auto_register);
        let next_enabled = input.is_enabled.unwrap_or(cur.is_enabled);
        let disabling = cur.is_enabled && !next_enabled;

        let mut revoked_identities = Vec::new();
        if disabling {
            ensure_signable_admin_remains_pg(&mut tx, pid).await?;
            revoked_identities = revoke_provider_tokens_and_sessions_pg(&mut tx, pid, now).await?;
        }

        let res = sqlx::query(
            "UPDATE oidc_providers
             SET name = $1, client_id = $2, client_secret_enc = $3,
                 token_endpoint_auth_method = $4, scopes = $5,
                 auto_register = $6, is_enabled = $7, updated_at = $8
             WHERE id = $9",
        )
        .bind(&next_name)
        .bind(&next_client_id)
        .bind(&next_secret_enc)
        .bind(&next_auth_method)
        .bind(&next_scopes)
        .bind(next_auto_register)
        .bind(next_enabled)
        .bind(now)
        .bind(pid)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "OIDC provider name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok((
            OidcProviderRecord {
                id: id_str,
                name: next_name,
                issuer_url: cur.issuer_url,
                client_id: next_client_id,
                has_client_secret: !next_secret_enc.is_empty(),
                token_endpoint_auth_method: next_auth_method,
                scopes: next_scopes,
                auto_register: next_auto_register,
                is_enabled: next_enabled,
                created_at: cur.created_at,
                updated_at: now,
            },
            OidcProviderRevocationResult { revoked_identities },
        ))
    }

    /// Strict 7-level lock order: `L0 ADMIN_GUARD_LOCK -> L1 oidc_providers FOR UPDATE -> L2 actor FOR KEY SHARE`.
    pub async fn delete_oidc_provider(
        &self,
        provider_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, OidcProviderRevocationResult), StoreError> {
        self.delete_oidc_provider_guarded(provider_id, audit, None)
            .await
    }

    pub async fn delete_oidc_provider_guarded(
        &self,
        provider_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<(bool, OidcProviderRevocationResult), StoreError> {
        let Ok(pid) = Uuid::parse_str(provider_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Ok((
                false,
                OidcProviderRevocationResult {
                    revoked_identities: Vec::new(),
                },
            ));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // L0 -> L0.5 -> L1 -> L2
        crate::postgres::lock_admin_guard_tx(&mut tx).await?;
        if let Some(guard) = actor_guard
            && let Some(fid) = guard.session_family_id
        {
            Self::lock_refresh_family_tx(&mut tx, fid).await?;
        }

        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM oidc_providers WHERE id = $1 FOR UPDATE")
                .bind(pid)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(guard) = actor_guard {
            Self::lock_actor_oidc_l1_pg_tx(&mut tx, guard, Some(pid)).await?;
            Self::verify_actor_guard_l2_and_leaf_pg_tx(&mut tx, guard).await?;
        }
        if exists.is_none() {
            tx.rollback().await?;
            return Ok((
                false,
                OidcProviderRevocationResult {
                    revoked_identities: Vec::new(),
                },
            ));
        }

        ensure_signable_admin_remains_pg(&mut tx, pid).await?;
        let revoked_identities = revoke_provider_tokens_and_sessions_pg(&mut tx, pid, now).await?;

        sqlx::query("DELETE FROM oidc_providers WHERE id = $1")
            .bind(pid)
            .execute(&mut *tx)
            .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok((true, OidcProviderRevocationResult { revoked_identities }))
    }

    // -----------------------------------------------------------------------
    // User Linked OIDC Identities
    // -----------------------------------------------------------------------

    pub async fn list_user_identities(
        &self,
        user_id: &str,
    ) -> Result<Vec<UserIdentityRecord>, StoreError> {
        let uid = parse_uuid(user_id, "user_id")?;
        let rows: Vec<PgUserIdentityRow> = sqlx::query_as(
            "SELECT ui.id, ui.user_id, ui.provider_id, p.name AS provider_name,
                    ui.subject, ui.email, ui.created_at
             FROM user_identities ui
             INNER JOIN oidc_providers p ON p.id = ui.provider_id
             WHERE ui.user_id = $1
             ORDER BY p.name ASC, ui.created_at ASC",
        )
        .bind(uid)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| UserIdentityRecord {
                id: r.id.to_string(),
                user_id: r.user_id.to_string(),
                provider_id: r.provider_id.to_string(),
                provider_name: r.provider_name,
                subject: r.subject,
                email: r.email,
                created_at: r.created_at,
            })
            .collect())
    }

    /// Strict 8-level lock order: `L0 ADMIN_GUARD_LOCK -> L0.5 refresh_family -> L1 oidc_providers -> L2 users FOR UPDATE`.
    pub async fn unlink_user_identity(
        &self,
        user_id: &str,
        identity_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.unlink_user_identity_guarded(user_id, identity_id, audit, None)
            .await
    }

    pub async fn unlink_user_identity_guarded(
        &self,
        user_id: &str,
        identity_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let uid = parse_uuid(user_id, "user_id")?;
        let Ok(iid) = Uuid::parse_str(identity_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        crate::postgres::lock_admin_guard_tx(&mut tx).await?;

        if let Some(guard) = actor_guard {
            Self::lock_actor_and_target_users_pg_tx(&mut tx, guard, uid).await?;
        }

        let u_row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT password_hash FROM users WHERE id = $1 FOR UPDATE")
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((pw_hash,)) = u_row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };

        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM user_identities WHERE id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(iid)
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        if existing.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        if pw_hash.is_none() {
            let (other_enabled,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*)
                 FROM user_identities ui
                 INNER JOIN oidc_providers p ON p.id = ui.provider_id
                 WHERE ui.user_id = $1 AND ui.id != $2 AND p.is_enabled = TRUE",
            )
            .bind(uid)
            .bind(iid)
            .fetch_one(&mut *tx)
            .await?;
            if other_enabled == 0 {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "cannot unlink your only active sign-in method".to_owned(),
                ));
            }
        }

        sqlx::query(
            "WITH locked AS (
                 SELECT id FROM access_tokens
                 WHERE user_id = $2 AND oidc_identity_id = $3 AND revoked_at IS NULL
                 ORDER BY id ASC
                 FOR NO KEY UPDATE
             )
             UPDATE access_tokens t SET revoked_at = $1
             FROM locked
             WHERE t.id = locked.id",
        )
        .bind(now)
        .bind(uid)
        .bind(iid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'failed', error_message = 'OIDC identity unlinked'
             WHERE resolved_identity_id = $1 AND status IN ('pending', 'authorized')",
        )
        .bind(iid)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM user_identities WHERE id = $1 AND user_id = $2")
            .bind(iid)
            .bind(uid)
            .execute(&mut *tx)
            .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // OIDC Auth Sessions (web_login / client_login / account_link)
    // -----------------------------------------------------------------------

    pub async fn verify_refresh_cookie_for_link(
        &self,
        refresh_token_hash: &str,
        expected_user_id: &str,
        expected_family_id: Option<&str>,
    ) -> Result<Option<RefreshCookieLinkInfo>, StoreError> {
        let exp_uid = parse_uuid(expected_user_id, "expected_user_id")?;
        let now = OffsetDateTime::now_utc();
        type RowT = (
            Uuid,
            Option<String>,
            String,
            Option<Uuid>,
            Option<OffsetDateTime>,
            OffsetDateTime,
        );
        let row: Option<RowT> = sqlx::query_as(
            "SELECT user_id, family_id, auth_method, oidc_identity_id,
                    family_authenticated_at, created_at
             FROM access_tokens
             WHERE token_hash = $1 AND scope = 'admin_refresh'
               AND revoked_at IS NULL AND replaced_by_id IS NULL AND expires_at > $2",
        )
        .bind(refresh_token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        let Some((uid, fam, auth_method, oid, fam_auth, created_at)) = row else {
            return Ok(None);
        };
        if uid != exp_uid {
            return Ok(None);
        }
        let Some(family_id) = fam else {
            return Ok(None);
        };
        if let Some(exp_fid) = expected_family_id
            && family_id != exp_fid
        {
            return Ok(None);
        }
        Ok(Some(RefreshCookieLinkInfo {
            user_id: uid.to_string(),
            family_id,
            auth_method,
            oidc_identity_id: oid.map(|u| u.to_string()),
            family_authenticated_at: fam_auth.unwrap_or(created_at),
        }))
    }

    pub async fn create_oidc_auth_session(
        &self,
        input: CreateOidcAuthSessionInput,
    ) -> Result<(), StoreError> {
        let pid = parse_uuid(&input.provider_id, "provider_id")?;
        let link_uid = input
            .link_user_id
            .as_deref()
            .map(|s| parse_uuid(s, "link_user_id"))
            .transpose()?;
        let peer_id = crate::models::validate_opt_peer_id(input.peer_id.as_deref())?;
        let device_info_val: Option<serde_json::Value> =
            crate::models::normalize_audit_json_value(input.device_info_json.as_deref());
        let now = OffsetDateTime::now_utc();
        let pkce_enc = self.envelope.encrypt(
            "oidc_auth_sessions",
            &input.code_hash,
            "pkce_verifier_enc",
            input.pkce_verifier_plain.as_bytes(),
        )?;

        let mut tx = self.pool.begin().await?;
        let prov: Option<(bool,)> =
            sqlx::query_as("SELECT is_enabled FROM oidc_providers WHERE id = $1 FOR KEY SHARE")
                .bind(pid)
                .fetch_optional(&mut *tx)
                .await?;
        if !matches!(prov, Some((true,))) {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "enabled OIDC provider {}",
                input.provider_id
            )));
        }

        sqlx::query(
            "INSERT INTO oidc_auth_sessions (
                code_hash, provider_id, state, nonce, pkce_verifier_enc,
                peer_id, device_uuid, device_info_json,
                flow_purpose, browser_nonce_hash,
                link_user_id, link_expected_token_version, link_refresh_family_id,
                status, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending', $14, $15)",
        )
        .bind(&input.code_hash)
        .bind(pid)
        .bind(&input.state)
        .bind(&input.nonce)
        .bind(&pkce_enc)
        .bind(peer_id)
        .bind(&input.device_uuid)
        .bind(&device_info_val)
        .bind(&input.flow_purpose)
        .bind(&input.browser_nonce_hash)
        .bind(link_uid)
        .bind(input.link_expected_token_version)
        .bind(&input.link_refresh_family_id)
        .bind(input.expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_pending_oidc_session_by_state(
        &self,
        state: &str,
        allowed_purposes: &[&str],
    ) -> Result<Option<OidcAuthSessionRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT code_hash, provider_id, state, nonce, pkce_verifier_enc,
                    flow_purpose, browser_nonce_hash, peer_id, device_uuid,
                    device_info_json::text AS device_info_json,
                    link_user_id, link_expected_token_version, link_refresh_family_id,
                    status, error_message, expires_at
             FROM oidc_auth_sessions
             WHERE state = $1 AND status = 'pending'",
        )
        .bind(state)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        let flow_purpose: String = r.try_get("flow_purpose")?;
        if !allowed_purposes.contains(&flow_purpose.as_str()) {
            return Ok(None);
        }
        let code_hash: String = r.try_get("code_hash")?;
        let provider_id: Uuid = r.try_get("provider_id")?;
        let link_uid: Option<Uuid> = r.try_get("link_user_id")?;
        let pkce_enc: Option<String> = r.try_get("pkce_verifier_enc")?;
        let pkce_plain = match pkce_enc.as_deref() {
            Some(enc) if !enc.is_empty() => {
                let pt = self.envelope.decrypt(
                    "oidc_auth_sessions",
                    &code_hash,
                    "pkce_verifier_enc",
                    enc,
                )?;
                String::from_utf8(pt.to_vec())
                    .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 pkce verifier: {e}")))?
            }
            _ => String::new(),
        };
        Ok(Some(OidcAuthSessionRecord {
            code_hash,
            provider_id: provider_id.to_string(),
            state: r.try_get("state")?,
            nonce: r.try_get("nonce")?,
            pkce_verifier_plain: pkce_plain,
            flow_purpose,
            browser_nonce_hash: r.try_get("browser_nonce_hash")?,
            peer_id: r.try_get("peer_id")?,
            device_uuid: r.try_get("device_uuid")?,
            device_info_json: r.try_get("device_info_json")?,
            link_user_id: link_uid.map(|u| u.to_string()),
            link_expected_token_version: r.try_get("link_expected_token_version")?,
            link_refresh_family_id: r.try_get("link_refresh_family_id")?,
            status: r.try_get("status")?,
            error_message: r.try_get("error_message")?,
            expires_at: r.try_get("expires_at")?,
        }))
    }

    pub async fn fail_oidc_session(&self, code_hash: &str, reason: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'failed', error_message = $1
             WHERE code_hash = $2 AND status = 'pending'",
        )
        .bind(reason)
        .bind(code_hash)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Strict 7-level lock order:
    /// `(optional refresh_family advisory lock) -> L1 oidc_providers (FOR KEY SHARE) -> L2 users (FOR UPDATE) -> oidc_auth_sessions (FOR UPDATE)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_web_oidc_login(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        new_refresh_token_hash: &str,
        new_refresh_expires_at: OffsetDateTime,
        prev_refresh_token_hash: Option<&str>,
        actor_ip: Option<&str>,
    ) -> Result<RotatedAdminSession, StoreError> {
        let pid = parse_uuid(provider_id, "provider_id")?;
        let now = OffsetDateTime::now_utc();
        let new_tok_id = Uuid::now_v7();
        let new_family_id = Uuid::now_v7().to_string();

        // F11: Validate session presence and non-expiry BEFORE creating any JIT user/identity.
        let pre_sess: Option<(OffsetDateTime,)> = sqlx::query_as(
            "SELECT expires_at FROM oidc_auth_sessions
             WHERE code_hash = $1 AND provider_id = $2 AND status = 'pending'
               AND flow_purpose = 'web_login'",
        )
        .bind(code_hash)
        .bind(pid)
        .fetch_optional(&self.pool)
        .await?;
        let Some((pre_exp,)) = pre_sess else {
            return Err(StoreError::Forbidden(
                "OIDC web login session not found or already consumed".to_owned(),
            ));
        };
        if pre_exp <= now {
            let _ = sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                 WHERE code_hash = $1 AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&self.pool)
            .await;
            return Err(StoreError::Forbidden(
                "OIDC login session expired".to_owned(),
            ));
        }

        // F10: Pre-read optional prior browser refresh family lock hint so we acquire its
        // advisory lock BEFORE L1/L2 (matching `rotate_admin_refresh_session` lock order).
        let prev_hint: Option<(Uuid, Uuid, Option<String>)> = match prev_refresh_token_hash {
            Some(prev_hash) if prev_hash != new_refresh_token_hash => {
                sqlx::query_as(
                    "SELECT id, user_id, family_id FROM access_tokens
                     WHERE token_hash = $1 AND scope = 'admin_refresh'",
                )
                .bind(prev_hash)
                .fetch_optional(&self.pool)
                .await?
            }
            _ => None,
        };

        for _attempt in 0..2 {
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

            // L1 -> L2
            let (user, identity_uuid) =
                match resolve_or_jit_oidc_user_pg(&mut tx, pid, claims, actor_ip, now).await {
                    Ok(pair) => pair,
                    Err(StoreError::Conflict(ref msg)) if msg == "__retry_jit_race__" => {
                        tx.rollback().await?;
                        continue;
                    }
                    Err(err) => {
                        tx.rollback().await?;
                        return Err(err);
                    }
                };

            let sess: Option<(OffsetDateTime,)> = sqlx::query_as(
                "SELECT expires_at FROM oidc_auth_sessions
                 WHERE code_hash = $1 AND provider_id = $2 AND status = 'pending'
                   AND flow_purpose = 'web_login'
                 FOR UPDATE",
            )
            .bind(code_hash)
            .bind(pid)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((exp_at,)) = sess else {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "OIDC web login session not found or already consumed".to_owned(),
                ));
            };
            // R03: Re-sample current time AFTER acquiring the `FOR UPDATE` row lock so
            // sessions expiring while waiting on locks are rejected and rolled back cleanly.
            let lock_now = OffsetDateTime::now_utc();
            if exp_at <= lock_now {
                // F11: Always rollback JIT user/identity/audit changes before marking expired!
                tx.rollback().await?;
                let _ = sqlx::query(
                    "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                     WHERE code_hash = $1 AND status = 'pending'",
                )
                .bind(code_hash)
                .execute(&self.pool)
                .await;
                return Err(StoreError::Forbidden(
                    "OIDC login session expired".to_owned(),
                ));
            }

            let uid = parse_uuid(&user.id, "user.id")?;
            let cas = sqlx::query(
                "UPDATE oidc_auth_sessions
                 SET status = 'consumed', resolved_user_id = $1, resolved_identity_id = $2,
                     resolved_expected_token_version = $3, consumed_at = $4
                 WHERE code_hash = $5 AND status = 'pending' AND flow_purpose = 'web_login'",
            )
            .bind(uid)
            .bind(identity_uuid)
            .bind(user.token_version)
            .bind(lock_now)
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            if cas.rows_affected() == 0 {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "OIDC web login session already consumed".to_owned(),
                ));
            }

            sqlx::query(
                "INSERT INTO access_tokens (
                    id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                    family_authenticated_at, created_ip, last_used_at, expires_at, created_at
                 ) VALUES ($1, $2, $3, 'admin_refresh', $4, 'oidc', $5, $6, $7, $8, $9, $10)",
            )
            .bind(new_tok_id)
            .bind(uid)
            .bind(new_refresh_token_hash)
            .bind(&new_family_id)
            .bind(identity_uuid)
            .bind(now)
            .bind(actor_ip)
            .bind(now)
            .bind(new_refresh_expires_at)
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

            let ident_str = identity_uuid.to_string();
            let meta = serde_json::json!({ "provider_id": provider_id, "identity_id": ident_str })
                .to_string();
            Self::insert_security_audit_tx(
                &mut tx,
                SecurityAuditInput {
                    event_type: "auth.oidc_web_login",
                    actor_user_id: Some(&user.id),
                    actor_username: Some(&user.username),
                    actor_ip,
                    target_type: Some("user"),
                    target_id: Some(&user.id),
                    metadata_json: Some(&meta),
                },
            )
            .await?;

            // F10 + Reaudit #02: Atomically revoke prior browser refresh family right before commit.
            let mut revoked_prev_families = None;
            if let (Some((prev_id, prev_uid, prev_fam)), Some(locked_key)) =
                (&prev_hint, &prev_lock_key)
            {
                let (_, families) = Self::revoke_refresh_chain_with_families_tx(
                    &mut tx,
                    *prev_id,
                    *prev_uid,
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
            return Ok(RotatedAdminSession {
                user,
                auth_method: "oidc".to_owned(),
                oidc_identity_id: Some(ident_str),
                family_id: new_family_id,
                family_authenticated_at: now,
                revoked_prev_families,
            });
        }

        Err(StoreError::Conflict(
            "concurrent OIDC registration; please retry".to_owned(),
        ))
    }

    /// Strict 7-level lock order: `L1 oidc_providers (FOR KEY SHARE) -> L2 users (FOR UPDATE)`.
    pub async fn authorize_client_oidc_session(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        actor_ip: Option<&str>,
    ) -> Result<User, StoreError> {
        let pid = parse_uuid(provider_id, "provider_id")?;
        let now = OffsetDateTime::now_utc();

        // F11: Validate session presence and non-expiry BEFORE creating any JIT user/identity.
        let pre_sess: Option<(OffsetDateTime,)> = sqlx::query_as(
            "SELECT expires_at FROM oidc_auth_sessions
             WHERE code_hash = $1 AND provider_id = $2 AND status = 'pending'
               AND flow_purpose = 'client_login'",
        )
        .bind(code_hash)
        .bind(pid)
        .fetch_optional(&self.pool)
        .await?;
        let Some((pre_exp,)) = pre_sess else {
            return Err(StoreError::Forbidden(
                "OIDC client login session not found or already processed".to_owned(),
            ));
        };
        if pre_exp <= now {
            let _ = sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                 WHERE code_hash = $1 AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&self.pool)
            .await;
            return Err(StoreError::Forbidden(
                "OIDC login session expired".to_owned(),
            ));
        }

        for _attempt in 0..2 {
            let mut tx = self.pool.begin().await?;
            let (user, identity_uuid) =
                match resolve_or_jit_oidc_user_pg(&mut tx, pid, claims, actor_ip, now).await {
                    Ok(pair) => pair,
                    Err(StoreError::Conflict(ref msg)) if msg == "__retry_jit_race__" => {
                        tx.rollback().await?;
                        continue;
                    }
                    Err(err) => {
                        tx.rollback().await?;
                        return Err(err);
                    }
                };

            let sess: Option<(OffsetDateTime,)> = sqlx::query_as(
                "SELECT expires_at FROM oidc_auth_sessions
                 WHERE code_hash = $1 AND provider_id = $2 AND status = 'pending'
                   AND flow_purpose = 'client_login'
                 FOR UPDATE",
            )
            .bind(code_hash)
            .bind(pid)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((exp_at,)) = sess else {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "OIDC client login session not found or already processed".to_owned(),
                ));
            };
            // R03: Re-sample current time AFTER acquiring the `FOR UPDATE` row lock.
            let lock_now = OffsetDateTime::now_utc();
            if exp_at <= lock_now {
                // F11: Rollback any JIT writes first, then mark session expired standalone.
                tx.rollback().await?;
                let _ = sqlx::query(
                    "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                     WHERE code_hash = $1 AND status = 'pending'",
                )
                .bind(code_hash)
                .execute(&self.pool)
                .await;
                return Err(StoreError::Forbidden(
                    "OIDC login session expired".to_owned(),
                ));
            }

            let uid = parse_uuid(&user.id, "user.id")?;
            let cas = sqlx::query(
                "UPDATE oidc_auth_sessions
                 SET status = 'authorized', resolved_user_id = $1, resolved_identity_id = $2,
                     resolved_expected_token_version = $3
                 WHERE code_hash = $4 AND status = 'pending' AND flow_purpose = 'client_login'",
            )
            .bind(uid)
            .bind(identity_uuid)
            .bind(user.token_version)
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            if cas.rows_affected() == 0 {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "OIDC client login session already processed".to_owned(),
                ));
            }

            tx.commit().await?;
            return Ok(user);
        }

        Err(StoreError::Conflict(
            "concurrent OIDC registration; please retry".to_owned(),
        ))
    }

    /// Strict 7-level lock order on claim: `L1 oidc_providers (FOR KEY SHARE) -> L2 users (FOR KEY SHARE) -> oidc_auth_sessions (FOR UPDATE)`.
    pub async fn query_client_oidc_session(
        &self,
        code_hash: &str,
        peer_id: Option<&str>,
        device_uuid: Option<&[u8]>,
        new_client_token_hash: &str,
        token_expires_at: OffsetDateTime,
        actor_ip: Option<&str>,
    ) -> Result<ClientOidcQueryOutcome, StoreError> {
        let now = OffsetDateTime::now_utc();
        let new_tok_id = Uuid::now_v7();

        type QuickRow = (Uuid, String, Option<Uuid>, Option<String>, OffsetDateTime);
        let quick: Option<QuickRow> = sqlx::query_as(
            "SELECT provider_id, status, resolved_user_id, error_message, expires_at
             FROM oidc_auth_sessions
             WHERE code_hash = $1 AND flow_purpose = 'client_login'",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await?;

        let (hint_pid, hint_uid) = match quick {
            None => return Ok(ClientOidcQueryOutcome::Expired),
            Some((_, st, _, _, exp)) if st == "pending" && exp > now => {
                return Ok(ClientOidcQueryOutcome::Pending);
            }
            Some((_, st, _, _, exp)) if st == "pending" && exp <= now => {
                return Ok(ClientOidcQueryOutcome::Expired);
            }
            Some((_, st, _, err_msg, _)) if st == "failed" => {
                return Ok(ClientOidcQueryOutcome::Failed(
                    err_msg.unwrap_or_else(|| "OIDC authentication failed".to_owned()),
                ));
            }
            Some((_, st, _, _, _)) if st == "consumed" => {
                return Ok(ClientOidcQueryOutcome::AlreadyConsumed);
            }
            Some((pid, _, uid, _, _)) => (pid, uid),
        };

        let mut tx = self.pool.begin().await?;
        // L1: Lock oidc_providers FOR KEY SHARE
        let prov: Option<(bool,)> =
            sqlx::query_as("SELECT is_enabled FROM oidc_providers WHERE id = $1 FOR KEY SHARE")
                .bind(hint_pid)
                .fetch_optional(&mut *tx)
                .await?;
        // L2: Lock resolved user FOR KEY SHARE (if present)
        if let Some(u) = hint_uid {
            let _: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM users WHERE id = $1 FOR KEY SHARE")
                    .bind(u)
                    .fetch_optional(&mut *tx)
                    .await?;
        }

        let row = sqlx::query(
            "SELECT provider_id, peer_id, device_uuid, device_info_json, status,
                    resolved_user_id, resolved_identity_id, resolved_expected_token_version,
                    error_message, expires_at
             FROM oidc_auth_sessions
             WHERE code_hash = $1 AND flow_purpose = 'client_login'
             FOR UPDATE",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(r) = row else {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Expired);
        };
        let status: String = r.try_get("status")?;
        let sess_exp: OffsetDateTime = r.try_get("expires_at")?;
        // R03: Re-sample current time AFTER acquiring the `FOR UPDATE` row lock on claim.
        let lock_now = OffsetDateTime::now_utc();
        if status == "pending" {
            tx.rollback().await?;
            return if sess_exp > lock_now {
                Ok(ClientOidcQueryOutcome::Pending)
            } else {
                Ok(ClientOidcQueryOutcome::Expired)
            };
        }
        if status == "consumed" {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::AlreadyConsumed);
        }
        if status == "failed" {
            let msg: Option<String> = r.try_get("error_message")?;
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                msg.unwrap_or_else(|| "OIDC authentication failed".to_owned()),
            ));
        }
        if sess_exp <= lock_now {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                 WHERE code_hash = $1 AND status = 'authorized'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(ClientOidcQueryOutcome::Expired);
        }

        let bound_peer: Option<String> = r.try_get("peer_id")?;
        let bound_uuid: Option<Vec<u8>> = r.try_get("device_uuid")?;
        let device_info_val: Option<serde_json::Value> = r.try_get("device_info_json")?;
        if let Some(ref bp) = bound_peer
            && peer_id != Some(bp.as_str())
        {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "device peer_id mismatch for OIDC session".to_owned(),
            ));
        }
        if let Some(ref bu) = bound_uuid
            && device_uuid != Some(bu.as_slice())
        {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "device UUID mismatch for OIDC session".to_owned(),
            ));
        }

        let provider_id: Uuid = r.try_get("provider_id")?;
        let resolved_uid: Option<Uuid> = r.try_get("resolved_user_id")?;
        let resolved_iid: Option<Uuid> = r.try_get("resolved_identity_id")?;
        let resolved_tv: Option<i64> = r.try_get("resolved_expected_token_version")?;
        let (Some(uid), Some(iid), Some(exp_tv)) = (resolved_uid, resolved_iid, resolved_tv) else {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "OIDC session missing resolved identity".to_owned(),
            ));
        };

        let ident: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM user_identities WHERE id = $1 AND user_id = $2 AND provider_id = $3",
        )
        .bind(iid)
        .bind(uid)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        let u_row: Option<PgAdminUserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = $1 FOR NO KEY UPDATE"
        )))
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(u_row) = u_row else {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "account no longer exists".to_owned(),
            ));
        };
        let user: User = u_row.into();

        if !matches!(prov, Some((true,)))
            || ident.is_none()
            || !user.is_active
            || user.token_version != exp_tv
        {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'provider or account invalidated'
                 WHERE code_hash = $1 AND status = 'authorized'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "OIDC provider or user account is no longer active".to_owned(),
            ));
        }

        let cas = sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'consumed', consumed_at = $1
             WHERE code_hash = $2 AND status = 'authorized'",
        )
        .bind(now)
        .bind(code_hash)
        .execute(&mut *tx)
        .await?;
        if cas.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::AlreadyConsumed);
        }

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, auth_method, oidc_identity_id,
                peer_id, device_uuid, device_info_json, created_ip, last_used_at,
                expires_at, created_at
             ) VALUES ($1, $2, $3, 'client', 'oidc', $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(new_tok_id)
        .bind(uid)
        .bind(new_client_token_hash)
        .bind(iid)
        .bind(bound_peer.as_deref().or(peer_id))
        .bind(bound_uuid.as_deref().or(device_uuid))
        .bind(&device_info_val)
        .bind(actor_ip)
        .bind(now)
        .bind(token_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE oidc_auth_sessions SET resolved_token_id = $1 WHERE code_hash = $2")
            .bind(new_tok_id)
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;

        // P2-13: Record client OIDC login timestamp on `users.last_login_at`.
        sqlx::query(
            "UPDATE users SET last_login_at = $1, updated_at = GREATEST(updated_at, $2) WHERE id = $3",
        )
        .bind(now)
        .bind(now)
        .bind(uid)
        .execute(&mut *tx)
        .await?;

        let meta = serde_json::json!({
            "provider_id": provider_id.to_string(),
            "identity_id": iid.to_string()
        })
        .to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "auth.oidc_client_login",
                actor_user_id: Some(&user.id),
                actor_username: Some(&user.username),
                actor_ip,
                target_type: Some("user"),
                target_id: Some(&user.id),
                metadata_json: Some(&meta),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(ClientOidcQueryOutcome::Authenticated(Box::new(user)))
    }

    /// Strict 8-level lock order (P1-13): `L0.5 refresh_family (advisory) -> L1 oidc_providers
    /// (FOR KEY SHARE) -> L2 users (FOR UPDATE)`.
    pub async fn complete_oidc_account_link(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        received_refresh_token_hash: &str,
        actor_ip: Option<&str>,
    ) -> Result<UserIdentityRecord, StoreError> {
        let pid = parse_uuid(provider_id, "provider_id")?;
        let now = OffsetDateTime::now_utc();

        let hint: Option<(Option<Uuid>, Option<String>)> = sqlx::query_as(
            "SELECT link_user_id, link_refresh_family_id FROM oidc_auth_sessions
             WHERE code_hash = $1 AND provider_id = $2 AND status = 'pending' AND flow_purpose = 'account_link'",
        )
        .bind(code_hash)
        .bind(pid)
        .fetch_optional(&self.pool)
        .await?;
        let Some((Some(hint_uid), Some(hint_fam))) = hint else {
            return Err(StoreError::Forbidden(
                "OIDC link session not found or already used".to_owned(),
            ));
        };

        let mut tx = self.pool.begin().await?;
        // L0.5: Serialize against concurrent refresh rotation/logout on the linking session family
        // BEFORE acquiring L1 oidc_providers or L2 users row locks (P1-13).
        Self::lock_refresh_family_tx(&mut tx, &hint_fam).await?;
        // L1: oidc_providers FOR KEY SHARE
        let prov: Option<(String, bool)> = sqlx::query_as(
            "SELECT name, is_enabled FROM oidc_providers WHERE id = $1 FOR KEY SHARE",
        )
        .bind(pid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((provider_name, is_enabled)) = prov else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
        };
        if !is_enabled {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "OIDC provider is disabled".to_owned(),
            ));
        }

        // L2: users FOR UPDATE
        let u_state: Option<(String, bool, i64)> = sqlx::query_as(
            "SELECT username, is_active, token_version FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(hint_uid)
        .fetch_optional(&mut *tx)
        .await?;

        type PgLinkSessRow = (Option<Uuid>, Option<i64>, Option<String>, OffsetDateTime);
        let sess: Option<PgLinkSessRow> = sqlx::query_as(
            "SELECT link_user_id, link_expected_token_version, link_refresh_family_id, expires_at
             FROM oidc_auth_sessions
             WHERE code_hash = $1 AND provider_id = $2 AND status = 'pending' AND flow_purpose = 'account_link'
             FOR UPDATE",
        )
        .bind(code_hash)
        .bind(pid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((Some(link_uid), Some(link_tv), Some(link_fam), exp_at)) = sess else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "OIDC link session not found or already used".to_owned(),
            ));
        };
        // R03: Re-sample current time AFTER acquiring the `FOR UPDATE` row lock.
        let lock_now = OffsetDateTime::now_utc();
        if exp_at <= lock_now {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'link session expired'
                 WHERE code_hash = $1 AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "OIDC link session expired".to_owned(),
            ));
        }

        let active_cookie: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM access_tokens
             WHERE token_hash = $1 AND scope = 'admin_refresh'
               AND user_id = $2 AND family_id = $3
               AND revoked_at IS NULL AND replaced_by_id IS NULL AND expires_at > $4",
        )
        .bind(received_refresh_token_hash)
        .bind(link_uid)
        .bind(&link_fam)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if active_cookie.is_none() {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session changed or signed out'
                 WHERE code_hash = $1 AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "browser session changed or signed out during OIDC account linking".to_owned(),
            ));
        }

        let Some((username, is_active, cur_tv)) = u_state else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        if !is_active || cur_tv != link_tv {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account credentials or status changed during OIDC linking".to_owned(),
            ));
        }

        let existing_ident: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT id, user_id FROM user_identities WHERE provider_id = $1 AND subject = $2",
        )
        .bind(pid)
        .bind(&claims.sub)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((_id, owner_uid)) = existing_ident {
            tx.rollback().await?;
            if owner_uid == link_uid {
                return Err(StoreError::Conflict(
                    "this OIDC identity is already linked to your account".to_owned(),
                ));
            }
            return Err(StoreError::Conflict(
                "this OIDC identity is already linked to another account".to_owned(),
            ));
        }

        let new_id = Uuid::now_v7();
        let new_id_str = new_id.to_string();
        let link_uid_str = link_uid.to_string();
        let ident_email = if claims.email_verified {
            claims.email.clone()
        } else {
            None
        };
        let ins = sqlx::query(
            "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(new_id)
        .bind(link_uid)
        .bind(pid)
        .bind(&claims.sub)
        .bind(&ident_email)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = ins {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "this OIDC identity is already linked".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'consumed', resolved_user_id = $1, resolved_identity_id = $2, consumed_at = $3
             WHERE code_hash = $4 AND status = 'pending'",
        )
        .bind(link_uid)
        .bind(new_id)
        .bind(now)
        .bind(code_hash)
        .execute(&mut *tx)
        .await?;

        let meta = serde_json::json!({ "provider_id": provider_id, "identity_id": new_id_str })
            .to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.oidc_identity_linked",
                actor_user_id: Some(&link_uid_str),
                actor_username: Some(&username),
                actor_ip,
                target_type: Some("user_identity"),
                target_id: Some(&new_id_str),
                metadata_json: Some(&meta),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(UserIdentityRecord {
            id: new_id_str,
            user_id: link_uid_str,
            provider_id: provider_id.to_owned(),
            provider_name,
            subject: claims.sub.clone(),
            email: ident_email,
            created_at: now,
        })
    }
}

async fn ensure_signable_admin_remains_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider_id: Uuid,
) -> Result<(), StoreError> {
    let (remaining,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT u.id)
         FROM users u
         WHERE u.role = 'admin' AND u.is_active = TRUE
           AND (
               u.password_hash IS NOT NULL
               OR EXISTS (
                   SELECT 1 FROM user_identities ui
                   INNER JOIN oidc_providers p ON p.id = ui.provider_id
                   WHERE ui.user_id = u.id AND p.id != $1 AND p.is_enabled = TRUE
               )
           )",
    )
    .bind(provider_id)
    .fetch_one(&mut **tx)
    .await?;
    if remaining == 0 {
        return Err(StoreError::Conflict(
            "cannot disable or delete the OIDC provider for the last signable administrator"
                .to_owned(),
        ));
    }
    Ok(())
}

async fn revoke_provider_tokens_and_sessions_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider_id: Uuid,
    now: OffsetDateTime,
) -> Result<Vec<(String, String)>, StoreError> {
    let affected: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT user_id, id FROM user_identities WHERE provider_id = $1")
            .bind(provider_id)
            .fetch_all(&mut **tx)
            .await?;

    sqlx::query(
        "WITH doomed AS (
             SELECT id
             FROM access_tokens
             WHERE revoked_at IS NULL
               AND oidc_identity_id IN (SELECT id FROM user_identities WHERE provider_id = $2)
             ORDER BY id ASC
             FOR NO KEY UPDATE
         )
         UPDATE access_tokens t
         SET revoked_at = $1
         FROM doomed d
         WHERE t.id = d.id",
    )
    .bind(now)
    .bind(provider_id)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE oidc_auth_sessions
         SET status = 'failed', error_message = 'OIDC provider disabled or removed'
         WHERE provider_id = $1 AND status IN ('pending', 'authorized')",
    )
    .bind(provider_id)
    .execute(&mut **tx)
    .await?;

    Ok(affected
        .into_iter()
        .map(|(u, i)| (u.to_string(), i.to_string()))
        .collect())
}

async fn resolve_or_jit_oidc_user_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider_id: Uuid,
    claims: &VerifiedIdTokenClaims,
    actor_ip: Option<&str>,
    now: OffsetDateTime,
) -> Result<(User, Uuid), StoreError> {
    // L1: oidc_providers FOR KEY SHARE
    let prov: Option<(bool, bool)> = sqlx::query_as(
        "SELECT is_enabled, auto_register FROM oidc_providers WHERE id = $1 FOR KEY SHARE",
    )
    .bind(provider_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((is_enabled, auto_register)) = prov else {
        return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
    };
    if !is_enabled {
        return Err(StoreError::Forbidden(
            "OIDC provider is disabled".to_owned(),
        ));
    }

    let existing: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, user_id FROM user_identities WHERE provider_id = $1 AND subject = $2",
    )
    .bind(provider_id)
    .bind(&claims.sub)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some((ident_id, uid)) = existing {
        // L2: users FOR UPDATE
        let u_row: Option<PgAdminUserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = $1 FOR UPDATE"
        )))
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(u_row) = u_row else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        let user: User = u_row.into();
        if !user.is_active {
            return Err(StoreError::Forbidden("user account is disabled".to_owned()));
        }
        if claims.email_verified
            && let Some(ref e) = claims.email
        {
            sqlx::query("UPDATE user_identities SET email = $1 WHERE id = $2")
                .bind(e)
                .bind(ident_id)
                .execute(&mut **tx)
                .await?;
        }
        return Ok((user, ident_id));
    }

    if !auto_register {
        return Err(StoreError::Forbidden(
            "no CinderDesk account is linked to this OIDC identity and auto-registration is disabled"
                .to_owned(),
        ));
    }

    let verified_email = if claims.email_verified {
        claims.email.clone()
    } else {
        None
    };
    let verified_email_norm = verified_email.as_deref().map(normalize_identifier);
    if let Some(ref en) = verified_email_norm {
        let clash: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE email_norm = $1")
            .bind(en)
            .fetch_optional(&mut **tx)
            .await?;
        if clash.is_some() {
            return Err(StoreError::Conflict(
                "an existing account already uses this email; sign in and link OIDC from Account settings"
                    .to_owned(),
            ));
        }
    }

    let base = sanitize_jit_username_base(claims);
    let mut username = base.clone();
    for attempt in 0..16 {
        let norm = normalize_identifier(&username);
        let taken: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM users WHERE username_norm = $1")
                .bind(&norm)
                .fetch_optional(&mut **tx)
                .await?;
        if taken.is_none() {
            break;
        }
        // F12: Use 32 bits of CSPRNG random hex (not UUIDv7 high timestamp bits!) so concurrent
        // or rapid JIT username collisions resolve cleanly on the first retry.
        let rand_hex = cinder_core::hash_token_sha256(&cinder_core::generate_opaque_token());
        let suffix = &rand_hex[..8];
        username = format!("{}_{}", &base[..base.len().min(32)], suffix);
        if attempt == 15 {
            return Err(StoreError::Conflict(
                "unable to allocate unique username for JIT OIDC user".to_owned(),
            ));
        }
    }
    let username_norm = normalize_identifier(&username);
    let new_uid = Uuid::now_v7();
    let new_uid_str = new_uid.to_string();
    let new_ident_id = Uuid::now_v7();
    let display_name = claims.name.clone();

    let ins_user = sqlx::query(
        "INSERT INTO users (
            id, username, username_norm, email, email_norm, display_name, password_hash,
            role, is_active, totp_enabled, must_change_password, token_version,
            created_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, NULL, 'user', TRUE, FALSE, FALSE, 1, $7, $8)",
    )
    .bind(new_uid)
    .bind(&username)
    .bind(&username_norm)
    .bind(&verified_email)
    .bind(&verified_email_norm)
    .bind(&display_name)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await;
    if let Err(err) = ins_user {
        if is_pg_unique_violation(&err) {
            return Err(StoreError::Conflict("__retry_jit_race__".to_owned()));
        }
        return Err(StoreError::Sqlx(err));
    }

    let ins_ident = sqlx::query(
        "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(new_ident_id)
    .bind(new_uid)
    .bind(provider_id)
    .bind(&claims.sub)
    .bind(&verified_email)
    .bind(now)
    .execute(&mut **tx)
    .await;
    if let Err(err) = ins_ident {
        if is_pg_unique_violation(&err) {
            return Err(StoreError::Conflict("__retry_jit_race__".to_owned()));
        }
        return Err(StoreError::Sqlx(err));
    }

    let meta = serde_json::json!({
        "provider_id": provider_id.to_string(),
        "subject": claims.sub
    })
    .to_string();
    PgStore::insert_security_audit_tx(
        tx,
        SecurityAuditInput {
            event_type: "user.oidc_jit_created",
            actor_user_id: Some(&new_uid_str),
            actor_username: Some(&username),
            actor_ip,
            target_type: Some("user"),
            target_id: Some(&new_uid_str),
            metadata_json: Some(&meta),
        },
    )
    .await?;

    let created_row: PgAdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SQL_USER_COLS} FROM users WHERE id = $1"
    )))
    .bind(new_uid)
    .fetch_one(&mut **tx)
    .await?;
    let user: User = created_row.into();
    user.validate_rfc3339_timestamps()?;
    Ok((user, new_ident_id))
}
