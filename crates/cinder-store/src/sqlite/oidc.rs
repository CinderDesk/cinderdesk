use crate::error::StoreError;
use crate::models::{
    ClientOidcQueryOutcome, CreateOidcAuthSessionInput, CreateOidcProviderInput,
    OidcAuthSessionRecord, OidcProviderRecord, OidcProviderRevocationResult,
    OidcProviderWithSecret, RefreshCookieLinkInfo, RotatedAdminSession, SecurityAuditInput,
    UpdateOidcProviderInput, User, UserIdentityRecord,
};
use crate::sqlite::admin::AdminUserRow;
use crate::sqlite::{SqliteStore, dt_to_ms, is_unique_violation, now_ms, try_ms_to_dt};
use cinder_core::{VerifiedIdTokenClaims, normalize_identifier, validate_username};
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use time::OffsetDateTime;
use uuid::Uuid;

const SQL_USER_COLS: &str = "id, username, email, display_name, password_hash, role, is_active,
     totp_enabled, must_change_password, password_changed_at, totp_last_used_step,
     mfa_failed_attempts, mfa_locked_until, token_version, note, last_login_at,
     created_at, updated_at";

#[derive(Debug)]
struct OidcProviderRow {
    id: String,
    name: String,
    issuer_url: String,
    client_id: String,
    client_secret_enc: String,
    token_endpoint_auth_method: Option<String>,
    scopes: Option<String>,
    auto_register: i64,
    is_enabled: i64,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for OidcProviderRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl TryFrom<OidcProviderRow> for OidcProviderRecord {
    type Error = StoreError;
    fn try_from(r: OidcProviderRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            name: r.name,
            issuer_url: r.issuer_url,
            client_id: r.client_id,
            has_client_secret: !r.client_secret_enc.is_empty(),
            token_endpoint_auth_method: r.token_endpoint_auth_method,
            scopes: r.scopes,
            auto_register: r.auto_register != 0,
            is_enabled: r.is_enabled != 0,
            created_at: try_ms_to_dt(r.created_at, "oidc_providers.created_at")?,
            updated_at: try_ms_to_dt(r.updated_at, "oidc_providers.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct UserIdentityRow {
    id: String,
    user_id: String,
    provider_id: String,
    provider_name: String,
    subject: String,
    email: Option<String>,
    created_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for UserIdentityRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

pub(crate) fn sanitize_jit_username_base(claims: &VerifiedIdTokenClaims) -> String {
    let raw = claims
        .preferred_username
        .as_deref()
        .or_else(|| {
            claims
                .email
                .as_deref()
                .and_then(|e| e.split('@').next())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("oidc_user");
    let mut cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(40)
        .collect();
    if cleaned.len() < 2 || validate_username(&cleaned).is_err() {
        cleaned = "oidc_user".to_owned();
    }
    cleaned
}

impl SqliteStore {
    // -----------------------------------------------------------------------
    // OIDC Provider CRUD & Provider-Wide Revocation
    // -----------------------------------------------------------------------

    pub async fn list_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>, StoreError> {
        let rows: Vec<OidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers
             ORDER BY name ASC, id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    pub async fn list_enabled_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>, StoreError> {
        let rows: Vec<OidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers
             WHERE is_enabled = 1
             ORDER BY name ASC, id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    pub async fn get_oidc_provider_with_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<OidcProviderWithSecret>, StoreError> {
        let row: Option<OidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers WHERE id = ?",
        )
        .bind(provider_id)
        .fetch_optional(&self.read_pool)
        .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let secret = if r.client_secret_enc.is_empty() {
            String::new()
        } else {
            let pt = self.envelope.decrypt(
                "oidc_providers",
                &r.id,
                "client_secret_enc",
                &r.client_secret_enc,
            )?;
            String::from_utf8(pt.to_vec())
                .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 client_secret: {e}")))?
        };
        Ok(Some(OidcProviderWithSecret {
            provider: r.try_into()?,
            client_secret: secret,
        }))
    }

    pub async fn get_enabled_oidc_provider_by_name(
        &self,
        name: &str,
    ) -> Result<Option<OidcProviderWithSecret>, StoreError> {
        let row: Option<OidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers WHERE name = ? AND is_enabled = 1",
        )
        .bind(name.trim())
        .fetch_optional(&self.read_pool)
        .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let secret = if r.client_secret_enc.is_empty() {
            String::new()
        } else {
            let pt = self.envelope.decrypt(
                "oidc_providers",
                &r.id,
                "client_secret_enc",
                &r.client_secret_enc,
            )?;
            String::from_utf8(pt.to_vec())
                .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 client_secret: {e}")))?
        };
        Ok(Some(OidcProviderWithSecret {
            provider: r.try_into()?,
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
        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        let secret_enc = if input.client_secret.is_empty() {
            String::new()
        } else {
            self.envelope.encrypt(
                "oidc_providers",
                &id,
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

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO oidc_providers (
                id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                scopes, auto_register, is_enabled, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(input.issuer_url.trim())
        .bind(client_id)
        .bind(&secret_enc)
        .bind(&auth_method)
        .bind(&clean_scopes)
        .bind(i64::from(input.auto_register))
        .bind(i64::from(input.is_enabled))
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "OIDC provider name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&id);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(OidcProviderRecord {
            id,
            name: name.to_owned(),
            issuer_url: input.issuer_url.trim().to_owned(),
            client_id: client_id.to_owned(),
            has_client_secret: !secret_enc.is_empty(),
            token_endpoint_auth_method: auth_method,
            scopes: clean_scopes,
            auto_register: input.auto_register,
            is_enabled: input.is_enabled,
            created_at: try_ms_to_dt(now, "oidc_providers.created_at")?,
            updated_at: try_ms_to_dt(now, "oidc_providers.updated_at")?,
        })
    }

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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        let cur: Option<OidcProviderRow> = sqlx::query_as(
            "SELECT id, name, issuer_url, client_id, client_secret_enc, token_endpoint_auth_method,
                    scopes, auto_register, is_enabled, created_at, updated_at
             FROM oidc_providers WHERE id = ?",
        )
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(cur) = cur else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
        };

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
                        &cur.id,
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
        let next_auto_register = input.auto_register.unwrap_or(cur.auto_register != 0);
        let next_enabled = input.is_enabled.unwrap_or(cur.is_enabled != 0);
        let disabling = cur.is_enabled != 0 && !next_enabled;

        let mut revoked_identities = Vec::new();
        if disabling {
            ensure_signable_admin_remains_sqlite(&mut tx, &cur.id).await?;
            revoked_identities =
                revoke_provider_tokens_and_sessions_sqlite(&mut tx, &cur.id, now).await?;
        }

        let res = sqlx::query(
            "UPDATE oidc_providers
             SET name = ?, client_id = ?, client_secret_enc = ?,
                 token_endpoint_auth_method = ?, scopes = ?,
                 auto_register = ?, is_enabled = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&next_name)
        .bind(&next_client_id)
        .bind(&next_secret_enc)
        .bind(&next_auth_method)
        .bind(&next_scopes)
        .bind(i64::from(next_auto_register))
        .bind(i64::from(next_enabled))
        .bind(now)
        .bind(&cur.id)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_unique_violation(&err) {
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
                id: cur.id,
                name: next_name,
                issuer_url: cur.issuer_url,
                client_id: next_client_id,
                has_client_secret: !next_secret_enc.is_empty(),
                token_endpoint_auth_method: next_auth_method,
                scopes: next_scopes,
                auto_register: next_auto_register,
                is_enabled: next_enabled,
                created_at: try_ms_to_dt(cur.created_at, "oidc_providers.created_at")?,
                updated_at: try_ms_to_dt(now, "oidc_providers.updated_at")?,
            },
            OidcProviderRevocationResult { revoked_identities },
        ))
    }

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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        let exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM oidc_providers WHERE id = ?")
                .bind(provider_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((pid,)) = exists else {
            tx.rollback().await?;
            return Ok((
                false,
                OidcProviderRevocationResult {
                    revoked_identities: Vec::new(),
                },
            ));
        };

        ensure_signable_admin_remains_sqlite(&mut tx, &pid).await?;
        // Revoke ALL active tokens BEFORE deleting provider (cascading user_identities -> SET NULL)
        let revoked_identities =
            revoke_provider_tokens_and_sessions_sqlite(&mut tx, &pid, now).await?;

        sqlx::query("DELETE FROM oidc_providers WHERE id = ?")
            .bind(&pid)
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
        let rows: Vec<UserIdentityRow> = sqlx::query_as(
            "SELECT ui.id, ui.user_id, ui.provider_id, p.name AS provider_name,
                    ui.subject, ui.email, ui.created_at
             FROM user_identities ui
             INNER JOIN oidc_providers p ON p.id = ui.provider_id
             WHERE ui.user_id = ?
             ORDER BY p.name ASC, ui.created_at ASC",
        )
        .bind(user_id)
        .fetch_all(&self.read_pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(UserIdentityRecord {
                    id: r.id,
                    user_id: r.user_id,
                    provider_id: r.provider_id,
                    provider_name: r.provider_name,
                    subject: r.subject,
                    email: r.email,
                    created_at: try_ms_to_dt(r.created_at, "user_identities.created_at")?,
                })
            })
            .collect()
    }

    /// Unlinks a single OIDC identity, revoking ONLY tokens & sessions bound to that exact
    /// `identity_id` (leaving password sessions & other OIDC provider sessions untouched).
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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        let u_row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT password_hash FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((pw_hash,)) = u_row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };

        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM user_identities WHERE id = ? AND user_id = ?")
                .bind(identity_id)
                .bind(user_id)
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
                 WHERE ui.user_id = ? AND ui.id != ? AND p.is_enabled = 1",
            )
            .bind(user_id)
            .bind(identity_id)
            .fetch_one(&mut *tx)
            .await?;
            if other_enabled == 0 {
                tx.rollback().await?;
                return Err(StoreError::Conflict(
                    "cannot unlink your only active sign-in method".to_owned(),
                ));
            }
        }

        // Revoke tokens bound strictly to this identity BEFORE deleting the row
        sqlx::query(
            "UPDATE access_tokens SET revoked_at = ?
             WHERE user_id = ? AND oidc_identity_id = ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(user_id)
        .bind(identity_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'failed', error_message = 'OIDC identity unlinked'
             WHERE resolved_identity_id = ? AND status IN ('pending', 'authorized')",
        )
        .bind(identity_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM user_identities WHERE id = ? AND user_id = ?")
            .bind(identity_id)
            .bind(user_id)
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
        let now = now_ms();
        type RowT = (
            String,
            Option<String>,
            String,
            Option<String>,
            Option<i64>,
            i64,
        );
        let row: Option<RowT> = sqlx::query_as(
            "SELECT user_id, family_id, auth_method, oidc_identity_id,
                    family_authenticated_at, created_at
             FROM access_tokens
             WHERE token_hash = ? AND scope = 'admin_refresh'
               AND revoked_at IS NULL AND replaced_by_id IS NULL AND expires_at > ?",
        )
        .bind(refresh_token_hash)
        .bind(now)
        .fetch_optional(&self.read_pool)
        .await?;

        let Some((uid, fam, auth_method, oid, fam_auth, created_at)) = row else {
            return Ok(None);
        };
        if uid != expected_user_id {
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
            user_id: uid,
            family_id,
            auth_method,
            oidc_identity_id: oid,
            family_authenticated_at: try_ms_to_dt(
                fam_auth.unwrap_or(created_at),
                "access_tokens.family_authenticated_at",
            )?,
        }))
    }

    pub async fn create_oidc_auth_session(
        &self,
        input: CreateOidcAuthSessionInput,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        let exp_ms = dt_to_ms(input.expires_at);
        let pkce_enc = self.envelope.encrypt(
            "oidc_auth_sessions",
            &input.code_hash,
            "pkce_verifier_enc",
            input.pkce_verifier_plain.as_bytes(),
        )?;

        let mut tx = self.begin_write().await?;
        let prov: Option<(i64,)> =
            sqlx::query_as("SELECT is_enabled FROM oidc_providers WHERE id = ?")
                .bind(&input.provider_id)
                .fetch_optional(&mut *tx)
                .await?;
        if !matches!(prov, Some((1,))) {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "enabled OIDC provider {}",
                input.provider_id
            )));
        }

        let peer_id = crate::models::validate_opt_peer_id(input.peer_id.as_deref())?;
        let device_info_json =
            crate::models::encode_audit_json_sqlite(input.device_info_json.as_deref());
        sqlx::query(
            "INSERT INTO oidc_auth_sessions (
                code_hash, provider_id, state, nonce, pkce_verifier_enc,
                peer_id, device_uuid, device_info_json,
                flow_purpose, browser_nonce_hash,
                link_user_id, link_expected_token_version, link_refresh_family_id,
                status, expires_at, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
        )
        .bind(&input.code_hash)
        .bind(&input.provider_id)
        .bind(&input.state)
        .bind(&input.nonce)
        .bind(&pkce_enc)
        .bind(peer_id)
        .bind(&input.device_uuid)
        .bind(&device_info_json)
        .bind(&input.flow_purpose)
        .bind(&input.browser_nonce_hash)
        .bind(&input.link_user_id)
        .bind(input.link_expected_token_version)
        .bind(&input.link_refresh_family_id)
        .bind(exp_ms)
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
                    flow_purpose, browser_nonce_hash, peer_id, device_uuid, device_info_json,
                    link_user_id, link_expected_token_version, link_refresh_family_id,
                    status, error_message, expires_at
             FROM oidc_auth_sessions
             WHERE state = ? AND status = 'pending'",
        )
        .bind(state)
        .fetch_optional(&self.read_pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        let flow_purpose: String = r.try_get("flow_purpose")?;
        if !allowed_purposes.contains(&flow_purpose.as_str()) {
            return Ok(None);
        }
        let code_hash: String = r.try_get("code_hash")?;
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
        let expires_ms: i64 = r.try_get("expires_at")?;
        Ok(Some(OidcAuthSessionRecord {
            code_hash,
            provider_id: r.try_get("provider_id")?,
            state: r.try_get("state")?,
            nonce: r.try_get("nonce")?,
            pkce_verifier_plain: pkce_plain,
            flow_purpose,
            browser_nonce_hash: r.try_get("browser_nonce_hash")?,
            peer_id: r.try_get("peer_id")?,
            device_uuid: r.try_get("device_uuid")?,
            device_info_json: r.try_get("device_info_json")?,
            link_user_id: r.try_get("link_user_id")?,
            link_expected_token_version: r.try_get("link_expected_token_version")?,
            link_refresh_family_id: r.try_get("link_refresh_family_id")?,
            status: r.try_get("status")?,
            error_message: r.try_get("error_message")?,
            expires_at: try_ms_to_dt(expires_ms, "oidc_auth_sessions.expires_at")?,
        }))
    }

    pub async fn fail_oidc_session(&self, code_hash: &str, reason: &str) -> Result<(), StoreError> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'failed', error_message = ?
             WHERE code_hash = ? AND status = 'pending'",
        )
        .bind(reason)
        .bind(code_hash)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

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
        let new_exp_ms = dt_to_ms(new_refresh_expires_at);
        let new_tok_id = Uuid::now_v7().to_string();
        let new_family_id = Uuid::now_v7().to_string();

        let mut tx = self.begin_write().await?;
        // R03: Sample current time AFTER acquiring the SQLite write transaction lock so
        // sessions expiring while waiting on the writer lock are rejected cleanly.
        let now_dt = OffsetDateTime::now_utc();
        let now = dt_to_ms(now_dt);

        let sess: Option<(i64,)> = sqlx::query_as(
            "SELECT expires_at FROM oidc_auth_sessions
             WHERE code_hash = ? AND provider_id = ? AND status = 'pending' AND flow_purpose = 'web_login'",
        )
        .bind(code_hash)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((exp_ms,)) = sess else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "OIDC web login session not found or already consumed".to_owned(),
            ));
        };
        if exp_ms <= now {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                 WHERE code_hash = ? AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "OIDC login session expired".to_owned(),
            ));
        }

        let (user, identity_id) =
            resolve_or_jit_oidc_user_sqlite(&mut tx, provider_id, claims, actor_ip, now).await?;

        let cas = sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'consumed', resolved_user_id = ?, resolved_identity_id = ?,
                 resolved_expected_token_version = ?, consumed_at = ?
             WHERE code_hash = ? AND status = 'pending' AND flow_purpose = 'web_login'",
        )
        .bind(&user.id)
        .bind(&identity_id)
        .bind(user.token_version)
        .bind(now)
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
             ) VALUES (?, ?, ?, 'admin_refresh', ?, 'oidc', ?, ?, ?, ?, ?, ?)",
        )
        .bind(&new_tok_id)
        .bind(&user.id)
        .bind(new_refresh_token_hash)
        .bind(&new_family_id)
        .bind(&identity_id)
        .bind(now)
        .bind(actor_ip)
        .bind(now)
        .bind(new_exp_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE users SET last_login_at = ?, updated_at = MAX(updated_at, ?) WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;

        let meta = serde_json::json!({ "provider_id": provider_id, "identity_id": identity_id })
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

        // F10 + Reaudit #02: Atomically revoke any prior browser refresh family inside the same
        // committing transaction and report revoked families so active WebClient sessions terminate.
        let mut revoked_prev_families = None;
        if let Some(prev_hash) = prev_refresh_token_hash
            && prev_hash != new_refresh_token_hash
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
        Ok(RotatedAdminSession {
            user,
            auth_method: "oidc".to_owned(),
            oidc_identity_id: Some(identity_id),
            family_id: new_family_id,
            family_authenticated_at: now_dt,
            revoked_prev_families,
        })
    }

    pub async fn authorize_client_oidc_session(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        actor_ip: Option<&str>,
    ) -> Result<User, StoreError> {
        let mut tx = self.begin_write().await?;
        // R03: Sample current time AFTER acquiring the SQLite write transaction lock.
        let now = now_ms();

        let sess: Option<(i64,)> = sqlx::query_as(
            "SELECT expires_at FROM oidc_auth_sessions
             WHERE code_hash = ? AND provider_id = ? AND status = 'pending' AND flow_purpose = 'client_login'",
        )
        .bind(code_hash)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((exp_ms,)) = sess else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "OIDC client login session not found or already processed".to_owned(),
            ));
        };
        if exp_ms <= now {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                 WHERE code_hash = ? AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "OIDC login session expired".to_owned(),
            ));
        }

        let (user, identity_id) =
            resolve_or_jit_oidc_user_sqlite(&mut tx, provider_id, claims, actor_ip, now).await?;

        let cas = sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'authorized', resolved_user_id = ?, resolved_identity_id = ?,
                 resolved_expected_token_version = ?
             WHERE code_hash = ? AND status = 'pending' AND flow_purpose = 'client_login'",
        )
        .bind(&user.id)
        .bind(&identity_id)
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
        Ok(user)
    }

    pub async fn query_client_oidc_session(
        &self,
        code_hash: &str,
        peer_id: Option<&str>,
        device_uuid: Option<&[u8]>,
        new_client_token_hash: &str,
        token_expires_at: OffsetDateTime,
        actor_ip: Option<&str>,
    ) -> Result<ClientOidcQueryOutcome, StoreError> {
        let now = now_ms();
        let exp_ms = dt_to_ms(token_expires_at);
        let new_tok_id = Uuid::now_v7().to_string();

        // Quick read check for pending / missing / terminal states without blocking writer
        let quick: Option<(String, Option<String>, i64)> = sqlx::query_as(
            "SELECT status, error_message, expires_at
             FROM oidc_auth_sessions
             WHERE code_hash = ? AND flow_purpose = 'client_login'",
        )
        .bind(code_hash)
        .fetch_optional(&self.read_pool)
        .await?;
        match quick {
            None => return Ok(ClientOidcQueryOutcome::Expired),
            Some((st, _, exp)) if st == "pending" && exp > now => {
                return Ok(ClientOidcQueryOutcome::Pending);
            }
            Some((st, _, exp)) if st == "pending" && exp <= now => {
                return Ok(ClientOidcQueryOutcome::Expired);
            }
            Some((st, err_msg, _)) if st == "failed" => {
                return Ok(ClientOidcQueryOutcome::Failed(
                    err_msg.unwrap_or_else(|| "OIDC authentication failed".to_owned()),
                ));
            }
            Some((st, _, _)) if st == "consumed" => {
                return Ok(ClientOidcQueryOutcome::AlreadyConsumed);
            }
            Some(_) => {}
        }

        // Single atomic write tx for authorized -> consumed + access_tokens INSERT
        let mut tx = self.begin_write().await?;
        // R03: Re-sample current time AFTER acquiring the SQLite write lock before claim.
        let now = now_ms();
        let row = sqlx::query(
            "SELECT provider_id, peer_id, device_uuid, device_info_json, status,
                    resolved_user_id, resolved_identity_id, resolved_expected_token_version,
                    error_message, expires_at
             FROM oidc_auth_sessions
             WHERE code_hash = ? AND flow_purpose = 'client_login'",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(r) = row else {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Expired);
        };
        let status: String = r.try_get("status")?;
        let sess_exp: i64 = r.try_get("expires_at")?;
        if status == "pending" {
            tx.rollback().await?;
            return if sess_exp > now {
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
        if sess_exp <= now {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session expired'
                 WHERE code_hash = ? AND status = 'authorized'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(ClientOidcQueryOutcome::Expired);
        }

        let bound_peer: Option<String> = r.try_get("peer_id")?;
        let bound_uuid: Option<Vec<u8>> = r.try_get("device_uuid")?;
        let device_info_json: Option<String> = r.try_get("device_info_json")?;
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

        let provider_id: String = r.try_get("provider_id")?;
        let resolved_user_id: Option<String> = r.try_get("resolved_user_id")?;
        let resolved_identity_id: Option<String> = r.try_get("resolved_identity_id")?;
        let resolved_tv: Option<i64> = r.try_get("resolved_expected_token_version")?;
        let (Some(uid), Some(iid), Some(exp_tv)) =
            (resolved_user_id, resolved_identity_id, resolved_tv)
        else {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "OIDC session missing resolved identity".to_owned(),
            ));
        };

        // Re-verify provider enabled, identity exists, user active & token_version matches
        let prov: Option<(i64,)> =
            sqlx::query_as("SELECT is_enabled FROM oidc_providers WHERE id = ?")
                .bind(&provider_id)
                .fetch_optional(&mut *tx)
                .await?;
        let ident: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM user_identities WHERE id = ? AND user_id = ? AND provider_id = ?",
        )
        .bind(&iid)
        .bind(&uid)
        .bind(&provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        let u_row: Option<AdminUserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
        )))
        .bind(&uid)
        .fetch_optional(&mut *tx)
        .await?;

        let user: Option<User> = u_row.map(TryInto::try_into).transpose()?;
        let Some(user) = user else {
            tx.rollback().await?;
            return Ok(ClientOidcQueryOutcome::Failed(
                "account no longer exists".to_owned(),
            ));
        };

        if !matches!(prov, Some((1,)))
            || ident.is_none()
            || !user.is_active
            || user.token_version != exp_tv
        {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'provider or account invalidated'
                 WHERE code_hash = ? AND status = 'authorized'",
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
             SET status = 'consumed', consumed_at = ?
             WHERE code_hash = ? AND status = 'authorized'",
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
             ) VALUES (?, ?, ?, 'client', 'oidc', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&new_tok_id)
        .bind(&user.id)
        .bind(new_client_token_hash)
        .bind(&iid)
        .bind(bound_peer.as_deref().or(peer_id))
        .bind(bound_uuid.as_deref().or(device_uuid))
        .bind(&device_info_json)
        .bind(actor_ip)
        .bind(now)
        .bind(exp_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE oidc_auth_sessions SET resolved_token_id = ? WHERE code_hash = ?")
            .bind(&new_tok_id)
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;

        // P2-13: Record client OIDC login timestamp on `users.last_login_at`.
        sqlx::query(
            "UPDATE users SET last_login_at = ?, updated_at = MAX(updated_at, ?) WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;

        let meta =
            serde_json::json!({ "provider_id": provider_id, "identity_id": iid }).to_string();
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

    pub async fn complete_oidc_account_link(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        received_refresh_token_hash: &str,
        actor_ip: Option<&str>,
    ) -> Result<UserIdentityRecord, StoreError> {
        let mut tx = self.begin_write().await?;
        // R03: Sample current time AFTER acquiring the SQLite write transaction lock.
        let now = now_ms();

        let prov: Option<(String, i64)> =
            sqlx::query_as("SELECT name, is_enabled FROM oidc_providers WHERE id = ?")
                .bind(provider_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((provider_name, is_enabled)) = prov else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
        };
        if is_enabled == 0 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "OIDC provider is disabled".to_owned(),
            ));
        }

        type LinkSessRow = (Option<String>, Option<i64>, Option<String>, i64);
        let sess: Option<LinkSessRow> = sqlx::query_as(
            "SELECT link_user_id, link_expected_token_version, link_refresh_family_id, expires_at
             FROM oidc_auth_sessions
             WHERE code_hash = ? AND provider_id = ? AND status = 'pending' AND flow_purpose = 'account_link'",
        )
        .bind(code_hash)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((Some(link_uid), Some(link_tv), Some(link_fam), exp_ms)) = sess else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "OIDC link session not found or already used".to_owned(),
            ));
        };
        if exp_ms <= now {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'link session expired'
                 WHERE code_hash = ? AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "OIDC link session expired".to_owned(),
            ));
        }

        // Verify the browser's actual received refresh cookie still belongs to the SAME active
        // unrevoked family (survives normal token rotation within the same family; rejects logout
        // or account switch!).
        let active_cookie: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM access_tokens
             WHERE token_hash = ? AND scope = 'admin_refresh'
               AND user_id = ? AND family_id = ?
               AND revoked_at IS NULL AND replaced_by_id IS NULL AND expires_at > ?",
        )
        .bind(received_refresh_token_hash)
        .bind(&link_uid)
        .bind(&link_fam)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if active_cookie.is_none() {
            sqlx::query(
                "UPDATE oidc_auth_sessions SET status = 'failed', error_message = 'session changed or signed out'
                 WHERE code_hash = ? AND status = 'pending'",
            )
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "browser session changed or signed out during OIDC account linking".to_owned(),
            ));
        }

        let u_state: Option<(String, i64, i64)> =
            sqlx::query_as("SELECT username, is_active, token_version FROM users WHERE id = ?")
                .bind(&link_uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((username, is_active, cur_tv)) = u_state else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        if is_active == 0 || cur_tv != link_tv {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account credentials or status changed during OIDC linking".to_owned(),
            ));
        }

        let existing_ident: Option<(String, String)> = sqlx::query_as(
            "SELECT id, user_id FROM user_identities WHERE provider_id = ? AND subject = ?",
        )
        .bind(provider_id)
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

        let new_id = Uuid::now_v7().to_string();
        let ident_email = if claims.email_verified {
            claims.email.clone()
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&new_id)
        .bind(&link_uid)
        .bind(provider_id)
        .bind(&claims.sub)
        .bind(&ident_email)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE oidc_auth_sessions
             SET status = 'consumed', resolved_user_id = ?, resolved_identity_id = ?, consumed_at = ?
             WHERE code_hash = ? AND status = 'pending'",
        )
        .bind(&link_uid)
        .bind(&new_id)
        .bind(now)
        .bind(code_hash)
        .execute(&mut *tx)
        .await?;

        let meta =
            serde_json::json!({ "provider_id": provider_id, "identity_id": new_id }).to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.oidc_identity_linked",
                actor_user_id: Some(&link_uid),
                actor_username: Some(&username),
                actor_ip,
                target_type: Some("user_identity"),
                target_id: Some(&new_id),
                metadata_json: Some(&meta),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(UserIdentityRecord {
            id: new_id,
            user_id: link_uid,
            provider_id: provider_id.to_owned(),
            provider_name,
            subject: claims.sub.clone(),
            email: ident_email,
            created_at: try_ms_to_dt(now, "user_identities.created_at")?,
        })
    }
}

async fn ensure_signable_admin_remains_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    provider_id: &str,
) -> Result<(), StoreError> {
    let (remaining,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT u.id)
         FROM users u
         WHERE u.role = 'admin' AND u.is_active = 1
           AND (
               u.password_hash IS NOT NULL
               OR EXISTS (
                   SELECT 1 FROM user_identities ui
                   INNER JOIN oidc_providers p ON p.id = ui.provider_id
                   WHERE ui.user_id = u.id AND p.id != ? AND p.is_enabled = 1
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

async fn revoke_provider_tokens_and_sessions_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    provider_id: &str,
    now: i64,
) -> Result<Vec<(String, String)>, StoreError> {
    let affected: Vec<(String, String)> =
        sqlx::query_as("SELECT user_id, id FROM user_identities WHERE provider_id = ?")
            .bind(provider_id)
            .fetch_all(&mut **tx)
            .await?;

    sqlx::query(
        "UPDATE access_tokens SET revoked_at = ?
         WHERE revoked_at IS NULL
           AND oidc_identity_id IN (SELECT id FROM user_identities WHERE provider_id = ?)",
    )
    .bind(now)
    .bind(provider_id)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE oidc_auth_sessions
         SET status = 'failed', error_message = 'OIDC provider disabled or removed'
         WHERE provider_id = ? AND status IN ('pending', 'authorized')",
    )
    .bind(provider_id)
    .execute(&mut **tx)
    .await?;

    Ok(affected)
}

async fn resolve_or_jit_oidc_user_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    provider_id: &str,
    claims: &VerifiedIdTokenClaims,
    actor_ip: Option<&str>,
    now: i64,
) -> Result<(User, String), StoreError> {
    let prov: Option<(i64, i64)> =
        sqlx::query_as("SELECT is_enabled, auto_register FROM oidc_providers WHERE id = ?")
            .bind(provider_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((is_enabled, auto_register)) = prov else {
        return Err(StoreError::NotFound(format!("OIDC provider {provider_id}")));
    };
    if is_enabled == 0 {
        return Err(StoreError::Forbidden(
            "OIDC provider is disabled".to_owned(),
        ));
    }

    let existing: Option<(String, String)> = sqlx::query_as(
        "SELECT id, user_id FROM user_identities WHERE provider_id = ? AND subject = ?",
    )
    .bind(provider_id)
    .bind(&claims.sub)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some((ident_id, uid)) = existing {
        let u_row: Option<AdminUserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
        )))
        .bind(&uid)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(u_row) = u_row else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        let user: User = u_row.try_into()?;
        if !user.is_active {
            return Err(StoreError::Forbidden("user account is disabled".to_owned()));
        }
        if claims.email_verified
            && let Some(ref e) = claims.email
        {
            sqlx::query("UPDATE user_identities SET email = ? WHERE id = ?")
                .bind(e)
                .bind(&ident_id)
                .execute(&mut **tx)
                .await?;
        }
        return Ok((user, ident_id));
    }

    if auto_register == 0 {
        return Err(StoreError::Forbidden(
            "no CinderDesk account is linked to this OIDC identity and auto-registration is disabled"
                .to_owned(),
        ));
    }

    // Verified email only; NEVER take over an existing local account by email!
    let verified_email = if claims.email_verified {
        claims.email.clone()
    } else {
        None
    };
    let verified_email_norm = verified_email.as_deref().map(normalize_identifier);
    if let Some(ref en) = verified_email_norm {
        let clash: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE email_norm = ?")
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

    // Pick unique username
    let base = sanitize_jit_username_base(claims);
    let mut username = base.clone();
    for attempt in 0..16 {
        let norm = normalize_identifier(&username);
        let taken: Option<(String,)> =
            sqlx::query_as("SELECT id FROM users WHERE username_norm = ?")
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
    let new_uid = Uuid::now_v7().to_string();
    let new_ident_id = Uuid::now_v7().to_string();
    let display_name = claims.name.clone();

    sqlx::query(
        "INSERT INTO users (
            id, username, username_norm, email, email_norm, display_name, password_hash,
            role, is_active, totp_enabled, must_change_password, token_version,
            created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, NULL, 'user', 1, 0, 0, 1, ?, ?)",
    )
    .bind(&new_uid)
    .bind(&username)
    .bind(&username_norm)
    .bind(&verified_email)
    .bind(&verified_email_norm)
    .bind(&display_name)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_identities (id, user_id, provider_id, subject, email, created_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&new_ident_id)
    .bind(&new_uid)
    .bind(provider_id)
    .bind(&claims.sub)
    .bind(&verified_email)
    .bind(now)
    .execute(&mut **tx)
    .await?;

    let meta = serde_json::json!({ "provider_id": provider_id, "subject": claims.sub }).to_string();
    SqliteStore::insert_security_audit_tx(
        tx,
        SecurityAuditInput {
            event_type: "user.oidc_jit_created",
            actor_user_id: Some(&new_uid),
            actor_username: Some(&username),
            actor_ip,
            target_type: Some("user"),
            target_id: Some(&new_uid),
            metadata_json: Some(&meta),
        },
    )
    .await?;

    let created_row: AdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
    )))
    .bind(&new_uid)
    .fetch_one(&mut **tx)
    .await?;
    let user: User = created_row.try_into()?;
    user.validate_rfc3339_timestamps()?;
    Ok((user, new_ident_id))
}
