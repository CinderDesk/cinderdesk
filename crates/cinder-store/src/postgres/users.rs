use crate::error::StoreError;
use crate::models::{
    AuthenticatedClient, CreateTokenInput, CreateUserInput, Page, SecurityAuditInput, User,
};
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use cinder_core::{
    PasswordPolicy, hash_password, normalize_identifier, validate_long_term_password,
    validate_username,
};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
pub(crate) struct PgUserRow {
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

impl<'r> FromRow<'r, PgRow> for PgUserRow {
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

impl From<PgUserRow> for User {
    fn from(r: PgUserRow) -> Self {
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
struct PgAuthTokenJoinedRow {
    token_id: Uuid,
    token_peer_id: Option<String>,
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

impl<'r> FromRow<'r, PgRow> for PgAuthTokenJoinedRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            token_id: row.try_get("token_id")?,
            token_peer_id: row.try_get("token_peer_id")?,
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

impl PgStore {
    pub async fn create_user(&self, input: CreateUserInput) -> Result<User, StoreError> {
        self.create_user_with_audit(input, None).await
    }

    pub async fn create_user_with_audit(
        &self,
        input: CreateUserInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        let pw_changed_at = if input.password_hash.is_some() {
            Some(OffsetDateTime::now_utc())
        } else {
            None
        };
        self.create_user_with_options(input, false, pw_changed_at, audit)
            .await
    }

    pub async fn create_user_with_options(
        &self,
        input: CreateUserInput,
        must_change_password: bool,
        password_changed_at: Option<OffsetDateTime>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        self.create_user_with_options_guarded(
            input,
            must_change_password,
            password_changed_at,
            audit,
            None,
        )
        .await
    }

    pub async fn create_user_with_options_guarded(
        &self,
        input: CreateUserInput,
        must_change_password: bool,
        password_changed_at: Option<OffsetDateTime>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<User, StoreError> {
        let username = validate_username(&input.username)?;
        let username_norm = normalize_identifier(&username);
        let email = input
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let email_norm = email.as_deref().map(normalize_identifier);

        if !matches!(input.role.as_str(), "admin" | "operator" | "user") {
            return Err(StoreError::Validation(format!(
                "invalid role '{}'",
                input.role
            )));
        }

        let id = Uuid::now_v7();
        let id_str = id.to_string();
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            crate::postgres::lock_admin_guard_tx(&mut tx).await?;
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO users (
                id, username, username_norm, email, email_norm, display_name,
                password_hash, role, is_active, totp_enabled, must_change_password,
                password_changed_at, token_version, note, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE, FALSE, $9, $10, 1, $11, $12, $13)",
        )
        .bind(id)
        .bind(&username)
        .bind(&username_norm)
        .bind(&email)
        .bind(&email_norm)
        .bind(&input.display_name)
        .bind(&input.password_hash)
        .bind(&input.role)
        .bind(must_change_password)
        .bind(password_changed_at)
        .bind(&input.note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;

        if let Err(err) = res {
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "username or email already exists".to_owned(),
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

        let row: PgUserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1"
        ))
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(row.into())
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        let norm = normalize_identifier(username);
        let row: Option<PgUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE username_norm = $1"
        ))
        .bind(&norm)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    pub async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Ok(None);
        };
        let row: Option<PgUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1"
        ))
        .bind(uid)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    pub async fn update_user_last_login(&self, user_id: &str) -> Result<(), StoreError> {
        let uid = parse_uuid(user_id, "user_id")?;
        let now = OffsetDateTime::now_utc();
        sqlx::query("UPDATE users SET last_login_at = $1, updated_at = GREATEST(updated_at, $2) WHERE id = $3")
            .bind(now)
            .bind(now)
            .bind(uid)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// One-time headless bootstrap of initial admin account (e.g. from `CINDER_BOOTSTRAP_ADMIN_*`).
    ///
    /// Persists `auth.bootstrap_admin_completed` in `system_settings` atomically:
    /// - On a fresh database (0 users, no marker): creates the initial admin using
    ///   `INSERT ... ON CONFLICT DO NOTHING RETURNING ...` so a concurrent CLI user creation
    ///   never aborts the PostgreSQL transaction (S3-B), and writes the completion marker.
    /// - On an existing/upgraded database (any user already exists, including when an earlier
    ///   bootstrap admin was legitimately deleted before upgrading): records the completion marker
    ///   without creating or overwriting any account (S3).
    /// - On subsequent restarts with the marker present: returns `Ok(None)` immediately.
    pub async fn ensure_bootstrap_admin(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<User>, StoreError> {
        let marker_exists: Option<(String,)> =
            sqlx::query_as("SELECT key FROM system_settings WHERE key = $1")
                .bind(crate::postgres::BOOTSTRAP_ADMIN_COMPLETED_KEY)
                .fetch_optional(&self.pool)
                .await?;
        if marker_exists.is_some() {
            return Ok(None);
        }

        let trimmed = username.trim();
        validate_username(trimmed)?;
        let norm = normalize_identifier(trimmed);
        let (pre_user_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;
        let policy = self
            .get_password_policy()
            .await
            .unwrap_or_else(|_| PasswordPolicy::default());
        let password_hash = if pre_user_count == 0 {
            validate_long_term_password(password, Some(trimmed), &policy)?;
            let pw_owned = password.to_owned();
            let hashed = tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                .await
                .map_err(|e| StoreError::Crypto(format!("password hashing failed: {e}")))??;
            Some(hashed)
        } else {
            None
        };

        let now = OffsetDateTime::now_utc();
        let marker_json = serde_json::json!({
            "username": trimmed,
            "completed_at": cinder_core::format_rfc3339(now),
        });

        let mut tx = self.pool.begin().await?;
        crate::postgres::lock_admin_guard_tx(&mut tx).await?;

        let tx_marker: Option<(String,)> =
            sqlx::query_as("SELECT key FROM system_settings WHERE key = $1")
                .bind(crate::postgres::BOOTSTRAP_ADMIN_COMPLETED_KEY)
                .fetch_optional(&mut *tx)
                .await?;
        if tx_marker.is_some() {
            tx.rollback().await?;
            return Ok(None);
        }

        let (user_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        if user_count > 0 {
            sqlx::query(
                "INSERT INTO system_settings (key, value_json, updated_at)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (key) DO NOTHING",
            )
            .bind(crate::postgres::BOOTSTRAP_ADMIN_COMPLETED_KEY)
            .bind(&marker_json)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(None);
        }

        let password_hash = match password_hash {
            Some(h) => h,
            None => {
                tx.rollback().await?;
                validate_long_term_password(password, Some(trimmed), &policy)?;
                let pw_owned = password.to_owned();
                let h = tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                    .await
                    .map_err(|e| StoreError::Crypto(format!("password hashing failed: {e}")))??;
                tx = self.pool.begin().await?;
                crate::postgres::lock_admin_guard_tx(&mut tx).await?;
                let tx_marker_recheck: Option<(String,)> =
                    sqlx::query_as("SELECT key FROM system_settings WHERE key = $1")
                        .bind(crate::postgres::BOOTSTRAP_ADMIN_COMPLETED_KEY)
                        .fetch_optional(&mut *tx)
                        .await?;
                if tx_marker_recheck.is_some() {
                    tx.rollback().await?;
                    return Ok(None);
                }
                let (recheck_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
                    .fetch_one(&mut *tx)
                    .await?;
                if recheck_count > 0 {
                    tx.rollback().await?;
                    return Ok(None);
                }
                h
            }
        };
        let id = Uuid::now_v7();
        // S3-B: Use ON CONFLICT DO NOTHING RETURNING so a concurrent user creation (e.g. CLI)
        // never aborts the PostgreSQL transaction before writing `auth.bootstrap_admin_completed`.
        let created: Option<PgUserRow> = sqlx::query_as(concat!(
            "INSERT INTO users (
                id, username, username_norm, email, email_norm,
                display_name, password_hash, role, is_active, totp_enabled,
                must_change_password, password_changed_at, token_version, note, created_at, updated_at
             ) VALUES ($1, $2, $3, NULL, NULL, $4, $5, 'admin', TRUE, FALSE, FALSE, $6, 1, $7, $8, $9)
             ON CONFLICT DO NOTHING
             RETURNING ",
            sql_user_cols!()
        ))
        .bind(id)
        .bind(trimmed)
        .bind(&norm)
        .bind("Administrator")
        .bind(&password_hash)
        .bind(now)
        .bind("Bootstrapped admin account")
        .bind(now)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO system_settings (key, value_json, updated_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(crate::postgres::BOOTSTRAP_ADMIN_COMPLETED_KEY)
        .bind(&marker_json)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(created.map(Into::into))
    }

    pub async fn list_accessible_users(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<User>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);

        if requester.is_admin() {
            let (total,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM users WHERE is_active = TRUE")
                    .fetch_one(&self.pool)
                    .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };
            let rows: Vec<PgUserRow> = sqlx::query_as(concat!(
                "SELECT ",
                sql_user_cols!(),
                " FROM users WHERE is_active = TRUE ORDER BY username_norm ASC LIMIT $1 OFFSET $2"
            ))
            .bind(pagination.limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows.into_iter().map(Into::into).collect(),
            })
        } else {
            let data = if pagination.page == 1 {
                vec![requester.clone()]
            } else {
                Vec::new()
            };
            Ok(Page { total: 1, data })
        }
    }

    pub async fn create_access_token(&self, input: CreateTokenInput) -> Result<String, StoreError> {
        let uid = parse_uuid(&input.user_id, "user_id")?;
        let id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let peer_id = crate::models::validate_opt_peer_id(input.peer_id.as_deref())?;
        let device_info_val: Option<Value> =
            crate::models::normalize_audit_json_value(input.device_info_json.as_deref());

        let mut tx = self.pool.begin().await?;
        // N09: Acquire FOR NO KEY UPDATE upfront so concurrent client logins for the same user
        // cannot deadlock upgrading from FOR SHARE on UPDATE users SET last_login_at.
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
                id, user_id, token_hash, scope, peer_id, device_uuid,
                device_info_json, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(id)
        .bind(uid)
        .bind(&input.token_hash)
        .bind(&input.scope)
        .bind(peer_id)
        .bind(&input.device_uuid)
        .bind(&device_info_val)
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

        tx.commit().await?;
        Ok(id.to_string())
    }

    pub async fn authenticate_client_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthenticatedClient>, StoreError> {
        let now = OffsetDateTime::now_utc();
        let row: Option<PgAuthTokenJoinedRow> = sqlx::query_as(
            "SELECT t.id AS token_id, t.peer_id AS token_peer_id,
                    u.id, u.username, u.email, u.display_name, u.password_hash, u.role,
                    u.is_active, u.totp_enabled, u.must_change_password, u.password_changed_at,
                    u.totp_last_used_step, u.mfa_failed_attempts, u.mfa_locked_until,
                    u.token_version, u.note, u.last_login_at, u.created_at, u.updated_at
             FROM access_tokens t
             INNER JOIN users u ON u.id = t.user_id
             WHERE t.token_hash = $1
               AND t.scope = 'client'
               AND t.client_kind = 'native'
               AND t.revoked_at IS NULL
               AND t.expires_at > $2
               AND u.is_active = TRUE
               AND (t.auth_method = 'oidc' OR u.must_change_password = FALSE)
               AND (
                   (t.auth_method != 'oidc' AND t.oidc_identity_id IS NULL)
                   OR EXISTS (
                       SELECT 1
                       FROM user_identities ui
                       INNER JOIN oidc_providers op ON op.id = ui.provider_id
                       WHERE ui.id = t.oidc_identity_id
                         AND ui.user_id = u.id
                         AND op.is_enabled = TRUE
                   )
               )",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        Ok(Some(AuthenticatedClient {
            token_id: r.token_id.to_string(),
            peer_id: r.token_peer_id,
            user: User {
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
            },
        }))
    }

    pub async fn revoke_token_by_hash(&self, token_hash: &str) -> Result<bool, StoreError> {
        let now = OffsetDateTime::now_utc();
        let res = sqlx::query(
            "UPDATE access_tokens SET revoked_at = $1 WHERE token_hash = $2 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(token_hash)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }
}
