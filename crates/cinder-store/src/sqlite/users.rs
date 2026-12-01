use crate::error::StoreError;
use crate::models::{
    AuthenticatedClient, CreateTokenInput, CreateUserInput, Page, SecurityAuditInput, User,
};
use crate::sqlite::{
    SqliteStore, dt_to_ms, is_unique_violation, ms_to_dt, now_ms, try_ms_to_dt, try_opt_ms_to_dt,
};
use cinder_core::{
    PasswordPolicy, hash_password, normalize_identifier, validate_long_term_password,
    validate_username,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
pub(crate) struct UserRow {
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

impl<'r> FromRow<'r, SqliteRow> for UserRow {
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

impl TryFrom<UserRow> for User {
    type Error = StoreError;

    fn try_from(r: UserRow) -> Result<Self, StoreError> {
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
struct AuthTokenJoinedRow {
    token_id: String,
    token_peer_id: Option<String>,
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

impl<'r> FromRow<'r, SqliteRow> for AuthTokenJoinedRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl SqliteStore {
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

        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        let pw_changed_ms = password_changed_at.map(dt_to_ms);

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO users (
                id, username, username_norm, email, email_norm, display_name,
                password_hash, role, is_active, totp_enabled, must_change_password,
                password_changed_at, token_version, note, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, 1, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&username)
        .bind(&username_norm)
        .bind(&email)
        .bind(&email_norm)
        .bind(&input.display_name)
        .bind(&input.password_hash)
        .bind(&input.role)
        .bind(i64::from(must_change_password))
        .bind(pw_changed_ms)
        .bind(&input.note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;

        if let Err(err) = res {
            if is_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "username or email already exists".to_owned(),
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

        let row: UserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = ?"
        ))
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        row.try_into()
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        let norm = normalize_identifier(username);
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE username_norm = ?"
        ))
        .bind(&norm)
        .fetch_optional(&self.read_pool)
        .await?;
        row.map(TryInto::try_into).transpose()
    }

    pub async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>, StoreError> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = ?"
        ))
        .bind(user_id)
        .fetch_optional(&self.read_pool)
        .await?;
        row.map(TryInto::try_into).transpose()
    }

    pub async fn update_user_last_login(&self, user_id: &str) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        sqlx::query("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?")
            .bind(now)
            .bind(now)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// One-time headless bootstrap of initial admin account (e.g. from `CINDER_BOOTSTRAP_ADMIN_*`).
    ///
    /// Persists `auth.bootstrap_admin_completed` in `system_settings` atomically:
    /// - On a fresh database (0 users, no marker): creates the initial admin and writes the marker.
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
            sqlx::query_as("SELECT key FROM system_settings WHERE key = ?")
                .bind(crate::sqlite::BOOTSTRAP_ADMIN_COMPLETED_KEY)
                .fetch_optional(&self.read_pool)
                .await?;
        if marker_exists.is_some() {
            return Ok(None);
        }

        let trimmed = username.trim();
        validate_username(trimmed)?;
        let norm = normalize_identifier(trimmed);
        let (pre_user_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.read_pool)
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

        let now = now_ms();
        let marker_json = serde_json::json!({
            "username": trimmed,
            "completed_at": cinder_core::format_rfc3339(ms_to_dt(now)),
        })
        .to_string();

        let mut tx = self.begin_write().await?;
        let tx_marker: Option<(String,)> =
            sqlx::query_as("SELECT key FROM system_settings WHERE key = ?")
                .bind(crate::sqlite::BOOTSTRAP_ADMIN_COMPLETED_KEY)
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
                 VALUES (?, ?, ?)
                 ON CONFLICT (key) DO NOTHING",
            )
            .bind(crate::sqlite::BOOTSTRAP_ADMIN_COMPLETED_KEY)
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
                // Rare race where all users were deleted between pre-check and write lock:
                // release the write transaction before running Argon2 on a blocking thread.
                tx.rollback().await?;
                validate_long_term_password(password, Some(trimmed), &policy)?;
                let pw_owned = password.to_owned();
                let h = tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                    .await
                    .map_err(|e| StoreError::Crypto(format!("password hashing failed: {e}")))??;
                tx = self.begin_write().await?;
                let tx_marker_recheck: Option<(String,)> =
                    sqlx::query_as("SELECT key FROM system_settings WHERE key = ?")
                        .bind(crate::sqlite::BOOTSTRAP_ADMIN_COMPLETED_KEY)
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
        let id = Uuid::now_v7().to_string();
        let inserted = sqlx::query(
            "INSERT INTO users (
                id, username, username_norm, email, email_norm,
                display_name, password_hash, role, is_active, totp_enabled,
                must_change_password, password_changed_at, token_version, note, created_at, updated_at
             ) VALUES (?, ?, ?, NULL, NULL, ?, ?, 'admin', 1, 0, 0, ?, 1, ?, ?, ?)
             ON CONFLICT DO NOTHING",
        )
        .bind(&id)
        .bind(trimmed)
        .bind(&norm)
        .bind("Administrator")
        .bind(&password_hash)
        .bind(now)
        .bind("Bootstrapped admin account")
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO system_settings (key, value_json, updated_at)
             VALUES (?, ?, ?)
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(crate::sqlite::BOOTSTRAP_ADMIN_COMPLETED_KEY)
        .bind(&marker_json)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(None);
        }

        let created: UserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = ?"
        ))
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(Some(created.try_into()?))
    }

    pub async fn list_accessible_users(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<User>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);

        if requester.is_admin() {
            let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE is_active = 1")
                .fetch_one(&self.read_pool)
                .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };
            let rows: Vec<UserRow> = sqlx::query_as(concat!(
                "SELECT ",
                sql_user_cols!(),
                " FROM users WHERE is_active = 1 ORDER BY username_norm ASC LIMIT ? OFFSET ?"
            ))
            .bind(pagination.limit)
            .bind(offset)
            .fetch_all(&self.read_pool)
            .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<Result<Vec<_>, _>>()?,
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
        let peer_id = crate::models::validate_opt_peer_id(input.peer_id.as_deref())?;
        let device_info_json =
            crate::models::encode_audit_json_sqlite(input.device_info_json.as_deref());
        let id = Uuid::now_v7().to_string();
        let now = now_ms();
        let expires_at = dt_to_ms(input.expires_at);

        let mut tx = self.begin_write().await?;
        // M2-02: Atomically verify account is still active and token_version has not changed
        // since password verification started (closes password-change/deactivation login race).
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
                id, user_id, token_hash, scope, peer_id, device_uuid,
                device_info_json, created_ip, last_used_at, expires_at, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&input.user_id)
        .bind(&input.token_hash)
        .bind(&input.scope)
        .bind(peer_id)
        .bind(&input.device_uuid)
        .bind(&device_info_json)
        .bind(&input.created_ip)
        .bind(now)
        .bind(expires_at)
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

        tx.commit().await?;
        Ok(id)
    }

    pub async fn authenticate_client_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthenticatedClient>, StoreError> {
        let now = now_ms();
        let row: Option<AuthTokenJoinedRow> = sqlx::query_as(
            "SELECT t.id AS token_id, t.peer_id AS token_peer_id,
                    u.id, u.username, u.email, u.display_name, u.password_hash, u.role,
                    u.is_active, u.totp_enabled, u.must_change_password, u.password_changed_at,
                    u.totp_last_used_step, u.mfa_failed_attempts, u.mfa_locked_until,
                    u.token_version, u.note, u.last_login_at, u.created_at, u.updated_at
             FROM access_tokens t
             INNER JOIN users u ON u.id = t.user_id
             WHERE t.token_hash = ?
               AND t.scope = 'client'
               AND t.client_kind = 'native'
               AND t.revoked_at IS NULL
               AND t.expires_at > ?
               AND u.is_active = 1
               AND (t.auth_method = 'oidc' OR u.must_change_password = 0)
               AND (
                   (t.auth_method != 'oidc' AND t.oidc_identity_id IS NULL)
                   OR EXISTS (
                       SELECT 1
                       FROM user_identities ui
                       INNER JOIN oidc_providers op ON op.id = ui.provider_id
                       WHERE ui.id = t.oidc_identity_id
                         AND ui.user_id = u.id
                         AND op.is_enabled = 1
                   )
               )",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.read_pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        Ok(Some(AuthenticatedClient {
            token_id: r.token_id,
            peer_id: r.token_peer_id,
            user: User {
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
            },
        }))
    }

    pub async fn revoke_token_by_hash(&self, token_hash: &str) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "UPDATE access_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(token_hash)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }
}
