use crate::error::StoreError;
use crate::models::{
    AuthChallengePurpose, AuthChallengeRecord, ConfirmTotpSetupInput, DisableTotpInput,
    MfaVerifyOutcome, RotatedAdminSession, SecurityAuditInput, User, VerifyMfaChallengeInput,
};
use crate::postgres::admin::PgAdminUserRow;
use crate::postgres::{PgStore, parse_uuid};
use cinder_core::{
    MFA_LOCKOUT_SECS, MFA_MAX_FAILED_ATTEMPTS, base32_decode, generate_recovery_codes,
    normalize_identifier, verify_and_consume_recovery_code, verify_totp_code,
};
use sqlx::Row;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const SQL_USER_COLS: &str = "id, username, email, display_name, password_hash, role, is_active,
     totp_enabled, must_change_password, password_changed_at, totp_last_used_step,
     mfa_failed_attempts, mfa_locked_until, token_version, note, last_login_at,
     created_at, updated_at";

fn compute_next_mfa_failure_pg(
    cur_attempts: i32,
    cur_locked_until: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> (i32, Option<OffsetDateTime>) {
    let was_expired_lock = cur_locked_until.is_some_and(|u| u <= now);
    let next_attempts = if was_expired_lock {
        1
    } else {
        cur_attempts.saturating_add(1)
    };
    let next_lock = if next_attempts >= MFA_MAX_FAILED_ATTEMPTS {
        Some(now + Duration::seconds(MFA_LOCKOUT_SECS))
    } else {
        None
    };
    (next_attempts, next_lock)
}

impl PgStore {
    pub async fn begin_totp_setup(
        &self,
        user_id: &str,
        expected_token_version: i64,
        setup_id: &str,
        secret_base32: &str,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let uid = parse_uuid(user_id, "user_id")?;
        let sid = parse_uuid(setup_id, "setup_id")?;
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // L2: users FOR UPDATE
        let row: Option<(Uuid, Option<String>, bool, bool, i64)> = sqlx::query_as(
            "SELECT id, password_hash, is_active, totp_enabled, token_version FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((row_uid, pw_hash, is_active, totp_enabled, token_version)) = row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        if !is_active || token_version != expected_token_version {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        if pw_hash.is_none() {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "local TOTP 2FA is not available for OIDC-only accounts without a local password"
                    .to_owned(),
            ));
        }
        if totp_enabled {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "TOTP 2FA is already enabled; disable it before enrolling a new authenticator"
                    .to_owned(),
            ));
        }

        let uid_str = row_uid.to_string();
        let pending_enc = self.envelope.encrypt(
            "users",
            &uid_str,
            "totp_pending_secret_enc",
            secret_base32.as_bytes(),
        )?;

        sqlx::query(
            "UPDATE users
             SET totp_pending_secret_enc = $1, totp_pending_setup_id = $2,
                 totp_pending_expires_at = $3, updated_at = GREATEST(updated_at, $4)
             WHERE id = $5",
        )
        .bind(&pending_enc)
        .bind(sid)
        .bind(expires_at)
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Strict lock order: `L1 oidc_providers (FOR KEY SHARE, if OIDC session) -> L2 users (FOR UPDATE)`.
    pub async fn confirm_totp_setup(
        &self,
        input: ConfirmTotpSetupInput,
    ) -> Result<(RotatedAdminSession, Vec<String>), StoreError> {
        let uid = parse_uuid(&input.user_id, "user_id")?;
        let sid = parse_uuid(&input.setup_id, "setup_id")?;
        let oid_uuid = input
            .current_session_oid
            .as_deref()
            .map(|s| parse_uuid(s, "current_session_oid"))
            .transpose()?;
        let now = OffsetDateTime::now_utc();
        let new_tok_id = Uuid::now_v7();
        let new_family_id = Uuid::now_v7().to_string();

        let mut tx = self.pool.begin().await?;

        // L1 first if caller is on an OIDC session
        if let Some(oid) = oid_uuid {
            let prov: Option<(bool,)> = sqlx::query_as(
                "SELECT p.is_enabled
                 FROM user_identities ui
                 INNER JOIN oidc_providers p ON p.id = ui.provider_id
                 WHERE ui.id = $1 AND ui.user_id = $2
                 FOR KEY SHARE OF p",
            )
            .bind(oid)
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await?;
            if !matches!(prov, Some((true,))) {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "OIDC identity or provider is no longer active".to_owned(),
                ));
            }
        }

        // L2: users FOR UPDATE
        type PgPendingRow = (
            Uuid,
            String,
            Option<String>,
            bool,
            bool,
            Option<String>,
            Option<Uuid>,
            Option<OffsetDateTime>,
            i64,
        );
        let row: Option<PgPendingRow> = sqlx::query_as(
            "SELECT id, username, password_hash, is_active, totp_enabled,
                    totp_pending_secret_enc, totp_pending_setup_id, totp_pending_expires_at,
                    token_version
             FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((
            row_uid,
            username,
            pw_hash,
            is_active,
            totp_enabled,
            pending_enc,
            pending_setup_id,
            pending_exp,
            token_version,
        )) = row
        else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {}", input.user_id)));
        };

        if !is_active || token_version != input.expected_token_version {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        if pw_hash.is_none() {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "local TOTP 2FA is not available for OIDC-only accounts".to_owned(),
            ));
        }
        if totp_enabled {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "TOTP 2FA is already enabled".to_owned(),
            ));
        }
        if pending_setup_id != Some(sid) {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "TOTP setup session mismatch or not started".to_owned(),
            ));
        }
        if pending_exp.is_none_or(|e| e <= now) {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "TOTP setup session expired; please start setup again".to_owned(),
            ));
        }
        let Some(enc) = pending_enc else {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "missing pending TOTP secret".to_owned(),
            ));
        };

        let uid_str = row_uid.to_string();
        let secret_b32_bytes =
            self.envelope
                .decrypt("users", &uid_str, "totp_pending_secret_enc", &enc)?;
        let secret_b32 = String::from_utf8(secret_b32_bytes.to_vec())
            .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
        let secret_raw = base32_decode(&secret_b32)
            .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;

        let Some(matched_step) =
            verify_totp_code(&secret_raw, &input.totp_code, now.unix_timestamp(), None)
        else {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "invalid 6-digit TOTP verification code".to_owned(),
            ));
        };

        let (auth_method, oidc_identity_id, family_authenticated_at) =
            resolve_preserved_provenance_pg(
                &mut tx,
                row_uid,
                oid_uuid,
                input.current_session_fid.as_deref(),
                now,
            )
            .await?;

        let active_secret_enc =
            self.envelope
                .encrypt("users", &uid_str, "totp_secret_enc", secret_b32.as_bytes())?;
        let recovery_codes = generate_recovery_codes();
        let recovery_json = serde_json::to_vec(&recovery_codes)
            .map_err(|e| StoreError::Crypto(format!("serialize recovery codes: {e}")))?;
        let recovery_enc =
            self.envelope
                .encrypt("users", &uid_str, "totp_recovery_codes_enc", &recovery_json)?;

        let next_tv = token_version.saturating_add(1);
        sqlx::query(
            "UPDATE users
             SET totp_enabled = TRUE,
                 totp_secret_enc = $1,
                 totp_recovery_codes_enc = $2,
                 totp_pending_secret_enc = NULL,
                 totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 totp_last_used_step = $3,
                 mfa_failed_attempts = 0,
                 mfa_locked_until = NULL,
                 token_version = $4,
                 updated_at = GREATEST(updated_at, $5)
             WHERE id = $6",
        )
        .bind(&active_secret_enc)
        .bind(&recovery_enc)
        .bind(matched_step)
        .bind(next_tv)
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE access_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE auth_challenges SET consumed_at = $1 WHERE user_id = $2 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(new_tok_id)
        .bind(row_uid)
        .bind(&input.new_refresh_token_hash)
        .bind(&new_family_id)
        .bind(&auth_method)
        .bind(oidc_identity_id)
        .bind(family_authenticated_at)
        .bind(&input.actor_ip)
        .bind(now)
        .bind(input.new_refresh_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.totp_enabled",
                actor_user_id: Some(&uid_str),
                actor_username: Some(&username),
                actor_ip: input.actor_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&uid_str),
                metadata_json: None,
            },
        )
        .await?;

        let updated_row: PgAdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = $1"
        )))
        .bind(row_uid)
        .fetch_one(&mut *tx)
        .await?;
        let user: User = updated_row.into();
        user.validate_rfc3339_timestamps()?;

        tx.commit().await?;
        Ok((
            RotatedAdminSession {
                user,
                auth_method,
                oidc_identity_id: oidc_identity_id.map(|u| u.to_string()),
                family_id: new_family_id,
                family_authenticated_at,
            },
            recovery_codes,
        ))
    }

    pub async fn disable_totp(
        &self,
        input: DisableTotpInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        let uid = parse_uuid(&input.user_id, "user_id")?;
        let oid_uuid = input
            .current_session_oid
            .as_deref()
            .map(|s| parse_uuid(s, "current_session_oid"))
            .transpose()?;
        let now = OffsetDateTime::now_utc();
        let new_tok_id = Uuid::now_v7();
        let new_family_id = Uuid::now_v7().to_string();

        let mut tx = self.pool.begin().await?;

        // L1 first if caller is on an OIDC session
        if let Some(oid) = oid_uuid {
            let prov: Option<(bool,)> = sqlx::query_as(
                "SELECT p.is_enabled
                 FROM user_identities ui
                 INNER JOIN oidc_providers p ON p.id = ui.provider_id
                 WHERE ui.id = $1 AND ui.user_id = $2
                 FOR KEY SHARE OF p",
            )
            .bind(oid)
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await?;
            if !matches!(prov, Some((true,))) {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "OIDC identity or provider is no longer active".to_owned(),
                ));
            }
        }

        // L2: users FOR UPDATE
        type PgTotpRow = (
            Uuid,
            String,
            bool,
            bool,
            Option<String>,
            Option<String>,
            Option<i64>,
            i32,
            Option<OffsetDateTime>,
            i64,
        );
        let row: Option<PgTotpRow> = sqlx::query_as(
            "SELECT id, username, is_active, totp_enabled, totp_secret_enc,
                    totp_recovery_codes_enc, totp_last_used_step, mfa_failed_attempts,
                    mfa_locked_until, token_version
             FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((
            row_uid,
            username,
            is_active,
            totp_enabled,
            secret_enc,
            recovery_enc,
            last_used_step,
            failed_attempts,
            locked_until,
            token_version,
        )) = row
        else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {}", input.user_id)));
        };

        if !is_active || token_version != input.expected_token_version {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        if !totp_enabled {
            tx.rollback().await?;
            return Err(StoreError::Conflict("TOTP 2FA is not enabled".to_owned()));
        }
        if let Some(until) = locked_until
            && until > now
        {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "too many failed 2FA attempts; please try again later".to_owned(),
            ));
        }

        let uid_str = row_uid.to_string();
        let mut code_valid = false;
        if let Some(ref enc) = secret_enc {
            let b32_bytes = self
                .envelope
                .decrypt("users", &uid_str, "totp_secret_enc", enc)?;
            let b32 = String::from_utf8(b32_bytes.to_vec())
                .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
            let raw = base32_decode(&b32)
                .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;
            if verify_totp_code(&raw, &input.code, now.unix_timestamp(), last_used_step).is_some() {
                code_valid = true;
            }
        }
        if !code_valid && let Some(ref rec_enc) = recovery_enc {
            let rec_bytes =
                self.envelope
                    .decrypt("users", &uid_str, "totp_recovery_codes_enc", rec_enc)?;
            let codes: Vec<String> = serde_json::from_slice(&rec_bytes)
                .map_err(|e| StoreError::Crypto(format!("invalid recovery codes JSON: {e}")))?;
            if verify_and_consume_recovery_code(&codes, &input.code).is_some() {
                code_valid = true;
            }
        }

        if !code_valid {
            let (next_attempts, next_lock) =
                compute_next_mfa_failure_pg(failed_attempts, locked_until, now);
            sqlx::query(
                "UPDATE users SET mfa_failed_attempts = $1, mfa_locked_until = $2
                 WHERE id = $3 AND token_version = $4",
            )
            .bind(next_attempts)
            .bind(next_lock)
            .bind(row_uid)
            .bind(token_version)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "invalid TOTP or recovery code".to_owned(),
            ));
        }

        let (auth_method, oidc_identity_id, family_authenticated_at) =
            resolve_preserved_provenance_pg(
                &mut tx,
                row_uid,
                oid_uuid,
                input.current_session_fid.as_deref(),
                now,
            )
            .await?;

        let next_tv = token_version.saturating_add(1);
        sqlx::query(
            "UPDATE users
             SET totp_enabled = FALSE,
                 totp_secret_enc = NULL,
                 totp_recovery_codes_enc = NULL,
                 totp_pending_secret_enc = NULL,
                 totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 totp_last_used_step = NULL,
                 mfa_failed_attempts = 0,
                 mfa_locked_until = NULL,
                 token_version = $1,
                 updated_at = GREATEST(updated_at, $2)
             WHERE id = $3",
        )
        .bind(next_tv)
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE access_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE auth_challenges SET consumed_at = $1 WHERE user_id = $2 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(new_tok_id)
        .bind(row_uid)
        .bind(&input.new_refresh_token_hash)
        .bind(&new_family_id)
        .bind(&auth_method)
        .bind(oidc_identity_id)
        .bind(family_authenticated_at)
        .bind(&input.actor_ip)
        .bind(now)
        .bind(input.new_refresh_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.totp_disabled",
                actor_user_id: Some(&uid_str),
                actor_username: Some(&username),
                actor_ip: input.actor_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&uid_str),
                metadata_json: None,
            },
        )
        .await?;

        let updated_row: PgAdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = $1"
        )))
        .bind(row_uid)
        .fetch_one(&mut *tx)
        .await?;
        let user: User = updated_row.into();
        user.validate_rfc3339_timestamps()?;

        tx.commit().await?;
        Ok(RotatedAdminSession {
            user,
            auth_method,
            oidc_identity_id: oidc_identity_id.map(|u| u.to_string()),
            family_id: new_family_id,
            family_authenticated_at,
        })
    }

    pub async fn reset_user_totp_admin(
        &self,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        self.reset_user_totp_admin_guarded(user_id, audit, None)
            .await
    }

    pub async fn reset_user_totp_admin_guarded(
        &self,
        user_id: &str,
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
        if let Some(guard) = actor_guard {
            sqlx::query(
                "SELECT pg_advisory_xact_lock(hashtextextended('cinderdesk:admin_guard', 0))",
            )
            .execute(&mut *tx)
            .await?;
            Self::lock_actor_and_target_users_pg_tx(&mut tx, guard, uid).await?;
        }

        let existing: Option<(Uuid, i64)> =
            sqlx::query_as("SELECT id, token_version FROM users WHERE id = $1 FOR UPDATE")
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((row_uid, tv)) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let uid_str = row_uid.to_string();

        let next_tv = tv.saturating_add(1);
        sqlx::query(
            "UPDATE users
             SET totp_enabled = FALSE,
                 totp_secret_enc = NULL,
                 totp_recovery_codes_enc = NULL,
                 totp_pending_secret_enc = NULL,
                 totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 totp_last_used_step = NULL,
                 mfa_failed_attempts = 0,
                 mfa_locked_until = NULL,
                 token_version = $1,
                 updated_at = GREATEST(updated_at, $2)
             WHERE id = $3",
        )
        .bind(next_tv)
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE access_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE auth_challenges SET consumed_at = $1 WHERE user_id = $2 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(row_uid)
        .execute(&mut *tx)
        .await?;

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&uid_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated_row: PgAdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = $1"
        )))
        .bind(row_uid)
        .fetch_one(&mut *tx)
        .await?;
        let user: User = updated_row.into();
        user.validate_rfc3339_timestamps()?;

        tx.commit().await?;
        Ok(user)
    }

    /// Strict lock order: pre-read challenge hint `user_id` -> `L2 users (FOR UPDATE)` -> `auth_challenges (FOR UPDATE)`.
    pub async fn verify_mfa_challenge(
        &self,
        input: VerifyMfaChallengeInput,
    ) -> Result<MfaVerifyOutcome, StoreError> {
        let now = OffsetDateTime::now_utc();
        let hint: Option<(Uuid,)> =
            sqlx::query_as("SELECT user_id FROM auth_challenges WHERE token_hash = $1")
                .bind(&input.token_hash)
                .fetch_optional(&self.pool)
                .await?;
        let Some((hint_uid,)) = hint else {
            return Err(StoreError::Forbidden(
                "invalid or expired MFA challenge".to_owned(),
            ));
        };

        let mut tx = self.pool.begin().await?;
        // L2: Lock user FIRST before locking auth_challenges (consistent with update/reset_user_totp_admin).
        type PgUserMfaRow = (
            Uuid,
            String,
            String,
            bool,
            bool,
            Option<String>,
            Option<String>,
            Option<i64>,
            i32,
            Option<OffsetDateTime>,
            i64,
        );
        let u_row: Option<PgUserMfaRow> = sqlx::query_as(
            "SELECT id, username, username_norm, is_active, totp_enabled, totp_secret_enc,
                    totp_recovery_codes_enc, totp_last_used_step, mfa_failed_attempts,
                    mfa_locked_until, token_version
             FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(hint_uid)
        .fetch_optional(&mut *tx)
        .await?;

        let ch_row = sqlx::query(
            "SELECT id, purpose, user_id, expected_token_version, peer_id, device_uuid,
                    device_info_json::text AS device_info_json, expires_at, consumed_at, created_at
             FROM auth_challenges
             WHERE token_hash = $1
             FOR UPDATE",
        )
        .bind(&input.token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(ch) = ch_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "invalid or expired MFA challenge".to_owned(),
            ));
        };

        let ch_id: Uuid = ch.try_get("id")?;
        let ch_purpose: String = ch.try_get("purpose")?;
        let ch_user_id: Uuid = ch.try_get("user_id")?;
        let ch_expected_tv: i64 = ch.try_get("expected_token_version")?;
        let ch_peer_id: Option<String> = ch.try_get("peer_id")?;
        let ch_device_uuid: Option<Vec<u8>> = ch.try_get("device_uuid")?;
        let ch_device_info: Option<String> = ch.try_get("device_info_json")?;
        let ch_expires_at: OffsetDateTime = ch.try_get("expires_at")?;
        let ch_consumed_at: Option<OffsetDateTime> = ch.try_get("consumed_at")?;
        let ch_created_at: OffsetDateTime = ch.try_get("created_at")?;

        if AuthChallengePurpose::parse(&ch_purpose) != Some(input.expected_purpose)
            || ch_consumed_at.is_some()
            || ch_expires_at <= now
        {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "MFA challenge is invalid, expired, or already used".to_owned(),
            ));
        }

        if let Some(ref bound_peer) = ch_peer_id
            && input.expected_peer_id.as_deref() != Some(bound_peer.as_str())
        {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "MFA challenge device peer_id mismatch".to_owned(),
            ));
        }
        if let Some(ref bound_uuid) = ch_device_uuid
            && input.expected_device_uuid.as_deref() != Some(bound_uuid.as_slice())
        {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "MFA challenge device UUID mismatch".to_owned(),
            ));
        }

        let Some((
            row_uid,
            username,
            username_norm,
            is_active,
            totp_enabled,
            secret_enc,
            recovery_enc,
            last_used_step,
            failed_attempts,
            locked_until,
            token_version,
        )) = u_row
        else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };

        if !is_active || token_version != ch_expected_tv || !totp_enabled {
            sqlx::query(
                "UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL",
            )
            .bind(now)
            .bind(ch_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "MFA challenge invalidated by account or 2FA status change".to_owned(),
            ));
        }

        if let Some(ref raw_uname) = input.expected_username
            && !raw_uname.trim().is_empty()
            && normalize_identifier(raw_uname) != username_norm
        {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "username does not match MFA challenge".to_owned(),
            ));
        }

        if let Some(until) = locked_until
            && until > now
        {
            tx.rollback().await?;
            return Ok(MfaVerifyOutcome::LockedOut {
                locked_until: until,
            });
        }

        let uid_str = row_uid.to_string();

        // 1. Try 6-digit TOTP code
        let mut matched_step: Option<i64> = None;
        if let Some(ref enc) = secret_enc {
            let b32_bytes = self
                .envelope
                .decrypt("users", &uid_str, "totp_secret_enc", enc)?;
            let b32 = String::from_utf8(b32_bytes.to_vec())
                .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
            let raw = base32_decode(&b32)
                .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;
            matched_step =
                verify_totp_code(&raw, &input.code, now.unix_timestamp(), last_used_step);
        }

        if let Some(step) = matched_step {
            sqlx::query(
                "UPDATE users
                 SET totp_last_used_step = $1, mfa_failed_attempts = 0, mfa_locked_until = NULL,
                     updated_at = GREATEST(updated_at, $2)
                 WHERE id = $3 AND token_version = $4",
            )
            .bind(step)
            .bind(now)
            .bind(row_uid)
            .bind(token_version)
            .execute(&mut *tx)
            .await?;

            let consumed = sqlx::query(
                "UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL",
            )
            .bind(now)
            .bind(ch_id)
            .execute(&mut *tx)
            .await?;
            if consumed.rows_affected() == 0 {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "MFA challenge already consumed".to_owned(),
                ));
            }

            let updated_row: PgAdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {SQL_USER_COLS} FROM users WHERE id = $1"
            )))
            .bind(row_uid)
            .fetch_one(&mut *tx)
            .await?;
            let user: User = updated_row.into();
            user.validate_rfc3339_timestamps()?;

            let challenge = AuthChallengeRecord {
                id: ch_id.to_string(),
                purpose: input.expected_purpose,
                user_id: ch_user_id.to_string(),
                expected_token_version: ch_expected_tv,
                peer_id: ch_peer_id,
                device_uuid: ch_device_uuid,
                device_info_json: ch_device_info,
                expires_at: ch_expires_at,
                consumed_at: Some(now),
                created_at: ch_created_at,
            };
            tx.commit().await?;
            return Ok(MfaVerifyOutcome::Verified {
                user: Box::new(user),
                challenge: Box::new(challenge),
                used_recovery_code: false,
            });
        }

        // 2. Try single-use recovery code (Web MFA only; never touches totp_last_used_step!)
        if input.allow_recovery_code
            && let Some(ref rec_enc) = recovery_enc
        {
            let rec_bytes =
                self.envelope
                    .decrypt("users", &uid_str, "totp_recovery_codes_enc", rec_enc)?;
            let codes: Vec<String> = serde_json::from_slice(&rec_bytes)
                .map_err(|e| StoreError::Crypto(format!("invalid recovery codes JSON: {e}")))?;
            if let Some(remaining) = verify_and_consume_recovery_code(&codes, &input.code) {
                let remaining_json = serde_json::to_vec(&remaining)
                    .map_err(|e| StoreError::Crypto(format!("serialize recovery codes: {e}")))?;
                let next_rec_enc = self.envelope.encrypt(
                    "users",
                    &uid_str,
                    "totp_recovery_codes_enc",
                    &remaining_json,
                )?;
                sqlx::query(
                    "UPDATE users
                     SET totp_recovery_codes_enc = $1, mfa_failed_attempts = 0,
                         mfa_locked_until = NULL, updated_at = GREATEST(updated_at, $2)
                     WHERE id = $3 AND token_version = $4",
                )
                .bind(&next_rec_enc)
                .bind(now)
                .bind(row_uid)
                .bind(token_version)
                .execute(&mut *tx)
                .await?;

                let consumed = sqlx::query(
                    "UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL",
                )
                .bind(now)
                .bind(ch_id)
                .execute(&mut *tx)
                .await?;
                if consumed.rows_affected() == 0 {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden(
                        "MFA challenge already consumed".to_owned(),
                    ));
                }

                let meta = serde_json::json!({ "remaining_codes": remaining.len() }).to_string();
                Self::insert_security_audit_tx(
                    &mut tx,
                    SecurityAuditInput {
                        event_type: "auth.mfa_recovery_code_used",
                        actor_user_id: Some(&uid_str),
                        actor_username: Some(&username),
                        actor_ip: input.actor_ip.as_deref(),
                        target_type: Some("user"),
                        target_id: Some(&uid_str),
                        metadata_json: Some(&meta),
                    },
                )
                .await?;

                let updated_row: PgAdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT {SQL_USER_COLS} FROM users WHERE id = $1"
                )))
                .bind(row_uid)
                .fetch_one(&mut *tx)
                .await?;
                let user: User = updated_row.into();
                user.validate_rfc3339_timestamps()?;

                let challenge = AuthChallengeRecord {
                    id: ch_id.to_string(),
                    purpose: input.expected_purpose,
                    user_id: ch_user_id.to_string(),
                    expected_token_version: ch_expected_tv,
                    peer_id: ch_peer_id,
                    device_uuid: ch_device_uuid,
                    device_info_json: ch_device_info,
                    expires_at: ch_expires_at,
                    consumed_at: Some(now),
                    created_at: ch_created_at,
                };
                tx.commit().await?;
                return Ok(MfaVerifyOutcome::Verified {
                    user: Box::new(user),
                    challenge: Box::new(challenge),
                    used_recovery_code: true,
                });
            }
        }

        // 3. Invalid code -> commit ONLY failure counter increment guarded by token_version
        let (next_attempts, next_lock) =
            compute_next_mfa_failure_pg(failed_attempts, locked_until, now);
        sqlx::query(
            "UPDATE users SET mfa_failed_attempts = $1, mfa_locked_until = $2
             WHERE id = $3 AND token_version = $4",
        )
        .bind(next_attempts)
        .bind(next_lock)
        .bind(row_uid)
        .bind(token_version)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        if let Some(until) = next_lock {
            Ok(MfaVerifyOutcome::LockedOut {
                locked_until: until,
            })
        } else {
            Ok(MfaVerifyOutcome::InvalidCode)
        }
    }
}

async fn resolve_preserved_provenance_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    current_oid: Option<Uuid>,
    current_fid: Option<&str>,
    now: OffsetDateTime,
) -> Result<(String, Option<Uuid>, OffsetDateTime), StoreError> {
    if let Some(oid) = current_oid {
        let Some(fid) = current_fid else {
            return Err(StoreError::Forbidden(
                "OIDC session missing family identifier".to_owned(),
            ));
        };
        let active_fam: Option<(Option<OffsetDateTime>, OffsetDateTime)> = sqlx::query_as(
            "SELECT family_authenticated_at, created_at
             FROM access_tokens
             WHERE user_id = $1 AND scope = 'admin_refresh'
               AND family_id = $2 AND oidc_identity_id = $3
               AND revoked_at IS NULL AND expires_at > $4
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(user_id)
        .bind(fid)
        .bind(oid)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((fam_auth, created)) = active_fam else {
            return Err(StoreError::Forbidden(
                "OIDC session family has been revoked".to_owned(),
            ));
        };
        Ok(("oidc".to_owned(), Some(oid), fam_auth.unwrap_or(created)))
    } else {
        Ok(("password".to_owned(), None, now))
    }
}
