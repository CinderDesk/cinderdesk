use crate::error::StoreError;
use crate::models::{
    AuthChallengePurpose, AuthChallengeRecord, ConfirmTotpSetupInput, DisableTotpInput,
    MfaVerifyOutcome, RegenerateTotpRecoveryCodesInput, RotatedAdminSession, SecurityAuditInput,
    User, VerifyMfaChallengeInput,
};
use crate::recovery_hash::{
    RecoveryEvalResult, evaluate_recovery_code_async, hash_recovery_codes_async,
    looks_like_totp_code,
};
use crate::sqlite::admin::AdminUserRow;
use crate::sqlite::{SqliteStore, dt_to_ms, now_ms, try_ms_to_dt, try_opt_ms_to_dt};
use cinder_core::{
    MFA_LOCKOUT_SECS, MFA_MAX_FAILED_ATTEMPTS, base32_decode, generate_recovery_codes,
    normalize_identifier, verify_totp_code,
};
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

const SQL_USER_COLS: &str = "id, username, email, display_name, password_hash, role, is_active,
     totp_enabled, must_change_password, password_changed_at, totp_last_used_step,
     mfa_failed_attempts, mfa_locked_until, token_version, note, last_login_at,
     created_at, updated_at";

fn compute_next_mfa_failure(
    cur_attempts: i64,
    cur_locked_until_ms: Option<i64>,
    now_ms_val: i64,
) -> (i64, Option<i64>) {
    let was_expired_lock = cur_locked_until_ms.is_some_and(|u| u <= now_ms_val);
    let next_attempts = if was_expired_lock {
        1
    } else {
        cur_attempts.saturating_add(1)
    };
    let next_lock = if next_attempts >= i64::from(MFA_MAX_FAILED_ATTEMPTS) {
        Some(now_ms_val.saturating_add(MFA_LOCKOUT_SECS * 1000))
    } else {
        None
    };
    (next_attempts, next_lock)
}

impl SqliteStore {
    /// Starts first-time TOTP 2FA enrollment for a password-authenticated user (`totp_enabled == false`).
    pub async fn begin_totp_setup(
        &self,
        user_id: &str,
        expected_token_version: i64,
        setup_id: &str,
        secret_base32: &str,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.begin_totp_setup_guarded(
            user_id,
            expected_token_version,
            setup_id,
            secret_base32,
            expires_at,
            None,
        )
        .await
    }

    /// Reaudit #05: Verifies `actor_guard` (including live password/OIDC session family) inside the
    /// write transaction BEFORE writing `totp_pending_*` so a logged-out session cannot clobber a
    /// concurrent valid setup.
    pub async fn begin_totp_setup_guarded(
        &self,
        user_id: &str,
        expected_token_version: i64,
        setup_id: &str,
        secret_base32: &str,
        expires_at: OffsetDateTime,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let exp_ms = dt_to_ms(expires_at);
        let mut tx = self.begin_write().await?;
        let now = now_ms();
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        let row: Option<(String, Option<String>, i64, i64, i64)> = sqlx::query_as(
            "SELECT id, password_hash, is_active, totp_enabled, token_version FROM users WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((uid, pw_hash, is_active, totp_enabled, token_version)) = row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        if is_active == 0 || token_version != expected_token_version {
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
        if totp_enabled != 0 {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "TOTP 2FA is already enabled; disable it before enrolling a new authenticator"
                    .to_owned(),
            ));
        }

        let pending_enc = self.envelope.encrypt(
            "users",
            &uid,
            "totp_pending_secret_enc",
            secret_base32.as_bytes(),
        )?;

        sqlx::query(
            "UPDATE users
             SET totp_pending_secret_enc = ?, totp_pending_setup_id = ?,
                 totp_pending_expires_at = ?, updated_at = MAX(updated_at, ?)
             WHERE id = ?",
        )
        .bind(&pending_enc)
        .bind(setup_id)
        .bind(exp_ms)
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Atomically verifies the pending TOTP code, promotes the secret to `totp_secret_enc`
    /// under target-column AAD, generates 10 encrypted recovery codes, increments `token_version`,
    /// revokes all prior tokens, and issues a fresh refresh family preserving the caller's
    /// original session provenance (`password` vs `oidc(A)` with inherited `family_authenticated_at`).
    pub async fn confirm_totp_setup(
        &self,
        input: ConfirmTotpSetupInput,
    ) -> Result<(RotatedAdminSession, Vec<String>), StoreError> {
        let new_exp_ms = dt_to_ms(input.new_refresh_expires_at);
        let new_tok_id = Uuid::now_v7().to_string();
        let new_family_id = Uuid::now_v7().to_string();

        // P3-1 / P2-01: Generate and hash the 10 single-use recovery codes BEFORE acquiring
        // the SQLite write lock so slow Argon2id hashing never blocks concurrent writers.
        let recovery_codes = generate_recovery_codes();
        let recovery_hashes_json =
            hash_recovery_codes_async(input.user_id.clone(), recovery_codes.clone()).await?;

        let mut tx = self.begin_write().await?;
        // Audit #11: Sample wall-clock time AFTER acquiring the SQLite write lock so setup
        // expiry and TOTP window are evaluated against live post-lock time.
        let now_dt = OffsetDateTime::now_utc();
        let now = dt_to_ms(now_dt);

        type PendingRow = (
            String,
            String,
            Option<String>,
            i64,
            i64,
            Option<String>,
            Option<String>,
            Option<i64>,
            i64,
        );
        let row: Option<PendingRow> = sqlx::query_as(
            "SELECT id, username, password_hash, is_active, totp_enabled,
                    totp_pending_secret_enc, totp_pending_setup_id, totp_pending_expires_at,
                    token_version
             FROM users WHERE id = ?",
        )
        .bind(&input.user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((
            uid,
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

        if is_active == 0 || token_version != input.expected_token_version {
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
        if totp_enabled != 0 {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "TOTP 2FA is already enabled".to_owned(),
            ));
        }

        // Reaudit #05: Verify live caller session family / OIDC provider BEFORE verifying code
        // or checking pending setup state so revoked sessions fail immediately with Forbidden.
        let (auth_method, oidc_identity_id, family_auth_ms) = resolve_preserved_provenance_sqlite(
            &mut tx,
            &uid,
            input.current_session_oid.as_deref(),
            input.current_session_fid.as_deref(),
            now,
        )
        .await?;

        if pending_setup_id.as_deref() != Some(input.setup_id.as_str()) {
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

        let secret_b32_bytes =
            self.envelope
                .decrypt("users", &uid, "totp_pending_secret_enc", &enc)?;
        let secret_b32 = String::from_utf8(secret_b32_bytes.to_vec())
            .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
        let secret_raw = base32_decode(&secret_b32)
            .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;

        let Some(matched_step) =
            verify_totp_code(&secret_raw, &input.totp_code, now_dt.unix_timestamp(), None)
        else {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "invalid 6-digit TOTP verification code".to_owned(),
            ));
        };

        let active_secret_enc =
            self.envelope
                .encrypt("users", &uid, "totp_secret_enc", secret_b32.as_bytes())?;

        let next_tv = token_version.saturating_add(1);
        sqlx::query(
            "UPDATE users
             SET totp_enabled = 1,
                 totp_secret_enc = ?,
                 totp_recovery_codes_enc = NULL,
                 totp_recovery_codes_hashes = ?,
                 totp_pending_secret_enc = NULL,
                 totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 totp_last_used_step = ?,
                 mfa_failed_attempts = 0,
                 mfa_locked_until = NULL,
                 token_version = ?,
                 updated_at = MAX(updated_at, ?)
             WHERE id = ?",
        )
        .bind(&active_secret_enc)
        .bind(&recovery_hashes_json)
        .bind(matched_step)
        .bind(next_tv)
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE access_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE auth_challenges SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&new_tok_id)
        .bind(&uid)
        .bind(&input.new_refresh_token_hash)
        .bind(&new_family_id)
        .bind(&auth_method)
        .bind(&oidc_identity_id)
        .bind(family_auth_ms)
        .bind(&input.actor_ip)
        .bind(now)
        .bind(new_exp_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.totp_enabled",
                actor_user_id: Some(&uid),
                actor_username: Some(&username),
                actor_ip: input.actor_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&uid),
                metadata_json: None,
            },
        )
        .await?;

        let updated_row: AdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
        )))
        .bind(&uid)
        .fetch_one(&mut *tx)
        .await?;
        let user: User = updated_row.try_into()?;
        user.validate_rfc3339_timestamps()?;
        let family_authenticated_at = try_ms_to_dt(family_auth_ms, "family_authenticated_at")?;

        tx.commit().await?;
        Ok((
            RotatedAdminSession {
                user,
                auth_method,
                oidc_identity_id,
                family_id: new_family_id,
                family_authenticated_at,
                revoked_prev_families: None,
            },
            recovery_codes,
        ))
    }

    /// Verifies current TOTP or recovery code and atomically disables TOTP 2FA, preserving
    /// session provenance (`password` vs `oidc(A)`). Records failed attempts cleanly on bad codes.
    pub async fn disable_totp(
        &self,
        input: DisableTotpInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        let new_exp_ms = dt_to_ms(input.new_refresh_expires_at);
        let new_tok_id = Uuid::now_v7().to_string();
        let new_family_id = Uuid::now_v7().to_string();
        let try_recovery = !looks_like_totp_code(&input.code);

        for attempt in 0..3 {
            let pre_recovery = if try_recovery {
                let pre_now = now_ms();
                type PreSnap = (i64, i64, i64, Option<i64>, Option<String>, Option<String>);
                let snap: Option<PreSnap> = sqlx::query_as(
                    "SELECT is_active, totp_enabled, token_version, mfa_locked_until,
                            totp_recovery_codes_hashes, totp_recovery_codes_enc
                     FROM users WHERE id = ?",
                )
                .bind(&input.user_id)
                .fetch_optional(&self.read_pool)
                .await?;
                if let Some((is_active, totp_enabled, tv, locked_until, snap_hashes, snap_enc)) =
                    snap
                {
                    if is_active != 0
                        && totp_enabled != 0
                        && tv == input.expected_token_version
                        && locked_until.is_none_or(|u| u <= pre_now)
                    {
                        let eval = evaluate_recovery_code_async(
                            input.user_id.clone(),
                            snap_hashes.clone(),
                            snap_enc.clone(),
                            input.code.clone(),
                            self.envelope.clone(),
                        )
                        .await?;
                        Some((
                            snap_hashes,
                            snap_enc,
                            matches!(eval, RecoveryEvalResult::Matched { .. }),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut tx = self.begin_write().await?;
            // Audit #11: Sample wall-clock time AFTER acquiring the SQLite write lock.
            let now_dt = OffsetDateTime::now_utc();
            let now = dt_to_ms(now_dt);
            type TotpRow = (
                String,
                String,
                i64,
                i64,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<i64>,
                i64,
                Option<i64>,
                i64,
            );
            let row: Option<TotpRow> = sqlx::query_as(
                "SELECT id, username, is_active, totp_enabled, totp_secret_enc,
                        totp_recovery_codes_hashes, totp_recovery_codes_enc, totp_last_used_step,
                        mfa_failed_attempts, mfa_locked_until, token_version
                 FROM users WHERE id = ?",
            )
            .bind(&input.user_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((
                uid,
                username,
                is_active,
                totp_enabled,
                secret_enc,
                recovery_hashes,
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

            if is_active == 0 || token_version != input.expected_token_version {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "account status or credentials changed; please sign in again".to_owned(),
                ));
            }
            if totp_enabled == 0 {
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

            // Reaudit #05: Verify caller's live session family / OIDC provider BEFORE verifying
            // code or writing `mfa_failed_attempts` so a revoked session can NEVER increment
            // failure counters or lock out the account.
            let (auth_method, oidc_identity_id, family_auth_ms) =
                resolve_preserved_provenance_sqlite(
                    &mut tx,
                    &uid,
                    input.current_session_oid.as_deref(),
                    input.current_session_fid.as_deref(),
                    now,
                )
                .await?;

            let mut code_valid = false;
            if let Some(ref enc) = secret_enc {
                let b32_bytes = self
                    .envelope
                    .decrypt("users", &uid, "totp_secret_enc", enc)?;
                let b32 = String::from_utf8(b32_bytes.to_vec())
                    .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
                let raw = base32_decode(&b32)
                    .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;
                if verify_totp_code(&raw, &input.code, now_dt.unix_timestamp(), last_used_step)
                    .is_some()
                {
                    code_valid = true;
                }
            }
            if !code_valid && let Some((snap_hashes, snap_enc, matched)) = pre_recovery {
                if (recovery_hashes, recovery_enc) != (snap_hashes, snap_enc) {
                    tx.rollback().await?;
                    if attempt < 2 {
                        continue;
                    }
                    return Err(StoreError::Conflict(
                        "concurrent TOTP recovery code update; please retry".to_owned(),
                    ));
                }
                code_valid = matched;
            }

            if !code_valid {
                let (next_attempts, next_lock) =
                    compute_next_mfa_failure(failed_attempts, locked_until, now);
                sqlx::query(
                    "UPDATE users SET mfa_failed_attempts = ?, mfa_locked_until = ?
                     WHERE id = ? AND token_version = ?",
                )
                .bind(next_attempts)
                .bind(next_lock)
                .bind(&uid)
                .bind(token_version)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return Err(StoreError::Forbidden(
                    "invalid TOTP or recovery code".to_owned(),
                ));
            }

            let next_tv = token_version.saturating_add(1);
            sqlx::query(
                "UPDATE users
                 SET totp_enabled = 0,
                     totp_secret_enc = NULL,
                     totp_recovery_codes_enc = NULL,
                     totp_recovery_codes_hashes = NULL,
                     totp_pending_secret_enc = NULL,
                     totp_pending_setup_id = NULL,
                     totp_pending_expires_at = NULL,
                     totp_last_used_step = NULL,
                     mfa_failed_attempts = 0,
                     mfa_locked_until = NULL,
                     token_version = ?,
                     updated_at = MAX(updated_at, ?)
                 WHERE id = ?",
            )
            .bind(next_tv)
            .bind(now)
            .bind(&uid)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE access_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(&uid)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE auth_challenges SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
            )
            .bind(now)
            .bind(&uid)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO access_tokens (
                    id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                    family_authenticated_at, created_ip, last_used_at, expires_at, created_at
                 ) VALUES (?, ?, ?, 'admin_refresh', ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&new_tok_id)
            .bind(&uid)
            .bind(&input.new_refresh_token_hash)
            .bind(&new_family_id)
            .bind(&auth_method)
            .bind(&oidc_identity_id)
            .bind(family_auth_ms)
            .bind(&input.actor_ip)
            .bind(now)
            .bind(new_exp_ms)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            Self::insert_security_audit_tx(
                &mut tx,
                SecurityAuditInput {
                    event_type: "user.totp_disabled",
                    actor_user_id: Some(&uid),
                    actor_username: Some(&username),
                    actor_ip: input.actor_ip.as_deref(),
                    target_type: Some("user"),
                    target_id: Some(&uid),
                    metadata_json: None,
                },
            )
            .await?;

            let updated_row: AdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
            )))
            .bind(&uid)
            .fetch_one(&mut *tx)
            .await?;
            let user: User = updated_row.try_into()?;
            user.validate_rfc3339_timestamps()?;
            let family_authenticated_at = try_ms_to_dt(family_auth_ms, "family_authenticated_at")?;

            tx.commit().await?;
            return Ok(RotatedAdminSession {
                user,
                auth_method,
                oidc_identity_id,
                family_id: new_family_id,
                family_authenticated_at,
                revoked_prev_families: None,
            });
        }
        Err(StoreError::Conflict(
            "concurrent TOTP recovery code update; please retry".to_owned(),
        ))
    }

    /// Regenerates 10 fresh single-use TOTP recovery codes WITHOUT changing the active TOTP
    /// secret (audit #14). Requires a live session (`current_session_fid` / OIDC liveness) and
    /// a valid current 6-digit TOTP code.
    pub async fn regenerate_totp_recovery_codes(
        &self,
        input: RegenerateTotpRecoveryCodesInput,
    ) -> Result<Vec<String>, StoreError> {
        let recovery_codes = generate_recovery_codes();
        let recovery_hashes_json =
            hash_recovery_codes_async(input.user_id.clone(), recovery_codes.clone()).await?;

        let mut tx = self.begin_write().await?;
        let now_dt = OffsetDateTime::now_utc();
        let now = dt_to_ms(now_dt);

        type TotpRegenRow = (
            String,
            String,
            i64,
            i64,
            Option<String>,
            Option<i64>,
            i64,
            Option<i64>,
            i64,
        );
        let row: Option<TotpRegenRow> = sqlx::query_as(
            "SELECT id, username, is_active, totp_enabled, totp_secret_enc,
                    totp_last_used_step, mfa_failed_attempts, mfa_locked_until, token_version
             FROM users WHERE id = ?",
        )
        .bind(&input.user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((
            uid,
            username,
            is_active,
            totp_enabled,
            secret_enc,
            last_used_step,
            failed_attempts,
            locked_until,
            token_version,
        )) = row
        else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {}", input.user_id)));
        };

        if is_active == 0 || token_version != input.expected_token_version {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        if totp_enabled == 0 {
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

        // Verify caller's live session family / OIDC provider inside the write transaction.
        let _ = resolve_preserved_provenance_sqlite(
            &mut tx,
            &uid,
            input.current_session_oid.as_deref(),
            input.current_session_fid.as_deref(),
            now,
        )
        .await?;

        let Some(ref enc) = secret_enc else {
            tx.rollback().await?;
            return Err(StoreError::Conflict(
                "TOTP secret is missing; please re-enroll TOTP 2FA".to_owned(),
            ));
        };
        let b32_bytes = self
            .envelope
            .decrypt("users", &uid, "totp_secret_enc", enc)?;
        let b32 = String::from_utf8(b32_bytes.to_vec())
            .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
        let raw = base32_decode(&b32)
            .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;
        let Some(matched_step) = verify_totp_code(
            &raw,
            &input.totp_code,
            now_dt.unix_timestamp(),
            last_used_step,
        ) else {
            let (next_attempts, next_lock) =
                compute_next_mfa_failure(failed_attempts, locked_until, now);
            sqlx::query(
                "UPDATE users SET mfa_failed_attempts = ?, mfa_locked_until = ?
                 WHERE id = ? AND token_version = ?",
            )
            .bind(next_attempts)
            .bind(next_lock)
            .bind(&uid)
            .bind(token_version)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "invalid 6-digit TOTP verification code".to_owned(),
            ));
        };

        sqlx::query(
            "UPDATE users
             SET totp_recovery_codes_hashes = ?,
                 totp_recovery_codes_enc = NULL,
                 totp_last_used_step = ?,
                 mfa_failed_attempts = 0,
                 mfa_locked_until = NULL,
                 updated_at = MAX(updated_at, ?)
             WHERE id = ? AND token_version = ?",
        )
        .bind(&recovery_hashes_json)
        .bind(matched_step)
        .bind(now)
        .bind(&uid)
        .bind(token_version)
        .execute(&mut *tx)
        .await?;

        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "auth.totp_recovery_codes_regenerated",
                actor_user_id: Some(&uid),
                actor_username: Some(&username),
                actor_ip: input.actor_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&uid),
                metadata_json: None,
            },
        )
        .await?;

        tx.commit().await?;
        Ok(recovery_codes)
    }

    /// Administrator / CLI 2FA reset: clears TOTP & recovery codes, resets lockout counters,
    /// bumps `token_version`, revokes all tokens, and invalidates unconsumed challenges.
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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }

        let existing: Option<(String, i64)> =
            sqlx::query_as("SELECT id, token_version FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((uid, tv)) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };

        let next_tv = tv.saturating_add(1);
        sqlx::query(
            "UPDATE users
             SET totp_enabled = 0,
                 totp_secret_enc = NULL,
                 totp_recovery_codes_enc = NULL,
                 totp_recovery_codes_hashes = NULL,
                 totp_pending_secret_enc = NULL,
                 totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 totp_last_used_step = NULL,
                 mfa_failed_attempts = 0,
                 mfa_locked_until = NULL,
                 token_version = ?,
                 updated_at = MAX(updated_at, ?)
             WHERE id = ?",
        )
        .bind(next_tv)
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE access_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE auth_challenges SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(&uid)
        .execute(&mut *tx)
        .await?;

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&uid);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated_row: AdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
        )))
        .bind(&uid)
        .fetch_one(&mut *tx)
        .await?;
        let user: User = updated_row.try_into()?;
        user.validate_rfc3339_timestamps()?;

        tx.commit().await?;
        Ok(user)
    }

    /// Atomically verifies a `web_mfa` or `client_tfa` challenge inside a single write
    /// transaction: enforces device binding, optional username match, 15m lockout window,
    /// separate TOTP-step vs single-use recovery-code updates, and `token_version`-guarded
    /// failure counting so late failures after 2FA reset never pollute the reset account.
    pub async fn verify_mfa_challenge(
        &self,
        input: VerifyMfaChallengeInput,
    ) -> Result<MfaVerifyOutcome, StoreError> {
        let try_recovery = input.allow_recovery_code && !looks_like_totp_code(&input.code);

        for attempt in 0..3 {
            // P3-1 / P2-01 / R09: Evaluate recovery code hashes OUTSIDE the SQLite write lock,
            // then re-check challenge expiry/consumed/purpose, user token_version, lockout, and
            // exact recovery-column CAS inside the short write transaction.
            let pre_recovery = if try_recovery {
                let pre_now = now_ms();
                type PreChSnap = (
                    String,
                    String,
                    i64,
                    Option<i64>,
                    i64,
                    i64,
                    i64,
                    i64,
                    Option<i64>,
                    Option<String>,
                    Option<String>,
                );
                let snap: Option<PreChSnap> = sqlx::query_as(
                    "SELECT u.id, c.purpose, c.expires_at, c.consumed_at, c.expected_token_version,
                            u.is_active, u.totp_enabled, u.token_version, u.mfa_locked_until,
                            u.totp_recovery_codes_hashes, u.totp_recovery_codes_enc
                     FROM auth_challenges c
                     INNER JOIN users u ON u.id = c.user_id
                     WHERE c.token_hash = ?",
                )
                .bind(&input.token_hash)
                .fetch_optional(&self.read_pool)
                .await?;
                if let Some((
                    snap_uid,
                    purpose,
                    expires_at,
                    consumed_at,
                    expected_tv,
                    is_active,
                    totp_enabled,
                    token_version,
                    locked_until,
                    snap_hashes,
                    snap_enc,
                )) = snap
                {
                    // Audit #12: Fast-reject expired/consumed/mismatched challenges BEFORE
                    // spending Argon2id CPU & semaphore permits.
                    if AuthChallengePurpose::parse(&purpose) != Some(input.expected_purpose)
                        || consumed_at.is_some()
                        || expires_at <= pre_now
                    {
                        return Err(StoreError::Forbidden(
                            "MFA challenge is invalid, expired, or already used".to_owned(),
                        ));
                    }
                    if is_active != 0
                        && totp_enabled != 0
                        && token_version == expected_tv
                        && locked_until.is_none_or(|u| u <= pre_now)
                    {
                        let eval = evaluate_recovery_code_async(
                            snap_uid.clone(),
                            snap_hashes.clone(),
                            snap_enc.clone(),
                            input.code.clone(),
                            self.envelope.clone(),
                        )
                        .await?;
                        Some((snap_uid, snap_hashes, snap_enc, eval))
                    } else {
                        None
                    }
                } else {
                    return Err(StoreError::Forbidden(
                        "invalid or expired MFA challenge".to_owned(),
                    ));
                }
            } else {
                None
            };

            let mut tx = self.begin_write().await?;
            // Audit #11: Sample wall-clock time AFTER acquiring the SQLite write lock.
            let now_dt = OffsetDateTime::now_utc();
            let now = dt_to_ms(now_dt);

            let ch_row = sqlx::query(
                "SELECT id, purpose, user_id, expected_token_version, peer_id, device_uuid,
                        device_info_json, expires_at, consumed_at, created_at
                 FROM auth_challenges
                 WHERE token_hash = ?",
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

            let ch_id: String = ch.try_get("id")?;
            let ch_purpose: String = ch.try_get("purpose")?;
            let ch_user_id: String = ch.try_get("user_id")?;
            let ch_expected_tv: i64 = ch.try_get("expected_token_version")?;
            let ch_peer_id: Option<String> = ch.try_get("peer_id")?;
            let ch_device_uuid: Option<Vec<u8>> = ch.try_get("device_uuid")?;
            let ch_device_info: Option<String> = ch.try_get("device_info_json")?;
            let ch_expires_ms: i64 = ch.try_get("expires_at")?;
            let ch_consumed_ms: Option<i64> = ch.try_get("consumed_at")?;
            let ch_created_ms: i64 = ch.try_get("created_at")?;

            if AuthChallengePurpose::parse(&ch_purpose) != Some(input.expected_purpose)
                || ch_consumed_ms.is_some()
                || ch_expires_ms <= now
            {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "MFA challenge is invalid, expired, or already used".to_owned(),
                ));
            }

            // Verify optional device binding for client_tfa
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

            type UserMfaRow = (
                String,
                String,
                String,
                i64,
                i64,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<i64>,
                i64,
                Option<i64>,
                i64,
            );
            let u_row: Option<UserMfaRow> = sqlx::query_as(
                "SELECT id, username, username_norm, is_active, totp_enabled, totp_secret_enc,
                        totp_recovery_codes_hashes, totp_recovery_codes_enc, totp_last_used_step,
                        mfa_failed_attempts, mfa_locked_until, token_version
                 FROM users WHERE id = ?",
            )
            .bind(&ch_user_id)
            .fetch_optional(&mut *tx)
            .await?;

            let Some((
                uid,
                username,
                username_norm,
                is_active,
                totp_enabled,
                secret_enc,
                recovery_hashes,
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

            // Account deactivated, token_version changed, or 2FA reset -> invalidate challenge
            // WITHOUT touching mfa_failed_attempts!
            if is_active == 0 || token_version != ch_expected_tv || totp_enabled == 0 {
                sqlx::query(
                    "UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                )
                .bind(now)
                .bind(&ch_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return Err(StoreError::Forbidden(
                    "MFA challenge invalidated by account or 2FA status change".to_owned(),
                ));
            }

            // Optional username match (client Round 2)
            if let Some(ref raw_uname) = input.expected_username
                && !raw_uname.trim().is_empty()
                && normalize_identifier(raw_uname) != username_norm
            {
                tx.rollback().await?;
                return Err(StoreError::Forbidden(
                    "username does not match MFA challenge".to_owned(),
                ));
            }

            // Lockout check (before testing code)
            if let Some(until_ms) = locked_until
                && until_ms > now
            {
                tx.rollback().await?;
                let locked_until_dt = try_ms_to_dt(until_ms, "users.mfa_locked_until")?;
                return Ok(MfaVerifyOutcome::LockedOut {
                    locked_until: locked_until_dt,
                });
            }

            // 1. Try 6-digit TOTP code
            let mut matched_step: Option<i64> = None;
            if let Some(ref enc) = secret_enc {
                let b32_bytes = self
                    .envelope
                    .decrypt("users", &uid, "totp_secret_enc", enc)?;
                let b32 = String::from_utf8(b32_bytes.to_vec())
                    .map_err(|e| StoreError::Crypto(format!("invalid UTF-8 TOTP secret: {e}")))?;
                let raw = base32_decode(&b32)
                    .map_err(|e| StoreError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;
                matched_step =
                    verify_totp_code(&raw, &input.code, now_dt.unix_timestamp(), last_used_step);
            }

            if let Some(step) = matched_step {
                sqlx::query(
                    "UPDATE users
                     SET totp_last_used_step = ?, mfa_failed_attempts = 0, mfa_locked_until = NULL,
                         updated_at = MAX(updated_at, ?)
                     WHERE id = ? AND token_version = ?",
                )
                .bind(step)
                .bind(now)
                .bind(&uid)
                .bind(token_version)
                .execute(&mut *tx)
                .await?;

                let consumed = sqlx::query(
                    "UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                )
                .bind(now)
                .bind(&ch_id)
                .execute(&mut *tx)
                .await?;
                if consumed.rows_affected() == 0 {
                    tx.rollback().await?;
                    return Err(StoreError::Forbidden(
                        "MFA challenge already consumed".to_owned(),
                    ));
                }

                let updated_row: AdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
                )))
                .bind(&uid)
                .fetch_one(&mut *tx)
                .await?;
                let user: User = updated_row.try_into()?;
                user.validate_rfc3339_timestamps()?;

                let challenge = AuthChallengeRecord {
                    id: ch_id,
                    purpose: input.expected_purpose,
                    user_id: ch_user_id,
                    expected_token_version: ch_expected_tv,
                    peer_id: ch_peer_id,
                    device_uuid: ch_device_uuid,
                    device_info_json: ch_device_info,
                    expires_at: try_ms_to_dt(ch_expires_ms, "auth_challenges.expires_at")?,
                    consumed_at: try_opt_ms_to_dt(Some(now), "auth_challenges.consumed_at")?,
                    created_at: try_ms_to_dt(ch_created_ms, "auth_challenges.created_at")?,
                };
                tx.commit().await?;
                return Ok(MfaVerifyOutcome::Verified {
                    user: Box::new(user),
                    challenge: Box::new(challenge),
                    used_recovery_code: false,
                });
            }

            // 2. Try single-use recovery code (Web MFA only; never touches totp_last_used_step!)
            if let Some((snap_uid, snap_hashes, snap_enc, eval)) = pre_recovery {
                if snap_uid != uid || (recovery_hashes, recovery_enc) != (snap_hashes, snap_enc) {
                    // Benign concurrent mutation (e.g. migration or another code redeemed): retry without counting failure.
                    tx.rollback().await?;
                    if attempt < 2 {
                        continue;
                    }
                    return Err(StoreError::Conflict(
                        "concurrent TOTP recovery code update; please retry".to_owned(),
                    ));
                }
                if let RecoveryEvalResult::Matched {
                    next_hashes_json,
                    remaining_count,
                } = eval
                {
                    sqlx::query(
                        "UPDATE users
                         SET totp_recovery_codes_hashes = ?, totp_recovery_codes_enc = NULL,
                             mfa_failed_attempts = 0, mfa_locked_until = NULL,
                             updated_at = MAX(updated_at, ?)
                         WHERE id = ? AND token_version = ?",
                    )
                    .bind(&next_hashes_json)
                    .bind(now)
                    .bind(&uid)
                    .bind(token_version)
                    .execute(&mut *tx)
                    .await?;

                    let consumed = sqlx::query(
                        "UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                    )
                    .bind(now)
                    .bind(&ch_id)
                    .execute(&mut *tx)
                    .await?;
                    if consumed.rows_affected() == 0 {
                        tx.rollback().await?;
                        return Err(StoreError::Forbidden(
                            "MFA challenge already consumed".to_owned(),
                        ));
                    }

                    let meta =
                        serde_json::json!({ "remaining_codes": remaining_count }).to_string();
                    Self::insert_security_audit_tx(
                        &mut tx,
                        SecurityAuditInput {
                            event_type: "auth.mfa_recovery_code_used",
                            actor_user_id: Some(&uid),
                            actor_username: Some(&username),
                            actor_ip: input.actor_ip.as_deref(),
                            target_type: Some("user"),
                            target_id: Some(&uid),
                            metadata_json: Some(&meta),
                        },
                    )
                    .await?;

                    let updated_row: AdminUserRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {SQL_USER_COLS} FROM users WHERE id = ?"
                    )))
                    .bind(&uid)
                    .fetch_one(&mut *tx)
                    .await?;
                    let user: User = updated_row.try_into()?;
                    user.validate_rfc3339_timestamps()?;

                    let challenge = AuthChallengeRecord {
                        id: ch_id,
                        purpose: input.expected_purpose,
                        user_id: ch_user_id,
                        expected_token_version: ch_expected_tv,
                        peer_id: ch_peer_id,
                        device_uuid: ch_device_uuid,
                        device_info_json: ch_device_info,
                        expires_at: try_ms_to_dt(ch_expires_ms, "auth_challenges.expires_at")?,
                        consumed_at: try_opt_ms_to_dt(Some(now), "auth_challenges.consumed_at")?,
                        created_at: try_ms_to_dt(ch_created_ms, "auth_challenges.created_at")?,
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
                compute_next_mfa_failure(failed_attempts, locked_until, now);
            sqlx::query(
                "UPDATE users SET mfa_failed_attempts = ?, mfa_locked_until = ?
                 WHERE id = ? AND token_version = ?",
            )
            .bind(next_attempts)
            .bind(next_lock)
            .bind(&uid)
            .bind(token_version)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            if let Some(lock_ms) = next_lock {
                return Ok(MfaVerifyOutcome::LockedOut {
                    locked_until: try_ms_to_dt(lock_ms, "users.mfa_locked_until")?,
                });
            } else {
                return Ok(MfaVerifyOutcome::InvalidCode);
            }
        }
        Err(StoreError::Conflict(
            "concurrent TOTP recovery code update; please retry".to_owned(),
        ))
    }

    /// Batch-migrates any remaining legacy AEAD `totp_recovery_codes_enc` rows into one-way salted
    /// Argon2id hashes (`totp_recovery_codes_hashes`) using off-thread hashing and per-user CAS
    /// commits so live logins are never blocked or corrupted (P2-01).
    pub async fn migrate_legacy_recovery_codes(&self) -> Result<u64, StoreError> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT id, totp_recovery_codes_enc
             FROM users
             WHERE totp_recovery_codes_enc IS NOT NULL
               AND totp_recovery_codes_hashes IS NULL",
        )
        .fetch_all(&self.read_pool)
        .await?;

        let mut migrated = 0u64;
        for (uid, rec_enc) in rows {
            let rec_bytes =
                self.envelope
                    .decrypt("users", &uid, "totp_recovery_codes_enc", &rec_enc)?;
            let codes: Vec<String> = serde_json::from_slice(&rec_bytes)
                .map_err(|e| StoreError::Crypto(format!("invalid recovery codes JSON: {e}")))?;
            let hashes_json = hash_recovery_codes_async(uid.clone(), codes).await?;

            let now = now_ms();
            let mut tx = self.begin_write().await?;
            let res = sqlx::query(
                "UPDATE users
                 SET totp_recovery_codes_hashes = ?,
                     totp_recovery_codes_enc = NULL,
                     updated_at = MAX(updated_at, ?)
                 WHERE id = ?
                   AND totp_recovery_codes_enc = ?
                   AND totp_recovery_codes_hashes IS NULL",
            )
            .bind(&hashes_json)
            .bind(now)
            .bind(&uid)
            .bind(&rec_enc)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            migrated += res.rows_affected();
        }
        Ok(migrated)
    }
}

async fn resolve_preserved_provenance_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    current_oid: Option<&str>,
    current_fid: Option<&str>,
    now: i64,
) -> Result<(String, Option<String>, i64), StoreError> {
    if let Some(oid) = current_oid {
        let Some(fid) = current_fid else {
            return Err(StoreError::Forbidden(
                "OIDC session missing family identifier".to_owned(),
            ));
        };
        let prov: Option<(i64,)> = sqlx::query_as(
            "SELECT p.is_enabled
             FROM user_identities ui
             INNER JOIN oidc_providers p ON p.id = ui.provider_id
             WHERE ui.id = ? AND ui.user_id = ?",
        )
        .bind(oid)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;
        if !matches!(prov, Some((1,))) {
            return Err(StoreError::Forbidden(
                "OIDC identity or provider is no longer active".to_owned(),
            ));
        }

        let active_fam: Option<(Option<i64>, i64)> = sqlx::query_as(
            "SELECT family_authenticated_at, created_at
             FROM access_tokens
             WHERE user_id = ? AND scope = 'admin_refresh'
               AND family_id = ? AND oidc_identity_id = ?
               AND revoked_at IS NULL AND expires_at > ?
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
        Ok((
            "oidc".to_owned(),
            Some(oid.to_owned()),
            fam_auth.unwrap_or(created),
        ))
    } else if let Some(fid) = current_fid.filter(|s| !s.trim().is_empty()) {
        // Audit #03: Password sessions with a session family MUST also verify live unrevoked
        // unexpired refresh family inside the final write transaction so a concurrent logout or
        // refresh-family revocation blocks TOTP enrollment/disable/regeneration.
        let active_fam: Option<(Option<i64>, i64)> = sqlx::query_as(
            "SELECT family_authenticated_at, created_at
             FROM access_tokens
             WHERE user_id = ? AND scope = 'admin_refresh'
               AND family_id = ? AND auth_method = 'password'
               AND revoked_at IS NULL AND expires_at > ?
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(user_id)
        .bind(fid)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((fam_auth, created)) = active_fam else {
            return Err(StoreError::Forbidden(
                "session family has been revoked or expired".to_owned(),
            ));
        };
        Ok(("password".to_owned(), None, fam_auth.unwrap_or(created)))
    } else {
        Ok(("password".to_owned(), None, now))
    }
}
