use crate::error::StoreError;
use crate::models::{
    AdminSessionLiveness, AdmissionDeviceSnapshot, AdmissionSnapshot, AdmissionTokenRecord,
    AuthChallengePurpose, AuthChallengeRecord, ChangeOwnPasswordInput,
    CompleteForcedPasswordChangeInput, CreateAuthChallengeInput, DEFAULT_AUDIT_RETENTION_DAYS,
    RotatedAdminSession, SETTING_ADMISSION_DEFAULT_DEVICE_STATUS, SETTING_ADMISSION_POLICY_MODE,
    SETTING_AUDIT_RETENTION_DAYS, SETTING_AUTH_PASSWORD_POLICY, SecurityAuditInput, User,
    is_internal_setting_key,
};
use crate::postgres::admin::PgAdminUserRow;
use crate::postgres::{PgStore, parse_uuid};
use cinder_core::{
    AdmissionPolicyConfig, AdmissionPolicyMode, DefaultDeviceStatus, PasswordPolicy,
};
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use std::collections::HashMap;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
struct PgAuthChallengeRow {
    id: Uuid,
    purpose: String,
    user_id: Uuid,
    expected_token_version: i64,
    peer_id: Option<String>,
    device_uuid: Option<Vec<u8>>,
    device_info_json: Option<Value>,
    expires_at: OffsetDateTime,
    consumed_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgAuthChallengeRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            purpose: row.try_get("purpose")?,
            user_id: row.try_get("user_id")?,
            expected_token_version: row.try_get("expected_token_version")?,
            peer_id: row.try_get("peer_id")?,
            device_uuid: row.try_get("device_uuid")?,
            device_info_json: row.try_get("device_info_json")?,
            expires_at: row.try_get("expires_at")?,
            consumed_at: row.try_get("consumed_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl TryFrom<PgAuthChallengeRow> for AuthChallengeRecord {
    type Error = StoreError;

    fn try_from(r: PgAuthChallengeRow) -> Result<Self, StoreError> {
        let purpose = AuthChallengePurpose::parse(&r.purpose).ok_or_else(|| {
            StoreError::CorruptData(format!("unknown auth_challenges.purpose '{}'", r.purpose))
        })?;
        Ok(Self {
            id: r.id.to_string(),
            purpose,
            user_id: r.user_id.to_string(),
            expected_token_version: r.expected_token_version,
            peer_id: r.peer_id,
            device_uuid: r.device_uuid,
            device_info_json: r.device_info_json.map(|v| v.to_string()),
            expires_at: r.expires_at,
            consumed_at: r.consumed_at,
            created_at: r.created_at,
        })
    }
}

impl PgStore {
    pub async fn ensure_default_system_settings(&self) -> Result<(), StoreError> {
        let now = OffsetDateTime::now_utc();
        let defaults = [
            (
                SETTING_AUDIT_RETENTION_DAYS,
                json!(DEFAULT_AUDIT_RETENTION_DAYS),
            ),
            (
                SETTING_ADMISSION_POLICY_MODE,
                json!(AdmissionPolicyMode::default().as_str()),
            ),
            (
                SETTING_ADMISSION_DEFAULT_DEVICE_STATUS,
                json!(DefaultDeviceStatus::default().as_str()),
            ),
        ];
        let mut tx = self.pool.begin().await?;
        for (key, val) in defaults {
            sqlx::query(
                "INSERT INTO system_settings (key, value_json, updated_by, updated_at)
                 VALUES ($1, $2, 'startup:default', $3)
                 ON CONFLICT (key) DO NOTHING",
            )
            .bind(key)
            .bind(&val)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_admission_policy(&self) -> Result<AdmissionPolicyConfig, StoreError> {
        let policy_mode = match self
            .get_system_setting(SETTING_ADMISSION_POLICY_MODE)
            .await?
        {
            Some(val) => serde_json::from_value::<AdmissionPolicyMode>(val).map_err(|err| {
                StoreError::CorruptData(format!(
                    "invalid system_settings['{SETTING_ADMISSION_POLICY_MODE}']: {err}"
                ))
            })?,
            None => AdmissionPolicyMode::default(),
        };
        let default_device_status = match self
            .get_system_setting(SETTING_ADMISSION_DEFAULT_DEVICE_STATUS)
            .await?
        {
            Some(val) => serde_json::from_value::<DefaultDeviceStatus>(val).map_err(|err| {
                StoreError::CorruptData(format!(
                    "invalid system_settings['{SETTING_ADMISSION_DEFAULT_DEVICE_STATUS}']: {err}"
                ))
            })?,
            None => DefaultDeviceStatus::default(),
        };
        Ok(AdmissionPolicyConfig {
            policy_mode,
            default_device_status,
        })
    }

    pub(crate) async fn get_default_device_status_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<DefaultDeviceStatus, StoreError> {
        let row: Option<(Value,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = $1")
                .bind(SETTING_ADMISSION_DEFAULT_DEVICE_STATUS)
                .fetch_optional(&mut **tx)
                .await?;
        match row {
            Some((val,)) => serde_json::from_value::<DefaultDeviceStatus>(val).map_err(|err| {
                StoreError::CorruptData(format!(
                    "invalid system_settings['{SETTING_ADMISSION_DEFAULT_DEVICE_STATUS}']: {err}"
                ))
            }),
            None => Ok(DefaultDeviceStatus::default()),
        }
    }

    pub async fn get_system_setting(&self, key: &str) -> Result<Option<Value>, StoreError> {
        let row: Option<(Value,)> =
            sqlx::query_as("SELECT value_json FROM system_settings WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(v,)| v))
    }

    pub async fn get_password_policy(&self) -> Result<PasswordPolicy, StoreError> {
        match self
            .get_system_setting(SETTING_AUTH_PASSWORD_POLICY)
            .await?
        {
            Some(val) => {
                let policy: PasswordPolicy = serde_json::from_value(val).map_err(|err| {
                    StoreError::CorruptData(format!(
                        "invalid system_settings['{SETTING_AUTH_PASSWORD_POLICY}']: {err}"
                    ))
                })?;
                policy.validate().map_err(|err| {
                    StoreError::CorruptData(format!(
                        "out-of-range system_settings['{SETTING_AUTH_PASSWORD_POLICY}']: {err}"
                    ))
                })?;
                Ok(policy)
            }
            None => Ok(PasswordPolicy::default()),
        }
    }

    pub async fn get_system_settings_whitelisted(
        &self,
        keys: &[&str],
    ) -> Result<HashMap<String, Value>, StoreError> {
        let mut out = HashMap::new();
        for &key in keys {
            if is_internal_setting_key(key) {
                return Err(StoreError::Forbidden(format!(
                    "internal setting '{key}' is not readable via settings API"
                )));
            }
            if let Some(val) = self.get_system_setting(key).await? {
                out.insert(key.to_owned(), val);
            }
        }
        Ok(out)
    }

    pub async fn update_system_settings_audited(
        &self,
        updates: &[(String, Value)],
        actor_user_id: Option<&str>,
        actor_username: Option<&str>,
        actor_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        self.update_system_settings_audited_guarded(
            updates,
            actor_user_id,
            actor_username,
            actor_ip,
            None,
        )
        .await
    }

    pub async fn update_system_settings_audited_guarded(
        &self,
        updates: &[(String, Value)],
        actor_user_id: Option<&str>,
        actor_username: Option<&str>,
        actor_ip: Option<&str>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        for (key, _) in updates {
            if is_internal_setting_key(key) {
                return Err(StoreError::Forbidden(format!(
                    "internal setting '{key}' cannot be modified"
                )));
            }
        }
        if updates.is_empty() && actor_guard.is_none() {
            return Ok(());
        }

        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            crate::postgres::lock_admin_guard_tx(&mut tx).await?;
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        if updates.is_empty() {
            tx.rollback().await?;
            return Ok(());
        }
        let mut updated_keys = Vec::with_capacity(updates.len());
        for (key, val) in updates {
            sqlx::query(
                "INSERT INTO system_settings (key, value_json, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (key) DO UPDATE SET
                     value_json = EXCLUDED.value_json,
                     updated_by = EXCLUDED.updated_by,
                     updated_at = EXCLUDED.updated_at",
            )
            .bind(key)
            .bind(val)
            .bind(actor_user_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            updated_keys.push(key.as_str());
        }

        let meta = json!({ "keys": updated_keys }).to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "settings.updated",
                actor_user_id,
                actor_username,
                actor_ip,
                target_type: Some("system_settings"),
                target_id: None,
                metadata_json: Some(&meta),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn create_auth_challenge(
        &self,
        input: CreateAuthChallengeInput,
    ) -> Result<AuthChallengeRecord, StoreError> {
        let id = Uuid::now_v7();
        let uid = parse_uuid(&input.user_id, "user_id")?;
        let peer_id = crate::models::validate_opt_peer_id(input.peer_id.as_deref())?;
        let now = OffsetDateTime::now_utc();
        let device_info_val: Option<Value> =
            crate::models::normalize_audit_json_value(input.device_info_json.as_deref());

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO auth_challenges (
                id, purpose, token_hash, user_id, expected_token_version,
                peer_id, device_uuid, device_info_json, expires_at, consumed_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10)",
        )
        .bind(id)
        .bind(input.purpose.as_str())
        .bind(&input.token_hash)
        .bind(uid)
        .bind(input.expected_token_version)
        .bind(peer_id)
        .bind(&input.device_uuid)
        .bind(&device_info_val)
        .bind(input.expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let row: PgAuthChallengeRow = sqlx::query_as(
            "SELECT id, purpose, user_id, expected_token_version, peer_id, device_uuid,
                    device_info_json, expires_at, consumed_at, created_at
             FROM auth_challenges WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        row.try_into()
    }

    pub async fn get_auth_challenge_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthChallengeRecord>, StoreError> {
        let row: Option<PgAuthChallengeRow> = sqlx::query_as(
            "SELECT id, purpose, user_id, expected_token_version, peer_id, device_uuid,
                    device_info_json, expires_at, consumed_at, created_at
             FROM auth_challenges WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(TryInto::try_into).transpose()
    }

    pub async fn complete_forced_password_change(
        &self,
        input: CompleteForcedPasswordChangeInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        let now = OffsetDateTime::now_utc();
        let new_tok_id = Uuid::now_v7();
        let new_family_id = Uuid::now_v7().to_string();

        // R10: Pre-read optional prior browser refresh cookie so its family advisory lock can be
        // acquired BEFORE L2 users (matching F10 lock order) and revoked atomically on commit.
        let prev_hint: Option<(Uuid, Uuid, Option<String>)> = if let Some(ref prev_hash) =
            input.prev_refresh_token_hash
            && prev_hash != &input.new_refresh_token_hash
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
        // Lock hint: lookup user_id first, then lock L2 users FOR UPDATE before locking auth_challenges
        let ch_hint: Option<(Uuid, Uuid)> =
            sqlx::query_as("SELECT id, user_id FROM auth_challenges WHERE token_hash = $1")
                .bind(&input.challenge_token_hash)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((ch_id, uid)) = ch_hint else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "invalid or expired password-change challenge".to_owned(),
            ));
        };

        let user_row: Option<PgAdminUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1 FOR UPDATE"
        ))
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;

        let ch: Option<PgAuthChallengeRow> = sqlx::query_as(
            "SELECT id, purpose, user_id, expected_token_version, peer_id, device_uuid,
                    device_info_json, expires_at, consumed_at, created_at
             FROM auth_challenges WHERE id = $1 FOR UPDATE",
        )
        .bind(ch_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(ch) = ch else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "invalid or expired password-change challenge".to_owned(),
            ));
        };
        if ch.purpose != AuthChallengePurpose::WebForcePwChange.as_str()
            || ch.consumed_at.is_some()
            || ch.expires_at <= now
        {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "invalid or expired password-change challenge".to_owned(),
            ));
        }

        let Some(user_row) = user_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("user no longer exists".to_owned()));
        };
        let cur_user: User = user_row.into();
        if !cur_user.is_active || cur_user.token_version != ch.expected_token_version {
            let _ = sqlx::query(
                "UPDATE auth_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL",
            )
            .bind(now)
            .bind(ch.id)
            .execute(&mut *tx)
            .await;
            tx.commit().await?;
            return Err(StoreError::Forbidden(
                "password-change challenge is no longer valid".to_owned(),
            ));
        }
        if cur_user.password_hash.is_none() {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "OIDC-only accounts cannot change a local password".to_owned(),
            ));
        }

        let consumed = sqlx::query(
            "UPDATE auth_challenges
             SET consumed_at = $1
             WHERE id = $2
               AND purpose = 'web_force_pw_change'
               AND expected_token_version = $3
               AND expires_at > $4
               AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(ch.id)
        .bind(cur_user.token_version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if consumed.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "password-change challenge was already used or expired".to_owned(),
            ));
        }

        let next_tv = cur_user.token_version.saturating_add(1);
        sqlx::query(
            "UPDATE users
             SET password_hash = $1, must_change_password = FALSE, password_changed_at = $2,
                 totp_pending_secret_enc = NULL, totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 token_version = $3, last_login_at = $4, updated_at = $5
             WHERE id = $6 AND token_version = $7",
        )
        .bind(&input.new_password_hash)
        .bind(now)
        .bind(next_tv)
        .bind(now)
        .bind(now)
        .bind(uid)
        .bind(cur_user.token_version)
        .execute(&mut *tx)
        .await?;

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

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, 'password', NULL, $5, $6, $7, $8, $9)",
        )
        .bind(new_tok_id)
        .bind(uid)
        .bind(&input.new_refresh_token_hash)
        .bind(&new_family_id)
        .bind(now)
        .bind(&input.actor_ip)
        .bind(now)
        .bind(input.new_refresh_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let meta = json!({ "reason": "forced_first_login" }).to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.password_changed",
                actor_user_id: Some(&cur_user.id),
                actor_username: Some(&cur_user.username),
                actor_ip: input.actor_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&cur_user.id),
                metadata_json: Some(&meta),
            },
        )
        .await?;

        let updated_row: PgAdminUserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1"
        ))
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        let updated: User = updated_row.into();
        if let Err(err) = updated.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        // R10 + Reaudit #02: Atomically revoke prior browser refresh family right before commit.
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
        Ok(RotatedAdminSession {
            user: updated,
            auth_method: "password".to_owned(),
            oidc_identity_id: None,
            family_id: new_family_id,
            family_authenticated_at: now,
            revoked_prev_families,
        })
    }

    pub async fn change_own_password(
        &self,
        input: ChangeOwnPasswordInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        let uid = parse_uuid(&input.user_id, "user_id")?;
        let now = OffsetDateTime::now_utc();
        let new_tok_id = Uuid::now_v7();
        let new_family_id = Uuid::now_v7().to_string();

        let mut tx = self.pool.begin().await?;
        let user_row: Option<PgAdminUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1 FOR UPDATE"
        ))
        .bind(uid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(user_row) = user_row else {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("user no longer exists".to_owned()));
        };
        let cur_user: User = user_row.into();
        if !cur_user.is_active {
            tx.rollback().await?;
            return Err(StoreError::Forbidden("account is disabled".to_owned()));
        }
        if cur_user.password_hash.is_none() {
            tx.rollback().await?;
            return Err(StoreError::Validation(
                "OIDC-only accounts cannot change a local password".to_owned(),
            ));
        }
        if cur_user.token_version != input.expected_token_version {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account credentials changed concurrently; please sign in again".to_owned(),
            ));
        }

        let next_tv = cur_user.token_version.saturating_add(1);
        let res = sqlx::query(
            "UPDATE users
             SET password_hash = $1, must_change_password = FALSE, password_changed_at = $2,
                 totp_pending_secret_enc = NULL, totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 token_version = $3, updated_at = $4
             WHERE id = $5 AND token_version = $6",
        )
        .bind(&input.new_password_hash)
        .bind(now)
        .bind(next_tv)
        .bind(now)
        .bind(uid)
        .bind(cur_user.token_version)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "account credentials changed concurrently".to_owned(),
            ));
        }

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

        sqlx::query(
            "INSERT INTO access_tokens (
                id, user_id, token_hash, scope, family_id, auth_method, oidc_identity_id,
                family_authenticated_at, created_ip, last_used_at, expires_at, created_at
             ) VALUES ($1, $2, $3, 'admin_refresh', $4, 'password', NULL, $5, $6, $7, $8, $9)",
        )
        .bind(new_tok_id)
        .bind(uid)
        .bind(&input.new_refresh_token_hash)
        .bind(&new_family_id)
        .bind(now)
        .bind(&input.actor_ip)
        .bind(now)
        .bind(input.new_refresh_expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let meta = json!({ "reason": "self_service" }).to_string();
        Self::insert_security_audit_tx(
            &mut tx,
            SecurityAuditInput {
                event_type: "user.password_changed",
                actor_user_id: Some(&cur_user.id),
                actor_username: Some(&cur_user.username),
                actor_ip: input.actor_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&cur_user.id),
                metadata_json: Some(&meta),
            },
        )
        .await?;

        let updated_row: PgAdminUserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1"
        ))
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        let updated: User = updated_row.into();
        if let Err(err) = updated.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        tx.commit().await?;
        Ok(RotatedAdminSession {
            user: updated,
            auth_method: "password".to_owned(),
            oidc_identity_id: None,
            family_id: new_family_id,
            family_authenticated_at: now,
            revoked_prev_families: None,
        })
    }

    pub async fn reset_user_password_admin(
        &self,
        user_id: &str,
        new_password_hash: &str,
        must_change_password: bool,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        self.reset_user_password_admin_guarded(
            user_id,
            new_password_hash,
            must_change_password,
            audit,
            None,
        )
        .await
    }

    pub async fn reset_user_password_admin_guarded(
        &self,
        user_id: &str,
        new_password_hash: &str,
        must_change_password: bool,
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
        let pw_changed_at = if must_change_password {
            None
        } else {
            Some(now)
        };
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            crate::postgres::lock_admin_guard_tx(&mut tx).await?;
            Self::lock_actor_and_target_users_pg_tx(&mut tx, guard, uid).await?;
        }

        let existing: Option<(i64,)> =
            sqlx::query_as("SELECT token_version FROM users WHERE id = $1 FOR UPDATE")
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((cur_tv,)) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };

        sqlx::query(
            "UPDATE users
             SET password_hash = $1, must_change_password = $2, password_changed_at = $3,
                 totp_pending_secret_enc = NULL, totp_pending_setup_id = NULL,
                 totp_pending_expires_at = NULL,
                 token_version = $4, updated_at = $5
             WHERE id = $6",
        )
        .bind(new_password_hash)
        .bind(must_change_password)
        .bind(pw_changed_at)
        .bind(cur_tv.saturating_add(1))
        .bind(now)
        .bind(uid)
        .execute(&mut *tx)
        .await?;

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

        let canonical_id = uid.to_string();
        if let Some(mut audit_input) = audit {
            audit_input.target_id = Some(&canonical_id);
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated_row: PgAdminUserRow = sqlx::query_as(concat!(
            "SELECT ",
            sql_user_cols!(),
            " FROM users WHERE id = $1"
        ))
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        let user: User = updated_row.into();
        if let Err(err) = user.validate_rfc3339_timestamps() {
            tx.rollback().await?;
            return Err(err);
        }

        tx.commit().await?;
        Ok(user)
    }

    pub async fn check_admin_session_liveness(
        &self,
        user_id: &str,
        oidc_identity_id: Option<&str>,
        family_id: Option<&str>,
    ) -> Result<Option<AdminSessionLiveness>, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Ok(None);
        };
        let row: Option<(bool, String, i64, bool)> = sqlx::query_as(
            "SELECT is_active, role, token_version, must_change_password FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_optional(&self.pool)
        .await?;

        let Some((is_active, role, token_version, must_change_password)) = row else {
            return Ok(None);
        };

        let oidc_family_alive = match (oidc_identity_id, family_id) {
            (None, None) => true,
            (Some(_), None) => false,
            (None, Some(fid)) => {
                let now = OffsetDateTime::now_utc();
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
                .bind(uid)
                .bind(fid)
                .bind(now)
                .fetch_optional(&self.pool)
                .await?;
                alive.is_some()
            }
            (Some(oid), Some(fid)) => {
                if let Ok(oid_uuid) = Uuid::parse_str(oid.trim()) {
                    let now = OffsetDateTime::now_utc();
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
                    .bind(uid)
                    .bind(now)
                    .fetch_optional(&self.pool)
                    .await?;
                    alive.is_some()
                } else {
                    false
                }
            }
        };

        Ok(Some(AdminSessionLiveness {
            is_active,
            role,
            token_version,
            must_change_password,
            oidc_family_alive,
        }))
    }

    /// Atomically reads admission policy, target device, optional client token/user/OIDC state,
    /// and optional device group ACL within a SINGLE PostgreSQL `REPEATABLE READ READ ONLY`
    /// snapshot transaction (F05).
    pub async fn load_admission_snapshot(
        &self,
        target_peer_id: &str,
        token_hash: Option<&str>,
        token_id: Option<&str>,
    ) -> Result<AdmissionSnapshot, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let setting_rows: Vec<(String, Value)> =
            sqlx::query_as("SELECT key, value_json FROM system_settings WHERE key IN ($1, $2)")
                .bind(SETTING_ADMISSION_POLICY_MODE)
                .bind(SETTING_ADMISSION_DEFAULT_DEVICE_STATUS)
                .fetch_all(&mut *tx)
                .await?;
        let mut policy_mode = AdmissionPolicyMode::default();
        for (k, val) in setting_rows {
            if k == SETTING_ADMISSION_POLICY_MODE {
                policy_mode =
                    serde_json::from_value::<AdmissionPolicyMode>(val).map_err(|err| {
                        StoreError::CorruptData(format!(
                            "invalid system_settings['{SETTING_ADMISSION_POLICY_MODE}']: {err}"
                        ))
                    })?;
            } else if k == SETTING_ADMISSION_DEFAULT_DEVICE_STATUS {
                let _ = serde_json::from_value::<DefaultDeviceStatus>(val).map_err(|err| {
                    StoreError::CorruptData(format!(
                        "invalid system_settings['{SETTING_ADMISSION_DEFAULT_DEVICE_STATUS}']: {err}"
                    ))
                })?;
            }
        }

        type PgDevSnapRow = (Uuid, i64, String, Option<Uuid>, Option<Uuid>);
        let dev_row: Option<PgDevSnapRow> = sqlx::query_as(
            "SELECT id, peer_id_binding_version, status, owner_user_id, device_group_id
             FROM devices WHERE peer_id = $1",
        )
        .bind(target_peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let device =
            dev_row.map(
                |(id, ver, status, owner_uid, group_uid)| AdmissionDeviceSnapshot {
                    id: id.to_string(),
                    peer_id_binding_version: ver,
                    status,
                    owner_user_id: owner_uid.map(|u| u.to_string()),
                    device_group_id: group_uid.map(|g| g.to_string()),
                },
            );

        let token_record = if let Some(tid) = token_id {
            Self::query_client_token_admission_exec(&mut *tx, true, tid).await?
        } else if let Some(thash) = token_hash {
            Self::query_client_token_admission_exec(&mut *tx, false, thash).await?
        } else {
            None
        };

        let need_acl_check = policy_mode == AdmissionPolicyMode::StrictAcl
            || token_record
                .as_ref()
                .is_some_and(|tr| tr.client_kind == "webclient");
        let has_device_acl = if need_acl_check
            && let (Some(dev), Some(tr)) = (device.as_ref(), token_record.as_ref())
            && dev.owner_user_id.as_deref() != Some(tr.user_id.as_str())
            && !matches!(tr.user_role.as_str(), "admin" | "operator")
            && let Some(ref dgid_str) = dev.device_group_id
            && let (Ok(uid), Ok(dgid)) = (
                Uuid::parse_str(tr.user_id.trim()),
                Uuid::parse_str(dgid_str.trim()),
            ) {
            let acl_row: Option<(i32,)> = sqlx::query_as(
                "SELECT 1
                 FROM device_group_acls a
                 WHERE a.device_group_id = $1
                   AND (
                       (a.principal_type = 'user' AND a.principal_id = $2)
                       OR (a.principal_type = 'user_group' AND a.principal_id IN (
                           SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                       ))
                   )
                 LIMIT 1",
            )
            .bind(dgid)
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await?;
            acl_row.is_some()
        } else {
            false
        };

        tx.commit().await?;
        Ok(AdmissionSnapshot {
            policy_mode,
            device,
            token_record,
            has_device_acl,
        })
    }

    async fn query_client_token_admission_exec<'e, E>(
        executor: E,
        where_by_id: bool,
        key: &str,
    ) -> Result<Option<AdmissionTokenRecord>, StoreError>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        #[derive(Debug)]
        struct PgAdmissionRow {
            token_id: Uuid,
            user_id: Uuid,
            user_role: String,
            user_is_active: bool,
            user_token_version: i64,
            user_must_change_password: bool,
            auth_method: String,
            oidc_identity_id: Option<Uuid>,
            oidc_provider_id: Option<Uuid>,
            oidc_provider_enabled: Option<bool>,
            token_revoked_at: Option<OffsetDateTime>,
            token_expires_at: Option<OffsetDateTime>,
            reported_peer_id: Option<String>,
            client_kind: String,
            session_family_id: Option<String>,
            session_family_alive: bool,
            bound_target_device_id: Option<Uuid>,
            bound_target_binding_version: Option<i64>,
        }
        impl<'r> FromRow<'r, PgRow> for PgAdmissionRow {
            fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
                Ok(Self {
                    token_id: row.try_get("token_id")?,
                    user_id: row.try_get("user_id")?,
                    user_role: row.try_get("user_role")?,
                    user_is_active: row.try_get("user_is_active")?,
                    user_token_version: row.try_get("user_token_version")?,
                    user_must_change_password: row.try_get("user_must_change_password")?,
                    auth_method: row.try_get("auth_method")?,
                    oidc_identity_id: row.try_get("oidc_identity_id")?,
                    oidc_provider_id: row.try_get("oidc_provider_id")?,
                    oidc_provider_enabled: row.try_get("oidc_provider_enabled")?,
                    token_revoked_at: row.try_get("token_revoked_at")?,
                    token_expires_at: row.try_get("token_expires_at")?,
                    reported_peer_id: row.try_get("reported_peer_id")?,
                    client_kind: row.try_get("client_kind")?,
                    session_family_id: row.try_get("session_family_id")?,
                    session_family_alive: row.try_get("session_family_alive")?,
                    bound_target_device_id: row.try_get("bound_target_device_id")?,
                    bound_target_binding_version: row.try_get("bound_target_binding_version")?,
                })
            }
        }

        let now = OffsetDateTime::now_utc();
        let row: Option<PgAdmissionRow> = if where_by_id {
            let Ok(tok_uuid) = Uuid::parse_str(key.trim()) else {
                return Ok(None);
            };
            sqlx::query_as(
                "SELECT t.id AS token_id, t.user_id, u.role AS user_role, u.is_active AS user_is_active,
                        u.token_version AS user_token_version, u.must_change_password AS user_must_change_password,
                        t.auth_method, t.oidc_identity_id, ui.provider_id AS oidc_provider_id,
                        p.is_enabled AS oidc_provider_enabled,
                        t.revoked_at AS token_revoked_at, t.expires_at AS token_expires_at,
                        t.peer_id AS reported_peer_id, t.client_kind, t.family_id AS session_family_id,
                        EXISTS (
                            SELECT 1 FROM access_tokens f
                            WHERE f.user_id = t.user_id
                              AND f.family_id = t.family_id
                              AND f.scope = 'admin_refresh'
                              AND f.revoked_at IS NULL
                              AND (f.expires_at IS NULL OR f.expires_at > $2)
                        ) AS session_family_alive,
                        t.bound_target_device_id, t.bound_target_binding_version
                 FROM access_tokens t
                 INNER JOIN users u ON u.id = t.user_id
                 LEFT JOIN user_identities ui ON ui.id = t.oidc_identity_id AND ui.user_id = t.user_id
                 LEFT JOIN oidc_providers p ON p.id = ui.provider_id
                 WHERE t.id = $1 AND t.scope = 'client'",
            )
            .bind(tok_uuid)
            .bind(now)
            .fetch_optional(executor)
            .await?
        } else {
            sqlx::query_as(
                "SELECT t.id AS token_id, t.user_id, u.role AS user_role, u.is_active AS user_is_active,
                        u.token_version AS user_token_version, u.must_change_password AS user_must_change_password,
                        t.auth_method, t.oidc_identity_id, ui.provider_id AS oidc_provider_id,
                        p.is_enabled AS oidc_provider_enabled,
                        t.revoked_at AS token_revoked_at, t.expires_at AS token_expires_at,
                        t.peer_id AS reported_peer_id, t.client_kind, t.family_id AS session_family_id,
                        EXISTS (
                            SELECT 1 FROM access_tokens f
                            WHERE f.user_id = t.user_id
                              AND f.family_id = t.family_id
                              AND f.scope = 'admin_refresh'
                              AND f.revoked_at IS NULL
                              AND (f.expires_at IS NULL OR f.expires_at > $2)
                        ) AS session_family_alive,
                        t.bound_target_device_id, t.bound_target_binding_version
                 FROM access_tokens t
                 INNER JOIN users u ON u.id = t.user_id
                 LEFT JOIN user_identities ui ON ui.id = t.oidc_identity_id AND ui.user_id = t.user_id
                 LEFT JOIN oidc_providers p ON p.id = ui.provider_id
                 WHERE t.token_hash = $1 AND t.scope = 'client'",
            )
            .bind(key)
            .bind(now)
            .fetch_optional(executor)
            .await?
        };

        let Some(r) = row else {
            return Ok(None);
        };
        let oidc_identity_alive = if r.auth_method == "oidc" {
            r.oidc_identity_id.is_some() && r.oidc_provider_enabled == Some(true)
        } else {
            true
        };
        Ok(Some(AdmissionTokenRecord {
            token_id: r.token_id.to_string(),
            user_id: r.user_id.to_string(),
            user_role: r.user_role,
            user_is_active: r.user_is_active,
            user_token_version: r.user_token_version,
            user_must_change_password: r.user_must_change_password,
            auth_method: r.auth_method,
            oidc_identity_id: r.oidc_identity_id.map(|u| u.to_string()),
            oidc_provider_id: r.oidc_provider_id.map(|u| u.to_string()),
            oidc_identity_alive,
            token_revoked: r.token_revoked_at.is_some(),
            token_expires_at: r.token_expires_at,
            reported_peer_id: r.reported_peer_id,
            client_kind: r.client_kind,
            session_family_id: r.session_family_id,
            session_family_alive: r.session_family_alive,
            bound_target_device_id: r.bound_target_device_id.map(|u| u.to_string()),
            bound_target_binding_version: r.bound_target_binding_version,
        }))
    }

    pub async fn lookup_client_token_for_admission(
        &self,
        token_hash: &str,
    ) -> Result<Option<AdmissionTokenRecord>, StoreError> {
        Self::query_client_token_admission_exec(&self.pool, false, token_hash).await
    }

    pub async fn revalidate_client_token_by_id(
        &self,
        token_id: &str,
    ) -> Result<Option<AdmissionTokenRecord>, StoreError> {
        Self::query_client_token_admission_exec(&self.pool, true, token_id).await
    }

    pub async fn user_has_device_acl_access(
        &self,
        user_id: &str,
        device_group_id: &str,
    ) -> Result<bool, StoreError> {
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            return Ok(false);
        };
        let Ok(dgid) = Uuid::parse_str(device_group_id.trim()) else {
            return Ok(false);
        };
        let row: Option<(i32,)> = sqlx::query_as(
            "SELECT 1
             FROM device_group_acls a
             WHERE a.device_group_id = $1
               AND (
                   (a.principal_type = 'user' AND a.principal_id = $2)
                   OR (a.principal_type = 'user_group' AND a.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                   ))
               )
             LIMIT 1",
        )
        .bind(dgid)
        .bind(uid)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    pub async fn revoke_token_by_hash_returning(
        &self,
        token_hash: &str,
    ) -> Result<Option<(String, String)>, StoreError> {
        let now = OffsetDateTime::now_utc();
        let row: Option<(Uuid, Uuid)> = sqlx::query_as(
            "UPDATE access_tokens
             SET revoked_at = $1
             WHERE token_hash = $2 AND revoked_at IS NULL
             RETURNING id, user_id",
        )
        .bind(now)
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(tid, uid)| (tid.to_string(), uid.to_string())))
    }

    pub async fn get_webclient_saved_password(
        &self,
        user_id: &str,
        peer_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let uid = parse_uuid(user_id, "user_id")?;
        let peer_id = crate::models::validate_peer_id(peer_id)?;
        let row: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, password_enc
             FROM user_device_credentials
             WHERE user_id = $1 AND peer_id = $2
             LIMIT 1",
        )
        .bind(uid)
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((row_id, enc)) = row {
            let plain = self
                .envelope
                .decrypt(
                    "user_device_credentials",
                    &row_id.to_string(),
                    "password_enc",
                    &enc,
                )
                .map_err(|e| {
                    StoreError::Crypto(format!(
                        "failed to decrypt saved webclient password for peer '{peer_id}': {e}"
                    ))
                })?;
            let text = String::from_utf8(plain.to_vec()).map_err(|e| {
                StoreError::CorruptData(format!(
                    "saved webclient password for peer '{peer_id}' is not valid UTF-8: {e}"
                ))
            })?;
            return Ok(Some(text));
        }

        let ab_row: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT p.id, p.password_enc
             FROM address_book_peers p
             INNER JOIN address_books b ON b.id = p.ab_id
             WHERE b.owner_user_id = $1
               AND b.kind = 'personal'
               AND p.peer_id = $2
               AND p.password_enc IS NOT NULL
               AND p.password_enc != ''
             LIMIT 1",
        )
        .bind(uid)
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((row_id, enc)) = ab_row {
            let plain = self
                .envelope
                .decrypt(
                    "address_book_peers",
                    &row_id.to_string(),
                    "password_enc",
                    &enc,
                )
                .map_err(|e| {
                    StoreError::Crypto(format!(
                        "failed to decrypt personal address book password for peer '{peer_id}': {e}"
                    ))
                })?;
            let text = String::from_utf8(plain.to_vec()).map_err(|e| {
                StoreError::CorruptData(format!(
                    "personal address book password for peer '{peer_id}' is not valid UTF-8: {e}"
                ))
            })?;
            return Ok(Some(text));
        }
        Ok(None)
    }

    pub async fn upsert_webclient_saved_password_guarded(
        &self,
        guard: &crate::models::ActorAuthGuard<'_>,
        peer_id: &str,
        password_plain: &str,
    ) -> Result<(), StoreError> {
        let uid = parse_uuid(guard.user_id, "user_id")?;
        let peer_id = crate::models::validate_peer_id(peer_id)?;
        if password_plain.is_empty() || password_plain.len() > 512 {
            return Err(StoreError::Validation(
                "saved device password must be between 1 and 512 bytes".to_owned(),
            ));
        }
        let now = OffsetDateTime::now_utc();
        let row_id = Uuid::now_v7();
        let password_enc = self
            .envelope
            .encrypt(
                "user_device_credentials",
                &row_id.to_string(),
                "password_enc",
                password_plain.as_bytes(),
            )
            .map_err(|e| {
                StoreError::Crypto(format!("failed to encrypt saved device password: {e}"))
            })?;

        let mut tx = self.pool.begin().await?;
        Self::verify_actor_guard_pg_tx(&mut tx, *guard).await?;
        sqlx::query(
            "INSERT INTO user_device_credentials (id, user_id, peer_id, password_enc, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (user_id, peer_id) DO UPDATE SET
                 id = EXCLUDED.id,
                 password_enc = EXCLUDED.password_enc,
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(row_id)
        .bind(uid)
        .bind(peer_id)
        .bind(&password_enc)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_webclient_saved_password_guarded(
        &self,
        guard: &crate::models::ActorAuthGuard<'_>,
        peer_id: &str,
    ) -> Result<bool, StoreError> {
        let uid = parse_uuid(guard.user_id, "user_id")?;
        let peer_id = crate::models::validate_peer_id(peer_id)?;
        let mut tx = self.pool.begin().await?;
        Self::verify_actor_guard_pg_tx(&mut tx, *guard).await?;
        let res =
            sqlx::query("DELETE FROM user_device_credentials WHERE user_id = $1 AND peer_id = $2")
                .bind(uid)
                .bind(peer_id)
                .execute(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }
}
