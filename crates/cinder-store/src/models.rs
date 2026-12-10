use crate::StoreError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

fn validate_rfc3339_field(dt: OffsetDateTime, field: &str) -> Result<(), StoreError> {
    cinder_core::try_format_rfc3339(dt)
        .map(|_| ())
        .map_err(|err| {
            StoreError::CorruptData(format!(
                "database timestamp in '{field}' cannot be formatted as RFC 3339: {err}"
            ))
        })
}

fn validate_opt_rfc3339_field(dt: Option<OffsetDateTime>, field: &str) -> Result<(), StoreError> {
    if let Some(v) = dt {
        validate_rfc3339_field(v, field)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page<T> {
    pub total: u64,
    pub data: Vec<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub password_hash: Option<String>,
    pub role: String,
    pub is_active: bool,
    pub totp_enabled: bool,
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub password_changed_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub totp_last_used_step: Option<i64>,
    #[serde(default)]
    pub mfa_failed_attempts: i32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub mfa_locked_until: Option<OffsetDateTime>,
    pub token_version: i64,
    pub note: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl User {
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    /// Verifies that every user timestamp surfaced in Admin API DTOs can be formatted as RFC 3339
    /// before committing a mutating transaction (D1a).
    pub fn validate_rfc3339_timestamps(&self) -> Result<(), StoreError> {
        validate_opt_rfc3339_field(self.last_login_at, "users.last_login_at")?;
        validate_opt_rfc3339_field(self.password_changed_at, "users.password_changed_at")?;
        validate_rfc3339_field(self.created_at, "users.created_at")?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct CreateUserInput {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub password_hash: Option<String>,
    pub role: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
    pub token_id: String,
    pub user: User,
    pub peer_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateTokenInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub token_hash: String,
    pub scope: String,
    pub peer_id: Option<String>,
    pub device_uuid: Option<Vec<u8>>,
    pub device_info_json: Option<String>,
    pub created_ip: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub legacy_guid: Option<Vec<u8>>,
    pub peer_id: String,
    pub peer_id_binding_version: i64,
    pub hw_uuid: Option<Vec<u8>>,
    pub pk: Option<Vec<u8>>,
    pub owner_user_id: Option<String>,
    pub owner_username: Option<String>,
    pub device_group_id: Option<String>,
    pub device_group_name: Option<String>,
    pub alias: Option<String>,
    pub hostname: Option<String>,
    pub os_username: Option<String>,
    pub platform: Option<String>,
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub client_version: Option<String>,
    pub last_ip: Option<String>,
    pub http_last_ip: Option<String>,
    pub mac_address: Option<String>,
    pub info_json: Option<Value>,
    pub status: String,
    pub note: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub http_last_seen_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl Device {
    /// Verifies that every device timestamp surfaced in Admin API DTOs can be formatted as RFC 3339
    /// before committing a mutating transaction (D1a).
    pub fn validate_rfc3339_timestamps(&self) -> Result<(), StoreError> {
        validate_opt_rfc3339_field(self.last_seen_at, "devices.last_seen_at")?;
        validate_opt_rfc3339_field(self.http_last_seen_at, "devices.http_last_seen_at")?;
        validate_rfc3339_field(self.created_at, "devices.created_at")?;
        validate_rfc3339_field(self.updated_at, "devices.updated_at")?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SysinfoTelemetry {
    pub peer_id: String,
    pub hostname: Option<String>,
    pub os_username: Option<String>,
    pub platform: Option<String>,
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub client_version: Option<String>,
    pub mac_address: Option<String>,
    pub http_last_ip: Option<String>,
    pub info_json: Option<String>,
}

/// Read-only master-key canary verification outcome for `cinderdesk doctor` (N08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryCheckStatus {
    /// Database file or schema does not yet exist / has no canary or encrypted data.
    Uninitialized,
    /// Provided master key successfully decrypted the stored canary (or sample encrypted row).
    Verified,
    /// Database already contains a canary or encrypted credentials, but no master key was available.
    MissingMasterKey,
    /// Stored canary is corrupted/NULL or cannot be decrypted by the provided master key.
    Mismatch(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceGroupItem {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookProfile {
    pub guid: String,
    pub name: String,
    pub owner: String,
    pub note: Option<String>,
    pub rule: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookTag {
    pub name: String,
    pub color: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookPeer {
    pub id: String,
    pub peer_id: String,
    pub alias: String,
    pub username: String,
    pub hostname: String,
    pub platform: String,
    pub hash: String,
    pub password: String,
    pub force_always_relay: bool,
    pub rdp_port: String,
    pub rdp_username: String,
    pub note: String,
    pub tags: Vec<String>,
    pub same_server: bool,
}

#[derive(Debug, Clone)]
pub struct AddAbPeerInput {
    pub peer_id: String,
    pub alias: Option<String>,
    pub username: Option<String>,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub password_hash: Option<String>,
    pub password_plain: Option<String>,
    pub force_always_relay: bool,
    pub rdp_port: Option<String>,
    pub rdp_username: Option<String>,
    pub note: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateAbPeerInput {
    pub peer_id: String,
    pub alias: Option<String>,
    pub username: Option<String>,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub password_hash: Option<String>,
    pub password_plain: Option<String>,
    pub force_always_relay: Option<bool>,
    pub rdp_port: Option<String>,
    pub rdp_username: Option<String>,
    pub note: Option<String>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct ConnAuditInput {
    pub target_peer_id: String,
    pub target_hw_uuid: Option<Vec<u8>>,
    pub conn_id: Option<String>,
    pub session_id: Option<String>,
    pub client_nonce: Option<String>,
    pub conn_type: Option<i32>,
    pub action: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_name: Option<String>,
    pub source_ip: Option<String>,
    pub info_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FileAuditInput {
    pub target_peer_id: String,
    pub target_hw_uuid: Option<Vec<u8>>,
    pub conn_id: Option<String>,
    pub client_nonce: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_ip: Option<String>,
    pub direction: i32,
    pub is_file: bool,
    pub path: String,
    pub files_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SecurityAuditInput<'a> {
    pub event_type: &'a str,
    pub actor_user_id: Option<&'a str>,
    pub actor_username: Option<&'a str>,
    pub actor_ip: Option<&'a str>,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub metadata_json: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionAuditRecord {
    pub id: String,
    pub conn_id: Option<String>,
    pub session_id: Option<String>,
    pub relay_uuid: Option<String>,
    pub client_nonce: Option<String>,
    pub source: String,
    pub conn_type: Option<i32>,
    pub action: Option<String>,
    pub source_peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_hostname: Option<String>,
    pub source_name: Option<String>,
    pub source_ip: Option<String>,
    pub target_peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_platform: Option<String>,
    pub actor_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_display: Option<String>,
    pub relay_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_signaling: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webclient_correlation_id: Option<String>,
    pub bytes_tx: Option<i64>,
    pub bytes_rx: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub opened_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub closed_at: Option<OffsetDateTime>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAuditRecord {
    pub id: String,
    pub conn_id: Option<String>,
    pub client_nonce: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_ip: Option<String>,
    pub target_peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_display: Option<String>,
    pub direction: i32,
    pub is_file: bool,
    pub path: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportHbbsSummary {
    pub total_rows: usize,
    pub inserted: usize,
    pub updated: usize,
    pub renamed: usize,
    pub skipped_unchanged: usize,
    pub skipped_pk_conflict: usize,
    pub skipped_identity_conflict: usize,
    pub conflict_peer_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct WalCheckpointReport {
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

pub const SETTING_AUTH_PASSWORD_POLICY: &str = "auth.password_policy";
pub const SETTING_AUTH_SESSION_POLICY: &str = "auth.session_policy";
pub const SETTING_ADMISSION_POLICY_MODE: &str = "admission.policy_mode";
pub const SETTING_ADMISSION_DEFAULT_DEVICE_STATUS: &str = "admission.default_device_status";
pub const SETTING_AUDIT_RETENTION_DAYS: &str = "audit.retention_days";
pub const SETTING_STUN_MODE: &str = "stun.mode";
pub const SETTING_STUN_ICE_SERVERS: &str = "stun.ice_servers";
pub const SETTING_CLIENT_UPDATE_POLICY: &str = "client.update_policy";
pub const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 90;
pub const MAX_AUDIT_RETENTION_DAYS: u32 = 3650;
pub const AUDIT_EXPORT_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const AUDIT_EXPORT_MAX_ROWS: usize = 50_000;
pub const AUDIT_PRUNE_BATCH_SIZE: i64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    Connections,
    Files,
    Security,
}

impl AuditKind {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "connections" => Some(Self::Connections),
            "files" => Some(Self::Files),
            "security" => Some(Self::Security),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connections => "connections",
            Self::Files => "files",
            Self::Security => "security",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditExportFormat {
    Csv,
    Json,
}

impl AuditExportFormat {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(Self::Csv),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCursor {
    pub time_us: i64,
    pub id: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQueryFilter {
    pub peer_id: Option<String>,
    pub event_type: Option<String>,
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
    pub limit: u64,
    pub offset: u64,
    pub cursor: Option<AuditCursor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditPage<T> {
    pub total: u64,
    pub data: Vec<T>,
    pub next_cursor: Option<AuditCursor>,
}

#[derive(Debug, Clone)]
pub struct AuditExportResult {
    pub body: Vec<u8>,
    pub row_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PruneSummary {
    pub retention_days: u32,
    pub connection_audits_deleted: u64,
    pub file_audits_deleted: u64,
    pub security_audits_deleted: u64,
    pub access_tokens_deleted: u64,
    pub auth_challenges_deleted: u64,
    pub oidc_auth_sessions_deleted: u64,
    pub stopped_by_retention_zero: bool,
}

/// Formats an audit actor display string cleanly for active, deleted, CLI, and anonymous actors.
#[must_use]
pub fn format_audit_actor_display(
    resolved_username: Option<&str>,
    actor_user_id: Option<&str>,
    recorded_actor_username: Option<&str>,
) -> String {
    if let Some(u) = resolved_username.map(str::trim).filter(|s| !s.is_empty()) {
        return u.to_owned();
    }
    if let Some(uid) = actor_user_id.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("{uid} (deleted)");
    }
    if let Some(rec) = recorded_actor_username
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return rec.to_owned();
    }
    "Anonymous".to_owned()
}

/// Converts an `OffsetDateTime` to lossless integer Unix microseconds (matching PostgreSQL TIMESTAMPTZ).
#[must_use]
pub fn dt_to_us(dt: OffsetDateTime) -> i64 {
    dt.unix_timestamp_nanos().div_euclid(1_000) as i64
}

/// Converts integer Unix microseconds back to `OffsetDateTime`.
pub fn us_to_dt(us: i64) -> Result<OffsetDateTime, crate::StoreError> {
    OffsetDateTime::from_unix_timestamp_nanos((us as i128) * 1_000)
        .map_err(|_| crate::StoreError::Validation("invalid microsecond timestamp".to_owned()))
}

pub const INTERNAL_SETTING_KEYS: &[&str] = &[
    "security.master_key_canary",
    "authz.device_identity_version",
    "auth.bootstrap_admin_completed",
];

#[must_use]
pub fn is_internal_setting_key(key: &str) -> bool {
    INTERNAL_SETTING_KEYS.contains(&key)
        || key.starts_with("security.")
        || key.starts_with("authz.")
        || key.starts_with("auth.bootstrap_")
}

/// In-transaction authorization guard for privileged Web Console write operations (R01 + N09).
///
/// When provided to a store mutation, the write transaction enforces canonical lock order
/// (`L0.5 refresh_family -> L1 oidc_providers FOR KEY SHARE -> L2 users FOR KEY SHARE` on
/// PostgreSQL; inside `BEGIN IMMEDIATE` on SQLite) and verifies that the actor still exists,
/// is active, matches `expected_token_version`, holds a role in `allowed_roles`, and (when
/// `session_family_id` / `oidc_identity_id` are present) that the backing session family and
/// OIDC identity/provider remain active before mutating data or writing an audit log.
#[derive(Debug, Clone, Copy)]
pub struct ActorAuthGuard<'a> {
    pub user_id: &'a str,
    pub expected_token_version: i64,
    pub allowed_roles: &'static [&'static str],
    pub oidc_identity_id: Option<&'a str>,
    pub session_family_id: Option<&'a str>,
}

impl ActorAuthGuard<'_> {
    pub const ADMIN_ONLY: &'static [&'static str] = &["admin"];
    pub const ADMIN_OR_OPERATOR: &'static [&'static str] = &["admin", "operator"];
    pub const ANY_ROLE: &'static [&'static str] = &["admin", "operator", "user"];
}

/// Unified in-transaction write authentication guard covering both Admin JWT sessions
/// (`ActorAuthGuard`) and RustDesk Client API native bearer tokens (`ClientToken`) (audit #04).
#[derive(Debug, Clone, Copy)]
pub enum WriteAuthGuard<'a> {
    Admin(ActorAuthGuard<'a>),
    ClientToken {
        user_id: &'a str,
        token_hash: &'a str,
    },
}

#[derive(Debug, Clone, Default)]
pub struct UpdateUserAdminInput {
    pub email: Option<Option<String>>,
    pub display_name: Option<Option<String>>,
    pub role: Option<String>,
    pub is_active: Option<bool>,
    pub must_change_password: Option<bool>,
    pub note: Option<Option<String>>,
    pub password_hash: Option<String>,
    /// When `password_hash` is `Some(_)`, records the `must_change_password` tier under which
    /// the caller validated the password (`true` = temporary policy, `false` = long-term policy).
    /// Checked inside the row-locked transaction so a concurrent state change cannot commit a
    /// temporary-validated password as a permanent credential (N01).
    pub password_validated_for_must_change: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct CreateAdminRefreshInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub token_hash: String,
    pub family_id: Option<String>,
    pub auth_method: String,
    pub oidc_identity_id: Option<String>,
    pub family_authenticated_at: OffsetDateTime,
    pub created_ip: Option<String>,
    pub expires_at: OffsetDateTime,
    /// Optional prior browser refresh cookie hash to revoke atomically inside the
    /// same committing transaction (R10), preventing session loss if login fails.
    pub prev_refresh_token_hash: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RevokedRefreshFamilies {
    pub user_id: String,
    pub family_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RotatedAdminSession {
    pub user: User,
    pub auth_method: String,
    pub oidc_identity_id: Option<String>,
    pub family_id: String,
    pub family_authenticated_at: OffsetDateTime,
    /// When a re-login or password-change transaction atomically revoked a prior browser refresh
    /// family (`prev_refresh_token_hash`), carries the revoked `(user_id, family_ids)` so the
    /// HTTP layer can emit `AuthzEvent::FamilyRevoked` and immediately disconnect active WebClient
    /// desktops bound to the replaced family (reaudit #02).
    pub revoked_prev_families: Option<RevokedRefreshFamilies>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthChallengePurpose {
    WebMfa,
    WebForcePwChange,
    ClientTfa,
}

impl AuthChallengePurpose {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebMfa => "web_mfa",
            Self::WebForcePwChange => "web_force_pw_change",
            Self::ClientTfa => "client_tfa",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "web_mfa" => Some(Self::WebMfa),
            "web_force_pw_change" => Some(Self::WebForcePwChange),
            "client_tfa" => Some(Self::ClientTfa),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateAuthChallengeInput {
    pub purpose: AuthChallengePurpose,
    pub token_hash: String,
    pub user_id: String,
    pub expected_token_version: i64,
    pub peer_id: Option<String>,
    pub device_uuid: Option<Vec<u8>>,
    pub device_info_json: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct AuthChallengeRecord {
    pub id: String,
    pub purpose: AuthChallengePurpose,
    pub user_id: String,
    pub expected_token_version: i64,
    pub peer_id: Option<String>,
    pub device_uuid: Option<Vec<u8>>,
    pub device_info_json: Option<String>,
    pub expires_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct ChangeOwnPasswordInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub new_password_hash: String,
    pub new_refresh_token_hash: String,
    pub new_refresh_expires_at: OffsetDateTime,
    pub actor_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CompleteForcedPasswordChangeInput {
    pub challenge_token_hash: String,
    pub new_password_hash: String,
    pub new_refresh_token_hash: String,
    pub new_refresh_expires_at: OffsetDateTime,
    pub actor_ip: Option<String>,
    /// Optional prior browser refresh cookie hash to revoke atomically inside the
    /// same committing transaction (R10).
    pub prev_refresh_token_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AdminSessionLiveness {
    pub is_active: bool,
    pub role: String,
    pub token_version: i64,
    pub must_change_password: bool,
    pub oidc_family_alive: bool,
}

#[derive(Debug, Clone)]
pub struct AdmissionTokenRecord {
    pub token_id: String,
    pub user_id: String,
    pub user_role: String,
    pub user_is_active: bool,
    pub user_token_version: i64,
    pub user_must_change_password: bool,
    pub auth_method: String,
    pub oidc_identity_id: Option<String>,
    pub oidc_provider_id: Option<String>,
    pub oidc_identity_alive: bool,
    pub token_revoked: bool,
    pub token_expires_at: Option<OffsetDateTime>,
    pub reported_peer_id: Option<String>,
    pub client_kind: String,
    pub session_family_id: Option<String>,
    pub session_family_alive: bool,
    pub bound_target_device_id: Option<String>,
    pub bound_target_binding_version: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct IssueWebClientSessionInput {
    pub target_peer_id: String,
    pub session_correlation_id: uuid::Uuid,
    pub token_hash: String,
    pub expires_at: OffsetDateTime,
    pub client_ip: String,
}

#[derive(Debug, Clone)]
pub struct IssuedWebClientSession {
    pub token_id: String,
    pub actor_user_id: String,
    pub actor_role: cinder_core::Role,
    pub actor_token_version: i64,
    pub oidc_identity_id: Option<String>,
    pub oidc_provider_id: Option<String>,
    pub session_family_id: String,
    pub target_peer_id: String,
    pub target_binding: cinder_core::PeerBinding,
    pub target_pk: Vec<u8>,
    pub target_hostname: Option<String>,
    pub target_platform: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AdmissionDeviceSnapshot {
    pub id: String,
    pub peer_id_binding_version: i64,
    pub status: String,
    pub owner_user_id: Option<String>,
    pub device_group_id: Option<String>,
}

/// Single-transaction consistent read snapshot of all database state required to evaluate
/// signaling/relay admission and revalidation without cross-query read skew (F05).
#[derive(Debug, Clone)]
pub struct AdmissionSnapshot {
    pub policy_mode: cinder_core::AdmissionPolicyMode,
    pub device: Option<AdmissionDeviceSnapshot>,
    pub token_record: Option<AdmissionTokenRecord>,
    pub has_device_acl: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ExpectedDeviceBinding {
    pub device_id: Option<String>,
    pub binding_version: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateDeviceAdminInput {
    pub alias: Option<Option<String>>,
    pub owner_user_id: Option<Option<String>>,
    pub device_group_id: Option<Option<String>>,
    pub status: Option<String>,
    pub note: Option<Option<String>>,
    pub expected_device_id: Option<String>,
    pub expected_binding_version: Option<i64>,
}

impl UpdateDeviceAdminInput {
    /// Enforces field-level ACL restrictions for a regular (`user`) principal inside the
    /// authoritative write transaction:
    /// - `None` or `Ro` -> reject entire batch (`403`)
    /// - `owner_user_id` / `device_group_id` -> always rejected (`403`)
    /// - `Rw` -> only `alias` / `note` allowed (`status` rejected `403`)
    /// - `Full` -> `alias` / `note` allowed, plus `status` ONLY for `pending <-> approved`
    ///   (never setting `blocked` and never unblocking a `blocked` device)
    ///
    /// Mixing any forbidden field with allowed fields rejects the entire batch atomically.
    pub fn validate_regular_user_patch(
        &self,
        perm: cinder_core::DeviceAclPermission,
        cur_status: &str,
    ) -> Result<(), crate::StoreError> {
        use cinder_core::DeviceAclPermission;

        if perm < DeviceAclPermission::Rw {
            return Err(crate::StoreError::Forbidden(
                "insufficient device permission to modify this device".to_owned(),
            ));
        }
        if self.owner_user_id.is_some() || self.device_group_id.is_some() {
            return Err(crate::StoreError::Forbidden(
                "regular users cannot change device owner or device group".to_owned(),
            ));
        }
        if let Some(ref next_status) = self.status {
            if perm < DeviceAclPermission::Full {
                return Err(crate::StoreError::Forbidden(
                    "changing device status requires 'full' device group permission".to_owned(),
                ));
            }
            if !matches!(next_status.as_str(), "pending" | "approved") {
                return Err(crate::StoreError::Forbidden(
                    "regular users may only transition device status between pending and approved"
                        .to_owned(),
                ));
            }
            if !matches!(cur_status, "pending" | "approved") {
                return Err(crate::StoreError::Forbidden(
                    "regular users cannot unblock a blocked device".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DeviceSummaryCounts {
    pub total: u64,
    pub approved: u64,
    pub pending: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditRecord {
    pub id: String,
    pub event_type: String,
    pub actor_user_id: Option<String>,
    pub actor_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_display: Option<String>,
    pub actor_ip: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub metadata_json: Option<Value>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserGroupRecord {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub member_count: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserGroupMemberRecord {
    pub user_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub role: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceGroupRecord {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub device_count: u64,
    pub acl_count: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceGroupAclRecord {
    pub id: String,
    pub device_group_id: String,
    pub principal_type: String,
    pub principal_id: String,
    pub principal_name: Option<String>,
    pub permission: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedAbSummary {
    pub guid: String,
    pub name: String,
    pub owner_user_id: Option<String>,
    pub owner_username: Option<String>,
    pub note: Option<String>,
    pub rule: i32,
    pub is_owner: bool,
    pub can_manage_rules: bool,
    pub peer_count: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedAbRuleRecord {
    pub id: String,
    pub ab_id: String,
    pub principal_type: String,
    pub principal_id: Option<String>,
    pub principal_name: Option<String>,
    pub rule: i32,
}

// ---------------------------------------------------------------------------
// TOTP 2FA & OIDC SSO Models (P2-5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ConfirmTotpSetupInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub setup_id: String,
    pub totp_code: String,
    pub new_refresh_token_hash: String,
    pub new_refresh_expires_at: OffsetDateTime,
    pub current_session_oid: Option<String>,
    pub current_session_fid: Option<String>,
    pub actor_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DisableTotpInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub code: String,
    pub new_refresh_token_hash: String,
    pub new_refresh_expires_at: OffsetDateTime,
    pub current_session_oid: Option<String>,
    pub current_session_fid: Option<String>,
    pub actor_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegenerateTotpRecoveryCodesInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub totp_code: String,
    pub current_session_oid: Option<String>,
    pub current_session_fid: Option<String>,
    pub actor_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyMfaChallengeInput {
    pub token_hash: String,
    pub expected_purpose: AuthChallengePurpose,
    pub code: String,
    pub allow_recovery_code: bool,
    pub expected_username: Option<String>,
    pub expected_peer_id: Option<String>,
    pub expected_device_uuid: Option<Vec<u8>>,
    pub actor_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub enum MfaVerifyOutcome {
    Verified {
        user: Box<User>,
        challenge: Box<AuthChallengeRecord>,
        used_recovery_code: bool,
    },
    InvalidCode,
    LockedOut {
        locked_until: OffsetDateTime,
    },
}

/// Normalizes and validates an optional OIDC `token_endpoint_auth_method` (R05).
/// `None`, empty string, or `"auto"` normalize to `None` (backward-compatible auto-negotiation).
pub fn normalize_oidc_token_auth_method(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "auto" => Ok(None),
        "client_secret_basic" | "client_secret_post" | "none" => Ok(Some(lower)),
        _ => Err(format!(
            "unsupported token_endpoint_auth_method '{trimmed}': expected 'auto', 'client_secret_basic', 'client_secret_post', or 'none'"
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcProviderRecord {
    pub id: String,
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub has_client_secret: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    pub scopes: Option<String>,
    pub auto_register: bool,
    pub is_enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct OidcProviderWithSecret {
    pub provider: OidcProviderRecord,
    pub client_secret: String,
}

#[derive(Debug, Clone)]
pub struct CreateOidcProviderInput {
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub token_endpoint_auth_method: Option<String>,
    pub scopes: Option<String>,
    pub auto_register: bool,
    pub is_enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOidcProviderInput {
    pub name: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub token_endpoint_auth_method: Option<Option<String>>,
    pub scopes: Option<Option<String>>,
    pub auto_register: Option<bool>,
    pub is_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserIdentityRecord {
    pub id: String,
    pub user_id: String,
    pub provider_id: String,
    pub provider_name: String,
    pub subject: String,
    pub email: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct CreateOidcAuthSessionInput {
    pub code_hash: String,
    pub provider_id: String,
    pub state: String,
    pub nonce: String,
    pub pkce_verifier_plain: String,
    pub flow_purpose: String,
    pub browser_nonce_hash: Option<String>,
    pub peer_id: Option<String>,
    pub device_uuid: Option<Vec<u8>>,
    pub device_info_json: Option<String>,
    pub link_user_id: Option<String>,
    pub link_expected_token_version: Option<i64>,
    pub link_refresh_family_id: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct OidcAuthSessionRecord {
    pub code_hash: String,
    pub provider_id: String,
    pub state: String,
    pub nonce: String,
    pub pkce_verifier_plain: String,
    pub flow_purpose: String,
    pub browser_nonce_hash: Option<String>,
    pub peer_id: Option<String>,
    pub device_uuid: Option<Vec<u8>>,
    pub device_info_json: Option<String>,
    pub link_user_id: Option<String>,
    pub link_expected_token_version: Option<i64>,
    pub link_refresh_family_id: Option<String>,
    pub status: String,
    pub error_message: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub enum ClientOidcQueryOutcome {
    Pending,
    Authenticated(Box<User>),
    Failed(String),
    Expired,
    AlreadyConsumed,
}

#[derive(Debug, Clone)]
pub struct OidcProviderRevocationResult {
    pub revoked_identities: Vec<(String, String)>, // (user_id, identity_id)
}

#[derive(Debug, Clone)]
pub struct RefreshCookieLinkInfo {
    pub user_id: String,
    pub family_id: String,
    pub auth_method: String,
    pub oidc_identity_id: Option<String>,
    pub family_authenticated_at: OffsetDateTime,
}

pub(crate) const OBSERVED_SIGNALING_INFO_KEY: &str = "_cinder_observed_signaling";

/// Splits a requested `connection_audits.relay_mode` into:
/// 1. A schema-safe `relay_mode` strictly within the existing SQLite & PostgreSQL `CHECK` allowlist
///    (`'p2p' | 'relay' | 'webrtc' | 'unknown'`), guaranteeing zero-migration compatibility with
///    existing databases; and
/// 2. An optional server-observed signaling hint (`observed_webrtc`, `observed_udp`,
///    `observed_tcp`, `observed_lan`) to persist inside `info_json` without inflating confirmed
///    direct transport counts.
pub(crate) fn split_conn_audit_relay_mode(
    relay_mode: Option<&str>,
) -> (&'static str, Option<&'static str>) {
    match relay_mode.map(str::trim) {
        Some("p2p") => ("p2p", None),
        Some("relay") => ("relay", None),
        Some("webrtc") => ("webrtc", None),
        Some("observed_webrtc") => ("unknown", Some("observed_webrtc")),
        Some("observed_udp") => ("unknown", Some("observed_udp")),
        Some("observed_tcp") => ("unknown", Some("observed_tcp")),
        Some("observed_lan") => ("unknown", Some("observed_lan")),
        _ => ("unknown", None),
    }
}

/// Validates an `observed_signaling` value extracted from `connection_audits.info_json`.
pub(crate) fn sanitize_observed_signaling(raw: Option<String>) -> Option<String> {
    match raw.as_deref().map(str::trim) {
        Some("observed_webrtc") => Some("observed_webrtc".to_owned()),
        Some("observed_udp") => Some("observed_udp".to_owned()),
        Some("observed_tcp") => Some("observed_tcp".to_owned()),
        Some("observed_lan") => Some("observed_lan".to_owned()),
        _ => None,
    }
}

/// Recursively strips NUL (`\u{0000}`) characters from JSON strings and object keys so
/// PostgreSQL `JSONB` (which rejects `\u0000` with SQLSTATE `22P05`) and SQLite behave
/// identically (M04).
fn strip_json_nul(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => {
            if s.contains('\0') {
                serde_json::Value::String(s.replace('\0', ""))
            } else {
                serde_json::Value::String(s)
            }
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(strip_json_nul).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_k = if k.contains('\0') {
                    k.replace('\0', "")
                } else {
                    k
                };
                out.insert(clean_k, strip_json_nul(v));
            }
            serde_json::Value::Object(out)
        }
        other => other,
    }
}

/// Normalizes optional raw audit JSON text into a guaranteed valid, NUL-free `serde_json::Value`
/// Escapes SQL `LIKE` wildcard and escape characters (`\`, `%`, `_`) so literal substring
/// searches (including Windows domain accounts like `CORP\alice`) behave identically on
/// SQLite and PostgreSQL when paired with `ESCAPE '\'` (P1-14).
#[must_use]
pub(crate) fn escape_like_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Validates a required `peer_id` (`1..=100` bytes, no NUL bytes) across both SQLite and
/// PostgreSQL so oversized or NUL-bearing client inputs return `400 Validation` instead of
/// PostgreSQL `22001` / `22021` `500 Internal Server Error` (P1-14).
pub(crate) fn validate_peer_id(raw: &str) -> Result<&str, crate::error::StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 100 || trimmed.contains('\0') {
        return Err(crate::error::StoreError::Validation(
            "peer_id must be 1..=100 bytes and contain no NUL characters".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Validates an optional `peer_id`, normalizing empty strings to `None` (P1-14).
pub(crate) fn validate_opt_peer_id(
    raw: Option<&str>,
) -> Result<Option<&str>, crate::error::StoreError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => Ok(Some(validate_peer_id(v)?)),
        None => Ok(None),
    }
}

/// Normalizes optional raw JSON text for `JSONB` (PostgreSQL) or `CHECK(json_valid(...))` (SQLite)
/// (N05 + M04 + P1-14). Plain non-JSON strings are wrapped into `{"raw": "..."}` identically across SQLite
/// and PostgreSQL so neither engine drops content, trips `CHECK(json_valid(...))`, or hits PG `22P05`.
pub(crate) fn normalize_audit_json_value(raw: Option<&str>) -> Option<serde_json::Value> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(val) => val,
        Err(_) => {
            let mut map = serde_json::Map::new();
            map.insert(
                "raw".to_owned(),
                serde_json::Value::String(trimmed.to_owned()),
            );
            serde_json::Value::Object(map)
        }
    };
    Some(strip_json_nul(val))
}

/// Encodes optional raw audit JSON text for SQLite `CHECK(json_valid(...))` columns with exact
/// PostgreSQL parity (N05).
pub(crate) fn encode_audit_json_sqlite(raw: Option<&str>) -> Option<String> {
    normalize_audit_json_value(raw).and_then(|val| serde_json::to_string(&val).ok())
}

/// Builds a sanitized `serde_json::Value` for `connection_audits.info_json`, stripping any
/// client-supplied reserved `_cinder_observed_signaling` and `_cinder_webclient_correlation_id`
/// keys and attaching server-verified signaling hint and/or WebClient correlation ID when present.
fn build_conn_audit_info_value(
    info_json: Option<&str>,
    observed_signaling: Option<&str>,
    webclient_correlation_id: Option<&str>,
) -> Option<serde_json::Value> {
    let parsed = normalize_audit_json_value(info_json);
    if observed_signaling.is_some() || webclient_correlation_id.is_some() {
        let mut obj = match parsed {
            Some(serde_json::Value::Object(map)) => map,
            Some(other) => {
                let mut map = serde_json::Map::new();
                map.insert("raw".to_owned(), other);
                map
            }
            None => serde_json::Map::new(),
        };
        obj.remove(OBSERVED_SIGNALING_INFO_KEY);
        obj.remove(cinder_core::WEBCLIENT_CORRELATION_META_KEY);
        if let Some(obs) = observed_signaling {
            obj.insert(
                OBSERVED_SIGNALING_INFO_KEY.to_owned(),
                serde_json::Value::String(obs.to_owned()),
            );
        }
        if let Some(wc_corr) = webclient_correlation_id {
            obj.insert(
                cinder_core::WEBCLIENT_CORRELATION_META_KEY.to_owned(),
                serde_json::Value::String(wc_corr.to_owned()),
            );
        }
        Some(serde_json::Value::Object(obj))
    } else {
        parsed.map(|mut val| {
            if let serde_json::Value::Object(ref mut map) = val {
                map.remove(OBSERVED_SIGNALING_INFO_KEY);
                map.remove(cinder_core::WEBCLIENT_CORRELATION_META_KEY);
            }
            val
        })
    }
}

pub(crate) fn encode_conn_audit_info_sqlite(
    info_json: Option<&str>,
    observed_signaling: Option<&str>,
    webclient_correlation_id: Option<&str>,
) -> Option<String> {
    build_conn_audit_info_value(info_json, observed_signaling, webclient_correlation_id)
        .and_then(|val| serde_json::to_string(&val).ok())
}

pub(crate) fn encode_conn_audit_info_postgres(
    info_json: Option<&str>,
    observed_signaling: Option<&str>,
    webclient_correlation_id: Option<&str>,
) -> Option<serde_json::Value> {
    build_conn_audit_info_value(info_json, observed_signaling, webclient_correlation_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn optional_timestamp_fields_accept_omitted_null_and_rfc3339() {
        let ts = "2026-11-24T10:30:00Z";

        // User.last_login_at: omitted, explicit null, and valid RFC 3339
        let user_omitted: User = serde_json::from_value(json!({
            "id": "u1",
            "username": "alice",
            "email": null,
            "display_name": null,
            "password_hash": null,
            "role": "admin",
            "is_active": true,
            "totp_enabled": false,
            "token_version": 1,
            "note": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("User should deserialize when last_login_at is omitted");
        assert!(user_omitted.last_login_at.is_none());

        let user_null: User = serde_json::from_value(json!({
            "id": "u1",
            "username": "alice",
            "email": null,
            "display_name": null,
            "password_hash": null,
            "role": "admin",
            "is_active": true,
            "totp_enabled": false,
            "token_version": 1,
            "note": null,
            "last_login_at": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("User should deserialize when last_login_at is null");
        assert!(user_null.last_login_at.is_none());

        let user_some: User = serde_json::from_value(json!({
            "id": "u1",
            "username": "alice",
            "email": null,
            "display_name": null,
            "password_hash": null,
            "role": "admin",
            "is_active": true,
            "totp_enabled": false,
            "token_version": 1,
            "note": null,
            "last_login_at": ts,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("User should deserialize when last_login_at is valid RFC 3339");
        assert_eq!(user_some.last_login_at, Some(user_some.created_at));

        // Device.last_seen_at & http_last_seen_at: omitted, explicit null, and valid RFC 3339
        let device_omitted: Device = serde_json::from_value(json!({
            "id": "d1",
            "legacy_guid": null,
            "peer_id": "900000001",
            "peer_id_binding_version": 1,
            "hw_uuid": null,
            "pk": null,
            "owner_user_id": null,
            "owner_username": null,
            "device_group_id": null,
            "device_group_name": null,
            "alias": null,
            "hostname": null,
            "os_username": null,
            "platform": null,
            "os": null,
            "cpu": null,
            "memory": null,
            "client_version": null,
            "last_ip": null,
            "http_last_ip": null,
            "mac_address": null,
            "info_json": null,
            "status": "approved",
            "note": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("Device should deserialize when optional timestamps are omitted");
        assert!(device_omitted.last_seen_at.is_none());
        assert!(device_omitted.http_last_seen_at.is_none());

        let device_some: Device = serde_json::from_value(json!({
            "id": "d1",
            "legacy_guid": null,
            "peer_id": "900000001",
            "peer_id_binding_version": 1,
            "hw_uuid": null,
            "pk": null,
            "owner_user_id": null,
            "owner_username": null,
            "device_group_id": null,
            "device_group_name": null,
            "alias": null,
            "hostname": null,
            "os_username": null,
            "platform": null,
            "os": null,
            "cpu": null,
            "memory": null,
            "client_version": null,
            "last_ip": null,
            "http_last_ip": null,
            "mac_address": null,
            "info_json": null,
            "status": "approved",
            "note": null,
            "last_seen_at": null,
            "http_last_seen_at": ts,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("Device should deserialize when optional timestamps are null or RFC 3339");
        assert!(device_some.last_seen_at.is_none());
        assert_eq!(device_some.http_last_seen_at, Some(device_some.created_at));

        // Complementary combination: last_seen_at = Some(ts) while http_last_seen_at = explicit null
        let device_alt: Device = serde_json::from_value(json!({
            "id": "d2",
            "legacy_guid": null,
            "peer_id": "900000002",
            "peer_id_binding_version": 1,
            "hw_uuid": null,
            "pk": null,
            "owner_user_id": null,
            "owner_username": null,
            "device_group_id": null,
            "device_group_name": null,
            "alias": null,
            "hostname": null,
            "os_username": null,
            "platform": null,
            "os": null,
            "cpu": null,
            "memory": null,
            "client_version": null,
            "last_ip": null,
            "http_last_ip": null,
            "mac_address": null,
            "info_json": null,
            "status": "approved",
            "note": null,
            "last_seen_at": ts,
            "http_last_seen_at": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect(
            "Device should deserialize when last_seen_at is RFC 3339 and http_last_seen_at is null",
        );
        assert_eq!(device_alt.last_seen_at, Some(device_alt.created_at));
        assert!(device_alt.http_last_seen_at.is_none());

        // ConnectionAuditRecord.closed_at: omitted, explicit null, and valid RFC 3339
        let audit_omitted: ConnectionAuditRecord = serde_json::from_value(json!({
            "id": "a1",
            "conn_id": null,
            "session_id": null,
            "relay_uuid": null,
            "client_nonce": null,
            "source": "relay",
            "conn_type": null,
            "action": null,
            "source_peer_id": null,
            "source_name": null,
            "source_ip": null,
            "target_peer_id": "900000001",
            "actor_user_id": null,
            "relay_mode": null,
            "bytes_tx": null,
            "bytes_rx": null,
            "opened_at": ts,
            "duration_ms": null
        }))
        .expect("ConnectionAuditRecord should deserialize when closed_at is omitted");
        assert!(audit_omitted.closed_at.is_none());

        let audit_null: ConnectionAuditRecord = serde_json::from_value(json!({
            "id": "a1",
            "conn_id": null,
            "session_id": null,
            "relay_uuid": null,
            "client_nonce": null,
            "source": "relay",
            "conn_type": null,
            "action": null,
            "source_peer_id": null,
            "source_name": null,
            "source_ip": null,
            "target_peer_id": "900000001",
            "actor_user_id": null,
            "relay_mode": null,
            "bytes_tx": null,
            "bytes_rx": null,
            "opened_at": ts,
            "closed_at": null,
            "duration_ms": null
        }))
        .expect("ConnectionAuditRecord should deserialize when closed_at is null");
        assert!(audit_null.closed_at.is_none());

        let audit_some: ConnectionAuditRecord = serde_json::from_value(json!({
            "id": "a1",
            "conn_id": null,
            "session_id": null,
            "relay_uuid": null,
            "client_nonce": null,
            "source": "relay",
            "conn_type": null,
            "action": null,
            "source_peer_id": null,
            "source_name": null,
            "source_ip": null,
            "target_peer_id": "900000001",
            "actor_user_id": null,
            "relay_mode": null,
            "bytes_tx": null,
            "bytes_rx": null,
            "opened_at": ts,
            "closed_at": ts,
            "duration_ms": 0
        }))
        .expect("ConnectionAuditRecord should deserialize when closed_at is valid RFC 3339");
        assert_eq!(audit_some.closed_at, Some(audit_some.opened_at));
    }
}
