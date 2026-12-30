use crate::error::ApiError;
use crate::extract::{MaybeConnectInfo, extract_client_ip, forwarded_proto_is_https};
use crate::oidc_client::build_oidc_authorization_url;
use crate::rate_limit::{
    MAX_LOGIN_PASSWORD_BYTES, MAX_LOGIN_USERNAME_BYTES, PasswordLoginRateLimiter,
};
use crate::server::{ApiState, SseTicket, api_not_found, apply_no_store_headers};
use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE, HOST, LOCATION,
    SET_COOKIE,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use cinder_core::{
    AdminAction, AdminJwtClaims, AdminSessionPolicy, AdmissionPolicyMode, AuthzEvent,
    ClientUpdatePolicy, DefaultDeviceStatus, DeviceAclPermission, PasswordPolicy, PeerBinding,
    Principal, Role, RuntimeEvent, SessionId, StunMode, StunSettingsConfig, build_otpauth_uri,
    generate_opaque_token, generate_pkce_verifier, generate_temporary_password,
    generate_totp_secret, hash_token_sha256, pkce_s256_challenge, redact_ice_server_url,
    resolve_effective_ice_servers, validate_ice_server_url, validate_long_term_password,
    validate_oidc_https_url, validate_temporary_password,
};
use cinder_store::{
    ActorAuthGuard, AddAbPeerInput, AddressBookPeer, AuditCursor, AuditExportFormat, AuditKind,
    AuditQueryFilter, AuthChallengePurpose, ChangeOwnPasswordInput,
    CompleteForcedPasswordChangeInput, ConfirmTotpSetupInput, CreateAdminRefreshInput,
    CreateAuthChallengeInput, CreateOidcAuthSessionInput, CreateOidcProviderInput, CreateUserInput,
    Device, DisableTotpInput, ExpectedDeviceBinding, MAX_AUDIT_RETENTION_DAYS, MfaVerifyOutcome,
    RegenerateTotpRecoveryCodesInput, SETTING_ADMISSION_DEFAULT_DEVICE_STATUS,
    SETTING_ADMISSION_POLICY_MODE, SETTING_AUDIT_RETENTION_DAYS, SETTING_AUTH_PASSWORD_POLICY,
    SETTING_AUTH_SESSION_POLICY, SETTING_CLIENT_UPDATE_POLICY, SETTING_STUN_ICE_SERVERS,
    SETTING_STUN_MODE, SecurityAuditInput, UpdateAbPeerInput, UpdateDeviceAdminInput,
    UpdateOidcProviderInput, UpdateUserAdminInput, User, VerifyMfaChallengeInput, WriteAuthGuard,
    is_internal_setting_key,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tracing::{debug, error, warn};

const ADMIN_JWT_TTL_SECS: i64 = 900; // 15 minutes
const FORCE_PW_CHANGE_CHALLENGE_TTL_SECS: i64 = 600; // 10 minutes
const MFA_CHALLENGE_TTL_SECS: i64 = 300; // 5 minutes
const TOTP_SETUP_TTL_SECS: i64 = 600; // 10 minutes
const OIDC_SESSION_TTL_SECS: i64 = 600; // 10 minutes
const OIDC_LINK_REAUTH_WINDOW_SECS: i64 = 600; // 10 minutes for pure-OIDC accounts
const SSE_TICKET_TTL: Duration = Duration::from_secs(30);
const REFRESH_COOKIE_NAME: &str = "cinder_refresh";
const OIDC_NONCE_COOKIE_NAME: &str = "cinder_oidc_nonce";

fn emit_revoked_refresh_families(
    hub: &cinder_core::RuntimeHub,
    revoked: Option<cinder_store::RevokedRefreshFamilies>,
) {
    if let Some(revoked) = revoked {
        for family_id in revoked.family_ids {
            hub.emit_authz(AuthzEvent::FamilyRevoked {
                user_id: revoked.user_id.clone(),
                family_id,
            });
        }
    }
}

pub fn admin_api_router() -> Router<ApiState> {
    Router::new()
        // Authentication & Account Security
        .route("/auth/login", post(auth_login))
        .route("/auth/mfa/verify", post(auth_mfa_verify))
        .route(
            "/auth/complete-password-change",
            post(auth_complete_password_change),
        )
        .route("/auth/change-password", post(auth_change_password))
        .route("/auth/totp/setup", post(auth_totp_setup))
        .route("/auth/totp/confirm", post(auth_totp_confirm))
        .route("/auth/totp/disable", post(auth_totp_disable))
        .route(
            "/auth/totp/recovery-codes/regenerate",
            post(auth_totp_regenerate_recovery_codes),
        )
        .route("/auth/oidc/providers", get(list_public_oidc_providers))
        .route("/auth/oidc/start", post(auth_oidc_start))
        .route("/auth/oidc/callback", get(auth_oidc_callback))
        .route("/auth/oidc/{provider_id}/link", post(auth_oidc_link_start))
        .route("/auth/identities", get(list_my_identities))
        .route("/auth/identities/{id}", delete(unlink_my_identity))
        .route("/auth/password-policy", get(get_auth_password_policy))
        .route("/auth/refresh", post(auth_refresh))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/me", get(auth_me))
        // OIDC Providers Management (Admin only)
        .route(
            "/oidc/providers",
            get(list_oidc_providers).post(create_oidc_provider),
        )
        .route(
            "/oidc/providers/{id}",
            patch(update_oidc_provider).delete(delete_oidc_provider),
        )
        // Real-time linearized snapshot & single-use ticket SSE
        .route("/presence/snapshot", get(presence_snapshot))
        .route("/events/ticket", post(issue_sse_ticket))
        .route("/events", get(events_stream))
        // Overview, Setup Guide & Typed Settings
        .route("/overview", get(overview))
        .route("/setup", get(setup_info))
        .route("/settings", get(get_settings).patch(patch_settings))
        .route(
            "/client-releases/probe",
            post(admin_probe_client_release_mirror),
        )
        .route(
            "/client-releases/status",
            get(admin_get_client_release_status),
        )
        .route(
            "/client-releases/sync",
            post(admin_sync_client_release_mirror),
        )
        // Fleet Devices CRUD
        .route("/devices", get(list_devices))
        .route(
            "/devices/{peer_id}",
            get(get_device).patch(update_device).delete(delete_device),
        )
        // Users CRUD (Admin only)
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", patch(update_user).delete(delete_user))
        .route("/users/{id}/reset-password", post(reset_user_password))
        .route("/users/{id}/reset-2fa", post(reset_user_2fa))
        // User Groups & Device Groups + ACLs (Read: admin/operator, Write: admin only)
        .route(
            "/user-groups",
            get(list_user_groups).post(create_user_group),
        )
        .route(
            "/user-groups/{id}",
            patch(update_user_group).delete(delete_user_group),
        )
        .route(
            "/user-groups/{id}/members",
            get(list_user_group_members).post(add_user_group_member),
        )
        .route(
            "/user-groups/{id}/members/{user_id}",
            delete(remove_user_group_member),
        )
        .route(
            "/device-groups",
            get(list_device_groups).post(create_device_group),
        )
        .route(
            "/device-groups/{id}",
            patch(update_device_group).delete(delete_device_group),
        )
        .route(
            "/device-groups/{id}/acls",
            get(list_device_group_acls).put(upsert_device_group_acl),
        )
        .route(
            "/device-groups/{id}/acls/{acl_id}",
            delete(delete_device_group_acl),
        )
        // Personal Address Book (authenticated user's own AB)
        .route("/ab/personal", get(get_personal_ab))
        .route("/ab/personal/peers", post(add_personal_ab_peer))
        .route(
            "/ab/personal/peers/{peer_id}",
            patch(update_personal_ab_peer).delete(delete_personal_ab_peer),
        )
        .route("/ab/personal/tags", post(add_personal_ab_tag))
        .route(
            "/ab/personal/tags/{name}",
            patch(update_personal_ab_tag).delete(delete_personal_ab_tag),
        )
        // Shared Address Books (full lifecycle + peers/tags + rules)
        .route("/ab/shared", get(list_shared_abs).post(create_shared_ab))
        .route(
            "/ab/shared/{guid}",
            get(get_shared_ab)
                .patch(update_shared_ab)
                .delete(delete_shared_ab),
        )
        .route("/ab/shared/{guid}/peers", post(add_shared_ab_peer))
        .route(
            "/ab/shared/{guid}/peers/{peer_id}",
            patch(update_shared_ab_peer).delete(delete_shared_ab_peer),
        )
        .route("/ab/shared/{guid}/tags", post(add_shared_ab_tag))
        .route(
            "/ab/shared/{guid}/tags/{name}",
            patch(update_shared_ab_tag).delete(delete_shared_ab_tag),
        )
        .route(
            "/ab/shared/{guid}/rules",
            get(list_shared_ab_rules).put(upsert_shared_ab_rule),
        )
        .route(
            "/ab/shared/{guid}/rules/{rule_id}",
            delete(delete_shared_ab_rule),
        )
        // Live Relay Sessions & Audits
        .route("/sessions", get(list_sessions))
        .route("/sessions/{id}/kick", post(kick_session))
        .route(
            "/webclient/sessions",
            post(crate::webclient::create_webclient_session),
        )
        .route(
            "/webclient/credentials/{peer_id}",
            axum::routing::put(crate::webclient::save_webclient_credential)
                .delete(crate::webclient::delete_webclient_credential),
        )
        .route("/audits/connections", get(list_conn_audits))
        .route("/audits/files", get(list_file_audits))
        .route("/audits/security", get(list_security_audits))
        .route("/audits/{kind}/export", get(export_audits))
        // Explicit JSON 404 fallback on /admin/api/* (never falls through to SPA HTML)
        .fallback(api_not_found)
}

// ---------------------------------------------------------------------------
// Principal Extractor & RBAC Enforcement
// ---------------------------------------------------------------------------

pub struct AdminAuth {
    pub principal: Principal,
    pub user: User,
    pub oid: Option<String>,
    pub fid: Option<String>,
}

impl AdminAuth {
    fn require(&self, state: &ApiState, action: AdminAction) -> Result<(), ApiError> {
        if state.authorizer.authorize(&self.principal, action) {
            Ok(())
        } else {
            Err(ApiError::Forbidden("insufficient permissions".to_owned()))
        }
    }

    pub(crate) fn actor_guard(
        &self,
        allowed_roles: &'static [&'static str],
    ) -> cinder_store::ActorAuthGuard<'_> {
        cinder_store::ActorAuthGuard {
            user_id: &self.principal.user_id,
            expected_token_version: self.principal.token_version,
            allowed_roles,
            oidc_identity_id: self.oid.as_deref(),
            session_family_id: self.fid.as_deref(),
        }
    }
}

impl FromRequestParts<ApiState> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        let raw_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Unauthorized("missing authorization header".to_owned()))?;

        let token = raw_header
            .strip_prefix("Bearer ")
            .or_else(|| raw_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::Unauthorized("invalid bearer token".to_owned()))?;

        let claims = state
            .jwt_signer
            .verify(token)
            .map_err(|_| ApiError::Unauthorized("invalid or expired access token".to_owned()))?;

        let user = state
            .store
            .get_user_by_id(&claims.sub)
            .await?
            .ok_or_else(|| ApiError::Unauthorized("account no longer exists".to_owned()))?;

        if !user.is_active || user.token_version != claims.tv {
            return Err(ApiError::Unauthorized(
                "session has been revoked; please sign in again".to_owned(),
            ));
        }

        // P1-13: Every production admin JWT MUST carry a non-empty `fid` (session family ID)
        // so server-side session family revocation and OIDC/logout liveness are always enforced.
        let fid = claims
            .fid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::Unauthorized(
                    "session family claim missing; please sign in again".to_owned(),
                )
            })?;
        let liveness = state
            .store
            .check_admin_session_liveness(&user.id, claims.oid.as_deref(), Some(fid))
            .await?;
        if !matches!(liveness, Some(l) if l.is_active && l.token_version == claims.tv && l.oidc_family_alive)
        {
            return Err(ApiError::Unauthorized(
                "session family has been revoked; please sign in again".to_owned(),
            ));
        }
        if claims.oid.is_none() && user.must_change_password {
            return Err(ApiError::Unauthorized(
                "password change required; please sign in again".to_owned(),
            ));
        }

        let role = Role::parse(&user.role)
            .ok_or_else(|| ApiError::Unauthorized("invalid account role".to_owned()))?;

        let principal = Principal {
            user_id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            role,
            token_version: user.token_version,
        };

        Ok(Self {
            principal,
            user,
            oid: claims.oid,
            fid: claims.fid,
        })
    }
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AdminLoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct CompletePasswordChangeRequest {
    challenge_token: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
struct ResetPasswordRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    generate_temporary: bool,
    #[serde(default)]
    must_change_password: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct MfaVerifyRequest {
    challenge_token: String,
    code: String,
}

#[derive(Debug, Deserialize)]
struct TotpConfirmRequest {
    setup_id: String,
    code: String,
}

#[derive(Debug, Deserialize)]
struct TotpDisableRequest {
    current_password: String,
    code: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AdminLoginResponse {
    Authenticated {
        access_token: String,
        expires_in: i64,
        user: Box<AdminUserDto>,
    },
    PasswordChangeRequired {
        challenge_token: String,
        expires_in: i64,
        username: String,
        password_policy: PasswordPolicy,
    },
    MfaRequired {
        challenge_token: String,
        expires_in: i64,
        username: String,
    },
}

#[derive(Debug, Serialize)]
struct AdminUserDto {
    id: String,
    username: String,
    display_name: Option<String>,
    email: Option<String>,
    role: String,
    is_active: bool,
    totp_enabled: bool,
    must_change_password: bool,
    has_password: bool,
    password_changed_at: Option<String>,
    note: Option<String>,
    last_login_at: Option<String>,
    created_at: String,
}

fn format_db_timestamp_field(dt: OffsetDateTime, field: &str) -> Result<String, ApiError> {
    cinder_core::try_format_rfc3339(dt).map_err(|err| {
        warn!(%field, error = %err, "database timestamp cannot be formatted as RFC 3339");
        ApiError::Internal(format!(
            "database timestamp in '{field}' cannot be formatted as RFC 3339"
        ))
    })
}

fn format_opt_db_timestamp_field(
    dt: Option<OffsetDateTime>,
    field: &str,
) -> Result<Option<String>, ApiError> {
    dt.map(|v| format_db_timestamp_field(v, field)).transpose()
}

impl TryFrom<&User> for AdminUserDto {
    type Error = ApiError;

    fn try_from(u: &User) -> Result<Self, ApiError> {
        Ok(Self {
            id: u.id.clone(),
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            email: u.email.clone(),
            role: u.role.clone(),
            is_active: u.is_active,
            totp_enabled: u.totp_enabled,
            must_change_password: u.must_change_password,
            has_password: u.password_hash.is_some(),
            password_changed_at: format_opt_db_timestamp_field(
                u.password_changed_at,
                "users.password_changed_at",
            )?,
            note: u.note.clone(),
            last_login_at: format_opt_db_timestamp_field(u.last_login_at, "users.last_login_at")?,
            created_at: format_db_timestamp_field(u.created_at, "users.created_at")?,
        })
    }
}

struct DeviceHealthEval {
    observed_client_version: Option<String>,
    client_health: cinder_core::ClientHealthStatus,
    client_health_code: Option<String>,
    client_health_min_version: Option<String>,
    last_diagnostic_error_at: Option<String>,
}

fn evaluate_device_client_health(
    d: &Device,
    hub: &cinder_core::RuntimeHub,
) -> Result<DeviceHealthEval, ApiError> {
    let diag = hub.get_peer_diagnostic(&d.peer_id);
    let policy_min = hub.effective_client_min_version();
    let observed_client_version = diag.as_ref().and_then(|g| g.observed_version.clone());
    let effective_version = d
        .client_version
        .as_deref()
        .or(observed_client_version.as_deref());

    let last_diagnostic_error_at = match diag.as_ref().and_then(|g| g.last_error_at) {
        Some(ts) => Some(format_db_timestamp_field(
            ts,
            "hub.peer_diagnostic.last_error_at",
        )?),
        None => None,
    };

    let has_telemetry = d.http_last_seen_at.is_some()
        || d.hostname.is_some()
        || d.os.is_some()
        || d.platform.is_some()
        || d.os_username.is_some()
        || d.client_version.is_some();

    let (client_health, client_health_code, client_health_min_version) = if let Some(ver) =
        effective_version
        && cinder_core::is_client_version_below_baseline(ver)
    {
        (
            cinder_core::ClientHealthStatus::UnsupportedVersion,
            Some("version_below_baseline".to_owned()),
            Some(cinder_core::MIN_SUPPORTED_CLIENT_VERSION.to_owned()),
        )
    } else if let (Some(ver), Some(min_ver)) = (effective_version, policy_min.as_deref())
        && cinder_core::compare_client_versions(ver, min_ver) == Some(std::cmp::Ordering::Less)
    {
        (
            cinder_core::ClientHealthStatus::UnsupportedVersion,
            Some("version_below_policy".to_owned()),
            Some(min_ver.to_owned()),
        )
    } else if let Some(err_code) = diag.as_ref().and_then(|g| g.last_error_code.as_deref()) {
        match err_code {
            "unsupported_version" => (
                cinder_core::ClientHealthStatus::UnsupportedVersion,
                Some("version_below_baseline".to_owned()),
                Some(cinder_core::MIN_SUPPORTED_CLIENT_VERSION.to_owned()),
            ),
            "key_mismatch" => (
                cinder_core::ClientHealthStatus::KeyOrProtocolError,
                Some("key_mismatch".to_owned()),
                None,
            ),
            _ => (
                cinder_core::ClientHealthStatus::KeyOrProtocolError,
                Some("protocol_error".to_owned()),
                None,
            ),
        }
    } else if !has_telemetry {
        (
            cinder_core::ClientHealthStatus::IncompleteConfig,
            Some("missing_telemetry".to_owned()),
            None,
        )
    } else {
        (cinder_core::ClientHealthStatus::Healthy, None, None)
    };

    Ok(DeviceHealthEval {
        observed_client_version,
        client_health,
        client_health_code,
        client_health_min_version,
        last_diagnostic_error_at,
    })
}

#[derive(Debug, Serialize)]
struct AdminDeviceDto {
    id: String,
    peer_id: String,
    binding_version: i64,
    alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ab_alias: Option<String>,
    hostname: Option<String>,
    os_username: Option<String>,
    platform: Option<String>,
    os: Option<String>,
    cpu: Option<String>,
    memory: Option<String>,
    client_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_client_version: Option<String>,
    client_health: cinder_core::ClientHealthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_health_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_health_min_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_diagnostic_error_at: Option<String>,
    last_ip: Option<String>,
    http_last_ip: Option<String>,
    status: String,
    owner_user_id: Option<String>,
    owner_username: Option<String>,
    device_group_id: Option<String>,
    device_group_name: Option<String>,
    note: Option<String>,
    last_seen_at: Option<String>,
    http_last_seen_at: Option<String>,
    created_at: String,
    updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_permission: Option<String>,
}

impl AdminDeviceDto {
    fn from_device_with_hub(d: Device, hub: &cinder_core::RuntimeHub) -> Result<Self, ApiError> {
        let eval = evaluate_device_client_health(&d, hub)?;
        Ok(Self {
            id: d.id,
            peer_id: d.peer_id,
            binding_version: d.peer_id_binding_version,
            alias: d.alias,
            ab_alias: None,
            hostname: d.hostname,
            os_username: d.os_username,
            platform: d.platform,
            os: d.os,
            cpu: d.cpu,
            memory: d.memory,
            client_version: d.client_version,
            observed_client_version: eval.observed_client_version,
            client_health: eval.client_health,
            client_health_code: eval.client_health_code,
            client_health_min_version: eval.client_health_min_version,
            last_diagnostic_error_at: eval.last_diagnostic_error_at,
            last_ip: d.last_ip,
            http_last_ip: d.http_last_ip,
            status: d.status,
            owner_user_id: d.owner_user_id,
            owner_username: d.owner_username,
            device_group_id: d.device_group_id,
            device_group_name: d.device_group_name,
            note: d.note,
            last_seen_at: format_opt_db_timestamp_field(d.last_seen_at, "devices.last_seen_at")?,
            http_last_seen_at: format_opt_db_timestamp_field(
                d.http_last_seen_at,
                "devices.http_last_seen_at",
            )?,
            created_at: format_db_timestamp_field(d.created_at, "devices.created_at")?,
            updated_at: format_db_timestamp_field(d.updated_at, "devices.updated_at")?,
            effective_permission: None,
        })
    }
}

#[derive(Debug, Deserialize)]
struct DevicesListQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_page")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

#[derive(Debug, Deserialize)]
struct UsersListQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default = "default_page")]
    current: u64,
    #[serde(
        default = "default_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

#[derive(Debug, Deserialize)]
struct AuditsQuery {
    #[serde(default, alias = "target_peer_id")]
    peer_id: Option<String>,
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    current: Option<u64>,
    #[serde(default, rename = "pageSize", alias = "page_size")]
    page_size: Option<u64>,
    #[serde(default)]
    cursor_time_us: Option<i64>,
    #[serde(default)]
    cursor_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditExportQuery {
    #[serde(default)]
    format: Option<String>,
    #[serde(default, alias = "target_peer_id")]
    peer_id: Option<String>,
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SseTicketQuery {
    ticket: String,
}

fn default_page() -> u64 {
    1
}

fn default_page_size() -> u64 {
    100
}

fn default_audit_limit() -> u64 {
    100
}

#[derive(Debug, Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    #[serde(default = "default_user_role")]
    role: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    must_change_password: Option<bool>,
}

fn default_user_role() -> String {
    "user".to_owned()
}

/// Distinguishes absent JSON keys (`None`), explicit `null` (`Some(None)`), and concrete values (`Some(Some(T))`)
/// for PATCH endpoints so clients can clear nullable columns such as `alias`, `note`, or `owner_user_id` (M2-10).
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize)]
struct AdminAbPeerDto {
    id: String,
    peer_id: String,
    alias: String,
    username: String,
    hostname: String,
    platform: String,
    has_password: bool,
    force_always_relay: bool,
    rdp_port: String,
    rdp_username: String,
    note: String,
    tags: Vec<String>,
    same_server: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_health: Option<cinder_core::ClientHealthStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_health_min_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_client_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_platform: Option<String>,
    can_connect_browser: bool,
}

impl From<AddressBookPeer> for AdminAbPeerDto {
    fn from(p: AddressBookPeer) -> Self {
        Self {
            id: p.id,
            peer_id: p.peer_id,
            alias: p.alias,
            username: p.username,
            hostname: p.hostname,
            platform: p.platform,
            has_password: !p.password.is_empty() || !p.hash.is_empty(),
            force_always_relay: p.force_always_relay,
            rdp_port: p.rdp_port,
            rdp_username: p.rdp_username,
            note: p.note,
            tags: p.tags,
            same_server: p.same_server,
            device_status: None,
            client_health: None,
            client_health_min_version: None,
            observed_client_version: None,
            device_hostname: None,
            device_platform: None,
            can_connect_browser: false,
        }
    }
}

impl AdminAbPeerDto {
    fn from_peer_with_device(
        p: AddressBookPeer,
        device: Option<&Device>,
        hub: &cinder_core::RuntimeHub,
    ) -> Result<Self, ApiError> {
        let mut dto = Self::from(p);
        if let Some(dev) = device {
            let eval = evaluate_device_client_health(dev, hub)?;
            dto.device_status = Some(dev.status.clone());
            dto.client_health = Some(eval.client_health);
            dto.client_health_min_version = eval.client_health_min_version;
            dto.observed_client_version =
                dev.client_version.clone().or(eval.observed_client_version);
            dto.device_hostname = dev.hostname.clone();
            dto.device_platform = dev.os.clone().or_else(|| dev.platform.clone());
            dto.can_connect_browser = dev.status == "approved"
                && eval.client_health != cinder_core::ClientHealthStatus::UnsupportedVersion;
        }
        Ok(dto)
    }
}

#[derive(Debug, Deserialize)]
struct PersonalAbQuery {
    #[serde(default = "default_page")]
    current: u64,
    #[serde(
        default = "default_ab_page_size",
        rename = "pageSize",
        alias = "page_size"
    )]
    page_size: u64,
}

fn default_ab_page_size() -> u64 {
    200
}

#[derive(Debug, Deserialize)]
struct UpdateUserRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    email: Option<Option<String>>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    must_change_password: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    note: Option<Option<String>>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateDeviceRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    alias: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    owner_user_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    device_group_id: Option<Option<String>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    note: Option<Option<String>>,
    #[serde(default)]
    expected_device_id: Option<String>,
    #[serde(default)]
    expected_binding_version: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct DeleteDeviceQuery {
    #[serde(default)]
    expected_device_id: Option<String>,
    #[serde(default)]
    expected_binding_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AdminAddAbPeerRequest {
    peer_id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    force_always_relay: bool,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AdminUpdateAbPeerRequest {
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    force_always_relay: Option<bool>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct AdminAddTagRequest {
    name: String,
    #[serde(default)]
    color: Option<i64>,
}

// ---------------------------------------------------------------------------
// Auth Handlers (JWT + Rotating HttpOnly Refresh Cookie)
// ---------------------------------------------------------------------------

async fn auth_login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Json(req): Json<AdminLoginRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let username = req.username.trim();
    if username.is_empty()
        || req.password.is_empty()
        || username.len() > MAX_LOGIN_USERNAME_BYTES
        || req.password.len() > MAX_LOGIN_PASSWORD_BYTES
    {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    }

    // N08 + M01 + P0-05: Atomically acquire global Argon2 permit and reserve per-IP (/64 IPv6),
    // per-(Unicode-normalized username, ip), and per-username distributed slots BEFORE querying DB.
    let login_client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let attempt_permit = match state
        .login_rate_limiter
        .try_begin_attempt(username, login_client_ip.as_deref())
    {
        Ok(permit) => permit,
        Err(retry_secs) => {
            return Err(ApiError::TooManyRequests(format!(
                "Too many failed login attempts; try again in {retry_secs} seconds"
            )));
        }
    };

    // N08: Always execute Argon2 verification (using a dummy hash for nonexistent, disabled,
    // or passwordless accounts) and return a uniform error to prevent account enumeration.
    let user_opt = match state.store.get_user_by_username(username).await {
        Ok(u) => u,
        Err(err) => {
            attempt_permit.abort();
            return Err(ApiError::from(err));
        }
    };
    let (candidate_user, hash_to_verify, can_authenticate) = match user_opt {
        Some(u) if u.is_active && u.password_hash.is_some() => {
            let h = u.password_hash.clone().unwrap_or_default();
            (Some(u), h, true)
        }
        _ => (
            None,
            crate::rate_limit::dummy_password_hash().to_owned(),
            false,
        ),
    };

    let password_plain = req.password;
    let verified = match PasswordLoginRateLimiter::verify_password_with_login_permit(
        password_plain,
        hash_to_verify,
        &attempt_permit,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            attempt_permit.abort();
            return Err(ApiError::Internal(e));
        }
    };

    let Some(user) = candidate_user.filter(|_| can_authenticate && verified) else {
        attempt_permit.fail();
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_owned(),
        ));
    };
    attempt_permit.succeed();

    // D1a: Validate wire DTO serialization BEFORE revoking any previous refresh cookie or
    // mutating any auth state so a corrupt/BC user timestamp fails cleanly with zero mutation.
    let user_dto = AdminUserDto::try_from(&user)?;

    // P2-5: TOTP 2FA challenge MUST precede forced password change so an attacker with only
    // a leaked temporary password cannot hijack the password-change step without MFA.
    if user.totp_enabled {
        let raw_challenge = generate_opaque_token();
        let challenge_hash = hash_token_sha256(&raw_challenge);
        let challenge_exp =
            OffsetDateTime::now_utc() + TimeDuration::seconds(MFA_CHALLENGE_TTL_SECS);
        state
            .store
            .create_auth_challenge(CreateAuthChallengeInput {
                purpose: AuthChallengePurpose::WebMfa,
                token_hash: challenge_hash,
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                expires_at: challenge_exp,
            })
            .await?;

        let payload = AdminLoginResponse::MfaRequired {
            challenge_token: raw_challenge,
            expires_in: MFA_CHALLENGE_TTL_SECS,
            username: user.username,
        };
        let mut resp = (StatusCode::OK, Json(payload)).into_response();
        apply_no_store_headers(&mut resp);
        return Ok(resp);
    }

    // P2-2: Forced first-login password change challenge (strictly separate from Admin JWT).
    if user.must_change_password {
        let password_policy = state.store.get_password_policy().await?;
        let raw_challenge = generate_opaque_token();
        let challenge_hash = hash_token_sha256(&raw_challenge);
        let challenge_exp =
            OffsetDateTime::now_utc() + TimeDuration::seconds(FORCE_PW_CHANGE_CHALLENGE_TTL_SECS);
        state
            .store
            .create_auth_challenge(CreateAuthChallengeInput {
                purpose: AuthChallengePurpose::WebForcePwChange,
                token_hash: challenge_hash,
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                expires_at: challenge_exp,
            })
            .await?;

        let payload = AdminLoginResponse::PasswordChangeRequired {
            challenge_token: raw_challenge,
            expires_in: FORCE_PW_CHANGE_CHALLENGE_TTL_SECS,
            username: user.username,
            password_policy,
        };
        let mut resp = (StatusCode::OK, Json(payload)).into_response();
        apply_no_store_headers(&mut resp);
        return Ok(resp);
    }

    let family_id = uuid::Uuid::now_v7().to_string();
    let access_token = sign_user_jwt_with_session(&state, &user, None, Some(family_id.clone()))?;

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    // R10: Pass any prior browser refresh cookie into the session-creation transaction so
    // the old family is revoked atomically ONLY when the new session commits.
    let prev_refresh_token_hash =
        extract_cookie(&headers, REFRESH_COOKIE_NAME).map(|raw| hash_token_sha256(&raw));

    let raw_refresh = generate_opaque_token();
    let session_policy = read_effective_session_policy(&state).await?;
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let now_utc = OffsetDateTime::now_utc();
    let refresh_exp = now_utc + TimeDuration::seconds(session_policy.idle_timeout_secs());

    match state
        .store
        .create_admin_refresh_session_with_revocations(
            CreateAdminRefreshInput {
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                token_hash: refresh_hash,
                family_id: Some(family_id),
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now_utc,
                created_ip: client_ip.clone(),
                expires_at: refresh_exp,
                prev_refresh_token_hash,
            },
            Some(SecurityAuditInput {
                event_type: "auth.admin_login",
                actor_user_id: Some(&user.id),
                actor_username: Some(&user.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user.id),
                metadata_json: None,
            }),
        )
        .await
    {
        Ok((_, _, revoked_prev)) => {
            emit_revoked_refresh_families(&state.hub, revoked_prev);
        }
        Err(cinder_store::StoreError::Forbidden(_)) => {
            return Err(ApiError::Unauthorized(
                "Account credentials or status changed during login".to_owned(),
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    }

    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_refresh,
        session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
        secure_cookie,
    );

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(user_dto),
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_mfa_verify(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Json(req): Json<MfaVerifyRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let raw_challenge = req.challenge_token.trim();
    let code = req.code.trim();
    if raw_challenge.is_empty() || code.is_empty() {
        return Err(ApiError::BadRequest(
            "challenge_token and code are required".to_owned(),
        ));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let challenge_hash = hash_token_sha256(raw_challenge);
    let outcome = match state
        .store
        .verify_mfa_challenge(VerifyMfaChallengeInput {
            token_hash: challenge_hash,
            expected_purpose: AuthChallengePurpose::WebMfa,
            code: code.to_owned(),
            allow_recovery_code: true,
            expected_username: None,
            expected_peer_id: None,
            expected_device_uuid: None,
            actor_ip: client_ip.clone(),
        })
        .await
    {
        Ok(o) => o,
        Err(cinder_store::StoreError::NotFound(_))
        | Err(cinder_store::StoreError::Forbidden(_)) => {
            return Err(ApiError::Unauthorized(
                "invalid or expired MFA challenge".to_owned(),
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let (user, used_recovery_code) = match outcome {
        MfaVerifyOutcome::Verified {
            user,
            used_recovery_code,
            ..
        } => (*user, used_recovery_code),
        MfaVerifyOutcome::InvalidCode => {
            return Err(ApiError::Unauthorized(
                "Invalid authentication code".to_owned(),
            ));
        }
        MfaVerifyOutcome::LockedOut { locked_until } => {
            let secs = (locked_until - OffsetDateTime::now_utc())
                .whole_seconds()
                .max(1);
            return Err(ApiError::TooManyRequests(format!(
                "Too many failed MFA attempts; try again in {secs} seconds"
            )));
        }
    };

    let user_dto = AdminUserDto::try_from(&user)?;

    // Post-MFA forced password change chain.
    if user.must_change_password {
        let password_policy = state.store.get_password_policy().await?;
        let raw_pw_challenge = generate_opaque_token();
        let pw_challenge_hash = hash_token_sha256(&raw_pw_challenge);
        let challenge_exp =
            OffsetDateTime::now_utc() + TimeDuration::seconds(FORCE_PW_CHANGE_CHALLENGE_TTL_SECS);
        state
            .store
            .create_auth_challenge(CreateAuthChallengeInput {
                purpose: AuthChallengePurpose::WebForcePwChange,
                token_hash: pw_challenge_hash,
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                peer_id: None,
                device_uuid: None,
                device_info_json: None,
                expires_at: challenge_exp,
            })
            .await?;

        let payload = AdminLoginResponse::PasswordChangeRequired {
            challenge_token: raw_pw_challenge,
            expires_in: FORCE_PW_CHANGE_CHALLENGE_TTL_SECS,
            username: user.username,
            password_policy,
        };
        let mut resp = (StatusCode::OK, Json(payload)).into_response();
        apply_no_store_headers(&mut resp);
        return Ok(resp);
    }

    // R10: Revoke any prior browser refresh family atomically inside `create_admin_refresh_session`.
    let prev_refresh_token_hash =
        extract_cookie(&headers, REFRESH_COOKIE_NAME).map(|raw| hash_token_sha256(&raw));

    let family_id = uuid::Uuid::now_v7().to_string();
    let access_token = sign_user_jwt_with_session(&state, &user, None, Some(family_id.clone()))?;
    let raw_refresh = generate_opaque_token();
    let session_policy = read_effective_session_policy(&state).await?;
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let now_utc = OffsetDateTime::now_utc();
    let refresh_exp = now_utc + TimeDuration::seconds(session_policy.idle_timeout_secs());
    let audit_meta = json!({
        "mfa": if used_recovery_code { "recovery_code" } else { "totp" },
    })
    .to_string();

    match state
        .store
        .create_admin_refresh_session_with_revocations(
            CreateAdminRefreshInput {
                user_id: user.id.clone(),
                expected_token_version: user.token_version,
                token_hash: refresh_hash,
                family_id: Some(family_id),
                auth_method: "password".to_owned(),
                oidc_identity_id: None,
                family_authenticated_at: now_utc,
                created_ip: client_ip.clone(),
                expires_at: refresh_exp,
                prev_refresh_token_hash,
            },
            Some(SecurityAuditInput {
                event_type: "auth.admin_login",
                actor_user_id: Some(&user.id),
                actor_username: Some(&user.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user.id),
                metadata_json: Some(&audit_meta),
            }),
        )
        .await
    {
        Ok((_, _, revoked_prev)) => {
            emit_revoked_refresh_families(&state.hub, revoked_prev);
        }
        Err(cinder_store::StoreError::Forbidden(_)) => {
            return Err(ApiError::Unauthorized(
                "Account credentials or status changed during login".to_owned(),
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    }

    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_refresh,
        session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
        secure_cookie,
    );

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(user_dto),
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_totp_setup(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    if auth.user.password_hash.is_none() {
        return Err(ApiError::BadRequest(
            "OIDC-only accounts cannot enable local TOTP 2FA".to_owned(),
        ));
    }
    if auth.user.totp_enabled {
        return Err(ApiError::Conflict(
            "Two-factor authentication is already enabled".to_owned(),
        ));
    }

    let secret = generate_totp_secret();
    let setup_id = uuid::Uuid::now_v7().to_string();
    let expires_at = OffsetDateTime::now_utc() + TimeDuration::seconds(TOTP_SETUP_TTL_SECS);
    match state
        .store
        .begin_totp_setup_guarded(
            &auth.user.id,
            auth.user.token_version,
            &setup_id,
            &secret,
            expires_at,
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
        )
        .await
    {
        Ok(()) => {}
        Err(cinder_store::StoreError::Forbidden(msg)) => return Err(ApiError::Unauthorized(msg)),
        Err(err) => return Err(ApiError::from(err)),
    }

    let otpauth_uri = build_otpauth_uri("CinderDesk", &auth.user.username, &secret);
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "setup_id": setup_id,
            "secret": secret,
            "otpauth_uri": otpauth_uri,
            "expires_in": TOTP_SETUP_TTL_SECS,
        })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

async fn auth_totp_confirm(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<TotpConfirmRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let setup_id = req.setup_id.trim();
    let code = req.code.trim();
    if setup_id.is_empty() || code.is_empty() {
        return Err(ApiError::BadRequest(
            "setup_id and 6-digit code are required".to_owned(),
        ));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let session_policy = read_effective_session_policy(&state).await?;
    let raw_refresh = generate_opaque_token();
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let refresh_exp =
        OffsetDateTime::now_utc() + TimeDuration::seconds(session_policy.idle_timeout_secs());

    let (session, recovery_codes) = match state
        .store
        .confirm_totp_setup(ConfirmTotpSetupInput {
            user_id: auth.user.id.clone(),
            expected_token_version: auth.user.token_version,
            setup_id: setup_id.to_owned(),
            totp_code: code.to_owned(),
            new_refresh_token_hash: refresh_hash,
            new_refresh_expires_at: refresh_exp,
            current_session_oid: auth.oid.clone(),
            current_session_fid: auth.fid.clone(),
            actor_ip: client_ip,
        })
        .await
    {
        Ok(res) => res,
        Err(cinder_store::StoreError::Forbidden(msg)) => return Err(ApiError::Unauthorized(msg)),
        Err(err) => return Err(ApiError::from(err)),
    };

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: session.user.id.clone(),
        token_version: session.user.token_version,
        is_active: session.user.is_active,
        role: session.user.role.clone(),
    });
    emit_revoked_refresh_families(&state.hub, session.revoked_prev_families);

    let access_token = sign_user_jwt_with_session(
        &state,
        &session.user,
        session.oidc_identity_id,
        Some(session.family_id),
    )?;
    let user_dto = AdminUserDto::try_from(&session.user)?;
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_refresh,
        session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
        secure_cookie,
    );

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "expires_in": ADMIN_JWT_TTL_SECS,
            "user": user_dto,
            "recovery_codes": recovery_codes,
        })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_totp_disable(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<TotpDisableRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let Some(existing_hash) = auth.user.password_hash.clone() else {
        return Err(ApiError::BadRequest(
            "OIDC-only accounts do not have local TOTP 2FA".to_owned(),
        ));
    };
    let code = req.code.trim();
    if code.is_empty() {
        return Err(ApiError::BadRequest(
            "A valid TOTP or recovery code is required".to_owned(),
        ));
    }

    let pw_ok = state
        .login_rate_limiter
        .verify_password_guarded(req.current_password, existing_hash)
        .await?;
    if !pw_ok {
        return Err(ApiError::BadRequest(
            "Current password is incorrect".to_owned(),
        ));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let session_policy = read_effective_session_policy(&state).await?;
    let raw_refresh = generate_opaque_token();
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let refresh_exp =
        OffsetDateTime::now_utc() + TimeDuration::seconds(session_policy.idle_timeout_secs());

    let session = match state
        .store
        .disable_totp(DisableTotpInput {
            user_id: auth.user.id.clone(),
            expected_token_version: auth.user.token_version,
            code: code.to_owned(),
            new_refresh_token_hash: refresh_hash,
            new_refresh_expires_at: refresh_exp,
            current_session_oid: auth.oid.clone(),
            current_session_fid: auth.fid.clone(),
            actor_ip: client_ip,
        })
        .await
    {
        Ok(s) => s,
        Err(cinder_store::StoreError::Forbidden(msg)) => return Err(ApiError::Unauthorized(msg)),
        Err(cinder_store::StoreError::Conflict(msg)) if msg.contains("too many failed") => {
            return Err(ApiError::TooManyRequests(msg));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: session.user.id.clone(),
        token_version: session.user.token_version,
        is_active: session.user.is_active,
        role: session.user.role.clone(),
    });
    emit_revoked_refresh_families(&state.hub, session.revoked_prev_families);

    let access_token = sign_user_jwt_with_session(
        &state,
        &session.user,
        session.oidc_identity_id,
        Some(session.family_id),
    )?;
    let user_dto = AdminUserDto::try_from(&session.user)?;
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_refresh,
        session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
        secure_cookie,
    );

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(user_dto),
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct TotpRegenerateRecoveryCodesRequest {
    current_password: String,
    #[serde(alias = "code")]
    totp_code: String,
}

/// `POST /admin/api/auth/totp/recovery-codes/regenerate` (audit #14)
///
/// Regenerates 10 fresh single-use TOTP recovery codes WITHOUT modifying the active TOTP secret.
async fn auth_totp_regenerate_recovery_codes(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<TotpRegenerateRecoveryCodesRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let Some(existing_hash) = auth.user.password_hash.clone() else {
        return Err(ApiError::BadRequest(
            "OIDC-only accounts do not have local TOTP 2FA".to_owned(),
        ));
    };
    let code = req.totp_code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::BadRequest(
            "A valid 6-digit TOTP verification code is required".to_owned(),
        ));
    }

    let pw_ok = state
        .login_rate_limiter
        .verify_password_guarded(req.current_password, existing_hash)
        .await?;
    if !pw_ok {
        return Err(ApiError::BadRequest(
            "Current password is incorrect".to_owned(),
        ));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let recovery_codes = match state
        .store
        .regenerate_totp_recovery_codes(RegenerateTotpRecoveryCodesInput {
            user_id: auth.user.id.clone(),
            expected_token_version: auth.user.token_version,
            totp_code: code.to_owned(),
            current_session_oid: auth.oid.clone(),
            current_session_fid: auth.fid.clone(),
            actor_ip: client_ip,
        })
        .await
    {
        Ok(codes) => codes,
        Err(cinder_store::StoreError::Forbidden(msg)) => return Err(ApiError::Unauthorized(msg)),
        Err(cinder_store::StoreError::Conflict(msg)) if msg.contains("too many failed") => {
            return Err(ApiError::TooManyRequests(msg));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let mut resp = (
        StatusCode::OK,
        Json(json!({ "recovery_codes": recovery_codes })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

async fn auth_complete_password_change(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Json(req): Json<CompletePasswordChangeRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let raw_challenge = req.challenge_token.trim();
    if raw_challenge.is_empty() {
        return Err(ApiError::Unauthorized(
            "missing password-change challenge token".to_owned(),
        ));
    }
    let challenge_hash = hash_token_sha256(raw_challenge);
    let _challenge_guard = state
        .login_rate_limiter
        .try_begin_challenge_attempt(&challenge_hash)
        .map_err(|secs| {
            ApiError::TooManyRequests(format!(
                "Too many password-change attempts; try again in {secs} seconds"
            ))
        })?;
    let challenge = state
        .store
        .get_auth_challenge_by_hash(&challenge_hash)
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized("invalid or expired password-change challenge".to_owned())
        })?;

    let now_utc = OffsetDateTime::now_utc();
    if challenge.purpose != AuthChallengePurpose::WebForcePwChange
        || challenge.consumed_at.is_some()
        || challenge.expires_at <= now_utc
    {
        return Err(ApiError::Unauthorized(
            "invalid or expired password-change challenge".to_owned(),
        ));
    }

    let user = state
        .store
        .get_user_by_id(&challenge.user_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("account no longer exists".to_owned()))?;
    if !user.is_active || user.token_version != challenge.expected_token_version {
        return Err(ApiError::Unauthorized(
            "password-change challenge is no longer valid".to_owned(),
        ));
    }
    let Some(existing_hash) = user.password_hash.clone() else {
        return Err(ApiError::BadRequest(
            "OIDC-only accounts cannot change a local password".to_owned(),
        ));
    };

    let policy = state.store.get_password_policy().await?;
    validate_long_term_password(&req.new_password, Some(&user.username), &policy)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let is_same = state
        .login_rate_limiter
        .verify_password_guarded(req.new_password.clone(), existing_hash)
        .await?;
    if is_same {
        return Err(ApiError::BadRequest(
            "New password must be different from your current password".to_owned(),
        ));
    }

    let new_password_hash = state
        .login_rate_limiter
        .hash_password_guarded(req.new_password)
        .await?;

    // R10: Revoke any prior browser refresh family atomically inside `complete_forced_password_change`.
    let prev_refresh_token_hash =
        extract_cookie(&headers, REFRESH_COOKIE_NAME).map(|raw| hash_token_sha256(&raw));

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let session_policy = read_effective_session_policy(&state).await?;
    let raw_refresh = generate_opaque_token();
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let refresh_exp =
        OffsetDateTime::now_utc() + TimeDuration::seconds(session_policy.idle_timeout_secs());

    let session = match state
        .store
        .complete_forced_password_change(CompleteForcedPasswordChangeInput {
            challenge_token_hash: challenge_hash,
            new_password_hash,
            new_refresh_token_hash: refresh_hash,
            new_refresh_expires_at: refresh_exp,
            actor_ip: client_ip,
            prev_refresh_token_hash,
        })
        .await
    {
        Ok(s) => s,
        Err(cinder_store::StoreError::Forbidden(msg)) => return Err(ApiError::Unauthorized(msg)),
        Err(err) => return Err(ApiError::from(err)),
    };

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: session.user.id.clone(),
        token_version: session.user.token_version,
        is_active: session.user.is_active,
        role: session.user.role.clone(),
    });
    emit_revoked_refresh_families(&state.hub, session.revoked_prev_families);

    let access_token = sign_user_jwt_with_session(
        &state,
        &session.user,
        session.oidc_identity_id,
        Some(session.family_id),
    )?;
    let user_dto = AdminUserDto::try_from(&session.user)?;
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_refresh,
        session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
        secure_cookie,
    );

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(user_dto),
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_change_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;

    let Some(existing_hash) = auth.user.password_hash.clone() else {
        return Err(ApiError::BadRequest(
            "OIDC-only accounts cannot change a local password".to_owned(),
        ));
    };

    let current_ok = state
        .login_rate_limiter
        .verify_password_guarded(req.current_password.clone(), existing_hash)
        .await?;
    if !current_ok {
        return Err(ApiError::BadRequest(
            "Current password is incorrect".to_owned(),
        ));
    }

    if req.new_password == req.current_password {
        return Err(ApiError::BadRequest(
            "New password must be different from your current password".to_owned(),
        ));
    }

    let policy = state.store.get_password_policy().await?;
    validate_long_term_password(&req.new_password, Some(&auth.user.username), &policy)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let new_password_hash = state
        .login_rate_limiter
        .hash_password_guarded(req.new_password)
        .await?;

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let session_policy = read_effective_session_policy(&state).await?;
    let raw_refresh = generate_opaque_token();
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let refresh_exp =
        OffsetDateTime::now_utc() + TimeDuration::seconds(session_policy.idle_timeout_secs());

    let session = match state
        .store
        .change_own_password(ChangeOwnPasswordInput {
            user_id: auth.user.id.clone(),
            expected_token_version: auth.user.token_version,
            new_password_hash,
            new_refresh_token_hash: refresh_hash,
            new_refresh_expires_at: refresh_exp,
            actor_ip: client_ip,
        })
        .await
    {
        Ok(s) => s,
        Err(cinder_store::StoreError::Forbidden(msg)) => return Err(ApiError::Unauthorized(msg)),
        Err(err) => return Err(ApiError::from(err)),
    };

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: session.user.id.clone(),
        token_version: session.user.token_version,
        is_active: session.user.is_active,
        role: session.user.role.clone(),
    });
    emit_revoked_refresh_families(&state.hub, session.revoked_prev_families);

    let access_token = sign_user_jwt_with_session(
        &state,
        &session.user,
        session.oidc_identity_id,
        Some(session.family_id),
    )?;
    let user_dto = AdminUserDto::try_from(&session.user)?;
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_refresh,
        session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
        secure_cookie,
    );

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(user_dto),
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn get_auth_password_policy(
    State(state): State<ApiState>,
    _auth: AdminAuth,
) -> Result<Json<PasswordPolicy>, ApiError> {
    let policy = state.store.get_password_policy().await?;
    Ok(Json(policy))
}

const ADMIN_CSRF_HEADER: &str = "x-cinder-csrf";

/// N13: Cookie-authenticated admin session lifecycle endpoints (`/admin/api/auth/refresh` and
/// `/admin/api/auth/logout`) require a non-empty custom `X-Cinder-Csrf` header so cross-origin
/// HTML forms or `no-cors` fetches cannot trigger session rotation or logout without a CORS preflight.
fn ensure_admin_csrf_header(headers: &HeaderMap) -> Result<(), ApiError> {
    let valid = headers
        .get(ADMIN_CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|v| !v.is_empty());
    if !valid {
        return Err(ApiError::Forbidden(
            "missing required X-Cinder-Csrf header".to_owned(),
        ));
    }
    Ok(())
}

async fn auth_refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    ensure_admin_csrf_header(&headers)?;

    let raw_old = extract_cookie(&headers, REFRESH_COOKIE_NAME)
        .ok_or_else(|| ApiError::Unauthorized("missing refresh cookie".to_owned()))?;
    let old_hash = hash_token_sha256(&raw_old);

    let session_policy = read_effective_session_policy(&state).await?;
    let raw_new = generate_opaque_token();
    let new_hash = hash_token_sha256(&raw_new);
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);

    let (session, effective_exp) = match state
        .store
        .rotate_admin_refresh_session_with_policy(
            &old_hash,
            &new_hash,
            client_ip.as_deref(),
            session_policy.idle_timeout_secs(),
            session_policy.max_session_secs(),
        )
        .await
    {
        Ok(s) => s,
        Err(cinder_store::StoreError::RefreshFamilyRevoked {
            user_id,
            family_ids,
            ..
        }) => {
            // Audit #02: Emit FamilyRevoked for EVERY family revoked during replay/chain revocation
            // so active Web Client sessions bound to that family disconnect immediately.
            for family_id in family_ids {
                state.hub.emit_authz(AuthzEvent::FamilyRevoked {
                    user_id: user_id.clone(),
                    family_id,
                });
            }
            return Err(ApiError::Unauthorized(
                "invalid or revoked refresh session".to_owned(),
            ));
        }
        Err(cinder_store::StoreError::NotFound(_))
        | Err(cinder_store::StoreError::Forbidden(_)) => {
            // P1-2: Do NOT blindly emit `Set-Cookie: Max-Age=0` on a rejected refresh.
            // If another tab just logged in as a new principal while this stale refresh was
            // in flight, clearing the cookie here would wipe the new principal's valid session.
            return Err(ApiError::Unauthorized(
                "invalid or revoked refresh session".to_owned(),
            ));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let access_token = sign_user_jwt_with_session(
        &state,
        &session.user,
        session.oidc_identity_id,
        Some(session.family_id),
    )?;
    let remaining_secs = (effective_exp - OffsetDateTime::now_utc())
        .whole_seconds()
        .max(1);
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let cookie = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        &raw_new,
        session_policy.cookie_max_age_secs(remaining_secs),
        secure_cookie,
    );

    let payload = AdminLoginResponse::Authenticated {
        access_token,
        expires_in: ADMIN_JWT_TTL_SECS,
        user: Box::new(AdminUserDto::try_from(&session.user)?),
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
) -> Result<Response, ApiError> {
    ensure_admin_csrf_header(&headers)?;
    if let Some(raw) = extract_cookie(&headers, REFRESH_COOKIE_NAME) {
        let hash = hash_token_sha256(&raw);
        // M2-13 + Audit #02: Never silently report logout success if DB revocation failed,
        // and emit FamilyRevoked for EVERY family revoked across the connected replacement chain.
        if let Some((user_id, family_ids)) = state
            .store
            .revoke_admin_refresh_family_by_hash_with_info(&hash)
            .await?
        {
            for family_id in family_ids {
                state.hub.emit_authz(AuthzEvent::FamilyRevoked {
                    user_id: user_id.clone(),
                    family_id,
                });
            }
        }
    }

    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let clear = build_refresh_cookie_for_base(
        state.config.public_web_url.as_deref(),
        "",
        Some(0),
        secure_cookie,
    );
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_me(auth: AdminAuth) -> Result<Json<AdminUserDto>, ApiError> {
    Ok(Json(AdminUserDto::try_from(&auth.user)?))
}

// ---------------------------------------------------------------------------
// Real-Time Presence Snapshot + Single-Use Ticket SSE
// ---------------------------------------------------------------------------

async fn presence_snapshot(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let mut snapshot = state.hub.presence_snapshot(state.presence_ttl);

    // R01: Strictly match live observations against immutable `(device_id, binding_version)`
    // bindings from DB so a reused public `peer_id` (whether newly created OR renamed from an
    // existing device row) can NEVER expose a previous device's IP or online state.
    if auth.principal.is_operator_or_admin() {
        let active_bindings = state.store.list_all_peer_bindings().await?;
        snapshot.items.retain(|i| match &i.binding {
            Some(b) => active_bindings.get(&i.peer_id) == Some(b),
            None => true,
        });
    } else {
        let accessible_bindings = state
            .store
            .list_accessible_peer_bindings(&auth.principal.user_id)
            .await?;
        snapshot.items.retain(|i| {
            i.online
                && i.binding
                    .as_ref()
                    .is_some_and(|b| accessible_bindings.get(&i.peer_id) == Some(b))
        });
    }

    Ok(Json(json!({
        "boot_id": snapshot.boot_id,
        "snapshot_seq": snapshot.snapshot_seq,
        "items": snapshot.items,
    })))
}

async fn issue_sse_ticket(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    const MAX_PENDING_SSE_TICKETS: usize = 4096;
    let now = Instant::now();
    // P2-07: Prune expired SSE tickets when busy and enforce a hard capacity ceiling.
    if state.sse_tickets.len() >= 256 {
        state.sse_tickets.retain(|_, v| v.expires_at > now);
    }
    if state.sse_tickets.len() >= MAX_PENDING_SSE_TICKETS {
        state.sse_tickets.retain(|_, v| v.expires_at > now);
        if state.sse_tickets.len() >= MAX_PENDING_SSE_TICKETS {
            return Err(ApiError::TooManyRequests(
                "Too many pending SSE tickets; please retry".to_owned(),
            ));
        }
    }

    let ticket = generate_opaque_token();
    state.sse_tickets.insert(
        ticket.clone(),
        SseTicket {
            user_id: auth.principal.user_id,
            role: auth.principal.role,
            token_version: auth.principal.token_version,
            oid: auth.oid,
            fid: auth.fid,
            expires_at: now + SSE_TICKET_TTL,
        },
    );

    Ok(Json(json!({
        "ticket": ticket,
        "expires_in": SSE_TICKET_TTL.as_secs(),
    })))
}

async fn events_stream(
    State(state): State<ApiState>,
    Query(query): Query<SseTicketQuery>,
) -> Result<Response, ApiError> {
    let now = Instant::now();
    // Single-use atomic consumption: prevents native EventSource replay loops.
    let Some((_, ticket)) = state.sse_tickets.remove(&query.ticket) else {
        return Err(ApiError::Unauthorized(
            "invalid, expired, or already-used SSE ticket".to_owned(),
        ));
    };
    if ticket.expires_at <= now {
        return Err(ApiError::Unauthorized("SSE ticket expired".to_owned()));
    }

    // M2-01: Subscribe to BOTH presence and authz channels BEFORE loading authoritative
    // account & ownership state from DB so no concurrent demotion/transfer falls in the setup gap.
    let rx = state.hub.subscribe();
    let authz_rx = state.hub.subscribe_authz();

    // M2-01 / P2-2: Re-validate account status, role, token_version, password rotation & OIDC family.
    let liveness = state
        .store
        .check_admin_session_liveness(
            &ticket.user_id,
            ticket.oid.as_deref(),
            ticket.fid.as_deref(),
        )
        .await?
        .ok_or_else(|| ApiError::Unauthorized("user account no longer exists".to_owned()))?;
    if !liveness.is_active
        || liveness.token_version != ticket.token_version
        || Role::parse(&liveness.role) != Some(ticket.role)
        || !liveness.oidc_family_alive
        || (ticket.oid.is_none() && liveness.must_change_password)
    {
        return Err(ApiError::Unauthorized(
            "SSE ticket invalidated by account or permission change".to_owned(),
        ));
    }

    let is_operator_or_admin = matches!(ticket.role, Role::Admin | Role::Operator);
    // P1-1 / R01: Capture cross-process device identity version BEFORE loading owned bindings
    // so any concurrent out-of-process rename (e.g. `cinderdesk import-hbbs`) forces a reload.
    let initial_identity_version = state.store.get_device_identity_version().await?;
    let owned_bindings: Option<HashMap<String, PeerBinding>> = if is_operator_or_admin {
        None
    } else {
        Some(
            state
                .store
                .list_accessible_peer_bindings(&ticket.user_id)
                .await?,
        )
    };

    let shutdown = state.shutdown.clone();
    let store = state.store.clone();
    let sse_coalescer = Arc::clone(&state.sse_coalescer);
    let boot_id = state.hub.boot_id().to_owned();
    let stream_user_id = ticket.user_id;
    let stream_role = ticket.role;
    let stream_tv = ticket.token_version;
    let stream_oid = ticket.oid;
    let stream_fid = ticket.fid;
    let reval_period = state.sse_revalidation_interval;
    let reval_timeout = state.sse_revalidation_timeout;
    let reval_min_gap = state.sse_revalidation_min_gap;

    // Enforce per-user concurrent SSE connection cap (16) with RAII decrement on stream drop.
    const MAX_SSE_CONNS_PER_USER: usize = 16;
    let sse_user_counts = Arc::clone(&state.sse_user_counts);
    {
        let mut entry = sse_user_counts
            .entry(stream_user_id.clone())
            .or_insert(0usize);
        if *entry >= MAX_SSE_CONNS_PER_USER {
            return Err(ApiError::TooManyRequests(
                "Too many concurrent event streams for this account".to_owned(),
            ));
        }
        *entry += 1;
    }

    struct SseConnGuard {
        counts: Arc<dashmap::DashMap<String, usize>>,
        user_id: String,
    }
    impl Drop for SseConnGuard {
        fn drop(&mut self) {
            metrics::gauge!("cinder_sse_connections_active").decrement(1.0);
            if let Some(mut entry) = self.counts.get_mut(&self.user_id) {
                *entry = entry.saturating_sub(1);
                if *entry == 0 {
                    drop(entry);
                    let _ = self.counts.remove_if(&self.user_id, |_, c| *c == 0);
                }
            }
        }
    }
    metrics::gauge!("cinder_sse_connections_active").increment(1.0);
    let conn_guard = SseConnGuard {
        counts: sse_user_counts,
        user_id: stream_user_id.clone(),
    };

    struct StreamCtx {
        rx: tokio::sync::broadcast::Receiver<cinder_core::SequencedEvent>,
        authz_rx: tokio::sync::broadcast::Receiver<AuthzEvent>,
        shutdown: tokio_util::sync::CancellationToken,
        store: cinder_store::Store,
        sse_coalescer: Arc<crate::sse_coalesce::SseEventCoalescer>,
        boot_id: String,
        user_id: String,
        role: Role,
        token_version: i64,
        oid: Option<String>,
        fid: Option<String>,
        is_op: bool,
        owned_bindings: Option<HashMap<String, PeerBinding>>,
        identity_version: i64,
        pending_event: Option<cinder_core::SequencedEvent>,
        sent_hello: bool,
        last_revalidated_at: Instant,
        reval_interval: tokio::time::Interval,
        reval_timeout: Duration,
        reval_min_gap: Duration,
        _conn_guard: SseConnGuard,
    }

    impl StreamCtx {
        /// P2-2: Active bounded-timeout DB session revalidation catching out-of-process CLI
        /// password resets, deactivation, role changes, or OIDC family revocation.
        /// Fails closed on the very first DB timeout or error.
        async fn revalidate_session_db(&mut self) -> Result<(), ()> {
            metrics::counter!("cinder_sse_db_session_reval_queries_total").increment(1);
            let check = tokio::time::timeout(
                self.reval_timeout,
                self.store.check_admin_session_liveness(
                    &self.user_id,
                    self.oid.as_deref(),
                    self.fid.as_deref(),
                ),
            )
            .await;

            match check {
                Ok(Ok(Some(l)))
                    if l.is_active
                        && l.token_version == self.token_version
                        && Role::parse(&l.role) == Some(self.role)
                        && l.oidc_family_alive
                        && (self.oid.is_some() || !l.must_change_password) =>
                {
                    self.last_revalidated_at = Instant::now();
                    Ok(())
                }
                Ok(Ok(_)) => {
                    debug!(
                        user_id = %self.user_id,
                        "closing live SSE stream: authoritative DB session revalidation failed"
                    );
                    Err(())
                }
                Ok(Err(err)) => {
                    warn!(
                        error = %err,
                        user_id = %self.user_id,
                        "SSE DB session revalidation query failed; closing stream fail-closed"
                    );
                    Err(())
                }
                Err(_) => {
                    warn!(
                        timeout_ms = self.reval_timeout.as_millis(),
                        user_id = %self.user_id,
                        "SSE DB session revalidation timed out; closing stream fail-closed"
                    );
                    Err(())
                }
            }
        }

        async fn revalidate_if_due_for_frame(&mut self) -> Result<(), ()> {
            if self.last_revalidated_at.elapsed() >= self.reval_min_gap {
                self.revalidate_session_db().await?;
            }
            Ok(())
        }
        /// P1-1 / R01: Verifies whether an out-of-process write (such as online `import-hbbs`
        /// renaming a device's public `peer_id`) bumped `authz.device_identity_version`, reloading
        /// authoritative `(device_id, binding_version)` bindings from DB before filtering events.
        /// When `coalesce_seq` is `Some(seq)`, concurrent live SSE subscribers share one DB lookup
        /// per event sequence while keeping per-user binding reloads and fail-closed errors intact.
        /// Returns `Ok(true)` if this user's owned bindings changed so the stream emits `resync`.
        async fn sync_owned_if_identity_changed(
            &mut self,
            coalesce_seq: Option<u64>,
        ) -> Result<bool, ()> {
            let current_ver = match coalesce_seq {
                Some(seq) => self
                    .sse_coalescer
                    .get_device_identity_version(seq, &self.store)
                    .await
                    .map_err(|_| ())?,
                None => {
                    metrics::counter!("cinder_sse_db_identity_version_queries_total").increment(1);
                    match self.store.get_device_identity_version().await {
                        Ok(v) => v,
                        Err(err) => {
                            warn!(
                                error = %err,
                                user_id = %self.user_id,
                                "failed to check device_identity_version for SSE; closing stream fail-closed"
                            );
                            return Err(());
                        }
                    }
                }
            };
            if current_ver != self.identity_version {
                if let Some(ref mut map) = self.owned_bindings {
                    match self
                        .store
                        .list_accessible_peer_bindings(&self.user_id)
                        .await
                    {
                        Ok(fresh_owned) => {
                            let changed = *map != fresh_owned;
                            *map = fresh_owned;
                            self.identity_version = current_ver;
                            return Ok(changed);
                        }
                        Err(err) => {
                            warn!(
                                error = %err,
                                user_id = %self.user_id,
                                "failed to reload SSE accessible_bindings after identity version bump; closing stream fail-closed"
                            );
                            return Err(());
                        }
                    }
                } else {
                    self.identity_version = current_ver;
                    return Ok(true);
                }
            }
            Ok(false)
        }

        async fn is_peer_event_allowed(
            &self,
            coalesce_seq: Option<u64>,
            peer_id: &str,
            binding: Option<&PeerBinding>,
        ) -> Result<bool, ()> {
            if let Some(ref map) = self.owned_bindings {
                Ok(binding.is_some_and(|b| map.get(peer_id) == Some(b)))
            } else if let Some(b) = binding {
                match coalesce_seq {
                    Some(seq) => {
                        let current_binding = self
                            .sse_coalescer
                            .get_peer_binding(seq, peer_id, &self.store)
                            .await
                            .map_err(|_| ())?;
                        Ok(current_binding.as_ref() == Some(b))
                    }
                    None => {
                        metrics::counter!("cinder_sse_db_peer_record_queries_total").increment(1);
                        match self.store.get_peer_record(peer_id).await {
                            Ok(Some(rec)) => Ok(rec.binding.as_ref() == Some(b)),
                            Ok(None) => Ok(false),
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    user_id = %self.user_id,
                                    "failed to verify peer binding for operator SSE; closing stream fail-closed"
                                );
                                Err(())
                            }
                        }
                    }
                }
            } else {
                Ok(true)
            }
        }

        /// R02: Before emitting any deferred event after `resync`, check shutdown, drain all
        /// pending `authz_rx` notifications, re-verify the user account in DB, and reload any
        /// further device-identity changes fail-closed.
        async fn verify_before_pending_delivery(&mut self) -> Result<bool, ()> {
            if self.shutdown.is_cancelled() {
                return Err(());
            }
            let mut ownership_changed = false;
            loop {
                match self.authz_rx.try_recv() {
                    Ok(AuthzEvent::UserChanged {
                        user_id,
                        token_version,
                        is_active,
                        role,
                    }) => {
                        if user_id == self.user_id
                            && (!is_active
                                || token_version != self.token_version
                                || Role::parse(&role) != Some(self.role))
                        {
                            debug!(
                                user_id = %self.user_id,
                                "closing live SSE stream before pending frame after account/permission change"
                            );
                            return Err(());
                        }
                    }
                    Ok(AuthzEvent::DeviceOwnershipChanged {
                        peer_id,
                        prev_owner_user_id,
                        next_owner_user_id,
                    }) => {
                        if let Some(ref mut map) = self.owned_bindings {
                            let was_mine =
                                prev_owner_user_id.as_deref() == Some(self.user_id.as_str());
                            let is_mine =
                                next_owner_user_id.as_deref() == Some(self.user_id.as_str());
                            if was_mine || is_mine || map.contains_key(&peer_id) {
                                let latest_ver = self
                                    .store
                                    .get_device_identity_version()
                                    .await
                                    .unwrap_or(self.identity_version);
                                match self
                                    .store
                                    .list_accessible_peer_bindings(&self.user_id)
                                    .await
                                {
                                    Ok(fresh_owned) => {
                                        if *map != fresh_owned {
                                            ownership_changed = true;
                                        }
                                        *map = fresh_owned;
                                        self.identity_version = latest_ver;
                                    }
                                    Err(err) => {
                                        warn!(
                                            error = %err,
                                            user_id = %self.user_id,
                                            "failed to reload SSE accessible_bindings before pending delivery; closing stream fail-closed"
                                        );
                                        return Err(());
                                    }
                                }
                            }
                        }
                    }
                    Ok(AuthzEvent::GroupAclChanged { .. }) => {
                        if let Some(ref mut map) = self.owned_bindings {
                            let latest_ver = self
                                .store
                                .get_device_identity_version()
                                .await
                                .unwrap_or(self.identity_version);
                            match self
                                .store
                                .list_accessible_peer_bindings(&self.user_id)
                                .await
                            {
                                Ok(fresh_accessible) => {
                                    if *map != fresh_accessible {
                                        ownership_changed = true;
                                    }
                                    *map = fresh_accessible;
                                    self.identity_version = latest_ver;
                                }
                                Err(err) => {
                                    warn!(
                                        error = %err,
                                        user_id = %self.user_id,
                                        "failed to reload SSE accessible_bindings after ACL change; closing stream fail-closed"
                                    );
                                    return Err(());
                                }
                            }
                        }
                    }
                    Ok(AuthzEvent::IdentityRevoked {
                        user_id,
                        identity_id,
                    }) => {
                        if user_id == self.user_id
                            && self.oid.as_deref() == Some(identity_id.as_str())
                        {
                            debug!(
                                user_id = %self.user_id,
                                identity_id = %identity_id,
                                "closing SSE stream before pending delivery after OIDC identity revocation"
                            );
                            return Err(());
                        }
                    }
                    Ok(AuthzEvent::FamilyRevoked { user_id, family_id }) => {
                        if user_id == self.user_id
                            && self.fid.as_deref() == Some(family_id.as_str())
                        {
                            debug!(
                                user_id = %self.user_id,
                                "closing SSE stream before pending delivery after session family revocation"
                            );
                            return Err(());
                        }
                    }
                    Ok(AuthzEvent::OidcProviderDisabled { .. }) => {
                        if self.oid.is_some() {
                            self.revalidate_session_db().await?;
                        }
                    }
                    Ok(
                        AuthzEvent::DevicePolicyChanged { .. }
                        | AuthzEvent::SystemPolicyChanged
                        | AuthzEvent::TokenRevoked { .. },
                    ) => {}
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Lagged(skipped)) => {
                        warn!(
                            skipped,
                            user_id = %self.user_id,
                            "SSE authz channel lagged before pending delivery; closing stream fail-closed"
                        );
                        return Err(());
                    }
                    Err(TryRecvError::Closed) => return Err(()),
                }
            }

            // Authoritative DB check catches even out-of-process deactivation or demotion.
            self.revalidate_session_db().await?;

            if self.sync_owned_if_identity_changed(None).await? {
                ownership_changed = true;
            }
            Ok(ownership_changed)
        }
    }

    fn encode_presence_sse(seq_evt: &cinder_core::SequencedEvent) -> Option<Event> {
        let seq = seq_evt.seq;
        match &seq_evt.event {
            RuntimeEvent::PeerOnline {
                peer_id,
                last_ip,
                observed_at,
                ..
            } => {
                let data = json!({
                    "seq": seq,
                    "type": "peer.online",
                    "peer_id": peer_id,
                    "last_ip": last_ip,
                    "observed_at": cinder_core::format_rfc3339(*observed_at),
                });
                Some(
                    Event::default()
                        .event("presence")
                        .id(seq.to_string())
                        .data(data.to_string()),
                )
            }
            RuntimeEvent::PeerOffline {
                peer_id,
                observed_at,
                ..
            } => {
                let data = json!({
                    "seq": seq,
                    "type": "peer.offline",
                    "peer_id": peer_id,
                    "observed_at": cinder_core::format_rfc3339(*observed_at),
                });
                Some(
                    Event::default()
                        .event("presence")
                        .id(seq.to_string())
                        .data(data.to_string()),
                )
            }
            _ => None,
        }
    }

    let mut reval_interval =
        tokio::time::interval_at(tokio::time::Instant::now() + reval_period, reval_period);
    reval_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let ctx = StreamCtx {
        rx,
        authz_rx,
        shutdown,
        store,
        sse_coalescer,
        boot_id,
        user_id: stream_user_id,
        role: stream_role,
        token_version: stream_tv,
        oid: stream_oid,
        fid: stream_fid,
        is_op: is_operator_or_admin,
        owned_bindings,
        identity_version: initial_identity_version,
        pending_event: None,
        sent_hello: false,
        last_revalidated_at: Instant::now(),
        reval_interval,
        reval_timeout,
        reval_min_gap,
        _conn_guard: conn_guard,
    };

    let stream = futures_util::stream::unfold(ctx, move |mut ctx| async move {
        if !ctx.sent_hello {
            ctx.sent_hello = true;
            let ev = Event::default()
                .event("hello")
                .data(json!({ "boot_id": ctx.boot_id }).to_string());
            return Some((Ok::<Event, Infallible>(ev), ctx));
        }
        loop {
            if let Some(pending) = ctx.pending_event.take() {
                let Ok(ownership_changed_again) = ctx.verify_before_pending_delivery().await else {
                    return None;
                };
                let allowed = match &pending.event {
                    RuntimeEvent::PeerOnline {
                        peer_id, binding, ..
                    }
                    | RuntimeEvent::PeerOffline {
                        peer_id, binding, ..
                    } => match ctx
                        .is_peer_event_allowed(None, peer_id, binding.as_ref())
                        .await
                    {
                        Ok(ok) => ok,
                        Err(()) => return None,
                    },
                    _ => false,
                };
                if !allowed {
                    if ownership_changed_again {
                        let resync = Event::default()
                            .event("resync")
                            .data(json!({ "reason": "ownership_changed" }).to_string());
                        return Some((Ok(resync), ctx));
                    }
                    continue;
                }
                if ownership_changed_again {
                    ctx.pending_event = Some(pending);
                    let resync = Event::default()
                        .event("resync")
                        .data(json!({ "reason": "ownership_changed" }).to_string());
                    return Some((Ok(resync), ctx));
                }
                if let Some(ev) = encode_presence_sse(&pending) {
                    return Some((Ok::<Event, Infallible>(ev), ctx));
                }
                continue;
            }
            tokio::select! {
                biased;
                () = ctx.shutdown.cancelled() => {
                    return None;
                }
                authz = ctx.authz_rx.recv() => {
                    match authz {
                        Ok(AuthzEvent::UserChanged { user_id, token_version, is_active, role }) => {
                            if user_id == ctx.user_id
                                && (!is_active
                                    || token_version != ctx.token_version
                                    || Role::parse(&role) != Some(ctx.role))
                            {
                                debug!(user_id = %ctx.user_id, "closing live SSE stream after account/permission change");
                                return None;
                            }
                        }
                        Ok(AuthzEvent::DeviceOwnershipChanged { peer_id, prev_owner_user_id, next_owner_user_id }) => {
                            if let Some(ref mut map) = ctx.owned_bindings {
                                let was_mine = prev_owner_user_id.as_deref() == Some(ctx.user_id.as_str());
                                let is_mine = next_owner_user_id.as_deref() == Some(ctx.user_id.as_str());
                                // M2-01 / R01: Reload authoritative ownership bindings from DB so
                                // out-of-order transfers can never re-add a revoked device or stale binding.
                                if was_mine || is_mine || map.contains_key(&peer_id) {
                                    let latest_ver =
                                        ctx.store.get_device_identity_version().await.unwrap_or(ctx.identity_version);
                                    match ctx.store.list_accessible_peer_bindings(&ctx.user_id).await {
                                        Ok(fresh_owned) => {
                                            *map = fresh_owned;
                                            ctx.identity_version = latest_ver;
                                        }
                                        Err(err) => {
                                            warn!(
                                                error = %err,
                                                user_id = %ctx.user_id,
                                                "failed to reload SSE accessible_bindings; closing stream fail-closed"
                                            );
                                            return None;
                                        }
                                    }
                                    let ev = Event::default()
                                        .event("resync")
                                        .data(json!({ "reason": "ownership_changed", "peer_id": peer_id }).to_string());
                                    return Some((Ok(ev), ctx));
                                }
                            }
                        }
                        Ok(AuthzEvent::GroupAclChanged { .. }) => {
                            if let Some(ref mut map) = ctx.owned_bindings {
                                let latest_ver =
                                    ctx.store.get_device_identity_version().await.unwrap_or(ctx.identity_version);
                                match ctx.store.list_accessible_peer_bindings(&ctx.user_id).await {
                                    Ok(fresh_accessible) => {
                                        let changed = *map != fresh_accessible;
                                        *map = fresh_accessible;
                                        ctx.identity_version = latest_ver;
                                        if changed {
                                            let ev = Event::default()
                                                .event("resync")
                                                .data(json!({ "reason": "acl_changed" }).to_string());
                                            return Some((Ok(ev), ctx));
                                        }
                                    }
                                    Err(err) => {
                                        warn!(
                                            error = %err,
                                            user_id = %ctx.user_id,
                                            "failed to reload SSE accessible_bindings after ACL change; closing stream fail-closed"
                                        );
                                        return None;
                                    }
                                }
                            }
                        }
                        Ok(AuthzEvent::IdentityRevoked { user_id, identity_id }) => {
                            if user_id == ctx.user_id
                                && ctx.oid.as_deref() == Some(identity_id.as_str())
                            {
                                debug!(
                                    user_id = %ctx.user_id,
                                    identity_id = %identity_id,
                                    "closing live SSE stream after OIDC identity revocation"
                                );
                                return None;
                            }
                        }
                        Ok(AuthzEvent::FamilyRevoked { user_id, family_id }) => {
                            if user_id == ctx.user_id
                                && ctx.fid.as_deref() == Some(family_id.as_str())
                            {
                                debug!(
                                    user_id = %ctx.user_id,
                                    "closing live SSE stream after session family revocation"
                                );
                                return None;
                            }
                        }
                        Ok(AuthzEvent::OidcProviderDisabled { .. }) => {
                            if ctx.oid.is_some() && ctx.revalidate_session_db().await.is_err() {
                                return None;
                            }
                        }
                        Ok(
                            AuthzEvent::DevicePolicyChanged { .. }
                            | AuthzEvent::SystemPolicyChanged
                            | AuthzEvent::TokenRevoked { .. },
                        ) => {}
                        Err(RecvError::Lagged(skipped)) => {
                            warn!(skipped, user_id = %ctx.user_id, "SSE authz channel lagged; closing stream fail-closed");
                            return None;
                        }
                        Err(RecvError::Closed) => {
                            return None;
                        }
                    }
                }
                _ = ctx.reval_interval.tick() => {
                    if ctx.revalidate_session_db().await.is_err() {
                        return None;
                    }
                    let keepalive = Event::default().comment("keepalive");
                    return Some((Ok(keepalive), ctx));
                }
                recv = ctx.rx.recv() => {
                    match recv {
                        Ok(seq_evt) => {
                            if ctx.revalidate_if_due_for_frame().await.is_err() {
                                return None;
                            }
                            let seq = seq_evt.seq;
                            match &seq_evt.event {
                                RuntimeEvent::PeerOnline { peer_id, binding, .. }
                                | RuntimeEvent::PeerOffline { peer_id, binding, .. } => {
                                    let Ok(owned_changed) = ctx.sync_owned_if_identity_changed(Some(seq)).await else {
                                        return None;
                                    };
                                    let Ok(allowed) = ctx
                                        .is_peer_event_allowed(Some(seq), peer_id, binding.as_ref())
                                        .await
                                    else {
                                        return None;
                                    };
                                    if !allowed {
                                        if owned_changed {
                                            let resync = Event::default()
                                                .event("resync")
                                                .data(json!({ "reason": "ownership_changed" }).to_string());
                                            return Some((Ok(resync), ctx));
                                        }
                                        continue;
                                    }
                                    if owned_changed {
                                        // R02: Store raw event with binding metadata and re-check
                                        // revocation + ownership before delivering on the next poll.
                                        ctx.pending_event = Some(seq_evt);
                                        let resync = Event::default()
                                            .event("resync")
                                            .data(json!({ "reason": "ownership_changed" }).to_string());
                                        return Some((Ok(resync), ctx));
                                    }
                                    if let Some(ev) = encode_presence_sse(&seq_evt) {
                                        return Some((Ok(ev), ctx));
                                    }
                                    continue;
                                }
                                RuntimeEvent::SessionOpened {
                                    session_id,
                                    attempt_id,
                                    relay_uuid,
                                    source_peer_id,
                                    source_remote_addr,
                                    target_peer_id,
                                    can_kick,
                                    started_at,
                                } => {
                                    if !ctx.is_op {
                                        continue;
                                    }
                                    let data = json!({
                                        "seq": seq,
                                        "type": "session.opened",
                                        "session_id": session_id.to_string(),
                                        "attempt_id": attempt_id.to_string(),
                                        "relay_uuid": relay_uuid,
                                        "source_peer_id": source_peer_id,
                                        "source_ip": source_remote_addr.ip().to_string(),
                                        "target_peer_id": target_peer_id,
                                        "can_kick": can_kick,
                                        "started_at": cinder_core::format_rfc3339(*started_at),
                                    });
                                    let ev = Event::default()
                                        .event("session")
                                        .id(seq.to_string())
                                        .data(data.to_string());
                                    return Some((Ok(ev), ctx));
                                }
                                RuntimeEvent::SessionClosed {
                                    session_id,
                                    attempt_id,
                                    relay_uuid,
                                    source_peer_id,
                                    source_remote_addr,
                                    target_peer_id,
                                    bytes_tx,
                                    bytes_rx,
                                    kicked,
                                    closed_at,
                                } => {
                                    if !ctx.is_op {
                                        continue;
                                    }
                                    let data = json!({
                                        "seq": seq,
                                        "type": "session.closed",
                                        "session_id": session_id.to_string(),
                                        "attempt_id": attempt_id.to_string(),
                                        "relay_uuid": relay_uuid,
                                        "source_peer_id": source_peer_id,
                                        "source_ip": source_remote_addr.ip().to_string(),
                                        "target_peer_id": target_peer_id,
                                        "bytes_tx": bytes_tx,
                                        "bytes_rx": bytes_rx,
                                        "kicked": kicked,
                                        "closed_at": cinder_core::format_rfc3339(*closed_at),
                                    });
                                    let ev = Event::default()
                                        .event("session")
                                        .id(seq.to_string())
                                        .data(data.to_string());
                                    return Some((Ok(ev), ctx));
                                }
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            warn!(skipped, "SSE client lagged; emitting resync event");
                            let ev = Event::default()
                                .event("resync")
                                .data(json!({ "reason": "lagged", "skipped": skipped }).to_string());
                            return Some((Ok(ev), ctx));
                        }
                        Err(RecvError::Closed) => {
                            return None;
                        }
                    }
                }
            }
        }
    });

    // P2-2: Keepalive comments are emitted strictly inside the business stream ONLY AFTER
    // passing the 15s active DB session revalidation check above.
    let sse = Sse::new(stream);

    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Overview & Setup Guide
// ---------------------------------------------------------------------------

async fn overview(State(state): State<ApiState>, auth: AdminAuth) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadOverview)?;
    let device_counts = state.store.device_summary_counts(&auth.principal).await?;
    let snapshot = state.hub.presence_snapshot(state.presence_ttl);
    // M2-09 / R01: Match online observations strictly by immutable `(device_id, binding_version)`.
    let online_devices = if auth.principal.is_operator_or_admin() {
        let active_bindings = state.store.list_all_peer_bindings().await?;
        snapshot
            .items
            .iter()
            .filter(|p| {
                p.online
                    && match &p.binding {
                        Some(b) => active_bindings.get(&p.peer_id) == Some(b),
                        None => true,
                    }
            })
            .count() as u64
    } else {
        let accessible_bindings = state
            .store
            .list_accessible_peer_bindings(&auth.principal.user_id)
            .await?;
        snapshot
            .items
            .iter()
            .filter(|p| {
                p.online
                    && p.binding
                        .as_ref()
                        .is_some_and(|b| accessible_bindings.get(&p.peer_id) == Some(b))
            })
            .count() as u64
    };
    let (active_sessions, active_relay_bytes_tx, active_relay_bytes_rx) =
        if auth.principal.is_operator_or_admin() {
            let (count, tx, rx) = state.hub.active_relay_summary();
            (count as u64, tx, rx)
        } else {
            (0, 0, 0)
        };
    let users_total = if auth.principal.is_admin() {
        Some(state.store.count_users().await?)
    } else {
        None
    };
    let storage_engine = if auth.principal.is_operator_or_admin() {
        Some(state.store.engine_name())
    } else {
        None
    };

    Ok(Json(json!({
        "devices": device_counts,
        "online_devices": online_devices,
        "active_sessions": active_sessions,
        "active_relay_bytes_tx": active_relay_bytes_tx,
        "active_relay_bytes_rx": active_relay_bytes_rx,
        "users_total": users_total,
        "boot_id": snapshot.boot_id,
        "snapshot_seq": snapshot.snapshot_seq,
        "server_version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.hub.uptime_secs(),
        "storage_engine": storage_engine,
    })))
}

async fn setup_info(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<cinder_core::ServerSetupInfo>, ApiError> {
    auth.require(&state, AdminAction::ReadSetup)?;
    let mut info = state.setup_info.clone();
    let live_stun = state.hub.stun_settings();
    let effective_servers = resolve_effective_ice_servers(
        live_stun.mode,
        info.public_host.as_deref(),
        info.rendezvous_port,
        &live_stun.ice_servers,
    )
    .unwrap_or_default();
    info.stun_mode = live_stun.mode;
    info.stun_servers = effective_servers
        .iter()
        .map(|u| redact_ice_server_url(u))
        .collect();
    Ok(Json(info))
}

// ---------------------------------------------------------------------------
// Fleet Devices CRUD
// ---------------------------------------------------------------------------

async fn list_devices(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<DevicesListQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let page = state
        .store
        .list_devices_admin(
            &auth.principal,
            query.search.as_deref(),
            query.status.as_deref(),
            query.current,
            query.page_size,
        )
        .await?;
    let peer_ids: Vec<String> = page.data.iter().map(|d| d.peer_id.clone()).collect();
    let ab_aliases = state
        .store
        .resolve_visible_ab_aliases(&auth.principal, &peer_ids)
        .await?;
    let items: Vec<AdminDeviceDto> = page
        .data
        .into_iter()
        .map(|d| {
            let pid = d.peer_id.clone();
            let mut dto = AdminDeviceDto::from_device_with_hub(d, &state.hub)?;
            dto.ab_alias = ab_aliases.get(&pid).cloned();
            Ok(dto)
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(json!({
        "total": page.total,
        "data": items,
    })))
}

async fn get_device(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
) -> Result<Json<AdminDeviceDto>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let dev = state
        .store
        .get_device_by_peer_id(&peer_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("device {peer_id}")))?;
    let effective_perm = if auth.principal.is_operator_or_admin() {
        DeviceAclPermission::Full
    } else {
        let perm = state
            .store
            .get_effective_device_permission(
                &auth.principal.user_id,
                dev.owner_user_id.as_deref(),
                dev.device_group_id.as_deref(),
            )
            .await?;
        if perm == DeviceAclPermission::None {
            return Err(ApiError::Forbidden(
                "cannot inspect another user's device".to_owned(),
            ));
        }
        perm
    };
    let ab_aliases = state
        .store
        .resolve_visible_ab_aliases(&auth.principal, std::slice::from_ref(&dev.peer_id))
        .await?;
    let mut dto = AdminDeviceDto::from_device_with_hub(dev, &state.hub)?;
    dto.ab_alias = ab_aliases.get(&dto.peer_id).cloned();
    dto.effective_permission = Some(effective_perm.as_str().to_owned());
    Ok(Json(dto))
}

async fn update_device(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    Json(req): Json<UpdateDeviceRequest>,
) -> Result<Json<AdminDeviceDto>, ApiError> {
    auth.require(&state, AdminAction::ReadFleet)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let status_patched = req.status.is_some();
    let (updated, prev_owner, prev_group) = state
        .store
        .update_device_with_principal_guarded(
            Some(&auth.principal),
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
            &peer_id,
            UpdateDeviceAdminInput {
                alias: req.alias,
                owner_user_id: req.owner_user_id,
                device_group_id: req.device_group_id,
                status: req.status,
                note: req.note,
                expected_device_id: req.expected_device_id,
                expected_binding_version: req.expected_binding_version,
            },
            Some(SecurityAuditInput {
                event_type: "device.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device"),
                target_id: Some(&peer_id),
                metadata_json: None,
            }),
        )
        .await?;
    if prev_owner != updated.owner_user_id {
        state.hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
            peer_id: updated.peer_id.clone(),
            prev_owner_user_id: prev_owner,
            next_owner_user_id: updated.owner_user_id.clone(),
        });
    }
    if status_patched {
        state.hub.emit_authz(AuthzEvent::DevicePolicyChanged {
            peer_id: updated.peer_id.clone(),
            status: updated.status.clone(),
        });
    }
    if prev_group != updated.device_group_id {
        state.hub.emit_authz(AuthzEvent::GroupAclChanged {
            device_group_id: updated.device_group_id.clone().or(prev_group),
            user_group_id: None,
        });
    }
    let effective_perm = if auth.principal.is_operator_or_admin() {
        DeviceAclPermission::Full
    } else {
        state
            .store
            .get_effective_device_permission(
                &auth.principal.user_id,
                updated.owner_user_id.as_deref(),
                updated.device_group_id.as_deref(),
            )
            .await?
    };
    let ab_aliases = state
        .store
        .resolve_visible_ab_aliases(&auth.principal, std::slice::from_ref(&updated.peer_id))
        .await?;
    let mut dto = AdminDeviceDto::from_device_with_hub(updated, &state.hub)?;
    dto.ab_alias = ab_aliases.get(&dto.peer_id).cloned();
    dto.effective_permission = Some(effective_perm.as_str().to_owned());
    Ok(Json(dto))
}

async fn delete_device(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    Query(query): Query<DeleteDeviceQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::DeleteDevice)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let (deleted, prev_owner) = state
        .store
        .delete_device_admin_guarded(
            &peer_id,
            ExpectedDeviceBinding {
                device_id: query.expected_device_id,
                binding_version: query.expected_binding_version,
            },
            Some(SecurityAuditInput {
                event_type: "device.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device"),
                target_id: Some(&peer_id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("device {peer_id}")));
    }
    state.hub.emit_authz(AuthzEvent::DevicePolicyChanged {
        peer_id: peer_id.clone(),
        status: "deleted".to_owned(),
    });
    if prev_owner.is_some() {
        state.hub.emit_authz(AuthzEvent::DeviceOwnershipChanged {
            peer_id,
            prev_owner_user_id: prev_owner,
            next_owner_user_id: None,
        });
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Users CRUD (Admin only)
// ---------------------------------------------------------------------------

async fn list_users(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<UsersListQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadUsers)?;
    let page = state
        .store
        .list_users_admin(query.search.as_deref(), query.current, query.page_size)
        .await?;
    let data: Vec<AdminUserDto> = page
        .data
        .iter()
        .map(AdminUserDto::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "total": page.total,
        "data": data,
    })))
}

async fn create_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<AdminUserDto>), ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    // P2-2: Admin-created users default to `must_change_password = true` (temporary initial password tier).
    let must_change_password = req.must_change_password.unwrap_or(true);
    if must_change_password {
        validate_temporary_password(&req.password, Some(&req.username))
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    } else {
        let policy = state.store.get_password_policy().await?;
        validate_long_term_password(&req.password, Some(&req.username), &policy)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    let password_hash = state
        .login_rate_limiter
        .hash_password_guarded(req.password)
        .await?;

    let password_changed_at = if must_change_password {
        None
    } else {
        Some(OffsetDateTime::now_utc())
    };
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({
        "username": req.username,
        "role": req.role,
        "must_change_password": must_change_password,
    })
    .to_string();
    let created = state
        .store
        .create_user_with_options_guarded(
            CreateUserInput {
                username: req.username,
                email: req.email,
                display_name: req.display_name,
                password_hash: Some(password_hash),
                role: req.role,
                note: req.note,
            },
            must_change_password,
            password_changed_at,
            Some(SecurityAuditInput {
                event_type: "user.created",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    Ok((StatusCode::CREATED, Json(AdminUserDto::try_from(&created)?)))
}

async fn update_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<AdminUserDto>, ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    let (password_hash, password_validated_for_must_change) =
        match req.password.filter(|s| !s.is_empty()) {
            Some(pw) => {
                let existing = state
                    .store
                    .get_user_by_id(&user_id)
                    .await?
                    .ok_or_else(|| ApiError::NotFound(format!("user {user_id}")))?;
                let effective_must_change = req
                    .must_change_password
                    .unwrap_or(existing.must_change_password);
                if effective_must_change {
                    validate_temporary_password(&pw, Some(&existing.username))
                        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                } else {
                    let policy = state.store.get_password_policy().await?;
                    validate_long_term_password(&pw, Some(&existing.username), &policy)
                        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                }
                let h = state.login_rate_limiter.hash_password_guarded(pw).await?;
                (Some(h), Some(effective_must_change))
            }
            None => (None, None),
        };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let updated = state
        .store
        .update_user_admin_guarded(
            &user_id,
            UpdateUserAdminInput {
                email: req.email,
                display_name: req.display_name,
                role: req.role,
                is_active: req.is_active,
                must_change_password: req.must_change_password,
                note: req.note,
                password_hash,
                password_validated_for_must_change,
            },
            Some(SecurityAuditInput {
                event_type: "user.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user_id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: updated.id.clone(),
        token_version: updated.token_version,
        is_active: updated.is_active,
        role: updated.role.clone(),
    });

    Ok(Json(AdminUserDto::try_from(&updated)?))
}

async fn reset_user_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(user_id): Path<String>,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    let target = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id}")))?;

    let must_change_password = req.must_change_password.unwrap_or(true);
    let (plain_password, generated_temp) = match req.password.filter(|s| !s.is_empty()) {
        Some(pw) => {
            if must_change_password {
                validate_temporary_password(&pw, Some(&target.username))
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            } else {
                let policy = state.store.get_password_policy().await?;
                validate_long_term_password(&pw, Some(&target.username), &policy)
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            }
            (pw, None)
        }
        None if req.generate_temporary => {
            if !must_change_password {
                return Err(ApiError::BadRequest(
                    "generated temporary passwords require must_change_password = true".to_owned(),
                ));
            }
            let generated = generate_temporary_password(Some(&target.username));
            (generated.clone(), Some(generated))
        }
        None => {
            return Err(ApiError::BadRequest(
                "provide a new password or set generate_temporary: true".to_owned(),
            ));
        }
    };

    let new_hash = state
        .login_rate_limiter
        .hash_password_guarded(plain_password)
        .await?;

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({
        "source": "admin_api",
        "must_change_password": must_change_password,
        "generated_temporary": generated_temp.is_some(),
    })
    .to_string();
    let updated = state
        .store
        .reset_user_password_admin_guarded(
            &target.id,
            &new_hash,
            must_change_password,
            Some(SecurityAuditInput {
                event_type: "user.password_reset",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&target.id),
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: updated.id.clone(),
        token_version: updated.token_version,
        is_active: updated.is_active,
        role: updated.role.clone(),
    });

    Ok(Json(json!({
        "user": AdminUserDto::try_from(&updated)?,
        "temporary_password": generated_temp,
    })))
}

async fn reset_user_2fa(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    let target = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("user {user_id}")))?;

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "source": "admin_api" }).to_string();
    let updated = state
        .store
        .reset_user_totp_admin_guarded(
            &target.id,
            Some(SecurityAuditInput {
                event_type: "user.2fa_reset",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&target.id),
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: updated.id.clone(),
        token_version: updated.token_version,
        is_active: updated.is_active,
        role: updated.role.clone(),
    });

    Ok(Json(json!({
        "user": AdminUserDto::try_from(&updated)?,
    })))
}

// ---------------------------------------------------------------------------
// Typed Whitelisted System Settings (Admin only; internal keys strictly isolated)
// ---------------------------------------------------------------------------

const MAX_CUSTOM_ICE_SERVERS: usize = 16;

async fn read_effective_stun_settings(state: &ApiState) -> Result<StunSettingsConfig, ApiError> {
    let hub_fallback = state.hub.stun_settings();
    let stored = state
        .store
        .get_system_settings_whitelisted(&[SETTING_STUN_MODE, SETTING_STUN_ICE_SERVERS])
        .await?;
    let mode = match stored.get(SETTING_STUN_MODE) {
        Some(val) => serde_json::from_value::<StunMode>(val.clone()).unwrap_or(hub_fallback.mode),
        None => hub_fallback.mode,
    };
    let ice_servers = match stored.get(SETTING_STUN_ICE_SERVERS) {
        Some(val) => {
            serde_json::from_value::<Vec<String>>(val.clone()).unwrap_or(hub_fallback.ice_servers)
        }
        None => hub_fallback.ice_servers,
    };
    Ok(StunSettingsConfig { mode, ice_servers })
}

async fn read_effective_session_policy(state: &ApiState) -> Result<AdminSessionPolicy, ApiError> {
    let whitelisted = state
        .store
        .get_system_settings_whitelisted(&[SETTING_AUTH_SESSION_POLICY])
        .await?;
    if let Some(raw) = whitelisted.get(SETTING_AUTH_SESSION_POLICY) {
        let policy: AdminSessionPolicy = serde_json::from_value(raw.clone()).map_err(|err| {
            ApiError::Internal(format!("corrupt '{SETTING_AUTH_SESSION_POLICY}': {err}"))
        })?;
        policy.validate().map_err(|err| {
            ApiError::Internal(format!("corrupt '{SETTING_AUTH_SESSION_POLICY}': {err}"))
        })?;
        Ok(policy)
    } else {
        Ok(AdminSessionPolicy::default())
    }
}

async fn get_settings(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;
    let policy = state.store.get_password_policy().await?;
    let session_policy = read_effective_session_policy(&state).await?;
    let admission = state.store.get_admission_policy().await?;
    let whitelisted = state
        .store
        .get_system_settings_whitelisted(&[SETTING_AUDIT_RETENTION_DAYS])
        .await?;
    let retention_days = whitelisted.get(SETTING_AUDIT_RETENTION_DAYS).cloned();
    let stun = read_effective_stun_settings(&state).await?;
    let client_update = crate::client_releases::read_effective_client_update_policy(&state).await?;

    Ok(Json(json!({
        SETTING_AUTH_PASSWORD_POLICY: policy,
        SETTING_AUTH_SESSION_POLICY: session_policy,
        SETTING_ADMISSION_POLICY_MODE: admission.policy_mode,
        SETTING_ADMISSION_DEFAULT_DEVICE_STATUS: admission.default_device_status,
        SETTING_AUDIT_RETENTION_DAYS: retention_days,
        SETTING_STUN_MODE: stun.mode,
        SETTING_STUN_ICE_SERVERS: stun.ice_servers,
        SETTING_CLIENT_UPDATE_POLICY: client_update,
    })))
}

async fn admin_probe_client_release_mirror(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Json(req): Json<crate::client_releases::ProbeMirrorRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;
    let data = crate::client_releases::probe_client_release_mirror(&state, req).await?;
    Ok(Json(data))
}

async fn admin_get_client_release_status(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;
    let status = crate::client_releases::build_client_release_runtime_status(&state).await?;
    Ok(Json(status))
}

async fn admin_sync_client_release_mirror(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;
    crate::client_releases::sync_client_release_mirror_once(&state)
        .await
        .map_err(ApiError::BadRequest)?;
    let status = crate::client_releases::build_client_release_runtime_status(&state).await?;
    Ok(Json(status))
}

async fn patch_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(body): Json<Map<String, Value>>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;
    if body.is_empty() {
        return Err(ApiError::BadRequest(
            "settings patch payload must not be empty".to_owned(),
        ));
    }

    // Whole-batch validation BEFORE writing any key:
    // internal keys -> 403 Forbidden; unknown/unregistered keys or invalid schemas -> 400 Bad Request.
    let mut validated_updates: Vec<(String, Value)> = Vec::with_capacity(body.len());
    let mut admission_policy_changed = false;
    let mut pending_stun_mode: Option<StunMode> = None;
    let mut pending_stun_servers: Option<Vec<String>> = None;
    let mut pending_client_update: Option<ClientUpdatePolicy> = None;
    for (key, raw_val) in body {
        if is_internal_setting_key(&key) {
            return Err(ApiError::Forbidden(format!(
                "internal setting '{key}' is read/write protected"
            )));
        }
        match key.as_str() {
            SETTING_AUTH_PASSWORD_POLICY => {
                let policy: PasswordPolicy = serde_json::from_value(raw_val).map_err(|err| {
                    ApiError::BadRequest(format!("invalid '{SETTING_AUTH_PASSWORD_POLICY}': {err}"))
                })?;
                policy
                    .validate()
                    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
                let normalized = serde_json::to_value(&policy).map_err(|err| {
                    ApiError::Internal(format!("failed to serialize password policy: {err}"))
                })?;
                validated_updates.push((key, normalized));
            }
            SETTING_AUTH_SESSION_POLICY => {
                let policy: AdminSessionPolicy =
                    serde_json::from_value(raw_val).map_err(|err| {
                        ApiError::BadRequest(format!(
                            "invalid '{SETTING_AUTH_SESSION_POLICY}': {err}"
                        ))
                    })?;
                policy
                    .validate()
                    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
                let normalized = serde_json::to_value(policy).map_err(|err| {
                    ApiError::Internal(format!("failed to serialize session policy: {err}"))
                })?;
                validated_updates.push((key, normalized));
            }
            SETTING_ADMISSION_POLICY_MODE => {
                let mode: AdmissionPolicyMode = serde_json::from_value(raw_val).map_err(|err| {
                    ApiError::BadRequest(format!(
                        "invalid '{SETTING_ADMISSION_POLICY_MODE}' (expected open|authenticated_only|strict_acl): {err}"
                    ))
                })?;
                validated_updates.push((key, json!(mode.as_str())));
                admission_policy_changed = true;
            }
            SETTING_ADMISSION_DEFAULT_DEVICE_STATUS => {
                let status: DefaultDeviceStatus =
                    serde_json::from_value(raw_val).map_err(|err| {
                        ApiError::BadRequest(format!(
                            "invalid '{SETTING_ADMISSION_DEFAULT_DEVICE_STATUS}' (expected approved|pending): {err}"
                        ))
                    })?;
                validated_updates.push((key, json!(status.as_str())));
                admission_policy_changed = true;
            }
            SETTING_AUDIT_RETENTION_DAYS => {
                let days = raw_val.as_i64().ok_or_else(|| {
                    ApiError::BadRequest(format!(
                        "invalid '{SETTING_AUDIT_RETENTION_DAYS}': expected integer in 0..={MAX_AUDIT_RETENTION_DAYS}"
                    ))
                })?;
                if days < 0 || days > i64::from(MAX_AUDIT_RETENTION_DAYS) {
                    return Err(ApiError::BadRequest(format!(
                        "invalid '{SETTING_AUDIT_RETENTION_DAYS}': must be within 0..={MAX_AUDIT_RETENTION_DAYS}"
                    )));
                }
                validated_updates.push((key, json!(days)));
            }
            SETTING_STUN_MODE => {
                let mode: StunMode = serde_json::from_value(raw_val).map_err(|err| {
                    ApiError::BadRequest(format!(
                        "invalid '{SETTING_STUN_MODE}' (expected builtin|disabled|custom): {err}"
                    ))
                })?;
                validated_updates.push((key, json!(mode)));
                pending_stun_mode = Some(mode);
            }
            SETTING_STUN_ICE_SERVERS => {
                let raw_list: Vec<String> = serde_json::from_value(raw_val).map_err(|err| {
                    ApiError::BadRequest(format!(
                        "invalid '{SETTING_STUN_ICE_SERVERS}': expected array of STUN/TURN URLs ({err})"
                    ))
                })?;
                if raw_list.len() > MAX_CUSTOM_ICE_SERVERS {
                    return Err(ApiError::BadRequest(format!(
                        "invalid '{SETTING_STUN_ICE_SERVERS}': at most {MAX_CUSTOM_ICE_SERVERS} URLs are allowed"
                    )));
                }
                let mut normalized = Vec::with_capacity(raw_list.len());
                for item in raw_list {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let valid = validate_ice_server_url(trimmed)
                        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
                    if !normalized.contains(&valid) {
                        normalized.push(valid);
                    }
                }
                validated_updates.push((key, json!(&normalized)));
                pending_stun_servers = Some(normalized);
            }
            SETTING_CLIENT_UPDATE_POLICY => {
                let policy: ClientUpdatePolicy =
                    serde_json::from_value(raw_val).map_err(|err| {
                        ApiError::BadRequest(format!(
                            "invalid '{SETTING_CLIENT_UPDATE_POLICY}': {err}"
                        ))
                    })?;
                let validated = policy
                    .validated()
                    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
                let normalized = serde_json::to_value(&validated).map_err(|err| {
                    ApiError::Internal(format!("failed to serialize client update policy: {err}"))
                })?;
                validated_updates.push((key, normalized));
                pending_client_update = Some(validated);
            }
            _ => {
                return Err(ApiError::BadRequest(format!(
                    "unknown or unsupported setting key '{key}'"
                )));
            }
        }
    }

    // Cross-validate effective `(stun.mode, stun.ice_servers)` before committing any setting.
    let updated_stun: Option<StunSettingsConfig> =
        if pending_stun_mode.is_some() || pending_stun_servers.is_some() {
            let current = read_effective_stun_settings(&state).await?;
            let next = StunSettingsConfig {
                mode: pending_stun_mode.unwrap_or(current.mode),
                ice_servers: pending_stun_servers.unwrap_or(current.ice_servers),
            };
            resolve_effective_ice_servers(
                next.mode,
                state.setup_info.public_host.as_deref(),
                state.setup_info.rendezvous_port,
                &next.ice_servers,
            )
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;
            Some(next)
        } else {
            None
        };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    state
        .store
        .update_system_settings_audited_guarded(
            &validated_updates,
            Some(&auth.principal.user_id),
            Some(&auth.principal.username),
            client_ip.as_deref(),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    if let Some(next_stun) = updated_stun {
        state.hub.set_stun_settings(next_stun);
    }
    if let Some(next_client_update) = pending_client_update {
        state.hub.set_client_update_policy(next_client_update);
        state.release_manifest_cache.clear();
    }

    if admission_policy_changed {
        state.hub.emit_authz(AuthzEvent::SystemPolicyChanged);
    }

    get_settings(State(state), auth).await
}

async fn delete_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::WriteUsers)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    // #2: Resolve canonical DB user identity inside `delete_user_admin` so self-delete
    // protection, audit logs, and live SSE `AuthzEvent::UserChanged` revocation always
    // compare against the exact canonical user ID (even for uppercase/unhyphenated PG UUIDs).
    let canonical_user_id = state
        .store
        .delete_user_admin_guarded(
            &user_id,
            Some(&auth.principal.user_id),
            Some(SecurityAuditInput {
                event_type: "user.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user"),
                target_id: Some(&user_id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    state.hub.emit_authz(AuthzEvent::UserChanged {
        user_id: canonical_user_id,
        token_version: i64::MAX,
        is_active: false,
        role: String::new(),
    });
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Personal Address Book (authenticated user's own AB)
// ---------------------------------------------------------------------------

async fn get_personal_ab(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<PersonalAbQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(
            &auth.user,
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    let page = query.current.max(1);
    // M2-11: Match the storage layer's 200-row ceiling so response `pageSize` and SQL offset
    // always agree for every API caller.
    let page_size = query.page_size.clamp(1, 200);
    let peers = state
        .store
        .list_ab_peers(&auth.user, &guid, page, page_size)
        .await?;
    let tags = state.store.list_ab_tags(&auth.user, &guid).await?;
    let peer_ids: Vec<String> = peers.data.iter().map(|p| p.peer_id.clone()).collect();
    let accessible_devices = state
        .store
        .list_accessible_devices_by_peer_ids(&auth.principal, &peer_ids)
        .await?;
    // M2-03: Strip decrypted peer passwords and hashes from Admin Web Console responses.
    let dto_peers: Vec<AdminAbPeerDto> = peers
        .data
        .into_iter()
        .map(|p| {
            let dev = accessible_devices.get(&p.peer_id);
            AdminAbPeerDto::from_peer_with_device(p, dev, &state.hub)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "guid": guid,
        "total": peers.total,
        "current": page,
        "pageSize": page_size,
        "peers": dto_peers,
        "tags": tags,
    })))
}

async fn add_personal_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Json(req): Json<AdminAddAbPeerRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(&auth.user, Some(guard))
        .await?;
    state
        .store
        .add_ab_peer_guarded(
            &auth.user,
            &guid,
            AddAbPeerInput {
                peer_id: req.peer_id,
                alias: req.alias,
                username: req.username,
                hostname: req.hostname,
                platform: req.platform,
                password_hash: None,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                rdp_port: None,
                rdp_username: None,
                note: req.note,
                tags: req.tags,
            },
            Some(WriteAuthGuard::Admin(guard)),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn update_personal_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
    Json(req): Json<AdminUpdateAbPeerRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(&auth.user, Some(guard))
        .await?;
    state
        .store
        .update_ab_peer_guarded(
            &auth.user,
            &guid,
            UpdateAbPeerInput {
                peer_id,
                alias: req.alias,
                note: req.note,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                tags: req.tags,
                ..UpdateAbPeerInput::default()
            },
            Some(WriteAuthGuard::Admin(guard)),
        )
        .await?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_personal_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(peer_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(&auth.user, Some(guard))
        .await?;
    state
        .store
        .delete_ab_peers_guarded(
            &auth.user,
            &guid,
            &[peer_id],
            Some(WriteAuthGuard::Admin(guard)),
        )
        .await?;
    Ok(Json(json!({ "deleted": true })))
}

async fn add_personal_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Json(req): Json<AdminAddTagRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(&auth.user, Some(guard))
        .await?;
    state
        .store
        .add_ab_tag_guarded(
            &auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(4_280_391_411),
            Some(WriteAuthGuard::Admin(guard)),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn update_personal_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(old_name): Path<String>,
    Json(req): Json<AdminUpdateTagRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(&auth.user, Some(guard))
        .await?;
    let updated = state
        .store
        .update_ab_tag_guarded(
            &auth.user,
            &guid,
            &old_name,
            req.name.as_deref(),
            req.color,
            Some(WriteAuthGuard::Admin(guard)),
        )
        .await?;
    Ok(Json(json!({ "ok": true, "tag": updated })))
}

async fn delete_personal_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = auth.actor_guard(ActorAuthGuard::ANY_ROLE);
    let guid = state
        .store
        .get_or_create_personal_ab_guarded(&auth.user, Some(guard))
        .await?;
    state
        .store
        .delete_ab_tags_guarded(
            &auth.user,
            &guid,
            &[name],
            Some(WriteAuthGuard::Admin(guard)),
        )
        .await?;
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// User Groups, Device Groups & Device ACLs (P2-4)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateGroupRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    note: Option<Option<String>>,
}

#[derive(Debug, Deserialize)]
struct AddGroupMemberRequest {
    user_id: String,
}

#[derive(Debug, Deserialize)]
struct UpsertDeviceGroupAclRequest {
    principal_type: String,
    principal_id: String,
    permission: String,
}

#[derive(Debug, Deserialize)]
struct AdminUpdateTagRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    color: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct CreateSharedAbRequest {
    name: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateSharedAbRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    note: Option<Option<String>>,
}

#[derive(Debug, Deserialize)]
struct UpsertSharedAbRuleRequest {
    principal_type: String,
    #[serde(default)]
    principal_id: Option<String>,
    rule: i32,
}

async fn list_user_groups(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadGroups)?;
    let groups = state.store.list_user_groups().await?;
    Ok(Json(json!({ "total": groups.len(), "data": groups })))
}

async fn create_user_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "name": req.name }).to_string();
    let created = state
        .store
        .create_user_group_guarded(
            &req.name,
            req.note.as_deref(),
            Some(SecurityAuditInput {
                event_type: "user_group.created",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user_group"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!(created))))
}

async fn update_user_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let note_arg = req.note.as_ref().map(|opt| opt.as_deref());
    let updated = state
        .store
        .update_user_group_guarded(
            &id,
            req.name.as_deref(),
            note_arg,
            Some(SecurityAuditInput {
                event_type: "user_group.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user_group"),
                target_id: Some(&id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    Ok(Json(json!(updated)))
}

async fn delete_user_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let deleted = state
        .store
        .delete_user_group_guarded(
            &id,
            Some(SecurityAuditInput {
                event_type: "user_group.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user_group"),
                target_id: Some(&id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("user group {id}")));
    }
    state.hub.emit_authz(AuthzEvent::GroupAclChanged {
        device_group_id: None,
        user_group_id: Some(id),
    });
    Ok(Json(json!({ "deleted": true })))
}

async fn list_user_group_members(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadGroups)?;
    let members = state.store.list_user_group_members(&id).await?;
    Ok(Json(json!({ "total": members.len(), "data": members })))
}

async fn add_user_group_member(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(req): Json<AddGroupMemberRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "user_id": req.user_id }).to_string();
    let added = state
        .store
        .add_user_group_member_guarded(
            &id,
            &req.user_id,
            Some(SecurityAuditInput {
                event_type: "user_group.member_added",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user_group"),
                target_id: Some(&id),
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if added {
        state.hub.emit_authz(AuthzEvent::GroupAclChanged {
            device_group_id: None,
            user_group_id: Some(id),
        });
    }
    Ok((StatusCode::CREATED, Json(json!({ "added": added }))))
}

async fn remove_user_group_member(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path((id, user_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "user_id": user_id }).to_string();
    let removed = state
        .store
        .remove_user_group_member_guarded(
            &id,
            &user_id,
            Some(SecurityAuditInput {
                event_type: "user_group.member_removed",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user_group"),
                target_id: Some(&id),
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if removed {
        state.hub.emit_authz(AuthzEvent::GroupAclChanged {
            device_group_id: None,
            user_group_id: Some(id),
        });
    }
    Ok(Json(json!({ "removed": removed })))
}

async fn list_device_groups(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadGroups)?;
    let groups = state.store.list_device_groups().await?;
    Ok(Json(json!({ "total": groups.len(), "data": groups })))
}

async fn create_device_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "name": req.name }).to_string();
    let created = state
        .store
        .create_device_group_guarded(
            &req.name,
            req.note.as_deref(),
            Some(SecurityAuditInput {
                event_type: "device_group.created",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device_group"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!(created))))
}

async fn update_device_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let note_arg = req.note.as_ref().map(|opt| opt.as_deref());
    let updated = state
        .store
        .update_device_group_guarded(
            &id,
            req.name.as_deref(),
            note_arg,
            Some(SecurityAuditInput {
                event_type: "device_group.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device_group"),
                target_id: Some(&id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    Ok(Json(json!(updated)))
}

async fn delete_device_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let deleted = state
        .store
        .delete_device_group_guarded(
            &id,
            Some(SecurityAuditInput {
                event_type: "device_group.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device_group"),
                target_id: Some(&id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("device group {id}")));
    }
    state.hub.emit_authz(AuthzEvent::GroupAclChanged {
        device_group_id: Some(id),
        user_group_id: None,
    });
    Ok(Json(json!({ "deleted": true })))
}

async fn list_device_group_acls(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadGroups)?;
    let acls = state.store.list_device_group_acls(&id).await?;
    Ok(Json(json!({ "total": acls.len(), "data": acls })))
}

async fn upsert_device_group_acl(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(req): Json<UpsertDeviceGroupAclRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({
        "device_group_id": id,
        "principal_type": req.principal_type,
        "principal_id": req.principal_id,
        "permission": req.permission,
    })
    .to_string();
    let saved = state
        .store
        .upsert_device_group_acl_guarded(
            &id,
            &req.principal_type,
            &req.principal_id,
            &req.permission,
            Some(SecurityAuditInput {
                event_type: "device_group.acl_upserted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device_group_acl"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    state.hub.emit_authz(AuthzEvent::GroupAclChanged {
        device_group_id: Some(id),
        user_group_id: None,
    });
    Ok(Json(json!(saved)))
}

async fn delete_device_group_acl(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path((id, acl_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageGroups)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "device_group_id": id, "acl_id": acl_id }).to_string();
    let deleted = state
        .store
        .delete_device_group_acl_guarded(
            &id,
            &acl_id,
            Some(SecurityAuditInput {
                event_type: "device_group.acl_deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("device_group_acl"),
                target_id: Some(&acl_id),
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("device group ACL {acl_id}")));
    }
    state.hub.emit_authz(AuthzEvent::GroupAclChanged {
        device_group_id: Some(id),
        user_group_id: None,
    });
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Shared Address Books Admin API (P2-4)
// ---------------------------------------------------------------------------

async fn list_shared_abs(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let books = state.store.list_shared_abs_admin(&auth.user).await?;
    Ok(Json(json!({ "total": books.len(), "data": books })))
}

async fn create_shared_ab(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<CreateSharedAbRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "name": req.name }).to_string();
    let created = state
        .store
        .create_shared_ab_guarded(
            &auth.user,
            &req.name,
            req.note.as_deref(),
            Some(SecurityAuditInput {
                event_type: "shared_ab.created",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("address_book"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!(created))))
}

async fn get_shared_ab(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(guid): Path<String>,
    Query(query): Query<PersonalAbQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let book = state.store.get_shared_ab_summary(&auth.user, &guid).await?;
    let page = query.current.max(1);
    let page_size = query.page_size.clamp(1, 200);
    let peers = state
        .store
        .list_ab_peers(&auth.user, &guid, page, page_size)
        .await?;
    let tags = state.store.list_ab_tags(&auth.user, &guid).await?;
    let peer_ids: Vec<String> = peers.data.iter().map(|p| p.peer_id.clone()).collect();
    let accessible_devices = state
        .store
        .list_accessible_devices_by_peer_ids(&auth.principal, &peer_ids)
        .await?;
    let dto_peers: Vec<AdminAbPeerDto> = peers
        .data
        .into_iter()
        .map(|p| {
            let dev = accessible_devices.get(&p.peer_id);
            AdminAbPeerDto::from_peer_with_device(p, dev, &state.hub)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({
        "book": book,
        "guid": guid,
        "total": peers.total,
        "current": page,
        "pageSize": page_size,
        "peers": dto_peers,
        "tags": tags,
    })))
}

async fn update_shared_ab(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(guid): Path<String>,
    Json(req): Json<UpdateSharedAbRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let note_arg = req.note.as_ref().map(|opt| opt.as_deref());
    let updated = state
        .store
        .update_shared_ab_meta_guarded(
            &auth.user,
            &guid,
            req.name.as_deref(),
            note_arg,
            Some(SecurityAuditInput {
                event_type: "shared_ab.updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("address_book"),
                target_id: Some(&guid),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    Ok(Json(json!(updated)))
}

async fn delete_shared_ab(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(guid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let deleted = state
        .store
        .delete_shared_ab_guarded(
            &auth.user,
            &guid,
            Some(SecurityAuditInput {
                event_type: "shared_ab.deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("address_book"),
                target_id: Some(&guid),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("shared address book {guid}")));
    }
    Ok(Json(json!({ "deleted": true })))
}

async fn add_shared_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(guid): Path<String>,
    Json(req): Json<AdminAddAbPeerRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = WriteAuthGuard::Admin(auth.actor_guard(ActorAuthGuard::ANY_ROLE));
    state
        .store
        .add_ab_peer_guarded(
            &auth.user,
            &guid,
            AddAbPeerInput {
                peer_id: req.peer_id,
                alias: req.alias,
                username: req.username,
                hostname: req.hostname,
                platform: req.platform,
                password_hash: None,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                rdp_port: None,
                rdp_username: None,
                note: req.note,
                tags: req.tags,
            },
            Some(guard),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn update_shared_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path((guid, peer_id)): Path<(String, String)>,
    Json(req): Json<AdminUpdateAbPeerRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = WriteAuthGuard::Admin(auth.actor_guard(ActorAuthGuard::ANY_ROLE));
    state
        .store
        .update_ab_peer_guarded(
            &auth.user,
            &guid,
            UpdateAbPeerInput {
                peer_id,
                alias: req.alias,
                note: req.note,
                password_plain: req.password,
                force_always_relay: req.force_always_relay,
                tags: req.tags,
                ..UpdateAbPeerInput::default()
            },
            Some(guard),
        )
        .await?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_shared_ab_peer(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path((guid, peer_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = WriteAuthGuard::Admin(auth.actor_guard(ActorAuthGuard::ANY_ROLE));
    state
        .store
        .delete_ab_peers_guarded(&auth.user, &guid, &[peer_id], Some(guard))
        .await?;
    Ok(Json(json!({ "deleted": true })))
}

async fn add_shared_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(guid): Path<String>,
    Json(req): Json<AdminAddTagRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = WriteAuthGuard::Admin(auth.actor_guard(ActorAuthGuard::ANY_ROLE));
    state
        .store
        .add_ab_tag_guarded(
            &auth.user,
            &guid,
            &req.name,
            req.color.unwrap_or(4_280_391_411),
            Some(guard),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn update_shared_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path((guid, old_name)): Path<(String, String)>,
    Json(req): Json<AdminUpdateTagRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = WriteAuthGuard::Admin(auth.actor_guard(ActorAuthGuard::ANY_ROLE));
    let updated = state
        .store
        .update_ab_tag_guarded(
            &auth.user,
            &guid,
            &old_name,
            req.name.as_deref(),
            req.color,
            Some(guard),
        )
        .await?;
    Ok(Json(json!({ "ok": true, "tag": updated })))
}

async fn delete_shared_ab_tag(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path((guid, name)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let guard = WriteAuthGuard::Admin(auth.actor_guard(ActorAuthGuard::ANY_ROLE));
    state
        .store
        .delete_ab_tags_guarded(&auth.user, &guid, &[name], Some(guard))
        .await?;
    Ok(Json(json!({ "deleted": true })))
}

async fn list_shared_ab_rules(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Path(guid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let rules = state.store.list_shared_ab_rules(&auth.user, &guid).await?;
    Ok(Json(json!({ "total": rules.len(), "data": rules })))
}

async fn upsert_shared_ab_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(guid): Path<String>,
    Json(req): Json<UpsertSharedAbRuleRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({
        "ab_id": guid,
        "principal_type": req.principal_type,
        "principal_id": req.principal_id,
        "rule": req.rule,
    })
    .to_string();
    let saved = state
        .store
        .upsert_shared_ab_rule_guarded(
            &auth.user,
            &guid,
            &req.principal_type,
            req.principal_id.as_deref(),
            req.rule,
            Some(SecurityAuditInput {
                event_type: "shared_ab.rule_upserted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("address_book_rule"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    Ok(Json(json!(saved)))
}

async fn delete_shared_ab_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path((guid, rule_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageOwnAb)?;
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({ "ab_id": guid, "rule_id": rule_id }).to_string();
    let deleted = state
        .store
        .delete_shared_ab_rule_guarded(
            &auth.user,
            &guid,
            &rule_id,
            Some(SecurityAuditInput {
                event_type: "shared_ab.rule_deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("address_book_rule"),
                target_id: Some(&rule_id),
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("shared AB rule {rule_id}")));
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Read-Only Sessions & Audits (M2 Strictly Read-Only)
// ---------------------------------------------------------------------------

async fn list_sessions(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadSessions)?;
    let active: Vec<Value> = state
        .hub
        .active_sessions()
        .into_iter()
        .map(|s| {
            json!({
                "session_id": s.session_id.to_string(),
                "attempt_id": s.attempt_id.to_string(),
                "relay_uuid": s.relay_uuid,
                "source_peer_id": s.source_peer_id,
                "source_ip": s.source_remote_addr.ip().to_string(),
                "target_peer_id": s.target_peer_id,
                "started_at": cinder_core::format_rfc3339(s.started_at),
                "bytes_tx": s.bytes_tx.load(std::sync::atomic::Ordering::Relaxed),
                "bytes_rx": s.bytes_rx.load(std::sync::atomic::Ordering::Relaxed),
                "can_kick": s.can_kick,
                "session_correlation_id": s.session_correlation_id.map(|u| u.to_string()),
                "actor_user_id": s.actor_user_id,
            })
        })
        .collect();
    Ok(Json(json!({ "total": active.len(), "data": active })))
}

async fn kick_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(raw_session_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::KickSession)?;
    let parsed_uuid = uuid::Uuid::parse_str(raw_session_id.trim())
        .map_err(|_| ApiError::BadRequest("invalid session_id UUID".to_owned()))?;
    let session_id = SessionId(parsed_uuid);

    let Some(snap) = state.hub.kick_session(session_id) else {
        return Err(ApiError::NotFound(format!(
            "active session {raw_session_id} not found or already closed"
        )));
    };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let session_id_str = snap.session_id.to_string();
    let meta = json!({
        "attempt_id": snap.attempt_id.to_string(),
        "relay_uuid": snap.relay_uuid,
        "source_peer_id": snap.source_peer_id,
        "source_ip": snap.source_remote_addr.ip().to_string(),
        "target_peer_id": snap.target_peer_id,
        "session_correlation_id": snap.session_correlation_id.map(|u| u.to_string()),
        "actor_user_id": snap.actor_user_id,
    })
    .to_string();

    let audit_recorded = match state
        .store
        .record_security_audit(SecurityAuditInput {
            event_type: "session.kicked",
            actor_user_id: Some(&auth.principal.user_id),
            actor_username: Some(&auth.principal.username),
            actor_ip: client_ip.as_deref(),
            target_type: Some("session"),
            target_id: Some(&session_id_str),
            metadata_json: Some(&meta),
        })
        .await
    {
        Ok(_) => true,
        Err(err) => {
            metrics::counter!("cinder_session_kick_audit_failures_total").increment(1);
            error!(
                error = %err,
                session_id = %session_id_str,
                actor = %auth.principal.username,
                "active relay session kicked, but security audit write failed"
            );
            false
        }
    };

    Ok(Json(json!({
        "kicked": true,
        "audit_recorded": audit_recorded,
        "session_id": session_id_str,
    })))
}

fn parse_optional_rfc3339(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<OffsetDateTime>, ApiError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339)
        .map_err(|err| ApiError::BadRequest(format!("invalid RFC 3339 '{field}': {err}")))?;
    Ok(Some(parsed))
}

fn parse_audit_query_filter(query: &AuditsQuery) -> Result<AuditQueryFilter, ApiError> {
    let from = parse_optional_rfc3339(query.from.as_deref(), "from")?;
    let to = parse_optional_rfc3339(query.to.as_deref(), "to")?;
    if let (Some(f), Some(t)) = (from, to)
        && f > t
    {
        return Err(ApiError::BadRequest(
            "'from' timestamp must be <= 'to' timestamp".to_owned(),
        ));
    }

    // Audit pagination cursors are opaque tokens scoped to the storage engine that emitted them:
    // PostgreSQL validates `cursor_id` as UUID (`400` on non-UUID), while SQLite accepts arbitrary
    // non-whitespace legacy text primary keys (<= 128 chars) so historical SQLite rows remain
    // browsable without breaking keyset pagination.
    let cursor = match (
        query.cursor_time_us,
        query
            .cursor_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(time_us), Some(id)) => {
            if id.len() > 128 || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(ApiError::BadRequest("invalid audit cursor id".to_owned()));
            }
            cinder_store::us_to_dt(time_us)
                .map_err(|_| ApiError::BadRequest("invalid audit cursor_time_us".to_owned()))?;
            Some(AuditCursor {
                time_us,
                id: id.to_owned(),
            })
        }
        (None, None) => None,
        _ => {
            return Err(ApiError::BadRequest(
                "cursor_time_us and cursor_id must both be provided together".to_owned(),
            ));
        }
    };

    if let Some(c) = query.current {
        if c == 0 {
            return Err(ApiError::BadRequest("'current' must be >= 1".to_owned()));
        }
        if c > 1 && cursor.is_some() {
            return Err(ApiError::BadRequest(
                "cannot combine cursor pagination with current > 1".to_owned(),
            ));
        }
    }

    if let Some(lim) = query.limit
        && lim == 0
    {
        return Err(ApiError::BadRequest("'limit' must be >= 1".to_owned()));
    }
    if let Some(ps) = query.page_size
        && ps == 0
    {
        return Err(ApiError::BadRequest("'pageSize' must be >= 1".to_owned()));
    }

    let effective_limit = query
        .page_size
        .or(query.limit)
        .unwrap_or_else(default_audit_limit)
        .clamp(1, 500);
    let current_page = query.current.unwrap_or(1);
    let offset = if cursor.is_some() {
        0
    } else {
        current_page
            .saturating_sub(1)
            .saturating_mul(effective_limit)
    };

    Ok(AuditQueryFilter {
        peer_id: query.peer_id.clone(),
        event_type: query.event_type.clone(),
        from,
        to,
        limit: effective_limit,
        offset,
        cursor,
    })
}

async fn list_conn_audits(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<AuditsQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadAudits)?;
    let filter = parse_audit_query_filter(&query)?;
    let mut page = state.store.query_conn_audits(&filter).await?;

    // v1.1.1: Enrich active (`closed_at IS NULL`) `client_report` rows with authoritative live
    // transport from `RuntimeHub.active_sessions`, so active WebRTC/P2P sessions display their
    // real transport immediately (after the 3s race window) instead of staying `unknown` until close.
    let now_utc = OffsetDateTime::now_utc();
    for row in &mut page.data {
        if row.source != "client_report" || row.closed_at.is_some() {
            continue;
        }
        let is_unknown = row
            .relay_mode
            .as_deref()
            .is_none_or(|m| m.is_empty() || m == "unknown");
        if !is_unknown {
            continue;
        }
        let parsed_ip = row
            .source_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok());
        if state.hub.has_active_substantive_relay(
            &row.target_peer_id,
            row.source_peer_id.as_deref(),
            parsed_ip,
        ) {
            row.relay_mode = Some("relay".to_owned());
            continue;
        }
        if (now_utc - row.opened_at) >= time::Duration::seconds(3)
            && !state
                .hub
                .has_active_substantive_relay(&row.target_peer_id, None, None)
            && let Some(obs) = row.observed_signaling.as_deref()
        {
            let promoted = match obs {
                "observed_webrtc" => Some("webrtc"),
                "observed_udp" => Some("udp_direct"),
                "observed_tcp" => Some("tcp_direct"),
                "observed_lan" => Some("lan_direct"),
                _ => None,
            };
            if let Some(mode) = promoted {
                row.relay_mode = Some(mode.to_owned());
            }
        }
    }

    // D1: Serialize fallibly so unformattable historical timestamps (e.g. negative-year PG BC
    // rows) return a diagnostic 500 error instead of panicking/aborting inside `serde_json::json!`.
    let data = serde_json::to_value(&page.data).map_err(|err| {
        warn!(error = %err, "failed to serialize connection audit rows");
        ApiError::Internal(
            "connection audit row contains an unformattable RFC 3339 timestamp".to_owned(),
        )
    })?;
    Ok(Json(json!({
        "total": page.total,
        "data": data,
        "next_cursor": page.next_cursor,
    })))
}

async fn list_file_audits(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<AuditsQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadAudits)?;
    let filter = parse_audit_query_filter(&query)?;
    let page = state.store.query_file_audits(&filter).await?;
    let data = serde_json::to_value(&page.data).map_err(|err| {
        warn!(error = %err, "failed to serialize file audit rows");
        ApiError::Internal("file audit row contains an unformattable RFC 3339 timestamp".to_owned())
    })?;
    Ok(Json(json!({
        "total": page.total,
        "data": data,
        "next_cursor": page.next_cursor,
    })))
}

async fn list_security_audits(
    State(state): State<ApiState>,
    auth: AdminAuth,
    Query(query): Query<AuditsQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ReadAudits)?;
    let filter = parse_audit_query_filter(&query)?;
    let page = state.store.query_security_audits(&filter).await?;
    let data = serde_json::to_value(&page.data).map_err(|err| {
        warn!(error = %err, "failed to serialize security audit rows");
        ApiError::Internal(
            "security audit row contains an unformattable RFC 3339 timestamp".to_owned(),
        )
    })?;
    Ok(Json(json!({
        "total": page.total,
        "data": data,
        "next_cursor": page.next_cursor,
    })))
}

async fn export_audits(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(kind_raw): Path<String>,
    Query(query): Query<AuditExportQuery>,
) -> Result<Response, ApiError> {
    auth.require(&state, AdminAction::ReadAudits)?;

    let kind = AuditKind::parse(&kind_raw).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "unsupported audit kind '{kind_raw}' (expected connections|files|security)"
        ))
    })?;
    let format_raw = query.format.as_deref().unwrap_or("csv");
    let format = AuditExportFormat::parse(format_raw).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "unsupported export format '{format_raw}' (expected csv|json)"
        ))
    })?;

    let from = parse_optional_rfc3339(query.from.as_deref(), "from")?;
    let to = parse_optional_rfc3339(query.to.as_deref(), "to")?;
    if let (Some(f), Some(t)) = (from, to)
        && f > t
    {
        return Err(ApiError::BadRequest(
            "'from' timestamp must be <= 'to' timestamp".to_owned(),
        ));
    }

    let _permit = state
        .audit_export_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests(
                "too many concurrent audit exports in progress; please retry shortly".to_owned(),
            )
        })?;

    let filter = AuditQueryFilter {
        peer_id: query.peer_id,
        event_type: query.event_type,
        from,
        to,
        limit: 0,
        offset: 0,
        cursor: None,
    };

    let exported = state
        .store
        .export_audits_snapshot(
            kind,
            &filter,
            format,
            state.audit_export_max_bytes,
            state.audit_export_max_rows,
        )
        .await?;

    // Release read snapshot BEFORE recording audit.exported.
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({
        "kind": kind.as_str(),
        "format": format.as_str(),
        "row_count": exported.row_count,
        "bytes": exported.body.len(),
    })
    .to_string();
    let _ = state
        .store
        .record_security_audit(SecurityAuditInput {
            event_type: "audit.exported",
            actor_user_id: Some(&auth.principal.user_id),
            actor_username: Some(&auth.principal.username),
            actor_ip: client_ip.as_deref(),
            target_type: Some("audit_export"),
            target_id: Some(kind.as_str()),
            metadata_json: Some(&meta),
        })
        .await;

    let (content_type, ext) = match format {
        AuditExportFormat::Csv => ("text/csv; charset=utf-8", "csv"),
        AuditExportFormat::Json => ("application/json; charset=utf-8", "json"),
    };
    let filename = format!(
        "attachment; filename=\"cinderdesk-{}.{ext}\"",
        kind.as_str()
    );

    let mut resp = (StatusCode::OK, exported.body).into_response();
    apply_no_store_headers(&mut resp);
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(hv) = HeaderValue::from_str(&filename) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, hv);
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Helpers (JWT + Cookie TLS Contract)
// ---------------------------------------------------------------------------

fn sign_user_jwt_with_session(
    state: &ApiState,
    user: &User,
    oid: Option<String>,
    fid: Option<String>,
) -> Result<String, ApiError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = AdminJwtClaims {
        sub: user.id.clone(),
        username: user.username.clone(),
        role: user.role.clone(),
        tv: user.token_version,
        iat: now,
        exp: now + ADMIN_JWT_TTL_SECS,
        oid,
        fid,
    };
    state
        .jwt_signer
        .sign(&claims)
        .map_err(|e| ApiError::Internal(format!("failed to sign JWT: {e}")))
}

/// M2-07 / Audit #19 / P0-06: Enforces TLS/loopback boundary on Admin credential exchange and
/// WebClient session/WebSocket endpoints when bound to a non-loopback interface.
pub(crate) fn ensure_secure_admin_auth_transport(
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
    state: &ApiState,
) -> Result<(), ApiError> {
    if state.config.allow_insecure_cookies {
        return Ok(());
    }
    let Some(addr) = peer_addr else {
        // In-memory unit tests without TCP ConnectInfo.
        return Ok(());
    };
    let ip = addr.ip().to_canonical();
    if ip.is_loopback() {
        return Ok(());
    }
    if forwarded_proto_is_https(headers, peer_addr, &state.config.trusted_proxies) {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "Admin authentication requires HTTPS via a trusted reverse proxy or loopback; refusing plaintext remote auth unless --allow-insecure-cookies is explicitly enabled".to_owned(),
    ))
}

fn should_set_secure_cookie(
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
    state: &ApiState,
) -> bool {
    if state.config.allow_insecure_cookies {
        return false;
    }

    if forwarded_proto_is_https(headers, peer_addr, &state.config.trusted_proxies) {
        return true;
    }

    // P1-16: Only allow non-`Secure` cookies on an actual loopback transport (or in-memory unit
    // tests with no ConnectInfo AND a loopback Host header). NEVER strip `; Secure` on a remote
    // or dual-stack non-loopback connection merely because an attacker sent `Host: localhost`.
    let is_loopback_peer = peer_addr.map(|a| a.ip().to_canonical().is_loopback());
    match is_loopback_peer {
        Some(true) => {
            if let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
                let host_no_port = strip_host_header_port(host);
                if host_no_port.eq_ignore_ascii_case("localhost")
                    || host_no_port == "127.0.0.1"
                    || host_no_port == "[::1]"
                {
                    return false;
                }
            } else {
                return false;
            }
        }
        None => {
            if let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
                let host_no_port = strip_host_header_port(host);
                if host_no_port.eq_ignore_ascii_case("localhost")
                    || host_no_port == "127.0.0.1"
                    || host_no_port == "[::1]"
                {
                    return false;
                }
            }
        }
        Some(false) => {}
    }

    debug!("enforcing Secure flag on admin refresh cookie for non-localhost origin");
    true
}

fn strip_host_header_port(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &trimmed[..=end + 1];
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

// ---------------------------------------------------------------------------
// OIDC SSO: Public Providers, Web Login, Account Link & Admin Provider CRUD
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct StartOidcLoginRequest {
    provider_id: String,
}

#[derive(Debug, Default, Deserialize)]
struct StartOidcLinkRequest {
    #[serde(default)]
    current_password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OidcCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateOidcProviderRequest {
    name: String,
    issuer_url: String,
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    scopes: Option<String>,
    #[serde(default)]
    auto_register: bool,
    #[serde(default = "default_true")]
    is_enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct UpdateOidcProviderRequest {
    #[serde(default)]
    issuer_url: Option<Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    token_endpoint_auth_method: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    scopes: Option<Option<String>>,
    #[serde(default)]
    auto_register: Option<bool>,
    #[serde(default)]
    is_enabled: Option<bool>,
}

fn require_public_web_url(state: &ApiState) -> Result<&str, ApiError> {
    state
        .config
        .public_web_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest(
                "CINDER_PUBLIC_WEB_URL must be configured to use OIDC SSO".to_owned(),
            )
        })
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn build_oidc_nonce_cookie(value: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{OIDC_NONCE_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/admin/api/auth/oidc; Max-Age={max_age_secs}{secure_attr}"
    )
}

fn oidc_redirect_response(
    location: &str,
    clear_nonce_secure: bool,
    refresh_cookie: Option<&str>,
) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, hv);
    }
    let clear_nonce = build_oidc_nonce_cookie("", 0, clear_nonce_secure);
    if let Ok(hv) = HeaderValue::from_str(&clear_nonce) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    if let Some(rc) = refresh_cookie
        && let Ok(hv) = HeaderValue::from_str(rc)
    {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    resp
}

fn sanitize_oidc_error_slug(err: &str) -> &'static str {
    let lower = err.to_ascii_lowercase();
    if lower.contains("auto_register")
        || lower.contains("auto-register")
        || lower.contains("registration")
        || lower.contains("not linked")
        || lower.contains("provision")
    {
        "account_not_found"
    } else if lower.contains("email") && (lower.contains("conflict") || lower.contains("already")) {
        "email_conflict"
    } else if lower.contains("already linked") {
        "identity_already_linked"
    } else if lower.contains("disabled") || lower.contains("inactive") {
        "account_disabled"
    } else if lower.contains("expired") {
        "session_expired"
    } else if lower.contains("refresh") || lower.contains("session") {
        "session_mismatch"
    } else {
        "oidc_failed"
    }
}

async fn list_public_oidc_providers(
    State(state): State<ApiState>,
) -> Result<Json<Value>, ApiError> {
    let providers = state.store.list_enabled_oidc_providers().await?;
    let items: Vec<Value> = providers
        .into_iter()
        .map(|p| json!({ "id": p.id, "name": p.name }))
        .collect();
    Ok(Json(json!({ "providers": items })))
}

async fn auth_oidc_start(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Json(req): Json<StartOidcLoginRequest>,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    let public_web_url = require_public_web_url(&state)?;

    let provider_id = req.provider_id.trim();
    if provider_id.is_empty() {
        return Err(ApiError::BadRequest("provider_id is required".to_owned()));
    }
    let pws = state
        .store
        .get_oidc_provider_with_secret(provider_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("OIDC provider not found".to_owned()))?;
    if !pws.provider.is_enabled {
        return Err(ApiError::BadRequest("OIDC provider is disabled".to_owned()));
    }

    let discovery = state
        .oidc_client
        .get_discovery(&pws.provider.issuer_url)
        .await
        .map_err(|e| ApiError::BadRequest(format!("OIDC discovery failed: {e}")))?;

    let state_tok = generate_opaque_token();
    let code_hash = hash_token_sha256(&state_tok);
    let nonce = generate_opaque_token();
    let pkce_verifier = generate_pkce_verifier();
    let code_challenge = pkce_s256_challenge(&pkce_verifier);
    let browser_nonce = generate_opaque_token();
    let browser_nonce_hash = hash_token_sha256(&browser_nonce);
    let expires_at = OffsetDateTime::now_utc() + TimeDuration::seconds(OIDC_SESSION_TTL_SECS);

    state
        .store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash,
            provider_id: pws.provider.id.clone(),
            state: state_tok.clone(),
            nonce: nonce.clone(),
            pkce_verifier_plain: pkce_verifier,
            flow_purpose: "web_login".to_owned(),
            browser_nonce_hash: Some(browser_nonce_hash),
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            link_user_id: None,
            link_expected_token_version: None,
            link_refresh_family_id: None,
            expires_at,
        })
        .await?;

    let redirect_uri = format!(
        "{}/admin/api/auth/oidc/callback",
        public_web_url.trim_end_matches('/')
    );
    let scopes = pws
        .provider
        .scopes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openid email profile");
    let authorization_url = build_oidc_authorization_url(
        &discovery.authorization_endpoint,
        &pws.provider.client_id,
        &redirect_uri,
        scopes,
        &state_tok,
        &nonce,
        &code_challenge,
    )
    .map_err(|e| ApiError::BadRequest(format!("invalid OIDC authorization endpoint: {e}")))?;

    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let nonce_cookie =
        build_oidc_nonce_cookie(&browser_nonce, OIDC_SESSION_TTL_SECS, secure_cookie);

    let mut resp = (
        StatusCode::OK,
        Json(json!({ "authorization_url": authorization_url })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&nonce_cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_oidc_link_start(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(provider_id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    ensure_secure_admin_auth_transport(&headers, peer_addr, &state)?;
    let public_web_url = require_public_web_url(&state)?;

    let req: StartOidcLinkRequest = if body.iter().all(u8::is_ascii_whitespace) {
        StartOidcLinkRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))?
    };

    let raw_refresh = extract_cookie(&headers, REFRESH_COOKIE_NAME).ok_or_else(|| {
        ApiError::Unauthorized("missing refresh cookie for account linking".to_owned())
    })?;
    let refresh_hash = hash_token_sha256(&raw_refresh);
    let link_info = state
        .store
        .verify_refresh_cookie_for_link(&refresh_hash, &auth.user.id, auth.fid.as_deref())
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized(
                "refresh cookie does not match current active session".to_owned(),
            )
        })?;

    // Recent re-authentication requirement:
    // - Password-enabled accounts must supply & verify `current_password`.
    // - Pure-OIDC accounts (no local password) must have authenticated their session family <= 10m ago.
    if let Some(existing_hash) = auth.user.password_hash.clone() {
        let provided = req.current_password.unwrap_or_default();
        if provided.is_empty() {
            return Err(ApiError::BadRequest(
                "current_password is required to link an OIDC identity".to_owned(),
            ));
        }
        let ok = state
            .login_rate_limiter
            .verify_password_guarded(provided, existing_hash)
            .await?;
        if !ok {
            return Err(ApiError::Forbidden(
                "Current password is incorrect".to_owned(),
            ));
        }
    } else {
        let age = OffsetDateTime::now_utc() - link_info.family_authenticated_at;
        if age > TimeDuration::seconds(OIDC_LINK_REAUTH_WINDOW_SECS) {
            return Err(ApiError::Forbidden(
                "Recent OIDC sign-in (within 10 minutes) is required before linking another identity; please sign in again".to_owned(),
            ));
        }
    }

    let pws = state
        .store
        .get_oidc_provider_with_secret(provider_id.trim())
        .await?
        .ok_or_else(|| ApiError::NotFound("OIDC provider not found".to_owned()))?;
    if !pws.provider.is_enabled {
        return Err(ApiError::BadRequest("OIDC provider is disabled".to_owned()));
    }

    let discovery = state
        .oidc_client
        .get_discovery(&pws.provider.issuer_url)
        .await
        .map_err(|e| ApiError::BadRequest(format!("OIDC discovery failed: {e}")))?;

    let state_tok = generate_opaque_token();
    let code_hash = hash_token_sha256(&state_tok);
    let nonce = generate_opaque_token();
    let pkce_verifier = generate_pkce_verifier();
    let code_challenge = pkce_s256_challenge(&pkce_verifier);
    let browser_nonce = generate_opaque_token();
    let browser_nonce_hash = hash_token_sha256(&browser_nonce);
    let expires_at = OffsetDateTime::now_utc() + TimeDuration::seconds(OIDC_SESSION_TTL_SECS);

    state
        .store
        .create_oidc_auth_session(CreateOidcAuthSessionInput {
            code_hash,
            provider_id: pws.provider.id.clone(),
            state: state_tok.clone(),
            nonce: nonce.clone(),
            pkce_verifier_plain: pkce_verifier,
            flow_purpose: "account_link".to_owned(),
            browser_nonce_hash: Some(browser_nonce_hash),
            peer_id: None,
            device_uuid: None,
            device_info_json: None,
            link_user_id: Some(auth.user.id.clone()),
            link_expected_token_version: Some(auth.user.token_version),
            link_refresh_family_id: Some(link_info.family_id),
            expires_at,
        })
        .await?;

    let redirect_uri = format!(
        "{}/admin/api/auth/oidc/callback",
        public_web_url.trim_end_matches('/')
    );
    let scopes = pws
        .provider
        .scopes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openid email profile");
    let authorization_url = build_oidc_authorization_url(
        &discovery.authorization_endpoint,
        &pws.provider.client_id,
        &redirect_uri,
        scopes,
        &state_tok,
        &nonce,
        &code_challenge,
    )
    .map_err(|e| ApiError::BadRequest(format!("invalid OIDC authorization endpoint: {e}")))?;

    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);
    let nonce_cookie =
        build_oidc_nonce_cookie(&browser_nonce, OIDC_SESSION_TTL_SECS, secure_cookie);

    let mut resp = (
        StatusCode::OK,
        Json(json!({ "authorization_url": authorization_url })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    if let Ok(hv) = HeaderValue::from_str(&nonce_cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_oidc_callback(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let secure_cookie = should_set_secure_cookie(&headers, peer_addr, &state);

    let Some(raw_state) = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return oidc_redirect_response("/login?oidc_error=missing_state", secure_cookie, None);
    };

    let session = match state
        .store
        .get_pending_oidc_session_by_state(raw_state, &["web_login", "account_link"])
        .await
    {
        Ok(Some(s)) => s,
        _ => {
            return oidc_redirect_response(
                "/login?oidc_error=invalid_or_expired_session",
                secure_cookie,
                None,
            );
        }
    };

    let is_link = session.flow_purpose == "account_link";
    let err_base = if is_link { "/account" } else { "/login" };

    if let Some(idp_err) = query
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let reason = match query.error_description.as_deref() {
            Some(desc) if !desc.trim().is_empty() => format!("{idp_err}: {}", desc.trim()),
            _ => idp_err.to_owned(),
        };
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, &reason)
            .await;
        return oidc_redirect_response(
            &format!("{err_base}?oidc_error=idp_denied"),
            secure_cookie,
            None,
        );
    }

    let Some(auth_code) = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, "missing authorization code")
            .await;
        return oidc_redirect_response(
            &format!("{err_base}?oidc_error=missing_code"),
            secure_cookie,
            None,
        );
    };

    // Browser CSRF nonce verification: cookie hash MUST match `session.browser_nonce_hash`.
    let nonce_ok = match (
        extract_cookie(&headers, OIDC_NONCE_COOKIE_NAME),
        session.browser_nonce_hash.as_deref(),
    ) {
        (Some(raw_nonce), Some(expected_hash)) => {
            ct_eq_str(&hash_token_sha256(&raw_nonce), expected_hash)
        }
        _ => false,
    };
    if !nonce_ok {
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, "CSRF browser nonce mismatch")
            .await;
        return oidc_redirect_response(
            &format!("{err_base}?oidc_error=csrf_mismatch"),
            secure_cookie,
            None,
        );
    }

    let Ok(public_web_url) = require_public_web_url(&state) else {
        let _ = state
            .store
            .fail_oidc_session(&session.code_hash, "public_web_url not configured")
            .await;
        return oidc_redirect_response(
            &format!("{err_base}?oidc_error=server_misconfigured"),
            secure_cookie,
            None,
        );
    };

    let pws = match state
        .store
        .get_oidc_provider_with_secret(&session.provider_id)
        .await
    {
        Ok(Some(p)) if p.provider.is_enabled => p,
        _ => {
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, "OIDC provider disabled or removed")
                .await;
            return oidc_redirect_response(
                &format!("{err_base}?oidc_error=provider_disabled"),
                secure_cookie,
                None,
            );
        }
    };

    let discovery = match state
        .oidc_client
        .get_discovery(&pws.provider.issuer_url)
        .await
    {
        Ok(d) => d,
        Err(err) => {
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, &err.to_string())
                .await;
            return oidc_redirect_response(
                &format!("{err_base}?oidc_error=discovery_failed"),
                secure_cookie,
                None,
            );
        }
    };

    let redirect_uri = format!(
        "{}/admin/api/auth/oidc/callback",
        public_web_url.trim_end_matches('/')
    );
    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let secret_opt = if pws.client_secret.is_empty() {
        None
    } else {
        Some(pws.client_secret.as_str())
    };
    let claims = match state
        .oidc_client
        .exchange_and_verify_id_token_with_auth_method(
            &discovery,
            &pws.provider.client_id,
            secret_opt,
            pws.provider.token_endpoint_auth_method.as_deref(),
            &redirect_uri,
            auth_code,
            &session.pkce_verifier_plain,
            &pws.provider.issuer_url,
            &session.nonce,
            now_unix,
        )
        .await
    {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, provider_id = %pws.provider.id, "OIDC callback token verification failed");
            let _ = state
                .store
                .fail_oidc_session(&session.code_hash, &err.to_string())
                .await;
            return oidc_redirect_response(
                &format!("{err_base}?oidc_error=token_verification_failed"),
                secure_cookie,
                None,
            );
        }
    };

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);

    if is_link {
        let Some(raw_refresh) = extract_cookie(&headers, REFRESH_COOKIE_NAME) else {
            let _ = state
                .store
                .fail_oidc_session(
                    &session.code_hash,
                    "missing refresh cookie on link callback",
                )
                .await;
            return oidc_redirect_response(
                "/account?oidc_error=session_required",
                secure_cookie,
                None,
            );
        };
        let refresh_hash = hash_token_sha256(&raw_refresh);
        match state
            .store
            .complete_oidc_account_link(
                &session.code_hash,
                &pws.provider.id,
                &claims,
                &refresh_hash,
                client_ip.as_deref(),
            )
            .await
        {
            Ok(_) => oidc_redirect_response("/account?oidc_linked=1", secure_cookie, None),
            Err(err) => {
                let slug = sanitize_oidc_error_slug(&err.to_string());
                let _ = state
                    .store
                    .fail_oidc_session(&session.code_hash, &err.to_string())
                    .await;
                oidc_redirect_response(&format!("/account?oidc_error={slug}"), secure_cookie, None)
            }
        }
    } else {
        // F10: Pass any existing browser refresh cookie hash into `complete_web_oidc_login`
        // so the previous session is revoked atomically ONLY when the new OIDC login commits.
        let prev_refresh_hash =
            extract_cookie(&headers, REFRESH_COOKIE_NAME).map(|raw| hash_token_sha256(&raw));

        let session_policy = match read_effective_session_policy(&state).await {
            Ok(p) => p,
            Err(err) => {
                let _ = state
                    .store
                    .fail_oidc_session(&session.code_hash, &err.to_string())
                    .await;
                return oidc_redirect_response("/login?oidc_error=internal", secure_cookie, None);
            }
        };
        let raw_refresh = generate_opaque_token();
        let refresh_hash = hash_token_sha256(&raw_refresh);
        let refresh_exp =
            OffsetDateTime::now_utc() + TimeDuration::seconds(session_policy.idle_timeout_secs());

        match state
            .store
            .complete_web_oidc_login(
                &session.code_hash,
                &pws.provider.id,
                &claims,
                &refresh_hash,
                refresh_exp,
                prev_refresh_hash.as_deref(),
                client_ip.as_deref(),
            )
            .await
        {
            Ok(rotated) => {
                emit_revoked_refresh_families(&state.hub, rotated.revoked_prev_families);
                let cookie = build_refresh_cookie_for_base(
                    state.config.public_web_url.as_deref(),
                    &raw_refresh,
                    session_policy.cookie_max_age_secs(session_policy.idle_timeout_secs()),
                    secure_cookie,
                );
                oidc_redirect_response("/devices", secure_cookie, Some(&cookie))
            }
            Err(err) => {
                let slug = sanitize_oidc_error_slug(&err.to_string());
                let _ = state
                    .store
                    .fail_oidc_session(&session.code_hash, &err.to_string())
                    .await;
                oidc_redirect_response(&format!("/login?oidc_error={slug}"), secure_cookie, None)
            }
        }
    }
}

async fn list_my_identities(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    let identities = state.store.list_user_identities(&auth.user.id).await?;
    Ok(Json(json!({ "identities": identities })))
}

async fn unlink_my_identity(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(identity_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let unlinked = state
        .store
        .unlink_user_identity_guarded(
            &auth.user.id,
            &identity_id,
            Some(SecurityAuditInput {
                event_type: "oidc.identity_unlinked",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("user_identity"),
                target_id: Some(&identity_id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(cinder_store::ActorAuthGuard::ANY_ROLE)),
        )
        .await?;
    if !unlinked {
        return Err(ApiError::NotFound(format!("identity {identity_id}")));
    }
    state.hub.emit_authz(AuthzEvent::IdentityRevoked {
        identity_id,
        user_id: auth.user.id,
    });
    Ok(Json(json!({ "unlinked": true })))
}

async fn list_oidc_providers(
    State(state): State<ApiState>,
    auth: AdminAuth,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;
    let providers = state.store.list_oidc_providers().await?;
    Ok(Json(json!({ "providers": providers })))
}

async fn create_oidc_provider(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Json(req): Json<CreateOidcProviderRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;

    let name = req.name.trim().to_owned();
    let issuer_url = req.issuer_url.trim().to_owned();
    let client_id = req.client_id.trim().to_owned();
    if name.is_empty() || client_id.is_empty() {
        return Err(ApiError::BadRequest(
            "name and client_id are required".to_owned(),
        ));
    }
    validate_oidc_https_url(&issuer_url, "issuer_url")
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let normalized_auth_method =
        cinder_store::normalize_oidc_token_auth_method(req.token_endpoint_auth_method.as_deref())
            .map_err(ApiError::BadRequest)?;
    if matches!(
        normalized_auth_method.as_deref(),
        Some("client_secret_basic" | "client_secret_post")
    ) && req.client_secret.is_empty()
    {
        return Err(ApiError::BadRequest(
            "client_secret is required for client_secret_basic or client_secret_post".to_owned(),
        ));
    }

    // Verify live Discovery & exact issuer equality before saving.
    let discovery = state
        .oidc_client
        .fetch_fresh_discovery(&issuer_url)
        .await
        .map_err(|e| ApiError::BadRequest(format!("OIDC discovery validation failed: {e}")))?;

    if let Some(ref chosen) = normalized_auth_method
        && let Some(ref supported) = discovery.token_endpoint_auth_methods_supported
        && !supported.is_empty()
        && !supported.iter().any(|m| m == chosen)
    {
        return Err(ApiError::BadRequest(format!(
            "OIDC provider discovery does not support token_endpoint_auth_method '{chosen}'"
        )));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let meta = json!({
        "name": &name,
        "issuer_url": &issuer_url,
        "token_endpoint_auth_method": &normalized_auth_method,
        "auto_register": req.auto_register,
        "is_enabled": req.is_enabled,
    })
    .to_string();
    let created = state
        .store
        .create_oidc_provider_guarded(
            CreateOidcProviderInput {
                name,
                issuer_url,
                client_id,
                client_secret: req.client_secret,
                token_endpoint_auth_method: normalized_auth_method,
                scopes: req
                    .scopes
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                auto_register: req.auto_register,
                is_enabled: req.is_enabled,
            },
            Some(SecurityAuditInput {
                event_type: "oidc.provider_created",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("oidc_provider"),
                target_id: None,
                metadata_json: Some(&meta),
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    Ok((StatusCode::CREATED, Json(json!({ "provider": created }))))
}

async fn update_oidc_provider(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(provider_id): Path<String>,
    Json(req): Json<UpdateOidcProviderRequest>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;

    if req.issuer_url.is_some() {
        return Err(ApiError::BadRequest(
            "issuer_url is immutable after creation; create a new OIDC provider instead".to_owned(),
        ));
    }

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let (updated, revocations) = state
        .store
        .update_oidc_provider_guarded(
            &provider_id,
            UpdateOidcProviderInput {
                name: req.name,
                client_id: req.client_id,
                client_secret: req.client_secret,
                token_endpoint_auth_method: req.token_endpoint_auth_method,
                scopes: req.scopes,
                auto_register: req.auto_register,
                is_enabled: req.is_enabled,
            },
            Some(SecurityAuditInput {
                event_type: "oidc.provider_updated",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("oidc_provider"),
                target_id: Some(&provider_id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;

    if !updated.is_enabled {
        state
            .hub
            .emit_authz(AuthzEvent::OidcProviderDisabled { provider_id });
    }
    for (user_id, identity_id) in revocations.revoked_identities {
        state.hub.emit_authz(AuthzEvent::IdentityRevoked {
            identity_id,
            user_id,
        });
    }

    Ok(Json(json!({ "provider": updated })))
}

async fn delete_oidc_provider(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    auth: AdminAuth,
    Path(provider_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&state, AdminAction::ManageSettings)?;

    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let (deleted, revocations) = state
        .store
        .delete_oidc_provider_guarded(
            &provider_id,
            Some(SecurityAuditInput {
                event_type: "oidc.provider_deleted",
                actor_user_id: Some(&auth.principal.user_id),
                actor_username: Some(&auth.principal.username),
                actor_ip: client_ip.as_deref(),
                target_type: Some("oidc_provider"),
                target_id: Some(&provider_id),
                metadata_json: None,
            }),
            Some(auth.actor_guard(ActorAuthGuard::ADMIN_ONLY)),
        )
        .await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("OIDC provider {provider_id}")));
    }

    state
        .hub
        .emit_authz(AuthzEvent::OidcProviderDisabled { provider_id });
    for (user_id, identity_id) in revocations.revoked_identities {
        state.hub.emit_authz(AuthzEvent::IdentityRevoked {
            identity_id,
            user_id,
        });
    }

    Ok(Json(json!({ "deleted": true })))
}

fn build_refresh_cookie_for_base(
    public_web_url: Option<&str>,
    value: &str,
    max_age_secs: Option<i64>,
    secure: bool,
) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    let base_path = public_web_url
        .and_then(|u| url::Url::parse(u).ok())
        .map(|u| u.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let max_age_attr = match max_age_secs {
        Some(0) => "; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_owned(),
        Some(secs) => format!("; Max-Age={}", secs.max(1)),
        None => String::new(),
    };
    format!(
        "{REFRESH_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path={base_path}/admin/api/auth{max_age_attr}{secure_attr}"
    )
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let mut parts = pair.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (parts.next(), parts.next())
                && k.trim() == name
            {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}
