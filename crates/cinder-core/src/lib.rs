#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod ab_names;
pub mod auth;
pub mod config;
pub mod error;
pub mod hub;
pub mod ids;
pub mod keys;
pub mod oidc;
pub mod password_policy;
pub mod security;
pub mod time_util;
pub mod totp;
pub mod traits;
pub mod unicode_gc;

pub use ab_names::disambiguate_shared_ab_names;
pub use auth::{AdminAction, Authorizer, DefaultAuthorizer, DeviceAclPermission, Principal, Role};
pub use config::{
    AdminSessionPolicy, ApiConfig, AppConfig, ClientMirrorSyncState, ClientUpdatePolicy,
    DEFAULT_ADMIN_SESSION_IDLE_MINUTES, DEFAULT_ADMIN_SESSION_MAX_HOURS,
    DEFAULT_CLIENT_MIRROR_SYNC_MINUTES, MAX_ADMIN_SESSION_IDLE_MINUTES,
    MAX_ADMIN_SESSION_MAX_HOURS, MAX_CLIENT_MIRROR_SYNC_MINUTES, MIN_ADMIN_SESSION_IDLE_MINUTES,
    MIN_ADMIN_SESSION_MAX_HOURS, MIN_CLIENT_MIRROR_SYNC_MINUTES, MIN_SUPPORTED_CLIENT_VERSION,
    MetricsConfig, RelayConfig, ServerSetupInfo, SignalConfig, StunMode, StunSettingsConfig,
    TrustedProxyNet, compare_client_versions, format_builtin_stun_url,
    is_client_version_below_baseline, parse_client_version, redact_ice_server_url,
    resolve_effective_ice_servers, validate_ice_server_url, validate_public_web_url,
};
pub use error::CoreError;
pub use hub::{
    ActiveSession, AuthzEvent, ClientHealthStatus, CompletedSession, DirtyPresence,
    IntentUpsertRequest, KickedSessionSnapshot, MAX_INTENT_CORRELATION_ITEMS, MintTicketOutcome,
    OutboundIceToken, OutboundPunchToken, OutboundRelayToken, PeerBinding, PeerClientDiagnostic,
    PeerPresence, PendingConnectionIntent, PresenceSnapshot, RelayLegClaimer, RelayLegMode,
    RelayTicket, ReverseReplyAction, ReverseReplyKind, RuntimeEvent, RuntimeHub, SequencedEvent,
    SessionGuard, SessionTerminalState, TransportHintKind, WebClientIssuedSession,
    derive_webclient_session_id, extract_sdp_dtls_fingerprints,
};
pub use ids::{AttemptId, DeviceId, SessionId, UserId};
pub use keys::{PublicKeyFileStatus, ServerKeys};
pub use oidc::{
    IdTokenError, IdTokenValidationParams, Jwk, JwkSet, OIDC_CLOCK_SKEW_SECS,
    OIDC_RECENT_AUTH_MAX_SECS, OidcDiscoveryDocument, VerifiedIdTokenClaims,
    generate_pkce_verifier, is_forbidden_oidc_ip, is_private_host_allowlisted, pkce_s256_challenge,
    validate_oidc_https_url, verify_id_token,
};
pub use password_policy::{
    MAX_PASSWORD_LENGTH, MAX_POLICY_MIN_LENGTH, MIN_POLICY_LENGTH, PasswordAnalysis,
    PasswordPolicy, PasswordViolationCode, TEMPORARY_PASSWORD_LENGTH, analyze_password,
    evaluate_long_term_password, evaluate_temporary_password, generate_temporary_password,
    is_common_weak_password, validate_long_term_password, validate_temporary_password,
};
pub use security::{
    AdminJwtClaims, AdminJwtSigner, CryptoEnvelope, MasterKey, generate_opaque_token,
    hash_password, hash_token_sha256, normalize_identifier, random_u64, validate_username,
    verify_password,
};
pub use time_util::{
    MAX_RFC3339_UNIX_MS, MAX_SUPPORTED_UNIX_MS, MIN_RFC3339_UNIX_MS, MIN_SUPPORTED_UNIX_MS,
    format_rfc3339, from_unix_timestamp_millis, parse_rfc3339, to_unix_timestamp_millis,
    try_format_rfc3339, try_from_unix_timestamp_millis, try_to_unix_timestamp_millis,
};
pub use totp::{
    HashedRecoveryCode, MFA_LOCKOUT_SECS, MFA_MAX_FAILED_ATTEMPTS, RECOVERY_CODE_COUNT,
    TOTP_DIGITS, TOTP_PERIOD_SECS, TOTP_SECRET_BYTES, TOTP_SKEW_STEPS, base32_decode,
    base32_encode, build_otpauth_uri, generate_recovery_codes, generate_totp_secret,
    hash_recovery_code, hash_recovery_codes, normalize_recovery_code, totp_code_at_step,
    verify_and_consume_hashed_recovery_code, verify_and_consume_recovery_code, verify_totp_code,
};
pub use traits::{
    AdmissionDecision, AdmissionHook, AdmissionPolicyConfig, AdmissionPolicyMode, AllowAllHook,
    AllowedCredentialKind, CallerIdentity, ConnectionRequestContext, DefaultDeviceStatus,
    InMemoryPeerStore, PeerRecord, PeerStore, RegisterPkOutcome, RelayAdmissionGate,
    RevalidationRequest, VerifiedUserToken, WEBCLIENT_CORRELATION_META_KEY, WS_INBOUND_QUEUE_BYTES,
    WS_OUTBOUND_QUEUE_BYTES, WS_OUTBOUND_QUEUE_FRAMES, WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES,
    WS_RELAY_PAIRED_MAX_FRAME_BYTES, WS_SIGNAL_MAX_FRAME_BYTES, WS_SPECULATIVE_PREALLOC_CAP,
    WsBoxedStream, WsFrameLimitSwitch, WsRelaySessionContext, WsSignalSessionContext,
    WsTransportBridge,
};
