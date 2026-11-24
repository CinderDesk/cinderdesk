#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod auth;
pub mod config;
pub mod error;
pub mod hub;
pub mod ids;
pub mod keys;
pub mod security;
pub mod time_util;
pub mod traits;

pub use auth::{AdminAction, Authorizer, DefaultAuthorizer, Principal, Role};
pub use config::{ApiConfig, AppConfig, MetricsConfig, RelayConfig, ServerSetupInfo, SignalConfig};
pub use error::CoreError;
pub use hub::{
    ActiveSession, AuthzEvent, CompletedSession, DirtyPresence, IntentUpsertRequest,
    MAX_INTENT_CORRELATION_ITEMS, OutboundIceToken, OutboundPunchToken, OutboundRelayToken,
    PeerBinding, PeerPresence, PendingConnectionIntent, PresenceSnapshot, RelayTicket,
    ReverseReplyAction, ReverseReplyKind, RuntimeEvent, RuntimeHub, SequencedEvent, SessionGuard,
};
pub use ids::{AttemptId, DeviceId, SessionId, UserId};
pub use keys::{PublicKeyFileStatus, ServerKeys};
pub use security::{
    AdminJwtClaims, AdminJwtSigner, CryptoEnvelope, MasterKey, generate_opaque_token,
    hash_password, hash_token_sha256, normalize_identifier, validate_username, verify_password,
};
pub use time_util::{
    MAX_RFC3339_UNIX_MS, MAX_SUPPORTED_UNIX_MS, MIN_RFC3339_UNIX_MS, MIN_SUPPORTED_UNIX_MS,
    format_rfc3339, from_unix_timestamp_millis, parse_rfc3339, to_unix_timestamp_millis,
    try_format_rfc3339, try_from_unix_timestamp_millis, try_to_unix_timestamp_millis,
};
pub use traits::{
    AdmissionDecision, AdmissionHook, AllowAllHook, CallerIdentity, ConnectionRequestContext,
    InMemoryPeerStore, PeerRecord, PeerStore, RegisterPkOutcome,
};
