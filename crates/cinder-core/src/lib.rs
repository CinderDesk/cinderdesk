#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod config;
pub mod error;
pub mod hub;
pub mod ids;
pub mod keys;
pub mod security;
pub mod traits;

pub use config::{ApiConfig, AppConfig, RelayConfig, SignalConfig};
pub use error::CoreError;
pub use hub::{
    ActiveSession, CompletedSession, PeerPresence, PendingConnectionIntent, PresenceSnapshot,
    RelayTicket, RuntimeEvent, RuntimeHub, SequencedEvent, SessionGuard,
};
pub use ids::{AttemptId, DeviceId, SessionId, UserId};
pub use keys::ServerKeys;
pub use security::{
    CryptoEnvelope, MasterKey, generate_opaque_token, hash_password, hash_token_sha256,
    normalize_identifier, validate_username, verify_password,
};
pub use traits::{
    AdmissionDecision, AdmissionHook, AllowAllHook, CallerIdentity, ConnectionRequestContext,
    InMemoryPeerStore, PeerRecord, PeerStore, RegisterPkOutcome,
};
