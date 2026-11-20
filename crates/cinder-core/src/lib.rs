#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod config;
pub mod error;
pub mod hub;
pub mod ids;
pub mod keys;
pub mod traits;

pub use config::{AppConfig, RelayConfig, SignalConfig};
pub use error::CoreError;
pub use hub::{
    ActiveSession, CompletedSession, PeerPresence, PendingConnectionIntent, PresenceSnapshot,
    RelayTicket, RuntimeEvent, RuntimeHub, SequencedEvent, SessionGuard,
};
pub use ids::{AttemptId, DeviceId, SessionId, UserId};
pub use keys::ServerKeys;
pub use traits::{
    AdmissionDecision, AdmissionHook, AllowAllHook, CallerIdentity, ConnectionRequestContext,
    InMemoryPeerStore, PeerRecord, PeerStore,
};
