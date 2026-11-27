use crate::{AttemptId, CoreError, PeerBinding, Role, UserId};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::SocketAddr;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub peer_id: String,
    #[serde(default)]
    pub binding: Option<PeerBinding>,
    pub hw_uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub last_ip: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterPkOutcome {
    Ok,
    UuidMismatch,
}

/// Narrow async persistence port used by `cinder-signal`, keeping `cinder-signal`
/// decoupled from `cinder-store` and enabling DB-free protocol unit tests.
pub trait PeerStore: Send + Sync + 'static {
    fn get_peer(
        &self,
        peer_id: &str,
    ) -> impl Future<Output = Result<Option<PeerRecord>, CoreError>> + Send;

    fn upsert_peer(&self, record: PeerRecord)
    -> impl Future<Output = Result<(), CoreError>> + Send;

    /// Atomically validates `hw_uuid` / `(last_ip, pk)` invariants and registers or updates a peer.
    fn register_peer_pk(
        &self,
        record: PeerRecord,
    ) -> impl Future<Output = Result<RegisterPkOutcome, CoreError>> + Send;

    /// Atomically validates `hw_uuid` / `(last_ip, pk)` invariants, registers or updates a peer,
    /// and returns the resulting immutable `(device_id, binding_version)` from the same transaction.
    fn register_peer_pk_with_binding(
        &self,
        record: PeerRecord,
    ) -> impl Future<Output = Result<(RegisterPkOutcome, Option<PeerBinding>), CoreError>> + Send
    {
        async move {
            let peer_id = record.peer_id.clone();
            let outcome = self.register_peer_pk(record).await?;
            let binding = if outcome == RegisterPkOutcome::Ok {
                self.get_peer(&peer_id).await?.and_then(|r| r.binding)
            } else {
                None
            };
            Ok((outcome, binding))
        }
    }
}

/// Lock-free in-memory `PeerStore` for M0 spike and protocol unit tests.
#[derive(Debug, Default)]
pub struct InMemoryPeerStore {
    peers: DashMap<String, PeerRecord>,
}

impl InMemoryPeerStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

impl PeerStore for InMemoryPeerStore {
    async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>, CoreError> {
        Ok(self.peers.get(peer_id).map(|entry| entry.value().clone()))
    }

    async fn upsert_peer(&self, mut record: PeerRecord) -> Result<(), CoreError> {
        if record.binding.is_none() {
            let existing = self
                .peers
                .get(&record.peer_id)
                .and_then(|e| e.binding.clone());
            record.binding = existing.or_else(|| {
                Some(PeerBinding {
                    device_id: format!("mem-{}", record.peer_id),
                    binding_version: 1,
                })
            });
        }
        self.peers.insert(record.peer_id.clone(), record);
        Ok(())
    }

    async fn register_peer_pk(
        &self,
        mut record: PeerRecord,
    ) -> Result<RegisterPkOutcome, CoreError> {
        use dashmap::mapref::entry::Entry;
        match self.peers.entry(record.peer_id.clone()) {
            Entry::Vacant(vac) => {
                if record.binding.is_none() {
                    record.binding = Some(PeerBinding {
                        device_id: format!("mem-{}", record.peer_id),
                        binding_version: 1,
                    });
                }
                vac.insert(record);
                Ok(RegisterPkOutcome::Ok)
            }
            Entry::Occupied(mut occ) => {
                let old = occ.get();
                if !old.hw_uuid.is_empty() {
                    if old.hw_uuid != record.hw_uuid {
                        return Ok(RegisterPkOutcome::UuidMismatch);
                    }
                    if old.pk.len() == 32 && old.last_ip != record.last_ip && old.pk != record.pk {
                        return Ok(RegisterPkOutcome::UuidMismatch);
                    }
                }
                if record.binding.is_none() {
                    record.binding = old.binding.clone().or_else(|| {
                        Some(PeerBinding {
                            device_id: format!("mem-{}", record.peer_id),
                            binding_version: 1,
                        })
                    });
                }
                occ.insert(record);
                Ok(RegisterPkOutcome::Ok)
            }
        }
    }
}

/// Explicitly distinguishes verified authenticated callers from anonymous callers
/// whose peer ID is cryptographically unknown on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallerIdentity {
    Authenticated {
        user_id: UserId,
        peer_id: Option<String>,
        remote_addr: SocketAddr,
    },
    Anonymous {
        remote_addr: SocketAddr,
    },
}

impl CallerIdentity {
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        match self {
            Self::Authenticated { remote_addr, .. } | Self::Anonymous { remote_addr } => {
                *remote_addr
            }
        }
    }

    #[must_use]
    pub fn verified_peer_id(&self) -> Option<&str> {
        match self {
            Self::Authenticated { peer_id, .. } => peer_id.as_deref(),
            Self::Anonymous { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionPolicyMode {
    #[default]
    Open,
    AuthenticatedOnly,
    StrictAcl,
}

impl AdmissionPolicyMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::AuthenticatedOnly => "authenticated_only",
            Self::StrictAcl => "strict_acl",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "open" => Some(Self::Open),
            "authenticated_only" => Some(Self::AuthenticatedOnly),
            "strict_acl" => Some(Self::StrictAcl),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultDeviceStatus {
    #[default]
    Approved,
    Pending,
}

impl DefaultDeviceStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Pending => "pending",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "approved" => Some(Self::Approved),
            "pending" => Some(Self::Pending),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdmissionPolicyConfig {
    pub policy_mode: AdmissionPolicyMode,
    pub default_device_status: DefaultDeviceStatus,
}

/// Cryptographically verified caller principal carried from initial signaling admission
/// into `PendingConnectionIntent`, `RelayTicket`, and real-time revalidation gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUserToken {
    pub user_id: String,
    pub token_id: String,
    pub token_version: i64,
    pub role: Role,
    pub oidc_identity_id: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub token_expires_at: Option<OffsetDateTime>,
    /// Self-reported client peer_id recorded on the token at login time (informational only;
    /// never used as an authorization bypass).
    pub reported_peer_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequestContext {
    pub attempt_id: AttemptId,
    pub caller: CallerIdentity,
    pub target_peer_id: String,
    pub conn_type: i32,
    pub force_relay: bool,
    pub has_webrtc_offer: bool,
    pub token: Option<String>,
}

/// Real-time authoritative revalidation context evaluated at ticket minting, Path 2 fallback,
/// direct signaling forwarding, and relay pairing gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevalidationRequest {
    pub target_peer_id: String,
    pub target_binding: Option<PeerBinding>,
    pub verified_caller: Option<VerifiedUserToken>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    Allow {
        verified_caller: Option<VerifiedUserToken>,
    },
    Deny {
        reason: String,
    },
}

impl AdmissionDecision {
    #[must_use]
    pub const fn allow_anonymous() -> Self {
        Self::Allow {
            verified_caller: None,
        }
    }
}

/// Pluggable connection admission policy seam (`AllowAllHook` in M0/M1;
/// `PolicyAdmissionHook` in Phase 2).
pub trait AdmissionHook: Send + Sync + 'static {
    fn admit(
        &self,
        ctx: &ConnectionRequestContext,
    ) -> impl Future<Output = AdmissionDecision> + Send;

    /// Real-time authoritative revalidation against current DB state at ticket minting,
    /// direct-connect last controllable signaling frames, and relay leg pairing.
    fn revalidate_principal(
        &self,
        req: &RevalidationRequest,
    ) -> impl Future<Output = AdmissionDecision> + Send {
        let caller = req.verified_caller.clone();
        async move {
            AdmissionDecision::Allow {
                verified_caller: caller,
            }
        }
    }
}

/// Object-safe async revalidation handle for `cinder-relay` so `RelayState` can stay non-generic
/// while executing the exact same real-time authoritative DB revalidation gate.
pub trait RelayAdmissionGate: Send + Sync + 'static {
    fn revalidate_relay_ticket<'a>(
        &'a self,
        req: &'a RevalidationRequest,
    ) -> std::pin::Pin<Box<dyn Future<Output = AdmissionDecision> + Send + 'a>>;
}

impl<T: AdmissionHook> RelayAdmissionGate for T {
    fn revalidate_relay_ticket<'a>(
        &'a self,
        req: &'a RevalidationRequest,
    ) -> std::pin::Pin<Box<dyn Future<Output = AdmissionDecision> + Send + 'a>> {
        Box::pin(self.revalidate_principal(req))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllHook;

impl AdmissionHook for AllowAllHook {
    async fn admit(&self, _ctx: &ConnectionRequestContext) -> AdmissionDecision {
        AdmissionDecision::allow_anonymous()
    }
}
