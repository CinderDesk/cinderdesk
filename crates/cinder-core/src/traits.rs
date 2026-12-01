use crate::{AttemptId, CoreError, PeerBinding, Role, UserId};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const WS_SIGNAL_MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES: usize = 64 * 1024;
pub const WS_RELAY_PAIRED_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const WS_OUTBOUND_QUEUE_FRAMES: usize = 64;
pub const WS_OUTBOUND_QUEUE_BYTES: usize = 24 * 1024 * 1024;
pub const WS_INBOUND_QUEUE_BYTES: usize = 24 * 1024 * 1024;
pub const WS_SPECULATIVE_PREALLOC_CAP: usize = 256 * 1024;

/// Reserved correlation metadata key attached by CinderDesk server-side Web Client
/// relay settlements and stripped from untrusted client-reported `/api/audit/conn` payloads.
pub const WEBCLIENT_CORRELATION_META_KEY: &str = "_cinder_webclient_correlation_id";

fn default_native_client_kind() -> String {
    "native".to_owned()
}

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
    #[serde(default)]
    pub oidc_provider_id: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub token_expires_at: Option<OffsetDateTime>,
    /// Self-reported client peer_id recorded on the token at login time (informational only;
    /// never used as an authorization bypass).
    pub reported_peer_id: Option<String>,
    /// Token surface classification (`"native"` vs `"webclient"`).
    #[serde(default = "default_native_client_kind")]
    pub client_kind: String,
    /// Owning `admin_refresh` family ID for `webclient` tokens.
    #[serde(default)]
    pub session_family_id: Option<String>,
    /// Immutable target device row ID bound at HTTP session issuance for `webclient` tokens.
    #[serde(default)]
    pub bound_target_device_id: Option<String>,
    /// Immutable `peer_id_binding_version` bound at HTTP session issuance for `webclient` tokens.
    #[serde(default)]
    pub bound_target_binding_version: Option<i64>,
}

impl VerifiedUserToken {
    #[must_use]
    pub fn is_webclient(&self) -> bool {
        self.client_kind == "webclient"
    }
}

/// Declares which token surface (`native` vs `webclient`) is permitted by the calling
/// signaling entry point (P3-2 audit #01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AllowedCredentialKind {
    #[default]
    NativeOnly,
    WebClientOnly,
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
    pub allowed_credential_kind: AllowedCredentialKind,
}

/// Real-time authoritative revalidation context evaluated at ticket minting, Path 2 fallback,
/// direct signaling forwarding, and relay pairing gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevalidationRequest {
    pub target_peer_id: String,
    pub target_binding: Option<PeerBinding>,
    pub verified_caller: Option<VerifiedUserToken>,
}

#[allow(clippy::large_enum_variant)]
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

/// Shared atomic frame-limit switch shared between the WebSocket reader loop,
/// `WsFramedBridgeStream`, and `RelayState::handle_ws_stream`.
///
/// Starts at `64 KiB` (`paired = false`) during pre-pairing handshake and atomically upgrades
/// to `16 MiB` (`paired = true`) immediately upon Gate 3 pairing success, simultaneously
/// releasing any attached pre-pairing resource guard (such as the per-IP unpaired WS permit).
#[derive(Clone)]
pub struct WsFrameLimitSwitch {
    max_frame_bytes: Arc<AtomicUsize>,
    paired: Arc<AtomicBool>,
    unpaired_guard: Arc<std::sync::Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>>,
    abort_outbound: CancellationToken,
    eof_reached: CancellationToken,
}

impl std::fmt::Debug for WsFrameLimitSwitch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsFrameLimitSwitch")
            .field("max_frame_bytes", &self.max_frame_bytes())
            .field("paired", &self.is_paired())
            .field("outbound_aborted", &self.is_outbound_aborted())
            .field("eof_reached", &self.is_eof_reached())
            .finish()
    }
}

impl WsFrameLimitSwitch {
    #[must_use]
    pub fn new(initial_max_bytes: usize) -> Self {
        Self {
            max_frame_bytes: Arc::new(AtomicUsize::new(initial_max_bytes)),
            paired: Arc::new(AtomicBool::new(false)),
            unpaired_guard: Arc::new(std::sync::Mutex::new(None)),
            abort_outbound: CancellationToken::new(),
            eof_reached: CancellationToken::new(),
        }
    }

    pub fn attach_unpaired_guard<T: Send + Sync + 'static>(&self, guard: T) {
        let mut slot = self
            .unpaired_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(Box::new(guard));
    }

    #[must_use]
    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_paired(&self) -> bool {
        self.paired.load(Ordering::Acquire)
    }

    pub fn enable_paired(&self, paired_max_bytes: usize) {
        self.max_frame_bytes
            .store(paired_max_bytes, Ordering::Release);
        self.paired.store(true, Ordering::Release);
        let mut slot = self
            .unpaired_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = slot.take();
    }

    /// Immediately aborts any in-flight or queued outbound application frames on the
    /// WebSocket writer task (used on Kick, revocation, idle timeout, or I/O error) so
    /// slow consumers cannot stall teardown or receive post-revocation data (audit #07).
    pub fn abort_outbound(&self) {
        self.abort_outbound.cancel();
    }

    #[must_use]
    pub fn is_outbound_aborted(&self) -> bool {
        self.abort_outbound.is_cancelled()
    }

    #[must_use]
    pub fn outbound_abort_token(&self) -> &CancellationToken {
        &self.abort_outbound
    }

    /// Signals clean EOF from the relay pump so the WebSocket writer switches to a bounded
    /// total drain deadline for any residual frames + Close (reaudit #06).
    pub fn notify_eof(&self) {
        self.eof_reached.cancel();
    }

    #[must_use]
    pub fn is_eof_reached(&self) -> bool {
        self.eof_reached.is_cancelled()
    }

    #[must_use]
    pub fn eof_token(&self) -> &CancellationToken {
        &self.eof_reached
    }
}

/// Server-enforced immutable context passed from `/ws/id?ticket=...` into
/// `cinder-signal::handle_ws_signal_stream` via [`WsTransportBridge`].
#[derive(Debug, Clone)]
pub struct WsSignalSessionContext {
    pub session_correlation_id: Uuid,
    pub real_client_ip: IpAddr,
    pub user_id: String,
    pub role: Role,
    pub token_version: i64,
    pub oidc_identity_id: Option<String>,
    pub oidc_provider_id: Option<String>,
    pub session_family_id: String,
    pub webclient_token_id: String,
    pub webclient_token_hash: String,
    pub bound_target_peer_id: String,
    pub bound_target_binding: PeerBinding,
    pub bound_target_pk: Vec<u8>,
}

/// Server-enforced immutable context passed from `/ws/relay?ticket=...` into
/// `cinder-relay::RelayState::handle_ws_stream` via [`WsTransportBridge`].
#[derive(Debug, Clone)]
pub struct WsRelaySessionContext {
    pub session_correlation_id: Uuid,
    pub real_client_ip: IpAddr,
    pub user_id: String,
    pub oidc_identity_id: Option<String>,
    pub session_family_id: String,
    pub webclient_token_id: String,
    pub bound_target_peer_id: String,
}

/// Object-safe async stream trait bridged from Axum WebSocket handlers into
/// `cinder-signal` and `cinder-relay`.
pub trait WsBoxedStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsBoxedStream for T {}

/// Zero-cycle bridge implemented by `crates/cinderdesk` sharing the live `SignalState`
/// and `RelayState` instances with `cinder-api`'s `/ws/id` and `/ws/relay` endpoints.
pub trait WsTransportBridge: Send + Sync + 'static {
    fn handle_ws_signal<'a>(
        &'a self,
        stream: Box<dyn WsBoxedStream>,
        ctx: WsSignalSessionContext,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>>;

    fn handle_ws_relay<'a>(
        &'a self,
        stream: Box<dyn WsBoxedStream>,
        ctx: WsRelaySessionContext,
        frame_limit: WsFrameLimitSwitch,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'a>>;
}
