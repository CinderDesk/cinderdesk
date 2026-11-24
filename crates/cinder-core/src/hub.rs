use crate::ids::{AttemptId, SessionId};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::{Notify, broadcast};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEFAULT_EVENT_BUS_CAPACITY: usize = 4096;
const DEFAULT_AUTHZ_BUS_CAPACITY: usize = 512;
const MAX_RECENT_COMPLETED_SESSIONS: usize = 1024;

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4 so cross-socket
/// lookups match regardless of dual-stack listener representation.
#[must_use]
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) if !v6.ip().is_loopback() => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        _ => addr,
    }
}

/// Immutable identity binding a specific device row to a public `peer_id` generation.
/// Changes whenever a device row is recreated (`device_id` changes) or an existing row
/// is renamed to a different `peer_id` (`binding_version` increments).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerBinding {
    pub device_id: String,
    pub binding_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyPresence {
    pub peer_id: String,
    pub binding: Option<PeerBinding>,
    pub last_ip: String,
    pub last_seen_utc: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct PeerPresence {
    pub peer_id: String,
    pub binding: Option<PeerBinding>,
    pub socket_addr: SocketAddr,
    pub via_tcp: bool,
    pub online: bool,
    pub last_seen_mono: Instant,
    pub last_seen_utc: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPresenceView {
    pub peer_id: String,
    #[serde(skip)]
    pub binding: Option<PeerBinding>,
    pub last_ip: String,
    pub online: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_utc: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceSnapshot {
    pub boot_id: String,
    pub snapshot_seq: u64,
    pub items: Vec<PeerPresenceView>,
}

/// Real-time authorization and ownership invalidation events consumed by live SSE streams (M2-01).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthzEvent {
    UserChanged {
        user_id: String,
        token_version: i64,
        is_active: bool,
        role: String,
    },
    DeviceOwnershipChanged {
        peer_id: String,
        prev_owner_user_id: Option<String>,
        next_owner_user_id: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuntimeEvent {
    PeerOnline {
        peer_id: String,
        #[serde(default)]
        binding: Option<PeerBinding>,
        last_ip: String,
        #[serde(with = "time::serde::rfc3339")]
        observed_at: OffsetDateTime,
    },
    PeerOffline {
        peer_id: String,
        #[serde(default)]
        binding: Option<PeerBinding>,
        #[serde(with = "time::serde::rfc3339")]
        observed_at: OffsetDateTime,
    },
    SessionOpened {
        session_id: SessionId,
        attempt_id: AttemptId,
        relay_uuid: String,
        source_peer_id: Option<String>,
        source_remote_addr: SocketAddr,
        target_peer_id: String,
        can_kick: bool,
        #[serde(with = "time::serde::rfc3339")]
        started_at: OffsetDateTime,
    },
    SessionClosed {
        session_id: SessionId,
        attempt_id: AttemptId,
        relay_uuid: String,
        source_peer_id: Option<String>,
        source_remote_addr: SocketAddr,
        target_peer_id: String,
        bytes_tx: u64,
        bytes_rx: u64,
        kicked: bool,
        #[serde(with = "time::serde::rfc3339")]
        closed_at: OffsetDateTime,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencedEvent {
    pub seq: u64,
    pub event: RuntimeEvent,
}

pub const MAX_INTENT_CORRELATION_ITEMS: usize = 32;
const MAX_QUARANTINE_CORRELATION_ITEMS: usize = MAX_INTENT_CORRELATION_ITEMS * 4;

/// Transactional delta token returned by [`RuntimeHub::record_outbound_punch_hole`] so failed
/// local enqueueing rolls back strictly this attempt's increment and flags without disturbing
/// earlier successful sends on the same intent (S2).
#[derive(Debug, Clone, Copy)]
pub struct OutboundPunchToken {
    pub has_webrtc_offer: bool,
}

/// Transactional delta token returned by [`RuntimeHub::record_outbound_relay_request`] so failed
/// local enqueueing removes strictly a newly inserted `relay_uuid` and counter increment (S2).
#[derive(Debug, Clone)]
pub struct OutboundRelayToken {
    pub inserted_uuid: Option<String>,
}

/// Transactional delta token returned by [`RuntimeHub::record_outbound_ice_session_key`].
#[derive(Debug, Clone)]
pub struct OutboundIceToken {
    pub inserted_session_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingConnectionIntent {
    /// Monotonic hub-assigned intent generation (`>= 1`) used for atomic CAS updates,
    /// expiry removal, pre-ticket/pre-delivery validation, and handover isolation.
    pub intent_gen: u64,
    pub attempt_id: AttemptId,
    pub controller_addr: SocketAddr,
    /// Monotonic server-assigned TCP connection instance ID (`Some(id)` for TCP signaling
    /// connections, `None` for stateless UDP). Ensures reverse replies and disconnect cleanup
    /// can never cross over or delete a newly installed TCP connection sharing `controller_addr`.
    pub controller_conn_id: Option<u64>,
    pub source_peer_id: Option<String>,
    pub target_peer_id: String,
    pub target_binding: Option<PeerBinding>,
    /// Host Ed25519/Curve25519 public key locked when this negotiation started (#1-A).
    pub target_pk: Vec<u8>,
    /// Set once a mid-negotiation peer_id binding or public-key change is detected so
    /// subsequent requests on the same controller socket remain blocked instead of rebinding
    /// to a different device or key (#1-A).
    pub terminated: bool,
    pub created_at: Instant,
    pub expires_at: Instant,
    /// Whether this intent has successfully forwarded at least one `PunchHole` / `FetchLocalAddr`.
    pub ever_sent_punch_hole: bool,
    /// Total accepted outbound `PunchHole` / `FetchLocalAddr` sends (separate from unanswered count
    /// so duplicate late replies after an earlier pre-handover answer still build an ambiguity window).
    pub sent_punch_count: u32,
    /// Number of currently unanswered outbound `PunchHole` / `FetchLocalAddr` requests.
    pub outstanding_punch_replies: u32,
    /// Whether this intent has successfully forwarded at least one `RequestRelay`.
    pub ever_sent_relay_request: bool,
    /// Total accepted outbound `RequestRelay` sends.
    pub sent_relay_count: u32,
    /// Number of currently unanswered outbound `RequestRelay` requests.
    pub outstanding_relay_replies: u32,
    /// Controller-initiated `RequestRelay.uuid` values bound to this intent.
    pub relay_uuids: Vec<String>,
    /// Controller-initiated `IceCandidate.session_key` values bound to this intent.
    pub ice_session_keys: Vec<String>,
    /// Whether this intent has forwarded at least one WebRTC SDP offer.
    pub has_webrtc_offer: bool,
    /// Total accepted outbound WebRTC SDP offers on this intent (enables exact S2 rollback).
    pub webrtc_offer_count: u32,
}

/// Classification of a reverse host -> controller signaling frame for protocol-level
/// disambiguation and same-address handover quarantine checks.
#[derive(Debug, Clone, Copy)]
pub enum ReverseReplyKind<'a> {
    PunchHoleOrLocalAddr { has_host_id: bool },
    RelayResponse { uuid: &'a str, has_host_id: bool },
    IceCandidate { session_key: &'a str },
}

/// Atomic outcome of validating a reverse reply against the current intent & handover quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverseReplyAction {
    Accept,
    DropInvalid,
    DropQuarantined,
    DropProtocolMismatch,
}

/// Request parameters for atomically creating or refreshing a controller negotiation intent.
#[derive(Debug, Clone)]
pub struct IntentUpsertRequest {
    pub attempt_id: AttemptId,
    pub controller_addr: SocketAddr,
    pub controller_conn_id: Option<u64>,
    pub source_peer_id: Option<String>,
    pub target_peer_id: String,
    pub target_binding: Option<PeerBinding>,
    pub target_pk: Vec<u8>,
    pub now: Instant,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
struct HandoverQuarantine {
    expires_at: Instant,
    /// Active ambiguity window during which unidentifiable `PunchHoleSent`, `LocalAddr`, or
    /// Path-2 fresh-UUID `RelayResponse` frames cannot be reliably distinguished between the
    /// superseded negotiation and a new same-address/same-target negotiation.
    /// Conservatively drops ALL unidentifiable punch/Path-2 replies until this instant expires
    /// (never assumes FIFO arrival order or guesses via counter decrements).
    ambiguous_punch_until: Option<Instant>,
    /// Active ambiguity window during which empty-UUID `RelayResponse` frames cannot be
    /// reliably distinguished between a superseded `RequestRelay` and a new one.
    ambiguous_empty_relay_until: Option<Instant>,
    superseded_relay_uuids: Vec<String>,
    superseded_ice_session_keys: Vec<String>,
    superseded_had_webrtc: bool,
}

impl HandoverQuarantine {
    fn prune_windows(&mut self, now: Instant) {
        if self.ambiguous_punch_until.is_some_and(|t| t <= now) {
            self.ambiguous_punch_until = None;
        }
        if self.ambiguous_empty_relay_until.is_some_and(|t| t <= now) {
            self.ambiguous_empty_relay_until = None;
        }
    }

    fn is_empty(&self, now: Instant) -> bool {
        self.ambiguous_punch_until.is_none_or(|t| t <= now)
            && self.ambiguous_empty_relay_until.is_none_or(|t| t <= now)
            && self.superseded_relay_uuids.is_empty()
            && self.superseded_ice_session_keys.is_empty()
            && !self.superseded_had_webrtc
    }

    fn merge_from_intent(&mut self, intent: &PendingConnectionIntent) {
        if intent.expires_at > self.expires_at {
            self.expires_at = intent.expires_at;
        }
        // S1: Build ambiguity window whenever the superseded intent EVER forwarded an
        // unidentifiable PunchHole/FetchLocalAddr or RequestRelay — even if its first reply
        // already arrived before handover and reduced `outstanding_*` to 0 — so late duplicate
        // replies cannot enter a new negotiation sharing `controller_addr`.
        if intent.ever_sent_punch_hole || intent.outstanding_punch_replies > 0 {
            self.ambiguous_punch_until = Some(
                self.ambiguous_punch_until
                    .map_or(intent.expires_at, |cur| cur.max(intent.expires_at)),
            );
        }
        if intent.ever_sent_relay_request
            || intent.outstanding_relay_replies > 0
            || !intent.relay_uuids.is_empty()
        {
            self.ambiguous_empty_relay_until = Some(
                self.ambiguous_empty_relay_until
                    .map_or(intent.expires_at, |cur| cur.max(intent.expires_at)),
            );
        }
        for uuid in &intent.relay_uuids {
            if !self.superseded_relay_uuids.contains(uuid)
                && self.superseded_relay_uuids.len() < MAX_QUARANTINE_CORRELATION_ITEMS
            {
                self.superseded_relay_uuids.push(uuid.clone());
            }
        }
        for key in &intent.ice_session_keys {
            if !self.superseded_ice_session_keys.contains(key)
                && self.superseded_ice_session_keys.len() < MAX_QUARANTINE_CORRELATION_ITEMS
            {
                self.superseded_ice_session_keys.push(key.clone());
            }
        }
        if intent.has_webrtc_offer || !intent.ice_session_keys.is_empty() {
            self.superseded_had_webrtc = true;
        }
    }
}

#[derive(Debug, Default)]
struct ControllerAddrState {
    active_tcp_conn_id: Option<u64>,
    high_water_tcp_conn_id: u64,
    intent: Option<PendingConnectionIntent>,
    quarantines: HashMap<String, HandoverQuarantine>,
}

impl ControllerAddrState {
    fn prune_expired(&mut self, now: Instant) {
        if let Some(intent) = &self.intent
            && intent.expires_at <= now
        {
            self.intent = None;
        }
        self.quarantines.retain(|_, q| {
            q.prune_windows(now);
            q.expires_at > now && !q.is_empty(now)
        });
    }

    fn quarantine_intent(&mut self, intent: &PendingConnectionIntent, now: Instant) {
        if intent.expires_at <= now {
            return;
        }
        if !intent.ever_sent_punch_hole
            && !intent.ever_sent_relay_request
            && intent.outstanding_punch_replies == 0
            && intent.outstanding_relay_replies == 0
            && intent.relay_uuids.is_empty()
            && intent.ice_session_keys.is_empty()
            && !intent.has_webrtc_offer
        {
            return;
        }
        let entry = self
            .quarantines
            .entry(intent.target_peer_id.clone())
            .or_insert_with(|| HandoverQuarantine {
                expires_at: intent.expires_at,
                ambiguous_punch_until: None,
                ambiguous_empty_relay_until: None,
                superseded_relay_uuids: Vec::new(),
                superseded_ice_session_keys: Vec::new(),
                superseded_had_webrtc: false,
            });
        entry.merge_from_intent(intent);
    }

    fn is_reclaimable(&self) -> bool {
        self.active_tcp_conn_id.is_none() && self.intent.is_none() && self.quarantines.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct RelayTicket {
    pub relay_uuid: String,
    pub attempt_id: AttemptId,
    pub source_peer_id: Option<String>,
    pub source_remote_addr: SocketAddr,
    pub target_peer_id: String,
    pub created_at: Instant,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
struct RelayTicketEntry {
    ticket: RelayTicket,
    claimed_legs: u8,
}

#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub session_id: SessionId,
    pub attempt_id: AttemptId,
    pub relay_uuid: String,
    pub source_peer_id: Option<String>,
    pub source_remote_addr: SocketAddr,
    pub target_peer_id: String,
    pub started_at: OffsetDateTime,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
    pub cancel: CancellationToken,
    pub kicked: Arc<AtomicBool>,
    pub can_kick: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedSession {
    pub session_id: SessionId,
    pub attempt_id: AttemptId,
    pub relay_uuid: String,
    pub source_peer_id: Option<String>,
    pub source_remote_addr: SocketAddr,
    pub target_peer_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub closed_at: OffsetDateTime,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub kicked: bool,
}

#[derive(Debug, Default)]
struct LinearizedState {
    seq: u64,
    writes_frozen: bool,
    online_count: usize,
    peers: HashMap<String, PeerPresence>,
    dirty_peers: HashMap<(String, Option<PeerBinding>), DirtyPresence>,
}

/// Shared in-process hub connecting `cinder-signal`, `cinder-relay`, and (from M2) `cinder-api`.
pub struct RuntimeHub {
    boot_id: String,
    state: RwLock<LinearizedState>,
    events_tx: broadcast::Sender<SequencedEvent>,
    authz_tx: broadcast::Sender<AuthzEvent>,
    next_intent_gen: AtomicU64,
    controller_states: DashMap<SocketAddr, ControllerAddrState>,
    relay_tickets: DashMap<String, RelayTicketEntry>,
    ticket_waiters: DashMap<String, Arc<Notify>>,
    active_sessions: DashMap<SessionId, ActiveSession>,
    completed_sessions: RwLock<VecDeque<CompletedSession>>,
    pending_audits: RwLock<VecDeque<CompletedSession>>,
    audit_notify: Arc<Notify>,
}

impl std::fmt::Debug for RuntimeHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeHub")
            .field("boot_id", &self.boot_id)
            .field("active_sessions", &self.active_sessions.len())
            .field("relay_tickets", &self.relay_tickets.len())
            .field("controller_states", &self.controller_states.len())
            .finish()
    }
}

impl Default for RuntimeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeHub {
    #[must_use]
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(DEFAULT_EVENT_BUS_CAPACITY);
        let (authz_tx, _) = broadcast::channel(DEFAULT_AUTHZ_BUS_CAPACITY);
        Self {
            boot_id: Uuid::now_v7().to_string(),
            state: RwLock::new(LinearizedState::default()),
            events_tx,
            authz_tx,
            next_intent_gen: AtomicU64::new(1),
            controller_states: DashMap::new(),
            relay_tickets: DashMap::new(),
            ticket_waiters: DashMap::new(),
            active_sessions: DashMap::new(),
            completed_sessions: RwLock::new(VecDeque::new()),
            pending_audits: RwLock::new(VecDeque::new()),
            audit_notify: Arc::new(Notify::new()),
        }
    }

    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SequencedEvent> {
        self.events_tx.subscribe()
    }

    #[must_use]
    pub fn subscribe_authz(&self) -> broadcast::Receiver<AuthzEvent> {
        self.authz_tx.subscribe()
    }

    pub fn emit_authz(&self, event: AuthzEvent) {
        let _ = self.authz_tx.send(event);
    }

    /// Freezes all further presence mutations under the linearized hub write lock.
    /// Called immediately before Phase B final persistence drain so no late in-flight
    /// signaling task can enqueue dirty presence records after final drain begins.
    pub fn freeze_presence_writes(&self) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.writes_frozen = true;
    }

    #[must_use]
    pub fn is_presence_writes_frozen(&self) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.writes_frozen
    }

    /// Atomically updates peer presence with its immutable `(device_id, binding_version)`,
    /// assigns the next monotonic `seq`, and publishes on `EventBus` under the same write lock.
    /// Returns `None` without mutating state if presence writes have been frozen for shutdown.
    pub fn try_record_peer_seen_bound(
        &self,
        peer_id: &str,
        binding: Option<PeerBinding>,
        socket_addr: SocketAddr,
        via_tcp: bool,
    ) -> Option<u64> {
        let now_mono = Instant::now();
        let now_utc = OffsetDateTime::now_utc();
        let norm_addr = normalize_socket_addr(socket_addr);
        let ip_str = norm_addr.ip().to_string();
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if guard.writes_frozen {
            return None;
        }
        let (was_online, was_online_same_binding) =
            guard.peers.get(peer_id).map_or((false, false), |p| {
                (p.online, p.online && p.binding == binding)
            });
        guard.peers.insert(
            peer_id.to_owned(),
            PeerPresence {
                peer_id: peer_id.to_owned(),
                binding: binding.clone(),
                socket_addr: norm_addr,
                via_tcp,
                online: true,
                last_seen_mono: now_mono,
                last_seen_utc: now_utc,
            },
        );
        if !was_online {
            guard.online_count = guard.online_count.saturating_add(1);
        }
        guard.dirty_peers.insert(
            (peer_id.to_owned(), binding.clone()),
            DirtyPresence {
                peer_id: peer_id.to_owned(),
                binding: binding.clone(),
                last_ip: ip_str.clone(),
                last_seen_utc: now_utc,
            },
        );
        if !was_online_same_binding {
            guard.seq = guard.seq.saturating_add(1);
            let seq = guard.seq;
            metrics::gauge!("cinder_peers_online").set(guard.online_count as f64);
            let _ = self.events_tx.send(SequencedEvent {
                seq,
                event: RuntimeEvent::PeerOnline {
                    peer_id: peer_id.to_owned(),
                    binding,
                    last_ip: ip_str,
                    observed_at: now_utc,
                },
            });
            Some(seq)
        } else {
            Some(guard.seq)
        }
    }

    /// Atomically refreshes an already-online TCP presence entry ONLY IF it is still
    /// currently tracked as TCP (`via_tcp == true`) at the exact same `socket_addr` and
    /// `PeerBinding` (#1-B). Prevents a late TCP heartbeat from overwriting a newer UDP
    /// registration or newer TCP connection for the same device binding.
    pub fn try_refresh_tcp_heartbeat_bound(
        &self,
        peer_id: &str,
        expected_binding: Option<&PeerBinding>,
        socket_addr: SocketAddr,
    ) -> Option<u64> {
        let now_mono = Instant::now();
        let now_utc = OffsetDateTime::now_utc();
        let norm_addr = normalize_socket_addr(socket_addr);
        let ip_str = norm_addr.ip().to_string();
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if guard.writes_frozen {
            return None;
        }
        let entry = guard.peers.get_mut(peer_id)?;
        if !entry.online
            || !entry.via_tcp
            || entry.socket_addr != norm_addr
            || (expected_binding.is_some() && entry.binding.as_ref() != expected_binding)
        {
            return None;
        }
        entry.last_seen_mono = now_mono;
        entry.last_seen_utc = now_utc;
        let binding = entry.binding.clone();
        guard.dirty_peers.insert(
            (peer_id.to_owned(), binding.clone()),
            DirtyPresence {
                peer_id: peer_id.to_owned(),
                binding,
                last_ip: ip_str,
                last_seen_utc: now_utc,
            },
        );
        Some(guard.seq)
    }

    pub fn record_peer_seen_bound(
        &self,
        peer_id: &str,
        binding: Option<PeerBinding>,
        socket_addr: SocketAddr,
        via_tcp: bool,
    ) -> u64 {
        self.try_record_peer_seen_bound(peer_id, binding, socket_addr, via_tcp)
            .unwrap_or_else(|| {
                let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
                guard.seq
            })
    }

    /// Atomically updates peer presence, assigns the next monotonic `seq`, and publishes
    /// the event on `EventBus` under the same write lock so `presence_snapshot()` has a
    /// strict linearization point with event delivery.
    pub fn record_peer_seen(&self, peer_id: &str, socket_addr: SocketAddr, via_tcp: bool) -> u64 {
        self.record_peer_seen_bound(peer_id, None, socket_addr, via_tcp)
    }

    pub fn mark_peer_offline(&self, peer_id: &str) -> u64 {
        self.mark_peer_offline_bound(peer_id, None, false, None)
    }

    /// Marks `peer_id` offline only if its current in-memory presence still belongs to
    /// `expected_binding` (when supplied), matches `expected_socket_addr` (when supplied),
    /// and, if `require_via_tcp` is set, is currently tracked as TCP-connected. Prevents a
    /// superseded or overlapping TCP session from marking a newer TCP/UDP connection or
    /// reassigned device binding offline (#1, #1-B).
    pub fn mark_peer_offline_bound(
        &self,
        peer_id: &str,
        expected_binding: Option<&PeerBinding>,
        require_via_tcp: bool,
        expected_socket_addr: Option<SocketAddr>,
    ) -> u64 {
        let norm_expected_addr = expected_socket_addr.map(normalize_socket_addr);
        let now_utc = OffsetDateTime::now_utc();
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.peers.get_mut(peer_id)
            && entry.online
            && (!require_via_tcp || entry.via_tcp)
            && (expected_binding.is_none() || entry.binding.as_ref() == expected_binding)
            && norm_expected_addr.is_none_or(|addr| entry.socket_addr == addr)
        {
            entry.online = false;
            let binding = entry.binding.clone();
            guard.online_count = guard.online_count.saturating_sub(1);
            guard.seq = guard.seq.saturating_add(1);
            let seq = guard.seq;
            metrics::gauge!("cinder_peers_online").set(guard.online_count as f64);
            let _ = self.events_tx.send(SequencedEvent {
                seq,
                event: RuntimeEvent::PeerOffline {
                    peer_id: peer_id.to_owned(),
                    binding,
                    observed_at: now_utc,
                },
            });
            return seq;
        }
        guard.seq
    }

    #[must_use]
    pub fn get_peer_presence(&self, peer_id: &str) -> Option<PeerPresence> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.peers.get(peer_id).cloned()
    }

    #[must_use]
    pub fn is_peer_online(&self, peer_id: &str, ttl: Duration) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .peers
            .get(peer_id)
            .is_some_and(|p| p.online && p.last_seen_mono.elapsed() < ttl)
    }

    /// Advances the presence state machine for any peers whose heartbeat TTL has elapsed:
    /// atomically flips `online = false`, increments monotonic `seq`, and emits `PeerOffline`
    /// under the same write lock so live SSE subscribers and `presence_snapshot()` agree (M2-04).
    pub fn expire_stale_peers(&self, ttl: Duration) -> usize {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        self.expire_stale_peers_locked(&mut guard, ttl)
    }

    fn expire_stale_peers_locked(&self, guard: &mut LinearizedState, ttl: Duration) -> usize {
        let now_mono = Instant::now();
        let now_utc = OffsetDateTime::now_utc();
        let mut expired: Vec<(String, Option<PeerBinding>)> = Vec::new();
        for (peer_id, entry) in &mut guard.peers {
            if entry.online && now_mono.saturating_duration_since(entry.last_seen_mono) >= ttl {
                entry.online = false;
                expired.push((peer_id.clone(), entry.binding.clone()));
            }
        }
        for (peer_id, binding) in &expired {
            guard.seq = guard.seq.saturating_add(1);
            let seq = guard.seq;
            let _ = self.events_tx.send(SequencedEvent {
                seq,
                event: RuntimeEvent::PeerOffline {
                    peer_id: peer_id.clone(),
                    binding: binding.clone(),
                    observed_at: now_utc,
                },
            });
        }
        if !expired.is_empty() {
            guard.online_count = guard.online_count.saturating_sub(expired.len());
            metrics::gauge!("cinder_peers_online").set(guard.online_count as f64);
        }
        expired.len()
    }

    /// Returns the incrementally maintained count of currently online peers in O(1).
    #[must_use]
    pub fn online_count(&self) -> usize {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.online_count
    }

    #[must_use]
    pub fn presence_snapshot(&self, ttl: Duration) -> PresenceSnapshot {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let _ = self.expire_stale_peers_locked(&mut guard, ttl);
        let items = guard
            .peers
            .values()
            .map(|p| PeerPresenceView {
                peer_id: p.peer_id.clone(),
                binding: p.binding.clone(),
                last_ip: p.socket_addr.ip().to_string(),
                online: p.online,
                last_seen_utc: p.last_seen_utc,
            })
            .collect();
        PresenceSnapshot {
            boot_id: self.boot_id.clone(),
            snapshot_seq: guard.seq,
            items,
        }
    }

    /// Atomically installs `conn_id` as the active TCP owner for `controller_addr` (monotonic CAS)
    /// and transfers any unexpired unanswered negotiation state from a superseded connection into
    /// the per-target handover quarantine before clearing the stale intent.
    pub fn on_tcp_session_registered(&self, controller_addr: SocketAddr, conn_id: u64) -> bool {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut entry = self.controller_states.entry(key).or_default();
        entry.prune_expired(now);
        if conn_id <= entry.high_water_tcp_conn_id {
            return false;
        }
        entry.high_water_tcp_conn_id = conn_id;
        entry.active_tcp_conn_id = Some(conn_id);
        // Quarantine ANY unexpired superseded intent on this address, covering both
        // TCP -> TCP takeover (old < conn_id) AND UDP -> TCP takeover (controller_conn_id == None).
        if entry
            .intent
            .as_ref()
            .is_some_and(|i| i.controller_conn_id.is_none_or(|old| old < conn_id))
            && let Some(old_intent) = entry.intent.take()
        {
            entry.quarantine_intent(&old_intent, now);
        }
        true
    }

    /// Atomically releases `conn_id` ownership and removes its intent ONLY IF `conn_id` is still
    /// the owner. Unanswered outbound state on an unexpired exiting intent is quarantined so an
    /// immediate port reuse on the same `SocketAddr` cannot inherit stale replies.
    pub fn on_tcp_session_unregistered(&self, controller_addr: SocketAddr, conn_id: u64) -> bool {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_states.entry(key) else {
            return false;
        };
        let state = occ.get_mut();
        state.prune_expired(now);
        if state.active_tcp_conn_id == Some(conn_id) {
            state.active_tcp_conn_id = None;
        }
        let mut removed_intent = false;
        if state
            .intent
            .as_ref()
            .is_some_and(|i| i.controller_conn_id == Some(conn_id))
            && let Some(old_intent) = state.intent.take()
        {
            state.quarantine_intent(&old_intent, now);
            removed_intent = true;
        }
        if state.is_reclaimable() {
            occ.remove();
        }
        removed_intent
    }

    /// Atomically creates or refreshes a `PendingConnectionIntent` under the single per-address
    /// ownership lock.
    ///
    /// - For TCP (`controller_conn_id = Some(cid)`), refuses to write or refresh if `cid` is no
    ///   longer the active TCP owner of `controller_addr` (e.g. superseded during an async DB read).
    /// - For UDP (`controller_conn_id = None`), never overwrites an active unexpired TCP intent.
    /// - Enforces identity pinning: if an active intent for the same owner disagrees on target,
    ///   binding, or public key, marks it terminated in-place and returns `None`.
    pub fn upsert_intent_checked(
        &self,
        mut req: IntentUpsertRequest,
    ) -> Option<PendingConnectionIntent> {
        req.controller_addr = normalize_socket_addr(req.controller_addr);
        let key = req.controller_addr;
        let mut entry = self.controller_states.entry(key).or_default();
        entry.prune_expired(req.now);

        if let Some(conn_id) = req.controller_conn_id {
            if entry.active_tcp_conn_id != Some(conn_id) {
                return None;
            }
            if let Some(existing) = entry.intent.as_mut()
                && existing.controller_conn_id == Some(conn_id)
            {
                let violation = existing.terminated
                    || existing.target_peer_id != req.target_peer_id
                    || (existing.target_binding.is_some()
                        && req.target_binding != existing.target_binding)
                    || existing.target_pk != req.target_pk;
                if violation {
                    existing.terminated = true;
                    existing.expires_at = req.expires_at;
                    return None;
                }
                existing.expires_at = req.expires_at;
                return Some(existing.clone());
            }
            // Defensive: if any prior non-matching intent (e.g. a UDP intent) is still present,
            // quarantine its unanswered outbound state before installing the fresh TCP intent.
            if let Some(old_intent) = entry.intent.take() {
                entry.quarantine_intent(&old_intent, req.now);
            }
            let intent_gen = self.next_intent_gen.fetch_add(1, Ordering::Relaxed);
            let fresh = PendingConnectionIntent {
                intent_gen,
                attempt_id: req.attempt_id,
                controller_addr: key,
                controller_conn_id: Some(conn_id),
                source_peer_id: req.source_peer_id,
                target_peer_id: req.target_peer_id,
                target_binding: req.target_binding,
                target_pk: req.target_pk,
                terminated: false,
                created_at: req.now,
                expires_at: req.expires_at,
                ever_sent_punch_hole: false,
                sent_punch_count: 0,
                outstanding_punch_replies: 0,
                ever_sent_relay_request: false,
                sent_relay_count: 0,
                outstanding_relay_replies: 0,
                relay_uuids: Vec::new(),
                ice_session_keys: Vec::new(),
                has_webrtc_offer: false,
                webrtc_offer_count: 0,
            };
            entry.intent = Some(fresh.clone());
            return Some(fresh);
        }

        // Stateless UDP path
        if let Some(existing) = entry.intent.as_mut() {
            if existing.controller_conn_id.is_some() {
                return None;
            }
            if existing.target_peer_id == req.target_peer_id {
                let violation = existing.terminated
                    || (existing.target_binding.is_some()
                        && req.target_binding != existing.target_binding)
                    || existing.target_pk != req.target_pk;
                if violation {
                    existing.terminated = true;
                    existing.expires_at = req.expires_at;
                    return None;
                }
                existing.expires_at = req.expires_at;
                return Some(existing.clone());
            }
        }
        if let Some(old_udp) = entry.intent.take() {
            entry.quarantine_intent(&old_udp, req.now);
        }
        let intent_gen = self.next_intent_gen.fetch_add(1, Ordering::Relaxed);
        let fresh = PendingConnectionIntent {
            intent_gen,
            attempt_id: req.attempt_id,
            controller_addr: key,
            controller_conn_id: None,
            source_peer_id: req.source_peer_id,
            target_peer_id: req.target_peer_id,
            target_binding: req.target_binding,
            target_pk: req.target_pk,
            terminated: false,
            created_at: req.now,
            expires_at: req.expires_at,
            ever_sent_punch_hole: false,
            sent_punch_count: 0,
            outstanding_punch_replies: 0,
            ever_sent_relay_request: false,
            sent_relay_count: 0,
            outstanding_relay_replies: 0,
            relay_uuids: Vec::new(),
            ice_session_keys: Vec::new(),
            has_webrtc_offer: false,
            webrtc_offer_count: 0,
        };
        entry.intent = Some(fresh.clone());
        Some(fresh)
    }

    /// Atomically looks up an unexpired intent for `controller_addr` (optionally filtered by
    /// `expected_target`). Expired entries are pruned strictly inside the per-address entry lock
    /// so expiry cleanup can never delete a concurrently installed newer intent.
    #[must_use]
    pub fn match_intent(
        &self,
        controller_addr: SocketAddr,
        expected_target: Option<&str>,
    ) -> Option<PendingConnectionIntent> {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_states.entry(key) else {
            return None;
        };
        let state = occ.get_mut();
        state.prune_expired(now);
        let found = state.intent.as_ref().and_then(|intent| {
            if let Some(target) = expected_target
                && !target.is_empty()
                && intent.target_peer_id != target
            {
                return None;
            }
            Some(intent.clone())
        });
        if state.is_reclaimable() {
            occ.remove();
        }
        found
    }

    /// Checks atomically whether `(expected_conn_id, expected_gen)` is still the active,
    /// non-terminated, unexpired intent on `controller_addr` (and for TCP intents, that
    /// `expected_conn_id` is still the active TCP owner).
    #[must_use]
    pub fn is_intent_current(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
    ) -> bool {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Some(state) = self.controller_states.get(&key) else {
            return false;
        };
        if let Some(cid) = expected_conn_id
            && state.active_tcp_conn_id != Some(cid)
        {
            return false;
        }
        state.intent.as_ref().is_some_and(|i| {
            !i.terminated
                && i.expires_at > now
                && i.intent_gen == expected_gen
                && i.controller_conn_id == expected_conn_id
        })
    }

    /// Marks the pending intent for `controller_addr` as terminated ONLY IF it belongs to
    /// `expected_conn_id` (and for TCP, only if `expected_conn_id` is still the active owner).
    pub fn terminate_intent_if_conn(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        new_expires_at: Instant,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_states.get_mut(&key) {
            if let Some(cid) = expected_conn_id
                && state.active_tcp_conn_id != Some(cid)
            {
                return;
            }
            if let Some(intent) = state.intent.as_mut()
                && intent.controller_conn_id == expected_conn_id
            {
                intent.terminated = true;
                intent.expires_at = new_expires_at;
            }
        }
    }

    /// Records an outbound `PunchHole` / `FetchLocalAddr` on `(expected_conn_id, expected_gen)`.
    /// Returns a transactional [`OutboundPunchToken`] on success, or `None` if the intent was
    /// terminated, expired, or superseded.
    pub fn record_outbound_punch_hole(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        has_webrtc_offer: bool,
    ) -> Option<OutboundPunchToken> {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut state = self.controller_states.get_mut(&key)?;
        if let Some(cid) = expected_conn_id
            && state.active_tcp_conn_id != Some(cid)
        {
            return None;
        }
        let intent = state.intent.as_mut()?;
        if intent.terminated
            || intent.expires_at <= now
            || intent.intent_gen != expected_gen
            || intent.controller_conn_id != expected_conn_id
        {
            return None;
        }
        intent.sent_punch_count = intent.sent_punch_count.saturating_add(1);
        intent.ever_sent_punch_hole = true;
        intent.outstanding_punch_replies = intent.outstanding_punch_replies.saturating_add(1);
        if has_webrtc_offer {
            intent.webrtc_offer_count = intent.webrtc_offer_count.saturating_add(1);
            intent.has_webrtc_offer = true;
        }
        Some(OutboundPunchToken { has_webrtc_offer })
    }

    pub fn rollback_outbound_punch_hole(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundPunchToken,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_states.get_mut(&key)
            && let Some(intent) = state.intent.as_mut()
            && intent.intent_gen == expected_gen
            && intent.controller_conn_id == expected_conn_id
        {
            intent.sent_punch_count = intent.sent_punch_count.saturating_sub(1);
            intent.ever_sent_punch_hole = intent.sent_punch_count > 0;
            intent.outstanding_punch_replies = intent.outstanding_punch_replies.saturating_sub(1);
            if token.has_webrtc_offer {
                intent.webrtc_offer_count = intent.webrtc_offer_count.saturating_sub(1);
                intent.has_webrtc_offer = intent.webrtc_offer_count > 0;
            }
        }
    }

    /// Records an outbound controller-initiated `RequestRelay` on `(expected_conn_id, expected_gen)`.
    /// Returns a transactional [`OutboundRelayToken`] on success, or `None` if the intent was
    /// terminated, expired, superseded, OR if the correlation table reached
    /// [`MAX_INTENT_CORRELATION_ITEMS`] (S2: fail closed BEFORE minting a ticket or forwarding).
    pub fn record_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        relay_uuid: &str,
    ) -> Option<OutboundRelayToken> {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut state = self.controller_states.get_mut(&key)?;
        if let Some(cid) = expected_conn_id
            && state.active_tcp_conn_id != Some(cid)
        {
            return None;
        }
        let intent = state.intent.as_mut()?;
        if intent.terminated
            || intent.expires_at <= now
            || intent.intent_gen != expected_gen
            || intent.controller_conn_id != expected_conn_id
        {
            return None;
        }
        let mut inserted_uuid = None;
        if !relay_uuid.is_empty() && !intent.relay_uuids.iter().any(|u| u == relay_uuid) {
            if intent.relay_uuids.len() >= MAX_INTENT_CORRELATION_ITEMS {
                return None;
            }
            let owned = relay_uuid.to_owned();
            intent.relay_uuids.push(owned.clone());
            inserted_uuid = Some(owned);
        }
        intent.sent_relay_count = intent.sent_relay_count.saturating_add(1);
        intent.ever_sent_relay_request = true;
        intent.outstanding_relay_replies = intent.outstanding_relay_replies.saturating_add(1);
        Some(OutboundRelayToken { inserted_uuid })
    }

    pub fn rollback_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundRelayToken,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_states.get_mut(&key)
            && let Some(intent) = state.intent.as_mut()
            && intent.intent_gen == expected_gen
            && intent.controller_conn_id == expected_conn_id
        {
            intent.sent_relay_count = intent.sent_relay_count.saturating_sub(1);
            intent.ever_sent_relay_request = intent.sent_relay_count > 0;
            intent.outstanding_relay_replies = intent.outstanding_relay_replies.saturating_sub(1);
            if let Some(uuid) = token.inserted_uuid
                && let Some(pos) = intent.relay_uuids.iter().position(|u| u == &uuid)
            {
                intent.relay_uuids.remove(pos);
            }
        }
    }

    /// Records a controller -> host `IceCandidate.session_key` on `(expected_conn_id, expected_gen)`.
    /// Returns `None` if the intent is inactive or `ice_session_keys` reached capacity (S2).
    pub fn record_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        session_key: &str,
    ) -> Option<OutboundIceToken> {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut state = self.controller_states.get_mut(&key)?;
        if let Some(cid) = expected_conn_id
            && state.active_tcp_conn_id != Some(cid)
        {
            return None;
        }
        let intent = state.intent.as_mut()?;
        if intent.terminated
            || intent.expires_at <= now
            || intent.intent_gen != expected_gen
            || intent.controller_conn_id != expected_conn_id
        {
            return None;
        }
        let mut inserted_session_key = None;
        if !session_key.is_empty() && !intent.ice_session_keys.iter().any(|k| k == session_key) {
            if intent.ice_session_keys.len() >= MAX_INTENT_CORRELATION_ITEMS {
                return None;
            }
            let owned = session_key.to_owned();
            intent.ice_session_keys.push(owned.clone());
            inserted_session_key = Some(owned);
        }
        Some(OutboundIceToken {
            inserted_session_key,
        })
    }

    pub fn rollback_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundIceToken,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_states.get_mut(&key)
            && let Some(intent) = state.intent.as_mut()
            && intent.intent_gen == expected_gen
            && intent.controller_conn_id == expected_conn_id
            && let Some(k) = token.inserted_session_key
            && let Some(pos) = intent.ice_session_keys.iter().position(|item| item == &k)
        {
            intent.ice_session_keys.remove(pos);
        }
    }

    /// Atomically verifies that `(expected_conn_id, expected_gen)` is still the active intent,
    /// checks protocol correlation and same-address handover quarantine, and updates counters.
    pub fn accept_or_quarantine_reverse_reply(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        reply_kind: ReverseReplyKind<'_>,
    ) -> ReverseReplyAction {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_states.entry(key) else {
            return ReverseReplyAction::DropInvalid;
        };
        let state = occ.get_mut();
        state.prune_expired(now);

        if let Some(cid) = expected_conn_id
            && state.active_tcp_conn_id != Some(cid)
        {
            if state.is_reclaimable() {
                occ.remove();
            }
            return ReverseReplyAction::DropInvalid;
        }

        let target_peer_id = match state.intent.as_ref() {
            Some(i)
                if !i.terminated
                    && i.expires_at > now
                    && i.intent_gen == expected_gen
                    && i.controller_conn_id == expected_conn_id =>
            {
                i.target_peer_id.clone()
            }
            _ => {
                if state.is_reclaimable() {
                    occ.remove();
                }
                return ReverseReplyAction::DropInvalid;
            }
        };

        let is_punch_ambiguous = |has_host_id: bool| -> bool {
            if has_host_id {
                state
                    .quarantines
                    .get(&target_peer_id)
                    .is_some_and(|q| q.ambiguous_punch_until.is_some_and(|t| t > now))
            } else {
                // S1: Without `host_id`, any active punch ambiguity window on `controller_addr`
                // makes attribution ambiguous across targets as well as across rounds.
                state
                    .quarantines
                    .values()
                    .any(|q| q.ambiguous_punch_until.is_some_and(|t| t > now))
            }
        };
        let is_empty_relay_ambiguous = |has_host_id: bool| -> bool {
            if has_host_id {
                state
                    .quarantines
                    .get(&target_peer_id)
                    .is_some_and(|q| q.ambiguous_empty_relay_until.is_some_and(|t| t > now))
            } else {
                // S1: Empty-UUID `RelayResponse` without `host_id` cannot identify which target
                // host replied; quarantine address-wide until all superseded relay windows expire.
                state
                    .quarantines
                    .values()
                    .any(|q| q.ambiguous_empty_relay_until.is_some_and(|t| t > now))
            }
        };

        let action = match reply_kind {
            ReverseReplyKind::PunchHoleOrLocalAddr { has_host_id } => {
                if is_punch_ambiguous(has_host_id) {
                    // Conservatively drop ALL unidentifiable PunchHoleSent/LocalAddr frames while
                    // a superseded punch window is still open (never guess arrival order).
                    ReverseReplyAction::DropQuarantined
                } else if let Some(intent) = state.intent.as_mut() {
                    if !intent.ever_sent_punch_hole && intent.ever_sent_relay_request {
                        ReverseReplyAction::DropProtocolMismatch
                    } else {
                        intent.outstanding_punch_replies =
                            intent.outstanding_punch_replies.saturating_sub(1);
                        ReverseReplyAction::Accept
                    }
                } else {
                    ReverseReplyAction::DropInvalid
                }
            }
            ReverseReplyKind::RelayResponse { uuid, has_host_id } => {
                if !uuid.is_empty() {
                    let is_superseded_uuid = state
                        .quarantines
                        .values()
                        .any(|q| q.superseded_relay_uuids.iter().any(|u| u == uuid));
                    if is_superseded_uuid {
                        ReverseReplyAction::DropQuarantined
                    } else if let Some(intent) = state.intent.as_mut()
                        && intent.relay_uuids.iter().any(|u| u == uuid)
                    {
                        // Fast path: controller-initiated RequestRelay UUID unambiguously matches
                        // the current intent even during an ambiguity window.
                        intent.outstanding_relay_replies =
                            intent.outstanding_relay_replies.saturating_sub(1);
                        ReverseReplyAction::Accept
                    } else if is_punch_ambiguous(has_host_id) {
                        // Path 2 host-initiated fresh-UUID relay fallback cannot be distinguished
                        // from a superseded PunchHole during the ambiguity window; never mint a ticket.
                        ReverseReplyAction::DropQuarantined
                    } else if let Some(intent) = state.intent.as_mut() {
                        if !intent.ever_sent_punch_hole && intent.ever_sent_relay_request {
                            ReverseReplyAction::DropProtocolMismatch
                        } else {
                            intent.outstanding_punch_replies =
                                intent.outstanding_punch_replies.saturating_sub(1);
                            ReverseReplyAction::Accept
                        }
                    } else {
                        ReverseReplyAction::DropInvalid
                    }
                } else {
                    // Empty UUID RelayResponse is only valid for Path 1 (controller-initiated RequestRelay).
                    let has_ctrl_relay = state
                        .intent
                        .as_ref()
                        .is_some_and(|i| !i.relay_uuids.is_empty());
                    if !has_ctrl_relay {
                        ReverseReplyAction::DropProtocolMismatch
                    } else if is_empty_relay_ambiguous(has_host_id) {
                        // Conservatively drop ALL unidentifiable empty-UUID RelayResponses until
                        // the superseded RequestRelay ambiguity window expires.
                        ReverseReplyAction::DropQuarantined
                    } else if let Some(intent) = state.intent.as_mut() {
                        intent.outstanding_relay_replies =
                            intent.outstanding_relay_replies.saturating_sub(1);
                        ReverseReplyAction::Accept
                    } else {
                        ReverseReplyAction::DropInvalid
                    }
                }
            }
            ReverseReplyKind::IceCandidate { session_key } => {
                let is_superseded_key = !session_key.is_empty()
                    && state.quarantines.values().any(|q| {
                        q.superseded_ice_session_keys
                            .iter()
                            .any(|k| k == session_key)
                    });
                let any_superseded_webrtc =
                    state.quarantines.values().any(|q| q.superseded_had_webrtc);
                // Reverse IceCandidate omits `host_id`, so empty session_key is checked address-wide.
                let addr_punch_ambiguous = is_punch_ambiguous(false);
                if is_superseded_key {
                    ReverseReplyAction::DropQuarantined
                } else if let Some(intent) = state.intent.as_ref() {
                    if !intent.ice_session_keys.is_empty()
                        && !intent.ice_session_keys.iter().any(|k| k == session_key)
                    {
                        ReverseReplyAction::DropProtocolMismatch
                    } else if (intent.ice_session_keys.is_empty()
                        && !intent.has_webrtc_offer
                        && any_superseded_webrtc)
                        || (session_key.is_empty() && addr_punch_ambiguous)
                    {
                        ReverseReplyAction::DropQuarantined
                    } else {
                        ReverseReplyAction::Accept
                    }
                } else {
                    ReverseReplyAction::DropInvalid
                }
            }
        };

        state.prune_expired(now);
        if state.is_reclaimable() {
            occ.remove();
        }
        action
    }

    /// Revokes a newly minted relay ticket if it belongs to `attempt_id` and has not yet been
    /// claimed by either leg (used to avoid orphan tickets if outbound delivery fails).
    pub fn revoke_relay_ticket_if_unclaimed(
        &self,
        relay_uuid: &str,
        attempt_id: AttemptId,
    ) -> bool {
        self.relay_tickets
            .remove_if(relay_uuid, |_, entry| {
                entry.ticket.attempt_id == attempt_id && entry.claimed_legs == 0
            })
            .is_some()
    }

    /// Returns `true` iff an unexpired relay ticket currently exists for `relay_uuid`.
    #[must_use]
    pub fn has_active_relay_ticket(&self, relay_uuid: &str) -> bool {
        let now = Instant::now();
        self.relay_tickets
            .get(relay_uuid)
            .is_some_and(|e| e.ticket.expires_at > now)
    }

    /// Mints a relay ticket for `ticket.relay_uuid`.
    ///
    /// Security invariant (F10):
    /// - Re-minting for the SAME `attempt_id` preserves `claimed_legs` (never resets quota).
    /// - Re-minting an active (unexpired) `relay_uuid` for a DIFFERENT `attempt_id` is
    ///   rejected (`false`) so duplicate UUIDs cannot reset quota or cross-pair legs.
    pub fn mint_relay_ticket(&self, ticket: RelayTicket) -> bool {
        use dashmap::mapref::entry::Entry;

        let now = Instant::now();
        let relay_uuid = ticket.relay_uuid.clone();
        let accepted = match self.relay_tickets.entry(relay_uuid.clone()) {
            Entry::Vacant(vac) => {
                vac.insert(RelayTicketEntry {
                    ticket,
                    claimed_legs: 0,
                });
                true
            }
            Entry::Occupied(mut occ) => {
                let existing = occ.get();
                if existing.ticket.expires_at <= now {
                    occ.insert(RelayTicketEntry {
                        ticket,
                        claimed_legs: 0,
                    });
                    true
                } else if existing.ticket.attempt_id == ticket.attempt_id {
                    // Same attempt idempotent re-mint: preserve existing claimed_legs.
                    true
                } else {
                    false
                }
            }
        };

        if accepted && let Some(waiter) = self.ticket_waiters.get(&relay_uuid) {
            waiter.notify_waiters();
        }
        accepted
    }

    #[must_use]
    pub fn try_claim_relay_ticket(&self, relay_uuid: &str) -> Option<RelayTicket> {
        let now = Instant::now();
        let mut entry = self.relay_tickets.get_mut(relay_uuid)?;
        if entry.ticket.expires_at <= now {
            drop(entry);
            self.relay_tickets.remove(relay_uuid);
            return None;
        }
        if entry.claimed_legs >= 2 {
            return None;
        }
        entry.claimed_legs += 1;
        Some(entry.ticket.clone())
    }

    /// Waits up to `grace` for a `RelayTicket` to be minted for `relay_uuid`, absorbing
    /// TCP cross-connection arrival reordering between `:21116` `RelayResponse` and `:21117`.
    pub async fn claim_relay_ticket_with_grace(
        &self,
        relay_uuid: &str,
        grace: Duration,
    ) -> Option<RelayTicket> {
        let never = CancellationToken::new();
        self.claim_relay_ticket_with_grace_cancel(relay_uuid, grace, &never)
            .await
    }

    /// Cancellable variant of [`Self::claim_relay_ticket_with_grace`] that aborts immediately
    /// when `cancel` fires during graceful shutdown so long `arrival_grace` windows never stall
    /// relay drain (S5).
    pub async fn claim_relay_ticket_with_grace_cancel(
        &self,
        relay_uuid: &str,
        grace: Duration,
        cancel: &CancellationToken,
    ) -> Option<RelayTicket> {
        if cancel.is_cancelled() {
            return None;
        }
        if let Some(ticket) = self.try_claim_relay_ticket(relay_uuid) {
            return Some(ticket);
        }
        if grace.is_zero() {
            return None;
        }

        let notify = self
            .ticket_waiters
            .entry(relay_uuid.to_owned())
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone();

        let deadline = tokio::time::Instant::now() + grace;
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            // Register in Notify waiter list BEFORE re-checking the map so no wakeup can be lost.
            notified.as_mut().enable();

            if cancel.is_cancelled() {
                self.cleanup_ticket_waiter(relay_uuid, &notify);
                return None;
            }

            if let Some(ticket) = self.try_claim_relay_ticket(relay_uuid) {
                self.cleanup_ticket_waiter(relay_uuid, &notify);
                return Some(ticket);
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                self.cleanup_ticket_waiter(relay_uuid, &notify);
                return None;
            }
            let wait_res = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    self.cleanup_ticket_waiter(relay_uuid, &notify);
                    return None;
                }
                res = tokio::time::timeout(deadline - now, notified) => res,
            };
            if wait_res.is_err() {
                let res = self.try_claim_relay_ticket(relay_uuid);
                self.cleanup_ticket_waiter(relay_uuid, &notify);
                return res;
            }
        }
    }

    fn cleanup_ticket_waiter(&self, relay_uuid: &str, notify: &Arc<Notify>) {
        // Remove waiter only if no other task holds a clone besides the map and `notify`.
        let _ = self.ticket_waiters.remove_if(relay_uuid, |_, v| {
            Arc::ptr_eq(v, notify) && Arc::strong_count(v) <= 2
        });
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        self.controller_states.retain(|_, state| {
            state.prune_expired(now);
            !state.is_reclaimable()
        });
        self.relay_tickets.retain(|_, v| v.ticket.expires_at > now);
    }

    /// Registers an active relay session and returns an RAII `SessionGuard` that
    /// guarantees deregistration, final byte-count capture, and `SessionClosed` emission on drop.
    #[must_use]
    pub fn register_relay_session(
        self: &Arc<Self>,
        ticket: &RelayTicket,
        parent_cancel: &CancellationToken,
    ) -> SessionGuard {
        let session_id = SessionId::new();
        let started_at = OffsetDateTime::now_utc();
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let cancel = parent_cancel.child_token();
        let kicked = Arc::new(AtomicBool::new(false));

        let session = ActiveSession {
            session_id,
            attempt_id: ticket.attempt_id,
            relay_uuid: ticket.relay_uuid.clone(),
            source_peer_id: ticket.source_peer_id.clone(),
            source_remote_addr: ticket.source_remote_addr,
            target_peer_id: ticket.target_peer_id.clone(),
            started_at,
            bytes_tx: Arc::clone(&bytes_tx),
            bytes_rx: Arc::clone(&bytes_rx),
            cancel: cancel.clone(),
            kicked: Arc::clone(&kicked),
            can_kick: true,
        };
        self.active_sessions.insert(session_id, session);
        metrics::counter!("cinder_relay_sessions_total").increment(1);
        metrics::gauge!("cinder_relay_sessions_active").set(self.active_sessions.len() as f64);

        self.emit_event(RuntimeEvent::SessionOpened {
            session_id,
            attempt_id: ticket.attempt_id,
            relay_uuid: ticket.relay_uuid.clone(),
            source_peer_id: ticket.source_peer_id.clone(),
            source_remote_addr: ticket.source_remote_addr,
            target_peer_id: ticket.target_peer_id.clone(),
            can_kick: true,
            started_at,
        });

        SessionGuard {
            hub: Arc::clone(self),
            session_id,
            attempt_id: ticket.attempt_id,
            relay_uuid: ticket.relay_uuid.clone(),
            source_peer_id: ticket.source_peer_id.clone(),
            source_remote_addr: ticket.source_remote_addr,
            target_peer_id: ticket.target_peer_id.clone(),
            started_at,
            bytes_tx,
            bytes_rx,
            cancel,
            kicked,
        }
    }

    pub fn kick_session(&self, session_id: SessionId) -> bool {
        if let Some(session) = self.active_sessions.get(&session_id) {
            session.kicked.store(true, Ordering::Release);
            session.cancel.cancel();
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn active_sessions(&self) -> Vec<ActiveSession> {
        self.active_sessions
            .iter()
            .map(|e| e.value().clone())
            .collect()
    }

    /// Drains coalesced dirty presence snapshots bound to `(peer_id, device_id, binding_version)`
    /// for periodic batch persistence (60s cadence + Phase B shutdown).
    #[must_use]
    pub fn drain_dirty_presence(&self) -> Vec<DirtyPresence> {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.dirty_peers.drain().map(|(_, v)| v).collect()
    }

    /// Re-queues dirty presence entries when a periodic DB presence batch flush fails or is cancelled,
    /// preserving exact `(device_id, binding_version)` bindings and keeping any fresher observation
    /// already recorded for the same binding (F11).
    pub fn requeue_dirty_presence(&self, entries: &[DirtyPresence]) {
        if entries.is_empty() {
            return;
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        for entry in entries {
            let key = (entry.peer_id.clone(), entry.binding.clone());
            guard
                .dirty_peers
                .entry(key)
                .and_modify(|existing| {
                    if entry.last_seen_utc > existing.last_seen_utc {
                        *existing = entry.clone();
                    }
                })
                .or_insert_with(|| entry.clone());
        }
    }

    /// Returns the count of coalesced presence updates awaiting DB persistence (F11).
    #[must_use]
    pub fn dirty_presence_len(&self) -> usize {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.dirty_peers.len()
    }

    #[must_use]
    pub fn completed_sessions(&self) -> Vec<CompletedSession> {
        let guard = self
            .completed_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    }

    /// Returns a wakeup handle signaled whenever a relay session finishes and awaits audit persistence.
    #[must_use]
    pub fn audit_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.audit_notify)
    }

    /// Peeks all completed relay sessions that have NOT yet been acknowledged as persisted.
    /// Sessions remain queued until explicitly acknowledged via [`Self::ack_completed_session`].
    #[must_use]
    pub fn pending_completed_sessions(&self) -> Vec<CompletedSession> {
        let guard = self
            .pending_audits
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    }

    /// Removes a completed session from the unpersisted audit queue ONLY after durable DB commit.
    pub fn ack_completed_session(&self, session_id: SessionId) -> bool {
        let mut guard = self
            .pending_audits
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|s| s.session_id == session_id) {
            guard.remove(pos);
            true
        } else {
            false
        }
    }

    /// Drains completed relay sessions for audit persistence (test/legacy convenience).
    #[must_use]
    pub fn drain_completed_sessions(&self) -> Vec<CompletedSession> {
        let mut guard = self
            .pending_audits
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.drain(..).collect()
    }

    fn emit_event(&self, event: RuntimeEvent) -> u64 {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.seq = guard.seq.saturating_add(1);
        let seq = guard.seq;
        let _ = self.events_tx.send(SequencedEvent { seq, event });
        seq
    }

    fn finish_session(&self, completed: CompletedSession) {
        self.active_sessions.remove(&completed.session_id);
        metrics::gauge!("cinder_relay_sessions_active").set(self.active_sessions.len() as f64);
        metrics::counter!("cinder_relay_bytes_tx_total").increment(completed.bytes_tx);
        metrics::counter!("cinder_relay_bytes_rx_total").increment(completed.bytes_rx);
        self.emit_event(RuntimeEvent::SessionClosed {
            session_id: completed.session_id,
            attempt_id: completed.attempt_id,
            relay_uuid: completed.relay_uuid.clone(),
            source_peer_id: completed.source_peer_id.clone(),
            source_remote_addr: completed.source_remote_addr,
            target_peer_id: completed.target_peer_id.clone(),
            bytes_tx: completed.bytes_tx,
            bytes_rx: completed.bytes_rx,
            kicked: completed.kicked,
            closed_at: completed.closed_at,
        });
        {
            let mut pending = self
                .pending_audits
                .write()
                .unwrap_or_else(|e| e.into_inner());
            pending.push_back(completed.clone());
        }
        {
            let mut guard = self
                .completed_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_RECENT_COMPLETED_SESSIONS {
                guard.pop_front();
            }
            guard.push_back(completed);
        }
        self.audit_notify.notify_one();
    }
}

/// RAII guard for an active relay session. Dropping it automatically deregisters
/// the session, captures final `AtomicU64` counters, and records `CompletedSession`.
pub struct SessionGuard {
    hub: Arc<RuntimeHub>,
    session_id: SessionId,
    attempt_id: AttemptId,
    relay_uuid: String,
    source_peer_id: Option<String>,
    source_remote_addr: SocketAddr,
    target_peer_id: String,
    started_at: OffsetDateTime,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
    cancel: CancellationToken,
    kicked: Arc<AtomicBool>,
}

impl SessionGuard {
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    #[must_use]
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    #[must_use]
    pub fn bytes_tx_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_tx)
    }

    #[must_use]
    pub fn bytes_rx_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_rx)
    }

    pub fn add_tx(&self, n: u64) {
        self.bytes_tx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_rx(&self, n: u64) {
        self.bytes_rx.fetch_add(n, Ordering::Relaxed);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let completed = CompletedSession {
            session_id: self.session_id,
            attempt_id: self.attempt_id,
            relay_uuid: self.relay_uuid.clone(),
            source_peer_id: self.source_peer_id.clone(),
            source_remote_addr: self.source_remote_addr,
            target_peer_id: self.target_peer_id.clone(),
            started_at: self.started_at,
            closed_at: OffsetDateTime::now_utc(),
            bytes_tx: self.bytes_tx.load(Ordering::Acquire),
            bytes_rx: self.bytes_rx.load(Ordering::Acquire),
            kicked: self.kicked.load(Ordering::Acquire),
        };
        self.hub.finish_session(completed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[tokio::test]
    async fn arrival_grace_wakes_when_ticket_minted_late() {
        let hub = Arc::new(RuntimeHub::new());
        let hub_writer = Arc::clone(&hub);
        let uuid = "late-arrival-uuid".to_owned();
        let uuid_writer = uuid.clone();
        let attempt_id = AttemptId::new();

        let mint_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let now = Instant::now();
            hub_writer.mint_relay_ticket(RelayTicket {
                relay_uuid: uuid_writer,
                attempt_id,
                source_peer_id: None,
                source_remote_addr: SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(198, 51, 100, 10),
                    50001,
                )),
                target_peer_id: "200000001".to_owned(),
                created_at: now,
                expires_at: now + Duration::from_secs(30),
            });
        });

        let claimed = hub
            .claim_relay_ticket_with_grace(&uuid, Duration::from_millis(400))
            .await;
        mint_task.await.unwrap();
        let claimed = claimed.expect("ticket should arrive within grace window");
        assert_eq!(claimed.attempt_id, attempt_id);
        assert!(claimed.source_peer_id.is_none());

        // Second leg succeeds, third unauthorized leg is rejected.
        assert!(hub.try_claim_relay_ticket(&uuid).is_some());
        assert!(hub.try_claim_relay_ticket(&uuid).is_none());
    }

    #[tokio::test]
    async fn arrival_grace_times_out_when_ticket_never_arrives() {
        let hub = RuntimeHub::new();
        let claimed = hub
            .claim_relay_ticket_with_grace("missing-uuid", Duration::from_millis(30))
            .await;
        assert!(claimed.is_none());
    }

    #[test]
    fn linearized_snapshot_matches_monotonic_seq() {
        let hub = RuntimeHub::new();
        let mut rx = hub.subscribe();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345));

        let seq1 = hub.record_peer_seen("100000001", addr, false);
        let snap = hub.presence_snapshot(Duration::from_secs(90));
        assert_eq!(snap.snapshot_seq, seq1);
        assert_eq!(snap.items.len(), 1);
        assert!(snap.items[0].online);

        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.seq, seq1);
    }

    #[test]
    fn session_guard_records_bytes_and_deregisters_on_drop() {
        let hub = Arc::new(RuntimeHub::new());
        let parent = CancellationToken::new();
        let now = Instant::now();
        let ticket = RelayTicket {
            relay_uuid: "sess-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(198, 51, 100, 10),
                50001,
            )),
            target_peer_id: "200000001".to_owned(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
        };
        let sid = {
            let guard = hub.register_relay_session(&ticket, &parent);
            guard.add_tx(1024);
            guard.add_rx(2048);
            assert_eq!(hub.active_sessions().len(), 1);
            assert!(hub.kick_session(guard.session_id()));
            assert!(guard.cancel_token().is_cancelled());
            guard.session_id()
        };
        assert!(hub.active_sessions().is_empty());
        let completed = hub.completed_sessions();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].session_id, sid);
        assert_eq!(completed[0].bytes_tx, 1024);
        assert_eq!(completed[0].bytes_rx, 2048);
        assert!(completed[0].kicked);
    }

    #[test]
    fn m2_04_udp_ttl_expiry_emits_offline_and_recovery_emits_online() {
        let hub = RuntimeHub::new();
        let mut rx = hub.subscribe();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21116));

        let seq1 = hub.record_peer_seen("300000001", addr, false);
        assert_eq!(seq1, 1);
        let ev1 = rx.try_recv().unwrap();
        assert_eq!(ev1.seq, 1);
        assert!(matches!(ev1.event, RuntimeEvent::PeerOnline { .. }));

        // Backdate last_seen_mono past TTL (simulating UDP heartbeat silence)
        {
            let mut guard = hub.state.write().unwrap();
            let entry = guard.peers.get_mut("300000001").unwrap();
            entry.last_seen_mono = Instant::now()
                .checked_sub(Duration::from_secs(120))
                .unwrap_or_else(Instant::now);
        }

        // Snapshot advances state machine atomically: flips online=false, increments seq, broadcasts PeerOffline
        let snap = hub.presence_snapshot(Duration::from_secs(90));
        assert_eq!(snap.snapshot_seq, 2);
        assert!(!snap.items[0].online);
        let ev2 = rx.try_recv().unwrap();
        assert_eq!(ev2.seq, 2);
        assert!(matches!(ev2.event, RuntimeEvent::PeerOffline { .. }));

        // Next heartbeat MUST observe was_online=false and broadcast PeerOnline at seq 3!
        let seq3 = hub.record_peer_seen("300000001", addr, false);
        assert_eq!(seq3, 3);
        let ev3 = rx.try_recv().unwrap();
        assert_eq!(ev3.seq, 3);
        assert!(matches!(ev3.event, RuntimeEvent::PeerOnline { .. }));

        // Requeue dirty presence preserves failed entries (F11)
        let drained = hub.drain_dirty_presence();
        assert_eq!(drained.len(), 1);
        assert!(hub.drain_dirty_presence().is_empty());
        hub.requeue_dirty_presence(&drained);
        assert_eq!(hub.drain_dirty_presence().len(), 1);
    }

    #[test]
    fn perf3_hub_online_count_invariants_and_5k_write_lock_bench() {
        let hub = RuntimeHub::new();
        let addr1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 21116));
        let addr2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 21116));

        // 1. Bulk 5,000 devices online
        let t_online = Instant::now();
        for i in 0..5_000u32 {
            let pid = format!("91000{i:04}");
            let b = PeerBinding {
                device_id: format!("dev-{i:04}"),
                binding_version: 1,
            };
            hub.record_peer_seen_bound(&pid, Some(b), addr1, true);
        }
        let d_online = t_online.elapsed();

        let snap1 = hub.presence_snapshot(Duration::from_secs(300));
        assert_eq!(snap1.items.iter().filter(|p| p.online).count(), 5_000);
        assert_eq!(hub.online_count(), 5_000);

        // 2. Duplicate re-registrations with same binding (must keep online count == 5,000)
        for i in 0..500u32 {
            let pid = format!("91000{i:04}");
            let b = PeerBinding {
                device_id: format!("dev-{i:04}"),
                binding_version: 1,
            };
            hub.record_peer_seen_bound(&pid, Some(b), addr1, true);
        }
        assert_eq!(hub.online_count(), 5_000);

        // 3. Binding swaps on already-online peers (must emit event yet keep online count == 5,000!)
        let t_rebind = Instant::now();
        for i in 0..5_000u32 {
            let pid = format!("91000{i:04}");
            let b2 = PeerBinding {
                device_id: format!("dev-rebind-{i:04}"),
                binding_version: 2,
            };
            hub.record_peer_seen_bound(&pid, Some(b2), addr2, true);
        }
        let d_rebind = t_rebind.elapsed();
        let snap2 = hub.presence_snapshot(Duration::from_secs(300));
        assert_eq!(snap2.items.iter().filter(|p| p.online).count(), 5_000);
        assert_eq!(hub.online_count(), 5_000);

        // 4. Mismatched offline guards (wrong binding or wrong addr) must NOT change count
        for i in 0..500u32 {
            let pid = format!("91000{i:04}");
            let stale_b = PeerBinding {
                device_id: format!("dev-{i:04}"),
                binding_version: 1,
            };
            hub.mark_peer_offline_bound(&pid, Some(&stale_b), true, Some(addr2));
            hub.mark_peer_offline_bound(&pid, None, true, Some(addr1));
        }
        assert_eq!(hub.online_count(), 5_000);

        // 5. Mark 2,500 peers offline cleanly
        let t_offline = Instant::now();
        for i in 0..2_500u32 {
            let pid = format!("91000{i:04}");
            let b2 = PeerBinding {
                device_id: format!("dev-rebind-{i:04}"),
                binding_version: 2,
            };
            hub.mark_peer_offline_bound(&pid, Some(&b2), true, Some(addr2));
        }
        let d_offline = t_offline.elapsed();
        let snap3 = hub.presence_snapshot(Duration::from_secs(300));
        assert_eq!(snap3.items.iter().filter(|p| p.online).count(), 2_500);
        assert_eq!(hub.online_count(), 2_500);

        // 6. Bulk TTL expiry for 1,000 of the remaining 2,500 online peers
        {
            let mut guard = hub.state.write().unwrap();
            let old_mono = Instant::now()
                .checked_sub(Duration::from_secs(600))
                .unwrap_or_else(Instant::now);
            for i in 2_500..3_500u32 {
                let pid = format!("91000{i:04}");
                if let Some(entry) = guard.peers.get_mut(&pid) {
                    entry.last_seen_mono = old_mono;
                }
            }
        }
        let expired = hub.expire_stale_peers(Duration::from_secs(90));
        assert_eq!(expired, 1_000);
        let snap4 = hub.presence_snapshot(Duration::from_secs(300));
        assert_eq!(snap4.items.iter().filter(|p| p.online).count(), 1_500);
        assert_eq!(hub.online_count(), 1_500);

        // 7. Re-online 500 previously offline peers -> 2,000 online
        for i in 0..500u32 {
            let pid = format!("91000{i:04}");
            let b2 = PeerBinding {
                device_id: format!("dev-rebind-{i:04}"),
                binding_version: 2,
            };
            hub.record_peer_seen_bound(&pid, Some(b2), addr2, true);
        }
        let snap5 = hub.presence_snapshot(Duration::from_secs(300));
        assert_eq!(snap5.items.iter().filter(|p| p.online).count(), 2_000);
        assert_eq!(hub.online_count(), 2_000);

        println!(
            "[HUB BENCH 5K] online_5k={:.3}ms rebind_5k={:.3}ms offline_2.5k={:.3}ms total={:.3}ms",
            d_online.as_secs_f64() * 1000.0,
            d_rebind.as_secs_f64() * 1000.0,
            d_offline.as_secs_f64() * 1000.0,
            (d_online + d_rebind + d_offline).as_secs_f64() * 1000.0,
        );
    }
}
