use crate::config::{ClientMirrorSyncState, ClientUpdatePolicy, StunMode, StunSettingsConfig};
use crate::ids::{AttemptId, SessionId};
use crate::traits::VerifiedUserToken;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::{Notify, broadcast};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEFAULT_EVENT_BUS_CAPACITY: usize = 4096;
const DEFAULT_AUTHZ_BUS_CAPACITY: usize = 512;
const MAX_RECENT_COMPLETED_SESSIONS: usize = 1024;
/// Maximum number of unpersisted relay session audits buffered in memory before oldest
/// entries are dropped to prevent unbounded RAM growth during extended DB outages (N16).
pub const MAX_PENDING_AUDITS: usize = 10_000;
/// Offline peers idle longer than this retention window (and with no pending DB presence
/// flush) are evicted from `LinearizedState::peers` to bound long-running hub memory (N16).
pub const DEFAULT_OFFLINE_PEER_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
/// Hard cap on cached offline peer entries in `LinearizedState::peers` (N16).
pub const MAX_OFFLINE_PEERS: usize = 50_000;
const TRANSPORT_HINT_TTL: Duration = Duration::from_secs(45);
const MAX_TRANSPORT_HINTS: usize = 4096;
const PEER_DIAGNOSTIC_ERROR_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_PEER_DIAGNOSTICS: usize = 50_000;

/// High-level client health classification surfaced in Admin API / Web Console so operators
/// can immediately spot legacy (`< 1.4.1`), misconfigured (ID-only / missing API or Key), or
/// key/protocol-failing clients instead of seeing a misleading green "Online" badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientHealthStatus {
    Healthy,
    IncompleteConfig,
    UnsupportedVersion,
    KeyOrProtocolError,
}

/// Bounded in-memory diagnostic snapshot observed for a peer across `:21116` / `:21117` / HTTP.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerClientDiagnostic {
    pub observed_version: Option<String>,
    pub last_error_code: Option<String>,
    pub last_error_detail: Option<String>,
    #[serde(skip)]
    pub last_error_mono: Option<Instant>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_error_at: Option<OffsetDateTime>,
}

/// Observed host-side signaling hint for a target peer (A07: explicitly prefixed
/// `observed_*` because signaling attempts do not prove the winning data-plane transport).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportHintKind {
    LanDirect,
    WebRtc,
    UdpDirect,
    TcpDirect,
}

impl TransportHintKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LanDirect => "observed_lan",
            Self::WebRtc => "observed_webrtc",
            Self::UdpDirect => "observed_udp",
            Self::TcpDirect => "observed_tcp",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::LanDirect => 0,
            Self::WebRtc => 1,
            Self::UdpDirect => 2,
            Self::TcpDirect => 3,
        }
    }

    const WAN: [Self; 3] = [Self::WebRtc, Self::UdpDirect, Self::TcpDirect];
}

/// Returns `true` when `ip` is a non-public local/LAN/mesh address (RFC1918, RFC3927
/// link-local, loopback, RFC6598 CGNAT/VPN mesh, or IPv6 ULA/link-local).
#[must_use]
fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_rfc6598 = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            v4.is_private() || v4.is_link_local() || v4.is_loopback() || is_rfc6598
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_ula || is_link_local
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RecentTransportHint {
    seen_at: [Option<Instant>; 4],
}

impl RecentTransportHint {
    fn record(&mut self, kind: TransportHintKind, now: Instant) {
        self.seen_at[kind.index()] = Some(now);
    }

    fn has_any_fresh(&self, now: Instant) -> bool {
        self.seen_at
            .iter()
            .flatten()
            .any(|t| now.saturating_duration_since(*t) <= TRANSPORT_HINT_TTL)
    }

    fn has_fresh_lan(&self, now: Instant) -> bool {
        self.seen_at[TransportHintKind::LanDirect.index()]
            .is_some_and(|t| now.saturating_duration_since(t) <= TRANSPORT_HINT_TTL)
    }

    fn has_any_fresh_wan(&self, now: Instant) -> bool {
        TransportHintKind::WAN.iter().any(|kind| {
            self.seen_at[kind.index()]
                .is_some_and(|t| now.saturating_duration_since(t) <= TRANSPORT_HINT_TTL)
        })
    }

    /// Returns `Some(kind)` ONLY when exactly one distinct WAN transport hint kind
    /// (`WebRtc`, `UdpDirect`, `TcpDirect`) is fresh within `TRANSPORT_HINT_TTL`.
    /// Concurrent `LanDirect` (`FetchLocalAddr`/`LocalAddr`) racing from same-NAT peers
    /// is tracked separately so it never cancels out a unique WAN punch hint.
    fn unique_fresh_wan_kind(&self, now: Instant) -> Option<TransportHintKind> {
        let mut found: Option<TransportHintKind> = None;
        for kind in TransportHintKind::WAN {
            if let Some(ts) = self.seen_at[kind.index()]
                && now.saturating_duration_since(ts) <= TRANSPORT_HINT_TTL
            {
                if found.is_some() {
                    return None;
                }
                found = Some(kind);
            }
        }
        found
    }

    fn latest_fresh_instant(&self, now: Instant) -> Option<Instant> {
        self.seen_at
            .iter()
            .flatten()
            .copied()
            .filter(|t| now.saturating_duration_since(*t) <= TRANSPORT_HINT_TTL)
            .max()
    }
}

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

/// Real-time authorization and ownership invalidation events consumed by live SSE streams
/// and targeted waiting-ticket revocation (`RuntimeHub::emit_authz`).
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
    DevicePolicyChanged {
        peer_id: String,
        status: String,
    },
    GroupAclChanged {
        device_group_id: Option<String>,
        user_group_id: Option<String>,
    },
    SystemPolicyChanged,
    TokenRevoked {
        token_id: String,
        user_id: String,
    },
    IdentityRevoked {
        identity_id: String,
        user_id: String,
    },
    FamilyRevoked {
        user_id: String,
        family_id: String,
    },
    OidcProviderDisabled {
        provider_id: String,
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

/// Extracts normalized lowercase DTLS certificate fingerprints from a WebRTC SDP offer's
/// `a=fingerprint:<alg> <hex>` lines (used by RustDesk 1.5.0+ as `IceCandidate.session_key`)
/// so early host ICE candidates can be unambiguously attributed to the current offer even
/// before the controller sends its first `IceCandidate` or when quarantine history is full (S1a).
#[must_use]
pub fn extract_sdp_dtls_fingerprints(sdp: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        let Some(rest) = line
            .strip_prefix("a=fingerprint:")
            .or_else(|| line.strip_prefix("A=FINGERPRINT:"))
        else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let first = parts.next();
        let second = parts.next();
        let token = match (first, second) {
            (_, Some(fp)) => fp,
            (Some(fp), None) => fp,
            (None, None) => continue,
        };
        let norm = token.trim().to_ascii_lowercase();
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
            if out.len() >= MAX_INTENT_CORRELATION_ITEMS {
                break;
            }
        }
    }
    out
}

/// Transactional delta token returned by [`RuntimeHub::record_outbound_punch_hole`] so
/// delivery completion (or failure) settles strictly this attempt's in-flight state,
/// even if a handover moved the intent into quarantine while delivery was in flight (S2a).
#[derive(Debug, Clone)]
pub struct OutboundPunchToken {
    pub target_peer_id: String,
    pub has_webrtc_offer: bool,
    pub offer_fingerprints: Vec<String>,
}

/// Transactional delta token returned by [`RuntimeHub::record_outbound_relay_request`] so
/// delivery completion (or failure) settles strictly this attempt's in-flight state,
/// even across an overlapping handover (S2a).
#[derive(Debug, Clone)]
pub struct OutboundRelayToken {
    pub target_peer_id: String,
    pub relay_uuid: String,
}

/// Transactional delta token returned by [`RuntimeHub::record_outbound_ice_session_key`].
#[derive(Debug, Clone)]
pub struct OutboundIceToken {
    pub target_peer_id: String,
    pub session_key: String,
}

/// Outcome of minting a `RelayTicket` so callers distinguish a freshly created ticket from
/// idempotent reuse on duplicate Path-2 notifications (S2a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintTicketOutcome {
    MintedNew,
    ReusedExisting,
    RejectedConflict,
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
    /// Cryptographically verified caller principal from initial signaling admission (P2-3).
    pub verified_caller: Option<VerifiedUserToken>,
    /// Hub `policy_epoch` observed when this intent was last authoritatively validated (P2-3).
    pub checked_epoch: u64,
    /// Set once a mid-negotiation peer_id binding or public-key change is detected so
    /// subsequent requests on the same controller socket remain blocked instead of rebinding
    /// to a different device or key (#1-A).
    pub terminated: bool,
    pub created_at: Instant,
    pub expires_at: Instant,
    /// Whether this intent has successfully forwarded at least one `PunchHole` / `FetchLocalAddr`.
    pub ever_sent_punch_hole: bool,
    /// Total confirmed-succeeded outbound `PunchHole` / `FetchLocalAddr` sends.
    pub sent_punch_count: u32,
    /// Currently in-flight outbound `PunchHole` / `FetchLocalAddr` sends (S2a).
    pub in_flight_punch_count: u32,
    /// Number of currently unanswered outbound `PunchHole` / `FetchLocalAddr` requests.
    pub outstanding_punch_replies: u32,
    /// Whether this intent has successfully forwarded at least one `RequestRelay`.
    pub ever_sent_relay_request: bool,
    /// Total confirmed-succeeded outbound `RequestRelay` sends.
    pub sent_relay_count: u32,
    /// Currently in-flight outbound `RequestRelay` sends (S2a).
    pub in_flight_relay_count: u32,
    /// Number of currently unanswered outbound `RequestRelay` requests.
    pub outstanding_relay_replies: u32,
    /// Controller-initiated `RequestRelay.uuid` values bound to this intent (in-flight or confirmed).
    pub relay_uuids: Vec<String>,
    /// Per-UUID `(in_flight, confirmed)` counts for exact handover settlement (S2a).
    pub relay_uuid_counts: HashMap<String, (u32, u32)>,
    /// Controller-initiated `IceCandidate.session_key` values bound to this intent.
    pub ice_session_keys: Vec<String>,
    /// Per-key `(in_flight, confirmed)` counts for controller ICE keys (S2a).
    pub ice_key_counts: HashMap<String, (u32, u32)>,
    /// Normalized DTLS fingerprint session keys extracted from outbound WebRTC SDP offers (S1a).
    pub offer_ice_session_keys: Vec<String>,
    /// Per-offer-fingerprint `(in_flight, confirmed)` counts for exact handover settlement (S1a/S2a).
    pub offer_ice_key_counts: HashMap<String, (u32, u32)>,
    /// Whether this intent has confirmed-forwarded at least one WebRTC SDP offer.
    pub has_webrtc_offer: bool,
    /// Total confirmed-succeeded outbound WebRTC SDP offers on this intent.
    pub webrtc_offer_count: u32,
    /// Currently in-flight outbound WebRTC SDP offers on this intent (S2a).
    pub in_flight_webrtc_offer_count: u32,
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
    pub verified_caller: Option<VerifiedUserToken>,
    pub checked_epoch: u64,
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
    confirmed_punch_count: u32,
    in_flight_punch_count: u32,
    confirmed_relay_count: u32,
    in_flight_relay_count: u32,
    confirmed_webrtc_offer_count: u32,
    in_flight_webrtc_offer_count: u32,
    superseded_relay_uuids: Vec<String>,
    relay_uuid_counts: HashMap<String, (u32, u32)>,
    relay_uuid_overflow: bool,
    superseded_ice_session_keys: Vec<String>,
    ice_key_counts: HashMap<String, (u32, u32)>,
    ice_key_overflow: bool,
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
            && !self.relay_uuid_overflow
            && self.superseded_ice_session_keys.is_empty()
            && !self.ice_key_overflow
            && !self.superseded_had_webrtc
            && self.in_flight_punch_count == 0
            && self.in_flight_relay_count == 0
            && self.in_flight_webrtc_offer_count == 0
    }

    fn merge_from_intent(&mut self, intent: &PendingConnectionIntent) {
        if intent.expires_at > self.expires_at {
            self.expires_at = intent.expires_at;
        }
        self.confirmed_punch_count = self
            .confirmed_punch_count
            .saturating_add(intent.sent_punch_count);
        self.in_flight_punch_count = self
            .in_flight_punch_count
            .saturating_add(intent.in_flight_punch_count);
        self.confirmed_relay_count = self
            .confirmed_relay_count
            .saturating_add(intent.sent_relay_count);
        self.in_flight_relay_count = self
            .in_flight_relay_count
            .saturating_add(intent.in_flight_relay_count);
        self.confirmed_webrtc_offer_count = self
            .confirmed_webrtc_offer_count
            .saturating_add(intent.webrtc_offer_count);
        self.in_flight_webrtc_offer_count = self
            .in_flight_webrtc_offer_count
            .saturating_add(intent.in_flight_webrtc_offer_count);

        // S1 / S2a: Build ambiguity window whenever the superseded intent has confirmed OR
        // currently in-flight outbound PunchHole/FetchLocalAddr or RequestRelay sends.
        if intent.ever_sent_punch_hole
            || intent.in_flight_punch_count > 0
            || intent.outstanding_punch_replies > 0
        {
            self.ambiguous_punch_until = Some(
                self.ambiguous_punch_until
                    .map_or(intent.expires_at, |cur| cur.max(intent.expires_at)),
            );
        }
        if intent.ever_sent_relay_request
            || intent.in_flight_relay_count > 0
            || intent.outstanding_relay_replies > 0
            || !intent.relay_uuids.is_empty()
        {
            self.ambiguous_empty_relay_until = Some(
                self.ambiguous_empty_relay_until
                    .map_or(intent.expires_at, |cur| cur.max(intent.expires_at)),
            );
        }
        for (uuid, &(inf, conf)) in &intent.relay_uuid_counts {
            if inf == 0 && conf == 0 {
                continue;
            }
            if let Some(entry) = self.relay_uuid_counts.get_mut(uuid) {
                entry.0 = entry.0.saturating_add(inf);
                entry.1 = entry.1.saturating_add(conf);
            } else if self.superseded_relay_uuids.len() < MAX_QUARANTINE_CORRELATION_ITEMS {
                self.relay_uuid_counts.insert(uuid.clone(), (inf, conf));
                self.superseded_relay_uuids.push(uuid.clone());
            } else {
                // Fail closed when superseded UUID correlation history overflows 128 items.
                self.relay_uuid_overflow = true;
            }
        }
        for (key, &(inf, conf)) in &intent.ice_key_counts {
            if inf == 0 && conf == 0 {
                continue;
            }
            let norm = key.trim().to_ascii_lowercase();
            if let Some(entry) = self.ice_key_counts.get_mut(&norm) {
                entry.0 = entry.0.saturating_add(inf);
                entry.1 = entry.1.saturating_add(conf);
            } else if self.superseded_ice_session_keys.len() < MAX_QUARANTINE_CORRELATION_ITEMS {
                self.ice_key_counts.insert(norm.clone(), (inf, conf));
                self.superseded_ice_session_keys.push(norm);
            } else {
                self.ice_key_overflow = true;
            }
        }
        for (fp, &(inf, conf)) in &intent.offer_ice_key_counts {
            if inf == 0 && conf == 0 {
                continue;
            }
            let norm = fp.trim().to_ascii_lowercase();
            if let Some(entry) = self.ice_key_counts.get_mut(&norm) {
                entry.0 = entry.0.saturating_add(inf);
                entry.1 = entry.1.saturating_add(conf);
            } else if self.superseded_ice_session_keys.len() < MAX_QUARANTINE_CORRELATION_ITEMS {
                self.ice_key_counts.insert(norm.clone(), (inf, conf));
                self.superseded_ice_session_keys.push(norm);
            } else {
                self.ice_key_overflow = true;
            }
        }
        if intent.has_webrtc_offer
            || intent.in_flight_webrtc_offer_count > 0
            || !intent.ice_session_keys.is_empty()
            || !intent.offer_ice_session_keys.is_empty()
        {
            self.superseded_had_webrtc = true;
        }
    }

    fn settle_in_flight_punch(&mut self, token: &OutboundPunchToken, succeeded: bool) {
        if self.in_flight_punch_count > 0 {
            self.in_flight_punch_count -= 1;
            if succeeded {
                self.confirmed_punch_count = self.confirmed_punch_count.saturating_add(1);
            }
        }
        if token.has_webrtc_offer && self.in_flight_webrtc_offer_count > 0 {
            self.in_flight_webrtc_offer_count -= 1;
            if succeeded {
                self.confirmed_webrtc_offer_count =
                    self.confirmed_webrtc_offer_count.saturating_add(1);
            }
        }
        for fp in &token.offer_fingerprints {
            let norm = fp.trim().to_ascii_lowercase();
            if let Some(counts) = self.ice_key_counts.get_mut(&norm) {
                counts.0 = counts.0.saturating_sub(1);
                if succeeded {
                    counts.1 = counts.1.saturating_add(1);
                }
                if counts.0 == 0 && counts.1 == 0 {
                    self.ice_key_counts.remove(&norm);
                    if let Some(pos) = self
                        .superseded_ice_session_keys
                        .iter()
                        .position(|k| k == &norm)
                    {
                        self.superseded_ice_session_keys.remove(pos);
                    }
                }
            }
        }
        if self.confirmed_punch_count == 0 && self.in_flight_punch_count == 0 {
            self.ambiguous_punch_until = None;
        }
        if self.confirmed_webrtc_offer_count == 0
            && self.in_flight_webrtc_offer_count == 0
            && self.superseded_ice_session_keys.is_empty()
        {
            self.superseded_had_webrtc = false;
        }
    }

    fn settle_in_flight_relay(&mut self, relay_uuid: &str, succeeded: bool) {
        if self.in_flight_relay_count > 0 {
            self.in_flight_relay_count -= 1;
            if succeeded {
                self.confirmed_relay_count = self.confirmed_relay_count.saturating_add(1);
            }
        }
        if !relay_uuid.is_empty()
            && let Some(counts) = self.relay_uuid_counts.get_mut(relay_uuid)
        {
            counts.0 = counts.0.saturating_sub(1);
            if succeeded {
                counts.1 = counts.1.saturating_add(1);
            }
            if counts.0 == 0 && counts.1 == 0 {
                self.relay_uuid_counts.remove(relay_uuid);
                if let Some(pos) = self
                    .superseded_relay_uuids
                    .iter()
                    .position(|u| u == relay_uuid)
                {
                    self.superseded_relay_uuids.remove(pos);
                }
            }
        }
        if self.confirmed_relay_count == 0
            && self.in_flight_relay_count == 0
            && self.superseded_relay_uuids.is_empty()
        {
            self.ambiguous_empty_relay_until = None;
        }
    }

    fn settle_in_flight_ice(&mut self, session_key: &str, succeeded: bool) {
        if session_key.is_empty() {
            return;
        }
        let norm = session_key.trim().to_ascii_lowercase();
        if let Some(counts) = self.ice_key_counts.get_mut(&norm) {
            counts.0 = counts.0.saturating_sub(1);
            if succeeded {
                counts.1 = counts.1.saturating_add(1);
            }
            if counts.0 == 0 && counts.1 == 0 {
                self.ice_key_counts.remove(&norm);
                if let Some(pos) = self
                    .superseded_ice_session_keys
                    .iter()
                    .position(|k| k == &norm)
                {
                    self.superseded_ice_session_keys.remove(pos);
                }
            }
        }
        if self.confirmed_webrtc_offer_count == 0
            && self.in_flight_webrtc_offer_count == 0
            && self.superseded_ice_session_keys.is_empty()
        {
            self.superseded_had_webrtc = false;
        }
    }
}

const HIGH_WATER_TOMBSTONE_TTL: Duration = Duration::from_secs(30);
const MAX_CONTROLLER_STATES: usize = 65_536;

#[derive(Debug, Default)]
struct ControllerAddrState {
    active_tcp_conn_id: Option<u64>,
    high_water_tcp_conn_id: u64,
    high_water_tombstone_until: Option<Instant>,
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
        if self.high_water_tombstone_until.is_some_and(|t| t <= now) {
            self.high_water_tombstone_until = None;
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
            && intent.in_flight_punch_count == 0
            && !intent.ever_sent_relay_request
            && intent.in_flight_relay_count == 0
            && intent.outstanding_punch_replies == 0
            && intent.outstanding_relay_replies == 0
            && intent.relay_uuids.is_empty()
            && intent.ice_session_keys.is_empty()
            && intent.offer_ice_session_keys.is_empty()
            && !intent.has_webrtc_offer
            && intent.in_flight_webrtc_offer_count == 0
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
                confirmed_punch_count: 0,
                in_flight_punch_count: 0,
                confirmed_relay_count: 0,
                in_flight_relay_count: 0,
                confirmed_webrtc_offer_count: 0,
                in_flight_webrtc_offer_count: 0,
                superseded_relay_uuids: Vec::new(),
                relay_uuid_counts: HashMap::new(),
                relay_uuid_overflow: false,
                superseded_ice_session_keys: Vec::new(),
                ice_key_counts: HashMap::new(),
                ice_key_overflow: false,
                superseded_had_webrtc: false,
            });
        entry.merge_from_intent(intent);
    }

    fn is_reclaimable(&self) -> bool {
        self.active_tcp_conn_id.is_none()
            && self.intent.is_none()
            && self.quarantines.is_empty()
            && self.high_water_tombstone_until.is_none()
    }
}

/// Expected leg transport composition for a minted [`RelayTicket`] (P3-2 R04).
///
/// Enforced atomically inside [`RuntimeHub::try_claim_relay_ticket_for`] under a single
/// `DashMap::get_mut` lock so a mismatched leg claimer can NEVER consume a legitimate leg slot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RelayLegMode {
    #[default]
    NativeBoth,
    WebAndNative {
        session_correlation_id: Uuid,
    },
}

/// Transport role of the incoming relay leg attempting to claim a [`RelayTicket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayLegClaimer {
    Native,
    WebClient { session_correlation_id: Uuid },
}

#[derive(Debug, Clone)]
pub struct RelayTicket {
    pub relay_uuid: String,
    pub attempt_id: AttemptId,
    pub source_peer_id: Option<String>,
    pub source_remote_addr: SocketAddr,
    pub target_peer_id: String,
    pub target_binding: Option<PeerBinding>,
    pub verified_caller: Option<VerifiedUserToken>,
    pub checked_epoch: u64,
    pub cancel: CancellationToken,
    pub created_at: Instant,
    pub expires_at: Instant,
    pub leg_mode: RelayLegMode,
    pub session_correlation_id: Option<Uuid>,
    pub actor_user_id: Option<String>,
    pub session_family_id: Option<String>,
    pub oidc_identity_id: Option<String>,
    pub oidc_provider_id: Option<String>,
}

#[derive(Debug, Clone)]
struct RelayTicketEntry {
    ticket: RelayTicket,
    native_claimed: u8,
    web_claimed: bool,
    in_flight_deliveries: u32,
    ever_delivered: bool,
}

/// Shared atomic terminal state slot between `ActiveSession::kick_session` and `SessionGuard::drop`
/// guaranteeing an exact single winner between concurrent Kick and natural close (P2-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTerminalState {
    Active,
    Kicked,
    ClosedNaturally,
}

/// Snapshot returned to the single winning `kick_session` caller for security audit persistence.
#[derive(Debug, Clone)]
pub struct KickedSessionSnapshot {
    pub session_id: SessionId,
    pub attempt_id: AttemptId,
    pub relay_uuid: String,
    pub source_peer_id: Option<String>,
    pub source_remote_addr: SocketAddr,
    pub target_peer_id: String,
    pub session_correlation_id: Option<Uuid>,
    pub actor_user_id: Option<String>,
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
    pub started_mono: Instant,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
    pub cancel: CancellationToken,
    pub terminal_state: Arc<Mutex<SessionTerminalState>>,
    pub can_kick: bool,
    pub session_correlation_id: Option<Uuid>,
    pub actor_user_id: Option<String>,
    pub session_family_id: Option<String>,
    pub oidc_identity_id: Option<String>,
    pub oidc_provider_id: Option<String>,
    pub token_id: Option<String>,
    pub token_version: Option<i64>,
    pub target_binding: Option<PeerBinding>,
    pub verified_caller: Option<VerifiedUserToken>,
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
    #[serde(default)]
    pub session_correlation_id: Option<Uuid>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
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
const MAX_WEBCLIENT_ISSUED_SESSIONS: usize = 16_384;
const WEBCLIENT_ISSUED_SESSION_TTL: Duration = Duration::from_secs(15 * 60);

/// Derives the exact deterministic 52-bit positive integer (`1 ..= 2^52 - 1`) sent by the
/// Browser WebClient as `LoginRequest.sessionId` from its server-issued `session_correlation_id`
/// UUID (must match `web/src/lib/webclientSessionId.ts` bit-for-bit).
#[must_use]
pub fn derive_webclient_session_id(correlation_id: Uuid) -> u64 {
    let normalized = correlation_id.to_string().to_ascii_lowercase();
    let mut h1: u32 = 0x811c_9dc5;
    let mut h2: u32 = 0x050c_5d1f;
    for (i, b) in normalized.bytes().enumerate() {
        h1 ^= u32::from(b);
        h1 = h1.wrapping_mul(0x0100_0193);
        let shifted = b.wrapping_add((i as u8).wrapping_mul(31));
        h2 ^= u32::from(shifted);
        h2 = h2.wrapping_mul(0x0100_0193);
    }
    let high20 = u64::from(h2 & 0x000f_ffff);
    let combined = (high20 << 32) | u64::from(h1);
    if combined == 0 { 1 } else { combined }
}

/// Server-issued Browser WebClient session anchor stored in `RuntimeHub` so direct WebRTC P2P
/// browser sessions (which bypass `/ws/relay`) still receive verified `actor_user_id`,
/// `webclient_correlation_id`, and `relay_mode = "webrtc"` on `/api/audit/conn`.
#[derive(Debug, Clone)]
pub struct WebClientIssuedSession {
    pub target_peer_id: String,
    pub actor_user_id: String,
    pub correlation_id: Uuid,
    pub issued_mono: Instant,
}

pub struct RuntimeHub {
    boot_id: String,
    started_mono: Instant,
    state: RwLock<LinearizedState>,
    events_tx: broadcast::Sender<SequencedEvent>,
    authz_tx: broadcast::Sender<AuthzEvent>,
    policy_epoch: AtomicU64,
    next_intent_gen: AtomicU64,
    controller_states: DashMap<SocketAddr, ControllerAddrState>,
    ws_controller_states: DashMap<SocketAddr, ControllerAddrState>,
    relay_tickets: DashMap<String, RelayTicketEntry>,
    ticket_waiters: DashMap<String, Arc<Notify>>,
    recent_transport_hints: DashMap<(String, Option<IpAddr>), RecentTransportHint>,
    peer_diagnostics: DashMap<String, PeerClientDiagnostic>,
    webclient_issued_sessions: DashMap<(String, u64), WebClientIssuedSession>,
    active_sessions: DashMap<SessionId, ActiveSession>,
    completed_sessions: RwLock<VecDeque<CompletedSession>>,
    pending_audits: RwLock<VecDeque<CompletedSession>>,
    audit_notify: Arc<Notify>,
    stun_mode: AtomicU8,
    stun_configured: AtomicBool,
    stun_settings: RwLock<StunSettingsConfig>,
    client_update_policy: RwLock<ClientUpdatePolicy>,
    client_mirror_sync: RwLock<ClientMirrorSyncState>,
    client_mirror_sync_notify: Arc<Notify>,
    public_web_url: RwLock<Option<String>>,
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
            started_mono: Instant::now(),
            state: RwLock::new(LinearizedState::default()),
            events_tx,
            authz_tx,
            policy_epoch: AtomicU64::new(1),
            next_intent_gen: AtomicU64::new(1),
            controller_states: DashMap::new(),
            ws_controller_states: DashMap::new(),
            relay_tickets: DashMap::new(),
            ticket_waiters: DashMap::new(),
            recent_transport_hints: DashMap::new(),
            peer_diagnostics: DashMap::new(),
            webclient_issued_sessions: DashMap::new(),
            active_sessions: DashMap::new(),
            completed_sessions: RwLock::new(VecDeque::new()),
            pending_audits: RwLock::new(VecDeque::new()),
            audit_notify: Arc::new(Notify::new()),
            stun_mode: AtomicU8::new(StunMode::Builtin.to_u8()),
            stun_configured: AtomicBool::new(false),
            stun_settings: RwLock::new(StunSettingsConfig::default()),
            client_update_policy: RwLock::new(ClientUpdatePolicy::default()),
            client_mirror_sync: RwLock::new(ClientMirrorSyncState::default()),
            client_mirror_sync_notify: Arc::new(Notify::new()),
            public_web_url: RwLock::new(None),
        }
    }

    /// Lock-free read of the active STUN mode for the `:21116/udp` hot packet loop.
    #[must_use]
    pub fn stun_mode(&self) -> StunMode {
        StunMode::from_u8(self.stun_mode.load(Ordering::Relaxed))
    }

    /// Returns a snapshot of the active STUN / ICE settings (mode + configured custom ICE URLs).
    #[must_use]
    pub fn stun_settings(&self) -> StunSettingsConfig {
        self.stun_settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Hot-reloads the active STUN / ICE settings (immediately observed by `:21116/udp` and
    /// `GET /admin/api/setup` with zero server restart).
    pub fn set_stun_settings(&self, settings: StunSettingsConfig) {
        self.stun_mode
            .store(settings.mode.to_u8(), Ordering::Release);
        self.stun_configured.store(true, Ordering::Release);
        let mut guard = self
            .stun_settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = settings;
    }

    /// Initializes the hub STUN mode from static `SignalConfig` only if `set_stun_settings`
    /// has not already been called (preserves compatibility for direct `SignalServer::bind` callers).
    pub fn init_stun_mode_if_unset(&self, mode: StunMode) {
        self.init_stun_settings_if_unset(StunSettingsConfig {
            mode,
            ice_servers: Vec::new(),
        });
    }

    /// Initializes the hub STUN settings only if not already configured (used by `SignalServer::bind`
    /// and `ApiState::new` so direct test harnesses inherit `ServerSetupInfo` / `SignalConfig`).
    pub fn init_stun_settings_if_unset(&self, settings: StunSettingsConfig) {
        if self
            .stun_configured
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.stun_mode
                .store(settings.mode.to_u8(), Ordering::Release);
            let mut guard = self
                .stun_settings
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = settings;
        }
    }

    /// Returns a snapshot of the active client update & minimum-version enforcement policy.
    #[must_use]
    pub fn client_update_policy(&self) -> ClientUpdatePolicy {
        self.client_update_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Hot-reloads the active client update policy (immediately observed by `:21116` signaling
    /// and `/api/client-releases` without restarting the server) and wakes the mirror sync loop.
    pub fn set_client_update_policy(&self, policy: ClientUpdatePolicy) {
        let next_mirror = policy.mirror_base_url.clone();
        {
            let mut guard = self
                .client_update_policy
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = policy;
        }
        {
            let mut sync = self
                .client_mirror_sync
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if sync.mirror_base_url != next_mirror {
                *sync = ClientMirrorSyncState {
                    mirror_base_url: next_mirror,
                    ..ClientMirrorSyncState::default()
                };
            }
        }
        self.client_mirror_sync_notify.notify_one();
    }

    /// Returns a snapshot of the live client release mirror sync state.
    #[must_use]
    pub fn client_mirror_sync_state(&self) -> ClientMirrorSyncState {
        self.client_mirror_sync
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Records a successful background mirror sync for `mirror_base_url`.
    pub fn set_client_mirror_sync_ok(
        &self,
        mirror_base_url: String,
        latest_version: String,
        asset_count: usize,
        synced_at: String,
    ) {
        let mut sync = self
            .client_mirror_sync
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *sync = ClientMirrorSyncState {
            mirror_base_url,
            latest_version: Some(latest_version),
            asset_count,
            last_synced_at: Some(synced_at),
            last_error: None,
        };
    }

    /// Records a transient mirror sync failure while preserving the last known good version.
    pub fn set_client_mirror_sync_error(&self, mirror_base_url: String, err: String) {
        let mut sync = self
            .client_mirror_sync
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sync.mirror_base_url != mirror_base_url {
            *sync = ClientMirrorSyncState {
                mirror_base_url,
                latest_version: None,
                asset_count: 0,
                last_synced_at: None,
                last_error: Some(err),
            };
        } else {
            sync.last_error = Some(err);
        }
    }

    /// Returns the `Notify` handle woken whenever `client.update_policy` changes.
    #[must_use]
    pub fn client_mirror_sync_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.client_mirror_sync_notify)
    }

    /// Resolves the active target client version (auto-synced mirror version or manual fallback).
    #[must_use]
    pub fn effective_client_target_version(&self) -> Option<String> {
        let policy = self.client_update_policy();
        let synced = self.client_mirror_sync_state();
        let synced_ver = (synced.mirror_base_url == policy.mirror_base_url)
            .then_some(synced.latest_version.as_deref())
            .flatten();
        policy.effective_target_version(synced_ver)
    }

    /// Resolves the active minimum enforced client version (auto-aligned to target or manual).
    #[must_use]
    pub fn effective_client_min_version(&self) -> Option<String> {
        let policy = self.client_update_policy();
        let synced = self.client_mirror_sync_state();
        let synced_ver = (synced.mirror_base_url == policy.mirror_base_url)
            .then_some(synced.latest_version.as_deref())
            .flatten();
        policy.effective_min_client_version(synced_ver)
    }

    /// Stores the server's validated public HTTPS web URL so signaling handlers can derive
    /// default download URLs (`{public_web_url}/downloads/{target_version}`).
    pub fn set_public_web_url(&self, url: Option<String>) {
        let mut guard = self
            .public_web_url
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = url;
    }

    /// Returns the server's configured public HTTPS web URL, if any.
    #[must_use]
    pub fn public_web_url(&self) -> Option<String> {
        self.public_web_url
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Resolves the effective `SoftwareUpdate.url` pushed over `:21116` for the current policy.
    #[must_use]
    pub fn effective_software_update_url(&self) -> Option<String> {
        let policy = self.client_update_policy();
        let synced = self.client_mirror_sync_state();
        let synced_ver = (synced.mirror_base_url == policy.mirror_base_url)
            .then_some(synced.latest_version.as_deref())
            .flatten();
        let web_url = self.public_web_url();
        policy.effective_software_update_url_with_mirror(web_url.as_deref(), synced_ver)
    }

    /// Resolves the human-friendly download URL surfaced in minimum-version rejection messages.
    #[must_use]
    pub fn effective_client_download_url(&self) -> Option<String> {
        let policy = self.client_update_policy();
        let synced = self.client_mirror_sync_state();
        let synced_ver = (synced.mirror_base_url == policy.mirror_base_url)
            .then_some(synced.latest_version.as_deref())
            .flatten();
        let web_url = self.public_web_url();
        policy.effective_download_page_url_with_mirror(web_url.as_deref(), synced_ver)
    }

    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started_mono.elapsed().as_secs()
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SequencedEvent> {
        self.events_tx.subscribe()
    }

    #[must_use]
    pub fn subscribe_authz(&self) -> broadcast::Receiver<AuthzEvent> {
        self.authz_tx.subscribe()
    }

    #[must_use]
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    pub fn bump_policy_epoch(&self) -> u64 {
        self.policy_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Publishes an in-process authorization/policy invalidation event, increments `policy_epoch`
    /// as a re-evaluation dirty marker, and performs **targeted cancellation ONLY** of waiting
    /// relay tickets and pending signaling intents that match a confirmed-invalidated principal
    /// or blocked/pending target device. Unrelated waiting tickets are never cancelled — they
    /// simply observe the bumped `policy_epoch` and re-evaluate against the DB.
    pub fn emit_authz(&self, event: AuthzEvent) {
        let _ = self.bump_policy_epoch();
        let now = Instant::now();
        match &event {
            AuthzEvent::DevicePolicyChanged { peer_id, status } if status != "approved" => {
                // Dekker ordering: cancel matching relay tickets BEFORE scanning active_sessions
                // so a concurrent `register_relay_session` (which inserts into active_sessions
                // then checks `ticket.cancel.is_cancelled()`) cannot slip through both checks.
                let mut ticket_cancels = Vec::new();
                self.relay_tickets.retain(|_, entry| {
                    if entry.ticket.target_peer_id == *peer_id {
                        ticket_cancels.push(entry.ticket.cancel.clone());
                        false
                    } else {
                        true
                    }
                });
                for c in ticket_cancels {
                    c.cancel();
                }
                let mut session_cancels = Vec::new();
                for entry in self.active_sessions.iter() {
                    // P1-03: Disconnect BOTH WebClient and native relay sessions targeting a blocked device.
                    if entry.target_peer_id == *peer_id {
                        session_cancels.push(entry.cancel.clone());
                    }
                }
                for c in session_cancels {
                    c.cancel();
                }
                for map in [&self.controller_states, &self.ws_controller_states] {
                    for mut state in map.iter_mut() {
                        if let Some(intent) = state.intent.as_mut()
                            && intent.target_peer_id == *peer_id
                        {
                            intent.terminated = true;
                            intent.expires_at =
                                intent.expires_at.min(now + Duration::from_secs(30));
                        }
                    }
                }
            }
            AuthzEvent::UserChanged {
                user_id,
                token_version,
                is_active,
                ..
            } => {
                let mut ticket_cancels = Vec::new();
                self.relay_tickets.retain(|_, entry| {
                    let hit = entry.ticket.verified_caller.as_ref().is_some_and(|c| {
                        c.user_id == *user_id && (!*is_active || c.token_version != *token_version)
                    }) || (entry.ticket.actor_user_id.as_deref()
                        == Some(user_id.as_str())
                        && !*is_active);
                    if hit {
                        ticket_cancels.push(entry.ticket.cancel.clone());
                        false
                    } else {
                        true
                    }
                });
                for c in ticket_cancels {
                    c.cancel();
                }
                let mut session_cancels = Vec::new();
                for entry in self.active_sessions.iter() {
                    // P1-03: Disconnect BOTH WebClient and native authenticated sessions when the
                    // account is disabled or its token_version changes (including missing version).
                    if entry.actor_user_id.as_deref() == Some(user_id.as_str())
                        && (!*is_active || entry.token_version != Some(*token_version))
                    {
                        session_cancels.push(entry.cancel.clone());
                    }
                }
                for c in session_cancels {
                    c.cancel();
                }
                for map in [&self.controller_states, &self.ws_controller_states] {
                    for mut state in map.iter_mut() {
                        if let Some(intent) = state.intent.as_mut()
                            && intent.verified_caller.as_ref().is_some_and(|c| {
                                c.user_id == *user_id
                                    && (!*is_active || c.token_version != *token_version)
                            })
                        {
                            intent.terminated = true;
                            intent.expires_at =
                                intent.expires_at.min(now + Duration::from_secs(30));
                        }
                    }
                }
            }
            AuthzEvent::TokenRevoked { token_id, .. } => {
                let mut ticket_cancels = Vec::new();
                self.relay_tickets.retain(|_, entry| {
                    let hit = entry
                        .ticket
                        .verified_caller
                        .as_ref()
                        .is_some_and(|c| c.token_id == *token_id);
                    if hit {
                        ticket_cancels.push(entry.ticket.cancel.clone());
                        false
                    } else {
                        true
                    }
                });
                for c in ticket_cancels {
                    c.cancel();
                }
                let mut session_cancels = Vec::new();
                for entry in self.active_sessions.iter() {
                    if entry.token_id.as_deref() == Some(token_id.as_str()) {
                        session_cancels.push(entry.cancel.clone());
                    }
                }
                for c in session_cancels {
                    c.cancel();
                }
                for map in [&self.controller_states, &self.ws_controller_states] {
                    for mut state in map.iter_mut() {
                        if let Some(intent) = state.intent.as_mut()
                            && intent
                                .verified_caller
                                .as_ref()
                                .is_some_and(|c| c.token_id == *token_id)
                        {
                            intent.terminated = true;
                            intent.expires_at =
                                intent.expires_at.min(now + Duration::from_secs(30));
                        }
                    }
                }
            }
            AuthzEvent::IdentityRevoked { identity_id, .. } => {
                let mut ticket_cancels = Vec::new();
                self.relay_tickets.retain(|_, entry| {
                    let hit = entry.ticket.verified_caller.as_ref().is_some_and(|c| {
                        c.oidc_identity_id.as_deref() == Some(identity_id.as_str())
                    }) || entry.ticket.oidc_identity_id.as_deref()
                        == Some(identity_id.as_str());
                    if hit {
                        ticket_cancels.push(entry.ticket.cancel.clone());
                        false
                    } else {
                        true
                    }
                });
                for c in ticket_cancels {
                    c.cancel();
                }
                let mut session_cancels = Vec::new();
                for entry in self.active_sessions.iter() {
                    if entry.oidc_identity_id.as_deref() == Some(identity_id.as_str()) {
                        session_cancels.push(entry.cancel.clone());
                    }
                }
                for c in session_cancels {
                    c.cancel();
                }
                for map in [&self.controller_states, &self.ws_controller_states] {
                    for mut state in map.iter_mut() {
                        if let Some(intent) = state.intent.as_mut()
                            && intent.verified_caller.as_ref().is_some_and(|c| {
                                c.oidc_identity_id.as_deref() == Some(identity_id.as_str())
                            })
                        {
                            intent.terminated = true;
                            intent.expires_at =
                                intent.expires_at.min(now + Duration::from_secs(30));
                        }
                    }
                }
            }
            AuthzEvent::FamilyRevoked { user_id, family_id } => {
                let mut ticket_cancels = Vec::new();
                self.relay_tickets.retain(|_, entry| {
                    let hit = entry.ticket.actor_user_id.as_deref() == Some(user_id.as_str())
                        && entry.ticket.session_family_id.as_deref() == Some(family_id.as_str());
                    if hit {
                        ticket_cancels.push(entry.ticket.cancel.clone());
                        false
                    } else {
                        true
                    }
                });
                for c in ticket_cancels {
                    c.cancel();
                }
                let mut session_cancels = Vec::new();
                for entry in self.active_sessions.iter() {
                    if entry.actor_user_id.as_deref() == Some(user_id.as_str())
                        && entry.session_family_id.as_deref() == Some(family_id.as_str())
                    {
                        session_cancels.push(entry.cancel.clone());
                    }
                }
                for c in session_cancels {
                    c.cancel();
                }
                for map in [&self.controller_states, &self.ws_controller_states] {
                    for mut state in map.iter_mut() {
                        if let Some(intent) = state.intent.as_mut()
                            && intent.verified_caller.as_ref().is_some_and(|c| {
                                c.user_id == *user_id
                                    && c.session_family_id.as_deref() == Some(family_id.as_str())
                            })
                        {
                            intent.terminated = true;
                            intent.expires_at =
                                intent.expires_at.min(now + Duration::from_secs(30));
                        }
                    }
                }
            }
            AuthzEvent::OidcProviderDisabled { provider_id } => {
                let mut ticket_cancels = Vec::new();
                self.relay_tickets.retain(|_, entry| {
                    let hit = entry.ticket.oidc_provider_id.as_deref()
                        == Some(provider_id.as_str())
                        || entry.ticket.verified_caller.as_ref().is_some_and(|c| {
                            c.oidc_provider_id.as_deref() == Some(provider_id.as_str())
                        });
                    if hit {
                        ticket_cancels.push(entry.ticket.cancel.clone());
                        false
                    } else {
                        true
                    }
                });
                for c in ticket_cancels {
                    c.cancel();
                }
                let mut session_cancels = Vec::new();
                for entry in self.active_sessions.iter() {
                    if entry.oidc_provider_id.as_deref() == Some(provider_id.as_str()) {
                        session_cancels.push(entry.cancel.clone());
                    }
                }
                for c in session_cancels {
                    c.cancel();
                }
                for map in [&self.controller_states, &self.ws_controller_states] {
                    for mut state in map.iter_mut() {
                        if let Some(intent) = state.intent.as_mut()
                            && intent.verified_caller.as_ref().is_some_and(|c| {
                                c.oidc_provider_id.as_deref() == Some(provider_id.as_str())
                            })
                        {
                            intent.terminated = true;
                            intent.expires_at =
                                intent.expires_at.min(now + Duration::from_secs(30));
                        }
                    }
                }
            }
            AuthzEvent::DevicePolicyChanged { .. }
            | AuthzEvent::DeviceOwnershipChanged { .. }
            | AuthzEvent::GroupAclChanged { .. }
            | AuthzEvent::SystemPolicyChanged => {
                // Policy epoch already bumped; waiting tickets/intents re-validate against DB
                // without blindly disconnecting unrelated devices.
            }
        }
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
        const MAX_PEERS: usize = 200_000;
        if guard.peers.len() >= MAX_PEERS && !guard.peers.contains_key(peer_id) {
            let dirty_peer_ids: std::collections::HashSet<String> = guard
                .dirty_peers
                .keys()
                .map(|(pid, _)| pid.clone())
                .collect();
            guard
                .peers
                .retain(|pid, p| p.online || dirty_peer_ids.contains(pid));
            if guard.peers.len() >= MAX_PEERS {
                return None;
            }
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
        const MAX_DIRTY_PEERS: usize = 100_000;
        let dirty_key = (peer_id.to_owned(), binding.clone());
        if guard.dirty_peers.len() < MAX_DIRTY_PEERS || guard.dirty_peers.contains_key(&dirty_key) {
            guard.dirty_peers.insert(
                dirty_key,
                DirtyPresence {
                    peer_id: peer_id.to_owned(),
                    binding: binding.clone(),
                    last_ip: ip_str.clone(),
                    last_seen_utc: now_utc,
                },
            );
        }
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
        const MAX_DIRTY_PEERS: usize = 100_000;
        let dirty_key = (peer_id.to_owned(), binding.clone());
        if guard.dirty_peers.len() < MAX_DIRTY_PEERS || guard.dirty_peers.contains_key(&dirty_key) {
            guard.dirty_peers.insert(
                dirty_key,
                DirtyPresence {
                    peer_id: peer_id.to_owned(),
                    binding,
                    last_ip: ip_str,
                    last_seen_utc: now_utc,
                },
            );
        }
        Some(guard.seq)
    }

    /// Atomically refreshes an already-online UDP presence entry ONLY IF it is still
    /// currently tracked as UDP (`via_tcp == false`) at the exact same `socket_addr` and
    /// `PeerBinding` (R2-P1-01 / PERF-06). Prevents an out-of-order UDP `RegisterPeer` from
    /// clobbering a newer TCP registration or new `RegisterPk` IP.
    pub fn try_refresh_udp_heartbeat_bound(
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
            || entry.via_tcp
            || entry.socket_addr != norm_addr
            || (expected_binding.is_some() && entry.binding.as_ref() != expected_binding)
        {
            return None;
        }
        entry.last_seen_mono = now_mono;
        entry.last_seen_utc = now_utc;
        let binding = entry.binding.clone();
        const MAX_DIRTY_PEERS: usize = 100_000;
        let dirty_key = (peer_id.to_owned(), binding.clone());
        if guard.dirty_peers.len() < MAX_DIRTY_PEERS || guard.dirty_peers.contains_key(&dirty_key) {
            guard.dirty_peers.insert(
                dirty_key,
                DirtyPresence {
                    peer_id: peer_id.to_owned(),
                    binding,
                    last_ip: ip_str,
                    last_seen_utc: now_utc,
                },
            );
        }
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
    /// Also evicts long-offline peers past [`DEFAULT_OFFLINE_PEER_RETENTION`] or
    /// [`MAX_OFFLINE_PEERS`] that have no pending DB presence flush (N16).
    pub fn expire_stale_peers(&self, ttl: Duration) -> usize {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let expired = self.expire_stale_peers_locked(&mut guard, ttl);
        let _ = Self::evict_stale_offline_peers_locked(
            &mut guard,
            Instant::now(),
            DEFAULT_OFFLINE_PEER_RETENTION,
            MAX_OFFLINE_PEERS,
        );
        expired
    }

    /// Evicts offline peers whose `last_seen_mono` has exceeded `offline_retention` or that
    /// exceed `max_offline` (oldest-first), skipping online peers and any peer with an
    /// unflushed entry in `dirty_peers` (N16).
    pub fn evict_stale_offline_peers(
        &self,
        offline_retention: Duration,
        max_offline: usize,
    ) -> usize {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        Self::evict_stale_offline_peers_locked(
            &mut guard,
            Instant::now(),
            offline_retention,
            max_offline,
        )
    }

    fn evict_stale_offline_peers_locked(
        guard: &mut LinearizedState,
        now_mono: Instant,
        offline_retention: Duration,
        max_offline: usize,
    ) -> usize {
        let mut offline_count: usize = 0;
        let mut has_aged_offline = false;
        for entry in guard.peers.values() {
            if !entry.online {
                offline_count = offline_count.saturating_add(1);
                if now_mono.saturating_duration_since(entry.last_seen_mono) >= offline_retention {
                    has_aged_offline = true;
                }
            }
        }
        if !has_aged_offline && offline_count <= max_offline {
            return 0;
        }

        let dirty_peer_ids: std::collections::HashSet<String> = guard
            .dirty_peers
            .keys()
            .map(|(peer_id, _)| peer_id.clone())
            .collect();

        let before = guard.peers.len();
        if has_aged_offline {
            guard.peers.retain(|peer_id, entry| {
                entry.online
                    || now_mono.saturating_duration_since(entry.last_seen_mono) < offline_retention
                    || dirty_peer_ids.contains(peer_id)
            });
        }

        let remaining_offline = guard.peers.values().filter(|entry| !entry.online).count();
        if remaining_offline > max_offline {
            let excess = remaining_offline - max_offline;
            let mut candidates: Vec<(String, Instant)> = guard
                .peers
                .iter()
                .filter(|(peer_id, entry)| !entry.online && !dirty_peer_ids.contains(*peer_id))
                .map(|(peer_id, entry)| (peer_id.clone(), entry.last_seen_mono))
                .collect();
            candidates.sort_by_key(|(_, last_seen)| *last_seen);
            for (peer_id, _) in candidates.into_iter().take(excess) {
                guard.peers.remove(&peer_id);
            }
        }

        let evicted = before.saturating_sub(guard.peers.len());
        if evicted > 0 {
            metrics::counter!("cinder_hub_offline_peers_evicted_total").increment(evicted as u64);
        }
        evicted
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
        // PERF-07: Fast-path read lock when no online peer has expired (99.9% steady-state),
        // avoiding global write-lock contention with concurrent heartbeats.
        let now_mono = Instant::now();
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let any_expired = guard
                .peers
                .values()
                .any(|p| p.online && now_mono.saturating_duration_since(p.last_seen_mono) >= ttl);
            if !any_expired {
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
                return PresenceSnapshot {
                    boot_id: self.boot_id.clone(),
                    snapshot_seq: guard.seq,
                    items,
                };
            }
        }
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

    fn controller_map(&self, is_ws: bool) -> &DashMap<SocketAddr, ControllerAddrState> {
        if is_ws {
            &self.ws_controller_states
        } else {
            &self.controller_states
        }
    }

    /// Atomically installs `conn_id` as the active TCP owner for `controller_addr` (monotonic CAS)
    /// and transfers any unexpired unanswered negotiation state from a superseded connection into
    /// the per-target handover quarantine before clearing the stale intent.
    pub fn on_tcp_session_registered(&self, controller_addr: SocketAddr, conn_id: u64) -> bool {
        self.on_session_registered_in(controller_addr, conn_id, false)
    }

    /// Separate-table WebSocket `/ws/id` equivalent of [`Self::on_tcp_session_registered`] so
    /// native TCP and WS signaling sessions sharing a NAT `(ip, port)` never evict or quarantine
    /// each other regardless of arrival order (audit #09).
    pub fn on_ws_session_registered(&self, controller_addr: SocketAddr, conn_id: u64) -> bool {
        self.on_session_registered_in(controller_addr, conn_id, true)
    }

    fn on_session_registered_in(
        &self,
        controller_addr: SocketAddr,
        conn_id: u64,
        is_ws: bool,
    ) -> bool {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let map = self.controller_map(is_ws);
        if map.len() >= MAX_CONTROLLER_STATES && !map.contains_key(&key) {
            map.retain(|_, s| {
                s.prune_expired(now);
                !s.is_reclaimable()
            });
            if map.len() >= MAX_CONTROLLER_STATES {
                return false;
            }
        }
        let mut entry = map.entry(key).or_default();
        entry.prune_expired(now);
        if conn_id <= entry.high_water_tcp_conn_id {
            return false;
        }
        entry.high_water_tcp_conn_id = conn_id;
        entry.high_water_tombstone_until = None;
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
        self.on_session_unregistered_in(controller_addr, conn_id, false)
    }

    pub fn on_ws_session_unregistered(&self, controller_addr: SocketAddr, conn_id: u64) -> bool {
        self.on_session_unregistered_in(controller_addr, conn_id, true)
    }

    fn on_session_unregistered_in(
        &self,
        controller_addr: SocketAddr,
        conn_id: u64,
        is_ws: bool,
    ) -> bool {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_map(is_ws).entry(key) else {
            return false;
        };
        let state = occ.get_mut();
        state.prune_expired(now);
        if state.active_tcp_conn_id == Some(conn_id) {
            state.active_tcp_conn_id = None;
        }
        if state.high_water_tcp_conn_id > 0 {
            let tombstone_until = now + HIGH_WATER_TOMBSTONE_TTL;
            state.high_water_tombstone_until = Some(
                state
                    .high_water_tombstone_until
                    .map_or(tombstone_until, |prev| prev.max(tombstone_until)),
            );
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

    /// Checks whether `relay_uuid` belongs to an unexpired quarantined WebSocket signaling intent
    /// on `controller_addr`, ensuring late host `RelayResponse` frames from a closed WS session
    /// are dropped even if a native TCP session later opens on the exact same `(ip, port)` (audit #09).
    #[must_use]
    pub fn is_ws_relay_uuid_quarantined(
        &self,
        controller_addr: SocketAddr,
        relay_uuid: &str,
    ) -> bool {
        if relay_uuid.is_empty() {
            return false;
        }
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        self.ws_controller_states.get(&key).is_some_and(|state| {
            state.quarantines.values().any(|q| {
                q.expires_at > now
                    && (q.relay_uuid_overflow
                        || q.superseded_relay_uuids.iter().any(|u| u == relay_uuid))
            })
        })
    }

    /// Returns `true` if a recently closed or superseded WS signaling session on `controller_addr`
    /// has an active empty-UUID `RelayResponse` ambiguity quarantine window (reaudit #01).
    #[must_use]
    pub fn is_ws_empty_relay_quarantined(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
    ) -> bool {
        self.is_empty_relay_quarantined_in(controller_addr, host_id, true)
    }

    #[must_use]
    pub fn is_native_empty_relay_quarantined(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
    ) -> bool {
        self.is_empty_relay_quarantined_in(controller_addr, host_id, false)
    }

    fn is_empty_relay_quarantined_in(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
        is_ws: bool,
    ) -> bool {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        self.controller_map(is_ws).get(&key).is_some_and(|state| {
            if let Some(hid) = host_id {
                state
                    .quarantines
                    .get(hid)
                    .is_some_and(|q| q.ambiguous_empty_relay_until.is_some_and(|t| t > now))
            } else {
                state
                    .quarantines
                    .values()
                    .any(|q| q.ambiguous_empty_relay_until.is_some_and(|t| t > now))
            }
        })
    }

    /// Returns the currently active TCP connection instance ID for `controller_addr`, if any.
    #[must_use]
    pub fn active_tcp_conn_id(&self, controller_addr: SocketAddr) -> Option<u64> {
        let key = normalize_socket_addr(controller_addr);
        self.controller_states
            .get(&key)
            .and_then(|s| s.active_tcp_conn_id)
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
        req: IntentUpsertRequest,
    ) -> Option<PendingConnectionIntent> {
        self.upsert_intent_checked_in(req, false)
    }

    pub fn upsert_ws_intent_checked(
        &self,
        req: IntentUpsertRequest,
    ) -> Option<PendingConnectionIntent> {
        self.upsert_intent_checked_in(req, true)
    }

    fn upsert_intent_checked_in(
        &self,
        mut req: IntentUpsertRequest,
        is_ws: bool,
    ) -> Option<PendingConnectionIntent> {
        req.controller_addr = normalize_socket_addr(req.controller_addr);
        let key = req.controller_addr;
        let map = self.controller_map(is_ws);
        if map.len() >= MAX_CONTROLLER_STATES && !map.contains_key(&key) {
            map.retain(|_, s| {
                s.prune_expired(req.now);
                !s.is_reclaimable()
            });
            if map.len() >= MAX_CONTROLLER_STATES {
                return None;
            }
        }
        let mut entry = map.entry(key).or_default();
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
                existing.verified_caller = req.verified_caller;
                existing.checked_epoch = req.checked_epoch;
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
                verified_caller: req.verified_caller,
                checked_epoch: req.checked_epoch,
                terminated: false,
                created_at: req.now,
                expires_at: req.expires_at,
                ever_sent_punch_hole: false,
                sent_punch_count: 0,
                in_flight_punch_count: 0,
                outstanding_punch_replies: 0,
                ever_sent_relay_request: false,
                sent_relay_count: 0,
                in_flight_relay_count: 0,
                outstanding_relay_replies: 0,
                relay_uuids: Vec::new(),
                relay_uuid_counts: HashMap::new(),
                ice_session_keys: Vec::new(),
                ice_key_counts: HashMap::new(),
                offer_ice_session_keys: Vec::new(),
                offer_ice_key_counts: HashMap::new(),
                has_webrtc_offer: false,
                webrtc_offer_count: 0,
                in_flight_webrtc_offer_count: 0,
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
                existing.verified_caller = req.verified_caller;
                existing.checked_epoch = req.checked_epoch;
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
            verified_caller: req.verified_caller,
            checked_epoch: req.checked_epoch,
            terminated: false,
            created_at: req.now,
            expires_at: req.expires_at,
            ever_sent_punch_hole: false,
            sent_punch_count: 0,
            in_flight_punch_count: 0,
            outstanding_punch_replies: 0,
            ever_sent_relay_request: false,
            sent_relay_count: 0,
            in_flight_relay_count: 0,
            outstanding_relay_replies: 0,
            relay_uuids: Vec::new(),
            relay_uuid_counts: HashMap::new(),
            ice_session_keys: Vec::new(),
            ice_key_counts: HashMap::new(),
            offer_ice_session_keys: Vec::new(),
            offer_ice_key_counts: HashMap::new(),
            has_webrtc_offer: false,
            webrtc_offer_count: 0,
            in_flight_webrtc_offer_count: 0,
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
        self.match_intent_in(controller_addr, expected_target, false)
    }

    pub fn match_ws_intent(
        &self,
        controller_addr: SocketAddr,
        expected_target: Option<&str>,
    ) -> Option<PendingConnectionIntent> {
        self.match_intent_in(controller_addr, expected_target, true)
    }

    fn match_intent_in(
        &self,
        controller_addr: SocketAddr,
        expected_target: Option<&str>,
        is_ws: bool,
    ) -> Option<PendingConnectionIntent> {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_map(is_ws).entry(key) else {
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
        self.is_intent_current_in(controller_addr, expected_conn_id, expected_gen, false)
    }

    #[must_use]
    pub fn is_ws_intent_current(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
    ) -> bool {
        self.is_intent_current_in(controller_addr, expected_conn_id, expected_gen, true)
    }

    fn is_intent_current_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        is_ws: bool,
    ) -> bool {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Some(state) = self.controller_map(is_ws).get(&key) else {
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
        self.terminate_intent_if_conn_in(controller_addr, expected_conn_id, new_expires_at, false);
    }

    pub fn terminate_ws_intent_if_conn(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        new_expires_at: Instant,
    ) {
        self.terminate_intent_if_conn_in(controller_addr, expected_conn_id, new_expires_at, true);
    }

    fn terminate_intent_if_conn_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        new_expires_at: Instant,
        is_ws: bool,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_map(is_ws).get_mut(&key) {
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

    /// Terminates a specific intent generation after a real-time revalidation gate rejects it.
    pub fn terminate_intent_by_gen(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
    ) {
        self.terminate_intent_by_gen_in(controller_addr, expected_conn_id, expected_gen, false);
    }

    pub fn terminate_ws_intent_by_gen(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
    ) {
        self.terminate_intent_by_gen_in(controller_addr, expected_conn_id, expected_gen, true);
    }

    fn terminate_intent_by_gen_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        is_ws: bool,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_map(is_ws).get_mut(&key)
            && let Some(intent) = state.intent.as_mut()
            && intent.controller_conn_id == expected_conn_id
            && intent.intent_gen == expected_gen
        {
            intent.terminated = true;
        }
    }

    /// Refreshes an intent's `checked_epoch` and verified caller after passing real-time DB revalidation.
    pub fn refresh_intent_revalidation(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        new_epoch: u64,
        refreshed_caller: Option<VerifiedUserToken>,
    ) {
        self.refresh_intent_revalidation_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            new_epoch,
            refreshed_caller,
            false,
        );
    }

    pub fn refresh_ws_intent_revalidation(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        new_epoch: u64,
        refreshed_caller: Option<VerifiedUserToken>,
    ) {
        self.refresh_intent_revalidation_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            new_epoch,
            refreshed_caller,
            true,
        );
    }

    fn refresh_intent_revalidation_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        new_epoch: u64,
        refreshed_caller: Option<VerifiedUserToken>,
        is_ws: bool,
    ) {
        let key = normalize_socket_addr(controller_addr);
        if let Some(mut state) = self.controller_map(is_ws).get_mut(&key)
            && let Some(intent) = state.intent.as_mut()
            && !intent.terminated
            && intent.controller_conn_id == expected_conn_id
            && intent.intent_gen == expected_gen
        {
            intent.checked_epoch = new_epoch;
            intent.verified_caller = refreshed_caller;
        }
    }

    /// Records an in-flight outbound `PunchHole` / `FetchLocalAddr` on `(expected_conn_id, expected_gen)`.
    /// Callers MUST later call [`Self::settle_outbound_punch_hole`] with the delivery outcome so
    /// in-flight sends settle accurately even if a handover occurred while awaiting delivery (S2a).
    pub fn record_outbound_punch_hole(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        has_webrtc_offer: bool,
    ) -> Option<OutboundPunchToken> {
        self.record_outbound_punch_hole_with_offer(
            controller_addr,
            expected_conn_id,
            expected_gen,
            has_webrtc_offer,
            "",
        )
    }

    /// Variant of [`Self::record_outbound_punch_hole`] that also extracts DTLS fingerprint
    /// session keys from `webrtc_sdp_offer` for S1a early reverse ICE attribution.
    pub fn record_outbound_punch_hole_with_offer(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        has_webrtc_offer: bool,
        webrtc_sdp_offer: &str,
    ) -> Option<OutboundPunchToken> {
        self.record_outbound_punch_hole_with_offer_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            has_webrtc_offer,
            webrtc_sdp_offer,
            false,
        )
    }

    pub fn record_ws_outbound_punch_hole_with_offer(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        has_webrtc_offer: bool,
        webrtc_sdp_offer: &str,
    ) -> Option<OutboundPunchToken> {
        self.record_outbound_punch_hole_with_offer_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            has_webrtc_offer,
            webrtc_sdp_offer,
            true,
        )
    }

    fn record_outbound_punch_hole_with_offer_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        has_webrtc_offer: bool,
        webrtc_sdp_offer: &str,
        is_ws: bool,
    ) -> Option<OutboundPunchToken> {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut state = self.controller_map(is_ws).get_mut(&key)?;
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
        let offer_fingerprints = if has_webrtc_offer {
            extract_sdp_dtls_fingerprints(webrtc_sdp_offer)
        } else {
            Vec::new()
        };
        let new_fp_count = offer_fingerprints
            .iter()
            .filter(|fp| !intent.offer_ice_session_keys.contains(fp))
            .count();
        if intent.offer_ice_session_keys.len() + new_fp_count > MAX_INTENT_CORRELATION_ITEMS {
            return None;
        }
        intent.in_flight_punch_count = intent.in_flight_punch_count.saturating_add(1);
        intent.outstanding_punch_replies = intent.outstanding_punch_replies.saturating_add(1);
        if has_webrtc_offer {
            intent.in_flight_webrtc_offer_count =
                intent.in_flight_webrtc_offer_count.saturating_add(1);
            for fp in &offer_fingerprints {
                if !intent.offer_ice_session_keys.contains(fp) {
                    intent.offer_ice_session_keys.push(fp.clone());
                }
                let entry = intent
                    .offer_ice_key_counts
                    .entry(fp.clone())
                    .or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
            }
        }
        Some(OutboundPunchToken {
            target_peer_id: intent.target_peer_id.clone(),
            has_webrtc_offer,
            offer_fingerprints,
        })
    }

    /// Settles an in-flight outbound `PunchHole` / `FetchLocalAddr` delivery on either the still-active
    /// intent OR the handover quarantine bucket if a handover superseded the intent mid-flight (S2a).
    pub fn settle_outbound_punch_hole(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundPunchToken,
        succeeded: bool,
    ) {
        self.settle_outbound_punch_hole_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            succeeded,
            false,
        );
    }

    pub fn settle_ws_outbound_punch_hole(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundPunchToken,
        succeeded: bool,
    ) {
        self.settle_outbound_punch_hole_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            succeeded,
            true,
        );
    }

    fn settle_outbound_punch_hole_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundPunchToken,
        succeeded: bool,
        is_ws: bool,
    ) {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_map(is_ws).entry(key) else {
            return;
        };
        let state = occ.get_mut();
        if let Some(intent) = state.intent.as_mut()
            && intent.intent_gen == expected_gen
            && intent.controller_conn_id == expected_conn_id
        {
            intent.in_flight_punch_count = intent.in_flight_punch_count.saturating_sub(1);
            if succeeded {
                intent.sent_punch_count = intent.sent_punch_count.saturating_add(1);
                intent.ever_sent_punch_hole = true;
            } else {
                intent.outstanding_punch_replies =
                    intent.outstanding_punch_replies.saturating_sub(1);
            }
            if token.has_webrtc_offer {
                intent.in_flight_webrtc_offer_count =
                    intent.in_flight_webrtc_offer_count.saturating_sub(1);
                if succeeded {
                    intent.webrtc_offer_count = intent.webrtc_offer_count.saturating_add(1);
                    intent.has_webrtc_offer = true;
                }
                for fp in &token.offer_fingerprints {
                    if let Some(counts) = intent.offer_ice_key_counts.get_mut(fp) {
                        counts.0 = counts.0.saturating_sub(1);
                        if succeeded {
                            counts.1 = counts.1.saturating_add(1);
                        }
                        if counts.0 == 0 && counts.1 == 0 {
                            intent.offer_ice_key_counts.remove(fp);
                            if let Some(pos) =
                                intent.offer_ice_session_keys.iter().position(|k| k == fp)
                            {
                                intent.offer_ice_session_keys.remove(pos);
                            }
                        }
                    }
                }
            }
        } else if let Some(q) = state.quarantines.get_mut(&token.target_peer_id) {
            q.settle_in_flight_punch(&token, succeeded);
        }
        state.prune_expired(now);
        if state.is_reclaimable() {
            occ.remove();
        }
    }

    pub fn rollback_outbound_punch_hole(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundPunchToken,
    ) {
        self.settle_outbound_punch_hole(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            false,
        );
    }

    /// Records an in-flight outbound controller-initiated `RequestRelay` on `(expected_conn_id, expected_gen)`.
    /// Returns a transactional [`OutboundRelayToken`] on success, or `None` if the intent was
    /// terminated, expired, superseded, OR if the correlation table reached
    /// [`MAX_INTENT_CORRELATION_ITEMS`] (S2/S2a: fail closed BEFORE minting a ticket or forwarding).
    pub fn record_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        relay_uuid: &str,
    ) -> Option<OutboundRelayToken> {
        self.record_outbound_relay_request_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            relay_uuid,
            false,
        )
    }

    pub fn record_ws_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        relay_uuid: &str,
    ) -> Option<OutboundRelayToken> {
        self.record_outbound_relay_request_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            relay_uuid,
            true,
        )
    }

    fn record_outbound_relay_request_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        relay_uuid: &str,
        is_ws: bool,
    ) -> Option<OutboundRelayToken> {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut state = self.controller_map(is_ws).get_mut(&key)?;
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
        if !relay_uuid.is_empty() {
            if !intent.relay_uuids.iter().any(|u| u == relay_uuid) {
                if intent.relay_uuids.len() >= MAX_INTENT_CORRELATION_ITEMS {
                    return None;
                }
                intent.relay_uuids.push(relay_uuid.to_owned());
            }
            let entry = intent
                .relay_uuid_counts
                .entry(relay_uuid.to_owned())
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
        }
        intent.in_flight_relay_count = intent.in_flight_relay_count.saturating_add(1);
        intent.outstanding_relay_replies = intent.outstanding_relay_replies.saturating_add(1);
        Some(OutboundRelayToken {
            target_peer_id: intent.target_peer_id.clone(),
            relay_uuid: relay_uuid.to_owned(),
        })
    }

    /// Settles an in-flight outbound `RequestRelay` on either the still-active intent OR the
    /// handover quarantine bucket if a handover occurred while delivery was awaiting (S2a).
    pub fn settle_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundRelayToken,
        succeeded: bool,
    ) {
        self.settle_outbound_relay_request_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            succeeded,
            false,
        );
    }

    pub fn settle_ws_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundRelayToken,
        succeeded: bool,
    ) {
        self.settle_outbound_relay_request_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            succeeded,
            true,
        );
    }

    fn settle_outbound_relay_request_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundRelayToken,
        succeeded: bool,
        is_ws: bool,
    ) {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_map(is_ws).entry(key) else {
            return;
        };
        let state = occ.get_mut();
        if let Some(intent) = state.intent.as_mut()
            && intent.intent_gen == expected_gen
            && intent.controller_conn_id == expected_conn_id
        {
            intent.in_flight_relay_count = intent.in_flight_relay_count.saturating_sub(1);
            if succeeded {
                intent.sent_relay_count = intent.sent_relay_count.saturating_add(1);
                intent.ever_sent_relay_request = true;
            } else {
                intent.outstanding_relay_replies =
                    intent.outstanding_relay_replies.saturating_sub(1);
            }
            if !token.relay_uuid.is_empty()
                && let Some(counts) = intent.relay_uuid_counts.get_mut(&token.relay_uuid)
            {
                counts.0 = counts.0.saturating_sub(1);
                if succeeded {
                    counts.1 = counts.1.saturating_add(1);
                }
                if counts.0 == 0 && counts.1 == 0 {
                    intent.relay_uuid_counts.remove(&token.relay_uuid);
                    if let Some(pos) = intent
                        .relay_uuids
                        .iter()
                        .position(|u| u == &token.relay_uuid)
                    {
                        intent.relay_uuids.remove(pos);
                    }
                }
            }
        } else if let Some(q) = state.quarantines.get_mut(&token.target_peer_id) {
            q.settle_in_flight_relay(&token.relay_uuid, succeeded);
        }
        state.prune_expired(now);
        if state.is_reclaimable() {
            occ.remove();
        }
    }

    pub fn rollback_outbound_relay_request(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundRelayToken,
    ) {
        self.settle_outbound_relay_request(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            false,
        );
    }

    /// Records an in-flight controller -> host `IceCandidate.session_key` on `(expected_conn_id, expected_gen)`.
    /// Returns `None` if the intent is inactive or `ice_session_keys` reached capacity (S2/S2a).
    pub fn record_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        session_key: &str,
    ) -> Option<OutboundIceToken> {
        self.record_outbound_ice_session_key_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            session_key,
            false,
        )
    }

    pub fn record_ws_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        session_key: &str,
    ) -> Option<OutboundIceToken> {
        self.record_outbound_ice_session_key_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            session_key,
            true,
        )
    }

    fn record_outbound_ice_session_key_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        session_key: &str,
        is_ws: bool,
    ) -> Option<OutboundIceToken> {
        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let mut state = self.controller_map(is_ws).get_mut(&key)?;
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
        if !session_key.is_empty() {
            if !intent
                .ice_session_keys
                .iter()
                .any(|k| k.eq_ignore_ascii_case(session_key))
            {
                if intent.ice_session_keys.len() >= MAX_INTENT_CORRELATION_ITEMS {
                    return None;
                }
                intent.ice_session_keys.push(session_key.to_owned());
            }
            let norm = session_key.trim().to_ascii_lowercase();
            let entry = intent.ice_key_counts.entry(norm).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
        }
        Some(OutboundIceToken {
            target_peer_id: intent.target_peer_id.clone(),
            session_key: session_key.to_owned(),
        })
    }

    pub fn settle_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundIceToken,
        succeeded: bool,
    ) {
        self.settle_outbound_ice_session_key_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            succeeded,
            false,
        );
    }

    pub fn settle_ws_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundIceToken,
        succeeded: bool,
    ) {
        self.settle_outbound_ice_session_key_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            succeeded,
            true,
        );
    }

    fn settle_outbound_ice_session_key_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundIceToken,
        succeeded: bool,
        is_ws: bool,
    ) {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_map(is_ws).entry(key) else {
            return;
        };
        let state = occ.get_mut();
        if let Some(intent) = state.intent.as_mut()
            && intent.intent_gen == expected_gen
            && intent.controller_conn_id == expected_conn_id
        {
            if !token.session_key.is_empty() {
                let norm = token.session_key.trim().to_ascii_lowercase();
                if let Some(counts) = intent.ice_key_counts.get_mut(&norm) {
                    counts.0 = counts.0.saturating_sub(1);
                    if succeeded {
                        counts.1 = counts.1.saturating_add(1);
                    }
                    if counts.0 == 0 && counts.1 == 0 {
                        intent.ice_key_counts.remove(&norm);
                        if let Some(pos) = intent
                            .ice_session_keys
                            .iter()
                            .position(|k| k.eq_ignore_ascii_case(&token.session_key))
                        {
                            intent.ice_session_keys.remove(pos);
                        }
                    }
                }
            }
        } else if let Some(q) = state.quarantines.get_mut(&token.target_peer_id) {
            q.settle_in_flight_ice(&token.session_key, succeeded);
        }
        state.prune_expired(now);
        if state.is_reclaimable() {
            occ.remove();
        }
    }

    pub fn rollback_outbound_ice_session_key(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        token: OutboundIceToken,
    ) {
        self.settle_outbound_ice_session_key(
            controller_addr,
            expected_conn_id,
            expected_gen,
            token,
            false,
        );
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
        self.accept_or_quarantine_reverse_reply_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            reply_kind,
            false,
        )
    }

    pub fn accept_or_quarantine_ws_reverse_reply(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        reply_kind: ReverseReplyKind<'_>,
    ) -> ReverseReplyAction {
        self.accept_or_quarantine_reverse_reply_in(
            controller_addr,
            expected_conn_id,
            expected_gen,
            reply_kind,
            true,
        )
    }

    fn accept_or_quarantine_reverse_reply_in(
        &self,
        controller_addr: SocketAddr,
        expected_conn_id: Option<u64>,
        expected_gen: u64,
        reply_kind: ReverseReplyKind<'_>,
        is_ws: bool,
    ) -> ReverseReplyAction {
        use dashmap::mapref::entry::Entry;

        let key = normalize_socket_addr(controller_addr);
        let now = Instant::now();
        let Entry::Occupied(mut occ) = self.controller_map(is_ws).entry(key) else {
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
                    // S2a: Require at least one confirmed or currently in-flight outbound punch
                    // so intents with ONLY failed punch sends never accept reverse punch replies.
                    if !intent.ever_sent_punch_hole && intent.in_flight_punch_count == 0 {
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
                    let any_relay_uuid_overflow =
                        state.quarantines.values().any(|q| q.relay_uuid_overflow);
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
                    } else if any_relay_uuid_overflow || is_punch_ambiguous(has_host_id) {
                        // Path 2 host-initiated fresh-UUID relay fallback cannot be distinguished
                        // from a superseded PunchHole/overflowed quarantine; never mint a ticket.
                        ReverseReplyAction::DropQuarantined
                    } else if let Some(intent) = state.intent.as_mut() {
                        // S2a: Path 2 host-initiated relay fallback is ONLY eligible if the intent
                        // actually forwarded (or currently has in flight) a PunchHole/FetchLocalAddr.
                        // Intents whose only punch attempt failed NEVER qualify for Path 2 tickets.
                        if !intent.ever_sent_punch_hole && intent.in_flight_punch_count == 0 {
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
                let key_norm = session_key.trim().to_ascii_lowercase();
                let is_superseded_key = !key_norm.is_empty()
                    && state.quarantines.values().any(|q| {
                        q.superseded_ice_session_keys
                            .iter()
                            .any(|k| k.eq_ignore_ascii_case(&key_norm))
                    });
                let any_superseded_webrtc = state
                    .quarantines
                    .values()
                    .any(|q| q.superseded_had_webrtc || q.ice_key_overflow);
                // Reverse IceCandidate omits `host_id`, so empty session_key is checked address-wide.
                let addr_punch_ambiguous = is_punch_ambiguous(false);
                if is_superseded_key {
                    ReverseReplyAction::DropQuarantined
                } else if let Some(intent) = state.intent.as_ref() {
                    if !intent.ice_session_keys.is_empty() {
                        if intent
                            .ice_session_keys
                            .iter()
                            .any(|k| k.eq_ignore_ascii_case(&key_norm))
                        {
                            ReverseReplyAction::Accept
                        } else {
                            ReverseReplyAction::DropProtocolMismatch
                        }
                    } else if !intent.offer_ice_session_keys.is_empty() {
                        // S1a: Current round's WebRTC SDP offer carried explicit DTLS fingerprint(s).
                        // Early host candidates matching the current offer are accepted immediately
                        // even before the controller's first IceCandidate AND even if quarantine's
                        // 128-item history overflowed, while any non-matching old-round candidate
                        // is strictly rejected!
                        if !key_norm.is_empty()
                            && intent
                                .offer_ice_session_keys
                                .iter()
                                .any(|fp| fp == &key_norm)
                        {
                            ReverseReplyAction::Accept
                        } else if any_superseded_webrtc {
                            ReverseReplyAction::DropQuarantined
                        } else {
                            ReverseReplyAction::DropProtocolMismatch
                        }
                    } else if any_superseded_webrtc || (key_norm.is_empty() && addr_punch_ambiguous)
                    {
                        // S1a: Without offer fingerprint or controller-registered session_key during
                        // an active WebRTC handover ambiguity window, never guess attribution.
                        ReverseReplyAction::DropQuarantined
                    } else if !intent.has_webrtc_offer
                        && intent.in_flight_webrtc_offer_count == 0
                        && !intent.ever_sent_punch_hole
                        && intent.in_flight_punch_count == 0
                    {
                        ReverseReplyAction::DropProtocolMismatch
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

    /// Revokes a relay ticket if it belongs to `attempt_id`, has not yet been claimed by either
    /// leg, AND has never had a successful notification delivered (S2a).
    pub fn revoke_relay_ticket_if_unclaimed(
        &self,
        relay_uuid: &str,
        attempt_id: AttemptId,
    ) -> bool {
        self.relay_tickets
            .remove_if(relay_uuid, |_, entry| {
                entry.ticket.attempt_id == attempt_id
                    && entry.native_claimed == 0
                    && !entry.web_claimed
                    && !entry.ever_delivered
                    && entry.in_flight_deliveries == 0
            })
            .is_some()
    }

    /// Settles one in-flight ticket notification delivery (Path 1 host forward or Path 2 controller
    /// delivery). Revokes the ticket ONLY when ALL in-flight deliveries have failed, NONE ever
    /// succeeded, AND neither relay leg has claimed it (S2a). Returns `true` if the ticket was revoked.
    pub fn settle_relay_ticket_delivery(
        &self,
        relay_uuid: &str,
        attempt_id: AttemptId,
        delivered: bool,
    ) -> bool {
        use dashmap::mapref::entry::Entry;

        let Entry::Occupied(mut occ) = self.relay_tickets.entry(relay_uuid.to_owned()) else {
            return false;
        };
        let entry = occ.get_mut();
        if entry.ticket.attempt_id != attempt_id {
            return false;
        }
        entry.in_flight_deliveries = entry.in_flight_deliveries.saturating_sub(1);
        if delivered {
            entry.ever_delivered = true;
            return false;
        }
        if !entry.ever_delivered
            && entry.in_flight_deliveries == 0
            && entry.native_claimed == 0
            && !entry.web_claimed
        {
            entry.ticket.cancel.cancel();
            occ.remove();
            return true;
        }
        false
    }

    /// Cancels and removes a relay ticket for `(relay_uuid, attempt_id)` (e.g. when a real-time
    /// pairing revalidation gate rejects an active ticket) so any waiting leg wakes immediately.
    pub fn cancel_relay_ticket(&self, relay_uuid: &str, attempt_id: AttemptId) -> bool {
        if let Some((_, entry)) = self
            .relay_tickets
            .remove_if(relay_uuid, |_, e| e.ticket.attempt_id == attempt_id)
        {
            entry.ticket.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Returns `true` iff an unexpired, uncancelled relay ticket currently exists for `relay_uuid`.
    #[must_use]
    pub fn has_active_relay_ticket(&self, relay_uuid: &str) -> bool {
        let now = Instant::now();
        self.relay_tickets
            .get(relay_uuid)
            .is_some_and(|e| e.ticket.expires_at > now && !e.ticket.cancel.is_cancelled())
    }

    /// Mints or reuses a relay ticket for `ticket.relay_uuid`, tracking in-flight notification
    /// deliveries so a failed duplicate delivery never revokes an already-delivered ticket (S2a).
    pub fn mint_relay_ticket_checked(&self, ticket: RelayTicket) -> MintTicketOutcome {
        use dashmap::mapref::entry::Entry;

        const MAX_RELAY_TICKETS: usize = 65_536;
        let now = Instant::now();
        let relay_uuid = ticket.relay_uuid.clone();
        if self.relay_tickets.len() >= MAX_RELAY_TICKETS
            && !self.relay_tickets.contains_key(&relay_uuid)
        {
            self.prune_expired();
            if self.relay_tickets.len() >= MAX_RELAY_TICKETS {
                return MintTicketOutcome::RejectedConflict;
            }
        }
        let outcome = match self.relay_tickets.entry(relay_uuid.clone()) {
            Entry::Vacant(vac) => {
                vac.insert(RelayTicketEntry {
                    ticket,
                    native_claimed: 0,
                    web_claimed: false,
                    in_flight_deliveries: 1,
                    ever_delivered: false,
                });
                MintTicketOutcome::MintedNew
            }
            Entry::Occupied(mut occ) => {
                let existing = occ.get_mut();
                if existing.ticket.expires_at <= now {
                    // P1-02: Cancel overwritten expired ticket so any in-flight registration
                    // referencing it observes revocation immediately.
                    existing.ticket.cancel.cancel();
                    occ.insert(RelayTicketEntry {
                        ticket,
                        native_claimed: 0,
                        web_claimed: false,
                        in_flight_deliveries: 1,
                        ever_delivered: false,
                    });
                    MintTicketOutcome::MintedNew
                } else if existing.ticket.attempt_id == ticket.attempt_id {
                    // Same attempt idempotent re-mint: preserve existing claimed slots & ever_delivered,
                    // and track this additional in-flight delivery.
                    existing.in_flight_deliveries = existing.in_flight_deliveries.saturating_add(1);
                    MintTicketOutcome::ReusedExisting
                } else {
                    MintTicketOutcome::RejectedConflict
                }
            }
        };

        if outcome != MintTicketOutcome::RejectedConflict
            && let Some(waiter) = self.ticket_waiters.get(&relay_uuid)
        {
            waiter.notify_waiters();
        }
        outcome
    }

    /// Mints a relay ticket for `ticket.relay_uuid` (direct/test helper marking delivery settled).
    ///
    /// Security invariant (F10):
    /// - Re-minting for the SAME `attempt_id` preserves `claimed_legs` (never resets quota).
    /// - Re-minting an active (unexpired) `relay_uuid` for a DIFFERENT `attempt_id` is
    ///   rejected (`false`) so duplicate UUIDs cannot reset quota or cross-pair legs.
    pub fn mint_relay_ticket(&self, ticket: RelayTicket) -> bool {
        let uuid = ticket.relay_uuid.clone();
        let attempt_id = ticket.attempt_id;
        match self.mint_relay_ticket_checked(ticket) {
            MintTicketOutcome::MintedNew | MintTicketOutcome::ReusedExisting => {
                // Direct callers of `mint_relay_ticket` (outside signal's checked delivery path)
                // do not separately call `settle_relay_ticket_delivery`, so decrement in_flight.
                if let Some(mut entry) = self.relay_tickets.get_mut(&uuid)
                    && entry.ticket.attempt_id == attempt_id
                {
                    entry.in_flight_deliveries = entry.in_flight_deliveries.saturating_sub(1);
                }
                true
            }
            MintTicketOutcome::RejectedConflict => false,
        }
    }

    /// Atomically validates leg role (`Native` vs `WebClient { session_correlation_id }`) and
    /// claims one slot under a single `DashMap::get_mut` lock (P3-2 R04).
    ///
    /// A mismatched claimer NEVER consumes a legitimate leg slot.
    #[must_use]
    pub fn try_claim_relay_ticket_for(
        &self,
        relay_uuid: &str,
        claimer: RelayLegClaimer,
    ) -> Option<RelayTicket> {
        let now = Instant::now();
        let mut entry = self.relay_tickets.get_mut(relay_uuid)?;
        if entry.ticket.expires_at <= now || entry.ticket.cancel.is_cancelled() {
            let stale_attempt = entry.ticket.attempt_id;
            entry.ticket.cancel.cancel();
            drop(entry);
            // P2-06: Conditional remove_if prevents evicting a concurrently re-minted ticket.
            let _ = self.relay_tickets.remove_if(relay_uuid, |_, e| {
                e.ticket.attempt_id == stale_attempt
                    && (e.ticket.expires_at <= now || e.ticket.cancel.is_cancelled())
            });
            return None;
        }
        match (&entry.ticket.leg_mode, claimer) {
            (RelayLegMode::NativeBoth, RelayLegClaimer::Native) => {
                if entry.native_claimed >= 2 {
                    return None;
                }
                entry.native_claimed += 1;
                Some(entry.ticket.clone())
            }
            (RelayLegMode::NativeBoth, RelayLegClaimer::WebClient { .. }) => None,
            (
                RelayLegMode::WebAndNative {
                    session_correlation_id: expected,
                },
                RelayLegClaimer::WebClient {
                    session_correlation_id: got,
                },
            ) => {
                if *expected != got || entry.web_claimed {
                    return None;
                }
                entry.web_claimed = true;
                Some(entry.ticket.clone())
            }
            (RelayLegMode::WebAndNative { .. }, RelayLegClaimer::Native) => {
                if entry.native_claimed >= 1 {
                    return None;
                }
                entry.native_claimed += 1;
                Some(entry.ticket.clone())
            }
        }
    }

    #[must_use]
    pub fn try_claim_relay_ticket(&self, relay_uuid: &str) -> Option<RelayTicket> {
        self.try_claim_relay_ticket_for(relay_uuid, RelayLegClaimer::Native)
    }

    /// Non-consuming lookup of a live `RelayTicket`'s `target_peer_id` for diagnostic attribution
    /// (for example, attributing `:21117` `KeyMismatch` failures to the target device).
    #[must_use]
    pub fn peek_relay_ticket_target(&self, relay_uuid: &str) -> Option<String> {
        let now = Instant::now();
        self.relay_tickets.get(relay_uuid).and_then(|entry| {
            (now < entry.ticket.expires_at && !entry.ticket.cancel.is_cancelled())
                .then(|| entry.ticket.target_peer_id.clone())
        })
    }

    fn prune_peer_diagnostics_if_needed(&self, now: Instant) {
        if self.peer_diagnostics.len() < MAX_PEER_DIAGNOSTICS {
            return;
        }
        self.peer_diagnostics.retain(|_, diag| {
            let has_fresh_err = diag
                .last_error_mono
                .is_some_and(|t| now.saturating_duration_since(t) < PEER_DIAGNOSTIC_ERROR_TTL);
            has_fresh_err || diag.observed_version.is_some()
        });
        if self.peer_diagnostics.len() >= MAX_PEER_DIAGNOSTICS {
            let to_drop: Vec<String> = self
                .peer_diagnostics
                .iter()
                .take(MAX_PEER_DIAGNOSTICS / 4)
                .map(|e| e.key().clone())
                .collect();
            for key in to_drop {
                self.peer_diagnostics.remove(&key);
            }
        }
    }

    /// Records a valid RustDesk client version string observed for `peer_id` (from `/api/sysinfo`,
    /// reverse signaling replies, or exact-endpoint UDP `SoftwareUpdate` probes).
    pub fn record_peer_observed_version(&self, peer_id: &str, version: &str) {
        let trimmed = version.trim();
        if peer_id.is_empty() || crate::config::parse_client_version(trimmed).is_none() {
            return;
        }
        let canonical = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let now = Instant::now();
        self.prune_peer_diagnostics_if_needed(now);
        let mut entry = self.peer_diagnostics.entry(peer_id.to_owned()).or_default();
        if entry.observed_version.as_deref() != Some(canonical) {
            entry.observed_version = Some(canonical.to_owned());
        }
    }

    /// Associates a UDP `SoftwareUpdate` version probe with a peer ONLY when exactly one currently
    /// online UDP peer matches the exact `(ip, port)` socket address within `presence_ttl`.
    pub fn record_peer_observed_version_by_udp_addr(
        &self,
        addr: SocketAddr,
        presence_ttl: Duration,
        version: &str,
    ) -> Option<String> {
        let trimmed = version.trim();
        crate::config::parse_client_version(trimmed)?;
        let norm = normalize_socket_addr(addr);
        let matched_peer = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut found: Option<String> = None;
            for p in guard.peers.values() {
                if p.online
                    && !p.via_tcp
                    && p.socket_addr == norm
                    && p.last_seen_mono.elapsed() < presence_ttl
                {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(p.peer_id.clone());
                }
            }
            found
        }?;
        self.record_peer_observed_version(&matched_peer, trimmed);
        Some(matched_peer)
    }

    /// Records a bounded-TTL diagnostic error (e.g. `key_mismatch`, `unsupported_version`,
    /// `protocol_error`) observed for `peer_id`.
    pub fn record_peer_diagnostic_error(&self, peer_id: &str, code: &str, detail: Option<String>) {
        if peer_id.is_empty() || code.is_empty() {
            return;
        }
        let now = Instant::now();
        self.prune_peer_diagnostics_if_needed(now);
        let mut entry = self.peer_diagnostics.entry(peer_id.to_owned()).or_default();
        entry.last_error_code = Some(code.to_owned());
        entry.last_error_detail = detail;
        entry.last_error_mono = Some(now);
        entry.last_error_at = Some(OffsetDateTime::now_utc());
    }

    /// Clears transient diagnostic errors for `peer_id` after a healthy interaction succeeds.
    pub fn clear_peer_diagnostic_error(&self, peer_id: &str) {
        if let Some(mut entry) = self.peer_diagnostics.get_mut(peer_id) {
            entry.last_error_code = None;
            entry.last_error_detail = None;
            entry.last_error_mono = None;
            entry.last_error_at = None;
        }
    }

    /// Returns the live diagnostic snapshot for `peer_id`, pruning any expired error entry.
    #[must_use]
    pub fn get_peer_diagnostic(&self, peer_id: &str) -> Option<PeerClientDiagnostic> {
        let now = Instant::now();
        let entry = self.peer_diagnostics.get(peer_id)?;
        let mut snap = entry.value().clone();
        if snap
            .last_error_mono
            .is_none_or(|t| now.saturating_duration_since(t) >= PEER_DIAGNOSTIC_ERROR_TTL)
        {
            snap.last_error_code = None;
            snap.last_error_detail = None;
            snap.last_error_mono = None;
            snap.last_error_at = None;
        }
        if snap.observed_version.is_none() && snap.last_error_code.is_none() {
            None
        } else {
            Some(snap)
        }
    }

    /// Waits up to `grace` for a `RelayTicket` to be minted for `relay_uuid`, absorbing
    /// TCP cross-connection arrival reordering between `:21116` `RelayResponse` and `:21117`.
    pub async fn claim_relay_ticket_with_grace(
        &self,
        relay_uuid: &str,
        grace: Duration,
    ) -> Option<RelayTicket> {
        let never = CancellationToken::new();
        self.claim_relay_ticket_with_grace_for(relay_uuid, RelayLegClaimer::Native, grace, &never)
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
        self.claim_relay_ticket_with_grace_for(relay_uuid, RelayLegClaimer::Native, grace, cancel)
            .await
    }

    /// Leg-role-enforced cancellable variant of [`Self::claim_relay_ticket_with_grace_cancel`].
    pub async fn claim_relay_ticket_with_grace_for(
        &self,
        relay_uuid: &str,
        claimer: RelayLegClaimer,
        grace: Duration,
        cancel: &CancellationToken,
    ) -> Option<RelayTicket> {
        if cancel.is_cancelled() {
            return None;
        }
        if let Some(ticket) = self.try_claim_relay_ticket_for(relay_uuid, claimer) {
            return Some(ticket);
        }
        if grace.is_zero() {
            return None;
        }

        const MAX_TICKET_WAITERS: usize = 16_384;
        if self.ticket_waiters.len() >= MAX_TICKET_WAITERS
            && !self.ticket_waiters.contains_key(relay_uuid)
        {
            self.ticket_waiters.retain(|_, v| Arc::strong_count(v) > 1);
            if self.ticket_waiters.len() >= MAX_TICKET_WAITERS {
                return None;
            }
        }

        // P1-05: RAII guard drops the local `Arc<Notify>` BEFORE checking `strong_count == 1`,
        // eliminating both dual-leg wakeup zombies and task-abort memory leaks.
        struct TicketWaiterGuard<'a> {
            hub: &'a RuntimeHub,
            relay_uuid: String,
            notify: Option<Arc<Notify>>,
        }
        impl Drop for TicketWaiterGuard<'_> {
            fn drop(&mut self) {
                if let Some(arc) = self.notify.take() {
                    let ptr = Arc::as_ptr(&arc);
                    drop(arc);
                    let _ = self.hub.ticket_waiters.remove_if(&self.relay_uuid, |_, v| {
                        Arc::as_ptr(v) == ptr && Arc::strong_count(v) == 1
                    });
                }
            }
        }

        let notify = self
            .ticket_waiters
            .entry(relay_uuid.to_owned())
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone();
        let waiter_guard = TicketWaiterGuard {
            hub: self,
            relay_uuid: relay_uuid.to_owned(),
            notify: Some(notify),
        };
        let notify_ref = waiter_guard.notify.as_deref()?;

        let deadline = tokio::time::Instant::now() + grace;
        loop {
            let notified = notify_ref.notified();
            tokio::pin!(notified);
            // Register in Notify waiter list BEFORE re-checking the map so no wakeup can be lost.
            notified.as_mut().enable();

            if cancel.is_cancelled() {
                return None;
            }

            if let Some(ticket) = self.try_claim_relay_ticket_for(relay_uuid, claimer) {
                return Some(ticket);
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let wait_res = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return None;
                }
                res = tokio::time::timeout(deadline - now, notified) => res,
            };
            if wait_res.is_err() {
                return self.try_claim_relay_ticket_for(relay_uuid, claimer);
            }
        }
    }

    /// Records a bounded, short-lived signaling observation hint keyed by `(target_peer_id, caller_ip)`
    /// when host-side negotiation progress (WebRTC ICE/answer, UDP/TCP punch, or LAN local address
    /// reply) is observed by `cinder-signal`. Keying by caller IP prevents concurrent callers
    /// targeting the same peer from overwriting or inheriting each other's hints (A07).
    pub fn record_transport_hint(
        &self,
        target_peer_id: &str,
        caller_ip: Option<IpAddr>,
        kind: TransportHintKind,
    ) {
        if target_peer_id.is_empty() {
            return;
        }
        let now = Instant::now();
        // P3-06: Canonicalize IPv4-mapped IPv6 so transport hints match IPv4 audit rows.
        let key = (
            target_peer_id.to_owned(),
            caller_ip.map(|ip| ip.to_canonical()),
        );
        if self.recent_transport_hints.len() >= MAX_TRANSPORT_HINTS
            && !self.recent_transport_hints.contains_key(&key)
        {
            self.recent_transport_hints
                .retain(|_, h| h.has_any_fresh(now));
            if self.recent_transport_hints.len() >= MAX_TRANSPORT_HINTS {
                return;
            }
        }
        self.recent_transport_hints
            .entry(key)
            .or_default()
            .record(kind, now);
    }

    /// Infers the transport mode or observed signaling hint for an incoming `/api/audit/conn`
    /// report (A07 + P3-1 R10):
    /// - Returns `Some("relay")` ONLY when `source_peer_id` is non-empty AND uniquely matches
    ///   a single server-confirmed active relay session (`total_bytes > 1024`; also matching
    ///   `source_ip` when present). Anonymous / missing-source reports are never falsely
    ///   attributed to a concurrent NAT-sharing relay session.
    /// - Otherwise returns `Some("observed_webrtc" | "observed_udp" | "observed_tcp" | "observed_lan")`
    ///   strictly when a single unambiguous non-expired signaling observation exists for
    ///   `(target_peer_id, caller_ip)`. Observed hints are never treated as confirmed direct transport.
    #[must_use]
    pub fn uptime(&self) -> Duration {
        self.started_mono.elapsed()
    }

    #[must_use]
    pub fn online_peer_ids(&self, ttl: Duration) -> Vec<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .peers
            .iter()
            .filter(|(_, p)| p.online && p.last_seen_mono.elapsed() < ttl)
            .map(|(id, _)| id.clone())
            .collect()
    }

    #[must_use]
    pub fn active_relay_target_peer_ids(&self) -> Vec<String> {
        self.active_sessions
            .iter()
            .map(|e| e.value().target_peer_id.clone())
            .collect()
    }

    pub fn register_webclient_issued_session(
        &self,
        target_peer_id: String,
        actor_user_id: String,
        correlation_id: Uuid,
    ) {
        let now = Instant::now();
        if self.webclient_issued_sessions.len() >= MAX_WEBCLIENT_ISSUED_SESSIONS {
            self.webclient_issued_sessions.retain(|_, v| {
                now.saturating_duration_since(v.issued_mono) <= WEBCLIENT_ISSUED_SESSION_TTL
            });
        }
        let derived_sid = derive_webclient_session_id(correlation_id);
        self.webclient_issued_sessions.insert(
            (target_peer_id.clone(), derived_sid),
            WebClientIssuedSession {
                target_peer_id,
                actor_user_id,
                correlation_id,
                issued_mono: now,
            },
        );
    }

    #[must_use]
    pub fn lookup_webclient_issued_session(
        &self,
        target_peer_id: &str,
        session_id_str: &str,
    ) -> Option<WebClientIssuedSession> {
        let parsed_sid = session_id_str.trim().parse::<u64>().ok()?;
        let entry = self
            .webclient_issued_sessions
            .get(&(target_peer_id.to_owned(), parsed_sid))?;
        if entry.issued_mono.elapsed() <= WEBCLIENT_ISSUED_SESSION_TTL {
            Some(entry.clone())
        } else {
            None
        }
    }

    #[must_use]
    pub fn has_active_relay_for_correlation(&self, correlation_id: Uuid) -> bool {
        self.active_sessions
            .iter()
            .any(|entry| entry.value().session_correlation_id == Some(correlation_id))
    }

    #[must_use]
    pub fn has_active_substantive_relay(
        &self,
        target_peer_id: &str,
        source_peer_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> bool {
        let norm_ip = source_ip.map(|ip| ip.to_canonical());
        self.active_sessions.iter().any(|entry| {
            let s = entry.value();
            if s.target_peer_id != target_peer_id {
                return false;
            }
            if let Some(src_peer) = source_peer_id
                && let Some(active_src) = s.source_peer_id.as_deref()
                && active_src != src_peer
            {
                return false;
            }
            if let Some(ip) = norm_ip
                && s.source_remote_addr.ip().to_canonical() != ip
            {
                return false;
            }
            let total_bytes =
                s.bytes_tx.load(Ordering::Acquire) + s.bytes_rx.load(Ordering::Acquire);
            total_bytes > 1024
        })
    }

    #[must_use]
    pub fn infer_recent_transport_mode(
        &self,
        target_peer_id: &str,
        source_ip: Option<&str>,
        source_peer_id: Option<&str>,
    ) -> Option<&'static str> {
        self.infer_recent_transport_mode_with_webclient(
            target_peer_id,
            source_ip,
            source_peer_id,
            None,
        )
    }

    #[must_use]
    pub fn infer_recent_transport_mode_with_webclient(
        &self,
        target_peer_id: &str,
        source_ip: Option<&str>,
        source_peer_id: Option<&str>,
        webclient_correlation_id: Option<Uuid>,
    ) -> Option<&'static str> {
        let parsed_ip = source_ip
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
        let norm_source_peer = source_peer_id.map(str::trim).filter(|s| !s.is_empty());

        // v1.1.1: Browser WebClient sessions can run over either `/ws/relay` OR direct WebRTC P2P!
        // When `webclient_correlation_id` is server-verified via `lookup_webclient_issued_session`,
        // classify deterministically: `"relay"` if an active `/ws/relay` leg exists for that
        // correlation ID, otherwise `"webrtc"` (direct browser DataChannel P2P).
        if norm_source_peer == Some("cinderdesk-web") {
            if let Some(corr_id) = webclient_correlation_id {
                if self.has_active_relay_for_correlation(corr_id) {
                    return Some("relay");
                }
                return Some("webrtc");
            }
            // Unverified/legacy `cinderdesk-web` report: only mark `"relay"` if an active
            // WebClient `/ws/relay` session for this target is actually live right now.
            let has_live_wc_relay = self.active_sessions.iter().any(|entry| {
                let s = entry.value();
                s.session_correlation_id.is_some()
                    && s.target_peer_id == target_peer_id
                    && parsed_ip.is_none_or(|ip| s.source_remote_addr.ip().to_canonical() == ip)
            });
            return if has_live_wc_relay {
                Some("relay")
            } else {
                None
            };
        }

        if let Some(src_peer) = norm_source_peer {
            let mut matched_relay_count = 0usize;
            for entry in self.active_sessions.iter() {
                let s = entry.value();
                if s.target_peer_id != target_peer_id {
                    continue;
                }
                if s.source_peer_id.as_deref() != Some(src_peer) {
                    continue;
                }
                if let Some(ip) = parsed_ip
                    && s.source_remote_addr.ip().to_canonical() != ip
                {
                    continue;
                }
                let total_bytes =
                    s.bytes_tx.load(Ordering::Acquire) + s.bytes_rx.load(Ordering::Acquire);
                if total_bytes > 1024 {
                    matched_relay_count += 1;
                }
            }
            if matched_relay_count == 1 {
                return Some("relay");
            }
        }

        let now = Instant::now();
        // R4-P1-04: Require a concrete source IP before matching active WebClient relays or
        // signaling hints so IP-less `close` or incomplete reports never cross-contaminate
        // unrelated sessions targeting the same host from other IPs.
        let ip = parsed_ip?;

        // For pre-auth `action="new"` rows (`source_peer_id == None`), if a Web Client relay
        // session for `(target_peer_id, ip)` just started and no fresher native P2P signaling hint
        // was recorded after it, classify as `"relay"` rather than leaking an older native
        // `observed_webrtc` hint from the same NAT IP.
        if norm_source_peer.is_none() {
            let newest_wc_mono = self
                .active_sessions
                .iter()
                .filter_map(|entry| {
                    let s = entry.value();
                    if s.session_correlation_id.is_none() || s.target_peer_id != target_peer_id {
                        return None;
                    }
                    if s.source_remote_addr.ip().to_canonical() != ip {
                        return None;
                    }
                    if now.saturating_duration_since(s.started_mono) <= Duration::from_secs(15) {
                        Some(s.started_mono)
                    } else {
                        None
                    }
                })
                .max();
            if let Some(wc_mono) = newest_wc_mono {
                let fresher_native_hint = self
                    .recent_transport_hints
                    .get(&(target_peer_id.to_owned(), Some(ip)))
                    .and_then(|h| h.latest_fresh_instant(now))
                    .is_some_and(|hint_ts| hint_ts > wc_mono);
                if !fresher_native_hint {
                    return Some("relay");
                }
            }
        }

        if is_private_lan_ip(ip) {
            if let Some(exact) = self
                .recent_transport_hints
                .get(&(target_peer_id.to_owned(), Some(ip)))
            {
                if exact.has_fresh_lan(now) {
                    return Some(TransportHintKind::LanDirect.as_str());
                }
                if exact.has_any_fresh_wan(now) {
                    return exact
                        .unique_fresh_wan_kind(now)
                        .map(TransportHintKind::as_str);
                }
            }
            // Same-LAN peers behind a shared public NAT report their peer's private LAN IP
            // (e.g. `192.168.1.x`) in `/api/audit/conn`, whereas `cinder-signal` recorded
            // `LocalAddr` (`LanDirect`) keyed by the shared public NAT IP. Match that fresh
            // target-scoped LAN observation without guessing when no `LocalAddr` occurred.
            let has_target_lan_hint = self
                .recent_transport_hints
                .iter()
                .any(|entry| entry.key().0 == target_peer_id && entry.value().has_fresh_lan(now));
            return if has_target_lan_hint {
                Some(TransportHintKind::LanDirect.as_str())
            } else {
                None
            };
        }

        let exact = self
            .recent_transport_hints
            .get(&(target_peer_id.to_owned(), Some(ip)))?;
        if exact.has_any_fresh_wan(now) {
            exact
                .unique_fresh_wan_kind(now)
                .map(TransportHintKind::as_str)
        } else if exact.has_fresh_lan(now) {
            Some(TransportHintKind::LanDirect.as_str())
        } else {
            None
        }
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        self.controller_states.retain(|_, state| {
            state.prune_expired(now);
            !state.is_reclaimable()
        });
        self.ws_controller_states.retain(|_, state| {
            state.prune_expired(now);
            !state.is_reclaimable()
        });
        // P1-02: Cancel expired tickets upon eviction so any in-flight registration observes it,
        // safe because ActiveSession.cancel is decoupled onto parent_cancel.child_token().
        self.relay_tickets.retain(|_, v| {
            if v.ticket.expires_at > now {
                true
            } else {
                v.ticket.cancel.cancel();
                false
            }
        });
        // P1-05: Belt-and-suspenders sweep for any orphaned ticket waiters.
        self.ticket_waiters.retain(|_, v| Arc::strong_count(v) > 1);
        self.recent_transport_hints
            .retain(|_, h| h.has_any_fresh(now));
        self.webclient_issued_sessions.retain(|_, v| {
            now.saturating_duration_since(v.issued_mono) <= WEBCLIENT_ISSUED_SESSION_TTL
        });
    }

    /// Registers an active relay session and returns an RAII `SessionGuard` that
    /// guarantees deregistration, final byte-count capture, and `SessionClosed` emission on drop.
    ///
    /// P1-02 / R02: Decouples `ActiveSession.cancel` onto `parent_cancel.child_token()` (so
    /// ticket expiration never tears down an already-established session) while unconditionally
    /// re-checking BOTH `ticket.cancel` and `parent_cancel` immediately AFTER inserting into
    /// `active_sessions` for both WebClient and native sessions.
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
        let shutdown = parent_cancel.clone();
        let terminal_state = Arc::new(Mutex::new(SessionTerminalState::Active));

        let actor_user_id = ticket
            .actor_user_id
            .clone()
            .or_else(|| ticket.verified_caller.as_ref().map(|c| c.user_id.clone()));
        let session_family_id = ticket.session_family_id.clone().or_else(|| {
            ticket
                .verified_caller
                .as_ref()
                .and_then(|c| c.session_family_id.clone())
        });
        let oidc_identity_id = ticket.oidc_identity_id.clone().or_else(|| {
            ticket
                .verified_caller
                .as_ref()
                .and_then(|c| c.oidc_identity_id.clone())
        });
        let oidc_provider_id = ticket.oidc_provider_id.clone().or_else(|| {
            ticket
                .verified_caller
                .as_ref()
                .and_then(|c| c.oidc_provider_id.clone())
        });
        let token_id = ticket.verified_caller.as_ref().map(|c| c.token_id.clone());
        let token_version = ticket.verified_caller.as_ref().map(|c| c.token_version);

        let session = ActiveSession {
            session_id,
            attempt_id: ticket.attempt_id,
            relay_uuid: ticket.relay_uuid.clone(),
            source_peer_id: ticket.source_peer_id.clone(),
            source_remote_addr: ticket.source_remote_addr,
            target_peer_id: ticket.target_peer_id.clone(),
            started_at,
            started_mono: Instant::now(),
            bytes_tx: Arc::clone(&bytes_tx),
            bytes_rx: Arc::clone(&bytes_rx),
            cancel: cancel.clone(),
            terminal_state: Arc::clone(&terminal_state),
            can_kick: true,
            session_correlation_id: ticket.session_correlation_id,
            actor_user_id: actor_user_id.clone(),
            session_family_id,
            oidc_identity_id,
            oidc_provider_id,
            token_id,
            token_version,
            target_binding: ticket.target_binding.clone(),
            verified_caller: ticket.verified_caller.clone(),
        };
        self.active_sessions.insert(session_id, session);
        if ticket.cancel.is_cancelled() || parent_cancel.is_cancelled() {
            cancel.cancel();
        }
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
            shutdown,
            terminal_state,
            session_correlation_id: ticket.session_correlation_id,
            actor_user_id,
        }
    }

    /// Atomically transitions an active relay session from `Active -> Kicked`, cancels its
    /// bidirectional pump, and returns a snapshot for security audit persistence.
    ///
    /// Guarantees an exact single winner between concurrent Kick calls and natural close:
    /// duplicate concurrent kicks or a session that already entered `ClosedNaturally` return `None`.
    pub fn kick_session(&self, session_id: SessionId) -> Option<KickedSessionSnapshot> {
        let session = self.active_sessions.get(&session_id)?;
        let won = {
            let mut state = session
                .terminal_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *state == SessionTerminalState::Active {
                *state = SessionTerminalState::Kicked;
                true
            } else {
                false
            }
        };
        if !won {
            return None;
        }
        let snapshot = KickedSessionSnapshot {
            session_id: session.session_id,
            attempt_id: session.attempt_id,
            relay_uuid: session.relay_uuid.clone(),
            source_peer_id: session.source_peer_id.clone(),
            source_remote_addr: session.source_remote_addr,
            target_peer_id: session.target_peer_id.clone(),
            session_correlation_id: session.session_correlation_id,
            actor_user_id: session.actor_user_id.clone(),
        };
        session.cancel.cancel();
        Some(snapshot)
    }

    /// Returns the number of currently active relay sessions in O(1) without cloning (PERF-07).
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.active_sessions.len()
    }

    /// Returns `(count, total_bytes_tx, total_bytes_rx)` across currently active relay sessions
    /// without cloning session records.
    #[must_use]
    pub fn active_relay_summary(&self) -> (usize, u64, u64) {
        let mut count = 0usize;
        let mut bytes_tx = 0u64;
        let mut bytes_rx = 0u64;
        for entry in self.active_sessions.iter() {
            let sess = entry.value();
            count += 1;
            bytes_tx = bytes_tx.saturating_add(sess.bytes_tx.load(Ordering::Relaxed));
            bytes_rx = bytes_rx.saturating_add(sess.bytes_rx.load(Ordering::Relaxed));
        }
        (count, bytes_tx, bytes_rx)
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
        const MAX_DIRTY_PEERS: usize = 100_000;
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        for entry in entries {
            let key = (entry.peer_id.clone(), entry.binding.clone());
            if let Some(existing) = guard.dirty_peers.get_mut(&key) {
                if entry.last_seen_utc > existing.last_seen_utc {
                    *existing = entry.clone();
                }
            } else if guard.dirty_peers.len() < MAX_DIRTY_PEERS {
                guard.dirty_peers.insert(key, entry.clone());
            }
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
        let removed = if let Some(pos) = guard.iter().position(|s| s.session_id == session_id) {
            guard.remove(pos);
            true
        } else {
            false
        };
        metrics::gauge!("cinder_hub_pending_audits").set(guard.len() as f64);
        removed
    }

    /// Removes a batch of completed sessions from the unpersisted audit queue in a single O(N)
    /// pass ONLY after durable DB commit (PERF-05).
    pub fn ack_completed_sessions_batch(
        &self,
        session_ids: &std::collections::HashSet<SessionId>,
    ) -> usize {
        if session_ids.is_empty() {
            return 0;
        }
        let mut guard = self
            .pending_audits
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|s| !session_ids.contains(&s.session_id));
        let removed = before.saturating_sub(guard.len());
        metrics::gauge!("cinder_hub_pending_audits").set(guard.len() as f64);
        removed
    }

    /// Drains completed relay sessions for audit persistence (test/legacy convenience).
    #[must_use]
    pub fn drain_completed_sessions(&self) -> Vec<CompletedSession> {
        let mut guard = self
            .pending_audits
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let drained = guard.drain(..).collect();
        metrics::gauge!("cinder_hub_pending_audits").set(0.0);
        drained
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
            let mut dropped: u64 = 0;
            while pending.len() >= MAX_PENDING_AUDITS {
                pending.pop_front();
                dropped = dropped.saturating_add(1);
            }
            pending.push_back(completed.clone());
            if dropped > 0 {
                metrics::counter!("cinder_hub_pending_audits_dropped_total").increment(dropped);
            }
            metrics::gauge!("cinder_hub_pending_audits").set(pending.len() as f64);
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
    shutdown: CancellationToken,
    terminal_state: Arc<Mutex<SessionTerminalState>>,
    session_correlation_id: Option<Uuid>,
    actor_user_id: Option<String>,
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
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled() || self.shutdown.is_cancelled()
    }

    pub async fn cancelled(&self) {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {}
            () = self.shutdown.cancelled() => {}
        }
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
        let kicked = {
            let mut state = self
                .terminal_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *state {
                SessionTerminalState::Active => {
                    *state = SessionTerminalState::ClosedNaturally;
                    false
                }
                SessionTerminalState::Kicked => true,
                SessionTerminalState::ClosedNaturally => false,
            }
        };
        let completed = CompletedSession {
            session_id: self.session_id,
            attempt_id: self.attempt_id,
            relay_uuid: self.relay_uuid.clone(),
            source_peer_id: self.source_peer_id.clone(),
            source_remote_addr: self.source_remote_addr,
            target_peer_id: self.target_peer_id.clone(),
            started_at: self.started_at,
            closed_at: OffsetDateTime::now_utc().max(self.started_at),
            bytes_tx: self.bytes_tx.load(Ordering::Acquire),
            bytes_rx: self.bytes_rx.load(Ordering::Acquire),
            kicked,
            session_correlation_id: self.session_correlation_id,
            actor_user_id: self.actor_user_id.clone(),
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
                target_binding: None,
                verified_caller: None,
                checked_epoch: 1,
                cancel: CancellationToken::new(),
                created_at: now,
                expires_at: now + Duration::from_secs(30),
                leg_mode: RelayLegMode::NativeBoth,
                session_correlation_id: None,
                actor_user_id: None,
                session_family_id: None,
                oidc_identity_id: None,
                oidc_provider_id: None,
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
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        let sid = {
            let guard = hub.register_relay_session(&ticket, &parent);
            guard.add_tx(1024);
            guard.add_rx(2048);
            assert_eq!(hub.active_sessions().len(), 1);
            let kicked_snap = hub
                .kick_session(guard.session_id())
                .expect("first kick wins");
            assert_eq!(kicked_snap.session_id, guard.session_id());
            // Second concurrent kick MUST return None (single-winner terminal state)
            assert!(hub.kick_session(guard.session_id()).is_none());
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

        // Natural close wins -> subsequent kick returns None and completed.kicked == false
        let natural_sid = {
            let guard = hub.register_relay_session(&ticket, &parent);
            guard.session_id()
        };
        assert!(hub.kick_session(natural_sid).is_none());
        let completed2 = hub.completed_sessions();
        assert_eq!(completed2.len(), 2);
        assert_eq!(completed2[1].session_id, natural_sid);
        assert!(!completed2[1].kicked);
    }

    #[test]
    fn targeted_authz_revocation_cancels_only_matching_waiting_tickets() {
        let hub = RuntimeHub::new();
        let now = Instant::now();
        let mk_ticket = |uuid: &str, uid: &str, tok_id: &str, target: &str| RelayTicket {
            relay_uuid: uuid.to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50000)),
            target_peer_id: target.to_owned(),
            target_binding: None,
            verified_caller: Some(VerifiedUserToken {
                user_id: uid.to_owned(),
                token_id: tok_id.to_owned(),
                token_version: 1,
                role: crate::Role::User,
                oidc_identity_id: None,
                oidc_provider_id: None,
                token_expires_at: None,
                reported_peer_id: None,
                client_kind: "native".to_owned(),
                session_family_id: None,
                bound_target_device_id: None,
                bound_target_binding_version: None,
            }),
            checked_epoch: hub.policy_epoch(),
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };

        let t_a1 = mk_ticket("t-a1", "user-a", "tok-a1", "peer-1");
        let t_a2 = mk_ticket("t-a2", "user-a", "tok-a2", "peer-1");
        let t_b1 = mk_ticket("t-b1", "user-b", "tok-b1", "peer-2");
        let c_a1 = t_a1.cancel.clone();
        let c_a2 = t_a2.cancel.clone();
        let c_b1 = t_b1.cancel.clone();

        assert!(hub.mint_relay_ticket(t_a1));
        assert!(hub.mint_relay_ticket(t_a2));
        assert!(hub.mint_relay_ticket(t_b1));

        // 1. Revoking tok-a1 cancels ONLY t-a1; same user's tok-a2 and unrelated user-b survive!
        let ep0 = hub.policy_epoch();
        hub.emit_authz(AuthzEvent::TokenRevoked {
            token_id: "tok-a1".to_owned(),
            user_id: "user-a".to_owned(),
        });
        assert!(hub.policy_epoch() > ep0);
        assert!(c_a1.is_cancelled());
        assert!(!hub.has_active_relay_ticket("t-a1"));
        assert!(!c_a2.is_cancelled());
        assert!(hub.has_active_relay_ticket("t-a2"));
        assert!(!c_b1.is_cancelled());
        assert!(hub.has_active_relay_ticket("t-b1"));

        // 2. SystemPolicyChanged bumps epoch ONLY — never blindly cancels unrelated waiting tickets!
        let ep1 = hub.policy_epoch();
        hub.emit_authz(AuthzEvent::SystemPolicyChanged);
        assert!(hub.policy_epoch() > ep1);
        assert!(!c_a2.is_cancelled());
        assert!(!c_b1.is_cancelled());
        assert!(hub.has_active_relay_ticket("t-a2"));
        assert!(hub.has_active_relay_ticket("t-b1"));

        // 3. Blocking peer-1 cancels t-a2 targeting peer-1, while peer-2's t-b1 survives!
        hub.emit_authz(AuthzEvent::DevicePolicyChanged {
            peer_id: "peer-1".to_owned(),
            status: "blocked".to_owned(),
        });
        assert!(c_a2.is_cancelled());
        assert!(!hub.has_active_relay_ticket("t-a2"));
        assert!(!c_b1.is_cancelled());
        assert!(hub.has_active_relay_ticket("t-b1"));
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

    #[test]
    fn transport_hint_and_active_relay_precedence() {
        let hub = Arc::new(RuntimeHub::new());
        let parent = CancellationToken::new();
        let caller_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 85));

        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), None),
            None
        );

        hub.record_transport_hint("185669937", Some(caller_ip), TransportHintKind::WebRtc);
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), None),
            Some("observed_webrtc")
        );
        // Mismatched caller IP must not inherit another caller's hint.
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.99"), None),
            None
        );

        // Concurrent caller targeting the same peer records its own independent hint without
        // overwriting caller_ip's hint, and IP-less lookup refuses to guess when hints conflict.
        let other_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        hub.record_transport_hint("185669937", Some(other_ip), TransportHintKind::UdpDirect);
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), None),
            Some("observed_webrtc")
        );
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.99"), None),
            Some("observed_udp")
        );
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", None, None),
            None
        );

        // A sub-1 KiB race-probe relay session must NOT override an observed signaling hint.
        let now = Instant::now();
        let ticket = RelayTicket {
            relay_uuid: "probe-relay-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: Some("900000001".to_owned()),
            source_remote_addr: SocketAddr::new(caller_ip, 51000),
            target_peer_id: "185669937".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        let guard = hub.register_relay_session(&ticket, &parent);
        guard.add_tx(240);
        guard.add_rx(120);
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), Some("900000001")),
            Some("observed_webrtc")
        );

        // Once relay traffic exceeds 1 KiB, confirmed active relay matches ONLY when source_peer_id matches!
        guard.add_tx(2048);
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), Some("900000001")),
            Some("relay")
        );
        // R10: Same-NAT caller with missing or different source_peer_id MUST NOT be misattributed to "relay".
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), None),
            Some("observed_webrtc")
        );
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), Some("900000002")),
            Some("observed_webrtc")
        );
        drop(guard);

        // P2-02: Recording a second distinct hint on the same (target, ip) does NOT overwrite
        // the prior hint; conflicting fresh hints conservatively yield `None`.
        hub.record_transport_hint("185669937", Some(caller_ip), TransportHintKind::UdpDirect);
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), None),
            None
        );

        // v1.1.1: Bare unverified `cinderdesk-web` reports without an active `/ws/relay`
        // session or server-verified WebClient correlation_id must NOT be hardcoded to "relay".
        assert_eq!(
            hub.infer_recent_transport_mode(
                "185669937",
                Some("203.0.113.85"),
                Some("cinderdesk-web")
            ),
            None
        );
        let wc_corr = Uuid::now_v7();
        let wc_ticket = RelayTicket {
            relay_uuid: "webclient-relay-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: SocketAddr::new(caller_ip, 51001),
            target_peer_id: "185669937".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: Instant::now(),
            expires_at: Instant::now() + Duration::from_secs(30),
            leg_mode: RelayLegMode::WebAndNative {
                session_correlation_id: wc_corr,
            },
            session_correlation_id: Some(wc_corr),
            actor_user_id: Some("user-admin".to_owned()),
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        let wc_guard = hub.register_relay_session(&wc_ticket, &parent);
        assert_eq!(
            hub.infer_recent_transport_mode("185669937", Some("203.0.113.85"), None),
            Some("relay")
        );
        drop(wc_guard);
    }

    #[test]
    fn n16_pending_audits_queue_is_bounded_and_drops_oldest() {
        let hub = Arc::new(RuntimeHub::new());
        let parent = CancellationToken::new();
        let caller_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let now = Instant::now();

        let total = MAX_PENDING_AUDITS + 25;
        for i in 0..total {
            let ticket = RelayTicket {
                relay_uuid: format!("n16-relay-{i}"),
                attempt_id: AttemptId::new(),
                source_peer_id: None,
                source_remote_addr: SocketAddr::new(caller_ip, 40000),
                target_peer_id: "100000001".to_owned(),
                target_binding: None,
                verified_caller: None,
                checked_epoch: 1,
                cancel: CancellationToken::new(),
                created_at: now,
                expires_at: now + Duration::from_secs(30),
                leg_mode: RelayLegMode::NativeBoth,
                session_correlation_id: None,
                actor_user_id: None,
                session_family_id: None,
                oidc_identity_id: None,
                oidc_provider_id: None,
            };
            let guard = hub.register_relay_session(&ticket, &parent);
            drop(guard);
        }

        let pending = hub.pending_completed_sessions();
        assert_eq!(pending.len(), MAX_PENDING_AUDITS);
        assert_eq!(pending.first().unwrap().relay_uuid, "n16-relay-25");
        assert_eq!(
            pending.last().unwrap().relay_uuid,
            format!("n16-relay-{}", total - 1)
        );
    }

    #[test]
    fn p3_2_atomic_leg_role_claim_and_active_web_revocation() {
        let hub = Arc::new(RuntimeHub::new());
        let parent = CancellationToken::new();
        let now = Instant::now();
        let corr_ok = Uuid::now_v7();
        let corr_wrong = Uuid::now_v7();

        // 1. WebAndNative ticket rejects wrong correlation ID without consuming either slot
        let web_ticket = RelayTicket {
            relay_uuid: "web-uuid-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55000)),
            target_peer_id: "200000001".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: RelayLegMode::WebAndNative {
                session_correlation_id: corr_ok,
            },
            session_correlation_id: Some(corr_ok),
            actor_user_id: Some("u1".to_owned()),
            session_family_id: Some("fam1".to_owned()),
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        assert!(hub.mint_relay_ticket(web_ticket.clone()));

        assert!(
            hub.try_claim_relay_ticket_for(
                "web-uuid-1",
                RelayLegClaimer::WebClient {
                    session_correlation_id: corr_wrong
                }
            )
            .is_none()
        );
        assert!(
            hub.try_claim_relay_ticket_for(
                "web-uuid-1",
                RelayLegClaimer::WebClient {
                    session_correlation_id: corr_ok
                }
            )
            .is_some()
        );
        assert!(
            hub.try_claim_relay_ticket_for(
                "web-uuid-1",
                RelayLegClaimer::WebClient {
                    session_correlation_id: corr_ok
                }
            )
            .is_none()
        );
        assert!(
            hub.try_claim_relay_ticket_for("web-uuid-1", RelayLegClaimer::Native)
                .is_some()
        );
        assert!(
            hub.try_claim_relay_ticket_for("web-uuid-1", RelayLegClaimer::Native)
                .is_none()
        );

        // 2. NativeBoth ticket rejects WebClient claim without consuming either native slot
        let native_ticket = RelayTicket {
            relay_uuid: "native-uuid-1".to_owned(),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            ..web_ticket.clone()
        };
        assert!(hub.mint_relay_ticket(native_ticket));
        assert!(
            hub.try_claim_relay_ticket_for(
                "native-uuid-1",
                RelayLegClaimer::WebClient {
                    session_correlation_id: corr_ok
                }
            )
            .is_none()
        );
        assert!(hub.try_claim_relay_ticket("native-uuid-1").is_some());
        assert!(hub.try_claim_relay_ticket("native-uuid-1").is_some());
        assert!(hub.try_claim_relay_ticket("native-uuid-1").is_none());

        // 3. FamilyRevoked immediately cancels active WebClient session & R02 ticket.cancel child
        let guard = hub.register_relay_session(&web_ticket, &parent);
        assert!(!guard.is_cancelled());
        hub.emit_authz(AuthzEvent::FamilyRevoked {
            user_id: "u1".to_owned(),
            family_id: "fam1".to_owned(),
        });
        assert!(guard.is_cancelled());
        drop(guard);
        let completed = hub.completed_sessions();
        assert_eq!(
            completed.last().unwrap().session_correlation_id,
            Some(corr_ok)
        );
        assert_eq!(
            completed.last().unwrap().actor_user_id.as_deref(),
            Some("u1")
        );
    }

    #[test]
    fn n16_evict_stale_offline_peers_preserves_online_and_dirty_peers() {
        let hub = RuntimeHub::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 21116);

        // Register 5 peers: p0 stays online; p1..p4 go offline; p2 retains dirty presence.
        for i in 0..5u32 {
            hub.record_peer_seen(&format!("peer-{i}"), addr, false);
        }
        // Drain dirty presence for all peers, then mark p1..p4 offline.
        let _ = hub.drain_dirty_presence();
        for i in 1..5u32 {
            hub.mark_peer_offline(&format!("peer-{i}"));
        }
        // Keep p2 dirty by re-queuing a DirtyPresence entry for it after draining.
        let _ = hub.drain_dirty_presence();
        hub.requeue_dirty_presence(&[DirtyPresence {
            peer_id: "peer-2".to_owned(),
            binding: None,
            last_ip: "10.0.0.1".to_owned(),
            last_seen_utc: OffsetDateTime::now_utc(),
        }]);

        // Backdate p0 (online), p1 (offline, clean), p2 (offline, dirty) past retention;
        // keep p3 older than p4 within retention to test max_offline cap.
        {
            let mut guard = hub.state.write().unwrap();
            let now = Instant::now();
            let old = now.checked_sub(Duration::from_secs(7200)).unwrap_or(now);
            let mid = now.checked_sub(Duration::from_secs(600)).unwrap_or(now);
            let recent = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
            guard.peers.get_mut("peer-0").unwrap().last_seen_mono = old;
            guard.peers.get_mut("peer-1").unwrap().last_seen_mono = old;
            guard.peers.get_mut("peer-2").unwrap().last_seen_mono = old;
            guard.peers.get_mut("peer-3").unwrap().last_seen_mono = mid;
            guard.peers.get_mut("peer-4").unwrap().last_seen_mono = recent;
        }

        // Retention = 1h, max_offline = 2:
        // - p0 is online -> kept
        // - p1 is offline + >1h + clean -> evicted by age
        // - p2 is offline + >1h + dirty -> preserved!
        // - remaining offline are p2, p3, p4 (3 > max_offline 2) -> oldest clean offline (p3) evicted!
        let evicted = hub.evict_stale_offline_peers(Duration::from_secs(3600), 2);
        assert_eq!(evicted, 2);
        assert_eq!(hub.online_count(), 1);
        let guard = hub.state.read().unwrap();
        assert!(guard.peers.contains_key("peer-0"), "online peer kept");
        assert!(
            !guard.peers.contains_key("peer-1"),
            "aged offline peer evicted"
        );
        assert!(
            guard.peers.contains_key("peer-2"),
            "dirty offline peer preserved"
        );
        assert!(
            !guard.peers.contains_key("peer-3"),
            "excess oldest offline peer evicted"
        );
        assert!(
            guard.peers.contains_key("peer-4"),
            "freshest offline peer kept"
        );
    }

    #[test]
    fn perf_05_ack_completed_sessions_batch_removes_only_committed_ids() {
        let hub = RuntimeHub::new();
        let now = OffsetDateTime::now_utc();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 21117);
        let mut sids = Vec::new();
        for i in 0..5u64 {
            let sid = SessionId::new();
            sids.push(sid);
            hub.finish_session(CompletedSession {
                session_id: sid,
                attempt_id: AttemptId::new(),
                relay_uuid: format!("relay-{i}"),
                source_peer_id: Some(format!("src-{i}")),
                source_remote_addr: addr,
                target_peer_id: format!("dst-{i}"),
                started_at: now - time::Duration::seconds(10),
                closed_at: now,
                bytes_tx: 100 * i,
                bytes_rx: 200 * i,
                kicked: false,
                session_correlation_id: None,
                actor_user_id: None,
            });
        }
        assert_eq!(hub.pending_completed_sessions().len(), 5);

        let batch: std::collections::HashSet<SessionId> =
            [sids[0], sids[2], sids[4]].into_iter().collect();
        let removed = hub.ack_completed_sessions_batch(&batch);
        assert_eq!(removed, 3);

        let remaining: Vec<SessionId> = hub
            .pending_completed_sessions()
            .into_iter()
            .map(|s| s.session_id)
            .collect();
        assert_eq!(remaining, vec![sids[1], sids[3]]);
    }

    #[tokio::test]
    async fn wave4_p1_03_p1_05_native_session_revocation_and_waiter_cleanup() {
        let hub = Arc::new(RuntimeHub::new());
        let parent = CancellationToken::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 21117);
        let now = Instant::now();

        // P1-03: Native relay session (no session_correlation_id) must be cancelled immediately on
        // DevicePolicyChanged(blocked) and on OidcProviderDisabled.
        let native_ticket = RelayTicket {
            relay_uuid: "native-rev-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: Some("src-native".to_owned()),
            source_remote_addr: addr,
            target_peer_id: "dst-native".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(60),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        assert!(hub.mint_relay_ticket(native_ticket.clone()));
        let guard_dev = hub.register_relay_session(&native_ticket, &parent);
        assert_eq!(hub.active_session_count(), 1);
        assert!(!guard_dev.is_cancelled());
        hub.emit_authz(AuthzEvent::DevicePolicyChanged {
            peer_id: "dst-native".to_owned(),
            status: "blocked".to_owned(),
        });
        assert!(
            guard_dev.is_cancelled(),
            "P1-03: native relay session must be cancelled when target device is blocked"
        );
        drop(guard_dev);
        assert_eq!(hub.active_session_count(), 0);

        let oidc_ticket = RelayTicket {
            relay_uuid: "native-oidc-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: Some("src-oidc".to_owned()),
            source_remote_addr: addr,
            target_peer_id: "dst-oidc".to_owned(),
            target_binding: None,
            verified_caller: Some(VerifiedUserToken {
                user_id: "u-oidc".to_owned(),
                role: crate::Role::User,
                token_id: "tok-1".to_owned(),
                token_version: 1,
                token_expires_at: None,
                reported_peer_id: None,
                client_kind: "native".to_owned(),
                oidc_identity_id: Some("oid-1".to_owned()),
                oidc_provider_id: Some("prov-1".to_owned()),
                session_family_id: None,
                bound_target_device_id: None,
                bound_target_binding_version: None,
            }),
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(60),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: Some("u-oidc".to_owned()),
            session_family_id: None,
            oidc_identity_id: Some("oid-1".to_owned()),
            oidc_provider_id: Some("prov-1".to_owned()),
        };
        assert!(hub.mint_relay_ticket(oidc_ticket.clone()));
        let guard_oidc = hub.register_relay_session(&oidc_ticket, &parent);
        hub.emit_authz(AuthzEvent::OidcProviderDisabled {
            provider_id: "prov-1".to_owned(),
        });
        assert!(
            guard_oidc.is_cancelled(),
            "P1-03: active session with disabled OIDC provider must be cancelled"
        );
        drop(guard_oidc);

        // P1-05: Dual concurrent waiters where one is aborted must leave zero leaked waiters.
        let hub_a = Arc::clone(&hub);
        let hub_b = Arc::clone(&hub);
        let waiter_a = tokio::spawn(async move {
            hub_a
                .claim_relay_ticket_with_grace("wait-uuid-1", Duration::from_secs(5))
                .await
        });
        let waiter_b = tokio::spawn(async move {
            hub_b
                .claim_relay_ticket_with_grace("wait-uuid-1", Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        waiter_a.abort();
        let _ = waiter_a.await;
        let wait_ticket = RelayTicket {
            relay_uuid: "wait-uuid-1".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: addr,
            target_peer_id: "dst-w".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(60),
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        };
        assert!(hub.mint_relay_ticket(wait_ticket));
        assert!(waiter_b.await.unwrap().is_some());
        assert!(
            hub.ticket_waiters.is_empty(),
            "P1-05: ticket_waiters map must have zero leaked entries after abort + claim"
        );
    }

    #[test]
    fn v1_1_1_derive_webclient_session_id_matches_typescript_and_webrtc_inference() {
        let u1 = Uuid::parse_str("01950000-0000-7000-8000-000000000099").unwrap();
        let u2 = Uuid::parse_str("01a23732-b578-704b-8cb9-75678fb388f6").unwrap();
        assert_eq!(derive_webclient_session_id(u1), 2_279_845_603_733_025);
        assert_eq!(derive_webclient_session_id(u2), 2_927_852_270_792_115);

        let hub = RuntimeHub::new();
        hub.register_webclient_issued_session("185669937".to_owned(), "user-1".to_owned(), u2);
        let found = hub
            .lookup_webclient_issued_session("185669937", "2927852270792115")
            .expect("must resolve issued WebClient session");
        assert_eq!(found.actor_user_id, "user-1");
        assert_eq!(found.correlation_id, u2);
        // Wrong target peer must never match
        assert!(
            hub.lookup_webclient_issued_session("999999999", "2927852270792115")
                .is_none()
        );
        // Verified WebClient session with no active `/ws/relay` leg infers `"webrtc"`
        assert_eq!(
            hub.infer_recent_transport_mode_with_webclient(
                "185669937",
                None,
                Some("cinderdesk-web"),
                Some(u2),
            ),
            Some("webrtc")
        );
        // Unverified `cinderdesk-web` with no correlation ID and no live relay returns `None`
        assert_eq!(
            hub.infer_recent_transport_mode_with_webclient(
                "185669937",
                None,
                Some("cinderdesk-web"),
                None,
            ),
            None
        );
    }

    #[test]
    fn same_nat_lan_and_webrtc_hints_do_not_conflict_and_match_private_lan_ip() {
        let hub = RuntimeHub::new();
        let nat_pub_ip = IpAddr::V4(Ipv4Addr::new(123, 130, 148, 54));

        // 1. Private LAN IP with NO prior LocalAddr/LanDirect signaling -> strict None (no guessing)
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("192.168.1.113"), None),
            None
        );

        // 2. RustDesk 1.5.x on same LAN/NAT concurrently sends PunchHole(WebRTC) + FetchLocalAddr(LanDirect)
        //    under the shared public NAT IP. They MUST NOT cancel each other out.
        hub.record_transport_hint("436979553", Some(nat_pub_ip), TransportHintKind::WebRtc);
        hub.record_transport_hint("436979553", Some(nat_pub_ip), TransportHintKind::LanDirect);

        // 2a. Host accepts direct LAN socket and reports peer's private LAN IP -> observed_lan
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("192.168.1.113"), None),
            Some("observed_lan")
        );
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("100.64.0.5"), None),
            Some("observed_lan")
        );
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("fd12::1"), None),
            Some("observed_lan")
        );
        // Unrelated target must not inherit 436979553's LAN hint
        assert_eq!(
            hub.infer_recent_transport_mode("999888777", Some("192.168.1.113"), None),
            None
        );

        // 2b. Host accepts hairpin NAT / WebRTC socket and reports public NAT IP -> observed_webrtc
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("123.130.148.54"), None),
            Some("observed_webrtc")
        );

        // 3. Conflicting WAN hints (WebRtc + UdpDirect) on the same public IP still conservatively yield None
        hub.record_transport_hint("436979553", Some(nat_pub_ip), TransportHintKind::UdpDirect);
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("123.130.148.54"), None),
            None
        );
        // LAN hint on private IP remains unaffected by WAN conflict
        assert_eq!(
            hub.infer_recent_transport_mode("436979553", Some("192.168.1.113"), None),
            Some("observed_lan")
        );

        // 4. Intranet-hosted server: WebRtc recorded directly on a private IP without LanDirect -> observed_webrtc
        let intranet_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5));
        hub.record_transport_hint("555666777", Some(intranet_ip), TransportHintKind::WebRtc);
        assert_eq!(
            hub.infer_recent_transport_mode("555666777", Some("10.0.1.5"), None),
            Some("observed_webrtc")
        );
    }
}
