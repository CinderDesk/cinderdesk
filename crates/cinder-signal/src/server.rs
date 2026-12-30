use crate::error::SignalError;
use crate::nat_online::handle_nat_online_stream;
use crate::udp::run_udp_loop;
use bytes::Bytes;
use cinder_core::{
    AdmissionDecision, AdmissionHook, AllowedCredentialKind, AttemptId, CallerIdentity,
    ConnectionRequestContext, IntentUpsertRequest, PeerBinding, PeerRecord, PeerStore,
    PendingConnectionIntent, RelayLegMode, RelayTicket, RevalidationRequest, ReverseReplyAction,
    ReverseReplyKind, RuntimeHub, ServerKeys, SignalConfig, TransportHintKind, VerifiedUserToken,
    WsSignalSessionContext, hash_token_sha256,
};
use cinder_proto::pb::{
    ConfigUpdate, FetchLocalAddr, IceCandidate, LocalAddr, NatType, PunchHole, PunchHoleRequest,
    PunchHoleResponse, PunchHoleSent, RegisterPeer, RegisterPeerResponse, RegisterPk,
    RegisterPkResponse, RelayResponse, RendezvousMessage, RequestRelay, SoftwareUpdate,
    TestNatRequest, TestNatResponse, punch_hole_response, register_pk_response, relay_response,
    rendezvous_message,
};
use cinder_proto::{AddrMangle, sign_id_pk, try_into_v4};
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use time::OffsetDateTime;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const CHANNEL_CAPACITY: usize = 256;
const UDP_OUTBOUND_CAPACITY: usize = 4096;

#[derive(Clone)]
struct TcpPeerEntry {
    tx: mpsc::Sender<RendezvousMessage>,
    cancel: CancellationToken,
    binding: Option<PeerBinding>,
    remote_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
}

#[derive(Clone)]
struct TcpSessionEntry {
    conn_id: u64,
    tx: mpsc::Sender<RendezvousMessage>,
    cancel: CancellationToken,
}

/// Bounded write timeout for `:21115`, `:21116`, and `/ws/id` signaling writes (P0-02).
pub(crate) const SIGNAL_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Sends a signaling protobuf message with bounded timeout and connection cancellation (P0-02).
/// Returns `Ok(true)` if sent, `Ok(false)` if cancelled or timed out (caller should close stream).
pub(crate) async fn send_message_bounded<S>(
    framed: &mut cinder_proto::FramedStream<S>,
    msg: &RendezvousMessage,
    cancel: &CancellationToken,
) -> Result<bool, SignalError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(false),
        res = tokio::time::timeout(SIGNAL_WRITE_TIMEOUT, framed.send_message(msg)) => {
            match res {
                Ok(Ok(())) => Ok(true),
                Ok(Err(err)) => Err(SignalError::Proto(err)),
                Err(_) => Ok(false),
            }
        }
    }
}

/// Sends a signaling keepalive heartbeat with bounded timeout and connection cancellation (P0-02).
/// Returns `Ok(true)` if sent, `Ok(false)` if cancelled or timed out (caller should close stream).
pub(crate) async fn send_heartbeat_bounded<S>(
    framed: &mut cinder_proto::FramedStream<S>,
    cancel: &CancellationToken,
) -> Result<bool, SignalError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(false),
        res = tokio::time::timeout(SIGNAL_WRITE_TIMEOUT, framed.send_heartbeat()) => {
            match res {
                Ok(Ok(())) => Ok(true),
                Ok(Err(err)) => Err(SignalError::Proto(err)),
                Err(_) => Ok(false),
            }
        }
    }
}

/// Concrete resolved transport endpoint owned by a verified negotiation intent.
/// Holding the cloned `mpsc::Sender` directly prevents lock holding across `.await`
/// and guarantees delivery strictly to the exact owning connection instance.
enum ControllerDelivery {
    Tcp {
        tx: mpsc::Sender<RendezvousMessage>,
        cancel: CancellationToken,
        norm_addr: SocketAddr,
        conn_id: u64,
    },
    Udp(SocketAddr),
}

/// Target identity constraint pinned to a single controller TCP connection instance (audit item A).
///
/// Lifetime is strictly bound to the TCP connection itself — independent of `PendingConnectionIntent`
/// TTL expiration in `RuntimeHub`. Once a TCP connection negotiates toward `(target_peer_id,
/// target_binding, target_pk)`, any subsequent request on the same connection that targets a
/// different `peer_id` (whether online, offline, or non-existent) or observes a changed DB binding
/// / rotated public key permanently marks this connection pin terminated and forces a fresh TCP
/// connection.
#[derive(Debug, Clone)]
pub(crate) struct PinnedTargetIdentity {
    pub target_peer_id: String,
    pub target_binding: Option<PeerBinding>,
    pub target_pk: Vec<u8>,
    pub terminated: bool,
}

pub struct SignalState<P: PeerStore, A: AdmissionHook> {
    config: SignalConfig,
    keys: ServerKeys,
    hub: Arc<RuntimeHub>,
    peer_store: Arc<P>,
    admission: Arc<A>,
    udp_tx: mpsc::Sender<(RendezvousMessage, SocketAddr)>,
    tcp_sessions: DashMap<SocketAddr, TcpSessionEntry>,
    ws_signal_sessions: DashMap<SocketAddr, TcpSessionEntry>,
    port_cooldowns: DashMap<SocketAddr, Instant>,
    next_ws_port_cursor: AtomicU64,
    tcp_channel_capacity: usize,
    next_tcp_conn_id: AtomicU64,
    tcp_peers: DashMap<String, TcpPeerEntry>,
    relay_rotation: AtomicUsize,
    send_key_exchange: AtomicBool,
    bound_local_addr: Option<SocketAddr>,
    register_pk_limiter: DashMap<std::net::IpAddr, (Instant, u32)>,
}

impl<P: PeerStore, A: AdmissionHook> SignalState<P, A> {
    #[must_use]
    pub fn new(
        config: SignalConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
        peer_store: Arc<P>,
        admission: Arc<A>,
    ) -> (Self, mpsc::Receiver<(RendezvousMessage, SocketAddr)>) {
        Self::new_with_udp_capacity(
            config,
            keys,
            hub,
            peer_store,
            admission,
            UDP_OUTBOUND_CAPACITY,
        )
    }

    #[must_use]
    pub fn new_with_udp_capacity(
        config: SignalConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
        peer_store: Arc<P>,
        admission: Arc<A>,
        udp_outbound_capacity: usize,
    ) -> (Self, mpsc::Receiver<(RendezvousMessage, SocketAddr)>) {
        Self::new_with_capacities(
            config,
            keys,
            hub,
            peer_store,
            admission,
            udp_outbound_capacity,
            CHANNEL_CAPACITY,
        )
    }

    #[must_use]
    pub fn new_with_capacities(
        config: SignalConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
        peer_store: Arc<P>,
        admission: Arc<A>,
        udp_outbound_capacity: usize,
        tcp_channel_capacity: usize,
    ) -> (Self, mpsc::Receiver<(RendezvousMessage, SocketAddr)>) {
        let (udp_tx, udp_rx) = mpsc::channel(udp_outbound_capacity.max(1));
        let state = Self {
            config,
            keys,
            hub,
            peer_store,
            admission,
            udp_tx,
            tcp_sessions: DashMap::new(),
            ws_signal_sessions: DashMap::new(),
            port_cooldowns: DashMap::new(),
            // P1-09: Randomize initial `/ws/id` virtual port cursor via OsRng so port assignments
            // are unpredictable to off-path attackers.
            next_ws_port_cursor: AtomicU64::new(cinder_core::random_u64()),
            tcp_channel_capacity: tcp_channel_capacity.max(1),
            next_tcp_conn_id: AtomicU64::new(1),
            tcp_peers: DashMap::new(),
            relay_rotation: AtomicUsize::new(0),
            send_key_exchange: AtomicBool::new(true),
            bound_local_addr: None,
            register_pk_limiter: DashMap::new(),
        };
        (state, udp_rx)
    }

    fn set_bound_local_addr(&mut self, addr: SocketAddr) {
        let norm = try_into_v4(addr);
        if !norm.ip().is_unspecified() {
            self.bound_local_addr = Some(norm);
        }
    }

    #[must_use]
    pub fn config(&self) -> &SignalConfig {
        &self.config
    }

    #[must_use]
    pub fn keys(&self) -> &ServerKeys {
        &self.keys
    }

    #[must_use]
    pub fn hub(&self) -> &Arc<RuntimeHub> {
        &self.hub
    }

    #[must_use]
    pub fn peer_store(&self) -> &Arc<P> {
        &self.peer_store
    }

    #[must_use]
    pub fn send_key_exchange_enabled(&self) -> bool {
        self.send_key_exchange.load(Ordering::Acquire)
    }

    /// Allows tests to disable server-first `KeyExchange` to verify official `1.5.0`
    /// offer `KeyExchange`-failure fallback behavior.
    pub fn set_send_key_exchange(&self, enabled: bool) {
        self.send_key_exchange.store(enabled, Ordering::Release);
    }

    pub(crate) fn register_tcp_session(
        &self,
        remote_addr: SocketAddr,
        cancel: CancellationToken,
    ) -> (
        SocketAddr,
        u64,
        mpsc::Sender<RendezvousMessage>,
        mpsc::Receiver<RendezvousMessage>,
    ) {
        use dashmap::mapref::entry::Entry;

        let norm = try_into_v4(remote_addr);
        let conn_id = self.next_tcp_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.tcp_channel_capacity);
        match self.tcp_sessions.entry(norm) {
            Entry::Occupied(mut occ) => {
                if conn_id > occ.get().conn_id {
                    occ.insert(TcpSessionEntry {
                        conn_id,
                        tx: tx.clone(),
                        cancel,
                    });
                }
            }
            Entry::Vacant(vac) => {
                vac.insert(TcpSessionEntry {
                    conn_id,
                    tx: tx.clone(),
                    cancel,
                });
            }
        }
        let _ = self.hub.on_tcp_session_registered(norm, conn_id);
        (norm, conn_id, tx, rx)
    }

    pub(crate) fn unregister_tcp_session(&self, norm_addr: SocketAddr, conn_id: u64) {
        let removed = self
            .tcp_sessions
            .remove_if(&norm_addr, |_, existing| existing.conn_id == conn_id)
            .is_some();
        if removed && (10000..=20999).contains(&norm_addr.port()) {
            // P2-05: Only track cooldowns inside the `/ws/id` virtual port range so native
            // ephemeral TCP ports never flood `port_cooldowns`.
            let now = Instant::now();
            if self.port_cooldowns.len() > 8192 {
                self.port_cooldowns.retain(|_, until| *until > now);
            }
            self.port_cooldowns
                .insert(norm_addr, now + self.config.intent_ttl.saturating_mul(2));
        }
        // Release hub ownership and quarantine any unexpired unanswered outbound state ONLY IF
        // this exact connection instance still owns `norm_addr`.
        let _ = self.hub.on_tcp_session_unregistered(norm_addr, conn_id);
    }

    /// Allocates a non-colliding `(real_client_ip, ws_port)` entry in the separate
    /// `ws_signal_sessions` table using dedicated port range `10000..=20999` (disjoint from
    /// OS ephemeral port ranges and CinderDesk service ports `21114..=21119`), avoiding active
    /// `tcp_sessions`, active `ws_signal_sessions`, and recently released ports within their
    /// `2 * intent_ttl` cooldown window (P3-2 R01 / audit #09).
    ///
    /// Preserves the real client IP so official RustDesk hosts enforcing IP whitelists see the
    /// true browser egress IP.
    pub(crate) fn register_ws_signal_session(
        &self,
        real_client_ip: std::net::IpAddr,
        cancel: CancellationToken,
    ) -> Option<(
        SocketAddr,
        u64,
        mpsc::Sender<RendezvousMessage>,
        mpsc::Receiver<RendezvousMessage>,
    )> {
        use dashmap::mapref::entry::Entry;

        const WS_PORT_START: u64 = 10000;
        const WS_PORT_SPAN: u64 = 11000; // 10000..=20999 (disjoint from OS ephemeral & 21114..=21119)
        const MAX_PROBES: usize = 2048;

        let norm_ip = try_into_v4(SocketAddr::new(real_client_ip, 1)).ip();
        let now = Instant::now();
        if self.port_cooldowns.len() > 8192 {
            self.port_cooldowns.retain(|_, until| *until > now);
        }

        let start = self.next_ws_port_cursor.fetch_add(1, Ordering::Relaxed);
        let conn_id = self.next_tcp_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.tcp_channel_capacity);

        for offset in 0..MAX_PROBES {
            let port =
                (WS_PORT_START + ((start.wrapping_add(offset as u64)) % WS_PORT_SPAN)) as u16;
            let candidate = SocketAddr::new(norm_ip, port);
            if self.tcp_sessions.contains_key(&candidate) {
                continue;
            }
            if self
                .port_cooldowns
                .get(&candidate)
                .is_some_and(|until| *until > now)
            {
                continue;
            }
            if let Entry::Vacant(vac) = self.ws_signal_sessions.entry(candidate) {
                // Re-verify tcp_sessions after acquiring shard write lock so a concurrent TCP
                // session on the exact same address cannot collide.
                if self.tcp_sessions.contains_key(&candidate) {
                    continue;
                }
                vac.insert(TcpSessionEntry {
                    conn_id,
                    tx: tx.clone(),
                    cancel,
                });
                let _ = self.hub.on_ws_session_registered(candidate, conn_id);
                return Some((candidate, conn_id, tx, rx));
            }
        }
        None
    }

    pub(crate) fn unregister_ws_signal_session(&self, norm_addr: SocketAddr, conn_id: u64) {
        let removed = self
            .ws_signal_sessions
            .remove_if(&norm_addr, |_, existing| existing.conn_id == conn_id)
            .is_some();
        if removed && (10000..=20999).contains(&norm_addr.port()) {
            // P2-05: Only track cooldowns inside the `/ws/id` virtual port range so native
            // ephemeral TCP ports never flood `port_cooldowns`.
            let now = Instant::now();
            if self.port_cooldowns.len() > 8192 {
                self.port_cooldowns.retain(|_, until| *until > now);
            }
            self.port_cooldowns
                .insert(norm_addr, now + self.config.intent_ttl.saturating_mul(2));
        }
        let _ = self.hub.on_ws_session_unregistered(norm_addr, conn_id);
    }

    pub(crate) fn register_tcp_peer_with_addr(
        &self,
        peer_id: String,
        binding: Option<PeerBinding>,
        tx: mpsc::Sender<RendezvousMessage>,
        cancel: CancellationToken,
        remote_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
    ) {
        self.tcp_peers.insert(
            peer_id,
            TcpPeerEntry {
                tx,
                cancel,
                binding,
                remote_addr,
                local_addr,
            },
        );
    }

    pub(crate) fn evict_tcp_peer(&self, peer_id: &str) {
        self.tcp_peers.remove(peer_id);
    }

    pub(crate) fn unregister_tcp_peer(
        &self,
        peer_id: &str,
        binding: Option<&PeerBinding>,
        tx: &mpsc::Sender<RendezvousMessage>,
        norm_addr: SocketAddr,
    ) {
        let removed = self
            .tcp_peers
            .remove_if(peer_id, |_, existing| existing.tx.same_channel(tx))
            .is_some();
        if removed {
            self.hub
                .mark_peer_offline_bound(peer_id, binding, true, Some(norm_addr));
        }
    }

    /// Validates that a TCP peer heartbeat still belongs to the active channel and
    /// authoritative DB `PeerBinding` before refreshing hub presence (#1, #1-B).
    /// - Returns `false` if this TCP connection has been superseded (either in `tcp_peers`,
    ///   in `hub` presence by a newer UDP/TCP endpoint, or in DB by a different binding).
    /// - On transient storage read errors (`Err`), keeps the healthy TCP connection open
    ///   without evicting routes or mutating presence so it recovers on the next heartbeat.
    pub(crate) async fn refresh_tcp_peer_heartbeat(
        &self,
        peer_id: &str,
        binding: Option<&PeerBinding>,
        tx: &mpsc::Sender<RendezvousMessage>,
        norm_addr: SocketAddr,
    ) -> bool {
        let is_active_channel = self
            .tcp_peers
            .get(peer_id)
            .is_some_and(|e| e.tx.same_channel(tx) && e.binding.as_ref() == binding);
        if !is_active_channel {
            return false;
        }
        match self.peer_store.get_peer(peer_id).await {
            Ok(Some(rec)) if rec.binding.is_none() || rec.binding.as_ref() == binding => {}
            Ok(_) => {
                let removed = self
                    .tcp_peers
                    .remove_if(peer_id, |_, existing| existing.tx.same_channel(tx))
                    .is_some();
                if removed {
                    self.hub
                        .mark_peer_offline_bound(peer_id, binding, true, Some(norm_addr));
                }
                return false;
            }
            Err(err) => {
                warn!(%peer_id, error = %err, "transient peer_store read error on TCP heartbeat; preserving healthy TCP channel");
                return true;
            }
        }
        // #1-B: Re-check active channel AND atomically verify hub presence is still this
        // exact TCP endpoint before refreshing TTL so a late heartbeat never overwrites UDP.
        let still_active_channel = self
            .tcp_peers
            .get(peer_id)
            .is_some_and(|e| e.tx.same_channel(tx) && e.binding.as_ref() == binding);
        if !still_active_channel {
            return false;
        }
        self.hub
            .try_refresh_tcp_heartbeat_bound(peer_id, binding, norm_addr)
            .is_some()
    }

    /// Returns `true` iff `peer_id` is currently online in `hub` within `presence_ttl`
    /// AND its in-memory binding matches the authoritative `peer_store` binding.
    pub async fn is_peer_online_verified(&self, peer_id: &str) -> bool {
        let Some(presence) = self.hub.get_peer_presence(peer_id) else {
            return false;
        };
        if !presence.online || presence.last_seen_mono.elapsed() >= self.config.presence_ttl {
            return false;
        }
        match self.peer_store.get_peer(peer_id).await {
            Ok(Some(rec)) => rec.binding.is_none() || presence.binding == rec.binding,
            _ => false,
        }
    }

    #[must_use]
    pub fn pick_relay_server(&self) -> String {
        self.pick_relay_server_with_local(None)
    }

    #[must_use]
    pub fn pick_relay_server_with_local(&self, local_addr: Option<SocketAddr>) -> String {
        let list = &self.config.relay_servers;
        if !list.is_empty() {
            if list.len() == 1 {
                return list[0].clone();
            }
            let idx = self.relay_rotation.fetch_add(1, Ordering::Relaxed) % list.len();
            return list[idx].clone();
        }
        // R2-P0-01: When `CINDER_PUBLIC_HOST` / `CINDER_RELAY_SERVERS` are unset (default zero-config
        // single-node deployment), derive the relay endpoint from the server's own concrete socket
        // IP (`stream.local_addr()` or bound non-unspecified listener IP) + configured `relay_port`.
        let effective_local = local_addr
            .map(try_into_v4)
            .filter(|a| !a.ip().is_unspecified())
            .or(self.bound_local_addr);
        if let Some(addr) = effective_local {
            let port = if self.config.relay_port == 0 {
                21117
            } else {
                self.config.relay_port
            };
            return format_relay_host_port(addr.ip(), port);
        }
        String::new()
    }

    /// Sanitizes any peer-supplied `relay_server` against `config.relay_servers` (P0-01 + R2-P0-01).
    ///
    /// - When `config.relay_servers` is empty and no server-side `local_addr` is available, returns
    ///   `""` (never reflects untrusted attacker-controlled relay hosts or internal SSRF addresses).
    /// - When `config.relay_servers` is non-empty, matches `candidate` with hostname lowercasing
    ///   and default `relay_port` normalization; otherwise falls back to `self.pick_relay_server()`.
    pub fn sanitize_relay_server(&self, candidate: &str) -> String {
        self.sanitize_relay_server_with_local(candidate, None)
    }

    pub fn sanitize_relay_server_with_local(
        &self,
        candidate: &str,
        local_addr: Option<SocketAddr>,
    ) -> String {
        let list = &self.config.relay_servers;
        if list.is_empty() {
            return self.pick_relay_server_with_local(local_addr);
        }
        let default_port = if self.config.relay_port == 0 {
            21117
        } else {
            self.config.relay_port
        };
        let trimmed = candidate.trim();
        if !trimmed.is_empty()
            && let Some(matched) = list
                .iter()
                .find(|allowed| relay_host_matches(allowed, trimmed, default_port))
        {
            return matched.clone();
        }
        self.pick_relay_server()
    }

    fn peer_local_addr(&self, peer_id: &str) -> Option<SocketAddr> {
        self.tcp_peers
            .get(peer_id)
            .and_then(|e| e.local_addr)
            .or(self.bound_local_addr)
    }

    pub async fn send_udp(&self, msg: RendezvousMessage, addr: SocketAddr) -> bool {
        if self.udp_tx.try_send((msg, addr)).is_err() {
            warn!(%addr, "dropping outbound UDP signaling message: queue full or closed");
            return false;
        }
        true
    }

    pub async fn send_to_peer(&self, peer_id: &str, msg: RendezvousMessage) -> bool {
        self.send_to_peer_bound(peer_id, None, None, msg).await
    }

    /// Routes an outbound signaling frame to `peer_id`, enforcing:
    /// - `#1-A`: When `required_binding` and/or `required_pk` are supplied (from an in-flight
    ///   negotiation intent), refuses delivery if the authoritative DB row moved to a different
    ///   binding or rotated to a different public key.
    /// - `#1-B`: Distinguishes confirmed `Ok(None)` (evicts stale TCP route) from transient
    ///   storage read errors `Err(_)` (fails closed for this frame without evicting healthy TCP).
    /// - `P0-02`: Uses non-blocking `try_reserve()` so a stalled zero-window TCP peer can never
    ///   head-of-line block other sessions or the global UDP loop; a full queue cancels and
    ///   evicts the stalled TCP peer connection immediately.
    pub async fn send_to_peer_bound(
        &self,
        peer_id: &str,
        required_binding: Option<&PeerBinding>,
        required_pk: Option<&[u8]>,
        msg: RendezvousMessage,
    ) -> bool {
        let db_record = match self.peer_store.get_peer(peer_id).await {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                self.evict_tcp_peer(peer_id);
                return false;
            }
            Err(err) => {
                warn!(%peer_id, error = %err, "transient peer_store read error during send_to_peer; rejecting frame without evicting TCP route");
                return false;
            }
        };
        if let (Some(req_b), Some(db_b)) = (required_binding, db_record.binding.as_ref())
            && req_b != db_b
        {
            debug!(%peer_id, "dropping signaling frame: peer_id binding changed since negotiation began");
            return false;
        }
        if let Some(req_pk) = required_pk
            && db_record.pk.as_slice() != req_pk
        {
            debug!(%peer_id, "dropping signaling frame: peer_id public key changed since negotiation began");
            return false;
        }
        let expected_binding = db_record.binding.as_ref().or(required_binding);
        let presence = self.hub.get_peer_presence(peer_id);

        if let Some(entry) = self.tcp_peers.get(peer_id).map(|e| e.value().clone()) {
            let binding_ok =
                expected_binding.is_none() || entry.binding.as_ref() == expected_binding;
            let presence_allows_tcp = presence.as_ref().is_none_or(|p| {
                p.via_tcp && (expected_binding.is_none() || p.binding.as_ref() == expected_binding)
            });
            if binding_ok && presence_allows_tcp {
                match entry.tx.try_reserve() {
                    Ok(permit) => {
                        permit.send(msg);
                        return true;
                    }
                    Err(mpsc::error::TrySendError::Full(())) => {
                        warn!(%peer_id, "evicting stalled TCP peer: outbound signaling queue full");
                        entry.cancel.cancel();
                        // R2-P1-01: Remove channel AND immediately mark peer offline in RuntimeHub
                        // so evicted peers never linger as zombie online until TTL expiry.
                        self.unregister_tcp_peer(
                            peer_id,
                            entry.binding.as_ref(),
                            &entry.tx,
                            entry.remote_addr,
                        );
                        return false;
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        let _ = self
                            .tcp_peers
                            .remove_if(peer_id, |_, existing| existing.tx.same_channel(&entry.tx));
                    }
                }
            } else if !binding_ok {
                let _ = self
                    .tcp_peers
                    .remove_if(peer_id, |_, existing| existing.tx.same_channel(&entry.tx));
            }
        }
        if let Some(presence) = presence
            && !presence.via_tcp
            && (expected_binding.is_none() || presence.binding.as_ref() == expected_binding)
        {
            return self.send_udp(msg, presence.socket_addr).await;
        }
        false
    }

    pub async fn send_to_controller(
        &self,
        controller_addr: SocketAddr,
        msg: RendezvousMessage,
        prefer_udp: bool,
    ) -> bool {
        let norm = try_into_v4(controller_addr);
        if !prefer_udp && let Some(entry) = self.tcp_sessions.get(&norm).map(|e| e.value().clone())
        {
            return match entry.tx.try_send(msg) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    warn!(%norm, conn_id = entry.conn_id, "evicting stalled TCP controller: outbound signaling queue full");
                    entry.cancel.cancel();
                    let _ = self
                        .tcp_sessions
                        .remove_if(&norm, |_, existing| existing.conn_id == entry.conn_id);
                    false
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            };
        }
        self.send_udp(msg, norm).await
    }

    /// Resolves the concrete transport target owned by `intent`.
    /// - For TCP intents (`Some(expected_cid)`), requires the currently installed `tcp_sessions`
    ///   entry to still have `conn_id == expected_cid` and an open channel, cloning its `tx`.
    /// - For UDP intents (`None`), routes strictly via UDP so a UDP negotiation never crosses
    ///   into a TCP connection sharing `controller_addr`.
    fn resolve_controller_delivery(
        &self,
        intent: &PendingConnectionIntent,
    ) -> Option<ControllerDelivery> {
        let norm = try_into_v4(intent.controller_addr);
        if let Some(expected_cid) = intent.controller_conn_id {
            if let Some(entry) = self.tcp_sessions.get(&norm).map(|e| e.value().clone())
                && entry.conn_id == expected_cid
                && !entry.tx.is_closed()
            {
                return Some(ControllerDelivery::Tcp {
                    tx: entry.tx,
                    cancel: entry.cancel,
                    norm_addr: norm,
                    conn_id: expected_cid,
                });
            }
            debug!(
                %norm,
                expected_conn_id = expected_cid,
                target_peer_id = %intent.target_peer_id,
                "dropping reverse signaling reply: owning TCP connection closed or replaced"
            );
            return None;
        }
        Some(ControllerDelivery::Udp(norm))
    }

    fn resolve_ws_controller_delivery(
        &self,
        intent: &PendingConnectionIntent,
    ) -> Option<(
        mpsc::Sender<RendezvousMessage>,
        CancellationToken,
        SocketAddr,
        u64,
    )> {
        let norm = try_into_v4(intent.controller_addr);
        let expected_cid = intent.controller_conn_id?;
        if let Some(entry) = self
            .ws_signal_sessions
            .get(&norm)
            .map(|e| e.value().clone())
            && entry.conn_id == expected_cid
            && !entry.tx.is_closed()
        {
            return Some((entry.tx, entry.cancel, norm, expected_cid));
        }
        debug!(
            %norm,
            expected_conn_id = expected_cid,
            target_peer_id = %intent.target_peer_id,
            "dropping reverse WS signaling reply: owning WS connection closed or replaced"
        );
        None
    }

    async fn deliver_to_ws_controller_for_intent(
        &self,
        intent: &PendingConnectionIntent,
        delivery: (
            mpsc::Sender<RendezvousMessage>,
            CancellationToken,
            SocketAddr,
            u64,
        ),
        msg: RendezvousMessage,
    ) -> bool {
        let (tx, cancel, norm_addr, conn_id) = delivery;
        let permit = match tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                warn!(%norm_addr, conn_id, "evicting stalled /ws/id session: outbound signaling queue full");
                cancel.cancel();
                // R2-P1-01: Use `unregister_ws_signal_session` so port cooldown & hub quarantine
                // are properly enforced on queue-full eviction.
                self.unregister_ws_signal_session(norm_addr, conn_id);
                return false;
            }
            Err(mpsc::error::TrySendError::Closed(())) => return false,
        };
        if !self.hub.is_ws_intent_current(
            intent.controller_addr,
            intent.controller_conn_id,
            intent.intent_gen,
        ) {
            return false;
        }
        permit.send(msg);
        true
    }

    async fn deliver_to_controller_for_intent(
        &self,
        intent: &PendingConnectionIntent,
        delivery: ControllerDelivery,
        msg: RendezvousMessage,
    ) -> bool {
        match delivery {
            ControllerDelivery::Tcp {
                tx,
                cancel,
                norm_addr,
                conn_id,
            } => {
                // Non-blocking try_reserve() (P0-02): a stalled zero-window TCP controller is
                // dropped and cancelled immediately rather than blocking reverse signaling or
                // stalling the global UDP loop.
                let permit = match tx.try_reserve() {
                    Ok(permit) => permit,
                    Err(mpsc::error::TrySendError::Full(())) => {
                        warn!(%norm_addr, conn_id, "evicting stalled TCP controller: outbound signaling queue full");
                        cancel.cancel();
                        let _ = self
                            .tcp_sessions
                            .remove_if(&norm_addr, |_, existing| existing.conn_id == conn_id);
                        return false;
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => return false,
                };
                if !self.hub.is_intent_current(
                    intent.controller_addr,
                    intent.controller_conn_id,
                    intent.intent_gen,
                ) {
                    return false;
                }
                permit.send(msg);
                true
            }
            ControllerDelivery::Udp(addr) => {
                if !self.hub.is_intent_current(
                    intent.controller_addr,
                    intent.controller_conn_id,
                    intent.intent_gen,
                ) {
                    return false;
                }
                self.send_udp(msg, addr).await
            }
        }
    }

    pub async fn sign_peer_pk(&self, version: &str, peer_id: &str) -> Bytes {
        if version.is_empty() || peer_id.is_empty() {
            return Bytes::new();
        }
        match self.peer_store.get_peer(peer_id).await {
            Ok(Some(record)) => self.sign_bound_pk(version, peer_id, &record.pk),
            _ => Bytes::new(),
        }
    }

    fn sign_bound_pk(&self, version: &str, peer_id: &str, pk: &[u8]) -> Bytes {
        if version.is_empty() || peer_id.is_empty() || pk.len() != 32 {
            return Bytes::new();
        }
        Bytes::from(sign_id_pk(peer_id, pk, &self.keys))
    }

    /// Verifies that an active, non-terminated `PendingConnectionIntent` exists for
    /// `controller_addr` (and optional `host_id`), that the authoritative DB binding and public
    /// key have NOT changed since negotiation start (#1-A), that the exact `(conn_id, intent_gen)`
    /// is STILL active after the async DB read, that the owning controller transport is still live,
    /// and that the reply passes protocol correlation and same-address handover quarantine checks.
    /// R2-P1-03: Verifies that a reverse signaling reply originates from the target host's fresh
    /// online endpoint, accommodating loopback (`127.0.0.1` <-> `::1`), IPv6 `/64` privacy
    /// addresses, and dual-stack (IPv4 <-> IPv6) hosts when the reply carries a server-tracked
    /// correlation token (`relay_uuid` or `ice_session_key`).
    fn verify_reverse_host_source(
        &self,
        target_peer_id: &str,
        host_addr: Option<SocketAddr>,
        allow_cross_family: bool,
    ) -> bool {
        let Some(src) = host_addr else {
            return true;
        };
        let norm_src_ip = try_into_v4(src).ip();
        let Some(presence) = self.hub.get_peer_presence(target_peer_id) else {
            return false;
        };
        if !presence.online || presence.last_seen_mono.elapsed() >= self.config.presence_ttl {
            return false;
        }
        let p_ip = presence.socket_addr.ip();
        if p_ip == norm_src_ip || (p_ip.is_loopback() && norm_src_ip.is_loopback()) {
            return true;
        }
        if let (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) = (p_ip, norm_src_ip)
            && a.segments()[..4] == b.segments()[..4]
        {
            return true;
        }
        allow_cross_family && (p_ip.is_ipv4() != norm_src_ip.is_ipv4())
    }

    async fn verify_reverse_intent(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
        host_addr: Option<SocketAddr>,
        reply_kind: ReverseReplyKind<'_>,
    ) -> Option<(PendingConnectionIntent, ControllerDelivery)> {
        let intent = self.hub.match_intent(controller_addr, host_id)?;
        if intent.terminated {
            return None;
        }
        let allow_cross_family = match reply_kind {
            ReverseReplyKind::RelayResponse { uuid, .. } => {
                !uuid.is_empty() && intent.relay_uuids.iter().any(|u| u == uuid)
            }
            ReverseReplyKind::IceCandidate { session_key } => {
                let k = session_key.trim();
                !k.is_empty()
                    && (intent
                        .ice_session_keys
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(k))
                        || intent
                            .offer_ice_session_keys
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(k)))
            }
            ReverseReplyKind::PunchHoleOrLocalAddr { .. } => false,
        };
        // P1-09 + R2-P1-03: Verify reverse reply originates from the target host's fresh online IP.
        if !self.verify_reverse_host_source(&intent.target_peer_id, host_addr, allow_cross_family) {
            return None;
        }
        let record = self
            .peer_store
            .get_peer(&intent.target_peer_id)
            .await
            .ok()
            .flatten()?;
        if (intent.target_binding.is_some() && record.binding != intent.target_binding)
            || record.pk != intent.target_pk
        {
            return None;
        }
        let delivery = self.resolve_controller_delivery(&intent)?;
        match self.hub.accept_or_quarantine_reverse_reply(
            controller_addr,
            intent.controller_conn_id,
            intent.intent_gen,
            reply_kind,
        ) {
            ReverseReplyAction::Accept => Some((intent, delivery)),
            ReverseReplyAction::DropInvalid
            | ReverseReplyAction::DropQuarantined
            | ReverseReplyAction::DropProtocolMismatch => {
                debug!(
                    %controller_addr,
                    target_peer_id = %intent.target_peer_id,
                    intent_gen = intent.intent_gen,
                    "dropping reverse signaling reply: invalidated, quarantined, or protocol mismatch"
                );
                None
            }
        }
    }

    /// Isolated reverse-reply verifier strictly for `/ws/id` Web Client sessions (audit #09 +
    /// reaudit #01). Matches ONLY against `ws_controller_states` + `ws_signal_sessions`:
    /// - When `relay_uuid` is non-empty, requires exact membership in `intent.relay_uuids` (never
    ///   allows Path-2 host fallback on a WS intent).
    /// - When `relay_uuid` is empty (official RustDesk 1.4.1 & 1.5.0 `initiate = false` default
    ///   reply to controller-initiated `RequestRelay`), requires `!intent.relay_uuids.is_empty()`
    ///   and passes full DB binding/PK + handover quarantine validation.
    async fn verify_ws_reverse_intent(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
        host_addr: Option<SocketAddr>,
        relay_uuid: &str,
    ) -> Option<(
        PendingConnectionIntent,
        (
            mpsc::Sender<RendezvousMessage>,
            CancellationToken,
            SocketAddr,
            u64,
        ),
    )> {
        let intent = self.hub.match_ws_intent(controller_addr, host_id)?;
        if intent.terminated {
            return None;
        }
        // P1-09 + R2-P1-03: Verify reverse WS reply originates from the target host's fresh online IP.
        let allow_cross_family =
            !relay_uuid.is_empty() && intent.relay_uuids.iter().any(|u| u == relay_uuid);
        if !self.verify_reverse_host_source(&intent.target_peer_id, host_addr, allow_cross_family) {
            return None;
        }
        if relay_uuid.is_empty() {
            if intent.relay_uuids.is_empty() {
                return None;
            }
        } else if !intent.relay_uuids.iter().any(|u| u == relay_uuid) {
            return None;
        }
        let record = self
            .peer_store
            .get_peer(&intent.target_peer_id)
            .await
            .ok()
            .flatten()?;
        if (intent.target_binding.is_some() && record.binding != intent.target_binding)
            || record.pk != intent.target_pk
        {
            return None;
        }
        let tx = self.resolve_ws_controller_delivery(&intent)?;
        match self.hub.accept_or_quarantine_ws_reverse_reply(
            controller_addr,
            intent.controller_conn_id,
            intent.intent_gen,
            ReverseReplyKind::RelayResponse {
                uuid: relay_uuid,
                has_host_id: host_id.is_some(),
            },
        ) {
            ReverseReplyAction::Accept => Some((intent, tx)),
            ReverseReplyAction::DropInvalid
            | ReverseReplyAction::DropQuarantined
            | ReverseReplyAction::DropProtocolMismatch => {
                debug!(
                    %controller_addr,
                    target_peer_id = %intent.target_peer_id,
                    intent_gen = intent.intent_gen,
                    "dropping reverse WS signaling reply: invalidated, quarantined, or protocol mismatch"
                );
                None
            }
        }
    }

    /// Reverse-reply verifier for `/ws/id` WebRTC signaling (`PunchHoleSent` and `IceCandidate`).
    async fn verify_ws_reverse_signal_intent(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
        host_addr: Option<SocketAddr>,
        kind: ReverseReplyKind<'_>,
    ) -> Option<(
        PendingConnectionIntent,
        (
            mpsc::Sender<RendezvousMessage>,
            CancellationToken,
            SocketAddr,
            u64,
        ),
    )> {
        let intent = self.hub.match_ws_intent(controller_addr, host_id)?;
        if intent.terminated {
            return None;
        }
        if !self.verify_reverse_host_source(&intent.target_peer_id, host_addr, false) {
            return None;
        }
        let record = self
            .peer_store
            .get_peer(&intent.target_peer_id)
            .await
            .ok()
            .flatten()?;
        if (intent.target_binding.is_some() && record.binding != intent.target_binding)
            || record.pk != intent.target_pk
        {
            return None;
        }
        let tx = self.resolve_ws_controller_delivery(&intent)?;
        match self.hub.accept_or_quarantine_ws_reverse_reply(
            controller_addr,
            intent.controller_conn_id,
            intent.intent_gen,
            kind,
        ) {
            ReverseReplyAction::Accept => Some((intent, tx)),
            ReverseReplyAction::DropInvalid
            | ReverseReplyAction::DropQuarantined
            | ReverseReplyAction::DropProtocolMismatch => {
                debug!(
                    %controller_addr,
                    target_peer_id = %intent.target_peer_id,
                    intent_gen = intent.intent_gen,
                    "dropping reverse WS WebRTC reply: invalidated, quarantined, or protocol mismatch"
                );
                None
            }
        }
    }

    pub async fn handle_register_peer(
        &self,
        rp: RegisterPeer,
        addr: SocketAddr,
    ) -> Vec<RendezvousMessage> {
        let mut replies = Vec::new();
        if rp.id.is_empty() {
            return replies;
        }
        let norm = try_into_v4(addr);
        metrics::counter!("cinder_signal_requests_total", "kind" => "register_peer").increment(1);
        let ip_str = norm.ip().to_string();
        let existing = self.peer_store.get_peer(&rp.id).await.ok().flatten();
        let active_presence = self.hub.get_peer_presence(&rp.id);
        let (request_pk, binding) = match existing {
            Some(record) => {
                let ip_changed = !norm.ip().is_loopback() && record.last_ip != ip_str;
                // #3: Only accept lightweight RegisterPeer keepalive without re-proving Ed25519
                // identity when the current binding already has an active, authenticated UDP
                // endpoint matching this exact `SocketAddr`. Prevents another host behind the
                // same NAT exit IP from spoofing a reassigned `peer_id` before RegisterPk.
                let confirmed_udp_endpoint = active_presence.as_ref().is_some_and(|p| {
                    p.online
                        && p.last_seen_mono.elapsed() < self.config.presence_ttl
                        && !p.via_tcp
                        && p.binding == record.binding
                        && p.socket_addr == norm
                });
                (
                    record.pk.len() != 32 || ip_changed || !confirmed_udp_endpoint,
                    record.binding,
                )
            }
            None => (true, None),
        };

        // R2-P1-01: Atomically refresh ONLY IF the peer is still an online UDP endpoint at the
        // exact same `(binding, socket_addr)` so an out-of-order RegisterPeer never clobbers a
        // newer TCP channel or RegisterPk IP update.
        if !request_pk
            && self
                .hub
                .try_refresh_udp_heartbeat_bound(&rp.id, binding.as_ref(), norm)
                .is_none()
        {
            // Hub writes are frozen for shutdown drain or peer concurrently moved/upgraded to TCP.
            if self.hub.is_presence_writes_frozen() {
                return replies;
            }
        }

        replies.push(RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPeerResponse(
                RegisterPeerResponse { request_pk },
            )),
        });

        if self.config.serial > rp.serial {
            replies.push(RendezvousMessage {
                union: Some(rendezvous_message::Union::ConfigureUpdate(ConfigUpdate {
                    serial: self.config.serial,
                    rendezvous_servers: self.config.rendezvous_servers.clone(),
                })),
            });
        }
        replies
    }

    fn check_register_pk_rate_limit(&self, ip: std::net::IpAddr) -> bool {
        const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
        const MAX_PER_WINDOW: u32 = 600;
        const MAX_TRACKED: usize = 65_536;

        let key = normalize_ip_quota_key(ip);
        let now = Instant::now();
        if self.register_pk_limiter.len() >= MAX_TRACKED
            && !self.register_pk_limiter.contains_key(&key)
        {
            self.register_pk_limiter
                .retain(|_, (window_start, _)| now.duration_since(*window_start) < WINDOW);
            if self.register_pk_limiter.len() >= MAX_TRACKED {
                return false;
            }
        }
        let mut entry = self.register_pk_limiter.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= WINDOW {
            entry.0 = now;
            entry.1 = 1;
            return true;
        }
        if entry.1 >= MAX_PER_WINDOW {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }

    pub async fn handle_register_pk(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
        via_tcp: bool,
    ) -> (RegisterPkResponse, Option<(String, Option<PeerBinding>)>) {
        self.handle_register_pk_inner(rk, addr, via_tcp, None).await
    }

    /// TCP variant of `handle_register_pk` that installs the peer's `tcp_peers` routing entry
    /// BEFORE publishing `via_tcp = true` in `RuntimeHub`, eliminating the routing gap on
    /// concurrent `PunchHoleRequest`/`RequestRelay` calls (and rolling back on hub freeze).
    pub(crate) async fn handle_register_pk_tcp(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
        tx: mpsc::Sender<RendezvousMessage>,
        cancel: CancellationToken,
        local_addr: Option<SocketAddr>,
    ) -> (RegisterPkResponse, Option<(String, Option<PeerBinding>)>) {
        self.handle_register_pk_inner(rk, addr, true, Some((tx, cancel, local_addr)))
            .await
    }

    async fn handle_register_pk_inner(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
        via_tcp: bool,
        tcp_channel: Option<(
            mpsc::Sender<RendezvousMessage>,
            CancellationToken,
            Option<SocketAddr>,
        )>,
    ) -> (RegisterPkResponse, Option<(String, Option<PeerBinding>)>) {
        // P1-08: Bound unauthenticated `RegisterPk.uuid` to 1..=64 bytes to prevent 1 MiB BLOB DB flooding.
        if rk.uuid.is_empty() || rk.uuid.len() > 64 || rk.pk.len() != 32 {
            return (
                RegisterPkResponse {
                    result: register_pk_response::Result::UuidMismatch as i32,
                    keep_alive: 0,
                },
                None,
            );
        }
        if rk.id.len() < 6 || rk.id.len() > 100 {
            return (
                RegisterPkResponse {
                    result: register_pk_response::Result::InvalidIdFormat as i32,
                    keep_alive: 0,
                },
                None,
            );
        }

        let norm = try_into_v4(addr);
        // R2-P1-04: Per-IP rate limit on unauthenticated `RegisterPk` to prevent DB/CPU floods.
        if !self.check_register_pk_rate_limit(norm.ip()) {
            warn!(%norm, peer_id = %rk.id, "RegisterPk rate-limited (TooFrequent)");
            return (
                RegisterPkResponse {
                    result: register_pk_response::Result::TooFrequent as i32,
                    keep_alive: 0,
                },
                None,
            );
        }
        metrics::counter!("cinder_signal_requests_total", "kind" => "register_pk").increment(1);
        let ip_str = norm.ip().to_string();
        let record = PeerRecord {
            peer_id: rk.id.clone(),
            binding: None,
            hw_uuid: rk.uuid.to_vec(),
            pk: rk.pk.to_vec(),
            last_ip: ip_str,
            updated_at: OffsetDateTime::now_utc(),
        };
        let binding = match self.peer_store.register_peer_pk_with_binding(record).await {
            Ok((cinder_core::RegisterPkOutcome::Ok, binding)) => binding,
            Ok((cinder_core::RegisterPkOutcome::UuidMismatch, _)) => {
                warn!(peer_id = %rk.id, "RegisterPk rejected: hw_uuid or (ip, pk) mismatch");
                return (
                    RegisterPkResponse {
                        result: register_pk_response::Result::UuidMismatch as i32,
                        keep_alive: 0,
                    },
                    None,
                );
            }
            Err(err) => {
                warn!(peer_id = %rk.id, error = %err, "peer_store register_peer_pk failed");
                return (
                    RegisterPkResponse {
                        result: register_pk_response::Result::ServerError as i32,
                        keep_alive: 0,
                    },
                    None,
                );
            }
        };

        // #1 / #1-B: When authenticating via UDP, evict any prior TCP channel BEFORE
        // recording the new UDP presence so no concurrent TCP heartbeat can pass the
        // channel check after UDP presence is committed.
        if !via_tcp {
            self.evict_tcp_peer(&rk.id);
        } else if let Some((tx, cancel, local_addr)) = tcp_channel.as_ref() {
            self.register_tcp_peer_with_addr(
                rk.id.clone(),
                binding.clone(),
                tx.clone(),
                cancel.clone(),
                norm,
                *local_addr,
            );
        }
        if self
            .hub
            .try_record_peer_seen_bound(&rk.id, binding.clone(), norm, via_tcp)
            .is_none()
        {
            if let Some((tx, _, _)) = tcp_channel.as_ref() {
                let _ = self
                    .tcp_peers
                    .remove_if(&rk.id, |_, existing| existing.tx.same_channel(tx));
            }
            return (
                RegisterPkResponse {
                    result: register_pk_response::Result::ServerError as i32,
                    keep_alive: 0,
                },
                None,
            );
        }
        // Official RustDesk `rendezvous_mediator.rs` multiplies `keep_alive` by 1000 (seconds -> ms).
        let keep_alive = if via_tcp {
            self.config.tcp_keep_alive_secs as i32
        } else {
            0
        };
        (
            RegisterPkResponse {
                result: register_pk_response::Result::Ok as i32,
                keep_alive,
            },
            Some((rk.id, binding)),
        )
    }

    /// Checks the TCP connection-level target pin BEFORE looking up peer existence or presence so
    /// switching to ANY second target (online, offline, or non-existent) on a pinned TCP connection
    /// immediately terminates the pin and poisons only this connection's hub intent.
    fn check_early_tcp_target_pin(
        &self,
        pinned_conn: Option<(u64, &mut Option<PinnedTargetIdentity>)>,
        norm_caller: SocketAddr,
        target_peer_id: &str,
        now: Instant,
    ) -> bool {
        if let Some((conn_id, pinned_slot)) = pinned_conn
            && let Some(pin) = pinned_slot.as_mut()
            && (pin.terminated || pin.target_peer_id != target_peer_id)
        {
            pin.terminated = true;
            self.hub.terminate_intent_if_conn(
                norm_caller,
                Some(conn_id),
                now + self.config.intent_ttl,
            );
            return false;
        }
        true
    }

    /// Real-time authoritative DB revalidation of an active negotiation intent (P2-3).
    /// Linearization point: any revocation committed before this read begins is rejected.
    async fn revalidate_intent_live(
        &self,
        intent: &PendingConnectionIntent,
    ) -> Result<Option<VerifiedUserToken>, String> {
        let req = RevalidationRequest {
            target_peer_id: intent.target_peer_id.clone(),
            target_binding: intent.target_binding.clone(),
            verified_caller: intent.verified_caller.clone(),
        };
        match self.admission.revalidate_principal(&req).await {
            AdmissionDecision::Allow { verified_caller } => {
                self.hub.refresh_intent_revalidation(
                    intent.controller_addr,
                    intent.controller_conn_id,
                    intent.intent_gen,
                    self.hub.policy_epoch(),
                    verified_caller.clone(),
                );
                Ok(verified_caller)
            }
            AdmissionDecision::Deny { reason } => {
                self.hub.terminate_intent_by_gen(
                    intent.controller_addr,
                    intent.controller_conn_id,
                    intent.intent_gen,
                );
                Err(reason)
            }
        }
    }

    /// Shared negotiation identity-pinning and intent lifecycle decision used by both
    /// `PunchHoleRequest` and `RequestRelay` (audit item A).
    ///
    /// - When `pinned_conn` is `Some((conn_id, slot))` (TCP signaling connection), target identity
    ///   pinning lives on the connection instance for its entire lifetime, even if the hub's
    ///   TTL-bounded `PendingConnectionIntent` expires while the connection stays alive. Switching
    ///   targets or observing a binding/PK change permanently marks the connection pin terminated.
    /// - When `pinned_conn` is `None` (stateless UDP or direct callers), enforces identity lock on
    ///   any active UDP hub intent for `norm_caller`.
    #[allow(clippy::too_many_arguments)]
    fn bind_or_verify_negotiation_target(
        &self,
        pinned_conn: Option<(u64, &mut Option<PinnedTargetIdentity>)>,
        norm_caller: SocketAddr,
        attempt_id: AttemptId,
        source_peer_id: Option<String>,
        target_peer_id: &str,
        peer_record: &PeerRecord,
        verified_caller: Option<VerifiedUserToken>,
        checked_epoch: u64,
        now: Instant,
    ) -> Option<PendingConnectionIntent> {
        let expires_at = now + self.config.intent_ttl;
        if let Some((conn_id, pinned_slot)) = pinned_conn {
            if let Some(pin) = pinned_slot.as_mut() {
                let identity_violation = pin.terminated
                    || pin.target_peer_id != target_peer_id
                    || (pin.target_binding.is_some() && peer_record.binding != pin.target_binding)
                    || peer_record.pk != pin.target_pk;
                if identity_violation {
                    pin.terminated = true;
                    // Poison ONLY this connection's hub intent so late reverse host replies or
                    // trickled ICE cannot be delivered on this connection (and never touch a
                    // newer TCP connection's intent if this address was handed over).
                    self.hub
                        .terminate_intent_if_conn(norm_caller, Some(conn_id), expires_at);
                    return None;
                }
                let Some(intent) = self.hub.upsert_intent_checked(IntentUpsertRequest {
                    attempt_id,
                    controller_addr: norm_caller,
                    controller_conn_id: Some(conn_id),
                    source_peer_id,
                    target_peer_id: target_peer_id.to_owned(),
                    target_binding: pin.target_binding.clone(),
                    target_pk: pin.target_pk.clone(),
                    verified_caller,
                    checked_epoch,
                    now,
                    expires_at,
                }) else {
                    pin.terminated = true;
                    return None;
                };
                return Some(intent);
            }

            // First negotiation on this TCP connection: atomically install intent only if this
            // conn_id is still the active TCP owner of `norm_caller`.
            let fresh_binding = peer_record.binding.clone();
            let fresh_pk = peer_record.pk.clone();
            let intent = self.hub.upsert_intent_checked(IntentUpsertRequest {
                attempt_id,
                controller_addr: norm_caller,
                controller_conn_id: Some(conn_id),
                source_peer_id,
                target_peer_id: target_peer_id.to_owned(),
                target_binding: fresh_binding.clone(),
                target_pk: fresh_pk.clone(),
                verified_caller,
                checked_epoch,
                now,
                expires_at,
            })?;
            *pinned_slot = Some(PinnedTargetIdentity {
                target_peer_id: target_peer_id.to_owned(),
                target_binding: fresh_binding,
                target_pk: fresh_pk,
                terminated: false,
            });
            return Some(intent);
        }

        // Stateless / UDP path: atomic CAS upsert/refresh in hub without clobbering active TCP.
        self.hub.upsert_intent_checked(IntentUpsertRequest {
            attempt_id,
            controller_addr: norm_caller,
            controller_conn_id: None,
            source_peer_id,
            target_peer_id: target_peer_id.to_owned(),
            target_binding: peer_record.binding.clone(),
            target_pk: peer_record.pk.clone(),
            verified_caller,
            checked_epoch,
            now,
            expires_at,
        })
    }

    fn check_early_ws_target_pin(
        &self,
        conn_id: u64,
        pinned_slot: &mut Option<PinnedTargetIdentity>,
        norm_caller: SocketAddr,
        target_peer_id: &str,
        now: Instant,
    ) -> bool {
        if let Some(pin) = pinned_slot.as_mut()
            && (pin.terminated || pin.target_peer_id != target_peer_id)
        {
            pin.terminated = true;
            self.hub.terminate_ws_intent_if_conn(
                norm_caller,
                Some(conn_id),
                now + self.config.intent_ttl,
            );
            return false;
        }
        true
    }

    async fn revalidate_ws_intent_live(
        &self,
        intent: &PendingConnectionIntent,
    ) -> Result<Option<VerifiedUserToken>, String> {
        let req = RevalidationRequest {
            target_peer_id: intent.target_peer_id.clone(),
            target_binding: intent.target_binding.clone(),
            verified_caller: intent.verified_caller.clone(),
        };
        match self.admission.revalidate_principal(&req).await {
            AdmissionDecision::Allow { verified_caller } => {
                self.hub.refresh_ws_intent_revalidation(
                    intent.controller_addr,
                    intent.controller_conn_id,
                    intent.intent_gen,
                    self.hub.policy_epoch(),
                    verified_caller.clone(),
                );
                Ok(verified_caller)
            }
            AdmissionDecision::Deny { reason } => {
                self.hub.terminate_ws_intent_by_gen(
                    intent.controller_addr,
                    intent.controller_conn_id,
                    intent.intent_gen,
                );
                Err(reason)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_or_verify_ws_negotiation_target(
        &self,
        conn_id: u64,
        pinned_slot: &mut Option<PinnedTargetIdentity>,
        norm_caller: SocketAddr,
        attempt_id: AttemptId,
        target_peer_id: &str,
        peer_record: &PeerRecord,
        verified_caller: Option<VerifiedUserToken>,
        checked_epoch: u64,
        now: Instant,
    ) -> Option<PendingConnectionIntent> {
        let expires_at = now + self.config.intent_ttl;
        if let Some(pin) = pinned_slot.as_mut() {
            let identity_violation = pin.terminated
                || pin.target_peer_id != target_peer_id
                || (pin.target_binding.is_some() && peer_record.binding != pin.target_binding)
                || peer_record.pk != pin.target_pk;
            if identity_violation {
                pin.terminated = true;
                self.hub
                    .terminate_ws_intent_if_conn(norm_caller, Some(conn_id), expires_at);
                return None;
            }
            let Some(intent) = self.hub.upsert_ws_intent_checked(IntentUpsertRequest {
                attempt_id,
                controller_addr: norm_caller,
                controller_conn_id: Some(conn_id),
                source_peer_id: None,
                target_peer_id: target_peer_id.to_owned(),
                target_binding: pin.target_binding.clone(),
                target_pk: pin.target_pk.clone(),
                verified_caller,
                checked_epoch,
                now,
                expires_at,
            }) else {
                pin.terminated = true;
                return None;
            };
            return Some(intent);
        }

        let fresh_binding = peer_record.binding.clone();
        let fresh_pk = peer_record.pk.clone();
        let intent = self.hub.upsert_ws_intent_checked(IntentUpsertRequest {
            attempt_id,
            controller_addr: norm_caller,
            controller_conn_id: Some(conn_id),
            source_peer_id: None,
            target_peer_id: target_peer_id.to_owned(),
            target_binding: fresh_binding.clone(),
            target_pk: fresh_pk.clone(),
            verified_caller,
            checked_epoch,
            now,
            expires_at,
        })?;
        *pinned_slot = Some(PinnedTargetIdentity {
            target_peer_id: target_peer_id.to_owned(),
            target_binding: fresh_binding,
            target_pk: fresh_pk,
            terminated: false,
        });
        Some(intent)
    }

    /// Responds to RustDesk `RendezvousMessage::SoftwareUpdate` probes on `:21116` (UDP/TCP)
    /// when `client.update_policy` is enabled and the client's reported version is older than
    /// the effective target version (manual or auto-synced from mirror).
    #[must_use]
    pub fn handle_software_update(&self, su: SoftwareUpdate) -> Option<RendezvousMessage> {
        self.handle_software_update_from(su, None)
    }

    #[must_use]
    pub fn handle_software_update_from(
        &self,
        su: SoftwareUpdate,
        udp_from: Option<SocketAddr>,
    ) -> Option<RendezvousMessage> {
        if su.url.len() > 64 {
            return None;
        }
        let client_ver = su.url.trim();
        // Associate exact-endpoint UDP version probes with the uniquely matching online peer
        // so legacy clients (< 1.4.1) that never reach /api/sysinfo still surface their version
        // and unsupported-version status in the console.
        if let Some(from_addr) = udp_from
            && !client_ver.is_empty()
            && let Some(peer_id) = self.hub.record_peer_observed_version_by_udp_addr(
                from_addr,
                self.config.presence_ttl,
                client_ver,
            )
            && cinder_core::is_client_version_below_baseline(client_ver)
        {
            self.hub.record_peer_diagnostic_error(
                &peer_id,
                "unsupported_version",
                Some(client_ver.to_owned()),
            );
        }

        let target_version = self.hub.effective_client_target_version()?;
        let target_url = self.hub.effective_software_update_url()?;
        let needs_update = client_ver.is_empty()
            || cinder_core::compare_client_versions(client_ver, &target_version)
                == Some(std::cmp::Ordering::Less);
        if !needs_update {
            return None;
        }
        metrics::counter!("cinder_signal_requests_total", "kind" => "software_update").increment(1);
        Some(RendezvousMessage {
            union: Some(rendezvous_message::Union::SoftwareUpdate(SoftwareUpdate {
                url: target_url,
            })),
        })
    }

    fn record_observed_host_version(&self, peer_id: &str, version: &str) {
        let trimmed = version.trim();
        if trimmed.is_empty() {
            return;
        }
        self.hub.record_peer_observed_version(peer_id, trimmed);
        if cinder_core::is_client_version_below_baseline(trimmed) {
            self.hub.record_peer_diagnostic_error(
                peer_id,
                "unsupported_version",
                Some(trimmed.to_owned()),
            );
        }
    }

    fn check_min_client_version(&self, reported_version: &str) -> Option<String> {
        let reported = reported_version.trim();
        if reported.is_empty() {
            return None;
        }
        let policy_min = self.hub.effective_client_min_version();
        let required_min = match policy_min.as_deref() {
            Some(p)
                if cinder_core::compare_client_versions(
                    p,
                    cinder_core::MIN_SUPPORTED_CLIENT_VERSION,
                ) == Some(std::cmp::Ordering::Greater) =>
            {
                p
            }
            Some(p) => p,
            None => cinder_core::MIN_SUPPORTED_CLIENT_VERSION,
        };
        if cinder_core::compare_client_versions(reported, required_min)
            == Some(std::cmp::Ordering::Less)
        {
            metrics::counter!("cinder_signal_requests_total", "kind" => "min_version_reject")
                .increment(1);
            let reason = match self.hub.effective_client_download_url() {
                Some(url) => format!(
                    "Client version {reported} is outdated (minimum required: {required_min}). Please upgrade at {url}"
                ),
                None => format!(
                    "Client version {reported} is outdated (minimum required: {required_min}). Please upgrade your RustDesk client."
                ),
            };
            return Some(reason);
        }
        None
    }

    fn check_target_peer_version(&self, target_peer_id: &str) -> Option<String> {
        let diag = self.hub.get_peer_diagnostic(target_peer_id)?;
        let ver = diag.observed_version.as_deref()?;
        if cinder_core::is_client_version_below_baseline(ver) {
            metrics::counter!("cinder_signal_requests_total", "kind" => "min_version_reject")
                .increment(1);
            let min_ver = cinder_core::MIN_SUPPORTED_CLIENT_VERSION;
            let reason = match self.hub.effective_client_download_url() {
                Some(url) => format!(
                    "Remote host RustDesk version {ver} is unsupported (minimum required: {min_ver}). Please upgrade the remote client at {url}"
                ),
                None => format!(
                    "Remote host RustDesk version {ver} is unsupported (minimum required: {min_ver}). Please upgrade the remote RustDesk client."
                ),
            };
            return Some(reason);
        }
        None
    }

    pub async fn handle_punch_hole_request(
        &self,
        ph: PunchHoleRequest,
        caller_addr: SocketAddr,
        from_udp: bool,
    ) -> Option<RendezvousMessage> {
        self.handle_punch_hole_request_inner(ph, caller_addr, None, from_udp, None)
            .await
    }

    pub(crate) async fn handle_punch_hole_request_on_tcp(
        &self,
        ph: PunchHoleRequest,
        caller_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
        conn_id: u64,
        pinned_target: &mut Option<PinnedTargetIdentity>,
    ) -> Option<RendezvousMessage> {
        self.handle_punch_hole_request_inner(
            ph,
            caller_addr,
            local_addr,
            false,
            Some((conn_id, pinned_target)),
        )
        .await
    }

    async fn handle_punch_hole_request_inner(
        &self,
        ph: PunchHoleRequest,
        caller_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
        _from_udp: bool,
        mut pinned_target: Option<(u64, &mut Option<PinnedTargetIdentity>)>,
    ) -> Option<RendezvousMessage> {
        metrics::counter!("cinder_signal_requests_total", "kind" => "punch_hole").increment(1);
        let norm_caller = try_into_v4(caller_addr);
        if self.config.require_key && ph.licence_key != self.keys.public_key_base64() {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::LicenseMismatch as i32,
                        ..Default::default()
                    },
                )),
            });
        }

        if let Some(reason) = self.check_min_client_version(&ph.version) {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        other_failure: reason,
                        ..Default::default()
                    },
                )),
            });
        }

        if let Some(reason) = self.check_target_peer_version(&ph.id) {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        other_failure: reason,
                        ..Default::default()
                    },
                )),
            });
        }

        let attempt_id = AttemptId::new();
        let caller = CallerIdentity::Anonymous {
            remote_addr: norm_caller,
        };
        let ctx = ConnectionRequestContext {
            attempt_id,
            caller: caller.clone(),
            target_peer_id: ph.id.clone(),
            conn_type: ph.conn_type,
            force_relay: ph.force_relay || self.config.always_use_relay,
            has_webrtc_offer: !ph.webrtc_sdp_offer.is_empty(),
            token: if ph.token.is_empty() {
                None
            } else {
                Some(ph.token.clone())
            },
            allowed_credential_kind: AllowedCredentialKind::NativeOnly,
        };
        let checked_epoch = self.hub.policy_epoch();
        let verified_caller = match self.admission.admit(&ctx).await {
            AdmissionDecision::Allow { verified_caller } => verified_caller,
            AdmissionDecision::Deny { reason } => {
                return Some(RendezvousMessage {
                    union: Some(rendezvous_message::Union::PunchHoleResponse(
                        PunchHoleResponse {
                            other_failure: reason,
                            ..Default::default()
                        },
                    )),
                });
            }
        };

        if !self.check_early_tcp_target_pin(
            pinned_target
                .as_mut()
                .map(|(cid, slot)| (*cid, &mut **slot)),
            norm_caller,
            &ph.id,
            Instant::now(),
        ) {
            warn!(
                %norm_caller,
                target_peer_id = %ph.id,
                "terminating PunchHoleRequest on reused TCP connection: target peer switched or pin terminated"
            );
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::Offline as i32,
                        ..Default::default()
                    },
                )),
            });
        }

        let Some(peer_record) = self.peer_store.get_peer(&ph.id).await.ok().flatten() else {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::IdNotExist as i32,
                        ..Default::default()
                    },
                )),
            });
        };

        let Some(presence) = self.hub.get_peer_presence(&ph.id) else {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::Offline as i32,
                        ..Default::default()
                    },
                )),
            });
        };
        if !presence.online
            || presence.last_seen_mono.elapsed() >= self.config.presence_ttl
            || (peer_record.binding.is_some() && presence.binding != peer_record.binding)
        {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::Offline as i32,
                        ..Default::default()
                    },
                )),
            });
        }

        let now = Instant::now();
        let source_peer_id = verified_caller
            .as_ref()
            .and_then(|vc| vc.reported_peer_id.clone())
            .or_else(|| caller.verified_peer_id().map(ToOwned::to_owned));
        let Some(active_intent) = self.bind_or_verify_negotiation_target(
            pinned_target,
            norm_caller,
            attempt_id,
            source_peer_id,
            &ph.id,
            &peer_record,
            verified_caller,
            checked_epoch,
            now,
        ) else {
            warn!(
                %norm_caller,
                target_peer_id = %ph.id,
                "terminating PunchHoleRequest on reused socket: target peer switched, superseded, or binding/public key changed"
            );
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::Offline as i32,
                        ..Default::default()
                    },
                )),
            });
        };
        let locked_binding = active_intent.target_binding;
        let locked_pk = active_intent.target_pk;

        let relay_server =
            self.pick_relay_server_with_local(local_addr.or_else(|| self.peer_local_addr(&ph.id)));
        let force_relay = ph.force_relay || self.config.always_use_relay;
        let nat_type = if force_relay {
            NatType::Symmetric as i32
        } else {
            ph.nat_type
        };

        let same_intranet = norm_caller.ip() == presence.socket_addr.ip();
        let encoded_caller = Bytes::from(AddrMangle::encode(norm_caller));
        // F08: When relay is forced (server policy or caller flag), strip any WebRTC SDP offer
        // so official 1.5.x hosts cannot negotiate a direct non-relay P2P DataChannel.
        let outbound_webrtc_offer = if force_relay {
            String::new()
        } else {
            ph.webrtc_sdp_offer
        };
        let has_webrtc_offer = !outbound_webrtc_offer.is_empty();

        let outbound_webrtc_offer_for_hub = if same_intranet && !force_relay && !has_webrtc_offer {
            String::new()
        } else {
            outbound_webrtc_offer.clone()
        };

        let msg_to_peer = if same_intranet && !force_relay && !has_webrtc_offer {
            debug!(
                attempt_id = %attempt_id,
                target_peer_id = %ph.id,
                %norm_caller,
                "forwarding FetchLocalAddr"
            );
            RendezvousMessage {
                union: Some(rendezvous_message::Union::FetchLocalAddr(FetchLocalAddr {
                    socket_addr: encoded_caller,
                    relay_server,
                    socket_addr_v6: ph.socket_addr_v6,
                    control_permissions: None,
                    controlled_context: None,
                })),
            }
        } else {
            debug!(
                attempt_id = %attempt_id,
                target_peer_id = %ph.id,
                %norm_caller,
                has_offer = has_webrtc_offer,
                force_relay,
                udp_port = ph.udp_port,
                nat_type,
                "forwarding PunchHole"
            );
            RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHole(PunchHole {
                    socket_addr: encoded_caller,
                    relay_server,
                    nat_type,
                    udp_port: ph.udp_port,
                    force_relay,
                    upnp_port: ph.upnp_port,
                    socket_addr_v6: ph.socket_addr_v6,
                    control_permissions: None,
                    controlled_context: None,
                    webrtc_sdp_offer: outbound_webrtc_offer,
                })),
            }
        };

        let Some(punch_token) = self.hub.record_outbound_punch_hole_with_offer(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            has_webrtc_offer,
            &outbound_webrtc_offer_for_hub,
        ) else {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::Offline as i32,
                        ..Default::default()
                    },
                )),
            });
        };

        let sent = self
            .send_to_peer_bound(
                &ph.id,
                locked_binding.as_ref(),
                Some(locked_pk.as_slice()),
                msg_to_peer,
            )
            .await;
        self.hub.settle_outbound_punch_hole(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            punch_token,
            sent,
        );
        if !sent {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        failure: punch_hole_response::Failure::Offline as i32,
                        ..Default::default()
                    },
                )),
            });
        }

        None
    }

    pub async fn handle_request_relay(
        &self,
        rf: RequestRelay,
        caller_addr: SocketAddr,
    ) -> Option<RendezvousMessage> {
        self.handle_request_relay_inner(rf, caller_addr, None, None)
            .await
    }

    pub(crate) async fn handle_request_relay_on_tcp(
        &self,
        rf: RequestRelay,
        caller_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
        conn_id: u64,
        pinned_target: &mut Option<PinnedTargetIdentity>,
    ) -> Option<RendezvousMessage> {
        self.handle_request_relay_inner(rf, caller_addr, local_addr, Some((conn_id, pinned_target)))
            .await
    }

    /// Server-enforced `/ws/id` `RequestRelay` handler for Browser Web Clients (P3-2).
    ///
    /// Enforces hard invariants against `ws_ctx`:
    /// - `rf.id == ws_ctx.bound_target_peer_id`
    /// - `rf.conn_type == 0` (desktop only) and `rf.secure == true`
    /// - `hash(rf.token) == ws_ctx.webclient_token_hash`
    /// - Admission Gate 1a + Gate 1b live revalidation under unified strict Web ACL table
    /// - Immutable device binding `(device_id, binding_version)` & `pk` match HTTP issuance
    /// - Mints a `RelayLegMode::WebAndNative { session_correlation_id }` ticket
    /// - Forces `relay_server = self.pick_relay_server()` and forwards real client IP + allocated port
    pub(crate) async fn handle_ws_punch_hole_request(
        &self,
        ph: PunchHoleRequest,
        ws_addr: SocketAddr,
        conn_id: u64,
        ws_ctx: &WsSignalSessionContext,
        pinned_target: &mut Option<PinnedTargetIdentity>,
    ) -> Option<RendezvousMessage> {
        let refuse = |reason: &str| {
            Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleResponse(
                    PunchHoleResponse {
                        other_failure: reason.to_owned(),
                        ..Default::default()
                    },
                )),
            })
        };

        if self.config.always_use_relay {
            return refuse("Direct WebRTC P2P is disabled by server policy (always_use_relay)");
        }
        if ph.id.is_empty() || ph.id != ws_ctx.bound_target_peer_id {
            return refuse("Target peer does not match bound Web Client session");
        }
        if ph.conn_type != 0 {
            return refuse("Only desktop sessions (conn_type=0) are permitted on Web Client");
        }
        if ph.token.is_empty() || hash_token_sha256(&ph.token) != ws_ctx.webclient_token_hash {
            return refuse("Invalid Web Client signaling auth token");
        }
        if !ph.webrtc_sdp_offer.starts_with("webrtc://") || ph.webrtc_sdp_offer.len() > 32 * 1024 {
            return refuse("Invalid WebRTC SDP offer on Web Client signaling");
        }
        if let Some(reason) = self.check_target_peer_version(&ph.id) {
            return refuse(&reason);
        }

        let norm_caller = try_into_v4(ws_addr);
        let attempt_id = AttemptId::new();
        let caller = CallerIdentity::Anonymous {
            remote_addr: norm_caller,
        };
        let ctx = ConnectionRequestContext {
            attempt_id,
            caller,
            target_peer_id: ph.id.clone(),
            conn_type: 0,
            force_relay: false,
            has_webrtc_offer: true,
            token: Some(ph.token.clone()),
            allowed_credential_kind: AllowedCredentialKind::WebClientOnly,
        };
        let checked_epoch = self.hub.policy_epoch();
        let verified_caller = match self.admission.admit(&ctx).await {
            AdmissionDecision::Allow { verified_caller } => verified_caller,
            AdmissionDecision::Deny { reason } => return refuse(&reason),
        };

        let Some(ref vc) = verified_caller else {
            return refuse("Web Client authentication required");
        };
        if !vc.is_webclient()
            || vc.token_id != ws_ctx.webclient_token_id
            || vc.user_id != ws_ctx.user_id
            || vc.session_family_id.as_deref() != Some(ws_ctx.session_family_id.as_str())
        {
            return refuse("Web Client token does not match bound session principal");
        }

        if !self.check_early_ws_target_pin(
            conn_id,
            pinned_target,
            norm_caller,
            &ph.id,
            Instant::now(),
        ) {
            return refuse("Remote desktop is offline");
        }

        let Some(peer_record) = self.peer_store.get_peer(&ph.id).await.ok().flatten() else {
            return refuse("Remote desktop is offline");
        };
        if peer_record.binding.as_ref() != Some(&ws_ctx.bound_target_binding)
            || peer_record.pk != ws_ctx.bound_target_pk
        {
            return refuse("Target device identity binding changed");
        }

        let Some(presence) = self.hub.get_peer_presence(&ph.id) else {
            return refuse("Remote desktop is offline");
        };
        if !presence.online
            || presence.last_seen_mono.elapsed() >= self.config.presence_ttl
            || presence.binding.as_ref() != Some(&ws_ctx.bound_target_binding)
        {
            return refuse("Remote desktop is offline");
        }

        let now = Instant::now();
        let Some(active_intent) = self.bind_or_verify_ws_negotiation_target(
            conn_id,
            pinned_target,
            norm_caller,
            attempt_id,
            &ph.id,
            &peer_record,
            verified_caller,
            checked_epoch,
            now,
        ) else {
            return refuse("Remote desktop is offline");
        };

        if let Err(reason) = self.revalidate_ws_intent_live(&active_intent).await {
            return refuse(&reason);
        }

        let Some(punch_token) = self.hub.record_ws_outbound_punch_hole_with_offer(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            true,
            &ph.webrtc_sdp_offer,
        ) else {
            return refuse("Remote desktop is offline");
        };

        let target_id = ph.id;
        let msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHole(PunchHole {
                socket_addr: Bytes::from(AddrMangle::encode(norm_caller)),
                relay_server: self.pick_relay_server_with_local(self.peer_local_addr(&target_id)),
                nat_type: ph.nat_type,
                udp_port: 0,
                force_relay: false,
                upnp_port: 0,
                socket_addr_v6: Bytes::new(),
                control_permissions: None,
                controlled_context: None,
                webrtc_sdp_offer: ph.webrtc_sdp_offer,
            })),
        };

        let sent = self
            .send_to_peer_bound(
                &target_id,
                active_intent.target_binding.as_ref(),
                Some(active_intent.target_pk.as_slice()),
                msg,
            )
            .await;
        self.hub.settle_ws_outbound_punch_hole(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            punch_token,
            sent,
        );
        if !sent {
            return refuse("Remote desktop is offline");
        }
        None
    }

    pub(crate) async fn handle_ws_ice_candidate(
        &self,
        ice: IceCandidate,
        ws_addr: SocketAddr,
        conn_id: u64,
        ws_ctx: &WsSignalSessionContext,
        pinned_target: Option<&PinnedTargetIdentity>,
    ) {
        if ice.id != ws_ctx.bound_target_peer_id
            || ice.candidate.len() > 4096
            || ice.session_key.is_empty()
            || ice.session_key.len() > 256
        {
            return;
        }
        let norm_sender = try_into_v4(ws_addr);
        if let Some(pin) = pinned_target
            && (pin.terminated || pin.target_peer_id != ice.id)
        {
            return;
        }
        let Some(intent) = self.hub.match_ws_intent(norm_sender, Some(&ice.id)) else {
            return;
        };
        if intent.terminated || intent.controller_conn_id != Some(conn_id) {
            return;
        }
        if let Some(pin) = pinned_target
            && (pin.target_binding != intent.target_binding || pin.target_pk != intent.target_pk)
        {
            return;
        }
        if self.revalidate_ws_intent_live(&intent).await.is_err() {
            return;
        }
        let Some(ice_token) = self.hub.record_ws_outbound_ice_session_key(
            norm_sender,
            intent.controller_conn_id,
            intent.intent_gen,
            &ice.session_key,
        ) else {
            return;
        };
        self.hub
            .record_transport_hint(&ice.id, Some(norm_sender.ip()), TransportHintKind::WebRtc);
        let target_id = ice.id.clone();
        let msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::IceCandidate(ice)),
        };
        let sent = self
            .send_to_peer_bound(
                &target_id,
                intent.target_binding.as_ref(),
                Some(intent.target_pk.as_slice()),
                msg,
            )
            .await;
        self.hub.settle_ws_outbound_ice_session_key(
            norm_sender,
            intent.controller_conn_id,
            intent.intent_gen,
            ice_token,
            sent,
        );
    }

    pub(crate) async fn handle_ws_request_relay(
        &self,
        rf: RequestRelay,
        ws_addr: SocketAddr,
        conn_id: u64,
        ws_ctx: &WsSignalSessionContext,
        pinned_target: &mut Option<PinnedTargetIdentity>,
    ) -> Option<RendezvousMessage> {
        let refuse = |reason: &str| {
            Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: reason.to_owned(),
                    ..Default::default()
                })),
            })
        };

        if rf.id.is_empty() || rf.uuid.is_empty() {
            return refuse("Invalid relay request");
        }
        if rf.id != ws_ctx.bound_target_peer_id {
            return refuse("Target peer does not match bound Web Client session");
        }
        if rf.conn_type != 0 {
            return refuse("Only desktop sessions (conn_type=0) are permitted on Web Client");
        }
        if !rf.secure {
            return refuse("Encrypted session (secure=true) is required on Web Client");
        }
        if rf.token.is_empty() || hash_token_sha256(&rf.token) != ws_ctx.webclient_token_hash {
            return refuse("Invalid Web Client relay auth token");
        }
        if let Some(reason) = self.check_target_peer_version(&rf.id) {
            return refuse(&reason);
        }

        let norm_caller = try_into_v4(ws_addr);
        let attempt_id = AttemptId::new();
        let caller = CallerIdentity::Anonymous {
            remote_addr: norm_caller,
        };
        let ctx = ConnectionRequestContext {
            attempt_id,
            caller,
            target_peer_id: rf.id.clone(),
            conn_type: 0,
            force_relay: true,
            has_webrtc_offer: false,
            token: Some(rf.token.clone()),
            allowed_credential_kind: AllowedCredentialKind::WebClientOnly,
        };
        let checked_epoch = self.hub.policy_epoch();
        let verified_caller = match self.admission.admit(&ctx).await {
            AdmissionDecision::Allow { verified_caller } => verified_caller,
            AdmissionDecision::Deny { reason } => return refuse(&reason),
        };

        let Some(ref vc) = verified_caller else {
            return refuse("Web Client authentication required");
        };
        if !vc.is_webclient()
            || vc.token_id != ws_ctx.webclient_token_id
            || vc.user_id != ws_ctx.user_id
            || vc.session_family_id.as_deref() != Some(ws_ctx.session_family_id.as_str())
        {
            return refuse("Web Client token does not match bound session principal");
        }

        if !self.check_early_ws_target_pin(
            conn_id,
            pinned_target,
            norm_caller,
            &rf.id,
            Instant::now(),
        ) {
            return refuse("Remote desktop is offline");
        }

        let Some(peer_record) = self.peer_store.get_peer(&rf.id).await.ok().flatten() else {
            return refuse("Remote desktop is offline");
        };
        if peer_record.binding.as_ref() != Some(&ws_ctx.bound_target_binding)
            || peer_record.pk != ws_ctx.bound_target_pk
        {
            return refuse("Target device identity binding changed");
        }

        let Some(presence) = self.hub.get_peer_presence(&rf.id) else {
            return refuse("Remote desktop is offline");
        };
        if !presence.online
            || presence.last_seen_mono.elapsed() >= self.config.presence_ttl
            || presence.binding.as_ref() != Some(&ws_ctx.bound_target_binding)
        {
            return refuse("Remote desktop is offline");
        }

        let now = Instant::now();
        let Some(active_intent) = self.bind_or_verify_ws_negotiation_target(
            conn_id,
            pinned_target,
            norm_caller,
            attempt_id,
            &rf.id,
            &peer_record,
            verified_caller,
            checked_epoch,
            now,
        ) else {
            return refuse("Remote desktop is offline");
        };
        let locked_binding = active_intent.target_binding.clone();
        let locked_pk = active_intent.target_pk.clone();

        // Gate 1b: Real-time live DB revalidation right before minting the WebAndNative RelayTicket.
        let ticket_caller = match self.revalidate_ws_intent_live(&active_intent).await {
            Ok(vc) => vc,
            Err(reason) => return refuse(&reason),
        };

        let Some(relay_token) = self.hub.record_ws_outbound_relay_request(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            &rf.uuid,
        ) else {
            return refuse("Remote desktop is offline");
        };

        if self.hub.mint_relay_ticket_checked(RelayTicket {
            relay_uuid: rf.uuid.clone(),
            attempt_id,
            source_peer_id: None,
            source_remote_addr: norm_caller,
            target_peer_id: rf.id.clone(),
            target_binding: locked_binding.clone(),
            verified_caller: ticket_caller,
            checked_epoch: self.hub.policy_epoch(),
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + self.config.intent_ttl,
            leg_mode: RelayLegMode::WebAndNative {
                session_correlation_id: ws_ctx.session_correlation_id,
            },
            session_correlation_id: Some(ws_ctx.session_correlation_id),
            actor_user_id: Some(ws_ctx.user_id.clone()),
            session_family_id: Some(ws_ctx.session_family_id.clone()),
            oidc_identity_id: ws_ctx.oidc_identity_id.clone(),
            oidc_provider_id: ws_ctx.oidc_provider_id.clone(),
        }) == cinder_core::MintTicketOutcome::RejectedConflict
        {
            self.hub.settle_ws_outbound_relay_request(
                norm_caller,
                active_intent.controller_conn_id,
                active_intent.intent_gen,
                relay_token,
                false,
            );
            return refuse("Duplicate relay request");
        }

        // Always override relay_server with server selection; never trust client-supplied value.
        let target_id = rf.id;
        let relay_uuid = rf.uuid;
        let outbound_rf = RequestRelay {
            id: target_id.clone(),
            relay_server: self.pick_relay_server_with_local(self.peer_local_addr(&target_id)),
            socket_addr: Bytes::from(AddrMangle::encode(norm_caller)),
            uuid: relay_uuid.clone(),
            secure: true,
            conn_type: 0,
            licence_key: String::new(),
            token: String::new(),
            control_permissions: None,
            controlled_context: None,
            switch_code: String::new(),
        };
        let msg_to_peer = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(outbound_rf)),
        };

        let sent = self
            .send_to_peer_bound(
                &target_id,
                locked_binding.as_ref(),
                Some(locked_pk.as_slice()),
                msg_to_peer,
            )
            .await;
        self.hub.settle_ws_outbound_relay_request(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            relay_token,
            sent,
        );
        let _ = self
            .hub
            .settle_relay_ticket_delivery(&relay_uuid, attempt_id, sent);
        if !sent {
            return refuse("Remote desktop is offline");
        }
        None
    }

    async fn handle_request_relay_inner(
        &self,
        rf: RequestRelay,
        caller_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
        mut pinned_target: Option<(u64, &mut Option<PinnedTargetIdentity>)>,
    ) -> Option<RendezvousMessage> {
        let norm_caller = try_into_v4(caller_addr);
        if rf.id.is_empty() || rf.uuid.is_empty() {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Invalid relay request".to_owned(),
                    ..Default::default()
                })),
            });
        }
        if let Some(reason) = self.check_target_peer_version(&rf.id) {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: reason,
                    ..Default::default()
                })),
            });
        }

        let attempt_id = AttemptId::new();
        let caller = CallerIdentity::Anonymous {
            remote_addr: norm_caller,
        };
        let ctx = ConnectionRequestContext {
            attempt_id,
            caller: caller.clone(),
            target_peer_id: rf.id.clone(),
            conn_type: rf.conn_type,
            force_relay: true,
            has_webrtc_offer: false,
            token: if rf.token.is_empty() {
                None
            } else {
                Some(rf.token.clone())
            },
            allowed_credential_kind: AllowedCredentialKind::NativeOnly,
        };
        let checked_epoch = self.hub.policy_epoch();
        let verified_caller = match self.admission.admit(&ctx).await {
            AdmissionDecision::Allow { verified_caller } => verified_caller,
            AdmissionDecision::Deny { reason } => {
                return Some(RendezvousMessage {
                    union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                        refuse_reason: reason,
                        ..Default::default()
                    })),
                });
            }
        };

        if !self.check_early_tcp_target_pin(
            pinned_target
                .as_mut()
                .map(|(cid, slot)| (*cid, &mut **slot)),
            norm_caller,
            &rf.id,
            Instant::now(),
        ) {
            warn!(
                %norm_caller,
                target_peer_id = %rf.id,
                "terminating RequestRelay on reused TCP connection: target peer switched or pin terminated"
            );
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        }

        let Some(peer_record) = self.peer_store.get_peer(&rf.id).await.ok().flatten() else {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        };
        let Some(presence) = self.hub.get_peer_presence(&rf.id) else {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        };
        if !presence.online
            || presence.last_seen_mono.elapsed() >= self.config.presence_ttl
            || (peer_record.binding.is_some() && presence.binding != peer_record.binding)
        {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        }

        let now = Instant::now();
        let source_peer_id = verified_caller
            .as_ref()
            .and_then(|vc| vc.reported_peer_id.clone())
            .or_else(|| caller.verified_peer_id().map(ToOwned::to_owned));
        let Some(active_intent) = self.bind_or_verify_negotiation_target(
            pinned_target,
            norm_caller,
            attempt_id,
            source_peer_id.clone(),
            &rf.id,
            &peer_record,
            verified_caller,
            checked_epoch,
            now,
        ) else {
            warn!(
                %norm_caller,
                target_peer_id = %rf.id,
                "terminating RequestRelay: target peer switched, superseded, or binding/public key changed"
            );
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        };
        let locked_binding = active_intent.target_binding.clone();
        let locked_pk = active_intent.target_pk.clone();

        // Gate 1 (P2-3): Authoritative real-time DB revalidation immediately before minting
        // the Path-1 RelayTicket (linearization point: any revocation committed before this
        // read begins prevents ticket minting).
        let ticket_caller = match self.revalidate_intent_live(&active_intent).await {
            Ok(vc) => vc,
            Err(reason) => {
                return Some(RendezvousMessage {
                    union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                        refuse_reason: reason,
                        ..Default::default()
                    })),
                });
            }
        };

        // Verify ownership & record relay correlation BEFORE minting any relay ticket.
        // S2: Also fails closed if correlation capacity (`MAX_INTENT_CORRELATION_ITEMS`) is exhausted.
        let Some(relay_token) = self.hub.record_outbound_relay_request(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            &rf.uuid,
        ) else {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        };

        // Path 1 (Controller-initiated relay): mint RelayTicket immediately before forwarding.
        // Reject duplicate active relay_uuid reuse from distinct attempts (F10).
        // Security: native TCP/UDP Path-1 signaling MUST reject webclient-kind tokens so a
        // browser `relay_auth_token` cannot bypass the `/ws/id` desktop-only & target-bound gate.
        if ticket_caller
            .as_ref()
            .is_some_and(VerifiedUserToken::is_webclient)
        {
            self.hub.settle_outbound_relay_request(
                norm_caller,
                active_intent.controller_conn_id,
                active_intent.intent_gen,
                relay_token,
                false,
            );
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Web client token is not valid on native signaling".to_owned(),
                    ..Default::default()
                })),
            });
        }
        if self.hub.mint_relay_ticket_checked(RelayTicket {
            relay_uuid: rf.uuid.clone(),
            attempt_id,
            source_peer_id,
            source_remote_addr: norm_caller,
            target_peer_id: rf.id.clone(),
            target_binding: locked_binding.clone(),
            verified_caller: ticket_caller,
            checked_epoch: self.hub.policy_epoch(),
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + self.config.intent_ttl,
            leg_mode: RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        }) == cinder_core::MintTicketOutcome::RejectedConflict
        {
            self.hub.settle_outbound_relay_request(
                norm_caller,
                active_intent.controller_conn_id,
                active_intent.intent_gen,
                relay_token,
                false,
            );
            warn!(
                attempt_id = %attempt_id,
                relay_uuid = %rf.uuid,
                target_peer_id = %rf.id,
                "rejecting RequestRelay: duplicate active relay_uuid"
            );
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Duplicate relay request".to_owned(),
                    ..Default::default()
                })),
            });
        }

        // F01: Reconstruct outbound RequestRelay using a strict field allowlist.
        // NEVER forward caller `token` (Client API bearer credential), `licence_key`,
        // or caller-forged `control_permissions` / `controlled_context` to the host.
        let target_id = rf.id;
        let relay_uuid = rf.uuid;
        let relay_server = self.sanitize_relay_server_with_local(
            &rf.relay_server,
            local_addr.or_else(|| self.peer_local_addr(&target_id)),
        );
        let outbound_rf = RequestRelay {
            id: target_id.clone(),
            relay_server,
            socket_addr: Bytes::from(AddrMangle::encode(norm_caller)),
            uuid: relay_uuid.clone(),
            secure: rf.secure,
            conn_type: rf.conn_type,
            licence_key: String::new(),
            token: String::new(),
            control_permissions: None,
            controlled_context: None,
            switch_code: String::new(),
        };
        let msg_to_peer = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(outbound_rf)),
        };

        let sent = self
            .send_to_peer_bound(
                &target_id,
                locked_binding.as_ref(),
                Some(locked_pk.as_slice()),
                msg_to_peer,
            )
            .await;
        self.hub.settle_outbound_relay_request(
            norm_caller,
            active_intent.controller_conn_id,
            active_intent.intent_gen,
            relay_token,
            sent,
        );
        let _ = self
            .hub
            .settle_relay_ticket_delivery(&relay_uuid, attempt_id, sent);
        if !sent {
            return Some(RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "Remote desktop is offline".to_owned(),
                    ..Default::default()
                })),
            });
        }
        None
    }

    pub async fn handle_relay_response(&self, mut rr: RelayResponse, host_addr: SocketAddr) {
        let controller_addr = try_into_v4(AddrMangle::decode(&rr.socket_addr));
        rr.socket_addr = Bytes::new();
        let host_id = match &rr.union {
            Some(relay_response::Union::Id(id)) if !id.is_empty() => Some(id.clone()),
            _ => None,
        };
        let fallback_local = host_id
            .as_deref()
            .and_then(|id| self.peer_local_addr(id))
            .or(self.bound_local_addr);
        rr.relay_server = self.sanitize_relay_server_with_local(&rr.relay_server, fallback_local);

        // Audit #09 + Reaudit #01: Handle isolated WS reverse routing and handover quarantine
        // for BOTH non-empty UUID echoes AND official RustDesk 1.4.1 / 1.5.0 empty-UUID replies
        // (`initiate = false`), dropping any ambiguous or quarantined reply safely.
        if rr.uuid.is_empty() {
            if self
                .hub
                .is_ws_empty_relay_quarantined(controller_addr, host_id.as_deref())
            {
                warn!(
                    %host_addr,
                    %controller_addr,
                    "dropping late empty-UUID RelayResponse: quarantined from closed WS session"
                );
                return;
            }
            let ws_eligible = self
                .hub
                .match_ws_intent(controller_addr, host_id.as_deref())
                .is_some_and(|i| !i.terminated && !i.relay_uuids.is_empty());
            let native_eligible = self
                .hub
                .match_intent(controller_addr, host_id.as_deref())
                .is_some_and(|i| !i.terminated && !i.relay_uuids.is_empty());
            if ws_eligible && native_eligible {
                warn!(
                    %host_addr,
                    %controller_addr,
                    "dropping ambiguous empty-UUID RelayResponse: both WS and native intents active on same address"
                );
                return;
            }
            if ws_eligible {
                if self
                    .hub
                    .is_native_empty_relay_quarantined(controller_addr, host_id.as_deref())
                {
                    warn!(
                        %host_addr,
                        %controller_addr,
                        "dropping empty-UUID RelayResponse: native quarantine window active on same address"
                    );
                    return;
                }
                let Some((ws_intent, ws_tx)) = self
                    .verify_ws_reverse_intent(
                        controller_addr,
                        host_id.as_deref(),
                        Some(host_addr),
                        "",
                    )
                    .await
                else {
                    warn!(
                        %host_addr,
                        %controller_addr,
                        "dropping empty-UUID WS RelayResponse: intent invalid, quarantined, or binding changed"
                    );
                    return;
                };
                if let Err(reason) = self.revalidate_ws_intent_live(&ws_intent).await {
                    warn!(
                        %host_addr,
                        %controller_addr,
                        target_peer_id = %ws_intent.target_peer_id,
                        %reason,
                        "dropping empty-UUID WS RelayResponse: real-time admission revalidation denied"
                    );
                    return;
                }
                self.record_observed_host_version(&ws_intent.target_peer_id, &rr.version);
                if host_id.is_some() {
                    let signed_pk = self.sign_bound_pk(
                        &rr.version,
                        &ws_intent.target_peer_id,
                        &ws_intent.target_pk,
                    );
                    rr.union = Some(relay_response::Union::Pk(signed_pk));
                }
                let msg_out = RendezvousMessage {
                    union: Some(rendezvous_message::Union::RelayResponse(rr)),
                };
                let _ = self
                    .deliver_to_ws_controller_for_intent(&ws_intent, ws_tx, msg_out)
                    .await;
                return;
            }
        } else {
            if self
                .hub
                .is_ws_relay_uuid_quarantined(controller_addr, &rr.uuid)
            {
                warn!(
                    %host_addr,
                    %controller_addr,
                    relay_uuid = %rr.uuid,
                    "dropping late RelayResponse: relay_uuid quarantined from closed WS session"
                );
                return;
            }
            if let Some((ws_intent, ws_tx)) = self
                .verify_ws_reverse_intent(
                    controller_addr,
                    host_id.as_deref(),
                    Some(host_addr),
                    &rr.uuid,
                )
                .await
            {
                if let Err(reason) = self.revalidate_ws_intent_live(&ws_intent).await {
                    warn!(
                        %host_addr,
                        %controller_addr,
                        relay_uuid = %rr.uuid,
                        target_peer_id = %ws_intent.target_peer_id,
                        %reason,
                        "dropping WS RelayResponse: real-time admission revalidation denied"
                    );
                    return;
                }
                self.record_observed_host_version(&ws_intent.target_peer_id, &rr.version);
                if host_id.is_some() {
                    let signed_pk = self.sign_bound_pk(
                        &rr.version,
                        &ws_intent.target_peer_id,
                        &ws_intent.target_pk,
                    );
                    rr.union = Some(relay_response::Union::Pk(signed_pk));
                }
                let msg_out = RendezvousMessage {
                    union: Some(rendezvous_message::Union::RelayResponse(rr)),
                };
                let _ = self
                    .deliver_to_ws_controller_for_intent(&ws_intent, ws_tx, msg_out)
                    .await;
                return;
            }
        }

        // #1-A: Native TCP/UDP reverse RelayResponse routing. Bind strictly to an active,
        // non-terminated native intent whose DB device binding & public key still match
        // negotiation start, whose exact `(conn_id, intent_gen)` is still active after the DB
        // read, whose controller transport is still live, and which passes handover quarantine &
        // protocol checks BEFORE any relay ticket is minted.
        let Some((intent, delivery)) = self
            .verify_reverse_intent(
                controller_addr,
                host_id.as_deref(),
                Some(host_addr),
                ReverseReplyKind::RelayResponse {
                    uuid: &rr.uuid,
                    has_host_id: host_id.is_some(),
                },
            )
            .await
        else {
            warn!(
                %host_addr,
                %controller_addr,
                relay_uuid = %rr.uuid,
                host_id = ?host_id,
                "ignoring RelayResponse: no active matching negotiation intent, quarantined handover, or binding changed"
            );
            return;
        };

        // Gate 2 (P2-3): Real-time authoritative DB revalidation before minting Path-2 fallback
        // ticket or forwarding RelayResponse to controller.
        let refreshed_caller = match self.revalidate_intent_live(&intent).await {
            Ok(vc) => vc,
            Err(reason) => {
                warn!(
                    %host_addr,
                    %controller_addr,
                    relay_uuid = %rr.uuid,
                    target_peer_id = %intent.target_peer_id,
                    %reason,
                    "dropping RelayResponse: real-time admission revalidation denied"
                );
                return;
            }
        };

        // Path 2 (Host-initiated relay fallback): host supplies a fresh `rr.uuid` not already
        // registered by a controller-initiated Path-1 `RequestRelay`.
        // Mint ONLY after intent validity, real-time revalidation, and live controller delivery have been confirmed.
        let is_path1_echo = !rr.uuid.is_empty() && intent.relay_uuids.iter().any(|u| u == &rr.uuid);
        let minted_uuid = if !rr.uuid.is_empty() && !is_path1_echo {
            // Web Client sessions use Path-1 RequestRelay only; never allow host Path-2 fallback
            // to mint a NativeBoth ticket on a WebClient intent.
            if refreshed_caller
                .as_ref()
                .is_some_and(VerifiedUserToken::is_webclient)
            {
                warn!(
                    %host_addr,
                    %controller_addr,
                    relay_uuid = %rr.uuid,
                    "ignoring unexpected Path-2 RelayResponse on Web Client intent"
                );
                return;
            }
            let now = Instant::now();
            if self.hub.mint_relay_ticket_checked(RelayTicket {
                relay_uuid: rr.uuid.clone(),
                attempt_id: intent.attempt_id,
                source_peer_id: intent.source_peer_id.clone(),
                source_remote_addr: intent.controller_addr,
                target_peer_id: intent.target_peer_id.clone(),
                target_binding: intent.target_binding.clone(),
                verified_caller: refreshed_caller,
                checked_epoch: self.hub.policy_epoch(),
                cancel: CancellationToken::new(),
                created_at: now,
                expires_at: now + self.config.intent_ttl,
                leg_mode: RelayLegMode::NativeBoth,
                session_correlation_id: None,
                actor_user_id: None,
                session_family_id: None,
                oidc_identity_id: None,
                oidc_provider_id: None,
            }) == cinder_core::MintTicketOutcome::RejectedConflict
            {
                warn!(
                    %host_addr,
                    %controller_addr,
                    relay_uuid = %rr.uuid,
                    "ignoring RelayResponse: duplicate active relay_uuid"
                );
                return;
            }
            Some(rr.uuid.clone())
        } else {
            None
        };

        self.record_observed_host_version(&intent.target_peer_id, &rr.version);
        if host_id.is_some() {
            let signed_pk =
                self.sign_bound_pk(&rr.version, &intent.target_peer_id, &intent.target_pk);
            rr.union = Some(relay_response::Union::Pk(signed_pk));
        }

        let msg_out = RendezvousMessage {
            union: Some(rendezvous_message::Union::RelayResponse(rr)),
        };
        let delivered = self
            .deliver_to_controller_for_intent(&intent, delivery, msg_out)
            .await;
        if let Some(uuid) = minted_uuid {
            let _ = self
                .hub
                .settle_relay_ticket_delivery(&uuid, intent.attempt_id, delivered);
        }
    }

    pub async fn handle_punch_hole_sent(
        &self,
        phs: PunchHoleSent,
        host_addr: SocketAddr,
        from_udp: bool,
    ) {
        let controller_addr = try_into_v4(AddrMangle::decode(&phs.socket_addr));
        let host_id = (!phs.id.is_empty()).then_some(phs.id.as_str());
        let reverse_kind = ReverseReplyKind::PunchHoleOrLocalAddr {
            has_host_id: host_id.is_some(),
        };
        enum PunchDelivery {
            Native(ControllerDelivery),
            Ws(
                (
                    mpsc::Sender<RendezvousMessage>,
                    CancellationToken,
                    SocketAddr,
                    u64,
                ),
            ),
        }
        let resolved = match self
            .verify_reverse_intent(controller_addr, host_id, Some(host_addr), reverse_kind)
            .await
        {
            Some((intent, delivery)) => Some((intent, PunchDelivery::Native(delivery))),
            None => self
                .verify_ws_reverse_signal_intent(
                    controller_addr,
                    host_id,
                    Some(host_addr),
                    reverse_kind,
                )
                .await
                .map(|(intent, ws_delivery)| (intent, PunchDelivery::Ws(ws_delivery))),
        };
        let Some((intent, delivery)) = resolved else {
            debug!(
                %host_addr,
                %controller_addr,
                host_id = ?host_id,
                "dropping PunchHoleSent: no active matching negotiation intent, quarantined handover, or binding changed"
            );
            return;
        };
        let reval = match &delivery {
            PunchDelivery::Ws(_) => self.revalidate_ws_intent_live(&intent).await,
            PunchDelivery::Native(_) => self.revalidate_intent_live(&intent).await,
        };
        if let Err(reason) = reval {
            debug!(
                %host_addr,
                %controller_addr,
                target_peer_id = %intent.target_peer_id,
                %reason,
                "dropping PunchHoleSent: real-time admission revalidation denied"
            );
            return;
        }
        let hint_kind = if !phs.webrtc_sdp_answer.is_empty() {
            TransportHintKind::WebRtc
        } else if from_udp {
            TransportHintKind::UdpDirect
        } else {
            TransportHintKind::TcpDirect
        };
        self.hub.record_transport_hint(
            &intent.target_peer_id,
            Some(controller_addr.ip()),
            hint_kind,
        );
        self.record_observed_host_version(&intent.target_peer_id, &phs.version);
        let pk = self.sign_bound_pk(&phs.version, &intent.target_peer_id, &intent.target_pk);
        let msg_out = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleResponse(
                PunchHoleResponse {
                    socket_addr: Bytes::from(AddrMangle::encode(host_addr)),
                    pk,
                    failure: 0,
                    relay_server: self.sanitize_relay_server_with_local(
                        &phs.relay_server,
                        self.peer_local_addr(&intent.target_peer_id),
                    ),
                    union: Some(punch_hole_response::Union::NatType(phs.nat_type)),
                    other_failure: String::new(),
                    feedback: 0,
                    is_udp: from_udp,
                    upnp_port: phs.upnp_port,
                    socket_addr_v6: phs.socket_addr_v6,
                    webrtc_sdp_answer: phs.webrtc_sdp_answer,
                },
            )),
        };
        match delivery {
            PunchDelivery::Ws(ws_delivery) => {
                let _ = self
                    .deliver_to_ws_controller_for_intent(&intent, ws_delivery, msg_out)
                    .await;
            }
            PunchDelivery::Native(native_delivery) => {
                let _ = self
                    .deliver_to_controller_for_intent(&intent, native_delivery, msg_out)
                    .await;
            }
        }
    }

    pub async fn handle_local_addr_from(
        &self,
        la: LocalAddr,
        host_addr: Option<SocketAddr>,
        from_udp: bool,
    ) {
        let controller_addr = try_into_v4(AddrMangle::decode(&la.socket_addr));
        let host_id = (!la.id.is_empty()).then_some(la.id.as_str());
        let Some((intent, delivery)) = self
            .verify_reverse_intent(
                controller_addr,
                host_id,
                host_addr,
                ReverseReplyKind::PunchHoleOrLocalAddr {
                    has_host_id: host_id.is_some(),
                },
            )
            .await
        else {
            debug!(
                %controller_addr,
                host_id = ?host_id,
                "dropping LocalAddr: no active matching negotiation intent, quarantined handover, or binding changed"
            );
            return;
        };
        if let Err(reason) = self.revalidate_intent_live(&intent).await {
            debug!(
                %controller_addr,
                target_peer_id = %intent.target_peer_id,
                %reason,
                "dropping LocalAddr: real-time admission revalidation denied"
            );
            return;
        }
        self.hub.record_transport_hint(
            &intent.target_peer_id,
            Some(controller_addr.ip()),
            TransportHintKind::LanDirect,
        );
        self.record_observed_host_version(&intent.target_peer_id, &la.version);
        let pk = self.sign_bound_pk(&la.version, &intent.target_peer_id, &intent.target_pk);
        let msg_out = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleResponse(
                PunchHoleResponse {
                    socket_addr: la.local_addr,
                    pk,
                    failure: 0,
                    relay_server: self.sanitize_relay_server_with_local(
                        &la.relay_server,
                        self.peer_local_addr(&intent.target_peer_id),
                    ),
                    union: Some(punch_hole_response::Union::IsLocal(true)),
                    other_failure: String::new(),
                    feedback: 0,
                    is_udp: from_udp,
                    upnp_port: 0,
                    socket_addr_v6: la.socket_addr_v6,
                    webrtc_sdp_answer: String::new(),
                },
            )),
        };
        let _ = self
            .deliver_to_controller_for_intent(&intent, delivery, msg_out)
            .await;
    }

    pub async fn handle_ice_candidate(&self, ice: IceCandidate, sender_addr: SocketAddr) {
        self.handle_ice_candidate_inner(ice, sender_addr, None)
            .await;
    }

    pub(crate) async fn handle_ice_candidate_on_tcp(
        &self,
        ice: IceCandidate,
        sender_addr: SocketAddr,
        conn_id: u64,
        pinned_target: Option<&PinnedTargetIdentity>,
    ) {
        self.handle_ice_candidate_inner(ice, sender_addr, Some((conn_id, pinned_target)))
            .await;
    }

    async fn handle_ice_candidate_inner(
        &self,
        ice: IceCandidate,
        sender_addr: SocketAddr,
        tcp_ctx: Option<(u64, Option<&PinnedTargetIdentity>)>,
    ) {
        let norm_sender = try_into_v4(sender_addr);
        if !ice.id.is_empty() {
            // Controller -> Host (#1-A / item A): Require both connection-level pinned identity
            // (when present) and an active, non-terminated PendingConnectionIntent owned by this
            // exact TCP connection ID so a switched target, expired/rebound identity, or handover
            // never leaks ICE.
            let target_id = ice.id.clone();
            let pinned_target = tcp_ctx.and_then(|(_, pin)| pin);
            let expected_conn_id = tcp_ctx.map(|(cid, _)| cid);
            if let Some(pin) = pinned_target
                && (pin.terminated || pin.target_peer_id != target_id)
            {
                debug!(
                    %norm_sender,
                    target_peer_id = %target_id,
                    pinned_peer_id = %pin.target_peer_id,
                    terminated = pin.terminated,
                    session_key = %ice.session_key,
                    "dropping IceCandidate controller -> host: TCP connection target pin violated"
                );
                return;
            }
            let Some(intent) = self.hub.match_intent(norm_sender, Some(&target_id)) else {
                debug!(
                    %norm_sender,
                    target_peer_id = %target_id,
                    session_key = %ice.session_key,
                    "dropping IceCandidate controller -> host: no matching active negotiation intent"
                );
                return;
            };
            if intent.terminated
                || (expected_conn_id.is_some() && intent.controller_conn_id != expected_conn_id)
            {
                debug!(
                    %norm_sender,
                    target_peer_id = %target_id,
                    session_key = %ice.session_key,
                    "dropping IceCandidate controller -> host: negotiation terminated or owned by another connection"
                );
                return;
            }
            if let Some(pin) = pinned_target
                && (pin.target_binding != intent.target_binding
                    || pin.target_pk != intent.target_pk)
            {
                debug!(
                    %norm_sender,
                    target_peer_id = %target_id,
                    session_key = %ice.session_key,
                    "dropping IceCandidate controller -> host: hub intent diverges from TCP connection pin"
                );
                return;
            }
            if let Err(reason) = self.revalidate_intent_live(&intent).await {
                debug!(
                    %norm_sender,
                    target_peer_id = %target_id,
                    session_key = %ice.session_key,
                    %reason,
                    "dropping IceCandidate controller -> host: real-time admission revalidation denied"
                );
                return;
            }
            let Some(ice_token) = self.hub.record_outbound_ice_session_key(
                norm_sender,
                intent.controller_conn_id,
                intent.intent_gen,
                &ice.session_key,
            ) else {
                debug!(
                    %norm_sender,
                    target_peer_id = %target_id,
                    session_key = %ice.session_key,
                    "dropping IceCandidate controller -> host: intent superseded, terminated, or correlation capacity reached"
                );
                return;
            };
            self.hub.record_transport_hint(
                &target_id,
                Some(norm_sender.ip()),
                TransportHintKind::WebRtc,
            );
            debug!(
                target_peer_id = %target_id,
                session_key = %ice.session_key,
                "forwarding IceCandidate controller -> host"
            );
            let msg = RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(ice)),
            };
            let sent = self
                .send_to_peer_bound(
                    &target_id,
                    intent.target_binding.as_ref(),
                    Some(intent.target_pk.as_slice()),
                    msg,
                )
                .await;
            self.hub.settle_outbound_ice_session_key(
                norm_sender,
                intent.controller_conn_id,
                intent.intent_gen,
                ice_token,
                sent,
            );
        } else if !ice.socket_addr.is_empty() {
            // Host -> Controller (#1-A): Require active non-terminated intent whose DB binding
            // & public key still match negotiation start, passes ICE session_key handover
            // quarantine checks, and routes strictly to the owning transport instance.
            let controller_addr = try_into_v4(AddrMangle::decode(&ice.socket_addr));
            let reverse_kind = ReverseReplyKind::IceCandidate {
                session_key: &ice.session_key,
            };
            enum IceDelivery {
                Native(ControllerDelivery),
                Ws(
                    (
                        mpsc::Sender<RendezvousMessage>,
                        CancellationToken,
                        SocketAddr,
                        u64,
                    ),
                ),
            }
            let resolved = match self
                .verify_reverse_intent(controller_addr, None, Some(norm_sender), reverse_kind)
                .await
            {
                Some((intent, delivery)) => Some((intent, IceDelivery::Native(delivery))),
                None => self
                    .verify_ws_reverse_signal_intent(
                        controller_addr,
                        None,
                        Some(norm_sender),
                        reverse_kind,
                    )
                    .await
                    .map(|(intent, ws_delivery)| (intent, IceDelivery::Ws(ws_delivery))),
            };
            let Some((intent, delivery)) = resolved else {
                debug!(
                    %controller_addr,
                    session_key = %ice.session_key,
                    "dropping IceCandidate host -> controller: no active matching negotiation intent, quarantined handover, or binding changed"
                );
                return;
            };
            let reval = match &delivery {
                IceDelivery::Ws(_) => self.revalidate_ws_intent_live(&intent).await,
                IceDelivery::Native(_) => self.revalidate_intent_live(&intent).await,
            };
            if let Err(reason) = reval {
                debug!(
                    %controller_addr,
                    target_peer_id = %intent.target_peer_id,
                    session_key = %ice.session_key,
                    %reason,
                    "dropping IceCandidate host -> controller: real-time admission revalidation denied"
                );
                return;
            }
            self.hub.record_transport_hint(
                &intent.target_peer_id,
                Some(controller_addr.ip()),
                TransportHintKind::WebRtc,
            );
            debug!(
                %controller_addr,
                session_key = %ice.session_key,
                "forwarding IceCandidate host -> controller"
            );
            let msg = RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(ice)),
            };
            match delivery {
                IceDelivery::Ws(ws_delivery) => {
                    let _ = self
                        .deliver_to_ws_controller_for_intent(&intent, ws_delivery, msg)
                        .await;
                }
                IceDelivery::Native(native_delivery) => {
                    let _ = self
                        .deliver_to_controller_for_intent(&intent, native_delivery, msg)
                        .await;
                }
            }
        }
    }

    #[must_use]
    pub fn build_test_nat_response(
        &self,
        req: &TestNatRequest,
        remote_addr: SocketAddr,
    ) -> RendezvousMessage {
        let cu = if self.config.serial > req.serial {
            Some(ConfigUpdate {
                serial: self.config.serial,
                rendezvous_servers: self.config.rendezvous_servers.clone(),
            })
        } else {
            None
        };
        RendezvousMessage {
            union: Some(rendezvous_message::Union::TestNatResponse(
                TestNatResponse {
                    port: i32::from(remote_addr.port()),
                    cu,
                },
            )),
        }
    }
}

fn format_relay_host_port(ip: std::net::IpAddr, port: u16) -> String {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn split_relay_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if after.is_empty() {
            default_port
        } else {
            after.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_ascii_lowercase(), port));
    }
    Some((trimmed.to_ascii_lowercase(), default_port))
}

fn relay_host_matches(allowed: &str, candidate: &str, default_port: u16) -> bool {
    match (
        split_relay_host_port(allowed, default_port),
        split_relay_host_port(candidate, default_port),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => allowed.eq_ignore_ascii_case(candidate),
    }
}

fn normalize_ip_quota_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

struct PerIpConnLimiter {
    per_ip_max: usize,
    buckets: DashMap<std::net::IpAddr, Arc<tokio::sync::Semaphore>>,
}

struct PerIpConnPermit {
    key: std::net::IpAddr,
    limiter: Arc<PerIpConnLimiter>,
    sem: Option<Arc<tokio::sync::Semaphore>>,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for PerIpConnPermit {
    fn drop(&mut self) {
        self._permit = None;
        if let Some(sem) = self.sem.take() {
            let ptr = Arc::as_ptr(&sem);
            drop(sem);
            let _ = self.limiter.buckets.remove_if(&self.key, |_, v| {
                Arc::as_ptr(v) == ptr && Arc::strong_count(v) == 1
            });
        }
    }
}

impl PerIpConnLimiter {
    fn new(per_ip_max: usize) -> Arc<Self> {
        Arc::new(Self {
            per_ip_max: per_ip_max.max(1),
            buckets: DashMap::new(),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: std::net::IpAddr) -> Option<PerIpConnPermit> {
        const MAX_TRACKED_IPS: usize = 65_536;
        let key = normalize_ip_quota_key(ip);
        if self.buckets.len() >= MAX_TRACKED_IPS && !self.buckets.contains_key(&key) {
            self.buckets.retain(|_, v| Arc::strong_count(v) > 1);
            if self.buckets.len() >= MAX_TRACKED_IPS {
                return None;
            }
        }
        let sem = Arc::clone(
            self.buckets
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.per_ip_max)))
                .value(),
        );
        let permit = Arc::clone(&sem).try_acquire_owned().ok()?;
        Some(PerIpConnPermit {
            key,
            limiter: Arc::clone(self),
            sem: Some(sem),
            _permit: Some(permit),
        })
    }
}

fn bind_dual_stack_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if let SocketAddr::V6(v6) = addr
        && v6.ip().is_unspecified()
        && let Err(err) = sock.set_only_v6(false)
    {
        warn!(%addr, error = %err, "failed to set IPV6_V6ONLY=0 on dual-stack TCP listener");
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

fn bind_dual_stack_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    if let SocketAddr::V6(v6) = addr
        && v6.ip().is_unspecified()
        && let Err(err) = sock.set_only_v6(false)
    {
        warn!(%addr, error = %err, "failed to set IPV6_V6ONLY=0 on dual-stack UDP socket");
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

pub struct SignalServer<P: PeerStore, A: AdmissionHook> {
    state: Arc<SignalState<P, A>>,
    udp_rx: mpsc::Receiver<(RendezvousMessage, SocketAddr)>,
    nat_listener: TcpListener,
    tcp_listener: TcpListener,
    udp_socket: UdpSocket,
}

impl<P: PeerStore, A: AdmissionHook> SignalServer<P, A> {
    pub async fn bind(
        config: SignalConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
        peer_store: Arc<P>,
        admission: Arc<A>,
    ) -> Result<Self, SignalError> {
        let nat_listener = bind_dual_stack_tcp(config.nat_bind_addr())?;
        let tcp_listener = bind_dual_stack_tcp(config.rendezvous_bind_addr())?;
        let udp_socket = bind_dual_stack_udp(config.rendezvous_bind_addr())?;

        let tcp_local = tcp_listener.local_addr()?;
        info!(
            nat_addr = %nat_listener.local_addr()?,
            tcp_addr = %tcp_local,
            udp_addr = %udp_socket.local_addr()?,
            "cinder-signal listening"
        );

        hub.init_stun_mode_if_unset(config.stun_mode);
        let (mut state, udp_rx) = SignalState::new(config, keys, hub, peer_store, admission);
        state.set_bound_local_addr(tcp_local);
        Ok(Self {
            state: Arc::new(state),
            udp_rx,
            nat_listener,
            tcp_listener,
            udp_socket,
        })
    }

    pub fn nat_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.nat_listener.local_addr()
    }

    pub fn tcp_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.tcp_listener.local_addr()
    }

    pub fn udp_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.udp_socket.local_addr()
    }

    #[must_use]
    pub fn state(&self) -> &Arc<SignalState<P, A>> {
        &self.state
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<(), SignalError> {
        /// RAII guard guaranteeing the UDP child task is aborted immediately if `SignalServer::run`
        /// is cancelled or aborted during forced Phase A shutdown timeout (no orphaned UDP task).
        struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                if let Some(handle) = self.0.take() {
                    handle.abort();
                }
            }
        }

        let state_udp = Arc::clone(&self.state);
        let shutdown_udp = shutdown.clone();
        let mut udp_guard = AbortOnDrop(Some(tokio::spawn(run_udp_loop(
            state_udp,
            self.udp_socket,
            self.udp_rx,
            shutdown_udp,
        ))));

        // P1-07 / P1-08 / R2-P1-04: Bound global & per-IP concurrent TCP connections and back off
        // 50ms on accept errors (e.g. EMFILE) to eliminate 100% CPU busy loops and FD exhaustion.
        const MAX_NAT_CONNS: usize = 512;
        const MAX_NAT_CONNS_PER_IP: usize = 128;
        const NAT_STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        const MAX_TCP_SIGNAL_CONNS: usize = 16_384;
        const MAX_TCP_SIGNAL_CONNS_PER_IP: usize = 512;
        let nat_sem = Arc::new(tokio::sync::Semaphore::new(MAX_NAT_CONNS));
        let nat_ip_limiter = PerIpConnLimiter::new(MAX_NAT_CONNS_PER_IP);
        let tcp_sem = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_SIGNAL_CONNS));
        let tcp_ip_limiter = PerIpConnLimiter::new(MAX_TCP_SIGNAL_CONNS_PER_IP);

        let mut tasks = tokio::task::JoinSet::new();
        let mut prune_interval = tokio::time::interval(std::time::Duration::from_secs(15));
        prune_interval.tick().await;

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    info!("cinder-signal stopping accept loops");
                    break;
                }
                _ = prune_interval.tick() => {
                    self.state.hub().prune_expired();
                }
                res = self.nat_listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            let Ok(permit) = Arc::clone(&nat_sem).try_acquire_owned() else {
                                debug!(%addr, ":21115 connection cap reached; dropping");
                                drop(stream);
                                continue;
                            };
                            let Some(ip_permit) = nat_ip_limiter.try_acquire(addr.ip()) else {
                                debug!(%addr, ":21115 per-IP connection cap reached; dropping");
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let st = Arc::clone(&self.state);
                            let cancel = shutdown.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                let _ip_permit = ip_permit;
                                match tokio::time::timeout(
                                    NAT_STREAM_TIMEOUT,
                                    handle_nat_online_stream(st, stream, addr, cancel),
                                )
                                .await
                                {
                                    Ok(Err(err)) => {
                                        debug!(%addr, error = %err, ":21115 stream error");
                                    }
                                    Err(_) => {
                                        debug!(%addr, ":21115 stream exceeded 5s total timeout");
                                    }
                                    Ok(Ok(())) => {}
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, ":21115 accept error");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
                res = self.tcp_listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                                debug!(%addr, ":21116 connection cap reached; dropping");
                                drop(stream);
                                continue;
                            };
                            let Some(ip_permit) = tcp_ip_limiter.try_acquire(addr.ip()) else {
                                debug!(%addr, ":21116 per-IP connection cap reached; dropping");
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let local_addr = stream.local_addr().ok().map(try_into_v4);
                            let st = Arc::clone(&self.state);
                            let cancel = shutdown.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                let _ip_permit = ip_permit;
                                if let Err(err) = crate::tcp::handle_tcp_signal_stream_with_local(
                                    st,
                                    stream,
                                    addr,
                                    local_addr,
                                    cancel,
                                )
                                .await
                                {
                                    debug!(%addr, error = %err, ":21116 tcp stream error");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, ":21116 accept error");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }

        // #9: Keep `udp_task` inside `udp_guard` while awaiting so dropping/cancelling
        // `SignalServer::run` mid-await still aborts the spawned UDP task immediately.
        if let Some(udp_task) = udp_guard.0.as_mut() {
            let _ = udp_task.await;
        }
        udp_guard.0 = None;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }
}
