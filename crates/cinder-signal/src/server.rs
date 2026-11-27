use crate::error::SignalError;
use crate::nat_online::handle_nat_online_stream;
use crate::tcp::handle_tcp_signal_stream;
use crate::udp::run_udp_loop;
use bytes::Bytes;
use cinder_core::{
    AdmissionDecision, AdmissionHook, AttemptId, CallerIdentity, ConnectionRequestContext,
    IntentUpsertRequest, PeerBinding, PeerRecord, PeerStore, PendingConnectionIntent, RelayTicket,
    RevalidationRequest, ReverseReplyAction, ReverseReplyKind, RuntimeHub, ServerKeys,
    SignalConfig, TransportHintKind, VerifiedUserToken,
};
use cinder_proto::pb::{
    ConfigUpdate, FetchLocalAddr, IceCandidate, LocalAddr, NatType, PunchHole, PunchHoleRequest,
    PunchHoleResponse, PunchHoleSent, RegisterPeer, RegisterPeerResponse, RegisterPk,
    RegisterPkResponse, RelayResponse, RendezvousMessage, RequestRelay, TestNatRequest,
    TestNatResponse, punch_hole_response, register_pk_response, relay_response, rendezvous_message,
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
    binding: Option<PeerBinding>,
}

#[derive(Clone)]
struct TcpSessionEntry {
    conn_id: u64,
    tx: mpsc::Sender<RendezvousMessage>,
}

/// Concrete resolved transport endpoint owned by a verified negotiation intent.
/// Holding the cloned `mpsc::Sender` directly prevents lock holding across `.await`
/// and guarantees delivery strictly to the exact owning connection instance.
enum ControllerDelivery {
    Tcp { tx: mpsc::Sender<RendezvousMessage> },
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
    tcp_channel_capacity: usize,
    next_tcp_conn_id: AtomicU64,
    tcp_peers: DashMap<String, TcpPeerEntry>,
    relay_rotation: AtomicUsize,
    send_key_exchange: AtomicBool,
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
            tcp_channel_capacity: tcp_channel_capacity.max(1),
            next_tcp_conn_id: AtomicU64::new(1),
            tcp_peers: DashMap::new(),
            relay_rotation: AtomicUsize::new(0),
            send_key_exchange: AtomicBool::new(true),
        };
        (state, udp_rx)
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
                    });
                }
            }
            Entry::Vacant(vac) => {
                vac.insert(TcpSessionEntry {
                    conn_id,
                    tx: tx.clone(),
                });
            }
        }
        let _ = self.hub.on_tcp_session_registered(norm, conn_id);
        (norm, conn_id, tx, rx)
    }

    pub(crate) fn unregister_tcp_session(&self, norm_addr: SocketAddr, conn_id: u64) {
        let _ = self
            .tcp_sessions
            .remove_if(&norm_addr, |_, existing| existing.conn_id == conn_id);
        // Release hub ownership and quarantine any unexpired unanswered outbound state ONLY IF
        // this exact connection instance still owns `norm_addr`.
        let _ = self.hub.on_tcp_session_unregistered(norm_addr, conn_id);
    }

    pub(crate) fn register_tcp_peer(
        &self,
        peer_id: String,
        binding: Option<PeerBinding>,
        tx: mpsc::Sender<RendezvousMessage>,
    ) {
        self.tcp_peers.insert(peer_id, TcpPeerEntry { tx, binding });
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
        let list = &self.config.relay_servers;
        if list.is_empty() {
            return String::new();
        }
        if list.len() == 1 {
            return list[0].clone();
        }
        let idx = self.relay_rotation.fetch_add(1, Ordering::Relaxed) % list.len();
        list[idx].clone()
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
                if entry.tx.send(msg.clone()).await.is_ok() {
                    return true;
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
            return entry.tx.send(msg).await.is_ok();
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
            let entry = self.tcp_sessions.get(&norm).map(|e| e.value().clone())?;
            if entry.conn_id == expected_cid && !entry.tx.is_closed() {
                return Some(ControllerDelivery::Tcp { tx: entry.tx });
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

    async fn deliver_to_controller_for_intent(
        &self,
        intent: &PendingConnectionIntent,
        delivery: ControllerDelivery,
        msg: RendezvousMessage,
    ) -> bool {
        match delivery {
            ControllerDelivery::Tcp { tx } => {
                // Acquire channel capacity BEFORE re-checking intent validity, then enqueue
                // synchronously with `permit.send(msg)` so a concurrent termination or handover
                // while awaiting TCP backpressure can never deliver a stale frame.
                let Ok(permit) = tx.reserve().await else {
                    return false;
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
    async fn verify_reverse_intent(
        &self,
        controller_addr: SocketAddr,
        host_id: Option<&str>,
        reply_kind: ReverseReplyKind<'_>,
    ) -> Option<(PendingConnectionIntent, ControllerDelivery)> {
        let intent = self.hub.match_intent(controller_addr, host_id)?;
        if intent.terminated {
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

        if !request_pk
            && self
                .hub
                .try_record_peer_seen_bound(&rp.id, binding, norm, false)
                .is_none()
        {
            // Hub writes are frozen for shutdown drain; suppress success reply.
            return replies;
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

    pub async fn handle_register_pk(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
        via_tcp: bool,
    ) -> (RegisterPkResponse, Option<(String, Option<PeerBinding>)>) {
        if rk.uuid.is_empty() || rk.pk.len() != 32 {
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
        }
        if self
            .hub
            .try_record_peer_seen_bound(&rk.id, binding.clone(), norm, via_tcp)
            .is_none()
        {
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

    pub async fn handle_punch_hole_request(
        &self,
        ph: PunchHoleRequest,
        caller_addr: SocketAddr,
        from_udp: bool,
    ) -> Option<RendezvousMessage> {
        self.handle_punch_hole_request_inner(ph, caller_addr, from_udp, None)
            .await
    }

    pub(crate) async fn handle_punch_hole_request_on_tcp(
        &self,
        ph: PunchHoleRequest,
        caller_addr: SocketAddr,
        conn_id: u64,
        pinned_target: &mut Option<PinnedTargetIdentity>,
    ) -> Option<RendezvousMessage> {
        self.handle_punch_hole_request_inner(ph, caller_addr, false, Some((conn_id, pinned_target)))
            .await
    }

    async fn handle_punch_hole_request_inner(
        &self,
        ph: PunchHoleRequest,
        caller_addr: SocketAddr,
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

        let relay_server = self.pick_relay_server();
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
        self.handle_request_relay_inner(rf, caller_addr, None).await
    }

    pub(crate) async fn handle_request_relay_on_tcp(
        &self,
        rf: RequestRelay,
        caller_addr: SocketAddr,
        conn_id: u64,
        pinned_target: &mut Option<PinnedTargetIdentity>,
    ) -> Option<RendezvousMessage> {
        self.handle_request_relay_inner(rf, caller_addr, Some((conn_id, pinned_target)))
            .await
    }

    async fn handle_request_relay_inner(
        &self,
        rf: RequestRelay,
        caller_addr: SocketAddr,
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
        let relay_server = if rf.relay_server.is_empty() {
            self.pick_relay_server()
        } else {
            rf.relay_server
        };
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

        // #1-A: Bind reverse RelayResponse strictly to an active, non-terminated intent whose
        // DB device binding & public key still match negotiation start, whose exact
        // `(conn_id, intent_gen)` is still active after the DB read, whose controller transport
        // is still live, and which passes handover quarantine & protocol checks BEFORE any
        // relay ticket is minted.
        let Some((intent, delivery)) = self
            .verify_reverse_intent(
                controller_addr,
                host_id.as_deref(),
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
        let Some((intent, delivery)) = self
            .verify_reverse_intent(
                controller_addr,
                host_id,
                ReverseReplyKind::PunchHoleOrLocalAddr {
                    has_host_id: host_id.is_some(),
                },
            )
            .await
        else {
            debug!(
                %host_addr,
                %controller_addr,
                host_id = ?host_id,
                "dropping PunchHoleSent: no active matching negotiation intent, quarantined handover, or binding changed"
            );
            return;
        };
        if let Err(reason) = self.revalidate_intent_live(&intent).await {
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
        let pk = self.sign_bound_pk(&phs.version, &intent.target_peer_id, &intent.target_pk);
        let msg_out = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleResponse(
                PunchHoleResponse {
                    socket_addr: Bytes::from(AddrMangle::encode(host_addr)),
                    pk,
                    failure: 0,
                    relay_server: phs.relay_server,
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
        let _ = self
            .deliver_to_controller_for_intent(&intent, delivery, msg_out)
            .await;
    }

    pub async fn handle_local_addr(&self, la: LocalAddr, from_udp: bool) {
        let controller_addr = try_into_v4(AddrMangle::decode(&la.socket_addr));
        let host_id = (!la.id.is_empty()).then_some(la.id.as_str());
        let Some((intent, delivery)) = self
            .verify_reverse_intent(
                controller_addr,
                host_id,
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
        let pk = self.sign_bound_pk(&la.version, &intent.target_peer_id, &intent.target_pk);
        let msg_out = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleResponse(
                PunchHoleResponse {
                    socket_addr: la.local_addr,
                    pk,
                    failure: 0,
                    relay_server: la.relay_server,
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
            let Some((intent, delivery)) = self
                .verify_reverse_intent(
                    controller_addr,
                    None,
                    ReverseReplyKind::IceCandidate {
                        session_key: &ice.session_key,
                    },
                )
                .await
            else {
                debug!(
                    %controller_addr,
                    session_key = %ice.session_key,
                    "dropping IceCandidate host -> controller: no active matching negotiation intent, quarantined handover, or binding changed"
                );
                return;
            };
            if let Err(reason) = self.revalidate_intent_live(&intent).await {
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
            let _ = self
                .deliver_to_controller_for_intent(&intent, delivery, msg)
                .await;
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
        let nat_listener = TcpListener::bind(config.nat_bind_addr()).await?;
        let tcp_listener = TcpListener::bind(config.rendezvous_bind_addr()).await?;
        let udp_socket = UdpSocket::bind(config.rendezvous_bind_addr()).await?;

        info!(
            nat_addr = %nat_listener.local_addr()?,
            tcp_addr = %tcp_listener.local_addr()?,
            udp_addr = %udp_socket.local_addr()?,
            "cinder-signal listening"
        );

        let (state, udp_rx) = SignalState::new(config, keys, hub, peer_store, admission);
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
                            let _ = stream.set_nodelay(true);
                            let st = Arc::clone(&self.state);
                            let cancel = shutdown.clone();
                            tasks.spawn(async move {
                                if let Err(err) = handle_nat_online_stream(st, stream, addr, cancel).await {
                                    debug!(%addr, error = %err, ":21115 stream error");
                                }
                            });
                        }
                        Err(err) => warn!(error = %err, ":21115 accept error"),
                    }
                }
                res = self.tcp_listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            let _ = stream.set_nodelay(true);
                            let st = Arc::clone(&self.state);
                            let cancel = shutdown.clone();
                            tasks.spawn(async move {
                                if let Err(err) = handle_tcp_signal_stream(st, stream, addr, cancel).await {
                                    debug!(%addr, error = %err, ":21116 tcp stream error");
                                }
                            });
                        }
                        Err(err) => warn!(error = %err, ":21116 accept error"),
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
