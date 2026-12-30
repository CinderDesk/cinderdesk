use crate::error::RelayError;
use crate::pump::pump_bidirectional;
use bytes::BytesMut;
use cinder_core::{
    AdmissionDecision, AllowAllHook, AttemptId, RelayAdmissionGate, RelayConfig, RelayLegClaimer,
    RevalidationRequest, RuntimeHub, ServerKeys, WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES,
    WS_RELAY_PAIRED_MAX_FRAME_BYTES, WsFrameLimitSwitch, WsRelaySessionContext,
};
use cinder_proto::FramedStream;
use cinder_proto::pb::{RendezvousMessage, rendezvous_message};
use dashmap::DashMap;
use prost::Message as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const WS_RELAY_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Transport-agnostic object-safe stream trait allowing TCP, duplex test streams,
/// and (Phase 3) WebSocket adapters to be paired transparently in `cinder-relay`.
pub trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> RelayStream for T {}

struct PairedLeg {
    stream: Box<dyn RelayStream>,
    leftover: BytesMut,
    remote_addr: SocketAddr,
    ws_frame_limit: Option<WsFrameLimitSwitch>,
}

pub struct RelayState {
    config: RelayConfig,
    keys: ServerKeys,
    hub: Arc<RuntimeHub>,
    admission: Arc<dyn RelayAdmissionGate>,
    pending_legs: DashMap<(String, AttemptId), oneshot::Sender<PairedLeg>>,
}

impl RelayState {
    #[must_use]
    pub fn new(config: RelayConfig, keys: ServerKeys, hub: Arc<RuntimeHub>) -> Self {
        Self::with_admission(config, keys, hub, Arc::new(AllowAllHook))
    }

    #[must_use]
    pub fn with_admission(
        config: RelayConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
        admission: Arc<dyn RelayAdmissionGate>,
    ) -> Self {
        Self {
            config,
            keys,
            hub,
            admission,
            pending_legs: DashMap::new(),
        }
    }

    #[must_use]
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    #[must_use]
    pub fn hub(&self) -> &Arc<RuntimeHub> {
        &self.hub
    }

    /// Transport-agnostic `:21117` native relay handler. Works over any `AsyncRead + AsyncWrite + Unpin + Send`.
    pub async fn handle_stream<S>(
        self: &Arc<Self>,
        stream: S,
        remote_addr: SocketAddr,
        shutdown: CancellationToken,
    ) -> Result<(), RelayError>
    where
        S: RelayStream,
    {
        // P1-08: Tighten unauthenticated native `:21117` first-frame timeout to 5s (matching `/ws/relay`).
        let handshake_timeout = self.config.pair_timeout.min(WS_RELAY_FIRST_FRAME_TIMEOUT);
        self.handle_stream_inner(
            stream,
            remote_addr,
            RelayLegClaimer::Native,
            self.config.max_handshake_packet_length,
            handshake_timeout,
            None,
            shutdown,
        )
        .await
    }

    /// Server-enforced `/ws/relay` handler for Browser Web Clients (P3-2).
    ///
    /// Enforces:
    /// - `64 KiB` pre-pairing handshake frame limit and independent `5s` first-frame timeout.
    /// - Atomic leg-role claim (`RelayLegClaimer::WebClient { session_correlation_id }`) so a
    ///   cross-session hijack or native ticket cannot be claimed.
    /// - Event-driven upgrade of `frame_limit` to `16 MiB` ONLY after Gate 3 DB revalidation
    ///   passes at pairing time.
    /// - Deterministic TX/RX direction (`leg A = WS controller`, `leg B = TCP host`) regardless
    ///   of which leg arrives first.
    pub async fn handle_ws_stream<S>(
        self: &Arc<Self>,
        stream: S,
        ws_ctx: WsRelaySessionContext,
        frame_limit: WsFrameLimitSwitch,
        shutdown: CancellationToken,
    ) -> Result<(), RelayError>
    where
        S: RelayStream,
    {
        let remote_addr = SocketAddr::new(ws_ctx.real_client_ip, 0);
        let handshake_timeout = self.config.pair_timeout.min(WS_RELAY_FIRST_FRAME_TIMEOUT);
        self.handle_stream_inner(
            stream,
            remote_addr,
            RelayLegClaimer::WebClient {
                session_correlation_id: ws_ctx.session_correlation_id,
            },
            WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES,
            handshake_timeout,
            Some(frame_limit),
            shutdown,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_stream_inner<S>(
        self: &Arc<Self>,
        stream: S,
        remote_addr: SocketAddr,
        claimer: RelayLegClaimer,
        max_handshake_bytes: usize,
        handshake_timeout: Duration,
        ws_frame_limit: Option<WsFrameLimitSwitch>,
        shutdown: CancellationToken,
    ) -> Result<(), RelayError>
    where
        S: RelayStream,
    {
        let mut framed = FramedStream::new(stream, max_handshake_bytes);
        let raw = match tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            res = framed.recv_frame_timeout(handshake_timeout) => res,
        } {
            Ok(Some(Ok(bytes))) => bytes,
            Ok(Some(Err(err))) => return Err(RelayError::Proto(err)),
            Ok(None) => return Ok(()),
            Err(_) => return Err(RelayError::HandshakeTimeout),
        };

        let msg = RendezvousMessage::decode(raw).map_err(cinder_proto::ProtoError::from)?;
        let Some(rendezvous_message::Union::RequestRelay(rf)) = msg.union else {
            return Err(RelayError::InvalidHandshake);
        };

        if self.config.require_key && rf.licence_key != self.keys.public_key_base64() {
            if !rf.uuid.is_empty()
                && let Some(target_peer_id) = self.hub.peek_relay_ticket_target(&rf.uuid)
            {
                self.hub.record_peer_diagnostic_error(
                    &target_peer_id,
                    "key_mismatch",
                    Some("Relay key mismatch".to_owned()),
                );
            }
            warn!(%remote_addr, "rejecting relay connection: licence_key mismatch");
            return Err(RelayError::KeyMismatch);
        }

        if rf.uuid.is_empty() {
            return Err(RelayError::InvalidHandshake);
        }

        // Validate against RuntimeHub RelayTicket with bounded arrival-grace Notify window,
        // enforcing atomic leg-role & correlation-id claim under a single DashMap lock (R04).
        let Some(ticket) = self
            .hub
            .claim_relay_ticket_with_grace_for(
                &rf.uuid,
                claimer,
                self.config.arrival_grace,
                &shutdown,
            )
            .await
        else {
            if shutdown.is_cancelled() {
                return Ok(());
            }
            warn!(
                %remote_addr,
                relay_uuid = %rf.uuid,
                ?claimer,
                "rejecting relay connection: no valid RelayTicket within arrival grace"
            );
            return Err(RelayError::UnauthorizedTicket(rf.uuid));
        };

        let (raw_stream, leftover) = framed.into_raw_parts();
        let relay_uuid = rf.uuid;
        let pair_key = (relay_uuid.clone(), ticket.attempt_id);

        // Atomic pairing scoped strictly to `(relay_uuid, attempt_id)` so distinct attempts
        // can never cross-pair waiting relay legs (F10).
        if Instant::now() >= ticket.expires_at || ticket.cancel.is_cancelled() {
            return Err(RelayError::UnauthorizedTicket(relay_uuid));
        }

        if let Some((_, tx)) = self.pending_legs.remove(&pair_key) {
            debug!(
                %remote_addr,
                %relay_uuid,
                attempt_id = %ticket.attempt_id,
                "paired second relay leg"
            );
            let _ = tx.send(PairedLeg {
                stream: Box::new(raw_stream),
                leftover,
                remote_addr,
                ws_frame_limit,
            });
            return Ok(());
        }

        // Otherwise we are the first leg: register a oneshot waiter and wait for the peer leg.
        let (tx, rx) = oneshot::channel::<PairedLeg>();
        // Handle narrow race where both legs missed `remove` simultaneously:
        let existing = {
            use dashmap::mapref::entry::Entry;
            match self.pending_legs.entry(pair_key.clone()) {
                Entry::Occupied(occ) => Some(occ.remove()),
                Entry::Vacant(vac) => {
                    vac.insert(tx);
                    None
                }
            }
        };
        if let Some(other_tx) = existing {
            let _ = other_tx.send(PairedLeg {
                stream: Box::new(raw_stream),
                leftover,
                remote_addr,
                ws_frame_limit,
            });
            return Ok(());
        }

        debug!(
            %remote_addr,
            %relay_uuid,
            attempt_id = %ticket.attempt_id,
            "first relay leg waiting for peer"
        );

        let peer_leg = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                self.pending_legs.remove(&pair_key);
                return Ok(());
            }
            () = ticket.cancel.cancelled() => {
                self.pending_legs.remove(&pair_key);
                warn!(
                    %remote_addr,
                    %relay_uuid,
                    attempt_id = %ticket.attempt_id,
                    "cancelling waiting relay leg: ticket revoked before pairing"
                );
                return Err(RelayError::UnauthorizedTicket(relay_uuid));
            }
            res = tokio::time::timeout(self.config.pair_timeout, rx) => {
                match res {
                    Ok(Ok(leg)) => leg,
                    Ok(Err(_)) | Err(_) => {
                        self.pending_legs.remove(&pair_key);
                        return Err(RelayError::PairTimeout(relay_uuid));
                    }
                }
            }
        };

        // Gate 3 (P2-3): Authoritative real-time DB revalidation at pairing time right before
        // upgrading into an active relay session. Checks ticket TTL, targeted cancellation,
        // live policy_mode, target device status & binding, token/user liveness, and strict_acl.
        // Linearization point: any revocation committed before this DB read begins is rejected.
        if Instant::now() >= ticket.expires_at || ticket.cancel.is_cancelled() {
            let _ = self.hub.cancel_relay_ticket(&relay_uuid, ticket.attempt_id);
            return Err(RelayError::UnauthorizedTicket(relay_uuid));
        }
        let reval = self
            .admission
            .revalidate_relay_ticket(&RevalidationRequest {
                target_peer_id: ticket.target_peer_id.clone(),
                target_binding: ticket.target_binding.clone(),
                verified_caller: ticket.verified_caller.clone(),
            })
            .await;
        if let AdmissionDecision::Deny { reason } = reval {
            let _ = self.hub.cancel_relay_ticket(&relay_uuid, ticket.attempt_id);
            if let Some(ref lim) = ws_frame_limit {
                lim.abort_outbound();
            }
            if let Some(ref lim) = peer_leg.ws_frame_limit {
                lim.abort_outbound();
            }
            warn!(
                %relay_uuid,
                attempt_id = %ticket.attempt_id,
                target_peer_id = %ticket.target_peer_id,
                %reason,
                "rejecting relay pairing at real-time revalidation gate"
            );
            return Err(RelayError::UnauthorizedTicket(relay_uuid));
        }
        if Instant::now() >= ticket.expires_at || ticket.cancel.is_cancelled() {
            let _ = self.hub.cancel_relay_ticket(&relay_uuid, ticket.attempt_id);
            return Err(RelayError::UnauthorizedTicket(relay_uuid));
        }

        // Event-driven upgrade of the WebSocket leg's frame limit from 64 KiB -> 16 MiB
        // strictly AFTER Gate 3 DB revalidation passes.
        let this_is_ws = ws_frame_limit.is_some();
        let peer_is_ws = peer_leg.ws_frame_limit.is_some();
        if let Some(ref lim) = ws_frame_limit {
            lim.enable_paired(WS_RELAY_PAIRED_MAX_FRAME_BYTES);
        }
        if let Some(ref lim) = peer_leg.ws_frame_limit {
            lim.enable_paired(WS_RELAY_PAIRED_MAX_FRAME_BYTES);
        }

        let guard = self.hub.register_relay_session(&ticket, &shutdown);
        self.hub.clear_peer_diagnostic_error(&ticket.target_peer_id);

        // Deterministic TX/RX direction (P3-2 §3.4):
        // Whenever one leg is WebSocket (controller) and the other is native TCP (host),
        // always assign leg A = WS controller and leg B = TCP host so `bytes_tx` is always
        // controller -> host and `bytes_rx` is always host -> controller regardless of arrival order.
        let (stream_a, leftover_a, addr_a, stream_b, leftover_b, addr_b): (
            Box<dyn RelayStream>,
            BytesMut,
            SocketAddr,
            Box<dyn RelayStream>,
            BytesMut,
            SocketAddr,
        ) = if peer_is_ws && !this_is_ws {
            (
                peer_leg.stream,
                peer_leg.leftover,
                peer_leg.remote_addr,
                Box::new(raw_stream),
                leftover,
                remote_addr,
            )
        } else {
            (
                Box::new(raw_stream),
                leftover,
                remote_addr,
                peer_leg.stream,
                peer_leg.leftover,
                peer_leg.remote_addr,
            )
        };

        info!(
            session_id = %guard.session_id(),
            attempt_id = %ticket.attempt_id,
            %relay_uuid,
            leg_a = %addr_a,
            leg_b = %addr_b,
            target_peer_id = %ticket.target_peer_id,
            source_peer_id = ?ticket.source_peer_id,
            session_correlation_id = ?ticket.session_correlation_id,
            "relay session active"
        );

        let outcome = pump_bidirectional(
            stream_a,
            leftover_a,
            stream_b,
            leftover_b,
            &guard,
            self.config.idle_timeout,
        )
        .await;

        // Audit #07 + Reaudit #06:
        // - On Kick, revocation, shutdown, idle timeout, or I/O error: abort outbound immediately
        //   without flushing buffered application frames.
        // - On clean EOF: signal `notify_eof()` so the WebSocket writer switches to a bounded
        //   total drain deadline and cannot stay pinned forever by a silent/stalled browser.
        if outcome == crate::pump::PumpOutcome::Eof {
            if let Some(ref lim) = ws_frame_limit {
                lim.notify_eof();
            }
            if let Some(ref lim) = peer_leg.ws_frame_limit {
                lim.notify_eof();
            }
        } else {
            if let Some(ref lim) = ws_frame_limit {
                lim.abort_outbound();
            }
            if let Some(ref lim) = peer_leg.ws_frame_limit {
                lim.abort_outbound();
            }
        }

        let bytes_tx = guard
            .bytes_tx_counter()
            .load(std::sync::atomic::Ordering::Acquire);
        let bytes_rx = guard
            .bytes_rx_counter()
            .load(std::sync::atomic::Ordering::Acquire);
        info!(
            session_id = %guard.session_id(),
            attempt_id = %ticket.attempt_id,
            %relay_uuid,
            bytes_tx,
            bytes_rx,
            ?outcome,
            "relay session closed"
        );
        drop(guard);
        Ok(())
    }
}

pub struct RelayServer {
    state: Arc<RelayState>,
    listener: TcpListener,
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
        warn!(%addr, error = %err, "failed to set IPV6_V6ONLY=0 on dual-stack relay listener");
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

impl RelayServer {
    pub async fn bind(
        config: RelayConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
    ) -> Result<Self, RelayError> {
        Self::bind_with_admission(config, keys, hub, Arc::new(AllowAllHook)).await
    }

    pub async fn bind_with_admission(
        config: RelayConfig,
        keys: ServerKeys,
        hub: Arc<RuntimeHub>,
        admission: Arc<dyn RelayAdmissionGate>,
    ) -> Result<Self, RelayError> {
        let listener = bind_dual_stack_tcp(config.bind_addr())?;
        let local_addr = listener.local_addr()?;
        info!(%local_addr, "cinder-relay listening on TCP");
        let state = Arc::new(RelayState::with_admission(config, keys, hub, admission));
        Ok(Self { state, listener })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.listener.local_addr()
    }

    #[must_use]
    pub fn state(&self) -> &Arc<RelayState> {
        &self.state
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<(), RelayError> {
        // P1-08 + R2-P1-04: Cap global & per-IP concurrent `:21117` relay streams and back off 50ms on accept errors.
        const MAX_RELAY_CONNS: usize = 16_384;
        const MAX_RELAY_CONNS_PER_IP: usize = 512;
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_RELAY_CONNS));
        let ip_limiter = PerIpConnLimiter::new(MAX_RELAY_CONNS_PER_IP);
        let mut active_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    info!("cinder-relay stopping accept loop");
                    break;
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, remote_addr)) => {
                            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                debug!(%remote_addr, ":21117 relay connection cap reached; dropping");
                                drop(stream);
                                continue;
                            };
                            let Some(ip_permit) = ip_limiter.try_acquire(remote_addr.ip()) else {
                                debug!(%remote_addr, ":21117 per-IP relay connection cap reached; dropping");
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let state = Arc::clone(&self.state);
                            let task_cancel = shutdown.clone();
                            active_tasks.spawn(async move {
                                let _permit = permit;
                                let _ip_permit = ip_permit;
                                if let Err(err) = state.handle_stream(stream, remote_addr, task_cancel).await {
                                    debug!(%remote_addr, error = %err, "relay stream ended with error");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "cinder-relay accept error");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
                Some(_) = active_tasks.join_next(), if !active_tasks.is_empty() => {}
            }
        }

        // Wait briefly for cancelled relay sessions to finish dropping their SessionGuards (F05),
        // fitting strictly within the <=2s Phase A shutdown budget (`ARCHITECTURE.md` §7.3).
        let drained = tokio::time::timeout(std::time::Duration::from_millis(1750), async {
            while active_tasks.join_next().await.is_some() {}
        })
        .await
        .is_ok();
        if !drained {
            let remaining = active_tasks.len();
            warn!(
                remaining,
                "cinder-relay shutdown drain exceeded 1750ms; aborting remaining relay tasks"
            );
            active_tasks.abort_all();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(200), async {
                while active_tasks.join_next().await.is_some() {}
            })
            .await;
            return Err(RelayError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("relay shutdown drain timed out with {remaining} active tasks"),
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cinder_core::{AttemptId, RelayTicket};
    use cinder_proto::pb::RequestRelay;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadBuf};

    /// Wraps a stream so every `poll_read` returns at most `max_chunk` bytes,
    /// verifying zero single-read framing assumptions.
    struct FragmentedStream<S> {
        inner: S,
        max_chunk: usize,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for FragmentedStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let max_chunk = self.max_chunk;
            let limit = buf.remaining().min(max_chunk);
            let mut tmp = vec![0u8; limit];
            let mut sub = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    buf.put_slice(sub.filled());
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let limit = buf.len().min(self.max_chunk);
            Pin::new(&mut self.inner).poll_write(cx, &buf[..limit])
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn fragmented_streams_pair_with_late_ticket_and_never_trust_rf_id() {
        let keys = ServerKeys::generate();
        let hub = Arc::new(RuntimeHub::new());
        let cfg = RelayConfig {
            arrival_grace: Duration::from_millis(400),
            ..RelayConfig::default()
        };
        let state = Arc::new(RelayState::new(cfg, keys.clone(), Arc::clone(&hub)));
        let shutdown = CancellationToken::new();

        let (client_a, server_a) = tokio::io::duplex(4096);
        let (client_b, server_b) = tokio::io::duplex(4096);
        let addr_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 50001));
        let addr_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 60001));

        let relay_uuid = "uuid-fragmented-1".to_owned();
        let attempt_id = AttemptId::new();

        // Spawn both relay legs BEFORE the RelayTicket is minted (testing arrival grace!).
        let st_a = Arc::clone(&state);
        let sh_a = shutdown.clone();
        let task_a = tokio::spawn(async move {
            st_a.handle_stream(
                FragmentedStream {
                    inner: server_a,
                    max_chunk: 1,
                },
                addr_a,
                sh_a,
            )
            .await
        });

        let st_b = Arc::clone(&state);
        let sh_b = shutdown.clone();
        let task_b = tokio::spawn(async move {
            st_b.handle_stream(
                FragmentedStream {
                    inner: server_b,
                    max_chunk: 3,
                },
                addr_b,
                sh_b,
            )
            .await
        });

        // Both clients send RequestRelay; client_a intentionally puts target ID in `rf.id`
        // (matching official RustDesk behavior) to prove source_peer_id stays None.
        let mut framed_a = FramedStream::new(client_a, 65536);
        let mut framed_b = FramedStream::new(client_b, 65536);
        let req = RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "200000001".to_owned(),
                uuid: relay_uuid.clone(),
                licence_key: keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        };
        framed_a.send_message(&req).await.unwrap();
        framed_b.send_message(&req).await.unwrap();

        // Mint RelayTicket 50ms AFTER :21117 legs already arrived!
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = Instant::now();
        hub.mint_relay_ticket(RelayTicket {
            relay_uuid: relay_uuid.clone(),
            attempt_id,
            source_peer_id: None,
            source_remote_addr: addr_a,
            target_peer_id: "200000001".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: cinder_core::RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        });

        // Switch both clients to raw streams and exchange encrypted-like bytes
        let (mut raw_a, _) = framed_a.into_raw_parts();
        let (mut raw_b, _) = framed_b.into_raw_parts();
        raw_a.write_all(b"controller->host").await.unwrap();
        raw_b.write_all(b"host->controller").await.unwrap();

        let mut buf_b = [0u8; 16];
        raw_b.read_exact(&mut buf_b).await.unwrap();
        assert_eq!(&buf_b, b"controller->host");

        let mut buf_a = [0u8; 16];
        raw_a.read_exact(&mut buf_a).await.unwrap();
        assert_eq!(&buf_a, b"host->controller");

        drop(raw_a);
        drop(raw_b);
        task_a.await.unwrap().unwrap();
        task_b.await.unwrap().unwrap();

        let completed = hub.completed_sessions();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].attempt_id, attempt_id);
        assert_eq!(completed[0].source_peer_id, None);
        assert_eq!(completed[0].target_peer_id, "200000001");
        assert_eq!(completed[0].bytes_tx + completed[0].bytes_rx, 32);
    }

    #[tokio::test]
    async fn rejects_unauthorized_relay_without_ticket() {
        let keys = ServerKeys::generate();
        let hub = Arc::new(RuntimeHub::new());
        let cfg = RelayConfig {
            arrival_grace: Duration::from_millis(30),
            ..RelayConfig::default()
        };
        let state = Arc::new(RelayState::new(cfg, keys.clone(), hub));
        let (client, server) = tokio::io::duplex(1024);
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001));

        let mut framed = FramedStream::new(client, 65536);
        framed
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    uuid: "unminted-uuid".to_owned(),
                    licence_key: keys.public_key_base64().to_owned(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();

        let err = state
            .handle_stream(server, addr, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, RelayError::UnauthorizedTicket(_)));
    }

    /// S5: A relay leg waiting inside a long `arrival_grace` window (>1.75s) MUST abort
    /// promptly when shutdown fires instead of exhausting the relay drain budget.
    #[tokio::test]
    async fn ticket_arrival_grace_wait_cancels_immediately_on_shutdown() {
        let keys = ServerKeys::generate();
        let hub = Arc::new(RuntimeHub::new());
        let cfg = RelayConfig {
            arrival_grace: Duration::from_secs(10),
            ..RelayConfig::default()
        };
        let state = Arc::new(RelayState::new(cfg, keys.clone(), hub));
        let (client, server) = tokio::io::duplex(1024);
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40002));
        let shutdown = CancellationToken::new();

        let mut framed = FramedStream::new(client, 65536);
        framed
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    uuid: "waiting-for-ticket-on-shutdown".to_owned(),
                    licence_key: keys.public_key_base64().to_owned(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();

        let cancel_bg = shutdown.clone();
        let handle =
            tokio::spawn(async move { state.handle_stream(server, addr, cancel_bg).await });

        tokio::time::sleep(Duration::from_millis(40)).await;
        let started = Instant::now();
        shutdown.cancel();

        let res = tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .expect("S5: ticket grace wait must exit promptly on shutdown")
            .unwrap();
        assert!(
            res.is_ok(),
            "S5: cancelled ticket waiter must exit cleanly: {res:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "S5: shutdown cancellation took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn mixed_ws_and_tcp_relay_both_arrival_orders_and_deterministic_tx_rx() {
        use bytes::Bytes;
        use cinder_core::{RelayLegMode, WS_OUTBOUND_QUEUE_BYTES};
        use cinder_proto::WsFramedBridgeStream;
        use uuid::Uuid;

        for tcp_first in [false, true] {
            let keys = ServerKeys::generate();
            let hub = Arc::new(RuntimeHub::new());
            let state = Arc::new(RelayState::new(
                RelayConfig::default(),
                keys.clone(),
                Arc::clone(&hub),
            ));
            let shutdown = CancellationToken::new();
            let corr_id = Uuid::now_v7();
            let wrong_corr_id = Uuid::now_v7();
            let relay_uuid = format!("mixed-uuid-{tcp_first}");
            let now = Instant::now();

            assert!(hub.mint_relay_ticket(RelayTicket {
                relay_uuid: relay_uuid.clone(),
                attempt_id: AttemptId::new(),
                source_peer_id: None,
                source_remote_addr: SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(198, 51, 100, 77),
                    40123,
                )),
                target_peer_id: "200000001".to_owned(),
                target_binding: None,
                verified_caller: None,
                checked_epoch: 1,
                cancel: CancellationToken::new(),
                created_at: now,
                expires_at: now + Duration::from_secs(30),
                leg_mode: RelayLegMode::WebAndNative {
                    session_correlation_id: corr_id,
                },
                session_correlation_id: Some(corr_id),
                actor_user_id: Some("u-web".to_owned()),
                session_family_id: Some("fam-web".to_owned()),
                oidc_identity_id: None,
                oidc_provider_id: None,
            }));

            // First prove a cross-session hijack with wrong correlation ID fails without
            // consuming the legitimate WS slot.
            {
                let bad_limit = WsFrameLimitSwitch::new(WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES);
                let (bad_bridge, bad_in, _bad_out, _bad_sem) =
                    WsFramedBridgeStream::channel_pair(bad_limit.clone(), shutdown.clone());
                let bad_req = RendezvousMessage {
                    union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                        uuid: relay_uuid.clone(),
                        licence_key: keys.public_key_base64().to_owned(),
                        ..Default::default()
                    })),
                };
                assert!(
                    bad_in
                        .send_payload(Bytes::from(bad_req.encode_to_vec()), &shutdown)
                        .await
                );
                let err = state
                    .handle_ws_stream(
                        bad_bridge,
                        WsRelaySessionContext {
                            session_correlation_id: wrong_corr_id,
                            real_client_ip: std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                            user_id: "u-evil".to_owned(),
                            oidc_identity_id: None,
                            session_family_id: "fam-evil".to_owned(),
                            webclient_token_id: "tok-evil".to_owned(),
                            bound_target_peer_id: "200000001".to_owned(),
                        },
                        bad_limit.clone(),
                        shutdown.clone(),
                    )
                    .await
                    .unwrap_err();
                assert!(matches!(err, RelayError::UnauthorizedTicket(_)));
                assert!(!bad_limit.is_paired());
            }

            // Now pair legitimate WS controller leg with native TCP host leg.
            let frame_limit = WsFrameLimitSwitch::new(WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES);
            let (ws_bridge, ws_in_tx, mut ws_out_rx, ws_sem) =
                WsFramedBridgeStream::channel_pair(frame_limit.clone(), shutdown.clone());
            let (tcp_client, tcp_server) = tokio::io::duplex(256 * 1024);

            let handshake_msg = RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    uuid: relay_uuid.clone(),
                    licence_key: keys.public_key_base64().to_owned(),
                    ..Default::default()
                })),
            };
            let handshake_bytes = Bytes::from(handshake_msg.encode_to_vec());

            let st_ws = Arc::clone(&state);
            let sh_ws = shutdown.clone();
            let lim_ws = frame_limit.clone();
            let ws_ctx = WsRelaySessionContext {
                session_correlation_id: corr_id,
                real_client_ip: std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                user_id: "u-web".to_owned(),
                oidc_identity_id: None,
                session_family_id: "fam-web".to_owned(),
                webclient_token_id: "tok-web".to_owned(),
                bound_target_peer_id: "200000001".to_owned(),
            };

            let st_tcp = Arc::clone(&state);
            let sh_tcp = shutdown.clone();
            let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 51117));

            let mut host_framed = FramedStream::new(tcp_client, WS_RELAY_PAIRED_MAX_FRAME_BYTES);

            let (ws_task, tcp_task) = if tcp_first {
                host_framed.send_message(&handshake_msg).await.unwrap();
                let t_tcp = tokio::spawn(async move {
                    st_tcp.handle_stream(tcp_server, host_addr, sh_tcp).await
                });
                tokio::time::sleep(Duration::from_millis(25)).await;
                assert!(ws_in_tx.send_payload(handshake_bytes, &shutdown).await);
                let t_ws = tokio::spawn(async move {
                    st_ws
                        .handle_ws_stream(ws_bridge, ws_ctx, lim_ws, sh_ws)
                        .await
                });
                (t_ws, t_tcp)
            } else {
                assert!(ws_in_tx.send_payload(handshake_bytes, &shutdown).await);
                let t_ws = tokio::spawn(async move {
                    st_ws
                        .handle_ws_stream(ws_bridge, ws_ctx, lim_ws, sh_ws)
                        .await
                });
                tokio::time::sleep(Duration::from_millis(25)).await;
                host_framed.send_message(&handshake_msg).await.unwrap();
                let t_tcp = tokio::spawn(async move {
                    st_tcp.handle_stream(tcp_server, host_addr, sh_tcp).await
                });
                (t_ws, t_tcp)
            };

            // Controller (WS) sends a small 10-byte frame -> Host (TCP) receives it.
            let ctl_payload = Bytes::from_static(b"mouse-move");
            assert!(ws_in_tx.send_payload(ctl_payload.clone(), &shutdown).await);
            let host_got = host_framed.recv_frame().await.unwrap().unwrap();
            assert_eq!(&host_got[..], &ctl_payload[..]);

            // Host (TCP) sends a 128 KiB video keyframe (> 64 KiB handshake limit!) -> WS receives it.
            assert!(frame_limit.is_paired());
            let video_payload = vec![0x7Eu8; 128 * 1024];
            let send_fut = host_framed.send_payload(video_payload.clone());
            let recv_fut = ws_out_rx.recv();
            let (send_res, ws_got) = tokio::join!(send_fut, recv_fut);
            send_res.unwrap();
            let ws_got = ws_got.expect("WS must receive 128 KiB frame after pairing");
            assert_eq!(&ws_got.payload[..], &video_payload[..]);
            drop(ws_got);

            drop(ws_in_tx);
            drop(host_framed);
            ws_task.await.unwrap().unwrap();
            tcp_task.await.unwrap().unwrap();

            assert_eq!(ws_sem.available_permits(), WS_OUTBOUND_QUEUE_BYTES);
            let completed = hub.completed_sessions();
            assert_eq!(completed.len(), 1);
            assert_eq!(completed[0].session_correlation_id, Some(corr_id));
            assert_eq!(completed[0].actor_user_id.as_deref(), Some("u-web"));
            // Deterministic TX/RX regardless of arrival order:
            // bytes_tx = controller(WS)->host(TCP) (1-byte header + 10B = 11B)
            // bytes_rx = host(TCP)->controller(WS) (3-byte header + 128 KiB = 131075B)
            assert_eq!(completed[0].bytes_tx, 11);
            assert_eq!(completed[0].bytes_rx, (3 + 128 * 1024) as u64);
        }
    }
}
