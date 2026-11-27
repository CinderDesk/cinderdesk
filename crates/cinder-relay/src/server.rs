use crate::error::RelayError;
use crate::pump::pump_bidirectional;
use bytes::BytesMut;
use cinder_core::{
    AdmissionDecision, AllowAllHook, AttemptId, RelayAdmissionGate, RelayConfig,
    RevalidationRequest, RuntimeHub, ServerKeys,
};
use cinder_proto::FramedStream;
use cinder_proto::pb::{RendezvousMessage, rendezvous_message};
use dashmap::DashMap;
use prost::Message as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Transport-agnostic object-safe stream trait allowing TCP, duplex test streams,
/// and (Phase 3) WebSocket adapters to be paired transparently in `cinder-relay`.
pub trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> RelayStream for T {}

struct PairedLeg {
    stream: Box<dyn RelayStream>,
    leftover: BytesMut,
    remote_addr: SocketAddr,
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

    /// Transport-agnostic `:21117` relay handler. Works over any `AsyncRead + AsyncWrite + Unpin + Send`.
    pub async fn handle_stream<S>(
        self: &Arc<Self>,
        stream: S,
        remote_addr: SocketAddr,
        shutdown: CancellationToken,
    ) -> Result<(), RelayError>
    where
        S: RelayStream,
    {
        let mut framed = FramedStream::new(stream, self.config.max_handshake_packet_length);
        let raw = match tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            res = framed.recv_frame_timeout(self.config.pair_timeout) => res,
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
            warn!(%remote_addr, "rejecting relay connection: licence_key mismatch");
            return Err(RelayError::KeyMismatch);
        }

        if rf.uuid.is_empty() {
            return Err(RelayError::InvalidHandshake);
        }

        // Validate against RuntimeHub RelayTicket with bounded arrival-grace Notify window,
        // aborting immediately on shutdown so long arrival_grace windows never stall drain (S5).
        // Never trust `rf.id` as source_peer_id (official clients may send target ID there).
        let Some(ticket) = self
            .hub
            .claim_relay_ticket_with_grace_cancel(&rf.uuid, self.config.arrival_grace, &shutdown)
            .await
        else {
            if shutdown.is_cancelled() {
                return Ok(());
            }
            warn!(
                %remote_addr,
                relay_uuid = %rf.uuid,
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

        let guard = self.hub.register_relay_session(&ticket, &shutdown);
        info!(
            session_id = %guard.session_id(),
            attempt_id = %ticket.attempt_id,
            %relay_uuid,
            leg_a = %remote_addr,
            leg_b = %peer_leg.remote_addr,
            target_peer_id = %ticket.target_peer_id,
            source_peer_id = ?ticket.source_peer_id,
            "relay session active"
        );

        let outcome = pump_bidirectional(
            raw_stream,
            leftover,
            peer_leg.stream,
            peer_leg.leftover,
            &guard,
            self.config.idle_timeout,
        )
        .await;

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
        let listener = TcpListener::bind(config.bind_addr()).await?;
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
                            let _ = stream.set_nodelay(true);
                            let state = Arc::clone(&self.state);
                            let task_cancel = shutdown.clone();
                            active_tasks.spawn(async move {
                                if let Err(err) = state.handle_stream(stream, remote_addr, task_cancel).await {
                                    debug!(%remote_addr, error = %err, "relay stream ended with error");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "cinder-relay accept error");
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
}
