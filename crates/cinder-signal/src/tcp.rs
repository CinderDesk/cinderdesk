use crate::error::SignalError;
use crate::server::{
    PinnedTargetIdentity, SignalState, send_heartbeat_bounded, send_message_bounded,
};
use cinder_core::{AdmissionHook, PeerBinding, PeerStore};
use cinder_proto::pb::{RendezvousMessage, rendezvous_message};
use cinder_proto::{FramedStream, ServerKeyExchange};
use prost::Message as _;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::debug;

struct TcpSessionCleanup<P: PeerStore, A: AdmissionHook> {
    state: Arc<SignalState<P, A>>,
    norm_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    conn_id: u64,
    tx: mpsc::Sender<RendezvousMessage>,
    conn_cancel: CancellationToken,
    registered_peer_id: Option<String>,
    registered_binding: Option<PeerBinding>,
    /// Target identity pinned for the lifetime of this controller TCP connection (audit item A).
    pinned_target: Option<PinnedTargetIdentity>,
}

impl<P: PeerStore, A: AdmissionHook> Drop for TcpSessionCleanup<P, A> {
    fn drop(&mut self) {
        self.state
            .unregister_tcp_session(self.norm_addr, self.conn_id);
        if let Some(peer_id) = &self.registered_peer_id {
            self.state.unregister_tcp_peer(
                peer_id,
                self.registered_binding.as_ref(),
                &self.tx,
                self.norm_addr,
            );
        }
    }
}

/// Transport-agnostic `:21116` TCP signaling handler.
///
/// Protocol state machine (verified against RustDesk `1.4.1` and `1.5.0+`):
/// 1. Immediately sends a signed `KeyExchange` (`version = 1`, Bit 255 + signed `KxParams`)
///    when enabled.
/// 2. Reads the client's first frame:
///    - If `KeyExchange`: completes v0 (`1.4.1`) or v1 (`1.5.0+`) encryption on the stream.
///    - Otherwise (anonymous non-offer `PunchHoleRequest`, anonymous `RequestRelay`,
///      `TestNatRequest`, non-WebRTC host `PunchHoleSent`/`RelayResponse`): dispatches
///      immediately in plaintext (all official client readers use
///      `get_next_nonkeyexchange_msg`, safely skipping our leading `KeyExchange` frame).
/// 3. Keeps the session registered in `tcp_sessions` until EOF, idle timeout, or shutdown so
///    bidirectional WebRTC `IceCandidate` trickling and multi-attempt punches work seamlessly.
pub async fn handle_tcp_signal_stream<S, P, A>(
    state: Arc<SignalState<P, A>>,
    stream: S,
    remote_addr: SocketAddr,
    shutdown: CancellationToken,
) -> Result<(), SignalError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: PeerStore,
    A: AdmissionHook,
{
    handle_tcp_signal_stream_with_local(state, stream, remote_addr, None, shutdown).await
}

pub(crate) async fn handle_tcp_signal_stream_with_local<S, P, A>(
    state: Arc<SignalState<P, A>>,
    stream: S,
    remote_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    shutdown: CancellationToken,
) -> Result<(), SignalError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: PeerStore,
    A: AdmissionHook,
{
    let conn_cancel = shutdown.child_token();
    let (norm_addr, conn_id, tx, mut outbound_rx) =
        state.register_tcp_session(remote_addr, conn_cancel.clone());
    let mut cleanup = TcpSessionCleanup {
        state: Arc::clone(&state),
        norm_addr,
        local_addr,
        conn_id,
        tx,
        conn_cancel: conn_cancel.clone(),
        registered_peer_id: None,
        registered_binding: None,
        pinned_target: None,
    };

    let mut framed = FramedStream::new(stream, state.config().max_packet_length);
    let idle_timeout = state.config().tcp_idle_timeout;

    let server_kx = if state.send_key_exchange_enabled() {
        let (kx_state, kx_msg) = ServerKeyExchange::start(state.keys());
        if !send_message_bounded(&mut framed, &kx_msg, &conn_cancel).await? {
            return Ok(());
        }
        Some(kx_state)
    } else {
        None
    };

    // Read the first client frame to determine whether the client negotiated KeyExchange
    // or sent an immediate plaintext message (zero timing heuristic).
    let first_bytes = match tokio::select! {
        biased;
        () = conn_cancel.cancelled() => return Ok(()),
        res = framed.recv_frame_timeout(idle_timeout) => res,
    } {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(err))) => return Err(SignalError::Proto(err)),
        Ok(None) | Err(_) => return Ok(()),
    };

    if first_bytes.len() > 1 {
        let first_msg =
            RendezvousMessage::decode(first_bytes).map_err(cinder_proto::ProtoError::from)?;
        match first_msg.union {
            Some(rendezvous_message::Union::KeyExchange(client_kx)) => {
                if let Some(kx_state) = server_kx {
                    let (encrypt, negotiated_version) = kx_state.finish(&client_kx)?;
                    framed.set_encrypt(encrypt);
                    debug!(%norm_addr, negotiated_version, ":21116 TCP secured");
                }
            }
            _ => {
                let keep_open =
                    dispatch_tcp_message(&state, first_msg, norm_addr, &mut framed, &mut cleanup)
                        .await?;
                if !keep_open {
                    return Ok(());
                }
            }
        }
    } else if !send_heartbeat_bounded(&mut framed, &conn_cancel).await? {
        return Ok(());
    }

    // Steady-state loop multiplexing inbound client frames, outbound routed responses
    // (PunchHoleResponse, RelayResponse, trickled IceCandidate, TCP mediator messages),
    // and proactive server heartbeats for registered TCP-only hosts (F04).
    const MAX_UNAUTH_CONN_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60);
    let connected_at = tokio::time::Instant::now();
    let heartbeat_interval = (idle_timeout / 2).max(std::time::Duration::from_millis(50));
    let mut heartbeat_tick = tokio::time::interval(heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat_tick.tick().await; // consume immediate first tick

    let mut last_inbound_at = tokio::time::Instant::now();

    loop {
        let mut idle_deadline = last_inbound_at + idle_timeout;
        // R2-P1-04: Unregistered, unpinned `:21116` TCP connections cannot stay parked forever
        // via 0-byte/1-byte keepalive heartbeats; cap their maximum lifetime at 60s.
        if cleanup.registered_peer_id.is_none() && cleanup.pinned_target.is_none() {
            idle_deadline = idle_deadline.min(connected_at + MAX_UNAUTH_CONN_LIFETIME);
        }
        let idle_sleep = tokio::time::sleep_until(idle_deadline);
        tokio::pin!(idle_sleep);

        tokio::select! {
            biased;
            () = conn_cancel.cancelled() => break,
            () = &mut idle_sleep => {
                debug!(%norm_addr, peer_id = ?cleanup.registered_peer_id, ":21116 TCP idle or unauthenticated lifetime timeout");
                break;
            }
            _ = heartbeat_tick.tick(), if cleanup.registered_peer_id.is_some() => {
                // Official TCP-only hosts wait for server empty-frame heartbeats and echo them back.
                if !send_heartbeat_bounded(&mut framed, &conn_cancel).await? {
                    break;
                }
            }
            maybe_out = outbound_rx.recv() => {
                let Some(out_msg) = maybe_out else {
                    break;
                };
                if !send_message_bounded(&mut framed, &out_msg, &conn_cancel).await? {
                    break;
                }
            }
            maybe_in = framed.recv_frame() => {
                let Some(frame_res) = maybe_in else {
                    break;
                };
                let bytes = frame_res?;
                last_inbound_at = tokio::time::Instant::now();
                if bytes.len() <= 1 {
                    if let Some(peer_id) = &cleanup.registered_peer_id {
                        // Refresh online TTL upon receiving host heartbeat reply without
                        // echoing back (prevents ping-pong loop), only while this TCP
                        // connection still owns the active channel & DB binding (#1).
                        let still_valid = state
                            .refresh_tcp_peer_heartbeat(
                                peer_id,
                                cleanup.registered_binding.as_ref(),
                                &cleanup.tx,
                                norm_addr,
                            )
                            .await;
                        if !still_valid {
                            debug!(%norm_addr, %peer_id, "closing superseded TCP peer channel on heartbeat");
                            cleanup.registered_peer_id = None;
                            cleanup.registered_binding = None;
                            break;
                        }
                    } else if !send_heartbeat_bounded(&mut framed, &conn_cancel).await? {
                        break;
                    }
                    continue;
                }
                let Ok(msg) = RendezvousMessage::decode(bytes) else {
                    debug!(%norm_addr, "ignoring malformed protobuf on :21116 TCP");
                    continue;
                };
                let keep_open = dispatch_tcp_message(
                    &state,
                    msg,
                    norm_addr,
                    &mut framed,
                    &mut cleanup,
                )
                .await?;
                if !keep_open {
                    break;
                }
            }
        }
    }

    Ok(())
}

async fn dispatch_tcp_message<S, P, A>(
    state: &Arc<SignalState<P, A>>,
    msg: RendezvousMessage,
    norm_addr: SocketAddr,
    framed: &mut FramedStream<S>,
    cleanup: &mut TcpSessionCleanup<P, A>,
) -> Result<bool, SignalError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: PeerStore,
    A: AdmissionHook,
{
    match msg.union {
        Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
            if let Some(immediate_reply) = state
                .handle_punch_hole_request_on_tcp(
                    ph,
                    norm_addr,
                    cleanup.local_addr,
                    cleanup.conn_id,
                    &mut cleanup.pinned_target,
                )
                .await
                && !send_message_bounded(framed, &immediate_reply, &cleanup.conn_cancel).await?
            {
                return Ok(false);
            }
            Ok(true)
        }
        Some(rendezvous_message::Union::RequestRelay(rf)) => {
            if let Some(immediate_reply) = state
                .handle_request_relay_on_tcp(
                    rf,
                    norm_addr,
                    cleanup.local_addr,
                    cleanup.conn_id,
                    &mut cleanup.pinned_target,
                )
                .await
                && !send_message_bounded(framed, &immediate_reply, &cleanup.conn_cancel).await?
            {
                return Ok(false);
            }
            Ok(true)
        }
        Some(rendezvous_message::Union::RelayResponse(rr)) => {
            state.handle_relay_response(rr, norm_addr).await;
            Ok(false)
        }
        Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
            state.handle_punch_hole_sent(phs, norm_addr, false).await;
            Ok(false)
        }
        Some(rendezvous_message::Union::LocalAddr(la)) => {
            state
                .handle_local_addr_from(la, Some(norm_addr), false)
                .await;
            Ok(false)
        }
        Some(rendezvous_message::Union::IceCandidate(ice)) => {
            state
                .handle_ice_candidate_on_tcp(
                    ice,
                    norm_addr,
                    cleanup.conn_id,
                    cleanup.pinned_target.as_ref(),
                )
                .await;
            // Keep candidate-carrying TCP connections open so one lazily-opened
            // connection serves the entire WebRTC trickle (matching 1.5.0 mediator).
            Ok(true)
        }
        Some(rendezvous_message::Union::TestNatRequest(tar)) => {
            let reply = state.build_test_nat_response(&tar, norm_addr);
            let _ = send_message_bounded(framed, &reply, &cleanup.conn_cancel).await?;
            Ok(false)
        }
        Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
            if let Some(reply) = state.handle_software_update(su) {
                let _ = send_message_bounded(framed, &reply, &cleanup.conn_cancel).await?;
            }
            Ok(false)
        }
        Some(rendezvous_message::Union::RegisterPk(rk)) => {
            let prev_peer = cleanup.registered_peer_id.clone();
            let prev_binding = cleanup.registered_binding.clone();
            let (resp, registered) = state
                .handle_register_pk_tcp(
                    rk,
                    norm_addr,
                    cleanup.tx.clone(),
                    cleanup.conn_cancel.clone(),
                    cleanup.local_addr,
                )
                .await;
            if let Some((peer_id, binding)) = registered {
                if let Some(prev_peer_id) = prev_peer.as_deref()
                    && prev_peer_id != peer_id
                {
                    state.unregister_tcp_peer(
                        prev_peer_id,
                        prev_binding.as_ref(),
                        &cleanup.tx,
                        norm_addr,
                    );
                }
                cleanup.registered_peer_id = Some(peer_id);
                cleanup.registered_binding = binding;
            }
            let reply = RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPkResponse(resp)),
            };
            send_message_bounded(framed, &reply, &cleanup.conn_cancel).await
        }
        _ => {
            debug!(%norm_addr, "ignoring unhandled message on :21116 TCP");
            Ok(false)
        }
    }
}
