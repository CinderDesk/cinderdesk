use crate::error::SignalError;
use crate::server::{
    PinnedTargetIdentity, SignalState, send_heartbeat_bounded, send_message_bounded,
};
use cinder_core::{AdmissionHook, PeerStore, WS_SIGNAL_MAX_FRAME_BYTES, WsSignalSessionContext};
use cinder_proto::pb::{RelayResponse, RendezvousMessage, rendezvous_message};
use cinder_proto::{FramedStream, KX_VERSION_LATEST, ServerKeyExchange};
use prost::Message as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const WS_SIGNAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

struct WsSignalSessionCleanup<P: PeerStore, A: AdmissionHook> {
    state: Arc<SignalState<P, A>>,
    norm_addr: SocketAddr,
    conn_id: u64,
    pinned_target: Option<PinnedTargetIdentity>,
}

impl<P: PeerStore, A: AdmissionHook> Drop for WsSignalSessionCleanup<P, A> {
    fn drop(&mut self) {
        self.state
            .unregister_ws_signal_session(self.norm_addr, self.conn_id);
    }
}

/// Server-enforced `/ws/id` signaling handler for Browser Web Clients (P3-2).
///
/// Protocol security invariants:
/// 1. Allocates a non-colliding `(real_client_ip, ephemeral_high_port)` in the separate
///    `ws_signal_sessions` table so native `:21116` TCP connections on the same NAT never
///    collide while hosts still observe the real browser egress IP for IP whitelists.
/// 2. Enforces `KeyExchange v1` (`KX_VERSION_LATEST`) immediately — plaintext fallback and
///    legacy v0 downgrade are rejected fail-closed.
/// 3. Strictly allowlists ONLY desktop `RequestRelay` (locked to `ws_ctx`) and empty
///    keepalive heartbeats; any other `RendezvousMessage` (`RegisterPeer`, `RegisterPk`,
///    `PunchHoleRequest`, `RelayResponse`, `IceCandidate`, etc.) is rejected immediately.
pub async fn handle_ws_signal_stream<S, P, A>(
    state: Arc<SignalState<P, A>>,
    stream: S,
    ws_ctx: WsSignalSessionContext,
    shutdown: CancellationToken,
) -> Result<(), SignalError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    P: PeerStore,
    A: AdmissionHook,
{
    let conn_cancel = shutdown.child_token();
    let Some((norm_addr, conn_id, _tx, mut outbound_rx)) =
        state.register_ws_signal_session(ws_ctx.real_client_ip, conn_cancel.clone())
    else {
        warn!(
            real_client_ip = %ws_ctx.real_client_ip,
            correlation_id = %ws_ctx.session_correlation_id,
            "rejecting /ws/id session: failed to allocate non-colliding WS signaling port"
        );
        return Err(SignalError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "exhausted WS signaling ephemeral ports for client IP",
        )));
    };

    let mut cleanup = WsSignalSessionCleanup {
        state: Arc::clone(&state),
        norm_addr,
        conn_id,
        pinned_target: None,
    };

    let mut framed = FramedStream::new(stream, WS_SIGNAL_MAX_FRAME_BYTES);
    let idle_timeout = state.config().tcp_idle_timeout;
    let handshake_timeout = idle_timeout.min(WS_SIGNAL_HANDSHAKE_TIMEOUT);

    // Mandatory server-first KeyExchange v1 handshake.
    let (kx_state, kx_msg) = ServerKeyExchange::start(state.keys());
    if !send_message_bounded(&mut framed, &kx_msg, &conn_cancel).await? {
        return Ok(());
    }

    let first_bytes = match tokio::select! {
        biased;
        () = conn_cancel.cancelled() => return Ok(()),
        res = framed.recv_frame_timeout(handshake_timeout) => res,
    } {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(err))) => return Err(SignalError::Proto(err)),
        Ok(None) | Err(_) => return Ok(()),
    };

    if first_bytes.is_empty() {
        return Err(SignalError::Proto(cinder_proto::ProtoError::KeyExchange(
            "KeyExchange v1 required on /ws/id".to_owned(),
        )));
    }
    let first_msg =
        RendezvousMessage::decode(first_bytes).map_err(cinder_proto::ProtoError::from)?;
    let Some(rendezvous_message::Union::KeyExchange(client_kx)) = first_msg.union else {
        let _ = send_message_bounded(
            &mut framed,
            &RendezvousMessage {
                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                    refuse_reason: "KeyExchange v1 required on Web Client signaling".to_owned(),
                    ..Default::default()
                })),
            },
            &conn_cancel,
        )
        .await;
        return Err(SignalError::Proto(cinder_proto::ProtoError::KeyExchange(
            "expected KeyExchange as first frame on /ws/id".to_owned(),
        )));
    };

    let (encrypt, negotiated_version) = kx_state.finish(&client_kx)?;
    if negotiated_version != KX_VERSION_LATEST {
        return Err(SignalError::Proto(cinder_proto::ProtoError::KeyExchange(
            format!(
                "Web Client signaling requires KeyExchange v{KX_VERSION_LATEST}, got v{negotiated_version}"
            ),
        )));
    }
    framed.set_encrypt(encrypt);
    debug!(
        %norm_addr,
        correlation_id = %ws_ctx.session_correlation_id,
        "/ws/id secured with KeyExchange v1"
    );

    let mut request_relay_count = 0u32;
    let mut punch_hole_count = 0u32;
    let mut ice_candidate_count = 0u32;
    const MAX_WS_ICE_CANDIDATES: u32 = 64;
    let mut last_inbound_at = tokio::time::Instant::now();

    loop {
        let idle_deadline = last_inbound_at + idle_timeout;
        let idle_sleep = tokio::time::sleep_until(idle_deadline);
        tokio::pin!(idle_sleep);

        tokio::select! {
            biased;
            () = conn_cancel.cancelled() => break,
            () = &mut idle_sleep => {
                debug!(%norm_addr, correlation_id = %ws_ctx.session_correlation_id, "/ws/id idle timeout");
                break;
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
                    if !send_heartbeat_bounded(&mut framed, &conn_cancel).await? {
                        break;
                    }
                    continue;
                }
                let Ok(msg) = RendezvousMessage::decode(bytes) else {
                    debug!(%norm_addr, "closing /ws/id on malformed protobuf frame");
                    break;
                };
                match msg.union {
                    Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                        punch_hole_count = punch_hole_count.saturating_add(1);
                        if punch_hole_count > 1 {
                            warn!(
                                %norm_addr,
                                correlation_id = %ws_ctx.session_correlation_id,
                                "rejecting duplicate PunchHoleRequest on single /ws/id connection"
                            );
                            let _ = send_message_bounded(
                                &mut framed,
                                &RendezvousMessage {
                                    union: Some(rendezvous_message::Union::PunchHoleResponse(
                                        cinder_proto::pb::PunchHoleResponse {
                                            other_failure:
                                                "Multiple PunchHoleRequest messages are not permitted on a single Web Client signaling connection"
                                                    .to_owned(),
                                            ..Default::default()
                                        },
                                    )),
                                },
                                &conn_cancel,
                            )
                            .await;
                            break;
                        }
                        if let Some(immediate_reply) = state
                            .handle_ws_punch_hole_request(
                                ph,
                                norm_addr,
                                cleanup.conn_id,
                                &ws_ctx,
                                &mut cleanup.pinned_target,
                            )
                            .await
                        {
                            let _ = send_message_bounded(&mut framed, &immediate_reply, &conn_cancel).await?;
                        }
                    }
                    Some(rendezvous_message::Union::IceCandidate(ice)) => {
                        ice_candidate_count = ice_candidate_count.saturating_add(1);
                        if ice_candidate_count <= MAX_WS_ICE_CANDIDATES {
                            state
                                .handle_ws_ice_candidate(
                                    ice,
                                    norm_addr,
                                    cleanup.conn_id,
                                    &ws_ctx,
                                    cleanup.pinned_target.as_ref(),
                                )
                                .await;
                        }
                    }
                    Some(rendezvous_message::Union::RequestRelay(rf)) => {
                        request_relay_count = request_relay_count.saturating_add(1);
                        if request_relay_count > 1 {
                            warn!(
                                %norm_addr,
                                correlation_id = %ws_ctx.session_correlation_id,
                                "rejecting duplicate RequestRelay on single /ws/id connection"
                            );
                            let _ = send_message_bounded(
                                &mut framed,
                                &RendezvousMessage {
                                    union: Some(rendezvous_message::Union::RelayResponse(
                                        RelayResponse {
                                            refuse_reason:
                                                "Multiple RequestRelay messages are not permitted on a single Web Client signaling connection"
                                                    .to_owned(),
                                            ..Default::default()
                                        },
                                    )),
                                },
                                &conn_cancel,
                            )
                            .await;
                            break;
                        }
                        if let Some(immediate_reply) = state
                            .handle_ws_request_relay(
                                rf,
                                norm_addr,
                                cleanup.conn_id,
                                &ws_ctx,
                                &mut cleanup.pinned_target,
                            )
                            .await
                        {
                            let _ = send_message_bounded(&mut framed, &immediate_reply, &conn_cancel).await?;
                            break;
                        }
                    }
                    _ => {
                        warn!(
                            %norm_addr,
                            correlation_id = %ws_ctx.session_correlation_id,
                            "rejecting forbidden signaling message on /ws/id"
                        );
                        let _ = send_message_bounded(
                            &mut framed,
                            &RendezvousMessage {
                                union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                                    refuse_reason: "Forbidden signaling message on Web Client channel".to_owned(),
                                    ..Default::default()
                                })),
                            },
                            &conn_cancel,
                        )
                        .await;
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}
