use crate::server::SignalState;
use cinder_core::{AdmissionHook, PeerStore};
use cinder_proto::pb::{RendezvousMessage, rendezvous_message};
use prost::Message as _;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;

pub async fn run_udp_loop<P, A>(
    state: Arc<SignalState<P, A>>,
    socket: UdpSocket,
    mut outbound_rx: mpsc::Receiver<(RendezvousMessage, SocketAddr)>,
    shutdown: CancellationToken,
) where
    P: PeerStore,
    A: AdmissionHook,
{
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            maybe_out = outbound_rx.recv() => {
                let Some((msg, dest)) = maybe_out else {
                    break;
                };
                let bytes = msg.encode_to_vec();
                if let Err(err) = socket.send_to(&bytes, dest).await {
                    debug!(%dest, error = %err, "UDP send_to failed");
                }
            }
            recv_res = socket.recv_from(&mut buf) => {
                let (len, from_addr) = match recv_res {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(error = %err, "UDP recv_from error");
                        continue;
                    }
                };
                let Ok(msg) = RendezvousMessage::decode(&buf[..len]) else {
                    debug!(%from_addr, len, "ignoring malformed UDP datagram");
                    continue;
                };
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = handle_udp_message(&state, &socket, msg, from_addr) => {}
                }
            }
        }
    }
}

async fn handle_udp_message<P, A>(
    state: &Arc<SignalState<P, A>>,
    socket: &UdpSocket,
    msg: RendezvousMessage,
    from_addr: SocketAddr,
) where
    P: PeerStore,
    A: AdmissionHook,
{
    match msg.union {
        Some(rendezvous_message::Union::RegisterPeer(rp)) => {
            for reply in state.handle_register_peer(rp, from_addr).await {
                if state.hub().is_presence_writes_frozen() {
                    return;
                }
                let bytes = reply.encode_to_vec();
                let _ = socket.send_to(&bytes, from_addr).await;
            }
        }
        Some(rendezvous_message::Union::RegisterPk(rk)) => {
            let (resp, _) = state.handle_register_pk(rk, from_addr, false).await;
            if state.hub().is_presence_writes_frozen() {
                return;
            }
            let reply = RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPkResponse(resp)),
            };
            let bytes = reply.encode_to_vec();
            let _ = socket.send_to(&bytes, from_addr).await;
        }
        Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
            if let Some(reply) = state.handle_punch_hole_request(ph, from_addr, true).await {
                let bytes = reply.encode_to_vec();
                let _ = socket.send_to(&bytes, from_addr).await;
            }
        }
        Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
            state.handle_punch_hole_sent(phs, from_addr, true).await;
        }
        Some(rendezvous_message::Union::LocalAddr(la)) => {
            state.handle_local_addr(la, true).await;
        }
        Some(rendezvous_message::Union::IceCandidate(ice)) => {
            state.handle_ice_candidate(ice, from_addr).await;
        }
        Some(rendezvous_message::Union::TestNatRequest(tar)) => {
            let reply = state.build_test_nat_response(&tar, from_addr);
            let bytes = reply.encode_to_vec();
            let _ = socket.send_to(&bytes, from_addr).await;
        }
        _ => {
            debug!(%from_addr, "ignoring unhandled UDP message");
        }
    }
}
