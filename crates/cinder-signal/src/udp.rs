use crate::server::SignalState;
use cinder_core::{AdmissionHook, PeerStore};
use cinder_proto::pb::{RendezvousMessage, rendezvous_message};
use prost::Message as _;
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
/// Maximum concurrent in-flight UDP handlers (P0-02): bounds DB/task fan-out while
/// completely eliminating head-of-line blocking on the `:21116` UDP receive/send loop.
const UDP_MAX_CONCURRENT_HANDLERS: usize = 256;

/// Maps an IPv4 destination to an IPv4-mapped IPv6 address when sending on an `AF_INET6`
/// dual-stack socket (prevents `EINVAL` 100% packet drop on `CINDER_BIND_IP=::`, P1-06).
fn normalize_udp_dest(is_ipv6_socket: bool, dest: SocketAddr) -> SocketAddr {
    if is_ipv6_socket && let SocketAddr::V4(v4) = dest {
        return SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0));
    }
    dest
}

async fn send_udp_datagram(
    socket: &UdpSocket,
    is_ipv6_socket: bool,
    bytes: &[u8],
    dest: SocketAddr,
) {
    let target = normalize_udp_dest(is_ipv6_socket, dest);
    if let Err(err) = socket.send_to(bytes, target).await {
        warn!(%dest, %target, error = %err, "UDP send_to failed");
    }
}

pub async fn run_udp_loop<P, A>(
    state: Arc<SignalState<P, A>>,
    socket: UdpSocket,
    mut outbound_rx: mpsc::Receiver<(RendezvousMessage, SocketAddr)>,
    shutdown: CancellationToken,
) where
    P: PeerStore,
    A: AdmissionHook,
{
    let socket = Arc::new(socket);
    let is_ipv6_socket = socket.local_addr().is_ok_and(|addr| addr.is_ipv6());
    let concurrency = Arc::new(Semaphore::new(UDP_MAX_CONCURRENT_HANDLERS));
    let mut handlers = JoinSet::new();
    let mut stun_limiter = crate::stun::StunRateLimiter::default();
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
                send_udp_datagram(&socket, is_ipv6_socket, &bytes, dest).await;
            }
            Some(_) = handlers.join_next(), if !handlers.is_empty() => {}
            recv_res = socket.recv_from(&mut buf) => {
                let (len, from_addr) = match recv_res {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(error = %err, "UDP recv_from error");
                        continue;
                    }
                };
                if crate::stun::is_stun_binding_request(&buf[..len]) {
                    if !crate::stun::is_valid_stun_source(from_addr) {
                        metrics::counter!("cinder_stun_requests_total", "result" => "invalid_source")
                            .increment(1);
                        continue;
                    }
                    if state.hub().stun_mode() != cinder_core::StunMode::Builtin {
                        metrics::counter!("cinder_stun_requests_total", "result" => "disabled")
                            .increment(1);
                        continue;
                    }
                    if !stun_limiter.allow(from_addr.ip(), tokio::time::Instant::now()) {
                        metrics::counter!("cinder_stun_requests_total", "result" => "rate_limited")
                            .increment(1);
                        continue;
                    }
                    if let Some(reply) =
                        crate::stun::build_binding_success_response(&buf[..len], from_addr)
                    {
                        metrics::counter!("cinder_stun_requests_total", "result" => "ok")
                            .increment(1);
                        send_udp_datagram(&socket, is_ipv6_socket, &reply, from_addr).await;
                    }
                    continue;
                }
                let Ok(msg) = RendezvousMessage::decode(&buf[..len]) else {
                    debug!(%from_addr, len, "ignoring malformed UDP datagram");
                    continue;
                };
                if let Some(rendezvous_message::Union::TestNatRequest(tar)) = &msg.union {
                    let reply = state.build_test_nat_response(tar, from_addr);
                    let bytes = reply.encode_to_vec();
                    send_udp_datagram(&socket, is_ipv6_socket, &bytes, from_addr).await;
                    continue;
                }
                let Ok(permit) = Arc::clone(&concurrency).try_acquire_owned() else {
                    warn!(%from_addr, "dropping inbound UDP signaling datagram: concurrent handler limit reached");
                    continue;
                };
                let st = Arc::clone(&state);
                let sock = Arc::clone(&socket);
                let sd = shutdown.clone();
                handlers.spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        () = sd.cancelled() => {}
                        () = handle_udp_message(&st, &sock, is_ipv6_socket, msg, from_addr) => {}
                    }
                });
            }
        }
    }

    handlers.abort_all();
    while handlers.join_next().await.is_some() {}
}

async fn handle_udp_message<P, A>(
    state: &Arc<SignalState<P, A>>,
    socket: &UdpSocket,
    is_ipv6_socket: bool,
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
                send_udp_datagram(socket, is_ipv6_socket, &bytes, from_addr).await;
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
            send_udp_datagram(socket, is_ipv6_socket, &bytes, from_addr).await;
        }
        Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
            if let Some(reply) = state.handle_punch_hole_request(ph, from_addr, true).await {
                let bytes = reply.encode_to_vec();
                send_udp_datagram(socket, is_ipv6_socket, &bytes, from_addr).await;
            }
        }
        Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
            state.handle_punch_hole_sent(phs, from_addr, true).await;
        }
        Some(rendezvous_message::Union::LocalAddr(la)) => {
            state
                .handle_local_addr_from(la, Some(from_addr), true)
                .await;
        }
        Some(rendezvous_message::Union::IceCandidate(ice)) => {
            state.handle_ice_candidate(ice, from_addr).await;
        }
        Some(rendezvous_message::Union::TestNatRequest(tar)) => {
            let reply = state.build_test_nat_response(&tar, from_addr);
            let bytes = reply.encode_to_vec();
            send_udp_datagram(socket, is_ipv6_socket, &bytes, from_addr).await;
        }
        Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
            if let Some(reply) = state.handle_software_update_from(su, Some(from_addr)) {
                let bytes = reply.encode_to_vec();
                send_udp_datagram(socket, is_ipv6_socket, &bytes, from_addr).await;
            }
        }
        _ => {
            debug!(%from_addr, "ignoring unhandled UDP message");
        }
    }
}
