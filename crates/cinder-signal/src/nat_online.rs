use crate::error::SignalError;
use crate::server::{SignalState, send_message_bounded};
use bytes::{Bytes, BytesMut};
use cinder_core::{AdmissionHook, PeerStore};
use cinder_proto::FramedStream;
use cinder_proto::pb::{
    ConfigUpdate, OnlineResponse, RendezvousMessage, TestNatResponse, rendezvous_message,
};
use prost::Message as _;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tracing::debug;

const MAX_NAT_ONLINE_FRAME_BYTES: usize = 64 * 1024;
const MAX_ONLINE_REQUEST_PEERS: usize = 2048;

/// Transport-agnostic handler for `:21115` (`TestNatRequest` + `OnlineRequest`).
/// Never initiates `KeyExchange`, matching official RustDesk `1.4.1` and `1.5.0+`.
pub async fn handle_nat_online_stream<S, P, A>(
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
    // P1-07: Cap unauthenticated `:21115` frame length at 64 KiB.
    let mut framed = FramedStream::new(
        stream,
        state
            .config()
            .max_packet_length
            .min(MAX_NAT_ONLINE_FRAME_BYTES),
    );
    let raw = match tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        res = framed.recv_frame_timeout(state.config().tcp_idle_timeout) => res,
    } {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(err))) => return Err(SignalError::Proto(err)),
        Ok(None) | Err(_) => return Ok(()),
    };

    let Ok(msg) = RendezvousMessage::decode(raw) else {
        debug!(%remote_addr, "ignoring malformed protobuf on :21115");
        return Ok(());
    };

    match msg.union {
        Some(rendezvous_message::Union::TestNatRequest(req)) => {
            let cu = if state.config().serial > req.serial {
                Some(ConfigUpdate {
                    serial: state.config().serial,
                    rendezvous_servers: state.config().rendezvous_servers.clone(),
                })
            } else {
                None
            };
            let reply = RendezvousMessage {
                union: Some(rendezvous_message::Union::TestNatResponse(
                    TestNatResponse {
                        port: i32::from(remote_addr.port()),
                        cu,
                    },
                )),
            };
            let _ = send_message_bounded(&mut framed, &reply, &shutdown).await?;
        }
        Some(rendezvous_message::Union::OnlineRequest(req)) => {
            let states = build_online_bitmap_verified(&state, &req.peers).await;
            let reply = RendezvousMessage {
                union: Some(rendezvous_message::Union::OnlineResponse(OnlineResponse {
                    states,
                })),
            };
            let _ = send_message_bounded(&mut framed, &reply, &shutdown).await?;
        }
        _ => {
            debug!(%remote_addr, "ignoring unexpected message on :21115");
        }
    }

    Ok(())
}

/// Encodes online presence as a packed MSB-first bitset matching upstream `hbbs`,
/// verifying each online hub entry against the authoritative `PeerStore` binding (#1/#3)
/// while always returning the full `peers.len().div_ceil(8)` bitmap (R2-P1-02) and capping
/// distinct DB lookups at `MAX_ONLINE_REQUEST_PEERS` (2048) (P1-07).
pub async fn build_online_bitmap_verified<P: PeerStore, A: AdmissionHook>(
    state: &SignalState<P, A>,
    peers: &[String],
) -> Bytes {
    let mut states = BytesMut::zeroed(peers.len().div_ceil(8));
    let ttl = state.config().presence_ttl;
    let mut cache: std::collections::HashMap<&str, bool> =
        std::collections::HashMap::with_capacity(peers.len().min(256));
    let mut db_lookups = 0usize;
    for (idx, peer_id) in peers.iter().enumerate() {
        let online = if let Some(&cached) = cache.get(peer_id.as_str()) {
            cached
        } else if !state.hub().is_peer_online(peer_id, ttl) {
            cache.insert(peer_id.as_str(), false);
            false
        } else if db_lookups < MAX_ONLINE_REQUEST_PEERS {
            db_lookups += 1;
            let res = state.is_peer_online_verified(peer_id).await;
            cache.insert(peer_id.as_str(), res);
            res
        } else {
            false
        };
        if online {
            let byte_idx = idx / 8;
            let bit_idx = 7 - (idx % 8);
            states[byte_idx] |= 0x01 << bit_idx;
        }
    }
    states.freeze()
}

/// Encodes online presence as a packed MSB-first bitset matching upstream `hbbs`.
#[must_use]
pub fn build_online_bitmap<P: PeerStore, A: AdmissionHook>(
    state: &SignalState<P, A>,
    peers: &[String],
) -> Bytes {
    let mut states = BytesMut::zeroed(peers.len().div_ceil(8));
    let ttl = state.config().presence_ttl;
    for (idx, peer_id) in peers.iter().enumerate() {
        if state.hub().is_peer_online(peer_id, ttl) {
            let byte_idx = idx / 8;
            let bit_idx = 7 - (idx % 8);
            states[byte_idx] |= 0x01 << bit_idx;
        }
    }
    states.freeze()
}
