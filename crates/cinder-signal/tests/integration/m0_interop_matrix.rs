use bytes::Bytes;
use cinder_core::{
    AllowAllHook, InMemoryPeerStore, RelayConfig, RuntimeHub, ServerKeys, SignalConfig,
};
use cinder_proto::crypto::client_respond_key_exchange;
use cinder_proto::pb::{
    ConnType, IceCandidate, NatType, OnlineRequest, PunchHoleRequest, PunchHoleSent, RegisterPeer,
    RegisterPk, RelayResponse, RendezvousMessage, RequestRelay, TestNatRequest,
    register_pk_response, relay_response, rendezvous_message,
};
use cinder_proto::{AddrMangle, FramedStream, verify_id_pk};
use cinder_relay::RelayState;
use cinder_signal::{SignalState, handle_nat_online_stream, handle_tcp_signal_stream};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Stream wrapper limiting every read/write to `max_chunk` bytes to guarantee
/// zero single-read framing assumptions across signaling handlers.
struct FragmentedDuplex<S> {
    inner: S,
    max_chunk: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentedDuplex<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let limit = buf.remaining().min(self.max_chunk);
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

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedDuplex<S> {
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

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Mirrors official RustDesk `common::get_next_nonkeyexchange_msg`.
async fn get_next_non_kx_msg<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut FramedStream<S>,
) -> Option<RendezvousMessage> {
    for _ in 0..2 {
        if let Some(Ok(msg)) = stream.recv_message().await {
            if matches!(msg.union, Some(rendezvous_message::Union::KeyExchange(_))) {
                continue;
            }
            return Some(msg);
        }
        break;
    }
    None
}

/// Mirrors official RustDesk `common::secure_tcp_required` for version `client_max_ver` (0=1.4.1, 1=1.5.0).
async fn client_secure_tcp_required<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut FramedStream<S>,
    keys: &ServerKeys,
    client_max_ver: u32,
) -> Result<u32, String> {
    let msg = tokio::time::timeout(Duration::from_millis(400), stream.recv_message())
        .await
        .map_err(|_| "timeout waiting for KeyExchange".to_owned())?
        .ok_or_else(|| "eof waiting for KeyExchange".to_owned())?
        .map_err(|e| e.to_string())?;
    let Some(rendezvous_message::Union::KeyExchange(server_kx)) = msg.union else {
        return Err("server did not send KeyExchange".to_owned());
    };
    let (reply, enc, picked) =
        client_respond_key_exchange(&server_kx, &keys.verifying_key(), client_max_ver)
            .map_err(|e| e.to_string())?;
    stream
        .send_message(&reply)
        .await
        .map_err(|e| e.to_string())?;
    stream.set_encrypt(enc);
    Ok(picked)
}

struct TestHarness {
    keys: ServerKeys,
    hub: Arc<RuntimeHub>,
    signal: Arc<SignalState<InMemoryPeerStore, AllowAllHook>>,
    udp_rx: mpsc::Receiver<(RendezvousMessage, SocketAddr)>,
    relay: Arc<RelayState>,
    shutdown: CancellationToken,
}

impl TestHarness {
    fn new(arrival_grace: Duration) -> Self {
        let keys = ServerKeys::generate();
        let hub = Arc::new(RuntimeHub::new());
        let peer_store = Arc::new(InMemoryPeerStore::new());
        let admission = Arc::new(AllowAllHook);
        let signal_cfg = SignalConfig {
            relay_servers: vec!["relay.test:21117".to_owned()],
            tcp_idle_timeout: Duration::from_secs(5),
            ..SignalConfig::default()
        };
        let (signal, udp_rx) = SignalState::new(
            signal_cfg,
            keys.clone(),
            Arc::clone(&hub),
            peer_store,
            admission,
        );
        let relay_cfg = RelayConfig {
            arrival_grace,
            pair_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let relay = Arc::new(RelayState::new(relay_cfg, keys.clone(), Arc::clone(&hub)));
        Self {
            keys,
            hub,
            signal: Arc::new(signal),
            udp_rx,
            relay,
            shutdown: CancellationToken::new(),
        }
    }

    async fn register_udp_peer(&self, peer_id: &str, addr: SocketAddr, pk: [u8; 32]) {
        let replies = self
            .signal
            .handle_register_peer(
                RegisterPeer {
                    id: peer_id.to_owned(),
                    serial: 0,
                },
                addr,
            )
            .await;
        assert_eq!(replies.len(), 1);
        assert!(matches!(
            replies[0].union,
            Some(rendezvous_message::Union::RegisterPeerResponse(ref r)) if r.request_pk
        ));

        let (resp, _) = self
            .signal
            .handle_register_pk(
                RegisterPk {
                    id: peer_id.to_owned(),
                    uuid: Bytes::from_static(b"hw-uuid-peer-001"),
                    pk: Bytes::copy_from_slice(&pk),
                    old_id: String::new(),
                    no_register_device: false,
                },
                addr,
                false,
            )
            .await;
        assert_eq!(resp.result, register_pk_response::Result::Ok as i32);
    }

    fn connect_signal_tcp(&self, remote_addr: SocketAddr) -> FramedStream<tokio::io::DuplexStream> {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let st = Arc::clone(&self.signal);
        let cancel = self.shutdown.clone();
        tokio::spawn(async move {
            let _ = handle_tcp_signal_stream(
                st,
                FragmentedDuplex {
                    inner: server_io,
                    max_chunk: 5,
                },
                remote_addr,
                cancel,
            )
            .await;
        });
        FramedStream::new(client_io, 1024 * 1024)
    }

    fn connect_relay(&self, remote_addr: SocketAddr) -> FramedStream<tokio::io::DuplexStream> {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let relay = Arc::clone(&self.relay);
        let cancel = self.shutdown.clone();
        tokio::spawn(async move {
            let _ = relay
                .handle_stream(
                    FragmentedDuplex {
                        inner: server_io,
                        max_chunk: 7,
                    },
                    remote_addr,
                    cancel,
                )
                .await;
        });
        FramedStream::new(client_io, 64 * 1024)
    }
}

#[tokio::test]
async fn port_21115_nat_test_and_online_request_bitmap_fragmented() {
    let h = TestHarness::new(Duration::from_millis(300));
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 21116));
    h.register_udp_peer("200000001", host_addr, [0x11; 32])
        .await;
    h.register_udp_peer("200000003", host_addr, [0x33; 32])
        .await;

    // 1. TestNatRequest over fragmented 1-byte stream
    let (client_io, server_io) = tokio::io::duplex(4096);
    let caller = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 43210));
    let st = Arc::clone(&h.signal);
    let cancel = h.shutdown.clone();
    tokio::spawn(async move {
        handle_nat_online_stream(
            st,
            FragmentedDuplex {
                inner: server_io,
                max_chunk: 1,
            },
            caller,
            cancel,
        )
        .await
        .unwrap();
    });
    let mut c = FramedStream::new(client_io, 1024 * 1024);
    c.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::TestNatRequest(TestNatRequest {
            serial: 0,
        })),
    })
    .await
    .unwrap();
    let reply = c.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::TestNatResponse(tnr)) = reply.union else {
        panic!("expected TestNatResponse");
    };
    assert_eq!(tnr.port, 43210);

    // 2. OnlineRequest checking mix of online (0, 2) and offline (1, 3) peers
    let (client_io, server_io) = tokio::io::duplex(4096);
    let st = Arc::clone(&h.signal);
    let cancel = h.shutdown.clone();
    tokio::spawn(async move {
        handle_nat_online_stream(
            st,
            FragmentedDuplex {
                inner: server_io,
                max_chunk: 2,
            },
            caller,
            cancel,
        )
        .await
        .unwrap();
    });
    let mut c = FramedStream::new(client_io, 1024 * 1024);
    c.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::OnlineRequest(OnlineRequest {
            id: "100000001".to_owned(),
            peers: vec![
                "200000001".to_owned(),
                "200000002".to_owned(),
                "200000003".to_owned(),
                "200000004".to_owned(),
            ],
        })),
    })
    .await
    .unwrap();
    let reply = c.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::OnlineResponse(or)) = reply.union else {
        panic!("expected OnlineResponse");
    };
    // Bits: idx 0 = 1 (0x80), idx 1 = 0, idx 2 = 1 (0x20), idx 3 = 0 => 0b1010_0000 = 0xA0
    assert_eq!(or.states.as_ref(), &[0xA0]);
}

#[tokio::test]
async fn signed_in_key_exchange_1_4_1_v0_and_1_5_0_v1_and_p2p_punch() {
    let mut h = TestHarness::new(Duration::from_millis(300));
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40000));
    let host_pk = [0x77u8; 32];
    h.register_udp_peer("200000001", host_addr, host_pk).await;

    for (version_label, client_max_ver, port) in
        [("1.4.1", 0u32, 51001u16), ("1.5.0", 1u32, 51002u16)]
    {
        let controller_addr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), port));
        let mut ctrl = h.connect_signal_tcp(controller_addr);
        let picked = client_secure_tcp_required(&mut ctrl, &h.keys, client_max_ver)
            .await
            .unwrap();
        assert_eq!(
            picked, client_max_ver,
            "negotiated kx version for {version_label}"
        );
        assert!(ctrl.is_secured());

        ctrl.send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: "200000001".to_owned(),
                    nat_type: NatType::Asymmetric as i32,
                    licence_key: h.keys.public_key_base64().to_owned(),
                    conn_type: ConnType::DefaultConn as i32,
                    token: "signed-in-token".to_owned(),
                    version: version_label.to_owned(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();

        let (to_host, dest) = tokio::time::timeout(Duration::from_secs(1), h.udp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dest, host_addr);
        let Some(rendezvous_message::Union::PunchHole(ph)) = to_host.union else {
            panic!("expected PunchHole to host");
        };
        assert_eq!(AddrMangle::decode(&ph.socket_addr), controller_addr);

        // Host replies with PunchHoleSent over UDP
        h.signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: ph.socket_addr,
                    id: "200000001".to_owned(),
                    relay_server: ph.relay_server,
                    nat_type: NatType::Asymmetric as i32,
                    version: version_label.to_owned(),
                    ..Default::default()
                },
                host_addr,
                true,
            )
            .await;

        let resp = ctrl.recv_message().await.unwrap().unwrap();
        let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = resp.union else {
            panic!("expected encrypted PunchHoleResponse for {version_label}");
        };
        assert!(phr.is_udp);
        assert_eq!(AddrMangle::decode(&phr.socket_addr), host_addr);
        let verified = verify_id_pk(&phr.pk, &h.keys.verifying_key()).unwrap();
        assert_eq!(verified.id, "200000001");
        assert_eq!(verified.pk.as_ref(), &host_pk);
    }
}

#[tokio::test]
async fn anonymous_1_5_0_with_webrtc_offer_and_bidirectional_ice_trickle() {
    let mut h = TestHarness::new(Duration::from_millis(300));
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40000));
    let host_pk = [0x55u8; 32];
    h.register_udp_peer("200000001", host_addr, host_pk).await;

    // Anonymous controller (empty token!) carrying a WebRTC offer MUST complete v1 KeyExchange.
    let controller_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 52001));
    let mut ctrl = h.connect_signal_tcp(controller_addr);
    let picked = client_secure_tcp_required(&mut ctrl, &h.keys, 1)
        .await
        .unwrap();
    assert_eq!(picked, 1);

    let offer_sdp = "webrtc://offer-payload-with-ice-ufrag-123".to_owned();
    ctrl.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: "200000001".to_owned(),
                nat_type: NatType::Asymmetric as i32,
                licence_key: h.keys.public_key_base64().to_owned(),
                token: String::new(), // Anonymous!
                version: "1.5.0".to_owned(),
                webrtc_sdp_offer: offer_sdp.clone(),
                ..Default::default()
            },
        )),
    })
    .await
    .unwrap();

    // Host receives PunchHole carrying the WebRTC offer
    let (to_host, _) = tokio::time::timeout(Duration::from_secs(1), h.udp_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let Some(rendezvous_message::Union::PunchHole(ph)) = to_host.union else {
        panic!("expected PunchHole with WebRTC offer");
    };
    assert_eq!(ph.webrtc_sdp_offer, offer_sdp);

    // Host sends PunchHoleSent with WebRTC answer over its own encrypted :21116 TCP connection
    let host_tcp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40100));
    let mut host_ans_conn = h.connect_signal_tcp(host_tcp_addr);
    client_secure_tcp_required(&mut host_ans_conn, &h.keys, 1)
        .await
        .unwrap();
    let answer_sdp = "webrtc://answer-payload-with-dtls-fp-456".to_owned();
    host_ans_conn
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleSent(PunchHoleSent {
                socket_addr: ph.socket_addr.clone(),
                id: "200000001".to_owned(),
                relay_server: ph.relay_server,
                nat_type: NatType::Asymmetric as i32,
                version: "1.5.0".to_owned(),
                webrtc_sdp_answer: answer_sdp.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();

    // Controller receives encrypted PunchHoleResponse with WebRTC answer
    let resp = ctrl.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = resp.union else {
        panic!("expected PunchHoleResponse");
    };
    assert_eq!(phr.webrtc_sdp_answer, answer_sdp);
    assert!(!phr.is_udp);

    // Controller keeps its SAME :21116 TCP socket open and trickles ICE candidate -> Host
    ctrl.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
            id: "200000001".to_owned(),
            socket_addr: Bytes::new(),
            session_key: "sess-webrtc-1".to_owned(),
            candidate: "candidate:ctrl-srflx-1".to_owned(),
        })),
    })
    .await
    .unwrap();
    let (ice_to_host, dest) = tokio::time::timeout(Duration::from_secs(1), h.udp_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dest, host_addr);
    let Some(rendezvous_message::Union::IceCandidate(ice)) = ice_to_host.union else {
        panic!("expected IceCandidate to host");
    };
    assert_eq!(ice.session_key, "sess-webrtc-1");
    assert_eq!(ice.candidate, "candidate:ctrl-srflx-1");

    // Host opens a dedicated encrypted :21116 TCP connection and trickles multiple ICE candidates -> Controller
    let host_ice_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40101));
    let mut host_ice_conn = h.connect_signal_tcp(host_ice_addr);
    client_secure_tcp_required(&mut host_ice_conn, &h.keys, 1)
        .await
        .unwrap();
    for cand in ["candidate:host-host-1", "candidate:host-srflx-2"] {
        host_ice_conn
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: String::new(),
                    socket_addr: ph.socket_addr.clone(),
                    session_key: "sess-webrtc-1".to_owned(),
                    candidate: cand.to_owned(),
                })),
            })
            .await
            .unwrap();
        let ice_to_ctrl = tokio::time::timeout(Duration::from_secs(1), ctrl.recv_message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Some(rendezvous_message::Union::IceCandidate(rx_ice)) = ice_to_ctrl.union else {
            panic!("expected IceCandidate to controller");
        };
        assert_eq!(rx_ice.candidate, cand);
    }
}

#[tokio::test]
async fn anonymous_without_offer_and_offer_kx_failure_fallback() {
    let mut h = TestHarness::new(Duration::from_millis(300));
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40000));
    h.register_udp_peer("200000001", host_addr, [0x44; 32])
        .await;

    // 1. Anonymous WITHOUT offer: skips KeyExchange completely, sends plaintext PunchHoleRequest,
    //    and uses get_next_nonkeyexchange_msg to skip server's leading KeyExchange frame.
    let ctrl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 53001));
    let mut ctrl = h.connect_signal_tcp(ctrl_addr);
    ctrl.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: "200000001".to_owned(),
                nat_type: NatType::Asymmetric as i32,
                licence_key: h.keys.public_key_base64().to_owned(),
                token: String::new(),
                version: "1.5.0".to_owned(),
                webrtc_sdp_offer: String::new(),
                ..Default::default()
            },
        )),
    })
    .await
    .unwrap();

    let (to_host, _) = h.udp_rx.recv().await.unwrap();
    let Some(rendezvous_message::Union::PunchHole(ph)) = to_host.union else {
        panic!("expected PunchHole");
    };
    h.signal
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: ph.socket_addr,
                id: "200000001".to_owned(),
                nat_type: NatType::Asymmetric as i32,
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
            true,
        )
        .await;

    let msg = get_next_non_kx_msg(&mut ctrl).await.unwrap();
    assert!(matches!(
        msg.union,
        Some(rendezvous_message::Union::PunchHoleResponse(_))
    ));

    // 2. Offer KeyExchange-failure fallback: simulate pre-KX server -> secure_tcp_required fails ->
    //    client drops offer, opens a fresh socket, and completes non-offer PunchHoleRequest!
    h.signal.set_send_key_exchange(false);
    let offer_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 53002));
    let mut offer_ctrl = h.connect_signal_tcp(offer_addr);
    assert!(
        client_secure_tcp_required(&mut offer_ctrl, &h.keys, 1)
            .await
            .is_err()
    );
    drop(offer_ctrl);

    // Re-open fresh socket without WebRTC offer
    let fallback_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 53003));
    let mut fallback_ctrl = h.connect_signal_tcp(fallback_addr);
    fallback_ctrl
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: "200000001".to_owned(),
                    nat_type: NatType::Asymmetric as i32,
                    licence_key: h.keys.public_key_base64().to_owned(),
                    version: "1.5.0".to_owned(),
                    webrtc_sdp_offer: String::new(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let (to_host_fb, _) = h.udp_rx.recv().await.unwrap();
    let Some(rendezvous_message::Union::PunchHole(ph_fb)) = to_host_fb.union else {
        panic!("expected fallback PunchHole");
    };
    assert!(ph_fb.webrtc_sdp_offer.is_empty());
    assert_eq!(AddrMangle::decode(&ph_fb.socket_addr), fallback_addr);
}

#[tokio::test]
async fn controller_initiated_relay_and_dual_anonymous_same_nat_interleaved_with_timeout_retry() {
    let mut h = TestHarness::new(Duration::from_millis(250));
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40000));
    let host_pk = [0x88u8; 32];
    h.register_udp_peer("200000001", host_addr, host_pk).await;

    // Two concurrent anonymous controllers behind the EXACT SAME NAT IP (198.51.100.10),
    // distinguished only by ephemeral port (50001 vs 50002), both targeting peer "200000001".
    let nat_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let ctrl1_addr = SocketAddr::new(nat_ip, 50001);
    let ctrl2_addr = SocketAddr::new(nat_ip, 50002);

    let mut ctrl1 = h.connect_signal_tcp(ctrl1_addr);
    let mut ctrl2 = h.connect_signal_tcp(ctrl2_addr);

    for ctrl in [&mut ctrl1, &mut ctrl2] {
        ctrl.send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: "200000001".to_owned(),
                    nat_type: NatType::Symmetric as i32,
                    licence_key: h.keys.public_key_base64().to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    }

    // Host receives two distinct PunchHole messages carrying distinct mangled SocketAddrs.
    let (msg_a, _) = h.udp_rx.recv().await.unwrap();
    let (msg_b, _) = h.udp_rx.recv().await.unwrap();
    let ph_list = [msg_a, msg_b]
        .into_iter()
        .map(|m| match m.union {
            Some(rendezvous_message::Union::PunchHole(ph)) => ph,
            other => panic!("expected PunchHole, got {other:?}"),
        })
        .collect::<Vec<_>>();

    let ph1 = ph_list
        .iter()
        .find(|p| AddrMangle::decode(&p.socket_addr) == ctrl1_addr)
        .expect("PunchHole for ctrl1");
    let ph2 = ph_list
        .iter()
        .find(|p| AddrMangle::decode(&p.socket_addr) == ctrl2_addr)
        .expect("PunchHole for ctrl2");

    // INTERLEAVING 1: For ctrl2 (host-initiated RelayResponse), the host's :21117 relay socket
    // arrives BEFORE the host's :21116 RelayResponse (absorbed by arrival_grace Notify!).
    let uuid2 = "uuid-host-relay-ctrl2".to_owned();
    let mut host_relay2 = h.connect_relay(SocketAddr::new(host_addr.ip(), 61002));
    host_relay2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "200000001".to_owned(),
                uuid: uuid2.clone(),
                licence_key: h.keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();

    // Wait 40ms so host_relay2 is genuinely blocked inside claim_relay_ticket_with_grace(),
    // THEN send RelayResponse for ctrl1 FIRST, then RelayResponse for ctrl2 SECOND.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let uuid1 = "uuid-host-relay-ctrl1".to_owned();
    h.signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: ph1.socket_addr.clone(),
                uuid: uuid1.clone(),
                relay_server: "relay.test:21117".to_owned(),
                union: Some(relay_response::Union::Id("200000001".to_owned())),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
        )
        .await;

    h.signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: ph2.socket_addr.clone(),
                uuid: uuid2.clone(),
                relay_server: "relay.test:21117".to_owned(),
                union: Some(relay_response::Union::Id("200000001".to_owned())),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
        )
        .await;

    // Both controllers receive their own RelayResponse with verified signed IdPk
    let rr1 = match get_next_non_kx_msg(&mut ctrl1).await.unwrap().union {
        Some(rendezvous_message::Union::RelayResponse(r)) => r,
        other => panic!("expected RelayResponse for ctrl1, got {other:?}"),
    };
    let rr2 = match get_next_non_kx_msg(&mut ctrl2).await.unwrap().union {
        Some(rendezvous_message::Union::RelayResponse(r)) => r,
        other => panic!("expected RelayResponse for ctrl2, got {other:?}"),
    };
    assert_eq!(rr1.uuid, uuid1);
    assert_eq!(rr2.uuid, uuid2);
    for rr in [&rr1, &rr2] {
        let Some(relay_response::Union::Pk(signed_pk)) = &rr.union else {
            panic!("expected signed pk in RelayResponse");
        };
        let verified = verify_id_pk(signed_pk, &h.keys.verifying_key()).unwrap();
        assert_eq!(verified.id, "200000001");
        assert_eq!(verified.pk.as_ref(), &host_pk);
    }

    // Complete relay pairing for BOTH concurrent sessions
    let mut ctrl1_relay = h.connect_relay(SocketAddr::new(nat_ip, 55001));
    let mut host_relay1 = h.connect_relay(SocketAddr::new(host_addr.ip(), 61001));
    let mut ctrl2_relay = h.connect_relay(SocketAddr::new(nat_ip, 55002));

    for (stream, uuid) in [
        (&mut ctrl1_relay, &uuid1),
        (&mut host_relay1, &uuid1),
        (&mut ctrl2_relay, &uuid2),
    ] {
        stream
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    // Official controllers pass target ID here; server must NOT treat as source_peer_id
                    id: "200000001".to_owned(),
                    uuid: uuid.clone(),
                    licence_key: h.keys.public_key_base64().to_owned(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
    }

    let (mut c1_raw, _) = ctrl1_relay.into_raw_parts();
    let (mut h1_raw, _) = host_relay1.into_raw_parts();
    let (mut c2_raw, _) = ctrl2_relay.into_raw_parts();
    let (mut h2_raw, _) = host_relay2.into_raw_parts();

    c1_raw.write_all(b"payload-for-session-1").await.unwrap();
    c2_raw.write_all(b"payload-for-session-2").await.unwrap();

    let mut got1 = [0u8; 21];
    let mut got2 = [0u8; 21];
    h1_raw.read_exact(&mut got1).await.unwrap();
    h2_raw.read_exact(&mut got2).await.unwrap();
    assert_eq!(&got1, b"payload-for-session-1");
    assert_eq!(&got2, b"payload-for-session-2");

    drop((c1_raw, h1_raw, c2_raw, h2_raw));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let completed = h.hub.completed_sessions();
    assert_eq!(completed.len(), 2);
    let s1 = completed.iter().find(|s| s.relay_uuid == uuid1).unwrap();
    let s2 = completed.iter().find(|s| s.relay_uuid == uuid2).unwrap();
    assert_ne!(s1.attempt_id, s2.attempt_id);
    assert_eq!(s1.source_remote_addr, ctrl1_addr);
    assert_eq!(s2.source_remote_addr, ctrl2_addr);
    assert_eq!(s1.source_peer_id, None);
    assert_eq!(s2.source_peer_id, None);
    assert_eq!(s1.target_peer_id, "200000001");
    assert_eq!(s2.target_peer_id, "200000001");

    // OUT-OF-WINDOW TIMEOUT + CONTROLLER-INITIATED RELAY RETRY:
    // 1. A :21117 leg arrives for `uuid-expired` with NO ticket minted within 250ms -> rejected.
    let (bad_client, bad_server) = tokio::io::duplex(1024);
    let mut bad_framed = FramedStream::new(bad_client, 64 * 1024);
    bad_framed
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "200000001".to_owned(),
                uuid: "uuid-out-of-window".to_owned(),
                licence_key: h.keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let err = h
        .relay
        .handle_stream(
            bad_server,
            SocketAddr::new(nat_ip, 55003),
            h.shutdown.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        cinder_relay::RelayError::UnauthorizedTicket(_)
    ));

    // 2. Controller retries via controller-initiated RequestRelay with fresh UUID -> succeeds!
    let retry_ctrl_addr = SocketAddr::new(nat_ip, 50003);
    let mut retry_ctrl = h.connect_signal_tcp(retry_ctrl_addr);
    let retry_uuid = "uuid-controller-retry-3".to_owned();
    retry_ctrl
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "200000001".to_owned(),
                uuid: retry_uuid.clone(),
                relay_server: "relay.test:21117".to_owned(),
                secure: true,
                // Note: official clients leave licence_key empty on :21116 RequestRelay!
                licence_key: String::new(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();

    let (fwd_req, _) = h.udp_rx.recv().await.unwrap();
    let Some(rendezvous_message::Union::RequestRelay(fwd_rf)) = fwd_req.union else {
        panic!("expected RequestRelay forwarded to host");
    };
    assert_eq!(fwd_rf.uuid, retry_uuid);

    // Host responds with initiate=false (empty uuid) RelayResponse
    h.signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: fwd_rf.socket_addr,
                uuid: String::new(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    let retry_rr = get_next_non_kx_msg(&mut retry_ctrl).await.unwrap();
    assert!(matches!(
        retry_rr.union,
        Some(rendezvous_message::Union::RelayResponse(_))
    ));

    // Both legs connect to :21117 with retry_uuid and pump data cleanly
    let mut c3 = h.connect_relay(SocketAddr::new(nat_ip, 55004));
    let mut h3 = h.connect_relay(SocketAddr::new(host_addr.ip(), 61004));
    for s in [&mut c3, &mut h3] {
        s.send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "200000001".to_owned(),
                uuid: retry_uuid.clone(),
                licence_key: h.keys.public_key_base64().to_owned(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    }
    let (mut c3_raw, _) = c3.into_raw_parts();
    let (mut h3_raw, _) = h3.into_raw_parts();
    c3_raw.write_all(b"retry-ok").await.unwrap();
    let mut got3 = [0u8; 8];
    h3_raw.read_exact(&mut got3).await.unwrap();
    assert_eq!(&got3, b"retry-ok");
    drop((c3_raw, h3_raw));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let completed = h.hub.completed_sessions();
    assert_eq!(completed.len(), 3);
    let s3 = completed
        .iter()
        .find(|s| s.relay_uuid == retry_uuid)
        .unwrap();
    assert_eq!(s3.source_remote_addr, retry_ctrl_addr);
    assert_eq!(s3.source_peer_id, None);
    assert_ne!(s3.attempt_id, s1.attempt_id);
    assert_ne!(s3.attempt_id, s2.attempt_id);
}
