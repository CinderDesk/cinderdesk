use bytes::Bytes;
use cinder_core::{AllowAllHook, InMemoryPeerStore, RuntimeHub, ServerKeys, SignalConfig};
use cinder_proto::FramedStream;
use cinder_proto::crypto::client_respond_key_exchange;
use cinder_proto::pb::{
    ControlPermissions, ControlledContext, PunchHoleRequest, RegisterPk, RegisterPkResponse,
    RendezvousMessage, RequestRelay, register_pk_response, rendezvous_message,
};
use cinder_signal::{SignalState, handle_tcp_signal_stream};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::duplex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type TestSignalState = Arc<SignalState<InMemoryPeerStore, AllowAllHook>>;
type UdpOutRx = mpsc::Receiver<(RendezvousMessage, SocketAddr)>;

fn test_state(cfg: SignalConfig) -> (TestSignalState, UdpOutRx) {
    let keys = ServerKeys::generate();
    let hub = Arc::new(RuntimeHub::new());
    let store = Arc::new(InMemoryPeerStore::new());
    let admission = Arc::new(AllowAllHook);
    let (state, udp_rx) = SignalState::new(cfg, keys, hub, store, admission);
    (Arc::new(state), udp_rx)
}

async fn open_secured_tcp_client(
    state: Arc<SignalState<InMemoryPeerStore, AllowAllHook>>,
    remote_addr: SocketAddr,
    shutdown: CancellationToken,
) -> (
    FramedStream<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<()>,
) {
    let (client_io, server_io) = duplex(64 * 1024);
    let server_vk = state.keys().verifying_key();
    let server_task = tokio::spawn(async move {
        let _ = handle_tcp_signal_stream(state, server_io, remote_addr, shutdown).await;
    });

    let mut client = FramedStream::new(client_io, 1024 * 1024);
    let kx_msg: RendezvousMessage = client.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::KeyExchange(server_kx)) = kx_msg.union else {
        panic!("expected server KeyExchange");
    };
    let (client_reply, encrypt, _) =
        client_respond_key_exchange(&server_kx, &server_vk, 1).unwrap();
    client.send_message(&client_reply).await.unwrap();
    client.set_encrypt(encrypt);
    (client, server_task)
}

#[tokio::test]
async fn f01_request_relay_strips_caller_token_and_permissions_over_udp_and_tcp() {
    let cfg = SignalConfig {
        require_key: false,
        relay_servers: vec!["relay.example.com:21117".to_owned()],
        ..SignalConfig::default()
    };
    let (state, mut udp_rx) = test_state(cfg);
    let shutdown = CancellationToken::new();

    // 1. Register UDP host
    let udp_host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 40001));
    let (resp, _) = state
        .handle_register_pk(
            RegisterPk {
                id: "host_udp_01".to_owned(),
                uuid: Bytes::from_static(b"udp-host-uuid"),
                pk: Bytes::from(vec![0x11; 32]),
                ..Default::default()
            },
            udp_host_addr,
            false,
        )
        .await;
    assert_eq!(resp.result, register_pk_response::Result::Ok as i32);

    // 2. Register TCP host
    let tcp_host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 40002));
    let (mut tcp_host, tcp_task) =
        open_secured_tcp_client(Arc::clone(&state), tcp_host_addr, shutdown.clone()).await;
    tcp_host
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: "host_tcp_02".to_owned(),
                uuid: Bytes::from_static(b"tcp-host-uuid"),
                pk: Bytes::from(vec![0x22; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let reg_reply: RendezvousMessage = tcp_host.recv_message().await.unwrap().unwrap();
    assert!(matches!(
        reg_reply.union,
        Some(rendezvous_message::Union::RegisterPkResponse(
            RegisterPkResponse {
                result,
                keep_alive: 30,
            }
        )) if result == register_pk_response::Result::Ok as i32
    ));

    let caller_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 55), 55000));
    let build_forged_rf = |target: &str, uuid: &str| RequestRelay {
        id: target.to_owned(),
        uuid: uuid.to_owned(),
        licence_key: "secret-license".to_owned(),
        token: "TOP_SECRET_CLIENT_API_BEARER_TOKEN".to_owned(),
        control_permissions: Some(ControlPermissions::default()),
        controlled_context: Some(ControlledContext::default()),
        switch_code: "forged-switch".to_owned(),
        secure: true,
        ..Default::default()
    };

    // 3. Forward RequestRelay to UDP host -> verify credentials & permissions stripped
    let immediate = state
        .handle_request_relay(
            build_forged_rf("host_udp_01", "relay-uuid-udp"),
            caller_addr,
        )
        .await;
    assert!(immediate.is_none());
    let (udp_msg, dest) = udp_rx.recv().await.unwrap();
    assert_eq!(dest, udp_host_addr);
    let Some(rendezvous_message::Union::RequestRelay(fwd_udp)) = udp_msg.union else {
        panic!("expected RequestRelay on UDP");
    };
    assert_eq!(fwd_udp.uuid, "relay-uuid-udp");
    assert!(
        fwd_udp.token.is_empty(),
        "F01: caller token leaked over UDP!"
    );
    assert!(fwd_udp.licence_key.is_empty());
    assert!(fwd_udp.control_permissions.is_none());
    assert!(fwd_udp.controlled_context.is_none());
    assert!(fwd_udp.switch_code.is_empty());

    // 4. Forward RequestRelay to TCP host -> verify credentials & permissions stripped
    let immediate = state
        .handle_request_relay(
            build_forged_rf("host_tcp_02", "relay-uuid-tcp"),
            caller_addr,
        )
        .await;
    assert!(immediate.is_none());
    let tcp_msg: RendezvousMessage = tcp_host.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::RequestRelay(fwd_tcp)) = tcp_msg.union else {
        panic!("expected RequestRelay on TCP");
    };
    assert_eq!(fwd_tcp.uuid, "relay-uuid-tcp");
    assert!(
        fwd_tcp.token.is_empty(),
        "F01: caller token leaked over TCP!"
    );
    assert!(fwd_tcp.licence_key.is_empty());
    assert!(fwd_tcp.control_permissions.is_none());
    assert!(fwd_tcp.controlled_context.is_none());
    assert!(fwd_tcp.switch_code.is_empty());

    shutdown.cancel();
    let _ = tcp_task.await;
}

#[tokio::test]
async fn f04_tcp_only_host_receives_server_heartbeats_stays_online_and_old_drop_preserves_new() {
    let cfg = SignalConfig {
        require_key: false,
        presence_ttl: Duration::from_millis(220),
        tcp_idle_timeout: Duration::from_millis(200),
        tcp_keep_alive_secs: 30,
        ..SignalConfig::default()
    };
    let (state, _udp_rx) = test_state(cfg);
    let shutdown = CancellationToken::new();

    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 30), 40010));
    let (mut host, task1) =
        open_secured_tcp_client(Arc::clone(&state), host_addr, shutdown.clone()).await;

    host.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
            id: "tcp_only_host".to_owned(),
            uuid: Bytes::from_static(b"tcp-only-uuid"),
            pk: Bytes::from(vec![0x33; 32]),
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let reg: RendezvousMessage = host.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::RegisterPkResponse(r)) = reg.union else {
        panic!("expected RegisterPkResponse");
    };
    assert_eq!(r.keep_alive, 30, "F04: keep_alive must be in seconds");

    // Survive > 2x presence_ttl (500ms) solely by echoing server-initiated empty-frame heartbeats.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let mut heartbeats_seen = 0usize;
    while tokio::time::Instant::now() < deadline {
        let frame = tokio::time::timeout(Duration::from_millis(250), host.recv_frame())
            .await
            .expect("expected server heartbeat before timeout")
            .expect("stream open")
            .expect("valid frame");
        assert!(
            frame.is_empty(),
            "expected empty heartbeat frame from server"
        );
        heartbeats_seen += 1;
        host.send_heartbeat().await.unwrap();
    }
    assert!(
        heartbeats_seen >= 3,
        "expected multiple proactive server heartbeats"
    );
    assert!(
        state
            .hub()
            .is_peer_online("tcp_only_host", Duration::from_millis(220)),
        "F04: TCP-only host must stay online across >2x presence_ttl"
    );

    // Connect a second TCP session for the same peer_id, then close the old one -> must stay online!
    let host_addr2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 30), 40011));
    let (mut host2, task2) =
        open_secured_tcp_client(Arc::clone(&state), host_addr2, shutdown.clone()).await;
    host2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: "tcp_only_host".to_owned(),
                uuid: Bytes::from_static(b"tcp-only-uuid"),
                pk: Bytes::from(vec![0x33; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _: RendezvousMessage = host2.recv_message().await.unwrap().unwrap();

    drop(host);
    let _ = task1.await;
    assert!(
        state
            .hub()
            .is_peer_online("tcp_only_host", Duration::from_millis(220)),
        "F04: old TCP connection drop must NOT mark new connection offline"
    );

    // Dropping the active connection marks the peer offline cleanly.
    drop(host2);
    let _ = task2.await;
    assert!(
        !state
            .hub()
            .is_peer_online("tcp_only_host", Duration::from_millis(220)),
        "F04: active TCP connection drop must mark peer offline"
    );

    shutdown.cancel();
}

#[tokio::test]
async fn f08_always_use_relay_strips_webrtc_sdp_offer() {
    let cfg = SignalConfig {
        require_key: false,
        always_use_relay: true,
        relay_servers: vec!["relay.example.com:21117".to_owned()],
        ..SignalConfig::default()
    };
    let (state, mut udp_rx) = test_state(cfg);

    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 40), 40020));
    let (reg_resp, _) = state
        .handle_register_pk(
            RegisterPk {
                id: "host_webrtc".to_owned(),
                uuid: Bytes::from_static(b"w-uuid"),
                pk: Bytes::from(vec![0x44; 32]),
                old_id: String::new(),
                no_register_device: false,
            },
            host_addr,
            false,
        )
        .await;
    assert_eq!(reg_resp.result, register_pk_response::Result::Ok as i32);

    let caller_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 40), 50020));
    let immediate = state
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: "host_webrtc".to_owned(),
                webrtc_sdp_offer: "v=0\r\no=- 123 2 IN IP4 127.0.0.1\r\n".to_owned(),
                ..Default::default()
            },
            caller_addr,
            false,
        )
        .await;
    assert!(immediate.is_none());

    let (msg, _) = udp_rx.recv().await.unwrap();
    let Some(rendezvous_message::Union::PunchHole(ph)) = msg.union else {
        panic!("expected PunchHole when always_use_relay is true");
    };
    assert!(ph.force_relay);
    assert!(
        ph.webrtc_sdp_offer.is_empty(),
        "F08: server always_use_relay must strip webrtc_sdp_offer to block P2P WebRTC bypass"
    );
}

#[tokio::test]
async fn f10_duplicate_active_relay_uuid_is_rejected_and_does_not_reset_quota() {
    let cfg = SignalConfig {
        require_key: false,
        relay_servers: vec!["relay.example.com:21117".to_owned()],
        ..SignalConfig::default()
    };
    let (state, _udp_rx) = test_state(cfg);

    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 50), 40030));
    let (reg_resp, _) = state
        .handle_register_pk(
            RegisterPk {
                id: "host_dup".to_owned(),
                uuid: Bytes::from_static(b"dup-uuid"),
                pk: Bytes::from(vec![0x55; 32]),
                old_id: String::new(),
                no_register_device: false,
            },
            host_addr,
            false,
        )
        .await;
    assert_eq!(reg_resp.result, register_pk_response::Result::Ok as i32);
    let caller_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 60), 55030));

    // Attempt 1 mints ticket and claims 1 leg
    let r1 = state
        .handle_request_relay(
            RequestRelay {
                id: "host_dup".to_owned(),
                uuid: "shared-uuid-f10".to_owned(),
                ..Default::default()
            },
            caller_addr,
        )
        .await;
    assert!(r1.is_none());
    let t1 = state
        .hub()
        .try_claim_relay_ticket("shared-uuid-f10")
        .unwrap();

    // Attempt 2 tries to reuse the exact same active relay_uuid -> MUST be rejected!
    let r2 = state
        .handle_request_relay(
            RequestRelay {
                id: "host_dup".to_owned(),
                uuid: "shared-uuid-f10".to_owned(),
                ..Default::default()
            },
            caller_addr,
        )
        .await;
    let Some(rendezvous_message::Union::RelayResponse(rr)) = r2.and_then(|m| m.union) else {
        panic!("F10: expected RelayResponse rejection on duplicate active relay_uuid");
    };
    assert!(!rr.refuse_reason.is_empty());

    // Original ticket still has only 1 leg left (2nd claim succeeds, 3rd claim fails)
    let t2 = state
        .hub()
        .try_claim_relay_ticket("shared-uuid-f10")
        .unwrap();
    assert_eq!(t1.attempt_id, t2.attempt_id);
    assert!(
        state
            .hub()
            .try_claim_relay_ticket("shared-uuid-f10")
            .is_none(),
        "F10: duplicate RequestRelay must never restore claimed_legs quota"
    );
}

#[tokio::test]
async fn p0_01_untrusted_relay_server_is_sanitized_on_all_signaling_paths() {
    use cinder_proto::AddrMangle;
    use cinder_proto::pb::{LocalAddr, PunchHoleSent, RelayResponse, relay_response};

    // Case 1: configured allowlist -> untrusted SSRF / evil relay rewritten to allowlisted server;
    // allowlisted value preserved.
    let cfg = SignalConfig {
        require_key: false,
        relay_servers: vec!["relay.trusted.test:21117".to_owned()],
        ..SignalConfig::default()
    };
    let (state, mut udp_rx) = test_state(cfg);
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 71), 41001));
    let caller_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 71), 51001));

    let (reg, _) = state
        .handle_register_pk(
            RegisterPk {
                id: "host_p0_01".to_owned(),
                uuid: Bytes::from_static(b"p0-01-uuid"),
                pk: Bytes::from(vec![0x33; 32]),
                ..Default::default()
            },
            host_addr,
            false,
        )
        .await;
    assert_eq!(reg.result, register_pk_response::Result::Ok as i32);

    // RequestRelay with attacker relay_server must be rewritten
    assert!(
        state
            .handle_request_relay(
                RequestRelay {
                    id: "host_p0_01".to_owned(),
                    uuid: "p0-01-relay-uuid".to_owned(),
                    relay_server: "169.254.169.254:80".to_owned(),
                    ..Default::default()
                },
                caller_addr,
            )
            .await
            .is_none()
    );
    let (to_host, _) = udp_rx.recv().await.expect("RequestRelay forwarded to host");
    let Some(rendezvous_message::Union::RequestRelay(out_rf)) = to_host.union else {
        panic!("expected RequestRelay");
    };
    assert_eq!(out_rf.relay_server, "relay.trusted.test:21117");

    // RelayResponse with evil relay_server must be rewritten
    state
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(caller_addr)),
                uuid: "p0-01-relay-uuid".to_owned(),
                relay_server: "evil.example:21117".to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id("host_p0_01".to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    let (to_ctl, _) = udp_rx.recv().await.expect("RelayResponse forwarded");
    let Some(rendezvous_message::Union::RelayResponse(out_rr)) = to_ctl.union else {
        panic!("expected RelayResponse");
    };
    assert_eq!(out_rr.relay_server, "relay.trusted.test:21117");

    // PunchHole -> PunchHoleSent & LocalAddr with evil relay_server must be rewritten
    assert!(
        state
            .handle_punch_hole_request(
                PunchHoleRequest {
                    id: "host_p0_01".to_owned(),
                    ..Default::default()
                },
                caller_addr,
                true,
            )
            .await
            .is_none()
    );
    let _ = udp_rx.recv().await.expect("PunchHole forwarded");

    state
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(caller_addr)),
                id: "host_p0_01".to_owned(),
                relay_server: "127.0.0.1:6379".to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
            true,
        )
        .await;
    let (to_ctl_ph, _) = udp_rx.recv().await.expect("PunchHoleResponse forwarded");
    let Some(rendezvous_message::Union::PunchHoleResponse(out_phr)) = to_ctl_ph.union else {
        panic!("expected PunchHoleResponse");
    };
    assert_eq!(out_phr.relay_server, "relay.trusted.test:21117");

    state
        .handle_local_addr_from(
            LocalAddr {
                socket_addr: Bytes::from(AddrMangle::encode(caller_addr)),
                id: "host_p0_01".to_owned(),
                relay_server: "evil.local:21117".to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            Some(host_addr),
            true,
        )
        .await;
    let (to_ctl_la, _) = udp_rx.recv().await.expect("LocalAddr response forwarded");
    let Some(rendezvous_message::Union::PunchHoleResponse(out_la)) = to_ctl_la.union else {
        panic!("expected PunchHoleResponse for LocalAddr");
    };
    assert_eq!(out_la.relay_server, "relay.trusted.test:21117");
    // R2-P0-01: Hostname case & default-port normalization on allowlist match
    assert_eq!(
        state.sanitize_relay_server("RELAY.TRUSTED.TEST"),
        "relay.trusted.test:21117"
    );

    // Case 2: empty relay_servers allowlist -> MUST strip any supplied relay_server to ""
    // when no server-owned local socket address is present, and derive `<local_ip>:<relay_port>`
    // when a concrete server-owned local socket address IS provided (R2-P0-01).
    let (empty_state, _) = test_state(SignalConfig {
        require_key: false,
        relay_servers: Vec::new(),
        relay_port: 21117,
        ..SignalConfig::default()
    });
    assert_eq!(empty_state.sanitize_relay_server("evil.example:21117"), "");
    assert_eq!(
        empty_state.sanitize_relay_server_with_local(
            "evil.example:21117",
            Some("192.168.10.5:21116".parse().unwrap())
        ),
        "192.168.10.5:21117"
    );
}

#[tokio::test]
async fn p0_02_stalled_tcp_peer_is_evicted_without_blocking_udp_loop() {
    use prost::Message as _;
    use tokio::net::UdpSocket;

    let (state, udp_rx) = SignalState::new_with_capacities(
        SignalConfig {
            require_key: false,
            ..SignalConfig::default()
        },
        ServerKeys::generate(),
        Arc::new(RuntimeHub::new()),
        Arc::new(InMemoryPeerStore::new()),
        Arc::new(AllowAllHook),
        64,
        1,
    );
    let state = Arc::new(state);
    let shutdown = CancellationToken::new();

    // Register a TCP host whose duplex buffer is tiny (16B) and stops reading after RegisterPkResponse
    let (client_io, server_io) = tokio::io::duplex(16);
    let mut slow_host = FramedStream::new(client_io, 1024 * 1024);
    let slow_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 41099));
    let slow_task = tokio::spawn(handle_tcp_signal_stream(
        Arc::clone(&state),
        server_io,
        slow_addr,
        shutdown.clone(),
    ));
    let _ = slow_host.recv_frame_timeout(Duration::from_secs(1)).await; // KeyExchange
    slow_host
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: "slow_tcp_host".to_owned(),
                uuid: Bytes::from_static(b"slow-tcp-uuid"),
                pk: Bytes::from(vec![0x77; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = slow_host.recv_frame_timeout(Duration::from_secs(1)).await; // RegisterPkResponse

    // Bind real UDP server + client sockets and start run_udp_loop
    let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_udp_addr = server_udp.local_addr().unwrap();
    let udp_loop = tokio::spawn(cinder_signal::udp::run_udp_loop(
        Arc::clone(&state),
        server_udp,
        udp_rx,
        shutdown.clone(),
    ));

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Flood slow_tcp_host via UDP PunchHoleRequest while slow_host NEVER reads!
    for idx in 0..8u32 {
        let msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: "slow_tcp_host".to_owned(),
                    webrtc_sdp_offer: format!("offer-{idx}-{}", "a".repeat(128)),
                    ..Default::default()
                },
            )),
        };
        client_udp
            .send_to(&msg.encode_to_vec(), server_udp_addr)
            .await
            .unwrap();
    }

    // Wait briefly for eviction, then verify UDP loop still responds immediately to healthy traffic
    tokio::time::timeout(Duration::from_secs(2), slow_task)
        .await
        .expect("P0-02: stalled TCP host must be evicted and exit promptly")
        .expect("slow_task join")
        .expect("slow_task ok");

    let healthy_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reg_peer = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPeer(
            cinder_proto::pb::RegisterPeer {
                id: "healthy_udp_peer".to_owned(),
                serial: 0,
            },
        )),
    };
    healthy_udp
        .send_to(&reg_peer.encode_to_vec(), server_udp_addr)
        .await
        .unwrap();
    let mut recv_buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), healthy_udp.recv_from(&mut recv_buf))
        .await
        .expect("P0-02: UDP loop must remain responsive after stalled TCP peer")
        .unwrap();
    let decoded = RendezvousMessage::decode(&recv_buf[..n]).unwrap();
    assert!(matches!(
        decoded.union,
        Some(rendezvous_message::Union::RegisterPeerResponse(_))
    ));

    drop(slow_host);
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), udp_loop).await;
}

#[tokio::test]
async fn r2_p1_02_online_bitmap_preserves_full_length_above_db_lookup_cap() {
    let (state, _udp_rx) = test_state(SignalConfig::default());
    let peers: Vec<String> = (0..2_500).map(|i| format!("peer_{i}")).collect();
    // Register & mark peer #2499 online so its bit in the tail byte must be set even beyond 2048 peers!
    let reg = state
        .handle_register_pk(
            RegisterPk {
                id: "peer_2499".to_owned(),
                uuid: Bytes::from_static(b"uuid-2499"),
                pk: Bytes::from(vec![0x42; 32]),
                ..Default::default()
            },
            "198.51.100.10:21116".parse().unwrap(),
            false,
        )
        .await;
    assert_eq!(reg.0.result, register_pk_response::Result::Ok as i32);

    let bitmap = cinder_signal::nat_online::build_online_bitmap_verified(&state, &peers).await;
    assert_eq!(bitmap.len(), 2_500usize.div_ceil(8)); // 313 bytes
    assert_ne!(bitmap[2_499 / 8] & (0x80 >> (2_499 % 8)), 0);
}
