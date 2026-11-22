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
