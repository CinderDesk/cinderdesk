use cinder_core::{
    AllowAllHook, InMemoryPeerStore, RuntimeHub, ServerKeys, SignalConfig, StunMode,
};
use cinder_proto::pb::{RendezvousMessage, TestNatRequest, rendezvous_message};
use cinder_signal::SignalServer;
use cinder_signal::stun::{STUN_MAGIC_COOKIE, STUN_MSG_BINDING_REQUEST};
use prost::Message as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

fn make_stun_request(tx_id: [u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&STUN_MSG_BINDING_REQUEST);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE);
    out.extend_from_slice(&tx_id);
    out
}

async fn start_udp_signal_server(
    stun_mode: StunMode,
) -> (
    SocketAddr,
    CancellationToken,
    tokio::task::JoinHandle<Result<(), cinder_signal::SignalError>>,
) {
    let keys = ServerKeys::generate();
    let store = Arc::new(InMemoryPeerStore::new());
    let hub = Arc::new(RuntimeHub::new());
    let cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        stun_mode,
        ..SignalConfig::default()
    };
    let server = SignalServer::bind(cfg, keys, hub, store, Arc::new(AllowAllHook))
        .await
        .expect("bind signal server");
    let udp_addr = server.udp_addr().expect("udp addr");
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(server.run(shutdown.clone()));
    (udp_addr, shutdown, handle)
}

#[tokio::test]
async fn builtin_stun_responds_on_rendezvous_udp_and_coexists_with_rustdesk_signaling() {
    let (udp_addr, shutdown, handle) = start_udp_signal_server(StunMode::Builtin).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();

    // 1. Send RFC 5389 STUN Binding Request
    let tx_id = [0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8];
    let req = make_stun_request(tx_id);
    client.send_to(&req, udp_addr).await.unwrap();

    let mut buf = [0u8; 256];
    let (len, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("STUN response timely")
        .unwrap();
    assert_eq!(from, udp_addr);
    assert_eq!(len, 32);
    assert_eq!(&buf[0..2], &[0x01, 0x01]); // Binding Success Response
    assert_eq!(&buf[4..8], &STUN_MAGIC_COOKIE);
    assert_eq!(&buf[8..20], &tx_id);
    assert_eq!(&buf[20..24], &[0x00, 0x20, 0x00, 0x08]); // XOR-MAPPED-ADDRESS IPv4
    let xor_port = u16::from_be_bytes([buf[26], buf[27]]) ^ 0x2112;
    assert_eq!(xor_port, client_addr.port());
    let ip_octets = [
        buf[28] ^ STUN_MAGIC_COOKIE[0],
        buf[29] ^ STUN_MAGIC_COOKIE[1],
        buf[30] ^ STUN_MAGIC_COOKIE[2],
        buf[31] ^ STUN_MAGIC_COOKIE[3],
    ];
    assert_eq!(Ipv4Addr::from(ip_octets), Ipv4Addr::LOCALHOST);

    // 2. Immediately send a RustDesk protobuf TestNatRequest on the exact same UDP port
    let nat_req = RendezvousMessage {
        union: Some(rendezvous_message::Union::TestNatRequest(TestNatRequest {
            serial: 0,
        })),
    };
    client
        .send_to(&nat_req.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    let (nat_len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("TestNatResponse timely")
        .unwrap();
    let decoded = RendezvousMessage::decode(&buf[..nat_len]).expect("valid protobuf");
    match decoded.union {
        Some(rendezvous_message::Union::TestNatResponse(resp)) => {
            assert_eq!(resp.port, i32::from(client_addr.port()));
        }
        other => panic!("expected TestNatResponse, got {other:?}"),
    }

    shutdown.cancel();
    let _ = handle.await;
}

#[tokio::test]
async fn disabled_and_custom_stun_modes_do_not_answer_stun_probes() {
    for mode in [StunMode::Disabled, StunMode::Custom] {
        let (udp_addr, shutdown, handle) = start_udp_signal_server(mode).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req = make_stun_request([0x55u8; 12]);
        client.send_to(&req, udp_addr).await.unwrap();

        let mut buf = [0u8; 256];
        let res =
            tokio::time::timeout(Duration::from_millis(250), client.recv_from(&mut buf)).await;
        assert!(
            res.is_err(),
            "mode {mode} must not answer STUN Binding Requests on :21116/udp"
        );

        shutdown.cancel();
        let _ = handle.await;
    }
}

#[tokio::test]
async fn stun_mode_hot_reloads_at_runtime_via_runtime_hub() {
    let keys = ServerKeys::generate();
    let store = Arc::new(InMemoryPeerStore::new());
    let hub = Arc::new(RuntimeHub::new());
    let cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        stun_mode: StunMode::Builtin,
        ..SignalConfig::default()
    };
    let server = SignalServer::bind(cfg, keys, Arc::clone(&hub), store, Arc::new(AllowAllHook))
        .await
        .expect("bind signal server");
    let udp_addr = server.udp_addr().expect("udp addr");
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(server.run(shutdown.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 256];

    // 1. Initially Builtin -> answers STUN
    client
        .send_to(&make_stun_request([0x11u8; 12]), udp_addr)
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("initial Builtin STUN response")
        .unwrap();
    assert_eq!(len, 32);

    // 2. Hot-flip to Disabled -> drops STUN without restart
    hub.set_stun_settings(cinder_core::StunSettingsConfig {
        mode: StunMode::Disabled,
        ice_servers: Vec::new(),
    });
    client
        .send_to(&make_stun_request([0x22u8; 12]), udp_addr)
        .await
        .unwrap();
    let res = tokio::time::timeout(Duration::from_millis(250), client.recv_from(&mut buf)).await;
    assert!(
        res.is_err(),
        "hot-disabled STUN must immediately stop answering probes"
    );

    // 3. Hot-flip back to Builtin -> immediately answers STUN again
    hub.set_stun_settings(cinder_core::StunSettingsConfig {
        mode: StunMode::Builtin,
        ice_servers: Vec::new(),
    });
    client
        .send_to(&make_stun_request([0x33u8; 12]), udp_addr)
        .await
        .unwrap();
    let (len2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("re-enabled Builtin STUN response")
        .unwrap();
    assert_eq!(len2, 32);

    shutdown.cancel();
    let _ = handle.await;
}
