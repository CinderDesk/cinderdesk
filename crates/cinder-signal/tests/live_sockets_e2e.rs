use bytes::Bytes;
use cinder_core::{
    AdmissionDecision, AdmissionHook, AllowAllHook, ConnectionRequestContext, InMemoryPeerStore,
    RelayConfig, RuntimeHub, ServerKeys, SignalConfig,
};
use cinder_proto::crypto::client_respond_key_exchange;
use cinder_proto::pb::{
    LocalAddr, NatType, OnlineRequest, PunchHoleRequest, RegisterPeer, RegisterPk, RelayResponse,
    RendezvousMessage, RequestRelay, TestNatRequest, punch_hole_response, register_pk_response,
    rendezvous_message,
};
use cinder_proto::{AddrMangle, FramedStream};
use cinder_relay::RelayServer;
use cinder_signal::SignalServer;
use prost::Message as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

struct DenyAllHook;

impl AdmissionHook for DenyAllHook {
    async fn admit(&self, _ctx: &ConnectionRequestContext) -> AdmissionDecision {
        AdmissionDecision::Deny {
            reason: "Blocked by policy".to_owned(),
        }
    }
}

#[tokio::test]
async fn live_tcp_udp_sockets_end_to_end_lan_and_relay_and_uuid_mismatch() {
    let keys = ServerKeys::generate();
    let hub = Arc::new(RuntimeHub::new());
    let peer_store = Arc::new(InMemoryPeerStore::new());
    let admission = Arc::new(AllowAllHook);

    let relay_cfg = RelayConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        relay_port: 0,
        arrival_grace: Duration::from_millis(400),
        ..RelayConfig::default()
    };
    let relay_server = RelayServer::bind(relay_cfg, keys.clone(), Arc::clone(&hub))
        .await
        .unwrap();
    let relay_addr = relay_server.local_addr().unwrap();

    let signal_cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        relay_servers: vec![relay_addr.to_string()],
        ..SignalConfig::default()
    };
    let signal_server = SignalServer::bind(
        signal_cfg,
        keys.clone(),
        Arc::clone(&hub),
        peer_store,
        admission,
    )
    .await
    .unwrap();
    let nat_addr = signal_server.nat_addr().unwrap();
    let sig_tcp_addr = signal_server.tcp_addr().unwrap();
    let sig_udp_addr = signal_server.udp_addr().unwrap();

    let shutdown = CancellationToken::new();
    let sig_task = tokio::spawn(signal_server.run(shutdown.clone()));
    let rel_task = tokio::spawn(relay_server.run(shutdown.clone()));

    // 1. Host registers over real UDP socket
    let host_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reg_peer = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPeer(RegisterPeer {
            id: "300000001".to_owned(),
            serial: 0,
        })),
    };
    host_udp
        .send_to(&reg_peer.encode_to_vec(), sig_udp_addr)
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), host_udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let resp = RendezvousMessage::decode(&buf[..n]).unwrap();
    assert!(matches!(
        resp.union,
        Some(rendezvous_message::Union::RegisterPeerResponse(r)) if r.request_pk
    ));

    let reg_pk = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
            id: "300000001".to_owned(),
            uuid: Bytes::from_static(b"host-hw-uuid-1"),
            pk: Bytes::from(vec![0x99u8; 32]),
            old_id: String::new(),
            no_register_device: false,
        })),
    };
    host_udp
        .send_to(&reg_pk.encode_to_vec(), sig_udp_addr)
        .await
        .unwrap();
    let (n, _) = host_udp.recv_from(&mut buf).await.unwrap();
    let resp = RendezvousMessage::decode(&buf[..n]).unwrap();
    assert!(matches!(
        resp.union,
        Some(rendezvous_message::Union::RegisterPkResponse(r))
            if r.result == register_pk_response::Result::Ok as i32
    ));

    // Spoofed RegisterPk with wrong hw_uuid MUST return UUID_MISMATCH
    let spoof_pk = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
            id: "300000001".to_owned(),
            uuid: Bytes::from_static(b"wrong-hw-uuid"),
            pk: Bytes::from(vec![0xAAu8; 32]),
            old_id: String::new(),
            no_register_device: false,
        })),
    };
    host_udp
        .send_to(&spoof_pk.encode_to_vec(), sig_udp_addr)
        .await
        .unwrap();
    let (n, _) = host_udp.recv_from(&mut buf).await.unwrap();
    let resp = RendezvousMessage::decode(&buf[..n]).unwrap();
    assert!(matches!(
        resp.union,
        Some(rendezvous_message::Union::RegisterPkResponse(r))
            if r.result == register_pk_response::Result::UuidMismatch as i32
    ));

    // 2. Real TCP :21115 OnlineRequest + TestNatRequest
    let mut nat_stream =
        FramedStream::new(TcpStream::connect(nat_addr).await.unwrap(), 1024 * 1024);
    nat_stream
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::OnlineRequest(OnlineRequest {
                id: "999999999".to_owned(),
                peers: vec!["300000001".to_owned(), "300000002".to_owned()],
            })),
        })
        .await
        .unwrap();
    let online_resp = nat_stream.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::OnlineResponse(or)) = online_resp.union else {
        panic!("expected OnlineResponse");
    };
    assert_eq!(or.states.as_ref(), &[0x80]);

    let nat_tcp = TcpStream::connect(nat_addr).await.unwrap();
    let expected_port = i32::from(nat_tcp.local_addr().unwrap().port());
    let mut nat_stream2 = FramedStream::new(nat_tcp, 1024 * 1024);
    nat_stream2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::TestNatRequest(TestNatRequest {
                serial: 0,
            })),
        })
        .await
        .unwrap();
    let tnr_msg = nat_stream2.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::TestNatResponse(tnr)) = tnr_msg.union else {
        panic!("expected TestNatResponse");
    };
    assert_eq!(tnr.port, expected_port);

    // 2b. Real UDP :21116 TestNatRequest (used by RustDesk 1.5.x for UDP hole-punch port discovery)
    let udp_nat_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let expected_udp_port = i32::from(udp_nat_probe.local_addr().unwrap().port());
    let udp_nat_req = RendezvousMessage {
        union: Some(rendezvous_message::Union::TestNatRequest(TestNatRequest {
            serial: 0,
        })),
    };
    udp_nat_probe
        .send_to(&udp_nat_req.encode_to_vec(), sig_udp_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_nat_probe.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let udp_nat_resp = RendezvousMessage::decode(&buf[..n]).unwrap();
    let Some(rendezvous_message::Union::TestNatResponse(udp_tnr)) = udp_nat_resp.union else {
        panic!("expected UDP TestNatResponse");
    };
    assert_eq!(udp_tnr.port, expected_udp_port);

    // 3. Same-intranet PunchHoleRequest over real TCP :21116 with v1 KeyExchange -> FetchLocalAddr -> LocalAddr
    let mut ctrl_tcp =
        FramedStream::new(TcpStream::connect(sig_tcp_addr).await.unwrap(), 1024 * 1024);
    let kx_in = ctrl_tcp.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::KeyExchange(srv_kx)) = kx_in.union else {
        panic!("expected KeyExchange");
    };
    let (kx_reply, enc, picked) =
        client_respond_key_exchange(&srv_kx, &keys.verifying_key(), 1).unwrap();
    assert_eq!(picked, 1);
    ctrl_tcp.send_message(&kx_reply).await.unwrap();
    ctrl_tcp.set_encrypt(enc);

    ctrl_tcp
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: "300000001".to_owned(),
                    nat_type: NatType::Asymmetric as i32,
                    licence_key: keys.public_key_base64().to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();

    // Since both controller and host are 127.0.0.1, server sends FetchLocalAddr to host over UDP
    let (n, _) = host_udp.recv_from(&mut buf).await.unwrap();
    let to_host = RendezvousMessage::decode(&buf[..n]).unwrap();
    let Some(rendezvous_message::Union::FetchLocalAddr(fla)) = to_host.union else {
        panic!("expected FetchLocalAddr on same intranet, got {to_host:?}");
    };
    let lan_addr: SocketAddr = "127.0.0.1:21118".parse().unwrap();
    let local_addr_msg = RendezvousMessage {
        union: Some(rendezvous_message::Union::LocalAddr(LocalAddr {
            socket_addr: fla.socket_addr,
            local_addr: Bytes::from(AddrMangle::encode(lan_addr)),
            relay_server: fla.relay_server,
            id: "300000001".to_owned(),
            version: "1.5.0".to_owned(),
            socket_addr_v6: Bytes::new(),
        })),
    };
    host_udp
        .send_to(&local_addr_msg.encode_to_vec(), sig_udp_addr)
        .await
        .unwrap();

    let phr_msg = ctrl_tcp.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = phr_msg.union else {
        panic!("expected PunchHoleResponse");
    };
    assert_eq!(phr.union, Some(punch_hole_response::Union::IsLocal(true)));
    assert_eq!(AddrMangle::decode(&phr.socket_addr), lan_addr);

    // 4. End-to-end real TCP relay through :21116 RequestRelay + :21117 RelayServer
    let mut ctrl_req =
        FramedStream::new(TcpStream::connect(sig_tcp_addr).await.unwrap(), 1024 * 1024);
    let relay_uuid = "live-socket-relay-uuid".to_owned();
    ctrl_req
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: "300000001".to_owned(),
                uuid: relay_uuid.clone(),
                relay_server: relay_addr.to_string(),
                secure: true,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let (n, _) = host_udp.recv_from(&mut buf).await.unwrap();
    let fwd = RendezvousMessage::decode(&buf[..n]).unwrap();
    let Some(rendezvous_message::Union::RequestRelay(rf)) = fwd.union else {
        panic!("expected RequestRelay");
    };

    // Host sends RelayResponse via real TCP :21116
    let mut host_sig_tcp =
        FramedStream::new(TcpStream::connect(sig_tcp_addr).await.unwrap(), 1024 * 1024);
    host_sig_tcp
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
                socket_addr: rf.socket_addr,
                version: "1.5.0".to_owned(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();

    // Both legs connect over real TCP to RelayServer :21117
    let mut leg_a = FramedStream::new(TcpStream::connect(relay_addr).await.unwrap(), 64 * 1024);
    let mut leg_b = FramedStream::new(TcpStream::connect(relay_addr).await.unwrap(), 64 * 1024);
    let relay_hs = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            id: "300000001".to_owned(),
            uuid: relay_uuid.clone(),
            licence_key: keys.public_key_base64().to_owned(),
            ..Default::default()
        })),
    };
    leg_a.send_message(&relay_hs).await.unwrap();
    leg_b.send_message(&relay_hs).await.unwrap();

    let (mut raw_a, _) = leg_a.into_raw_parts();
    let (mut raw_b, _) = leg_b.into_raw_parts();
    raw_a.write_all(b"real-tcp-relay-works").await.unwrap();
    let mut got = [0u8; 20];
    raw_b.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"real-tcp-relay-works");

    // Trigger clean Phase A shutdown while relay is active and verify SessionGuard records bytes!
    shutdown.cancel();
    sig_task.await.unwrap().unwrap();
    rel_task.await.unwrap().unwrap();

    let completed = hub.completed_sessions();
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0].relay_uuid, relay_uuid);
    assert_eq!(completed[0].bytes_tx + completed[0].bytes_rx, 20);
}

#[tokio::test]
async fn admission_hook_denial_blocks_punch_hole_request() {
    let keys = ServerKeys::generate();
    let hub = Arc::new(RuntimeHub::new());
    let peer_store = Arc::new(InMemoryPeerStore::new());
    let admission = Arc::new(DenyAllHook);
    let signal_cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        ..SignalConfig::default()
    };
    let signal_server = SignalServer::bind(
        signal_cfg,
        keys.clone(),
        Arc::clone(&hub),
        peer_store,
        admission,
    )
    .await
    .unwrap();
    let sig_tcp_addr = signal_server.tcp_addr().unwrap();
    let shutdown = CancellationToken::new();
    let sig_task = tokio::spawn(signal_server.run(shutdown.clone()));

    let mut ctrl = FramedStream::new(TcpStream::connect(sig_tcp_addr).await.unwrap(), 1024 * 1024);
    ctrl.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: "200000001".to_owned(),
                licence_key: keys.public_key_base64().to_owned(),
                ..Default::default()
            },
        )),
    })
    .await
    .unwrap();

    // Skip server KeyExchange frame
    let _kx = ctrl.recv_message().await.unwrap().unwrap();
    let resp = ctrl.recv_message().await.unwrap().unwrap();
    let Some(rendezvous_message::Union::PunchHoleResponse(phr)) = resp.union else {
        panic!("expected PunchHoleResponse");
    };
    assert_eq!(phr.other_failure, "Blocked by policy");

    shutdown.cancel();
    sig_task.await.unwrap().unwrap();
}
