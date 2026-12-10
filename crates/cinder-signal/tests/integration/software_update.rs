use cinder_core::{
    AllowAllHook, ClientUpdatePolicy, InMemoryPeerStore, RuntimeHub, ServerKeys, SignalConfig,
};
use cinder_proto::pb::{PunchHoleRequest, RendezvousMessage, SoftwareUpdate, rendezvous_message};
use cinder_signal::SignalServer;
use prost::Message as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn udp_software_update_responds_to_outdated_clients_and_hot_reloads() {
    let keys = ServerKeys::generate();
    let store = Arc::new(InMemoryPeerStore::new());
    let hub = Arc::new(RuntimeHub::new());
    hub.set_public_web_url(Some("https://rd.example.com".to_owned()));

    let cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        ..SignalConfig::default()
    };
    let server = SignalServer::bind(cfg, keys, hub.clone(), store, Arc::new(AllowAllHook))
        .await
        .expect("bind signal server");
    let udp_addr = server.udp_addr().expect("udp addr");
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(server.run(shutdown.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];

    // 1. Disabled by default -> no SoftwareUpdate response
    let probe_old = RendezvousMessage {
        union: Some(rendezvous_message::Union::SoftwareUpdate(SoftwareUpdate {
            url: "1.4.4".to_owned(),
        })),
    };
    client
        .send_to(&probe_old.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut buf))
            .await
            .is_err(),
        "disabled policy must not send SoftwareUpdate"
    );

    // 2. Hot-reload enabled policy targeting 1.5.5 -> outdated client receives /downloads/1.5.5
    hub.set_client_update_policy(ClientUpdatePolicy {
        enabled: true,
        target_version: "1.5.5".to_owned(),
        mirror_base_url: "https://downloads.example.com/rustdesk".to_owned(),
        software_update_url: String::new(),
        min_client_version: String::new(),
        ..ClientUpdatePolicy::default()
    });

    client
        .send_to(&probe_old.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("outdated client receives SoftwareUpdate")
        .unwrap();
    let decoded = RendezvousMessage::decode(&buf[..len]).expect("valid protobuf");
    match decoded.union {
        Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
            assert_eq!(su.url, "https://rd.example.com/downloads/1.5.5");
        }
        other => panic!("expected SoftwareUpdate, got {other:?}"),
    }

    // 3. Up-to-date client (1.5.5) and newer client (1.6.0) receive no update prompt
    for ver in ["1.5.5", "1.6.0"] {
        let probe = RendezvousMessage {
            union: Some(rendezvous_message::Union::SoftwareUpdate(SoftwareUpdate {
                url: ver.to_owned(),
            })),
        };
        client
            .send_to(&probe.encode_to_vec(), udp_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut buf))
                .await
                .is_err(),
            "client version {ver} must not be prompted to update"
        );
    }

    shutdown.cancel();
    let _ = handle.await;
}

#[tokio::test]
async fn min_client_version_rejects_outdated_punch_hole_request_with_download_url() {
    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let store = Arc::new(InMemoryPeerStore::new());
    let hub = Arc::new(RuntimeHub::new());
    hub.set_public_web_url(Some("https://rd.example.com".to_owned()));
    hub.set_client_update_policy(ClientUpdatePolicy {
        enabled: true,
        target_version: "1.5.5".to_owned(),
        mirror_base_url: "https://downloads.example.com/rustdesk".to_owned(),
        software_update_url: String::new(),
        min_client_version: "1.4.6".to_owned(),
        ..ClientUpdatePolicy::default()
    });

    let cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        require_key: true,
        ..SignalConfig::default()
    };
    let server = SignalServer::bind(cfg, keys, hub, store, Arc::new(AllowAllHook))
        .await
        .expect("bind signal server");
    let udp_addr = server.udp_addr().expect("udp addr");
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(server.run(shutdown.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];

    // Outdated client 1.4.4 -> rejected with upgrade URL
    let ph_old = RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: "999888777".to_owned(),
                licence_key: pub_key.clone(),
                version: "1.4.4".to_owned(),
                ..Default::default()
            },
        )),
    };
    client
        .send_to(&ph_old.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("rejection timely")
        .unwrap();
    let decoded = RendezvousMessage::decode(&buf[..len]).expect("valid protobuf");
    match decoded.union {
        Some(rendezvous_message::Union::PunchHoleResponse(resp)) => {
            assert!(
                resp.other_failure.contains("1.4.4")
                    && resp.other_failure.contains("1.4.6")
                    && resp
                        .other_failure
                        .contains("https://rd.example.com/downloads/1.5.5"),
                "unexpected failure message: {}",
                resp.other_failure
            );
        }
        other => panic!("expected PunchHoleResponse, got {other:?}"),
    }

    // Compliant client 1.5.5 -> passes version check (fails later only because target is offline)
    let ph_ok = RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: "999888777".to_owned(),
                licence_key: pub_key,
                version: "1.5.5".to_owned(),
                ..Default::default()
            },
        )),
    };
    client
        .send_to(&ph_ok.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("response timely")
        .unwrap();
    let decoded = RendezvousMessage::decode(&buf[..len]).expect("valid protobuf");
    match decoded.union {
        Some(rendezvous_message::Union::PunchHoleResponse(resp)) => {
            assert!(
                resp.other_failure.is_empty(),
                "compliant version should not be rejected for version policy: {}",
                resp.other_failure
            );
        }
        other => panic!("expected PunchHoleResponse, got {other:?}"),
    }

    shutdown.cancel();
    let _ = handle.await;
}

#[tokio::test]
async fn auto_align_min_client_version_tracks_mirror_updates_and_rollbacks() {
    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let store = Arc::new(InMemoryPeerStore::new());
    let hub = Arc::new(RuntimeHub::new());
    hub.set_public_web_url(Some("https://rd.example.com".to_owned()));
    hub.set_client_update_policy(ClientUpdatePolicy {
        enabled: true,
        target_version: "1.5.5".to_owned(),
        mirror_base_url: "https://downloads.example.com/rustdesk".to_owned(),
        software_update_url: String::new(),
        min_client_version: String::new(),
        auto_sync_target_version: true,
        auto_align_min_client_version: true,
        sync_interval_minutes: 10,
    });

    let cfg = SignalConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        nat_port: 0,
        rendezvous_port: 0,
        require_key: true,
        ..SignalConfig::default()
    };
    let server = SignalServer::bind(cfg, keys, hub.clone(), store, Arc::new(AllowAllHook))
        .await
        .expect("bind signal server");
    let udp_addr = server.udp_addr().expect("udp addr");
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(server.run(shutdown.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];

    // Mirror advances to 1.5.6 -> 1.5.5 is automatically rejected with /downloads/1.5.6
    hub.set_client_mirror_sync_ok(
        "https://downloads.example.com/rustdesk".to_owned(),
        "1.5.6".to_owned(),
        14,
        "2026-12-10T05:00:00Z".to_owned(),
    );
    let ph_155 = RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: "999888777".to_owned(),
                licence_key: pub_key.clone(),
                version: "1.5.5".to_owned(),
                ..Default::default()
            },
        )),
    };
    client
        .send_to(&ph_155.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("rejection timely")
        .unwrap();
    let decoded = RendezvousMessage::decode(&buf[..len]).expect("valid protobuf");
    match decoded.union {
        Some(rendezvous_message::Union::PunchHoleResponse(resp)) => {
            assert!(
                resp.other_failure.contains("1.5.5")
                    && resp.other_failure.contains("1.5.6")
                    && resp
                        .other_failure
                        .contains("https://rd.example.com/downloads/1.5.6"),
                "unexpected failure message: {}",
                resp.other_failure
            );
        }
        other => panic!("expected PunchHoleResponse, got {other:?}"),
    }

    // Mirror rolls back to 1.5.5 -> 1.5.5 immediately passes version check again
    hub.set_client_mirror_sync_ok(
        "https://downloads.example.com/rustdesk".to_owned(),
        "1.5.5".to_owned(),
        14,
        "2026-12-10T05:05:00Z".to_owned(),
    );
    client
        .send_to(&ph_155.encode_to_vec(), udp_addr)
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("response timely")
        .unwrap();
    let decoded = RendezvousMessage::decode(&buf[..len]).expect("valid protobuf");
    match decoded.union {
        Some(rendezvous_message::Union::PunchHoleResponse(resp)) => {
            assert!(
                resp.other_failure.is_empty(),
                "1.5.5 should be allowed after mirror rollback: {}",
                resp.other_failure
            );
        }
        other => panic!("expected PunchHoleResponse, got {other:?}"),
    }

    shutdown.cancel();
    let _ = handle.await;
}
