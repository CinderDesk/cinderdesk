//! Dual-engine (SQLite + PostgreSQL) end-to-end signaling identity tests covering:
//! - #1 (P1): TCP signaling misrouting after `peer_id` reuse, stale TCP heartbeat & disconnect
//!   isolation, plus legitimate same-device TCP reconnection control case.
//! - #3 (P2): UDP lightweight `RegisterPeer` spoofing across a shared non-loopback NAT exit IP
//!   after `peer_id` reuse, plus different-IP and legitimate migration control cases.

use bytes::Bytes;
use cinder_core::{
    AllowAllHook, CoreError, MAX_INTENT_CORRELATION_ITEMS, MasterKey, PeerBinding, PeerRecord,
    PeerStore, RegisterPkOutcome, RuntimeHub, ServerKeys, SignalConfig,
};
use cinder_proto::pb::{
    IceCandidate, LocalAddr, PunchHoleRequest, PunchHoleSent, RegisterPeer, RegisterPk,
    RelayResponse, RendezvousMessage, RequestRelay, punch_hole_response, register_pk_response,
    relay_response, rendezvous_message,
};
use cinder_proto::{AddrMangle, FramedStream, verify_id_pk};
use cinder_signal::{
    SignalError, SignalState, build_online_bitmap_verified, handle_tcp_signal_stream,
};
use cinder_store::Store;
use prost::Message as _;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn spawn_tcp_peer_stream<P: PeerStore + 'static>(
    state: Arc<SignalState<P, AllowAllHook>>,
    remote_addr: SocketAddr,
    shutdown: CancellationToken,
) -> (
    FramedStream<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<Result<(), SignalError>>,
) {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let task = tokio::spawn(async move {
        handle_tcp_signal_stream(state, server_io, remote_addr, shutdown).await
    });
    (FramedStream::new(client_io, 1024 * 1024), task)
}

async fn recv_non_kx_msg(
    framed: &mut FramedStream<tokio::io::DuplexStream>,
    timeout: Duration,
) -> Option<RendezvousMessage> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let raw = match framed.recv_frame_timeout(deadline - now).await {
            Ok(Some(Ok(bytes))) => bytes,
            _ => return None,
        };
        if raw.is_empty() {
            continue;
        }
        let msg = RendezvousMessage::decode(raw).ok()?;
        if matches!(msg.union, Some(rendezvous_message::Union::KeyExchange(_))) {
            continue;
        }
        return Some(msg);
    }
}

async fn run_signal_binding_identity_suite(store: &Store) {
    let keys = ServerKeys::generate();
    let server_vk = keys.verifying_key();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = SignalConfig {
        presence_ttl: Duration::from_secs(30),
        tcp_idle_timeout: Duration::from_secs(30),
        ..SignalConfig::default()
    };
    let (signal, mut udp_rx): (
        SignalState<Store, AllowAllHook>,
        mpsc::Receiver<(RendezvousMessage, SocketAddr)>,
    ) = SignalState::new(
        cfg,
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    // =========================================================================
    // #1 (P1): TCP signaling misrouting after peer_id reuse (import-hbbs rename)
    // =========================================================================
    {
        let shared_pid = "610000001";
        let addr_a_tcp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 41001));
        let addr_b_udp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 42002));
        let addr_ctl = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 51000));

        // Seed Device A with legacy_guid so import-hbbs can rename A away later
        let hbbs_init = NamedTempFile::new().unwrap();
        let p = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_init.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"p1-sig-guid-a".as_slice())
            .bind(shared_pid)
            .bind(b"p1-sig-uuid-a".as_slice())
            .bind([0xA1u8; 32].as_slice())
            .execute(&p)
            .await
            .unwrap();
        p.close().await;
        store
            .import_hbbs_sqlite(hbbs_init.path(), false)
            .await
            .unwrap();

        // 1. Device A connects via TCP and registers `shared_pid`
        let (mut tcp_a, task_a) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_a_tcp, shutdown.clone());
        tcp_a
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: shared_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-sig-uuid-a"),
                    pk: Bytes::copy_from_slice(&[0xA1u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                })),
            })
            .await
            .unwrap();
        let reg_a = recv_non_kx_msg(&mut tcp_a, Duration::from_secs(2))
            .await
            .expect("Device A RegisterPkResponse");
        assert!(matches!(
            reg_a.union,
            Some(rendezvous_message::Union::RegisterPkResponse(r))
                if r.result == register_pk_response::Result::Ok as i32
        ));

        // 2. Rename Device A away (`610000099`) via import-hbbs; Device B takes over `shared_pid` via UDP
        let hbbs_rename = NamedTempFile::new().unwrap();
        let p2 = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_rename.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p2)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"p1-sig-guid-a".as_slice())
            .bind("610000099")
            .bind(b"p1-sig-uuid-a".as_slice())
            .bind([0xA1u8; 32].as_slice())
            .execute(&p2)
            .await
            .unwrap();
        p2.close().await;
        store
            .import_hbbs_sqlite(hbbs_rename.path(), false)
            .await
            .unwrap();

        let (resp_b, reg_b) = signal
            .handle_register_pk(
                RegisterPk {
                    id: shared_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-sig-uuid-b"),
                    pk: Bytes::copy_from_slice(&[0xB2u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                },
                addr_b_udp,
                false,
            )
            .await;
        assert_eq!(resp_b.result, register_pk_response::Result::Ok as i32);
        assert!(reg_b.is_some());

        // 3. Controller sends PunchHoleRequest -> MUST route exclusively to B (UDP), NEVER to A's open TCP!
        let immediate = signal
            .handle_punch_hole_request(
                PunchHoleRequest {
                    id: shared_pid.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
                addr_ctl,
                false,
            )
            .await;
        assert!(
            immediate.is_none(),
            "#1: punch hole to live UDP B should forward without immediate error"
        );

        let (udp_msg, udp_dest) = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
            .await
            .expect("#1: Device B must receive signaling over UDP")
            .unwrap();
        assert_eq!(udp_dest, addr_b_udp);
        assert!(matches!(
            udp_msg.union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));

        let leaked_to_a = recv_non_kx_msg(&mut tcp_a, Duration::from_millis(120)).await;
        assert!(
            leaked_to_a.is_none(),
            "#1: Device A's stale TCP channel MUST NOT receive B's signaling: {leaked_to_a:?}"
        );

        // 4. Device A sends a late TCP heartbeat & disconnects -> A closes cleanly and B stays ONLINE!
        tcp_a.send_heartbeat().await.unwrap();
        drop(tcp_a);
        tokio::time::timeout(Duration::from_secs(2), task_a)
            .await
            .expect("stale TCP task A exits cleanly")
            .unwrap()
            .expect("stale TCP task A returns Ok(())");

        assert!(
            signal.is_peer_online_verified(shared_pid).await,
            "#1: Device A's late heartbeat/disconnect MUST NOT mark Device B offline"
        );

        // 5. Control case: Same device legitimately switches from TCP conn 1 -> TCP conn 2
        let leg_pid = "610000002";
        let addr_leg_1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 31), 43001));
        let addr_leg_2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 31), 43002));
        let (mut tcp_c1, task_c1) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_leg_1, shutdown.clone());
        tcp_c1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: leg_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-legit-uuid"),
                    pk: Bytes::copy_from_slice(&[0xC3u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                })),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut tcp_c1, Duration::from_secs(2))
            .await
            .unwrap();

        let (mut tcp_c2, task_c2) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_leg_2, shutdown.clone());
        tcp_c2
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: leg_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-legit-uuid"),
                    pk: Bytes::copy_from_slice(&[0xC3u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                })),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut tcp_c2, Duration::from_secs(2))
            .await
            .unwrap();

        // Drop old conn 1 -> conn 2 stays online and receives PunchHole!
        drop(tcp_c1);
        let _ = tokio::time::timeout(Duration::from_secs(2), task_c1).await;
        assert!(signal.is_peer_online_verified(leg_pid).await);
        let imm = signal
            .handle_punch_hole_request(
                PunchHoleRequest {
                    id: leg_pid.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
                addr_ctl,
                false,
            )
            .await;
        assert!(imm.is_none());
        let got_c2 = recv_non_kx_msg(&mut tcp_c2, Duration::from_secs(1))
            .await
            .expect("control: legitimate second TCP connection must receive PunchHole");
        assert!(matches!(
            got_c2.union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        drop(tcp_c2);
        let _ = tokio::time::timeout(Duration::from_secs(2), task_c2).await;
    }

    // =========================================================================
    // #3 (P2): Shared non-loopback NAT IP RegisterPeer spoofing vs migration
    // =========================================================================
    {
        let nat_pid = "620000001";
        let shared_nat_ip = Ipv4Addr::new(203, 0, 113, 50);
        let addr_a = SocketAddr::V4(SocketAddrV4::new(shared_nat_ip, 50001));
        let addr_b = SocketAddr::V4(SocketAddrV4::new(shared_nat_ip, 50002));
        let addr_b_migrated =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 77), 60000));
        let addr_ctl = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 51001));

        // Seed Device B directly in DB with matching shared_nat_ip (as after import-hbbs rename)
        let (out, _) = store
            .register_peer_pk_atomic_bound(cinder_core::PeerRecord {
                peer_id: nat_pid.to_owned(),
                binding: None,
                hw_uuid: b"p2-nat-uuid-b".to_vec(),
                pk: vec![0xD4; 32],
                last_ip: shared_nat_ip.to_string(),
                updated_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        assert_eq!(out, cinder_core::RegisterPkOutcome::Ok);

        // 1. Before B registers on this server boot, A behind the SAME NAT IP sends RegisterPeer:
        //    MUST demand request_pk=true, MUST NOT mark B online, and online bitmap MUST be 0!
        let replies_a_early = signal
            .handle_register_peer(
                RegisterPeer {
                    id: nat_pid.to_owned(),
                    serial: 0,
                },
                addr_a,
            )
            .await;
        assert!(matches!(
            replies_a_early[0].union,
            Some(rendezvous_message::Union::RegisterPeerResponse(ref r)) if r.request_pk
        ));
        assert!(
            !signal.is_peer_online_verified(nat_pid).await,
            "#3: unauthenticated RegisterPeer from shared NAT IP must not mark B online"
        );
        let bitmap = build_online_bitmap_verified(&signal, &[nat_pid.to_owned()]).await;
        assert_eq!(bitmap.as_ref(), &[0x00]);

        // 2. B completes authenticated RegisterPk from addr_b (port 50002)
        let (resp_b, _) = signal
            .handle_register_pk(
                RegisterPk {
                    id: nat_pid.to_owned(),
                    uuid: Bytes::from_static(b"p2-nat-uuid-b"),
                    pk: Bytes::copy_from_slice(&[0xD4u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                },
                addr_b,
                false,
            )
            .await;
        assert_eq!(resp_b.result, register_pk_response::Result::Ok as i32);

        // B's subsequent lightweight RegisterPeer from confirmed addr_b succeeds without request_pk
        let replies_b_ok = signal
            .handle_register_peer(
                RegisterPeer {
                    id: nat_pid.to_owned(),
                    serial: 0,
                },
                addr_b,
            )
            .await;
        assert!(matches!(
            replies_b_ok[0].union,
            Some(rendezvous_message::Union::RegisterPeerResponse(ref r)) if !r.request_pk
        ));
        let bitmap_online = build_online_bitmap_verified(&signal, &[nat_pid.to_owned()]).await;
        assert_eq!(bitmap_online.as_ref(), &[0x80]);

        // 3. A sends RegisterPeer from same NAT IP but different port (50001):
        //    MUST demand request_pk=true and MUST NOT hijack B's UDP endpoint!
        let replies_a_spoof = signal
            .handle_register_peer(
                RegisterPeer {
                    id: nat_pid.to_owned(),
                    serial: 0,
                },
                addr_a,
            )
            .await;
        assert!(matches!(
            replies_a_spoof[0].union,
            Some(rendezvous_message::Union::RegisterPeerResponse(ref r)) if r.request_pk
        ));

        let imm = signal
            .handle_punch_hole_request(
                PunchHoleRequest {
                    id: nat_pid.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
                addr_ctl,
                false,
            )
            .await;
        assert!(imm.is_none());
        let (_, udp_dest) = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
            .await
            .expect("#3: PunchHole must still route to B")
            .unwrap();
        assert_eq!(
            udp_dest, addr_b,
            "#3: A's spoofed RegisterPeer from same NAT IP must not overwrite B's socket_addr"
        );

        // 4. Legitimate migration: B moves to a new IP/port, gets request_pk=true, re-auths via RegisterPk
        let replies_b_mig = signal
            .handle_register_peer(
                RegisterPeer {
                    id: nat_pid.to_owned(),
                    serial: 0,
                },
                addr_b_migrated,
            )
            .await;
        assert!(matches!(
            replies_b_mig[0].union,
            Some(rendezvous_message::Union::RegisterPeerResponse(ref r)) if r.request_pk
        ));
        let (resp_b_mig, _) = signal
            .handle_register_pk(
                RegisterPk {
                    id: nat_pid.to_owned(),
                    uuid: Bytes::from_static(b"p2-nat-uuid-b"),
                    pk: Bytes::copy_from_slice(&[0xD4u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                },
                addr_b_migrated,
                false,
            )
            .await;
        assert_eq!(resp_b_mig.result, register_pk_response::Result::Ok as i32);

        let replies_b_mig_ok = signal
            .handle_register_peer(
                RegisterPeer {
                    id: nat_pid.to_owned(),
                    serial: 0,
                },
                addr_b_migrated,
            )
            .await;
        assert!(matches!(
            replies_b_mig_ok[0].union,
            Some(rendezvous_message::Union::RegisterPeerResponse(ref r)) if !r.request_pk
        ));
    }

    // =========================================================================
    // #1-A (P1): Mid-negotiation WebRTC IceCandidate must not leak across peer_id reuse
    // =========================================================================
    {
        let ice_pid = "610000010";
        let addr_a_tcp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 61), 44001));
        let addr_b_tcp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 62), 44002));
        let addr_ctl_1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 61), 54001));
        let addr_ctl_2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 62), 54002));

        // Seed Device A with legacy_guid so import-hbbs can rename A away mid-negotiation
        let hbbs_ice_init = NamedTempFile::new().unwrap();
        let p = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_ice_init.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"p1-ice-guid-a".as_slice())
            .bind(ice_pid)
            .bind(b"p1-ice-uuid-a".as_slice())
            .bind([0xE1u8; 32].as_slice())
            .execute(&p)
            .await
            .unwrap();
        p.close().await;
        store
            .import_hbbs_sqlite(hbbs_ice_init.path(), false)
            .await
            .unwrap();

        // 1. Device A registers on TCP
        let (mut tcp_a, task_a) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_a_tcp, shutdown.clone());
        tcp_a
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: ice_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-ice-uuid-a"),
                    pk: Bytes::copy_from_slice(&[0xE1u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                })),
            })
            .await
            .unwrap();
        let reg_a = recv_non_kx_msg(&mut tcp_a, Duration::from_secs(2))
            .await
            .expect("ICE Device A RegisterPkResponse");
        assert!(matches!(
            reg_a.union,
            Some(rendezvous_message::Union::RegisterPkResponse(r))
                if r.result == register_pk_response::Result::Ok as i32
        ));

        // 2. Controller 1 starts WebRTC negotiation with Device A over :21116 TCP
        let offer_a = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n".to_owned();
        let (mut tcp_ctl_1, task_ctl_1) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_ctl_1, shutdown.clone());
        tcp_ctl_1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: ice_pid.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: offer_a.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let ph_a = recv_non_kx_msg(&mut tcp_a, Duration::from_secs(1))
            .await
            .expect("Device A receives PunchHole with SDP offer");
        assert!(matches!(
            ph_a.union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));

        // Control (outcome #3): Legitimate retry of the SAME offer on the SAME controller TCP
        // connection while Device A still owns `ice_pid` MUST succeed and reach Device A!
        tcp_ctl_1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: ice_pid.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: offer_a.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let ph_a_retry = recv_non_kx_msg(&mut tcp_a, Duration::from_secs(1))
            .await
            .expect("control: Device A receives legitimate same-negotiation retry");
        assert!(matches!(
            ph_a_retry.union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));

        // Control: Device A's PunchHoleSent while binding is intact yields signed pk_A
        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_1)),
                    id: ice_pid.to_owned(),
                    relay_server: String::new(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_a_tcp,
                false,
            )
            .await;
        let phr_a = recv_non_kx_msg(&mut tcp_ctl_1, Duration::from_secs(1))
            .await
            .expect("control: Controller 1 receives signed PunchHoleResponse for Device A");
        let pk_bytes_a = match phr_a.union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r.pk,
            other => panic!("expected PunchHoleResponse for A, got {other:?}"),
        };
        let verified_a = verify_id_pk(&pk_bytes_a, &server_vk).expect("valid A signature");
        assert_eq!(verified_a.pk.as_ref(), &[0xE1u8; 32]);

        // Control: trickled IceCandidate before peer_id reuse reaches Device A
        tcp_ctl_1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: ice_pid.to_owned(),
                    socket_addr: Bytes::new(),
                    candidate: "candidate:1-for-device-a".to_owned(),
                    session_key: "sess-a".to_owned(),
                })),
            })
            .await
            .unwrap();
        let ice_a = recv_non_kx_msg(&mut tcp_a, Duration::from_secs(1))
            .await
            .expect("control: Device A receives trickled IceCandidate before reuse");
        assert!(matches!(
            ice_a.union,
            Some(rendezvous_message::Union::IceCandidate(ref c))
                if c.candidate == "candidate:1-for-device-a"
        ));

        // 3. Mid-negotiation: rename Device A away via import-hbbs; Device B takes over `ice_pid`
        let hbbs_ice_rename = NamedTempFile::new().unwrap();
        let p2 = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(hbbs_ice_rename.path())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE peer (guid BLOB PRIMARY KEY, id TEXT, uuid BLOB, pk BLOB, status INTEGER, note TEXT, info TEXT)")
            .execute(&p2)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, status, note, info) VALUES (?, ?, ?, ?, 1, NULL, NULL)")
            .bind(b"p1-ice-guid-a".as_slice())
            .bind("610000098")
            .bind(b"p1-ice-uuid-a".as_slice())
            .bind([0xE1u8; 32].as_slice())
            .execute(&p2)
            .await
            .unwrap();
        p2.close().await;
        store
            .import_hbbs_sqlite(hbbs_ice_rename.path(), false)
            .await
            .unwrap();

        let (mut tcp_b, task_b) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_b_tcp, shutdown.clone());
        tcp_b
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: ice_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-ice-uuid-b"),
                    pk: Bytes::copy_from_slice(&[0xF2u8; 32]),
                    old_id: String::new(),
                    no_register_device: false,
                })),
            })
            .await
            .unwrap();
        let reg_b = recv_non_kx_msg(&mut tcp_b, Duration::from_secs(2))
            .await
            .expect("ICE Device B RegisterPkResponse");
        assert!(matches!(
            reg_b.union,
            Some(rendezvous_message::Union::RegisterPkResponse(r))
                if r.result == register_pk_response::Result::Ok as i32
        ));

        // 4a (outcome #2): Stale reverse replies from Device A (PunchHoleSent, LocalAddr, reverse
        // IceCandidate) after peer_id moved to B MUST BE DROPPED (never pair A's addr with B's pk)!
        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_1)),
                    id: ice_pid.to_owned(),
                    relay_server: String::new(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_a_tcp,
                false,
            )
            .await;
        signal
            .handle_local_addr(
                LocalAddr {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_1)),
                    local_addr: Bytes::from(AddrMangle::encode(addr_a_tcp)),
                    id: ice_pid.to_owned(),
                    relay_server: String::new(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                false,
            )
            .await;
        signal
            .handle_ice_candidate(
                IceCandidate {
                    id: String::new(),
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_1)),
                    candidate: "candidate:stale-reverse-from-a".to_owned(),
                    session_key: "sess-a".to_owned(),
                },
                addr_a_tcp,
            )
            .await;
        let stale_reverse = recv_non_kx_msg(&mut tcp_ctl_1, Duration::from_millis(160)).await;
        assert!(
            stale_reverse.is_none(),
            "#1-A: late reverse replies from Device A must never be signed with B's pk or forwarded: {stale_reverse:?}"
        );

        // 4b (outcome #1): Controller 1 automatically retries the SAME offer (attempts #2 and #3,
        // matching RustDesk 1.5.0 client.rs:906-953) AND sends another trickled IceCandidate:
        // EVERY retry must terminate with Offline and Device B must receive NOTHING!
        for retry_attempt in 2..=3 {
            tcp_ctl_1
                .send_message(&RendezvousMessage {
                    union: Some(rendezvous_message::Union::PunchHoleRequest(
                        PunchHoleRequest {
                            id: ice_pid.to_owned(),
                            licence_key: pub_key.clone(),
                            webrtc_sdp_offer: offer_a.clone(),
                            ..Default::default()
                        },
                    )),
                })
                .await
                .unwrap();
            let retry_resp = recv_non_kx_msg(&mut tcp_ctl_1, Duration::from_secs(1))
                .await
                .unwrap_or_else(|| {
                    panic!("#1-A: retry attempt #{retry_attempt} must receive Offline failure")
                });
            assert!(
                matches!(
                    retry_resp.union,
                    Some(rendezvous_message::Union::PunchHoleResponse(ref r))
                        if r.failure == punch_hole_response::Failure::Offline as i32
                ),
                "#1-A: retry attempt #{retry_attempt} must fail closed as Offline, got {retry_resp:?}"
            );
        }

        tcp_ctl_1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: ice_pid.to_owned(),
                    socket_addr: Bytes::new(),
                    candidate: "candidate:2-stale-leaked-for-a".to_owned(),
                    session_key: "sess-a".to_owned(),
                })),
            })
            .await
            .unwrap();
        let leaked_to_b = recv_non_kx_msg(&mut tcp_b, Duration::from_millis(180)).await;
        assert!(
            leaked_to_b.is_none(),
            "#1-A: retried offer or IceCandidate from A's controller MUST NOT reach newly bound Device B: {leaked_to_b:?}"
        );

        // 5 (outcome #4): Explicit NEW negotiations reach newly bound Device B cleanly:
        // (a) Fresh controller socket (Controller 2) targeting Device B delivers PunchHole,
        //     IceCandidate, and signed PunchHoleResponse carrying B's pk!
        let (mut tcp_ctl_2, task_ctl_2) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_ctl_2, shutdown.clone());
        tcp_ctl_2
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: ice_pid.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\n".to_owned(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let ph_b = recv_non_kx_msg(&mut tcp_b, Duration::from_secs(1))
            .await
            .expect("control: Device B receives fresh PunchHole from Controller 2");
        assert!(matches!(
            ph_b.union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));

        tcp_ctl_2
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: ice_pid.to_owned(),
                    socket_addr: Bytes::new(),
                    candidate: "candidate:3-fresh-for-b".to_owned(),
                    session_key: "sess-b".to_owned(),
                })),
            })
            .await
            .unwrap();
        let ice_b = recv_non_kx_msg(&mut tcp_b, Duration::from_secs(1))
            .await
            .expect("control: Device B receives fresh IceCandidate from Controller 2");
        assert!(matches!(
            ice_b.union,
            Some(rendezvous_message::Union::IceCandidate(ref c))
                if c.candidate == "candidate:3-fresh-for-b"
        ));

        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_2)),
                    id: ice_pid.to_owned(),
                    relay_server: String::new(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_b_tcp,
                false,
            )
            .await;
        let phr_b = recv_non_kx_msg(&mut tcp_ctl_2, Duration::from_secs(1))
            .await
            .expect("control: Controller 2 receives signed PunchHoleResponse for Device B");
        let pk_bytes_b = match phr_b.union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r.pk,
            other => panic!("expected PunchHoleResponse for B, got {other:?}"),
        };
        let verified_b = verify_id_pk(&pk_bytes_b, &server_vk).expect("valid B signature");
        assert_eq!(verified_b.pk.as_ref(), &[0xF2u8; 32]);

        // (b) Controller 1's reused socket MUST NOT rebind to Device B even with a different SDP
        //     offer (prevents mixing old/new negotiation ICE & late replies on one socket).
        tcp_ctl_1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: ice_pid.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: "v=0\r\no=- 99 2 IN IP4 127.0.0.1\r\n".to_owned(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let reused_resp = recv_non_kx_msg(&mut tcp_ctl_1, Duration::from_secs(1))
            .await
            .expect("#1-A: reused socket after identity change must receive Offline");
        assert!(matches!(
            reused_resp.union,
            Some(rendezvous_message::Union::PunchHoleResponse(ref r))
                if r.failure == punch_hole_response::Failure::Offline as i32
        ));
        let leaked_reused_to_b = recv_non_kx_msg(&mut tcp_b, Duration::from_millis(150)).await;
        assert!(
            leaked_reused_to_b.is_none(),
            "#1-A: reused socket with new offer must never reach newly bound Device B"
        );

        // (c) Same-device key rotation at same IP (binding_version preserved, pk changes):
        //     In-flight negotiation on Controller 2 stops in BOTH forward (ICE) and reverse
        //     (PunchHoleSent) directions, while a fresh Controller 3 succeeds with the new pk!
        let new_pk_b = [0xF9u8; 32];
        tcp_b
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: ice_pid.to_owned(),
                    uuid: Bytes::from_static(b"p1-ice-uuid-b"),
                    pk: Bytes::copy_from_slice(&new_pk_b),
                    old_id: String::new(),
                    no_register_device: false,
                })),
            })
            .await
            .unwrap();
        let reg_b_rot = recv_non_kx_msg(&mut tcp_b, Duration::from_secs(2))
            .await
            .expect("Device B key rotation RegisterPkResponse");
        assert!(matches!(
            reg_b_rot.union,
            Some(rendezvous_message::Union::RegisterPkResponse(r))
                if r.result == register_pk_response::Result::Ok as i32
        ));

        // Forward ICE on Controller 2's pre-rotation intent MUST be dropped
        tcp_ctl_2
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: ice_pid.to_owned(),
                    socket_addr: Bytes::new(),
                    candidate: "candidate:stale-pre-rotation".to_owned(),
                    session_key: "sess-b".to_owned(),
                })),
            })
            .await
            .unwrap();
        assert!(
            recv_non_kx_msg(&mut tcp_b, Duration::from_millis(150))
                .await
                .is_none(),
            "#1-A: forward ICE on pre-rotation intent must be dropped after key rotation"
        );
        // Reverse PunchHoleSent on Controller 2's pre-rotation intent MUST be dropped
        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_2)),
                    id: ice_pid.to_owned(),
                    relay_server: String::new(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_b_tcp,
                false,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_ctl_2, Duration::from_millis(150))
                .await
                .is_none(),
            "#1-A: reverse reply on pre-rotation intent must be dropped after key rotation"
        );

        // Fresh Controller 3 negotiates cleanly with Device B's rotated public key!
        let addr_ctl_3 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 63), 54003));
        let (mut tcp_ctl_3, task_ctl_3) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_ctl_3, shutdown.clone());
        tcp_ctl_3
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: ice_pid.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: "v=0\r\no=- 3 2 IN IP4 127.0.0.1\r\n".to_owned(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut tcp_b, Duration::from_secs(1))
                .await
                .expect("fresh Controller 3 reaches Device B after key rotation")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_3)),
                    id: ice_pid.to_owned(),
                    relay_server: String::new(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_b_tcp,
                false,
            )
            .await;
        let phr_b_rot = recv_non_kx_msg(&mut tcp_ctl_3, Duration::from_secs(1))
            .await
            .expect("Controller 3 receives signed PunchHoleResponse with rotated pk");
        let pk_bytes_rot = match phr_b_rot.union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r.pk,
            other => panic!("expected PunchHoleResponse for rotated B, got {other:?}"),
        };
        let verified_rot = verify_id_pk(&pk_bytes_rot, &server_vk).expect("valid rotated B sig");
        assert_eq!(verified_rot.pk.as_ref(), &new_pk_b);

        drop((tcp_a, tcp_b, tcp_ctl_1, tcp_ctl_2, tcp_ctl_3));
        let _ = tokio::time::timeout(Duration::from_secs(2), task_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_b).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_ctl_1).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_ctl_2).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_ctl_3).await;
    }

    // --- Audit Item A: TCP connection-level target-identity pinning across intent TTL expiry,
    // target switch, and overlapping old/new TCP connection handover ---
    {
        let short_cfg = SignalConfig {
            intent_ttl: Duration::from_millis(120),
            tcp_idle_timeout: Duration::from_secs(5),
            ..SignalConfig::default()
        };
        let short_hub = Arc::new(RuntimeHub::new());
        let (short_sig, _short_udp_rx) = SignalState::new(
            short_cfg,
            signal.keys().clone(),
            Arc::clone(&short_hub),
            Arc::new(store.clone()),
            Arc::new(AllowAllHook),
        );
        let short_sig = Arc::new(short_sig);
        let short_shutdown = CancellationToken::new();

        let p1_id = "639900001";
        let p2_id = "639900002";
        let p1_pk = [0x41u8; 32];
        let p1_pk_rot = [0x42u8; 32];
        let p2_pk = [0x43u8; 32];

        let addr_p1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 111), 21116));
        let addr_p2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 112), 21116));
        let (mut tcp_p1, task_p1) =
            spawn_tcp_peer_stream(Arc::clone(&short_sig), addr_p1, short_shutdown.clone());
        let (mut tcp_p2, task_p2) =
            spawn_tcp_peer_stream(Arc::clone(&short_sig), addr_p2, short_shutdown.clone());

        for (tcp_stream, pid, hw, pk) in [
            (&mut tcp_p1, p1_id, b"hw-itema-p1".as_slice(), p1_pk),
            (&mut tcp_p2, p2_id, b"hw-itema-p2".as_slice(), p2_pk),
        ] {
            tcp_stream
                .send_message(&RendezvousMessage {
                    union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                        id: pid.to_owned(),
                        uuid: Bytes::copy_from_slice(hw),
                        pk: Bytes::copy_from_slice(&pk),
                        ..Default::default()
                    })),
                })
                .await
                .unwrap();
            let reg = recv_non_kx_msg(tcp_stream, Duration::from_secs(2))
                .await
                .expect("RegisterPkResponse");
            assert!(matches!(
                reg.union,
                Some(rendezvous_message::Union::RegisterPkResponse(r))
                    if r.result == register_pk_response::Result::Ok as i32
            ));
        }

        // Case A1: Long-lived controller TCP survives past `intent_ttl` (120ms):
        //   (a) while target identity is unchanged, retry still succeeds & ephemeral host reply works;
        //   (b) after intent expires again AND target rotates PK, retry on SAME TCP connection MUST
        //       fail closed with Offline even though hub intent already expired!
        let addr_ctl_a1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 81), 55001));
        let (mut tcp_ctl_a1, task_ctl_a1) =
            spawn_tcp_peer_stream(Arc::clone(&short_sig), addr_ctl_a1, short_shutdown.clone());
        tcp_ctl_a1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut tcp_p1, Duration::from_secs(1))
                .await
                .expect("Host P1 receives initial PunchHole")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));

        // Let hub intent expire (>120ms) while keeping controller TCP alive with a heartbeat
        tokio::time::sleep(Duration::from_millis(150)).await;
        tcp_ctl_a1.send_heartbeat().await.unwrap();
        assert!(
            short_hub.match_intent(addr_ctl_a1, None).is_none(),
            "hub intent must have expired past 120ms TTL"
        );

        // (a) Same target, unchanged PK -> legitimate retry succeeds & host ephemeral-port reply works
        tcp_ctl_a1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut tcp_p1, Duration::from_secs(1))
                .await
                .expect("legitimate retry after intent expiry still reaches P1")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        let host_ephemeral_addr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 111), 49111));
        short_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_a1)),
                    id: p1_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                host_ephemeral_addr,
                false,
            )
            .await;
        let ok_reply = recv_non_kx_msg(&mut tcp_ctl_a1, Duration::from_secs(1))
            .await
            .expect("host ephemeral-port PunchHoleSent still delivers on legitimate retry");
        let ok_pk = match ok_reply.union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r.pk,
            other => panic!("expected PunchHoleResponse, got {other:?}"),
        };
        assert_eq!(
            verify_id_pk(&ok_pk, &server_vk).unwrap().pk.as_ref(),
            &p1_pk
        );

        // (b) Let intent expire again, rotate P1's PK in DB, then retry on SAME long-lived TCP!
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(short_hub.match_intent(addr_ctl_a1, None).is_none());
        tcp_p1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                    id: p1_id.to_owned(),
                    uuid: Bytes::from_static(b"hw-itema-p1"),
                    pk: Bytes::copy_from_slice(&p1_pk_rot),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut tcp_p1, Duration::from_secs(1))
            .await
            .expect("P1 PK rotation ack");

        tcp_ctl_a1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let expired_rot_reply = recv_non_kx_msg(&mut tcp_ctl_a1, Duration::from_secs(1))
            .await
            .expect("long-lived TCP must reject rotated PK even after hub intent expired");
        assert!(matches!(
            expired_rot_reply.union,
            Some(rendezvous_message::Union::PunchHoleResponse(r))
                if r.failure == punch_hole_response::Failure::Offline as i32
        ));
        assert!(
            recv_non_kx_msg(&mut tcp_p1, Duration::from_millis(120))
                .await
                .is_none(),
            "rotated P1 MUST NOT receive PunchHole from expired-intent long-lived TCP"
        );

        drop((tcp_p1, tcp_p2, tcp_ctl_a1));
        short_shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), task_p1).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_p2).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_ctl_a1).await;

        // Cases A2 & A3 run under a long `intent_ttl = 5s` so NO late-reply drop assertion can
        // ever pass accidentally due to natural TTL expiry!
        let long_cfg = SignalConfig {
            intent_ttl: Duration::from_secs(5),
            tcp_idle_timeout: Duration::from_secs(10),
            ..SignalConfig::default()
        };
        let long_hub = Arc::new(RuntimeHub::new());
        let (long_sig, _long_udp_rx) = SignalState::new(
            long_cfg,
            signal.keys().clone(),
            Arc::clone(&long_hub),
            Arc::new(store.clone()),
            Arc::new(AllowAllHook),
        );
        let long_sig = Arc::new(long_sig);
        let long_shutdown = CancellationToken::new();

        let (mut l_tcp_p1, l_task_p1) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), addr_p1, long_shutdown.clone());
        let (mut l_tcp_p2, l_task_p2) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), addr_p2, long_shutdown.clone());
        for (tcp_stream, pid, hw, pk) in [
            (&mut l_tcp_p1, p1_id, b"hw-itema-p1".as_slice(), p1_pk_rot),
            (&mut l_tcp_p2, p2_id, b"hw-itema-p2".as_slice(), p2_pk),
        ] {
            tcp_stream
                .send_message(&RendezvousMessage {
                    union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                        id: pid.to_owned(),
                        uuid: Bytes::copy_from_slice(hw),
                        pk: Bytes::copy_from_slice(&pk),
                        ..Default::default()
                    })),
                })
                .await
                .unwrap();
            let reg = recv_non_kx_msg(tcp_stream, Duration::from_secs(2))
                .await
                .expect("RegisterPkResponse on long_sig");
            assert!(matches!(
                reg.union,
                Some(rendezvous_message::Union::RegisterPkResponse(r))
                    if r.result == register_pk_response::Result::Ok as i32
            ));
        }

        // Case A2a: Switching to a MISSING/non-existent second target MUST immediately terminate
        // the TCP connection pin (before peer lookup) and poison the hub intent well within 5s TTL.
        let addr_ctl_a2a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 84), 55004));
        let (mut tcp_ctl_a2a, task_ctl_a2a) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), addr_ctl_a2a, long_shutdown.clone());
        tcp_ctl_a2a
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives initial PunchHole from ctl_a2a")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        // Switch to non-existent peer "999999999" -> rejected with Offline & pin permanently terminated
        tcp_ctl_a2a
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: "999999999".to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let miss_switch_resp = recv_non_kx_msg(&mut tcp_ctl_a2a, Duration::from_secs(1))
            .await
            .expect("switch to missing target must return Offline immediately");
        assert!(matches!(
            miss_switch_resp.union,
            Some(rendezvous_message::Union::PunchHoleResponse(r))
                if r.failure == punch_hole_response::Failure::Offline as i32
        ));
        // Retrying original P1 on the now-terminated connection MUST ALSO fail with Offline!
        tcp_ctl_a2a
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let retry_after_miss = recv_non_kx_msg(&mut tcp_ctl_a2a, Duration::from_secs(1))
            .await
            .expect("retry back to P1 after switching to missing target must fail closed");
        assert!(matches!(
            retry_after_miss.union,
            Some(rendezvous_message::Union::PunchHoleResponse(r))
                if r.failure == punch_hole_response::Failure::Offline as i32
        ));
        // Late reverse reply from P1 well within 5s TTL MUST be dropped (poisoned intent, NOT TTL!)
        let active_intent_a2a = long_hub
            .match_intent(addr_ctl_a2a, Some(p1_id))
            .expect("intent still within 5s TTL");
        assert!(active_intent_a2a.terminated);
        long_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_a2a)),
                    id: p1_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_p1,
                false,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_ctl_a2a, Duration::from_millis(120))
                .await
                .is_none(),
            "late P1 reply within 5s TTL must be dropped after missing-target switch terminated pin"
        );

        // Case A2b: Same TCP connection switching target (P1 -> online P2) within 5s TTL
        let addr_ctl_a2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 82), 55002));
        let (mut tcp_ctl_a2, task_ctl_a2) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), addr_ctl_a2, long_shutdown.clone());
        tcp_ctl_a2
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives initial PunchHole from ctl_a2")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));

        tcp_ctl_a2
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    id: p2_id.to_owned(),
                    uuid: "itema-switch-relay".to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let switch_resp = recv_non_kx_msg(&mut tcp_ctl_a2, Duration::from_secs(1))
            .await
            .expect("target switch on same TCP must return offline RelayResponse");
        assert!(matches!(
            switch_resp.union,
            Some(rendezvous_message::Union::RelayResponse(r)) if !r.refuse_reason.is_empty()
        ));
        assert!(
            recv_non_kx_msg(&mut l_tcp_p2, Duration::from_millis(120))
                .await
                .is_none(),
            "P2 MUST NOT receive RequestRelay when controller switched target on same TCP"
        );
        // Intent is STILL alive within 5s TTL and explicitly marked `terminated = true`!
        let active_intent_a2 = long_hub
            .match_intent(addr_ctl_a2, Some(p1_id))
            .expect("intent still within 5s TTL");
        assert!(active_intent_a2.terminated);
        long_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_ctl_a2)),
                    id: p1_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_p1,
                false,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_ctl_a2, Duration::from_millis(120))
                .await
                .is_none(),
            "late P1 reply within 5s TTL must be dropped after target-switch terminated pin"
        );

        // Case A3: Controlled overlapping same-address TCP handover within 5s TTL:
        //   1) Old TCP establishes a real negotiation intent to P2 (verified by P2 receiving PunchHole).
        //   2) New TCP installs on the exact same `SocketAddr` BEFORE old TCP exits.
        //   3) Late reverse reply from P2 for old TCP's intent MUST be dropped (NEVER delivered to
        //      new TCP because `intent.controller_conn_id != new_conn_id`).
        //   4) New TCP negotiates P1, then old TCP exits cleanly (`task_old` joins `Ok(Ok(()))`):
        //      old TCP's cleanup MUST NOT evict new TCP's session OR delete new TCP's intent!
        //   5) Host P1 replies -> new TCP receives signed PunchHoleResponse with rotated PK!
        let shared_ctl_addr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 83), 55003));
        let (mut tcp_old, task_old) = spawn_tcp_peer_stream(
            Arc::clone(&long_sig),
            shared_ctl_addr,
            long_shutdown.clone(),
        );
        tcp_old
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p2_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p2, Duration::from_secs(1))
                .await
                .expect("P2 receives PunchHole from old TCP")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        let old_intent = long_hub
            .match_intent(shared_ctl_addr, Some(p2_id))
            .expect("old TCP intent must be registered");
        let old_conn_id = old_intent
            .controller_conn_id
            .expect("TCP intent must record controller_conn_id");

        // Step 2: Install new TCP on the exact same `SocketAddr` BEFORE closing old TCP
        let (mut tcp_new, task_new) = spawn_tcp_peer_stream(
            Arc::clone(&long_sig),
            shared_ctl_addr,
            long_shutdown.clone(),
        );
        // Synchronize: wait for new TCP to finish initial KeyExchange send so its `register_tcp_session`
        // has definitely overwritten `tcp_sessions[shared_ctl_addr]`.
        let _kx_first = tcp_new.recv_frame_timeout(Duration::from_secs(1)).await;

        // Step 3: Late reverse reply from P2 for old TCP's intent MUST NOT cross into new TCP!
        long_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(shared_ctl_addr)),
                    id: p2_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_p2,
                false,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_new, Duration::from_millis(120))
                .await
                .is_none(),
            "stale reverse reply owned by old_conn_id MUST NOT cross into newly installed TCP session"
        );

        // Step 4: New TCP initiates negotiation to P1; verify new conn_id != old_conn_id; then close old TCP!
        tcp_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives PunchHole from new TCP")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        let new_intent = long_hub
            .match_intent(shared_ctl_addr, Some(p1_id))
            .expect("new TCP intent must be registered");
        assert_ne!(new_intent.controller_conn_id, Some(old_conn_id));

        // Drop old TCP and assert old handler exits cleanly (`Ok(Ok(()))`) without removing new session/intent!
        drop(tcp_old);
        tokio::time::timeout(Duration::from_secs(2), task_old)
            .await
            .expect("old TCP task must exit promptly")
            .expect("old TCP task must not panic")
            .expect("old TCP handler must return Ok(())");
        assert_eq!(
            long_hub
                .match_intent(shared_ctl_addr, Some(p1_id))
                .and_then(|i| i.controller_conn_id),
            new_intent.controller_conn_id,
            "old TCP cleanup must preserve new TCP's hub intent"
        );

        // Step 5: Host P1 replies -> new TCP receives signed PunchHoleResponse with rotated PK!
        long_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(shared_ctl_addr)),
                    id: p1_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_p1,
                false,
            )
            .await;
        let handover_reply = recv_non_kx_msg(&mut tcp_new, Duration::from_secs(1))
            .await
            .expect("new TCP must still receive signed PunchHoleResponse after old TCP exits");
        let handover_pk = match handover_reply.union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r.pk,
            other => panic!("expected PunchHoleResponse on handover, got {other:?}"),
        };
        assert_eq!(
            verify_id_pk(&handover_pk, &server_vk).unwrap().pk.as_ref(),
            &p1_pk_rot,
            "fresh TCP connection after rotation must receive signature with rotated PK"
        );

        // Case A3-reverse (same-address, SAME-TARGET active new intent, SQLite + PG16):
        //   1) Old TCP initiates WebRTC PunchHole + ICE("sess-old-p1") to P1 (unanswered).
        //   2) New TCP takes over exact same `SocketAddr` BEFORE old TCP exits and initiates
        //      WebRTC PunchHole + ICE("sess-new-p1") to the SAME target P1.
        //   3) Late PunchHoleSent & late IceCandidate("sess-old-p1") arrive AFTER new_intent is
        //      active -> BOTH MUST be quarantined/dropped (never delivered to new TCP).
        //   4) Legitimate IceCandidate("sess-new-p1") & legitimate PunchHoleSent arrive ->
        //      BOTH MUST be delivered to new TCP!
        let same_target_addr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 85), 55005));
        let (mut tcp_st_old, task_st_old) = spawn_tcp_peer_stream(
            Arc::clone(&long_sig),
            same_target_addr,
            long_shutdown.clone(),
        );
        tcp_st_old
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: "v=0-offer-old".to_owned(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives PunchHole from tcp_st_old")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        tcp_st_old
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: p1_id.to_owned(),
                    socket_addr: Bytes::new(),
                    session_key: "sess-old-p1".to_owned(),
                    candidate: "candidate:ctrl-old".to_owned(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives ICE from tcp_st_old")
                .union,
            Some(rendezvous_message::Union::IceCandidate(_))
        ));
        let st_old_intent = long_hub
            .match_intent(same_target_addr, Some(p1_id))
            .expect("st_old intent registered");

        // New TCP takes over exact same address and negotiates the SAME target P1 BEFORE old exits
        let (mut tcp_st_new, task_st_new) = spawn_tcp_peer_stream(
            Arc::clone(&long_sig),
            same_target_addr,
            long_shutdown.clone(),
        );
        let _ = tcp_st_new.recv_frame_timeout(Duration::from_secs(1)).await;
        tcp_st_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: "v=0-offer-new".to_owned(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives PunchHole from tcp_st_new")
                .union,
            Some(rendezvous_message::Union::PunchHole(_))
        ));
        tcp_st_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: p1_id.to_owned(),
                    socket_addr: Bytes::new(),
                    session_key: "sess-new-p1".to_owned(),
                    candidate: "candidate:ctrl-new".to_owned(),
                })),
            })
            .await
            .unwrap();
        assert!(matches!(
            recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
                .await
                .expect("P1 receives ICE from tcp_st_new")
                .union,
            Some(rendezvous_message::Union::IceCandidate(_))
        ));
        let st_new_intent = long_hub
            .match_intent(same_target_addr, Some(p1_id))
            .expect("st_new intent active");
        assert_ne!(
            st_new_intent.controller_conn_id,
            st_old_intent.controller_conn_id
        );
        assert!(st_new_intent.intent_gen > st_old_intent.intent_gen);

        // Late old-round PunchHoleSent arrives AFTER new_intent is active -> MUST be quarantined/dropped!
        long_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(same_target_addr)),
                    id: p1_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    webrtc_sdp_answer: "v=0-answer-stale-old".to_owned(),
                    ..Default::default()
                },
                addr_p1,
                false,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_st_new, Duration::from_millis(120))
                .await
                .is_none(),
            "stale PunchHoleSent for old round MUST NOT be delivered to same-target new_intent"
        );
        // Late old-round reverse ICE ("sess-old-p1") -> MUST be dropped!
        long_sig
            .handle_ice_candidate(
                IceCandidate {
                    id: String::new(),
                    socket_addr: Bytes::from(AddrMangle::encode(same_target_addr)),
                    session_key: "sess-old-p1".to_owned(),
                    candidate: "candidate:host-stale-old".to_owned(),
                },
                addr_p1,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_st_new, Duration::from_millis(120))
                .await
                .is_none(),
            "stale reverse ICE for superseded session_key MUST NOT cross into new round"
        );

        // Legitimate new-round reverse ICE ("sess-new-p1") -> MUST arrive on tcp_st_new!
        long_sig
            .handle_ice_candidate(
                IceCandidate {
                    id: String::new(),
                    socket_addr: Bytes::from(AddrMangle::encode(same_target_addr)),
                    session_key: "sess-new-p1".to_owned(),
                    candidate: "candidate:host-fresh-new".to_owned(),
                },
                addr_p1,
            )
            .await;
        let fresh_ice = recv_non_kx_msg(&mut tcp_st_new, Duration::from_secs(1))
            .await
            .expect("legitimate new-round reverse ICE must reach tcp_st_new");
        assert!(matches!(
            fresh_ice.union,
            Some(rendezvous_message::Union::IceCandidate(c))
                if c.session_key == "sess-new-p1" && c.candidate == "candidate:host-fresh-new"
        ));

        // During the ambiguity window (old intent TTL not yet elapsed), even a SECOND unidentifiable
        // PunchHoleSent is conservatively dropped rather than guessing FIFO arrival order!
        long_sig
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(same_target_addr)),
                    id: p1_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    webrtc_sdp_answer: "v=0-answer-ambiguous-second".to_owned(),
                    ..Default::default()
                },
                addr_p1,
                false,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_st_new, Duration::from_millis(120))
                .await
                .is_none(),
            "unidentifiable PunchHoleSent MUST remain blocked for the entire ambiguity window (no FIFO counter guessing)"
        );

        drop(tcp_st_old);
        tokio::time::timeout(Duration::from_secs(2), task_st_old)
            .await
            .expect("tcp_st_old must exit promptly")
            .expect("tcp_st_old must not panic")
            .expect("tcp_st_old handler must return Ok(())");

        // Case A3-relay-ticket-handover (Path 2 host-initiated & Path 1 same-target handover):
        // Subcase 1 (Path 2): old PunchHole -> handover -> new PunchHole -> ANY unidentifiable
        // Path-2 fresh-UUID RelayResponse during the ambiguity window MUST be dropped WITHOUT
        // minting any relay ticket (no counter-decrement FIFO guessing).
        let relay_p2_addr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 86), 55006));
        let (mut tcp_r2_old, task_r2_old) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), relay_p2_addr, long_shutdown.clone());
        tcp_r2_old
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
            .await
            .expect("P1 receives PunchHole from tcp_r2_old");

        let (mut tcp_r2_new, task_r2_new) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), relay_p2_addr, long_shutdown.clone());
        let _ = tcp_r2_new.recv_frame_timeout(Duration::from_secs(1)).await;
        tcp_r2_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: p1_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
            .await
            .expect("P1 receives PunchHole from tcp_r2_new");

        for ambiguous_uuid in [
            "a3-stale-host-fallback-uuid",
            "a3-second-host-fallback-uuid",
        ] {
            long_sig
                .handle_relay_response(
                    RelayResponse {
                        socket_addr: Bytes::from(AddrMangle::encode(relay_p2_addr)),
                        uuid: ambiguous_uuid.to_owned(),
                        version: "1.5.0".to_owned(),
                        union: Some(relay_response::Union::Id(p1_id.to_owned())),
                        ..Default::default()
                    },
                    addr_p1,
                )
                .await;
            assert!(
                recv_non_kx_msg(&mut tcp_r2_new, Duration::from_millis(100))
                    .await
                    .is_none(),
                "unidentifiable Path-2 RelayResponse ({ambiguous_uuid}) MUST NOT cross during ambiguity window"
            );
            assert!(
                !long_hub.has_active_relay_ticket(ambiguous_uuid),
                "quarantined Path-2 RelayResponse ({ambiguous_uuid}) MUST NOT mint a relay ticket"
            );
        }

        // Subcase 2 (Path 1): old RequestRelay(old_uuid) -> handover -> new RequestRelay(new_uuid)
        // -> late old-UUID and unidentifiable empty-UUID RelayResponses are dropped during the
        //    ambiguity window, while a correlated new-UUID RelayResponse succeeds IMMEDIATELY!
        let relay_p1_addr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 87), 55007));
        let (mut tcp_r1_old, task_r1_old) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), relay_p1_addr, long_shutdown.clone());
        tcp_r1_old
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    id: p1_id.to_owned(),
                    uuid: "a3-old-ctrl-relay-uuid".to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
            .await
            .expect("P1 receives RequestRelay from tcp_r1_old");

        let (mut tcp_r1_new, task_r1_new) =
            spawn_tcp_peer_stream(Arc::clone(&long_sig), relay_p1_addr, long_shutdown.clone());
        let _ = tcp_r1_new.recv_frame_timeout(Duration::from_secs(1)).await;
        tcp_r1_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    id: p1_id.to_owned(),
                    uuid: "a3-new-ctrl-relay-uuid".to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut l_tcp_p1, Duration::from_secs(1))
            .await
            .expect("P1 receives RequestRelay from tcp_r1_new");

        // Late old-UUID RelayResponse -> dropped!
        long_sig
            .handle_relay_response(
                RelayResponse {
                    socket_addr: Bytes::from(AddrMangle::encode(relay_p1_addr)),
                    uuid: "a3-old-ctrl-relay-uuid".to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_p1,
            )
            .await;
        assert!(
            recv_non_kx_msg(&mut tcp_r1_new, Duration::from_millis(100))
                .await
                .is_none(),
            "late old-UUID RelayResponse must be dropped"
        );
        // Unidentifiable empty-UUID RelayResponses -> dropped for entire ambiguity window!
        for _ in 0..2 {
            long_sig
                .handle_relay_response(
                    RelayResponse {
                        socket_addr: Bytes::from(AddrMangle::encode(relay_p1_addr)),
                        uuid: String::new(),
                        version: "1.5.0".to_owned(),
                        ..Default::default()
                    },
                    addr_p1,
                )
                .await;
            assert!(
                recv_non_kx_msg(&mut tcp_r1_new, Duration::from_millis(80))
                    .await
                    .is_none(),
                "unidentifiable empty-UUID RelayResponse must stay blocked during ambiguity window"
            );
        }
        // Correlated new-UUID RelayResponse -> fast-path delivered IMMEDIATELY!
        long_sig
            .handle_relay_response(
                RelayResponse {
                    socket_addr: Bytes::from(AddrMangle::encode(relay_p1_addr)),
                    uuid: "a3-new-ctrl-relay-uuid".to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                addr_p1,
            )
            .await;
        let fresh_rr1 = recv_non_kx_msg(&mut tcp_r1_new, Duration::from_secs(1))
            .await
            .expect("correlated new-UUID RelayResponse must reach tcp_r1_new immediately");
        assert!(matches!(
            fresh_rr1.union,
            Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == "a3-new-ctrl-relay-uuid"
        ));

        drop((
            l_tcp_p1,
            l_tcp_p2,
            tcp_ctl_a2a,
            tcp_ctl_a2,
            tcp_new,
            tcp_st_new,
            tcp_r2_old,
            tcp_r2_new,
            tcp_r1_old,
            tcp_r1_new,
        ));
        long_shutdown.cancel();
        for task in [
            l_task_p1,
            l_task_p2,
            task_ctl_a2a,
            task_ctl_a2,
            task_new,
            task_st_new,
            task_r2_old,
            task_r2_new,
            task_r1_old,
            task_r1_new,
        ] {
            let res = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("TCP handler task must exit on shutdown")
                .expect("TCP handler task must not panic");
            assert!(res.is_ok(), "TCP handler must exit cleanly: {res:?}");
        }
    }

    shutdown.cancel();
}

/// #1-B (P2): Verifies (a) a delayed same-device TCP heartbeat racing with a same-device UDP
/// `RegisterPk` switch cannot overwrite the newer UDP endpoint, and (b) a transient DB read
/// error in `send_to_peer` / `refresh_tcp_peer_heartbeat` never evicts a healthy TCP route.
#[tokio::test]
async fn same_device_tcp_heartbeat_race_and_transient_db_error_preserve_routes() {
    struct ControlledPeerStore {
        peers: RwLock<HashMap<String, PeerRecord>>,
        pause_get: AtomicBool,
        fail_get: AtomicBool,
        entered_pause: Notify,
        release_pause: Notify,
    }

    impl PeerStore for ControlledPeerStore {
        async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>, CoreError> {
            if self.pause_get.swap(false, Ordering::SeqCst) {
                self.entered_pause.notify_one();
                self.release_pause.notified().await;
            }
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(CoreError::Store("simulated transient DB error".to_owned()));
            }
            Ok(self.peers.read().unwrap().get(peer_id).cloned())
        }

        async fn upsert_peer(&self, record: PeerRecord) -> Result<(), CoreError> {
            self.peers
                .write()
                .unwrap()
                .insert(record.peer_id.clone(), record);
            Ok(())
        }

        async fn register_peer_pk(
            &self,
            record: PeerRecord,
        ) -> Result<RegisterPkOutcome, CoreError> {
            self.peers
                .write()
                .unwrap()
                .insert(record.peer_id.clone(), record);
            Ok(RegisterPkOutcome::Ok)
        }

        async fn register_peer_pk_with_binding(
            &self,
            mut record: PeerRecord,
        ) -> Result<(RegisterPkOutcome, Option<PeerBinding>), CoreError> {
            let binding = PeerBinding {
                device_id: format!("dev-{}", record.peer_id),
                binding_version: 1,
            };
            record.binding = Some(binding.clone());
            self.peers
                .write()
                .unwrap()
                .insert(record.peer_id.clone(), record);
            Ok((RegisterPkOutcome::Ok, Some(binding)))
        }
    }

    let store = Arc::new(ControlledPeerStore {
        peers: RwLock::new(HashMap::new()),
        pause_get: AtomicBool::new(false),
        fail_get: AtomicBool::new(false),
        entered_pause: Notify::new(),
        release_pause: Notify::new(),
    });
    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let (signal, mut udp_rx) = SignalState::new(
        SignalConfig::default(),
        keys,
        Arc::clone(&hub),
        Arc::clone(&store),
        Arc::new(AllowAllHook),
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    // Case 1: Same-device TCP heartbeat pauses in `get_peer` while same device switches to UDP.
    let pid_race = "630000001";
    let addr_tcp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 81), 45001));
    let addr_udp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 81), 45002));
    let addr_ctl = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 81), 55001));

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let mut tcp_x = FramedStream::new(client_io, 1024 * 1024);
    let sig_bg = Arc::clone(&signal);
    let sd_bg = shutdown.clone();
    let task_x = tokio::spawn(async move {
        let _ = handle_tcp_signal_stream(sig_bg, server_io, addr_tcp, sd_bg).await;
    });

    tcp_x
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: pid_race.to_owned(),
                uuid: Bytes::from_static(b"race-uuid-1"),
                pk: Bytes::copy_from_slice(&[0x33u8; 32]),
                old_id: String::new(),
                no_register_device: false,
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut tcp_x, Duration::from_secs(2))
        .await
        .expect("TCP register ok");

    // Arm pause on next `get_peer` and send a REAL wire TCP heartbeat that stalls inside DB read
    store.pause_get.store(true, Ordering::SeqCst);
    tcp_x.send_heartbeat().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), store.entered_pause.notified())
        .await
        .expect("wire TCP heartbeat entered paused get_peer");

    // Same device switches to UDP while TCP heartbeat is still awaiting DB
    let (udp_reg_resp, _) = signal
        .handle_register_pk(
            RegisterPk {
                id: pid_race.to_owned(),
                uuid: Bytes::from_static(b"race-uuid-1"),
                pk: Bytes::copy_from_slice(&[0x33u8; 32]),
                old_id: String::new(),
                no_register_device: false,
            },
            addr_udp,
            false,
        )
        .await;
    assert_eq!(udp_reg_resp.result, register_pk_response::Result::Ok as i32);

    // Release the delayed TCP heartbeat -> old TCP task exits cleanly & MUST NOT overwrite UDP!
    store.release_pause.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), task_x)
        .await
        .expect("#1-B: superseded TCP stream must exit cleanly after delayed heartbeat completes")
        .unwrap();
    let imm = signal
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: pid_race.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            },
            addr_ctl,
            false,
        )
        .await;
    assert!(imm.is_none());
    let (_, udp_dest) = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
        .await
        .expect("#1-B: PunchHole must still route to newer UDP endpoint")
        .unwrap();
    assert_eq!(udp_dest, addr_udp);
    drop(tcp_x);

    // Case 2: Transient DB read error in `send_to_peer` & wire TCP heartbeat
    // MUST NOT evict a healthy TCP peer route.
    let pid_err = "630000002";
    let addr_y = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 82), 45003));
    let (client_y, server_y) = tokio::io::duplex(16 * 1024);
    let mut tcp_y = FramedStream::new(client_y, 1024 * 1024);
    let sig_y = Arc::clone(&signal);
    let sd_y = shutdown.clone();
    let task_y = tokio::spawn(async move {
        let _ = handle_tcp_signal_stream(sig_y, server_y, addr_y, sd_y).await;
    });
    tcp_y
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: pid_err.to_owned(),
                uuid: Bytes::from_static(b"err-uuid-2"),
                pk: Bytes::copy_from_slice(&[0x44u8; 32]),
                old_id: String::new(),
                no_register_device: false,
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut tcp_y, Duration::from_secs(2))
        .await
        .expect("TCP Y register ok");

    // Inject transient DB read failure and send a wire heartbeat + send_to_peer
    store.fail_get.store(true, Ordering::SeqCst);
    tcp_y.send_heartbeat().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !task_y.is_finished(),
        "#1-B: transient DB read error during wire TCP heartbeat must keep healthy TCP channel alive"
    );
    let sent_during_err = signal
        .send_to_peer(pid_err, RendezvousMessage { union: None })
        .await;
    assert!(
        !sent_during_err,
        "#1-B: send_to_peer must fail closed during transient DB error"
    );

    // DB recovers -> original healthy TCP channel MUST still be present and receive signaling!
    store.fail_get.store(false, Ordering::SeqCst);
    let imm_y = signal
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: pid_err.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            },
            addr_ctl,
            false,
        )
        .await;
    assert!(imm_y.is_none());
    let got_y = recv_non_kx_msg(&mut tcp_y, Duration::from_secs(1))
        .await
        .expect("#1-B: healthy TCP channel must still deliver PunchHole after transient DB error");
    assert!(matches!(
        got_y.union,
        Some(rendezvous_message::Union::PunchHole(_))
    ));

    // Case 3 (#1-B P2): Same-device overlapping TCP reconnect disconnect window.
    // Old TCP conn 1 closes AFTER new TCP conn 2 updated Hub presence to `addr_z2` but BEFORE
    // conn 2 replaced `tcp_peers`: conn 1's cleanup MUST NOT mark conn 2 offline!
    let pid_overlap = "630000003";
    let addr_z1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 83), 45011));
    let addr_z2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 83), 45012));
    let (client_z1, server_z1) = tokio::io::duplex(16 * 1024);
    let mut tcp_z1 = FramedStream::new(client_z1, 1024 * 1024);
    let sig_z1 = Arc::clone(&signal);
    let sd_z1 = shutdown.clone();
    let task_z1 = tokio::spawn(async move {
        let _ = handle_tcp_signal_stream(sig_z1, server_z1, addr_z1, sd_z1).await;
    });
    tcp_z1
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: pid_overlap.to_owned(),
                uuid: Bytes::from_static(b"overlap-uuid-3"),
                pk: Bytes::copy_from_slice(&[0x55u8; 32]),
                old_id: String::new(),
                no_register_device: false,
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut tcp_z1, Duration::from_secs(2))
        .await
        .expect("TCP Z1 register ok");

    // Step A: Simulate conn 2 updating Hub presence to `addr_z2` BEFORE installing `tx2` in `tcp_peers`
    let (reg_z2_early, _) = signal
        .handle_register_pk(
            RegisterPk {
                id: pid_overlap.to_owned(),
                uuid: Bytes::from_static(b"overlap-uuid-3"),
                pk: Bytes::copy_from_slice(&[0x55u8; 32]),
                old_id: String::new(),
                no_register_device: false,
            },
            addr_z2,
            true,
        )
        .await;
    assert_eq!(reg_z2_early.result, register_pk_response::Result::Ok as i32);

    // Step B: Old conn 1 disconnects right in that interleaving window (removes tx1 & runs cleanup)
    drop(tcp_z1);
    tokio::time::timeout(Duration::from_secs(2), task_z1)
        .await
        .expect("old TCP Z1 exits cleanly")
        .unwrap();

    // Conn 2's presence MUST remain online at `addr_z2`!
    assert!(
        signal.is_peer_online_verified(pid_overlap).await,
        "#1-B: overlapping old TCP disconnect must not mark newer TCP connection offline"
    );
    assert_eq!(
        hub.get_peer_presence(pid_overlap)
            .expect("presence present")
            .socket_addr,
        addr_z2
    );

    // Step C: Complete live conn 2 TCP stream -> heartbeat stays open, receives PunchHole, and
    // genuine disconnect of conn 2 transitions the peer to offline.
    let (client_z2, server_z2) = tokio::io::duplex(16 * 1024);
    let mut tcp_z2 = FramedStream::new(client_z2, 1024 * 1024);
    let sig_z2 = Arc::clone(&signal);
    let sd_z2 = shutdown.clone();
    let task_z2 = tokio::spawn(async move {
        let _ = handle_tcp_signal_stream(sig_z2, server_z2, addr_z2, sd_z2).await;
    });
    tcp_z2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: pid_overlap.to_owned(),
                uuid: Bytes::from_static(b"overlap-uuid-3"),
                pk: Bytes::copy_from_slice(&[0x55u8; 32]),
                old_id: String::new(),
                no_register_device: false,
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut tcp_z2, Duration::from_secs(2))
        .await
        .expect("TCP Z2 register ok");
    tcp_z2.send_heartbeat().await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !task_z2.is_finished(),
        "#1-B: new TCP Z2 must remain open on subsequent heartbeats"
    );
    let imm_z2 = signal
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: pid_overlap.to_owned(),
                licence_key: pub_key,
                ..Default::default()
            },
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 83), 55003)),
            false,
        )
        .await;
    assert!(imm_z2.is_none());
    let got_z2 = recv_non_kx_msg(&mut tcp_z2, Duration::from_secs(1))
        .await
        .expect("#1-B: new TCP Z2 receives PunchHole cleanly");
    assert!(matches!(
        got_z2.union,
        Some(rendezvous_message::Union::PunchHole(_))
    ));

    // Genuine disconnect of active conn 2 MUST mark the peer offline!
    drop(tcp_z2);
    tokio::time::timeout(Duration::from_secs(2), task_z2)
        .await
        .expect("active TCP Z2 exits cleanly")
        .unwrap();
    assert!(
        !signal.is_peer_online_verified(pid_overlap).await,
        "#1-B: genuine disconnect of active TCP Z2 must transition peer to offline"
    );

    shutdown.cancel();
    drop(tcp_y);
    let _ = tokio::time::timeout(Duration::from_secs(2), task_y).await;
}

#[tokio::test]
async fn sqlite_signal_binding_identity_e2e() {
    let file = NamedTempFile::new().unwrap();
    let mk = MasterKey::generate();
    let store = Store::connect_sqlite_file(file.path(), mk.db_envelope().unwrap())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    run_signal_binding_identity_suite(&store).await;
    store.close().await;
}

#[tokio::test]
async fn postgres_signal_binding_identity_e2e() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!(
                "CI-1: CI requires CINDER_TEST_POSTGRES_URL so postgres_signal_binding_identity_e2e never silently skips"
            );
        }
        eprintln!(
            "skipping postgres_signal_binding_identity_e2e: CINDER_TEST_POSTGRES_URL not set"
        );
        return;
    };
    let test_schema = format!("cinder_sig_{}", Uuid::now_v7().simple());
    let admin_store =
        Store::connect_postgres(&base_pg_url, MasterKey::generate().db_envelope().unwrap())
            .await
            .expect("connect PG admin");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create isolated signal schema");

    let sep = if base_pg_url.contains('?') { '&' } else { '?' };
    let pg_url = format!("{base_pg_url}{sep}options=-csearch_path%3D{test_schema}");
    let store = Store::connect_postgres(&pg_url, MasterKey::generate().db_envelope().unwrap())
        .await
        .expect("connect PG schema");
    store.migrate().await.expect("migrate PG schema");

    run_signal_binding_identity_suite(&store).await;
    eprintln!("[PG16 SIGNAL BINDING SUITE] PASS on isolated schema {test_schema}");

    store.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop isolated signal schema");
    admin_store.close().await;
}

/// Deterministic sync-point concurrency test verifying all CAS invariants under TCP handover:
/// 1) Superseded old TCP task paused inside `get_peer()` cannot overwrite new TCP's intent on resume.
/// 2) `handle_relay_response` paused inside `get_peer()` while the intent is terminated drops the
///    reply AND mints NO relay ticket.
/// 3) `prune_expired()` and `match_intent()` after an older intent's TTL cannot delete a newly
///    installed intent's owner or generation, and the new connection still completes negotiation.
#[tokio::test]
async fn signaling_handover_cas_overwrite_expiry_and_mid_lookup_termination() {
    struct SyncPeerStore {
        peers: RwLock<HashMap<String, PeerRecord>>,
        pause_next_get: AtomicBool,
        entered_pause: Notify,
        release_pause: Notify,
    }

    impl PeerStore for SyncPeerStore {
        async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>, CoreError> {
            if self.pause_next_get.swap(false, Ordering::SeqCst) {
                self.entered_pause.notify_one();
                self.release_pause.notified().await;
            }
            Ok(self.peers.read().unwrap().get(peer_id).cloned())
        }

        async fn upsert_peer(&self, record: PeerRecord) -> Result<(), CoreError> {
            self.peers
                .write()
                .unwrap()
                .insert(record.peer_id.clone(), record);
            Ok(())
        }

        async fn register_peer_pk(
            &self,
            record: PeerRecord,
        ) -> Result<RegisterPkOutcome, CoreError> {
            self.peers
                .write()
                .unwrap()
                .insert(record.peer_id.clone(), record);
            Ok(RegisterPkOutcome::Ok)
        }

        async fn register_peer_pk_with_binding(
            &self,
            mut record: PeerRecord,
        ) -> Result<(RegisterPkOutcome, Option<PeerBinding>), CoreError> {
            let binding = PeerBinding {
                device_id: format!("dev-{}", record.peer_id),
                binding_version: 1,
            };
            record.binding = Some(binding.clone());
            self.peers
                .write()
                .unwrap()
                .insert(record.peer_id.clone(), record);
            Ok((RegisterPkOutcome::Ok, Some(binding)))
        }
    }

    let p1_id = "680000001";
    let p2_id = "680000002";
    let p1_pk = [0x91u8; 32];
    let p2_pk = [0x92u8; 32];
    let addr_p1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 91), 49101));
    let addr_p2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 92), 49102));

    let store = Arc::new(SyncPeerStore {
        peers: RwLock::new(HashMap::new()),
        pause_next_get: AtomicBool::new(false),
        entered_pause: Notify::new(),
        release_pause: Notify::new(),
    });
    let keys = ServerKeys::generate();
    let server_vk = keys.verifying_key();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = SignalConfig {
        presence_ttl: Duration::from_secs(30),
        intent_ttl: Duration::from_secs(5),
        tcp_idle_timeout: Duration::from_secs(10),
        ..SignalConfig::default()
    };
    let (signal, _udp_rx) = SignalState::new(
        cfg,
        keys,
        Arc::clone(&hub),
        Arc::clone(&store),
        Arc::new(AllowAllHook),
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    let (mut host_p1, task_p1) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_p1, shutdown.clone());
    let (mut host_p2, task_p2) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_p2, shutdown.clone());
    for (s, pid, hw, pk) in [
        (&mut host_p1, p1_id, b"hw-cas-p1".as_slice(), p1_pk),
        (&mut host_p2, p2_id, b"hw-cas-p2".as_slice(), p2_pk),
    ] {
        s.send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: pid.to_owned(),
                uuid: Bytes::copy_from_slice(hw),
                pk: Bytes::copy_from_slice(&pk),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let reg = recv_non_kx_msg(s, Duration::from_secs(1))
            .await
            .expect("host RegisterPkResponse");
        assert!(matches!(
            reg.union,
            Some(rendezvous_message::Union::RegisterPkResponse(r))
                if r.result == register_pk_response::Result::Ok as i32
        ));
    }

    // --- Sync-Point 1: Superseded old TCP paused in get_peer() cannot overwrite new TCP's intent ---
    let addr_sp1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 91), 56001));
    let (mut tcp_old, task_old) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_sp1, shutdown.clone());
    let _ = tcp_old.recv_frame_timeout(Duration::from_secs(1)).await;

    // Arm pause for old TCP's `get_peer(p1_id)` inside `handle_punch_hole_request_inner`
    store.pause_next_get.store(true, Ordering::SeqCst);
    tcp_old
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), store.entered_pause.notified())
        .await
        .expect("old TCP must pause inside get_peer()");

    // While old TCP is paused, new TCP takes over exact same `addr_sp1` and establishes intent to P2
    let (mut tcp_new, task_new) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_sp1, shutdown.clone());
    let _ = tcp_new.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_new
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p2_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p2, Duration::from_secs(1))
        .await
        .expect("P2 receives PunchHole from new TCP");
    let new_intent_before = hub
        .match_intent(addr_sp1, Some(p2_id))
        .expect("new TCP intent to P2 must be installed");

    // Release old TCP -> it MUST fail closed with Offline AND leave new TCP's intent untouched!
    store.release_pause.notify_one();
    let old_resp = recv_non_kx_msg(&mut tcp_old, Duration::from_secs(1))
        .await
        .expect("superseded old TCP must receive Offline response");
    assert!(matches!(
        old_resp.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if r.failure == punch_hole_response::Failure::Offline as i32
    ));
    assert!(
        recv_non_kx_msg(&mut host_p1, Duration::from_millis(120))
            .await
            .is_none(),
        "superseded old TCP must NOT forward PunchHole to P1 after takeover"
    );
    let new_intent_after = hub
        .match_intent(addr_sp1, Some(p2_id))
        .expect("new TCP intent to P2 must survive old TCP completion");
    assert_eq!(
        new_intent_after.controller_conn_id,
        new_intent_before.controller_conn_id
    );
    assert_eq!(new_intent_after.intent_gen, new_intent_before.intent_gen);

    // Confirm new TCP completes its negotiation with P2 cleanly
    signal
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(addr_sp1)),
                id: p2_id.to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            addr_p2,
            false,
        )
        .await;
    let new_p2_reply = recv_non_kx_msg(&mut tcp_new, Duration::from_secs(1))
        .await
        .expect("new TCP must still receive P2 PunchHoleResponse");
    assert!(matches!(
        new_p2_reply.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if verify_id_pk(&r.pk, &server_vk).unwrap().pk.as_ref() == p2_pk
    ));

    // --- Sync-Point 2: Intent terminated WHILE handle_relay_response is paused in get_peer() ---
    let addr_sp2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 92), 56002));
    let (mut tcp_sp2, task_sp2) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_sp2, shutdown.clone());
    let _ = tcp_sp2.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_sp2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p1, Duration::from_secs(1))
        .await
        .expect("P1 receives PunchHole from tcp_sp2");

    // Pause `handle_relay_response` inside `verify_reverse_intent -> get_peer(p1_id)`
    let mid_lookup_uuid = "sp2-terminated-mid-lookup-uuid";
    store.pause_next_get.store(true, Ordering::SeqCst);
    let sig_rr = Arc::clone(&signal);
    let rr_task = tokio::spawn(async move {
        sig_rr
            .handle_relay_response(
                RelayResponse {
                    socket_addr: Bytes::from(AddrMangle::encode(addr_sp2)),
                    uuid: mid_lookup_uuid.to_owned(),
                    version: "1.5.0".to_owned(),
                    union: Some(relay_response::Union::Id(p1_id.to_owned())),
                    ..Default::default()
                },
                addr_p1,
            )
            .await;
    });
    tokio::time::timeout(Duration::from_secs(2), store.entered_pause.notified())
        .await
        .expect("handle_relay_response must pause inside get_peer()");

    // While `handle_relay_response` is paused, controller switches target to P2 -> terminates intent!
    tcp_sp2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p2_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let switch_offline = recv_non_kx_msg(&mut tcp_sp2, Duration::from_secs(1))
        .await
        .expect("target switch must return Offline immediately");
    assert!(matches!(
        switch_offline.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if r.failure == punch_hole_response::Failure::Offline as i32
    ));
    assert!(
        hub.match_intent(addr_sp2, Some(p1_id))
            .is_some_and(|i| i.terminated),
        "intent must be terminated before resuming handle_relay_response"
    );

    // Resume `handle_relay_response`: MUST drop reply AND MUST NOT mint any relay ticket!
    store.release_pause.notify_one();
    tokio::time::timeout(Duration::from_secs(2), rr_task)
        .await
        .expect("rr_task must finish")
        .expect("rr_task must not panic");
    assert!(
        !hub.has_active_relay_ticket(mid_lookup_uuid),
        "RelayResponse whose intent was terminated during DB lookup MUST NOT mint a relay ticket"
    );
    assert!(
        recv_non_kx_msg(&mut tcp_sp2, Duration::from_millis(120))
            .await
            .is_none(),
        "RelayResponse whose intent was terminated during DB lookup MUST NOT be delivered"
    );

    // --- Sync-Point 3: Short-TTL expiry sweep after handover preserves fresh intent ---
    let short_hub = Arc::new(RuntimeHub::new());
    let short_cfg = SignalConfig {
        presence_ttl: Duration::from_secs(30),
        intent_ttl: Duration::from_millis(80),
        tcp_idle_timeout: Duration::from_secs(10),
        ..SignalConfig::default()
    };
    let (short_sig, _short_udp_rx) = SignalState::new(
        short_cfg,
        signal.keys().clone(),
        Arc::clone(&short_hub),
        Arc::clone(&store),
        Arc::new(AllowAllHook),
    );
    let short_sig = Arc::new(short_sig);
    let short_shutdown = CancellationToken::new();
    let (mut sp3_host_p1, sp3_task_p1) =
        spawn_tcp_peer_stream(Arc::clone(&short_sig), addr_p1, short_shutdown.clone());
    sp3_host_p1
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: p1_id.to_owned(),
                uuid: Bytes::from_static(b"hw-cas-p1"),
                pk: Bytes::copy_from_slice(&p1_pk),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut sp3_host_p1, Duration::from_secs(1))
        .await
        .expect("sp3 host RegisterPkResponse");

    let addr_sp3 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 93), 56003));
    let (mut sp3_old, sp3_task_old) =
        spawn_tcp_peer_stream(Arc::clone(&short_sig), addr_sp3, short_shutdown.clone());
    let _ = sp3_old.recv_frame_timeout(Duration::from_secs(1)).await;
    sp3_old
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut sp3_host_p1, Duration::from_secs(1))
        .await
        .expect("sp3 P1 receives old PunchHole");

    // Wait 55ms, then install new TCP & fresh intent (expires at ~135ms), then wait 35ms (old
    // intent's 80ms deadline has elapsed while new intent still has ~45ms left) and run prune_expired!
    tokio::time::sleep(Duration::from_millis(55)).await;
    let (mut sp3_new, sp3_task_new) =
        spawn_tcp_peer_stream(Arc::clone(&short_sig), addr_sp3, short_shutdown.clone());
    let _ = sp3_new.recv_frame_timeout(Duration::from_secs(1)).await;
    sp3_new
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut sp3_host_p1, Duration::from_secs(1))
        .await
        .expect("sp3 P1 receives new PunchHole");
    let sp3_new_intent = short_hub
        .match_intent(addr_sp3, Some(p1_id))
        .expect("sp3 new intent active");

    tokio::time::sleep(Duration::from_millis(35)).await;
    short_hub.prune_expired();
    let sp3_after_prune = short_hub
        .match_intent(addr_sp3, Some(p1_id))
        .expect("prune_expired at old deadline must preserve fresh intent");
    assert_eq!(
        sp3_after_prune.controller_conn_id,
        sp3_new_intent.controller_conn_id
    );
    assert_eq!(sp3_after_prune.intent_gen, sp3_new_intent.intent_gen);

    // Old quarantine expired (>80ms), so new TCP receives its legitimate host reply immediately!
    short_sig
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(addr_sp3)),
                id: p1_id.to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            addr_p1,
            false,
        )
        .await;
    let sp3_reply = recv_non_kx_msg(&mut sp3_new, Duration::from_secs(1))
        .await
        .expect("sp3 new TCP must receive PunchHoleResponse after old TTL expiry");
    assert!(matches!(
        sp3_reply.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if verify_id_pk(&r.pk, &server_vk).unwrap().pk.as_ref() == p1_pk
    ));

    drop((
        host_p1,
        host_p2,
        tcp_old,
        tcp_new,
        tcp_sp2,
        sp3_host_p1,
        sp3_old,
        sp3_new,
    ));
    shutdown.cancel();
    short_shutdown.cancel();
    for task in [
        task_p1,
        task_p2,
        task_old,
        task_new,
        task_sp2,
        sp3_task_p1,
        sp3_task_old,
        sp3_task_new,
    ] {
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("task must exit promptly")
            .expect("task must not panic");
        assert!(res.is_ok(), "TCP handler must return Ok(()): {res:?}");
    }
}

/// Verifies that the time-bounded handover ambiguity window NEVER guesses FIFO arrival order
/// across all four arrival scenarios (old-before-new, new-before-old, old-absent, old-duplicate),
/// isolates UDP -> TCP same-address takeover, preserves immediate delivery for protocol-correlated
/// `RequestRelay(uuid)` / `IceCandidate(session_key)`, and recovers deterministically once the
/// ambiguity window expires.
#[tokio::test]
async fn signaling_handover_ambiguity_window_all_orderings_and_udp_to_tcp_isolation() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let server_vk = keys.verifying_key();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let intent_ttl = Duration::from_millis(140);
    let cfg = SignalConfig {
        presence_ttl: Duration::from_secs(30),
        intent_ttl,
        tcp_idle_timeout: Duration::from_secs(10),
        ..SignalConfig::default()
    };
    let (signal, _udp_rx) = SignalState::new(
        cfg,
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    let host_id = "690000001";
    let host_pk = [0xA7u8; 32];
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 120), 49201));
    let (mut host_tcp, host_task) =
        spawn_tcp_peer_stream(Arc::clone(&signal), host_addr, shutdown.clone());
    host_tcp
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: host_id.to_owned(),
                uuid: Bytes::from_static(b"hw-ambig-host"),
                pk: Bytes::copy_from_slice(&host_pk),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host registered");

    // 1. Test all 4 arrival orderings under TCP -> TCP handover:
    //    - old-before-new: [stale, fresh] -> BOTH blocked during window (0 stale delivered, 0 stale ticket)
    //    - new-before-old: [fresh, stale] -> BOTH blocked during window (stale CANNOT slip through 2nd!)
    //    - old-absent:     [fresh]        -> blocked during window, succeeds cleanly after window expiry
    //    - old-duplicate:  [stale, stale, fresh] -> ALL blocked during window (duplicate CANNOT leak!)
    let scenarios: &[(&str, u16, &[&str])] = &[
        ("old-before-new", 57101, &["stale-1", "fresh-1"]),
        ("new-before-old", 57102, &["fresh-2", "stale-2"]),
        ("old-absent", 57103, &["fresh-3"]),
        ("old-duplicate", 57104, &["stale-4a", "stale-4b", "fresh-4"]),
    ];

    for (name, port, arrivals) in scenarios {
        let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 120), *port));
        let (mut tcp_old, task_old) =
            spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
        let _ = tcp_old.recv_frame_timeout(Duration::from_secs(1)).await;
        tcp_old
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: host_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
            .await
            .expect("host receives old PunchHole");

        // Handover to new TCP on exact same SocketAddr after 30ms
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (mut tcp_new, task_new) =
            spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
        let _ = tcp_new.recv_frame_timeout(Duration::from_secs(1)).await;
        tcp_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: host_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
            .await
            .expect("host receives new PunchHole");

        // Replay the scenario's unidentifiable Path-2 RelayResponses + PunchHoleSent inside window
        for tag in *arrivals {
            let uuid = format!("ambig-{name}-{tag}");
            signal
                .handle_relay_response(
                    RelayResponse {
                        socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                        uuid: uuid.clone(),
                        version: "1.5.0".to_owned(),
                        union: Some(relay_response::Union::Id(host_id.to_owned())),
                        ..Default::default()
                    },
                    host_addr,
                )
                .await;
            assert!(
                !hub.has_active_relay_ticket(&uuid),
                "scenario {name}: unidentifiable Path-2 reply ({uuid}) must NEVER mint a ticket during ambiguity window"
            );
            signal
                .handle_punch_hole_sent(
                    PunchHoleSent {
                        socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                        id: host_id.to_owned(),
                        version: "1.5.0".to_owned(),
                        ..Default::default()
                    },
                    host_addr,
                    false,
                )
                .await;
        }
        assert!(
            recv_non_kx_msg(&mut tcp_new, Duration::from_millis(35))
                .await
                .is_none(),
            "scenario {name}: ZERO unidentifiable replies may cross into tcp_new during ambiguity window"
        );

        // Once the old intent's ambiguity window expires (>140ms), retry on tcp_new succeeds cleanly!
        tokio::time::sleep(Duration::from_millis(125)).await;
        tcp_new
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: host_id.to_owned(),
                        licence_key: pub_key.clone(),
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();
        let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
            .await
            .expect("host receives post-window retry PunchHole");
        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                    id: host_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    ..Default::default()
                },
                host_addr,
                false,
            )
            .await;
        let recovered = recv_non_kx_msg(&mut tcp_new, Duration::from_secs(1))
            .await
            .unwrap_or_else(|| panic!("scenario {name}: post-window reply must recover cleanly"));
        assert!(matches!(
            recovered.union,
            Some(rendezvous_message::Union::PunchHoleResponse(r))
                if verify_id_pk(&r.pk, &server_vk).unwrap().pk.as_ref() == host_pk
        ));

        drop((tcp_old, tcp_new));
        let _ = tokio::time::timeout(Duration::from_secs(2), task_old).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_new).await;
    }

    // 2. UDP -> TCP same-address takeover isolation:
    //    Stateless UDP PunchHoleRequest -> immediate TCP session on the exact same SocketAddr ->
    //    unidentifiable late replies are quarantined during UDP's window (0 stale ticket/delivery),
    //    while correlated RequestRelay(new_uuid) works immediately AND post-window PunchHole recovers!
    let udp_to_tcp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 121), 57201));
    let udp_imm = signal
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: host_id.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            },
            udp_to_tcp_addr,
            true,
        )
        .await;
    assert!(udp_imm.is_none());
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives initial UDP PunchHole");

    // TCP session takes over exact same SocketAddr while UDP intent is unexpired
    let (mut tcp_takeover, task_takeover) =
        spawn_tcp_peer_stream(Arc::clone(&signal), udp_to_tcp_addr, shutdown.clone());
    let _ = tcp_takeover
        .recv_frame_timeout(Duration::from_secs(1))
        .await;
    tcp_takeover
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: host_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives TCP takeover PunchHole");

    // Late unidentifiable PunchHoleSent & Path-2 RelayResponse from old UDP round MUST be quarantined
    let stale_udp_uuid = "udp-to-tcp-stale-fallback-uuid";
    signal
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(udp_to_tcp_addr)),
                id: host_id.to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
            false,
        )
        .await;
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(udp_to_tcp_addr)),
                uuid: stale_udp_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(host_id.to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    assert!(
        !hub.has_active_relay_ticket(stale_udp_uuid),
        "UDP->TCP takeover: quarantined Path-2 RelayResponse must NOT mint a ticket"
    );
    assert!(
        recv_non_kx_msg(&mut tcp_takeover, Duration::from_millis(60))
            .await
            .is_none(),
        "UDP->TCP takeover: late UDP-era unidentifiable replies must NOT reach new TCP session"
    );

    // Correlated Path-1 RequestRelay(uuid) works IMMEDIATELY even inside the UDP->TCP window!
    let corr_uuid = "udp-to-tcp-correlated-uuid";
    tcp_takeover
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: host_id.to_owned(),
                uuid: corr_uuid.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives correlated RequestRelay");
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(udp_to_tcp_addr)),
                uuid: corr_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    let corr_reply = recv_non_kx_msg(&mut tcp_takeover, Duration::from_secs(1))
        .await
        .expect("UDP->TCP takeover: correlated RequestRelay reply must succeed immediately");
    assert!(matches!(
        corr_reply.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == corr_uuid
    ));

    drop((tcp_takeover, host_tcp));
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), task_takeover).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), host_task).await;
    store.close().await;
}

/// P3: Verifies that `SignalState::send_udp` returns accurate enqueue feedback (`bool`) so full
/// or closed UDP outbound queues trigger `rollback_outbound_*`, fail closed with Offline /
/// refuse_reason, and revoke unclaimed relay tickets instead of silently dropping frames.
#[tokio::test]
async fn udp_outbound_queue_full_and_closed_rollbacks_and_revokes_tickets() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    // Capacity = 1 so we can deterministically fill the UDP outbound queue
    let (signal, udp_rx) = SignalState::new_with_udp_capacity(
        SignalConfig::default(),
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
        1,
    );
    let signal = Arc::new(signal);

    let host_id = "690000099";
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 199), 49999));
    let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 199), 59999));

    let (reg_resp, _) = signal
        .handle_register_pk(
            RegisterPk {
                id: host_id.to_owned(),
                uuid: Bytes::from_static(b"hw-udp-q-host"),
                pk: Bytes::copy_from_slice(&[0x77u8; 32]),
                ..Default::default()
            },
            host_addr,
            false,
        )
        .await;
    assert_eq!(reg_resp.result, register_pk_response::Result::Ok as i32);

    // Fill the single UDP queue slot
    assert!(
        signal
            .send_udp(RendezvousMessage { union: None }, host_addr)
            .await,
        "first UDP enqueue into empty capacity-1 queue must return true"
    );
    assert!(
        !signal
            .send_udp(RendezvousMessage { union: None }, host_addr)
            .await,
        "second UDP enqueue into full capacity-1 queue must return false"
    );

    // 1. PunchHoleRequest to UDP host while UDP queue is FULL -> must return Failure::Offline
    //    AND roll back `outstanding_punch_replies` to 0!
    let ph_resp = signal
        .handle_punch_hole_request(
            PunchHoleRequest {
                id: host_id.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            },
            ctl_addr,
            true,
        )
        .await
        .expect("full UDP queue must fail closed with immediate PunchHoleResponse::Offline");
    assert!(matches!(
        ph_resp.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if r.failure == punch_hole_response::Failure::Offline as i32
    ));
    let intent_after_ph = hub
        .match_intent(ctl_addr, Some(host_id))
        .expect("intent exists");
    assert_eq!(
        intent_after_ph.outstanding_punch_replies, 0,
        "failed UDP enqueue must roll back outstanding_punch_replies"
    );

    // 2. RequestRelay to UDP host while UDP queue is FULL -> must return refuse_reason,
    //    roll back `outstanding_relay_replies` to 0, AND revoke the unclaimed relay ticket!
    let full_q_uuid = "udp-full-queue-path1-uuid";
    let rr_resp = signal
        .handle_request_relay(
            RequestRelay {
                id: host_id.to_owned(),
                uuid: full_q_uuid.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            },
            ctl_addr,
        )
        .await
        .expect("full UDP queue must fail closed with immediate RelayResponse refusal");
    assert!(matches!(
        rr_resp.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if !r.refuse_reason.is_empty()
    ));
    assert!(
        !hub.has_active_relay_ticket(full_q_uuid),
        "failed UDP RequestRelay enqueue MUST revoke the newly minted unclaimed relay ticket"
    );
    let intent_after_rr = hub
        .match_intent(ctl_addr, Some(host_id))
        .expect("intent exists");
    assert_eq!(
        intent_after_rr.outstanding_relay_replies, 0,
        "failed UDP RequestRelay enqueue must roll back outstanding_relay_replies"
    );

    // 3. Closed UDP queue (`drop(udp_rx)`): Path-2 RelayResponse back to a UDP controller fails
    //    delivery AND revokes the unclaimed Path-2 relay ticket!
    drop(udp_rx);
    let closed_q_uuid = "udp-closed-queue-path2-uuid";
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                uuid: closed_q_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(host_id.to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    assert!(
        !hub.has_active_relay_ticket(closed_q_uuid),
        "Path-2 RelayResponse dropped by closed UDP queue MUST revoke its unclaimed relay ticket"
    );

    store.close().await;
}

/// S1: Verifies both remaining handover attribution edge cases:
/// 1) Pre-handover answered PunchHole (outstanding_punch_replies == 0) STILL builds a handover
///    ambiguity window so a late duplicate reply from the old round cannot enter the new round.
/// 2) Same-address TCP handover switching to a DIFFERENT target P2 blocks an unidentifiable
///    empty-UUID, host-ID-omitted `RelayResponse` from old target P1 during the window, while
///    allowing correlated `RelayResponse(uuid_p2)` immediately and post-window empty-UUID recovery.
#[tokio::test]
async fn s1_answered_pre_handover_duplicate_and_cross_target_unidentified_relay_isolation() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let server_vk = keys.verifying_key();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let intent_ttl = Duration::from_millis(140);
    let cfg = SignalConfig {
        presence_ttl: Duration::from_secs(30),
        intent_ttl,
        tcp_idle_timeout: Duration::from_secs(10),
        ..SignalConfig::default()
    };
    let (signal, _udp_rx) = SignalState::new(
        cfg,
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    let p1_id = "691000001";
    let p2_id = "691000002";
    let p1_pk = [0xB1u8; 32];
    let p2_pk = [0xB2u8; 32];
    let addr_p1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 131), 49301));
    let addr_p2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 132), 49302));
    let (mut host_p1, task_p1) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_p1, shutdown.clone());
    let (mut host_p2, task_p2) =
        spawn_tcp_peer_stream(Arc::clone(&signal), addr_p2, shutdown.clone());
    for (s, pid, hw, pk) in [
        (&mut host_p1, p1_id, b"hw-s1-p1".as_slice(), p1_pk),
        (&mut host_p2, p2_id, b"hw-s1-p2".as_slice(), p2_pk),
    ] {
        s.send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: pid.to_owned(),
                uuid: Bytes::copy_from_slice(hw),
                pk: Bytes::copy_from_slice(&pk),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let _ = recv_non_kx_msg(s, Duration::from_secs(1))
            .await
            .expect("host registered");
    }

    // --- Part 1: Pre-handover answered PunchHole -> late duplicate after handover is blocked ---
    let dup_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 131), 57301));
    let (mut tcp_old, task_old) =
        spawn_tcp_peer_stream(Arc::clone(&signal), dup_addr, shutdown.clone());
    let _ = tcp_old.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_old
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p1, Duration::from_secs(1))
        .await
        .expect("P1 receives old PunchHole");

    // First PunchHoleSent arrives and is delivered BEFORE handover -> outstanding_punch_replies becomes 0!
    signal
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(dup_addr)),
                id: p1_id.to_owned(),
                version: "1.5.0".to_owned(),
                webrtc_sdp_answer: "old-first-answer".to_owned(),
                ..Default::default()
            },
            addr_p1,
            false,
        )
        .await;
    let first_reply = recv_non_kx_msg(&mut tcp_old, Duration::from_secs(1))
        .await
        .expect("old TCP receives its first answer before handover");
    assert!(matches!(
        first_reply.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r)) if r.webrtc_sdp_answer == "old-first-answer"
    ));
    assert_eq!(
        hub.match_intent(dup_addr, Some(p1_id))
            .expect("old intent present")
            .outstanding_punch_replies,
        0,
        "pre-handover answer must have decremented outstanding_punch_replies to 0"
    );

    // Handover to new TCP targeting same P1
    let (mut tcp_new, task_new) =
        spawn_tcp_peer_stream(Arc::clone(&signal), dup_addr, shutdown.clone());
    let _ = tcp_new.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_new
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p1, Duration::from_secs(1))
        .await
        .expect("P1 receives new PunchHole");

    // Late duplicate PunchHoleSent from old round MUST be blocked during ambiguity window!
    signal
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(dup_addr)),
                id: p1_id.to_owned(),
                version: "1.5.0".to_owned(),
                webrtc_sdp_answer: "old-duplicate-answer".to_owned(),
                ..Default::default()
            },
            addr_p1,
            false,
        )
        .await;
    assert!(
        recv_non_kx_msg(&mut tcp_new, Duration::from_millis(45))
            .await
            .is_none(),
        "S1: late duplicate PunchHoleSent after pre-handover answer MUST be quarantined"
    );

    // After ambiguity window expires, retry on tcp_new succeeds cleanly
    tokio::time::sleep(Duration::from_millis(120)).await;
    tcp_new
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: p1_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p1, Duration::from_secs(1))
        .await
        .expect("P1 receives post-window retry");
    signal
        .handle_punch_hole_sent(
            PunchHoleSent {
                socket_addr: Bytes::from(AddrMangle::encode(dup_addr)),
                id: p1_id.to_owned(),
                version: "1.5.0".to_owned(),
                webrtc_sdp_answer: "fresh-post-window".to_owned(),
                ..Default::default()
            },
            addr_p1,
            false,
        )
        .await;
    let recovered = recv_non_kx_msg(&mut tcp_new, Duration::from_secs(1))
        .await
        .expect("post-window PunchHoleSent must recover cleanly");
    assert!(matches!(
        recovered.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if r.webrtc_sdp_answer == "fresh-post-window"
                && verify_id_pk(&r.pk, &server_vk).unwrap().pk.as_ref() == p1_pk
    ));

    // --- Part 2: Cross-target same-address handover + host_id-omitted empty-UUID RelayResponse ---
    let cross_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 132), 57302));
    let (mut tcp_c1, task_c1) =
        spawn_tcp_peer_stream(Arc::clone(&signal), cross_addr, shutdown.clone());
    let _ = tcp_c1.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_c1
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: p1_id.to_owned(),
                uuid: "s1-p1-relay-uuid".to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p1, Duration::from_secs(1))
        .await
        .expect("P1 receives RequestRelay from tcp_c1");

    // New TCP connection reuses `cross_addr` and negotiates with DIFFERENT target P2
    let (mut tcp_c2, task_c2) =
        spawn_tcp_peer_stream(Arc::clone(&signal), cross_addr, shutdown.clone());
    let _ = tcp_c2.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_c2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: p2_id.to_owned(),
                uuid: "s1-p2-relay-uuid".to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p2, Duration::from_secs(1))
        .await
        .expect("P2 receives RequestRelay from tcp_c2");

    // Late unidentifiable empty-UUID RelayResponse WITHOUT host_id (from old target P1) MUST be dropped!
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(cross_addr)),
                uuid: String::new(),
                version: "1.5.0".to_owned(),
                union: None,
                ..Default::default()
            },
            addr_p1,
        )
        .await;
    assert!(
        recv_non_kx_msg(&mut tcp_c2, Duration::from_millis(45))
            .await
            .is_none(),
        "S1: host_id-omitted empty-UUID RelayResponse from old target P1 MUST NOT cross to new target P2"
    );

    // Correlated RelayResponse(uuid = s1-p2-relay-uuid) from P2 succeeds IMMEDIATELY even inside window!
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(cross_addr)),
                uuid: "s1-p2-relay-uuid".to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(p2_id.to_owned())),
                ..Default::default()
            },
            addr_p2,
        )
        .await;
    let p2_corr = recv_non_kx_msg(&mut tcp_c2, Duration::from_secs(1))
        .await
        .expect("S1: correlated P2 RelayResponse must succeed immediately during P1 window");
    assert!(matches!(
        p2_corr.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == "s1-p2-relay-uuid"
    ));

    // After P1's ambiguity window expires, an empty-UUID RelayResponse for P2 succeeds cleanly
    tokio::time::sleep(Duration::from_millis(120)).await;
    tcp_c2
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: p2_id.to_owned(),
                uuid: "s1-p2-relay-uuid-post".to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_p2, Duration::from_secs(1))
        .await
        .expect("P2 receives post-window RequestRelay");
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(cross_addr)),
                uuid: String::new(),
                version: "1.5.0".to_owned(),
                union: None,
                ..Default::default()
            },
            addr_p2,
        )
        .await;
    let p2_empty_post = recv_non_kx_msg(&mut tcp_c2, Duration::from_secs(1))
        .await
        .expect("S1: post-window empty-UUID RelayResponse for P2 must recover cleanly");
    assert!(matches!(
        p2_empty_post.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid.is_empty()
    ));

    drop((tcp_old, tcp_new, tcp_c1, tcp_c2, host_p1, host_p2));
    shutdown.cancel();
    for t in [task_old, task_new, task_c1, task_c2, task_p1, task_p2] {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    store.close().await;
}

/// S2: Verifies transactional rollback cleanliness on failed local send (failed UUID/flags do not
/// linger or poison a subsequent handover retry) AND strict correlation capacity enforcement at the
/// `MAX_INTENT_CORRELATION_ITEMS` (32 vs 33) boundary before ticket minting or forwarding.
#[tokio::test]
async fn s2_failed_send_rollback_cleanliness_and_correlation_capacity_boundary() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let (signal, mut udp_rx) = SignalState::new_with_udp_capacity(
        SignalConfig::default(),
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
        1,
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    // Part 1: Failed UDP send rolls back `ever_sent_punch_hole`, `has_webrtc_offer`, AND `relay_uuids`
    let udp_host_id = "692000001";
    let udp_host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 141), 49401));
    let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 141), 57401));
    let (reg, _) = signal
        .handle_register_pk(
            RegisterPk {
                id: udp_host_id.to_owned(),
                uuid: Bytes::from_static(b"hw-s2-udp-host"),
                pk: Bytes::copy_from_slice(&[0xC1u8; 32]),
                ..Default::default()
            },
            udp_host_addr,
            false,
        )
        .await;
    assert_eq!(reg.result, register_pk_response::Result::Ok as i32);

    // Fill the capacity-1 UDP queue so sends fail
    assert!(
        signal
            .send_udp(RendezvousMessage { union: None }, udp_host_addr)
            .await
    );

    let (mut tcp_fail, task_fail) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
    let _ = tcp_fail.recv_frame_timeout(Duration::from_secs(1)).await;

    // Failed WebRTC PunchHoleRequest
    tcp_fail
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: udp_host_id.to_owned(),
                    licence_key: pub_key.clone(),
                    webrtc_sdp_offer: "v=0-failed-offer".to_owned(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let ph_fail = recv_non_kx_msg(&mut tcp_fail, Duration::from_secs(1))
        .await
        .expect("failed PunchHole returns Offline");
    assert!(matches!(
        ph_fail.union,
        Some(rendezvous_message::Union::PunchHoleResponse(r))
            if r.failure == punch_hole_response::Failure::Offline as i32
    ));

    // Failed RequestRelay(retryable_uuid)
    let retryable_uuid = "s2-retryable-after-failed-send-uuid";
    tcp_fail
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: udp_host_id.to_owned(),
                uuid: retryable_uuid.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let rr_fail = recv_non_kx_msg(&mut tcp_fail, Duration::from_secs(1))
        .await
        .expect("failed RequestRelay returns refuse_reason");
    assert!(matches!(
        rr_fail.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if !r.refuse_reason.is_empty()
    ));
    assert!(!hub.has_active_relay_ticket(retryable_uuid));

    let intent_after_fail = hub
        .match_intent(ctl_addr, Some(udp_host_id))
        .expect("intent exists");
    assert!(!intent_after_fail.ever_sent_punch_hole);
    assert!(!intent_after_fail.has_webrtc_offer);
    assert!(!intent_after_fail.ever_sent_relay_request);
    assert!(
        intent_after_fail.relay_uuids.is_empty(),
        "S2: failed RequestRelay MUST remove its UUID from intent.relay_uuids"
    );

    // Drain UDP queue and hand over to a fresh TCP session on same `ctl_addr` retrying the SAME UUID!
    let _ = udp_rx.recv().await;
    let (mut tcp_retry, task_retry) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
    let _ = tcp_retry.recv_frame_timeout(Duration::from_secs(1)).await;
    tcp_retry
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: udp_host_id.to_owned(),
                uuid: retryable_uuid.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let (forwarded_msg, dest) = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
        .await
        .expect("S2: retry after queue drain forwards RequestRelay to host")
        .unwrap();
    assert_eq!(dest, udp_host_addr);
    assert!(matches!(
        forwarded_msg.union,
        Some(rendezvous_message::Union::RequestRelay(r)) if r.uuid == retryable_uuid
    ));
    assert!(hub.has_active_relay_ticket(retryable_uuid));

    // Host echoes `retryable_uuid` -> MUST succeed (not poisoned as superseded by the failed send!)
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                uuid: retryable_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(udp_host_id.to_owned())),
                ..Default::default()
            },
            udp_host_addr,
        )
        .await;
    let retry_ok = recv_non_kx_msg(&mut tcp_retry, Duration::from_secs(1))
        .await
        .expect("S2: retry with previously failed-send UUID MUST NOT be poisoned by handover");
    assert!(matches!(
        retry_ok.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == retryable_uuid
    ));

    // Part 2: Correlation capacity boundary (32 accepted vs 33rd rejected BEFORE ticket/forward)
    let cap_host_id = "692000002";
    let cap_host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 142), 49402));
    let cap_ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 142), 57402));
    let (mut host_cap, task_host_cap) =
        spawn_tcp_peer_stream(Arc::clone(&signal), cap_host_addr, shutdown.clone());
    host_cap
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: cap_host_id.to_owned(),
                uuid: Bytes::from_static(b"hw-s2-cap-host"),
                pk: Bytes::copy_from_slice(&[0xC2u8; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_cap, Duration::from_secs(1))
        .await
        .expect("cap host registered");

    let (mut tcp_cap, task_tcp_cap) =
        spawn_tcp_peer_stream(Arc::clone(&signal), cap_ctl_addr, shutdown.clone());
    let _ = tcp_cap.recv_frame_timeout(Duration::from_secs(1)).await;

    for idx in 1..=MAX_INTENT_CORRELATION_ITEMS {
        let uuid = format!("s2-cap-uuid-{idx:02}");
        tcp_cap
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                    id: cap_host_id.to_owned(),
                    uuid: uuid.clone(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let fwd = recv_non_kx_msg(&mut host_cap, Duration::from_secs(1))
            .await
            .unwrap_or_else(|| panic!("S2: request #{idx} within cap must forward"));
        assert!(matches!(
            fwd.union,
            Some(rendezvous_message::Union::RequestRelay(r)) if r.uuid == uuid
        ));
        assert!(hub.has_active_relay_ticket(&uuid));

        // Verify the 32nd accepted UUID echo is recognized and delivered cleanly!
        if idx == MAX_INTENT_CORRELATION_ITEMS {
            signal
                .handle_relay_response(
                    RelayResponse {
                        socket_addr: Bytes::from(AddrMangle::encode(cap_ctl_addr)),
                        uuid: uuid.clone(),
                        version: "1.5.0".to_owned(),
                        union: Some(relay_response::Union::Id(cap_host_id.to_owned())),
                        ..Default::default()
                    },
                    cap_host_addr,
                )
                .await;
            let echo_32 = recv_non_kx_msg(&mut tcp_cap, Duration::from_secs(1))
                .await
                .expect("S2: 32nd accepted UUID echo must be recognized and delivered");
            assert!(matches!(
                echo_32.union,
                Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == uuid
            ));
        }
    }

    // 33rd distinct UUID exceeds capacity -> MUST fail closed BEFORE minting ticket or forwarding!
    let overflow_uuid = "s2-cap-uuid-33-overflow";
    tcp_cap
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: cap_host_id.to_owned(),
                uuid: overflow_uuid.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let reject_33 = recv_non_kx_msg(&mut tcp_cap, Duration::from_secs(1))
        .await
        .expect("S2: 33rd distinct UUID must return immediate refusal");
    assert!(matches!(
        reject_33.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if !r.refuse_reason.is_empty()
    ));
    assert!(
        !hub.has_active_relay_ticket(overflow_uuid),
        "S2: rejected 33rd UUID MUST NOT mint a relay ticket"
    );
    assert!(
        recv_non_kx_msg(&mut host_cap, Duration::from_millis(60))
            .await
            .is_none(),
        "S2: rejected 33rd UUID MUST NOT be forwarded to host"
    );

    drop((tcp_fail, tcp_retry, host_cap, tcp_cap));
    shutdown.cancel();
    for t in [task_fail, task_retry, task_host_cap, task_tcp_cap] {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    store.close().await;
}

/// Deterministic TCP backpressure test: blocks `deliver_to_controller_for_intent` inside
/// `tx.reserve().await`, performs a same-address TCP handover while blocked, then restores
/// writability and proves the stale frame is NEVER sent and its unclaimed relay ticket is revoked.
#[tokio::test]
async fn tcp_backpressure_reserve_await_handover_drops_stale_frame_and_revokes_ticket() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    // Capacity-1 TCP outbound mpsc so we can deterministically block inside `tx.reserve().await`
    let (signal, _udp_rx) = SignalState::new_with_capacities(
        SignalConfig::default(),
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
        16,
        1,
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    let host_id = "693000001";
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 151), 49501));
    let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 151), 57501));
    let (mut host_tcp, task_host) =
        spawn_tcp_peer_stream(Arc::clone(&signal), host_addr, shutdown.clone());
    host_tcp
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: host_id.to_owned(),
                uuid: Bytes::from_static(b"hw-bp-host"),
                pk: Bytes::copy_from_slice(&[0xD1u8; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host registered");

    // Create controller TCP with a tiny 16-byte duplex buffer so unconsumed writes stall promptly
    let (client_io, server_io) = tokio::io::duplex(16);
    let mut ctl_old = FramedStream::new(client_io, 1024 * 1024);
    let sig_ctl = Arc::clone(&signal);
    let sd_ctl = shutdown.clone();
    let task_ctl_old = tokio::spawn(async move {
        handle_tcp_signal_stream(sig_ctl, server_io, ctl_addr, sd_ctl).await
    });

    // Drain initial KeyExchange so the write loop is idle, then send PunchHoleRequest
    let _ = ctl_old.recv_frame_timeout(Duration::from_secs(1)).await;
    ctl_old
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: host_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives PunchHole");

    // Do NOT read from `ctl_old` now!
    // Frame 1: pops from mpsc(1) into the TCP writer and blocks writing into the 16-byte duplex buffer.
    // Frame 2: fills the single mpsc(1) slot.
    let filler_payload = "x".repeat(64);
    for idx in 1..=2 {
        signal
            .handle_punch_hole_sent(
                PunchHoleSent {
                    socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                    id: host_id.to_owned(),
                    version: "1.5.0".to_owned(),
                    webrtc_sdp_answer: format!("filler-{idx}-{filler_payload}"),
                    ..Default::default()
                },
                host_addr,
                false,
            )
            .await;
    }

    // Frame 3 (Path-2 RelayResponse): MUST pass verify_reverse_intent, mint ticket, and BLOCK
    // inside `tx.reserve().await` because the mpsc(1) channel is full!
    let blocked_uuid = "bp-reserve-await-revoked-uuid";
    let sig_blocked = Arc::clone(&signal);
    let blocked_task = tokio::spawn(async move {
        sig_blocked
            .handle_relay_response(
                RelayResponse {
                    socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                    uuid: blocked_uuid.to_owned(),
                    version: "1.5.0".to_owned(),
                    union: Some(relay_response::Union::Id(host_id.to_owned())),
                    ..Default::default()
                },
                host_addr,
            )
            .await;
    });

    // Give `blocked_task` time to enter `tx.reserve().await` and verify it is genuinely blocked
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !blocked_task.is_finished(),
        "blocked_task MUST be suspended inside tx.reserve().await while TCP channel is full"
    );
    assert!(
        hub.has_active_relay_ticket(blocked_uuid),
        "ticket was minted right before entering tx.reserve().await"
    );

    // Perform same-address TCP handover WHILE `blocked_task` is waiting inside `tx.reserve().await`!
    let (mut ctl_new, task_ctl_new) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
    let _ = ctl_new.recv_frame_timeout(Duration::from_secs(1)).await;

    // Now restore writability on `ctl_old` by draining the 2 pre-handover filler frames
    let f1 = recv_non_kx_msg(&mut ctl_old, Duration::from_secs(1))
        .await
        .expect("filler 1 drained");
    let f2 = recv_non_kx_msg(&mut ctl_old, Duration::from_secs(1))
        .await
        .expect("filler 2 drained");
    assert!(matches!(
        f1.union,
        Some(rendezvous_message::Union::PunchHoleResponse(_))
    ));
    assert!(matches!(
        f2.union,
        Some(rendezvous_message::Union::PunchHoleResponse(_))
    ));

    // `blocked_task` wakes from `tx.reserve().await`, re-checks `is_intent_current`, drops the
    // permit WITHOUT sending Frame 3, and revokes the unclaimed relay ticket!
    tokio::time::timeout(Duration::from_secs(2), blocked_task)
        .await
        .expect("blocked_task finishes once channel frees")
        .expect("blocked_task does not panic");

    assert!(
        recv_non_kx_msg(&mut ctl_old, Duration::from_millis(80))
            .await
            .is_none(),
        "stale RelayResponse blocked in tx.reserve().await MUST NOT be written after handover"
    );
    assert!(
        !hub.has_active_relay_ticket(blocked_uuid),
        "stale RelayResponse dropped after tx.reserve().await MUST revoke its unclaimed relay ticket"
    );

    drop((ctl_old, ctl_new, host_tcp));
    shutdown.cancel();
    for t in [task_ctl_old, task_ctl_new, task_host] {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    store.close().await;
}

/// S2a regression suite:
/// 1) Handover occurring while an outbound `RequestRelay` is still in-flight and subsequently fails
///    settles cleanly out of quarantine so the new round's retry of the same UUID succeeds.
/// 2) Path-2 host-initiated relay fallback: after the first notification succeeds, a failed
///    duplicate delivery MUST NOT revoke the still-valid unclaimed ticket.
/// 3) An intent whose only outbound `PunchHole` failed has NO Path-2 fallback eligibility and
///    MUST NOT mint a relay ticket.
#[tokio::test]
async fn s2a_in_flight_handover_rollback_and_path2_ticket_eligibility_and_duplicate_delivery() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = SignalConfig {
        intent_ttl: Duration::from_secs(5),
        ..SignalConfig::default()
    };
    let (signal, _udp_rx) = SignalState::new_with_capacities(
        cfg,
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
        16,
        16,
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    let host_id = "s2a-host-001";
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 91), 43001));
    let (mut host_tcp, task_host) =
        spawn_tcp_peer_stream(Arc::clone(&signal), host_addr, shutdown.clone());
    let _ = host_tcp.recv_frame_timeout(Duration::from_secs(1)).await;
    host_tcp
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: host_id.to_owned(),
                uuid: Bytes::from_static(b"uuid-s2a-host-001"),
                pk: Bytes::copy_from_slice(&[0x61u8; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host registered");

    // --- Part 1: Handover overlapping a failing in-flight RequestRelay ---
    let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 191), 59001));
    let (mut ctl_old, task_ctl_old) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
    let _ = ctl_old.recv_frame_timeout(Duration::from_secs(1)).await;
    // Establish intent on ctl_old via an initial PunchHole
    ctl_old
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: host_id.to_owned(),
                    licence_key: pub_key.clone(),
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives initial PunchHole");
    let old_intent = hub
        .match_intent(ctl_addr, Some(host_id))
        .expect("old intent present");

    // Simulate an in-flight forward RequestRelay on old_intent BEFORE handover!
    let overlap_uuid = "s2a-inflight-overlap-uuid";
    let in_flight_token = hub
        .record_outbound_relay_request(
            ctl_addr,
            old_intent.controller_conn_id,
            old_intent.intent_gen,
            overlap_uuid,
        )
        .expect("record in-flight RequestRelay");

    // Handover occurs on `ctl_addr` WHILE `in_flight_token` is still pending!
    let (mut ctl_new, task_ctl_new) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
    let _ = ctl_new.recv_frame_timeout(Duration::from_secs(1)).await;

    // Now the old in-flight send FAILS and settles against quarantine!
    hub.settle_outbound_relay_request(
        ctl_addr,
        old_intent.controller_conn_id,
        old_intent.intent_gen,
        in_flight_token,
        false,
    );

    // `ctl_new` retries the EXACT same `overlap_uuid` -> MUST succeed and receive host echo!
    ctl_new
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
                id: host_id.to_owned(),
                uuid: overlap_uuid.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let host_rr = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives retried RequestRelay");
    assert!(matches!(
        host_rr.union,
        Some(rendezvous_message::Union::RequestRelay(r)) if r.uuid == overlap_uuid
    ));
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                uuid: overlap_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(host_id.to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    let echo = recv_non_kx_msg(&mut ctl_new, Duration::from_secs(1))
        .await
        .expect("ctl_new MUST receive echo for overlap_uuid after failed old in-flight settled");
    assert!(matches!(
        echo.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == overlap_uuid
    ));

    // --- Part 2: Path-2 duplicate notification failure after first delivery succeeded ---
    let ctl2_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 192), 59002));
    let (mut ctl2, task_ctl2) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl2_addr, shutdown.clone());
    let _ = ctl2.recv_frame_timeout(Duration::from_secs(1)).await;
    ctl2.send_message(&RendezvousMessage {
        union: Some(rendezvous_message::Union::PunchHoleRequest(
            PunchHoleRequest {
                id: host_id.to_owned(),
                licence_key: pub_key.clone(),
                ..Default::default()
            },
        )),
    })
    .await
    .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives ctl2 PunchHole");
    let intent2 = hub
        .match_intent(ctl2_addr, Some(host_id))
        .expect("intent2 exists");

    let path2_uuid = "s2a-path2-dup-survives-uuid";
    // First Path-2 notification succeeds -> delivered to ctl2
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(ctl2_addr)),
                uuid: path2_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(host_id.to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    let first_rr = recv_non_kx_msg(&mut ctl2, Duration::from_secs(1))
        .await
        .expect("ctl2 receives first Path-2 RelayResponse");
    assert!(matches!(
        first_rr.union,
        Some(rendezvous_message::Union::RelayResponse(r)) if r.uuid == path2_uuid
    ));
    assert!(hub.has_active_relay_ticket(path2_uuid));

    // Duplicate Path-2 notification for same attempt reuses ticket, then fails delivery:
    // MUST NOT revoke the already-delivered ticket!
    let now = std::time::Instant::now();
    let reuse_outcome = hub.mint_relay_ticket_checked(cinder_core::RelayTicket {
        relay_uuid: path2_uuid.to_owned(),
        attempt_id: intent2.attempt_id,
        source_peer_id: intent2.source_peer_id.clone(),
        source_remote_addr: intent2.controller_addr,
        target_peer_id: intent2.target_peer_id.clone(),
        target_binding: intent2.target_binding.clone(),
        verified_caller: intent2.verified_caller.clone(),
        checked_epoch: hub.policy_epoch(),
        cancel: tokio_util::sync::CancellationToken::new(),
        created_at: now,
        expires_at: now + Duration::from_secs(5),
    });
    assert_eq!(
        reuse_outcome,
        cinder_core::MintTicketOutcome::ReusedExisting
    );
    let revoked = hub.settle_relay_ticket_delivery(path2_uuid, intent2.attempt_id, false);
    assert!(
        !revoked,
        "failed duplicate delivery must NOT revoke ticket whose first notification already succeeded"
    );
    assert!(
        hub.has_active_relay_ticket(path2_uuid),
        "ticket must remain active and claimable"
    );
    assert!(hub.try_claim_relay_ticket(path2_uuid).is_some());

    // --- Part 3: Failed-only punch intent has NO Path-2 fallback eligibility ---
    let ctl3_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 193), 59003));
    let (mut ctl3, task_ctl3) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl3_addr, shutdown.clone());
    let _ = ctl3.recv_frame_timeout(Duration::from_secs(1)).await;
    // Install intent on ctl3, simulate a punch attempt that FAILED, then host sends Path-2 RelayResponse
    let host_rec = store
        .get_device_by_peer_id(host_id)
        .await
        .unwrap()
        .expect("host device");
    let intent3 = hub
        .upsert_intent_checked(cinder_core::IntentUpsertRequest {
            attempt_id: cinder_core::AttemptId::new(),
            controller_addr: ctl3_addr,
            controller_conn_id: hub
                .match_intent(ctl3_addr, None)
                .and_then(|i| i.controller_conn_id)
                .or_else(|| hub.active_tcp_conn_id(ctl3_addr)),
            source_peer_id: None,
            target_peer_id: host_id.to_owned(),
            target_binding: Some(cinder_core::PeerBinding {
                device_id: host_rec.id.clone(),
                binding_version: host_rec.peer_id_binding_version,
            }),
            target_pk: host_rec.pk.clone().unwrap(),
            verified_caller: None,
            checked_epoch: hub.policy_epoch(),
            now: std::time::Instant::now(),
            expires_at: std::time::Instant::now() + Duration::from_secs(5),
        })
        .expect("intent3 created");
    let failed_punch = hub
        .record_outbound_punch_hole(
            ctl3_addr,
            intent3.controller_conn_id,
            intent3.intent_gen,
            false,
        )
        .expect("record punch");
    hub.settle_outbound_punch_hole(
        ctl3_addr,
        intent3.controller_conn_id,
        intent3.intent_gen,
        failed_punch,
        false,
    );

    let ineligible_uuid = "s2a-failed-only-punch-no-ticket";
    signal
        .handle_relay_response(
            RelayResponse {
                socket_addr: Bytes::from(AddrMangle::encode(ctl3_addr)),
                uuid: ineligible_uuid.to_owned(),
                version: "1.5.0".to_owned(),
                union: Some(relay_response::Union::Id(host_id.to_owned())),
                ..Default::default()
            },
            host_addr,
        )
        .await;
    assert!(
        !hub.has_active_relay_ticket(ineligible_uuid),
        "S2a: intent whose only PunchHole failed MUST NOT mint a Path-2 fallback ticket"
    );
    assert!(
        recv_non_kx_msg(&mut ctl3, Duration::from_millis(60))
            .await
            .is_none(),
        "S2a: ineligible Path-2 RelayResponse MUST NOT be delivered"
    );

    drop((ctl_old, ctl_new, ctl2, ctl3, host_tcp));
    shutdown.cancel();
    for t in [task_ctl_old, task_ctl_new, task_ctl2, task_ctl3, task_host] {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    store.close().await;
}

/// S1a regression suite:
/// - Before the new controller sends its first IceCandidate, an early reverse host candidate
///   matching the current offer's DTLS fingerprint MUST be delivered immediately, while an
///   old-round candidate MUST be dropped — even if the old round never registered its key via
///   controller IceCandidate AND even after quarantine's 128-item history table overflows!
#[tokio::test]
async fn s1a_early_reverse_ice_offer_correlation_and_quarantine_overflow_isolation() {
    let file = NamedTempFile::new().unwrap();
    let store =
        Store::connect_sqlite_file(file.path(), MasterKey::generate().db_envelope().unwrap())
            .await
            .unwrap();
    store.migrate().await.unwrap();

    let keys = ServerKeys::generate();
    let pub_key = keys.public_key_base64().to_owned();
    let hub = Arc::new(RuntimeHub::new());
    let cfg = SignalConfig {
        intent_ttl: Duration::from_secs(10),
        ..SignalConfig::default()
    };
    let (signal, _udp_rx) = SignalState::new_with_capacities(
        cfg,
        keys,
        Arc::clone(&hub),
        Arc::new(store.clone()),
        Arc::new(AllowAllHook),
        16,
        64,
    );
    let signal = Arc::new(signal);
    let shutdown = CancellationToken::new();

    let host_id = "s1a-host-001";
    let host_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 95), 43095));
    let (mut host_tcp, task_host) =
        spawn_tcp_peer_stream(Arc::clone(&signal), host_addr, shutdown.clone());
    let _ = host_tcp.recv_frame_timeout(Duration::from_secs(1)).await;
    host_tcp
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: host_id.to_owned(),
                uuid: Bytes::from_static(b"uuid-s1a-host-001"),
                pk: Bytes::copy_from_slice(&[0x71u8; 32]),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host registered");

    let ctl_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 195), 59095));
    let mut old_tasks = Vec::new();
    let mut old_streams = Vec::new();

    // Overflow quarantine's 128-item `superseded_ice_session_keys` table across 5 handovers
    // (5 rounds * 30 keys = 150 distinct keys; keys beyond 128 cannot fit in quarantine!)
    for round in 0..5u32 {
        let (mut ctl, task) =
            spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
        let _ = ctl.recv_frame_timeout(Duration::from_secs(1)).await;
        let round_fp = format!("AA:BB:CC:DD:EE:{round:02X}");
        let offer = format!(
            "v=0\r\no=- {round} 2 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 {round_fp}\r\n"
        );
        ctl.send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: host_id.to_owned(),
                    licence_key: pub_key.clone(),
                    webrtc_sdp_offer: offer,
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
        let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
            .await
            .expect("host receives round PunchHole");
        for k in 0..30u32 {
            ctl.send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::IceCandidate(IceCandidate {
                    id: host_id.to_owned(),
                    socket_addr: Bytes::new(),
                    candidate: format!("candidate:r{round}-k{k}"),
                    session_key: format!("overflow-old-r{round}-k{k}"),
                })),
            })
            .await
            .unwrap();
            let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
                .await
                .expect("host receives round ICE");
        }
        old_streams.push(ctl);
        old_tasks.push(task);
    }

    // Final handover: new round sends ONLY a PunchHoleRequest with its own DTLS fingerprint
    // and has NOT sent any forward IceCandidate yet!
    let (mut ctl_final, task_final) =
        spawn_tcp_peer_stream(Arc::clone(&signal), ctl_addr, shutdown.clone());
    let _ = ctl_final.recv_frame_timeout(Duration::from_secs(1)).await;
    let current_fp = "FF:EE:DD:CC:BB:AA";
    let current_offer =
        format!("v=0\r\no=- 99 2 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 {current_fp}\r\n");
    ctl_final
        .send_message(&RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: host_id.to_owned(),
                    licence_key: pub_key.clone(),
                    webrtc_sdp_offer: current_offer,
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let _ = recv_non_kx_msg(&mut host_tcp, Duration::from_secs(1))
        .await
        .expect("host receives final PunchHole");

    // 1) Old-round candidate whose key overflowed past quarantine's 128-item cap (or was never
    //    sent by old controller) MUST be rejected and NEVER enter `ctl_final`!
    for stale_key in ["overflow-old-r4-k29", "never-registered-old-fp"] {
        signal
            .handle_ice_candidate(
                IceCandidate {
                    id: String::new(),
                    socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                    candidate: format!("candidate:stale-{stale_key}"),
                    session_key: stale_key.to_owned(),
                },
                host_addr,
            )
            .await;
    }
    assert!(
        recv_non_kx_msg(&mut ctl_final, Duration::from_millis(60))
            .await
            .is_none(),
        "S1a: stale/overflowed old-round ICE candidate MUST NOT enter new controller"
    );

    // 2) Legitimate early host candidate matching current offer's DTLS fingerprint MUST be
    //    delivered immediately even before `ctl_final` sends its first IceCandidate!
    signal
        .handle_ice_candidate(
            IceCandidate {
                id: String::new(),
                socket_addr: Bytes::from(AddrMangle::encode(ctl_addr)),
                candidate: "candidate:legit-early-current".to_owned(),
                session_key: current_fp.to_owned(),
            },
            host_addr,
        )
        .await;
    let delivered = recv_non_kx_msg(&mut ctl_final, Duration::from_secs(1))
        .await
        .expect("S1a: legitimate early host ICE matching current offer fingerprint MUST arrive");
    assert!(matches!(
        delivered.union,
        Some(rendezvous_message::Union::IceCandidate(c))
            if c.session_key == current_fp && c.candidate == "candidate:legit-early-current"
    ));

    drop((old_streams, ctl_final, host_tcp));
    shutdown.cancel();
    for t in old_tasks.into_iter().chain([task_final, task_host]) {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    store.close().await;
}
