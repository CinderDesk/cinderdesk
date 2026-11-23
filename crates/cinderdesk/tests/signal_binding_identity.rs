//! Dual-engine (SQLite + PostgreSQL) end-to-end signaling identity tests covering:
//! - #1 (P1): TCP signaling misrouting after `peer_id` reuse, stale TCP heartbeat & disconnect
//!   isolation, plus legitimate same-device TCP reconnection control case.
//! - #3 (P2): UDP lightweight `RegisterPeer` spoofing across a shared non-loopback NAT exit IP
//!   after `peer_id` reuse, plus different-IP and legitimate migration control cases.

use bytes::Bytes;
use cinder_core::{
    AllowAllHook, CoreError, MasterKey, PeerBinding, PeerRecord, PeerStore, RegisterPkOutcome,
    RuntimeHub, ServerKeys, SignalConfig,
};
use cinder_proto::FramedStream;
use cinder_proto::pb::{
    IceCandidate, PunchHoleRequest, RegisterPeer, RegisterPk, RendezvousMessage,
    register_pk_response, rendezvous_message,
};
use cinder_signal::{SignalState, build_online_bitmap_verified, handle_tcp_signal_stream};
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

fn spawn_tcp_peer_stream(
    state: Arc<SignalState<Store, AllowAllHook>>,
    remote_addr: SocketAddr,
    shutdown: CancellationToken,
) -> (
    FramedStream<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<()>,
) {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let task = tokio::spawn(async move {
        let _ = handle_tcp_signal_stream(state, server_io, remote_addr, shutdown).await;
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
            .unwrap();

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
                updated_at: chrono::Utc::now(),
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
        let (mut tcp_ctl_1, task_ctl_1) =
            spawn_tcp_peer_stream(Arc::clone(&signal), addr_ctl_1, shutdown.clone());
        tcp_ctl_1
            .send_message(&RendezvousMessage {
                union: Some(rendezvous_message::Union::PunchHoleRequest(
                    PunchHoleRequest {
                        id: ice_pid.to_owned(),
                        licence_key: pub_key.clone(),
                        webrtc_sdp_offer: "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n".to_owned(),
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

        // 4. Controller 1 sends another trickled IceCandidate for its old negotiation with A:
        //    MUST BE DROPPED — Device B must receive NOTHING and its TCP route must remain intact!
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
            "#1-A: mid-negotiation IceCandidate from A's controller MUST NOT leak to newly bound Device B: {leaked_to_b:?}"
        );

        // 5. Control: a NEW negotiation from Controller 2 targeting Device B delivers both
        //    PunchHole and IceCandidate cleanly to Device B (proving B's TCP route wasn't evicted).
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

        drop((tcp_a, tcp_b, tcp_ctl_1, tcp_ctl_2));
        let _ = tokio::time::timeout(Duration::from_secs(2), task_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_b).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_ctl_1).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_ctl_2).await;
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
                licence_key: pub_key,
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
