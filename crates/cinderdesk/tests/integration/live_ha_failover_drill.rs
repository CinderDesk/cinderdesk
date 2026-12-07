//! Live 5-second production-heartbeat PostgreSQL dual-node HA failover drill
//! (`ARCHITECTURE.md` §8 M3 Exit Gate).
//!
//! Runs against a real PostgreSQL instance inside an isolated temporary schema (N13)
//! when `CINDER_TEST_POSTGRES_URL` is set, verifying on a single shared timeline:
//! 1. Node A holds `PgLeaderLock` with the **production 5-second heartbeat** and serves
//!    real UDP signaling (`SignalServer`) + real TCP relay (`RelayServer`).
//! 2. Standby Node B is blocked from acquiring the lock while Node A is healthy.
//! 3. Forced `pg_terminate_backend(node_a_pid)` at `T0`:
//!    - Node A's active relay pump stops forwarding at `T_last_relay_a` and signaling stops admitting.
//!    - Standby Node B acquires `PgLeaderLock`, starts with the **shared `id_ed25519` identity**
//!      and **shared `MasterKey`**, decrypts historical AEAD address-book credentials, and admits
//!      a real UDP `RegisterPk` / `RegisterPeer` client at `T_first_admit_b` (preserving client
//!      Ed25519 trust with identical public key).
//! 4. Asserts bounded business overlap (`T_last_relay_a - T_first_admit_b <= 10s`, and full
//!    fail-closed stop within `<= 10s` from `T0`).

use cinder_core::{AllowAllHook, MasterKey, RelayConfig, RuntimeHub, ServerKeys, SignalConfig};
use cinder_proto::pb::{
    PunchHoleRequest, PunchHoleSent, RegisterPeer, RegisterPk, RendezvousMessage, RequestRelay,
    rendezvous_message,
};
use cinder_proto::{AddrMangle, FramedStream, verify_id_pk};
use cinder_relay::RelayServer;
use cinder_signal::SignalServer;
use cinder_store::{AddAbPeerInput, CreateUserInput, PgLeaderLock, Store, StoreError};
use prost::Message;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn with_pg_search_path(base_url: &str, schema: &str) -> String {
    // N13: Strip any `#fragment` before appending query params so `options=` is never swallowed
    // into a URL fragment.
    let without_fragment = base_url.split('#').next().unwrap_or(base_url);
    let sep = if without_fragment.contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{without_fragment}{sep}options=-csearch_path%3D{schema}")
}

async fn assert_pg_current_schema(store: &Store, expected_schema: &str) {
    let pg = store.as_postgres().expect("pg store");
    let (actual,): (Option<String>,) = sqlx::query_as("SELECT current_schema()")
        .fetch_one(pg.pool())
        .await
        .expect("query current_schema()");
    assert_eq!(
        actual.as_deref(),
        Some(expected_schema),
        "N13: PostgreSQL connection MUST be strictly isolated to schema '{expected_schema}' before any migration or write"
    );
}

async fn pick_free_port_set() -> (u16, u16, u16) {
    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let p1 = l1.local_addr().unwrap().port();
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let p2 = l2.local_addr().unwrap().port();
    let l3 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let p3 = l3.local_addr().unwrap().port();
    drop((l1, l2, l3));
    (p1, p2, p3)
}

async fn send_framed_relay_msg(stream: TcpStream, msg: &RendezvousMessage) -> TcpStream {
    let mut framed = FramedStream::new(stream, 65536);
    framed.send_message(msg).await.unwrap();
    framed.into_raw_parts().0
}

async fn udp_register_pk_on(
    sock: &UdpSocket,
    target: SocketAddr,
    peer_id: &str,
    hw_uuid: &[u8],
    pk: &[u8],
) -> Result<RendezvousMessage, std::io::Error> {
    let msg = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
            id: peer_id.to_owned(),
            uuid: hw_uuid.to_vec().into(),
            pk: pk.to_vec().into(),
            ..Default::default()
        })),
    };
    sock.send_to(&msg.encode_to_vec(), target).await?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "udp reply timeout"))??;
    RendezvousMessage::decode(&buf[..n])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn udp_register_peer_on(
    sock: &UdpSocket,
    target: SocketAddr,
    peer_id: &str,
) -> Result<RendezvousMessage, std::io::Error> {
    let msg = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPeer(RegisterPeer {
            id: peer_id.to_owned(),
            serial: 0,
        })),
    };
    sock.send_to(&msg.encode_to_vec(), target).await?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "udp reply timeout"))??;
    RendezvousMessage::decode(&buf[..n])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn udp_register_peer(
    target: SocketAddr,
    peer_id: &str,
) -> Result<RendezvousMessage, std::io::Error> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    udp_register_peer_on(&sock, target, peer_id).await
}

#[tokio::test]
async fn live_dual_node_5s_production_heartbeat_ha_failover_drill() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!(
                "CI requires CINDER_TEST_POSTGRES_URL so HA failover drill never silently skips"
            );
        }
        eprintln!("skipping live 5s HA failover drill (set CINDER_TEST_POSTGRES_URL to enable)");
        return;
    };

    // N13: Isolated schema so we never touch `public`.
    let test_schema = format!("cinder_ha_drill_{}", Uuid::now_v7().simple());
    let admin_store =
        Store::connect_postgres(&base_pg_url, MasterKey::generate().db_envelope().unwrap())
            .await
            .expect("connect admin pg");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create drill schema");

    let pg_url = with_pg_search_path(&base_pg_url, &test_schema);
    let shared_dir = TempDir::new().unwrap();
    let (shared_keys, _) = ServerKeys::load_or_generate(shared_dir.path()).unwrap();
    // Pin the client's trusted Ed25519 verifying key BEFORE failover so Standby Node B is
    // cryptographically verified over a live signed wire response after loading from disk.
    let pinned_client_vk = shared_keys.verifying_key();
    let shared_master_key = MasterKey::generate();
    let lock_key = 0x4349_4E44_4552_8888i64;

    // --- Node A startup ---
    let mut lock_a = PgLeaderLock::acquire_with_key(&pg_url, lock_key)
        .await
        .expect("Node A acquires PG leader lock");
    let lock_a_pid = lock_a.backend_pid().await.expect("Node A lock backend pid");

    let store_a = Store::connect_postgres(&pg_url, shared_master_key.db_envelope().unwrap())
        .await
        .unwrap();
    assert_pg_current_schema(&store_a, &test_schema).await;
    store_a.migrate().await.unwrap();
    store_a.verify_or_init_master_key_canary().await.unwrap();

    // Seed historical encrypted secret on Node A
    let alice = store_a
        .create_user(CreateUserInput {
            username: "ha_alice".to_owned(),
            email: None,
            display_name: None,
            password_hash: Some(cinder_core::hash_password("HaPass!123").unwrap()),
            role: "user".to_owned(),
            note: None,
        })
        .await
        .unwrap();
    let ab_guid = store_a.get_or_create_personal_ab(&alice).await.unwrap();
    store_a
        .add_ab_peer(
            &alice,
            &ab_guid,
            AddAbPeerInput {
                peer_id: "600111222".to_owned(),
                alias: Some("HA Workstation".to_owned()),
                username: None,
                hostname: None,
                platform: None,
                password_hash: None,
                password_plain: Some("HistoricalSecret#2026".to_owned()),
                force_always_relay: false,
                rdp_port: None,
                rdp_username: None,
                note: None,
                tags: vec!["ha".to_owned()],
            },
        )
        .await
        .unwrap();

    // Standby Node B MUST be rejected while Node A holds lock
    assert!(matches!(
        PgLeaderLock::acquire_with_key(&pg_url, lock_key).await,
        Err(StoreError::Conflict(_))
    ));

    let (nat_a, sig_a, rel_a) = pick_free_port_set().await;
    let hub_a = Arc::new(RuntimeHub::new());
    let shutdown_a = CancellationToken::new();
    let release_a = CancellationToken::new();
    // Use PRODUCTION 5-second heartbeat (`spawn_monitor`)!
    let monitor_a = lock_a.spawn_monitor(shutdown_a.clone(), release_a.clone());

    let signal_a = SignalServer::bind(
        SignalConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            nat_port: nat_a,
            rendezvous_port: sig_a,
            relay_servers: vec![format!("127.0.0.1:{rel_a}")],
            ..SignalConfig::default()
        },
        shared_keys.clone(),
        Arc::clone(&hub_a),
        Arc::new(store_a.clone()),
        Arc::new(AllowAllHook),
    )
    .await
    .unwrap();
    let relay_a = RelayServer::bind(
        RelayConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port: rel_a,
            ..RelayConfig::default()
        },
        shared_keys.clone(),
        Arc::clone(&hub_a),
    )
    .await
    .unwrap();
    let sig_a_handle = tokio::spawn(signal_a.run(shutdown_a.clone()));
    let rel_a_handle = tokio::spawn(relay_a.run(shutdown_a.clone()));

    let sig_a_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sig_a);
    let rel_a_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rel_a);

    // 1. Real client registers on Node A using a persistent UDP socket (matches confirmed endpoint #3)
    let node_a_client_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let reply_a = udp_register_pk_on(
        &node_a_client_sock,
        sig_a_addr,
        "600111222",
        b"hw-ha-01",
        &[0x5A; 32],
    )
    .await
    .expect("Node A admits client");
    assert!(matches!(
        reply_a.union,
        Some(rendezvous_message::Union::RegisterPkResponse(r)) if r.result == 0
    ));
    let pre_t0_keepalive = udp_register_peer_on(&node_a_client_sock, sig_a_addr, "600111222")
        .await
        .expect("Node A admits pre-T0 RegisterPeer on confirmed socket");
    assert!(
        matches!(
            pre_t0_keepalive.union,
            Some(rendezvous_message::Union::RegisterPeerResponse(r)) if !r.request_pk
        ),
        "pre-T0 keepalive on confirmed socket must succeed without request_pk"
    );

    // 2. Establish a REAL live bidirectional TCP relay stream through Node A
    let relay_uuid = Uuid::now_v7().to_string();
    assert!(hub_a.mint_relay_ticket(cinder_core::RelayTicket {
        attempt_id: cinder_core::AttemptId::new(),
        relay_uuid: relay_uuid.clone(),
        source_peer_id: Some("600999000".to_owned()),
        source_remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000),
        target_peer_id: "600111222".to_owned(),
        target_binding: None,
        verified_caller: None,
        checked_epoch: 1,
        cancel: CancellationToken::new(),
        created_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_secs(30),
        leg_mode: cinder_core::RelayLegMode::NativeBoth,
        session_correlation_id: None,
        actor_user_id: None,
        session_family_id: None,
        oidc_identity_id: None,
        oidc_provider_id: None,
    }));
    let leg1 = TcpStream::connect(rel_a_addr).await.unwrap();
    let leg2 = TcpStream::connect(rel_a_addr).await.unwrap();
    let req_relay = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            id: "600111222".to_owned(),
            uuid: relay_uuid.clone(),
            licence_key: shared_keys.public_key_base64().to_owned(),
            ..Default::default()
        })),
    };
    let mut leg1 = send_framed_relay_msg(leg1, &req_relay).await;
    let mut leg2 = send_framed_relay_msg(leg2, &req_relay).await;

    // Verify live relay forwarding works before failover
    leg1.write_all(b"ping-before-failover").await.unwrap();
    let mut probe_buf = [0u8; 20];
    leg2.read_exact(&mut probe_buf).await.unwrap();
    assert_eq!(&probe_buf, b"ping-before-failover");

    // Continuously pump relay bytes & record exact timestamp of Node A's LAST successful relay forward
    let t_origin = Instant::now();
    let relay_probe_task = tokio::spawn(async move {
        let mut last_forward = t_origin;
        let mut seq = 0u32;
        let mut rbuf = [0u8; 8];
        loop {
            seq += 1;
            let payload = seq.to_be_bytes();
            let mut frame = [0u8; 8];
            frame[..4].copy_from_slice(&payload);
            frame[4..].copy_from_slice(&payload);
            if leg1.write_all(&frame).await.is_err() {
                break;
            }
            match tokio::time::timeout(Duration::from_millis(500), leg2.read_exact(&mut rbuf)).await
            {
                Ok(Ok(_)) => {
                    last_forward = Instant::now();
                }
                _ => break,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        last_forward
    });

    // Continuously probe Node A's UDP signaling admission on the confirmed socket & record
    // exact Option<Instant> of LAST successful admission (plus total sample count).
    let admit_probe_task = tokio::spawn(async move {
        let mut last_admit: Option<Instant> = None;
        let mut admit_samples: u32 = 0;
        loop {
            match udp_register_peer_on(&node_a_client_sock, sig_a_addr, "600111222").await {
                Ok(rep)
                    if matches!(
                        rep.union,
                        Some(rendezvous_message::Union::RegisterPeerResponse(r)) if !r.request_pk
                    ) =>
                {
                    admit_samples += 1;
                    last_admit = Some(Instant::now());
                }
                _ => break,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (last_admit, admit_samples)
    });

    // --- T0: Simulate abrupt PG lock-connection drop via pg_terminate_backend ---
    let t0 = Instant::now();
    let (terminated,): (bool,) = sqlx::query_as("SELECT pg_terminate_backend($1)")
        .bind(lock_a_pid)
        .fetch_one(admin_pg.pool())
        .await
        .expect("terminate Node A lock backend");
    assert!(terminated);

    // Standby Node B polls for leader lock concurrently (realistic standby failover loop!)
    let pg_url_b = pg_url.clone();
    let shared_dir_path_b = shared_dir.path().to_path_buf();
    let shared_mk_b = shared_master_key.db_envelope().unwrap();
    let standby_task = tokio::spawn(async move {
        let lock_b = loop {
            match PgLeaderLock::acquire_with_key(&pg_url_b, lock_key).await {
                Ok(lock) => break lock,
                Err(StoreError::Conflict(_)) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(err) => panic!("standby lock error: {err}"),
            }
        };
        // Load Standby Node B's Ed25519 identity from the shared disk directory (no memory clone)
        let (keys_b, _) =
            ServerKeys::load_readonly(&shared_dir_path_b).expect("standby loads shared id_ed25519");
        let shared_keys_b_pub = keys_b.public_key_base64().to_owned();
        let store_b = Store::connect_postgres(&pg_url_b, shared_mk_b)
            .await
            .unwrap();
        store_b.verify_or_init_master_key_canary().await.unwrap();
        let (nat_b, sig_b, rel_b) = pick_free_port_set().await;
        let hub_b = Arc::new(RuntimeHub::new());
        let shutdown_b = CancellationToken::new();
        let release_b = CancellationToken::new();
        let monitor_b = lock_b.spawn_monitor(shutdown_b.clone(), release_b.clone());
        let signal_b = SignalServer::bind(
            SignalConfig {
                bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                nat_port: nat_b,
                rendezvous_port: sig_b,
                relay_servers: vec![format!("127.0.0.1:{rel_b}")],
                ..SignalConfig::default()
            },
            keys_b,
            Arc::clone(&hub_b),
            Arc::new(store_b.clone()),
            Arc::new(AllowAllHook),
        )
        .await
        .unwrap();
        let sig_b_handle = tokio::spawn(signal_b.run(shutdown_b.clone()));
        let sig_b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sig_b);

        // Standby admits the returning client via real RegisterPeer -> request_pk=true ->
        // RegisterPk -> subsequent RegisterPeer (request_pk=false) flow (#3).
        let returning_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let rp_msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPeer(RegisterPeer {
                id: "600111222".to_owned(),
                serial: 0,
            })),
        };
        returning_sock
            .send_to(&rp_msg.encode_to_vec(), sig_b_addr)
            .await
            .unwrap();
        let mut rp_buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(
            Duration::from_millis(800),
            returning_sock.recv_from(&mut rp_buf),
        )
        .await
        .expect("Standby Node B replies to initial RegisterPeer")
        .unwrap();
        let rep_initial = RendezvousMessage::decode(&rp_buf[..n]).unwrap();
        assert!(matches!(
            rep_initial.union,
            Some(rendezvous_message::Union::RegisterPeerResponse(r)) if r.request_pk
        ));

        let rk_msg = RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
                id: "600111222".to_owned(),
                uuid: b"hw-ha-01".to_vec().into(),
                pk: vec![0x5A; 32].into(),
                ..Default::default()
            })),
        };
        returning_sock
            .send_to(&rk_msg.encode_to_vec(), sig_b_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(
            Duration::from_millis(800),
            returning_sock.recv_from(&mut rp_buf),
        )
        .await
        .expect("Standby Node B admits returning client RegisterPk")
        .unwrap();
        let t_first_admit_b = Instant::now();
        let rep_pk = RendezvousMessage::decode(&rp_buf[..n]).unwrap();
        assert!(matches!(
            rep_pk.union,
            Some(rendezvous_message::Union::RegisterPkResponse(r)) if r.result == 0
        ));

        // Confirmed endpoint keepalive now succeeds with request_pk = false
        returning_sock
            .send_to(&rp_msg.encode_to_vec(), sig_b_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(
            Duration::from_millis(800),
            returning_sock.recv_from(&mut rp_buf),
        )
        .await
        .expect("Standby Node B confirms subsequent RegisterPeer keepalive")
        .unwrap();
        let rep_keepalive = RendezvousMessage::decode(&rp_buf[..n]).unwrap();
        assert!(matches!(
            rep_keepalive.union,
            Some(rendezvous_message::Union::RegisterPeerResponse(r)) if !r.request_pk
        ));

        // Cryptographically verify Standby Node B's live wire-signed PunchHoleResponse using the
        // client's pre-failover pinned Ed25519 verifying key (with real PunchHoleRequest -> PunchHoleSent flow)!
        let ctrl_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ctrl_addr = ctrl_sock.local_addr().unwrap();
        let phr = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleRequest(
                PunchHoleRequest {
                    id: "600111222".to_owned(),
                    licence_key: shared_keys_b_pub,
                    ..Default::default()
                },
            )),
        };
        ctrl_sock
            .send_to(&phr.encode_to_vec(), sig_b_addr)
            .await
            .unwrap();
        // Wait for Node B to forward FetchLocalAddr/PunchHole to the registered host socket
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            returning_sock.recv_from(&mut rp_buf),
        )
        .await
        .expect("returning host receives punch request from Standby Node B")
        .unwrap();
        let host_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let phs = RendezvousMessage {
            union: Some(rendezvous_message::Union::PunchHoleSent(PunchHoleSent {
                socket_addr: AddrMangle::encode(ctrl_addr).into(),
                id: "600111222".to_owned(),
                relay_server: format!("127.0.0.1:{rel_b}"),
                version: "1.5.0".to_owned(),
                ..Default::default()
            })),
        };
        host_sock
            .send_to(&phs.encode_to_vec(), sig_b_addr)
            .await
            .unwrap();
        let mut sig_buf = [0u8; 2048];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), ctrl_sock.recv_from(&mut sig_buf))
                .await
                .expect("controller receives signed PunchHoleResponse from Standby Node B")
                .unwrap();
        let signed_msg = RendezvousMessage::decode(&sig_buf[..n]).unwrap();
        let signed_pk_bytes = match signed_msg.union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r.pk,
            other => panic!("expected PunchHoleResponse from standby, got {other:?}"),
        };
        let verified_id_pk = verify_id_pk(&signed_pk_bytes, &pinned_client_vk)
            .expect("Standby Node B signature MUST verify under client's pre-failover pinned key");
        assert_eq!(verified_id_pk.id, "600111222");
        assert_eq!(verified_id_pk.pk.as_ref(), &[0x5A; 32]);

        // Verify historical AEAD secret decryption on standby
        let b_alice = store_b
            .get_user_by_username("ha_alice")
            .await
            .unwrap()
            .unwrap();
        let b_ab = store_b.get_or_create_personal_ab(&b_alice).await.unwrap();
        let b_peers = store_b.list_ab_peers(&b_alice, &b_ab, 1, 10).await.unwrap();
        assert_eq!(b_peers.data[0].password, "HistoricalSecret#2026");

        // Clean shutdown of Node B
        shutdown_b.cancel();
        let _ = sig_b_handle.await;
        release_b.cancel();
        let _ = monitor_b.await;
        store_b.close().await;
        t_first_admit_b
    });

    // Wait for Node A fail-closed shutdown (production 5s heartbeat must detect & stop <= 8s)
    tokio::time::timeout(Duration::from_secs(9), shutdown_a.cancelled())
        .await
        .expect("Node A must cancel fail-closed on 5s production heartbeat");
    let t_node_a_cancelled = Instant::now();
    let _ = sig_a_handle.await;
    let _ = rel_a_handle.await;
    let _ = monitor_a.await;

    let t_last_relay_a = relay_probe_task.await.unwrap();
    let (maybe_last_admit_a, admit_samples) = admit_probe_task.await.unwrap();
    let t_first_admit_b = standby_task.await.unwrap();

    let t_last_admit_a = maybe_last_admit_a.expect(
        "HA drill admit_probe_task must observe at least one real RegisterPeer admission on Node A",
    );
    assert!(
        admit_samples >= 2 && t_last_admit_a > t0,
        "HA drill must observe ongoing post-T0 Node A signaling admissions before fail-closed (samples={admit_samples})"
    );

    // Verify Node A no longer admits signaling after fail-closed exit
    assert!(
        udp_register_peer(sig_a_addr, "600111222").await.is_err(),
        "Node A must stop admitting signaling after fail-closed exit"
    );

    let cancel_elapsed = t_node_a_cancelled.saturating_duration_since(t0);
    let last_admit_after_t0 = t_last_admit_a.saturating_duration_since(t0);
    let last_relay_after_t0 = t_last_relay_a.saturating_duration_since(t0);
    let first_admit_b_after_t0 = t_first_admit_b.saturating_duration_since(t0);
    let last_node_a_activity = t_last_admit_a.max(t_last_relay_a);
    let business_overlap = last_node_a_activity.saturating_duration_since(t_first_admit_b);

    eprintln!(
        "[HA 5s DRILL TIMELINE] T0=0ms | NodeB_first_admit={:?} | NodeA_last_admit={:?} (samples={}) | NodeA_last_relay_forward={:?} | NodeA_fail_closed={:?} | overlap={:?}",
        first_admit_b_after_t0,
        last_admit_after_t0,
        admit_samples,
        last_relay_after_t0,
        cancel_elapsed,
        business_overlap
    );

    assert!(
        business_overlap <= Duration::from_secs(10),
        "M3 Exit Gate violated: business overlap {:?} exceeded 10s",
        business_overlap
    );
    assert!(
        cancel_elapsed <= Duration::from_secs(10),
        "M3 Exit Gate violated: Node A fail-closed took {:?} (> 10s)",
        cancel_elapsed
    );

    store_a.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop drill schema");
    admin_store.close().await;
}
