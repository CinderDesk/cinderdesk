//! P3-5 W5 Quantitative Concurrency, Slow-Consumer Backpressure, Kick Latency &
//! PostgreSQL 16 HA WebClient Failover Drill (`docs/P3_IMPLEMENTATION_PLAN.md` §3.5.2 W5).
//!
//! Covers:
//! 1. `w5_quantitative_ws_tcp_load_slow_consumer_and_kick_drill`:
//!    - Spawns a real `cinderdesk serve` child process (isolated temp SQLite + keys) so server
//!      process RSS is measured independently via `ps -o rss= -p <pid>` with zero client-side
//!      memory contamination.
//!    - Establishes 10 concurrent full-speed WS<->TCP WebClient streams (each driving ~2 Mbps
//!      simulated video traffic with periodic 1 MiB keyframes) + 2 rate-limited slow-consumer
//!      WS streams (exercising the 64-frame / 24 MiB outbound backpressure semaphore).
//!    - Duration defaults to 5s in normal `cargo test --workspace` and runs the full 60s W5
//!      acceptance window when `CINDER_W5_DURATION_SECS=60` is set.
//!    - Executes a live Admin `POST /admin/api/sessions/{id}/kick` against a backpressured slow
//!      consumer and asserts close latency `< 500 ms`.
//!    - Asserts peak RSS delta `<= +128 MiB`, post-stop cooldown RSS delta `<= +16 MiB` within
//!      10s, and `0` residual active sessions.
//!
//! 2. `w5_postgres_ha_primary_lock_loss_webclient_failover_drill`:
//!    - Runs against real PostgreSQL 16 in an isolated temporary schema (fails closed if
//!      `CI=true` and `CINDER_TEST_POSTGRES_URL` is unset).
//!    - Node A holds production 5s-heartbeat `PgLeaderLock` and serves full HTTP, WS, Signal,
//!      and Relay. Establishes a live WebClient WS<->TCP session AND leaves a second issued
//!      WebClient ticket unclaimed.
//!    - Forces `pg_terminate_backend(lock_a_pid)`: verifies old active WS stream closes/fails,
//!      Standby Node B acquires `PgLeaderLock` with the shared `id_ed25519` & `MasterKey`,
//!      Node A's old unclaimed WS tickets are rejected on Node B, and Node B issues a new
//!      WebClient session and completes an end-to-end WS<->TCP frame exchange.

use bytes::{Bytes, BytesMut};
use cinder_api::{ApiServer, ApiState};
use cinder_core::{
    ApiConfig, MasterKey, RelayConfig, RuntimeHub, ServerKeys, ServerSetupInfo, SignalConfig,
    WsBoxedStream, WsFrameLimitSwitch, WsRelaySessionContext, WsSignalSessionContext,
    WsTransportBridge,
};
use cinder_proto::pb::{
    RegisterPk, RelayResponse, RendezvousMessage, RequestRelay, rendezvous_message,
};
use cinder_proto::{Encrypt, FramedStream, KX_VERSION_LATEST, client_respond_key_exchange};
use cinder_relay::{RelayServer, RelayState};
use cinder_signal::{SignalServer, SignalState};
use cinder_store::{PgLeaderLock, PolicyAdmissionHook, Store, StoreError};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct TestWsBridge {
    signal_state: Arc<SignalState<Store, PolicyAdmissionHook>>,
    relay_state: Arc<RelayState>,
}

impl WsTransportBridge for TestWsBridge {
    fn handle_ws_signal<'a>(
        &'a self,
        stream: Box<dyn WsBoxedStream>,
        ctx: WsSignalSessionContext,
        shutdown: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), cinder_core::CoreError>> + Send + 'a>,
    > {
        let signal_state = Arc::clone(&self.signal_state);
        Box::pin(async move {
            cinder_signal::handle_ws_signal_stream(signal_state, stream, ctx, shutdown)
                .await
                .map_err(|e| cinder_core::CoreError::KeyIo(std::io::Error::other(e.to_string())))
        })
    }

    fn handle_ws_relay<'a>(
        &'a self,
        stream: Box<dyn WsBoxedStream>,
        ctx: WsRelaySessionContext,
        frame_limit: WsFrameLimitSwitch,
        shutdown: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), cinder_core::CoreError>> + Send + 'a>,
    > {
        let relay_state = Arc::clone(&self.relay_state);
        Box::pin(async move {
            relay_state
                .handle_ws_stream(stream, ctx, frame_limit, shutdown)
                .await
                .map_err(|e| cinder_core::CoreError::KeyIo(std::io::Error::other(e.to_string())))
        })
    }
}

async fn pick_free_port_quad() -> (u16, u16, u16, u16) {
    // P1-23: Verify rendezvous signaling port (`l3`) is free on BOTH TCP and UDP before releasing.
    for _ in 0..32 {
        let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let l3 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sig_port = l3.local_addr().unwrap().port();
        let Ok(u3) = UdpSocket::bind((Ipv4Addr::LOCALHOST, sig_port)).await else {
            continue;
        };
        let l4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let out = (
            l1.local_addr().unwrap().port(),
            l2.local_addr().unwrap().port(),
            sig_port,
            l4.local_addr().unwrap().port(),
        );
        drop((l1, l2, l3, u3, l4));
        return out;
    }
    panic!("failed to allocate free TCP+UDP port quad after 32 attempts");
}

/// Reads resident set size (KiB) of `pid` using standard POSIX `ps -o rss= -p <pid>`.
fn sample_process_rss_kib(pid: u32) -> Option<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .ok()
}

fn parse_vmmap_size_kib(token: &str) -> Option<u64> {
    if let Some(m) = token.strip_suffix('M') {
        return m.parse::<f64>().ok().map(|v| (v * 1024.0) as u64);
    }
    if let Some(k) = token.strip_suffix('K') {
        return k.parse::<f64>().ok().map(|v| v as u64);
    }
    if let Some(g) = token.strip_suffix('G') {
        return g.parse::<f64>().ok().map(|v| (v * 1024.0 * 1024.0) as u64);
    }
    token.parse::<f64>().ok().map(|v| (v / 1024.0) as u64)
}

/// On macOS, `xzone_malloc` holds `Malloc Large (empty)` / `Malloc Small (empty)` pages in
/// `Deferred Reclaim` for >10s even after Rust drops every buffer. Parsing `vmmap -summary`'s
/// `MALLOC ZONE` `TOTAL` `BYTES ALLOCATED` column reports the exact live Rust heap (KiB) so real
/// leaks fail immediately without OS deferred-reclaim false positives.
fn sample_macos_live_heap_kib(pid: u32) -> Option<u64> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = Command::new("vmmap")
        .args(["-summary", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut in_malloc_zones = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("MALLOC ZONE") {
            in_malloc_zones = true;
            continue;
        }
        if in_malloc_zones && trimmed.starts_with("TOTAL") {
            // Columns: TOTAL  VIRTUAL  RESIDENT  DIRTY  SWAPPED  ALLOC_COUNT  BYTES_ALLOCATED ...
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() >= 7 {
                return parse_vmmap_size_kib(cols[6]);
            }
        }
    }
    None
}

/// Minimal dependency-free HTTP/1.1 JSON client over loopback TCP.
async fn http_json_request(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect http api");
    let body_bytes = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::with_capacity(4096);
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response headers");
    let header_str = String::from_utf8_lossy(&raw[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let body_slice = &raw[split + 4..];
    // Handle chunked transfer encoding if Axum chunks the response
    let parsed_body = if header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(body_slice)
    } else {
        body_slice.to_vec()
    };
    let val = if parsed_body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&parsed_body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&parsed_body).into_owned()))
    };
    (status, val)
}

fn decode_chunked_body(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = String::from_utf8_lossy(&input[..pos]);
        let len_hex = len_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(len_hex, 16) else {
            break;
        };
        input = &input[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len {
            out.extend_from_slice(input);
            break;
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

async fn wait_for_healthz(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
            let _ = s
                .write_all(
                    format!(
                        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await;
            let mut buf = Vec::new();
            if s.read_to_end(&mut buf).await.is_ok()
                && String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200")
            {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server on port {port} did not become healthy within {timeout:?}");
}

async fn udp_register_host(sig_port: u16, peer_id: &str, hw_uuid: &[u8], pk: &[u8]) -> UdpSocket {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sig_port);
    let msg = RendezvousMessage {
        union: Some(rendezvous_message::Union::RegisterPk(RegisterPk {
            id: peer_id.to_owned(),
            uuid: hw_uuid.to_vec().into(),
            pk: pk.to_vec().into(),
            ..Default::default()
        })),
    };
    sock.send_to(&msg.encode_to_vec(), target).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("UDP RegisterPk reply timeout")
        .unwrap();
    let reply = RendezvousMessage::decode(&buf[..n]).unwrap();
    assert!(
        matches!(
            reply.union,
            Some(rendezvous_message::Union::RegisterPkResponse(_))
        ),
        "expected RegisterPkResponse for {peer_id}, got {reply:?}"
    );
    sock
}

async fn connect_ws_with_origin(
    url: &str,
    origin: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert("Origin", origin.parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await?;
    Ok(ws)
}

async fn client_complete_kx_v1(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    server_keys: &ServerKeys,
) -> Encrypt {
    let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("KX frame timeout")
        .expect("server must send KeyExchange")
        .expect("valid ws frame");
    let WsMsg::Binary(raw) = first else {
        panic!("expected binary KeyExchange frame");
    };
    let srv_msg = RendezvousMessage::decode(&raw[..]).unwrap();
    let Some(rendezvous_message::Union::KeyExchange(srv_kx)) = srv_msg.union else {
        panic!("expected server KeyExchange");
    };
    let (cli_kx_msg, encrypt, negotiated_ver) =
        client_respond_key_exchange(&srv_kx, &server_keys.verifying_key(), KX_VERSION_LATEST)
            .expect("client_respond_key_exchange v1 must succeed");
    assert_eq!(negotiated_ver, KX_VERSION_LATEST);
    ws.send(WsMsg::Binary(Bytes::from(cli_kx_msg.encode_to_vec())))
        .await
        .unwrap();
    encrypt
}

struct PairedWebClientStream {
    ws_relay: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    host_tcp: FramedStream<TcpStream>,
    _host_udp: UdpSocket,
    relay_uuid: String,
    correlation_id: String,
}

async fn establish_paired_webclient_stream(
    api_port: u16,
    sig_port: u16,
    relay_port: u16,
    bearer: &str,
    server_keys: &ServerKeys,
    target_peer_id: &str,
    host_udp: UdpSocket,
) -> PairedWebClientStream {
    let (status, issued) = http_json_request(
        api_port,
        "POST",
        "/admin/api/webclient/sessions",
        Some(bearer),
        Some(&json!({ "target_peer_id": target_peer_id })),
    )
    .await;
    assert_eq!(
        status, 200,
        "POST /admin/api/webclient/sessions failed ({status}): {issued}"
    );
    let sig_path = issued["ws_signal_path"].as_str().unwrap();
    let rel_path = issued["ws_relay_path"].as_str().unwrap();
    let sig_ticket = issued["ws_signal_ticket"].as_str().unwrap();
    let rel_ticket = issued["ws_relay_ticket"].as_str().unwrap();
    let rel_token = issued["relay_auth_token"].as_str().unwrap();
    let server_pk_b64 = issued["server_public_key"].as_str().unwrap();
    assert_eq!(server_pk_b64, server_keys.public_key_base64());
    let correlation_id = issued["session_correlation_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();

    let origin = format!("http://127.0.0.1:{api_port}");
    let sig_url = format!("ws://127.0.0.1:{api_port}{sig_path}?ticket={sig_ticket}");
    let mut ws_sig = connect_ws_with_origin(&sig_url, &origin)
        .await
        .expect("connect /ws/id");
    let mut enc = client_complete_kx_v1(&mut ws_sig, server_keys).await;

    let relay_uuid = Uuid::now_v7().to_string();
    let req_relay = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            id: target_peer_id.to_owned(),
            uuid: relay_uuid.clone(),
            token: rel_token.to_owned(),
            secure: true,
            conn_type: 0,
            ..Default::default()
        })),
    };
    let plain = req_relay.encode_to_vec();
    let ciphertext = enc.encrypt_frame(&plain).expect("encrypt RequestRelay");
    ws_sig
        .send(WsMsg::Binary(Bytes::from(ciphertext)))
        .await
        .unwrap();

    // Host receives RequestRelay over UDP and sends official 1.5.0 empty-UUID RelayResponse over TCP
    let mut udp_buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), host_udp.recv_from(&mut udp_buf))
        .await
        .expect("host UDP RequestRelay timeout")
        .unwrap();
    let host_msg = RendezvousMessage::decode(&udp_buf[..n]).unwrap();
    let Some(rendezvous_message::Union::RequestRelay(host_rf)) = host_msg.union else {
        panic!("expected RequestRelay at host UDP, got {host_msg:?}");
    };
    assert_eq!(host_rf.uuid, relay_uuid);

    let host_sig_tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, sig_port))
        .await
        .expect("host connect signal TCP for RelayResponse");
    let mut host_sig_framed = FramedStream::new(host_sig_tcp, 65536);
    let host_rr = RendezvousMessage {
        union: Some(rendezvous_message::Union::RelayResponse(RelayResponse {
            socket_addr: host_rf.socket_addr,
            uuid: String::new(),
            relay_server: String::new(),
            version: "1.5.0".to_owned(),
            union: None,
            ..Default::default()
        })),
    };
    host_sig_framed.send_message(&host_rr).await.unwrap();

    // Receive RelayResponse on WS signaling
    let ws_reply = tokio::time::timeout(Duration::from_secs(5), ws_sig.next())
        .await
        .expect("ws RelayResponse timeout")
        .unwrap()
        .unwrap();
    let WsMsg::Binary(raw) = ws_reply else {
        panic!("expected binary RelayResponse");
    };
    let mut dec = BytesMut::from(&raw[..]);
    enc.decrypt_frame_in_place(&mut dec).unwrap();
    let rr_msg = RendezvousMessage::decode(&dec[..]).unwrap();
    let Some(rendezvous_message::Union::RelayResponse(rr)) = rr_msg.union else {
        panic!("expected RelayResponse, got {rr_msg:?}");
    };
    assert!(rr.refuse_reason.is_empty(), "RelayResponse refused: {rr:?}");
    let _ = ws_sig.close(None).await;

    // Pair WS /ws/relay + native TCP host
    let rel_url = format!("ws://127.0.0.1:{api_port}{rel_path}?ticket={rel_ticket}");
    let mut ws_relay = connect_ws_with_origin(&rel_url, &origin)
        .await
        .expect("connect /ws/relay");
    let ws_join = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            uuid: relay_uuid.clone(),
            licence_key: server_keys.public_key_base64().to_owned(),
            ..Default::default()
        })),
    };
    ws_relay
        .send(WsMsg::Binary(Bytes::from(ws_join.encode_to_vec())))
        .await
        .unwrap();

    let host_tcp_raw = TcpStream::connect((Ipv4Addr::LOCALHOST, relay_port))
        .await
        .expect("host connect relay TCP");
    let mut host_tcp = FramedStream::new(host_tcp_raw, 16 * 1024 * 1024);
    let host_join = RendezvousMessage {
        union: Some(rendezvous_message::Union::RequestRelay(RequestRelay {
            uuid: relay_uuid.clone(),
            licence_key: server_keys.public_key_base64().to_owned(),
            ..Default::default()
        })),
    };
    host_tcp.send_message(&host_join).await.unwrap();

    // Verify immediate pairing with a 32-byte probe frame
    let probe = b"cinderdesk-w5-pair-probe-0123456".to_vec();
    host_tcp.send_payload(probe.clone()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), ws_relay.next())
        .await
        .expect("WS relay pair probe timeout")
        .expect("WS stream open")
        .expect("WS binary probe");
    let WsMsg::Binary(got_bytes) = got else {
        panic!("expected binary probe on WS relay, got {got:?}");
    };
    assert_eq!(&got_bytes[..], &probe[..]);

    PairedWebClientStream {
        ws_relay,
        host_tcp,
        _host_udp: host_udp,
        relay_uuid,
        correlation_id,
    }
}

#[tokio::test]
async fn w5_quantitative_ws_tcp_load_slow_consumer_and_kick_drill() {
    let duration_secs: u64 = std::env::var("CINDER_W5_DURATION_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let bin_path = std::env::var("CINDER_W5_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_cinderdesk").to_owned());

    let data_dir = TempDir::new().unwrap();
    let (api_port, nat_port, sig_port, relay_port) = pick_free_port_quad().await;

    let mut cmd = Command::new(&bin_path);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "warn");
    // P1-23: On Linux glibc ptmalloc2, cap dynamic mmap threshold at 128 KiB so freed 1 MiB
    // relay/WS buffers return promptly to the OS via munmap instead of lingering in thread arenas.
    #[cfg(target_os = "linux")]
    {
        cmd.env("MALLOC_MMAP_THRESHOLD_", "131072");
    }
    cmd.args([
        "serve",
        "--data-dir",
        data_dir.path().to_str().unwrap(),
        "--database-url",
        &format!("sqlite://{}/cinder.db", data_dir.path().display()),
        "--bind-ip",
        "127.0.0.1",
        "--api-bind-ip",
        "127.0.0.1",
        "--api-port",
        &api_port.to_string(),
        "--nat-port",
        &nat_port.to_string(),
        "--rendezvous-port",
        &sig_port.to_string(),
        "--relay-port",
        &relay_port.to_string(),
        "--public-host",
        "127.0.0.1",
        "--bootstrap-admin-user",
        "w5admin",
        "--bootstrap-admin-password",
        "W5StressPass!2026",
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    let child = cmd.spawn().expect("spawn cinderdesk serve binary");
    let server_pid = child.id();
    let mut child_guard = ChildGuard(Some(child));

    wait_for_healthz(api_port, Duration::from_secs(10)).await;
    let (server_keys, _) = ServerKeys::load_or_generate(data_dir.path()).unwrap();

    // 1. Admin login
    let (login_status, login_body) = http_json_request(
        api_port,
        "POST",
        "/admin/api/auth/login",
        None,
        Some(&json!({
            "username": "w5admin",
            "password": "W5StressPass!2026",
        })),
    )
    .await;
    assert_eq!(login_status, 200, "admin login failed: {login_body}");
    let bearer = login_body["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    // 2. Register 12 simulated target hosts (10 full-speed + 2 slow consumers)
    let mut host_udps = Vec::with_capacity(12);
    for i in 0..12u32 {
        let peer_id = format!("88000{:04}", i + 1);
        let hw_uuid = format!("w5-hw-uuid-{i:02}");
        let mut pk = [0u8; 32];
        pk[0] = (i + 1) as u8;
        pk[31] = 0xa5;
        let udp = udp_register_host(sig_port, &peer_id, hw_uuid.as_bytes(), &pk).await;
        host_udps.push((peer_id, udp));
    }

    // Warm up SQLite pool & Tokio runtime with 1 short WebClient session before baseline sampling
    let cold_rss_kib = sample_process_rss_kib(server_pid).expect("sample cold RSS");
    {
        let mut warm_pk = [0u8; 32];
        warm_pk[0] = 0xfe;
        warm_pk[31] = 0xa5;
        let warm_udp = udp_register_host(sig_port, "880009999", b"w5-warmup-uuid", &warm_pk).await;
        let mut warm = establish_paired_webclient_stream(
            api_port,
            sig_port,
            relay_port,
            &bearer,
            &server_keys,
            "880009999",
            warm_udp,
        )
        .await;
        warm.host_tcp
            .send_payload(vec![0x11u8; 1024 * 1024])
            .await
            .unwrap();
        let _ = warm.ws_relay.next().await;
        let _ = warm.ws_relay.close(None).await;
        drop(warm);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let baseline_rss_kib = sample_process_rss_kib(server_pid).expect("sample warm baseline RSS");
    let baseline_live_heap_kib = sample_macos_live_heap_kib(server_pid);

    // 3. Pair all 12 WS<->TCP sessions sequentially (respecting MAX_UNPAIRED_WS_PER_IP = 8)
    let mut paired = Vec::with_capacity(12);
    for (peer_id, udp) in host_udps {
        let stream = establish_paired_webclient_stream(
            api_port,
            sig_port,
            relay_port,
            &bearer,
            &server_keys,
            &peer_id,
            udp,
        )
        .await;
        paired.push((peer_id, stream));
    }

    // Confirm all 12 active sessions are visible in Admin Sessions API
    let (sess_status, sess_json) =
        http_json_request(api_port, "GET", "/admin/api/sessions", Some(&bearer), None).await;
    assert_eq!(sess_status, 200);
    let active_list = sess_json["data"].as_array().expect("sessions data array");
    assert_eq!(
        active_list.len(),
        12,
        "all 12 WS<->TCP sessions must be live before load"
    );
    // Pick BOTH a backpressured slow consumer (idx 10) AND a full-speed WS client (idx 9)
    // to verify `< 500 ms` Admin Kick latency on both paths.
    let slow_kick_peer = paired[10].0.clone();
    let slow_kick_session_id = active_list
        .iter()
        .find(|s| s["target_peer_id"].as_str() == Some(slow_kick_peer.as_str()))
        .and_then(|s| s["session_id"].as_str())
        .expect("slow kick target session_id")
        .to_owned();
    let fast_kick_peer = paired[9].0.clone();
    let fast_kick_session_id = active_list
        .iter()
        .find(|s| s["target_peer_id"].as_str() == Some(fast_kick_peer.as_str()))
        .and_then(|s| s["session_id"].as_str())
        .expect("fast kick target session_id")
        .to_owned();

    // 4. Drive sustained concurrent load:
    //    - 10 full-speed streams: >= 2 Mbps each (1 MiB keyframe every 4s + 4 KiB deltas @ 8 Hz)
    //    - 2 slow-consumer streams: host pushes 64 KiB bursts while WS throttles reading
    let stop_load = CancellationToken::new();
    let total_fast_bytes = Arc::new(AtomicU64::new(0));
    let total_fast_keyframes = Arc::new(AtomicU64::new(0));
    let slow_host_closed_at = Arc::new(tokio::sync::Mutex::new(None::<Instant>));
    let fast_ws_closed_at = Arc::new(tokio::sync::Mutex::new(None::<Instant>));
    let mut task_handles = Vec::with_capacity(12);

    let keyframe_payload = vec![0x5au8; 1024 * 1024]; // 1 MiB keyframe
    let delta_payload = vec![0x3cu8; 4 * 1024]; // 4 KiB delta
    let slow_burst_payload = vec![0x7eu8; 64 * 1024]; // 64 KiB burst

    for (idx, (_peer_id, stream)) in paired.into_iter().enumerate() {
        let stop = stop_load.clone();
        let bytes_counter = Arc::clone(&total_fast_bytes);
        let kf_counter = Arc::clone(&total_fast_keyframes);
        let slow_closed_slot = Arc::clone(&slow_host_closed_at);
        let fast_closed_slot = Arc::clone(&fast_ws_closed_at);
        let kf = keyframe_payload.clone();
        let delta = delta_payload.clone();
        let burst = slow_burst_payload.clone();

        let is_slow = idx >= 10;
        let is_slow_kick_target = idx == 10;
        let is_fast_kick_target = idx == 9;

        task_handles.push(tokio::spawn(async move {
            let PairedWebClientStream {
                mut ws_relay,
                mut host_tcp,
                _host_udp,
                ..
            } = stream;

            if !is_slow {
                // Full-speed >= 2 Mbps stream: 8 Hz ticks -> 1 MiB keyframe every 32 ticks (4s)
                // + 4 KiB deltas on intervening ticks (~287 KiB/s ≈ 2.3 Mbps per stream)
                let stop_tx = stop.clone();
                let sender = tokio::spawn(async move {
                    let mut tick: u64 = 0;
                    let mut interval = tokio::time::interval(Duration::from_millis(125));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    while !stop_tx.is_cancelled() {
                        tokio::select! {
                            _ = stop_tx.cancelled() => break,
                            _ = interval.tick() => {
                                let frame = if tick.is_multiple_of(32) {
                                    kf.clone()
                                } else {
                                    delta.clone()
                                };
                                if host_tcp.send_payload(frame).await.is_err() {
                                    break;
                                }
                                tick += 1;
                            }
                        }
                    }
                    let _ = host_tcp.into_raw_parts().0.shutdown().await;
                });

                while !stop.is_cancelled() {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        msg = ws_relay.next() => {
                            match msg {
                                Some(Ok(WsMsg::Binary(b))) => {
                                    let n = b.len() as u64;
                                    bytes_counter.fetch_add(n, Ordering::Relaxed);
                                    if n == 1024 * 1024 {
                                        kf_counter.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                Some(Ok(WsMsg::Ping(p))) => {
                                    let _ = ws_relay.send(WsMsg::Pong(p)).await;
                                }
                                _ => {
                                    if is_fast_kick_target {
                                        *fast_closed_slot.lock().await = Some(Instant::now());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = ws_relay.close(None).await;
                let _ = sender.await;
            } else {
                // Slow consumer: host blasts 64 KiB bursts every 5ms while WS sleeps 120ms between reads.
                // Monitor host TCP read side too so server-side disconnect on Kick is timed without
                // counting the client's local OS SO_RCVBUF sleep backlog!
                let stop_tx = stop.clone();
                let (tcp_raw, _) = host_tcp.into_raw_parts();
                let (mut tcp_r, mut tcp_w) = tcp_raw.into_split();
                // Pre-frame a valid 64 KiB RustDesk BytesCodec frame (`(len << 2) | 3` 4-byte LE header)
                let mut wire_burst = Vec::with_capacity(4 + burst.len());
                wire_burst.extend_from_slice(&(((burst.len() as u32) << 2) | 3).to_le_bytes());
                wire_burst.extend_from_slice(&burst);
                let host_eof_watch = tokio::spawn(async move {
                    let mut tmp = [0u8; 64];
                    loop {
                        match tcp_r.read(&mut tmp).await {
                            Ok(0) | Err(_) => {
                                if is_slow_kick_target {
                                    *slow_closed_slot.lock().await = Some(Instant::now());
                                }
                                break;
                            }
                            Ok(_) => {}
                        }
                    }
                });
                let sender = tokio::spawn(async move {
                    while !stop_tx.is_cancelled() {
                        tokio::select! {
                            _ = stop_tx.cancelled() => break,
                            res = tcp_w.write_all(&wire_burst) => {
                                if res.is_err() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                        }
                    }
                    let _ = tcp_w.shutdown().await;
                });

                while !stop.is_cancelled() {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        msg = ws_relay.next() => {
                            match msg {
                                Some(Ok(WsMsg::Binary(_))) => {
                                    tokio::select! {
                                        _ = stop.cancelled() => break,
                                        _ = tokio::time::sleep(Duration::from_millis(120)) => {}
                                    }
                                }
                                Some(Ok(WsMsg::Close(_))) | None | Some(Err(_)) => break,
                                _ => {}
                            }
                        }
                    }
                }
                let _ = ws_relay.close(None).await;
                let _ = sender.await;
                let _ = tokio::time::timeout(Duration::from_secs(2), host_eof_watch).await;
            }
        }));
    }

    // 5. Monitor RSS every 500ms over `duration_secs`; fire Admin Kick on slow consumer at t = 2s
    //    and on full-speed WS consumer at t = 3s.
    let load_start = Instant::now();
    let mut peak_rss_kib = baseline_rss_kib;
    let mut peak_live_heap_kib = baseline_live_heap_kib;
    let mut slow_kick_ms: Option<u128> = None;
    let mut fast_kick_ms: Option<u128> = None;

    while load_start.elapsed() < Duration::from_secs(duration_secs) {
        if let Some(rss) = sample_process_rss_kib(server_pid) {
            peak_rss_kib = peak_rss_kib.max(rss);
        }
        if let Some(heap) = sample_macos_live_heap_kib(server_pid) {
            peak_live_heap_kib = Some(peak_live_heap_kib.map_or(heap, |p| p.max(heap)));
        }
        if slow_kick_ms.is_none() && load_start.elapsed() >= Duration::from_secs(2) {
            let t_kick = Instant::now();
            let (ks, kbody) = http_json_request(
                api_port,
                "POST",
                &format!("/admin/api/sessions/{slow_kick_session_id}/kick"),
                Some(&bearer),
                None,
            )
            .await;
            assert_eq!(
                ks, 200,
                "Admin Kick on slow consumer failed ({ks}): {kbody}"
            );
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(closed_at) = *slow_host_closed_at.lock().await {
                    slow_kick_ms = Some(closed_at.saturating_duration_since(t_kick).as_millis());
                    break;
                }
                assert!(
                    Instant::now() < wait_deadline,
                    "slow consumer host leg did not disconnect within 2s after Admin Kick"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        if fast_kick_ms.is_none() && load_start.elapsed() >= Duration::from_secs(3) {
            let t_kick = Instant::now();
            let (ks, kbody) = http_json_request(
                api_port,
                "POST",
                &format!("/admin/api/sessions/{fast_kick_session_id}/kick"),
                Some(&bearer),
                None,
            )
            .await;
            assert_eq!(ks, 200, "Admin Kick on fast WS failed ({ks}): {kbody}");
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(closed_at) = *fast_ws_closed_at.lock().await {
                    fast_kick_ms = Some(closed_at.saturating_duration_since(t_kick).as_millis());
                    break;
                }
                assert!(
                    Instant::now() < wait_deadline,
                    "fast WS consumer did not close within 2s after Admin Kick"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // 6. Stop load and wait for all client tasks to close cleanly
    stop_load.cancel();
    for h in task_handles {
        let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
    }

    // Verify 0 residual active sessions within 2s
    let zero_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (st, js) =
            http_json_request(api_port, "GET", "/admin/api/sessions", Some(&bearer), None).await;
        assert_eq!(st, 200);
        if js["data"].as_array().map(|a| a.len()).unwrap_or(1) == 0 {
            break;
        }
        assert!(
            Instant::now() < zero_deadline,
            "residual active sessions remained after load teardown: {js}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 7. Cooldown RSS / live heap measurement (poll up to 10s)
    let cooldown_start = Instant::now();
    let mut final_rss_kib = sample_process_rss_kib(server_pid).unwrap_or(peak_rss_kib);
    let mut final_live_heap_kib = sample_macos_live_heap_kib(server_pid);
    while cooldown_start.elapsed() < Duration::from_secs(10) {
        if let Some(rss) = sample_process_rss_kib(server_pid) {
            final_rss_kib = rss;
        }
        if let Some(heap) = sample_macos_live_heap_kib(server_pid) {
            final_live_heap_kib = Some(heap);
        }
        let effective_post_delta_kib = match (final_live_heap_kib, baseline_live_heap_kib) {
            (Some(fin), Some(base)) => fin.saturating_sub(base),
            _ => final_rss_kib.saturating_sub(baseline_rss_kib),
        };
        if effective_post_delta_kib <= 16 * 1024
            && cooldown_start.elapsed() >= Duration::from_secs(1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let peak_delta_mib = peak_rss_kib.saturating_sub(cold_rss_kib) as f64 / 1024.0;
    let post_rss_delta_mib = final_rss_kib.saturating_sub(baseline_rss_kib) as f64 / 1024.0;
    let (heap_peak_delta_mib, heap_post_delta_mib) = match (
        baseline_live_heap_kib,
        peak_live_heap_kib,
        final_live_heap_kib,
    ) {
        (Some(b), Some(p), Some(f)) => (
            Some(p.saturating_sub(b) as f64 / 1024.0),
            Some(f.saturating_sub(b) as f64 / 1024.0),
        ),
        _ => (None, None),
    };
    let effective_post_delta_mib = heap_post_delta_mib.unwrap_or(post_rss_delta_mib);

    // Clean shutdown of child process
    if let Some(mut c) = child_guard.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    let delivered_bytes = total_fast_bytes.load(Ordering::Relaxed);
    let delivered_keyframes = total_fast_keyframes.load(Ordering::Relaxed);
    let slow_kick = slow_kick_ms.expect("slow_kick_ms recorded");
    let fast_kick = fast_kick_ms.expect("fast_kick_ms recorded");

    eprintln!(
        "[W5-LOAD] duration={}s bin={} cold_rss={:.2}MiB warm_rss={:.2}MiB peak_rss={:.2}MiB peak_delta={:.2}MiB post_rss={:.2}MiB post_rss_delta={:.2}MiB macos_heap_peak_delta={:?}MiB macos_heap_post_delta={:?}MiB slow_kick_ms={}ms fast_kick_ms={}ms fast_delivered={:.2}MiB keyframes_1MiB={}",
        duration_secs,
        bin_path,
        cold_rss_kib as f64 / 1024.0,
        baseline_rss_kib as f64 / 1024.0,
        peak_rss_kib as f64 / 1024.0,
        peak_delta_mib,
        final_rss_kib as f64 / 1024.0,
        post_rss_delta_mib,
        heap_peak_delta_mib.map(|v| format!("{v:.2}")),
        heap_post_delta_mib.map(|v| format!("{v:.2}")),
        slow_kick,
        fast_kick,
        delivered_bytes as f64 / (1024.0 * 1024.0),
        delivered_keyframes,
    );

    assert!(
        delivered_keyframes >= 10,
        "each of 10 full-speed streams must deliver >= 1 1MiB keyframe (got {delivered_keyframes})"
    );
    assert!(
        slow_kick < 500,
        "Admin Kick latency on slow-consumer session must be < 500 ms (measured {slow_kick} ms)"
    );
    assert!(
        fast_kick < 500,
        "Admin Kick latency on full-speed WS must be < 500 ms (measured {fast_kick} ms)"
    );
    assert!(
        peak_delta_mib <= 128.0,
        "Server RSS peak delta must be <= +128 MiB (measured +{peak_delta_mib:.2} MiB)"
    );
    assert!(
        effective_post_delta_mib <= 16.0,
        "Server post-stop memory delta within 10s must return to <= +16 MiB (measured +{effective_post_delta_mib:.2} MiB)"
    );
}

fn with_pg_search_path(base_url: &str, schema: &str) -> String {
    let without_fragment = base_url.split('#').next().unwrap_or(base_url);
    let sep = if without_fragment.contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{without_fragment}{sep}options=-csearch_path%3D{schema}")
}

#[tokio::test]
async fn w5_postgres_ha_primary_lock_loss_webclient_failover_drill() {
    let Ok(base_pg_url) = std::env::var("CINDER_TEST_POSTGRES_URL") else {
        if std::env::var("CI").is_ok() {
            panic!("CI requires CINDER_TEST_POSTGRES_URL so W5 PG HA drill never silently skips");
        }
        eprintln!("skipping W5 PG HA WebClient failover drill (set CINDER_TEST_POSTGRES_URL)");
        return;
    };

    let test_schema = format!("cinder_w5_ha_{}", Uuid::now_v7().simple());
    let admin_store =
        Store::connect_postgres(&base_pg_url, MasterKey::generate().db_envelope().unwrap())
            .await
            .expect("connect admin pg");
    let admin_pg = admin_store.as_postgres().expect("pg");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {test_schema}")))
        .execute(admin_pg.pool())
        .await
        .expect("create W5 HA schema");

    let pg_url = with_pg_search_path(&base_pg_url, &test_schema);
    let shared_dir = TempDir::new().unwrap();
    let (shared_keys, _) = ServerKeys::load_or_generate(shared_dir.path()).unwrap();
    let shared_master_key = MasterKey::generate();
    let lock_key = 0x4349_4E44_4552_9999i64;

    // --- Node A startup (Primary) ---
    let mut lock_a = PgLeaderLock::acquire_with_key(&pg_url, lock_key)
        .await
        .expect("Node A acquires PG leader lock");
    let lock_a_pid = lock_a.backend_pid().await.expect("Node A lock backend pid");

    let store_a = Store::connect_postgres(&pg_url, shared_master_key.db_envelope().unwrap())
        .await
        .unwrap();
    store_a.migrate().await.unwrap();
    store_a.verify_or_init_master_key_canary().await.unwrap();
    store_a
        .ensure_bootstrap_admin("ha_w5_admin", "HaW5Admin!2026")
        .await
        .unwrap();

    // Standby Node B MUST fail closed with Conflict while Node A holds lock
    assert!(matches!(
        PgLeaderLock::acquire_with_key(&pg_url, lock_key).await,
        Err(StoreError::Conflict(_))
    ));

    let (api_a, nat_a, sig_a, rel_a) = pick_free_port_quad().await;
    let hub_a = Arc::new(RuntimeHub::new());
    let shutdown_a = CancellationToken::new();
    let release_a = CancellationToken::new();
    let monitor_a = lock_a.spawn_monitor(shutdown_a.clone(), release_a.clone());

    let admission_a = Arc::new(PolicyAdmissionHook::new(store_a.clone()));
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
        Arc::clone(&admission_a),
    )
    .await
    .unwrap();
    let relay_a = RelayServer::bind_with_admission(
        RelayConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port: rel_a,
            ..RelayConfig::default()
        },
        shared_keys.clone(),
        Arc::clone(&hub_a),
        Arc::clone(&admission_a) as Arc<dyn cinder_core::RelayAdmissionGate>,
    )
    .await
    .unwrap();
    let bridge_a = Arc::new(TestWsBridge {
        signal_state: Arc::clone(signal_a.state()),
        relay_state: Arc::clone(relay_a.state()),
    });
    let jwt_a = shared_master_key.admin_jwt_signer().unwrap();
    let api_state_a = ApiState::new(
        ApiConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: api_a,
            allow_insecure_cookies: true,
            ..ApiConfig::default()
        },
        store_a.clone(),
        Arc::clone(&hub_a),
        jwt_a,
        Duration::from_secs(60),
        ServerSetupInfo {
            public_host: Some("127.0.0.1".to_owned()),
            public_key: shared_keys.public_key_base64().to_owned(),
            nat_port: nat_a,
            rendezvous_port: sig_a,
            relay_port: rel_a,
            api_port: api_a,
            relay_servers: vec![format!("127.0.0.1:{rel_a}")],
            always_use_relay: false,
            ..ServerSetupInfo::default()
        },
        shutdown_a.clone(),
    )
    .with_ws_bridge(bridge_a);
    let api_srv_a = ApiServer::bind(api_state_a).await.unwrap();

    let sig_a_h = tokio::spawn(signal_a.run(shutdown_a.clone()));
    let rel_a_h = tokio::spawn(relay_a.run(shutdown_a.clone()));
    let api_a_h = tokio::spawn(api_srv_a.run(shutdown_a.clone()));
    wait_for_healthz(api_a, Duration::from_secs(5)).await;

    // 1. Admin logs into Node A, registers host `881000001`, establishes live WS<->TCP session,
    //    AND issues a second pending WebClient ticket that remains unclaimed across failover.
    let (ls, lbody) = http_json_request(
        api_a,
        "POST",
        "/admin/api/auth/login",
        None,
        Some(&json!({ "username": "ha_w5_admin", "password": "HaW5Admin!2026" })),
    )
    .await;
    assert_eq!(ls, 200);
    let bearer_a = lbody["access_token"].as_str().unwrap().to_owned();

    let mut host_pk = [0u8; 32];
    host_pk[0] = 0x42;
    host_pk[31] = 0x99;
    let host_udp_a = udp_register_host(sig_a, "881000001", b"ha-w5-host-uuid", &host_pk).await;

    let mut active_a = establish_paired_webclient_stream(
        api_a,
        sig_a,
        rel_a,
        &bearer_a,
        &shared_keys,
        "881000001",
        host_udp_a,
    )
    .await;

    // Issue a second ticket on Node A that will NOT be claimed before failover
    let (ps, stale_ticket_body) = http_json_request(
        api_a,
        "POST",
        "/admin/api/webclient/sessions",
        Some(&bearer_a),
        Some(&json!({ "target_peer_id": "881000001" })),
    )
    .await;
    assert_eq!(ps, 200);
    let stale_sig_ticket = stale_ticket_body["ws_signal_ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let stale_rel_ticket = stale_ticket_body["ws_relay_ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Force PG primary leader-lock loss via `pg_terminate_backend(lock_a_pid)`!
    let t0 = Instant::now();
    let (terminated,): (bool,) = sqlx::query_as("SELECT pg_terminate_backend($1)")
        .bind(lock_a_pid)
        .fetch_one(admin_pg.pool())
        .await
        .expect("pg_terminate_backend");
    assert!(terminated, "must terminate Node A PG leader lock backend");

    // Verify Node A detects lock loss via production 5s heartbeat AND closes old WS session cleanly!
    let old_ws_closed = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            match active_a.ws_relay.next().await {
                Some(Ok(WsMsg::Binary(_))) => continue,
                Some(Ok(WsMsg::Close(_))) | None | Some(Err(_)) => break,
                _ => continue,
            }
        }
    })
    .await;
    assert!(
        old_ws_closed.is_ok(),
        "Node A active WebClient WS MUST close/fail upon PG leader lock loss"
    );
    let lock_loss_close_ms = t0.elapsed().as_millis();
    assert!(
        lock_loss_close_ms <= 11_000,
        "Node A fail-closed shutdown exceeded 11s budget: {lock_loss_close_ms}ms"
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), sig_a_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), rel_a_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), api_a_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), monitor_a).await;
    assert!(
        hub_a.active_sessions().is_empty(),
        "Node A must leave 0 active sessions after fail-closed shutdown"
    );

    // 3. Standby Node B acquires PG leader lock and promotes with shared `id_ed25519` + `MasterKey`
    let lock_b = PgLeaderLock::acquire_with_key(&pg_url, lock_key)
        .await
        .expect("Standby Node B acquires PG leader lock after primary loss");
    let store_b = Store::connect_postgres(&pg_url, shared_master_key.db_envelope().unwrap())
        .await
        .unwrap();
    store_b.verify_or_init_master_key_canary().await.unwrap();

    let (api_b, nat_b, sig_b, rel_b) = pick_free_port_quad().await;
    let hub_b = Arc::new(RuntimeHub::new());
    let shutdown_b = CancellationToken::new();
    let release_b = CancellationToken::new();
    let monitor_b = lock_b.spawn_monitor(shutdown_b.clone(), release_b.clone());

    let admission_b = Arc::new(PolicyAdmissionHook::new(store_b.clone()));
    let signal_b = SignalServer::bind(
        SignalConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            nat_port: nat_b,
            rendezvous_port: sig_b,
            relay_servers: vec![format!("127.0.0.1:{rel_b}")],
            ..SignalConfig::default()
        },
        shared_keys.clone(),
        Arc::clone(&hub_b),
        Arc::new(store_b.clone()),
        Arc::clone(&admission_b),
    )
    .await
    .unwrap();
    let relay_b = RelayServer::bind_with_admission(
        RelayConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port: rel_b,
            ..RelayConfig::default()
        },
        shared_keys.clone(),
        Arc::clone(&hub_b),
        Arc::clone(&admission_b) as Arc<dyn cinder_core::RelayAdmissionGate>,
    )
    .await
    .unwrap();
    let bridge_b = Arc::new(TestWsBridge {
        signal_state: Arc::clone(signal_b.state()),
        relay_state: Arc::clone(relay_b.state()),
    });
    let jwt_b = shared_master_key.admin_jwt_signer().unwrap();
    let api_state_b = ApiState::new(
        ApiConfig {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: api_b,
            allow_insecure_cookies: true,
            ..ApiConfig::default()
        },
        store_b.clone(),
        Arc::clone(&hub_b),
        jwt_b,
        Duration::from_secs(60),
        ServerSetupInfo {
            public_host: Some("127.0.0.1".to_owned()),
            public_key: shared_keys.public_key_base64().to_owned(),
            nat_port: nat_b,
            rendezvous_port: sig_b,
            relay_port: rel_b,
            api_port: api_b,
            relay_servers: vec![format!("127.0.0.1:{rel_b}")],
            always_use_relay: false,
            ..ServerSetupInfo::default()
        },
        shutdown_b.clone(),
    )
    .with_ws_bridge(bridge_b);
    let api_srv_b = ApiServer::bind(api_state_b).await.unwrap();

    let sig_b_h = tokio::spawn(signal_b.run(shutdown_b.clone()));
    let rel_b_h = tokio::spawn(relay_b.run(shutdown_b.clone()));
    let api_b_h = tokio::spawn(api_srv_b.run(shutdown_b.clone()));
    wait_for_healthz(api_b, Duration::from_secs(5)).await;

    // 4. Verify Node A's old unclaimed WS tickets are INVALIDATED on Node B!
    let origin_b = format!("http://127.0.0.1:{api_b}");
    assert!(
        connect_ws_with_origin(
            &format!("ws://127.0.0.1:{api_b}/ws/id?ticket={stale_sig_ticket}"),
            &origin_b,
        )
        .await
        .is_err(),
        "old unclaimed signal ticket from failed primary MUST be rejected on promoted standby"
    );
    assert!(
        connect_ws_with_origin(
            &format!("ws://127.0.0.1:{api_b}/ws/relay?ticket={stale_rel_ticket}"),
            &origin_b,
        )
        .await
        .is_err(),
        "old unclaimed relay ticket from failed primary MUST be rejected on promoted standby"
    );

    // 5. Host re-registers on Node B (shared Ed25519 trust), admin re-issues WebClient session
    //    on Node B, and establishes a fresh end-to-end WS<->TCP stream!
    let host_udp_b = udp_register_host(sig_b, "881000001", b"ha-w5-host-uuid", &host_pk).await;
    let mut active_b = establish_paired_webclient_stream(
        api_b,
        sig_b,
        rel_b,
        &bearer_a,
        &shared_keys,
        "881000001",
        host_udp_b,
    )
    .await;
    let post_failover_frame = b"standby-node-b-live-frame-ok".to_vec();
    active_b
        .host_tcp
        .send_payload(post_failover_frame.clone())
        .await
        .unwrap();
    let got_b = tokio::time::timeout(Duration::from_secs(5), active_b.ws_relay.next())
        .await
        .expect("Node B frame timeout")
        .unwrap()
        .unwrap();
    assert_eq!(got_b, WsMsg::Binary(Bytes::from(post_failover_frame)));
    assert!(
        !active_b.relay_uuid.is_empty() && !active_b.correlation_id.is_empty(),
        "Node B WebClient session must carry valid relay_uuid & correlation_id"
    );

    eprintln!(
        "[W5-PG-HA] primary_lock_loss_ws_close={}ms stale_tickets_rejected=true standby_reissue_and_relay=ok",
        lock_loss_close_ms,
    );

    // Clean teardown of Node B & temp PG schema
    let _ = active_b.ws_relay.close(None).await;
    shutdown_b.cancel();
    release_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), sig_b_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), rel_b_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), api_b_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), monitor_b).await;

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA IF EXISTS {test_schema} CASCADE"
    )))
    .execute(admin_pg.pool())
    .await
    .expect("drop W5 HA temp schema");
}
