use bytes::BytesMut;
use cinder_core::SessionGuard;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;

const PUMP_BUF_SIZE: usize = 64 * 1024;
const HALF_CLOSE_DRAIN_GRACE: Duration = Duration::from_secs(5);
const MIN_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpOutcome {
    Eof,
    Cancelled,
    IdleTimeout,
    IoError,
}

#[derive(Clone)]
struct CancelPair {
    cancel: CancellationToken,
    shutdown: CancellationToken,
}

impl CancelPair {
    fn from_guard(guard: &SessionGuard) -> Self {
        Self {
            cancel: guard.cancel_token().clone(),
            shutdown: guard.shutdown_token().clone(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled() || self.shutdown.is_cancelled()
    }

    async fn cancelled(&self) {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {}
            () = self.shutdown.cancelled() => {}
        }
    }
}

/// Custom counted, cancellable bidirectional byte pump over generic
/// `AsyncRead + AsyncWrite + Unpin + Send` streams.
///
/// - Drains any already-buffered unread bytes (`leftover_a`, `leftover_b`) left behind
///   when transitioning from `FramedStream` to raw mode so pipelined traffic is never lost.
/// - Tracks exact observed byte counts in `SessionGuard`'s `AtomicU64` counters.
/// - Cancels promptly on `SessionGuard::cancel_token()` (kick or ticket revocation),
///   `SessionGuard::shutdown_token()` (graceful shutdown), or shared directional idle timeout.
pub async fn pump_bidirectional<A, B>(
    stream_a: A,
    leftover_a: BytesMut,
    stream_b: B,
    leftover_b: BytesMut,
    guard: &SessionGuard,
    idle_timeout: Duration,
) -> PumpOutcome
where
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send,
{
    let cancel = CancelPair::from_guard(guard);
    if cancel.is_cancelled() {
        return PumpOutcome::Cancelled;
    }

    let tx_counter = guard.bytes_tx_counter();
    let rx_counter = guard.bytes_rx_counter();
    let write_timeout = idle_timeout
        .max(MIN_WRITE_STALL_TIMEOUT)
        .min(MAX_WRITE_STALL_TIMEOUT);

    let (mut read_a, mut write_a) = tokio::io::split(stream_a);
    let (mut read_b, mut write_b) = tokio::io::split(stream_b);

    let origin = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let a_to_b = copy_one_way(
        leftover_a,
        &mut read_a,
        &mut write_b,
        Arc::clone(&tx_counter),
        Arc::clone(&last_activity_ms),
        origin,
        write_timeout,
        cancel.clone(),
    );
    let b_to_a = copy_one_way(
        leftover_b,
        &mut read_b,
        &mut write_a,
        Arc::clone(&rx_counter),
        Arc::clone(&last_activity_ms),
        origin,
        write_timeout,
        cancel.clone(),
    );
    let watchdog = idle_watchdog(
        Arc::clone(&last_activity_ms),
        origin,
        idle_timeout,
        cancel.clone(),
    );
    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);
    tokio::pin!(watchdog);

    // P1-10: When one side reaches clean EOF and half-closes, grant the reverse direction a
    // bounded drain grace window (`HALF_CLOSE_DRAIN_GRACE`) so trailing response/error frames
    // are never truncated before closing the relay session.
    let drain_grace = HALF_CLOSE_DRAIN_GRACE.min(idle_timeout.max(Duration::from_millis(50)));
    tokio::select! {
        res = &mut a_to_b => {
            if res == PumpOutcome::Eof {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => PumpOutcome::Cancelled,
                    other = &mut b_to_a => other,
                    _ = tokio::time::sleep(drain_grace) => PumpOutcome::Eof,
                }
            } else {
                res
            }
        }
        res = &mut b_to_a => {
            if res == PumpOutcome::Eof {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => PumpOutcome::Cancelled,
                    other = &mut a_to_b => other,
                    _ = tokio::time::sleep(drain_grace) => PumpOutcome::Eof,
                }
            } else {
                res
            }
        }
        res = &mut watchdog => res,
    }
}

async fn write_all_counted<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    counter: &AtomicU64,
    activity: Option<(&AtomicU64, Instant)>,
    write_timeout: Duration,
    cancel: &CancelPair,
) -> Result<(), PumpOutcome> {
    let mut written = 0usize;
    while written < data.len() {
        let write_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(PumpOutcome::Cancelled),
            res = tokio::time::timeout(write_timeout, writer.write(&data[written..])) => res,
        };
        match write_res {
            Err(_) => return Err(PumpOutcome::IdleTimeout),
            Ok(Ok(0)) => return Err(PumpOutcome::IoError),
            Ok(Ok(n)) => {
                written += n;
                counter.fetch_add(n as u64, Ordering::Relaxed);
                if let Some((last_activity_ms, origin)) = activity {
                    last_activity_ms.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
            }
            Ok(Err(_)) => return Err(PumpOutcome::IoError),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn copy_one_way<R, W>(
    leftover: BytesMut,
    reader: &mut R,
    writer: &mut W,
    counter: Arc<AtomicU64>,
    last_activity_ms: Arc<AtomicU64>,
    origin: Instant,
    write_timeout: Duration,
    cancel: CancelPair,
) -> PumpOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // P1-10: Drain pipelined unread bytes inside the direction coroutine under `write_timeout`.
    if !leftover.is_empty() {
        if let Err(outcome) = write_all_counted(
            writer,
            &leftover,
            &counter,
            Some((&last_activity_ms, origin)),
            write_timeout,
            &cancel,
        )
        .await
        {
            return outcome;
        }
        let flush_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return PumpOutcome::Cancelled,
            res = tokio::time::timeout(write_timeout, writer.flush()) => res,
        };
        match flush_res {
            Err(_) => return PumpOutcome::IdleTimeout,
            Ok(Err(_)) => return PumpOutcome::IoError,
            Ok(Ok(())) => {}
        }
    }

    let mut buf = vec![0u8; PUMP_BUF_SIZE];
    loop {
        let read_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return PumpOutcome::Cancelled,
            res = reader.read(&mut buf) => res,
        };

        let n = match read_res {
            Ok(0) => {
                let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
                return PumpOutcome::Eof;
            }
            Ok(n) => n,
            Err(_) => return PumpOutcome::IoError,
        };

        if let Err(outcome) = write_all_counted(
            writer,
            &buf[..n],
            &counter,
            Some((&last_activity_ms, origin)),
            write_timeout,
            &cancel,
        )
        .await
        {
            return outcome;
        }

        // Audit #06: Cancellable flush after each chunk guarantees buffered adapters
        // (such as `WsFramedBridgeStream`) never strand a final frame before an idle period.
        let flush_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return PumpOutcome::Cancelled,
            res = tokio::time::timeout(write_timeout, writer.flush()) => res,
        };
        match flush_res {
            Err(_) => return PumpOutcome::IdleTimeout,
            Ok(Err(_)) => return PumpOutcome::IoError,
            Ok(Ok(())) => {}
        }
    }
}

async fn idle_watchdog(
    last_activity_ms: Arc<AtomicU64>,
    origin: Instant,
    idle_timeout: Duration,
    cancel: CancelPair,
) -> PumpOutcome {
    let check_every = (idle_timeout / 3)
        .max(Duration::from_millis(25))
        .min(Duration::from_secs(3));
    let timeout_ms = idle_timeout.as_millis() as u64;
    let mut interval = tokio::time::interval(check_every);
    interval.tick().await; // skip immediate first tick

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return PumpOutcome::Cancelled,
            _ = interval.tick() => {
                let now_ms = origin.elapsed().as_millis() as u64;
                let last_ms = last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) >= timeout_ms {
                    return PumpOutcome::IdleTimeout;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cinder_core::{AttemptId, RelayTicket, RuntimeHub};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    fn dummy_ticket() -> RelayTicket {
        let now = Instant::now();
        RelayTicket {
            relay_uuid: "pump-test".to_owned(),
            attempt_id: AttemptId::new(),
            source_peer_id: None,
            source_remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55555)),
            target_peer_id: "200000001".to_owned(),
            target_binding: None,
            verified_caller: None,
            checked_epoch: 1,
            cancel: CancellationToken::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(30),
            leg_mode: cinder_core::RelayLegMode::NativeBoth,
            session_correlation_id: None,
            actor_user_id: None,
            session_family_id: None,
            oidc_identity_id: None,
            oidc_provider_id: None,
        }
    }

    #[tokio::test]
    async fn pumps_leftovers_and_counts_bytes_and_supports_kick_cancellation() {
        let hub = Arc::new(RuntimeHub::new());
        let root_cancel = CancellationToken::new();
        let guard = hub.register_relay_session(&dummy_ticket(), &root_cancel);
        let session_id = guard.session_id();

        let (mut client_a, server_a) = tokio::io::duplex(1024);
        let (mut client_b, server_b) = tokio::io::duplex(1024);

        let pump_task = tokio::spawn(async move {
            let outcome = pump_bidirectional(
                server_a,
                BytesMut::from(&b"leftover-a-"[..]),
                server_b,
                BytesMut::from(&b"leftover-b-"[..]),
                &guard,
                Duration::from_secs(5),
            )
            .await;
            drop(guard);
            outcome
        });

        client_a.write_all(b"hello-b").await.unwrap();
        client_b.write_all(b"hello-a").await.unwrap();

        let mut got_b = vec![0u8; b"leftover-a-hello-b".len()];
        client_b.read_exact(&mut got_b).await.unwrap();
        assert_eq!(&got_b, b"leftover-a-hello-b");

        let mut got_a = vec![0u8; b"leftover-b-hello-a".len()];
        client_a.read_exact(&mut got_a).await.unwrap();
        assert_eq!(&got_a, b"leftover-b-hello-a");

        // Trigger live kick cancellation
        assert!(hub.kick_session(session_id).is_some());
        let outcome = pump_task.await.unwrap();
        assert_eq!(outcome, PumpOutcome::Cancelled);

        assert!(hub.active_sessions().is_empty());
        let completed = hub.completed_sessions();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].bytes_tx, b"leftover-a-hello-b".len() as u64);
        assert_eq!(completed[0].bytes_rx, b"leftover-b-hello-a".len() as u64);
        assert!(completed[0].kicked);
    }

    #[tokio::test]
    async fn pump_exits_on_idle_timeout() {
        let hub = Arc::new(RuntimeHub::new());
        let root_cancel = CancellationToken::new();
        let guard = hub.register_relay_session(&dummy_ticket(), &root_cancel);

        let (_client_a, server_a) = tokio::io::duplex(64);
        let (_client_b, server_b) = tokio::io::duplex(64);

        let outcome = pump_bidirectional(
            server_a,
            BytesMut::new(),
            server_b,
            BytesMut::new(),
            &guard,
            Duration::from_millis(80),
        )
        .await;
        assert_eq!(outcome, PumpOutcome::IdleTimeout);
    }

    /// S4: Partial writes accepted before an I/O error or cancellation MUST be counted in
    /// `bytes_tx` / `bytes_rx` on both initial buffered bytes and steady-state pumping.
    #[tokio::test]
    async fn pump_counts_partial_writes_before_error_on_leftover_and_steady_state() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct ShortFailStream {
            max_accept: usize,
            accepted: Arc<AtomicU64>,
            fail_after_accept: bool,
            read_payload: Vec<u8>,
            read_pos: usize,
        }

        impl AsyncRead for ShortFailStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.read_pos >= self.read_payload.len() {
                    return Poll::Pending;
                }
                let remaining = &self.read_payload[self.read_pos..];
                let to_copy = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..to_copy]);
                self.read_pos += to_copy;
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for ShortFailStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.max_accept == 0 {
                    if self.fail_after_accept {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "short write fail",
                        )));
                    }
                    return Poll::Pending;
                }
                let take = buf.len().min(self.max_accept);
                self.max_accept -= take;
                self.accepted.fetch_add(take as u64, Ordering::SeqCst);
                Poll::Ready(Ok(take))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        // Case 1: Leftover buffer short-writes 7 bytes then errors
        {
            let hub = Arc::new(RuntimeHub::new());
            let cancel = CancellationToken::new();
            let guard = hub.register_relay_session(&dummy_ticket(), &cancel);
            let accepted_b = Arc::new(AtomicU64::new(0));
            let stream_a = ShortFailStream {
                max_accept: 100,
                accepted: Arc::new(AtomicU64::new(0)),
                fail_after_accept: false,
                read_payload: Vec::new(),
                read_pos: 0,
            };
            let stream_b = ShortFailStream {
                max_accept: 7,
                accepted: Arc::clone(&accepted_b),
                fail_after_accept: true,
                read_payload: Vec::new(),
                read_pos: 0,
            };
            let outcome = pump_bidirectional(
                stream_a,
                BytesMut::from(&b"0123456789abcdef"[..]),
                stream_b,
                BytesMut::new(),
                &guard,
                Duration::from_secs(5),
            )
            .await;
            drop(guard);
            assert_eq!(outcome, PumpOutcome::IoError);
            assert_eq!(accepted_b.load(Ordering::SeqCst), 7);
            let completed = hub.completed_sessions();
            assert_eq!(completed[0].bytes_tx, 7);
        }

        // Case 2: Steady-state pump short-writes 11 bytes then errors
        {
            let hub = Arc::new(RuntimeHub::new());
            let cancel = CancellationToken::new();
            let guard = hub.register_relay_session(&dummy_ticket(), &cancel);
            let accepted_b = Arc::new(AtomicU64::new(0));
            let stream_a = ShortFailStream {
                max_accept: 100,
                accepted: Arc::new(AtomicU64::new(0)),
                fail_after_accept: false,
                read_payload: b"abcdefghijklmnopqrstuvwxyz".to_vec(),
                read_pos: 0,
            };
            let stream_b = ShortFailStream {
                max_accept: 11,
                accepted: Arc::clone(&accepted_b),
                fail_after_accept: true,
                read_payload: Vec::new(),
                read_pos: 0,
            };
            let outcome = pump_bidirectional(
                stream_a,
                BytesMut::new(),
                stream_b,
                BytesMut::new(),
                &guard,
                Duration::from_secs(5),
            )
            .await;
            drop(guard);
            assert_eq!(outcome, PumpOutcome::IoError);
            assert_eq!(accepted_b.load(Ordering::SeqCst), 11);
            let completed = hub.completed_sessions();
            assert_eq!(completed[0].bytes_tx, 11);
        }
    }
}
