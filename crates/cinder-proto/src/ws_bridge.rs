use crate::codec::BytesCodec;
use bytes::{Buf, Bytes, BytesMut};
use cinder_core::{
    WS_INBOUND_QUEUE_BYTES, WS_OUTBOUND_QUEUE_BYTES, WS_OUTBOUND_QUEUE_FRAMES, WsFrameLimitSwitch,
};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::codec::Encoder as _;
use tokio_util::sync::CancellationToken;

/// Maximum retained capacity of an empty `write_buf` / `read_buf` before releasing backing memory
/// back to the allocator so large keyframes do not pin per-connection RSS indefinitely.
const BUF_SHRINK_THRESHOLD: usize = 512 * 1024;

/// One inbound WebSocket binary payload paired with its inbound byte-budget [`OwnedSemaphorePermit`]
/// so a stalled TCP peer cannot accumulate unbounded inbound WebSocket frames in RAM (audit #10).
#[derive(Debug)]
pub struct WsInboundFrame {
    pub payload: Bytes,
    pub _permit: OwnedSemaphorePermit,
}

/// Byte-budgeted inbound producer handle held by the WebSocket reader task.
#[derive(Clone, Debug)]
pub struct WsInboundSender {
    tx: mpsc::Sender<io::Result<WsInboundFrame>>,
    byte_semaphore: Arc<Semaphore>,
}

impl WsInboundSender {
    /// Acquires `payload.len()` bytes from the inbound byte semaphore (cancellably) and
    /// delivers the payload to [`WsFramedBridgeStream`]. Returns `false` if cancelled or closed.
    pub async fn send_payload(&self, payload: Bytes, cancel: &CancellationToken) -> bool {
        let Ok(cost) = u32::try_from(payload.len()) else {
            return false;
        };
        let Ok(permit) = (tokio::select! {
            biased;
            () = cancel.cancelled() => return false,
            res = Arc::clone(&self.byte_semaphore).acquire_many_owned(cost) => res,
        }) else {
            return false;
        };
        let frame = WsInboundFrame {
            payload,
            _permit: permit,
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => false,
            res = self.tx.send(Ok(frame)) => res.is_ok(),
        }
    }

    pub async fn send_error(&self, err: io::Error) {
        let _ = self.tx.send(Err(err)).await;
    }

    #[must_use]
    pub fn byte_semaphore(&self) -> &Arc<Semaphore> {
        &self.byte_semaphore
    }
}

/// One decoded outbound frame carried from [`WsFramedBridgeStream`] to the WebSocket
/// writer task together with its byte-budget [`OwnedSemaphorePermit`].
///
/// The writer task MUST keep `_permit` alive until `ws_sink.send(...)` completes so
/// Stage 3 + Stage 4 memory stays bounded strictly within the configured byte budget.
#[derive(Debug)]
pub struct WsOutboundFrame {
    pub payload: Bytes,
    pub _permit: OwnedSemaphorePermit,
}

type PendingReserveFuture = Pin<
    Box<
        dyn Future<Output = io::Result<(OwnedSemaphorePermit, mpsc::OwnedPermit<WsOutboundFrame>)>>
            + Send,
    >,
>;

struct PendingOutboundReserve {
    required_cost: u32,
    fut: PendingReserveFuture,
}

/// Peeks the first complete RustDesk `BytesCodec` frame spanning `prefix ++ buf` WITHOUT
/// mutating `prefix`. Returns:
/// - `Ok(None)` if `prefix ++ buf` contains fewer than one complete frame (still partial).
/// - `Ok(Some((head_len, payload_len, need_from_buf)))` where `1 <= need_from_buf <= buf.len()`
///   is the exact number of bytes needed from `buf` to complete this single frame.
/// - `Err(InvalidData)` if the frame's declared payload length exceeds `max_len`.
fn peek_next_frame(
    prefix: &[u8],
    buf: &[u8],
    max_len: usize,
) -> io::Result<Option<(usize, usize, usize)>> {
    let total = prefix.len().saturating_add(buf.len());
    if total == 0 {
        return Ok(None);
    }
    let byte_at = |idx: usize| -> u8 {
        if idx < prefix.len() {
            prefix[idx]
        } else {
            buf[idx - prefix.len()]
        }
    };
    let head_len = ((byte_at(0) & 0x3) + 1) as usize;
    if total < head_len {
        return Ok(None);
    }
    let mut n = byte_at(0) as usize;
    if head_len > 1 {
        n |= (byte_at(1) as usize) << 8;
    }
    if head_len > 2 {
        n |= (byte_at(2) as usize) << 16;
    }
    if head_len > 3 {
        n |= (byte_at(3) as usize) << 24;
    }
    n >>= 2;
    if n > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {n} exceeds max {max_len}"),
        ));
    }
    let frame_wire_len = head_len
        .checked_add(n)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame wire length overflow"))?;
    if total < frame_wire_len {
        return Ok(None);
    }
    // `prefix` always holds strictly less than one complete frame, so `frame_wire_len > prefix.len()`.
    let need_from_buf = frame_wire_len - prefix.len();
    Ok(Some((head_len, n, need_from_buf)))
}

/// Transport adapter bridging WebSocket binary message framing (1 WS Binary message == 1 raw
/// RustDesk payload without varint header) and native TCP `BytesCodec` byte-stream framing
/// (1..4 byte length prefix + payload).
///
/// Implements `AsyncRead + AsyncWrite + Unpin + Send + 'static` so both `cinder-signal`
/// (`FramedStream`) and `cinder-relay` (`RelayState` + `pump_bidirectional`) operate over
/// WebSocket legs with zero data-plane rewrite.
pub struct WsFramedBridgeStream {
    inbound_rx: mpsc::Receiver<io::Result<WsInboundFrame>>,
    read_codec: BytesCodec,
    read_buf: BytesMut,
    read_buf_oversized: bool,

    outbound_tx: Option<mpsc::Sender<WsOutboundFrame>>,
    outbound_byte_semaphore: Arc<Semaphore>,
    /// Holds ONLY an incomplete partial frame (< 1 complete frame). Complete frames are NEVER
    /// consumed from `buf` until both their byte-budget permit and channel slot are acquired,
    /// guaranteeing both zero stranded trailing frames (audit #06) and strict Tokio `AsyncWrite`
    /// cancellation/buffer-replacement safety (reaudit #04).
    write_buf: BytesMut,
    write_buf_oversized: bool,
    pending_reserve: Option<PendingOutboundReserve>,

    frame_limit: WsFrameLimitSwitch,
    cancel: CancellationToken,
}

impl WsFramedBridgeStream {
    /// Creates a new bridge stream together with the byte-budgeted inbound sender (fed by the
    /// WS reader task), outbound receiver (drained by the WS writer task), and shared outbound
    /// byte semaphore.
    #[must_use]
    pub fn channel_pair(
        frame_limit: WsFrameLimitSwitch,
        cancel: CancellationToken,
    ) -> (
        Self,
        WsInboundSender,
        mpsc::Receiver<WsOutboundFrame>,
        Arc<Semaphore>,
    ) {
        Self::channel_pair_with_limits(
            frame_limit,
            cancel,
            WS_OUTBOUND_QUEUE_FRAMES,
            WS_OUTBOUND_QUEUE_BYTES,
            WS_INBOUND_QUEUE_BYTES,
        )
    }

    #[must_use]
    pub fn channel_pair_with_limits(
        frame_limit: WsFrameLimitSwitch,
        cancel: CancellationToken,
        queue_frames: usize,
        outbound_queue_bytes: usize,
        inbound_queue_bytes: usize,
    ) -> (
        Self,
        WsInboundSender,
        mpsc::Receiver<WsOutboundFrame>,
        Arc<Semaphore>,
    ) {
        let initial_max = frame_limit.max_frame_bytes();
        let (inbound_tx, inbound_rx) = mpsc::channel(queue_frames.max(1));
        let (outbound_tx, outbound_rx) = mpsc::channel(queue_frames.max(1));
        let out_sem = Arc::new(Semaphore::new(outbound_queue_bytes.max(1)));
        let in_sem = Arc::new(Semaphore::new(inbound_queue_bytes.max(1)));
        let inbound_sender = WsInboundSender {
            tx: inbound_tx,
            byte_semaphore: in_sem,
        };
        let stream = Self {
            inbound_rx,
            read_codec: BytesCodec::with_max_packet_length(initial_max),
            read_buf: BytesMut::new(),
            read_buf_oversized: false,
            outbound_tx: Some(outbound_tx),
            outbound_byte_semaphore: Arc::clone(&out_sem),
            write_buf: BytesMut::new(),
            write_buf_oversized: false,
            pending_reserve: None,
            frame_limit,
            cancel,
        };
        (stream, inbound_sender, outbound_rx, out_sem)
    }

    fn consume_and_extract_frame(
        &mut self,
        buf: &[u8],
        head_len: usize,
        payload_len: usize,
        need_from_buf: usize,
    ) -> Bytes {
        let prefix_len = self.write_buf.len();
        if prefix_len == 0 {
            Bytes::copy_from_slice(&buf[head_len..head_len + payload_len])
        } else {
            self.write_buf.extend_from_slice(&buf[..need_from_buf]);
            if self.write_buf.len() > BUF_SHRINK_THRESHOLD
                || self.write_buf.capacity() > BUF_SHRINK_THRESHOLD
            {
                self.write_buf_oversized = true;
            }
            self.write_buf.advance(head_len);
            let frame = self.write_buf.split_to(payload_len).freeze();
            // P2-01: `advance`/`split_to` shrinks `.capacity()` (tail space) to 0 even while the
            // backing allocation stays 16 MiB. Always reset to `BytesMut::new()` once drained!
            if self.write_buf.is_empty()
                && (self.write_buf_oversized || self.write_buf.capacity() > BUF_SHRINK_THRESHOLD)
            {
                self.write_buf = BytesMut::new();
                self.write_buf_oversized = false;
            }
            frame
        }
    }
}

impl Drop for WsFramedBridgeStream {
    fn drop(&mut self) {
        // Eagerly drain any unread inbound frames so inbound byte semaphore permits return
        // immediately upon stream teardown.
        self.inbound_rx.close();
        while self.inbound_rx.try_recv().is_ok() {}
    }
}

impl AsyncRead for WsFramedBridgeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        while self.read_buf.is_empty() {
            if self.cancel.is_cancelled() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "websocket stream cancelled",
                )));
            }
            match self.inbound_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(frame))) => {
                    let max_len = self.frame_limit.max_frame_bytes();
                    if frame.payload.len() > max_len {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "inbound websocket frame length {} exceeds max {max_len}",
                                frame.payload.len()
                            ),
                        )));
                    }
                    let this = self.as_mut().get_mut();
                    this.read_codec.set_max_packet_length(max_len);
                    let frame_len = frame.payload.len();
                    this.read_codec.encode(frame.payload, &mut this.read_buf)?;
                    if frame_len > BUF_SHRINK_THRESHOLD
                        || this.read_buf.capacity() > BUF_SHRINK_THRESHOLD
                    {
                        this.read_buf_oversized = true;
                    }
                    // Drop `frame._permit` once encoded into `read_buf`.
                    drop(frame._permit);
                }
            }
        }

        let to_copy = self.read_buf.len().min(buf.remaining());
        buf.put_slice(&self.read_buf[..to_copy]);
        self.read_buf.advance(to_copy);
        if self.read_buf.is_empty()
            && (self.read_buf_oversized || self.read_buf.capacity() > BUF_SHRINK_THRESHOLD)
        {
            self.read_buf = BytesMut::new();
            self.read_buf_oversized = false;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WsFramedBridgeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.cancel.is_cancelled() || self.frame_limit.is_outbound_aborted() {
            self.pending_reserve = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket stream cancelled",
            )));
        }

        let Some(tx) = self.outbound_tx.clone() else {
            self.pending_reserve = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket outbound channel closed",
            )));
        };

        let max_len = self.frame_limit.max_frame_bytes();
        let Some((head_len, payload_len, need_from_buf)) =
            peek_next_frame(&self.write_buf, buf, max_len)?
        else {
            // Partial frame only: buffer all bytes without consuming any outbound capacity.
            self.pending_reserve = None;
            self.write_buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        };

        let permit_cost = u32::try_from(payload_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "frame exceeds u32 byte budget")
        })?;

        // Fast non-blocking path when no prior reservation is pending.
        if self.pending_reserve.is_none()
            && let Ok(byte_permit) =
                Arc::clone(&self.outbound_byte_semaphore).try_acquire_many_owned(permit_cost)
        {
            match tx.clone().try_reserve_owned() {
                Ok(chan_permit) => {
                    let payload =
                        self.consume_and_extract_frame(buf, head_len, payload_len, need_from_buf);
                    chan_permit.send(WsOutboundFrame {
                        payload,
                        _permit: byte_permit,
                    });
                    return Poll::Ready(Ok(need_from_buf));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "websocket writer closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Drop `byte_permit` and enter the cancellable async reservation path below.
                }
            }
        }

        // If a previous `Pending` write was cancelled and the caller retried with a different
        // frame size (reaudit #04), drop the stale reservation cleanly before waiting for the
        // new frame's exact byte cost.
        if self
            .pending_reserve
            .as_ref()
            .is_some_and(|r| r.required_cost != permit_cost)
        {
            self.pending_reserve = None;
        }

        if self.pending_reserve.is_none() {
            let sem = Arc::clone(&self.outbound_byte_semaphore);
            let tx_owned = tx.clone();
            let cancel = self.cancel.clone();
            let abort_out = self.frame_limit.outbound_abort_token().clone();
            let fut = Box::pin(async move {
                let byte_permit = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "websocket stream cancelled while awaiting byte budget",
                        ));
                    }
                    () = abort_out.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "websocket outbound aborted while awaiting byte budget",
                        ));
                    }
                    res = sem.acquire_many_owned(permit_cost) => {
                        res.map_err(|_| io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "websocket byte semaphore closed",
                        ))?
                    }
                };
                let chan_permit = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "websocket stream cancelled while awaiting channel slot",
                        ));
                    }
                    () = abort_out.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "websocket outbound aborted while awaiting channel slot",
                        ));
                    }
                    res = tx_owned.reserve_owned() => {
                        res.map_err(|_| io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "websocket writer closed",
                        ))?
                    }
                };
                Ok((byte_permit, chan_permit))
            });
            self.pending_reserve = Some(PendingOutboundReserve {
                required_cost: permit_cost,
                fut,
            });
        }

        let this = self.as_mut().get_mut();
        let res = match this.pending_reserve.as_mut() {
            Some(pending) => pending.fut.as_mut().poll(cx),
            None => unreachable!(),
        };
        match res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.pending_reserve = None;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok((byte_permit, chan_permit))) => {
                this.pending_reserve = None;
                let payload =
                    this.consume_and_extract_frame(buf, head_len, payload_len, need_from_buf);
                chan_permit.send(WsOutboundFrame {
                    payload,
                    _permit: byte_permit,
                });
                Poll::Ready(Ok(need_from_buf))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Every complete frame accepted by `poll_write` is already synchronously inside
        // `outbound_tx`. Drop any abandoned reservation from a cancelled `poll_write`.
        self.pending_reserve = None;
        if self.cancel.is_cancelled() || self.frame_limit.is_outbound_aborted() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket stream cancelled",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_reserve = None;
        self.outbound_tx = None;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FramedStream;
    use cinder_core::{WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES, WS_RELAY_PAIRED_MAX_FRAME_BYTES};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn roundtrips_all_frame_boundaries_up_to_16_mib_and_rejects_oversize() {
        let limit = WsFrameLimitSwitch::new(WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES);
        let cancel = CancellationToken::new();
        let (mut bridge, inbound_tx, _outbound_rx, _sem) =
            WsFramedBridgeStream::channel_pair(limit.clone(), cancel.clone());

        // Pre-pairing: 64 KiB + 1 MUST fail on both inbound and outbound.
        let over_handshake = vec![0x42u8; WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES + 1];
        assert!(
            inbound_tx
                .send_payload(Bytes::from(over_handshake.clone()), &cancel)
                .await
        );
        let mut scratch = [0u8; 64];
        let err = bridge.read(&mut scratch).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            inbound_tx.byte_semaphore().available_permits(),
            WS_INBOUND_QUEUE_BYTES
        );

        let mut raw_wire = BytesMut::new();
        BytesCodec::new()
            .encode(Bytes::from(over_handshake), &mut raw_wire)
            .unwrap();
        let err = bridge.write_all(&raw_wire).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Reset clean bridge and switch to paired 16 MiB limit.
        let limit = WsFrameLimitSwitch::new(WS_RELAY_HANDSHAKE_MAX_FRAME_BYTES);
        let cancel = CancellationToken::new();
        let (bridge, inbound_tx, mut outbound_rx, sem) =
            WsFramedBridgeStream::channel_pair(limit.clone(), cancel.clone());
        limit.enable_paired(WS_RELAY_PAIRED_MAX_FRAME_BYTES);

        let mut framed = FramedStream::new(bridge, WS_RELAY_PAIRED_MAX_FRAME_BYTES);

        let sizes = [
            0usize,
            1,
            63,
            64,
            256 * 1024,
            8 * 1024 * 1024,
            8 * 1024 * 1024 + 1,
            16 * 1024 * 1024,
        ];

        for (idx, size) in sizes.into_iter().enumerate() {
            let fill = (idx as u8).wrapping_add(17);
            let payload = Bytes::from(vec![fill; size]);

            // Inbound WS -> FramedStream read
            assert!(inbound_tx.send_payload(payload.clone(), &cancel).await);
            let got_in = framed.recv_frame().await.unwrap().unwrap();
            assert_eq!(got_in.len(), size);
            if size > 0 {
                assert_eq!(got_in[0], fill);
                assert_eq!(got_in[size - 1], fill);
            }
            assert_eq!(
                inbound_tx.byte_semaphore().available_permits(),
                WS_INBOUND_QUEUE_BYTES
            );

            // Outbound FramedStream write -> WS binary frame
            let send_fut = framed.send_payload(payload.to_vec());
            let recv_fut = outbound_rx.recv();
            let (send_res, got_out) = tokio::join!(send_fut, recv_fut);
            send_res.unwrap();
            let got_out = got_out.expect("outbound frame");
            assert_eq!(got_out.payload.len(), size);
            if size > 0 {
                assert_eq!(got_out.payload[0], fill);
                assert_eq!(got_out.payload[size - 1], fill);
            }
            drop(got_out);
            assert_eq!(
                sem.available_permits(),
                WS_OUTBOUND_QUEUE_BYTES,
                "all permits must return once writer finishes frame of size {size}"
            );
        }

        // 16 MiB + 1 MUST fail cleanly on outbound.
        let (mut raw_bridge, _) = framed.into_raw_parts();
        let mut over_16m = BytesMut::new();
        BytesCodec::new()
            .encode(
                Bytes::from(vec![0x99u8; WS_RELAY_PAIRED_MAX_FRAME_BYTES + 1]),
                &mut over_16m,
            )
            .unwrap();
        let err = raw_bridge.write_all(&over_16m).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(sem.available_permits(), WS_OUTBOUND_QUEUE_BYTES);
    }

    /// Audit #06: After transient backpressure clears, the final written frame MUST be
    /// delivered promptly even when the writer sends no further frames and never calls `flush()`.
    #[tokio::test]
    async fn final_frame_after_backpressure_delivers_without_explicit_flush() {
        let limit = WsFrameLimitSwitch::new(WS_RELAY_PAIRED_MAX_FRAME_BYTES);
        let cancel = CancellationToken::new();
        let (mut bridge, _inbound_tx, mut outbound_rx, sem) =
            WsFramedBridgeStream::channel_pair_with_limits(limit, cancel, 1, 1024, 1024);

        let mut f1 = BytesMut::new();
        BytesCodec::new()
            .encode(Bytes::from_static(b"A"), &mut f1)
            .unwrap();
        let mut f2 = BytesMut::new();
        BytesCodec::new()
            .encode(Bytes::from_static(b"B"), &mut f2)
            .unwrap();

        // First write fills the 1-slot outbound channel.
        bridge.write_all(&f1).await.unwrap();

        // Second write encounters backpressure; spawn it WITHOUT calling flush() and keep
        // bridge alive (no third write, no shutdown).
        let writer = tokio::spawn(async move {
            bridge.write_all(&f2).await.unwrap();
            bridge
        });

        // Drain first frame -> backpressure clears -> second write MUST complete & deliver `B`
        // within 100ms without any explicit flush or subsequent write.
        let got1 = outbound_rx.recv().await.unwrap();
        assert_eq!(&got1.payload[..], b"A");
        drop(got1);

        let got2 = tokio::time::timeout(std::time::Duration::from_millis(200), outbound_rx.recv())
            .await
            .expect("audit #06: final frame must arrive promptly without explicit flush")
            .expect("second frame");
        assert_eq!(&got2.payload[..], b"B");
        drop(got2);

        let _bridge = writer.await.unwrap();
        assert_eq!(sem.available_permits(), 1024);
    }

    /// Reaudit #04: Cancelling a `Pending` write on a full single-slot queue and then calling
    /// `flush()` and/or `write()` with a DIFFERENT shorter buffer MUST return `n <= new_buf.len()`
    /// and deliver ONLY the new payload (never the cancelled payload).
    #[tokio::test]
    async fn cancelled_pending_write_followed_by_different_buffer_obeys_async_write_contract() {
        let limit = WsFrameLimitSwitch::new(WS_RELAY_PAIRED_MAX_FRAME_BYTES);
        let cancel = CancellationToken::new();
        let (mut bridge, _inbound_tx, mut outbound_rx, sem) =
            WsFramedBridgeStream::channel_pair_with_limits(limit, cancel, 1, 1024, 1024);

        let encode = |b: &'static [u8]| -> BytesMut {
            let mut out = BytesMut::new();
            BytesCodec::new()
                .encode(Bytes::from_static(b), &mut out)
                .unwrap();
            out
        };
        let f1 = encode(b"A"); // 2 bytes
        let f2 = encode(b"BB"); // 3 bytes (cancelled)
        let f3 = encode(b"C"); // 2 bytes (replacement)

        // Fill the single channel slot with `A`.
        assert_eq!(bridge.write(&f1).await.unwrap(), f1.len());

        // Start a write of 3-byte `BB`; it MUST hit Pending, then we cancel it via timeout.
        let timed_out =
            tokio::time::timeout(std::time::Duration::from_millis(25), bridge.write(&f2)).await;
        assert!(
            timed_out.is_err(),
            "write of BB must be Pending on full 1-slot queue"
        );

        // Intervening flush() must succeed without stranding or delivering `BB`.
        bridge.flush().await.unwrap();

        // Drain `A` so the channel slot is free again.
        let got1 = outbound_rx.recv().await.unwrap();
        assert_eq!(&got1.payload[..], b"A");
        drop(got1);

        // Now write the shorter 2-byte `C` frame: `write` MUST return 2 (not 3!) and deliver `C`!
        let n = bridge.write(&f3).await.unwrap();
        assert_eq!(
            n,
            f3.len(),
            "Reaudit #04: write must return length of replacement buf `C`"
        );
        let got2 = outbound_rx.recv().await.unwrap();
        assert_eq!(
            &got2.payload[..],
            b"C",
            "Reaudit #04: receiver must get replacement payload `C`, never cancelled `BB`"
        );
        drop(got2);
        assert_eq!(sem.available_permits(), 1024);
    }

    #[tokio::test]
    async fn slow_consumer_backpressure_and_inbound_budget_return_all_permits_on_cancel() {
        let limit = WsFrameLimitSwitch::new(WS_RELAY_PAIRED_MAX_FRAME_BYTES);
        let cancel = CancellationToken::new();
        let budget = 2 * 1024 * 1024;
        let (mut bridge, inbound_tx, mut outbound_rx, out_sem) =
            WsFramedBridgeStream::channel_pair_with_limits(
                limit,
                cancel.clone(),
                64,
                budget,
                budget,
            );
        let in_sem = Arc::clone(inbound_tx.byte_semaphore());

        // Audit #10: Inbound byte budget caps stalled TCP consumer at 2 MiB and returns all permits.
        let one_mib = Bytes::from(vec![0x5Au8; 1024 * 1024]);
        assert!(inbound_tx.send_payload(one_mib.clone(), &cancel).await);
        assert!(inbound_tx.send_payload(one_mib.clone(), &cancel).await);
        assert_eq!(in_sem.available_permits(), 0);

        let in_tx_bg = inbound_tx.clone();
        let cancel_in = cancel.clone();
        let one_mib_in = one_mib.clone();
        let blocked_in =
            tokio::spawn(async move { in_tx_bg.send_payload(one_mib_in, &cancel_in).await });

        let mut frame_wire = BytesMut::new();
        BytesCodec::new()
            .encode(one_mib.clone(), &mut frame_wire)
            .unwrap();

        // Outbound: Enqueue 2 x 1 MiB frames -> consumes full 2 MiB budget while WS writer stalls.
        bridge.write_all(&frame_wire).await.unwrap();
        bridge.write_all(&frame_wire).await.unwrap();
        assert_eq!(out_sem.available_permits(), 0);

        let writer_task = tokio::spawn(async move { bridge.write_all(&frame_wire).await });

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        cancel.cancel();

        let err = tokio::time::timeout(std::time::Duration::from_millis(300), writer_task)
            .await
            .expect("cancelled writer must exit promptly")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(
            !tokio::time::timeout(std::time::Duration::from_millis(300), blocked_in)
                .await
                .expect("cancelled inbound sender must exit promptly")
                .unwrap()
        );

        // Drain the two outbound frames; both outbound and inbound permits must fully return.
        while outbound_rx.try_recv().is_ok() {}
        assert_eq!(out_sem.available_permits(), budget);
        assert_eq!(in_sem.available_permits(), budget);
    }

    #[tokio::test]
    async fn wave4_p2_01_oversized_frame_buffers_shrink_after_drain() {
        let limit = WsFrameLimitSwitch::new(WS_RELAY_PAIRED_MAX_FRAME_BYTES);
        let cancel = CancellationToken::new();
        let budget = 4 * 1024 * 1024;
        let (mut bridge, inbound_tx, mut outbound_rx, _out_sem) =
            WsFramedBridgeStream::channel_pair_with_limits(
                limit,
                cancel.clone(),
                16,
                budget,
                budget,
            );

        // 1 MiB inbound frame (> 512 KiB BUF_SHRINK_THRESHOLD) -> read_buf must drop allocation once drained.
        let big = Bytes::from(vec![0xABu8; 1024 * 1024]);
        let mut wire = BytesMut::new();
        BytesCodec::new().encode(big.clone(), &mut wire).unwrap();

        assert!(inbound_tx.send_payload(big, &cancel).await);
        let mut read_back = vec![0u8; wire.len()];
        bridge.read_exact(&mut read_back).await.unwrap();
        assert_eq!(read_back.as_slice(), &wire[..]);
        assert_eq!(
            bridge.read_buf.capacity(),
            0,
            "P2-01: read_buf must reset to BytesMut::new() after draining oversized frame"
        );

        // 1 MiB outbound frame split across two writes so write_buf grows > 512 KiB.
        let split_at = 600 * 1024;
        bridge.write_all(&wire[..split_at]).await.unwrap();
        bridge.write_all(&wire[split_at..]).await.unwrap();
        let got = outbound_rx.recv().await.unwrap();
        assert_eq!(got.payload.len(), 1024 * 1024);
        assert_eq!(
            bridge.write_buf.capacity(),
            0,
            "P2-01: write_buf must reset to BytesMut::new() after draining oversized frame"
        );
    }
}
