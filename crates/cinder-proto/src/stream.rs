use crate::pb::RendezvousMessage;
use crate::{BytesCodec, Encrypt, ProtoError};
use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::Framed;

/// Transport-agnostic framed RustDesk signaling/relay stream over any
/// `AsyncRead + AsyncWrite + Unpin + Send` stream (TCP, in-memory duplex, or future WS adapter).
pub struct FramedStream<S> {
    framed: Framed<S, BytesCodec>,
    encrypt: Option<Encrypt>,
}

impl<S> FramedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    #[must_use]
    pub fn new(stream: S, max_packet_length: usize) -> Self {
        Self {
            framed: Framed::new(
                stream,
                BytesCodec::with_max_packet_length(max_packet_length),
            ),
            encrypt: None,
        }
    }

    pub fn set_encrypt(&mut self, encrypt: Encrypt) {
        self.encrypt = Some(encrypt);
    }

    #[must_use]
    pub fn is_secured(&self) -> bool {
        self.encrypt.is_some()
    }

    pub async fn send_message(&mut self, msg: &RendezvousMessage) -> Result<(), ProtoError> {
        let encoded = msg.encode_to_vec();
        self.send_payload(encoded).await
    }

    pub async fn send_payload(&mut self, payload: Vec<u8>) -> Result<(), ProtoError> {
        let wire = match self.encrypt.as_mut() {
            Some(enc) => enc.encrypt_frame(&payload)?,
            None => payload,
        };
        self.framed.send(Bytes::from(wire)).await?;
        Ok(())
    }

    /// Sends an unencrypted empty heartbeat frame (matching `hbb_common` TCP keepalive).
    pub async fn send_heartbeat(&mut self) -> Result<(), ProtoError> {
        self.framed.send(Bytes::new()).await?;
        Ok(())
    }

    pub async fn recv_frame(&mut self) -> Option<Result<BytesMut, ProtoError>> {
        let next = self.framed.next().await?;
        match next {
            Ok(mut bytes) => {
                if let Some(enc) = self.encrypt.as_mut()
                    && let Err(err) = enc.decrypt_frame_in_place(&mut bytes)
                {
                    return Some(Err(err));
                }
                Some(Ok(bytes))
            }
            Err(err) => Some(Err(ProtoError::Io(err))),
        }
    }

    pub async fn recv_frame_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Result<BytesMut, ProtoError>>, tokio::time::error::Elapsed> {
        tokio::time::timeout(timeout, self.recv_frame()).await
    }

    pub async fn recv_message(&mut self) -> Option<Result<RendezvousMessage, ProtoError>> {
        match self.recv_frame().await? {
            Ok(bytes) => Some(RendezvousMessage::decode(bytes).map_err(ProtoError::from)),
            Err(err) => Some(Err(err)),
        }
    }

    /// Unwraps the underlying stream and any already-buffered unread bytes so callers
    /// switching to raw byte forwarding never lose pipelined trailing bytes.
    #[must_use]
    pub fn into_raw_parts(self) -> (S, BytesMut) {
        let parts = self.framed.into_parts();
        (parts.io, parts.read_buf)
    }
}
