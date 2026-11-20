use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

/// Bound speculative preallocation from untrusted frame headers.
const MAX_PREALLOCATED_PAYLOAD_LEN: usize = 256 * 1024;

/// Largest payload representable by the four-byte RustDesk frame header.
pub const MAX_FRAME_LENGTH: usize = 0x3FFF_FFFF;

/// Wire-compatible RustDesk variable-length frame codec (`hbb_common::bytes_codec::BytesCodec`).
#[derive(Debug, Clone, Copy)]
pub struct BytesCodec {
    state: DecodeState,
    raw: bool,
    max_packet_length: usize,
}

#[derive(Debug, Clone, Copy)]
enum DecodeState {
    Head,
    Data(usize),
}

impl Default for BytesCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl BytesCodec {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: DecodeState::Head,
            raw: false,
            max_packet_length: MAX_FRAME_LENGTH,
        }
    }

    #[must_use]
    pub const fn with_max_packet_length(max_packet_length: usize) -> Self {
        Self {
            state: DecodeState::Head,
            raw: false,
            max_packet_length,
        }
    }

    pub fn set_raw(&mut self) {
        self.raw = true;
    }

    #[must_use]
    pub const fn is_raw(&self) -> bool {
        self.raw
    }

    pub fn set_max_packet_length(&mut self, n: usize) {
        self.max_packet_length = n;
    }

    fn decode_head(&mut self, src: &mut BytesMut) -> io::Result<Option<usize>> {
        if src.is_empty() {
            return Ok(None);
        }
        let head_len = ((src[0] & 0x3) + 1) as usize;
        if src.len() < head_len {
            return Ok(None);
        }
        let mut n = src[0] as usize;
        if head_len > 1 {
            n |= (src[1] as usize) << 8;
        }
        if head_len > 2 {
            n |= (src[2] as usize) << 16;
        }
        if head_len > 3 {
            n |= (src[3] as usize) << 24;
        }
        n >>= 2;
        if n > self.max_packet_length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame length {n} exceeds max {}", self.max_packet_length),
            ));
        }
        src.advance(head_len);
        src.reserve(
            n.saturating_sub(src.len())
                .min(MAX_PREALLOCATED_PAYLOAD_LEN),
        );
        Ok(Some(n))
    }

    fn decode_data(&self, n: usize, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        if src.len() < n {
            return Ok(None);
        }
        Ok(Some(src.split_to(n)))
    }
}

impl Decoder for BytesCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, io::Error> {
        if self.raw {
            if !src.is_empty() {
                let len = src.len();
                return Ok(Some(src.split_to(len)));
            }
            return Ok(None);
        }
        let n = match self.state {
            DecodeState::Head => match self.decode_head(src)? {
                Some(n) => {
                    self.state = DecodeState::Data(n);
                    n
                }
                None => return Ok(None),
            },
            DecodeState::Data(n) => n,
        };

        match self.decode_data(n, src)? {
            Some(data) => {
                self.state = DecodeState::Head;
                Ok(Some(data))
            }
            None => Ok(None),
        }
    }
}

impl Encoder<Bytes> for BytesCodec {
    type Error = io::Error;

    fn encode(&mut self, data: Bytes, buf: &mut BytesMut) -> Result<(), io::Error> {
        if self.raw {
            buf.reserve(data.len());
            buf.put(data);
            return Ok(());
        }
        let len = data.len();
        if len <= 0x3F {
            buf.put_u8((len << 2) as u8);
        } else if len <= 0x3FFF {
            buf.put_u16_le(((len << 2) as u16) | 0x1);
        } else if len <= 0x3F_FFFF {
            let h = ((len << 2) as u32) | 0x2;
            buf.put_u16_le((h & 0xFFFF) as u16);
            buf.put_u8((h >> 16) as u8);
        } else if len <= MAX_FRAME_LENGTH {
            buf.put_u32_le(((len << 2) as u32) | 0x3);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame length overflow",
            ));
        }
        buf.extend_from_slice(&data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_all_four_header_sizes_and_single_byte_fragmentation() {
        for (len, expected_header_len) in [
            (0usize, 1usize),
            (0x3F, 1),
            (0x40, 2),
            (0x3FFF, 2),
            (0x4000, 3),
            (0x3F_FFFF, 3),
            (0x40_0000, 4),
        ] {
            let mut enc = BytesCodec::new();
            let mut wire = BytesMut::new();
            let payload = vec![0xABu8; len];
            enc.encode(Bytes::from(payload.clone()), &mut wire).unwrap();
            assert_eq!(wire.len(), len + expected_header_len);

            // Feed fragmented slices (1 byte for header, then chunks) to guarantee zero single-read assumption.
            let mut dec = BytesCodec::new();
            let mut in_buf = BytesMut::new();
            let mut decoded = None;
            for byte in &wire[..expected_header_len] {
                in_buf.put_u8(*byte);
                let res = dec.decode(&mut in_buf).unwrap();
                if len == 0 && in_buf.is_empty() {
                    decoded = res;
                } else {
                    assert!(res.is_none());
                }
            }
            if len > 0 {
                in_buf.extend_from_slice(&wire[expected_header_len..expected_header_len + 1]);
                if len > 1 {
                    assert!(dec.decode(&mut in_buf).unwrap().is_none());
                    in_buf.extend_from_slice(&wire[expected_header_len + 1..]);
                }
                decoded = dec.decode(&mut in_buf).unwrap();
            }
            let frame = decoded.expect("frame must decode");
            assert_eq!(frame.len(), len);
            assert_eq!(&frame[..], &payload[..]);
        }
    }

    #[test]
    fn large_header_caps_preallocation_and_enforces_limit() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32_le(((MAX_FRAME_LENGTH << 2) as u32) | 0x3);
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        assert!(buf.capacity() <= MAX_PREALLOCATED_PAYLOAD_LEN * 4);

        let mut capped = BytesCodec::with_max_packet_length(1024);
        let mut over = BytesMut::new();
        over.put_u16_le(((1025u16) << 2) | 0x1);
        assert!(capped.decode(&mut over).is_err());
    }
}
