//! Stateless, zero-dependency RFC 5389 STUN Binding responder multiplexed on `:21116/udp`.
//!
//! Protocol multiplexing invariant:
//! - Every RustDesk `RendezvousMessage` protobuf wire tag has field number `6..=29`, so byte 0
//!   is always in `0x32..=0xEA`.
//! - Every RFC 5389 STUN Binding Request has bytes `[0..2] == [0x00, 0x01]` and bytes
//!   `[4..8] == [0x21, 0x12, 0xA4, 0x42]` (Magic Cookie `0x2112A442`).
//! - Therefore STUN datagrams and RustDesk signaling datagrams are strictly disjoint.
//!
//! Security & anti-amplification invariants:
//! - Only responds to strictly well-formed RFC 5389 Binding Requests (`20..=1280` bytes, valid
//!   4-byte aligned message length and bounded TLV attributes).
//! - Response size is minimal and fixed (`32` bytes for IPv4, `44` bytes for IPv6) — containing
//!   only the STUN header and `XOR-MAPPED-ADDRESS` (`0x0020`).
//! - Per-IP fixed-window rate limiter with a hard map capacity bound prevents public reflection
//!   abuse and memory exhaustion under spoofed source IPs.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;

/// RFC 5389 fixed STUN header length in bytes.
pub const STUN_HEADER_LEN: usize = 20;
/// Maximum inbound STUN Binding Request datagram size accepted.
pub const STUN_MAX_REQUEST_LEN: usize = 1280;
/// RFC 5389 Magic Cookie (`0x2112A442` in network byte order).
pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
/// RFC 5389 Binding Request message type (`0x0001`).
pub const STUN_MSG_BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
/// RFC 5389 Binding Success Response message type (`0x0101`).
pub const STUN_MSG_BINDING_SUCCESS: [u8; 2] = [0x01, 0x01];
/// RFC 5389 `XOR-MAPPED-ADDRESS` attribute type (`0x0020`).
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: [u8; 2] = [0x00, 0x20];
/// RFC 5389 address family constants.
const STUN_FAMILY_IPV4: u8 = 0x01;
const STUN_FAMILY_IPV6: u8 = 0x02;

/// Default per-IP STUN request budget within one window.
const DEFAULT_MAX_REQUESTS_PER_WINDOW: u32 = 60;
/// Default STUN rate-limit window duration.
const DEFAULT_WINDOW: Duration = Duration::from_secs(10);
/// Hard cap on tracked source IPs to bound memory under spoofed-IP floods.
const DEFAULT_MAX_TRACKED_IPS: usize = 8_192;

/// Returns `true` if `datagram` is a syntactically valid RFC 5389 STUN Binding Request.
#[must_use]
pub fn is_stun_binding_request(datagram: &[u8]) -> bool {
    if datagram.len() < STUN_HEADER_LEN || datagram.len() > STUN_MAX_REQUEST_LEN {
        return false;
    }
    if datagram[0..2] != STUN_MSG_BINDING_REQUEST {
        return false;
    }
    if datagram[4..8] != STUN_MAGIC_COOKIE {
        return false;
    }
    let msg_len = usize::from(u16::from_be_bytes([datagram[2], datagram[3]]));
    if msg_len % 4 != 0 || STUN_HEADER_LEN.saturating_add(msg_len) != datagram.len() {
        return false;
    }

    // Validate TLV attribute framing bounds so truncated/corrupt attributes are dropped.
    let mut offset = STUN_HEADER_LEN;
    while offset < datagram.len() {
        let Some(header_end) = offset.checked_add(4) else {
            return false;
        };
        if header_end > datagram.len() {
            return false;
        }
        let attr_len = usize::from(u16::from_be_bytes([
            datagram[offset + 2],
            datagram[offset + 3],
        ]));
        let padded_len = (attr_len + 3) & !3;
        let Some(next_offset) = header_end.checked_add(padded_len) else {
            return false;
        };
        if next_offset > datagram.len() {
            return false;
        }
        offset = next_offset;
    }
    true
}

/// Builds an RFC 5389 STUN Binding Success Response (`0x0101`) containing `XOR-MAPPED-ADDRESS`
/// for `peer_addr`, or returns `None` if `request` is not a valid Binding Request.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) received on dual-stack sockets are canonicalized
/// to IPv4 so IPv4 ICE agents receive a standard IPv4 `XOR-MAPPED-ADDRESS`.
#[must_use]
pub fn build_binding_success_response(request: &[u8], peer_addr: SocketAddr) -> Option<Vec<u8>> {
    if !is_stun_binding_request(request) {
        return None;
    }

    let tx_id = &request[8..20];
    let xor_port = (peer_addr.port() ^ 0x2112).to_be_bytes();

    match peer_addr.ip().to_canonical() {
        IpAddr::V4(v4) => {
            // 20-byte STUN header + 4-byte attr header + 8-byte IPv4 XOR-MAPPED-ADDRESS = 32 bytes
            let mut out = Vec::with_capacity(32);
            out.extend_from_slice(&STUN_MSG_BINDING_SUCCESS);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&STUN_MAGIC_COOKIE);
            out.extend_from_slice(tx_id);

            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS);
            out.extend_from_slice(&8u16.to_be_bytes());
            out.push(0x00);
            out.push(STUN_FAMILY_IPV4);
            out.extend_from_slice(&xor_port);
            let octets = v4.octets();
            for i in 0..4 {
                out.push(octets[i] ^ STUN_MAGIC_COOKIE[i]);
            }
            Some(out)
        }
        IpAddr::V6(v6) => {
            // 20-byte STUN header + 4-byte attr header + 20-byte IPv6 XOR-MAPPED-ADDRESS = 44 bytes
            let mut out = Vec::with_capacity(44);
            out.extend_from_slice(&STUN_MSG_BINDING_SUCCESS);
            out.extend_from_slice(&24u16.to_be_bytes());
            out.extend_from_slice(&STUN_MAGIC_COOKIE);
            out.extend_from_slice(tx_id);

            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS);
            out.extend_from_slice(&20u16.to_be_bytes());
            out.push(0x00);
            out.push(STUN_FAMILY_IPV6);
            out.extend_from_slice(&xor_port);

            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE);
            mask[4..16].copy_from_slice(tx_id);
            let octets = v6.octets();
            for i in 0..16 {
                out.push(octets[i] ^ mask[i]);
            }
            Some(out)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WindowEntry {
    window_start: Instant,
    count: u32,
}

/// Bounded per-IP fixed-window rate limiter protecting the built-in STUN responder.
#[derive(Debug)]
pub struct StunRateLimiter {
    entries: HashMap<IpAddr, WindowEntry>,
    max_requests: u32,
    window: Duration,
    max_entries: usize,
}

impl Default for StunRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_REQUESTS_PER_WINDOW,
            DEFAULT_WINDOW,
            DEFAULT_MAX_TRACKED_IPS,
        )
    }
}

impl StunRateLimiter {
    #[must_use]
    pub fn new(max_requests: u32, window: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_requests,
            window,
            max_entries,
        }
    }

    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let canonical = ip.to_canonical();
        if let Some(entry) = self.entries.get_mut(&canonical) {
            if now.duration_since(entry.window_start) >= self.window {
                entry.window_start = now;
                entry.count = 1;
                return true;
            }
            if entry.count < self.max_requests {
                entry.count += 1;
                return true;
            }
            return false;
        }

        if self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, e| now.duration_since(e.window_start) < self.window);
            if self.entries.len() >= self.max_entries {
                return false;
            }
        }

        self.entries.insert(
            canonical,
            WindowEntry {
                window_start: now,
                count: 1,
            },
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_binding_request(tx_id: [u8; 12], attrs: &[u8]) -> Vec<u8> {
        let mut req = Vec::with_capacity(STUN_HEADER_LEN + attrs.len());
        req.extend_from_slice(&STUN_MSG_BINDING_REQUEST);
        req.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        req.extend_from_slice(&STUN_MAGIC_COOKIE);
        req.extend_from_slice(&tx_id);
        req.extend_from_slice(attrs);
        req
    }

    /// Official RFC 5769 §2.2 IPv4 XOR-MAPPED-ADDRESS test vector:
    /// Client address 192.0.2.1:32853 (0x8055), tx_id = b7e7a701bc34d686fa87dfae
    /// Expected XOR-MAPPED-ADDRESS attribute value: 00 01 a1 47 e1 12 a6 43
    #[test]
    fn rfc5769_ipv4_xor_mapped_address_vector() {
        let tx_id = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let req = make_binding_request(tx_id, &[]);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 32853);
        let resp = build_binding_success_response(&req, peer).expect("valid response");

        assert_eq!(resp.len(), 32);
        assert_eq!(&resp[0..2], &[0x01, 0x01]);
        assert_eq!(&resp[2..4], &[0x00, 0x0c]);
        assert_eq!(&resp[4..8], &STUN_MAGIC_COOKIE);
        assert_eq!(&resp[8..20], &tx_id);
        assert_eq!(&resp[20..24], &[0x00, 0x20, 0x00, 0x08]);
        assert_eq!(
            &resp[24..32],
            &[0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]
        );
    }

    /// Official RFC 5769 §2.3 IPv6 XOR-MAPPED-ADDRESS test vector:
    /// Client address [2001:db8:1234:5678:11:2233:4455:6677]:32853
    #[test]
    fn rfc5769_ipv6_xor_mapped_address_vector() {
        let tx_id = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let req = make_binding_request(tx_id, &[]);
        let ip6: Ipv6Addr = "2001:db8:1234:5678:11:2233:4455:6677".parse().unwrap();
        let peer = SocketAddr::new(IpAddr::V6(ip6), 32853);
        let resp = build_binding_success_response(&req, peer).expect("valid IPv6 response");

        assert_eq!(resp.len(), 44);
        assert_eq!(&resp[0..2], &[0x01, 0x01]);
        assert_eq!(&resp[2..4], &[0x00, 0x18]);
        assert_eq!(&resp[20..24], &[0x00, 0x20, 0x00, 0x14]);
        assert_eq!(&resp[24..28], &[0x00, 0x02, 0xa1, 0x47]);

        // Decode XORed IPv6 back to original address
        let mut mask = [0u8; 16];
        mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE);
        mask[4..16].copy_from_slice(&tx_id);
        let mut decoded = [0u8; 16];
        for i in 0..16 {
            decoded[i] = resp[28 + i] ^ mask[i];
        }
        assert_eq!(Ipv6Addr::from(decoded), ip6);
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_to_ipv4_attribute() {
        let tx_id = [0x11u8; 12];
        let req = make_binding_request(tx_id, &[]);
        let mapped = Ipv4Addr::new(203, 0, 113, 42).to_ipv6_mapped();
        let resp = build_binding_success_response(&req, SocketAddr::new(IpAddr::V6(mapped), 40000))
            .expect("canonical IPv4 response");
        assert_eq!(resp.len(), 32);
        assert_eq!(resp[25], STUN_FAMILY_IPV4);
    }

    #[test]
    fn accepts_valid_tlv_attributes_and_rejects_malformed_packets() {
        let tx_id = [0x22u8; 12];
        // Valid SOFTWARE attribute (0x8022), len=5 ("hello") padded to 8 bytes
        let attr = [
            0x80, 0x22, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0x00, 0x00, 0x00,
        ];
        let valid = make_binding_request(tx_id, &attr);
        assert!(is_stun_binding_request(&valid));

        // Bad magic cookie
        let mut bad_cookie = valid.clone();
        bad_cookie[4] ^= 0xff;
        assert!(!is_stun_binding_request(&bad_cookie));

        // Non-4-byte-aligned length
        let mut bad_align = valid.clone();
        bad_align[3] = 5;
        assert!(!is_stun_binding_request(&bad_align));

        // Truncated attribute claiming len=100
        let bad_attr = [0x80, 0x22, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00];
        let bad_tlv = make_binding_request(tx_id, &bad_attr);
        assert!(!is_stun_binding_request(&bad_tlv));

        // RustDesk protobuf RegisterPeer starts with 0x32 — never mistaken for STUN
        assert!(!is_stun_binding_request(&[
            0x32, 0x04, 0x0a, 0x02, b'1', b'2'
        ]));
    }

    #[test]
    fn rate_limiter_enforces_per_ip_budget_and_window_reset() {
        let mut rl = StunRateLimiter::new(2, Duration::from_secs(10), 4);
        let t0 = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let ip_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped());

        assert!(rl.allow(ip, t0));
        assert!(rl.allow(ip_mapped, t0));
        assert!(!rl.allow(ip, t0));
        // Window reset allows traffic again
        assert!(rl.allow(ip, t0 + Duration::from_secs(10)));
    }
}
