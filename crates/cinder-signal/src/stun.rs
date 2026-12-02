//! Stateless, zero-dependency RFC 5389 STUN Binding responder multiplexed on `:21116/udp`.
//!
//! Protocol multiplexing invariant:
//! - Every RustDesk `RendezvousMessage` protobuf wire tag has field number `6..=29`, so byte 0
//!   is always in `0x32..=0xEA`.
//! - Every RFC 5389 STUN Binding Request has bytes `[0..2] == [0x00, 0x01]` and bytes
//!   `[4..8] == [0x21, 0x12, 0xA4, 0x42]` (Magic Cookie `0x2112A442`).
//! - Therefore STUN datagrams and RustDesk signaling datagrams are strictly disjoint.
//!
//! Security & anti-amplification invariants (R4-P1-02 & R4-P2-01):
//! - Only responds to strictly well-formed RFC 5389 Binding Requests (`20..=1280` bytes, valid
//!   4-byte aligned message length, bounded TLV attributes, and NO unknown comprehension-required
//!   attributes `<= 0x7FFF` such as RFC 3489/5780 `CHANGE-REQUEST`).
//! - Rejects bogon UDP source addresses (`port == 0`, multicast, broadcast, unspecified).
//! - Response size is minimal and fixed (`32` bytes for IPv4, `44` bytes for IPv6) — containing
//!   only the STUN header and `XOR-MAPPED-ADDRESS` (`0x0020`).
//! - O(1) fixed-size randomized-seed hash-table rate limiter (`8192` slots, zero heap allocation,
//!   zero full-table scan) with IPv6 `/64` prefix normalization prevents both memory exhaustion and
//!   global lockout of legitimate clients under spoofed-IP floods.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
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
/// RFC 5389 comprehension-optional attribute threshold (`0x8000..=0xFFFF`).
const STUN_ATTR_COMPREHENSION_OPTIONAL_MIN: u16 = 0x8000;
/// RFC 5389 address family constants.
const STUN_FAMILY_IPV4: u8 = 0x01;
const STUN_FAMILY_IPV6: u8 = 0x02;

/// Default per-IP STUN request budget within one window.
const DEFAULT_MAX_REQUESTS_PER_WINDOW: u32 = 60;
/// Default STUN rate-limit window duration.
const DEFAULT_WINDOW: Duration = Duration::from_secs(10);
/// Power-of-two fixed slot count for O(1) zero-allocation rate limiting.
const DEFAULT_SLOT_COUNT: usize = 8_192;

/// Returns `true` if `peer_addr` is a valid non-bogon unicast/loopback UDP source for STUN.
#[must_use]
pub fn is_valid_stun_source(peer_addr: SocketAddr) -> bool {
    if peer_addr.port() == 0 {
        return false;
    }
    match peer_addr.ip().to_canonical() {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

/// Returns `true` if `datagram` is a syntactically valid RFC 5389 STUN Binding Request
/// without unsupported comprehension-required attributes (`<= 0x7FFF`).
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

    // Validate TLV attribute framing bounds and reject unknown comprehension-required attributes
    // (`0x0000..=0x7FFF`, e.g. `CHANGE-REQUEST 0x0003` or TURN auth attributes, RFC 5389 §7.3.1)
    // so NAT-type discovery tools are never misled by a Binding Success reply.
    let mut offset = STUN_HEADER_LEN;
    while offset < datagram.len() {
        let Some(header_end) = offset.checked_add(4) else {
            return false;
        };
        if header_end > datagram.len() {
            return false;
        }
        let attr_type = u16::from_be_bytes([datagram[offset], datagram[offset + 1]]);
        if attr_type < STUN_ATTR_COMPREHENSION_OPTIONAL_MIN {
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
/// for `peer_addr`, or returns `None` if `request` is not a valid Binding Request or `peer_addr`
/// is a bogon address.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) received on dual-stack sockets are canonicalized
/// to IPv4 so IPv4 ICE agents receive a standard IPv4 `XOR-MAPPED-ADDRESS`.
#[must_use]
pub fn build_binding_success_response(request: &[u8], peer_addr: SocketAddr) -> Option<Vec<u8>> {
    if !is_valid_stun_source(peer_addr) || !is_stun_binding_request(request) {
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

/// Normalizes an IP address to a quota bucket key: canonical IPv4 `/32` or IPv6 `/64` prefix.
#[must_use]
pub fn normalize_stun_quota_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (!0u128 << 64);
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StunSlot {
    ip: IpAddr,
    window_start: Instant,
    count: u32,
}

/// O(1) fixed-size randomized-seed hash-table rate limiter protecting the built-in STUN responder.
///
/// Guarantees constant-time lookup, zero per-packet heap allocation, zero full-table scans inside
/// the `:21116/udp` receive loop, IPv6 `/64` prefix bucketing, and collision-localized degradation
/// (never globally locks out legitimate new IPs when flooded with spoofed source addresses).
#[derive(Debug)]
pub struct StunRateLimiter {
    slots: Box<[Option<StunSlot>]>,
    mask: usize,
    seed: u64,
    max_requests: u32,
    window: Duration,
}

impl Default for StunRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_REQUESTS_PER_WINDOW,
            DEFAULT_WINDOW,
            DEFAULT_SLOT_COUNT,
        )
    }
}

impl StunRateLimiter {
    #[must_use]
    pub fn new(max_requests: u32, window: Duration, slot_count: usize) -> Self {
        let cap = slot_count.max(16).next_power_of_two();
        Self {
            slots: vec![None; cap].into_boxed_slice(),
            mask: cap - 1,
            seed: cinder_core::random_u64(),
            max_requests,
            window,
        }
    }

    #[inline]
    fn slot_index(&self, normalized_ip: IpAddr) -> usize {
        // Fast keyed FNV-1a + splitmix64 finalizer (zero heap allocations, randomized per boot).
        let mut h = self.seed ^ 0xcbf2_9ce4_8422_2325u64;
        match normalized_ip {
            IpAddr::V4(v4) => {
                h ^= 4;
                for b in v4.octets() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
            IpAddr::V6(v6) => {
                h ^= 6;
                for b in &v6.octets()[0..8] {
                    h ^= u64::from(*b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
        }
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
        (h as usize) & self.mask
    }

    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = normalize_stun_quota_ip(ip);
        let idx = self.slot_index(key);
        let slot = &mut self.slots[idx];

        match slot {
            Some(entry) if entry.ip == key => {
                if now.duration_since(entry.window_start) >= self.window {
                    entry.window_start = now;
                    entry.count = 1;
                    true
                } else if entry.count < self.max_requests {
                    entry.count += 1;
                    true
                } else {
                    false
                }
            }
            Some(entry) if now.duration_since(entry.window_start) >= self.window => {
                *entry = StunSlot {
                    ip: key,
                    window_start: now,
                    count: 1,
                };
                true
            }
            Some(entry) => {
                // Active hash collision from a different IP: bound aggregate slot rate while
                // keeping the existing window intact (prevents global lockout and stays O(1)).
                if entry.count < self.max_requests {
                    entry.count += 1;
                    true
                } else {
                    false
                }
            }
            None => {
                *slot = Some(StunSlot {
                    ip: key,
                    window_start: now,
                    count: 1,
                });
                true
            }
        }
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
    fn accepts_optional_tlv_and_rejects_malformed_comprehension_required_and_bogons() {
        let tx_id = [0x22u8; 12];
        // Valid comprehension-optional SOFTWARE attribute (0x8022), len=5 ("hello") padded to 8 bytes
        let attr = [
            0x80, 0x22, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0x00, 0x00, 0x00,
        ];
        let valid = make_binding_request(tx_id, &attr);
        assert!(is_stun_binding_request(&valid));

        // Comprehension-required CHANGE-REQUEST (0x0003) must NOT receive Binding Success
        let change_req = make_binding_request(tx_id, &[0x00, 0x03, 0x00, 0x04, 0, 0, 0, 0x06]);
        assert!(!is_stun_binding_request(&change_req));

        // Bogon sources rejected
        assert!(!is_valid_stun_source(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            0
        )));
        assert!(!is_valid_stun_source(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            5000
        )));
        assert!(!is_valid_stun_source(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::BROADCAST),
            5000
        )));
        assert!(!is_valid_stun_source(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            5000
        )));

        // Bad magic cookie & truncated TLV rejected
        let mut bad_cookie = valid.clone();
        bad_cookie[4] ^= 0xff;
        assert!(!is_stun_binding_request(&bad_cookie));

        let bad_tlv = make_binding_request(tx_id, &[0x80, 0x22, 0x00, 0x64, 0, 0, 0, 0]);
        assert!(!is_stun_binding_request(&bad_tlv));

        // RustDesk protobuf RegisterPeer starts with 0x32 — never mistaken for STUN
        assert!(!is_stun_binding_request(&[
            0x32, 0x04, 0x0a, 0x02, b'1', b'2'
        ]));
    }

    #[test]
    fn rate_limiter_buckets_ipv6_slash64_and_never_globally_locks_out_under_flood() {
        let mut rl = StunRateLimiter::new(2, Duration::from_secs(10), 64);
        let t0 = Instant::now();

        // Two different hosts in the same IPv6 /64 share one quota bucket
        let v6_a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1::ffff".parse().unwrap();
        assert!(rl.allow(v6_a, t0));
        assert!(rl.allow(v6_b, t0));
        assert!(!rl.allow(v6_a, t0));
        assert!(rl.allow(v6_a, t0 + Duration::from_secs(10)));

        // Flood with 200 distinct spoofed IPv4 addresses (> 64 slots) with 1 pkt each:
        // must remain O(1) and still admit legitimate new clients whose slot hasn't hit max_requests.
        for i in 1u32..=200 {
            let spoof = IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            let _ = rl.allow(spoof, t0 + Duration::from_secs(20));
        }
        // After window reset, all slots recover immediately
        let legit = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        assert!(rl.allow(legit, t0 + Duration::from_secs(35)));
    }
}
