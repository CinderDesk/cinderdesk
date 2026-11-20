use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Matches `hbb_common::try_into_v4`: maps non-loopback IPv4-mapped IPv6 addresses
/// (`::ffff:a.b.c.d`) to their IPv4 representation.
#[must_use]
pub fn try_into_v4(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) if !addr.ip().is_loopback() => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), addr.port())
            } else {
                addr
            }
        }
        _ => addr,
    }
}

/// Wire-compatible implementation of `hbb_common::AddrMangle`.
pub struct AddrMangle;

impl AddrMangle {
    #[must_use]
    pub fn encode(addr: SocketAddr) -> Vec<u8> {
        let tm = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_micros() as u32;
        Self::encode_with_tm(addr, tm)
    }

    #[must_use]
    pub fn encode_with_tm(addr: SocketAddr, tm_u32: u32) -> Vec<u8> {
        let addr = try_into_v4(addr);
        match addr {
            SocketAddr::V4(addr_v4) => {
                let tm = u128::from(tm_u32);
                let ip = u128::from(u32::from_le_bytes(addr_v4.ip().octets()));
                let port = u128::from(addr_v4.port());
                let v = ((ip + tm) << 49) | (tm << 17) | (port + (tm & 0xFFFF));
                let bytes = v.to_le_bytes();
                let mut n_padding = 0usize;
                for &b in bytes.iter().rev() {
                    if b == 0 {
                        n_padding += 1;
                    } else {
                        break;
                    }
                }
                bytes[..(16 - n_padding)].to_vec()
            }
            SocketAddr::V6(addr_v6) => {
                let mut out = Vec::with_capacity(18);
                out.extend_from_slice(&addr_v6.ip().octets());
                out.extend_from_slice(&addr_v6.port().to_le_bytes());
                out
            }
        }
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> SocketAddr {
        if bytes.len() > 16 {
            if bytes.len() != 18 {
                return SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
            }
            let ip_bytes: [u8; 16] = match bytes[..16].try_into() {
                Ok(b) => b,
                Err(_) => return SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let port_bytes: [u8; 2] = match bytes[16..18].try_into() {
                Ok(b) => b,
                Err(_) => return SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            return SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip_bytes)),
                u16::from_le_bytes(port_bytes),
            );
        }

        let mut padded = [0u8; 16];
        padded[..bytes.len()].copy_from_slice(bytes);
        let number = u128::from_le_bytes(padded);
        let tm = (number >> 17) & u128::from(u32::MAX);
        let ip = ((number >> 49).wrapping_sub(tm) as u32).to_le_bytes();
        let port = (number & 0x00FF_FFFF).wrapping_sub(tm & 0xFFFF) as u16;
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            port,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_roundtrip_across_timestamps() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 54321));
        for tm in [0u32, 1, 0xFFFF, 0x1234_5678, u32::MAX] {
            let encoded = AddrMangle::encode_with_tm(addr, tm);
            assert!(encoded.len() <= 16);
            assert_eq!(AddrMangle::decode(&encoded), addr);
        }
    }

    #[test]
    fn ipv6_roundtrip() {
        let addr: SocketAddr = "[2001:db8::1]:21116".parse().unwrap();
        let encoded = AddrMangle::encode(addr);
        assert_eq!(encoded.len(), 18);
        assert_eq!(AddrMangle::decode(&encoded), addr);
    }

    #[test]
    fn ipv4_mapped_v6_normalizes_to_v4() {
        let mapped: SocketAddr = "[::ffff:203.0.113.7]:44444".parse().unwrap();
        let expected: SocketAddr = "203.0.113.7:44444".parse().unwrap();
        assert_eq!(try_into_v4(mapped), expected);
        let encoded = AddrMangle::encode(mapped);
        assert_eq!(AddrMangle::decode(&encoded), expected);
    }

    #[test]
    fn malformed_bytes_never_panic() {
        let _ = AddrMangle::decode(&[]);
        let _ = AddrMangle::decode(&[0xFF; 16]);
        let _ = AddrMangle::decode(&[0x00; 17]);
        let _ = AddrMangle::decode(&[0xAA; 19]);
    }
}
