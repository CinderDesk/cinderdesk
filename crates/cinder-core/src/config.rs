use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

/// An exact IP address or CIDR subnet trusted as a reverse proxy (`CINDER_TRUSTED_PROXIES`, P0-06).
///
/// Accepts exact IPs (e.g. `127.0.0.1`, `::1`, `172.18.0.1`) and CIDR blocks
/// (e.g. `172.16.0.0/12`, `10.0.0.0/8`, `fd00::/8`). IPv4-mapped IPv6 addresses
/// (`::ffff:a.b.c.d`) are canonicalized to IPv4 on both construction and matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProxyNet {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl TrustedProxyNet {
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4 {
                network: u32::from(v4),
                prefix_len: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: u128::from(v6),
                prefix_len: 128,
            },
        }
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip.to_canonical()) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => {
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                (u32::from(v4) & mask) == (network & mask)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => {
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                (u128::from(v6) & mask) == (network & mask)
            }
            _ => false,
        }
    }
}

impl From<IpAddr> for TrustedProxyNet {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl FromStr for TrustedProxyNet {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("trusted proxy entry must not be empty".to_owned());
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|e| format!("invalid trusted proxy IP '{ip_part}': {e}"))?;
            let prefix_len: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|e| format!("invalid CIDR prefix length '{prefix_part}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(format!("IPv4 CIDR prefix /{prefix_len} exceeds 32"));
                    }
                    let mask = if prefix_len == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix_len)
                    };
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        prefix_len,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(format!("IPv6 CIDR prefix /{prefix_len} exceeds 128"));
                    }
                    if let Some(v4) = v6.to_ipv4_mapped()
                        && prefix_len >= 96
                    {
                        let v4_prefix = prefix_len - 96;
                        let mask = if v4_prefix == 0 {
                            0u32
                        } else {
                            !0u32 << (32 - v4_prefix)
                        };
                        return Ok(Self::V4 {
                            network: u32::from(v4) & mask,
                            prefix_len: v4_prefix,
                        });
                    }
                    let mask = if prefix_len == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix_len)
                    };
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        prefix_len,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid trusted proxy IP '{trimmed}': {e}"))?;
            Ok(Self::from_ip(ip))
        }
    }
}

impl fmt::Display for TrustedProxyNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len: 32,
            } => write!(f, "{}", Ipv4Addr::from(network)),
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len: 128,
            } => write!(f, "{}", Ipv6Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

impl Serialize for TrustedProxyNet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for TrustedProxyNet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

fn default_relay_port() -> u16 {
    21117
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalConfig {
    pub bind_ip: IpAddr,
    pub nat_port: u16,
    pub rendezvous_port: u16,
    #[serde(default = "default_relay_port")]
    pub relay_port: u16,
    pub serial: i32,
    pub relay_servers: Vec<String>,
    pub rendezvous_servers: Vec<String>,
    pub always_use_relay: bool,
    pub require_key: bool,
    pub presence_ttl: Duration,
    pub intent_ttl: Duration,
    pub tcp_idle_timeout: Duration,
    pub tcp_keep_alive_secs: u32,
    pub max_packet_length: usize,
}

impl Default for SignalConfig {
    fn default() -> Self {
        Self {
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port: 21117,
            serial: 0,
            relay_servers: Vec::new(),
            rendezvous_servers: Vec::new(),
            always_use_relay: false,
            require_key: true,
            presence_ttl: Duration::from_secs(90),
            intent_ttl: Duration::from_secs(30),
            tcp_idle_timeout: Duration::from_secs(30),
            tcp_keep_alive_secs: 30,
            max_packet_length: 1024 * 1024,
        }
    }
}

impl SignalConfig {
    #[must_use]
    pub fn nat_bind_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.nat_port)
    }

    #[must_use]
    pub fn rendezvous_bind_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.rendezvous_port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    pub bind_ip: IpAddr,
    pub relay_port: u16,
    pub require_key: bool,
    pub ticket_ttl: Duration,
    pub arrival_grace: Duration,
    pub pair_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_handshake_packet_length: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            relay_port: 21117,
            require_key: true,
            ticket_ttl: Duration::from_secs(30),
            arrival_grace: Duration::from_millis(500),
            pair_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            max_handshake_packet_length: 64 * 1024,
        }
    }
}

impl RelayConfig {
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.relay_port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    pub bind_ip: IpAddr,
    pub api_port: u16,
    pub trusted_proxies: Vec<TrustedProxyNet>,
    /// Allows setting non-`Secure` refresh cookies over plain HTTP for local/LAN dev.
    /// Remote production deployments MUST terminate TLS and keep this `false`.
    pub allow_insecure_cookies: bool,
    /// Optional validated external Web Console origin/base URL (`CINDER_PUBLIC_WEB_URL`).
    /// When omitted, the server boots normally; client forced-password-change responses omit
    /// external links instead of guessing from request headers.
    #[serde(default)]
    pub public_web_url: Option<String>,
    /// Explicit host allowlist for outbound OIDC discovery/token/JWKS calls to private or loopback
    /// addresses (`CINDER_OIDC_ALLOW_PRIVATE_HOSTS`). Empty by default (all private/loopback/
    /// link-local/metadata IPs blocked to prevent SSRF).
    #[serde(default)]
    pub oidc_allow_private_hosts: Vec<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: 21114,
            trusted_proxies: vec![
                TrustedProxyNet::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                TrustedProxyNet::from_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ],
            allow_insecure_cookies: false,
            public_web_url: None,
            oidc_allow_private_hosts: Vec::new(),
        }
    }
}

/// Validates and normalizes `CINDER_PUBLIC_WEB_URL` (strips trailing slashes).
///
/// Enforces `https://` for all non-loopback hosts; `http://` is permitted ONLY for loopback
/// (`localhost`, `127.0.0.1`, `[::1]`) local development. Rejects embedded credentials, query
/// strings, fragments, whitespace, and control characters.
pub fn validate_public_web_url(raw: &str) -> Result<String, crate::CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(crate::CoreError::Validation(
            "public_web_url must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(crate::CoreError::Validation(
            "public_web_url must not contain whitespace or control characters".to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(crate::CoreError::Validation(
            "public_web_url must not contain query parameters or fragments".to_owned(),
        ));
    }

    let parsed = url::Url::parse(trimmed).map_err(|err| {
        crate::CoreError::Validation(format!("public_web_url is not a valid URL: {err}"))
    })?;

    let is_https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        _ => {
            return Err(crate::CoreError::Validation(
                "public_web_url must start with https:// (or http:// for loopback only)".to_owned(),
            ));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(crate::CoreError::Validation(
            "public_web_url must not contain embedded credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(crate::CoreError::Validation(
            "public_web_url must not contain query parameters or fragments".to_owned(),
        ));
    }

    let host_parsed = parsed.host().ok_or_else(|| {
        crate::CoreError::Validation("public_web_url host must not be empty".to_owned())
    })?;
    let is_loopback = match host_parsed {
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(v4) => v4.is_loopback(),
        url::Host::Ipv6(v6) => v6.is_loopback(),
    };
    if !is_https && !is_loopback {
        return Err(crate::CoreError::Validation(
            "public_web_url must use https:// for non-loopback hosts".to_owned(),
        ));
    }

    let host_str = parsed.host_str().ok_or_else(|| {
        crate::CoreError::Validation("public_web_url host must not be empty".to_owned())
    })?;
    let scheme = if is_https { "https" } else { "http" };
    let port_suffix = match parsed.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    let clean_path = parsed.path().trim_end_matches('/');
    Ok(format!("{scheme}://{host_str}{port_suffix}{clean_path}"))
}

/// Read-only public server setup metadata surfaced to the Admin SPA Setup Guide.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerSetupInfo {
    pub public_host: Option<String>,
    pub public_key: String,
    pub nat_port: u16,
    pub rendezvous_port: u16,
    pub relay_port: u16,
    pub api_port: u16,
    pub relay_servers: Vec<String>,
    pub always_use_relay: bool,
}

impl ApiConfig {
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.api_port)
    }
}

/// Dedicated internal Prometheus `/metrics` listener configuration (`ARCHITECTURE.md` §2 & §8 M3).
/// Defaults strictly to loopback `127.0.0.1:9090` and is never mounted on the public `:21114` listener.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub bearer_token: Option<String>,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 9090,
            bearer_token: None,
        }
    }
}

impl MetricsConfig {
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub public_host: Option<String>,
    pub signal: SignalConfig,
    pub relay: RelayConfig,
    pub api: ApiConfig,
    pub metrics: MetricsConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("."),
            public_host: None,
            signal: SignalConfig::default(),
            relay: RelayConfig::default(),
            api: ApiConfig::default(),
            metrics: MetricsConfig::default(),
        }
    }
}
