use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalConfig {
    pub bind_ip: IpAddr,
    pub nat_port: u16,
    pub rendezvous_port: u16,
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
    pub trusted_proxies: Vec<IpAddr>,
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
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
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

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(crate::CoreError::Validation(
            "public_web_url must start with https:// (or http:// for loopback only)".to_owned(),
        ));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(crate::CoreError::Validation(
            "public_web_url must contain a valid host without embedded credentials".to_owned(),
        ));
    }

    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err(crate::CoreError::Validation(
                "public_web_url has an unterminated IPv6 literal".to_owned(),
            ));
        };
        let ip_str = &bracketed[..end];
        let after = &bracketed[end + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(crate::CoreError::Validation(
                    "public_web_url has invalid characters after IPv6 host".to_owned(),
                ));
            };
            port_str.parse::<u16>().map_err(|_| {
                crate::CoreError::Validation("public_web_url has an invalid port".to_owned())
            })?;
        }
        format!("[{ip_str}]")
    } else {
        match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                port_str.parse::<u16>().map_err(|_| {
                    crate::CoreError::Validation("public_web_url has an invalid port".to_owned())
                })?;
                h.to_owned()
            }
            None => authority.to_owned(),
        }
    };

    if host.is_empty() {
        return Err(crate::CoreError::Validation(
            "public_web_url host must not be empty".to_owned(),
        ));
    }

    let host_lower = host.to_ascii_lowercase();
    let is_loopback = host_lower == "localhost"
        || host_lower == "127.0.0.1"
        || host_lower == "[::1]"
        || host_lower
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_https && !is_loopback {
        return Err(crate::CoreError::Validation(
            "public_web_url must use https:// for non-loopback hosts".to_owned(),
        ));
    }

    let clean_path = path.trim_end_matches('/');
    let scheme = if is_https { "https" } else { "http" };
    Ok(format!("{scheme}://{authority}{clean_path}"))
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
