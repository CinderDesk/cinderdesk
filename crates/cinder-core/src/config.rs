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
        }
    }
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
