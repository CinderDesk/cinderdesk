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

/// Controls the built-in RFC 5389 STUN responder on the UDP rendezvous socket (`:21116/udp`)
/// and the ICE/STUN server list advertised to WebClient & RustDesk 1.5.x clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunMode {
    /// Serve built-in stateless RFC 5389 STUN on `:21116/udp` (default; zero third-party traffic).
    #[default]
    Builtin,
    /// Disable built-in STUN and advertise no STUN/ICE servers.
    Disabled,
    /// Disable built-in STUN and advertise administrator-provided custom ICE/STUN/TURN URLs.
    Custom,
}

impl StunMode {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Builtin => 0,
            Self::Disabled => 1,
            Self::Custom => 2,
        }
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Disabled,
            2 => Self::Custom,
            _ => Self::Builtin,
        }
    }
}

/// Runtime STUN / WebRTC ICE settings stored in `RuntimeHub` and persisted via `system_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StunSettingsConfig {
    #[serde(default)]
    pub mode: StunMode,
    #[serde(default)]
    pub ice_servers: Vec<String>,
}

impl FromStr for StunMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "builtin" | "built_in" | "on" | "enabled" => Ok(Self::Builtin),
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "invalid STUN mode '{other}': expected 'builtin', 'disabled', or 'custom'"
            )),
        }
    }
}

impl fmt::Display for StunMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Builtin => f.write_str("builtin"),
            Self::Disabled => f.write_str("disabled"),
            Self::Custom => f.write_str("custom"),
        }
    }
}

/// Validates and normalizes a single STUN/TURN URL (e.g. `stun:rd.example.com:21116`,
/// `stun://rd.example.com:21116`, `turn:user:pass@turn.example.com:3478`).
///
/// All validation error messages redact embedded `user:pass@` credentials so TURN secrets are
/// never leaked to startup logs (R4-P2-01).
pub fn validate_ice_server_url(raw: &str) -> Result<String, crate::CoreError> {
    const MAX_ICE_URL_LEN: usize = 512;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(crate::CoreError::Validation(
            "ICE/STUN server URL must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_ICE_URL_LEN {
        return Err(crate::CoreError::Validation(format!(
            "ICE/STUN server URL exceeds maximum length of {MAX_ICE_URL_LEN} bytes"
        )));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(crate::CoreError::Validation(
            "ICE/STUN server URL must not contain whitespace or control characters".to_owned(),
        ));
    }
    let safe_display = redact_ice_server_url(trimmed);
    if trimmed.contains('#') {
        return Err(crate::CoreError::Validation(format!(
            "ICE/STUN server URL '{safe_display}' must not contain a fragment"
        )));
    }

    let Some((scheme_raw, rest_raw)) = trimmed.split_once(':') else {
        return Err(crate::CoreError::Validation(format!(
            "ICE/STUN server URL '{safe_display}' must start with stun:, stuns:, turn:, or turns:"
        )));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "stun" | "stuns" | "turn" | "turns") {
        return Err(crate::CoreError::Validation(format!(
            "unsupported ICE/STUN scheme '{scheme_raw}': expected stun, stuns, turn, or turns"
        )));
    }
    let rest = rest_raw.strip_prefix("//").unwrap_or(rest_raw);
    if rest.is_empty() {
        return Err(crate::CoreError::Validation(format!(
            "ICE/STUN server URL '{safe_display}' is missing a host"
        )));
    }

    // Validate authority/host portion using `url::Url` via a temporary `http://` prefix.
    let host_check_part = rest.split('?').next().unwrap_or(rest);
    let parsed = url::Url::parse(&format!("http://{host_check_part}")).map_err(|err| {
        crate::CoreError::Validation(format!(
            "invalid ICE/STUN server URL '{safe_display}': {err}"
        ))
    })?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(crate::CoreError::Validation(format!(
            "ICE/STUN server URL '{safe_display}' is missing a valid host"
        )));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(crate::CoreError::Validation(format!(
            "ICE/STUN server URL '{safe_display}' must not contain a path"
        )));
    }

    Ok(format!("{scheme}:{rest}"))
}

/// Strips any embedded `user:pass@` credentials from an ICE/TURN URL before surfacing it in
/// read-only setup metadata, validation errors, or startup logs (R4-P2-01).
#[must_use]
pub fn redact_ice_server_url(url: &str) -> String {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let Some((scheme, rest)) = without_fragment.split_once(':') else {
        return without_fragment
            .rsplit_once('@')
            .map_or_else(|| without_fragment.to_owned(), |(_, host)| host.to_owned());
    };
    let clean_rest = rest.strip_prefix("//").unwrap_or(rest);
    let (authority_and_path, query_suffix) = match clean_rest.split_once('?') {
        Some((before_q, q)) => (before_q, Some(q)),
        None => (clean_rest, None),
    };
    let safe_authority = match authority_and_path.rsplit_once('@') {
        Some((_, host_part)) => host_part,
        None => authority_and_path,
    };
    match query_suffix {
        Some(q) => format!("{scheme}:{safe_authority}?{q}"),
        None => format!("{scheme}:{safe_authority}"),
    }
}

/// Formats a built-in STUN URL (`stun:<host>:<port>`), bracketing bare IPv6 literals.
#[must_use]
pub fn format_builtin_stun_url(public_host: &str, rendezvous_port: u16) -> String {
    let trimmed = public_host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        format!("stun:{trimmed}:{rendezvous_port}")
    } else if trimmed.contains(':') {
        format!("stun:[{trimmed}]:{rendezvous_port}")
    } else {
        format!("stun:{trimmed}:{rendezvous_port}")
    }
}

/// Resolves and validates the effective ICE/STUN server list for the chosen [`StunMode`].
pub fn resolve_effective_ice_servers(
    mode: StunMode,
    public_host: Option<&str>,
    rendezvous_port: u16,
    custom_ice_servers: &[String],
) -> Result<Vec<String>, crate::CoreError> {
    if mode == StunMode::Disabled {
        return Ok(Vec::new());
    }

    let mut validated_custom = Vec::new();
    for raw in custom_ice_servers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = validate_ice_server_url(trimmed)?;
        if !validated_custom.contains(&normalized) {
            validated_custom.push(normalized);
        }
    }

    match mode {
        StunMode::Disabled => Ok(Vec::new()),
        StunMode::Custom => {
            if validated_custom.is_empty() {
                return Err(crate::CoreError::Validation(
                    "CINDER_STUN_MODE=custom requires at least one valid URL in --ice-servers / CINDER_ICE_SERVERS"
                        .to_owned(),
                ));
            }
            Ok(validated_custom)
        }
        StunMode::Builtin => {
            let mut out = Vec::with_capacity(1 + validated_custom.len());
            if let Some(host) = public_host.map(str::trim).filter(|s| !s.is_empty()) {
                out.push(format_builtin_stun_url(host, rendezvous_port));
            }
            for item in validated_custom {
                if !out.contains(&item) {
                    out.push(item);
                }
            }
            Ok(out)
        }
    }
}

/// Default sliding idle timeout for Web Console refresh sessions (8 hours).
pub const DEFAULT_ADMIN_SESSION_IDLE_MINUTES: u32 = 480;
/// Minimum configurable idle timeout (15 minutes).
pub const MIN_ADMIN_SESSION_IDLE_MINUTES: u32 = 15;
/// Maximum configurable idle timeout (7 days).
pub const MAX_ADMIN_SESSION_IDLE_MINUTES: u32 = 10_080;
/// Default hard absolute maximum session lifetime since initial login (24 hours).
pub const DEFAULT_ADMIN_SESSION_MAX_HOURS: u32 = 24;
/// Minimum configurable absolute session lifetime (1 hour).
pub const MIN_ADMIN_SESSION_MAX_HOURS: u32 = 1;
/// Maximum configurable absolute session lifetime (30 days).
pub const MAX_ADMIN_SESSION_MAX_HOURS: u32 = 720;

/// Admin Web Console session & refresh cookie policy (`system_settings['auth.session_policy']`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSessionPolicy {
    /// Sliding idle timeout in minutes before an unused refresh cookie expires (default: 480 = 8h).
    #[serde(default = "default_admin_session_idle_minutes")]
    pub idle_timeout_minutes: u32,
    /// Hard absolute lifetime in hours since initial login (`family_authenticated_at`),
    /// preventing indefinite sliding session extension (default: 24h).
    #[serde(default = "default_admin_session_max_hours")]
    pub max_session_hours: u32,
    /// When `false` (default), `cinder_refresh` is emitted as a browser session cookie (no `Max-Age`)
    /// so closing the browser discards it. When `true`, `Max-Age` is set and clamped to the
    /// remaining server-side session lifetime.
    #[serde(default)]
    pub persistent_cookie: bool,
}

const fn default_admin_session_idle_minutes() -> u32 {
    DEFAULT_ADMIN_SESSION_IDLE_MINUTES
}

const fn default_admin_session_max_hours() -> u32 {
    DEFAULT_ADMIN_SESSION_MAX_HOURS
}

impl Default for AdminSessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_minutes: DEFAULT_ADMIN_SESSION_IDLE_MINUTES,
            max_session_hours: DEFAULT_ADMIN_SESSION_MAX_HOURS,
            persistent_cookie: false,
        }
    }
}

impl AdminSessionPolicy {
    pub fn validate(&self) -> Result<(), crate::CoreError> {
        if self.idle_timeout_minutes < MIN_ADMIN_SESSION_IDLE_MINUTES
            || self.idle_timeout_minutes > MAX_ADMIN_SESSION_IDLE_MINUTES
        {
            return Err(crate::CoreError::Validation(format!(
                "idle_timeout_minutes must be within {MIN_ADMIN_SESSION_IDLE_MINUTES}..={MAX_ADMIN_SESSION_IDLE_MINUTES}"
            )));
        }
        if self.max_session_hours < MIN_ADMIN_SESSION_MAX_HOURS
            || self.max_session_hours > MAX_ADMIN_SESSION_MAX_HOURS
        {
            return Err(crate::CoreError::Validation(format!(
                "max_session_hours must be within {MIN_ADMIN_SESSION_MAX_HOURS}..={MAX_ADMIN_SESSION_MAX_HOURS}"
            )));
        }
        let max_minutes = u64::from(self.max_session_hours) * 60;
        if u64::from(self.idle_timeout_minutes) > max_minutes {
            return Err(crate::CoreError::Validation(
                "idle_timeout_minutes must not exceed max_session_hours".to_owned(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub const fn idle_timeout_secs(&self) -> i64 {
        (self.idle_timeout_minutes as i64) * 60
    }

    #[must_use]
    pub const fn max_session_secs(&self) -> i64 {
        (self.max_session_hours as i64) * 3600
    }

    /// Computes cookie `Max-Age` for an active session based on `persistent_cookie` and
    /// remaining lifetime until `expires_at`. Returns `None` for session-only cookies.
    #[must_use]
    pub fn cookie_max_age_secs(&self, remaining_secs: i64) -> Option<i64> {
        if self.persistent_cookie {
            Some(remaining_secs.max(1))
        } else {
            None
        }
    }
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
    #[serde(default)]
    pub stun_mode: StunMode,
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
            stun_mode: StunMode::Builtin,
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

/// Minimum official RustDesk client version supported by CinderDesk's protocol baseline.
pub const MIN_SUPPORTED_CLIENT_VERSION: &str = "1.4.1";

/// Parses a RustDesk semantic version string (e.g. `"1.5.5"`, `"v1.4.6-0"`, `"1.4"`) into
/// `(major, minor, patch)`. Returns `None` for empty or non-version strings.
#[must_use]
pub fn parse_client_version(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || !trimmed.is_ascii() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = stripped.split(['-', '+']).next().unwrap_or("").trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Compares two RustDesk client version strings numerically by `(major, minor, patch)`.
#[must_use]
pub fn compare_client_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    Some(parse_client_version(a)?.cmp(&parse_client_version(b)?))
}

/// Returns `true` when `version` is a valid RustDesk client version older than CinderDesk's
/// supported protocol baseline ([`MIN_SUPPORTED_CLIENT_VERSION`], `1.4.1`).
#[must_use]
pub fn is_client_version_below_baseline(version: &str) -> bool {
    compare_client_versions(version, MIN_SUPPORTED_CLIENT_VERSION) == Some(std::cmp::Ordering::Less)
}

fn validate_optional_client_version(field: &str, raw: &str) -> Result<String, crate::CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(crate::CoreError::Validation(format!(
            "{field} contains invalid version characters"
        )));
    }
    if parse_client_version(trimmed).is_none() {
        return Err(crate::CoreError::Validation(format!(
            "{field} must be a valid version such as 1.5.5"
        )));
    }
    let canonical = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    Ok(canonical.to_owned())
}

fn validate_optional_https_download_url(
    field: &str,
    raw: &str,
) -> Result<String, crate::CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 512 {
        return Err(crate::CoreError::Validation(format!(
            "{field} must be at most 512 characters"
        )));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| crate::CoreError::Validation(format!("invalid {field}: {e}")))?;
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let is_http = parsed.scheme().eq_ignore_ascii_case("http");
    if !is_https && !is_http {
        return Err(crate::CoreError::Validation(format!(
            "{field} must use https:// (or http:// for loopback)"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(crate::CoreError::Validation(format!(
            "{field} must not contain credentials"
        )));
    }
    let host = parsed.host().ok_or_else(|| {
        crate::CoreError::Validation(format!("{field} must include a valid host"))
    })?;
    let is_loopback = match host {
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(v4) => v4.is_loopback(),
        url::Host::Ipv6(v6) => v6.is_loopback(),
    };
    if !is_https && !is_loopback {
        return Err(crate::CoreError::Validation(format!(
            "{field} must use https:// for non-loopback hosts"
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

pub const DEFAULT_CLIENT_MIRROR_SYNC_MINUTES: u32 = 10;
pub const MIN_CLIENT_MIRROR_SYNC_MINUTES: u32 = 1;
pub const MAX_CLIENT_MIRROR_SYNC_MINUTES: u32 = 1440;

const fn default_client_mirror_sync_minutes() -> u32 {
    DEFAULT_CLIENT_MIRROR_SYNC_MINUTES
}

/// Live runtime status of the background RustDesk release mirror sync (`{mirror_base_url}/latest.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientMirrorSyncState {
    #[serde(default)]
    pub mirror_base_url: String,
    #[serde(default)]
    pub latest_version: Option<String>,
    #[serde(default)]
    pub asset_count: usize,
    #[serde(default)]
    pub last_synced_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Configurable client update distribution and minimum-version enforcement policy
/// persisted in `system_settings['client.update_policy']` and hot-reloaded into `RuntimeHub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUpdatePolicy {
    /// Enable signaling `SoftwareUpdate` notifications (for compatible clients).
    #[serde(default)]
    pub enabled: bool,
    /// Recommended RustDesk client version (e.g. `"1.5.5"`). Used directly when
    /// `auto_sync_target_version` is false, or as a cold-start fallback before the first mirror sync.
    #[serde(default)]
    pub target_version: String,
    /// Base HTTPS URL of the release mirror (e.g. `"https://downloads.example.com/rustdesk"`).
    #[serde(default)]
    pub mirror_base_url: String,
    /// Optional explicit override for the URL sent in `RendezvousMessage::SoftwareUpdate`.
    /// When empty, defaults to `{public_web_url}/downloads/{effective_target_version}` (or
    /// `{mirror_base_url}/{effective_target_version}` if `public_web_url` is unset).
    #[serde(default)]
    pub software_update_url: String,
    /// Optional manual minimum allowed RustDesk client version for native `PunchHoleRequest` callers.
    /// Older versions are rejected with a clear upgrade prompt pointing to `/downloads`.
    #[serde(default)]
    pub min_client_version: String,
    /// Automatically poll `{mirror_base_url}/latest.json` on a background schedule and keep the
    /// effective target version aligned with the mirror's published latest release.
    #[serde(default)]
    pub auto_sync_target_version: bool,
    /// Automatically align the enforced minimum client version to the effective target version
    /// (enables zero-touch forced upgrade prompts for official RustDesk 1.5.x clients).
    #[serde(default)]
    pub auto_align_min_client_version: bool,
    /// Polling interval in minutes when `auto_sync_target_version` is enabled (1..=1440, default 10).
    #[serde(default = "default_client_mirror_sync_minutes")]
    pub sync_interval_minutes: u32,
}

impl Default for ClientUpdatePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            target_version: String::new(),
            mirror_base_url: String::new(),
            software_update_url: String::new(),
            min_client_version: String::new(),
            auto_sync_target_version: false,
            auto_align_min_client_version: false,
            sync_interval_minutes: DEFAULT_CLIENT_MIRROR_SYNC_MINUTES,
        }
    }
}

impl ClientUpdatePolicy {
    /// Validates and canonicalizes all fields.
    pub fn validated(self) -> Result<Self, crate::CoreError> {
        let target_version =
            validate_optional_client_version("target_version", &self.target_version)?;
        let min_client_version =
            validate_optional_client_version("min_client_version", &self.min_client_version)?;
        let mirror_base_url = if self.mirror_base_url.trim().is_empty() {
            String::new()
        } else {
            validate_public_web_url(&self.mirror_base_url)?
        };
        let software_update_url =
            validate_optional_https_download_url("software_update_url", &self.software_update_url)?;
        let sync_interval_minutes = if self.sync_interval_minutes == 0 {
            DEFAULT_CLIENT_MIRROR_SYNC_MINUTES
        } else {
            self.sync_interval_minutes
        };
        if !(MIN_CLIENT_MIRROR_SYNC_MINUTES..=MAX_CLIENT_MIRROR_SYNC_MINUTES)
            .contains(&sync_interval_minutes)
        {
            return Err(crate::CoreError::Validation(format!(
                "sync_interval_minutes must be within {MIN_CLIENT_MIRROR_SYNC_MINUTES}..={MAX_CLIENT_MIRROR_SYNC_MINUTES}"
            )));
        }
        if self.auto_sync_target_version && mirror_base_url.is_empty() {
            return Err(crate::CoreError::Validation(
                "mirror_base_url is required when auto_sync_target_version is enabled".to_owned(),
            ));
        }
        if !self.auto_align_min_client_version
            && !target_version.is_empty()
            && !min_client_version.is_empty()
            && compare_client_versions(&min_client_version, &target_version)
                == Some(std::cmp::Ordering::Greater)
        {
            return Err(crate::CoreError::Validation(
                "min_client_version cannot be greater than target_version".to_owned(),
            ));
        }
        Ok(Self {
            enabled: self.enabled,
            target_version,
            mirror_base_url,
            software_update_url,
            min_client_version,
            auto_sync_target_version: self.auto_sync_target_version,
            auto_align_min_client_version: self.auto_align_min_client_version,
            sync_interval_minutes,
        })
    }

    /// Resolves the active target version, preferring the live mirror version when
    /// `auto_sync_target_version` is enabled and falling back to manual `target_version`.
    #[must_use]
    pub fn effective_target_version(&self, synced_mirror_version: Option<&str>) -> Option<String> {
        if self.auto_sync_target_version
            && let Some(synced) = synced_mirror_version
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            return Some(synced.to_owned());
        }
        let manual = self.target_version.trim();
        if !manual.is_empty() {
            return Some(manual.to_owned());
        }
        None
    }

    /// Resolves the active minimum enforced client version.
    /// When `auto_align_min_client_version` is enabled, automatically locks to
    /// `effective_target_version`; otherwise uses manual `min_client_version`.
    #[must_use]
    pub fn effective_min_client_version(
        &self,
        synced_mirror_version: Option<&str>,
    ) -> Option<String> {
        if self.auto_align_min_client_version {
            return self.effective_target_version(synced_mirror_version);
        }
        let manual = self.min_client_version.trim();
        if !manual.is_empty() {
            return Some(manual.to_owned());
        }
        None
    }

    /// Resolves the `SoftwareUpdate.url` pushed to outdated clients over `:21116`.
    #[must_use]
    pub fn effective_software_update_url(&self, public_web_url: Option<&str>) -> Option<String> {
        self.effective_software_update_url_with_mirror(public_web_url, None)
    }

    /// Resolves the `SoftwareUpdate.url` taking any live mirror-synced version into account.
    #[must_use]
    pub fn effective_software_update_url_with_mirror(
        &self,
        public_web_url: Option<&str>,
        synced_mirror_version: Option<&str>,
    ) -> Option<String> {
        let target = self.effective_target_version(synced_mirror_version)?;
        if !self.enabled {
            return None;
        }
        if !self.software_update_url.is_empty() {
            return Some(self.software_update_url.clone());
        }
        if let Some(web) = public_web_url.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(format!("{}/downloads/{target}", web.trim_end_matches('/')));
        }
        if !self.mirror_base_url.is_empty() {
            return Some(format!(
                "{}/{target}",
                self.mirror_base_url.trim_end_matches('/')
            ));
        }
        None
    }

    /// Resolves the human-friendly download URL referenced in upgrade-required error messages.
    #[must_use]
    pub fn effective_download_page_url(&self, public_web_url: Option<&str>) -> Option<String> {
        self.effective_download_page_url_with_mirror(public_web_url, None)
    }

    /// Resolves the human-friendly download URL taking any live mirror-synced version into account.
    #[must_use]
    pub fn effective_download_page_url_with_mirror(
        &self,
        public_web_url: Option<&str>,
        synced_mirror_version: Option<&str>,
    ) -> Option<String> {
        if let Some(web) = public_web_url.map(str::trim).filter(|s| !s.is_empty()) {
            let base = web.trim_end_matches('/');
            if let Some(target) = self.effective_target_version(synced_mirror_version) {
                return Some(format!("{base}/downloads/{target}"));
            }
            return Some(format!("{base}/downloads"));
        }
        if !self.software_update_url.is_empty() {
            return Some(self.software_update_url.clone());
        }
        if !self.mirror_base_url.is_empty() {
            return Some(self.mirror_base_url.clone());
        }
        None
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
    #[serde(default)]
    pub stun_mode: StunMode,
    #[serde(default)]
    pub stun_servers: Vec<String>,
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

#[cfg(test)]
mod stun_config_tests {
    use super::*;

    #[test]
    fn stun_mode_parses_all_variants_and_aliases() {
        assert_eq!("builtin".parse::<StunMode>().unwrap(), StunMode::Builtin);
        assert_eq!("ON".parse::<StunMode>().unwrap(), StunMode::Builtin);
        assert_eq!("disabled".parse::<StunMode>().unwrap(), StunMode::Disabled);
        assert_eq!("none".parse::<StunMode>().unwrap(), StunMode::Disabled);
        assert_eq!("off".parse::<StunMode>().unwrap(), StunMode::Disabled);
        assert_eq!("custom".parse::<StunMode>().unwrap(), StunMode::Custom);
        assert!("bogus".parse::<StunMode>().is_err());
    }

    #[test]
    fn ice_server_validation_and_redaction() {
        assert_eq!(
            validate_ice_server_url("stun://rd.example.com:21116").unwrap(),
            "stun:rd.example.com:21116"
        );
        assert_eq!(
            validate_ice_server_url("STUN:203.0.113.10:3478").unwrap(),
            "stun:203.0.113.10:3478"
        );
        assert_eq!(
            validate_ice_server_url("turn:alice:s3cr3t@turn.example.com:3478?transport=tcp")
                .unwrap(),
            "turn:alice:s3cr3t@turn.example.com:3478?transport=tcp"
        );
        assert_eq!(
            redact_ice_server_url("turn:alice:s3cr3t@turn.example.com:3478?transport=tcp"),
            "turn:turn.example.com:3478?transport=tcp"
        );
        // R4-P2-01: Query `@` must not bypass authority redaction; `#fragment` must be rejected
        // and error messages must never leak TURN credentials.
        assert_eq!(
            redact_ice_server_url("turn:alice:s3cr3t@turn.example.com:3478?tag=ops@corp"),
            "turn:turn.example.com:3478?tag=ops@corp"
        );
        let frag_err = validate_ice_server_url("turn:alice:s3cr3t@turn.example.com:3478#frag")
            .unwrap_err()
            .to_string();
        assert!(
            !frag_err.contains("s3cr3t"),
            "error leaked secret: {frag_err}"
        );
        let path_err = validate_ice_server_url("turn:alice:s3cr3t@turn.example.com:3478/badpath")
            .unwrap_err()
            .to_string();
        assert!(
            !path_err.contains("s3cr3t"),
            "error leaked secret: {path_err}"
        );
        assert!(validate_ice_server_url("https://example.com").is_err());
        assert!(validate_ice_server_url("stun:rd.example.com/badpath").is_err());
        assert!(validate_ice_server_url("stun:bad host:3478").is_err());
    }

    #[test]
    fn resolve_effective_ice_servers_covers_builtin_disabled_and_custom() {
        // Builtin with public host
        let builtin =
            resolve_effective_ice_servers(StunMode::Builtin, Some("rd.example.com"), 21116, &[])
                .unwrap();
        assert_eq!(builtin, vec!["stun:rd.example.com:21116"]);

        // Builtin with IPv6 host brackets correctly
        let builtin_v6 =
            resolve_effective_ice_servers(StunMode::Builtin, Some("2001:db8::1"), 21116, &[])
                .unwrap();
        assert_eq!(builtin_v6, vec!["stun:[2001:db8::1]:21116"]);

        // Builtin + optional custom TURN add-on
        let builtin_plus = resolve_effective_ice_servers(
            StunMode::Builtin,
            Some("rd.example.com"),
            21116,
            &["turn:u:p@turn.example.com:3478".to_owned()],
        )
        .unwrap();
        assert_eq!(
            builtin_plus,
            vec![
                "stun:rd.example.com:21116",
                "turn:u:p@turn.example.com:3478"
            ]
        );

        // Disabled returns empty even if custom list is populated
        let disabled = resolve_effective_ice_servers(
            StunMode::Disabled,
            Some("rd.example.com"),
            21116,
            &["stun:ignored.example.com:3478".to_owned()],
        )
        .unwrap();
        assert!(disabled.is_empty());

        // Custom requires at least one valid URL
        assert!(
            resolve_effective_ice_servers(StunMode::Custom, Some("rd.example.com"), 21116, &[])
                .is_err()
        );
        let custom = resolve_effective_ice_servers(
            StunMode::Custom,
            Some("rd.example.com"),
            21116,
            &["stun://custom.example.com:3478".to_owned()],
        )
        .unwrap();
        assert_eq!(custom, vec!["stun:custom.example.com:3478"]);
    }

    #[test]
    fn admin_session_policy_defaults_and_validation() {
        let def = AdminSessionPolicy::default();
        assert_eq!(def.idle_timeout_minutes, 480);
        assert_eq!(def.max_session_hours, 24);
        assert!(!def.persistent_cookie);
        assert!(def.validate().is_ok());
        assert_eq!(def.cookie_max_age_secs(3600), None);

        let persist = AdminSessionPolicy {
            idle_timeout_minutes: 60,
            max_session_hours: 12,
            persistent_cookie: true,
        };
        assert!(persist.validate().is_ok());
        assert_eq!(persist.cookie_max_age_secs(3600), Some(3600));

        // Idle timeout cannot exceed max session lifetime
        assert!(
            AdminSessionPolicy {
                idle_timeout_minutes: 180,
                max_session_hours: 2,
                persistent_cookie: false,
            }
            .validate()
            .is_err()
        );
        // Out of range bounds rejected
        assert!(
            AdminSessionPolicy {
                idle_timeout_minutes: 5,
                max_session_hours: 24,
                persistent_cookie: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            AdminSessionPolicy {
                idle_timeout_minutes: 60,
                max_session_hours: 0,
                persistent_cookie: false,
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn client_update_policy_version_compare_and_validation() {
        assert_eq!(parse_client_version("1.5.5"), Some((1, 5, 5)));
        assert_eq!(parse_client_version("v1.4.6-0"), Some((1, 4, 6)));
        assert_eq!(parse_client_version("1.4"), Some((1, 4, 0)));
        assert_eq!(parse_client_version("invalid"), None);
        assert_eq!(
            compare_client_versions("1.4.6", "1.5.5"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_client_versions("1.5.5", "v1.5.5-0"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            compare_client_versions("1.10.0", "1.5.5"),
            Some(std::cmp::Ordering::Greater)
        );

        let def = ClientUpdatePolicy::default();
        assert!(!def.enabled);
        assert!(!def.auto_sync_target_version);
        assert!(!def.auto_align_min_client_version);
        assert!(def.mirror_base_url.is_empty());
        assert!(def.target_version.is_empty());
        assert!(def.min_client_version.is_empty());

        let valid = ClientUpdatePolicy {
            enabled: true,
            target_version: "v1.5.5".to_owned(),
            mirror_base_url: "https://downloads.example.com/rustdesk/".to_owned(),
            software_update_url: String::new(),
            min_client_version: "1.4.0".to_owned(),
            ..ClientUpdatePolicy::default()
        }
        .validated()
        .unwrap();
        assert_eq!(valid.target_version, "1.5.5");
        assert_eq!(
            valid.mirror_base_url,
            "https://downloads.example.com/rustdesk"
        );
        assert_eq!(
            valid.effective_software_update_url(Some("https://rd.example.com")),
            Some("https://rd.example.com/downloads/1.5.5".to_owned())
        );

        // Auto-sync + auto-align tracks synced mirror version for both target and min version
        let auto = ClientUpdatePolicy {
            enabled: true,
            target_version: "1.5.5".to_owned(),
            mirror_base_url: "https://downloads.example.com/rustdesk".to_owned(),
            software_update_url: String::new(),
            min_client_version: String::new(),
            auto_sync_target_version: true,
            auto_align_min_client_version: true,
            sync_interval_minutes: 15,
        }
        .validated()
        .unwrap();
        assert_eq!(
            auto.effective_target_version(None).as_deref(),
            Some("1.5.5")
        );
        assert_eq!(
            auto.effective_target_version(Some("1.5.6")).as_deref(),
            Some("1.5.6")
        );
        assert_eq!(
            auto.effective_min_client_version(Some("1.5.6")).as_deref(),
            Some("1.5.6")
        );
        assert_eq!(
            auto.effective_download_page_url_with_mirror(
                Some("https://rd.example.com"),
                Some("1.5.6")
            )
            .as_deref(),
            Some("https://rd.example.com/downloads/1.5.6")
        );

        // Auto-sync requires mirror_base_url
        assert!(
            ClientUpdatePolicy {
                auto_sync_target_version: true,
                ..ClientUpdatePolicy::default()
            }
            .validated()
            .is_err()
        );

        // min_client_version > target_version must be rejected
        assert!(
            ClientUpdatePolicy {
                enabled: true,
                target_version: "1.4.6".to_owned(),
                mirror_base_url: "https://downloads.example.com/rustdesk".to_owned(),
                software_update_url: String::new(),
                min_client_version: "1.5.0".to_owned(),
                ..ClientUpdatePolicy::default()
            }
            .validated()
            .is_err()
        );

        // Non-HTTPS external mirror rejected
        assert!(
            ClientUpdatePolicy {
                enabled: true,
                target_version: "1.5.5".to_owned(),
                mirror_base_url: "http://downloads.example.com/rustdesk".to_owned(),
                software_update_url: String::new(),
                min_client_version: String::new(),
                ..ClientUpdatePolicy::default()
            }
            .validated()
            .is_err()
        );
    }
}
