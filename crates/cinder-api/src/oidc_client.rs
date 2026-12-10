use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cinder_core::{
    IdTokenError, IdTokenValidationParams, JwkSet, OidcDiscoveryDocument, VerifiedIdTokenClaims,
    is_forbidden_oidc_ip, is_private_host_allowlisted, validate_oidc_https_url, verify_id_token,
};
use dashmap::DashMap;
use http::{Method, StatusCode};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::Deserialize;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use url::Url;

pub const OIDC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const OIDC_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const OIDC_MAX_HEADER_BYTES: usize = 64 * 1024;
pub const OIDC_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const OIDC_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(300);
pub const OIDC_JWKS_CACHE_TTL: Duration = Duration::from_secs(900);
pub const OIDC_JWKS_FORCE_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct OidcTokenResponse {
    pub id_token: String,
    pub access_token: Option<String>,
    pub token_type: Option<String>,
}

#[derive(Debug, Error)]
pub enum OidcTransportError {
    #[error("invalid OIDC URL: {0}")]
    InvalidUrl(String),
    #[error("OIDC target blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
    #[error("OIDC HTTP redirect rejected ({0})")]
    RedirectRejected(u16),
    #[error("OIDC response exceeded size limit ({0} bytes)")]
    ResponseTooLarge(usize),
    #[error("OIDC request timed out")]
    Timeout,
    #[error("OIDC upstream HTTP status {status}: {message}")]
    UpstreamStatus { status: u16, message: String },
    #[error("OIDC network/TLS error: {0}")]
    Network(String),
    #[error("OIDC JSON parse error: {0}")]
    InvalidJson(String),
}

#[derive(Debug, Error)]
pub enum OidcClientError {
    #[error("{0}")]
    Transport(#[from] OidcTransportError),
    #[error("OIDC discovery issuer mismatch: expected '{expected}', got '{actual}'")]
    IssuerMismatch { expected: String, actual: String },
    #[error("OIDC discovery contains invalid endpoint URL: {0}")]
    InvalidDiscoveryEndpoint(String),
    #[error("OIDC ID token verification failed: {0}")]
    IdToken(#[from] IdTokenError),
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait OidcTransport: Send + Sync + std::fmt::Debug {
    fn fetch_discovery<'a>(
        &'a self,
        issuer_url: &'a str,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>>;

    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
    ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>>;

    fn exchange_code<'a>(
        &'a self,
        token_endpoint: &'a str,
        form_params: &'a [(String, String)],
        basic_auth: Option<(&'a str, &'a str)>,
    ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>>;
}

/// Builds an RFC 6749 §2.3.1 `Authorization: Basic ...` header value for OIDC `client_secret_basic`,
/// percent-encoding `client_id` and `client_secret` via `application/x-www-form-urlencoded` before
/// Base64 encoding.
pub(crate) fn build_oidc_basic_auth_header(client_id: &str, client_secret: &str) -> String {
    let enc_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let enc_secret: String =
        url::form_urlencoded::byte_serialize(client_secret.as_bytes()).collect();
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{enc_id}:{enc_secret}"))
    )
}

/// Formats an HTTP/1.1 request head with optional `Authorization` header and form body metadata.
pub(crate) fn build_http1_request_wire(
    method: &Method,
    path_and_query: &str,
    host_header: &str,
    authorization_header: Option<&str>,
    body_len: usize,
) -> String {
    let mut req_wire = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: cinderdesk-oidc/0.5\r\nConnection: close\r\n",
        method.as_str(),
        path_and_query,
        host_header
    );
    if let Some(auth) = authorization_header {
        req_wire.push_str("Authorization: ");
        req_wire.push_str(auth);
        req_wire.push_str("\r\n");
    }
    if body_len > 0 {
        req_wire.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        req_wire.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    req_wire.push_str("\r\n");
    req_wire
}

#[derive(Debug)]
pub struct SecureHttpOidcTransport {
    allow_private_hosts: Vec<String>,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    total_timeout: Duration,
    max_body_bytes: usize,
}

impl SecureHttpOidcTransport {
    pub fn new(allow_private_hosts: Vec<String>) -> Result<Self, OidcTransportError> {
        let root_store = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| OidcTransportError::Network(format!("TLS config init failed: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Self {
            allow_private_hosts,
            tls_config: Arc::new(tls_config),
            connect_timeout: OIDC_CONNECT_TIMEOUT,
            total_timeout: OIDC_TOTAL_TIMEOUT,
            max_body_bytes: OIDC_MAX_RESPONSE_BYTES,
        })
    }

    pub fn validate_resolved_addrs(
        host: &str,
        addrs: &[SocketAddr],
        allow_private_hosts: &[String],
    ) -> Result<SocketAddr, OidcTransportError> {
        if addrs.is_empty() {
            return Err(OidcTransportError::Network(format!(
                "DNS lookup returned no addresses for '{host}'"
            )));
        }
        let allowlisted = is_private_host_allowlisted(host, allow_private_hosts);
        if !allowlisted {
            for addr in addrs {
                if is_forbidden_oidc_ip(addr.ip()) {
                    return Err(OidcTransportError::SsrfBlocked(format!(
                        "host '{host}' resolved to forbidden address {}",
                        addr.ip()
                    )));
                }
            }
        }
        Ok(addrs[0])
    }

    async fn resolve_and_validate_all(
        &self,
        url: &Url,
    ) -> Result<(String, Vec<SocketAddr>), OidcTransportError> {
        let host = url
            .host_str()
            .ok_or_else(|| OidcTransportError::InvalidUrl("URL missing host".to_owned()))?
            .to_owned();
        let port = url.port_or_known_default().unwrap_or(443);

        // Literal IP check prior to DNS lookup as well.
        if let Ok(ip) = host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
        {
            let addr = SocketAddr::new(ip, port);
            let _ = Self::validate_resolved_addrs(&host, &[addr], &self.allow_private_hosts)?;
            return Ok((host, vec![addr]));
        }

        let resolved: Vec<SocketAddr> = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| OidcTransportError::Timeout)?
        .map_err(|e| OidcTransportError::Network(format!("DNS lookup failed for '{host}': {e}")))?
        .collect();

        let _ = Self::validate_resolved_addrs(&host, &resolved, &self.allow_private_hosts)?;
        Ok((host, resolved))
    }

    pub async fn fetch_https_bytes(&self, url: &str) -> Result<Vec<u8>, OidcTransportError> {
        self.execute_https_request(Method::GET, url, None, None)
            .await
    }

    async fn execute_https_request(
        &self,
        method: Method,
        raw_url: &str,
        form_body: Option<String>,
        authorization_header: Option<String>,
    ) -> Result<Vec<u8>, OidcTransportError> {
        let parsed = validate_oidc_https_url(raw_url, "oidc_url")
            .map_err(|e| OidcTransportError::InvalidUrl(e.to_string()))?;

        let fut = async move {
            let (host, addrs) = self.resolve_and_validate_all(&parsed).await?;

            // Connect directly to validated SocketAddrs in order (multi-address DNS fallback)
            // while still preventing DNS rebinding.
            let mut tcp_opt = None;
            let mut last_err = None;
            for addr in addrs {
                match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        tcp_opt = Some(stream);
                        break;
                    }
                    Ok(Err(e)) => {
                        last_err = Some(OidcTransportError::Network(format!(
                            "TCP connect to {addr} failed: {e}"
                        )));
                    }
                    Err(_) => {
                        last_err = Some(OidcTransportError::Timeout);
                    }
                }
            }
            let tcp = match tcp_opt {
                Some(s) => s,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        OidcTransportError::Network("TCP connect failed".to_owned())
                    }));
                }
            };

            let sni_host = host.trim_matches(|c| c == '[' || c == ']').to_owned();
            let server_name = ServerName::try_from(sni_host).map_err(|e| {
                OidcTransportError::InvalidUrl(format!("invalid TLS server name: {e}"))
            })?;

            let mut tls = tokio::time::timeout(
                self.connect_timeout,
                AsyncRustlsStream::connect(tcp, server_name, Arc::clone(&self.tls_config)),
            )
            .await
            .map_err(|_| OidcTransportError::Timeout)?
            .map_err(|e| OidcTransportError::Network(format!("TLS handshake failed: {e}")))?;

            let path_and_query = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_owned(),
            };
            let host_header = match parsed.port() {
                Some(p) if p != 443 => format!("{host}:{p}"),
                _ => host.clone(),
            };

            let body_bytes = form_body.as_deref().unwrap_or("").as_bytes();
            let req_wire = build_http1_request_wire(
                &method,
                &path_and_query,
                &host_header,
                authorization_header.as_deref(),
                body_bytes.len(),
            );

            tls.write_all(req_wire.as_bytes()).await.map_err(|e| {
                OidcTransportError::Network(format!("HTTP write header failed: {e}"))
            })?;
            if !body_bytes.is_empty() {
                tls.write_all(body_bytes).await.map_err(|e| {
                    OidcTransportError::Network(format!("HTTP write body failed: {e}"))
                })?;
            }
            tls.flush()
                .await
                .map_err(|e| OidcTransportError::Network(format!("HTTP flush failed: {e}")))?;

            read_http1_response(&mut tls, self.max_body_bytes).await
        };

        tokio::time::timeout(self.total_timeout, fut)
            .await
            .map_err(|_| OidcTransportError::Timeout)?
    }
}

pub(crate) async fn read_http1_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<Vec<u8>, OidcTransportError> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // 1. Read until end of HTTP/1.1 header block (`\r\n\r\n`), strictly bounded by OIDC_MAX_HEADER_BYTES.
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= OIDC_MAX_HEADER_BYTES {
            return Err(OidcTransportError::ResponseTooLarge(OIDC_MAX_HEADER_BYTES));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| OidcTransportError::Network(format!("HTTP read header failed: {e}")))?;
        if n == 0 {
            return Err(OidcTransportError::Network(
                "unexpected EOF while reading HTTP response headers".to_owned(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let (status_code, content_length, is_chunked) = {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&raw[..header_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            Ok(httparse::Status::Partial) => {
                return Err(OidcTransportError::Network(
                    "incomplete HTTP response headers".to_owned(),
                ));
            }
            Err(e) => {
                return Err(OidcTransportError::Network(format!(
                    "malformed HTTP response headers: {e}"
                )));
            }
        }
        let code = resp.code.ok_or_else(|| {
            OidcTransportError::Network("HTTP response missing status code".to_owned())
        })?;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for h in resp.headers.iter() {
            if h.name.eq_ignore_ascii_case("content-length") {
                let val = std::str::from_utf8(h.value)
                    .map_err(|_| {
                        OidcTransportError::Network("invalid Content-Length header".to_owned())
                    })?
                    .trim();
                let parsed = val.parse::<usize>().map_err(|_| {
                    OidcTransportError::Network("non-numeric Content-Length header".to_owned())
                })?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(OidcTransportError::Network(
                        "conflicting Content-Length headers".to_owned(),
                    ));
                }
                content_length = Some(parsed);
            } else if h.name.eq_ignore_ascii_case("transfer-encoding")
                && let Ok(val) = std::str::from_utf8(h.value)
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
        (code, content_length, is_chunked)
    };

    let status = StatusCode::from_u16(status_code)
        .map_err(|_| OidcTransportError::Network(format!("invalid HTTP status {status_code}")))?;
    if status.is_redirection() {
        return Err(OidcTransportError::RedirectRejected(status.as_u16()));
    }

    let initial_body = &raw[header_end..];
    let body =
        if is_chunked {
            read_chunked_body(stream, initial_body, max_body_bytes).await?
        } else if let Some(expected_len) = content_length {
            if expected_len > max_body_bytes {
                return Err(OidcTransportError::ResponseTooLarge(max_body_bytes));
            }
            let mut out = Vec::with_capacity(expected_len.min(max_body_bytes));
            let take = initial_body.len().min(expected_len);
            out.extend_from_slice(&initial_body[..take]);
            while out.len() < expected_len {
                let remaining = expected_len - out.len();
                let to_read = remaining.min(tmp.len());
                let n = stream.read(&mut tmp[..to_read]).await.map_err(|e| {
                    OidcTransportError::Network(format!("HTTP read body failed: {e}"))
                })?;
                if n == 0 {
                    return Err(OidcTransportError::Network(
                        "unexpected EOF before Content-Length satisfied".to_owned(),
                    ));
                }
                out.extend_from_slice(&tmp[..n]);
            }
            out
        } else {
            if initial_body.len() > max_body_bytes {
                return Err(OidcTransportError::ResponseTooLarge(max_body_bytes));
            }
            let mut out = initial_body.to_vec();
            loop {
                let n = stream.read(&mut tmp).await.map_err(|e| {
                    OidcTransportError::Network(format!("HTTP read body failed: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_body_bytes {
                    return Err(OidcTransportError::ResponseTooLarge(max_body_bytes));
                }
                out.extend_from_slice(&tmp[..n]);
            }
            out
        };

    if !status.is_success() {
        let preview = String::from_utf8_lossy(&body);
        let truncated: String = preview.chars().take(240).collect();
        return Err(OidcTransportError::UpstreamStatus {
            status: status.as_u16(),
            message: truncated,
        });
    }

    Ok(body)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    stream: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, OidcTransportError> {
    let mut buf = initial.to_vec();
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        // Ensure we have the chunk-size line terminated by `\r\n`.
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 8192 {
                return Err(OidcTransportError::Network(
                    "chunk header line too long".to_owned(),
                ));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| OidcTransportError::Network(format!("chunk read failed: {e}")))?;
            if n == 0 {
                return Err(OidcTransportError::Network(
                    "unexpected EOF reading chunk header".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| OidcTransportError::Network("invalid UTF-8 in chunk size".to_owned()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| OidcTransportError::Network("invalid hex chunk size".to_owned()))?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(OidcTransportError::ResponseTooLarge(max_body_bytes));
        }

        // Read `chunk_size + 2` (chunk data + trailing `\r\n`).
        let needed = chunk_size
            .checked_add(2)
            .ok_or(OidcTransportError::ResponseTooLarge(max_body_bytes))?;
        while buf.len() < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| OidcTransportError::Network(format!("chunk data read failed: {e}")))?;
            if n == 0 {
                return Err(OidcTransportError::Network(
                    "unexpected EOF reading chunk data".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(OidcTransportError::Network(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }

    Ok(out)
}

#[derive(Debug, Deserialize)]
struct RawTokenResponse {
    id_token: Option<String>,
    access_token: Option<String>,
    token_type: Option<String>,
}

impl OidcTransport for SecureHttpOidcTransport {
    fn fetch_discovery<'a>(
        &'a self,
        issuer_url: &'a str,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
        Box::pin(async move {
            let discovery_url = format!(
                "{}/.well-known/openid-configuration",
                issuer_url.trim_end_matches('/')
            );
            let bytes = self
                .execute_https_request(Method::GET, &discovery_url, None, None)
                .await?;
            serde_json::from_slice(&bytes)
                .map_err(|e| OidcTransportError::InvalidJson(format!("discovery JSON: {e}")))
        })
    }

    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
    ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
        Box::pin(async move {
            let bytes = self
                .execute_https_request(Method::GET, jwks_uri, None, None)
                .await?;
            serde_json::from_slice(&bytes)
                .map_err(|e| OidcTransportError::InvalidJson(format!("JWKS JSON: {e}")))
        })
    }

    fn exchange_code<'a>(
        &'a self,
        token_endpoint: &'a str,
        form_params: &'a [(String, String)],
        basic_auth: Option<(&'a str, &'a str)>,
    ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
        let body = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in form_params {
                serializer.append_pair(k, v);
            }
            serializer.finish()
        };
        let auth_header = basic_auth.map(|(cid, secret)| build_oidc_basic_auth_header(cid, secret));
        Box::pin(async move {
            let bytes = self
                .execute_https_request(Method::POST, token_endpoint, Some(body), auth_header)
                .await?;
            let raw: RawTokenResponse = serde_json::from_slice(&bytes)
                .map_err(|e| OidcTransportError::InvalidJson(format!("token JSON: {e}")))?;
            let id_token = raw.id_token.ok_or_else(|| {
                OidcTransportError::InvalidJson("token response missing id_token".to_owned())
            })?;
            Ok(OidcTokenResponse {
                id_token,
                access_token: raw.access_token,
                token_type: raw.token_type,
            })
        })
    }
}

#[derive(Debug, Clone)]
struct CachedDiscovery {
    doc: OidcDiscoveryDocument,
    fetched_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
}

#[derive(Debug)]
pub struct OidcClient {
    transport: Arc<dyn OidcTransport>,
    discovery_cache: DashMap<String, CachedDiscovery>,
    discovery_locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    discovery_last_failure: DashMap<String, (Instant, String)>,
    jwks_cache: DashMap<String, CachedJwks>,
    /// Per-`jwks_uri` singleflight mutexes coalescing concurrent JWKS fetches (F15).
    jwks_locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// Per-`jwks_uri` last forced refresh timestamp (updated on BOTH success and failure, F15).
    jwks_last_forced_at: DashMap<String, Instant>,
    /// Per-`jwks_uri` recent upstream failure timestamp & message so cold-start or TTL-expired
    /// fetches share upstream errors and suppress retry storms during cooldown (R06).
    jwks_last_failure: DashMap<String, (Instant, String)>,
    discovery_ttl: Duration,
    jwks_ttl: Duration,
    jwks_force_refresh_cooldown: Duration,
}

#[derive(Debug)]
struct UnavailableOidcTransport(String);

impl OidcTransport for UnavailableOidcTransport {
    fn fetch_discovery<'a>(
        &'a self,
        _issuer_url: &'a str,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
        let msg = self.0.clone();
        Box::pin(async move { Err(OidcTransportError::Network(msg)) })
    }

    fn fetch_jwks<'a>(
        &'a self,
        _jwks_uri: &'a str,
    ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
        let msg = self.0.clone();
        Box::pin(async move { Err(OidcTransportError::Network(msg)) })
    }

    fn exchange_code<'a>(
        &'a self,
        _token_endpoint: &'a str,
        _form_params: &'a [(String, String)],
        _basic_auth: Option<(&'a str, &'a str)>,
    ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
        let msg = self.0.clone();
        Box::pin(async move { Err(OidcTransportError::Network(msg)) })
    }
}

impl OidcClient {
    pub fn new_default(allow_private_hosts: Vec<String>) -> Result<Self, OidcTransportError> {
        let transport = SecureHttpOidcTransport::new(allow_private_hosts)?;
        Ok(Self::with_transport(Arc::new(transport)))
    }

    #[must_use]
    pub fn new_default_or_unavailable(allow_private_hosts: Vec<String>) -> Self {
        match Self::new_default(allow_private_hosts) {
            Ok(client) => client,
            Err(err) => Self::with_transport(Arc::new(UnavailableOidcTransport(err.to_string()))),
        }
    }

    #[must_use]
    pub fn with_transport(transport: Arc<dyn OidcTransport>) -> Self {
        Self {
            transport,
            discovery_cache: DashMap::new(),
            discovery_locks: DashMap::new(),
            discovery_last_failure: DashMap::new(),
            jwks_cache: DashMap::new(),
            jwks_locks: DashMap::new(),
            jwks_last_forced_at: DashMap::new(),
            jwks_last_failure: DashMap::new(),
            discovery_ttl: OIDC_DISCOVERY_CACHE_TTL,
            jwks_ttl: OIDC_JWKS_CACHE_TTL,
            jwks_force_refresh_cooldown: OIDC_JWKS_FORCE_REFRESH_COOLDOWN,
        }
    }

    #[must_use]
    pub fn with_jwks_cooldown(mut self, cooldown: Duration) -> Self {
        self.jwks_force_refresh_cooldown = cooldown;
        self
    }

    #[must_use]
    pub fn with_jwks_ttl(mut self, ttl: Duration) -> Self {
        self.jwks_ttl = ttl;
        self
    }

    fn validate_discovery_document(
        expected_issuer: &str,
        doc: &OidcDiscoveryDocument,
    ) -> Result<(), OidcClientError> {
        if doc.issuer != expected_issuer {
            return Err(OidcClientError::IssuerMismatch {
                expected: expected_issuer.to_owned(),
                actual: doc.issuer.clone(),
            });
        }
        validate_oidc_https_url(&doc.authorization_endpoint, "authorization_endpoint")
            .map_err(|e| OidcClientError::InvalidDiscoveryEndpoint(e.to_string()))?;
        validate_oidc_https_url(&doc.token_endpoint, "token_endpoint")
            .map_err(|e| OidcClientError::InvalidDiscoveryEndpoint(e.to_string()))?;
        validate_oidc_https_url(&doc.jwks_uri, "jwks_uri")
            .map_err(|e| OidcClientError::InvalidDiscoveryEndpoint(e.to_string()))?;
        Ok(())
    }

    pub async fn fetch_fresh_discovery(
        &self,
        issuer_url: &str,
    ) -> Result<OidcDiscoveryDocument, OidcClientError> {
        validate_oidc_https_url(issuer_url, "issuer_url")
            .map_err(|e| OidcTransportError::InvalidUrl(e.to_string()))?;
        let doc = self.transport.fetch_discovery(issuer_url).await?;
        Self::validate_discovery_document(issuer_url, &doc)?;
        self.discovery_cache.insert(
            issuer_url.to_owned(),
            CachedDiscovery {
                doc: doc.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(doc)
    }

    fn try_recent_discovery_failure(&self, issuer_url: &str) -> Option<OidcClientError> {
        let now = Instant::now();
        let entry = self.discovery_last_failure.get(issuer_url)?;
        let (failed_at, ref msg) = *entry;
        if now.saturating_duration_since(failed_at) < self.jwks_force_refresh_cooldown {
            return Some(OidcClientError::Transport(OidcTransportError::Network(
                msg.clone(),
            )));
        }
        None
    }

    pub async fn get_discovery(
        &self,
        issuer_url: &str,
    ) -> Result<OidcDiscoveryDocument, OidcClientError> {
        if let Some(entry) = self.discovery_cache.get(issuer_url)
            && entry.fetched_at.elapsed() < self.discovery_ttl
        {
            return Ok(entry.doc.clone());
        }
        if let Some(err) = self.try_recent_discovery_failure(issuer_url) {
            return Err(err);
        }
        // Singleflight + negative failure cooldown matching `get_jwks`.
        let lock = self
            .discovery_locks
            .entry(issuer_url.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;
        if let Some(entry) = self.discovery_cache.get(issuer_url)
            && entry.fetched_at.elapsed() < self.discovery_ttl
        {
            return Ok(entry.doc.clone());
        }
        if let Some(err) = self.try_recent_discovery_failure(issuer_url) {
            return Err(err);
        }
        match self.fetch_fresh_discovery(issuer_url).await {
            Ok(doc) => {
                self.discovery_last_failure.remove(issuer_url);
                Ok(doc)
            }
            Err(err) => {
                self.discovery_last_failure
                    .insert(issuer_url.to_owned(), (Instant::now(), err.to_string()));
                Err(err)
            }
        }
    }

    fn try_cached_jwks(&self, jwks_uri: &str, force_refresh: bool) -> Option<JwkSet> {
        let now = Instant::now();
        let entry = self.jwks_cache.get(jwks_uri)?;
        if !force_refresh {
            if entry.fetched_at.elapsed() < self.jwks_ttl {
                return Some(entry.jwks.clone());
            }
            return None;
        }
        if let Some(last_forced) = self.jwks_last_forced_at.get(jwks_uri)
            && now.saturating_duration_since(*last_forced) < self.jwks_force_refresh_cooldown
        {
            return Some(entry.jwks.clone());
        }
        None
    }

    fn try_recent_jwks_failure(&self, jwks_uri: &str) -> Option<OidcClientError> {
        let now = Instant::now();
        let entry = self.jwks_last_failure.get(jwks_uri)?;
        let (failed_at, ref msg) = *entry;
        if now.saturating_duration_since(failed_at) < self.jwks_force_refresh_cooldown {
            return Some(OidcClientError::Transport(OidcTransportError::Network(
                msg.clone(),
            )));
        }
        None
    }

    async fn get_jwks(
        &self,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<JwkSet, OidcClientError> {
        if let Some(jwks) = self.try_cached_jwks(jwks_uri, force_refresh) {
            return Ok(jwks);
        }
        if let Some(err) = self.try_recent_jwks_failure(jwks_uri) {
            return Err(err);
        }

        // F15 + R06: Per-jwks_uri singleflight lock coalesces concurrent fetches and shares
        // both fresh JWKS results and bounded failure cooldowns across queued waiters.
        let lock = self
            .jwks_locks
            .entry(jwks_uri.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        // Re-check cache, forced-refresh cooldown, and failure cooldown after acquiring lock!
        if let Some(jwks) = self.try_cached_jwks(jwks_uri, force_refresh) {
            return Ok(jwks);
        }
        if let Some(err) = self.try_recent_jwks_failure(jwks_uri) {
            return Err(err);
        }

        match self.transport.fetch_jwks(jwks_uri).await {
            Ok(jwks) => {
                let fetched_at = Instant::now();
                self.jwks_last_failure.remove(jwks_uri);
                self.jwks_cache.insert(
                    jwks_uri.to_owned(),
                    CachedJwks {
                        jwks: jwks.clone(),
                        fetched_at,
                    },
                );
                if force_refresh {
                    self.jwks_last_forced_at
                        .insert(jwks_uri.to_owned(), fetched_at);
                }
                Ok(jwks)
            }
            Err(err) => {
                let failed_at = Instant::now();
                // R06: Record failure cooldown for ALL fetch modes (cold-start, TTL-expired, and
                // forced refresh) so queued/subsequent logins share the failure without storming
                // an unavailable upstream while keeping prior cached JWKS intact for F15.
                self.jwks_last_failure
                    .insert(jwks_uri.to_owned(), (failed_at, err.to_string()));
                if force_refresh {
                    self.jwks_last_forced_at
                        .insert(jwks_uri.to_owned(), failed_at);
                }
                Err(OidcClientError::from(err))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_and_verify_id_token(
        &self,
        discovery: &OidcDiscoveryDocument,
        client_id: &str,
        client_secret: Option<&str>,
        redirect_uri: &str,
        code: &str,
        pkce_verifier: &str,
        expected_issuer: &str,
        expected_nonce: &str,
        now_unix: i64,
    ) -> Result<VerifiedIdTokenClaims, OidcClientError> {
        self.exchange_and_verify_id_token_with_auth_method(
            discovery,
            client_id,
            client_secret,
            None,
            redirect_uri,
            code,
            pkce_verifier,
            expected_issuer,
            expected_nonce,
            now_unix,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_and_verify_id_token_with_auth_method(
        &self,
        discovery: &OidcDiscoveryDocument,
        client_id: &str,
        client_secret: Option<&str>,
        configured_auth_method: Option<&str>,
        redirect_uri: &str,
        code: &str,
        pkce_verifier: &str,
        expected_issuer: &str,
        expected_nonce: &str,
        now_unix: i64,
    ) -> Result<VerifiedIdTokenClaims, OidcClientError> {
        let mut params = vec![
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("code".to_owned(), code.to_owned()),
            ("redirect_uri".to_owned(), redirect_uri.to_owned()),
            ("code_verifier".to_owned(), pkce_verifier.to_owned()),
        ];

        // F09 + R05: Honor per-provider registered `token_endpoint_auth_method` when configured,
        // validating it against the IdP's Discovery `token_endpoint_auth_methods_supported`.
        // When unconfigured (`None` / `"auto"`), preserve backward-compatible auto-negotiation.
        let methods = discovery
            .token_endpoint_auth_methods_supported
            .as_deref()
            .filter(|m| !m.is_empty());
        let idp_supports = |method: &str| methods.is_none_or(|m| m.iter().any(|x| x == method));
        let secret_opt = client_secret.filter(|s| !s.is_empty());
        let chosen_method = configured_auth_method
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"));

        let basic_auth = match chosen_method {
            Some("client_secret_basic") => {
                let Some(secret) = secret_opt else {
                    return Err(OidcClientError::InvalidDiscoveryEndpoint(
                        "OIDC provider configured for client_secret_basic requires a client_secret"
                            .to_owned(),
                    ));
                };
                if !idp_supports("client_secret_basic") {
                    return Err(OidcClientError::InvalidDiscoveryEndpoint(
                        "OIDC provider token endpoint does not support configured client_secret_basic"
                            .to_owned(),
                    ));
                }
                Some((client_id, secret))
            }
            Some("client_secret_post") => {
                let Some(secret) = secret_opt else {
                    return Err(OidcClientError::InvalidDiscoveryEndpoint(
                        "OIDC provider configured for client_secret_post requires a client_secret"
                            .to_owned(),
                    ));
                };
                if !idp_supports("client_secret_post") {
                    return Err(OidcClientError::InvalidDiscoveryEndpoint(
                        "OIDC provider token endpoint does not support configured client_secret_post"
                            .to_owned(),
                    ));
                }
                params.push(("client_id".to_owned(), client_id.to_owned()));
                params.push(("client_secret".to_owned(), secret.to_owned()));
                None
            }
            Some("none") => {
                if !idp_supports("none") {
                    return Err(OidcClientError::InvalidDiscoveryEndpoint(
                        "OIDC provider token endpoint does not support configured 'none' auth method"
                            .to_owned(),
                    ));
                }
                params.push(("client_id".to_owned(), client_id.to_owned()));
                None
            }
            Some(other) => {
                return Err(OidcClientError::InvalidDiscoveryEndpoint(format!(
                    "unsupported configured OIDC token_endpoint_auth_method '{other}'"
                )));
            }
            None => match secret_opt {
                Some(secret) => {
                    let use_basic = idp_supports("client_secret_basic");
                    let use_post = !use_basic
                        && methods.is_some_and(|m| m.iter().any(|x| x == "client_secret_post"));
                    if use_basic {
                        Some((client_id, secret))
                    } else if use_post {
                        params.push(("client_id".to_owned(), client_id.to_owned()));
                        params.push(("client_secret".to_owned(), secret.to_owned()));
                        None
                    } else {
                        return Err(OidcClientError::InvalidDiscoveryEndpoint(
                            "OIDC provider token endpoint does not support client_secret_basic or client_secret_post"
                                .to_owned(),
                        ));
                    }
                }
                None => {
                    // Public PKCE client: send client_id in form body, no secret, no Basic header.
                    params.push(("client_id".to_owned(), client_id.to_owned()));
                    None
                }
            },
        };

        let token_resp = self
            .transport
            .exchange_code(&discovery.token_endpoint, &params, basic_auth)
            .await?;

        let validation = IdTokenValidationParams {
            expected_issuer,
            expected_client_id: client_id,
            expected_nonce,
            now_unix_secs: now_unix,
        };
        let jwks = self.get_jwks(&discovery.jwks_uri, false).await?;
        match verify_id_token(&token_resp.id_token, &jwks, &validation) {
            Ok(claims) => Ok(claims),
            Err(IdTokenError::UnknownKid(_)) => {
                // Cooldown-protected single forced JWKS refresh on unknown kid (key rotation).
                let refreshed = self.get_jwks(&discovery.jwks_uri, true).await?;
                verify_id_token(&token_resp.id_token, &refreshed, &validation)
                    .map_err(OidcClientError::from)
            }
            Err(e) => Err(OidcClientError::from(e)),
        }
    }
}

/// Pure-Rust async TLS stream adapter over `tokio::net::TcpStream` + `rustls::ClientConnection`.
struct AsyncRustlsStream {
    io: TcpStream,
    conn: ClientConnection,
    sent_close_notify: bool,
}

struct SyncReadAdapter<'a, 'b> {
    io: &'a mut TcpStream,
    cx: &'a mut Context<'b>,
}

impl Read for SyncReadAdapter<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
}

struct SyncWriteAdapter<'a, 'b> {
    io: &'a mut TcpStream,
    cx: &'a mut Context<'b>,
}

impl Write for SyncWriteAdapter<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(Ok(n)) => Ok(n),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
}

impl AsyncRustlsStream {
    async fn connect(
        io: TcpStream,
        server_name: ServerName<'static>,
        config: Arc<ClientConfig>,
    ) -> io::Result<Self> {
        let conn = ClientConnection::new(config, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut stream = Self {
            io,
            conn,
            sent_close_notify: false,
        };
        std::future::poll_fn(|cx| stream.poll_handshake(cx)).await?;
        Ok(stream)
    }

    fn drain_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.wants_write() {
            let mut writer = SyncWriteAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.write_tls(&mut writer) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write_tls returned 0 bytes",
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.drain_writes(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            if !self.conn.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            let mut reader = SyncReadAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.read_tls(&mut reader) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection during TLS handshake",
                    )));
                }
                Ok(_) => {
                    self.conn
                        .process_new_packets()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncRead for AsyncRustlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.conn.wants_write() {
                let _ = this.drain_writes(cx);
            }
            match this.conn.reader().read(buf.initialize_unfilled()) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            let mut reader = SyncReadAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.read_tls(&mut reader) {
                Ok(0) => {
                    this.conn
                        .process_new_packets()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    match this.conn.reader().read(buf.initialize_unfilled()) {
                        Ok(n) => {
                            buf.advance(n);
                            return Poll::Ready(Ok(()));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "TLS peer closed TCP connection without close_notify",
                            )));
                        }
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
                Ok(_) => {
                    this.conn
                        .process_new_packets()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for AsyncRustlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = this.conn.writer().write(buf)?;
        match this.drain_writes(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.sent_close_notify {
            this.conn.send_close_notify();
            this.sent_close_notify = true;
        }
        match this.drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Helper to build an OIDC authorization URL with PKCE S256, state, and nonce.
pub fn build_oidc_authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<String, OidcTransportError> {
    let mut url = validate_oidc_https_url(authorization_endpoint, "authorization_endpoint")
        .map_err(|e| OidcTransportError::InvalidUrl(e.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        pairs.append_pair("scope", scopes);
        pairs.append_pair("state", state);
        pairs.append_pair("nonce", nonce);
        pairs.append_pair("code_challenge", code_challenge);
        pairs.append_pair("code_challenge_method", "S256");
    }
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use cinder_core::Jwk;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn ssrf_blocks_private_loopback_metadata_and_dual_record_poisoning() {
        let blocked = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        ];
        for addr in blocked {
            let err =
                SecureHttpOidcTransport::validate_resolved_addrs("idp.example.com", &[addr], &[])
                    .expect_err("private IP must be blocked");
            assert!(matches!(err, OidcTransportError::SsrfBlocked(_)));
        }

        // Mixed public + private A records must still be rejected.
        let mixed = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443),
        ];
        let err = SecureHttpOidcTransport::validate_resolved_addrs("idp.example.com", &mixed, &[])
            .expect_err("mixed public+private must be rejected");
        assert!(matches!(err, OidcTransportError::SsrfBlocked(_)));

        // Explicit exact hostname allowlist overrides private IP block only for matching host.
        let private = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 443)];
        let ok = SecureHttpOidcTransport::validate_resolved_addrs(
            "keycloak.corp.internal",
            &private,
            &["keycloak.corp.internal".to_owned()],
        )
        .expect("allowlisted host should pass");
        assert_eq!(ok.ip(), IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        let err = SecureHttpOidcTransport::validate_resolved_addrs(
            "other.corp.internal",
            &private,
            &["keycloak.corp.internal".to_owned()],
        )
        .expect_err("non-matching host must remain blocked");
        assert!(matches!(err, OidcTransportError::SsrfBlocked(_)));
    }

    #[tokio::test]
    async fn response_reader_rejects_redirects_and_over_1mib_bodies_and_decodes_chunked() {
        let redirect_raw = b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com\r\nContent-Length: 0\r\n\r\n";
        let mut cur = std::io::Cursor::new(&redirect_raw[..]);
        let err = read_http1_response(&mut cur, OIDC_MAX_RESPONSE_BYTES)
            .await
            .expect_err("3xx redirect must be rejected");
        assert!(matches!(err, OidcTransportError::RedirectRejected(302)));

        let mut oversized = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            OIDC_MAX_RESPONSE_BYTES + 1
        )
        .into_bytes();
        oversized.extend(std::iter::repeat_n(b'a', OIDC_MAX_RESPONSE_BYTES + 1));
        let mut cur = std::io::Cursor::new(&oversized[..]);
        let err = read_http1_response(&mut cur, OIDC_MAX_RESPONSE_BYTES)
            .await
            .expect_err(">1MiB body must be rejected");
        assert!(matches!(err, OidcTransportError::ResponseTooLarge(_)));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let mut cur = std::io::Cursor::new(&chunked[..]);
        let body = read_http1_response(&mut cur, OIDC_MAX_RESPONSE_BYTES)
            .await
            .expect("chunked JSON should decode");
        assert_eq!(body, br#"{"ok":true}"#);
    }

    #[derive(Debug)]
    struct RotatingJwksTransport {
        issuer: String,
        jwks_calls: AtomicUsize,
        first_jwk: Jwk,
        second_jwk: Jwk,
        id_token: String,
    }

    impl OidcTransport for RotatingJwksTransport {
        fn fetch_discovery<'a>(
            &'a self,
            _issuer_url: &'a str,
        ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
            Box::pin(async move {
                Ok(OidcDiscoveryDocument {
                    issuer: self.issuer.clone(),
                    authorization_endpoint: format!("{}/authorize", self.issuer),
                    token_endpoint: format!("{}/token", self.issuer),
                    jwks_uri: format!("{}/jwks", self.issuer),
                    userinfo_endpoint: None,
                    token_endpoint_auth_methods_supported: None,
                })
            })
        }

        fn fetch_jwks<'a>(
            &'a self,
            _jwks_uri: &'a str,
        ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
            Box::pin(async move {
                let n = self.jwks_calls.fetch_add(1, Ordering::SeqCst);
                let key = if n == 0 {
                    self.first_jwk.clone()
                } else {
                    self.second_jwk.clone()
                };
                Ok(JwkSet { keys: vec![key] })
            })
        }

        fn exchange_code<'a>(
            &'a self,
            _token_endpoint: &'a str,
            _form_params: &'a [(String, String)],
            _basic_auth: Option<(&'a str, &'a str)>,
        ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
            Box::pin(async move {
                Ok(OidcTokenResponse {
                    id_token: self.id_token.clone(),
                    access_token: None,
                    token_type: Some("Bearer".to_owned()),
                })
            })
        }
    }

    fn make_ed25519_jwk_and_token(
        kid: &str,
        issuer: &str,
        aud: &str,
        nonce: &str,
    ) -> (Jwk, String) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
        let jwk = Jwk {
            kty: "OKP".to_owned(),
            kid: Some(kid.to_owned()),
            alg: Some("EdDSA".to_owned()),
            key_use: Some("sig".to_owned()),
            n: None,
            e: None,
            crv: Some("Ed25519".to_owned()),
            x: Some(x),
            y: None,
        };
        let header = serde_json::json!({ "alg": "EdDSA", "kid": kid, "typ": "JWT" });
        let claims = serde_json::json!({
            "iss": issuer,
            "sub": "user-1",
            "aud": aud,
            "nonce": nonce,
            "iat": 1_700_000_000_i64,
            "exp": 1_700_003_600_i64,
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h_b64}.{c_b64}");
        let sig = kp.sign(signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        (jwk, format!("{signing_input}.{s_b64}"))
    }

    #[tokio::test]
    async fn jwks_unknown_kid_triggers_single_cooldown_protected_refresh() {
        let issuer = "https://idp.example.com";
        let (jwk1, _t1) = make_ed25519_jwk_and_token("key-v1", issuer, "cid", "nonce-1");
        let (jwk2, token_v2) = make_ed25519_jwk_and_token("key-v2", issuer, "cid", "nonce-1");
        let transport = Arc::new(RotatingJwksTransport {
            issuer: issuer.to_owned(),
            jwks_calls: AtomicUsize::new(0),
            first_jwk: jwk1,
            second_jwk: jwk2,
            id_token: token_v2,
        });
        let client = OidcClient::with_transport(transport.clone());
        let disc = client.get_discovery(issuer).await.unwrap();

        // First call loads key-v1, hits UnknownKid("key-v2"), refreshes once, and succeeds.
        let verified = client
            .exchange_and_verify_id_token(
                &disc,
                "cid",
                None,
                "https://app.example.com/cb",
                "code-1",
                "verifier-1",
                issuer,
                "nonce-1",
                1_700_000_100,
            )
            .await
            .expect("JWKS key rotation should succeed after one refresh");
        assert_eq!(verified.sub, "user-1");
        assert_eq!(transport.jwks_calls.load(Ordering::SeqCst), 2);

        // Now verify an unknown kid during cooldown does NOT hammer the JWKS endpoint.
        let (_, token_v3) = make_ed25519_jwk_and_token("key-v3", issuer, "cid", "nonce-1");
        let transport_cooldown = Arc::new(RotatingJwksTransport {
            issuer: issuer.to_owned(),
            jwks_calls: AtomicUsize::new(0),
            first_jwk: make_ed25519_jwk_and_token("key-v1", issuer, "cid", "nonce-1").0,
            second_jwk: make_ed25519_jwk_and_token("key-v2", issuer, "cid", "nonce-1").0,
            id_token: token_v3,
        });
        let client2 = OidcClient::with_transport(transport_cooldown.clone());
        let disc2 = client2.get_discovery(issuer).await.unwrap();
        let _ = client2
            .exchange_and_verify_id_token(
                &disc2,
                "cid",
                None,
                "https://app.example.com/cb",
                "code-1",
                "verifier-1",
                issuer,
                "nonce-1",
                1_700_000_100,
            )
            .await;
        // Initial fetch + 1 forced refresh = 2.
        assert_eq!(transport_cooldown.jwks_calls.load(Ordering::SeqCst), 2);
        // Immediate second attempt with unknown kid must be throttled by cooldown (stays 2!).
        let _ = client2
            .exchange_and_verify_id_token(
                &disc2,
                "cid",
                None,
                "https://app.example.com/cb",
                "code-1",
                "verifier-1",
                issuer,
                "nonce-1",
                1_700_000_100,
            )
            .await;
        assert_eq!(transport_cooldown.jwks_calls.load(Ordering::SeqCst), 2);
    }

    #[derive(Debug)]
    struct AuthCapturingTransport {
        jwk: Jwk,
        id_token: String,
        last_basic: std::sync::Mutex<Option<(String, String)>>,
        last_form: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl OidcTransport for AuthCapturingTransport {
        fn fetch_discovery<'a>(
            &'a self,
            issuer_url: &'a str,
        ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
            let issuer = issuer_url.to_owned();
            Box::pin(async move {
                Ok(OidcDiscoveryDocument {
                    issuer: issuer.clone(),
                    authorization_endpoint: format!("{issuer}/authorize"),
                    token_endpoint: format!("{issuer}/token"),
                    jwks_uri: format!("{issuer}/jwks"),
                    userinfo_endpoint: None,
                    token_endpoint_auth_methods_supported: None,
                })
            })
        }

        fn fetch_jwks<'a>(
            &'a self,
            _jwks_uri: &'a str,
        ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
            let jwk = self.jwk.clone();
            Box::pin(async move { Ok(JwkSet { keys: vec![jwk] }) })
        }

        fn exchange_code<'a>(
            &'a self,
            _token_endpoint: &'a str,
            form_params: &'a [(String, String)],
            basic_auth: Option<(&'a str, &'a str)>,
        ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
            *self.last_basic.lock().unwrap() =
                basic_auth.map(|(u, p)| (u.to_owned(), p.to_owned()));
            *self.last_form.lock().unwrap() = form_params.to_vec();
            let id_token = self.id_token.clone();
            Box::pin(async move {
                Ok(OidcTokenResponse {
                    id_token,
                    access_token: None,
                    token_type: Some("Bearer".to_owned()),
                })
            })
        }
    }

    #[tokio::test]
    async fn f09_token_endpoint_auth_honors_discovery_basic_post_and_public_pkce() {
        let issuer = "https://idp.example.com";
        let (jwk, token) = make_ed25519_jwk_and_token("k1", issuer, "cid+1", "n1");
        let transport = Arc::new(AuthCapturingTransport {
            jwk,
            id_token: token,
            last_basic: std::sync::Mutex::new(None),
            last_form: std::sync::Mutex::new(Vec::new()),
        });
        let client = OidcClient::with_transport(transport.clone());

        // 1. Omitted `token_endpoint_auth_methods_supported` + secret -> client_secret_basic
        let disc_default = OidcDiscoveryDocument {
            issuer: issuer.to_owned(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            userinfo_endpoint: None,
            token_endpoint_auth_methods_supported: None,
        };
        client
            .exchange_and_verify_id_token(
                &disc_default,
                "cid+1",
                Some("sec:ret/1"),
                "https://app.example.com/cb",
                "c1",
                "v1",
                issuer,
                "n1",
                1_700_000_100,
            )
            .await
            .expect("basic auth exchange should succeed");
        assert_eq!(
            *transport.last_basic.lock().unwrap(),
            Some(("cid+1".to_owned(), "sec:ret/1".to_owned()))
        );
        let form = transport.last_form.lock().unwrap().clone();
        assert!(!form.iter().any(|(k, _)| k == "client_secret"));
        assert!(!form.iter().any(|(k, _)| k == "client_id"));

        // Verify RFC 6749 §2.3.1 URL-encoded Basic header wire format
        let hdr = build_oidc_basic_auth_header("cid+1", "sec:ret/1");
        let expected_b64 = BASE64_STANDARD.encode("cid%2B1:sec%3Aret%2F1");
        assert_eq!(hdr, format!("Basic {expected_b64}"));
        let wire =
            build_http1_request_wire(&Method::POST, "/token", "idp.example.com", Some(&hdr), 10);
        assert!(wire.contains(&format!("Authorization: {hdr}\r\n")));

        // 2. Explicit `["client_secret_post"]` -> form body only, no Basic header
        let disc_post = OidcDiscoveryDocument {
            token_endpoint_auth_methods_supported: Some(vec!["client_secret_post".to_owned()]),
            ..disc_default.clone()
        };
        client
            .exchange_and_verify_id_token(
                &disc_post,
                "cid+1",
                Some("sec:ret/1"),
                "https://app.example.com/cb",
                "c2",
                "v2",
                issuer,
                "n1",
                1_700_000_100,
            )
            .await
            .expect("post auth exchange should succeed");
        assert_eq!(*transport.last_basic.lock().unwrap(), None);
        let form_post = transport.last_form.lock().unwrap().clone();
        assert!(
            form_post
                .iter()
                .any(|(k, v)| k == "client_id" && v == "cid+1")
        );
        assert!(
            form_post
                .iter()
                .any(|(k, v)| k == "client_secret" && v == "sec:ret/1")
        );

        // 3. Public PKCE client (no secret) -> client_id in form body, no secret, no Basic header
        client
            .exchange_and_verify_id_token(
                &disc_default,
                "cid+1",
                None,
                "https://app.example.com/cb",
                "c3",
                "v3",
                issuer,
                "n1",
                1_700_000_100,
            )
            .await
            .expect("public PKCE exchange should succeed");
        assert_eq!(*transport.last_basic.lock().unwrap(), None);
        let form_pub = transport.last_form.lock().unwrap().clone();
        assert!(
            form_pub
                .iter()
                .any(|(k, v)| k == "client_id" && v == "cid+1")
        );
        assert!(!form_pub.iter().any(|(k, _)| k == "client_secret"));
    }

    #[derive(Debug)]
    struct SlowFlakyJwksTransport {
        issuer: String,
        jwks_calls: AtomicUsize,
        fail_after_first: bool,
        first_jwk: Jwk,
        second_jwk: Jwk,
        id_token: String,
    }

    impl OidcTransport for SlowFlakyJwksTransport {
        fn fetch_discovery<'a>(
            &'a self,
            _issuer_url: &'a str,
        ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
            let issuer = self.issuer.clone();
            Box::pin(async move {
                Ok(OidcDiscoveryDocument {
                    issuer: issuer.clone(),
                    authorization_endpoint: format!("{issuer}/authorize"),
                    token_endpoint: format!("{issuer}/token"),
                    jwks_uri: format!("{issuer}/jwks"),
                    userinfo_endpoint: None,
                    token_endpoint_auth_methods_supported: None,
                })
            })
        }

        fn fetch_jwks<'a>(
            &'a self,
            _jwks_uri: &'a str,
        ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
            Box::pin(async move {
                let n = self.jwks_calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                if n == 0 {
                    Ok(JwkSet {
                        keys: vec![self.first_jwk.clone()],
                    })
                } else if self.fail_after_first {
                    Err(OidcTransportError::UpstreamStatus {
                        status: 503,
                        message: "idp overloaded".to_owned(),
                    })
                } else {
                    Ok(JwkSet {
                        keys: vec![self.first_jwk.clone(), self.second_jwk.clone()],
                    })
                }
            })
        }

        fn exchange_code<'a>(
            &'a self,
            _token_endpoint: &'a str,
            _form_params: &'a [(String, String)],
            _basic_auth: Option<(&'a str, &'a str)>,
        ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
            let id_token = self.id_token.clone();
            Box::pin(async move {
                Ok(OidcTokenResponse {
                    id_token,
                    access_token: None,
                    token_type: Some("Bearer".to_owned()),
                })
            })
        }
    }

    #[tokio::test]
    async fn f15_jwks_singleflight_coalesces_concurrent_unknown_kids_and_cools_down_on_failure() {
        let issuer = "https://idp.example.com";
        let (jwk1, token_v1) = make_ed25519_jwk_and_token("k1", issuer, "cid", "n1");
        let (jwk2, token_v2) = make_ed25519_jwk_and_token("k2", issuer, "cid", "n1");

        // Part 1: 16 concurrent unknown-kid requests coalesce into ONE forced refresh
        let t_ok = Arc::new(SlowFlakyJwksTransport {
            issuer: issuer.to_owned(),
            jwks_calls: AtomicUsize::new(0),
            fail_after_first: false,
            first_jwk: jwk1.clone(),
            second_jwk: jwk2.clone(),
            id_token: token_v2.clone(),
        });
        let client_ok = Arc::new(OidcClient::with_transport(t_ok.clone()));
        let disc = client_ok.get_discovery(issuer).await.unwrap();
        // Prime cache with k1
        let _ = client_ok.get_jwks(&disc.jwks_uri, false).await.unwrap();
        assert_eq!(t_ok.jwks_calls.load(Ordering::SeqCst), 1);

        let mut handles = Vec::new();
        for _ in 0..16 {
            let c = Arc::clone(&client_ok);
            let d = disc.clone();
            handles.push(tokio::spawn(async move {
                c.exchange_and_verify_id_token(
                    &d,
                    "cid",
                    None,
                    "https://app.example.com/cb",
                    "code",
                    "ver",
                    issuer,
                    "n1",
                    1_700_000_100,
                )
                .await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_ok());
        }
        assert_eq!(
            t_ok.jwks_calls.load(Ordering::SeqCst),
            2,
            "F15: 16 concurrent unknown-kid requests must coalesce into exactly 1 forced JWKS fetch"
        );

        // Part 2: Upstream failure on forced refresh starts cooldown & preserves cached k1!
        let t_fail = Arc::new(SlowFlakyJwksTransport {
            issuer: issuer.to_owned(),
            jwks_calls: AtomicUsize::new(0),
            fail_after_first: true,
            first_jwk: jwk1,
            second_jwk: jwk2,
            id_token: token_v2,
        });
        let client_fail = Arc::new(OidcClient::with_transport(t_fail.clone()));
        let disc2 = client_fail.get_discovery(issuer).await.unwrap();
        let _ = client_fail.get_jwks(&disc2.jwks_uri, false).await.unwrap();
        assert_eq!(t_fail.jwks_calls.load(Ordering::SeqCst), 1);

        // First unknown-kid triggers forced refresh which fails upstream (call #2)
        let err1 = client_fail
            .exchange_and_verify_id_token(
                &disc2,
                "cid",
                None,
                "https://app.example.com/cb",
                "code",
                "ver",
                issuer,
                "n1",
                1_700_000_100,
            )
            .await
            .expect_err("unknown kid with failing JWKS must fail");
        assert!(matches!(err1, OidcClientError::Transport(_)));
        assert_eq!(t_fail.jwks_calls.load(Ordering::SeqCst), 2);

        // Subsequent unknown-kid requests during cooldown must NOT hit upstream again
        let err2 = client_fail
            .exchange_and_verify_id_token(
                &disc2,
                "cid",
                None,
                "https://app.example.com/cb",
                "code",
                "ver",
                issuer,
                "n1",
                1_700_000_100,
            )
            .await
            .expect_err("unknown kid during failure cooldown must fail without refetching");
        assert!(matches!(
            err2,
            OidcClientError::IdToken(IdTokenError::UnknownKid(_))
        ));
        assert_eq!(
            t_fail.jwks_calls.load(Ordering::SeqCst),
            2,
            "F15: failure cooldown must stop repeated unknown-kid probes from hammering IdP"
        );

        // Cached k1 MUST still be preserved so valid tokens keep verifying!
        let cached = client_fail.get_jwks(&disc2.jwks_uri, false).await.unwrap();
        let ok_v1 = verify_id_token(
            &token_v1,
            &cached,
            &IdTokenValidationParams {
                expected_issuer: issuer,
                expected_client_id: "cid",
                expected_nonce: "n1",
                now_unix_secs: 1_700_000_100,
            },
        );
        assert!(
            ok_v1.is_ok(),
            "F15: existing cached JWKS must survive failed forced refresh"
        );
    }

    #[tokio::test]
    async fn r05_explicit_token_endpoint_auth_method_honored_when_idp_supports_both() {
        let issuer = "https://idp.r05.example.com";
        let (jwk, id_token) = make_ed25519_jwk_and_token("k1", issuer, "cid-post", "n-post");

        let disc_both = OidcDiscoveryDocument {
            issuer: issuer.to_owned(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            userinfo_endpoint: None,
            token_endpoint_auth_methods_supported: Some(vec![
                "client_secret_basic".to_owned(),
                "client_secret_post".to_owned(),
            ]),
        };

        type RecordedBasic = Arc<std::sync::Mutex<Option<Option<(String, String)>>>>;
        let recorded_basic: RecordedBasic = Arc::new(std::sync::Mutex::new(None));
        let recorded_params = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));

        #[derive(Debug)]
        struct RecordingTransport {
            jwk: Jwk,
            id_token: String,
            recorded_basic: RecordedBasic,
            recorded_params: Arc<std::sync::Mutex<Vec<(String, String)>>>,
        }

        impl OidcTransport for RecordingTransport {
            fn fetch_discovery<'a>(
                &'a self,
                _issuer_url: &'a str,
            ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
                Box::pin(async { unreachable!() })
            }
            fn fetch_jwks<'a>(
                &'a self,
                _jwks_uri: &'a str,
            ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
                let jwk = self.jwk.clone();
                Box::pin(async move { Ok(JwkSet { keys: vec![jwk] }) })
            }
            fn exchange_code<'a>(
                &'a self,
                _token_endpoint: &'a str,
                form_params: &'a [(String, String)],
                basic_auth: Option<(&'a str, &'a str)>,
            ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
                *self.recorded_basic.lock().unwrap() =
                    Some(basic_auth.map(|(u, p)| (u.to_owned(), p.to_owned())));
                *self.recorded_params.lock().unwrap() = form_params.to_vec();
                let id_token = self.id_token.clone();
                Box::pin(async move {
                    Ok(OidcTokenResponse {
                        id_token,
                        access_token: None,
                        token_type: Some("Bearer".to_owned()),
                    })
                })
            }
        }

        let client = OidcClient::with_transport(Arc::new(RecordingTransport {
            jwk,
            id_token,
            recorded_basic: recorded_basic.clone(),
            recorded_params: recorded_params.clone(),
        }));

        // Explicit `client_secret_post` MUST send secret in form body with NO Basic header
        // even though IdP advertises both `client_secret_basic` and `client_secret_post`.
        let claims = client
            .exchange_and_verify_id_token_with_auth_method(
                &disc_both,
                "cid-post",
                Some("sec-post"),
                Some("client_secret_post"),
                "https://rd.example.com/cb",
                "code1",
                "ver1",
                issuer,
                "n-post",
                1_700_000_100,
            )
            .await
            .expect("R05: explicit client_secret_post must succeed when IdP supports both");
        assert_eq!(claims.sub, "user-1");
        assert_eq!(*recorded_basic.lock().unwrap(), Some(None));
        let params = recorded_params.lock().unwrap().clone();
        assert!(params.contains(&("client_id".to_owned(), "cid-post".to_owned())));
        assert!(params.contains(&("client_secret".to_owned(), "sec-post".to_owned())));

        // Explicit `client_secret_post` against a Basic-only IdP MUST fail closed.
        let disc_basic_only = OidcDiscoveryDocument {
            token_endpoint_auth_methods_supported: Some(vec!["client_secret_basic".to_owned()]),
            ..disc_both
        };
        let err = client
            .exchange_and_verify_id_token_with_auth_method(
                &disc_basic_only,
                "cid-post",
                Some("sec-post"),
                Some("client_secret_post"),
                "https://rd.example.com/cb",
                "code1",
                "ver1",
                issuer,
                "n-post",
                1_700_000_100,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OidcClientError::InvalidDiscoveryEndpoint(_)));
    }

    #[tokio::test]
    async fn r06_jwks_cold_start_and_ttl_expired_failures_share_cooldown() {
        let jwks_calls = Arc::new(AtomicUsize::new(0));
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (jwk1, _) =
            make_ed25519_jwk_and_token("k1", "https://idp.r06.example.com", "cid", "n1");

        #[derive(Debug)]
        struct ColdFailTransport {
            calls: Arc<AtomicUsize>,
            fail: Arc<std::sync::atomic::AtomicBool>,
            jwk: Jwk,
        }

        impl OidcTransport for ColdFailTransport {
            fn fetch_discovery<'a>(
                &'a self,
                _issuer_url: &'a str,
            ) -> BoxFuture<'a, Result<OidcDiscoveryDocument, OidcTransportError>> {
                Box::pin(async { unreachable!() })
            }
            fn fetch_jwks<'a>(
                &'a self,
                _jwks_uri: &'a str,
            ) -> BoxFuture<'a, Result<JwkSet, OidcTransportError>> {
                let calls = self.calls.clone();
                let fail = self.fail.clone();
                let jwk = self.jwk.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    if fail.load(Ordering::SeqCst) {
                        Err(OidcTransportError::UpstreamStatus {
                            status: 503,
                            message: "jwks down".to_owned(),
                        })
                    } else {
                        Ok(JwkSet { keys: vec![jwk] })
                    }
                })
            }
            fn exchange_code<'a>(
                &'a self,
                _token_endpoint: &'a str,
                _form_params: &'a [(String, String)],
                _basic_auth: Option<(&'a str, &'a str)>,
            ) -> BoxFuture<'a, Result<OidcTokenResponse, OidcTransportError>> {
                Box::pin(async { unreachable!() })
            }
        }

        let client = Arc::new(
            OidcClient::with_transport(Arc::new(ColdFailTransport {
                calls: jwks_calls.clone(),
                fail: fail_mode.clone(),
                jwk: jwk1,
            }))
            .with_jwks_ttl(Duration::from_millis(40))
            .with_jwks_cooldown(Duration::from_millis(150)),
        );

        // Cold cache: 6 concurrent normal reads must trigger ONLY 1 upstream fetch.
        let mut handles = Vec::new();
        for _ in 0..6 {
            let c = client.clone();
            handles.push(tokio::spawn(async move {
                c.get_jwks("https://idp.r06.example.com/jwks", false).await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_err());
        }
        assert_eq!(
            jwks_calls.load(Ordering::SeqCst),
            1,
            "R06: cold-start failure must coalesce concurrent waiters into 1 upstream attempt"
        );

        // Immediate follow-up within cooldown must also suppress retries.
        assert!(
            client
                .get_jwks("https://idp.r06.example.com/jwks", false)
                .await
                .is_err()
        );
        assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);

        // After cooldown expires and IdP recovers -> fetch succeeds and populates cache.
        tokio::time::sleep(Duration::from_millis(180)).await;
        fail_mode.store(false, Ordering::SeqCst);
        let ok = client
            .get_jwks("https://idp.r06.example.com/jwks", false)
            .await
            .expect("R06: JWKS must recover after cooldown expires");
        assert_eq!(ok.keys.len(), 1);
        assert_eq!(jwks_calls.load(Ordering::SeqCst), 2);

        // Wait for TTL expiry, flip IdP back to failing, send 4 concurrent normal reads ->
        // ONLY 1 additional upstream attempt (total = 3).
        tokio::time::sleep(Duration::from_millis(60)).await;
        fail_mode.store(true, Ordering::SeqCst);
        let mut handles2 = Vec::new();
        for _ in 0..4 {
            let c = client.clone();
            handles2.push(tokio::spawn(async move {
                c.get_jwks("https://idp.r06.example.com/jwks", false).await
            }));
        }
        for h in handles2 {
            assert!(h.await.unwrap().is_err());
        }
        assert_eq!(
            jwks_calls.load(Ordering::SeqCst),
            3,
            "R06: TTL-expired failure must share cooldown across queued waiters"
        );
    }
}
