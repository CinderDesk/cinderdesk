use crate::error::ApiError;
use crate::server::ApiState;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use cinder_core::{TrustedProxyNet, hash_token_sha256};
use cinder_store::AuthenticatedClient;
use serde::de::DeserializeOwned;
use std::net::{IpAddr, SocketAddr};

/// Parses a JSON request body without requiring `Content-Type: application/json`.
///
/// Official RustDesk Flutter clients omit `Content-Type` on several `POST` requests
/// (notably `POST /api/login` in `user_model.dart`), causing Dart's HTTP client to
/// send `text/plain; charset=utf-8`. Axum's strict `Json<T>` would reject those with
/// `415 Unsupported Media Type`.
pub struct LenientJson<T>(pub T);

impl<S, T> FromRequest<S> for LenientJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("failed to read request body: {e}")))?;
        let parsed = serde_json::from_slice::<T>(&bytes)
            .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))?;
        Ok(Self(parsed))
    }
}

/// Extracts and validates an opaque RustDesk Client API bearer token (`Authorization: Bearer ...`).
pub struct ClientAuth {
    pub auth: AuthenticatedClient,
    pub token_hash: String,
}

impl ClientAuth {
    #[must_use]
    pub fn write_guard(&self) -> cinder_store::WriteAuthGuard<'_> {
        cinder_store::WriteAuthGuard::ClientToken {
            user_id: &self.auth.user.id,
            token_hash: &self.token_hash,
        }
    }
}

impl FromRequestParts<ApiState> for ClientAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        let raw_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Unauthorized("missing authorization header".to_owned()))?;

        let token = raw_header
            .strip_prefix("Bearer ")
            .or_else(|| raw_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::Unauthorized("invalid bearer token".to_owned()))?;

        let token_hash = hash_token_sha256(token);
        let auth = state
            .store
            .authenticate_client_token(&token_hash)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::Unauthorized("invalid or expired token".to_owned()))?;

        Ok(Self { auth, token_hash })
    }
}

/// Extracts optional TCP `SocketAddr` from Axum's `ConnectInfo` extension without
/// failing when invoked in `tower::ServiceExt::oneshot` tests without a real listener.
#[derive(Debug, Clone, Copy)]
pub struct MaybeConnectInfo(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for MaybeConnectInfo
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| *addr);
        Ok(Self(addr))
    }
}

/// Resolves the true canonical client IP address (P0-06):
///
/// - Inspects forwarded headers ONLY when the direct TCP `peer_addr` matches an explicit entry
///   in `trusted_proxies` (exact IP or CIDR; never implicitly trusts loopback when empty).
/// - Collects ALL `X-Forwarded-For` headers in order, splits comma-separated hops, and walks
///   **right-to-left (Rightmost-Untrusted)** skipping hops that are themselves in `trusted_proxies`.
/// - If ANY `X-Forwarded-For` header is present and the rightmost untrusted hop is malformed,
///   falls back directly to `peer_ip` (NEVER falls back to client-injectable `X-Real-IP`).
/// - Only inspects `X-Real-IP` when no `X-Forwarded-For` header is present at all.
#[must_use]
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[TrustedProxyNet],
) -> Option<String> {
    let peer_ip = peer_addr.map(|addr| addr.ip().to_canonical());
    let trust_forwarded = peer_ip
        .map(|ip| is_trusted_proxy(ip, trusted_proxies))
        .unwrap_or(false);

    if trust_forwarded {
        // R2-P1-05: Split raw `X-Forwarded-For` header bytes on `b','` right-to-left and decode
        // each hop individually as UTF-8. An attacker sending a non-UTF-8 leading XFF value
        // (`\xff, 203.0.113.50`) can no longer cause `val.to_str()` to fail on the entire header
        // and fall back to the reverse proxy's `127.0.0.1` peer address!
        let mut saw_xff_header = false;
        let mut raw_hops: Vec<&[u8]> = Vec::new();
        for val in headers.get_all("x-forwarded-for") {
            saw_xff_header = true;
            for part in val.as_bytes().split(|&b| b == b',') {
                let trimmed = trim_ascii_bytes(part);
                if !trimmed.is_empty() {
                    raw_hops.push(trimmed);
                }
            }
        }

        if saw_xff_header {
            let mut last_trusted_hop: Option<IpAddr> = None;
            for raw_hop in raw_hops.into_iter().rev() {
                let Ok(hop_str) = std::str::from_utf8(raw_hop) else {
                    return peer_ip.map(|ip| ip.to_string());
                };
                let Ok(parsed) = hop_str.parse::<IpAddr>() else {
                    return peer_ip.map(|ip| ip.to_string());
                };
                let canonical = parsed.to_canonical();
                if is_trusted_proxy(canonical, trusted_proxies) {
                    last_trusted_hop = Some(canonical);
                    continue;
                }
                return Some(canonical.to_string());
            }
            if let Some(ip) = last_trusted_hop {
                return Some(ip.to_string());
            }
            return peer_ip.map(|ip| ip.to_string());
        }

        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(parsed) = real_ip.parse::<IpAddr>()
        {
            return Some(parsed.to_canonical().to_string());
        }
    }

    peer_ip.map(|ip| ip.to_string())
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Checks whether `peer_ip` matches any explicitly configured `trusted_proxies` IP/CIDR (P0-06).
#[must_use]
pub(crate) fn is_trusted_proxy(peer_ip: IpAddr, trusted_proxies: &[TrustedProxyNet]) -> bool {
    let canonical = peer_ip.to_canonical();
    trusted_proxies.iter().any(|net| net.contains(canonical))
}

/// Returns `true` iff `peer_addr` is an explicitly trusted proxy AND the rightmost
/// `X-Forwarded-Proto` hop indicates `https` (P0-06 + P1-16).
#[must_use]
pub(crate) fn forwarded_proto_is_https(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[TrustedProxyNet],
) -> bool {
    let Some(addr) = peer_addr else {
        return false;
    };
    if !is_trusted_proxy(addr.ip(), trusted_proxies) {
        return false;
    }
    let mut rightmost_proto: Option<&str> = None;
    for val in headers.get_all("x-forwarded-proto") {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for part in s.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                rightmost_proto = Some(trimmed);
            }
        }
    }
    rightmost_proto.is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::str::FromStr;

    fn nets(items: &[&str]) -> Vec<TrustedProxyNet> {
        items
            .iter()
            .map(|s| TrustedProxyNet::from_str(s).unwrap())
            .collect()
    }

    #[test]
    fn p0_06_xff_uses_rightmost_untrusted_and_blocks_leftmost_spoofing() {
        let proxies = nets(&["127.0.0.1", "::1", "172.16.0.0/12"]);
        let mut headers = HeaderMap::new();
        // Attacker sent `X-Forwarded-For: 1.2.3.4`; proxy appended real client `203.0.113.50`
        // and internal proxy hop `172.18.0.2`.
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.50"),
        );
        headers.append("x-forwarded-for", HeaderValue::from_static("172.18.0.2"));
        let peer = Some(SocketAddr::from(([172, 18, 0, 1], 45678)));
        assert_eq!(
            extract_client_ip(&headers, peer, &proxies).as_deref(),
            Some("203.0.113.50")
        );
    }

    #[test]
    fn p0_06_malformed_xff_does_not_fallback_to_spoofable_x_real_ip() {
        let proxies = nets(&["172.16.0.0/12"]);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        headers.insert("x-real-ip", HeaderValue::from_static("1.2.3.4"));
        let peer = Some(SocketAddr::from(([172, 18, 0, 1], 45678)));
        assert_eq!(
            extract_client_ip(&headers, peer, &proxies).as_deref(),
            Some("172.18.0.1")
        );
    }

    #[test]
    fn p0_06_empty_trusted_proxies_does_not_implicitly_trust_loopback() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.99"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let peer = Some(SocketAddr::from(([127, 0, 0, 1], 45678)));
        assert_eq!(
            extract_client_ip(&headers, peer, &[]).as_deref(),
            Some("127.0.0.1")
        );
        assert!(!forwarded_proto_is_https(&headers, peer, &[]));
    }

    #[test]
    fn p0_06_forwarded_proto_uses_rightmost_hop_and_supports_cidr() {
        let proxies = nets(&["172.16.0.0/12"]);
        let peer = Some(SocketAddr::from(([172, 18, 0, 1], 45678)));

        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-forwarded-proto", HeaderValue::from_static("https, http"));
        assert!(!forwarded_proto_is_https(&spoofed, peer, &proxies));

        let mut valid = HeaderMap::new();
        valid.insert("x-forwarded-proto", HeaderValue::from_static("http, https"));
        assert!(forwarded_proto_is_https(&valid, peer, &proxies));

        // Outside 172.16.0.0/12
        let untrusted_peer = Some(SocketAddr::from(([172, 32, 0, 1], 45678)));
        assert!(!forwarded_proto_is_https(&valid, untrusted_peer, &proxies));
    }

    #[test]
    fn r2_p1_05_non_utf8_left_xff_hop_does_not_poison_rightmost_client_ip() {
        let proxies = nets(&["127.0.0.1"]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff, 203.0.113.50").unwrap(),
        );
        let peer = Some(SocketAddr::from(([127, 0, 0, 1], 45678)));
        assert_eq!(
            extract_client_ip(&headers, peer, &proxies).as_deref(),
            Some("203.0.113.50")
        );
    }
}
