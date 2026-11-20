use crate::error::ApiError;
use crate::server::ApiState;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use cinder_core::hash_token_sha256;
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

/// Resolves the true client IP address, trusting `X-Forwarded-For` / `X-Real-IP` ONLY
/// when the direct TCP peer IP is in `ApiConfig::trusted_proxies`.
#[must_use]
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[IpAddr],
) -> Option<String> {
    let peer_ip = peer_addr.map(|addr| addr.ip());
    let trust_forwarded = peer_ip
        .map(|ip| is_trusted_proxy(ip, trusted_proxies))
        .unwrap_or(false);

    if trust_forwarded {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(first) = xff
                .split(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && first.parse::<IpAddr>().is_ok()
        {
            return Some(first.to_owned());
        }
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && real_ip.parse::<IpAddr>().is_ok()
        {
            return Some(real_ip.to_owned());
        }
    }

    peer_ip.map(|ip| ip.to_string())
}

fn is_trusted_proxy(peer_ip: IpAddr, trusted_proxies: &[IpAddr]) -> bool {
    if peer_ip.is_loopback() {
        return true;
    }
    trusted_proxies.contains(&peer_ip)
}
