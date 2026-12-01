use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

const SPA_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
// P2-08: Dedicated Workers do not inherit document CSP under W3C CSP3; emit explicit Worker CSP on JS assets.
const WORKER_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'";

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
#[cfg_attr(debug_assertions, allow_missing = true)]
struct WebAssets;

pub async fn serve_spa(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');

    // Never expose Vite build metadata (e.g. `.vite/manifest.json`) or any hidden dotfile/dotdir segment.
    if raw_path
        .split('/')
        .any(|seg| !seg.is_empty() && seg.starts_with('.'))
    {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }

    // Try exact embedded asset first (e.g. `assets/index-abc123.js`, `favicon.svg`).
    if !raw_path.is_empty()
        && let Some(asset) = WebAssets::get(raw_path)
    {
        return build_asset_response(raw_path, asset.data.into_owned());
    }

    // Never return SPA HTML for missing static assets with explicit file extensions under `/assets/`.
    if raw_path.starts_with("assets/") {
        return (StatusCode::NOT_FOUND, "Asset not found").into_response();
    }

    // SPA client-side history fallback: serve `index.html` with `no-cache`.
    match WebAssets::get("index.html") {
        Some(index) => build_asset_response("index.html", index.data.into_owned()),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "CinderDesk Web Console assets are not embedded in this build.",
        )
            .into_response(),
    }
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache_control = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp.headers_mut()
        .insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if path == "index.html" || mime.essence_str() == "text/html" {
        resp.headers_mut()
            .insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(SPA_CSP));
    } else if path.ends_with(".js")
        || path.ends_with(".mjs")
        || mime.essence_str() == "application/javascript"
        || mime.essence_str() == "text/javascript"
    {
        resp.headers_mut().insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(WORKER_CSP),
        );
    }
    resp
}
