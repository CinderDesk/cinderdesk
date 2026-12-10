use crate::error::ApiError;
use crate::extract::{MaybeConnectInfo, extract_client_ip};
use crate::oidc_client::SecureHttpOidcTransport;
use crate::server::{ApiState, apply_no_store_headers};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cinder_core::{
    ClientMirrorSyncState, ClientUpdatePolicy, format_rfc3339, parse_client_version,
    validate_public_web_url,
};
use cinder_store::SETTING_CLIENT_UPDATE_POLICY;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tracing::{info, warn};

const MANIFEST_CACHE_TTL: Duration = Duration::from_secs(60);
const MANIFEST_FAILURE_COOLDOWN: Duration = Duration::from_secs(15);
const MAX_MANIFEST_ASSETS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientReleaseAsset {
    pub filename: String,
    pub platform: String,
    pub arch: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub synced_at: String,
    #[serde(default)]
    pub release_notes_url: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub sha256sums_url: String,
    #[serde(default)]
    pub assets: Vec<ClientReleaseAsset>,
}

#[derive(Debug, Clone)]
struct CachedManifest {
    manifest: ClientReleaseManifest,
    fetched_at: Instant,
}

#[derive(Debug)]
pub struct ClientReleaseManifestCache {
    entries: DashMap<String, CachedManifest>,
    failures: DashMap<String, (Instant, String)>,
    allow_private_hosts: Vec<String>,
}

impl ClientReleaseManifestCache {
    #[must_use]
    pub fn new(allow_private_hosts: Vec<String>) -> Self {
        Self {
            entries: DashMap::new(),
            failures: DashMap::new(),
            allow_private_hosts,
        }
    }

    pub fn clear(&self) {
        self.entries.clear();
        self.failures.clear();
    }

    pub async fn fetch_manifest(
        &self,
        url: &str,
        force_refresh: bool,
    ) -> Result<ClientReleaseManifest, String> {
        if !force_refresh {
            if let Some(entry) = self.entries.get(url)
                && entry.fetched_at.elapsed() < MANIFEST_CACHE_TTL
            {
                return Ok(entry.manifest.clone());
            }
            if let Some(fail) = self.failures.get(url)
                && fail.0.elapsed() < MANIFEST_FAILURE_COOLDOWN
            {
                return Err(fail.1.clone());
            }
        }

        let transport = SecureHttpOidcTransport::new(self.allow_private_hosts.clone())
            .map_err(|e| format!("HTTPS transport unavailable: {e}"))?;
        match transport.fetch_https_bytes(url).await {
            Ok(bytes) => {
                let raw: ClientReleaseManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid release manifest JSON: {e}"))?;
                let sanitized = sanitize_manifest(raw)?;
                self.failures.remove(url);
                self.entries.insert(
                    url.to_owned(),
                    CachedManifest {
                        manifest: sanitized.clone(),
                        fetched_at: Instant::now(),
                    },
                );
                Ok(sanitized)
            }
            Err(err) => {
                let msg = format!("failed to fetch manifest: {err}");
                self.failures
                    .insert(url.to_owned(), (Instant::now(), msg.clone()));
                Err(msg)
            }
        }
    }
}

fn is_safe_https_asset_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme().eq_ignore_ascii_case("https")
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.host().is_some()
}

fn sanitize_manifest(mut manifest: ClientReleaseManifest) -> Result<ClientReleaseManifest, String> {
    manifest.version = manifest.version.trim().to_owned();
    if manifest.version.is_empty() || parse_client_version(&manifest.version).is_none() {
        return Err("manifest missing valid semantic version".to_owned());
    }
    if manifest.assets.len() > MAX_MANIFEST_ASSETS {
        manifest.assets.truncate(MAX_MANIFEST_ASSETS);
    }
    manifest.assets.retain(|a| {
        !a.filename.trim().is_empty()
            && !a.filename.contains('/')
            && !a.filename.contains('\\')
            && is_safe_https_asset_url(&a.url)
    });
    if !is_safe_https_asset_url(&manifest.release_notes_url) {
        manifest.release_notes_url.clear();
    }
    if !is_safe_https_asset_url(&manifest.sha256sums_url) {
        manifest.sha256sums_url.clear();
    }
    if !is_safe_https_asset_url(&manifest.base_url) {
        manifest.base_url.clear();
    }
    Ok(manifest)
}

pub(crate) async fn read_effective_client_update_policy(
    state: &ApiState,
) -> Result<ClientUpdatePolicy, ApiError> {
    let whitelisted = state
        .store
        .get_system_settings_whitelisted(&[SETTING_CLIENT_UPDATE_POLICY])
        .await?;
    if let Some(raw) = whitelisted.get(SETTING_CLIENT_UPDATE_POLICY) {
        let policy: ClientUpdatePolicy = serde_json::from_value(raw.clone()).map_err(|err| {
            ApiError::Internal(format!("corrupt '{SETTING_CLIENT_UPDATE_POLICY}': {err}"))
        })?;
        policy.validated().map_err(|err| {
            ApiError::Internal(format!("corrupt '{SETTING_CLIENT_UPDATE_POLICY}': {err}"))
        })
    } else {
        Ok(state.hub.client_update_policy())
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ClientReleasesQuery {
    #[serde(default)]
    pub version: Option<String>,
}

/// Public unauthenticated endpoint powering `/downloads` and `/downloads/:version`.
/// Fetches & caches the configured R2/mirror `manifest.json` / `latest.json` server-side so
/// the SPA complies with strict `CSP: connect-src 'self'` without needing mirror CORS headers.
pub async fn get_public_client_releases(
    State(state): State<ApiState>,
    headers: HeaderMap,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    Query(query): Query<ClientReleasesQuery>,
) -> Result<Response, ApiError> {
    let client_ip = extract_client_ip(&headers, peer_addr, &state.config.trusted_proxies);
    let ip_key = crate::rate_limit::normalize_rate_limit_ip(client_ip.as_deref());
    if state
        .unauth_client_rate_limiter
        .check_and_record(&ip_key)
        .is_err()
    {
        return Err(ApiError::TooManyRequests(
            "Too many requests from this IP; please retry later".to_owned(),
        ));
    }

    let policy = read_effective_client_update_policy(&state).await?;
    let requested_version = query
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && parse_client_version(v).is_some())
        .map(|v| {
            v.strip_prefix('v')
                .or_else(|| v.strip_prefix('V'))
                .unwrap_or(v)
                .to_owned()
        });

    let mut manifest: Option<ClientReleaseManifest> = None;
    let mut manifest_error: Option<String> = None;

    if !policy.mirror_base_url.is_empty() {
        let base = policy.mirror_base_url.trim_end_matches('/');
        let pinned = requested_version.as_deref().or_else(|| {
            if policy.auto_sync_target_version {
                None
            } else {
                (!policy.target_version.is_empty()).then_some(policy.target_version.as_str())
            }
        });
        let primary_url = match pinned {
            Some(ver) => format!("{base}/{ver}/manifest.json"),
            None => format!("{base}/latest.json"),
        };
        match state
            .release_manifest_cache
            .fetch_manifest(&primary_url, false)
            .await
        {
            Ok(m) => {
                if pinned.is_none() && !m.assets.is_empty() {
                    let synced_at = format_rfc3339(OffsetDateTime::now_utc());
                    state.hub.set_client_mirror_sync_ok(
                        policy.mirror_base_url.clone(),
                        m.version.clone(),
                        m.assets.len(),
                        synced_at,
                    );
                }
                manifest = Some(m);
            }
            Err(primary_err) => {
                if pinned.is_some() {
                    let fallback_url = format!("{base}/latest.json");
                    match state
                        .release_manifest_cache
                        .fetch_manifest(&fallback_url, false)
                        .await
                    {
                        Ok(m) => manifest = Some(m),
                        Err(fallback_err) => {
                            manifest_error = Some(format!("{primary_err}; {fallback_err}"));
                        }
                    }
                } else {
                    manifest_error = Some(primary_err);
                }
            }
        }
    }

    let synced = state.hub.client_mirror_sync_state();
    let synced_ver = (synced.mirror_base_url == policy.mirror_base_url)
        .then_some(synced.latest_version.as_deref())
        .flatten();
    let effective_target_version = policy
        .effective_target_version(synced_ver)
        .unwrap_or_default();
    let effective_min_client_version = policy
        .effective_min_client_version(synced_ver)
        .unwrap_or_default();
    let effective_software_update_url = policy.effective_software_update_url_with_mirror(
        state.config.public_web_url.as_deref(),
        synced_ver,
    );

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "enabled": policy.enabled,
            "target_version": effective_target_version,
            "min_client_version": effective_min_client_version,
            "auto_sync_target_version": policy.auto_sync_target_version,
            "auto_align_min_client_version": policy.auto_align_min_client_version,
            "mirror_base_url": policy.mirror_base_url,
            "effective_software_update_url": effective_software_update_url,
            "mirror_sync": synced,
            "server": {
                "id_server": state.setup_info.public_host,
                "relay_server": state.setup_info.public_host,
                "api_server": state.config.public_web_url,
            },
            "manifest": manifest,
            "manifest_error": manifest_error,
        })),
    )
        .into_response();
    apply_no_store_headers(&mut resp);
    Ok(resp)
}

/// Builds the live runtime status payload surfaced to admin Settings UI.
pub async fn build_client_release_runtime_status(state: &ApiState) -> Result<Value, ApiError> {
    let policy = read_effective_client_update_policy(state).await?;
    let synced = state.hub.client_mirror_sync_state();
    let synced_ver = (synced.mirror_base_url == policy.mirror_base_url)
        .then_some(synced.latest_version.as_deref())
        .flatten();
    Ok(json!({
        "effective_target_version": policy.effective_target_version(synced_ver),
        "effective_min_client_version": policy.effective_min_client_version(synced_ver),
        "effective_software_update_url": policy.effective_software_update_url_with_mirror(
            state.config.public_web_url.as_deref(),
            synced_ver,
        ),
        "effective_download_url": policy.effective_download_page_url_with_mirror(
            state.config.public_web_url.as_deref(),
            synced_ver,
        ),
        "auto_sync_target_version": policy.auto_sync_target_version,
        "auto_align_min_client_version": policy.auto_align_min_client_version,
        "sync_interval_minutes": policy.sync_interval_minutes,
        "mirror_sync": synced,
    }))
}

/// Runs a single mirror sync against `{mirror_base_url}/latest.json` and updates `RuntimeHub`.
/// On failure, preserves any previously synced good version so transient network errors never
/// drop enforcement or corrupt active version state.
pub async fn sync_client_release_mirror_once(
    state: &ApiState,
) -> Result<ClientMirrorSyncState, String> {
    let policy = state.hub.client_update_policy();
    let base = policy.mirror_base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("mirror_base_url is not configured".to_owned());
    }
    let latest_url = format!("{base}/latest.json");
    match state
        .release_manifest_cache
        .fetch_manifest(&latest_url, true)
        .await
    {
        Ok(manifest) => {
            if manifest.assets.is_empty() {
                let err = "mirror latest.json contained no valid HTTPS installer assets".to_owned();
                state
                    .hub
                    .set_client_mirror_sync_error(policy.mirror_base_url.clone(), err.clone());
                return Err(err);
            }
            let synced_at = format_rfc3339(OffsetDateTime::now_utc());
            state.hub.set_client_mirror_sync_ok(
                policy.mirror_base_url.clone(),
                manifest.version.clone(),
                manifest.assets.len(),
                synced_at,
            );
            Ok(state.hub.client_mirror_sync_state())
        }
        Err(err) => {
            state
                .hub
                .set_client_mirror_sync_error(policy.mirror_base_url.clone(), err.clone());
            Err(err)
        }
    }
}

/// Spawns the background mirror synchronization loop.
/// Immediately syncs on startup and whenever `client.update_policy` changes if
/// `auto_sync_target_version` is enabled, then repeats every `sync_interval_minutes`.
#[must_use]
pub fn spawn_client_release_sync_loop(state: ApiState) -> tokio::task::JoinHandle<()> {
    let notify = state.hub.client_mirror_sync_notify();
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        loop {
            let policy = state.hub.client_update_policy();
            if policy.auto_sync_target_version && !policy.mirror_base_url.trim().is_empty() {
                match sync_client_release_mirror_once(&state).await {
                    Ok(synced) => {
                        info!(
                            mirror = %synced.mirror_base_url,
                            latest_version = ?synced.latest_version,
                            asset_count = synced.asset_count,
                            effective_min = ?state.hub.effective_client_min_version(),
                            "synced client release mirror latest.json"
                        );
                    }
                    Err(err) => {
                        warn!(
                            mirror = %policy.mirror_base_url,
                            error = %err,
                            "client release mirror sync failed; keeping previous synced version"
                        );
                    }
                }
            }

            let wait_secs =
                if policy.auto_sync_target_version && !policy.mirror_base_url.trim().is_empty() {
                    u64::from(policy.sync_interval_minutes.clamp(1, 1440)) * 60
                } else {
                    3600
                };

            tokio::select! {
                () = shutdown.cancelled() => break,
                () = notify.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
            }
        }
    })
}

#[derive(Debug, Deserialize)]
pub struct ProbeMirrorRequest {
    pub mirror_base_url: String,
    #[serde(default)]
    pub version: String,
}

/// Admin-only helper allowing Settings UI to test an R2/mirror base URL and auto-discover the
/// latest synced RustDesk client version from `{mirror_base_url}/latest.json`.
pub async fn probe_client_release_mirror(
    state: &ApiState,
    req: ProbeMirrorRequest,
) -> Result<Value, ApiError> {
    let clean_base = validate_public_web_url(&req.mirror_base_url)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let trimmed_ver = req.version.trim();
    let probe_url = if trimmed_ver.is_empty() {
        format!("{clean_base}/latest.json")
    } else {
        if parse_client_version(trimmed_ver).is_none() {
            return Err(ApiError::BadRequest(
                "version must be a valid semantic version such as 1.5.5".to_owned(),
            ));
        }
        let ver = trimmed_ver
            .strip_prefix('v')
            .or_else(|| trimmed_ver.strip_prefix('V'))
            .unwrap_or(trimmed_ver);
        format!("{clean_base}/{ver}/manifest.json")
    };
    let manifest = state
        .release_manifest_cache
        .fetch_manifest(&probe_url, true)
        .await
        .map_err(|e| ApiError::BadRequest(format!("Mirror probe failed ({probe_url}): {e}")))?;
    Ok(json!({
        "probe_url": probe_url,
        "manifest": manifest,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_manifest_filters_unsafe_urls_and_paths() {
        let raw = ClientReleaseManifest {
            version: "1.5.5".to_owned(),
            tag: "1.5.5".to_owned(),
            published_at: String::new(),
            synced_at: String::new(),
            release_notes_url: "javascript:alert(1)".to_owned(),
            base_url: "https://downloads.example.com/rustdesk/1.5.5".to_owned(),
            sha256sums_url: "https://downloads.example.com/rustdesk/1.5.5/SHA256SUMS.txt"
                .to_owned(),
            assets: vec![
                ClientReleaseAsset {
                    filename: "rustdesk-1.5.5-x86_64.exe".to_owned(),
                    platform: "windows".to_owned(),
                    arch: "x86_64".to_owned(),
                    format: "exe".to_owned(),
                    size: 1024,
                    sha256: "abc".to_owned(),
                    url: "https://downloads.example.com/rustdesk/1.5.5/rustdesk-1.5.5-x86_64.exe"
                        .to_owned(),
                },
                ClientReleaseAsset {
                    filename: "evil.exe".to_owned(),
                    platform: "windows".to_owned(),
                    arch: "x86_64".to_owned(),
                    format: "exe".to_owned(),
                    size: 1024,
                    sha256: "def".to_owned(),
                    url: "http://insecure.example.com/evil.exe".to_owned(),
                },
                ClientReleaseAsset {
                    filename: "../escape.exe".to_owned(),
                    platform: "windows".to_owned(),
                    arch: "x86_64".to_owned(),
                    format: "exe".to_owned(),
                    size: 1024,
                    sha256: "ghi".to_owned(),
                    url: "https://downloads.example.com/rustdesk/1.5.5/escape.exe".to_owned(),
                },
            ],
        };
        let sanitized = sanitize_manifest(raw).expect("valid manifest");
        assert!(sanitized.release_notes_url.is_empty());
        assert_eq!(sanitized.assets.len(), 1);
        assert_eq!(sanitized.assets[0].filename, "rustdesk-1.5.5-x86_64.exe");
    }
}
