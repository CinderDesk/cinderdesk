use crate::error::ApiError;
use cinder_core::{hash_password, normalize_identifier, verify_password};
use dashmap::{DashMap, DashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_TRACKED_KEYS: usize = 16_384;
/// Hard safety cap above `MAX_TRACKED_KEYS` when every tracked slot is actively locked/in-flight.
const HARD_MAX_TRACKED_KEYS: usize = MAX_TRACKED_KEYS * 2;
/// Maximum byte length accepted for login usernames before normalization/bucketing (P0-05).
pub const MAX_LOGIN_USERNAME_BYTES: usize = 256;
/// Maximum byte length accepted for passwords before Argon2 hashing/verification (P0-05 / P1-15).
pub const MAX_LOGIN_PASSWORD_BYTES: usize = 1024;
const FALLBACK_DUMMY_ARGON2_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Normalizes a client IP string into a rate-limit bucket key (P0-05):
/// - Canonicalizes IPv4-mapped IPv6 (`::ffff:1.2.3.4` -> `1.2.3.4`).
/// - Keeps IPv4 addresses at `/32` granularity.
/// - Collapses IPv6 addresses to their `/64` prefix so rotating interface IDs in a standard
///   `/64` allocation cannot bypass IP rate limits.
#[must_use]
pub fn normalize_rate_limit_ip(raw_ip: Option<&str>) -> String {
    let Some(trimmed) = raw_ip.map(str::trim).filter(|s| !s.is_empty()) else {
        return "unknown".to_owned();
    };
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                let prefix = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
                format!("{prefix}/64")
            }
        },
        Err(_) => trimmed.chars().take(64).collect(),
    }
}

/// Lazily initialized valid Argon2id hash with the exact same parameters as `cinder_core::hash_password`,
/// used to equalize password-verification latency for nonexistent, disabled, or passwordless accounts (N08).
pub fn dummy_password_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY
        .get_or_init(|| {
            hash_password("cinderdesk-dummy-timing-equalizer")
                .unwrap_or_else(|_| FALLBACK_DUMMY_ARGON2_HASH.to_owned())
        })
        .as_str()
}

/// Bounded per-key fixed-window rate limiter (used for anonymous `/api/audit/alarm` and
/// forced-password-change challenge throttling, N06 / M03 / P0-05 / P1-15).
#[derive(Debug)]
pub struct FixedWindowRateLimiter {
    window: Duration,
    max_requests: u32,
    entries: DashMap<String, (Instant, u32)>,
}

impl FixedWindowRateLimiter {
    #[must_use]
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            window,
            max_requests: max_requests.max(1),
            entries: DashMap::new(),
        }
    }

    /// Checks and records one request for `key`. Returns `Err(retry_after_secs)` when limited.
    pub fn check_and_record(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        if self.entries.len() >= MAX_TRACKED_KEYS {
            self.entries
                .retain(|_, (started, _)| now.saturating_duration_since(*started) < self.window);
            if self.entries.len() >= MAX_TRACKED_KEYS {
                // P0-05: Never blindly evict actively rate-limited entries (`count >= max_requests`).
                // Evict only lowest-count / oldest non-saturated entries first.
                let mut candidates: Vec<(String, u32, Instant)> = self
                    .entries
                    .iter()
                    .filter(|e| e.value().1 < self.max_requests)
                    .map(|e| (e.key().clone(), e.value().1, e.value().0))
                    .collect();
                candidates.sort_by_key(|(_, count, started)| (*count, *started));
                for (k, _, _) in candidates.into_iter().take(64) {
                    let _ = self
                        .entries
                        .remove_if(&k, |_, (_, count)| *count < self.max_requests);
                }
            }
            if self.entries.len() >= HARD_MAX_TRACKED_KEYS && !self.entries.contains_key(key) {
                return Err(1);
            }
        }

        let mut entry = self.entries.entry(key.to_owned()).or_insert((now, 0));
        let (started, count) = entry.value_mut();
        if now.saturating_duration_since(*started) >= self.window {
            *started = now;
            *count = 1;
            return Ok(());
        }
        if *count >= self.max_requests {
            let elapsed = now.saturating_duration_since(*started);
            let remaining = self.window.saturating_sub(elapsed).as_secs().max(1);
            return Err(remaining);
        }
        *count = count.saturating_add(1);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct BucketState {
    window_started: Instant,
    failures: u32,
    in_flight: u32,
    locked_until: Option<Instant>,
}

/// Password login brute-force & Argon2 concurrency protection across `/admin/api/auth/login`
/// and `/api/login` (N08 + M01 + P0-05 + P1-15):
///
/// 1. **Global Argon2 concurrency semaphore** is acquired FIRST so saturated bursts never
///    pollute rate-limit maps or exceed worst-case memory/CPU bounds.
/// 2. **Per-IP window cap** (IPv6 `/64` normalized) is checked BEFORE per-account maps so a
///    rate-limited IP cannot flood `pair_buckets` or `distributed_account_buckets` with random
///    usernames.
/// 3. **Per-`(username, ip)` lockout** prevents an attacker from locking out a legitimate admin
///    signing in from another IP address (account-DoS defense).
/// 4. **Looser per-`username` distributed cap** bounds distributed guessing across many IPs.
/// 5. **Protected eviction** never evicts `locked_until > now` or `in_flight > 0` buckets.
/// 6. **Unified guarded Argon2 helpers** (`verify_password_guarded` / `hash_password_guarded`)
///    ensure every Argon2 operation in `cinder-api` enforces password length caps and holds an
///    `OwnedSemaphorePermit`.
#[derive(Debug)]
pub struct PasswordLoginRateLimiter {
    pair_max_failures: u32,
    pair_window: Duration,
    base_lockout: Duration,
    max_lockout: Duration,
    ip_max_failures: u32,
    ip_window: Duration,
    distributed_account_max_failures: u32,
    distributed_account_window: Duration,
    pair_buckets: DashMap<String, BucketState>,
    ip_buckets: DashMap<String, BucketState>,
    distributed_account_buckets: DashMap<String, BucketState>,
    argon2_semaphore: Arc<Semaphore>,
    challenge_in_flight: DashSet<String>,
    challenge_rate_limiter: FixedWindowRateLimiter,
    last_prune_at: std::sync::Mutex<Instant>,
}

impl Default for PasswordLoginRateLimiter {
    fn default() -> Self {
        let max_argon2 = std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(2))
            .unwrap_or(8)
            .clamp(4, 32);
        Self::new_with_limits(
            5,
            Duration::from_secs(15 * 60),
            Duration::from_secs(30),
            Duration::from_secs(15 * 60),
            20,
            Duration::from_secs(5 * 60),
            50,
            Duration::from_secs(15 * 60),
            max_argon2,
        )
    }
}

impl PasswordLoginRateLimiter {
    #[must_use]
    pub fn new(
        pair_max_failures: u32,
        pair_window: Duration,
        base_lockout: Duration,
        max_lockout: Duration,
        ip_max_failures: u32,
        ip_window: Duration,
    ) -> Self {
        let max_argon2 = std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(2))
            .unwrap_or(8)
            .clamp(4, 32);
        Self::new_with_limits(
            pair_max_failures,
            pair_window,
            base_lockout,
            max_lockout,
            ip_max_failures,
            ip_window,
            pair_max_failures.saturating_mul(10).max(20),
            pair_window,
            max_argon2,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new_with_limits(
        pair_max_failures: u32,
        pair_window: Duration,
        base_lockout: Duration,
        max_lockout: Duration,
        ip_max_failures: u32,
        ip_window: Duration,
        distributed_account_max_failures: u32,
        distributed_account_window: Duration,
        max_concurrent_argon2: usize,
    ) -> Self {
        Self {
            pair_max_failures: pair_max_failures.max(1),
            pair_window,
            base_lockout: base_lockout.max(Duration::from_secs(1)),
            max_lockout: max_lockout.max(base_lockout).max(Duration::from_secs(1)),
            ip_max_failures: ip_max_failures.max(1),
            ip_window,
            distributed_account_max_failures: distributed_account_max_failures.max(1),
            distributed_account_window,
            pair_buckets: DashMap::new(),
            ip_buckets: DashMap::new(),
            distributed_account_buckets: DashMap::new(),
            argon2_semaphore: Arc::new(Semaphore::new(max_concurrent_argon2.max(1))),
            challenge_in_flight: DashSet::new(),
            challenge_rate_limiter: FixedWindowRateLimiter::new(5, Duration::from_secs(10 * 60)),
            last_prune_at: std::sync::Mutex::new(Instant::now()),
        }
    }

    /// Atomically acquires a global Argon2 permit and reserves per-IP, per-`(username, ip)`,
    /// and per-`username` distributed slots (P0-05).
    ///
    /// - Normalizes `username` via `cinder_core::normalize_identifier` (full Unicode case-folding,
    ///   matching `users.username_norm` in SQLite and PostgreSQL).
    /// - Normalizes `client_ip` with IPv6 `/64` prefix bucketing.
    /// - Checks `argon2_semaphore` and `ip_buckets` BEFORE inserting into account maps so
    ///   rate-limited or saturated traffic cannot pollute account buckets or evict active locks.
    pub fn try_begin_attempt(
        self: &Arc<Self>,
        username: &str,
        client_ip: Option<&str>,
    ) -> Result<LoginAttemptPermit, u64> {
        let now = Instant::now();
        self.prune_if_needed(now);

        // 1. Acquire global Argon2 concurrency permit FIRST (non-blocking shed on saturation).
        let Ok(argon2_permit) = Arc::clone(&self.argon2_semaphore).try_acquire_owned() else {
            return Err(1);
        };

        let username_norm = normalize_identifier(username);
        let username_key: String = if username_norm.len() > MAX_LOGIN_USERNAME_BYTES {
            username_norm
                .chars()
                .take(MAX_LOGIN_USERNAME_BYTES)
                .collect()
        } else {
            username_norm
        };
        let ip_key = normalize_rate_limit_ip(client_ip);
        let pair_key = format!("{username_key}\0{ip_key}");

        // 2. Reserve per-IP slot BEFORE touching per-account maps (prevents random-username flood
        //    from a blocked IP polluting `pair_buckets` / `distributed_account_buckets`).
        Self::reserve_bucket(
            &self.ip_buckets,
            &ip_key,
            now,
            self.ip_max_failures,
            self.ip_window,
            self.base_lockout,
        )?;

        // 3. Reserve per-(username, ip) slot atomically.
        if let Err(retry) = Self::reserve_bucket(
            &self.pair_buckets,
            &pair_key,
            now,
            self.pair_max_failures,
            self.pair_window,
            self.base_lockout,
        ) {
            Self::release_in_flight_and_cleanup(&self.ip_buckets, &ip_key);
            return Err(retry);
        }

        // 4. Reserve looser per-username distributed slot atomically.
        if let Err(retry) = Self::reserve_bucket(
            &self.distributed_account_buckets,
            &username_key,
            now,
            self.distributed_account_max_failures,
            self.distributed_account_window,
            self.base_lockout,
        ) {
            Self::release_in_flight_and_cleanup(&self.pair_buckets, &pair_key);
            Self::release_in_flight_and_cleanup(&self.ip_buckets, &ip_key);
            return Err(retry);
        }

        Ok(LoginAttemptPermit {
            limiter: Arc::clone(self),
            username_norm: username_key,
            ip_key,
            pair_key,
            _argon2_permit: Some(argon2_permit),
            resolved: false,
        })
    }

    /// Acquires a global Argon2 concurrency permit without mutating password-login failure
    /// buckets (re-audit P2-08).
    pub fn try_acquire_argon2_permit(&self) -> Result<OwnedSemaphorePermit, u64> {
        Arc::clone(&self.argon2_semaphore)
            .try_acquire_owned()
            .map_err(|_| 1)
    }

    /// Guards a pre-auth password-change challenge against concurrent replay and repeated
    /// Argon2 brute-force/DoS (P1-15): allows at most 1 in-flight request and 5 total attempts
    /// per 10-minute window per `challenge_hash`.
    pub fn try_begin_challenge_attempt(
        self: &Arc<Self>,
        challenge_hash: &str,
    ) -> Result<ChallengeAttemptGuard, u64> {
        if !self.challenge_in_flight.insert(challenge_hash.to_owned()) {
            return Err(1);
        }
        let guard = ChallengeAttemptGuard {
            limiter: Arc::clone(self),
            challenge_hash: challenge_hash.to_owned(),
        };
        self.challenge_rate_limiter
            .check_and_record(challenge_hash)?;
        Ok(guard)
    }

    /// Verifies a password on the blocking pool while holding a global Argon2 concurrency
    /// permit and enforcing `MAX_LOGIN_PASSWORD_BYTES` (P0-05 / P1-15).
    pub async fn verify_password_guarded(
        &self,
        password: String,
        existing_hash: String,
    ) -> Result<bool, ApiError> {
        if password.len() > MAX_LOGIN_PASSWORD_BYTES {
            return Ok(false);
        }
        let permit = self.try_acquire_argon2_permit().map_err(|secs| {
            ApiError::TooManyRequests(format!(
                "Too many password verification requests; try again in {secs} seconds"
            ))
        })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_password(&password, &existing_hash)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("password verification task failed: {e}")))
    }

    /// Hashes a password with Argon2id on the blocking pool while holding a global Argon2
    /// concurrency permit and enforcing `MAX_LOGIN_PASSWORD_BYTES` (P0-05 / P1-15).
    pub async fn hash_password_guarded(&self, password: String) -> Result<String, ApiError> {
        if password.len() > MAX_LOGIN_PASSWORD_BYTES {
            return Err(ApiError::BadRequest(format!(
                "Password must be at most {MAX_LOGIN_PASSWORD_BYTES} bytes"
            )));
        }
        let permit = self.try_acquire_argon2_permit().map_err(|secs| {
            ApiError::TooManyRequests(format!(
                "Too many password hashing requests; try again in {secs} seconds"
            ))
        })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_password(&password)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("password hash task failed: {e}")))?
        .map_err(|e| ApiError::Internal(format!("password hash failed: {e}")))
    }

    /// Verifies a password on the blocking pool under an already-acquired `LoginAttemptPermit`
    /// (which already owns an Argon2 semaphore permit).
    pub async fn verify_password_with_login_permit(
        password: String,
        existing_hash: String,
        _permit: &LoginAttemptPermit,
    ) -> Result<bool, String> {
        if password.len() > MAX_LOGIN_PASSWORD_BYTES {
            return Ok(false);
        }
        tokio::task::spawn_blocking(move || verify_password(&password, &existing_hash))
            .await
            .map_err(|e| format!("password verification task failed: {e}"))
    }

    fn reserve_bucket(
        map: &DashMap<String, BucketState>,
        key: &str,
        now: Instant,
        max_failures: u32,
        window: Duration,
        base_lockout: Duration,
    ) -> Result<(), u64> {
        if map.len() >= HARD_MAX_TRACKED_KEYS && !map.contains_key(key) {
            return Err(1);
        }
        let mut entry = map.entry(key.to_owned()).or_insert(BucketState {
            window_started: now,
            failures: 0,
            in_flight: 0,
            locked_until: None,
        });
        let st = entry.value_mut();

        if let Some(until) = st.locked_until {
            if until > now {
                return Err(until.saturating_duration_since(now).as_secs().max(1));
            }
            st.locked_until = None;
            if now.saturating_duration_since(st.window_started) >= window && st.in_flight == 0 {
                st.window_started = now;
                st.failures = 0;
            }
        } else if now.saturating_duration_since(st.window_started) >= window && st.in_flight == 0 {
            st.window_started = now;
            st.failures = 0;
        }

        if st.failures.saturating_add(st.in_flight) >= max_failures {
            let remaining = if st.failures >= max_failures {
                window
                    .saturating_sub(now.saturating_duration_since(st.window_started))
                    .as_secs()
                    .max(1)
            } else {
                base_lockout.as_secs().max(1)
            };
            return Err(remaining);
        }

        st.in_flight = st.in_flight.saturating_add(1);
        Ok(())
    }

    fn release_in_flight_and_cleanup(map: &DashMap<String, BucketState>, key: &str) {
        use dashmap::mapref::entry::Entry;
        if let Entry::Occupied(mut occ) = map.entry(key.to_owned()) {
            let st = occ.get_mut();
            st.in_flight = st.in_flight.saturating_sub(1);
            if st.in_flight == 0 && st.failures == 0 && st.locked_until.is_none() {
                occ.remove();
            }
        }
    }

    fn commit_failure_bucket(
        map: &DashMap<String, BucketState>,
        key: &str,
        now: Instant,
        max_failures: u32,
        window: Duration,
        base_lockout: Option<Duration>,
        max_lockout: Duration,
    ) {
        let mut entry = map.entry(key.to_owned()).or_insert(BucketState {
            window_started: now,
            failures: 0,
            in_flight: 0,
            locked_until: None,
        });
        let st = entry.value_mut();
        st.in_flight = st.in_flight.saturating_sub(1);
        if now.saturating_duration_since(st.window_started) >= window
            && st.locked_until.is_none_or(|until| until <= now)
        {
            st.window_started = now;
            st.failures = 0;
            st.locked_until = None;
        }
        st.failures = st.failures.saturating_add(1);
        if let Some(base) = base_lockout
            && st.failures >= max_failures
        {
            let exp = st.failures.saturating_sub(max_failures).min(10);
            let factor = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
            let backoff = base.saturating_mul(factor).min(max_lockout);
            st.locked_until = Some(now + backoff);
        }
    }

    fn finish_success(&self, pair_key: &str, ip_key: &str, username_norm: &str) {
        // Release in-flight on IP and distributed buckets (cleaning up empty entries);
        // clear `(username, ip)` failure history and remove if idle.
        Self::release_in_flight_and_cleanup(&self.ip_buckets, ip_key);
        Self::release_in_flight_and_cleanup(&self.distributed_account_buckets, username_norm);
        use dashmap::mapref::entry::Entry;
        if let Entry::Occupied(mut occ) = self.pair_buckets.entry(pair_key.to_owned()) {
            let st = occ.get_mut();
            st.in_flight = st.in_flight.saturating_sub(1);
            st.failures = 0;
            st.locked_until = None;
            if st.in_flight == 0 {
                occ.remove();
            }
        }
    }

    fn finish_failure(&self, pair_key: &str, ip_key: &str, username_norm: &str) {
        let now = Instant::now();
        Self::commit_failure_bucket(
            &self.pair_buckets,
            pair_key,
            now,
            self.pair_max_failures,
            self.pair_window,
            Some(self.base_lockout),
            self.max_lockout,
        );
        Self::commit_failure_bucket(
            &self.ip_buckets,
            ip_key,
            now,
            self.ip_max_failures,
            self.ip_window,
            None,
            self.max_lockout,
        );
        Self::commit_failure_bucket(
            &self.distributed_account_buckets,
            username_norm,
            now,
            self.distributed_account_max_failures,
            self.distributed_account_window,
            Some(self.base_lockout),
            self.max_lockout,
        );
    }

    fn finish_abort(&self, pair_key: &str, ip_key: &str, username_norm: &str) {
        Self::release_in_flight_and_cleanup(&self.pair_buckets, pair_key);
        Self::release_in_flight_and_cleanup(&self.ip_buckets, ip_key);
        Self::release_in_flight_and_cleanup(&self.distributed_account_buckets, username_norm);
    }

    fn prune_map(map: &DashMap<String, BucketState>, now: Instant, window: Duration) {
        if map.len() < MAX_TRACKED_KEYS {
            return;
        }
        map.retain(|_, st| {
            st.in_flight > 0
                || st.locked_until.is_some_and(|u| u > now)
                || (st.failures > 0 && now.saturating_duration_since(st.window_started) < window)
        });
        if map.len() >= MAX_TRACKED_KEYS {
            // P0-05: NEVER evict actively locked (`locked_until > now`) or `in_flight > 0` buckets.
            // Prefer evicting lowest-failure / oldest unlocked buckets first.
            let mut candidates: Vec<(String, u32, Instant)> = map
                .iter()
                .filter(|entry| {
                    let st = entry.value();
                    st.in_flight == 0 && st.locked_until.is_none_or(|u| u <= now)
                })
                .map(|entry| {
                    let st = entry.value();
                    (entry.key().clone(), st.failures, st.window_started)
                })
                .collect();
            candidates.sort_by_key(|(_, failures, started)| (*failures, *started));
            for (k, _, _) in candidates.into_iter().take(64) {
                let _ = map.remove_if(&k, |_, st| {
                    st.in_flight == 0 && st.locked_until.is_none_or(|u| u <= now)
                });
            }
        }
    }

    fn prune_if_needed(&self, now: Instant) {
        if self.pair_buckets.len() < MAX_TRACKED_KEYS
            && self.ip_buckets.len() < MAX_TRACKED_KEYS
            && self.distributed_account_buckets.len() < MAX_TRACKED_KEYS
        {
            return;
        }
        // Throttle full-table prune scans above 16,384 keys to at most once per second so
        // sustained credential-stuffing floods cannot burn O(N) CPU on every login request.
        if let Ok(mut last) = self.last_prune_at.try_lock() {
            if now.saturating_duration_since(*last) < Duration::from_secs(1) {
                return;
            }
            *last = now;
        } else {
            return;
        }
        Self::prune_map(&self.pair_buckets, now, self.pair_window);
        Self::prune_map(&self.ip_buckets, now, self.ip_window);
        Self::prune_map(
            &self.distributed_account_buckets,
            now,
            self.distributed_account_window,
        );
    }
}

/// RAII guard preventing concurrent Argon2 replay on the same `WebForcePwChange` challenge (P1-15).
#[derive(Debug)]
pub struct ChallengeAttemptGuard {
    limiter: Arc<PasswordLoginRateLimiter>,
    challenge_hash: String,
}

impl Drop for ChallengeAttemptGuard {
    fn drop(&mut self) {
        self.limiter
            .challenge_in_flight
            .remove(&self.challenge_hash);
    }
}

/// RAII guard for a reserved password-login attempt + Argon2 concurrency permit (M01).
///
/// Guarantees in-flight slots and Argon2 permits are always released even if the request is
/// cancelled mid-verification. Unresolved drops count as a failed attempt by default; call
/// `succeed()` on valid password or `abort()` on internal 5xx errors.
#[derive(Debug)]
pub struct LoginAttemptPermit {
    limiter: Arc<PasswordLoginRateLimiter>,
    username_norm: String,
    ip_key: String,
    pair_key: String,
    _argon2_permit: Option<OwnedSemaphorePermit>,
    resolved: bool,
}

impl LoginAttemptPermit {
    pub fn succeed(mut self) {
        self.resolved = true;
        self._argon2_permit.take();
        self.limiter
            .finish_success(&self.pair_key, &self.ip_key, &self.username_norm);
    }

    pub fn fail(mut self) {
        self.resolved = true;
        self._argon2_permit.take();
        self.limiter
            .finish_failure(&self.pair_key, &self.ip_key, &self.username_norm);
    }

    pub fn abort(mut self) {
        self.resolved = true;
        self._argon2_permit.take();
        self.limiter
            .finish_abort(&self.pair_key, &self.ip_key, &self.username_norm);
    }
}

impl Drop for LoginAttemptPermit {
    fn drop(&mut self) {
        if !self.resolved {
            self.resolved = true;
            self._argon2_permit.take();
            self.limiter
                .finish_failure(&self.pair_key, &self.ip_key, &self.username_norm);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_05_unicode_case_folding_and_ipv6_slash64_share_buckets() {
        let limiter = Arc::new(PasswordLoginRateLimiter::new_with_limits(
            2,
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(300),
            20,
            Duration::from_secs(60),
            50,
            Duration::from_secs(60),
            4,
        ));

        // Two failures using different Unicode cases and different IPv6 addresses in the same /64
        let p1 = limiter
            .try_begin_attempt("Müller", Some("2001:db8:abcd:0001::1"))
            .unwrap();
        p1.fail();

        let p2 = limiter
            .try_begin_attempt("MÜLLER", Some("2001:db8:abcd:0001:ffff::99"))
            .unwrap();
        p2.fail();

        // Third attempt with lowercase + third IPv6 address in the same /64 MUST be locked out!
        assert!(
            limiter
                .try_begin_attempt("müller", Some("2001:db8:abcd:0001::dead"))
                .is_err(),
            "P0-05: Unicode case variants within same IPv6 /64 must hit shared lockout bucket"
        );
    }

    #[test]
    fn p0_05_blocked_ip_and_saturated_semaphore_do_not_pollute_account_buckets() {
        let limiter = Arc::new(PasswordLoginRateLimiter::new_with_limits(
            5,
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(300),
            1,
            Duration::from_secs(60),
            50,
            Duration::from_secs(60),
            1,
        ));

        // Exhaust IP limit (1 failure)
        let p1 = limiter
            .try_begin_attempt("victim", Some("203.0.113.50"))
            .unwrap();
        p1.fail();
        assert_eq!(limiter.pair_buckets.len(), 1);
        assert_eq!(limiter.distributed_account_buckets.len(), 1);

        // Blocked IP spamming random usernames MUST NOT insert any new pair/distributed buckets
        for i in 0..50 {
            assert!(
                limiter
                    .try_begin_attempt(&format!("rand_{i}"), Some("203.0.113.50"))
                    .is_err()
            );
        }
        assert_eq!(limiter.pair_buckets.len(), 1);
        assert_eq!(limiter.distributed_account_buckets.len(), 1);

        // Hold the sole Argon2 permit; new attempts from other IPs MUST NOT create buckets
        let _held = limiter.try_acquire_argon2_permit().unwrap();
        assert!(
            limiter
                .try_begin_attempt("other_user", Some("198.51.100.1"))
                .is_err()
        );
        assert_eq!(limiter.ip_buckets.len(), 1);
        assert_eq!(limiter.pair_buckets.len(), 1);
    }

    #[test]
    fn p0_05_prune_never_evicts_actively_locked_bucket() {
        let map: DashMap<String, BucketState> = DashMap::new();
        let now = Instant::now();
        let locked_key = "admin\x00198.51.100.10".to_owned();
        map.insert(
            locked_key.clone(),
            BucketState {
                window_started: now,
                failures: 5,
                in_flight: 0,
                locked_until: Some(now + Duration::from_secs(300)),
            },
        );
        for i in 0..MAX_TRACKED_KEYS {
            map.insert(
                format!("noise_{i}\x00198.51.100.11"),
                BucketState {
                    window_started: now,
                    failures: 1,
                    in_flight: 0,
                    locked_until: None,
                },
            );
        }
        PasswordLoginRateLimiter::prune_map(&map, now, Duration::from_secs(900));
        assert!(
            map.contains_key(&locked_key),
            "P0-05: actively locked bucket MUST survive eviction under table pressure"
        );
        assert!(map.len() < MAX_TRACKED_KEYS);
    }

    #[test]
    fn p1_15_challenge_attempt_blocks_concurrent_replay_and_caps_attempts() {
        let limiter = Arc::new(PasswordLoginRateLimiter::default());
        let g1 = limiter.try_begin_challenge_attempt("hash-1").unwrap();
        assert!(
            limiter.try_begin_challenge_attempt("hash-1").is_err(),
            "P1-15: concurrent replay of same challenge must be rejected"
        );
        drop(g1);
        for _ in 0..4 {
            let g = limiter.try_begin_challenge_attempt("hash-1").unwrap();
            drop(g);
        }
        assert!(
            limiter.try_begin_challenge_attempt("hash-1").is_err(),
            "P1-15: 6th attempt on same challenge must be rate-limited"
        );
    }
}
