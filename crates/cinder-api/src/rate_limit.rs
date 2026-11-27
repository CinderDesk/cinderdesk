use cinder_core::hash_password;
use dashmap::DashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_TRACKED_KEYS: usize = 16_384;
const FALLBACK_DUMMY_ARGON2_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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

/// Bounded per-key fixed-window rate limiter (used for anonymous `/api/audit/alarm`, N06 / M03).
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
                let mut to_remove = Vec::with_capacity(64);
                for entry in self.entries.iter().take(64) {
                    to_remove.push(entry.key().clone());
                }
                for k in to_remove {
                    self.entries.remove(&k);
                }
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
/// and `/api/login` (N08 + M01):
///
/// 1. **Atomic slot reservation (`try_begin_attempt`)**: reserves an `in_flight` slot BEFORE
///    spawning Argon2 so concurrent bursts cannot bypass per-`(username, ip)`, per-`ip`, or
///    per-`username` distributed limits.
/// 2. **Per-`(username, ip)` lockout** prevents an attacker from locking out a legitimate admin
///    signing in from another IP address (account-DoS defense).
/// 3. **Per-`ip` window cap** bounds credential stuffing & random-username floods from a single IP.
/// 4. **Looser per-`username` distributed cap** bounds distributed guessing across many IPs without
///    letting a single attacker IP saturate it (since `(username, ip)` stops any one IP early).
/// 5. **Global Argon2 concurrency semaphore** caps simultaneous Argon2id verifications (19 MiB each)
///    to bound worst-case memory and CPU usage under unauthenticated bursts.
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
        }
    }

    /// Atomically checks all rate limits AND reserves an in-flight slot + global Argon2
    /// concurrency permit. Returns `Err(retry_after_secs)` immediately on saturation.
    pub fn try_begin_attempt(
        self: &Arc<Self>,
        username_norm: &str,
        client_ip: Option<&str>,
    ) -> Result<LoginAttemptPermit, u64> {
        let now = Instant::now();
        self.prune_if_needed(now);

        let ip_key = client_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let pair_key = format!("{username_norm}\0{ip_key}");

        // 1. Reserve per-(username, ip) slot atomically.
        Self::reserve_bucket(
            &self.pair_buckets,
            &pair_key,
            now,
            self.pair_max_failures,
            self.pair_window,
            self.base_lockout,
        )?;

        // 2. Reserve per-IP slot atomically.
        if let Err(retry) = Self::reserve_bucket(
            &self.ip_buckets,
            ip_key,
            now,
            self.ip_max_failures,
            self.ip_window,
            self.base_lockout,
        ) {
            Self::release_in_flight_only(&self.pair_buckets, &pair_key);
            return Err(retry);
        }

        // 3. Reserve looser per-username distributed slot atomically.
        if let Err(retry) = Self::reserve_bucket(
            &self.distributed_account_buckets,
            username_norm,
            now,
            self.distributed_account_max_failures,
            self.distributed_account_window,
            self.base_lockout,
        ) {
            Self::release_in_flight_only(&self.ip_buckets, ip_key);
            Self::release_in_flight_only(&self.pair_buckets, &pair_key);
            return Err(retry);
        }

        // 4. Acquire global Argon2 concurrency permit (non-blocking shed on saturation).
        let Ok(argon2_permit) = Arc::clone(&self.argon2_semaphore).try_acquire_owned() else {
            Self::release_in_flight_only(&self.distributed_account_buckets, username_norm);
            Self::release_in_flight_only(&self.ip_buckets, ip_key);
            Self::release_in_flight_only(&self.pair_buckets, &pair_key);
            return Err(1);
        };

        Ok(LoginAttemptPermit {
            limiter: Arc::clone(self),
            username_norm: username_norm.to_owned(),
            ip_key: ip_key.to_owned(),
            pair_key,
            _argon2_permit: Some(argon2_permit),
            resolved: false,
        })
    }

    fn reserve_bucket(
        map: &DashMap<String, BucketState>,
        key: &str,
        now: Instant,
        max_failures: u32,
        window: Duration,
        base_lockout: Duration,
    ) -> Result<(), u64> {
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

    fn release_in_flight_only(map: &DashMap<String, BucketState>, key: &str) {
        if let Some(mut entry) = map.get_mut(key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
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
        // Release in-flight on IP and distributed buckets; clear `(username, ip)` failure history.
        Self::release_in_flight_only(&self.ip_buckets, ip_key);
        Self::release_in_flight_only(&self.distributed_account_buckets, username_norm);
        if let Some(mut entry) = self.pair_buckets.get_mut(pair_key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            entry.failures = 0;
            entry.locked_until = None;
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
        Self::release_in_flight_only(&self.pair_buckets, pair_key);
        Self::release_in_flight_only(&self.ip_buckets, ip_key);
        Self::release_in_flight_only(&self.distributed_account_buckets, username_norm);
    }

    fn prune_map(map: &DashMap<String, BucketState>, now: Instant, window: Duration) {
        if map.len() < MAX_TRACKED_KEYS {
            return;
        }
        map.retain(|_, st| {
            st.in_flight > 0
                || st.locked_until.is_some_and(|u| u > now)
                || now.saturating_duration_since(st.window_started) < window
        });
        if map.len() >= MAX_TRACKED_KEYS {
            let mut to_remove = Vec::with_capacity(64);
            for entry in map.iter() {
                if entry.value().in_flight == 0 {
                    to_remove.push(entry.key().clone());
                    if to_remove.len() >= 64 {
                        break;
                    }
                }
            }
            for k in to_remove {
                map.remove(&k);
            }
        }
    }

    fn prune_if_needed(&self, now: Instant) {
        Self::prune_map(&self.pair_buckets, now, self.pair_window);
        Self::prune_map(&self.ip_buckets, now, self.ip_window);
        Self::prune_map(
            &self.distributed_account_buckets,
            now,
            self.distributed_account_window,
        );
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
