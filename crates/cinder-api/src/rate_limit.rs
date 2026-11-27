use cinder_core::hash_password;
use dashmap::DashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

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

/// Bounded per-key fixed-window rate limiter (used for anonymous `/api/audit/alarm`, N06).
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
                // Evict arbitrary excess keys to guarantee bounded memory under IP-spray attacks.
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
struct AccountFailureState {
    window_started: Instant,
    failures: u32,
    locked_until: Option<Instant>,
}

/// Password login brute-force protection with per-account exponential backoff and per-IP failure
/// window caps across `/admin/api/auth/login` and `/api/login` (N08).
#[derive(Debug)]
pub struct PasswordLoginRateLimiter {
    account_max_failures: u32,
    account_window: Duration,
    base_lockout: Duration,
    max_lockout: Duration,
    ip_max_failures: u32,
    ip_window: Duration,
    accounts: DashMap<String, AccountFailureState>,
    ip_failures: DashMap<String, (Instant, u32)>,
}

impl Default for PasswordLoginRateLimiter {
    fn default() -> Self {
        Self::new(
            5,
            Duration::from_secs(15 * 60),
            Duration::from_secs(30),
            Duration::from_secs(15 * 60),
            20,
            Duration::from_secs(5 * 60),
        )
    }
}

impl PasswordLoginRateLimiter {
    #[must_use]
    pub fn new(
        account_max_failures: u32,
        account_window: Duration,
        base_lockout: Duration,
        max_lockout: Duration,
        ip_max_failures: u32,
        ip_window: Duration,
    ) -> Self {
        Self {
            account_max_failures: account_max_failures.max(1),
            account_window,
            base_lockout: base_lockout.max(Duration::from_secs(1)),
            max_lockout: max_lockout.max(base_lockout).max(Duration::from_secs(1)),
            ip_max_failures: ip_max_failures.max(1),
            ip_window,
            accounts: DashMap::new(),
            ip_failures: DashMap::new(),
        }
    }

    /// Checks whether the normalized username or client IP is currently throttled before running
    /// Argon2. Returns `Err(retry_after_secs)` if blocked.
    pub fn check(&self, username_norm: &str, client_ip: Option<&str>) -> Result<(), u64> {
        let now = Instant::now();
        if let Some(acc) = self.accounts.get(username_norm)
            && let Some(until) = acc.locked_until
            && until > now
        {
            return Err(until.saturating_duration_since(now).as_secs().max(1));
        }

        if let Some(ip) = client_ip
            && let Some(ip_state) = self.ip_failures.get(ip)
        {
            let (started, count) = *ip_state.value();
            if now.saturating_duration_since(started) < self.ip_window
                && count >= self.ip_max_failures
            {
                let remaining = self
                    .ip_window
                    .saturating_sub(now.saturating_duration_since(started))
                    .as_secs()
                    .max(1);
                return Err(remaining);
            }
        }
        Ok(())
    }

    /// Records a failed password attempt for `username_norm` and optional `client_ip`.
    pub fn record_failure(&self, username_norm: &str, client_ip: Option<&str>) {
        let now = Instant::now();
        self.prune_if_needed(now);

        let mut acc =
            self.accounts
                .entry(username_norm.to_owned())
                .or_insert(AccountFailureState {
                    window_started: now,
                    failures: 0,
                    locked_until: None,
                });
        let st = acc.value_mut();
        if now.saturating_duration_since(st.window_started) >= self.account_window
            && st.locked_until.is_none_or(|until| until <= now)
        {
            st.window_started = now;
            st.failures = 0;
            st.locked_until = None;
        }
        st.failures = st.failures.saturating_add(1);
        if st.failures >= self.account_max_failures {
            let exp = st
                .failures
                .saturating_sub(self.account_max_failures)
                .min(10);
            let factor = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
            let backoff = self
                .base_lockout
                .saturating_mul(factor)
                .min(self.max_lockout);
            st.locked_until = Some(now + backoff);
        }
        drop(acc);

        if let Some(ip) = client_ip {
            let mut ip_entry = self.ip_failures.entry(ip.to_owned()).or_insert((now, 0));
            let (started, count) = ip_entry.value_mut();
            if now.saturating_duration_since(*started) >= self.ip_window {
                *started = now;
                *count = 1;
            } else {
                *count = count.saturating_add(1);
            }
        }
    }

    /// Clears per-account failure backoff after a valid password verification.
    pub fn record_success(&self, username_norm: &str) {
        self.accounts.remove(username_norm);
    }

    fn prune_if_needed(&self, now: Instant) {
        if self.accounts.len() >= MAX_TRACKED_KEYS {
            self.accounts.retain(|_, st| {
                st.locked_until.is_some_and(|u| u > now)
                    || now.saturating_duration_since(st.window_started) < self.account_window
            });
            if self.accounts.len() >= MAX_TRACKED_KEYS {
                let mut to_remove = Vec::with_capacity(64);
                for entry in self.accounts.iter().take(64) {
                    to_remove.push(entry.key().clone());
                }
                for k in to_remove {
                    self.accounts.remove(&k);
                }
            }
        }
        if self.ip_failures.len() >= MAX_TRACKED_KEYS {
            self.ip_failures
                .retain(|_, (started, _)| now.saturating_duration_since(*started) < self.ip_window);
            if self.ip_failures.len() >= MAX_TRACKED_KEYS {
                let mut to_remove = Vec::with_capacity(64);
                for entry in self.ip_failures.iter().take(64) {
                    to_remove.push(entry.key().clone());
                }
                for k in to_remove {
                    self.ip_failures.remove(&k);
                }
            }
        }
    }
}
