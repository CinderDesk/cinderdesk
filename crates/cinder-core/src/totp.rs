use crate::CoreError;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use rand::rngs::OsRng;
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const RECOVERY_HASH_VERSION: u8 = 1;
const RECOVERY_SALT_BYTES: usize = 16;
const RECOVERY_HASH_OUTPUT_BYTES: usize = 32;
const RECOVERY_ARGON2_M_COST_KIB: u32 = 4096;
const RECOVERY_ARGON2_T_COST: u32 = 2;
const RECOVERY_ARGON2_P_COST: u32 = 1;

/// One-way salted Argon2id hash of a single-use TOTP recovery code (P3-1 / N15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashedRecoveryCode {
    pub v: u8,
    pub s: String,
    pub h: String,
}

fn recovery_argon2() -> Result<Argon2<'static>, CoreError> {
    let params = Params::new(
        RECOVERY_ARGON2_M_COST_KIB,
        RECOVERY_ARGON2_T_COST,
        RECOVERY_ARGON2_P_COST,
        Some(RECOVERY_HASH_OUTPUT_BYTES),
    )
    .map_err(|e| CoreError::Crypto(format!("recovery argon2 params: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn derive_recovery_domain_salt(user_id: &str, raw_salt: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"cinderdesk/v1/totp-recovery:");
    hasher.update(user_id.as_bytes());
    hasher.update(b":");
    hasher.update(raw_salt);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Hashes a single plaintext recovery code with a fresh 16-byte CSPRNG salt bound to `user_id`.
pub fn hash_recovery_code(user_id: &str, raw_code: &str) -> Result<HashedRecoveryCode, CoreError> {
    let normalized = normalize_recovery_code(raw_code);
    if normalized.len() != 8 || !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(CoreError::Validation(
            "invalid recovery code format".to_owned(),
        ));
    }
    let mut raw_salt = [0u8; RECOVERY_SALT_BYTES];
    OsRng.fill_bytes(&mut raw_salt);
    let domain_salt = derive_recovery_domain_salt(user_id, &raw_salt);
    let mut digest = [0u8; RECOVERY_HASH_OUTPUT_BYTES];
    recovery_argon2()?
        .hash_password_into(normalized.as_bytes(), &domain_salt, &mut digest)
        .map_err(|e| CoreError::Crypto(format!("recovery code argon2 hash failed: {e}")))?;
    Ok(HashedRecoveryCode {
        v: RECOVERY_HASH_VERSION,
        s: STANDARD.encode(raw_salt),
        h: STANDARD.encode(digest),
    })
}

/// Hashes a batch of plaintext recovery codes into one-way salted [`HashedRecoveryCode`] entries.
pub fn hash_recovery_codes(
    user_id: &str,
    codes: &[String],
) -> Result<Vec<HashedRecoveryCode>, CoreError> {
    let mut out = Vec::with_capacity(codes.len());
    for code in codes {
        out.push(hash_recovery_code(user_id, code)?);
    }
    Ok(out)
}

/// Verifies `raw_input` against all `stored_hashes` without short-circuiting (constant-iteration
/// across the list to avoid leaking matched index via timing) and returns the remaining unused
/// hashes if a match was found.
pub fn verify_and_consume_hashed_recovery_code(
    user_id: &str,
    stored_hashes: &[HashedRecoveryCode],
    raw_input: &str,
) -> Result<Option<Vec<HashedRecoveryCode>>, CoreError> {
    let normalized = normalize_recovery_code(raw_input);
    if normalized.len() != 8 || !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Ok(None);
    }
    let argon2 = recovery_argon2()?;
    let mut matched_idx: Option<usize> = None;

    for (idx, entry) in stored_hashes.iter().enumerate() {
        if entry.v != RECOVERY_HASH_VERSION {
            return Err(CoreError::Crypto(format!(
                "unsupported recovery code hash version: {}",
                entry.v
            )));
        }
        let raw_salt = STANDARD
            .decode(&entry.s)
            .map_err(|e| CoreError::Crypto(format!("invalid recovery salt base64: {e}")))?;
        let expected_hash = STANDARD
            .decode(&entry.h)
            .map_err(|e| CoreError::Crypto(format!("invalid recovery hash base64: {e}")))?;
        let domain_salt = derive_recovery_domain_salt(user_id, &raw_salt);
        let mut computed = [0u8; RECOVERY_HASH_OUTPUT_BYTES];
        argon2
            .hash_password_into(normalized.as_bytes(), &domain_salt, &mut computed)
            .map_err(|e| CoreError::Crypto(format!("recovery code argon2 verify failed: {e}")))?;
        if ct_eq(&computed, &expected_hash) && matched_idx.is_none() {
            matched_idx = Some(idx);
        }
    }

    let Some(idx) = matched_idx else {
        return Ok(None);
    };
    let mut remaining = Vec::with_capacity(stored_hashes.len().saturating_sub(1));
    for (i, entry) in stored_hashes.iter().enumerate() {
        if i != idx {
            remaining.push(entry.clone());
        }
    }
    Ok(Some(remaining))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub const TOTP_PERIOD_SECS: i64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_SKEW_STEPS: i64 = 1;
pub const TOTP_SECRET_BYTES: usize = 20;
pub const RECOVERY_CODE_COUNT: usize = 10;
pub const MFA_MAX_FAILED_ATTEMPTS: i32 = 5;
pub const MFA_LOCKOUT_SECS: i64 = 15 * 60;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Unambiguous uppercase alphanumeric alphabet (omits 0, O, 1, I, L) for human-readable recovery codes.
const RECOVERY_ALPHABET: &[u8; 31] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/// Encodes raw bytes as unpadded uppercase RFC 4648 Base32.
#[must_use]
pub fn base32_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in input {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1F) as usize;
            out.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        out.push(char::from(BASE32_ALPHABET[idx]));
    }
    out
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignoring ASCII whitespace and trailing `=`).
pub fn base32_decode(encoded: &str) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity((encoded.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut seen_pad = false;

    for ch in encoded.bytes() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if ch == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err(CoreError::Validation(
                "invalid base32 padding position".to_owned(),
            ));
        }
        let val: u32 = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'a'..=b'z' => u32::from(ch - b'a'),
            b'2'..=b'7' => u32::from(ch - b'2') + 26,
            _ => {
                return Err(CoreError::Validation(
                    "invalid character in base32 TOTP secret".to_owned(),
                ));
            }
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Generates a fresh 160-bit CSPRNG TOTP secret encoded as RFC 4648 Base32.
#[must_use]
pub fn generate_totp_secret() -> String {
    let mut raw = [0u8; TOTP_SECRET_BYTES];
    OsRng.fill_bytes(&mut raw);
    base32_encode(&raw)
}

/// Builds a standards-compliant `otpauth://totp/...` URI for authenticator apps.
#[must_use]
pub fn build_otpauth_uri(issuer: &str, account_label: &str, base32_secret: &str) -> String {
    let enc_issuer = percent_encode_component(issuer);
    let enc_account = percent_encode_component(account_label);
    format!(
        "otpauth://totp/{enc_issuer}:{enc_account}?secret={base32_secret}&issuer={enc_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(hex_nibble(b >> 4)));
            out.push(char::from(hex_nibble(b & 0x0F)));
        }
    }
    out
}

const fn hex_nibble(n: u8) -> u8 {
    match n {
        0..=9 => b'0' + n,
        10..=15 => b'A' + (n - 10),
        _ => b'0',
    }
}

/// Computes the 6-digit RFC 6238 TOTP code (HMAC-SHA1) for an exact 30-second time step.
#[must_use]
pub fn totp_code_at_step(secret: &[u8], step: i64) -> String {
    let counter = step.max(0) as u64;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let digest = tag.as_ref();
    let offset = usize::from(digest[digest.len() - 1] & 0x0F);
    let bin_code: u32 = ((u32::from(digest[offset]) & 0x7F) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let otp = bin_code % 1_000_000;
    format!("{otp:06}")
}

/// Validates a 6-digit TOTP code against `secret` at `now_unix_secs` with ±1 step (±30s) skew.
///
/// Enforces strict anti-replay: any candidate time step `<= last_used_step` is rejected.
/// Returns `Some(matched_step)` on success.
#[must_use]
pub fn verify_totp_code(
    secret: &[u8],
    raw_code: &str,
    now_unix_secs: i64,
    last_used_step: Option<i64>,
) -> Option<i64> {
    let trimmed = raw_code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = now_unix_secs.div_euclid(TOTP_PERIOD_SECS);
    for delta in -TOTP_SKEW_STEPS..=TOTP_SKEW_STEPS {
        let candidate_step = current_step.saturating_add(delta);
        if candidate_step < 0 {
            continue;
        }
        if let Some(last) = last_used_step
            && candidate_step <= last
        {
            continue;
        }
        let expected = totp_code_at_step(secret, candidate_step);
        if ct_eq(expected.as_bytes(), trimmed.as_bytes()) {
            return Some(candidate_step);
        }
    }
    None
}

/// Generates 10 single-use recovery codes formatted as `XXXX-XXXX`.
#[must_use]
pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut rng = OsRng;
    let alphabet_len = RECOVERY_ALPHABET.len() as u8; // 31
    // Rejection threshold: 256 - (256 % 31) = 248 (uniform unbiased sampling).
    let limit = u8::MAX - (u8::MAX % alphabet_len);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut s = String::with_capacity(9);
        for i in 0..8 {
            if i == 4 {
                s.push('-');
            }
            let ch = loop {
                let mut byte = [0u8; 1];
                rng.fill_bytes(&mut byte);
                if byte[0] < limit {
                    break RECOVERY_ALPHABET[usize::from(byte[0] % alphabet_len)];
                }
            };
            s.push(char::from(ch));
        }
        codes.push(s);
    }
    codes
}

/// Normalizes a user-submitted recovery code (strips dashes/whitespace, uppercases ASCII).
#[must_use]
pub fn normalize_recovery_code(raw: &str) -> String {
    raw.bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| char::from(b.to_ascii_uppercase()))
        .collect()
}

/// Checks `raw_input` against `stored_codes` in constant time and returns the remaining codes
/// with the matched single-use recovery code removed, or `None` if no code matched.
#[must_use]
pub fn verify_and_consume_recovery_code(
    stored_codes: &[String],
    raw_input: &str,
) -> Option<Vec<String>> {
    let normalized = normalize_recovery_code(raw_input);
    if normalized.len() != 8 || !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }

    let mut matched_idx: Option<usize> = None;
    for (idx, stored) in stored_codes.iter().enumerate() {
        let norm_stored = normalize_recovery_code(stored);
        if ct_eq(norm_stored.as_bytes(), normalized.as_bytes()) && matched_idx.is_none() {
            matched_idx = Some(idx);
        }
    }

    let idx = matched_idx?;
    let mut remaining = Vec::with_capacity(stored_codes.len().saturating_sub(1));
    for (i, code) in stored_codes.iter().enumerate() {
        if i != idx {
            remaining.push(code.clone());
        }
    }
    Some(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_official_test_vectors_match() {
        // RFC 6238 Appendix B SHA-1 seed: ASCII "12345678901234567890"
        let secret = b"12345678901234567890";
        // Official 8-digit values truncated to last 6 digits for 6-digit TOTP:
        let vectors = [
            (59_i64, "287082"),
            (1_111_111_109_i64, "081804"),
            (1_111_111_111_i64, "050471"),
            (1_234_567_890_i64, "005924"),
            (2_000_000_000_i64, "279037"),
            (20_000_000_000_i64, "353130"),
        ];
        for (ts, expected) in vectors {
            let step = ts.div_euclid(TOTP_PERIOD_SECS);
            assert_eq!(totp_code_at_step(secret, step), expected, "ts={ts}");
            assert_eq!(verify_totp_code(secret, expected, ts, None), Some(step));
        }
    }

    #[test]
    fn totp_skew_and_anti_replay_enforce_monotonic_steps() {
        let secret = b"12345678901234567890";
        let now = 1_234_567_890_i64;
        let cur_step = now.div_euclid(30);
        let prev_code = totp_code_at_step(secret, cur_step - 1);
        let cur_code = totp_code_at_step(secret, cur_step);
        let next_code = totp_code_at_step(secret, cur_step + 1);
        let old_code = totp_code_at_step(secret, cur_step - 2);

        // ±1 step allowed, -2 step rejected
        assert_eq!(
            verify_totp_code(secret, &prev_code, now, None),
            Some(cur_step - 1)
        );
        assert_eq!(
            verify_totp_code(secret, &cur_code, now, None),
            Some(cur_step)
        );
        assert_eq!(
            verify_totp_code(secret, &next_code, now, None),
            Some(cur_step + 1)
        );
        assert_eq!(verify_totp_code(secret, &old_code, now, None), None);

        // Anti-replay: once cur_step is used, cur_step and cur_step - 1 are rejected, cur_step + 1 allowed
        assert_eq!(
            verify_totp_code(secret, &cur_code, now, Some(cur_step)),
            None
        );
        assert_eq!(
            verify_totp_code(secret, &prev_code, now, Some(cur_step)),
            None
        );
        assert_eq!(
            verify_totp_code(secret, &next_code, now, Some(cur_step)),
            Some(cur_step + 1)
        );
    }

    #[test]
    fn base32_roundtrip_and_recovery_codes_single_use() {
        let secret = generate_totp_secret();
        let decoded = base32_decode(&secret).expect("decode");
        assert_eq!(decoded.len(), TOTP_SECRET_BYTES);
        assert_eq!(base32_encode(&decoded), secret);

        let uri = build_otpauth_uri("CinderDesk", "alice@example.com", &secret);
        assert!(uri.starts_with("otpauth://totp/CinderDesk:alice%40example.com?secret="));

        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let target = codes[3].to_lowercase().replace('-', " ");
        let remaining = verify_and_consume_recovery_code(&codes, &target).expect("matched");
        assert_eq!(remaining.len(), RECOVERY_CODE_COUNT - 1);
        assert!(verify_and_consume_recovery_code(&remaining, &codes[3]).is_none());

        // P3-1 / N15: Salted one-way Argon2id recovery hashes bind to user_id and consume single-use
        let hashes = hash_recovery_codes("user-alpha", &codes).expect("hash codes");
        assert_eq!(hashes.len(), RECOVERY_CODE_COUNT);
        // Cross-user domain separation: valid code for user-alpha MUST NOT verify for user-beta
        assert!(
            verify_and_consume_hashed_recovery_code("user-beta", &hashes, &target)
                .unwrap()
                .is_none()
        );
        let rem_hashes = verify_and_consume_hashed_recovery_code("user-alpha", &hashes, &target)
            .unwrap()
            .expect("matched hashed recovery code");
        assert_eq!(rem_hashes.len(), RECOVERY_CODE_COUNT - 1);
        assert!(
            verify_and_consume_hashed_recovery_code("user-alpha", &rem_hashes, &codes[3])
                .unwrap()
                .is_none()
        );
    }
}
