use crate::{CoreError, normalize_identifier};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

pub const MIN_POLICY_LENGTH: u32 = 8;
pub const MAX_POLICY_MIN_LENGTH: u32 = 64;
pub const MAX_PASSWORD_LENGTH: u32 = 128;
pub const TEMPORARY_PASSWORD_LENGTH: usize = 8;

/// System-wide long-term password policy persisted under `system_settings['auth.password_policy']`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicy {
    #[serde(default = "default_min_length")]
    pub min_length: u32,
    #[serde(default = "default_max_length")]
    pub max_length: u32,
    #[serde(default = "default_min_char_classes")]
    pub min_char_classes: u8,
    #[serde(default = "default_true")]
    pub forbid_username: bool,
    #[serde(default = "default_true")]
    pub reject_common_passwords: bool,
}

const fn default_min_length() -> u32 {
    8
}

const fn default_max_length() -> u32 {
    MAX_PASSWORD_LENGTH
}

const fn default_min_char_classes() -> u8 {
    2
}

const fn default_true() -> bool {
    true
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 8,
            max_length: MAX_PASSWORD_LENGTH,
            min_char_classes: 2,
            forbid_username: true,
            reject_common_passwords: true,
        }
    }
}

impl PasswordPolicy {
    /// Validates admin-configured policy bounds (`min_length: 8..=64`, `max_length == 128` or
    /// `min_length..=128`, `min_char_classes: 1..=4`).
    pub fn validate(&self) -> Result<(), CoreError> {
        if !(MIN_POLICY_LENGTH..=MAX_POLICY_MIN_LENGTH).contains(&self.min_length) {
            return Err(CoreError::Validation(format!(
                "password policy min_length must be between {MIN_POLICY_LENGTH} and {MAX_POLICY_MIN_LENGTH}"
            )));
        }
        if self.max_length < self.min_length || self.max_length > MAX_PASSWORD_LENGTH {
            return Err(CoreError::Validation(format!(
                "password policy max_length must be between {} and {MAX_PASSWORD_LENGTH}",
                self.min_length
            )));
        }
        if !(1..=4).contains(&self.min_char_classes) {
            return Err(CoreError::Validation(
                "password policy min_char_classes must be between 1 and 4".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Stable violation codes shared identically between Rust (`cinder-core`) and TypeScript (`web`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordViolationCode {
    ForbiddenControlOrFormatChar,
    TooShort,
    TooLong,
    InsufficientCharClasses,
    ContainsUsername,
    CommonPassword,
}

impl PasswordViolationCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForbiddenControlOrFormatChar => "forbidden_control_or_format_char",
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::InsufficientCharClasses => "insufficient_char_classes",
            Self::ContainsUsername => "contains_username",
            Self::CommonPassword => "common_password",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordAnalysis {
    pub scalar_len: usize,
    pub has_lowercase: bool,
    pub has_uppercase: bool,
    pub has_digit: bool,
    pub has_symbol: bool,
    pub has_forbidden_control_or_format: bool,
}

impl PasswordAnalysis {
    #[must_use]
    pub fn class_count(&self) -> u8 {
        u8::from(self.has_lowercase)
            + u8::from(self.has_uppercase)
            + u8::from(self.has_digit)
            + u8::from(self.has_symbol)
    }

    #[must_use]
    pub fn class_names(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(4);
        if self.has_lowercase {
            out.push("lowercase");
        }
        if self.has_uppercase {
            out.push("uppercase");
        }
        if self.has_digit {
            out.push("digit");
        }
        if self.has_symbol {
            out.push("symbol");
        }
        out
    }
}

/// Unicode General Category `Cc` (Control) matching JS `/\p{Cc}/u`.
#[must_use]
pub fn is_unicode_cc(c: char) -> bool {
    crate::unicode_gc::is_gc_cc(c)
}

/// Unicode General Category `Cf` (Format) matching JS `/\p{Cf}/u`.
#[must_use]
pub fn is_unicode_cf(c: char) -> bool {
    crate::unicode_gc::is_gc_cf(c)
}

/// Unicode General Category `Nd` (Decimal_Number) matching JS `/\p{Nd}/u`.
#[must_use]
pub fn is_unicode_nd(c: char) -> bool {
    crate::unicode_gc::is_gc_nd(c)
}

/// Visible symbol/punctuation class matching JS `/[\p{P}\p{S}]/u` exactly.
#[must_use]
pub fn is_visible_symbol(c: char) -> bool {
    crate::unicode_gc::is_gc_ps(c)
}

#[must_use]
pub fn analyze_password(password: &str) -> PasswordAnalysis {
    let mut analysis = PasswordAnalysis {
        scalar_len: 0,
        has_lowercase: false,
        has_uppercase: false,
        has_digit: false,
        has_symbol: false,
        has_forbidden_control_or_format: false,
    };

    for c in password.chars() {
        analysis.scalar_len += 1;
        if is_unicode_cc(c) || is_unicode_cf(c) {
            analysis.has_forbidden_control_or_format = true;
            continue;
        }
        if crate::unicode_gc::is_gc_ll(c) {
            analysis.has_lowercase = true;
        } else if crate::unicode_gc::is_gc_lu(c) {
            analysis.has_uppercase = true;
        } else if is_unicode_nd(c) {
            analysis.has_digit = true;
        } else if is_visible_symbol(c) {
            analysis.has_symbol = true;
        }
    }

    analysis
}

const COMMON_WEAK_PASSWORDS: &[&str] = &[
    "00000000",
    "01234567",
    "11111111",
    "12341234",
    "12344321",
    "12345678",
    "123456789",
    "1234567890",
    "76543210",
    "87654321",
    "88888888",
    "98765432",
    "99999999",
    "abc12345",
    "abcd1234",
    "admin123",
    "admin1234",
    "administrator",
    "asdf1234",
    "asdfghjk",
    "baseball",
    "batman123",
    "changeme",
    "changeme1",
    "cinderdesk",
    "cinderdesk123",
    "computer",
    "default1",
    "dragon123",
    "football",
    "guest123",
    "iloveyou",
    "letmein1",
    "letmein123",
    "master123",
    "monkey123",
    "p@ssw0rd",
    "p@ssword",
    "passw0rd",
    "password",
    "password1",
    "password123",
    "princess",
    "qazwsxed",
    "qwerty12",
    "qwerty123",
    "qwertyuiop",
    "root1234",
    "rustdesk",
    "rustdesk123",
    "shadow123",
    "sunshine",
    "superman",
    "test1234",
    "toor1234",
    "trustno1",
    "welcome1",
    "welcome123",
    "zaq12wsx",
    "zxcvbnm1",
];

#[must_use]
pub fn is_common_weak_password(password: &str) -> bool {
    let norm = normalize_identifier(password);
    if COMMON_WEAK_PASSWORDS.binary_search(&norm.as_str()).is_ok() {
        return true;
    }
    let mut chars = norm.chars();
    if let Some(first) = chars.next()
        && norm.chars().count() >= MIN_POLICY_LENGTH as usize
        && chars.all(|c| c == first)
    {
        return true;
    }
    false
}

/// Evaluates a long-term password against `policy` and returns all deterministic violation codes.
#[must_use]
pub fn evaluate_long_term_password(
    password: &str,
    username: Option<&str>,
    policy: &PasswordPolicy,
) -> (PasswordAnalysis, Vec<PasswordViolationCode>) {
    let analysis = analyze_password(password);
    let mut codes = Vec::new();

    if analysis.has_forbidden_control_or_format {
        codes.push(PasswordViolationCode::ForbiddenControlOrFormatChar);
    }
    if analysis.scalar_len < policy.min_length as usize {
        codes.push(PasswordViolationCode::TooShort);
    }
    if analysis.scalar_len > policy.max_length as usize {
        codes.push(PasswordViolationCode::TooLong);
    }
    if analysis.class_count() < policy.min_char_classes {
        codes.push(PasswordViolationCode::InsufficientCharClasses);
    }
    if policy.forbid_username
        && let Some(raw_user) = username
    {
        let uname_norm = normalize_identifier(raw_user);
        if !uname_norm.is_empty() && normalize_identifier(password).contains(&uname_norm) {
            codes.push(PasswordViolationCode::ContainsUsername);
        }
    }
    if policy.reject_common_passwords && is_common_weak_password(password) {
        codes.push(PasswordViolationCode::CommonPassword);
    }

    (analysis, codes)
}

/// Evaluates a temporary initial password (for accounts with `must_change_password = true`):
/// `8..=128` Unicode scalars, no `Cc`/`Cf`, not a common weak password, and does not contain
/// the normalized username.
#[must_use]
pub fn evaluate_temporary_password(
    password: &str,
    username: Option<&str>,
) -> (PasswordAnalysis, Vec<PasswordViolationCode>) {
    let analysis = analyze_password(password);
    let mut codes = Vec::new();

    if analysis.has_forbidden_control_or_format {
        codes.push(PasswordViolationCode::ForbiddenControlOrFormatChar);
    }
    if analysis.scalar_len < MIN_POLICY_LENGTH as usize {
        codes.push(PasswordViolationCode::TooShort);
    }
    if analysis.scalar_len > MAX_PASSWORD_LENGTH as usize {
        codes.push(PasswordViolationCode::TooLong);
    }
    if let Some(raw_user) = username {
        let uname_norm = normalize_identifier(raw_user);
        if !uname_norm.is_empty() && normalize_identifier(password).contains(&uname_norm) {
            codes.push(PasswordViolationCode::ContainsUsername);
        }
    }
    if is_common_weak_password(password) {
        codes.push(PasswordViolationCode::CommonPassword);
    }

    (analysis, codes)
}

/// Validates a long-term password and returns a concise, actionable [`CoreError::Validation`].
pub fn validate_long_term_password(
    password: &str,
    username: Option<&str>,
    policy: &PasswordPolicy,
) -> Result<(), CoreError> {
    let (_, codes) = evaluate_long_term_password(password, username, policy);
    if codes.is_empty() {
        return Ok(());
    }
    Err(CoreError::Validation(format_violation_message(
        &codes,
        Some(policy),
    )))
}

/// Validates a temporary initial password (`must_change_password = true`).
pub fn validate_temporary_password(
    password: &str,
    username: Option<&str>,
) -> Result<(), CoreError> {
    let (_, codes) = evaluate_temporary_password(password, username);
    if codes.is_empty() {
        return Ok(());
    }
    Err(CoreError::Validation(format_violation_message(
        &codes, None,
    )))
}

fn format_violation_message(
    codes: &[PasswordViolationCode],
    policy: Option<&PasswordPolicy>,
) -> String {
    let min_len = policy.map_or(MIN_POLICY_LENGTH, |p| p.min_length);
    let max_len = policy.map_or(MAX_PASSWORD_LENGTH, |p| p.max_length);
    let min_classes = policy.map_or(1, |p| p.min_char_classes);

    let parts: Vec<String> = codes
        .iter()
        .map(|code| match code {
            PasswordViolationCode::ForbiddenControlOrFormatChar => {
                "password must not contain control or invisible format characters".to_owned()
            }
            PasswordViolationCode::TooShort => {
                format!("password must be at least {min_len} characters")
            }
            PasswordViolationCode::TooLong => {
                format!("password must be at most {max_len} characters")
            }
            PasswordViolationCode::InsufficientCharClasses => format!(
                "password must include at least {min_classes} character classes (lowercase, uppercase, digits, symbols)"
            ),
            PasswordViolationCode::ContainsUsername => {
                "password must not contain the username".to_owned()
            }
            PasswordViolationCode::CommonPassword => {
                "password is too common or trivial".to_owned()
            }
        })
        .collect();
    parts.join("; ")
}

const UNAMBIGUOUS_LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const UNAMBIGUOUS_UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const UNAMBIGUOUS_DIGITS: &[u8] = b"23456789";
const UNAMBIGUOUS_ALL: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn random_index(bound: usize) -> usize {
    let limit = u32::MAX - (u32::MAX % (bound as u32));
    loop {
        let mut buf = [0u8; 4];
        OsRng.fill_bytes(&mut buf);
        let v = u32::from_le_bytes(buf);
        if v < limit {
            return (v as usize) % bound;
        }
    }
}

/// Generates an 8-character ambiguity-free readable temporary password via CSPRNG
/// (excludes `0/O/o/1/l/I`), guaranteed to pass [`validate_temporary_password`].
#[must_use]
pub fn generate_temporary_password(username: Option<&str>) -> String {
    loop {
        let mut chars = Vec::with_capacity(TEMPORARY_PASSWORD_LENGTH);
        chars.push(UNAMBIGUOUS_LOWER[random_index(UNAMBIGUOUS_LOWER.len())] as char);
        chars.push(UNAMBIGUOUS_UPPER[random_index(UNAMBIGUOUS_UPPER.len())] as char);
        chars.push(UNAMBIGUOUS_DIGITS[random_index(UNAMBIGUOUS_DIGITS.len())] as char);
        while chars.len() < TEMPORARY_PASSWORD_LENGTH {
            chars.push(UNAMBIGUOUS_ALL[random_index(UNAMBIGUOUS_ALL.len())] as char);
        }
        // Fisher-Yates shuffle with CSPRNG
        for i in (1..chars.len()).rev() {
            let j = random_index(i + 1);
            chars.swap(i, j);
        }
        let candidate: String = chars.into_iter().collect();
        if validate_temporary_password(&candidate, username).is_ok() {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct VectorFile {
        cases: Vec<VectorCase>,
    }

    #[derive(Deserialize)]
    struct VectorCase {
        name: String,
        mode: String,
        #[serde(default)]
        policy: Option<PasswordPolicy>,
        username: Option<String>,
        password: String,
        expected_valid: bool,
        expected_scalar_len: usize,
        expected_classes: Vec<String>,
        expected_codes: Vec<String>,
    }

    #[test]
    fn common_weak_passwords_array_is_strictly_sorted() {
        for pair in COMMON_WEAK_PASSWORDS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "COMMON_WEAK_PASSWORDS not sorted at {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn shared_unicode_boundary_vectors_match_rust_implementation() {
        let raw = include_str!("../tests/fixtures/password_policy_vectors.json");
        let file: VectorFile = serde_json::from_str(raw).expect("parse vectors JSON");
        assert!(file.cases.len() >= 20);

        for case in &file.cases {
            let policy = case.policy.clone().unwrap_or_default();
            policy.validate().expect("vector policy valid");
            let (analysis, codes) = match case.mode.as_str() {
                "long_term" => {
                    evaluate_long_term_password(&case.password, case.username.as_deref(), &policy)
                }
                "temporary" => {
                    evaluate_temporary_password(&case.password, case.username.as_deref())
                }
                other => panic!("unknown vector mode: {other}"),
            };

            assert_eq!(
                analysis.scalar_len, case.expected_scalar_len,
                "case '{}' scalar_len mismatch",
                case.name
            );
            assert_eq!(
                analysis.class_names(),
                case.expected_classes,
                "case '{}' classes mismatch",
                case.name
            );
            let actual_codes: Vec<&str> = codes.iter().map(|c| c.as_str()).collect();
            assert_eq!(
                actual_codes, case.expected_codes,
                "case '{}' violation codes mismatch",
                case.name
            );
            assert_eq!(
                codes.is_empty(),
                case.expected_valid,
                "case '{}' valid flag mismatch",
                case.name
            );
        }
    }

    #[test]
    fn generated_temporary_passwords_are_8_chars_unambiguous_and_valid() {
        for _ in 0..100 {
            let pw = generate_temporary_password(Some("alice"));
            assert_eq!(pw.chars().count(), 8);
            assert!(
                !pw.chars()
                    .any(|c| matches!(c, '0' | 'O' | 'o' | '1' | 'l' | 'I'))
            );
            assert!(validate_temporary_password(&pw, Some("alice")).is_ok());
        }
    }

    #[test]
    fn policy_bounds_reject_invalid_values() {
        assert!(PasswordPolicy::default().validate().is_ok());
        assert!(
            PasswordPolicy {
                min_length: 7,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PasswordPolicy {
                min_length: 65,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PasswordPolicy {
                max_length: 129,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PasswordPolicy {
                min_char_classes: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PasswordPolicy {
                min_char_classes: 5,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
