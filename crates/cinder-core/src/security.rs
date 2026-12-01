use crate::CoreError;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher as _, PasswordVerifier as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::path::Path;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const MASTER_KEY_BYTES: usize = 32;
const XCHACHA_NONCE_BYTES: usize = 24;
const ENVELOPE_VERSION_PREFIX: &str = "v1:";

const HKDF_SALT: &[u8] = b"cinderdesk-master-hkdf-v1";
const HKDF_INFO_DB_AEAD: &[u8] = b"cinderdesk/v1/db-column-aead";
const HKDF_INFO_JWT_SIGNING: &[u8] = b"cinderdesk/v1/admin-jwt-hs256";

/// 32-byte root master secret loaded from `CINDER_MASTER_KEY` or auto-generated at
/// `${CINDER_DATA_DIR}/master.key` with `0600` permissions.
#[derive(Clone)]
pub struct MasterKey {
    raw: Zeroizing<[u8; MASTER_KEY_BYTES]>,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey").finish_non_exhaustive()
    }
}

impl MasterKey {
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = [0u8; MASTER_KEY_BYTES];
        OsRng.fill_bytes(&mut raw);
        Self {
            raw: Zeroizing::new(raw),
        }
    }

    /// Accepts either 64-character hex or standard/URL-safe base64 decoding to 32 bytes.
    pub fn parse(encoded: &str) -> Result<Self, CoreError> {
        let trimmed = encoded.trim();
        let bytes = if trimmed.len() == MASTER_KEY_BYTES * 2
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            Zeroizing::new(
                hex::decode(trimmed)
                    .map_err(|e| CoreError::InvalidKeyFormat(format!("master key hex: {e}")))?,
            )
        } else if let Ok(b) = STANDARD.decode(trimmed) {
            Zeroizing::new(b)
        } else {
            Zeroizing::new(URL_SAFE_NO_PAD.decode(trimmed).map_err(|e| {
                CoreError::InvalidKeyFormat(format!("master key hex/base64 decode failed: {e}"))
            })?)
        };

        let raw: [u8; MASTER_KEY_BYTES] = bytes.as_slice().try_into().map_err(|_| {
            CoreError::InvalidKeyFormat(format!(
                "master key must be {MASTER_KEY_BYTES} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self {
            raw: Zeroizing::new(raw),
        })
    }

    /// Loads `CINDER_MASTER_KEY` if provided, otherwise reads or atomically auto-generates
    /// `${data_dir}/master.key` (`0600`). Returns `(key, was_auto_generated)`.
    pub fn load_or_generate(
        env_val: Option<&str>,
        data_dir: &Path,
    ) -> Result<(Self, bool), CoreError> {
        Self::load_or_generate_checked(env_val, data_dir, true)
    }

    /// Like [`Self::load_or_generate`], but refuses to auto-generate a brand-new key when
    /// `allow_create` is `false` (e.g. when an existing non-empty database is already present).
    pub fn load_or_generate_checked(
        env_val: Option<&str>,
        data_dir: &Path,
        allow_create: bool,
    ) -> Result<(Self, bool), CoreError> {
        if let Some(val) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok((Self::parse(val)?, false));
        }

        let key_path = data_dir.join("master.key");
        if key_path.exists() {
            let content = Zeroizing::new(fs::read_to_string(&key_path)?);
            return Ok((Self::parse(&content)?, false));
        }

        if !allow_create {
            return Err(CoreError::Crypto(format!(
                "refusing to auto-generate a new master key because an existing database is present; restore {} or set CINDER_MASTER_KEY",
                key_path.display()
            )));
        }

        fs::create_dir_all(data_dir)?;
        let key = Self::generate();
        let encoded = Zeroizing::new(hex::encode(*key.raw));
        if publish_secret_file_atomic(&key_path, encoded.as_bytes())? {
            Ok((key, true))
        } else {
            let content = Zeroizing::new(fs::read_to_string(&key_path)?);
            Ok((Self::parse(&content)?, false))
        }
    }

    fn derive_subkey(&self, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &*self.raw);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut *okm)
            .map_err(|_| CoreError::Crypto("HKDF expand failed".to_owned()))?;
        Ok(okm)
    }

    pub fn db_envelope(&self) -> Result<CryptoEnvelope, CoreError> {
        let key = self.derive_subkey(HKDF_INFO_DB_AEAD)?;
        Ok(CryptoEnvelope { key })
    }

    pub fn jwt_signing_key(&self) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        self.derive_subkey(HKDF_INFO_JWT_SIGNING)
    }

    pub fn admin_jwt_signer(&self) -> Result<AdminJwtSigner, CoreError> {
        Ok(AdminJwtSigner {
            key: self.jwt_signing_key()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminJwtClaims {
    pub sub: String,
    pub username: String,
    pub role: String,
    pub tv: i64,
    pub iat: i64,
    pub exp: i64,
    /// OIDC identity ID when authenticated via OIDC (`None` for local password sessions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    /// Refresh token family ID for OIDC family-liveness verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fid: Option<String>,
}

#[derive(Clone)]
pub struct AdminJwtSigner {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for AdminJwtSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminJwtSigner").finish_non_exhaustive()
    }
}

const JWT_HS256_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

impl AdminJwtSigner {
    pub fn sign(&self, claims: &AdminJwtClaims) -> Result<String, CoreError> {
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| CoreError::Crypto(format!("jwt payload encode failed: {e}")))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{JWT_HS256_HEADER_B64}.{payload_b64}");

        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&*self.key)
            .map_err(|_| CoreError::Crypto("jwt hmac init failed".to_owned()))?;
        mac.update(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn verify(&self, token: &str) -> Result<AdminJwtClaims, CoreError> {
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CoreError::Crypto("malformed JWT structure".to_owned()));
        };

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| CoreError::Crypto("invalid JWT header base64".to_owned()))?;
        let header: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| CoreError::Crypto("invalid JWT header JSON".to_owned()))?;
        if header.get("alg").and_then(serde_json::Value::as_str) != Some("HS256") {
            return Err(CoreError::Crypto("unsupported JWT algorithm".to_owned()));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| CoreError::Crypto("invalid JWT signature base64".to_owned()))?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&*self.key)
            .map_err(|_| CoreError::Crypto("jwt hmac init failed".to_owned()))?;
        mac.update(signing_input.as_bytes());
        mac.verify_slice(&sig_bytes)
            .map_err(|_| CoreError::Crypto("invalid JWT signature".to_owned()))?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| CoreError::Crypto("invalid JWT payload base64".to_owned()))?;
        let claims: AdminJwtClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| CoreError::Crypto("invalid JWT claims JSON".to_owned()))?;

        let now = OffsetDateTime::now_utc().unix_timestamp();
        if claims.exp <= now {
            return Err(CoreError::Crypto("JWT token expired".to_owned()));
        }
        Ok(claims)
    }
}

/// Versioned `XChaCha20-Poly1305` column-encryption envelope (`v1:<b64(nonce24||ct||tag16)>`)
/// with mandatory AAD `"{table}:{row_id}:{column}"` binding ciphertext to its exact DB cell.
#[derive(Clone)]
pub struct CryptoEnvelope {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for CryptoEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoEnvelope").finish_non_exhaustive()
    }
}

impl CryptoEnvelope {
    pub fn encrypt(
        &self,
        table: &str,
        row_id: &str,
        column: &str,
        plaintext: &[u8],
    ) -> Result<String, CoreError> {
        let aad = format!("{table}:{row_id}:{column}");
        let mut nonce_bytes = [0u8; XCHACHA_NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = XChaCha20Poly1305::new(self.key.as_slice().into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CoreError::Crypto("AEAD encrypt failed".to_owned()))?;

        let mut combined = Vec::with_capacity(XCHACHA_NONCE_BYTES + ct.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ct);
        Ok(format!(
            "{ENVELOPE_VERSION_PREFIX}{}",
            STANDARD.encode(combined)
        ))
    }

    pub fn decrypt(
        &self,
        table: &str,
        row_id: &str,
        column: &str,
        encoded: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let b64 = encoded
            .strip_prefix(ENVELOPE_VERSION_PREFIX)
            .ok_or_else(|| {
                CoreError::Crypto("unsupported or missing AEAD version prefix".to_owned())
            })?;
        let combined = STANDARD
            .decode(b64)
            .map_err(|e| CoreError::Crypto(format!("AEAD base64 decode failed: {e}")))?;
        if combined.len() <= XCHACHA_NONCE_BYTES {
            return Err(CoreError::Crypto("AEAD payload too short".to_owned()));
        }
        let (nonce_bytes, ct) = combined.split_at(XCHACHA_NONCE_BYTES);
        let aad = format!("{table}:{row_id}:{column}");
        let cipher = XChaCha20Poly1305::new(self.key.as_slice().into());
        let pt = cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CoreError::Crypto("AEAD authentication/decryption failed".to_owned()))?;
        Ok(Zeroizing::new(pt))
    }
}

/// Hashes a password with calibrated Argon2id parameters (PHC string format).
pub fn hash_password(plain: &str) -> Result<String, CoreError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| CoreError::Crypto(format!("argon2 hash failed: {e}")))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id PHC hash.
#[must_use]
pub fn verify_password(plain: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

/// Generates a 256-bit high-entropy opaque bearer token (URL-safe base64, no padding).
#[must_use]
pub fn generate_opaque_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generates a cryptographically random 64-bit unsigned integer via `OsRng`.
#[must_use]
pub fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    u64::from_le_bytes(bytes)
}

/// Hashes an opaque bearer token using SHA-256 (lowercase hex) for database storage.
#[must_use]
pub fn hash_token_sha256(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Uniform cross-engine identifier normalization (Unicode NFC + lowercase + trim) so SQLite
/// and PostgreSQL enforce identical byte-exact uniqueness for ASCII (`I`/`i`) and
/// non-ASCII (`Ä`/`ä`, composed vs decomposed) identifiers.
#[must_use]
pub fn normalize_identifier(value: &str) -> String {
    use unicode_normalization::UnicodeNormalization as _;
    value.trim().nfc().collect::<String>().to_lowercase()
}

/// Returns `true` if `c` is an invisible Unicode Format (`Cf`) or zero-width/BiDi character.
fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{070F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Validates, trims, and NFC-normalizes a username (1..=64 chars, no whitespace, control,
/// or invisible BiDi/zero-width/Unicode Format characters).
pub fn validate_username(raw: &str) -> Result<String, CoreError> {
    use unicode_normalization::UnicodeNormalization as _;

    let normalized: String = raw.trim().nfc().collect();
    let char_len = normalized.chars().count();
    if char_len == 0 || char_len > 64 {
        return Err(CoreError::Validation(
            "username must be between 1 and 64 characters".to_owned(),
        ));
    }
    if normalized
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format_char(c))
    {
        return Err(CoreError::Validation(
            "username cannot contain whitespace, control, or invisible format characters"
                .to_owned(),
        ));
    }
    Ok(normalized)
}

/// Atomically publishes a secret file with `0600` permissions using a temp file + `hard_link`.
///
/// Returns `Ok(true)` if this caller published the file, or `Ok(false)` if a concurrent
/// caller created `path` first (leaving the existing file untouched).
pub(crate) fn publish_secret_file_atomic(
    path: &Path,
    content: &[u8],
) -> Result<bool, std::io::Error> {
    use std::io::Write as _;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret"),
        hex::encode(suffix)
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let link_res = fs::hard_link(&tmp_path, path);
    let _ = fs::remove_file(&tmp_path);

    match link_res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_hkdf_and_aead_aad_binding() {
        let mk = MasterKey::generate();
        let env = mk.db_envelope().unwrap();
        let jwt = mk.jwt_signing_key().unwrap();
        assert_ne!(&*env.key, &*jwt);

        let ct = env
            .encrypt("address_book_peers", "row-1", "password_enc", b"s3cr3t")
            .unwrap();
        assert!(ct.starts_with("v1:"));

        let pt = env
            .decrypt("address_book_peers", "row-1", "password_enc", &ct)
            .unwrap();
        assert_eq!(pt.as_slice(), b"s3cr3t");

        // Swapping row_id, table, or column MUST fail AAD authentication
        assert!(
            env.decrypt("address_book_peers", "row-2", "password_enc", &ct)
                .is_err()
        );
        assert!(env.decrypt("users", "row-1", "password_enc", &ct).is_err());
        assert!(
            env.decrypt("address_book_peers", "row-1", "value_enc", &ct)
                .is_err()
        );
    }

    #[test]
    fn master_key_auto_gen_and_reload() {
        let dir = std::env::temp_dir().join(format!("cinder-mk-test-{}", uuid::Uuid::now_v7()));
        let (k1, created1) = MasterKey::load_or_generate(None, &dir).unwrap();
        assert!(created1);
        let (k2, created2) = MasterKey::load_or_generate(None, &dir).unwrap();
        assert!(!created2);
        assert_eq!(&*k1.raw, &*k2.raw);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn argon2_and_unicode_normalization() {
        let h = hash_password("correct-horse-battery-staple").unwrap();
        assert!(verify_password("correct-horse-battery-staple", &h));
        assert!(!verify_password("wrong", &h));

        assert_eq!(normalize_identifier("  Admin "), "admin");
        assert_eq!(normalize_identifier("Ärger"), "ärger");
        assert_eq!(normalize_identifier("I"), "i");
    }
}
