use crate::CoreError;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::RngCore as _;
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

pub const LIBSODIUM_SIGN_PUBLICKEYBYTES: usize = 32;
pub const LIBSODIUM_SIGN_SECRETKEYBYTES: usize = 64;

/// Server Ed25519 keypair in exact libsodium `id_ed25519` / `id_ed25519.pub` wire format.
///
/// Upstream `rustdesk-server` stores:
/// - `id_ed25519`: standard base64 of 64 bytes (`seed[32] || pubkey[32]`)
/// - `id_ed25519.pub`: standard base64 of 32 bytes (`pubkey[32]`)
#[derive(Clone)]
pub struct ServerKeys {
    signing_key: SigningKey,
    public_key_b64: String,
}

impl std::fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKeys")
            .field("public_key_b64", &self.public_key_b64)
            .finish_non_exhaustive()
    }
}

/// Read-only verification status of `id_ed25519.pub` against the public key derived
/// from `id_ed25519` (S6a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyFileStatus {
    Matched,
    Missing,
    Mismatch { expected: String, actual: String },
    Corrupted(String),
}

impl ServerKeys {
    fn generate_signing_key() -> SigningKey {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        SigningKey::from_bytes(&seed)
    }

    /// Generates a new Ed25519 keypair, retrying up to 300 times so the base64
    /// public key avoids `'/'` and `':'` (matching upstream `rustdesk-server`).
    #[must_use]
    pub fn generate() -> Self {
        let mut signing_key = Self::generate_signing_key();
        let mut public_key_b64 = STANDARD.encode(signing_key.verifying_key().to_bytes());
        for _ in 0..300 {
            if !public_key_b64.contains('/') && !public_key_b64.contains(':') {
                break;
            }
            signing_key = Self::generate_signing_key();
            public_key_b64 = STANDARD.encode(signing_key.verifying_key().to_bytes());
        }
        Self {
            signing_key,
            public_key_b64,
        }
    }

    /// Parses a 64-byte libsodium-format secret key (`seed[32] || pubkey[32]`).
    pub fn from_libsodium_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let raw: [u8; LIBSODIUM_SIGN_SECRETKEYBYTES] = bytes.try_into().map_err(|_| {
            CoreError::InvalidKeyFormat(format!(
                "expected {LIBSODIUM_SIGN_SECRETKEYBYTES}-byte libsodium secret key, got {} bytes",
                bytes.len()
            ))
        })?;
        let signing_key = SigningKey::from_keypair_bytes(&raw).map_err(|err| {
            CoreError::InvalidKeyFormat(format!("invalid Ed25519 keypair bytes: {err}"))
        })?;
        let public_key_b64 = STANDARD.encode(signing_key.verifying_key().to_bytes());
        Ok(Self {
            signing_key,
            public_key_b64,
        })
    }

    /// Parses a base64-encoded 64-byte libsodium-format `id_ed25519` secret key.
    pub fn from_libsodium_base64(encoded: &str) -> Result<Self, CoreError> {
        let decoded =
            Zeroizing::new(STANDARD.decode(encoded.trim()).map_err(|err| {
                CoreError::InvalidKeyFormat(format!("base64 decode failed: {err}"))
            })?);
        Self::from_libsodium_bytes(&decoded)
    }

    /// Serializes to exact 64-byte libsodium `seed[32] || pubkey[32]` bytes.
    #[must_use]
    pub fn to_libsodium_bytes(&self) -> Zeroizing<[u8; LIBSODIUM_SIGN_SECRETKEYBYTES]> {
        Zeroizing::new(self.signing_key.to_keypair_bytes())
    }

    /// Serializes to base64-encoded 64-byte libsodium `id_ed25519` string.
    #[must_use]
    pub fn to_libsodium_base64(&self) -> Zeroizing<String> {
        let raw = self.to_libsodium_bytes();
        Zeroizing::new(STANDARD.encode(*raw))
    }

    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; LIBSODIUM_SIGN_PUBLICKEYBYTES] {
        self.signing_key.verifying_key().to_bytes()
    }

    #[must_use]
    pub fn public_key_base64(&self) -> &str {
        &self.public_key_b64
    }

    /// Strictly read-only load of an existing `id_ed25519` private key from `dir` (N08).
    /// Never creates or modifies any files on disk (including missing `id_ed25519.pub`).
    /// Returns `(keys, pub_file_exists)`.
    pub fn load_readonly(dir: &Path) -> Result<(Self, bool), CoreError> {
        let (keys, status) = Self::load_readonly_verified(dir)?;
        Ok((keys, !matches!(status, PublicKeyFileStatus::Missing)))
    }

    /// Strictly read-only load of `id_ed25519` that also validates any existing
    /// `id_ed25519.pub` against the derived public key without modifying disk state (S6a).
    pub fn load_readonly_verified(dir: &Path) -> Result<(Self, PublicKeyFileStatus), CoreError> {
        let sk_path = dir.join("id_ed25519");
        let pub_path = dir.join("id_ed25519.pub");
        let contents = Zeroizing::new(fs::read_to_string(&sk_path)?);
        let keys = Self::from_libsodium_base64(&contents)?;

        if !pub_path.exists() {
            return Ok((keys, PublicKeyFileStatus::Missing));
        }
        if !pub_path.is_file() {
            return Ok((
                keys,
                PublicKeyFileStatus::Corrupted("id_ed25519.pub is not a regular file".to_owned()),
            ));
        }

        let raw_pub = match fs::read_to_string(&pub_path) {
            Ok(s) => s,
            Err(err) => {
                return Ok((
                    keys,
                    PublicKeyFileStatus::Corrupted(format!("failed to read id_ed25519.pub: {err}")),
                ));
            }
        };
        let trimmed = raw_pub.trim();
        let decoded = match STANDARD.decode(trimmed) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok((
                    keys,
                    PublicKeyFileStatus::Corrupted(format!(
                        "id_ed25519.pub is not valid base64: {err}"
                    )),
                ));
            }
        };
        if decoded.len() != LIBSODIUM_SIGN_PUBLICKEYBYTES {
            return Ok((
                keys,
                PublicKeyFileStatus::Corrupted(format!(
                    "id_ed25519.pub decoded to {} bytes (expected {LIBSODIUM_SIGN_PUBLICKEYBYTES})",
                    decoded.len()
                )),
            ));
        }
        let expected_bytes = keys.public_key_bytes();
        if decoded.as_slice() != expected_bytes.as_slice() {
            return Ok((
                keys,
                PublicKeyFileStatus::Mismatch {
                    expected: STANDARD.encode(expected_bytes),
                    actual: trimmed.to_owned(),
                },
            ));
        }
        Ok((keys, PublicKeyFileStatus::Matched))
    }

    /// Loads `id_ed25519` from `dir`, or atomically generates and persists both
    /// `id_ed25519` (`0600`) and `id_ed25519.pub` if absent.
    pub fn load_or_generate(dir: &Path) -> Result<(Self, bool), CoreError> {
        let sk_path = dir.join("id_ed25519");
        let pub_path = dir.join("id_ed25519.pub");
        if sk_path.exists() {
            let contents = Zeroizing::new(fs::read_to_string(&sk_path)?);
            let keys = Self::from_libsodium_base64(&contents)?;
            if !pub_path.exists() {
                let _ = publish_public_file_atomic(&pub_path, keys.public_key_base64().as_bytes());
            }
            return Ok((keys, false));
        }

        fs::create_dir_all(dir)?;
        let keys = Self::generate();
        let sk_b64 = keys.to_libsodium_base64();
        if crate::security::publish_secret_file_atomic(&sk_path, sk_b64.as_bytes())? {
            let _ = publish_public_file_atomic(&pub_path, keys.public_key_base64().as_bytes());
            Ok((keys, true))
        } else {
            // Concurrent process won key creation — load the winning keypair.
            let contents = Zeroizing::new(fs::read_to_string(&sk_path)?);
            let winner = Self::from_libsodium_base64(&contents)?;
            if !pub_path.exists() {
                let _ =
                    publish_public_file_atomic(&pub_path, winner.public_key_base64().as_bytes());
            }
            Ok((winner, false))
        }
    }

    /// Writes `id_ed25519` (mode `0600` on Unix) and `id_ed25519.pub` to `dir`.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), CoreError> {
        fs::create_dir_all(dir)?;
        let sk_path = dir.join("id_ed25519");
        let pub_path = dir.join("id_ed25519.pub");

        let sk_b64 = self.to_libsodium_base64();
        if !crate::security::publish_secret_file_atomic(&sk_path, sk_b64.as_bytes())? {
            write_secret_file(&sk_path, sk_b64.as_bytes())?;
        }
        fs::write(&pub_path, self.public_key_base64())?;
        Ok(())
    }
}

fn publish_public_file_atomic(path: &Path, content: &[u8]) -> Result<bool, std::io::Error> {
    use rand::RngCore as _;
    use std::io::Write as _;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut suffix = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp_path = parent.join(format!(".id_ed25519.pub.{}.tmp", hex::encode(suffix)));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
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

fn write_secret_file(path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libsodium_keypair_roundtrip_matches_rfc8032_vector() {
        // RFC 8032 Test Vector 1 seed & public key
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let expected_pk: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let mut libsodium_sk = [0u8; 64];
        libsodium_sk[..32].copy_from_slice(&seed);
        libsodium_sk[32..].copy_from_slice(&expected_pk);

        let b64 = STANDARD.encode(libsodium_sk);
        let keys = ServerKeys::from_libsodium_base64(&b64).unwrap();
        assert_eq!(keys.public_key_bytes(), expected_pk);
        assert_eq!(keys.public_key_base64(), STANDARD.encode(expected_pk));
        assert_eq!(keys.to_libsodium_base64().as_str(), b64);
    }

    #[test]
    fn rejects_mismatched_pubkey_half() {
        let keys = ServerKeys::generate();
        let mut raw = *keys.to_libsodium_bytes();
        raw[63] ^= 0x01;
        assert!(ServerKeys::from_libsodium_bytes(&raw).is_err());
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(ServerKeys::from_libsodium_bytes(&[0u8; 32]).is_err());
    }

    #[test]
    fn load_or_generate_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("cinder-keys-test-{}", uuid::Uuid::now_v7()));
        let (created, was_created) = ServerKeys::load_or_generate(&dir).unwrap();
        assert!(was_created);

        let (reloaded, was_created_again) = ServerKeys::load_or_generate(&dir).unwrap();
        assert!(!was_created_again);
        assert_eq!(created.public_key_base64(), reloaded.public_key_base64());
        assert_eq!(
            created.to_libsodium_base64().as_str(),
            reloaded.to_libsodium_base64().as_str()
        );

        let pub_file = fs::read_to_string(dir.join("id_ed25519.pub")).unwrap();
        assert_eq!(pub_file.trim(), created.public_key_base64());

        let _ = fs::remove_dir_all(&dir);
    }
}
