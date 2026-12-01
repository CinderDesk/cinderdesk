use crate::error::StoreError;
use cinder_core::{
    CryptoEnvelope, HashedRecoveryCode, hash_recovery_codes,
    verify_and_consume_hashed_recovery_code, verify_and_consume_recovery_code,
};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

fn recovery_hash_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(2))
            .unwrap_or(8)
            .clamp(4, 32);
        Arc::new(Semaphore::new(permits))
    })
}

pub(crate) enum RecoveryEvalResult {
    Matched {
        next_hashes_json: String,
        remaining_count: usize,
    },
    NotMatched,
}

/// Computes salted Argon2id hashes for `codes` off the async runtime thread and outside any DB
/// transaction, bounded by a global concurrency semaphore (P2-01 / R09).
pub(crate) async fn hash_recovery_codes_async(
    user_id: String,
    codes: Vec<String>,
) -> Result<String, StoreError> {
    let permit = Arc::clone(recovery_hash_semaphore())
        .acquire_owned()
        .await
        .map_err(|_| StoreError::Crypto("recovery hash semaphore closed".to_owned()))?;
    let hashes = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hash_recovery_codes(&user_id, &codes)
    })
    .await
    .map_err(|e| StoreError::Crypto(format!("recovery hash task failed: {e}")))?
    .map_err(|e| StoreError::Crypto(e.to_string()))?;
    serde_json::to_string(&hashes)
        .map_err(|e| StoreError::Crypto(format!("serialize recovery hashes: {e}")))
}

/// Evaluates `raw_code` against either `totp_recovery_codes_hashes` (preferred one-way salted
/// Argon2id hashes) or legacy AEAD `totp_recovery_codes_enc` (with off-thread lazy migration of
/// remaining codes into salted hashes) strictly OUTSIDE any database write lock (P2-01 / R09).
pub(crate) async fn evaluate_recovery_code_async(
    user_id: String,
    hashes_json: Option<String>,
    legacy_enc: Option<String>,
    raw_code: String,
    envelope: CryptoEnvelope,
) -> Result<RecoveryEvalResult, StoreError> {
    if let Some(raw_json) = hashes_json {
        let stored: Vec<HashedRecoveryCode> = serde_json::from_str(&raw_json)
            .map_err(|e| StoreError::Crypto(format!("invalid recovery hashes JSON: {e}")))?;
        let permit = Arc::clone(recovery_hash_semaphore())
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Crypto("recovery hash semaphore closed".to_owned()))?;
        let matched = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_and_consume_hashed_recovery_code(&user_id, &stored, &raw_code)
        })
        .await
        .map_err(|e| StoreError::Crypto(format!("recovery verify task failed: {e}")))?
        .map_err(|e| StoreError::Crypto(e.to_string()))?;

        return match matched {
            Some(remaining) => {
                let remaining_count = remaining.len();
                let next_hashes_json = serde_json::to_string(&remaining)
                    .map_err(|e| StoreError::Crypto(format!("serialize recovery hashes: {e}")))?;
                Ok(RecoveryEvalResult::Matched {
                    next_hashes_json,
                    remaining_count,
                })
            }
            None => Ok(RecoveryEvalResult::NotMatched),
        };
    }

    if let Some(rec_enc) = legacy_enc {
        let rec_bytes = envelope.decrypt("users", &user_id, "totp_recovery_codes_enc", &rec_enc)?;
        let codes: Vec<String> = serde_json::from_slice(&rec_bytes)
            .map_err(|e| StoreError::Crypto(format!("invalid recovery codes JSON: {e}")))?;
        let Some(remaining_plain) = verify_and_consume_recovery_code(&codes, &raw_code) else {
            return Ok(RecoveryEvalResult::NotMatched);
        };
        let remaining_count = remaining_plain.len();
        let next_hashes_json = hash_recovery_codes_async(user_id, remaining_plain).await?;
        return Ok(RecoveryEvalResult::Matched {
            next_hashes_json,
            remaining_count,
        });
    }

    Ok(RecoveryEvalResult::NotMatched)
}

/// Checks if `raw_code` looks syntactically like a 6-digit TOTP code (`000000..=999999`).
#[must_use]
pub(crate) fn looks_like_totp_code(raw_code: &str) -> bool {
    let trimmed = raw_code.trim();
    trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit())
}
