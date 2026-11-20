use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid server key format: {0}")]
    InvalidKeyFormat(String),

    #[error("key I/O error: {0}")]
    KeyIo(#[from] std::io::Error),

    #[error("invalid peer id: {0}")]
    InvalidPeerId(String),

    #[error("store error: {0}")]
    Store(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("validation error: {0}")]
    Validation(String),
}
