use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),

    #[error("signature verification failed")]
    SignatureMismatch,

    #[error("invalid public key length: expected 32, got {0}")]
    InvalidPublicKeyLength(usize),

    #[error("invalid symmetric key length: expected 32, got {0}")]
    InvalidSymmetricKeyLength(usize),

    #[error("key exchange failed: {0}")]
    KeyExchange(String),

    #[error("decryption failed")]
    DecryptionFailed,

    #[error("encryption failed")]
    EncryptionFailed,
}
