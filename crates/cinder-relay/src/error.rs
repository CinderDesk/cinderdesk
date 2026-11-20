use thiserror::Error;

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] cinder_proto::ProtoError),

    #[error("relay handshake timed out")]
    HandshakeTimeout,

    #[error("invalid relay handshake message")]
    InvalidHandshake,

    #[error("relay key mismatch")]
    KeyMismatch,

    #[error("relay ticket missing or expired for uuid {0}")]
    UnauthorizedTicket(String),

    #[error("relay pairing timed out for uuid {0}")]
    PairTimeout(String),
}
