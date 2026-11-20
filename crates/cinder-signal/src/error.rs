use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] cinder_proto::ProtoError),

    #[error("core error: {0}")]
    Core(#[from] cinder_core::CoreError),
}
