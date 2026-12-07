use thiserror::Error;

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("tunnel creation failed: {0}")]
    TunnelCreationFailed(String),

    #[error("tunnel not found: {0}")]
    TunnelNotFound(String),

    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),

    #[error("server error: [{code}] {message}")]
    ServerError { code: u16, message: String },

    #[error("tunnel error: {0}")]
    Tunnel(#[from] star_tunnel::TunnelError),

    #[error("protocol error: {0}")]
    Protocol(#[from] star_proto::ProtoError),
}
