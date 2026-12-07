use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("connection closed")]
    ConnectionClosed,

    #[error("stream reset by peer or congestion")]
    StreamReset,

    #[error("stream {0} not found")]
    StreamNotFound(u32),

    #[error("stream limit exceeded: max {max}")]
    StreamLimitExceeded { max: usize },

    #[error("transport error: {0}")]
    Transport(String),

    #[error("protocol error: {0}")]
    Protocol(#[from] star_proto::ProtoError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("heartbeat timeout after {secs}s")]
    HeartbeatTimeout { secs: u64 },
}
