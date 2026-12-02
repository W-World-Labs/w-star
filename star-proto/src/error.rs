use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("frame too short: need at least {expected} bytes, got {actual}")]
    FrameTooShort { expected: usize, actual: usize },

    #[error("payload exceeds maximum frame size: {size} > {max}")]
    PayloadTooLarge { size: usize, max: usize },

    #[error("unknown frame type: {0}")]
    UnknownFrameType(u8),

    #[error("message serialization failed: {0}")]
    Serialize(String),

    #[error("message deserialization failed: {0}")]
    Deserialize(String),
}
