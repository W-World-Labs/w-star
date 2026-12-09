pub mod error;
pub mod frame;
pub mod message;

pub use error::ProtoError;
pub use frame::{FRAME_HEADER_LEN, Frame, FrameFlags, FrameHeader, FrameType};
pub use message::{CandidateKind, ControlMessage, LinkStats, PeerCandidate};

/// Control-plane fencing identity. This is not a client authentication token.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct TunnelLease {
    pub tunnel_id: i64,
    pub generation: i64,
    pub session_id: String,
    pub authority_epoch: String,
    pub node_id: String,
    pub ttl_secs: u64,
}
