use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::ProtoError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClientMetadata {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub gpu_info: Option<String>,
    #[serde(default)]
    pub region_preference: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LoadMetrics {
    #[serde(default)]
    pub gpu_utilization: Option<f32>,
    #[serde(default)]
    pub memory_used_mb: Option<u64>,
    #[serde(default)]
    pub pending_requests: Option<u32>,
    #[serde(default)]
    pub active_streams: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamProtocol {
    Tcp,
    Udp,
    Http,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    Normal,
    Timeout,
    Error,
    ServerShutdown,
    Evicted,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelProtocol {
    Tcp,
    Udp,
    Http,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    // Client → Server
    Register {
        token: String,
        #[serde(default)]
        metadata: Option<ClientMetadata>,
        #[serde(default)]
        protocol: Option<TunnelProtocol>,
        #[serde(default)]
        requested_subdomain: Option<String>,
    },
    Heartbeat {
        #[serde(default)]
        metrics: Option<LoadMetrics>,
    },

    // Server → Client
    Assigned {
        tunnel_id: String,
        public_url: String,
        #[serde(default)]
        expires_at: Option<u64>,
    },
    HeartbeatAck {
        server_time: u64,
    },
    NewStream {
        stream_id: u32,
        remote_addr: String,
        protocol: StreamProtocol,
    },

    // Bidirectional
    StreamClose {
        stream_id: u32,
        reason: CloseReason,
    },
    Shutdown {
        reason: String,
    },
    Error {
        code: u16,
        message: String,
    },
}

impl ControlMessage {
    pub fn encode(&self) -> Result<Bytes, ProtoError> {
        rmp_serde::to_vec(self)
            .map(Bytes::from)
            .map_err(|e| ProtoError::Serialize(e.to_string()))
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtoError> {
        rmp_serde::from_slice(data).map_err(|e| ProtoError::Deserialize(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_register() {
        let msg = ControlMessage::Register {
            token: "test-token".to_string(),
            metadata: Some(ClientMetadata {
                hostname: Some("gpu-box-040".to_string()),
                os: Some("linux".to_string()),
                version: Some("0.1.0".to_string()),
                models: vec!["Qwen3-32B".to_string()],
                gpu_info: Some("AX650N x3".to_string()),
                region_preference: Some("hk".to_string()),
            }),
            protocol: Some(TunnelProtocol::Tcp),
            requested_subdomain: None,
        };

        let encoded = msg.encode().unwrap();
        let decoded = ControlMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn roundtrip_heartbeat_with_metrics() {
        let msg = ControlMessage::Heartbeat {
            metrics: Some(LoadMetrics {
                gpu_utilization: Some(0.73),
                memory_used_mb: Some(24000),
                pending_requests: Some(2),
                active_streams: Some(5),
            }),
        };

        let encoded = msg.encode().unwrap();
        let decoded = ControlMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn roundtrip_assigned() {
        let msg = ControlMessage::Assigned {
            tunnel_id: "t-abc123".to_string(),
            public_url: "tcp://star.myfastools.com:28001".to_string(),
            expires_at: Some(1716700800),
        };

        let encoded = msg.encode().unwrap();
        let decoded = ControlMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn roundtrip_error() {
        let msg = ControlMessage::Error {
            code: 4001,
            message: "quota exceeded".to_string(),
        };

        let encoded = msg.encode().unwrap();
        let decoded = ControlMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }
}
