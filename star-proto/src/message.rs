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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LinkStats {
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<f32>,
    #[serde(default)]
    pub rtt_p99_ms: Option<f32>,
    #[serde(default)]
    pub jitter_ms: Option<f32>,
    #[serde(default)]
    pub loss_ppm: Option<u32>,
    #[serde(default)]
    pub tx_queue_depth: Option<u32>,
    #[serde(default)]
    pub datagram_drops: Option<u64>,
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
pub enum CandidateKind {
    Host,
    Srflx,
    Relay,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerCandidate {
    pub addr: String,
    pub kind: CandidateKind,
    #[serde(default)]
    pub priority: u32,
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
        #[serde(default)]
        client_ts_ms: Option<u64>,
        #[serde(default)]
        link_stats: Option<LinkStats>,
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
        #[serde(default)]
        client_ts_ms: Option<u64>,
    },
    NewStream {
        stream_id: u32,
        remote_addr: String,
        protocol: StreamProtocol,
    },

    // Bidirectional
    // Optional mux negotiation; older peers ignore unknown control messages.
    StreamFlowControl {
        version: u8,
    },
    StreamWindow {
        stream_id: u32,
        credits: u16,
    },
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

    // P2P NAT traversal signaling (bidirectional)
    P2pOffer {
        session_id: String,
        candidates: Vec<PeerCandidate>,
        nonce: String,
    },
    P2pAnswer {
        session_id: String,
        candidates: Vec<PeerCandidate>,
        nonce: String,
    },
    P2pFallback {
        session_id: String,
        reason: String,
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
            client_ts_ms: Some(1_730_000_000_123),
            link_stats: Some(LinkStats {
                transport: Some("quic".to_string()),
                rtt_ms: Some(18.5),
                rtt_p99_ms: Some(34.2),
                jitter_ms: Some(2.1),
                loss_ppm: Some(500),
                tx_queue_depth: Some(3),
                datagram_drops: Some(1),
            }),
        };

        let encoded = msg.encode().unwrap();
        let decoded = ControlMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn heartbeat_ack_preserves_client_timestamp_and_defaults_legacy() {
        let ack = ControlMessage::HeartbeatAck {
            server_time: 1_730_000_000,
            client_ts_ms: Some(987_654),
        };
        let encoded = ack.encode().unwrap();
        assert_eq!(ControlMessage::decode(&encoded).unwrap(), ack);

        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum LegacyMsg {
            Heartbeat { metrics: Option<LoadMetrics> },
            HeartbeatAck { server_time: u64 },
        }

        let legacy_hb = rmp_serde::to_vec(&LegacyMsg::Heartbeat { metrics: None }).unwrap();
        assert_eq!(
            ControlMessage::decode(&legacy_hb).unwrap(),
            ControlMessage::Heartbeat {
                metrics: None,
                client_ts_ms: None,
                link_stats: None,
            }
        );

        let legacy_ack = rmp_serde::to_vec(&LegacyMsg::HeartbeatAck { server_time: 42 }).unwrap();
        assert_eq!(
            ControlMessage::decode(&legacy_ack).unwrap(),
            ControlMessage::HeartbeatAck {
                server_time: 42,
                client_ts_ms: None,
            }
        );
    }

    #[test]
    fn roundtrip_assigned() {
        let msg = ControlMessage::Assigned {
            tunnel_id: "t-abc123".to_string(),
            public_url: "tcp://http.vg:28001".to_string(),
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

    #[test]
    fn roundtrip_p2p_signaling_messages() {
        let offer = ControlMessage::P2pOffer {
            session_id: "sess-1".to_string(),
            candidates: vec![
                PeerCandidate {
                    addr: "192.168.1.5:51000".to_string(),
                    kind: CandidateKind::Host,
                    priority: 100,
                },
                PeerCandidate {
                    addr: "203.0.113.9:42001".to_string(),
                    kind: CandidateKind::Srflx,
                    priority: 200,
                },
            ],
            nonce: "00112233445566778899aabbccddeeff".to_string(),
        };
        let encoded = offer.encode().unwrap();
        assert_eq!(ControlMessage::decode(&encoded).unwrap(), offer);

        let fallback = ControlMessage::P2pFallback {
            session_id: "sess-1".to_string(),
            reason: "symmetric_nat".to_string(),
        };
        let encoded_fb = fallback.encode().unwrap();
        assert_eq!(ControlMessage::decode(&encoded_fb).unwrap(), fallback);
    }
}
