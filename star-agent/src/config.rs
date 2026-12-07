//! Agent (data-plane) configuration. Read from `STAR_AGENT_*` / `STAR_CONTROL_URL` env.

#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// STAR_AGENT_LISTEN — ws/http listen address. Default 0.0.0.0:8443.
    pub listen: String,
    /// STAR_CONTROL_URL — control-plane base URL (required for register/heartbeat/verify).
    pub control_url: String,
    /// STAR_AGENT_ENROLLMENT_TOKEN — bearer presented to control `/v1/control/*`.
    pub enrollment_token: String,
    /// STAR_AGENT_ID — stable agent identity. Default "agent-standalone".
    pub agent_id: String,
    /// STAR_AGENT_REGION — region label. Default "local".
    pub region: String,
    /// STAR_AGENT_DOMAIN — the per-agent L2 wildcard domain. Default "agent.local".
    pub l2_domain: String,
    /// STAR_AGENT_ADVERTISE_WS — public ws/wss URL clients dial to open tunnels.
    /// Empty => fall back to `ws://{listen}` (only reachable on the local host).
    /// In real deployments set e.g. `wss://http.vg`. Clients also
    /// accept the explicit `/ws` path for compatibility with older configs.
    pub advertise_ws: String,
    /// STAR_AGENT_TCP_TRANSPORT_LISTEN — optional raw Star transport listener
    /// (for example `127.0.0.1:8843`). Empty disables raw TCP transport.
    pub listen_tcp_transport: Option<String>,
    /// STAR_AGENT_ADVERTISE_TCP — public raw transport URL, for example
    /// `tcp://http.vg:8843`. Advertised only when configured.
    pub advertise_tcp: Option<String>,
    /// STAR_AGENT_QUIC_LISTEN — optional UDP listen address for the TLS 1.3
    /// QUIC carrier. Empty disables QUIC.
    pub listen_quic: Option<String>,
    /// STAR_AGENT_ADVERTISE_QUIC — public `quic://host:port` endpoint. It is
    /// advertised only when the listener starts successfully.
    pub advertise_quic: Option<String>,
    /// STAR_AGENT_QUIC_CERT_FILE / STAR_AGENT_QUIC_KEY_FILE — PEM certificate
    /// chain and private key. Both are required when QUIC is enabled.
    pub quic_cert_file: Option<String>,
    pub quic_key_file: Option<String>,
    /// STAR_AGENT_KCP_LISTEN / STAR_AGENT_ADVERTISE_KCP — optional KCP-over-UDP
    /// endpoint. KCP is always protected by TLS using the explicit PEM files.
    pub listen_kcp: Option<String>,
    pub advertise_kcp: Option<String>,
    pub kcp_cert_file: Option<String>,
    pub kcp_key_file: Option<String>,
    /// STAR_AGENT_TCP_PORT_START — inclusive TCP/UDP proxy port start, nonzero. Default 20000.
    pub tcp_port_start: u16,
    /// STAR_AGENT_TCP_PORT_END — exclusive TCP/UDP proxy port end, greater than start. Default 30000.
    pub tcp_port_end: u16,
    /// Heartbeat cadence in seconds. Default 15.
    pub heartbeat_secs: u64,
    /// STAR_AGENT_STATIC_TOKENS — debug fallback admission tokens (default empty =
    /// control-verify only).
    pub allow_static_tokens: Vec<String>,
    /// STAR_AUTHORITY_URL — W-Domain public API origin. Empty keeps the existing
    /// star-control/static-token admission path.
    pub authority_url: Option<String>,
    /// STAR_AUTHORITY_BEARER_TOKEN — W-ID bearer token used when calling the
    /// W-Domain tunnel-claim Open API.
    pub authority_bearer_token: Option<String>,
    /// Liveness timeout (secs) for the local tunnel expiry loop. Default 90.
    pub heartbeat_timeout_secs: u64,
    /// Optional ISP/carrier tag (e.g. "bgp", "ct", "cu", "cm") advertised to control.
    pub isp: Option<String>,
    /// STAR_AGENT_STUN_LISTEN — optional UDP listen address for Star's lightweight
    /// P2P public-address reflector. Empty disables the reflector.
    pub listen_stun: Option<String>,
    /// STAR_AGENT_ADVERTISE_STUN — public `udp://host:port` (or `host:port`) reflector address.
    pub advertise_stun: Option<String>,
}

impl AgentConfig {
    pub fn from_env() -> Self {
        Self {
            listen: env_or("STAR_AGENT_LISTEN", "0.0.0.0:8443"),
            control_url: std::env::var("STAR_CONTROL_URL").unwrap_or_default(),
            enrollment_token: std::env::var("STAR_AGENT_ENROLLMENT_TOKEN").unwrap_or_default(),
            agent_id: env_or("STAR_AGENT_ID", "agent-standalone"),
            region: env_or("STAR_AGENT_REGION", "local"),
            l2_domain: env_or("STAR_AGENT_DOMAIN", "agent.local"),
            advertise_ws: std::env::var("STAR_AGENT_ADVERTISE_WS").unwrap_or_default(),
            listen_tcp_transport: optional_env("STAR_AGENT_TCP_TRANSPORT_LISTEN"),
            advertise_tcp: optional_env("STAR_AGENT_ADVERTISE_TCP"),
            listen_quic: optional_env("STAR_AGENT_QUIC_LISTEN"),
            advertise_quic: optional_env("STAR_AGENT_ADVERTISE_QUIC"),
            quic_cert_file: optional_env("STAR_AGENT_QUIC_CERT_FILE"),
            quic_key_file: optional_env("STAR_AGENT_QUIC_KEY_FILE"),
            listen_kcp: optional_env("STAR_AGENT_KCP_LISTEN"),
            advertise_kcp: optional_env("STAR_AGENT_ADVERTISE_KCP"),
            kcp_cert_file: optional_env("STAR_AGENT_KCP_CERT_FILE"),
            kcp_key_file: optional_env("STAR_AGENT_KCP_KEY_FILE"),
            tcp_port_start: env_or("STAR_AGENT_TCP_PORT_START", "20000")
                .parse()
                .unwrap_or(20000),
            tcp_port_end: env_or("STAR_AGENT_TCP_PORT_END", "30000")
                .parse()
                .unwrap_or(30000),
            heartbeat_secs: env_or("STAR_AGENT_HEARTBEAT_SECS", "15")
                .parse()
                .unwrap_or(15),
            allow_static_tokens: std::env::var("STAR_AGENT_STATIC_TOKENS")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            authority_url: std::env::var("STAR_AUTHORITY_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            authority_bearer_token: std::env::var("STAR_AUTHORITY_BEARER_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            heartbeat_timeout_secs: env_or("STAR_AGENT_HEARTBEAT_TIMEOUT", "90")
                .parse()
                .unwrap_or(90),
            isp: optional_env("STAR_AGENT_ISP"),
            listen_stun: optional_env("STAR_AGENT_STUN_LISTEN"),
            advertise_stun: optional_env("STAR_AGENT_ADVERTISE_STUN"),
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn optional_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_has_sane_defaults() {
        let c = AgentConfig::from_env();
        assert_eq!(c.tcp_port_start, 20000);
        assert_eq!(c.tcp_port_end, 30000);
        assert!(!c.listen.is_empty());
        assert!(c.listen_tcp_transport.is_none());
        assert!(c.advertise_tcp.is_none());
        assert!(c.listen_quic.is_none());
        assert!(c.advertise_quic.is_none());
        assert!(c.quic_cert_file.is_none());
        assert!(c.quic_key_file.is_none());
        assert!(c.listen_kcp.is_none());
        assert!(c.advertise_kcp.is_none());
        assert!(c.kcp_cert_file.is_none());
        assert!(c.kcp_key_file.is_none());
        assert_eq!(c.heartbeat_secs, 15);
    }

    #[test]
    fn from_env_reads_open_api_authority_config() {
        unsafe {
            std::env::set_var("STAR_AUTHORITY_URL", "https://domain.example/");
            std::env::set_var("STAR_AUTHORITY_BEARER_TOKEN", "wid-token");
        }
        let c = AgentConfig::from_env();
        unsafe {
            std::env::remove_var("STAR_AUTHORITY_URL");
            std::env::remove_var("STAR_AUTHORITY_BEARER_TOKEN");
        }

        assert_eq!(c.authority_url.as_deref(), Some("https://domain.example/"));
        assert_eq!(c.authority_bearer_token.as_deref(), Some("wid-token"));
    }
}
