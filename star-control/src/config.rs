use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub routing: RoutingConfig,
    pub listen_ws: String,
    pub listen_tcp: Option<String>,
    pub domain: String,
    pub control_plane_url: Option<String>,
    pub acme_email: Option<String>,
    pub cluster: ClusterConfig,
    pub auth: AuthConfig,
    pub ports: PortConfig,
    pub limits: LimitsConfig,
    pub temp_tunnels: TempTunnelConfig,
    pub moderation: ModerationConfig,
    pub webhooks: WebhookConfig,
    pub web: WebConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RoutingConfig {
    pub origins: std::collections::BTreeMap<String, String>,
    pub authority_url: Option<String>,
    pub authority_bearer_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub node_id: String,
    pub region: String,
    pub redis_url: Option<String>,
    pub peer_nodes: Vec<PeerNode>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PeerNode {
    pub node_id: String,
    pub region: String,
    pub domain: String,
    pub ws_url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfig {
    pub w_id_url: Option<String>,
    pub w_id_client_id: Option<String>,
    pub w_id_client_secret: Option<String>,
    pub static_tokens: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortConfig {
    pub tcp_range_start: u16,
    pub tcp_range_end: u16,
    pub udp_range_start: u16,
    pub udp_range_end: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LimitsConfig {
    pub max_tunnels_per_user: usize,
    pub heartbeat_timeout_secs: u64,
    pub max_streams_per_tunnel: usize,
}

/// Guest / temporary tunnel product knobs.
#[derive(Debug, Clone, Deserialize)]
pub struct TempTunnelConfig {
    /// When false, `POST /v1/tunnels/temp` returns 403.
    pub enabled: bool,
    /// Lifetime of a newly-minted temporary tunnel (seconds).
    pub ttl_secs: i64,
    /// Cap on concurrent non-expired unclaimed temp tunnels (global).
    pub max_global: usize,
    /// Cap on concurrent non-expired unclaimed temp tunnels per client IP.
    pub max_per_ip: usize,
}

/// Control-plane moderation and screenshot-evidence settings. Screenshot
/// rendering is optional and never runs on the Agent data path.
#[derive(Debug, Clone, Deserialize)]
pub struct ModerationConfig {
    pub enabled: bool,
    pub evidence_dir: String,
    pub max_screenshot_bytes: usize,
    pub max_reports_per_minute: usize,
    pub screenshot_endpoint: Option<String>,
    pub screenshot_api_token: Option<String>,
    pub auto_capture_reports: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WebhookConfig {
    pub on_tunnel_created: Option<String>,
    pub on_tunnel_closed: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebConfig {
    /// Public origin of the control-plane web product, e.g. https://http.vg.
    pub public_url: String,
    /// HS256 secret for signing session JWTs.
    pub jwt_secret: String,
    /// W-ID `sub` that is granted super-admin (optional).
    pub super_admin_sub: Option<String>,
    /// sqlx connection string; defaults to a local sqlite file.
    pub database_url: String,
}

impl ServerConfig {
    pub fn from_env() -> Self {
        Self {
            routing: RoutingConfig {
                origins: serde_json::from_str(
                    &std::env::var("STAR_ROUTING_ORIGINS").unwrap_or_else(|_| "{}".into()),
                )
                .expect(
                    "STAR_ROUTING_ORIGINS must be a JSON map of Agent IDs to dedicated origin URLs",
                ),
                authority_url: std::env::var("STAR_AUTHORITY_URL")
                    .ok()
                    .filter(|s| !s.is_empty()),
                authority_bearer_token: std::env::var("STAR_AUTHORITY_BEARER_TOKEN")
                    .ok()
                    .filter(|s| !s.is_empty()),
            },
            listen_ws: env_or("STAR_LISTEN", "0.0.0.0:8443"),
            control_plane_url: std::env::var("STAR_CONTROL_URL").ok(),
            listen_tcp: std::env::var("STAR_LISTEN_TCP").ok(),
            domain: env_or("STAR_DOMAIN", "star.local"),
            acme_email: std::env::var("STAR_ACME_EMAIL").ok(),
            cluster: ClusterConfig {
                enabled: std::env::var("STAR_CLUSTER_ENABLED")
                    .map(|v| v == "true" || v == "1")
                    .unwrap_or(false),
                node_id: env_or("STAR_NODE_ID", "standalone"),
                region: env_or("STAR_REGION", "local"),
                redis_url: std::env::var("STAR_REDIS_URL").ok(),
                peer_nodes: parse_peer_nodes(),
            },
            auth: AuthConfig {
                w_id_url: std::env::var("W_ID_SSO_URL")
                    .ok()
                    .or_else(|| std::env::var("W_ID_URL").ok()),
                w_id_client_id: std::env::var("W_ID_CLIENT_ID").ok(),
                w_id_client_secret: std::env::var("W_ID_CLIENT_SECRET").ok(),
                static_tokens: std::env::var("STAR_AUTH_TOKENS")
                    .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                    .unwrap_or_default(),
            },
            ports: PortConfig {
                tcp_range_start: env_or("STAR_TCP_PORT_START", "20000")
                    .parse()
                    .unwrap_or(20000),
                tcp_range_end: env_or("STAR_TCP_PORT_END", "30000")
                    .parse()
                    .unwrap_or(30000),
                udp_range_start: env_or("STAR_UDP_PORT_START", "20000")
                    .parse()
                    .unwrap_or(20000),
                udp_range_end: env_or("STAR_UDP_PORT_END", "30000")
                    .parse()
                    .unwrap_or(30000),
            },
            limits: LimitsConfig {
                max_tunnels_per_user: env_or("STAR_MAX_TUNNELS", "10").parse().unwrap_or(10),
                heartbeat_timeout_secs: env_or("STAR_HEARTBEAT_TIMEOUT", "90")
                    .parse()
                    .unwrap_or(90),
                max_streams_per_tunnel: env_or("STAR_MAX_STREAMS", "256").parse().unwrap_or(256),
            },
            temp_tunnels: TempTunnelConfig {
                enabled: std::env::var("STAR_TEMP_TUNNELS_ENABLED")
                    .map(|v| v != "false" && v != "0")
                    .unwrap_or(true),
                ttl_secs: env_or("STAR_TEMP_TUNNEL_TTL_SECS", "3600")
                    .parse()
                    .unwrap_or(3600),
                max_global: env_or("STAR_MAX_TEMP_TUNNELS_GLOBAL", "200")
                    .parse()
                    .unwrap_or(200),
                max_per_ip: env_or("STAR_MAX_TEMP_TUNNELS_PER_IP", "5")
                    .parse()
                    .unwrap_or(5),
            },
            moderation: ModerationConfig {
                enabled: std::env::var("STAR_MODERATION_ENABLED")
                    .map(|v| v != "false" && v != "0")
                    .unwrap_or(true),
                evidence_dir: env_or("STAR_REVIEW_EVIDENCE_DIR", "./review-evidence"),
                max_screenshot_bytes: env_or("STAR_REVIEW_MAX_SCREENSHOT_BYTES", "2097152")
                    .parse()
                    .unwrap_or(2 * 1024 * 1024),
                max_reports_per_minute: env_or("STAR_REVIEW_MAX_REPORTS_PER_MINUTE", "10")
                    .parse()
                    .unwrap_or(10),
                screenshot_endpoint: screenshot_endpoint_from_env(),
                screenshot_api_token: std::env::var("STAR_REVIEW_SCREENSHOT_API_TOKEN")
                    .ok()
                    .filter(|v| !v.trim().is_empty()),
                auto_capture_reports: std::env::var("STAR_REVIEW_AUTO_CAPTURE_REPORTS")
                    .map(|v| v != "false" && v != "0")
                    .unwrap_or(true),
            },
            webhooks: WebhookConfig {
                on_tunnel_created: std::env::var("STAR_WEBHOOK_CREATED").ok(),
                on_tunnel_closed: std::env::var("STAR_WEBHOOK_CLOSED").ok(),
            },
            web: WebConfig {
                public_url: env_or("STAR_PUBLIC_URL", "http://localhost:8443"),
                jwt_secret: env_or("STAR_JWT_SECRET", "dev-insecure-change-me"),
                super_admin_sub: std::env::var("STAR_SUPER_ADMIN")
                    .ok()
                    .filter(|s| !s.is_empty()),
                database_url: std::env::var("STAR_DATABASE_URL")
                    .or_else(|_| std::env::var("DATABASE_URL"))
                    .unwrap_or_else(|_| "sqlite://star.db?mode=rwc".to_string()),
            },
        }
    }
}

fn screenshot_endpoint_from_env() -> Option<String> {
    if let Ok(endpoint) = std::env::var("STAR_REVIEW_SCREENSHOT_ENDPOINT")
        && !endpoint.trim().is_empty()
    {
        return Some(endpoint);
    }
    std::env::var("STAR_REVIEW_CLOUDFLARE_ACCOUNT_ID")
        .ok()
        .filter(|id| !id.trim().is_empty())
        .map(|id| {
            format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/browser-rendering/screenshot",
                id.trim()
            )
        })
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Parse STAR_PEER_NODES env: "region:node_id:domain:ws_url,..."
fn parse_peer_nodes() -> Vec<PeerNode> {
    let raw = match std::env::var("STAR_PEER_NODES") {
        Ok(v) if !v.is_empty() => v,
        _ => return vec![],
    };
    raw.split(',')
        .filter_map(|entry| {
            let parts: Vec<&str> = entry.trim().splitn(4, ':').collect();
            if parts.len() >= 4 {
                Some(PeerNode {
                    region: parts[0].to_string(),
                    node_id: parts[1].to_string(),
                    domain: parts[2].to_string(),
                    ws_url: parts[3].to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn from_env_populates_web_defaults() {
        // No test in this crate sets STAR_PUBLIC_URL / STAR_JWT_SECRET / DATABASE_URL,
        // so we get the compiled-in defaults.
        let cfg = ServerConfig::from_env();
        assert!(
            !cfg.web.public_url.is_empty(),
            "public_url should be non-empty"
        );
        assert!(
            !cfg.web.jwt_secret.is_empty(),
            "jwt_secret should be non-empty"
        );
        assert!(
            cfg.web.database_url.contains("sqlite"),
            "database_url default should contain 'sqlite', got: {}",
            cfg.web.database_url
        );
    }

    #[test]
    fn web_config_holds_jwt_and_db() {
        let web = WebConfig {
            public_url: "https://http.vg".into(),
            jwt_secret: "secret".into(),
            super_admin_sub: Some("wid_123".into()),
            database_url: "sqlite::memory:".into(),
        };
        assert_eq!(web.public_url, "https://http.vg");
        assert!(web.super_admin_sub.is_some());
        assert_eq!(web.jwt_secret, "secret");
        assert_eq!(web.database_url, "sqlite::memory:");
    }
}
