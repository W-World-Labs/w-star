//! HTTP client for the star-control `/v1` API.
//!
//! The agent calls this to register itself, send periodic heartbeats, and verify
//! client tunnel tokens on connect. All paths are rooted at `/v1/`.

use serde::Deserialize;

pub struct ControlClient {
    base: String,
    token: String,
    http: reqwest::Client,
}

pub struct AdvertisedTransports<'a> {
    pub ws_url: &'a str,
    pub tcp_url: Option<&'a str>,
    pub quic_url: Option<&'a str>,
    pub kcp_url: Option<&'a str>,
    pub stun_url: Option<&'a str>,
    pub isp: Option<&'a str>,
}

/// Response from `POST /v1/control/tunnels/verify`.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyResp {
    pub ok: bool,
    pub wid_sub: Option<String>,
    pub subdomain: Option<String>,
    pub tunnel_id: Option<i64>,
    pub review_status: Option<String>,
    pub lease: Option<star_proto::TunnelLease>,
}

#[derive(Debug)]
pub enum LeaseError {
    Unavailable,
    Rejected,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HeartbeatResp {
    #[serde(default)]
    pub revoked_tunnel_ids: Vec<i64>,
}

impl ControlClient {
    pub fn new(control_url: &str, token: String) -> Self {
        Self {
            base: control_url.trim_end_matches('/').to_string(),
            token,
            // Fleet-standard reqwest client (W UA + pool + 30s timeout)
            // via the shared w-http kit, replacing the bare `Client::new()`.
            http: w_http::client(),
        }
    }

    /// Build a full URL for a `/v1/<path>` endpoint.
    pub fn url(&self, path: &str) -> String {
        format!("{}/v1/{}", self.base, path)
    }

    /// Register the agent with the control plane.
    /// Returns `true` on success (HTTP 2xx), `false` otherwise.
    pub async fn register(
        &self,
        agent_id: &str,
        region: &str,
        l2: &str,
        transports: AdvertisedTransports<'_>,
        traceparent: Option<&str>,
    ) -> bool {
        let mut request = self
            .http
            .post(self.url("control/register"))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "agent_id": agent_id,
                "supports_leases": true,
                "region": region,
                "l2_domain": l2,
                "ws_url": transports.ws_url,
                "tcp_url": transports.tcp_url,
                "quic_url": transports.quic_url,
                "kcp_url": transports.kcp_url,
                "stun_url": transports.stun_url,
                "isp": transports.isp,
            }));
        if let Some(value) = traceparent {
            request = request.header("traceparent", value);
        }
        request
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    /// Send a heartbeat with the list of currently active HTTP subdomains and load metrics.
    pub async fn heartbeat(
        &self,
        agent_id: &str,
        active_subdomains: &[String],
        active_tunnel_ids: &[i64],
        active_tunnels: u32,
        avg_rtt_p99_ms: Option<f32>,
        traceparent: Option<&str>,
    ) -> Result<HeartbeatResp, ()> {
        let mut request = self
            .http
            .post(self.url("control/heartbeat"))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "agent_id": agent_id,
                "active_subdomains": active_subdomains,
                "active_tunnel_ids": active_tunnel_ids,
                "active_tunnels": active_tunnels,
                "avg_rtt_p99_ms": avg_rtt_p99_ms,
            }));
        if let Some(value) = traceparent {
            request = request.header("traceparent", value);
        }
        let response = request.send().await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        response.json::<HeartbeatResp>().await.map_err(|_| ())
    }

    /// Ask the control plane to verify a client's `auth_token` for a given subdomain.
    /// Returns `None` on network/parse failure.
    pub async fn verify(
        &self,
        auth_token: &str,
        subdomain: &str,
        session_id: &str,
        agent_id: &str,
        protocol: star_proto::message::TunnelProtocol,
        traceparent: Option<&str>,
    ) -> Result<VerifyResp, ()> {
        let mut request = self
            .http
            .post(self.url("control/tunnels/verify"))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "auth_token": auth_token,
                "subdomain": subdomain,
                "session_id": session_id,
                "agent_id": agent_id,
                "protocol": protocol,
            }));
        if let Some(value) = traceparent {
            request = request.header("traceparent", value);
        }
        let response = request.send().await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        response.json::<VerifyResp>().await.map_err(|_| ())
    }

    pub async fn lease(
        &self,
        lease: &star_proto::TunnelLease,
        action: &str,
    ) -> Result<star_proto::TunnelLease, LeaseError> {
        let response = self
            .http
            .post(self.url("control/tunnels/lease"))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({"lease": lease, "action": action}))
            .send()
            .await
            .map_err(|_| LeaseError::Unavailable)?;
        if !response.status().is_success() {
            return Err(
                if response.status().is_client_error() && response.status().as_u16() != 429 {
                    LeaseError::Rejected
                } else {
                    LeaseError::Unavailable
                },
            );
        }
        let updated = response
            .json::<star_proto::TunnelLease>()
            .await
            .map_err(|_| LeaseError::Unavailable)?;
        if updated.tunnel_id != lease.tunnel_id
            || updated.generation != lease.generation
            || updated.session_id != lease.session_id
            || updated.authority_epoch != lease.authority_epoch
            || updated.node_id != lease.node_id
            || updated.ttl_secs > 60
        {
            return Err(LeaseError::Rejected);
        }
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_v1() {
        let c = ControlClient::new("http://ctl:9000/", "ent_x".into());
        assert_eq!(
            c.url("control/register"),
            "http://ctl:9000/v1/control/register"
        );
        assert_eq!(
            c.url("control/tunnels/verify"),
            "http://ctl:9000/v1/control/tunnels/verify"
        );
    }

    #[test]
    fn url_without_trailing_slash() {
        let c = ControlClient::new("http://ctl:9000", "tok".into());
        assert_eq!(
            c.url("control/heartbeat"),
            "http://ctl:9000/v1/control/heartbeat"
        );
    }

    /// After adopting `w_http::client()` the underlying client is still a bare
    /// `reqwest::Client` (0.12), so the typed wrapper builds the same request
    /// shape — method, URL and bearer header — as the previous hand-rolled
    /// `reqwest::Client::new()`. Guards behaviour-preservation of the swap.
    #[test]
    fn request_shape_preserved_after_w_http_adoption() {
        let c = ControlClient::new("http://ctl:9000", "ent_x".into());
        let req = c
            .http
            .post(c.url("control/register"))
            .bearer_auth(&c.token)
            .build()
            .expect("request builds");
        assert_eq!(req.method(), &reqwest::Method::POST);
        assert_eq!(req.url().as_str(), "http://ctl:9000/v1/control/register");
        assert_eq!(
            req.headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer ent_x"),
        );
    }
}
