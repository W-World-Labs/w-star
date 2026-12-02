//! Agent (= data-plane node) registry + control endpoints.
//!
//! Agents enroll (admin-gated), register/heartbeat with an enrollment-token
//! bearer, and call back on client connect to verify tunnel tokens. The
//! in-memory `ControlPlane` tracks online agents; the `agents` DB table is the
//! durable record (enrollment-token hash, name, region, l2_domain).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::WebState;

/// An online agent as tracked in memory by the control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentNode {
    pub agent_id: String,
    pub region: String,
    pub l2_domain: String,
    pub ws_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_url: Option<String>,
    #[serde(skip)]
    pub last_heartbeat: Option<Instant>,
}

/// SHA-256 hex digest of `s` (enrollment-token hashing).
///
/// Delegates to the shared `w-crypto` crate. This is byte-identical to the
/// previous hand-rolled `Sha256::digest` + lowercase `{:02x}` loop, so
/// already-enrolled token hashes continue to match (see `sha256_hex_is_stable`).
pub fn sha256_hex(s: &str) -> String {
    w_crypto::sha256_hex_str(s)
}

/// Control plane state: registry of online agents.
pub struct ControlPlane {
    agents: DashMap<String, AgentNode>,
    /// Optional debug bearer accepted on agent endpoints when set (legacy/offline).
    auth_token: Option<String>,
}

impl ControlPlane {
    pub fn new(auth_token: Option<String>) -> Self {
        Self {
            agents: DashMap::new(),
            auth_token,
        }
    }

    pub fn register_agent(&self, mut agent: AgentNode) {
        agent.last_heartbeat = Some(Instant::now());
        tracing::info!(
            "Agent registered: {} ({}) at {}",
            agent.agent_id,
            agent.region,
            agent.ws_url
        );
        self.agents.insert(agent.agent_id.clone(), agent);
    }

    /// Refresh liveness for an already-registered agent.
    pub fn heartbeat(&self, agent_id: &str) -> bool {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.last_heartbeat = Some(Instant::now());
            true
        } else {
            false
        }
    }

    pub fn list_online_agents(&self) -> Vec<AgentNode> {
        let timeout = Duration::from_secs(60);
        let now = Instant::now();
        self.agents
            .iter()
            .filter(|entry| {
                entry
                    .last_heartbeat
                    .map(|t| now.duration_since(t) < timeout)
                    .unwrap_or(false)
            })
            .map(|entry| entry.value().clone())
            .collect()
    }

    pub fn expire_stale(&self) -> Vec<String> {
        let timeout = Duration::from_secs(60);
        let now = Instant::now();
        let mut expired = Vec::new();
        self.agents.retain(|agent_id, agent| {
            let alive = agent
                .last_heartbeat
                .map(|t| now.duration_since(t) < timeout)
                .unwrap_or(false);
            if !alive {
                expired.push(agent_id.clone());
            }
            alive
        });
        expired
    }

    /// Find an online agent by id (used when minting tunnels for ws_url lookup).
    pub fn find_agent(&self, agent_id: &str) -> Option<AgentNode> {
        self.list_online_agents()
            .into_iter()
            .find(|a| a.agent_id == agent_id)
    }

    /// Optional legacy/offline debug bearer check (only when `auth_token` is set).
    pub fn debug_token_ok(&self, headers: &HeaderMap) -> bool {
        match &self.auth_token {
            Some(t) => bearer(headers).as_deref() == Some(t.as_str()),
            None => false,
        }
    }
}

/// Extract a `Bearer <token>` value from request headers.
fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

// ---------------------------------------------------------------------------
// Agent management (W-ID admin session): POST /v1/agents/enroll, GET /v1/agents
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EnrollRequest {
    pub name: String,
    pub region: String,
    pub l2_domain: String,
}

/// POST /v1/agents/enroll — admin-only; generates a one-time enrollment token.
pub async fn handle_enroll(
    State(st): State<WebState>,
    jar: axum_extra::extract::cookie::CookieJar,
    Json(body): Json<EnrollRequest>,
) -> impl IntoResponse {
    // Admin gate: valid session whose user is super-admin.
    let claims = match crate::auth::current_claims(&st, &jar) {
        Some(c) => c,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "unauthorized"})),
            )
                .into_response();
        }
    };
    let uid: i64 = claims.sub.parse().unwrap_or(-1);
    let is_admin = sqlx::query_as::<_, (bool,)>("SELECT is_super_admin FROM users WHERE id = ?1")
        .bind(uid)
        .fetch_optional(&st.db.pool)
        .await
        .ok()
        .flatten()
        .map(|r| r.0)
        .unwrap_or(false);
    if !is_admin {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "admin only"})),
        )
            .into_response();
    }

    let agent_id = format!("agent-{}", uuid::Uuid::new_v4().simple());
    let enrollment_token = format!("ent_{}", uuid::Uuid::new_v4().simple());
    let token_hash = sha256_hex(&enrollment_token);
    let now = crate::auth::now_secs_pub();
    if st
        .db
        .insert_agent(
            &agent_id,
            &body.name,
            &body.region,
            &body.l2_domain,
            &token_hash,
            now,
        )
        .await
        .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "db error"})),
        )
            .into_response();
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "agent_id": agent_id,
            "enrollment_token": enrollment_token,
        })),
    )
        .into_response()
}

/// GET /v1/agents — user-auth list of all agents + online status.
pub async fn handle_list_agents(
    State(st): State<WebState>,
    jar: axum_extra::extract::cookie::CookieJar,
    headers: HeaderMap,
) -> impl IntoResponse {
    match crate::auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "unauthorized"})),
            )
                .into_response();
        }
        Err(status) => return status.into_response(),
    }
    let agents = match st.db.list_agents().await {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db error"})),
            )
                .into_response();
        }
    };
    let now = Instant::now();
    let online: std::collections::HashMap<String, Option<Instant>> = st
        .cp
        .list_online_agents()
        .into_iter()
        .map(|a| (a.agent_id, a.last_heartbeat))
        .collect();
    let total = agents.len();
    let rows: Vec<serde_json::Value> = agents
        .iter()
        .map(|a| {
            let (status, last_seen_secs_ago) = match online.get(&a.id) {
                Some(hb) => ("online", hb.map(|t| now.duration_since(t).as_secs() as i64)),
                None => ("offline", None),
            };
            serde_json::json!({
                "id": a.id,
                "name": a.name,
                "region": a.region,
                "l2_domain": a.l2_domain,
                "status": status,
                "last_seen_secs_ago": last_seen_secs_ago,
            })
        })
        .collect();
    Json(serde_json::json!({ "agents": rows, "total": total })).into_response()
}

// ---------------------------------------------------------------------------
// Agent control (enrollment-token bearer): register / heartbeat / verify
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RegisterAgentRequest {
    pub agent_id: String,
    pub region: String,
    pub l2_domain: String,
    pub ws_url: String,
    #[serde(default)]
    pub tcp_url: Option<String>,
    #[serde(default)]
    pub quic_url: Option<String>,
    #[serde(default)]
    pub kcp_url: Option<String>,
}

/// Public alias for the agent enrollment-token bearer check (used by other
/// agent-bearer endpoints such as audit ingest).
pub async fn check_auth_pub(st: &WebState, agent_id: &str, headers: &HeaderMap) -> bool {
    agent_token_ok(st, agent_id, headers).await
}

/// Validate the enrollment-token bearer for `agent_id` against the stored hash.
async fn agent_token_ok(st: &WebState, agent_id: &str, headers: &HeaderMap) -> bool {
    let token = match bearer(headers) {
        Some(t) => t,
        None => return false,
    };
    if st.cp.debug_token_ok(headers) {
        return true;
    }
    match st.db.find_agent_hash(agent_id).await {
        Ok(Some(stored)) => sha256_hex(&token) == stored,
        _ => false,
    }
}

/// POST /v1/control/register — agent registers (enrollment-token bearer).
pub async fn handle_register_agent(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<RegisterAgentRequest>,
) -> impl IntoResponse {
    if !agent_token_ok(&st, &body.agent_id, &headers).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    st.cp.register_agent(AgentNode {
        agent_id: body.agent_id.clone(),
        region: body.region.clone(),
        l2_domain: body.l2_domain.clone(),
        ws_url: body.ws_url,
        tcp_url: body.tcp_url,
        quic_url: body.quic_url,
        kcp_url: body.kcp_url,
        last_heartbeat: None,
    });
    let now = crate::auth::now_secs_pub();
    let _ = st
        .db
        .set_agent_status(&body.agent_id, &body.region, &body.l2_domain, "online", now)
        .await;
    Json(serde_json::json!({"status": "registered"})).into_response()
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub agent_id: String,
    #[serde(default)]
    pub active_subdomains: Vec<String>,
    #[serde(default)]
    pub active_tunnel_ids: Vec<i64>,
}

/// POST /v1/control/heartbeat — agent liveness + active-tunnel report.
pub async fn handle_heartbeat_agent(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatRequest>,
) -> impl IntoResponse {
    if !agent_token_ok(&st, &body.agent_id, &headers).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    st.cp.heartbeat(&body.agent_id);
    let now = crate::auth::now_secs_pub();
    let _ = st
        .db
        .touch_tunnels_last_seen(&body.agent_id, &body.active_subdomains, now)
        .await;
    let revoked_tunnel_ids = st
        .db
        .revoked_tunnel_ids_for_node(&body.agent_id)
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "status": "ok",
        "revoked_tunnel_ids": revoked_tunnel_ids,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub auth_token: String,
    pub subdomain: String,
}

/// POST /v1/control/tunnels/verify — agent verifies a client tunnel token.
pub async fn handle_verify(
    State(st): State<WebState>,
    Json(body): Json<VerifyRequest>,
) -> impl IntoResponse {
    let now = crate::auth::now_secs_pub();
    match st.db.find_tunnel_by_token(&body.auth_token).await {
        Ok(Some(t)) if t.subdomain == body.subdomain => {
            // Guest temporary tunnels must not admit clients after expiry.
            if t.is_expired(now) {
                let _ = st.db.delete_expired_temp_tunnels(now).await;
                return Json(serde_json::json!({ "ok": false, "error": "expired" }))
                    .into_response();
            }
            if !t.access_allowed() {
                return Json(serde_json::json!({
                    "ok": false,
                    "error": t.review_status,
                }))
                .into_response();
            }
            let wid_sub = st.db.tunnel_owner_wid_sub(t.id).await.ok().flatten();
            Json(serde_json::json!({
                "ok": true,
                "wid_sub": wid_sub,
                "subdomain": t.subdomain,
                "tunnel_id": t.id,
                "review_status": t.review_status,
            }))
            .into_response()
        }
        _ => Json(serde_json::json!({ "ok": false })).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Audit ingest (enrollment-token bearer): POST /v1/control/audit
// ---------------------------------------------------------------------------

/// One audit event as sent by the agent. `path` is already truncated (<=256B)
/// and query-secret-redacted by the agent; bodies are never captured.
#[derive(Debug, Deserialize)]
pub struct AuditEventIn {
    pub ts: i64,
    pub subdomain: String,
    #[serde(default)]
    pub wid_sub: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: i64,
    pub req_bytes: i64,
    pub resp_bytes: i64,
    pub latency_ms: i64,
    #[serde(default)]
    pub caller_ip: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditIngestRequest {
    pub agent_id: String,
    #[serde(default)]
    pub events: Vec<AuditEventIn>,
}

/// POST /v1/control/audit — agent ships request-audit events (enrollment-token
/// bearer). Control resolves the owning user by subdomain and HMACs each
/// visitor `wid_sub` before persisting; raw subjects and bodies are never stored.
pub async fn handle_audit_ingest(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<AuditIngestRequest>,
) -> impl IntoResponse {
    if !check_auth_pub(&st, &body.agent_id, &headers).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response();
    }

    let secret = &st.config.web.jwt_secret;
    let mut rows = Vec::with_capacity(body.events.len());
    for ev in &body.events {
        // Security: resolve owner only for (subdomain, node_id) pairs that are
        // genuinely registered on THIS agent. Any event claiming a subdomain that
        // does not belong to the submitting agent is silently skipped — this
        // closes the cross-agent attribution-forgery gap where a rogue agent could
        // POST events for a victim's subdomain and have them attributed to the
        // victim's owner.
        let owner_user_id = match st
            .db
            .owner_for_subdomain_on_node(&ev.subdomain, &body.agent_id)
            .await
            .ok()
            .flatten()
        {
            Some(uid) => uid,
            None => continue, // not owned by this agent — skip
        };
        let wid_sub_hash = ev
            .wid_sub
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| crate::db::hmac_wid_sub(s, secret));
        rows.push(crate::db::AuditInsert {
            ts: ev.ts,
            agent_id: body.agent_id.clone(),
            subdomain: ev.subdomain.clone(),
            owner_user_id: Some(owner_user_id),
            wid_sub_hash,
            method: ev.method.clone(),
            host: ev.host.clone(),
            path: ev.path.clone(),
            status: ev.status,
            req_bytes: ev.req_bytes,
            resp_bytes: ev.resp_bytes,
            latency_ms: ev.latency_ms,
            caller_ip: ev.caller_ip.clone(),
        });
    }

    match st.db.insert_audit_events(&rows).await {
        Ok(n) => Json(serde_json::json!({ "accepted": n })).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "db error"})),
        )
            .into_response(),
    }
}

/// GET /v1/regions — public list of online agents.
pub async fn handle_list_regions(State(st): State<WebState>) -> impl IntoResponse {
    let agents = st.cp.list_online_agents();
    let regions: Vec<serde_json::Value> = agents
        .iter()
        .map(|a| {
            serde_json::json!({
                "id": a.region,
                "agent_id": a.agent_id,
                "l2_domain": a.l2_domain,
                "ws_url": a.ws_url,
                "tcp_url": a.tcp_url,
                "quic_url": a.quic_url,
                "kcp_url": a.kcp_url,
                "status": "online",
            })
        })
        .collect();
    Json(serde_json::json!({ "regions": regions })).into_response()
}

/// Background: expire stale agents.
pub async fn run_control_plane_expiry(cp: Arc<ControlPlane>, telemetry: star_telemetry::Telemetry) {
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let operation = telemetry.operation("control.agent_expiry", None);
        let expired = cp.expire_stale();
        for _ in &expired {
            tracing::warn!("Agent expired (no heartbeat)");
        }
        operation.finish("ok", serde_json::json!({"expired_count": expired.len()}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_is_stable() {
        // Known SHA-256("abc"). This is the golden regression vector that proves
        // the w-crypto-backed `sha256_hex` is byte-identical to the previous
        // hand-rolled `Sha256::digest` + lowercase `{:02x}` implementation, so
        // enrollment-token hashes stored before this migration still match.
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Enrollment-token-shaped input (the real call site hashes `ent_*`).
        assert_eq!(
            sha256_hex("ent_sample"),
            "c3753eee6629e4eee561962a44d80cfed867e1620d96b44e582bbc0b36eb8bdf"
        );
    }
}
