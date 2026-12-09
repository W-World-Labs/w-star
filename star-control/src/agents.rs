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
    #[serde(default)]
    pub supports_leases: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    #[serde(default)]
    pub active_tunnels: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_rtt_p99_ms: Option<f32>,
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

/// Pending owner-initiated remote connect invite waiting for a machine host's next heartbeat.
#[derive(Debug, Clone, Serialize)]
pub struct PendingMachineConnect {
    pub session_id: String,
    pub session_token: String,
    pub stun_servers: Vec<String>,
    pub relay_ws_url: Option<String>,
    pub relay_quic_url: Option<String>,
    pub relay_kcp_url: Option<String>,
    #[serde(skip)]
    pub created_at: Instant,
}

/// Control plane state: registry of online agents + P2P signaling hub + machine wakeups.
pub struct ControlPlane {
    /// Single-writer lease transitions; SQLite still guards every identity update.
    pub(crate) lease_lock: tokio::sync::Mutex<()>,
    pub(crate) lease_epoch: String,
    pub(crate) lease_started: Instant,
    lease_wall_start: i64,
    agents: DashMap<String, AgentNode>,
    /// Optional debug bearer accepted on agent endpoints when set (legacy/offline).
    auth_token: Option<String>,
    /// Bounded in-memory P2P NAT rendezvous hub.
    pub p2p: crate::p2p::P2pSignalingHub,
    /// Pending connect invitations keyed by `machine_id` (60s TTL).
    pending_machine_connects: DashMap<String, PendingMachineConnect>,
}

impl ControlPlane {
    pub fn new(auth_token: Option<String>) -> Self {
        Self {
            lease_lock: tokio::sync::Mutex::new(()),
            lease_epoch: uuid::Uuid::new_v4().to_string(),
            lease_started: Instant::now(),
            lease_wall_start: crate::auth::now_secs_pub(),
            agents: DashMap::new(),
            auth_token,
            p2p: crate::p2p::P2pSignalingHub::new(),
            pending_machine_connects: DashMap::new(),
        }
    }

    /// Reserve the machine's pending invitation without replacing another owner request.
    pub fn queue_machine_connect(&self, machine_id: String, invite: PendingMachineConnect) -> bool {
        let now = Instant::now();
        self.pending_machine_connects
            .retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(60));
        match self.pending_machine_connects.entry(machine_id) {
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(invite);
                true
            }
            dashmap::mapref::entry::Entry::Occupied(_) => false,
        }
    }

    pub fn take_machine_connect(&self, machine_id: &str) -> Option<PendingMachineConnect> {
        let (_, invite) = self.pending_machine_connects.remove(machine_id)?;
        if Instant::now().duration_since(invite.created_at) < Duration::from_secs(60) {
            Some(invite)
        } else {
            None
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

    /// Refresh liveness and load telemetry for an already-registered agent.
    pub fn heartbeat(&self, agent_id: &str) -> bool {
        self.heartbeat_with_load(agent_id, None, None)
    }

    pub fn heartbeat_with_load(
        &self,
        agent_id: &str,
        active_tunnels: Option<u32>,
        avg_rtt_p99_ms: Option<f32>,
    ) -> bool {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.last_heartbeat = Some(Instant::now());
            if let Some(count) = active_tunnels {
                entry.active_tunnels = count;
            }
            if let Some(p99) = avg_rtt_p99_ms {
                entry.avg_rtt_p99_ms = Some(p99);
            }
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

    /// Select the healthiest online agent using a latency/capability/load score
    /// instead of arbitrary DashMap iteration order.
    ///
    /// When `preferred_region` is provided and matches one or more online agents
    /// (by `region` or `agent_id`), selection is scoped to that pool first.
    pub fn select_best_agent(&self, preferred_region: Option<&str>) -> Option<AgentNode> {
        let online = self.list_online_agents();
        if online.is_empty() {
            return None;
        }
        let pool: Vec<AgentNode> = match preferred_region.filter(|r| !r.is_empty() && *r != "auto")
        {
            Some(pref) => {
                let matched: Vec<AgentNode> = online
                    .iter()
                    .filter(|a| a.region.eq_ignore_ascii_case(pref) || a.agent_id == pref)
                    .cloned()
                    .collect();
                if matched.is_empty() { online } else { matched }
            }
            None => online,
        };
        let now = Instant::now();
        pool.into_iter().min_by(|a, b| {
            agent_selection_score(a, now)
                .total_cmp(&agent_selection_score(b, now))
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        })
    }

    /// Optional legacy/offline debug bearer check (only when `auth_token` is set).
    pub fn debug_token_ok(&self, headers: &HeaderMap) -> bool {
        match &self.auth_token {
            Some(t) => bearer(headers).as_deref() == Some(t.as_str()),
            None => false,
        }
    }
}

/// Compute a lower-is-better scheduling score for an online agent.
/// Prefers QUIC/KCP-capable nodes, lower active tunnel load, lower reported P99 RTT,
/// and fresher heartbeats.
fn agent_selection_score(agent: &AgentNode, now: Instant) -> f32 {
    let transport_penalty = if agent.quic_url.is_some() {
        0.0
    } else if agent.kcp_url.is_some() {
        15.0
    } else {
        35.0
    };
    let load_penalty = agent.active_tunnels as f32 * 2.0;
    let rtt_penalty = agent.avg_rtt_p99_ms.unwrap_or(50.0);
    let staleness_penalty = agent
        .last_heartbeat
        .map(|t| now.duration_since(t).as_secs_f32() * 0.5)
        .unwrap_or(30.0);
    transport_penalty + load_penalty + rtt_penalty + staleness_penalty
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
    #[serde(default)]
    pub supports_leases: bool,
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
    #[serde(default)]
    pub stun_url: Option<String>,
    #[serde(default)]
    pub isp: Option<String>,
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
        supports_leases: body.supports_leases,
        agent_id: body.agent_id.clone(),
        region: body.region.clone(),
        l2_domain: body.l2_domain.clone(),
        ws_url: body.ws_url,
        tcp_url: body.tcp_url,
        quic_url: body.quic_url,
        kcp_url: body.kcp_url,
        stun_url: body.stun_url,
        isp: body.isp,
        active_tunnels: 0,
        avg_rtt_p99_ms: None,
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
    #[serde(default)]
    pub active_tunnels: Option<u32>,
    #[serde(default)]
    pub avg_rtt_p99_ms: Option<f32>,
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
    let active_tunnels = body
        .active_tunnels
        .or(Some(body.active_subdomains.len() as u32));
    st.cp
        .heartbeat_with_load(&body.agent_id, active_tunnels, body.avg_rtt_p99_ms);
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
    pub agent_id: Option<String>,
    pub auth_token: String,
    pub subdomain: String,
    pub session_id: Option<String>,
    pub protocol: Option<String>,
}

/// POST /v1/control/tunnels/verify — agent verifies a client tunnel token.
pub async fn handle_verify(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<VerifyRequest>,
) -> impl IntoResponse {
    let now = crate::auth::now_secs_pub();
    let resolved = st.db.find_tunnel_by_token(&body.auth_token).await;
    let resolved = match resolved {
        Ok(None) if body.agent_id.is_some() => {
            let id = body.agent_id.as_deref().unwrap();
            if !agent_token_ok(&st, id, &headers).await {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            match crate::ownership::resolve_token(&st, &body.auth_token, Some(id)).await {
                Ok(t) => Ok(Some(t)),
                Err((status, body))
                    if status == StatusCode::SERVICE_UNAVAILABLE
                        || status == StatusCode::CONFLICT =>
                {
                    return (status, body).into_response();
                }
                Err(_) => return Json(serde_json::json!({"ok":false})).into_response(),
            }
        }
        other => other,
    };
    match resolved {
        Ok(Some(t)) if t.subdomain == body.subdomain => {
            // A tunnel credential does not authorize another Agent to host it.
            // Use the durable binding, just as heartbeat and audit ingestion do.
            if !agent_token_ok(&st, &t.node_id, &headers).await {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"ok": false, "error": "unauthorized"})),
                )
                    .into_response();
            }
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
            if let Err((status, body)) = crate::ownership::renewal_allowed(&st, &t).await {
                if status == StatusCode::FORBIDDEN {
                    return Json(serde_json::json!({"ok":false})).into_response();
                }
                return (status, body).into_response();
            }
            let lease = if let Some(session_id) = body.session_id {
                if body.protocol.as_deref() != Some(t.protocol.as_str())
                    || uuid::Uuid::parse_str(&session_id).is_err()
                {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"ok": false})),
                    )
                        .into_response();
                }
                match acquire_lease(&st, &t, &session_id).await {
                    Ok(Some(lease)) => Some(lease),
                    Ok(None) => {
                        return (
                            StatusCode::CONFLICT,
                            Json(serde_json::json!({"ok": false, "error": "lease_conflict"})),
                        )
                            .into_response();
                    }
                    Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            } else {
                // Once a tunnel uses leases, an old Agent cannot bypass fencing.
                let managed = sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM tunnel_sessions WHERE tunnel_id = ?",
                )
                .bind(t.id)
                .fetch_one(&st.db.pool)
                .await;
                if !matches!(managed, Ok(0)) {
                    return (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({"ok": false, "error": "lease_required"})),
                    )
                        .into_response();
                }
                None
            };
            let wid_sub = st.db.tunnel_owner_wid_sub(t.id).await.ok().flatten();
            Json(serde_json::json!({
                "ok": true,
                "wid_sub": wid_sub,
                "subdomain": t.subdomain,
                "tunnel_id": t.id,
                "review_status": t.review_status,
                "lease": lease,
            }))
            .into_response()
        }
        _ => Json(serde_json::json!({ "ok": false })).into_response(),
    }
}

const LEASE_TTL_SECS: u64 = 60;

#[derive(sqlx::FromRow)]
struct LeaseRow {
    tunnel_id: i64,
    generation: i64,
    session_id: String,
    authority_epoch: String,
    node_id: String,
    expires_at: i64,
    state: String,
}

impl LeaseRow {
    fn identity(&self, now: i64) -> star_proto::TunnelLease {
        star_proto::TunnelLease {
            tunnel_id: self.tunnel_id,
            generation: self.generation,
            session_id: self.session_id.clone(),
            authority_epoch: self.authority_epoch.clone(),
            node_id: self.node_id.clone(),
            ttl_secs: self.expires_at.saturating_sub(now).max(0) as u64,
        }
    }
}

impl ControlPlane {
    // Persistent timestamps advance from a monotonic clock within this process.
    pub(crate) fn lease_now(&self) -> i64 {
        self.lease_wall_start
            .saturating_add(self.lease_started.elapsed().as_secs() as i64)
    }
}

async fn acquire_lease(
    st: &WebState,
    tunnel: &crate::db::Tunnel,
    session_id: &str,
) -> Result<Option<star_proto::TunnelLease>, sqlx::Error> {
    let _guard = st.cp.lease_lock.lock().await;
    let now = st.cp.lease_now();
    let mut tx = st.db.pool.begin().await?;
    let latest = sqlx::query_as::<_, LeaseRow>(
        "SELECT * FROM tunnel_sessions WHERE tunnel_id = ? ORDER BY generation DESC LIMIT 1",
    )
    .bind(tunnel.id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(previous) = &latest {
        if previous.session_id == session_id {
            return Ok((previous.authority_epoch == st.cp.lease_epoch
                && previous.node_id == tunnel.node_id
                && previous.state != "released"
                && previous.expires_at > now)
                .then(|| previous.identity(now)));
        }
        // A process restart never trusts wall-clock expiry of an earlier epoch.
        if previous.authority_epoch != st.cp.lease_epoch
            && st.cp.lease_started.elapsed().as_secs() < LEASE_TTL_SECS
        {
            return Ok(None);
        }
    }
    // A newer pending session may have failed before fencing an older local
    // connection. Cross-node admission must account for EVERY outstanding grant,
    // not merely the most recently created/released row.
    let other_grants: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tunnel_sessions WHERE tunnel_id = ? AND authority_epoch = ?
         AND node_id != ? AND state != 'released' AND expires_at > ?",
    )
    .bind(tunnel.id)
    .bind(&st.cp.lease_epoch)
    .bind(&tunnel.node_id)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if other_grants != 0 {
        return Ok(None);
    }
    let generation = latest
        .as_ref()
        .map_or(Some(1), |row| row.generation.checked_add(1));
    let Some(generation) = generation else {
        return Ok(None);
    };
    let expires = (now + LEASE_TTL_SECS as i64).min(tunnel.expires_at.unwrap_or(i64::MAX));
    let inserted = sqlx::query(
        "INSERT INTO tunnel_sessions (tunnel_id, generation, session_id, authority_epoch, node_id, expires_at, state, credential_hash)
         SELECT id, ?, ?, ?, node_id, ?, 'pending', ? FROM tunnels
         WHERE id = ? AND node_id = ? AND auth_token = ?
           AND review_status IN ('approved', 'unreviewed', 'manual_review', 'active')
           AND (is_temporary = 0 OR expires_at > ?)
         ON CONFLICT DO NOTHING",
    ).bind(generation).bind(session_id).bind(&st.cp.lease_epoch).bind(expires).bind(sha256_hex(tunnel.auth_token.as_deref().unwrap_or("")))
        .bind(tunnel.id).bind(&tunnel.node_id).bind(&tunnel.auth_token).bind(now)
        .execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok((inserted == 1).then(|| star_proto::TunnelLease {
        tunnel_id: tunnel.id,
        generation,
        session_id: session_id.to_owned(),
        authority_epoch: st.cp.lease_epoch.clone(),
        node_id: tunnel.node_id.clone(),
        ttl_secs: expires.saturating_sub(now).max(0) as u64,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseAction {
    Ready,
    Renew,
    Release,
}

#[derive(Deserialize)]
pub struct LeaseRequest {
    pub lease: star_proto::TunnelLease,
    pub action: LeaseAction,
}

/// Conditional lifecycle update. Stale cleanup cannot touch a replacement session.
pub async fn handle_lease(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<LeaseRequest>,
) -> axum::response::Response {
    let lease = &body.lease;
    if !agent_token_ok(&st, &lease.node_id, &headers).await {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let release = matches!(body.action, LeaseAction::Release);
    let mut credential = String::new();
    if !release {
        let tunnel = match st.db.find_tunnel_by_id(lease.tunnel_id).await {
            Ok(Some(t)) => t,
            _ => return StatusCode::CONFLICT.into_response(),
        };
        if let Err(error) = crate::ownership::renewal_allowed(&st, &tunnel).await {
            return error.into_response();
        }
        credential = tunnel.auth_token.unwrap_or_default();
    }
    let _guard = st.cp.lease_lock.lock().await;
    if lease.authority_epoch != st.cp.lease_epoch {
        return StatusCode::CONFLICT.into_response();
    }
    let now = st.cp.lease_now();
    let state = if release { "released" } else { "ready" };
    let result = sqlx::query_as::<_, LeaseRow>(
        "UPDATE tunnel_sessions SET state = ?, expires_at = CASE WHEN ? THEN ? ELSE MIN(?,
           COALESCE((SELECT expires_at FROM tunnels WHERE id = tunnel_sessions.tunnel_id), ?)) END
         WHERE tunnel_id = ? AND generation = ? AND session_id = ? AND authority_epoch = ? AND node_id = ?
           AND generation = (SELECT MAX(generation) FROM tunnel_sessions WHERE tunnel_id = ?)
           AND state != 'released' AND expires_at > ?
           AND (? OR state = 'ready' OR ?)
           AND (? OR credential_hash = ?)
           AND (? OR EXISTS (SELECT 1 FROM tunnels WHERE id = tunnel_sessions.tunnel_id
              AND node_id = tunnel_sessions.node_id AND review_status IN ('approved','unreviewed','manual_review','active')
              AND auth_token = ?
              AND (is_temporary = 0 OR expires_at > ?)))
         RETURNING *",
    ).bind(state).bind(release).bind(now).bind(now + LEASE_TTL_SECS as i64).bind(now + LEASE_TTL_SECS as i64)
        .bind(lease.tunnel_id).bind(lease.generation).bind(&lease.session_id).bind(&lease.authority_epoch).bind(&lease.node_id)
        .bind(lease.tunnel_id).bind(now).bind(release).bind(matches!(body.action, LeaseAction::Ready))
        .bind(release).bind(sha256_hex(&credential)).bind(release).bind(&credential).bind(now)
        .fetch_optional(&st.db.pool).await;
    match result {
        Ok(Some(row)) => Json(row.identity(now)).into_response(),
        Ok(None) => StatusCode::CONFLICT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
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
                "stun_url": a.stun_url,
                "isp": a.isp,
                "active_tunnels": a.active_tunnels,
                "avg_rtt_p99_ms": a.avg_rtt_p99_ms,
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

    #[test]
    fn select_best_agent_prefers_quic_low_load_and_low_p99() {
        let cp = ControlPlane::new(None);
        cp.register_agent(AgentNode {
            supports_leases: true,
            agent_id: "ws-heavy".into(),
            region: "cn-east".into(),
            l2_domain: "a.example".into(),
            ws_url: "wss://a.example".into(),
            tcp_url: None,
            quic_url: None,
            kcp_url: None,
            stun_url: None,
            isp: Some("ct".into()),
            active_tunnels: 50,
            avg_rtt_p99_ms: Some(120.0),
            last_heartbeat: None,
        });
        cp.register_agent(AgentNode {
            supports_leases: true,
            agent_id: "quic-fast".into(),
            region: "cn-east".into(),
            l2_domain: "b.example".into(),
            ws_url: "wss://b.example".into(),
            tcp_url: None,
            quic_url: Some("quic://b.example:8844".into()),
            kcp_url: None,
            stun_url: None,
            isp: Some("bgp".into()),
            active_tunnels: 5,
            avg_rtt_p99_ms: Some(18.0),
            last_heartbeat: None,
        });
        cp.register_agent(AgentNode {
            supports_leases: true,
            agent_id: "us-west-1".into(),
            region: "us-west".into(),
            l2_domain: "c.example".into(),
            ws_url: "wss://c.example".into(),
            tcp_url: None,
            quic_url: Some("quic://c.example:8844".into()),
            kcp_url: None,
            stun_url: None,
            isp: None,
            active_tunnels: 1,
            avg_rtt_p99_ms: Some(15.0),
            last_heartbeat: None,
        });

        let best = cp.select_best_agent(Some("cn-east")).unwrap();
        assert_eq!(best.agent_id, "quic-fast");

        let global_best = cp.select_best_agent(None).unwrap();
        assert_eq!(global_best.agent_id, "us-west-1");
    }
}
