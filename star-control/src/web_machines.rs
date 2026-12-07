//! Owner-scoped remote machine management (`/v1/machines*`) integrated with W-ID login.
//!
//! - Authenticated users (`auth::resolve_user`: session cookie or W-ID Bearer) manage ONLY
//!   their own machines: list, register/bind, rename, revoke/delete, and trigger one-click
//!   remote connect (which mints a 60s P2P rendezvous session and queues a wake invite).
//! - Registered host daemons (`star-remote host`) authenticate with a per-machine bearer
//!   token (`mach_tok_...`, stored only as SHA-256) to report hardware capabilities / liveness
//!   and pick up pending owner connect requests — never requiring the user's W-ID token on the host.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};

use crate::agents::PendingMachineConnect;
use crate::p2p::PeerCandidate;
use crate::{WebState, auth};

const MAX_MACHINES_PER_USER: i64 = 32;
const MACHINE_ONLINE_TTL_SECS: i64 = 45;

#[derive(Debug, Serialize)]
struct MachineView {
    id: String,
    name: String,
    os: Option<String>,
    arch: Option<String>,
    hostname: Option<String>,
    hw_encoder: Option<String>,
    agent_id: Option<String>,
    status: &'static str,
    last_seen: Option<i64>,
    last_rtt_p99_ms: Option<f64>,
    created_at: i64,
}

fn to_machine_view(m: crate::db::Machine, now: i64) -> MachineView {
    let online = m
        .last_seen
        .is_some_and(|ts| now.saturating_sub(ts) <= MACHINE_ONLINE_TTL_SECS);
    MachineView {
        id: m.id,
        name: m.name,
        os: m.os,
        arch: m.arch,
        hostname: m.hostname,
        hw_encoder: m.hw_encoder,
        agent_id: m.agent_id,
        status: if online { "online" } else { "offline" },
        last_seen: m.last_seen,
        last_rtt_p99_ms: m.last_rtt_p99_ms,
        created_at: m.created_at,
    }
}

/// GET /v1/machines — list all machines owned by the logged-in user.
pub async fn list(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };
    let now = auth::now_secs_pub();
    match st.db.list_machines_by_owner(uid).await {
        Ok(rows) => {
            let machines: Vec<MachineView> =
                rows.into_iter().map(|m| to_machine_view(m, now)).collect();
            let total = machines.len();
            Json(serde_json::json!({ "machines": machines, "total": total })).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateMachineRequest {
    pub name: String,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub hw_encoder: Option<String>,
}

/// POST /v1/machines — register/bind a new machine under the logged-in user's account.
/// Returns a one-time plaintext `machine_token` for configuring the host daemon.
pub async fn create(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<CreateMachineRequest>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };

    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "machine name must be 1..=64 characters"})),
        )
            .into_response();
    }

    let machine_id = format!("mach_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let machine_token = format!("mach_tok_{}", uuid::Uuid::new_v4().simple());
    let token_hash = crate::agents::sha256_hex(&machine_token);
    let now = auth::now_secs_pub();

    match st
        .db
        .insert_machine(
            &machine_id,
            uid,
            name,
            body.os.as_deref(),
            body.arch.as_deref(),
            body.hostname.as_deref(),
            body.hw_encoder.as_deref(),
            &token_hash,
            now,
            MAX_MACHINES_PER_USER,
        )
        .await
    {
        Ok(Some(machine)) => {
            let view = to_machine_view(machine, now);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "machine": view,
                    "machine_token": machine_token,
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "machine quota exceeded",
                "limit": MAX_MACHINES_PER_USER,
                "current": MAX_MACHINES_PER_USER,
            })),
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct RenameMachineRequest {
    pub name: String,
}

/// PATCH /v1/machines/{id} — rename a machine owned by the logged-in user.
pub async fn rename(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<RenameMachineRequest>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "machine name must be 1..=64 characters"})),
        )
            .into_response();
    }
    let now = auth::now_secs_pub();
    match st.db.rename_machine(&id, uid, name).await {
        Ok(Some(m)) => {
            Json(serde_json::json!({ "machine": to_machine_view(m, now) })).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "machine not found"})),
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}

/// DELETE /v1/machines/{id} — unbind & revoke a machine owned by the logged-in user.
pub async fn delete(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };
    match st.db.delete_machine(&id, uid).await {
        Ok(true) => {
            let _ = st.cp.take_machine_connect(&id);
            Json(serde_json::json!({ "ok": true, "deleted": id })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "machine not found"})),
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ConnectMachineRequest {
    #[serde(default)]
    pub candidates: Vec<PeerCandidate>,
    #[serde(default)]
    pub region: Option<String>,
}

/// POST /v1/machines/{id}/connect — owner initiates a remote desktop session to
/// one of their own machines, creating a 60s P2P rendezvous session and queuing
/// a wake invite for the host's next heartbeat.
pub async fn connect_machine(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<ConnectMachineRequest>>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    if let Err(error) = crate::p2p::validate_candidates(&req.candidates) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
            .into_response();
    }

    let machine = match st.db.find_machine_by_owner(&id, uid).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "machine not found"})),
            )
                .into_response();
        }
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    };

    // The remote machine is the host/initiator. The owner's viewer supplies
    // responder candidates now, or later through `star p2p join`.
    let responder_candidates = (!req.candidates.is_empty()).then_some(req.candidates);
    let (session_id, session_token) =
        match st.cp.p2p.create_session(Vec::new(), responder_candidates) {
            Ok(pair) => pair,
            Err(()) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({"error": "p2p signaling capacity reached"})),
                )
                    .into_response();
            }
        };

    let stun_servers: Vec<String> = st
        .cp
        .list_online_agents()
        .into_iter()
        .filter_map(|a| a.stun_url)
        .collect();
    let best_agent = st
        .cp
        .select_best_agent(req.region.as_deref().or(machine.agent_id.as_deref()));

    let invite = PendingMachineConnect {
        session_id: session_id.clone(),
        session_token: session_token.clone(),
        stun_servers: stun_servers.clone(),
        relay_ws_url: best_agent.as_ref().map(|a| a.ws_url.clone()),
        relay_quic_url: best_agent.as_ref().and_then(|a| a.quic_url.clone()),
        relay_kcp_url: best_agent.as_ref().and_then(|a| a.kcp_url.clone()),
        created_at: std::time::Instant::now(),
    };
    if !st.cp.queue_machine_connect(machine.id.clone(), invite) {
        st.cp.p2p.remove_session(&session_id);
        return (
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({"error": "machine already has a pending connection invitation"}),
            ),
        )
            .into_response();
    }

    let now = auth::now_secs_pub();
    let relay_json = best_agent.map(|a| {
        serde_json::json!({
            "agent_id": a.agent_id,
            "region": a.region,
            "ws_url": a.ws_url,
            "quic_url": a.quic_url,
            "kcp_url": a.kcp_url,
        })
    });

    Json(serde_json::json!({
        "session_id": session_id,
        "session_token": session_token,
        "expires_in_secs": 60,
        "machine": to_machine_view(machine, now),
        "stun_servers": stun_servers,
        "relay": relay_json,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct MachineHeartbeatRequest {
    /// Older hosts omit this field and continue accepting one pending invitation.
    #[serde(default)]
    pub accept_connections: Option<bool>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub hw_encoder: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub rtt_p99_ms: Option<f64>,
    #[serde(default)]
    pub candidates: Option<Vec<PeerCandidate>>,
}

/// POST /v1/machines/heartbeat — host daemon liveness + hardware capability report
/// authenticated with the per-machine bearer token (`Authorization: Bearer mach_tok_...`).
/// Returns any pending owner-initiated remote connect invitation.
pub async fn machine_heartbeat(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<MachineHeartbeatRequest>,
) -> Response {
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "missing machine bearer token"})),
        )
            .into_response();
    };

    let hash = crate::agents::sha256_hex(token);
    let machine = match st.db.find_machine_by_token_hash(&hash).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "invalid or revoked machine token"})),
            )
                .into_response();
        }
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    };

    if let Some(candidates) = &body.candidates
        && let Err(error) = crate::p2p::validate_candidates(candidates)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
            .into_response();
    }
    if body
        .rtt_p99_ms
        .is_some_and(|rtt| !rtt.is_finite() || rtt < 0.0)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "rtt_p99_ms must be finite and nonnegative"})),
        )
            .into_response();
    }

    let candidates_json = body
        .candidates
        .as_ref()
        .and_then(|c| serde_json::to_string(c).ok());
    let now = auth::now_secs_pub();
    match st
        .db
        .touch_machine_heartbeat(
            &machine.id,
            body.os.as_deref(),
            body.arch.as_deref(),
            body.hostname.as_deref(),
            body.hw_encoder.as_deref(),
            body.agent_id.as_deref(),
            body.rtt_p99_ms,
            candidates_json.as_deref(),
            now,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }

    let pending_connect = st.cp.take_machine_connect(&machine.id).filter(|invite| {
        if body.accept_connections == Some(false) {
            st.cp.p2p.reject_busy(&invite.session_id);
            false
        } else {
            true
        }
    });
    Json(serde_json::json!({
        "ok": true,
        "machine_id": machine.id,
        "machine_name": machine.name,
        "pending_connect": pending_connect,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn machines_owner_scoped_lifecycle_heartbeat_and_connect_wakeup() {
        let (app, _db) =
            crate::test_support::control_router_and_db_with_wid_token("wid_alice", "sub_alice")
                .await;

        // 1. Anonymous request rejected (401).
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/machines")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Alice registers her gaming desktop.
        let create_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/machines")
                    .header("authorization", "Bearer wid_alice")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"Home RTX4090","os":"windows","hw_encoder":"h264_nvenc"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let created: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_resp.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        let machine_id = created["machine"]["id"].as_str().unwrap().to_string();
        let machine_token = created["machine_token"].as_str().unwrap().to_string();
        assert_eq!(created["machine"]["status"], "offline");

        // 3. Host sends heartbeat with per-machine token -> becomes online.
        let hb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/machines/heartbeat")
                    .header("authorization", format!("Bearer {machine_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"os":"macos","arch":"aarch64","hw_encoder":"h264_videotoolbox","rtt_p99_ms":14.2}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hb_resp.status(), StatusCode::OK);

        // 4. Alice lists her machines -> online + updated hw_encoder.
        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/machines")
                    .header("authorization", "Bearer wid_alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let listed: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(listed["total"], 1);
        assert_eq!(listed["machines"][0]["status"], "online");
        assert_eq!(listed["machines"][0]["hw_encoder"], "h264_videotoolbox");

        // 5. Alice triggers one-click remote connect -> host receives pending_connect on next heartbeat!
        let conn_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/machines/{machine_id}/connect"))
                    .header("authorization", "Bearer wid_alice")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conn_resp.status(), StatusCode::OK);
        let conn_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(conn_resp.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        let expected_sid = conn_json["session_id"].as_str().unwrap();

        let hb2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/machines/heartbeat")
                    .header("authorization", format!("Bearer {machine_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let hb2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(hb2.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            hb2_json["pending_connect"]["session_id"].as_str(),
            Some(expected_sid)
        );

        // 6. Alice renames and then deletes her machine -> host token immediately revoked (401).
        let ren = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/v1/machines/{machine_id}"))
                    .header("authorization", "Bearer wid_alice")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"Studio Mac"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ren.status(), StatusCode::OK);

        let del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/v1/machines/{machine_id}"))
                    .header("authorization", "Bearer wid_alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);

        let revoked_hb = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/machines/heartbeat")
                    .header("authorization", format!("Bearer {machine_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked_hb.status(), StatusCode::UNAUTHORIZED);
    }
}
