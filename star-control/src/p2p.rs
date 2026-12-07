//! Lightweight P2P NAT traversal rendezvous signaling (`/v1/p2p/*`).
//!
//! Coordinates candidate exchange (Host / Srflx / Relay) between two peers so
//! they can attempt direct UDP hole punching while keeping the best Star Agent
//! warm as a millisecond fallback relay.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};

use crate::{WebState, auth};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerCandidate {
    pub addr: String,
    pub kind: String,
    #[serde(default)]
    pub priority: u32,
}

const MAX_P2P_SESSIONS: usize = 4096;
const P2P_SESSION_TTL: Duration = Duration::from_secs(60);
const MAX_CANDIDATES_PER_PEER: usize = 16;

pub(crate) fn validate_candidates(candidates: &[PeerCandidate]) -> Result<(), &'static str> {
    if candidates.len() > MAX_CANDIDATES_PER_PEER {
        return Err("too many candidates");
    }
    for candidate in candidates {
        let addr = candidate.addr.parse::<SocketAddr>().ok();
        if !matches!(candidate.kind.as_str(), "host" | "srflx" | "relay")
            || !addr.is_some_and(|addr| {
                addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast()
            })
        {
            return Err("invalid peer candidate");
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct P2pSession {
    token_hash: String,
    host_busy: bool,
    initiator_candidates: Vec<PeerCandidate>,
    responder_candidates: Option<Vec<PeerCandidate>>,
    created_at: Instant,
}

/// Bounded in-memory signaling hub owned by `ControlPlane`.
#[derive(Default)]
pub struct P2pSignalingHub {
    sessions: Mutex<HashMap<String, P2pSession>>,
}

impl P2pSignalingHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn create_session(
        &self,
        candidates: Vec<PeerCandidate>,
        responder_candidates: Option<Vec<PeerCandidate>>,
    ) -> Result<(String, String), ()> {
        let mut sessions = self.sessions.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|_, session| now.duration_since(session.created_at) < P2P_SESSION_TTL);
        if sessions.len() >= MAX_P2P_SESSIONS {
            return Err(());
        }
        let session_id = format!("p2p_{}", uuid::Uuid::new_v4().simple());
        // 32 hex chars = 16-byte session token usable directly for UDP punch auth.
        let session_token = uuid::Uuid::new_v4().simple().to_string();
        let token_hash = crate::agents::sha256_hex(&session_token);
        sessions.insert(
            session_id.clone(),
            P2pSession {
                token_hash,
                host_busy: false,
                initiator_candidates: candidates,
                responder_candidates,
                created_at: Instant::now(),
            },
        );
        Ok((session_id, session_token))
    }

    pub(crate) fn remove_session(&self, session_id: &str) {
        self.sessions.lock().unwrap().remove(session_id);
    }

    /// A machine heartbeat may reject its own queued invitation when all slots are used.
    pub(crate) fn reject_busy(&self, session_id: &str) {
        if let Some(session) = self.sessions.lock().unwrap().get_mut(session_id) {
            session.host_busy = true;
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateP2pSessionRequest {
    #[serde(default)]
    pub candidates: Vec<PeerCandidate>,
    #[serde(default)]
    pub region: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AnswerP2pSessionRequest {
    pub session_token: String,
    /// A machine host fills the initially vacant offer; ordinary joiners answer it.
    #[serde(default)]
    pub initiator: bool,
    #[serde(default)]
    pub candidates: Vec<PeerCandidate>,
}

#[derive(Debug, Serialize)]
struct RelayHint {
    agent_id: String,
    region: String,
    ws_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kcp_url: Option<String>,
}

/// POST /v1/p2p/sessions — authenticated user opens a 60s P2P rendezvous slot
/// and receives available STUN reflectors plus the optimal fallback relay agent.
pub async fn create_session(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<CreateP2pSessionRequest>,
) -> Response {
    match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    }

    if let Err(error) = validate_candidates(&body.candidates) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
            .into_response();
    }

    let (session_id, session_token) = match st.cp.p2p.create_session(body.candidates, None) {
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
    let relay = st
        .cp
        .select_best_agent(body.region.as_deref())
        .map(|a| RelayHint {
            agent_id: a.agent_id,
            region: a.region,
            ws_url: a.ws_url,
            quic_url: a.quic_url,
            kcp_url: a.kcp_url,
        });

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "session_id": session_id,
            "session_token": session_token,
            "expires_in_secs": P2P_SESSION_TTL.as_secs(),
            "stun_servers": stun_servers,
            "relay": relay,
        })),
    )
        .into_response()
}

/// POST /v1/p2p/sessions/{id}/answer — peer authenticates with the paired
/// `session_token`, submits its candidates, and receives initiator candidates.
pub async fn answer_session(
    State(st): State<WebState>,
    Path(session_id): Path<String>,
    Json(body): Json<AnswerP2pSessionRequest>,
) -> Response {
    if let Err(error) = validate_candidates(&body.candidates) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
            .into_response();
    }

    let presented_hash = crate::agents::sha256_hex(&body.session_token);
    let mut sessions = st.cp.p2p.sessions.lock().unwrap();
    let Some(entry) = sessions
        .get_mut(&session_id)
        .filter(|entry| entry.created_at.elapsed() < P2P_SESSION_TTL)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session not found or expired"})),
        )
            .into_response();
    };
    if entry.token_hash != presented_hash {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "invalid session token"})),
        )
            .into_response();
    }

    if entry.host_busy {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "machine host is busy; retry when a session ends"})),
        )
            .into_response();
    }

    let existing = if body.initiator {
        Some(&entry.initiator_candidates)
    } else {
        entry.responder_candidates.as_ref()
    };
    if existing.is_some_and(|old| !old.is_empty() && *old != body.candidates) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "peer candidates already registered"})),
        )
            .into_response();
    }
    if body.initiator {
        entry.initiator_candidates = body.candidates;
    } else {
        entry.responder_candidates = Some(body.candidates);
    }

    Json(serde_json::json!({
        "session_id": session_id,
        "initiator_candidates": entry.initiator_candidates,
        "responder_candidates": entry.responder_candidates,
    }))
    .into_response()
}

/// GET /v1/p2p/sessions/{id} — initiator polls with `X-P2P-Token` header to
/// retrieve the peer's answered candidates once available.
pub async fn get_session(
    State(st): State<WebState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = headers
        .get("x-p2p-token")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "missing X-P2P-Token header"})),
        )
            .into_response();
    };

    let presented_hash = crate::agents::sha256_hex(token);
    let sessions = st.cp.p2p.sessions.lock().unwrap();
    let Some(entry) = sessions
        .get(&session_id)
        .filter(|entry| entry.created_at.elapsed() < P2P_SESSION_TTL)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session not found or expired"})),
        )
            .into_response();
    };
    if entry.token_hash != presented_hash {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "invalid session token"})),
        )
            .into_response();
    }

    if entry.host_busy {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "machine host is busy; retry when a session ends"})),
        )
            .into_response();
    }

    Json(serde_json::json!({
        "session_id": session_id,
        "answered": entry.responder_candidates.is_some(),
        "initiator_candidates": entry.initiator_candidates,
        "responder_candidates": entry.responder_candidates,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn p2p_signaling_create_answer_poll_and_auth_guards() {
        let (app, _db) =
            crate::test_support::control_router_and_db_with_wid_token("wid_p2p_tok", "sub_p2p")
                .await;

        // Anonymous create must be rejected (401).
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/p2p/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"candidates":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authenticated initiator creates session.
        let create_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/p2p/sessions")
                    .header("authorization", "Bearer wid_p2p_tok")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"candidates":[{"addr":"203.0.113.10:50000","kind":"srflx","priority":200}]}"#,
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
        let session_id = created["session_id"].as_str().unwrap();
        let session_token = created["session_token"].as_str().unwrap();

        // Wrong session_token on answer -> 403.
        let bad_ans = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/p2p/sessions/{session_id}/answer"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"session_token":"wrong","candidates":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ans.status(), StatusCode::FORBIDDEN);

        // Valid peer answer returns initiator candidates.
        let ans_body = serde_json::json!({
            "session_token": session_token,
            "candidates": [{"addr": "198.51.100.20:51000", "kind": "srflx", "priority": 200}]
        });
        let ans_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/p2p/sessions/{session_id}/answer"))
                    .header("content-type", "application/json")
                    .body(Body::from(ans_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ans_resp.status(), StatusCode::OK);
        let ans_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ans_resp.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ans_json["initiator_candidates"][0]["addr"].as_str(),
            Some("203.0.113.10:50000")
        );

        // Initiator polls and receives responder candidates.
        let poll_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/p2p/sessions/{session_id}"))
                    .header("x-p2p-token", session_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_resp.status(), StatusCode::OK);
        let poll_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(poll_resp.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(poll_json["answered"], true);
        assert_eq!(
            poll_json["responder_candidates"][0]["addr"].as_str(),
            Some("198.51.100.20:51000")
        );
    }
}
