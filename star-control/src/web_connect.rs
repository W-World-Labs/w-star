//! Public token→connection resolver: `POST /v1/connect`.
//!
//! Given a per-tunnel connection `auth_token` (the credential the panel hands a
//! user in the one-click `start.sh` command), resolve the connection info the
//! client needs to dial the data-plane agent: the agent's advertised `ws_url`
//! plus the tunnel's bound `subdomain`/`public_url`/`protocol`.
//!
//! No W-ID session is required — the token IS the credential. Nothing about the
//! request body or the token is ever logged.

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::WebState;

#[derive(Debug, Deserialize)]
pub struct ConnectRequest {
    pub auth_token: String,
}

/// POST /v1/connect — resolve connection info from a tunnel connection token.
///
/// - Unknown token → 404.
/// - Known token but the bound agent is offline / not registered → 404.
/// - Otherwise 200 `{ ws_url, subdomain, public_url, protocol }`.
///
/// Public chain: no session, no agent bearer. The token is the credential.
pub async fn connect(State(st): State<WebState>, Json(body): Json<ConnectRequest>) -> Response {
    // Resolve the tunnel bound to this token. Never log the token or any body.
    let tunnel = match st.db.find_tunnel_by_token(&body.auth_token).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "invalid token"})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db error"})),
            )
                .into_response();
        }
    };

    // Expired guest temps cannot connect (same rule as verify).
    let now = crate::auth::now_secs_pub();
    if tunnel.is_expired(now) {
        let _ = st.db.delete_expired_temp_tunnels(now).await;
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "expired"})),
        )
            .into_response();
    }
    if !tunnel.access_allowed() {
        return (
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            Json(serde_json::json!({"error": tunnel.review_status})),
        )
            .into_response();
    }

    // The agent that owns this tunnel must be online to accept the connection;
    // its advertised ws_url is what it broadcast on register (e.g. wss://a.…).
    let agent = match st.cp.find_agent(&tunnel.node_id) {
        Some(a) => a,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "agent offline"})),
            )
                .into_response();
        }
    };

    Json(serde_json::json!({
        "ws_url": agent.ws_url,
        "tcp_url": agent.tcp_url,
        "quic_url": agent.quic_url,
        "kcp_url": agent.kcp_url,
        "subdomain": tunnel.subdomain,
        "public_url": tunnel.public_url,
        "protocol": tunnel.protocol,
    }))
    .into_response()
}
