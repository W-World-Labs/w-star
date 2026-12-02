use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use std::time::Duration;

use crate::{WebState, auth};

/// GET /v1/tunnels — the logged-in user's tunnel records.
pub async fn list(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };
    match st.db.list_tunnels_by_owner(uid).await {
        Ok(tunnels) => {
            let total = tunnels.len();
            Json(serde_json::json!({
                "tunnels": tunnels,
                "total": total,
            }))
            .into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}

#[derive(Deserialize)]
pub struct CreateTunnel {
    pub subdomain: String,
    /// Target agent id (must be a known online agent).
    pub agent_id: String,
    #[serde(default = "default_proto")]
    pub protocol: String,
}

fn default_proto() -> String {
    "http".to_string()
}

fn default_agent_auto() -> String {
    "auto".to_string()
}

/// POST /v1/tunnels — mint a W-ID-bound credential + persist an ownership record.
pub async fn create(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<CreateTunnel>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };

    // Enforce the per-user tunnel quota before doing any agent resolution or
    // credential minting. At the limit → 429 with the limit/current counts.
    match st.db.count_tunnels_by_owner(uid).await {
        Ok(n) if n >= st.config.limits.max_tunnels_per_user => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "tunnel quota exceeded",
                    "limit": st.config.limits.max_tunnels_per_user,
                    "current": n,
                })),
            )
                .into_response();
        }
        Ok(_) => {}
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }

    // `agent_id` empty or "auto" → pick the first online agent. Otherwise
    // require an exact match against a known online agent.
    let agent = if body.agent_id.is_empty() || body.agent_id == "auto" {
        st.cp.list_online_agents().into_iter().next()
    } else {
        st.cp.find_agent(&body.agent_id)
    };
    let (agent_id, l2_domain, ws_url, tcp_url, quic_url, kcp_url) = match agent {
        Some(a) => (
            a.agent_id,
            a.l2_domain,
            a.ws_url,
            a.tcp_url,
            a.quic_url,
            a.kcp_url,
        ),
        None => return (StatusCode::BAD_REQUEST, "unknown or offline agent").into_response(),
    };
    let public_url = format!("https://{}.{}", body.subdomain, l2_domain);

    // Opaque W-ID-bound tunnel credential; agent verifies it on connect.
    let token = uuid::Uuid::new_v4().simple().to_string();

    let now = auth::now_secs_pub();
    match st
        .db
        .insert_tunnel(
            uid,
            &agent_id,
            &body.subdomain,
            &public_url,
            &body.protocol,
            &token,
            now,
        )
        .await
    {
        Ok(t) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "subdomain": t.subdomain,
                "tunnel": t,
                "authtoken": token,
                "public_url": public_url,
                "ws_url": ws_url,
                "tcp_url": tcp_url,
                "quic_url": quic_url,
                "kcp_url": kcp_url,
            })),
        )
            .into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("UNIQUE") {
                (
                    StatusCode::CONFLICT,
                    "subdomain already taken on this agent",
                )
                    .into_response()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response()
            }
        }
    }
}

// ─── Guest temporary tunnels ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateTempTunnel {
    #[serde(default)]
    pub subdomain: Option<String>,
    #[serde(default = "default_agent_auto")]
    pub agent_id: String,
    #[serde(default = "default_proto")]
    pub protocol: String,
}

#[derive(Deserialize)]
pub struct ClaimTunnel {
    pub claim_token: String,
}

#[derive(Deserialize)]
pub struct CreateTunnelSetup {
    #[serde(default)]
    pub subdomain: Option<String>,
}

#[derive(Deserialize)]
pub struct ConsumeTunnelSetup {
    pub setup_code: String,
}

/// POST /v1/tunnel-setups — exchange a real W-ID access token for a short-lived
/// one-time code. The code itself is never persisted in plaintext.
pub async fn create_setup(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<CreateTunnelSetup>,
) -> Response {
    let bearer = match headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.trim().is_empty())
    {
        Some(token) => token,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let mut bearer_headers = HeaderMap::new();
    let value = match format!("Bearer {bearer}").parse() {
        Ok(value) => value,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    bearer_headers.insert(axum::http::header::AUTHORIZATION, value);
    let owner_user_id = match tokio::time::timeout(
        Duration::from_secs(15),
        auth::resolve_user(&st, &CookieJar::default(), &bearer_headers),
    )
    .await
    {
        Ok(Ok(Some(id))) => id,
        Ok(Ok(None)) => return StatusCode::UNAUTHORIZED.into_response(),
        Ok(Err(status)) => return status.into_response(),
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "W-ID identity service timed out",
            )
                .into_response();
        }
    };

    let subdomain = match body
        .subdomain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(value) => {
            let value = value.to_ascii_lowercase();
            if !valid_tunnel_subdomain(&value) {
                return (StatusCode::BAD_REQUEST, "invalid subdomain").into_response();
            }
            value
        }
        None => random_subdomain_slug(),
    };

    let code = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let code_hash = crate::agents::sha256_hex(&code);
    let now = auth::now_secs_pub();
    let expires_at = now + 10 * 60;
    if st
        .db
        .insert_tunnel_setup(&code_hash, owner_user_id, &subdomain, expires_at, now)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let expires_at = time::OffsetDateTime::from_unix_timestamp(expires_at)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        });
    let Some(expires_at) = expires_at else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    Json(serde_json::json!({
        "schema_version": "star.tunnel.setup.v1",
        "setup_code": code,
        "expires_at": expires_at,
        "subdomain": subdomain,
        "membership": {
            "tier": "member",
            "source": "login-promotion",
            "persistent_tunnels": true,
            "expires_at": null,
        }
    }))
    .into_response()
}

/// POST /v1/tunnel-setups/consume — atomically spend a one-time setup code and
/// create the same owner-scoped HTTP tunnel as POST /v1/tunnels.
pub async fn consume_setup(
    State(st): State<WebState>,
    Json(body): Json<ConsumeTunnelSetup>,
) -> Response {
    let code = body.setup_code.trim();
    if code.len() != 64 || !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, "malformed setup code").into_response();
    }
    let code_hash = crate::agents::sha256_hex(code);
    let now = auth::now_secs_pub();
    let (subdomain, expires_at, consumed) = match st.db.tunnel_setup_status(&code_hash).await {
        Ok(Some(status)) => status,
        Ok(None) => return (StatusCode::NOT_FOUND, "unknown or used setup code").into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if consumed {
        return (StatusCode::NOT_FOUND, "unknown or used setup code").into_response();
    }
    if expires_at <= now {
        return (StatusCode::GONE, "setup code expired").into_response();
    }
    let agent = match st.cp.list_online_agents().into_iter().next() {
        Some(agent) => agent,
        None => return (StatusCode::SERVICE_UNAVAILABLE, "no online Star agent").into_response(),
    };
    let public_url = format!("https://{}.{}", subdomain, agent.l2_domain);
    let auth_token = uuid::Uuid::new_v4().simple().to_string();
    match st
        .db
        .consume_tunnel_setup(
            &code_hash,
            &agent.agent_id,
            &public_url,
            "http",
            &auth_token,
            now,
            st.config.limits.max_tunnels_per_user,
        )
        .await
    {
        Ok(Some(tunnel)) => Json(serde_json::json!({
            "schema_version": "star.tunnel.authorization.v1",
            "tunnel": tunnel,
            "subdomain": subdomain,
            "authtoken": auth_token,
            "public_url": public_url,
            "ws_url": agent.ws_url,
            "persistent": true,
            "tunnel_id": tunnel.id,
            "tcp_url": agent.tcp_url,
            "quic_url": agent.quic_url,
            "kcp_url": agent.kcp_url,
        }))
        .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "unknown or used setup code").into_response(),
        Err(crate::db::TunnelSetupConsumeError::QuotaExceeded) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error":"tunnel quota exceeded"})),
        )
            .into_response(),
        Err(crate::db::TunnelSetupConsumeError::Database(sqlx::Error::Database(error)))
            if error.is_unique_violation() =>
        {
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error":"subdomain already taken on this agent"})),
            )
                .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn valid_tunnel_subdomain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Random 8-char lowercase hex slug for guest subdomains.
fn random_subdomain_slug() -> String {
    let u = uuid::Uuid::new_v4();
    // First 4 bytes → 8 hex chars; DNS-label safe.
    format!("{:08x}", u.as_u128() as u32)
}

/// Best-effort client IP: first hop of `X-Forwarded-For`, else None.
fn client_ip_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// POST /v1/tunnels/temp — create an unauthenticated guest temporary tunnel.
///
/// No login required. Enforces global + per-IP temp quotas; returns connect
/// `authtoken` plus a one-time `claim_token` for later account binding.
pub async fn create_temp(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<CreateTempTunnel>,
) -> Response {
    if !st.config.temp_tunnels.enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "temporary tunnels disabled"})),
        )
            .into_response();
    }

    let now = auth::now_secs_pub();

    // Opportunistic cleanup so expired rows don't count against quota.
    let _ = st.db.delete_expired_temp_tunnels(now).await;

    let tc = &st.config.temp_tunnels;
    match st.db.count_temp_tunnels(now).await {
        Ok(n) if n >= tc.max_global => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "temp tunnel global quota exceeded",
                    "limit": tc.max_global,
                    "current": n,
                })),
            )
                .into_response();
        }
        Ok(_) => {}
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }

    let creator_ip = client_ip_from_headers(&headers);
    if let Some(ref ip) = creator_ip {
        match st.db.count_temp_tunnels_by_ip(ip, now).await {
            Ok(n) if n >= tc.max_per_ip => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": "temp tunnel per-ip quota exceeded",
                        "limit": tc.max_per_ip,
                        "current": n,
                    })),
                )
                    .into_response();
            }
            Ok(_) => {}
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
        }
    }

    let agent = if body.agent_id.is_empty() || body.agent_id == "auto" {
        st.cp.list_online_agents().into_iter().next()
    } else {
        st.cp.find_agent(&body.agent_id)
    };
    let (agent_id, l2_domain, ws_url, tcp_url, quic_url, kcp_url) = match agent {
        Some(a) => (
            a.agent_id,
            a.l2_domain,
            a.ws_url,
            a.tcp_url,
            a.quic_url,
            a.kcp_url,
        ),
        None => return (StatusCode::BAD_REQUEST, "unknown or offline agent").into_response(),
    };

    let subdomain = body
        .subdomain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(random_subdomain_slug);
    let public_url = format!("https://{}.{}", subdomain, l2_domain);

    let auth_token = uuid::Uuid::new_v4().simple().to_string();
    // 32-byte high-entropy claim secret (64 hex chars).
    let claim_token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let expires_at = now + tc.ttl_secs;

    match st
        .db
        .insert_temp_tunnel(
            &agent_id,
            &subdomain,
            &public_url,
            &body.protocol,
            &auth_token,
            &claim_token,
            expires_at,
            creator_ip.as_deref(),
            now,
        )
        .await
    {
        Ok(t) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "tunnel": t,
                "authtoken": auth_token,
                "claim_token": claim_token,
                "public_url": public_url,
                "ws_url": ws_url,
                "tcp_url": tcp_url,
                "quic_url": quic_url,
                "kcp_url": kcp_url,
                "expires_at": expires_at,
                "is_temporary": true,
            })),
        )
            .into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("UNIQUE") {
                (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({"error": "subdomain already taken on this agent"})),
                )
                    .into_response()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response()
            }
        }
    }
}

/// POST /v1/tunnels/claim — bind an unclaimed temporary tunnel to the logged-in user.
pub async fn claim(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<ClaimTunnel>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };

    let claim_token = body.claim_token.trim();
    if claim_token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "claim_token required"})),
        )
            .into_response();
    }

    let now = auth::now_secs_pub();
    let tunnel = match st.db.find_tunnel_by_claim_token(claim_token).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "unknown or used claim token"})),
            )
                .into_response();
        }
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    };

    // Already claimed / not temporary → 409 (distinct from unknown token).
    if !tunnel.is_temporary || tunnel.owner_user_id != 0 {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "already claimed"})),
        )
            .into_response();
    }

    if tunnel.is_expired(now) {
        // Best-effort delete so the token cannot be reused after expiry.
        let _ = st.db.delete_expired_temp_tunnels(now).await;
        return (
            StatusCode::GONE,
            Json(serde_json::json!({"error": "claim token expired"})),
        )
            .into_response();
    }

    // Enforce the claiming user's permanent-tunnel quota.
    match st.db.count_tunnels_by_owner(uid).await {
        Ok(n) if n >= st.config.limits.max_tunnels_per_user => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "tunnel quota exceeded",
                    "limit": st.config.limits.max_tunnels_per_user,
                    "current": n,
                })),
            )
                .into_response();
        }
        Ok(_) => {}
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }

    match st.db.claim_tunnel(tunnel.id, uid).await {
        Ok(Some(t)) => (StatusCode::OK, Json(serde_json::json!({ "tunnel": t }))).into_response(),
        Ok(None) => (
            // Lost a race: another claim landed between lookup and update.
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "already claimed"})),
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}
