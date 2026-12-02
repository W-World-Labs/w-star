//! Owner-facing audit query: GET /v1/audit?limit=N
//!
//! Authenticated via `auth::resolve_user` (session cookie OR W-ID bearer).
//! A normal user sees only audit events for tunnels they own; a super-admin
//! sees every event.

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::{WebState, auth};

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
}

/// GET /v1/audit?limit=N — recent audit events for the caller's tunnels
/// (super-admins see all).
pub async fn list(
    State(st): State<WebState>,
    jar: CookieJar,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    let uid = match auth::resolve_user(&st, &jar, &headers).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(status) => return status.into_response(),
    };

    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    let is_super_admin =
        sqlx::query_as::<_, (bool,)>("SELECT is_super_admin FROM users WHERE id = ?1")
            .bind(uid)
            .fetch_optional(&st.db.pool)
            .await
            .ok()
            .flatten()
            .map(|r| r.0)
            .unwrap_or(false);

    let events = if is_super_admin {
        st.db.list_audit_all(limit).await
    } else {
        st.db.list_audit_for_owner(uid, limit).await
    };

    match events {
        Ok(events) => {
            let total = events.len();
            Json(serde_json::json!({ "events": events, "total": total })).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    }
}
