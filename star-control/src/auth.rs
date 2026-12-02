use serde::{Deserialize, Serialize};

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use std::time::{SystemTime, UNIX_EPOCH};
use w_id_sdk::SsoConfig;

use crate::WebState;

pub const SESSION_COOKIE: &str = "star_session";
pub const PKCE_COOKIE: &str = "star_pkce";
pub const STATE_COOKIE: &str = "star_oauth_state";

/// Session claims stored in the JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,     // user id (DB primary key as string)
    pub wid_sub: String, // W-ID subject
    pub exp: usize,      // unix expiry
}

/// Build an `SsoConfig` from server state for the OAuth (authorize + token
/// exchange) flow. The redirect URI is derived from the public URL so it matches
/// the registered callback contract exactly.
fn sso_config(st: &WebState) -> Option<SsoConfig> {
    let sso_url = st.config.auth.w_id_url.clone()?;
    let client_id = st.config.auth.w_id_client_id.clone()?;
    let client_secret = st
        .config
        .auth
        .w_id_client_secret
        .clone()
        .unwrap_or_default();
    let redirect_uri = format!(
        "{}/v1/auth/callback",
        st.config.web.public_url.trim_end_matches('/')
    );
    Some(SsoConfig::new(
        sso_url,
        client_id,
        client_secret,
        redirect_uri,
        st.config.web.jwt_secret.clone(),
    ))
}

/// Sign the session via the standardized W-ID SDK (HS256). Session signing only
/// needs the jwt_secret, so a minimal SsoConfig carries it.
pub fn sign_session(claims: &Claims, secret: &str) -> Result<String, w_id_sdk::SsoError> {
    w_id_sdk::SsoConfig::new("", "", "", "", secret).sign_session_claims(claims)
}

/// Verify + decode the session via the W-ID SDK; `None` for invalid/expired.
pub fn verify_session(token: &str, secret: &str) -> Option<Claims> {
    w_id_sdk::SsoConfig::new("", "", "", "", secret).verify_session_claims::<Claims>(token)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn now_secs_pub() -> i64 {
    now_secs()
}

/// Cookies get the `Secure` flag only when the public origin is https — otherwise
/// browsers drop Secure cookies over plain-http local dev and login silently breaks.
pub fn secure_cookies(public_url: &str) -> bool {
    public_url.trim_start().starts_with("https")
}

fn temp_cookie<'a>(name: &'a str, value: String, secure: bool) -> Cookie<'a> {
    let mut c = Cookie::new(name, value);
    c.set_http_only(true);
    c.set_same_site(SameSite::Lax);
    c.set_secure(secure);
    c.set_path("/");
    c.set_max_age(time::Duration::minutes(10));
    c
}

/// GET /v1/auth/login → set PKCE+state cookies, 302 to W-ID.
pub async fn login(State(st): State<WebState>, jar: CookieJar) -> impl IntoResponse {
    let cfg = match sso_config(&st) {
        Some(c) => c,
        None => return (StatusCode::SERVICE_UNAVAILABLE, "W-ID not configured").into_response(),
    };
    let (url, csrf_state, pkce_verifier) = match cfg.authorize_url_pkce() {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_GATEWAY, "authorize url error").into_response(),
    };
    let secure = secure_cookies(&st.config.web.public_url);
    let jar = jar
        .add(temp_cookie(PKCE_COOKIE, pkce_verifier, secure))
        .add(temp_cookie(STATE_COOKIE, csrf_state, secure));
    (jar, Redirect::to(&url)).into_response()
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
}

/// GET /v1/auth/callback
pub async fn callback(
    State(st): State<WebState>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let code = match q.code {
        Some(c) => c,
        None => return (StatusCode::BAD_REQUEST, "missing code").into_response(),
    };
    let cookie_state = jar.get(STATE_COOKIE).map(|c| c.value().to_string());
    if cookie_state.is_none() || cookie_state != q.state {
        return (StatusCode::BAD_REQUEST, "state mismatch").into_response();
    }
    let verifier = match jar.get(PKCE_COOKIE) {
        Some(c) => c.value().to_string(),
        None => return (StatusCode::BAD_REQUEST, "missing pkce").into_response(),
    };
    let cfg = match sso_config(&st) {
        Some(c) => c,
        None => return (StatusCode::SERVICE_UNAVAILABLE, "W-ID not configured").into_response(),
    };

    let info = match cfg.exchange_code_pkce(&code, &verifier).await {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_GATEWAY, "token exchange failed").into_response(),
    };

    let is_admin = st
        .config
        .web
        .super_admin_sub
        .as_deref()
        .map(|s| s == info.sub)
        .unwrap_or(false);
    let user = match st
        .db
        .upsert_user(
            &info.sub,
            info.email.as_deref(),
            info.name.as_deref(),
            is_admin,
            now_secs(),
        )
        .await
    {
        Ok(u) => u,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "db error").into_response(),
    };
    let claims = Claims {
        sub: user.id.to_string(),
        wid_sub: user.wid_sub.clone(),
        exp: (now_secs() + 7 * 24 * 3600) as usize,
    };
    let jwt = match sign_session(&claims, &st.config.web.jwt_secret) {
        Ok(t) => t,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "sign error").into_response(),
    };
    let mut session = Cookie::new(SESSION_COOKIE, jwt);
    session.set_http_only(true);
    session.set_same_site(SameSite::Lax);
    session.set_secure(secure_cookies(&st.config.web.public_url));
    session.set_path("/");
    session.set_max_age(time::Duration::days(7));
    let jar = jar
        .remove(Cookie::build(PKCE_COOKIE).path("/").build())
        .remove(Cookie::build(STATE_COOKIE).path("/").build())
        .add(session);
    (jar, Redirect::to("/")).into_response()
}

/// GET /v1/auth/me
pub async fn me(State(st): State<WebState>, jar: CookieJar) -> Response {
    match current_claims(&st, &jar) {
        Some(claims) => {
            let user_id = claims.sub.parse::<i64>().ok();
            let is_super_admin = match user_id {
                Some(id) => st.db.user_is_super_admin(id).await.unwrap_or(false),
                None => false,
            };
            Json(serde_json::json!({
                "id": claims.sub,
                "wid_sub": claims.wid_sub,
                "is_super_admin": is_super_admin,
                "membership": {
                    "tier": "member",
                    "source": "login-promotion",
                    "persistent_tunnels": true,
                    "expires_at": null,
                }
            }))
            .into_response()
        }
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// POST /v1/auth/logout
pub async fn logout(jar: CookieJar) -> impl IntoResponse {
    let jar = jar.remove(Cookie::build(SESSION_COOKIE).path("/").build());
    (jar, Json(serde_json::json!({"ok": true})))
}

/// Extract validated claims from the session cookie.
pub fn current_claims(st: &WebState, jar: &CookieJar) -> Option<Claims> {
    let token = jar.get(SESSION_COOKIE)?.value().to_string();
    verify_session(&token, &st.config.web.jwt_secret)
}

/// Resolve the acting user from EITHER the session cookie OR a W-ID bearer token.
/// Returns the DB user id, invalid credentials (401), or W-ID unavailable (503).
pub async fn resolve_user(
    st: &WebState,
    jar: &CookieJar,
    headers: &axum::http::HeaderMap,
) -> Result<Option<i64>, StatusCode> {
    if let Some(claims) = current_claims(st, jar) {
        return Ok(claims.sub.parse::<i64>().ok());
    }
    let Some(bearer) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|token| !token.trim().is_empty())
    else {
        return Ok(None);
    };
    let now = now_secs();
    let id = match st.wid_cache.get(bearer, now) {
        Some(id) => id,
        None => {
            // Bearer validation only needs the SSO URL for the SDK userinfo call.
            let w_id_url = st
                .config
                .auth
                .w_id_url
                .as_deref()
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            let cfg = SsoConfig::new(w_id_url, "", "", "", st.config.web.jwt_secret.as_str());
            let Some(id) = crate::widauth::validate_token(&cfg, bearer).await? else {
                return Ok(None);
            };
            // Online validation is the authority; parsed exp can only restrict it.
            if let Some(exp) = crate::widauth::authenticated_token_expiry(bearer) {
                let now = now_secs();
                if exp <= now {
                    return Ok(None);
                }
                st.wid_cache
                    .put(bearer, id.clone(), now, exp.saturating_sub(now).min(300));
            }
            id
        }
    };
    let is_admin = st.config.web.super_admin_sub.as_deref() == Some(id.sub.as_str());
    let user = st
        .db
        .upsert_user(
            &id.sub,
            id.email.as_deref(),
            id.name.as_deref(),
            is_admin,
            now,
        )
        .await
        .ok();
    Ok(user.map(|user| user.id))
}

/// Middleware: require a valid session.
pub async fn require_auth(
    State(st): State<WebState>,
    jar: CookieJar,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if current_claims(&st, &jar).is_some() {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_roundtrip() {
        let claims = Claims {
            sub: "1".into(),
            wid_sub: "wid_abc".into(),
            exp: 9_999_999_999,
        };
        let token = sign_session(&claims, "secret").unwrap();
        let back = verify_session(&token, "secret").unwrap();
        assert_eq!(back.wid_sub, "wid_abc");
        assert!(verify_session(&token, "wrong-secret").is_none());
    }

    #[test]
    fn secure_flag_follows_public_url_scheme() {
        assert!(secure_cookies("https://http.vg"));
        assert!(!secure_cookies("http://localhost:8443"));
        assert!(!secure_cookies("localhost:8443"));
    }
}
