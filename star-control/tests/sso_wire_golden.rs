//! SSO wire-format golden — KEEP-LOCAL guard.
//!
//! tunnel-star deliberately does NOT use the shared `w-id-axum` `SsoApp` glue:
//! its post-login session is a **custom JWT** (`Claims { sub = local DB row id,
//! wid_sub, exp }` signed via `w_id_sdk::sign_session_claims`), NOT the W-ID-SDK
//! `SsoSession { sub, login, is_admin }` produced by `issue_session`. The session
//! subject is the *local DB primary key* (minted by `upsert_user` during callback
//! and consumed downstream as `claims.sub.parse::<i64>()`), so the W-ID identity
//! cannot be the session subject and `SsoApp` cannot reproduce this flow.
//!
//! This test pins the consumer-specific wire bytes that any `SsoApp` adoption
//! would change — so a future migration attempt fails loudly here:
//!
//! - `/v1/auth/me` returns `{"id","wid_sub","is_super_admin"}` (vs SsoApp
//!   `{"sub","login","is_admin"}`).
//! - `/v1/auth/logout` returns `{"ok":true}` (vs SsoApp `{"success":true}`).
//! - `/v1/auth/login` sets `star_pkce` + `star_oauth_state` cookies, NOT `Secure`
//!   over an http origin (vs SsoApp always-`Secure` + a derived `<state>_pkce` name).
//! - `/v1/auth/callback` errors are plain-text (vs SsoApp JSON/`FlowError`).

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum_extra::extract::cookie::Cookie;
use tower::ServiceExt;

/// Build a control router + db with SSO configured over an **http** public origin
/// (so cookies are issued without `Secure`, matching the local-dev contract).
async fn app_with_sso() -> (axum::Router, star_control::db::Db) {
    let db = star_control::db::Db::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut cfg = star_control::config::ServerConfig::from_env();
    cfg.web.jwt_secret = "test-secret".into();
    cfg.web.public_url = "http://localhost:8443".into(); // http → cookies NOT Secure
    cfg.auth.w_id_url = Some("https://auth.example.com".into());
    cfg.auth.w_id_client_id = Some("client-abc".into());
    cfg.auth.w_id_client_secret = Some("secret-xyz".into());
    let state = star_control::WebState {
        cp: Arc::new(star_control::agents::ControlPlane::new(None)),
        db: db.clone(),
        config: Arc::new(cfg),
        wid_cache: Arc::new(star_control::widauth::TokenCache::new()),
    };
    (star_control::control_router(state), db)
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn set_cookies(resp: &axum::response::Response) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

/// `/v1/auth/me` with a valid session cookie returns the DB-id-keyed shape,
/// Star's local admin bit, and Star product-local login membership.
#[tokio::test]
async fn me_returns_db_id_keyed_session_shape() {
    let (app, db) = app_with_sso().await;
    let user = db
        .upsert_user("wid_me", None, None, false, 0)
        .await
        .unwrap();
    let claims = star_control::auth::Claims {
        sub: user.id.to_string(),
        wid_sub: "wid_me".into(),
        exp: 9_999_999_999,
    };
    let jwt = star_control::auth::sign_session(&claims, "test-secret").unwrap();
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/auth/me")
                .header(header::COOKIE, cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = body_json(resp).await;
    let obj = j.as_object().unwrap();
    assert_eq!(obj.len(), 4, "expected four keys, got: {j}");
    assert_eq!(j["id"], user.id.to_string());
    assert_eq!(j["wid_sub"], "wid_me");
    assert_eq!(j["is_super_admin"], false);
    assert_eq!(j["membership"]["tier"], "member");
    assert_eq!(j["membership"]["source"], "login-promotion");
    assert_eq!(j["membership"]["persistent_tunnels"], true);
    assert!(j["membership"]["expires_at"].is_null());
    assert!(
        j.get("sub").is_none(),
        "must NOT be the SsoSession `sub` shape"
    );
    assert!(j.get("login").is_none());
    assert!(j.get("is_admin").is_none());
}

/// `/v1/auth/logout` returns `{"ok":true}` (not the SsoApp `{"success":true}`)
/// and clears the `star_session` cookie.
#[tokio::test]
async fn logout_returns_ok_true_and_clears_session() {
    let (app, _db) = app_with_sso().await;
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/logout")
                .header(header::COOKIE, "star_session=stale-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookies = set_cookies(&resp);
    assert!(
        cookies.iter().any(|c| c.starts_with("star_session=")),
        "logout must clear star_session: {cookies:?}"
    );
    let j = body_json(resp).await;
    assert_eq!(j, serde_json::json!({"ok": true}));
}

/// `/v1/auth/login` sets the fixed-name `star_pkce` + `star_oauth_state` cookies
/// (S256 challenge in the redirect) and — over an http origin — WITHOUT `Secure`.
/// SsoApp would always set `Secure` and derive a `<state>_pkce` cookie name.
#[tokio::test]
async fn login_sets_unsecured_named_pkce_cookies_over_http() {
    let (app, _db) = app_with_sso().await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/auth/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_redirection(),
        "login must 3xx-redirect to W-ID"
    );
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        loc.contains("code_challenge_method=S256"),
        "PKCE S256 in redirect: {loc}"
    );

    let cookies = set_cookies(&resp);
    let pkce = cookies
        .iter()
        .find(|c| c.starts_with("star_pkce="))
        .expect("fixed-name star_pkce cookie");
    let state = cookies
        .iter()
        .find(|c| c.starts_with("star_oauth_state="))
        .expect("star_oauth_state cookie");
    // Local-dev contract: NOT Secure over plain http (the bug SsoApp would reintroduce).
    assert!(
        !pkce.contains("Secure"),
        "pkce cookie must not be Secure over http: {pkce}"
    );
    assert!(
        !state.contains("Secure"),
        "state cookie must not be Secure over http: {state}"
    );
    // The derived SsoApp name must NOT be present.
    assert!(
        !cookies
            .iter()
            .any(|c| c.starts_with("star_oauth_state_pkce=")),
        "must use the fixed `star_pkce` name, not the derived one: {cookies:?}"
    );
}

/// `/v1/auth/callback` flow errors are PLAIN TEXT with tunnel-star's own
/// messages/statuses (not the SsoApp JSON `FlowError` envelope).
#[tokio::test]
async fn callback_errors_are_plain_text() {
    let (app, _db) = app_with_sso().await;

    // Missing code → 400 "missing code".
    let no_code = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/auth/callback")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_code.status(), StatusCode::BAD_REQUEST);
    let bytes = to_bytes(no_code.into_body(), 1 << 20).await.unwrap();
    assert_eq!(&bytes[..], b"missing code");

    // Present code but state mismatch → 400 "state mismatch".
    let bad_state = app
        .oneshot(
            Request::builder()
                .uri("/v1/auth/callback?code=abc&state=wrong")
                .header(header::COOKIE, "star_oauth_state=right")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state.status(), StatusCode::BAD_REQUEST);
    let bytes = to_bytes(bad_state.into_body(), 1 << 20).await.unwrap();
    assert_eq!(&bytes[..], b"state mismatch");
}
