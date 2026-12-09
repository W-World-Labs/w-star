/// End-to-end credential-loop smoke test (in-process, no external services).
///
/// Proves: enroll agent → register agent (online) → POST /v1/tunnels mints
/// token → /v1/control/tunnels/verify ok → heartbeat with subdomain →
/// GET /v1/tunnels shows last_seen populated.
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum_extra::extract::cookie::Cookie;
use tower::ServiceExt;

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn json_post(uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn json_post_bearer(uri: &str, token: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get_with_cookie(uri: &str, cookie_val: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header("cookie", cookie_val.to_string())
        .body(Body::empty())
        .unwrap()
}

/// Build a session JWT for a user and return the cookie string + the user DB id.
async fn session_for_admin(db: &star_control::db::Db, secret: &str, wid: &str) -> (String, i64) {
    let user = db.upsert_user(wid, None, None, true, 0).await.unwrap();
    let claims = star_control::auth::Claims {
        sub: user.id.to_string(),
        wid_sub: wid.to_string(),
        exp: 9_999_999_999,
    };
    let jwt = star_control::auth::sign_session(&claims, secret).unwrap();
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    (cookie.to_string(), user.id)
}

async fn session_for_user(db: &star_control::db::Db, secret: &str, wid: &str) -> (String, i64) {
    let user = db.upsert_user(wid, None, None, false, 0).await.unwrap();
    let claims = star_control::auth::Claims {
        sub: user.id.to_string(),
        wid_sub: wid.to_string(),
        exp: 9_999_999_999,
    };
    let jwt = star_control::auth::sign_session(&claims, secret).unwrap();
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    (cookie.to_string(), user.id)
}

#[tokio::test]
async fn e2e_credential_loop() {
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;

    // ------------------------------------------------------------------
    // Step 1: Enroll a new agent (admin session).
    // ------------------------------------------------------------------
    let (admin_cookie, _) = session_for_admin(&db, "test-secret", "wid_admin").await;

    let enroll_resp = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({
                    "name": "e2e-agent",
                    "region": "test",
                    "l2_domain": "test.example.com"
                }),
            );
            r.headers_mut()
                .insert("cookie", admin_cookie.parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(
        enroll_resp.status(),
        StatusCode::CREATED,
        "enroll must be 201"
    );
    let enroll_json = body_json(enroll_resp).await;
    let agent_id = enroll_json["agent_id"].as_str().unwrap().to_string();
    let enrollment_token = enroll_json["enrollment_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(enrollment_token.starts_with("ent_"), "token must be ent_*");

    // ------------------------------------------------------------------
    // Step 2: Agent registers itself with the enrollment token.
    // ------------------------------------------------------------------
    let register_resp = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            &enrollment_token,
            serde_json::json!({
                "agent_id": agent_id,
                "region": "test",
                "l2_domain": "test.example.com",
                "ws_url": "ws://127.0.0.1:8443"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        register_resp.status(),
        StatusCode::OK,
        "register must be 200"
    );
    let register_json = body_json(register_resp).await;
    assert_eq!(register_json["status"], "registered");

    // Agent must appear in /v1/regions.
    let regions_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/regions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let regions_json = body_json(regions_resp).await;
    let agents_arr = regions_json["regions"].as_array().unwrap();
    assert_eq!(agents_arr.len(), 1, "one online agent must be visible");
    assert_eq!(agents_arr[0]["agent_id"], agent_id);

    // ------------------------------------------------------------------
    // Step 3: User calls POST /v1/tunnels — control mints a token.
    // ------------------------------------------------------------------
    let (user_cookie, user_id) = session_for_user(&db, "test-secret", "wid_user").await;

    let tunnel_resp = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/tunnels",
                serde_json::json!({
                    "subdomain": "myapp",
                    "agent_id": agent_id,
                    "protocol": "http"
                }),
            );
            r.headers_mut()
                .insert("cookie", user_cookie.clone().parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(
        tunnel_resp.status(),
        StatusCode::CREATED,
        "create tunnel must be 201"
    );
    let tunnel_json = body_json(tunnel_resp).await;
    let auth_token = tunnel_json["authtoken"].as_str().unwrap().to_string();
    assert!(!auth_token.is_empty(), "authtoken must not be empty");
    assert_eq!(tunnel_json["public_url"], "https://myapp.test.example.com");
    assert_eq!(tunnel_json["ws_url"], "ws://127.0.0.1:8443");

    // ------------------------------------------------------------------
    // Step 4: Agent verifies the tunnel token → ok.
    // ------------------------------------------------------------------
    let verify_resp = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &enrollment_token,
            serde_json::json!({
                "auth_token": auth_token,
                "subdomain": "myapp"
            }),
        ))
        .await
        .unwrap();
    let verify_json = body_json(verify_resp).await;
    assert_eq!(verify_json["ok"], true, "verify must return ok:true");
    assert_eq!(verify_json["wid_sub"], "wid_user");
    assert_eq!(verify_json["subdomain"], "myapp");

    // Wrong subdomain must reject.
    let verify_bad_resp = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &enrollment_token,
            serde_json::json!({
                "auth_token": auth_token,
                "subdomain": "wrong"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(body_json(verify_bad_resp).await["ok"], false);

    // ------------------------------------------------------------------
    // Step 5: Agent sends heartbeat with the active subdomain.
    // ------------------------------------------------------------------
    let hb_resp = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/heartbeat",
            &enrollment_token,
            serde_json::json!({
                "agent_id": agent_id,
                "active_subdomains": ["myapp"]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(hb_resp.status(), StatusCode::OK, "heartbeat must be 200");

    // ------------------------------------------------------------------
    // Step 6: GET /v1/tunnels — last_seen must now be populated.
    // ------------------------------------------------------------------
    let list_resp = app
        .oneshot(get_with_cookie("/v1/tunnels", &user_cookie))
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp).await;
    let tunnels = list_json["tunnels"].as_array().unwrap();
    assert_eq!(tunnels.len(), 1, "one tunnel must be owned by user");
    assert_eq!(tunnels[0]["subdomain"], "myapp");
    assert!(
        !tunnels[0]["last_seen"].is_null(),
        "last_seen must be populated after heartbeat (got {:?})",
        tunnels[0]["last_seen"]
    );

    // Also verify scoping: user's id is correct.
    assert_eq!(
        tunnels[0]["owner_user_id"], user_id,
        "tunnel owner must match the user who created it"
    );
}
