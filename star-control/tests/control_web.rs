use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[tokio::test]
async fn health_is_public_and_me_is_protected() {
    let app = star_control::test_support::control_router_for_tests().await;

    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let me = app
        .oneshot(
            Request::builder()
                .uri("/v1/auth/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        me.status(),
        StatusCode::UNAUTHORIZED,
        "anonymous /v1/auth/me must be 401"
    );
}

use axum_extra::extract::cookie::Cookie;

async fn session_for(db: &star_control::db::Db, secret: &str, wid: &str) -> (String, i64) {
    session_for_admin(db, secret, wid, false).await
}

async fn session_for_admin(
    db: &star_control::db::Db,
    secret: &str,
    wid: &str,
    admin: bool,
) -> (String, i64) {
    let user = db.upsert_user(wid, None, None, admin, 0).await.unwrap();
    let claims = star_control::auth::Claims {
        sub: user.id.to_string(),
        wid_sub: wid.to_string(),
        exp: 9_999_999_999,
    };
    let jwt = star_control::auth::sign_session(&claims, secret).unwrap();
    (jwt, user.id)
}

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

#[tokio::test]
async fn enroll_is_admin_only() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;

    // Non-admin → 403.
    let (jwt, _) = session_for(&db, "test-secret", "wid_user").await;
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    let resp = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"a","region":"local","l2_domain":"a.local"}),
            );
            r.headers_mut()
                .insert("cookie", cookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "non-admin enroll → 403"
    );

    // Admin → 201 + enrollment_token.
    let (ajwt, _) = session_for_admin(&db, "test-secret", "wid_admin", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);
    let resp = app
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"a","region":"local","l2_domain":"a.local"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let j = body_json(resp).await;
    assert!(j["enrollment_token"].as_str().unwrap().starts_with("ent_"));
    assert!(j["agent_id"].is_string());
}

#[tokio::test]
async fn register_validates_token_and_appears_in_regions() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (ajwt, _) = session_for_admin(&db, "test-secret", "wid_admin", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"edge","region":"us","l2_domain":"us.example.com"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    // Wrong token → 401.
    let bad = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            "ent_wrong",
            serde_json::json!({"agent_id":agent_id,"region":"us","l2_domain":"us.example.com","ws_url":"ws://1.2.3.4:8443","tcp_url":"tcp://1.2.3.4:8843","quic_url":"quic://1.2.3.4:8844","kcp_url":"kcp://1.2.3.4:8845"}),
        ))
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED, "wrong token → 401");

    // Right token → 200.
    let ok = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            &token,
            serde_json::json!({"agent_id":agent_id,"region":"us","l2_domain":"us.example.com","ws_url":"ws://1.2.3.4:8443","tcp_url":"tcp://1.2.3.4:8843","quic_url":"quic://1.2.3.4:8844","kcp_url":"kcp://1.2.3.4:8845"}),
        ))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Appears in /v1/regions.
    let regions = app
        .oneshot(
            Request::builder()
                .uri("/v1/regions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let rj = body_json(regions).await;
    let arr = rj["regions"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["agent_id"], agent_id);
    assert_eq!(arr[0]["ws_url"], "ws://1.2.3.4:8443");
    assert_eq!(arr[0]["tcp_url"], "tcp://1.2.3.4:8843");
    assert_eq!(arr[0]["quic_url"], "quic://1.2.3.4:8844");
    assert_eq!(arr[0]["kcp_url"], "kcp://1.2.3.4:8845");
}

#[tokio::test]
async fn verify_hits_and_misses() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (agent_id, agent_token) = online_agent_credentials(&app, &db, "wid_verify_admin").await;
    let u = db.upsert_user("wid_v", None, None, false, 0).await.unwrap();
    db.insert_tunnel(
        u.id,
        &agent_id,
        "myapp",
        "https://myapp.a.example.com",
        "http",
        "the_tok",
        1,
    )
    .await
    .unwrap();

    let (_, other_token) = online_agent_credentials(&app, &db, "wid_other_agent_admin").await;
    for credential in [None, Some("invalid"), Some(other_token.as_str())] {
        let body = serde_json::json!({"auth_token":"the_tok","subdomain":"myapp"});
        let request = match credential {
            Some(token) => json_post_bearer("/v1/control/tunnels/verify", token, body),
            None => json_post("/v1/control/tunnels/verify", body),
        };
        let denied = app.clone().oneshot(request).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(denied).await["ok"], false);
    }

    let hit = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"the_tok","subdomain":"myapp"}),
        ))
        .await
        .unwrap();
    let hj = body_json(hit).await;
    assert_eq!(hj["ok"], true);
    assert_eq!(hj["wid_sub"], "wid_v");
    assert_eq!(hj["subdomain"], "myapp");

    let miss = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"nope","subdomain":"myapp"}),
        ))
        .await
        .unwrap();
    assert_eq!(body_json(miss).await["ok"], false);

    // Right token, wrong subdomain → false.
    let wrong_sub = app
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"the_tok","subdomain":"other"}),
        ))
        .await
        .unwrap();
    assert_eq!(body_json(wrong_sub).await["ok"], false);
}

#[tokio::test]
async fn lease_generations_fence_stale_cleanup_and_cannot_resurrect() {
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (agent_id, agent_token) = online_agent_credentials(&app, &db, "wid_lease_admin").await;
    let user = db
        .upsert_user("wid_lease", None, None, false, 0)
        .await
        .unwrap();
    db.insert_tunnel(
        user.id,
        &agent_id,
        "lease",
        "https://lease.a.example.com",
        "http",
        "lease-token",
        1,
    )
    .await
    .unwrap();
    let acquire = |session: &str| {
        json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"lease-token", "subdomain":"lease", "protocol":"http", "session_id":session}),
        )
    };
    let first_session = uuid::Uuid::new_v4().to_string();
    let second_session = uuid::Uuid::new_v4().to_string();
    let (first, second) = tokio::join!(
        app.clone().oneshot(acquire(&first_session)),
        app.clone().oneshot(acquire(&second_session))
    );
    let first = body_json(first.unwrap()).await["lease"].clone();
    let second = body_json(second.unwrap()).await["lease"].clone();
    let (old, current) = if first["generation"].as_i64() < second["generation"].as_i64() {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(old["generation"], 1);
    assert_eq!(current["generation"], 2);
    let transition = |lease: &serde_json::Value, action: &str| {
        json_post_bearer(
            "/v1/control/tunnels/lease",
            &agent_token,
            serde_json::json!({"lease":lease,"action":action}),
        )
    };
    for action in ["ready", "renew", "release"] {
        assert_eq!(
            app.clone()
                .oneshot(transition(&old, action))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
    }
    // Renew cannot publish an unprepared session.
    assert_eq!(
        app.clone()
            .oneshot(transition(&current, "renew"))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(transition(&current, "ready"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let retry = body_json(
        app.clone()
            .oneshot(acquire(current["session_id"].as_str().unwrap()))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(retry["lease"]["generation"], current["generation"]);
    assert_eq!(
        app.clone()
            .oneshot(acquire(old["session_id"].as_str().unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(transition(&current, "renew"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let mut forged = current.clone();
    forged["session_id"] = serde_json::json!(uuid::Uuid::new_v4().to_string());
    assert_eq!(
        app.clone()
            .oneshot(transition(&forged, "release"))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(transition(&current, "release"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert!(
        db.find_tunnel_by_token("lease-token")
            .await
            .unwrap()
            .is_some()
    );
    let (other_id, other_token) =
        online_agent_credentials(&app, &db, "wid_lease_other_admin").await;
    sqlx::query("UPDATE tunnels SET node_id = ? WHERE auth_token = 'lease-token'")
        .bind(&other_id)
        .execute(&db.pool)
        .await
        .unwrap();
    // Latest generation was released, but an older grant may still be alive.
    let other = app.clone().oneshot(json_post_bearer("/v1/control/tunnels/verify", &other_token,
        serde_json::json!({"auth_token":"lease-token","subdomain":"lease","protocol":"http","session_id":uuid::Uuid::new_v4().to_string()})))
        .await.unwrap();
    assert_eq!(other.status(), StatusCode::CONFLICT);
    sqlx::query("UPDATE tunnels SET node_id = ? WHERE auth_token = 'lease-token'")
        .bind(&agent_id)
        .execute(&db.pool)
        .await
        .unwrap();
    for action in ["ready", "renew", "release"] {
        assert_eq!(
            app.clone()
                .oneshot(transition(&current, action))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        app.clone()
            .oneshot(acquire(current["session_id"].as_str().unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    // A managed tunnel never falls back to an old Agent's unleased verify.
    assert_eq!(
        app.clone()
            .oneshot(json_post_bearer(
                "/v1/control/tunnels/verify",
                &agent_token,
                serde_json::json!({"auth_token":"lease-token","subdomain":"lease"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let next = body_json(
        app.clone()
            .oneshot(acquire(&uuid::Uuid::new_v4().to_string()))
            .await
            .unwrap(),
    )
    .await["lease"]
        .clone();
    assert_eq!(next["generation"], 3);
    sqlx::query("UPDATE tunnel_sessions SET expires_at = 0 WHERE generation = 3")
        .execute(&db.pool)
        .await
        .unwrap();
    for action in ["ready", "renew"] {
        assert_eq!(
            app.clone()
                .oneshot(transition(&next, action))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
    }
    let next = body_json(
        app.clone()
            .oneshot(acquire(&uuid::Uuid::new_v4().to_string()))
            .await
            .unwrap(),
    )
    .await["lease"]
        .clone();
    sqlx::query("UPDATE tunnels SET review_status = 'suspended' WHERE auth_token = 'lease-token'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        app.clone()
            .oneshot(transition(&next, "ready"))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    sqlx::query("UPDATE tunnels SET review_status = 'approved' WHERE auth_token = 'lease-token'")
        .execute(&db.pool)
        .await
        .unwrap();
    let restarted = star_control::control_router(star_control::WebState {
        cp: std::sync::Arc::new(star_control::agents::ControlPlane::new(None)),
        db: db.clone(),
        config: std::sync::Arc::new(star_control::config::ServerConfig::from_env()),
        wid_cache: std::sync::Arc::new(star_control::widauth::TokenCache::new()),
    });
    assert_eq!(
        restarted
            .clone()
            .oneshot(transition(&next, "ready"))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        restarted
            .oneshot(acquire(&uuid::Uuid::new_v4().to_string()))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn heartbeat_touches_tunnel_last_seen() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (ajwt, admin_id) = session_for_admin(&db, "test-secret", "wid_admin", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    // Enroll + register an agent so heartbeat auth passes.
    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"e","region":"local","l2_domain":"a.local"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    let u = db
        .upsert_user("wid_hb", None, None, false, 0)
        .await
        .unwrap();
    db.insert_tunnel(
        u.id,
        &agent_id,
        "live",
        "https://live.a.local",
        "http",
        "lt",
        1,
    )
    .await
    .unwrap();

    let hb = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/heartbeat",
            &token,
            serde_json::json!({"agent_id":agent_id,"active_subdomains":["live"]}),
        ))
        .await
        .unwrap();
    assert_eq!(hb.status(), StatusCode::OK);

    let t = db.list_tunnels_by_owner(u.id).await.unwrap();
    assert!(t[0].last_seen.is_some(), "heartbeat must set last_seen");

    db.apply_moderation_action(
        t[0].id,
        "suspended",
        "block",
        "test suspension",
        admin_id,
        None,
        2,
    )
    .await
    .unwrap();
    let revoked = app
        .oneshot(json_post_bearer(
            "/v1/control/heartbeat",
            &token,
            serde_json::json!({
                "agent_id": agent_id,
                "active_subdomains": ["live"],
                "active_tunnel_ids": [t[0].id],
            }),
        ))
        .await
        .unwrap();
    let revoked_json = body_json(revoked).await;
    assert_eq!(revoked_json["revoked_tunnel_ids"][0], t[0].id);
}

#[tokio::test]
async fn post_tunnels_auto_agent_resolves_to_online_agent() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (ajwt, _) = session_for_admin(&db, "test-secret", "wid_admin", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    // Enroll + register an agent so it is online.
    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"edge","region":"us","l2_domain":"us.example.com"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    let reg = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            &token,
            serde_json::json!({"agent_id":agent_id,"region":"us","l2_domain":"us.example.com","ws_url":"ws://1.2.3.4:8443"}),
        ))
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::OK);

    // POST /v1/tunnels with agent_id:"auto" → 201 + tunnel bound to that agent.
    let (jwt, _) = session_for(&db, "test-secret", "wid_user").await;
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    let resp = app
        .oneshot({
            let mut r = json_post(
                "/v1/tunnels",
                serde_json::json!({"subdomain":"myapp","agent_id":"auto","protocol":"http"}),
            );
            r.headers_mut()
                .insert("cookie", cookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "auto agent must resolve to the online agent"
    );
    let body = body_json(resp).await;
    assert_eq!(
        body["tunnel"]["node_id"], agent_id,
        "tunnel must be bound to the online agent"
    );
    assert_eq!(
        body["subdomain"], "myapp",
        "response must carry the canonical subdomain"
    );
    assert!(body["authtoken"].is_string());
}

/// `POST /v1/connect` resolves connection info from a tunnel token, no W-ID.
///
/// Enroll + register an agent (advertising a `wss://` ws_url), seed a tunnel
/// whose `node_id` is that agent with a known `auth_token`, then:
///   - known token + online agent → 200 with ws_url + subdomain + public_url + protocol;
///   - unknown token → 404.
#[tokio::test]
async fn connect_resolves_tunnel_token_to_ws_url() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (ajwt, _) = session_for_admin(&db, "test-secret", "wid_admin_connect", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    // Enroll + register an agent so it is online with an advertised ws_url.
    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"edge","region":"us","l2_domain":"http.vg"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    let advertised_ws = "wss://http.vg";
    let advertised_tcp = "tcp://http.vg:8843";
    let advertised_quic = "quic://http.vg:8844";
    let advertised_kcp = "kcp://http.vg:8845";
    let reg = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            &token,
            serde_json::json!({
                "agent_id": agent_id,
                "region": "us",
                "l2_domain": "http.vg",
                "ws_url": advertised_ws,
                "tcp_url": advertised_tcp,
                "quic_url": advertised_quic,
                "kcp_url": advertised_kcp,
            }),
        ))
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::OK);

    // Seed a tunnel bound to that agent with a known connection token.
    let owner = db
        .upsert_user("wid_connect_owner", None, None, false, 0)
        .await
        .unwrap();
    db.insert_tunnel(
        owner.id,
        &agent_id,
        "demo",
        "https://demo.http.vg",
        "http",
        "TOK",
        1,
    )
    .await
    .unwrap();

    // Known token + online agent → 200 with the connection info.
    let ok = app
        .clone()
        .oneshot(json_post(
            "/v1/connect",
            serde_json::json!({"auth_token": "TOK"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        ok.status(),
        StatusCode::OK,
        "known token + online agent → 200"
    );
    let oj = body_json(ok).await;
    assert_eq!(
        oj["ws_url"], advertised_ws,
        "must return the agent's advertised ws_url"
    );
    assert_eq!(
        oj["tcp_url"], advertised_tcp,
        "must return the agent's advertised raw TCP URL"
    );
    assert_eq!(
        oj["quic_url"], advertised_quic,
        "must return the agent's advertised QUIC URL"
    );
    assert_eq!(
        oj["kcp_url"], advertised_kcp,
        "must return the agent's advertised KCP URL"
    );
    assert_eq!(oj["subdomain"], "demo");
    assert_eq!(oj["public_url"], "https://demo.http.vg");
    assert_eq!(oj["protocol"], "http");

    // Unknown token → 404.
    let miss = app
        .oneshot(json_post(
            "/v1/connect",
            serde_json::json!({"auth_token": "nope"}),
        ))
        .await
        .unwrap();
    assert_eq!(miss.status(), StatusCode::NOT_FOUND, "unknown token → 404");
}

/// Known token but the bound agent is offline (never registered) → 404.
#[tokio::test]
async fn connect_returns_404_when_agent_offline() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;

    // Seed a tunnel bound to an agent that is NOT in the online registry.
    let owner = db
        .upsert_user("wid_offline_owner", None, None, false, 0)
        .await
        .unwrap();
    db.insert_tunnel(
        owner.id,
        "agent-never-online",
        "demo",
        "https://demo.http.vg",
        "http",
        "TOK_OFFLINE",
        1,
    )
    .await
    .unwrap();

    let resp = app
        .oneshot(json_post(
            "/v1/connect",
            serde_json::json!({"auth_token": "TOK_OFFLINE"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND, "offline agent → 404");
}

/// `GET /start.sh` is public and serves the one-click installer script.
///
/// 200 + shell-script content type, and the body must contain the load-bearing
/// fragments: the `--token` flag and the foreground `star http` invocation.
#[tokio::test]
async fn start_sh_is_public_and_serves_script() {
    let app = star_control::test_support::control_router_for_tests().await;

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/start.sh")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "GET /start.sh must be public 200"
    );

    let ct = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        ct.starts_with("text/x-shellscript"),
        "content-type must be a shell script, got: {ct}"
    );

    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        body.contains("--token"),
        "script must reference the --token flag"
    );
    assert!(body.contains("star http"), "script must invoke `star http`");
}

#[tokio::test]
async fn post_tunnels_without_auth_is_401() {
    let app = star_control::test_support::control_router_for_tests().await;
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tunnels")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"subdomain":"x","agent_id":"a","protocol":"http"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "POST /v1/tunnels with neither cookie nor bearer must be 401"
    );
}

#[tokio::test]
async fn tunnel_setup_requires_wid_bearer_and_consume_rejects_malformed_or_replayed_codes() {
    let (app, db) = star_control::test_support::control_router_and_db_with_wid_token(
        "test-wid-access-token",
        "wid_setup_user",
    )
    .await;
    let (session, owner_id) = session_for(&db, "test-secret", "wid_setup_user").await;
    let _agent = online_agent_with_db(&app, &db).await;

    let session_only = app
        .clone()
        .oneshot({
            let mut request = json_post(
                "/v1/tunnel-setups",
                serde_json::json!({"subdomain":"bench-test"}),
            );
            request
                .headers_mut()
                .insert("cookie", format!("star_session={session}").parse().unwrap());
            request
        })
        .await
        .unwrap();
    assert_eq!(session_only.status(), StatusCode::UNAUTHORIZED);

    let mint = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/tunnel-setups",
            "test-wid-access-token",
            serde_json::json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(mint.status(), StatusCode::OK);
    assert_eq!(mint.headers()["cache-control"], "no-store");
    assert_eq!(mint.headers()["referrer-policy"], "no-referrer");
    let minted = body_json(mint).await;
    assert_eq!(minted["schema_version"], "star.tunnel.setup.v1");
    assert_eq!(minted["membership"]["tier"], "member");
    assert_eq!(minted["membership"]["source"], "login-promotion");
    assert_eq!(minted["membership"]["persistent_tunnels"], true);
    assert!(minted["membership"]["expires_at"].is_null());
    let setup_code = minted["setup_code"].as_str().unwrap();
    assert_eq!(setup_code.len(), 64);
    let code_hash = star_control::agents::sha256_hex(setup_code);
    assert!(db.tunnel_setup_status(setup_code).await.unwrap().is_none());
    assert!(db.tunnel_setup_status(&code_hash).await.unwrap().is_some());

    let created = app
        .clone()
        .oneshot(json_post(
            "/v1/tunnel-setups/consume",
            serde_json::json!({"setup_code":setup_code}),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    assert_eq!(created.headers()["cache-control"], "no-store");
    assert_eq!(created.headers()["referrer-policy"], "no-referrer");
    let authorization = body_json(created).await;
    assert_eq!(
        authorization["schema_version"],
        "star.tunnel.authorization.v1"
    );
    assert_eq!(authorization["subdomain"], minted["subdomain"]);
    assert!(
        authorization["public_url"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
    assert_eq!(authorization["authtoken"].as_str().unwrap().len(), 32);
    assert_eq!(authorization["persistent"], true);
    assert_eq!(authorization["tunnel_id"], authorization["tunnel"]["id"]);

    let replay = app
        .clone()
        .oneshot(json_post(
            "/v1/tunnel-setups/consume",
            serde_json::json!({"setup_code":setup_code}),
        ))
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::NOT_FOUND);
    let owned = db.list_tunnels_by_owner(owner_id).await.unwrap();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].subdomain, minted["subdomain"]);

    let malformed = app
        .clone()
        .oneshot(json_post(
            "/v1/tunnel-setups/consume",
            serde_json::json!({"setup_code":"bad"}),
        ))
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    let unknown = app
        .oneshot(json_post(
            "/v1/tunnel-setups/consume",
            serde_json::json!({"setup_code":"a".repeat(64)}),
        ))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tunnels_list_is_owner_scoped() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (jwt, uid) = session_for(&db, "test-secret", "wid_owner").await;
    db.insert_tunnel(
        uid,
        "nodeA",
        "myapp",
        "https://myapp.a.example.com",
        "http",
        "tok",
        1,
    )
    .await
    .unwrap();

    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/tunnels")
                .header("cookie", cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["tunnels"].as_array().unwrap().len(), 1);
    assert_eq!(json["tunnels"][0]["subdomain"], "myapp");
}

#[tokio::test]
async fn audit_ingest_then_owner_query_is_scoped() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (ajwt, _) = session_for_admin(&db, "test-secret", "wid_admin", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    // Enroll + register an agent so the audit-ingest bearer is valid.
    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"edge","region":"us","l2_domain":"us.example.com"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    // Owner U with a tunnel subdomain "demo".
    let owner = db
        .upsert_user("wid_owner_audit", None, None, false, 0)
        .await
        .unwrap();
    db.insert_tunnel(
        owner.id,
        &agent_id,
        "demo",
        "https://demo.us.example.com",
        "http",
        "tk",
        1,
    )
    .await
    .unwrap();

    // Wrong bearer → 401.
    let bad = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/audit",
            "ent_wrong",
            serde_json::json!({
                "agent_id": agent_id,
                "events": [{
                    "ts": 1000, "subdomain": "demo", "wid_sub": "visitor1",
                    "method": "GET", "host": "demo.us.example.com", "path": "/api/x?token=<redacted>",
                    "status": 200, "req_bytes": 12, "resp_bytes": 34, "latency_ms": 7, "caller_ip": "1.2.3.4"
                }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        bad.status(),
        StatusCode::UNAUTHORIZED,
        "wrong agent bearer → 401"
    );

    // Valid bearer → 200 + accepted:1.
    let ingest = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/audit",
            &token,
            serde_json::json!({
                "agent_id": agent_id,
                "events": [{
                    "ts": 1000, "subdomain": "demo", "wid_sub": "visitor1",
                    "method": "GET", "host": "demo.us.example.com", "path": "/api/x?token=<redacted>",
                    "status": 200, "req_bytes": 12, "resp_bytes": 34, "latency_ms": 7, "caller_ip": "1.2.3.4"
                }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(ingest.status(), StatusCode::OK);
    assert_eq!(body_json(ingest).await["accepted"], 1);

    // Owner sees the event via GET /v1/audit.
    let (jwt, _) = session_for(&db, "test-secret", "wid_owner_audit").await;
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    let mine = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/audit?limit=50")
                .header("cookie", cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mine.status(), StatusCode::OK);
    let mj = body_json(mine).await;
    assert_eq!(mj["total"], 1, "owner must see their tunnel's audit event");
    assert_eq!(mj["events"][0]["subdomain"], "demo");
    assert_eq!(mj["events"][0]["method"], "GET");
    assert_eq!(mj["events"][0]["status"], 200);
    // Raw visitor subject is never returned — only a hashed token.
    let h = mj["events"][0]["wid_sub_hash"].as_str().unwrap();
    assert_eq!(
        h.len(),
        64,
        "wid_sub_hash is a hex HMAC, not the raw subject"
    );
    assert_ne!(h, "visitor1");

    // A different user sees 0.
    let (other_jwt, _) = session_for(&db, "test-secret", "wid_other_audit").await;
    let other_cookie = Cookie::new(star_control::auth::SESSION_COOKIE, other_jwt);
    let theirs = app
        .oneshot(
            Request::builder()
                .uri("/v1/audit?limit=50")
                .header("cookie", other_cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(theirs.status(), StatusCode::OK);
    assert_eq!(
        body_json(theirs).await["total"],
        0,
        "non-owner must see no events"
    );
}

/// Regression: cross-agent attribution-forgery gap.
///
/// agentA owns subdomain "blogA". agentB is a separate enrolled agent.
/// When agentB submits an audit event claiming subdomain "blogA", the control
/// plane must refuse to attribute it (accepted:0) and the victim's owner must
/// see 0 events. When agentA submits the same event it is accepted:1 and is
/// visible to the owner.
#[tokio::test]
async fn audit_ingest_cross_agent_forgery_is_blocked() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (ajwt, _) = session_for_admin(&db, "test-secret", "wid_admin_forgery", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    // Helper: enroll + register an agent, return (agent_id, enrollment_token).
    async fn enroll_and_register(
        app: &axum::Router,
        db: &star_control::db::Db,
        acookie: &axum_extra::extract::cookie::Cookie<'_>,
        name: &str,
    ) -> (String, String) {
        use tower::ServiceExt;
        let enroll = app
            .clone()
            .oneshot({
                let mut r = json_post(
                    "/v1/agents/enroll",
                    serde_json::json!({"name": name, "region": "us", "l2_domain": "us.example.com"}),
                );
                r.headers_mut()
                    .insert("cookie", acookie.to_string().parse().unwrap());
                r
            })
            .await
            .unwrap();
        let j = body_json(enroll).await;
        let agent_id = j["agent_id"].as_str().unwrap().to_string();
        let token = j["enrollment_token"].as_str().unwrap().to_string();

        // Register so the enrollment-token bearer is valid.
        let reg = app
            .clone()
            .oneshot(json_post_bearer(
                "/v1/control/register",
                &token,
                serde_json::json!({
                    "agent_id": agent_id,
                    "region": "us",
                    "l2_domain": "us.example.com",
                    "ws_url": format!("ws://10.0.0.1:8443/{agent_id}"),
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            reg.status(),
            StatusCode::OK,
            "register must succeed for {name}"
        );
        let _ = db; // satisfy unused warning
        (agent_id, token)
    }

    let (agent_a_id, token_a) = enroll_and_register(&app, &db, &acookie, "agentA").await;
    let (agent_b_id, token_b) = enroll_and_register(&app, &db, &acookie, "agentB").await;

    // agentA owns subdomain "blogA".
    let owner = db
        .upsert_user("wid_bloga_owner", None, None, false, 0)
        .await
        .unwrap();
    db.insert_tunnel(
        owner.id,
        &agent_a_id,
        "blogA",
        "https://blogA.us.example.com",
        "http",
        "tok_bloga",
        1,
    )
    .await
    .unwrap();

    // ── forgery attempt ────────────────────────────────────────────────────────
    // agentB POSTs an event claiming subdomain "blogA" using agentB's bearer.
    let forge = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/audit",
            &token_b,
            serde_json::json!({
                "agent_id": agent_b_id,
                "events": [{
                    "ts": 2000, "subdomain": "blogA", "wid_sub": null,
                    "method": "GET", "host": "blogA.us.example.com", "path": "/secret",
                    "status": 200, "req_bytes": 1, "resp_bytes": 1, "latency_ms": 1
                }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        forge.status(),
        StatusCode::OK,
        "forgery POST must return 200"
    );
    let fj = body_json(forge).await;
    assert_eq!(
        fj["accepted"], 0,
        "cross-agent event must be skipped (accepted:0), got: {fj}"
    );

    // Owner sees 0 events (the forged event was not persisted under their id).
    let (owner_jwt, _) = session_for(&db, "test-secret", "wid_bloga_owner").await;
    let owner_cookie = Cookie::new(star_control::auth::SESSION_COOKIE, owner_jwt);
    let victim_view = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/audit?limit=50")
                .header("cookie", owner_cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(victim_view.status(), StatusCode::OK);
    let vj = body_json(victim_view).await;
    assert_eq!(
        vj["total"], 0,
        "victim owner must see 0 events after forgery attempt, got: {vj}"
    );

    // ── legitimate ingest ─────────────────────────────────────────────────────
    // agentA (the real owner of "blogA") POSTs the same event → accepted:1.
    let legit = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/audit",
            &token_a,
            serde_json::json!({
                "agent_id": agent_a_id,
                "events": [{
                    "ts": 3000, "subdomain": "blogA", "wid_sub": null,
                    "method": "GET", "host": "blogA.us.example.com", "path": "/home",
                    "status": 200, "req_bytes": 5, "resp_bytes": 50, "latency_ms": 3
                }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        legit.status(),
        StatusCode::OK,
        "legitimate ingest must return 200"
    );
    let lj = body_json(legit).await;
    assert_eq!(
        lj["accepted"], 1,
        "legitimate event from owning agent must be accepted:1, got: {lj}"
    );

    // Owner now sees exactly 1 event.
    let (owner_jwt2, _) = session_for(&db, "test-secret", "wid_bloga_owner").await;
    let owner_cookie2 = Cookie::new(star_control::auth::SESSION_COOKIE, owner_jwt2);
    let final_view = app
        .oneshot(
            Request::builder()
                .uri("/v1/audit?limit=50")
                .header("cookie", owner_cookie2.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(final_view.status(), StatusCode::OK);
    let fjv = body_json(final_view).await;
    assert_eq!(
        fjv["total"], 1,
        "owner must see exactly 1 event (the legitimate one), got: {fjv}"
    );
    assert_eq!(fjv["events"][0]["subdomain"], "blogA");
    assert_eq!(fjv["events"][0]["agent_id"], agent_a_id);
}

/// Build a control router + db with a custom `max_tunnels_per_user` quota,
/// without mutating any process-global env var (so it is safe under the
/// parallel test runner). Mirrors `test_support::control_router_and_db_for_tests`.
async fn app_db_with_max_tunnels(max: usize) -> (axum::Router, star_control::db::Db) {
    use std::sync::Arc;
    let db = star_control::db::Db::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut cfg = star_control::config::ServerConfig::from_env();
    cfg.web.jwt_secret = "test-secret".into();
    cfg.web.public_url = "http://localhost:8443".into();
    cfg.limits.max_tunnels_per_user = max;
    let state = star_control::WebState {
        cp: Arc::new(star_control::agents::ControlPlane::new(None)),
        db: db.clone(),
        config: Arc::new(cfg),
        wid_cache: Arc::new(star_control::widauth::TokenCache::new()),
    };
    (star_control::control_router(state), db)
}

/// Enroll + register an agent (admin-gated) so it is online; returns `agent_id`.
async fn online_agent_with_db(app: &axum::Router, db: &star_control::db::Db) -> String {
    use tower::ServiceExt;
    let (ajwt, _) = session_for_admin(db, "test-secret", "wid_quota_admin", true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"edge","region":"us","l2_domain":"us.example.com"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    let reg = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            &token,
            serde_json::json!({
                "agent_id": agent_id,
                "region": "us",
                "l2_domain": "us.example.com",
                "ws_url": "ws://1.2.3.4:8443",
            }),
        ))
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::OK, "agent must register online");
    agent_id
}

/// POST /v1/tunnels as `cookie`'s user for `subdomain` bound to the online agent.
async fn create_tunnel(
    app: &axum::Router,
    cookie: &Cookie<'static>,
    subdomain: &str,
) -> axum::response::Response {
    use tower::ServiceExt;
    app.clone()
        .oneshot({
            let mut r = json_post(
                "/v1/tunnels",
                serde_json::json!({"subdomain": subdomain, "agent_id": "auto", "protocol": "http"}),
            );
            r.headers_mut()
                .insert("cookie", cookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn tunnel_quota_enforced_at_limit() {
    // max_tunnels_per_user = 2: the first two creations succeed (201), the third
    // is rejected with 429 + the quota error envelope.
    let (app, db) = app_db_with_max_tunnels(2).await;
    let _agent = online_agent_with_db(&app, &db).await;

    let (jwt, _uid) = session_for(&db, "test-secret", "wid_quota_user").await;
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);

    for i in 0..2 {
        let r = create_tunnel(&app, &cookie, &format!("ok{i}")).await;
        assert_eq!(
            r.status(),
            StatusCode::CREATED,
            "tunnel #{} should be created under the quota",
            i + 1
        );
    }

    let over = create_tunnel(&app, &cookie, "overflow").await;
    assert_eq!(
        over.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "creating past the quota must be 429"
    );
    let body = body_json(over).await;
    assert_eq!(body["error"], "tunnel quota exceeded");
    assert_eq!(body["limit"], 2);
    assert_eq!(body["current"], 2);
}

#[tokio::test]
async fn moderation_report_screenshot_and_admin_actions_enforce_access() {
    use tower::ServiceExt;

    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (agent_id, agent_token) =
        online_agent_credentials(&app, &db, "wid_review_agent_admin").await;
    let owner = db
        .upsert_user("wid_review_owner", None, None, false, 0)
        .await
        .unwrap();
    let tunnel = db
        .insert_tunnel(
            owner.id,
            &agent_id,
            "review-me",
            "https://review-me.us.example.com",
            "http",
            "review_token",
            1,
        )
        .await
        .unwrap();

    let report = app
        .clone()
        .oneshot({
            let mut request = json_post(
                "/v1/reports",
                serde_json::json!({
                    "site": tunnel.public_url,
                    "reason": "phishing_or_fraud",
                    "details": "This page impersonates a payment service.",
                    "screenshot_base64": "iVBORw0KGgpyZXZpZXc=",
                    "screenshot_content_type": "image/png"
                }),
            );
            request
                .headers_mut()
                .insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
            request
        })
        .await
        .unwrap();
    assert_eq!(report.status(), StatusCode::CREATED);
    let report_json = body_json(report).await;
    assert_eq!(report_json["status"], "manual_review");
    let screenshot_id = report_json["screenshot_id"].as_i64().unwrap();

    // A report queues review without interrupting service.
    let verify = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"review_token","subdomain":"review-me"}),
        ))
        .await
        .unwrap();
    assert_eq!(body_json(verify).await["ok"], true);

    let (user_jwt, _) = session_for(&db, "test-secret", "wid_review_owner").await;
    let user_cookie = Cookie::new(star_control::auth::SESSION_COOKIE, user_jwt);
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/moderation")
                .header("cookie", user_cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let (admin_jwt, _) = session_for_admin(&db, "test-secret", "wid_review_admin", true).await;
    let admin_cookie = Cookie::new(star_control::auth::SESSION_COOKIE, admin_jwt);
    let overview = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/moderation")
                .header("cookie", admin_cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(overview.status(), StatusCode::OK);
    let overview_json = body_json(overview).await;
    let row = overview_json["tunnels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == tunnel.id)
        .unwrap();
    assert_eq!(row["review_status"], "manual_review");
    assert_eq!(row["latest_screenshot_id"], screenshot_id);

    let screenshot = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/admin/moderation/screenshots/{screenshot_id}"))
                .header("cookie", admin_cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(screenshot.status(), StatusCode::OK);
    assert_eq!(
        screenshot
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("image/png")
    );
    let bytes = axum::body::to_bytes(screenshot.into_body(), 1024)
        .await
        .unwrap();
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let suspended = app
        .clone()
        .oneshot({
            let mut request = json_post(
                &format!("/v1/admin/moderation/tunnels/{}/suspend", tunnel.id),
                serde_json::json!({
                    "reason": "confirmed phishing",
                    "screenshot_id": screenshot_id,
                }),
            );
            request
                .headers_mut()
                .insert("cookie", admin_cookie.to_string().parse().unwrap());
            request
        })
        .await
        .unwrap();
    assert_eq!(suspended.status(), StatusCode::OK);

    let denied_verify = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"review_token","subdomain":"review-me"}),
        ))
        .await
        .unwrap();
    let denied_json = body_json(denied_verify).await;
    assert_eq!(denied_json["ok"], false);
    assert_eq!(denied_json["error"], "suspended");

    let denied_connect = app
        .clone()
        .oneshot(json_post(
            "/v1/connect",
            serde_json::json!({"auth_token":"review_token"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        denied_connect.status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );

    let restored = app
        .clone()
        .oneshot({
            let mut request = json_post(
                &format!("/v1/admin/moderation/tunnels/{}/restore", tunnel.id),
                serde_json::json!({"reason":"appeal accepted"}),
            );
            request
                .headers_mut()
                .insert("cookie", admin_cookie.to_string().parse().unwrap());
            request
        })
        .await
        .unwrap();
    assert_eq!(restored.status(), StatusCode::OK);
    let restored_verify = app
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token":"review_token","subdomain":"review-me"}),
        ))
        .await
        .unwrap();
    assert_eq!(body_json(restored_verify).await["ok"], true);

    if let Some(stored) = db.find_review_screenshot(screenshot_id).await.unwrap()
        && let Some(parent) = std::path::Path::new(&stored.storage_path).parent()
    {
        let _ = tokio::fs::remove_dir_all(parent).await;
    }
}

// ─── Guest temporary tunnels ─────────────────────────────────────────────────

/// Enroll + register an online agent using a unique admin wid so parallel tests
/// don't collide on session helpers.
async fn online_agent_named(
    app: &axum::Router,
    db: &star_control::db::Db,
    admin_wid: &str,
) -> String {
    online_agent_credentials(app, db, admin_wid).await.0
}

async fn online_agent_credentials(
    app: &axum::Router,
    db: &star_control::db::Db,
    admin_wid: &str,
) -> (String, String) {
    use tower::ServiceExt;
    let (ajwt, _) = session_for_admin(db, "test-secret", admin_wid, true).await;
    let acookie = Cookie::new(star_control::auth::SESSION_COOKIE, ajwt);

    let enroll = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/agents/enroll",
                serde_json::json!({"name":"edge","region":"us","l2_domain":"us.example.com"}),
            );
            r.headers_mut()
                .insert("cookie", acookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    let j = body_json(enroll).await;
    let agent_id = j["agent_id"].as_str().unwrap().to_string();
    let token = j["enrollment_token"].as_str().unwrap().to_string();

    let reg = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/register",
            &token,
            serde_json::json!({
                "agent_id": agent_id,
                "region": "us",
                "l2_domain": "us.example.com",
                "ws_url": "ws://9.9.9.9:8443",
            }),
        ))
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::OK);
    (agent_id, token)
}

#[tokio::test]
async fn temp_tunnel_anonymous_create_returns_tokens() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let agent_id = online_agent_named(&app, &db, "wid_temp_create_admin").await;

    let resp = app
        .clone()
        .oneshot(json_post(
            "/v1/tunnels/temp",
            serde_json::json!({"agent_id": "auto", "protocol": "http"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "anonymous temp create must be 201"
    );
    let j = body_json(resp).await;
    assert!(j["authtoken"].as_str().unwrap().len() >= 16);
    assert!(j["claim_token"].as_str().unwrap().len() >= 32);
    assert!(j["expires_at"].as_i64().unwrap() > 0);
    assert_eq!(j["is_temporary"], true);
    assert_eq!(j["tunnel"]["owner_user_id"], 0);
    assert_eq!(j["tunnel"]["is_temporary"], true);
    assert_eq!(j["tunnel"]["node_id"], agent_id);
    assert!(j["public_url"].as_str().unwrap().starts_with("https://"));
    assert_eq!(j["ws_url"], "ws://9.9.9.9:8443");
}

#[tokio::test]
async fn temp_tunnel_verify_works_while_unexpired() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (_agent, agent_token) = online_agent_credentials(&app, &db, "wid_temp_verify_admin").await;

    let created = app
        .clone()
        .oneshot(json_post("/v1/tunnels/temp", serde_json::json!({})))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let cj = body_json(created).await;
    let authtoken = cj["authtoken"].as_str().unwrap().to_string();
    let subdomain = cj["tunnel"]["subdomain"].as_str().unwrap().to_string();

    let hit = app
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token": authtoken, "subdomain": subdomain}),
        ))
        .await
        .unwrap();
    let hj = body_json(hit).await;
    assert_eq!(hj["ok"], true, "unexpired temp must verify ok: {hj}");
}

#[tokio::test]
async fn temp_tunnel_anonymous_claim_is_401() {
    use tower::ServiceExt;
    let app = star_control::test_support::control_router_for_tests().await;
    let resp = app
        .oneshot(json_post(
            "/v1/tunnels/claim",
            serde_json::json!({"claim_token": "anything"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "anonymous claim must be 401"
    );
}

#[tokio::test]
async fn temp_tunnel_claim_binds_to_user_and_lists() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let _agent = online_agent_named(&app, &db, "wid_temp_claim_admin").await;

    let created = app
        .clone()
        .oneshot(json_post("/v1/tunnels/temp", serde_json::json!({})))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let cj = body_json(created).await;
    let claim_token = cj["claim_token"].as_str().unwrap().to_string();
    let tunnel_id = cj["tunnel"]["id"].as_i64().unwrap();

    let (jwt, uid) = session_for(&db, "test-secret", "wid_claimer").await;
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);

    let claim = app
        .clone()
        .oneshot({
            let mut r = json_post(
                "/v1/tunnels/claim",
                serde_json::json!({"claim_token": claim_token}),
            );
            r.headers_mut()
                .insert("cookie", cookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(
        claim.status(),
        StatusCode::OK,
        "logged-in claim must be 200"
    );
    let claimed = body_json(claim).await;
    assert_eq!(claimed["tunnel"]["id"], tunnel_id);
    assert_eq!(claimed["tunnel"]["owner_user_id"], uid);
    assert_eq!(claimed["tunnel"]["is_temporary"], false);

    // Tunnel appears in GET /v1/tunnels for that user.
    let list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/tunnels")
                .header("cookie", cookie.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let lj = body_json(list).await;
    assert_eq!(lj["total"], 1);
    assert_eq!(lj["tunnels"][0]["id"], tunnel_id);

    // Re-claim same token → 404 (token cleared).
    let again = app
        .oneshot({
            let mut r = json_post(
                "/v1/tunnels/claim",
                serde_json::json!({"claim_token": claim_token}),
            );
            r.headers_mut()
                .insert("cookie", cookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert!(
        again.status() == StatusCode::NOT_FOUND || again.status() == StatusCode::CONFLICT,
        "re-claim must be 404/409, got {}",
        again.status()
    );
}

#[tokio::test]
async fn temp_tunnel_expired_cannot_claim_or_verify() {
    use tower::ServiceExt;
    let (app, db) = star_control::test_support::control_router_and_db_for_tests().await;
    let (agent_id, agent_token) = online_agent_credentials(&app, &db, "wid_temp_exp_admin").await;

    // Insert an already-expired temp tunnel directly.
    let past = 1_i64; // far in the past
    let t = db
        .insert_temp_tunnel(
            &agent_id,
            "oldexp",
            "https://oldexp.us.example.com",
            "http",
            "expired_auth",
            "expired_claim",
            past,
            None,
            past - 100,
        )
        .await
        .unwrap();
    assert!(t.is_expired(star_control::auth::now_secs_pub()));

    // Verify fails.
    let miss = app
        .clone()
        .oneshot(json_post_bearer(
            "/v1/control/tunnels/verify",
            &agent_token,
            serde_json::json!({"auth_token": "expired_auth", "subdomain": "oldexp"}),
        ))
        .await
        .unwrap();
    let mj = body_json(miss).await;
    assert_eq!(mj["ok"], false, "expired temp must not verify");

    // Claim fails with 410.
    let (jwt, _) = session_for(&db, "test-secret", "wid_exp_claimer").await;
    let cookie = Cookie::new(star_control::auth::SESSION_COOKIE, jwt);
    let claim = app
        .oneshot({
            let mut r = json_post(
                "/v1/tunnels/claim",
                serde_json::json!({"claim_token": "expired_claim"}),
            );
            r.headers_mut()
                .insert("cookie", cookie.to_string().parse().unwrap());
            r
        })
        .await
        .unwrap();
    // Sweeper may have deleted the row during verify (410→404 if deleted first).
    assert!(
        claim.status() == StatusCode::GONE || claim.status() == StatusCode::NOT_FOUND,
        "expired claim must be 410/404, got {}",
        claim.status()
    );
}

#[tokio::test]
async fn count_tunnels_by_owner_is_accurate() {
    let db = star_control::db::Db::connect("sqlite::memory:")
        .await
        .unwrap();
    let u = db
        .upsert_user("wid_count", None, None, false, 0)
        .await
        .unwrap();
    let other = db
        .upsert_user("wid_count_other", None, None, false, 0)
        .await
        .unwrap();

    assert_eq!(db.count_tunnels_by_owner(u.id).await.unwrap(), 0);

    db.insert_tunnel(u.id, "nodeA", "a", "https://a.example.com", "http", "t1", 1)
        .await
        .unwrap();
    assert_eq!(db.count_tunnels_by_owner(u.id).await.unwrap(), 1);

    db.insert_tunnel(
        u.id,
        "nodeB",
        "a",
        "https://a.b.example.com",
        "http",
        "t2",
        2,
    )
    .await
    .unwrap();
    assert_eq!(db.count_tunnels_by_owner(u.id).await.unwrap(), 2);

    // Another owner's tunnels are not counted (owner-scoped).
    db.insert_tunnel(
        other.id,
        "nodeA",
        "z",
        "https://z.example.com",
        "http",
        "t3",
        3,
    )
    .await
    .unwrap();
    assert_eq!(db.count_tunnels_by_owner(u.id).await.unwrap(), 2);
    assert_eq!(db.count_tunnels_by_owner(other.id).await.unwrap(), 1);
}
