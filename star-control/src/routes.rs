use crate::{WebState, auth, moderation, web_audit, web_connect, web_machines, web_tunnels};
use axum::{
    Router,
    extract::{DefaultBodyLimit, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, patch, post},
};
use serde::Deserialize;

/// The one-click tunnel installer script, served verbatim at `GET /start.sh`.
/// Path is relative to this source file (`src/routes.rs`), resolving to
/// `star-control/start.sh`.
const START_SH: &str = include_str!("../start.sh");

pub fn control_router(state: WebState) -> Router {
    // Base64 expands screenshots by ~4/3. Keep the public report upload limit
    // bounded while allowing the configured decoded-image ceiling plus JSON.
    let report_body_limit = state
        .config
        .moderation
        .max_screenshot_bytes
        .saturating_mul(2)
        .saturating_add(64 * 1024);
    let private = Router::new()
        .route("/v1/tunnel-setups", post(web_tunnels::create_setup))
        .route(
            "/v1/tunnel-setups/consume",
            post(web_tunnels::consume_setup),
        )
        .route(
            "/v1/machines",
            get(web_machines::list).post(web_machines::create),
        )
        .route(
            "/v1/machines/heartbeat",
            post(web_machines::machine_heartbeat),
        )
        .route(
            "/v1/machines/{id}",
            patch(web_machines::rename).delete(web_machines::delete),
        )
        .route(
            "/v1/machines/{id}/connect",
            post(web_machines::connect_machine),
        )
        .route("/v1/p2p/sessions", post(crate::p2p::create_session))
        .route("/v1/p2p/sessions/{id}", get(crate::p2p::get_session))
        .route(
            "/v1/p2p/sessions/{id}/answer",
            post(crate::p2p::answer_session),
        )
        .layer(axum::middleware::map_response(private_response_headers));

    // User-token endpoints (/v1/tunnels, /v1/agents) authenticate inside the
    // handler via `auth::resolve_user` (session cookie OR W-ID bearer), so they
    // live on the same router as the public/agent endpoints.
    let public = Router::new()
        .route("/v1/health", get(control_health))
        .route("/v1/internal/ondemand", get(ondemand_ask))
        .route("/v1/auth/login", get(auth::login))
        .route("/v1/auth/callback", get(auth::callback))
        .route("/v1/auth/me", get(auth::me))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/start.sh", get(serve_start_sh))
        // Dual discovery: fleet convention `/api/openapi.json` plus legacy `/v1/…`.
        .route("/openapi.json", get(crate::openapi::handler))
        .route("/api/openapi.json", get(crate::openapi::handler))
        .route("/v1/openapi.json", get(crate::openapi::handler))
        .route(
            "/v1/tunnels",
            get(web_tunnels::list).post(web_tunnels::create),
        )
        .route("/v1/tunnels/temp", post(web_tunnels::create_temp))
        .route("/v1/tunnels/claim", post(web_tunnels::claim))
        .route(
            "/v1/reports",
            post(moderation::create_report).layer(DefaultBodyLimit::max(report_body_limit)),
        )
        .route("/v1/admin/moderation", get(moderation::admin_overview))
        .route(
            "/v1/admin/moderation/tunnels/{id}/screenshot",
            post(moderation::admin_capture),
        )
        .route(
            "/v1/admin/moderation/tunnels/{id}/{action}",
            post(moderation::admin_action),
        )
        .route(
            "/v1/admin/moderation/screenshots/{id}",
            get(moderation::admin_screenshot),
        )
        .route("/v1/connect", post(web_connect::connect))
        .route("/v1/tunnels/route-binding", post(crate::ownership::bind))
        .route("/v1/routing/snapshot", get(crate::ownership::snapshot))
        .route("/v1/agents/{id}/drain", post(crate::ownership::drain))
        .route("/v1/audit", get(web_audit::list))
        .route("/v1/agents", get(crate::agents::handle_list_agents))
        .route("/v1/agents/enroll", post(crate::agents::handle_enroll))
        .route("/v1/regions", get(crate::agents::handle_list_regions))
        .route(
            "/v1/control/register",
            post(crate::agents::handle_register_agent),
        )
        .route(
            "/v1/control/heartbeat",
            post(crate::agents::handle_heartbeat_agent),
        )
        .route(
            "/v1/control/audit",
            post(crate::agents::handle_audit_ingest),
        )
        .route(
            "/v1/control/tunnels/verify",
            post(crate::agents::handle_verify),
        )
        .route(
            "/v1/control/tunnels/lease",
            post(crate::agents::handle_lease),
        );

    public.merge(private).with_state(state)
}

async fn private_response_headers(
    mut response: axum::response::Response,
) -> axum::response::Response {
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    response
}

/// GET /start.sh — the public one-click tunnel installer/launcher script.
///
/// Returned verbatim with a shell-script content type so `curl … | sh` works.
/// No auth: the script only carries the public bootstrap logic; the per-tunnel
/// token is supplied by the user on the command line, never embedded here.
async fn serve_start_sh() -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/x-shellscript; charset=utf-8",
        )],
        START_SH,
    )
}

async fn control_health(State(st): State<WebState>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let agents = st.cp.list_online_agents();
    const INFO: w_web_kit::HealthInfo =
        w_web_kit::HealthInfo::new("star-control", env!("CARGO_PKG_VERSION"), "unknown");
    axum::Json(w_web_kit::health_json_with(
        &INFO,
        serde_json::json!({
            "mode": "control",
            "agents": agents.len(),
        }),
    ))
    .into_response()
}

/// Query parameters for the Caddy on-demand-TLS ask endpoint.
#[derive(Deserialize)]
struct OndemandParams {
    domain: Option<String>,
}

/// GET /v1/internal/ondemand?domain=<fqdn>
///
/// Caddy calls this (with `?domain=<fqdn>`) before issuing an on-demand TLS
/// certificate. We allow (200) iff the requested FQDN is either:
///   (a) exactly a known agent's L2 apex (e.g. `http.vg`), or
///   (b) `<label>.<l2_domain>` where `label` maps to a real `tunnels` row.
///
/// Anything else gets a 404 so Caddy refuses the cert.
async fn ondemand_ask(
    State(st): State<WebState>,
    Query(params): Query<OndemandParams>,
) -> StatusCode {
    let domain = match params.domain.as_deref() {
        Some(d) if !d.is_empty() => d,
        _ => return StatusCode::BAD_REQUEST,
    };

    // Collect all known L2 apex domains from online agents in memory first
    // (fast path), then fall back to the DB agents table so we also accept
    // newly-enrolled-but-not-yet-online agents.
    //
    // We query the DB agents table rather than relying solely on the in-memory
    // registry so that a freshly-enrolled agent whose first heartbeat hasn't
    // arrived yet still works.
    let l2_domains: Vec<String> = {
        let db_agents = st.db.list_agents().await.unwrap_or_default();
        db_agents.into_iter().map(|a| a.l2_domain).collect()
    };

    for l2 in &l2_domains {
        // Case (a): exact match against the L2 apex.
        if domain == l2 {
            return StatusCode::OK;
        }

        // Case (b): `<label>.<l2>` — the label must exist as a tunnel subdomain.
        let prefix = format!(".{}", l2);
        if let Some(label) = domain.strip_suffix(&prefix) {
            // A label must be a single DNS label (no dots) and non-empty.
            if !label.is_empty() && !label.contains('.') {
                if st.db.tunnel_exists_for_subdomain(label).await {
                    return StatusCode::OK;
                }
                // Known L2 domain but no matching tunnel → deny immediately.
                return StatusCode::NOT_FOUND;
            }
        }
    }

    // No known L2 domain matched — not our namespace.
    StatusCode::NOT_FOUND
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// Seed an agent and a tunnel into the DB then exercise the ask gate.
    #[tokio::test]
    async fn ondemand_ask_gate() {
        let (router, db) = crate::test_support::control_router_and_db_for_tests().await;

        // Seed: register an agent with l2_domain = "http.vg"
        db.insert_agent(
            "agent-test",
            "test-node",
            "local",
            "http.vg",
            "dummy-hash",
            0,
        )
        .await
        .unwrap();

        // Seed: create a user + tunnel for subdomain "myapp"
        let user = db
            .upsert_user("wid_ondemand", Some("x@y.z"), Some("X"), false, 0)
            .await
            .unwrap();
        db.insert_tunnel(
            user.id,
            "agent-test",
            "myapp",
            "https://myapp.http.vg",
            "http",
            "tok_od",
            1,
        )
        .await
        .unwrap();

        // Helper: hit the endpoint and return the status code.
        let ask = |domain: &str| {
            let router = router.clone();
            let uri = format!("/v1/internal/ondemand?domain={}", domain);
            async move {
                router
                    .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };

        // (a) L2 apex → 200
        assert_eq!(ask("http.vg").await, StatusCode::OK);

        // (b) Known tunnel subdomain → 200
        assert_eq!(ask("myapp.http.vg").await, StatusCode::OK);

        // (c) Unknown subdomain under the right L2 → 404
        assert_eq!(ask("ghost.http.vg").await, StatusCode::NOT_FOUND);

        // (d) Completely unrelated domain → 404
        assert_eq!(ask("evil.com").await, StatusCode::NOT_FOUND);

        // (e) Missing domain param → 400
        assert_eq!(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/internal/ondemand")
                        .body(Body::empty())
                        .unwrap()
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
