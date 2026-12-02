use std::sync::Arc;

use axum::response::IntoResponse;
use include_dir::{Dir, include_dir};

static WEB_DIST: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/web/dist");

use star_control::agents::ControlPlane;
use star_control::config::ServerConfig;

#[tokio::main]
async fn main() {
    #[cfg(unix)]
    if std::env::args().nth(1).as_deref() == Some("self-update") {
        use std::os::unix::process::CommandExt;
        let error = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-c", include_str!("../self_update.py")])
            .exec();
        eprintln!("Cannot start release updater: {error}");
        std::process::exit(1);
    }
    star_telemetry::Telemetry::init_tracing("star-control");

    w_self_update::check_update(w_self_update::UpdateConfig {
        repo: "W-World-Labs/w-star",
        gitea_url: "https://api.github.com",
        current_version: env!("CARGO_PKG_VERSION"),
        binary_name: "star-control-linux-amd64",
        ..Default::default()
    });

    let config = ServerConfig::from_env();

    // 阶段0：拒绝默认 JWT 密钥，除非显式放行（留审计痕迹）。
    if config.web.jwt_secret == "dev-insecure-change-me" {
        if std::env::var("STAR_ALLOW_INSECURE_JWT").is_err() {
            eprintln!(
                "FATAL: JWT secret 仍是默认值。设 STAR_JWT_SECRET=<强随机> 或 STAR_ALLOW_INSECURE_JWT=1"
            );
            std::process::exit(1);
        }
        eprintln!("WARNING: STAR_ALLOW_INSECURE_JWT=1；正在使用不安全的 JWT 密钥");
    }

    run_control_plane(config).await
}

// ─── Control Plane ──────────────────────────────────────────────────────────

async fn run_control_plane(config: ServerConfig) {
    tracing::info!(
        "⭐ Star Control Plane v{} — listening on {}",
        env!("CARGO_PKG_VERSION"),
        config.listen_ws
    );

    let db = star_control::db::Db::connect(&config.web.database_url)
        .await
        .expect("failed to open control-plane database");

    let cp = Arc::new(ControlPlane::new(
        config.auth.static_tokens.first().cloned(),
    ));
    let telemetry = star_telemetry::Telemetry::from_env("star-control");

    // Spawn agent liveness expiry loop
    let cp_expiry = cp.clone();
    let expiry_telemetry = telemetry.clone();
    tokio::spawn(async move {
        star_control::agents::run_control_plane_expiry(cp_expiry, expiry_telemetry).await;
    });

    // Periodic sweeper for expired guest temporary tunnels.
    let db_sweep = db.clone();
    let sweep_telemetry = telemetry.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let operation = sweep_telemetry.operation("control.temp_tunnel_sweep", None);
            let now = star_control::auth::now_secs_pub();
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                db_sweep.delete_expired_temp_tunnels(now),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => {
                    tracing::info!(deleted = n, "swept expired temporary tunnels");
                    operation.finish("ok", serde_json::json!({"deleted": n}));
                }
                Ok(Ok(_)) => operation.finish("ok", serde_json::json!({"deleted": 0})),
                Ok(Err(_)) => {
                    tracing::warn!(error_class = "database", "temp tunnel sweeper failed");
                    operation.finish("error", serde_json::json!({"error_class": "database"}));
                }
                Err(_) => {
                    tracing::warn!("temp tunnel sweeper timed out");
                    operation.finish(
                        "timeout",
                        serde_json::json!({"error_class": "database_timeout"}),
                    );
                }
            }
        }
    });

    let state = star_control::WebState {
        cp: cp.clone(),
        db,
        config: Arc::new(config.clone()),
        wid_cache: Arc::new(star_control::widauth::TokenCache::new()),
    };

    if telemetry.enabled() {
        tracing::info!("Radar HTTP telemetry enabled (bounded queue)");
    }

    let app = star_control::control_router(state)
        .fallback(axum::routing::get(spa_handler))
        .layer(axum::middleware::from_fn_with_state(
            telemetry,
            star_telemetry::track_request,
        ));

    let listener = tokio::net::TcpListener::bind(&config.listen_ws)
        .await
        .expect("Failed to bind");
    axum::serve(listener, app).await.expect("Server error");
}

// ─── Embedded SPA ─────────────────────────────────────────────────────────────

/// Serve the embedded SPA. Unknown non-API paths fall back to index.html so
/// client-side routes (/, /tunnels, /login) work on hard refresh. If the SPA
/// wasn't built (clean checkout, no `npm run build`), serve a minimal placeholder.
async fn spa_handler(uri: axum::http::Uri) -> impl IntoResponse {
    let path = uri.path().trim_start_matches('/');
    let file = if path.is_empty() { "index.html" } else { path };
    if let Some(f) = WEB_DIST.get_file(file) {
        if file == "index.html" {
            return render_index(f.contents());
        }
        let mime = mime_for(file);
        return (
            [(axum::http::header::CONTENT_TYPE, mime)],
            f.contents().to_vec(),
        )
            .into_response();
    }
    match WEB_DIST.get_file("index.html") {
        Some(f) => render_index(f.contents()),
        None => (
            [(axum::http::header::CONTENT_TYPE, "text/html")],
            b"<h1>\xe2\xad\x90 Star</h1><p>SPA not built. Run `npm run build` in web/.</p>"
                .to_vec(),
        )
            .into_response(),
    }
}

fn render_index(contents: &[u8]) -> axum::response::Response {
    let html = String::from_utf8_lossy(contents);
    let body = match radar_browser_bootstrap() {
        Some(bootstrap) => html.replace("<!-- w-radar-runtime -->", &bootstrap),
        None => html.into_owned(),
    };
    (
        [
            (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "private, no-store"),
        ],
        body,
    )
        .into_response()
}

fn radar_browser_bootstrap() -> Option<String> {
    let config = star_telemetry::deployment_config("star-control")?;
    let origin = match std::env::var("W_RADAR_PUBLIC_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        Some(value) => star_telemetry::radar_origin(&value)?,
        None => config.endpoint,
    };
    let escape = |value: &str| {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    };
    Some(format!(
        r#"<script async crossorigin="anonymous" referrerpolicy="no-referrer" src="{origin}/platform/bootstrap.js" data-endpoint="{origin}" data-client-kind="browser" data-code="{code}" data-release="{release}" data-environment="{environment}" data-capture-network="false" data-error-capture="true" data-capture-global-errors="false" data-allow-url-query="false"></script>"#,
        origin = escape(&origin),
        code = escape(&config.code),
        release = escape(
            config
                .release
                .as_deref()
                .unwrap_or(env!("CARGO_PKG_VERSION"))
        ),
        environment = escape(config.environment.as_deref().unwrap_or("production")),
    ))
}

fn mime_for(path: &str) -> &'static str {
    if path.ends_with(".js") {
        "text/javascript"
    } else if path.ends_with(".css") {
        "text/css"
    } else if path.ends_with(".html") {
        "text/html"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".xml") {
        "application/xml"
    } else if path.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if path.ends_with(".webmanifest") {
        "application/manifest+json"
    } else {
        "application/octet-stream"
    }
}
