//! # w-web-kit
//!
//! The shared **axum web-service scaffolding** for the W fleet — the
//! faithful SUPERSET of the boilerplate a workspace survey found copy-pasted,
//! byte-near-identical, across ~15 first-party services (legacy consumer, w-transfer,
//! legacy consumer, legacy consumer, legacy consumer, legacy consumer,
//! OneMan-erp, w-maas, w-search, …). Each piece is its own cargo feature so a
//! consumer takes only what it duplicates today:
//!
//! | feature       | gives                                                                       |
//! |---------------|-----------------------------------------------------------------------------|
//! | [`spa`]       | SPA embedded-static fallback handler, generic over the consumer's RustEmbed |
//! | [`error`]     | [`WebError`] + `IntoResponse` + the `{"error":..}` envelope + [`WebResult`] |
//! | [`cors`]      | [`cors_from_env`] / [`cors_permissive`] — tower-http 0.6 CORS layer builders |
//! | [`health`]    | Standard health envelope + passthrough (`health_json` / `health_json_with`)   |
//! | [`request-id`]| [`request_id_middleware`] — `x-request-id` resolve-or-generate              |
//! | [`shutdown`]  | [`shutdown_signal`] — ctrl_c + SIGTERM future for `.with_graceful_shutdown`  |
//! | [`openapi`]   | Dual `/openapi.json` + `/api/openapi.json` discovery routes                   |
//!
//! [`spa`]: crate::spa
//! [`error`]: crate::error
//! [`cors`]: crate::cors
//! [`health`]: crate::health
//!
//! ## Target axum version
//!
//! The kit pins **axum 0.8** (+ axum-extra 0.10 / tower-http 0.6 era), the
//! newest and the majority of the fleet. A library crate can only depend on ONE
//! axum, so consumers still on axum 0.7 (legacy consumer, legacy consumer, legacy consumer,
//! quant-server, legacy consumer, w-search) must bump 0.7 → 0.8 to adopt the
//! axum-typed pieces (`spa`/`error`/`cors`/`health`/`request-id`). That bump also
//! flips the path-param syntax (`:id` → `{id}`) and the CORS `AllowOrigin`/`Any`
//! API — a real, scheduled migration, NOT a drop-in.
//!
//! [`shutdown_signal`] is the exception: it touches only `tokio::signal`, so it
//! is fully axum-version-agnostic and the 0.7 holdouts can adopt it immediately.
//!
//! ## Pure-Rust / rustls
//!
//! Nothing here pulls a TLS stack; axum itself is TLS-agnostic and the HTTPS leg
//! (axum-server `tls-rustls`) stays consumer-local. No openssl, no native-tls.

#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "spa")]
pub mod spa;

#[cfg(feature = "error")]
pub mod error;

#[cfg(feature = "cors")]
pub mod cors;

#[cfg(feature = "health")]
pub mod health;

#[cfg(feature = "request-id")]
pub mod request_id;

#[cfg(feature = "shutdown")]
pub mod shutdown;

#[cfg(feature = "openapi")]
pub mod openapi;

// --- flat re-exports so call sites read `w_web_kit::spa_response::<A>(...)` etc.
// matching the survey's prescribed ergonomics ------------------------------------

#[cfg(feature = "spa")]
pub use spa::{
    embedded_asset, is_fleet_spa_guarded_path, serve_embedded_file, spa_response, GuardFn,
    SpaConfig, FLEET_SPA_API_GUARDS,
};

#[cfg(feature = "error")]
pub use error::{WebError, WebResult};

#[cfg(feature = "cors")]
pub use cors::{
    cors_any, cors_from_env, cors_from_env_any, cors_from_env_credentials, cors_from_origins,
    cors_from_origins_credentials, cors_permissive, cors_public_api, cors_public_api_with_headers,
    cors_very_permissive, default_credential_headers, default_credential_methods,
    default_public_methods, CorsCredentials, EmptyOriginsFallback,
};

#[cfg(feature = "health")]
pub use health::{
    health_json, health_json_status, health_json_with, is_reserved_key, merge_passthrough,
    passthrough_from_iter, HealthInfo, HealthStatus, HEALTH_RESERVED_KEYS,
};
// handler / response stay under health:: to avoid clashing with product names.

#[cfg(feature = "request-id")]
pub use request_id::{request_id_middleware, resolve_or_generate_request_id, RequestId, REQUEST_ID_HEADER};

#[cfg(feature = "shutdown")]
pub use shutdown::shutdown_signal;

#[cfg(feature = "openapi")]
pub use openapi::{is_openapi_path, routes as openapi_routes, OPENAPI_PATHS};

/// Predicate that de-duplicates the 7-copy `matches!(path, "/health" | …)` block
/// found verbatim across the fleet's `radar.rs` middlewares (legacy consumer, w-vibe,
/// w-monitor, w-transfer, w-maas, …). Pure `&str` → `bool`, so it is
/// axum-version-agnostic and needs no feature gate.
///
/// Returns `true` for the canonical health / readiness / metrics paths that
/// telemetry middleware should SKIP (don't trace a `/health` poll).
///
/// ```
/// assert!(w_web_kit::is_health_or_metrics_path("/health"));
/// assert!(w_web_kit::is_health_or_metrics_path("/api/health"));
/// assert!(w_web_kit::is_health_or_metrics_path("/health/live"));
/// assert!(!w_web_kit::is_health_or_metrics_path("/health-records"));
/// assert!(!w_web_kit::is_health_or_metrics_path("/api/search"));
/// ```
pub fn is_health_or_metrics_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    matches!(
        path,
        "/health" | "/healthz" | "/ready" | "/readyz" | "/metrics" | "/api/health" | "/v1/health"
    ) || path.starts_with("/health/")
        || path.starts_with("/metrics/")
}

/// OpenAPI discovery paths — no `openapi` feature required (unlike
/// [`openapi::is_openapi_path`], which lives behind the feature).
///
/// Includes fleet dual paths plus star-control's legacy `/v1/openapi.json`.
pub fn is_openapi_discovery_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    matches!(
        path,
        "/openapi.json" | "/api/openapi.json" | "/v1/openapi.json"
    )
}

/// Static asset paths that radar/auth middleware should usually skip.
pub fn is_static_asset_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    if path.starts_with("/assets/")
        || path.starts_with("/static/")
        || path.starts_with("/pixel/")
    {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    [
        ".js", ".css", ".ico", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2",
        ".map", ".ttf", ".eot",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Radar `/collect` + `/errors/capture` ingest paths (skip recursive telemetry).
pub fn is_radar_ingest_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    path == "/collect"
        || path.starts_with("/collect/")
        || path == "/errors/capture"
        || path.starts_with("/errors/capture/")
}

/// Fleet default **telemetry skip** predicate: health/metrics + OpenAPI
/// discovery + static assets + radar ingest.
///
/// Use as `xradar::SkipRule::Custom(Arc::new(|p| w_web_kit::is_telemetry_skip_path(p)))`
/// or OR with product-specific extras.
///
/// ```
/// assert!(w_web_kit::is_telemetry_skip_path("/health"));
/// assert!(w_web_kit::is_telemetry_skip_path("/openapi.json"));
/// assert!(w_web_kit::is_telemetry_skip_path("/assets/app.js"));
/// assert!(w_web_kit::is_telemetry_skip_path("/collect"));
/// assert!(!w_web_kit::is_telemetry_skip_path("/api/search"));
/// ```
pub fn is_telemetry_skip_path(path: &str) -> bool {
    is_health_or_metrics_path(path)
        || is_openapi_discovery_path(path)
        || is_static_asset_path(path)
        || is_radar_ingest_path(path)
}

/// Auth / SSO middleware **public path** predicate: telemetry skip set plus
/// `/auth/*` login flow (W-ID axum / w-id-gate convention).
///
/// Products with extra public prefixes (e.g. `/sdk/`, `/docs`) should OR those
/// on top.
pub fn is_public_auth_bypass_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    is_telemetry_skip_path(path) || path == "/auth" || path.starts_with("/auth/")
}

#[cfg(test)]
mod root_tests {
    use super::*;

    #[test]
    fn health_path_predicate_matches_canonical_and_skips_lookalikes() {
        for p in [
            "/health", "/healthz", "/ready", "/readyz", "/metrics", "/api/health", "/v1/health",
            "/health/live", "/health/ready", "/metrics/prometheus",
        ] {
            assert!(is_health_or_metrics_path(p), "{p} should be a health/metrics path");
        }
        // OneMan's `client_route_prefixed_health_still_falls_back` intent: a
        // client route that merely STARTS with "health" must NOT be skipped.
        for p in ["/health-records", "/api/search", "/", "/metricsx", "/readyornot"] {
            assert!(!is_health_or_metrics_path(p), "{p} should NOT be a health/metrics path");
        }
    }

    #[test]
    fn telemetry_skip_covers_openapi_static_and_ingest() {
        for p in [
            "/openapi.json",
            "/api/openapi.json",
            "/v1/openapi.json",
            "/assets/app.js",
            "/static/x.css",
            "/collect",
            "/errors/capture",
            "/pixel/x",
        ] {
            assert!(is_telemetry_skip_path(p), "{p}");
        }
        assert!(!is_telemetry_skip_path("/api/v1/agents"));
    }

    #[test]
    fn public_auth_bypass_includes_auth_prefix() {
        assert!(is_public_auth_bypass_path("/auth/login"));
        assert!(is_public_auth_bypass_path("/auth/callback"));
        assert!(is_public_auth_bypass_path("/health"));
        assert!(!is_public_auth_bypass_path("/api/private"));
    }
}
