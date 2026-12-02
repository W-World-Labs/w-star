//! Env-driven CORS layer builders (`cors` feature).
//!
//! Faithful superset of the fleet's CORS shapes:
//!
//! | Shape | Helper | Consumers |
//! |---|---|---|
//! | (A) origin allowlist, no credentials | [`cors_from_origins`] / [`cors_from_env`] | ct, legacy consumer |
//! | (B) `permissive()` (`*` + expose-headers) | [`cors_permissive`] | legacy consumer, legacy consumer, translate |
//! | (C) hand-rolled `Any/Any/Any` (no expose) | [`cors_any`] | quant, sdr, nvr |
//! | (D) mirror-origin (credentialed wild) | [`cors_very_permissive`] | monitor empty-origins |
//! | (E) **explicit origins + credentials** | [`cors_from_origins_credentials`] / [`CorsCredentials`] | monitor, OneMan, maas-class |
//! | (F) public API (GET/POST/OPTIONS, no creds) | [`cors_public_api`] | inspector, fingerprint-class |
//!
//! w-radar's per-path predicate CORS stays consumer-local.
//!
//! tower-http 0.6 / axum 0.8 — not axum-0.7 portable.

use axum::http::{header, HeaderName, HeaderValue, Method};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

// ── (A) origin list, no credentials ──────────────────────────────────────────

/// Origin allowlist without credentials. `*` / empty → `AllowOrigin::any()`.
/// Methods + headers are always `Any`.
///
/// Spec note: `AllowOrigin::any()` cannot combine with credentials; this
/// builder never sets `allow_credentials`. Use
/// [`cors_from_origins_credentials`] for cookie/SSO SPAs.
pub fn cors_from_origins(allowed_origins: &[String]) -> CorsLayer {
    let layer = CorsLayer::new().allow_methods(Any).allow_headers(Any);

    if allowed_origins
        .iter()
        .any(|o| o.trim().is_empty() || o.trim() == "*")
    {
        return layer.allow_origin(AllowOrigin::any());
    }

    let origins: Vec<_> = allowed_origins
        .iter()
        .filter_map(|o| o.trim().parse().ok())
        .collect();

    if origins.is_empty() {
        layer.allow_origin(AllowOrigin::any())
    } else {
        layer.allow_origin(AllowOrigin::list(origins))
    }
}

/// Env comma-list → [`cors_from_origins`].
pub fn cors_from_env(var: &str, default: &str) -> CorsLayer {
    cors_from_origins(&parse_origin_list(
        &std::env::var(var)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| default.to_string()),
    ))
}

/// First non-empty env among `vars`, else `default`.
pub fn cors_from_env_any(vars: &[&str], default: &str) -> CorsLayer {
    for v in vars {
        if let Ok(val) = std::env::var(v) {
            if !val.trim().is_empty() {
                return cors_from_env(v, default);
            }
        }
    }
    cors_from_env("__W_WEB_KIT_UNSET__", default)
}

// ── (B)(C)(D) shorthands ─────────────────────────────────────────────────────

/// tower-http `permissive()` — includes `Expose-Headers: *`.
pub fn cors_permissive() -> CorsLayer {
    CorsLayer::permissive()
}

/// tower-http `very_permissive()` — mirrors request origin (credential-friendly).
pub fn cors_very_permissive() -> CorsLayer {
    CorsLayer::very_permissive()
}

/// Hand-rolled `Any/Any/Any` without expose-headers (distinct from permissive).
pub fn cors_any() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any)
}

// ── (F) public JSON API (no cookies) ─────────────────────────────────────────

/// Default method set for public JSON APIs that only need read/write + preflight.
pub fn default_public_methods() -> [Method; 3] {
    [Method::GET, Method::POST, Method::OPTIONS]
}

/// GET/POST/OPTIONS + `Content-Type` (+ optional extra headers), origin `*`.
///
/// Matches inspector / fingerprint-class public endpoints that are **not**
/// cookie sessions. Not credentialed.
pub fn cors_public_api() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(default_public_methods())
        .allow_headers([header::CONTENT_TYPE])
}

/// Like [`cors_public_api`] but with extra request headers (e.g. `Accept-Language`).
pub fn cors_public_api_with_headers(extra_headers: &[HeaderName]) -> CorsLayer {
    let mut headers = vec![header::CONTENT_TYPE];
    headers.extend_from_slice(extra_headers);
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(default_public_methods())
        .allow_headers(headers)
}

// ── (E) credentialed SPA CORS ────────────────────────────────────────────────

/// Default methods for cookie/SSO SPAs (REST + preflight).
pub fn default_credential_methods() -> [Method; 6] {
    [
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
    ]
}

/// Default request headers for credentialed SPAs.
pub fn default_credential_headers() -> [HeaderName; 4] {
    [
        header::CONTENT_TYPE,
        header::AUTHORIZATION,
        header::ACCEPT,
        header::ORIGIN,
    ]
}

/// What to do when the origin list is empty / only `*`.
///
/// Credentials **cannot** pair with `Access-Control-Allow-Origin: *`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EmptyOriginsFallback {
    /// tower-http very_permissive (mirror origin; no explicit list). Default
    /// for monitor's "no CORS_ALLOWED_ORIGINS configured" path.
    #[default]
    VeryPermissive,
    /// Build a layer that allows no browser cross-origin traffic
    /// (empty allowlist). Rare; prefer VeryPermissive for ops safety.
    Deny,
}

/// Options for credentialed CORS. Start from [`CorsCredentials::from_origins`]
/// and chain `.methods` / `.headers` / `.expose` / `.empty_fallback`.
#[derive(Clone, Debug)]
pub struct CorsCredentials {
    pub origins: Vec<String>,
    pub methods: Vec<Method>,
    pub headers: Vec<HeaderName>,
    pub expose_headers: Vec<HeaderName>,
    pub empty_fallback: EmptyOriginsFallback,
}

impl CorsCredentials {
    /// Fleet default methods/headers; no expose-headers.
    pub fn from_origins(origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            origins: origins.into_iter().map(Into::into).collect(),
            methods: default_credential_methods().to_vec(),
            headers: default_credential_headers().to_vec(),
            expose_headers: Vec::new(),
            empty_fallback: EmptyOriginsFallback::VeryPermissive,
        }
    }

    /// Parse a comma-separated origin list (same rules as env helpers).
    pub fn from_origin_list(raw: &str) -> Self {
        Self::from_origins(parse_origin_list(raw))
    }

    /// Read env var (comma-separated), else `default` raw list.
    pub fn from_env(var: &str, default: &str) -> Self {
        let raw = std::env::var(var)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| default.to_string());
        Self::from_origin_list(&raw)
    }

    pub fn methods(mut self, methods: impl IntoIterator<Item = Method>) -> Self {
        self.methods = methods.into_iter().collect();
        self
    }

    pub fn headers(mut self, headers: impl IntoIterator<Item = HeaderName>) -> Self {
        self.headers = headers.into_iter().collect();
        self
    }

    pub fn expose(mut self, headers: impl IntoIterator<Item = HeaderName>) -> Self {
        self.expose_headers = headers.into_iter().collect();
        self
    }

    pub fn empty_fallback(mut self, fallback: EmptyOriginsFallback) -> Self {
        self.empty_fallback = fallback;
        self
    }

    /// w-maas (blackbox) credentialed console defaults: REST methods, SSO +
    /// provider headers, and rate-limit / billing expose-headers.
    ///
    /// Origins still come from the caller (`from_origins` / `from_env`).
    pub fn maas_console(mut self) -> Self {
        self.methods = default_credential_methods().to_vec();
        self.headers = vec![
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("x-provider"),
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-api-key"),
            HeaderName::from_static("anthropic-version"),
            HeaderName::from_static("anthropic-beta"),
        ];
        self.expose_headers = vec![
            header::RETRY_AFTER,
            HeaderName::from_static("x-ratelimit-limit"),
            HeaderName::from_static("x-ratelimit-remaining"),
            HeaderName::from_static("x-ratelimit-policy"),
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-bb-cost"),
            HeaderName::from_static("x-bb-latency"),
            HeaderName::from_static("x-bb-model"),
            HeaderName::from_static("x-bb-provider"),
            HeaderName::from_static("x-bb-tokens"),
        ];
        self
    }

    /// Build the tower-http layer.
    pub fn build(self) -> CorsLayer {
        let parsed: Vec<HeaderValue> = self
            .origins
            .iter()
            .map(|o| o.trim())
            .filter(|o| !o.is_empty() && *o != "*")
            .filter_map(|o| o.parse().ok())
            .collect();

        if parsed.is_empty() {
            return match self.empty_fallback {
                EmptyOriginsFallback::VeryPermissive => cors_very_permissive(),
                EmptyOriginsFallback::Deny => CorsLayer::new()
                    .allow_origin(AllowOrigin::list(Vec::<HeaderValue>::new()))
                    .allow_credentials(true),
            };
        }

        let mut layer = CorsLayer::new()
            .allow_origin(AllowOrigin::list(parsed))
            .allow_credentials(true)
            .allow_methods(self.methods)
            .allow_headers(self.headers);
        if !self.expose_headers.is_empty() {
            layer = layer.expose_headers(self.expose_headers);
        }
        layer
    }
}

/// Credentialed CORS from an explicit origin list (SPA / SSO cookie apps).
///
/// - Non-empty concrete origins → list + `allow_credentials(true)` + default
///   REST methods/headers.
/// - Empty / only `*` → [`cors_very_permissive`] (monitor empty-config path).
///
/// For custom methods/headers/expose, use [`CorsCredentials`].
pub fn cors_from_origins_credentials(allowed_origins: &[String]) -> CorsLayer {
    CorsCredentials::from_origins(allowed_origins.iter().cloned()).build()
}

/// Env comma-list → credentialed CORS (default origin list when unset).
pub fn cors_from_env_credentials(var: &str, default: &str) -> CorsLayer {
    CorsCredentials::from_env(var, default).build()
}

// ── shared parse ─────────────────────────────────────────────────────────────

fn parse_origin_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_empty_yield_any_without_panic() {
        let _ = cors_from_origins(&["*".to_string()]);
        let _ = cors_from_origins(&["".to_string()]);
        let _ = cors_from_origins(&[]);
    }

    #[test]
    fn explicit_origins_parse_into_list() {
        let _ = cors_from_origins(&[
            "https://app.example.com".to_string(),
            "https://admin.example.com".to_string(),
        ]);
        let _ = cors_from_origins(&["https://ok.example.com".to_string(), "::::".to_string()]);
    }

    #[test]
    fn permissive_and_any_and_very_permissive_build() {
        let _ = cors_permissive();
        let _ = cors_very_permissive();
        let _ = cors_any();
        let _ = cors_public_api();
    }

    #[test]
    fn credentials_with_origins_builds() {
        let _ = cors_from_origins_credentials(&[
            "https://app.example.com".to_string(),
            "http://localhost:5173".to_string(),
        ]);
    }

    #[test]
    fn credentials_empty_falls_back_to_very_permissive() {
        let _ = cors_from_origins_credentials(&[]);
        let _ = cors_from_origins_credentials(&["*".to_string()]);
    }

    #[test]
    fn credentials_builder_custom_headers_and_expose() {
        let _ = CorsCredentials::from_origins(["https://a.example.com"])
            .methods([Method::GET, Method::POST, Method::OPTIONS])
            .headers([header::CONTENT_TYPE, header::AUTHORIZATION])
            .expose([HeaderName::from_static("x-request-id")])
            .build();
    }

    #[test]
    fn env_split_trims_and_drops_empties() {
        let value = " https://a.example.com , , https://b.example.com ,";
        assert_eq!(
            parse_origin_list(value),
            vec![
                "https://a.example.com".to_string(),
                "https://b.example.com".to_string()
            ]
        );
    }

    #[test]
    fn env_default_used_when_unset() {
        std::env::remove_var("W_WEB_KIT_TEST_CORS_UNSET");
        let _ = cors_from_env("W_WEB_KIT_TEST_CORS_UNSET", "https://default.example.com");
        let _ = cors_from_env_credentials("W_WEB_KIT_TEST_CORS_UNSET", "https://default.example.com");
    }

    #[test]
    fn env_value_overrides_default() {
        std::env::set_var("W_WEB_KIT_TEST_CORS_SET", "https://from-env.example.com");
        let _ = cors_from_env("W_WEB_KIT_TEST_CORS_SET", "https://default.example.com");
        std::env::remove_var("W_WEB_KIT_TEST_CORS_SET");
    }
}
