//! SPA embedded-static fallback handler (`spa` feature).
//!
//! The faithful superset of the `spa.rs` copied byte-near-identically across
//! legacy consumer, w-transfer, legacy consumer-server, legacy consumer,
//! legacy consumer (the "ct-monitor" original), legacy consumer and
//! OneMan-erp. Every one of those is the same handler:
//!
//! 1. trim leading `/`,
//! 2. 404 for guarded server-route prefixes (so a mis-routed `/api/...` never
//!    gets HTML),
//! 3. serve the embedded asset by path (mime-guessed),
//! 4. else fall back to the SPA shell (`index.html` / `report.html`) so the JS
//!    router takes over,
//! 5. else 404 `"frontend not embedded"`.
//!
//! The ONE thing that cannot move into this crate is the
//! `#[derive(RustEmbed)] #[folder = "..."]` struct: the `#[folder]` path is
//! relative to the CONSUMER's manifest dir (`../frontend/dist`, `dist`,
//! `public`, `../../cloudflare-static/site`, …). So the handler is generic over
//! the consumer's embed struct: `spa_response::<Assets>(&uri, &CFG)`.
//!
//! Per-consumer variations are folded into [`SpaConfig`]:
//! * `guarded_prefixes` — the security-relevant 404 list (NEVER hardcoded;
//!   every consumer's list differs).
//! * `shell` — `"index.html"` (6 consumers) vs `"report.html"` (oms).
//! * `strict_assets` — legacy consumer's hardening: an extensioned miss (`/foo.js`
//!   that isn't embedded) 404s instead of falling back to HTML. Default off to
//!   preserve the other 6 consumers' "miss → shell" behavior.
//! * `cache_control` — legacy consumer's `Cache-Control` policy (immutable for
//!   `assets/`, no-cache for the shell). Default off.

use axum::{
    body::Body,
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
};
use rust_embed::RustEmbed;
use std::{fmt, sync::Arc};

/// An arbitrary route-guard predicate over the `/`-trimmed request path.
///
/// Boxed behind an `Arc` so [`SpaConfig`] stays `Clone` (every consumer keeps
/// it as a `static`/`LazyLock`, which also needs `Send + Sync`). When present
/// it REPLACES the [`SpaConfig::guarded_prefixes`] string matcher entirely —
/// only the guard decision is delegated; all the asset-lookup / mime /
/// shell-fallback / strict-404 / cache machinery runs identically.
pub type GuardFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Per-consumer SPA configuration. Cheap to build once (e.g. a `const`/`static`)
/// and pass by reference into every fallback call.
///
/// `Debug` is implemented by hand (the optional [`GuardFn`] is not `Debug`); it
/// renders as `guard_fn: Some("<fn>")`.
#[derive(Clone)]
pub struct SpaConfig {
    /// Path prefixes that are REAL server routes — the fallback must 404 (never
    /// serve HTML) for these so a mis-routed `/api/...` doesn't silently return
    /// the SPA shell. Security-relevant: this list differs per consumer and must
    /// always be passed explicitly, never assumed.
    ///
    /// A bare entry like `"api"` is matched as `path.starts_with("api/")` AND as
    /// the exact no-slash segment `path == "api"` (so `/api` 404s while
    /// `/api-docs` falls through). A trailing slash (`"health/"`) means
    /// prefix-only (so `/health-records` is NOT guarded — matches OneMan's
    /// `client_route_prefixed_health_still_falls_back` test and legacy consumer's
    /// `health` exact + `health/` intent).
    pub guarded_prefixes: Vec<String>,

    /// The SPA shell served for unknown client-side routes and for `/`.
    /// `"index.html"` for 6 consumers, `"report.html"` for legacy consumer.
    pub shell: String,

    /// legacy consumer hardening (opt-in): when an asset path that HAS a file
    /// extension misses, return 404 instead of the HTML shell. Prevents a stale
    /// `/assets/old.[hash].js` from being answered with `index.html` (which the
    /// browser then tries to execute as JS). Default `false`.
    pub strict_assets: bool,

    /// legacy consumer hardening (opt-in): emit `Cache-Control` —
    /// `public, max-age=31536000, immutable` for hashed `assets/` files,
    /// `no-cache` for the shell. Default `false`.
    pub cache_control: bool,

    /// Optional arbitrary route-guard predicate. When `Some`, it REPLACES the
    /// [`SpaConfig::guarded_prefixes`] string matcher for the guard decision —
    /// the closure receives the `/`-trimmed path and returns `true` to 404 (or
    /// redirect, see [`SpaConfig::guard_redirect`]). This lets the divergent
    /// consumers that hand-roll a bare `path.starts_with("upload")` guard
    /// (legacy consumer, w-transfer, …) adopt the shared asset/mime/shell-fallback
    /// machinery while keeping their guard logic as a tiny closure — behavior
    /// the [`SpaConfig::guarded_prefixes`] form CANNOT express (`"upload"` there
    /// guards exact `/upload` + `/upload/…` only, never `/uploads`). Default
    /// `None` (the string matcher is used). Set via [`SpaConfig::with_guard_fn`].
    guard_fn: Option<GuardFn>,

    /// Optional redirect target for guarded routes. When `Some`, a guarded path
    /// returns a `303 See Other` redirect to this location instead of the
    /// default `404`. Useful for sending an unauthenticated mis-route to a login
    /// page. Default `None` (guarded → 404). Set via
    /// [`SpaConfig::guard_redirect`].
    guard_redirect: Option<String>,
}

impl fmt::Debug for SpaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaConfig")
            .field("guarded_prefixes", &self.guarded_prefixes)
            .field("shell", &self.shell)
            .field("strict_assets", &self.strict_assets)
            .field("cache_control", &self.cache_control)
            .field("guard_fn", &self.guard_fn.as_ref().map(|_| "<fn>"))
            .field("guard_redirect", &self.guard_redirect)
            .finish()
    }
}

/// Fleet-common SPA server-route prefixes (no leading `/`; path is already
/// trimmed by [`spa_response`]). Matches the historical Default guard list
/// used by legacy consumer / legacy consumer / legacy consumer-class products.
pub const FLEET_SPA_API_GUARDS: &[&str] = &["api", "auth", "health", "metrics"];

/// Whether a **trimmed** SPA path matches the fleet API guard list (same
/// semantics as [`SpaConfig::with_guards`] string matching).
///
/// Use for custom `with_guard_fn` closures that need fleet guards **plus**
/// product extras (e.g. bare `upload` prefix):
///
/// ```
/// # use w_web_kit::spa::{is_fleet_spa_guarded_path, SpaConfig};
/// let cfg = SpaConfig::with_guard_fn(|p| {
///     is_fleet_spa_guarded_path(p) || p.starts_with("upload")
/// });
/// # let _ = cfg;
/// ```
pub fn is_fleet_spa_guarded_path(trimmed_path: &str) -> bool {
    prefix_list_matches(trimmed_path, FLEET_SPA_API_GUARDS)
}

/// Shared string-matcher used by [`SpaConfig::is_guarded`] and
/// [`is_fleet_spa_guarded_path`] so fleet helpers never drift from the config.
fn prefix_list_matches(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|raw| {
        let raw = raw.trim_start_matches('/');
        if raw.is_empty() {
            return false;
        }
        if let Some(prefix) = raw.strip_suffix('/') {
            // Trailing-slash entry = prefix-only: `"health/"` guards `/health/x`
            // but NOT `/health-records` and NOT exact `/health`.
            path.starts_with(prefix)
                && path.len() > prefix.len()
                && path.as_bytes()[prefix.len()] == b'/'
        } else {
            // Bare entry = exact segment OR prefix-with-slash.
            path == raw || path.starts_with(&format!("{raw}/"))
        }
    })
}

impl Default for SpaConfig {
    /// The base shape shared by legacy consumer / legacy consumer / legacy consumer: shell
    /// `index.html`, the minimal `{api, auth, health, metrics}` guard list,
    /// no strict-assets, no cache headers.
    fn default() -> Self {
        Self {
            guarded_prefixes: FLEET_SPA_API_GUARDS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            shell: "index.html".to_string(),
            strict_assets: false,
            cache_control: false,
            guard_fn: None,
            guard_redirect: None,
        }
    }
}

impl SpaConfig {
    /// Fleet default SPA config — same as [`Default`]: `api`/`auth`/`health`/`metrics`
    /// guards, `index.html` shell, no strict assets / cache.
    ///
    /// Prefer this over hard-coding the four prefixes at each call site.
    pub fn fleet_api() -> Self {
        Self::default()
    }

    /// [`fleet_api`] plus extra product-specific guarded prefixes.
    ///
    /// ```
    /// # use w_web_kit::spa::SpaConfig;
    /// // legacy consumer: also guard WebSocket + readiness routes
    /// let _ = SpaConfig::fleet_api_plus(["ready", "ws"]);
    /// // legacy consumer: also guard /skills/*
    /// let _ = SpaConfig::fleet_api_plus(["skills/"]);
    /// ```
    pub fn fleet_api_plus<I, S>(extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut guards: Vec<String> = FLEET_SPA_API_GUARDS.iter().map(|s| s.to_string()).collect();
        guards.extend(extra.into_iter().map(Into::into));
        Self {
            guarded_prefixes: guards,
            ..Default::default()
        }
    }

    /// Builder: start from [`SpaConfig::default`] and override the guard list.
    /// Accepts anything iterable of string-likes so call sites read naturally:
    /// `SpaConfig::with_guards(["api","auth","health","metrics","skills"])`.
    pub fn with_guards<I, S>(guards: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            guarded_prefixes: guards.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }

    /// Builder: start from [`SpaConfig::default`] and delegate the guard
    /// decision to an arbitrary predicate over the `/`-trimmed path. The closure
    /// REPLACES the [`SpaConfig::guarded_prefixes`] string matcher (which is left
    /// at its default and unused while the closure is set) — only the route-guard
    /// decision is delegated; the asset-lookup / mime / shell-fallback /
    /// strict-404 / cache machinery is unchanged.
    ///
    /// This is the adoption path for the divergent consumers that today hand-roll
    /// a bare `path.starts_with("upload")` guard (legacy consumer, w-transfer) — a
    /// shape [`SpaConfig::with_guards`] cannot reproduce (`"upload"` there guards
    /// exact `/upload` + `/upload/…`, never `/uploads`):
    ///
    /// ```ignore
    /// static SPA: std::sync::LazyLock<SpaConfig> =
    ///     std::sync::LazyLock::new(|| SpaConfig::with_guard_fn(|p| p.starts_with("upload")));
    /// ```
    pub fn with_guard_fn<F>(f: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        Self {
            guard_fn: Some(Arc::new(f)),
            ..Default::default()
        }
    }

    /// Builder: set/override the arbitrary guard predicate on an existing config
    /// (e.g. to combine a closure guard with [`SpaConfig::shell`] /
    /// [`SpaConfig::strict_assets`] / [`SpaConfig::cache_control`]). Passing the
    /// closure REPLACES the string matcher exactly as [`SpaConfig::with_guard_fn`].
    pub fn guard_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.guard_fn = Some(Arc::new(f));
        self
    }

    /// Builder (opt-in): return a `303 See Other` redirect to `location` for
    /// guarded routes instead of the default `404`. Default unset → guarded
    /// routes 404 exactly as before.
    pub fn guard_redirect(mut self, location: impl Into<String>) -> Self {
        self.guard_redirect = Some(location.into());
        self
    }

    /// Override the SPA shell (`report.html` for legacy consumer).
    pub fn shell(mut self, shell: impl Into<String>) -> Self {
        self.shell = shell.into();
        self
    }

    /// Enable legacy consumer's strict-asset behavior (extensioned miss → 404).
    pub fn strict_assets(mut self, on: bool) -> Self {
        self.strict_assets = on;
        self
    }

    /// Enable legacy consumer's `Cache-Control` policy.
    pub fn cache_control(mut self, on: bool) -> Self {
        self.cache_control = on;
        self
    }

    /// True when `path` (already `/`-trimmed) hits a guarded server route.
    ///
    /// When [`SpaConfig::with_guard_fn`] supplied a closure it is the sole
    /// authority — the string matcher below is skipped entirely.
    fn is_guarded(&self, path: &str) -> bool {
        if let Some(guard) = &self.guard_fn {
            return guard(path);
        }
        let refs: Vec<&str> = self.guarded_prefixes.iter().map(String::as_str).collect();
        prefix_list_matches(path, &refs)
    }
}

/// Serve an embedded asset by name (e.g. `"report.html"`, `"index.html"`),
/// mime-guessed, or `None` when the asset is not embedded.
///
/// This is legacy consumer's factored-out `embedded_asset` helper — used
/// there both inside the fallback AND as an explicit route handler that serves
/// `report.html` / `share.html` / `rank.html`. Generic over the consumer's
/// embed struct: `embedded_asset::<Assets>("share.html")`.
pub fn embedded_asset<A: RustEmbed>(name: &str) -> Option<Response> {
    let file = A::get(name)?;
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    Some(
        (
            [(header::CONTENT_TYPE, mime.as_ref())],
            Body::from(file.data.into_owned()),
        )
            .into_response(),
    )
}

/// Lower-level: serve an embedded file by lookup path, applying the optional
/// `Cache-Control` policy from `cfg`. Returns `None` when the file is absent so
/// the caller can decide between shell-fallback and strict 404.
pub fn serve_embedded_file<A: RustEmbed>(lookup: &str, cfg: &SpaConfig) -> Option<Response> {
    let file = A::get(lookup)?;
    let mime = mime_guess::from_path(lookup).first_or_octet_stream();
    let mut resp = (
        [(header::CONTENT_TYPE, mime.as_ref())],
        Body::from(file.data.into_owned()),
    )
        .into_response();
    if cfg.cache_control {
        let cc = if lookup.starts_with("assets/") {
            // Vite emits content-hashed names under assets/ → immutable forever.
            "public, max-age=31536000, immutable"
        } else {
            // Anything else (the shell, top-level files) must revalidate.
            "no-cache"
        };
        if let Ok(v) = header::HeaderValue::from_str(cc) {
            resp.headers_mut().insert(header::CACHE_CONTROL, v);
        }
    }
    Some(resp)
}

/// The unified SPA fallback body. Generic over the consumer's `RustEmbed`
/// struct; the `#[folder]` embed path stays consumer-local.
///
/// ```ignore
/// #[derive(rust_embed::RustEmbed)]
/// #[folder = "../frontend/dist"]
/// struct Assets;
///
/// static SPA: std::sync::LazyLock<SpaConfig> = std::sync::LazyLock::new(|| {
///     SpaConfig::with_guards(["api", "auth", "health", "metrics"])
/// });
///
/// pub async fn spa_handler(uri: axum::http::Uri) -> axum::response::Response {
///     w_web_kit::spa_response::<Assets>(&uri, &SPA)
/// }
/// // router.fallback(spa_handler)
/// ```
pub fn spa_response<A: RustEmbed>(uri: &Uri, cfg: &SpaConfig) -> Response {
    let path = uri.path().trim_start_matches('/');

    // (1) Guard: real server routes must 404, never serve HTML. (Opt-in
    // `guard_redirect` sends them to a login/landing page instead.)
    if cfg.is_guarded(path) {
        if let Some(location) = &cfg.guard_redirect {
            return Redirect::to(location).into_response();
        }
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    // (2) Serve a real embedded asset (assets/main.js, *.css, *.svg, …).
    let lookup = if path.is_empty() { cfg.shell.as_str() } else { path };
    if let Some(resp) = serve_embedded_file::<A>(lookup, cfg) {
        return resp;
    }

    // (3) strict-assets (legacy consumer): an extensioned miss must NOT fall through
    // to the HTML shell — return 404 so a stale hashed asset is not answered
    // with index.html (which the browser would try to execute as JS/CSS).
    if cfg.strict_assets && !path.is_empty() && has_file_extension(path) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    // (4) SPA fallback: serve the shell so the client-side router takes over.
    match serve_embedded_file::<A>(&cfg.shell, cfg) {
        Some(mut resp) => {
            // Normalize the shell content-type (mime_guess already yields
            // text/html for *.html, but be explicit + charset like the originals).
            if let Ok(v) = header::HeaderValue::from_str("text/html; charset=utf-8") {
                resp.headers_mut().insert(header::CONTENT_TYPE, v);
            }
            resp
        }
        None => (StatusCode::NOT_FOUND, "frontend not embedded").into_response(),
    }
}

/// True when `path`'s last segment contains a `.` after the final `/` (i.e. it
/// looks like a file with an extension). Used by `strict_assets`.
fn has_file_extension(path: &str) -> bool {
    match path.rsplit('/').next() {
        Some(last) => last.contains('.'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A tiny in-test RustEmbed fixture so the crate's own tests don't need a
    // built frontend. `#[folder]` points at a checked-in fixtures dir under the
    // crate; rust-embed embeds those bytes at compile time. See
    // `tests/fixtures/spa/` for index.html / report.html / assets/app.css.
    #[derive(RustEmbed)]
    #[folder = "tests/fixtures/spa"]
    struct TestAssets;

    fn cfg() -> SpaConfig {
        SpaConfig::with_guards(["api", "auth", "health", "metrics"])
    }

    fn resp(uri_str: &str, cfg: &SpaConfig) -> Response {
        let uri: Uri = uri_str.parse().unwrap();
        spa_response::<TestAssets>(&uri, cfg)
    }

    fn status_and_ct(uri_str: &str, cfg: &SpaConfig) -> (u16, String) {
        let r = resp(uri_str, cfg);
        let status = r.status().as_u16();
        let ct = r
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default();
        (status, ct)
    }

    #[test]
    fn root_returns_html() {
        let (status, ct) = status_and_ct("/", &cfg());
        assert_eq!(status, 200, "root should return 200");
        assert!(ct.contains("text/html"), "root content-type should be text/html, got: {ct}");
    }

    #[test]
    fn known_css_asset_returns_css() {
        let (status, ct) = status_and_ct("/assets/app.css", &cfg());
        assert_eq!(status, 200, "css asset should return 200");
        assert!(ct.contains("text/css"), "css content-type should be text/css, got: {ct}");
    }

    #[test]
    fn api_path_returns_404() {
        let (status, _ct) = status_and_ct("/api/anything", &cfg());
        assert_eq!(status, 404, "api path should return 404 from spa fallback");
    }

    #[test]
    fn api_exact_no_slash_returns_404() {
        // w-transfer / OneMan exact-segment guard: bare `/api` (no trailing
        // slash) must also 404.
        let (status, _ct) = status_and_ct("/api", &cfg());
        assert_eq!(status, 404, "exact /api should 404");
    }

    #[test]
    fn auth_and_metrics_prefixes_return_404() {
        assert_eq!(status_and_ct("/auth/login", &cfg()).0, 404);
        assert_eq!(status_and_ct("/auth", &cfg()).0, 404);
        assert_eq!(status_and_ct("/metrics", &cfg()).0, 404);
    }

    #[test]
    fn unknown_spa_route_returns_shell() {
        let (status, ct) = status_and_ct("/some/client/route", &cfg());
        assert_eq!(status, 200, "unknown SPA route should fall back to the shell");
        assert!(ct.contains("text/html"), "SPA fallback should be text/html, got: {ct}");
    }

    #[test]
    fn client_route_prefixed_health_still_falls_back() {
        // OneMan-erp intent: `health` is guarded as an exact/prefixed server
        // route, but `/health-records` is a CLIENT route → must serve the shell.
        let (status, ct) = status_and_ct("/health-records", &cfg());
        assert_eq!(status, 200, "/health-records is a client route → shell");
        assert!(ct.contains("text/html"));
    }

    #[test]
    fn custom_shell_report_html() {
        // legacy consumer uses report.html as its shell.
        let oms = SpaConfig::with_guards(["api", "auth", "healthz", "metrics"]).shell("report.html");
        let (status, ct) = status_and_ct("/some/report/route", &oms);
        assert_eq!(status, 200);
        assert!(ct.contains("text/html"));
        // healthz is guarded for oms.
        assert_eq!(status_and_ct("/healthz", &oms).0, 404);
    }

    #[test]
    fn embedded_asset_helper_serves_named_shell() {
        // legacy consumer's explicit-route use of embedded_asset.
        assert!(embedded_asset::<TestAssets>("report.html").is_some());
        assert!(embedded_asset::<TestAssets>("does-not-exist.html").is_none());
    }

    #[test]
    fn strict_assets_404s_extensioned_miss_but_extensionless_falls_back() {
        let strict = cfg().strict_assets(true);
        // A missing hashed asset 404s instead of returning HTML.
        assert_eq!(status_and_ct("/assets/missing.[hash].js", &strict).0, 404);
        // A client route with no extension still falls back to the shell.
        assert_eq!(status_and_ct("/dashboard/settings", &strict).0, 200);
    }

    #[test]
    fn closure_guard_reproduces_starts_with_upload() {
        // legacy consumer / w-transfer literally guard with `path.starts_with("upload")`.
        // The closure form reproduces that EXACTLY — including the cases the
        // string matcher cannot reach.
        let cfg = SpaConfig::with_guard_fn(|p| p.starts_with("upload"));
        assert_eq!(status_and_ct("/upload", &cfg).0, 404, "exact /upload guarded");
        assert_eq!(status_and_ct("/upload/file.bin", &cfg).0, 404, "/upload/ subpath guarded");
        // The string guard CANNOT reach these (only `==upload` / `upload/`):
        assert_eq!(status_and_ct("/uploads", &cfg).0, 404, "/uploads guarded by starts_with");
        assert_eq!(status_and_ct("/uploadthing", &cfg).0, 404, "/uploadthing guarded by starts_with");
        // A non-matching client route still falls back to the shell.
        let (status, ct) = status_and_ct("/dashboard", &cfg);
        assert_eq!(status, 200, "non-upload route → shell");
        assert!(ct.contains("text/html"));
        // Assets still served, shell at root still served — machinery unchanged.
        assert_eq!(status_and_ct("/assets/app.css", &cfg).0, 200);
        assert_eq!(status_and_ct("/", &cfg).0, 200);
    }

    #[test]
    fn string_guard_cannot_reproduce_starts_with_upload() {
        // Proof of the gap the closure closes: the bare-string `"upload"` guard
        // matches only exact `/upload` and `/upload/…`, NOT `/uploads`. So a
        // consumer that hand-rolled `starts_with("upload")` could not migrate to
        // `with_guards(["upload"])` without a behavior change.
        let cfg = SpaConfig::with_guards(["upload"]);
        assert_eq!(status_and_ct("/upload", &cfg).0, 404, "exact /upload still guarded");
        assert_eq!(status_and_ct("/upload/file.bin", &cfg).0, 404, "/upload/ subpath guarded");
        // The gap: `/uploads` falls through to the shell under the string guard.
        assert_eq!(status_and_ct("/uploads", &cfg).0, 200, "/uploads NOT guarded by string form");
    }

    #[test]
    fn guard_fn_builder_combines_with_other_options() {
        // The `.guard_fn(..)` builder composes with shell/strict_assets.
        let cfg = SpaConfig::default()
            .shell("report.html")
            .strict_assets(true)
            .guard_fn(|p| p.starts_with("upload"));
        assert_eq!(status_and_ct("/uploads", &cfg).0, 404, "closure guard active");
        assert_eq!(status_and_ct("/some/route", &cfg).0, 200, "report.html shell served");
        // strict_assets still fires on an extensioned miss.
        assert_eq!(status_and_ct("/assets/missing.[hash].js", &cfg).0, 404);
    }

    #[test]
    fn guard_redirect_redirects_guarded_routes() {
        let cfg = SpaConfig::with_guard_fn(|p| p.starts_with("upload")).guard_redirect("/login");
        let r = resp("/upload/file.bin", &cfg);
        assert_eq!(r.status().as_u16(), 303, "guarded route redirects (303 See Other)");
        assert_eq!(
            r.headers().get(header::LOCATION).unwrap().to_str().unwrap(),
            "/login"
        );
        // Non-guarded route is unaffected by the redirect hook.
        assert_eq!(status_and_ct("/dashboard", &cfg).0, 200);
    }

    #[test]
    fn guard_redirect_works_with_string_guard_too() {
        let cfg = SpaConfig::with_guards(["api"]).guard_redirect("/login");
        let r = resp("/api/whatever", &cfg);
        assert_eq!(r.status().as_u16(), 303);
        assert_eq!(r.headers().get(header::LOCATION).unwrap().to_str().unwrap(), "/login");
    }

    #[test]
    fn debug_renders_guard_fn_placeholder() {
        let cfg = SpaConfig::with_guard_fn(|p| p.starts_with("upload"));
        let s = format!("{cfg:?}");
        assert!(s.contains("guard_fn: Some(\"<fn>\")"), "debug shows fn placeholder, got: {s}");
        let plain = SpaConfig::default();
        assert!(format!("{plain:?}").contains("guard_fn: None"));
    }

    #[test]
    fn cache_control_immutable_for_assets_no_cache_for_shell() {
        let cc = cfg().cache_control(true);
        let asset = resp("/assets/app.css", &cc);
        assert_eq!(
            asset.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
            "public, max-age=31536000, immutable"
        );
        let shell = resp("/some/client/route", &cc);
        assert_eq!(
            shell.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-cache"
        );
    }
}
