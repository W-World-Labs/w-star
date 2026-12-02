//! Full configurable HTTP-capture middleware — the shared superset of the
//! hand-rolled Radar middlewares carried by data-asset-platform / w-search /
//! w-maas / w-id (`radar.rs` / `observability/middleware.rs` /
//! `integrations/radar.rs`).
//!
//! The 0.3.3 payload builders ([`crate::http_span_payload`] /
//! [`crate::http_error_payload`]) already single-source the `/collect` and
//! `/errors/capture` wire bytes; this module adds everything *around* them:
//! route extraction + normalization, lenient traceparent parsing, hex
//! trace/span id generation, skip rules, env-chain config resolution, the
//! optional auth usage signal, and the spawned 2s-timeout POST transport.
//! Consumer drift is captured as explicit [`HttpCaptureConfig`] knobs so each
//! service keeps matching HTTP fields while deleting its local copy; the
//! SDK's `session_id` intentionally adds a stable tracking-code namespace.
//!
//! Two layers:
//! - **Layer 1** — [`HttpCaptureCtx::begin`] / [`HttpCaptureCtx::finish`] /
//!   [`HttpCaptureCtx::finish_with_duration`]: for services whose middleware
//!   interleaves Radar capture with other concerns (w-maas: request-id +
//!   in-process metrics share the duration; w-id: traceparent header emitted
//!   even when ingest is disabled).
//! - **Layer 2** — [`track_http_request`]: the drop-in axum middleware
//!   (`axum::middleware::from_fn_with_state(config, xradar::track_http_request)`)
//!   matching the data-asset / w-search twins: MatchedPath-or-raw-path route,
//!   path+query target, traceparent response header only when a context
//!   exists.
//!
//! ## Donor-divergence decisions (recorded here on purpose)
//!
//! - **Lenient traceparent parse.** All four donors ship the same lenient
//!   parser ported here as [`parse_traceparent_lenient`]: it does NOT require
//!   the flags field to be hex and does NOT lowercase the ids, unlike the
//!   stricter pre-existing [`crate::parse_traceparent`]. The middleware uses
//!   the lenient variant so inbound-trace continuation behaves exactly as the
//!   donors do today (e.g. flags `zz` are accepted, uppercase ids pass
//!   through unmodified).
//! - **`IdSource::Uuid4` is rand-hex, not a real UUID.** xradar deliberately
//!   carries no `uuid` dependency. w-maas only ever uses
//!   `Uuid::new_v4().simple()` truncated to 32/16 lowercase hex chars, and
//!   Radar treats the ids as opaque hex, so the crate's rand-based hex of the
//!   same length is byte-shape-identical (a real uuid4 would pin the
//!   version/variant nibbles; nothing downstream reads them).
//! - **Skip rules evaluate the concrete request path** (the part of `target`
//!   before `?`), as 3 of 4 donors do. w-maas evaluated its skip set against
//!   the MatchedPath route template instead — align-class drift with no
//!   behavioral difference for its route table (its skip entries are literal
//!   routes); a consumer that must preserve route-template skip exactly can
//!   pre-gate in its own shell before calling [`HttpCaptureCtx::begin`].
//! - **`gate_on_code(false)`** exists solely for w-id, which emits the
//!   traceparent response header even when `W_RADAR_CODE` is unset; the
//!   ingest POST is still gated on the code chain at finish time.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;

use crate::{http_error_payload, http_span_payload, HttpSpanCapture};

const DEFAULT_ENDPOINT: &str = "https://radar.region-a.example.invalid";
const DEFAULT_SLOW_TRACE_MS: u64 = 1_000;

/// Shared id counter for [`IdSource::CounterTimePid`] — ported from the
/// donors' `static W_RADAR_ID_COUNTER: AtomicU64 = AtomicU64::new(1)`.
static HTTP_CAPTURE_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================
// Ported primitives
// ============================================================

/// The donors' lenient W3C-traceparent parser, ported char-for-char from
/// data-asset `radar.rs` (`radar_parse_traceparent`; byte-identical in
/// w-search / w-maas / w-id). Returns `(trace_id, parent_span_id)`.
///
/// Differences from the stricter [`crate::parse_traceparent`], kept on
/// purpose because the donors' middleware behavior is the contract here:
/// - the flags field only needs `len == 2`, it is NOT required to be hex;
/// - trace/span ids are returned as-is, NOT lowercased.
pub fn parse_traceparent_lenient(value: &str) -> Option<(String, String)> {
    let mut parts = value.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some()
        || version != "00"
        || trace_id.len() != 32
        || parent_span_id.len() != 16
        || flags.len() != 2
        || !trace_id.chars().all(|ch| ch.is_ascii_hexdigit())
        || !parent_span_id.chars().all(|ch| ch.is_ascii_hexdigit())
    {
        return None;
    }
    Some((trace_id.to_string(), parent_span_id.to_string()))
}

/// Inspect the request's `Authorization` header without doing any upstream
/// validation — the non-secret auth usage signal data-asset / w-search attach
/// to every span so the central W-ID side can attribute usage to the right
/// key. Returns `(auth_scheme, auth_key_prefix)`:
/// - scheme is lowercased (`bearer` / `basic` / …);
/// - the prefix is the first 8 chars of the bearer token (matches the
///   `key_prefix` column W-ID stores in `api_keys`) and is only produced for
///   non-empty `Bearer` credentials. Never contains the full secret.
pub fn auth_signal_for(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(raw) = raw else {
        return (None, None);
    };
    let (scheme, value) = match raw.split_once(' ') {
        Some((s, v)) => (s.to_ascii_lowercase(), v.trim()),
        None => return (None, None),
    };
    if scheme != "bearer" || value.is_empty() {
        return (Some(scheme), None);
    }
    let prefix: String = value.chars().take(8).collect();
    (Some(scheme), Some(prefix))
}

/// The w-maas / w-id route normalization: identical to
/// [`crate::normalize_path`] except the `{param}`-brace rule is absent, so
/// literal `{template}` segments survive (those two services never see brace
/// segments because they normalize concrete paths / their templates are
/// matched before the brace rule would fire).
fn normalize_path_no_brace(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    if path == "/" {
        return "/".to_string();
    }
    path.split('/')
        .map(|segment| {
            if segment.is_empty() {
                "".to_string()
            } else if high_cardinality_segment_no_brace(segment) {
                ":id".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn high_cardinality_segment_no_brace(segment: &str) -> bool {
    segment.parse::<i64>().is_ok()
        || (segment.len() >= 16
            && (segment.chars().all(|ch| ch.is_ascii_hexdigit())
                || segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))))
        || (segment.len() >= 20 && segment.matches('-').count() >= 2)
}

fn first_env_value(keys: &[String]) -> Option<String> {
    keys.iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    })
}

fn env_value(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

// ============================================================
// Config knobs
// ============================================================

/// Which paths the middleware must NOT capture. All variants are evaluated
/// against the request path with any `?query` already stripped.
#[derive(Clone)]
pub enum SkipRule {
    /// The fleet-default skip set ([`crate::should_skip_path`]): health/ready/
    /// metrics endpoints, Radar's own ingest routes (`/collect`,
    /// `/errors/capture`, `/pixel/`), `/assets/` + `/static/` prefixes, and
    /// the static-asset suffix list (`.js`, `.css`, `.ico`, `.svg`, `.png`,
    /// `.jpg`, `.jpeg`, `.gif`, `.webp`, `.woff`, `.woff2`,
    /// case-insensitive).
    Default,
    /// [`SkipRule::Default`] plus extra entries. An entry ending in `/` is a
    /// prefix match (w-id: `/sdk/`, `/dashboard/assets/`); anything else is
    /// an exact match (w-search: `/api/health`, `/openapi.json`,
    /// `/api/openapi.json`; w-maas: `/v1/health`).
    DefaultPlus(Vec<String>),
    /// Fully caller-defined predicate; receives the query-stripped path.
    Custom(Arc<dyn Fn(&str) -> bool + Send + Sync>),
}

impl SkipRule {
    /// `true` when `path` must not be captured. Strips a `?query` suffix
    /// before evaluating, so it can be fed either a bare path or a
    /// path-and-query target.
    pub fn should_skip(&self, path: &str) -> bool {
        let path = path.split('?').next().unwrap_or(path);
        match self {
            SkipRule::Default => crate::should_skip_path(path),
            SkipRule::DefaultPlus(extras) => {
                crate::should_skip_path(path)
                    || extras.iter().any(|entry| {
                        if entry.ends_with('/') {
                            path.starts_with(entry.as_str())
                        } else {
                            path == entry
                        }
                    })
            }
            SkipRule::Custom(predicate) => predicate(path),
        }
    }
}

impl fmt::Debug for SkipRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipRule::Default => write!(f, "SkipRule::Default"),
            SkipRule::DefaultPlus(extras) => f
                .debug_tuple("SkipRule::DefaultPlus")
                .field(extras)
                .finish(),
            SkipRule::Custom(_) => write!(f, "SkipRule::Custom(<fn>)"),
        }
    }
}

/// How trace/span hex ids are generated when no inbound traceparent supplies
/// them. Both produce 32-char (trace) / 16-char (span) lowercase hex.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdSource {
    /// The data-asset / w-search / w-monitor / omni-nvr scheme:
    /// `{now_nanos ^ pid:016x}{atomic_counter:016x}`, truncated to 16 chars
    /// for span ids. The counter is crate-global and starts at 1.
    CounterTimePid,
    /// 32/16-char lowercase random hex, byte-shape-identical to w-maas's
    /// truncated `Uuid::new_v4().simple()`. NOT a real uuid4 — xradar carries
    /// no `uuid` dependency and nothing downstream reads the version/variant
    /// nibbles (Radar treats these ids as opaque hex). Recorded as a
    /// conscious divergence; see the module docs.
    Uuid4,
}

impl IdSource {
    /// Generate a hex id of `chars` length (callers use 32 for trace ids,
    /// 16 for span ids). Ports the donors' truncate-only-when-`<= 16` rule
    /// verbatim.
    pub fn hex_id(&self, chars: usize) -> String {
        match self {
            IdSource::CounterTimePid => {
                let count = HTTP_CAPTURE_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|value| value.as_nanos())
                    .unwrap_or_default();
                let process = std::process::id() as u128;
                let mut value = format!("{:016x}{:016x}", (now ^ process) as u64, count);
                if chars <= 16 {
                    value.truncate(chars);
                }
                value
            }
            IdSource::Uuid4 => {
                let mut value = crate::hex_id(16);
                if chars <= 16 {
                    value.truncate(chars);
                }
                value
            }
        }
    }
}

/// Configuration for the HTTP-capture middleware. Built once at startup and
/// handed to [`track_http_request`] via
/// `axum::middleware::from_fn_with_state`, or to [`HttpCaptureCtx::begin`]
/// from a hand-rolled middleware shell.
///
/// Every knob defaults to the richest-twin (data-asset) behavior except
/// `capture_auth_signal`, which defaults to `false` because it adds the
/// `auth.scheme` / `auth.key_prefix` wire attributes — consumers that ship
/// them today (data-asset, w-search) opt in explicitly.
/// The capture context clones the config once per request so it can
/// resolve env chains at finish time. Sharing the defaults and chains
/// behind `Arc` makes that clone pointer-bumps only — every field here is
/// private, so the wire behavior and public API are unchanged.
#[derive(Clone, Debug)]
pub struct HttpCaptureConfig {
    service_name_default: Arc<str>,
    release_default: Arc<str>,
    environment_default: Arc<str>,
    code_env_chain: Arc<Vec<String>>,
    endpoint_env_chain: Arc<Vec<String>>,
    slow_trace_env_chain: Arc<Vec<String>>,
    environment_env_chain: Arc<Vec<String>>,
    skip: SkipRule,
    mask_brace_segments: bool,
    capture_auth_signal: bool,
    id_source: IdSource,
    client: Option<reqwest::Client>,
    gate_on_code: bool,
}

impl HttpCaptureConfig {
    /// `service_name_default` is the fallback when `SERVICE_NAME` is unset;
    /// `release_default` is the fallback when `APP_RELEASE` is unset and MUST
    /// be the consumer's own version (pass `env!("CARGO_PKG_VERSION")` from
    /// the consumer crate — evaluating it inside xradar would bake the SDK's
    /// version instead).
    pub fn new(
        service_name_default: impl Into<String>,
        release_default: impl Into<String>,
    ) -> Self {
        Self {
            service_name_default: Arc::from(service_name_default.into().as_str()),
            release_default: Arc::from(release_default.into().as_str()),
            environment_default: Arc::from("production"),
            code_env_chain: Arc::new(vec!["W_RADAR_CODE".to_string()]),
            endpoint_env_chain: Arc::new(vec![
                "W_RADAR_ENDPOINT".to_string(),
                "W_RADAR_URL".to_string(),
                "W_RADAR_ORIGIN".to_string(),
            ]),
            slow_trace_env_chain: Arc::new(vec![
                "W_RADAR_SLOW_TRACE_MS".to_string(),
                "SLOW_TRACE_MS".to_string(),
            ]),
            environment_env_chain: Arc::new(vec!["APP_ENV".to_string()]),
            skip: SkipRule::Default,
            mask_brace_segments: true,
            capture_auth_signal: false,
            id_source: IdSource::CounterTimePid,
            client: None,
            gate_on_code: true,
        }
    }

    /// Env vars (in priority order) holding the Radar project code. Default
    /// `[W_RADAR_CODE]`; w-id also accepts `RADAR_CODE`.
    pub fn code_env_chain<I, S>(mut self, chain: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.code_env_chain = Arc::new(chain.into_iter().map(Into::into).collect());
        self
    }

    /// Env vars (in priority order) holding the Radar ingest origin. Default
    /// `[W_RADAR_ENDPOINT, W_RADAR_URL, W_RADAR_ORIGIN]`.
    pub fn endpoint_env_chain<I, S>(mut self, chain: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.endpoint_env_chain = Arc::new(chain.into_iter().map(Into::into).collect());
        self
    }

    /// Env vars (in priority order) holding the slow-trace threshold in ms.
    /// Default `[W_RADAR_SLOW_TRACE_MS, SLOW_TRACE_MS]`, falling back to
    /// 1000.
    pub fn slow_trace_env_chain<I, S>(mut self, chain: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.slow_trace_env_chain = Arc::new(chain.into_iter().map(Into::into).collect());
        self
    }

    /// Env vars (in priority order) holding the deployment environment.
    /// Default `[APP_ENV]`; w-maas also accepts `RUST_ENV`.
    pub fn environment_env_chain<I, S>(mut self, chain: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.environment_env_chain = Arc::new(chain.into_iter().map(Into::into).collect());
        self
    }

    /// Fallback environment when none of `environment_env_chain` is set.
    /// Default `"production"` (all four donors).
    pub fn environment_default(mut self, environment_default: impl Into<String>) -> Self {
        self.environment_default = Arc::from(environment_default.into().as_str());
        self
    }

    /// Which paths to skip. See [`SkipRule`].
    pub fn skip(mut self, skip: SkipRule) -> Self {
        self.skip = skip;
        self
    }

    /// When `true` (default; data-asset / w-search), `{param}` route-template
    /// segments normalize to `:id` ([`crate::normalize_path`]); when `false`
    /// (w-maas / w-id), brace segments pass through literally.
    pub fn mask_brace_segments(mut self, mask_brace_segments: bool) -> Self {
        self.mask_brace_segments = mask_brace_segments;
        self
    }

    /// When `true`, attach the non-secret `auth.scheme` / `auth.key_prefix`
    /// usage signal extracted by [`auth_signal_for`]. Default `false`.
    pub fn capture_auth_signal(mut self, capture_auth_signal: bool) -> Self {
        self.capture_auth_signal = capture_auth_signal;
        self
    }

    /// Trace/span id scheme. Default [`IdSource::CounterTimePid`].
    pub fn id_source(mut self, id_source: IdSource) -> Self {
        self.id_source = id_source;
        self
    }

    /// Inject a shared reqwest client for the ingest POSTs (w-maas reuses its
    /// app-wide `state.http_client`). `None` (default) builds a fresh
    /// 2s-timeout client inside each spawned send task, matching the other
    /// donors.
    pub fn client(mut self, client: Option<reqwest::Client>) -> Self {
        self.client = client;
        self
    }

    /// When `true` (default), [`HttpCaptureCtx::begin`] returns `None` unless
    /// the code env chain resolves — no context, no traceparent response
    /// header, no POST. w-id sets `false`: the context (and therefore the
    /// traceparent header) is always produced for non-skipped paths, while
    /// the ingest POST stays gated on the code at finish time.
    pub fn gate_on_code(mut self, gate_on_code: bool) -> Self {
        self.gate_on_code = gate_on_code;
        self
    }

    // ── env-chain resolution (read at request time, like the donors) ──────

    /// First non-empty (trimmed) value of the code env chain.
    pub fn resolve_code(&self) -> Option<String> {
        first_env_value(&self.code_env_chain)
    }

    /// Ingest origin: first non-empty value of the endpoint env chain, else
    /// `https://radar.region-a.example.invalid`; trailing `/` trimmed.
    pub fn resolve_endpoint(&self) -> String {
        first_env_value(&self.endpoint_env_chain)
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string())
            .trim_end_matches('/')
            .to_string()
    }

    /// Slow-trace threshold (ms): first parseable value of the chain, else
    /// 1000.
    pub fn resolve_slow_trace_ms(&self) -> u64 {
        first_env_value(&self.slow_trace_env_chain)
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_SLOW_TRACE_MS)
    }

    /// Deployment environment: env chain, else the configured default.
    pub fn resolve_environment(&self) -> String {
        first_env_value(&self.environment_env_chain)
            .unwrap_or_else(|| self.environment_default.to_string())
    }

    /// Service name: `SERVICE_NAME` env, else the configured default.
    pub fn resolve_service_name(&self) -> String {
        env_value("SERVICE_NAME").unwrap_or_else(|| self.service_name_default.to_string())
    }

    /// Release: `APP_RELEASE` env, else the configured default (the
    /// consumer's own `CARGO_PKG_VERSION`).
    pub fn resolve_release(&self) -> String {
        env_value("APP_RELEASE").unwrap_or_else(|| self.release_default.to_string())
    }

    /// Apply the configured [`SkipRule`] to a path (or path-and-query).
    pub fn should_skip(&self, path: &str) -> bool {
        self.skip.should_skip(path)
    }

    /// Normalize a raw route (MatchedPath template or concrete path) to the
    /// low-cardinality route label, honoring `mask_brace_segments`.
    pub fn normalize_route(&self, route_raw: &str) -> String {
        if self.mask_brace_segments {
            crate::normalize_path(route_raw)
        } else {
            normalize_path_no_brace(route_raw)
        }
    }
}

// ============================================================
// Layer 1 — begin/finish core
// ============================================================

/// In-flight capture context for one HTTP request. Created by
/// [`HttpCaptureCtx::begin`] before the handler runs; consumed by
/// [`HttpCaptureCtx::finish`] (self-measured duration) or
/// [`HttpCaptureCtx::finish_with_duration`] (caller-measured duration,
/// w-maas's shared-duration interleave) after the response status is known.
#[derive(Clone, Debug)]
pub struct HttpCaptureCtx {
    config: HttpCaptureConfig,
    method: String,
    target: String,
    route: String,
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    traceparent: String,
    started_at_ms: i64,
    started: Instant,
    auth_scheme: Option<String>,
    auth_key_prefix: Option<String>,
}

impl HttpCaptureCtx {
    /// Start capturing one request. Returns `None` when the request must not
    /// be captured: the code env chain is unresolved (unless
    /// `gate_on_code(false)`), or the skip rule matches the request path
    /// (the part of `target` before `?`).
    ///
    /// - `target` is the raw request target (path + query), e.g. from
    ///   `uri().path_and_query()`.
    /// - `route_raw` is the route template when available (axum
    ///   `MatchedPath`) or the concrete path; it is normalized via
    ///   [`HttpCaptureConfig::normalize_route`].
    /// - `headers` supplies the inbound `traceparent` (parsed leniently —
    ///   see [`parse_traceparent_lenient`]) and, when `capture_auth_signal`
    ///   is on, the `Authorization` usage signal.
    pub fn begin(
        config: &HttpCaptureConfig,
        method: &str,
        target: &str,
        route_raw: &str,
        headers: &HeaderMap,
    ) -> Option<Self> {
        if config.gate_on_code && config.resolve_code().is_none() {
            return None;
        }
        if config.should_skip(target) {
            return None;
        }
        let parent = headers
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_traceparent_lenient);
        let trace_id = parent
            .as_ref()
            .map(|(trace_id, _)| trace_id.clone())
            .unwrap_or_else(|| config.id_source.hex_id(32));
        let parent_span_id = parent.map(|(_, span_id)| span_id);
        let span_id = config.id_source.hex_id(16);
        let traceparent = format!("00-{trace_id}-{span_id}-01");
        let (auth_scheme, auth_key_prefix) = if config.capture_auth_signal {
            auth_signal_for(headers)
        } else {
            (None, None)
        };
        Some(Self {
            config: config.clone(),
            method: method.to_string(),
            target: target.to_string(),
            route: config.normalize_route(route_raw),
            trace_id,
            span_id,
            parent_span_id,
            traceparent,
            started_at_ms: crate::current_time_millis(),
            started: Instant::now(),
            auth_scheme,
            auth_key_prefix,
        })
    }

    /// The outbound `traceparent` header value
    /// (`00-{trace_id}-{span_id}-01`).
    pub fn traceparent(&self) -> &str {
        &self.traceparent
    }

    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    pub fn span_id(&self) -> &str {
        &self.span_id
    }

    pub fn parent_span_id(&self) -> Option<&str> {
        self.parent_span_id.as_deref()
    }

    /// The normalized route label, e.g. `/api/projects/:id`.
    pub fn route(&self) -> &str {
        &self.route
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// Finish with a self-measured duration (elapsed since
    /// [`HttpCaptureCtx::begin`]). Must be called inside a tokio runtime —
    /// the ingest POST is `tokio::spawn`ed so the response is never delayed.
    pub fn finish(self, status_code: u16) {
        let duration_ms = self.started.elapsed().as_millis() as u64;
        self.finish_with_duration(status_code, duration_ms);
    }

    /// Finish with a caller-measured duration (w-maas measures one duration
    /// shared by its in-process metrics and the Radar capture). Resolves
    /// code/endpoint/slow-trace/service/release/environment from the config's
    /// env chains at finish time (exactly like the donors), builds the
    /// [`HttpSpanCapture`], and spawns the `POST /collect` plus — for 5xx —
    /// the `POST /errors/capture`, reusing [`crate::http_span_payload`] /
    /// [`crate::http_error_payload`] so the wire bytes are provably the
    /// 0.3.3-pinned contract. The POST is silently best-effort: telemetry
    /// must never break the host.
    pub fn finish_with_duration(self, status_code: u16, duration_ms: u64) {
        let Some(code) = self.config.resolve_code() else {
            return;
        };
        let endpoint = self.config.resolve_endpoint();
        let capture = HttpSpanCapture {
            code,
            endpoint: endpoint.clone(),
            service_name: self.config.resolve_service_name(),
            release: Some(self.config.resolve_release()),
            environment: Some(self.config.resolve_environment()),
            slow_trace_ms: self.config.resolve_slow_trace_ms(),
            method: self.method,
            route: self.route,
            target: self.target,
            status_code,
            duration_ms,
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent_span_id: self.parent_span_id,
            traceparent: self.traceparent,
            started_at_ms: self.started_at_ms,
            finished_at_ms: crate::current_time_millis(),
            auth_scheme: self.auth_scheme,
            auth_key_prefix: self.auth_key_prefix,
        };
        let client = self.config.client.clone();
        tokio::spawn(async move {
            let client = client.unwrap_or_else(crate::fallback_capture_client);

            let span_payload = http_span_payload(&capture).to_string();
            let _ = client
                .post(format!("{endpoint}/collect"))
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(span_payload)
                .send()
                .await;

            if let Some(error_payload) = http_error_payload(&capture) {
                let _ = client
                    .post(format!("{endpoint}/errors/capture"))
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(error_payload.to_string())
                    .send()
                    .await;
            }
        });
    }
}

// ============================================================
// Layer 2 — drop-in axum middleware
// ============================================================

/// Drop-in axum middleware replicating the data-asset / w-search
/// `track_request` twins. Install with:
///
/// ```ignore
/// let config = HttpCaptureConfig::new("my-service", env!("CARGO_PKG_VERSION"))
///     .capture_auth_signal(true);
/// let app = Router::new()
///     .route(...)
///     .layer(axum::middleware::from_fn_with_state(config, xradar::track_http_request));
/// ```
///
/// Route = `MatchedPath` template when present, else the concrete path;
/// target = path + query; the `traceparent` response header is only set when
/// a capture context exists (code resolved + path not skipped — unless
/// `gate_on_code(false)`).
pub async fn track_http_request(
    axum::extract::State(config): axum::extract::State<HttpCaptureConfig>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = request.method().as_str().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/")
        .to_string();
    let route_raw = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|matched| matched.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let context = HttpCaptureCtx::begin(&config, &method, &target, &route_raw, request.headers());

    let mut response = next.run(request).await;

    if let Some(context) = context {
        if let Ok(value) = axum::http::HeaderValue::from_str(context.traceparent()) {
            response
                .headers_mut()
                .insert(axum::http::HeaderName::from_static("traceparent"), value);
        }
        context.finish(response.status().as_u16());
    }

    response
}
