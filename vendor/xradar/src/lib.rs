use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_ENDPOINT: &str = "https://radar.region-a.example.invalid";

/// SDK semver. The Capabilities wire payload carries this verbatim so the
/// Radar receiver can spot version skew across deployed binaries.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(any(feature = "async-client", feature = "blocking"))]
/// Install the ring-backed rustls provider unless the host selected another
/// process-wide provider first. Call this before constructing a separate
/// reqwest client when using xradar in the same process.
pub fn install_rustls_ring_provider() {
    // A host may have installed a different process-wide provider first. That
    // is valid: rustls rejects a second installation, so deliberately ignore
    // the result rather than panicking or replacing the host's choice.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

// ============================================================
// Phase-2 capability self-report — types + builder
// ============================================================
//
// The Capabilities type is the complement of the static source-grep scanner
// in radar::platform_runtime::Capabilities. This one is built INSIDE the
// running process so it reports the actually-deployed binary's state
// (real git sha at build time, real pid, real uptime). Hosts populate the
// builder once at startup and call `XRadarClient::report_capabilities()`.

/// Snapshot of what a deployed product looks like at runtime. Sent to
/// Radar's `POST /api/platform/runtime/capabilities` endpoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capabilities {
    pub project_id: Option<String>,
    pub instance_id: Option<String>,
    pub host: Option<String>,
    pub runtime: String,
    #[serde(default)]
    pub sdks: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy: Option<TenancyState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitState>,
    pub process: ProcessInfo,
    pub reported_at: i64,
    pub sdk_version: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenancyState {
    pub mirror_installed: bool,
    pub auth_callback_wires_mirror: bool,
    pub principal_can_access_uses: u32,
    pub user_owned_tables: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitState {
    pub branch: Option<String>,
    pub sha: Option<String>,
    pub dirty: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub started_at: i64,
    pub uptime_seconds: u64,
}

impl ProcessInfo {
    /// Build a ProcessInfo snapshot for the current process. `started_at` is
    /// the unix-second timestamp of "now" so uptime can be computed against
    /// it later; callers that want uptime relative to actual boot should
    /// cache one of these at startup and compute the delta themselves.
    pub fn now() -> Self {
        let started_at = current_time_secs();
        Self {
            pid: std::process::id(),
            started_at,
            uptime_seconds: 0,
        }
    }
}

impl Capabilities {
    /// Build a Capabilities with sensible defaults: runtime="rust", process
    /// from the live process, host from $HOSTNAME or the operating system when available, sdk_version
    /// = this crate's CARGO_PKG_VERSION. The host project layers extra
    /// detail (tenancy/git/SDK versions) on top via the builder methods.
    pub fn new(project_id: impl Into<String>) -> Self {
        let process = ProcessInfo::now();
        let reported_at = process.started_at;
        let host = std::env::var("HOSTNAME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());
        let mut sdks = BTreeMap::new();
        sdks.insert("xradar".to_string(), SDK_VERSION.to_string());
        Self {
            project_id: Some(project_id.into()),
            instance_id: None,
            host,
            runtime: "rust".to_string(),
            sdks,
            tenancy: None,
            git: None,
            process,
            reported_at,
            sdk_version: SDK_VERSION.to_string(),
        }
    }

    pub fn project_id(mut self, project_id: impl Into<String>) -> Self {
        self.project_id = Some(project_id.into());
        self
    }

    pub fn instance_id(mut self, instance_id: impl Into<String>) -> Self {
        self.instance_id = Some(instance_id.into());
        self
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn runtime(mut self, runtime: impl Into<String>) -> Self {
        self.runtime = runtime.into();
        self
    }

    /// Insert (or replace) an entry under `sdks`. The host calls this once
    /// per dependency it wants Radar to know about (`w_id_sdk`,
    /// `radar_online`, …).
    pub fn sdk_version(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.sdks.insert(name.into(), version.into());
        self
    }

    pub fn tenancy(mut self, tenancy: TenancyState) -> Self {
        self.tenancy = Some(tenancy);
        self
    }

    pub fn git(mut self, git: GitState) -> Self {
        self.git = Some(git);
        self
    }

    pub fn process(mut self, process: ProcessInfo) -> Self {
        self.process = process;
        self
    }

    pub fn reported_at(mut self, reported_at: i64) -> Self {
        self.reported_at = reported_at;
        self
    }

    /// Read git state from `XRADAR_HOST_GIT_*` env vars (typically set at
    /// build time by `xradar::build_helpers::capture_git_env()`). Always
    /// returns a populated `Capabilities`; if no vars are set the `GitState`
    /// has `branch=None`, `sha=None`, `dirty=false`.
    pub fn git_from_env(mut self) -> Self {
        let branch = env_value_opt("XRADAR_HOST_GIT_BRANCH");
        let sha = env_value_opt("XRADAR_HOST_GIT_SHA");
        let dirty = matches!(
            env_value_opt("XRADAR_HOST_GIT_DIRTY").as_deref(),
            Some("1") | Some("true") | Some("yes")
        );
        self.git = Some(GitState { branch, sha, dirty });
        self
    }
}

/// Serialize a Capabilities to the canonical wire format. Returns
/// `serde_json::Value` so callers can post directly via reqwest's `.json()`.
pub fn build_capabilities_payload(caps: &Capabilities) -> Value {
    serde_json::to_value(caps).unwrap_or(Value::Null)
}

fn env_value_opt(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn current_time_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs() as i64)
        .unwrap_or_default()
}

/// Heartbeat interval for the background capability pusher. 15 minutes is
/// long enough to stay under per-project rate limits across the workspace
/// (currently 48 projects → ~3 push/min globally) but short enough that
/// `last_push_at` stays fresh under the scanner's 1h freshness window.
pub const CAPABILITIES_HEARTBEAT_SECS: u64 = 15 * 60;

// ============================================================
// build_helpers — for the host project's build.rs
// ============================================================
//
// Hosts can call `xradar::build_helpers::capture_git_env()` from their own
// build.rs to emit `cargo:rustc-env=XRADAR_HOST_GIT_*` lines so the runtime
// `Capabilities::git_from_env()` picks them up. Fails gracefully (sets
// "unknown" / no-emit) outside a git repo so containerised builds don't
// break.

pub mod architecture;
pub use architecture::*;

pub mod profiling;

#[cfg(feature = "axum")]
pub mod http_capture;

#[cfg(feature = "axum")]
pub use http_capture::{
    auth_signal_for, parse_traceparent_lenient, track_http_request, HttpCaptureConfig,
    HttpCaptureCtx, IdSource, SkipRule,
};

#[cfg(feature = "tracing-bridge")]
pub mod tracing_bridge;

#[cfg(feature = "tracing-bridge")]
pub use tracing_bridge::{CaptureMode, TracingBridge};

#[cfg(feature = "tracing-bridge")]
#[derive(Clone)]
pub(crate) struct ScopedTraceContext {
    pub trace_id: String,
    pub span_id: String,
}

#[cfg(feature = "tracing-bridge")]
tokio::task_local! { static XRADAR_TRACE_CONTEXT: ScopedTraceContext; }

/// Run a future with an explicit Radar trace parent for tracing-bridge spans.
/// Tokio tasks spawned inside the future do not inherit this scope automatically.
#[cfg(feature = "tracing-bridge")]
pub async fn with_trace_context<F: std::future::Future>(span: &Span, future: F) -> F::Output {
    XRADAR_TRACE_CONTEXT
        .scope(
            ScopedTraceContext {
                trace_id: span.trace_id.clone(),
                span_id: span.span_id.clone(),
            },
            future,
        )
        .await
}

#[cfg(feature = "tracing-bridge")]
pub fn init_tracing(service_name: &str) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer as _;

    let crate_filter = service_name.replace('-', "_");
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| format!("{crate_filter}=info,tower_http=info").into());

    let registry = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_filter(env_filter));

    if let Some(config) = ClientConfig::from_env() {
        registry
            .with(TracingBridge::new(config).min_duration_ms(1))
            .init();
    } else {
        registry.init();
    }
}

pub mod build_helpers {
    use std::process::Command;

    /// Run `git rev-parse HEAD`, `git rev-parse --abbrev-ref HEAD` and
    /// `git status --porcelain` and emit them as `cargo:rustc-env=…` lines.
    /// Safe to call from any host project's `build.rs main()`; when the
    /// commands are unavailable (no git, detached worktree, container with
    /// `.git` stripped) we emit nothing and the runtime values fall back to
    /// None.
    pub fn capture_git_env() {
        // Tell cargo to rerun the build script when HEAD moves.
        println!("cargo:rerun-if-changed=.git/HEAD");
        println!("cargo:rerun-if-changed=.git/index");

        if let Some(sha) = run_git(&["rev-parse", "HEAD"]) {
            println!("cargo:rustc-env=XRADAR_HOST_GIT_SHA={sha}");
        }
        if let Some(branch) = run_git(&["rev-parse", "--abbrev-ref", "HEAD"]) {
            println!("cargo:rustc-env=XRADAR_HOST_GIT_BRANCH={branch}");
        }
        if let Some(status) = run_git(&["status", "--porcelain"]) {
            let dirty = if status.trim().is_empty() { "0" } else { "1" };
            println!("cargo:rustc-env=XRADAR_HOST_GIT_DIRTY={dirty}");
        }
    }

    fn run_git(args: &[&str]) -> Option<String> {
        let out = Command::new("git").args(args).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientConfig {
    pub code: String,
    pub endpoint: String,
    pub service_name: String,
    pub release: Option<String>,
    pub environment: Option<String>,
    pub client_kind: String,
    pub runtime: String,
    pub platform: String,
    pub slow_trace_ms: u64,
}

impl ClientConfig {
    pub fn new(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            endpoint: DEFAULT_ENDPOINT.to_string(),
            service_name: "xradar".to_string(),
            release: None,
            environment: None,
            client_kind: "server".to_string(),
            runtime: "rust".to_string(),
            platform: "server".to_string(),
            slow_trace_ms: 1_000,
        }
    }

    pub fn from_env() -> Option<Self> {
        let code = env_value("W_RADAR_CODE")?;
        Some(
            Self::new(code)
                .endpoint(
                    env_value("W_RADAR_ENDPOINT")
                        .or_else(|| env_value("W_RADAR_URL"))
                        .or_else(|| env_value("W_RADAR_ORIGIN"))
                        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string()),
                )
                .service_name(env_value("SERVICE_NAME").unwrap_or_else(|| "rust".to_string()))
                .release_optional(env_value("APP_RELEASE").or_else(|| env_value("RELEASE")))
                .environment_optional(env_value("APP_ENV").or_else(|| env_value("ENVIRONMENT")))
                .client_kind(
                    env_value("XRADAR_CLIENT_KIND").unwrap_or_else(|| "server".to_string()),
                )
                .runtime(env_value("XRADAR_RUNTIME").unwrap_or_else(|| "rust".to_string()))
                .platform(env_value("XRADAR_PLATFORM").unwrap_or_else(|| "server".to_string()))
                .slow_trace_ms(
                    env_value("W_RADAR_SLOW_TRACE_MS")
                        .or_else(|| env_value("SLOW_TRACE_MS"))
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(1_000),
                ),
        )
    }

    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into().trim_end_matches('/').to_string();
        self
    }

    pub fn service_name(mut self, service_name: impl Into<String>) -> Self {
        self.service_name = service_name.into();
        self
    }

    pub fn release(mut self, release: impl Into<String>) -> Self {
        self.release = Some(release.into());
        self
    }

    pub fn release_optional(mut self, release: Option<String>) -> Self {
        self.release = release;
        self
    }

    pub fn environment(mut self, environment: impl Into<String>) -> Self {
        self.environment = Some(environment.into());
        self
    }

    pub fn environment_optional(mut self, environment: Option<String>) -> Self {
        self.environment = environment;
        self
    }

    pub fn client_kind(mut self, client_kind: impl Into<String>) -> Self {
        self.client_kind = client_kind.into();
        self
    }

    pub fn runtime(mut self, runtime: impl Into<String>) -> Self {
        self.runtime = runtime.into();
        self
    }

    pub fn platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = platform.into();
        self
    }

    pub fn slow_trace_ms(mut self, slow_trace_ms: u64) -> Self {
        self.slow_trace_ms = slow_trace_ms;
        self
    }

    /// Span-name prefix for this client, derived from `client_kind`. Used by
    /// the `record_program_span` / `capture_program_error` convenience methods
    /// so each client kind keeps emitting the span name it does today
    /// (`program` → `program.run`, `cli` → `cli.command`,
    /// `desktop` → `desktop.event`). See [`span_prefix_for_client_kind`].
    pub fn span_prefix(&self) -> String {
        span_prefix_for_client_kind(&self.client_kind)
    }
}

/// Map a `ClientConfig.client_kind` to the span-name prefix used by the
/// program-span convenience methods. These prefixes are the span names the
/// program/cli/desktop consumers emit today: `program` → `program.run`,
/// `cli` → `cli.command`, `desktop` → `desktop.event`. Any other kind falls
/// back to `<kind>.run` so the prefix is always namespaced and deterministic.
pub fn span_prefix_for_client_kind(client_kind: &str) -> String {
    match client_kind {
        "program" => "program.run".to_string(),
        "cli" => "cli.command".to_string(),
        "desktop" => "desktop.event".to_string(),
        other => format!("{other}.run"),
    }
}

/// Default `exception_type` used by the `capture_program_error` convenience
/// methods when the caller passes `None`.
pub const PROGRAM_ERROR_DEFAULT_TYPE: &str = "Error";

/// Build the synthetic span emitted by the program-span convenience methods:
/// a root span named `<prefix> <operation>` (prefix derived from the config's
/// `client_kind`), span_kind `internal`, with its reported duration pinned to
/// the already-measured `duration_ms`.
pub fn program_span(config: &ClientConfig, operation: &str, duration_ms: u64) -> Span {
    Span::root(format!("{} {operation}", config.span_prefix()), "internal")
        .with_duration_ms(duration_ms)
}

/// Extra span attributes carried by the program-span convenience methods: the
/// raw `operation` and an optional `error_class` (serialized as JSON `null`
/// when absent).
pub fn program_span_extra(operation: &str, error_class: Option<&str>) -> Value {
    json!({ "operation": operation, "error_class": error_class })
}

/// Context object carried by the `capture_program_error` convenience methods.
pub fn program_error_context(config: &ClientConfig, operation: &str) -> Value {
    json!({ "operation": operation, "service_name": config.service_name })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_span_id: String,
}

#[derive(Clone, Debug)]
pub struct Span {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub span_name: String,
    pub span_kind: String,
    pub started_at_ms: i64,
    started: Instant,
    fixed_duration_ms: Option<u64>,
}

impl Span {
    pub fn root(span_name: impl Into<String>, span_kind: impl Into<String>) -> Self {
        Self {
            trace_id: hex_id(16),
            span_id: hex_id(8),
            parent_span_id: None,
            span_name: span_name.into(),
            span_kind: span_kind.into(),
            started_at_ms: current_time_millis(),
            started: Instant::now(),
            fixed_duration_ms: None,
        }
    }

    pub fn server_root(span_name: impl Into<String>, parent: Option<TraceContext>) -> Self {
        Self {
            trace_id: parent
                .as_ref()
                .map(|context| context.trace_id.clone())
                .unwrap_or_else(|| hex_id(16)),
            span_id: hex_id(8),
            parent_span_id: parent.map(|context| context.parent_span_id),
            span_name: span_name.into(),
            span_kind: "server".to_string(),
            started_at_ms: current_time_millis(),
            started: Instant::now(),
            fixed_duration_ms: None,
        }
    }

    pub fn child(&self, span_name: impl Into<String>, span_kind: impl Into<String>) -> Self {
        Self {
            trace_id: self.trace_id.clone(),
            span_id: hex_id(8),
            parent_span_id: Some(self.span_id.clone()),
            span_name: span_name.into(),
            span_kind: span_kind.into(),
            started_at_ms: current_time_millis(),
            started: Instant::now(),
            fixed_duration_ms: None,
        }
    }

    pub fn traceparent(&self) -> String {
        format!("00-{}-{}-01", self.trace_id, self.span_id)
    }

    pub fn duration_ms(&self) -> u64 {
        self.fixed_duration_ms
            .unwrap_or_else(|| self.started.elapsed().as_millis() as u64)
    }

    /// Pin this span's reported `duration_ms` instead of measuring wall-clock
    /// elapsed time. Used by the program-span convenience methods, where the
    /// caller has already measured the operation's duration externally. Keeps
    /// the random trace/span ids and live `started_at_ms` intact (unlike
    /// [`with_fixed_timing_for_test`], which also overrides those for golden
    /// vectors).
    pub fn with_duration_ms(mut self, duration_ms: u64) -> Self {
        self.fixed_duration_ms = Some(duration_ms);
        self
    }

    pub fn with_fixed_timing_for_test(
        mut self,
        trace_id: &str,
        span_id: &str,
        started_at_ms: i64,
        duration_ms: u64,
    ) -> Self {
        self.trace_id = trace_id.to_string();
        self.span_id = span_id.to_string();
        self.started_at_ms = started_at_ms;
        self.fixed_duration_ms = Some(duration_ms);
        self
    }
}

#[derive(Clone, Debug)]
pub struct SpanBatchItem<'a> {
    pub span: &'a Span,
    pub status: &'a str,
    pub extra_data: Value,
}

impl<'a> SpanBatchItem<'a> {
    pub fn new(span: &'a Span, status: &'a str, extra_data: Value) -> Self {
        Self {
            span,
            status,
            extra_data,
        }
    }
}

pub fn build_span_payload(
    config: &ClientConfig,
    span: &Span,
    status: &str,
    extra_data: Value,
) -> Value {
    // Single-span fast path: `extra_data` is caller-owned, so its pairs
    // move into the event's data map — the batch builder deep-clones
    // them because its items are borrowed. Emits the same document as
    // build_span_batch_payload over a one-item slice.
    let event = build_span_event_owned(config, span, status, extra_data);
    json!({
        "code": config.code,
        "session_id": trace_session_id(&config.code, Some(&span.trace_id)),
        "visitor_id": format!("service:{}", config.service_name),
        "events": [event],
        "session_info": {
            "client_kind": config.client_kind,
            "client_version": config.release,
        }
    })
}

pub fn build_span_batch_payload(config: &ClientConfig, span_items: &[SpanBatchItem<'_>]) -> Value {
    let first_span = span_items.first().map(|item| item.span);
    let events = span_items
        .iter()
        .map(|item| build_span_event(config, item.span, item.status, &item.extra_data))
        .collect::<Vec<_>>();

    json!({
        "code": config.code,
        "session_id": trace_session_id(&config.code, first_span.map(|span| span.trace_id.as_str())),
        "visitor_id": format!("service:{}", config.service_name),
        "events": events,
        "session_info": {
            "client_kind": config.client_kind,
            "client_version": config.release,
        }
    })
}

fn trace_session_id(code: &str, trace_id: Option<&str>) -> String {
    // Stable 64-bit FNV-1a namespace keeps the project tracking code out of
    // session IDs while preventing same-trace events from different projects
    // colliding in the globally keyed sessions table.
    let namespace = code
        .as_bytes()
        .iter()
        .fold(0xcbf29ce484222325_u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
        });
    format!("trace_{namespace:016x}_{}", trace_id.unwrap_or("unknown"))
}

fn build_span_event(config: &ClientConfig, span: &Span, status: &str, extra_data: &Value) -> Value {
    let duration_ms = span.duration_ms();
    let mut data = Map::new();
    data.insert("trace_id".to_string(), json!(span.trace_id));
    data.insert("span_id".to_string(), json!(span.span_id));
    data.insert("parent_span_id".to_string(), json!(span.parent_span_id));
    data.insert("traceparent".to_string(), json!(span.traceparent()));
    data.insert("span_name".to_string(), json!(span.span_name));
    data.insert("span_kind".to_string(), json!(span.span_kind));
    data.insert("duration_ms".to_string(), json!(duration_ms));
    data.insert("status".to_string(), json!(status));
    data.insert("service_name".to_string(), json!(config.service_name));
    data.insert("runtime".to_string(), json!(config.runtime));
    data.insert("platform".to_string(), json!(config.platform));
    data.insert("release".to_string(), json!(config.release));
    data.insert("environment".to_string(), json!(config.environment));
    data.insert("telemetry.sdk.name".to_string(), json!("xradar"));
    data.insert("telemetry.sdk.language".to_string(), json!("rust"));
    data.insert("telemetry.sdk.version".to_string(), json!(SDK_VERSION));
    data.insert("service.name".to_string(), json!(config.service_name));
    data.insert("service.version".to_string(), json!(config.release));
    data.insert(
        "deployment.environment".to_string(),
        json!(config.environment),
    );
    data.insert(
        "slow_trace".to_string(),
        json!(duration_ms >= config.slow_trace_ms),
    );
    if let Value::Object(extra) = extra_data.clone() {
        data.extend(extra);
    }

    build_span_event_envelope(span, data)
}

/// Owned-extras variant of [`build_span_event`]: moves the pairs out of
/// `extra_data` instead of deep-cloning them. [`build_span_payload`] is
/// the single caller — the borrowed `&[SpanBatchItem]` API can't give
/// its items up, so the batch builder keeps the clone.
fn build_span_event_owned(
    config: &ClientConfig,
    span: &Span,
    status: &str,
    extra_data: Value,
) -> Value {
    let duration_ms = span.duration_ms();
    let mut data = Map::new();
    data.insert("trace_id".to_string(), json!(span.trace_id));
    data.insert("span_id".to_string(), json!(span.span_id));
    data.insert("parent_span_id".to_string(), json!(span.parent_span_id));
    data.insert("traceparent".to_string(), json!(span.traceparent()));
    data.insert("span_name".to_string(), json!(span.span_name));
    data.insert("span_kind".to_string(), json!(span.span_kind));
    data.insert("duration_ms".to_string(), json!(duration_ms));
    data.insert("status".to_string(), json!(status));
    data.insert("service_name".to_string(), json!(config.service_name));
    data.insert("runtime".to_string(), json!(config.runtime));
    data.insert("platform".to_string(), json!(config.platform));
    data.insert("release".to_string(), json!(config.release));
    data.insert("environment".to_string(), json!(config.environment));
    data.insert("telemetry.sdk.name".to_string(), json!("xradar"));
    data.insert("telemetry.sdk.language".to_string(), json!("rust"));
    data.insert("telemetry.sdk.version".to_string(), json!(SDK_VERSION));
    data.insert("service.name".to_string(), json!(config.service_name));
    data.insert("service.version".to_string(), json!(config.release));
    data.insert(
        "deployment.environment".to_string(),
        json!(config.environment),
    );
    data.insert(
        "slow_trace".to_string(),
        json!(duration_ms >= config.slow_trace_ms),
    );
    if let Value::Object(extra) = extra_data {
        data.extend(extra);
    }

    build_span_event_envelope(span, data)
}

fn build_span_event_envelope(span: &Span, data: Map<String, Value>) -> Value {
    json!({
        "type": "performance_span",
        "name": span.span_name,
        "url": data.get("http.route").or_else(|| data.get("url")).cloned().unwrap_or(Value::Null),
        "data": data,
        "ts": span.started_at_ms,
    })
}

pub fn build_error_payload(
    config: &ClientConfig,
    message: &str,
    exception_type: &str,
    handled: bool,
    severity: &str,
    context: Value,
) -> Value {
    build_error_payload_with_options(
        config,
        ErrorPayloadOptions::new(message, exception_type)
            .handled(handled)
            .severity(severity)
            .context(context),
    )
}

#[derive(Clone, Debug)]
pub struct ErrorPayloadOptions {
    pub message: String,
    pub exception_type: String,
    pub handled: bool,
    pub severity: String,
    pub context: Value,
    pub stack: Option<String>,
    pub url: Option<String>,
    pub screen: Option<String>,
    pub breadcrumbs: Value,
    pub tags: Value,
    pub timestamp_ms: Option<i64>,
}

impl ErrorPayloadOptions {
    pub fn new(message: impl Into<String>, exception_type: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            exception_type: exception_type.into(),
            handled: false,
            severity: "error".to_string(),
            context: json!({}),
            stack: None,
            url: None,
            screen: None,
            breadcrumbs: json!([]),
            tags: json!({}),
            timestamp_ms: None,
        }
    }

    pub fn handled(mut self, handled: bool) -> Self {
        self.handled = handled;
        self
    }

    pub fn severity(mut self, severity: impl Into<String>) -> Self {
        self.severity = severity.into();
        self
    }

    pub fn context(mut self, context: Value) -> Self {
        self.context = context;
        self
    }

    pub fn stack(mut self, stack: impl Into<String>) -> Self {
        self.stack = Some(stack.into());
        self
    }

    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    pub fn screen(mut self, screen: impl Into<String>) -> Self {
        self.screen = Some(screen.into());
        self
    }

    pub fn breadcrumbs(mut self, breadcrumbs: Value) -> Self {
        self.breadcrumbs = breadcrumbs;
        self
    }

    pub fn tags(mut self, tags: Value) -> Self {
        self.tags = tags;
        self
    }

    pub fn timestamp_ms(mut self, timestamp_ms: i64) -> Self {
        self.timestamp_ms = Some(timestamp_ms);
        self
    }
}

pub fn build_error_payload_with_options(
    config: &ClientConfig,
    options: ErrorPayloadOptions,
) -> Value {
    let mut tags = Map::new();
    tags.insert("service_name".to_string(), json!(config.service_name));
    if let Value::Object(extra_tags) = options.tags {
        tags.extend(extra_tags);
    }

    json!({
        "code": config.code,
        "platform": config.platform,
        "runtime": config.runtime,
        "release": config.release,
        "environment": config.environment,
        "message": options.message,
        "exception_type": options.exception_type,
        "stack": options.stack,
        "handled": options.handled,
        "severity": options.severity,
        "url": options.url,
        "screen": options.screen,
        "breadcrumbs": options.breadcrumbs,
        "tags": Value::Object(tags),
        "context": options.context,
        "timestamp": options.timestamp_ms.unwrap_or_else(current_time_millis),
    })
}

/// Failure modes for the capability push. Transport errors (timeout, DNS,
/// refused TCP) and non-2xx responses both surface here so hosts can pick
/// their own retry / logging strategy. Span/error capture deliberately
/// swallows failures because telemetry must never break the host; capability
/// push is an explicit, host-driven call so we propagate.
#[cfg(feature = "async-client")]
#[derive(Debug)]
pub enum XRadarError {
    Transport(String),
    HttpStatus { status: u16, body: String },
    Disabled,
}

#[cfg(feature = "async-client")]
impl std::fmt::Display for XRadarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XRadarError::Transport(msg) => write!(f, "transport error: {msg}"),
            XRadarError::HttpStatus { status, body } => {
                write!(f, "HTTP {status}: {body}")
            }
            XRadarError::Disabled => write!(f, "capability push disabled via env"),
        }
    }
}

#[cfg(feature = "async-client")]
impl std::error::Error for XRadarError {}

#[cfg(feature = "async-client")]
#[derive(Clone)]
pub struct XRadarClient {
    config: ClientConfig,
    http: reqwest::Client,
}

#[cfg(feature = "async-client")]
impl XRadarClient {
    pub fn new(config: ClientConfig) -> Self {
        install_rustls_ring_provider();
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { config, http }
    }

    pub fn from_env() -> Option<Self> {
        ClientConfig::from_env().map(Self::new)
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub async fn record_span(&self, span: &Span, status: &str, extra_data: Value) {
        self.record_spans(&[SpanBatchItem::new(span, status, extra_data)])
            .await;
    }

    pub async fn record_spans(&self, span_items: &[SpanBatchItem<'_>]) {
        if span_items.is_empty() {
            return;
        }
        let payload = build_span_batch_payload(&self.config, span_items);
        let _ = self
            .http
            .post(format!("{}/collect", self.config.endpoint))
            .json(&payload)
            .send()
            .await;
    }

    pub async fn capture_error(
        &self,
        message: &str,
        exception_type: &str,
        handled: bool,
        severity: &str,
        context: Value,
    ) {
        let payload = build_error_payload(
            &self.config,
            message,
            exception_type,
            handled,
            severity,
            context,
        );
        let _ = self
            .http
            .post(format!("{}/errors/capture", self.config.endpoint))
            .json(&payload)
            .send()
            .await;
    }

    pub async fn capture_error_with_options(&self, options: ErrorPayloadOptions) {
        let payload = build_error_payload_with_options(&self.config, options);
        let _ = self
            .http
            .post(format!("{}/errors/capture", self.config.endpoint))
            .json(&payload)
            .send()
            .await;
    }

    /// Record a program/CLI/desktop operation as a span. Convenience wrapper
    /// over [`record_span`](Self::record_span): builds a root span named
    /// `<prefix> <op>` (the prefix derived from `client_kind` — see
    /// [`span_prefix_for_client_kind`]), span_kind `internal`, duration pinned
    /// to `dur_ms`, carrying `operation`/`error_class` as extra attributes.
    pub async fn record_program_span(
        &self,
        op: &str,
        dur_ms: u64,
        status: &str,
        err_class: Option<&str>,
    ) {
        let span = program_span(&self.config, op, dur_ms);
        self.record_span(&span, status, program_span_extra(op, err_class))
            .await;
    }

    /// Capture a handled program/CLI/desktop error tied to `op`. Convenience
    /// wrapper over [`capture_error`](Self::capture_error): `handled=true`,
    /// `severity="error"`, context `{operation, service_name}`, and `exc`
    /// defaulting to [`PROGRAM_ERROR_DEFAULT_TYPE`] when `None`.
    pub async fn capture_program_error(&self, msg: &str, exc: Option<&str>, op: &str) {
        self.capture_error(
            msg,
            exc.unwrap_or(PROGRAM_ERROR_DEFAULT_TYPE),
            true,
            "error",
            program_error_context(&self.config, op),
        )
        .await;
    }

    /// POST a capability snapshot to Radar. Returns `Ok(())` on 2xx,
    /// `Err(XRadarError::HttpStatus)` on non-2xx, `Err(XRadarError::Transport)`
    /// on a network failure, and `Err(XRadarError::Disabled)` when the
    /// `XRADAR_DISABLE_CAPABILITIES=1` kill-switch is set.
    ///
    /// Auth: set a server-side operator write/admin `W_RADAR_API_KEY`; it is
    /// attached as `Authorization: Bearer <key>`. Anonymous reports are rejected.
    /// Never expose an operator key to browser clients.
    pub async fn report_capabilities(&self, caps: &Capabilities) -> Result<(), XRadarError> {
        if std::env::var("XRADAR_DISABLE_CAPABILITIES").as_deref() == Ok("1") {
            return Err(XRadarError::Disabled);
        }
        let payload = build_capabilities_payload(caps);
        let url = format!("{}/api/platform/runtime/capabilities", self.config.endpoint);
        let mut req = self
            .http
            .post(&url)
            .json(&payload)
            .timeout(std::time::Duration::from_secs(2));
        if let Some(token) = env_value_opt("W_RADAR_API_KEY") {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| XRadarError::Transport(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp
                .text()
                .await
                .unwrap_or_else(|_| "<unreadable body>".to_string());
            return Err(XRadarError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }

    /// Spawn a background task that POSTs once on start and then every
    /// `CAPABILITIES_HEARTBEAT_SECS` (15 min). The task swallows POST errors
    /// (logs via `tracing` when available, otherwise silent — telemetry must
    /// never crash the host). Returns the JoinHandle so the host can store
    /// it for graceful shutdown. When `XRADAR_DISABLE_CAPABILITIES=1`, the
    /// returned task completes immediately as a no-op.
    pub fn spawn_capabilities_heartbeat(
        client: std::sync::Arc<Self>,
        caps: std::sync::Arc<Capabilities>,
    ) -> tokio::task::JoinHandle<()> {
        if std::env::var("XRADAR_DISABLE_CAPABILITIES").as_deref() == Ok("1") {
            // No-op task: still hand back a JoinHandle so the host's
            // shutdown logic doesn't have to special-case None.
            return tokio::spawn(async {});
        }
        tokio::spawn(async move {
            // Heartbeat: push once immediately, then every interval.
            let mut interval =
                tokio::time::interval(std::time::Duration::from_secs(CAPABILITIES_HEARTBEAT_SECS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let mut snapshot = (*caps).clone();
                // Refresh process/reported_at on every push so Radar can see
                // the project is still alive, with a current uptime number.
                let now = current_time_secs();
                let elapsed = (now - snapshot.process.started_at).max(0) as u64;
                snapshot.process.uptime_seconds = elapsed;
                snapshot.reported_at = now;
                let _ = client.report_capabilities(&snapshot).await;
            }
        })
    }
}

#[cfg(feature = "blocking")]
pub struct BlockingXRadarClient {
    config: ClientConfig,
    http: reqwest::blocking::Client,
}

#[cfg(feature = "blocking")]
impl BlockingXRadarClient {
    pub fn new(config: ClientConfig) -> Self {
        install_rustls_ring_provider();
        let http = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new());
        Self { config, http }
    }

    pub fn from_env() -> Option<Self> {
        ClientConfig::from_env().map(Self::new)
    }

    pub fn record_span(&self, span: &Span, status: &str, extra_data: Value) {
        self.record_spans(&[SpanBatchItem::new(span, status, extra_data)]);
    }

    pub fn record_spans(&self, span_items: &[SpanBatchItem<'_>]) {
        if span_items.is_empty() {
            return;
        }
        let payload = build_span_batch_payload(&self.config, span_items);
        let _ = self
            .http
            .post(format!("{}/collect", self.config.endpoint))
            .json(&payload)
            .send();
    }

    pub fn capture_error(
        &self,
        message: &str,
        exception_type: &str,
        handled: bool,
        severity: &str,
        context: Value,
    ) {
        let payload = build_error_payload(
            &self.config,
            message,
            exception_type,
            handled,
            severity,
            context,
        );
        let _ = self
            .http
            .post(format!("{}/errors/capture", self.config.endpoint))
            .json(&payload)
            .send();
    }

    pub fn capture_error_with_options(&self, options: ErrorPayloadOptions) {
        let payload = build_error_payload_with_options(&self.config, options);
        let _ = self
            .http
            .post(format!("{}/errors/capture", self.config.endpoint))
            .json(&payload)
            .send();
    }

    /// Blocking twin of [`XRadarClient::record_program_span`]. Builds a root
    /// span named `<prefix> <op>` (prefix from `client_kind`), span_kind
    /// `internal`, duration pinned to `dur_ms`, with `operation`/`error_class`
    /// extras, and wraps [`record_span`](Self::record_span).
    pub fn record_program_span(
        &self,
        op: &str,
        dur_ms: u64,
        status: &str,
        err_class: Option<&str>,
    ) {
        let span = program_span(&self.config, op, dur_ms);
        self.record_span(&span, status, program_span_extra(op, err_class));
    }

    /// Blocking twin of [`XRadarClient::capture_program_error`]. Wraps
    /// [`capture_error`](Self::capture_error) with `handled=true`,
    /// `severity="error"`, context `{operation, service_name}`, and `exc`
    /// defaulting to [`PROGRAM_ERROR_DEFAULT_TYPE`] when `None`.
    pub fn capture_program_error(&self, msg: &str, exc: Option<&str>, op: &str) {
        self.capture_error(
            msg,
            exc.unwrap_or(PROGRAM_ERROR_DEFAULT_TYPE),
            true,
            "error",
            program_error_context(&self.config, op),
        );
    }
}

#[cfg(feature = "axum")]
/// Capture an Axum request as a server span and scope `tracing-bridge` child
/// spans beneath it. Route labels use Axum's matched route template; requests
/// that do not match a route are grouped under `/unmatched`, and query strings
/// are excluded from both `http.route` and `http.target`.
pub async fn track_axum_request(
    axum::extract::State(client): axum::extract::State<XRadarClient>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path().to_string();
    if should_skip_path(&path) {
        return next.run(request).await;
    }

    let method = request.method().as_str().to_string();
    let parent = request
        .headers()
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_traceparent);
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|matched| normalize_path(matched.as_str()))
        .unwrap_or_else(|| "/unmatched".to_string());
    let target = route.clone();
    let span = Span::server_root(format!("http.server {method} {route}"), parent);
    let traceparent = span.traceparent();
    #[cfg(feature = "tracing-bridge")]
    let mut response = with_trace_context(&span, next.run(request)).await;
    #[cfg(not(feature = "tracing-bridge"))]
    let mut response = next.run(request).await;
    if let Ok(value) = axum::http::HeaderValue::from_str(&traceparent) {
        response
            .headers_mut()
            .insert(axum::http::HeaderName::from_static("traceparent"), value);
    }
    let status_code = response.status().as_u16();
    let status = if status_code >= 500 { "error" } else { "ok" };
    let client_for_task = client.clone();
    tokio::spawn(async move {
        client_for_task
            .record_span(
                &span,
                status,
                json!({
                    "http.method": method,
                    "http.route": route,
                    "http.status_code": status_code,
                    "http.target": target,
                }),
            )
            .await;
    });

    response
}

// ============================================================
// HTTP request telemetry — shared /collect span + /errors/capture
// payload builders.
//
// data-asset / w-search / w-maas / w-id each carried a hand-rolled
// `radar_http_span_payload` + `radar_http_error_payload` that were
// byte-for-byte copies of one another (only the service name / code /
// optional auth signal differ). These two builders are the single source
// of that wire contract so the `/collect` performance-span and the
// `/errors/capture` `http_server_error` body live in one place. Route
// extraction, skip rules and transport stay in each service's middleware
// (they legitimately diverge), which builds an [`HttpSpanCapture`] and
// delegates only the payload construction here.
// ============================================================

/// Already-measured facts about one finished HTTP request — the input to
/// [`http_span_payload`] and [`http_error_payload`]. A server middleware fills
/// this from the request/response (route normalization, traceparent parsing,
/// skip decisions and the outbound POST remain the caller's concern) and the
/// two builders turn it into the exact Radar wire bodies.
#[derive(Clone, Debug)]
pub struct HttpSpanCapture {
    /// Radar project code (`W_RADAR_CODE`).
    pub code: String,
    /// Radar ingest origin, e.g. `https://radar.region-a.example.invalid` (no trailing slash required).
    pub endpoint: String,
    /// Resolved service name (already defaulted by the caller).
    pub service_name: String,
    /// Release/version string; `None` serializes as JSON `null`.
    pub release: Option<String>,
    /// Deployment environment; `None` serializes as JSON `null`.
    pub environment: Option<String>,
    /// Threshold above which the span is flagged `slow_trace`.
    pub slow_trace_ms: u64,
    pub method: String,
    /// Normalized route template, e.g. `/api/projects/:id`.
    pub route: String,
    /// Raw request target (path + query).
    pub target: String,
    pub status_code: u16,
    pub duration_ms: u64,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub traceparent: String,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    /// Lowercased `Authorization` scheme (`bearer`/`basic`/…), when present.
    pub auth_scheme: Option<String>,
    /// First chars of the bearer token (the non-secret `key_prefix`), when present.
    pub auth_key_prefix: Option<String>,
}

impl HttpSpanCapture {
    fn status_str(&self) -> &'static str {
        if self.status_code >= 500 {
            "error"
        } else {
            "ok"
        }
    }
}

/// Build the `POST /collect` performance-span body for one finished HTTP
/// request. Emits an `http.server <METHOD> <route>` server-root span (timing
/// pinned to the measured values) plus the standard
/// `traceparent`/`http.method`/`http.route`/`http.status_code`/`http.target`/
/// `timestamp` attributes, and the optional `auth.scheme`/`auth.key_prefix`
/// usage signals when the capture carries them. The remaining HTTP fields
/// match the hand-rolled `radar_http_span_payload`; `session_id` now carries
/// a stable tracking-code namespace to prevent cross-project collisions.
pub fn http_span_payload(capture: &HttpSpanCapture) -> Value {
    let span_name = format!("http.server {} {}", capture.method, capture.route);
    let config = ClientConfig::new(capture.code.clone())
        .endpoint(capture.endpoint.clone())
        .service_name(capture.service_name.clone())
        .release_optional(capture.release.clone())
        .environment_optional(capture.environment.clone())
        .client_kind("server")
        .runtime("rust")
        .platform("server")
        .slow_trace_ms(capture.slow_trace_ms);
    let mut span = Span::root(span_name, "server").with_fixed_timing_for_test(
        &capture.trace_id,
        &capture.span_id,
        capture.started_at_ms,
        capture.duration_ms,
    );
    span.parent_span_id = capture.parent_span_id.clone();

    let mut attributes = json!({
        "traceparent": capture.traceparent,
        "http.method": capture.method,
        "http.route": capture.route,
        "http.status_code": capture.status_code,
        "http.target": capture.target,
        "timestamp": capture.started_at_ms,
    });
    if let Some(obj) = attributes.as_object_mut() {
        if let Some(scheme) = &capture.auth_scheme {
            obj.insert("auth.scheme".to_string(), json!(scheme));
        }
        if let Some(prefix) = &capture.auth_key_prefix {
            obj.insert("auth.key_prefix".to_string(), json!(prefix));
        }
    }
    build_span_payload(&config, &span, capture.status_str(), attributes)
}

/// Build the `POST /errors/capture` body for a 5xx HTTP response, or `None`
/// for any status below 500. The body is the `http_server_error` shape the
/// server middlewares ship: message `HTTP <code> <METHOD> <route>`,
/// `handled: true`, `severity: "error"`, and a `context` object mirroring the
/// span's trace identity + HTTP attributes. Byte-identical to the hand-rolled
/// `radar_http_error_payload`.
pub fn http_error_payload(capture: &HttpSpanCapture) -> Option<Value> {
    if capture.status_code < 500 {
        return None;
    }
    let message = format!(
        "HTTP {} {} {}",
        capture.status_code, capture.method, capture.route
    );
    Some(json!({
        "code": capture.code,
        "platform": "server",
        "runtime": "rust",
        "release": capture.release,
        "environment": capture.environment,
        "message": message,
        "exception_type": "http_server_error",
        "handled": true,
        "severity": "error",
        "context": {
            "trace_id": capture.trace_id,
            "span_id": capture.span_id,
            "parent_span_id": capture.parent_span_id,
            "traceparent": capture.traceparent,
            "http.method": capture.method,
            "http.route": capture.route,
            "http.status_code": capture.status_code,
            "http.target": capture.target,
            "duration_ms": capture.duration_ms,
            "service_name": capture.service_name,
        },
        "timestamp": capture.finished_at_ms,
    }))
}

pub fn parse_traceparent(value: &str) -> Option<TraceContext> {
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
        || !flags.chars().all(|ch| ch.is_ascii_hexdigit())
    {
        return None;
    }
    Some(TraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        parent_span_id: parent_span_id.to_ascii_lowercase(),
    })
}

pub fn normalize_path(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    if path == "/" {
        return "/".to_string();
    }
    path.split('/')
        .map(|segment| {
            if segment.is_empty() {
                "".to_string()
            } else if high_cardinality_segment(segment) {
                ":id".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn should_skip_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    matches!(path, "/health" | "/healthz" | "/ready" | "/metrics")
        || path.starts_with("/health/")
        || path == "/collect"
        || path.starts_with("/collect/")
        || path == "/errors/capture"
        || path.starts_with("/errors/capture/")
        || path.starts_with("/pixel/")
        || path.starts_with("/assets/")
        || path.starts_with("/static/")
        || [
            ".js", ".css", ".ico", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff",
            ".woff2",
        ]
        .iter()
        .any(|suffix| path.to_ascii_lowercase().ends_with(suffix))
}

fn high_cardinality_segment(segment: &str) -> bool {
    (segment.starts_with('{') && segment.ends_with('}'))
        || segment.parse::<i64>().is_ok()
        || (segment.len() >= 16
            && (segment.chars().all(|ch| ch.is_ascii_hexdigit())
                || segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))))
        || (segment.len() >= 20 && segment.matches('-').count() >= 2)
}

fn env_value(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Shared default async client for fire-and-forget ingest sends whose
/// callers did not inject one (`http_capture`'s `config.client == None`,
/// `tracing_bridge`'s per-span send). Building a client per captured
/// span paid a fresh connector + TLS state per request and prevented
/// connection reuse outright — every ingest POST ran its own TCP+TLS
/// handshake to the collector. The shared pool is what the fallback
/// exists to provide; configuration is identical (2s timeout, same
/// build failure path).
#[cfg(feature = "async-client")]
pub(crate) fn fallback_capture_client() -> reqwest::Client {
    static FALLBACK: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    FALLBACK
        .get_or_init(|| {
            install_rustls_ring_provider();
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        })
        .clone()
}

pub(crate) fn current_time_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as i64)
        .unwrap_or_default()
}

pub(crate) fn hex_id(bytes: usize) -> String {
    let mut data = vec![0_u8; bytes];
    rand::thread_rng().fill_bytes(&mut data);
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}
