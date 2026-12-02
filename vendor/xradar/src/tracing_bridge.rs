//! Non-invasive tracing bridge -- automatically forwards `tracing` spans to Radar.
//!
//! Any Rust product can export its existing tracing spans by adding ONE line to its
//! subscriber setup:
//!
//! ```rust,ignore
//! use xradar::{ClientConfig, TracingBridge};
//!
//! let config = ClientConfig::from_env().expect("W_RADAR_CODE must be set");
//! tracing_subscriber::registry()
//!     .with(tracing_subscriber::fmt::layer())
//!     .with(TracingBridge::new(config))  // <-- just this
//!     .init();
//! ```
//!
//! The bridge intercepts spans that the application and dependencies emit,
//! classifies matching targets, and forwards them to Radar. `KnownOnly` uses
//! target-name heuristics; it does not ensure a particular crate emits spans.
//! `All` captures application spans such as `#[tracing::instrument(skip_all)]`.
//! Use `min_duration_ms(0)` for complete instrumented parent trees; otherwise
//! short parents can be filtered while their children remain.

use crate::{
    build_span_payload, current_time_millis, hex_id, ClientConfig, Span as XRadarSpan,
    XRADAR_TRACE_CONTEXT,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tracing::span::{Attributes, Id};
use tracing::Instrument;
use tracing::Subscriber;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

tokio::task_local! { static EXPORT_SUPPRESSED: bool; }

async fn with_export_suppressed<F: std::future::Future>(future: F) -> F::Output {
    EXPORT_SUPPRESSED.scope(true, future).await
}

fn export_suppressed() -> bool {
    EXPORT_SUPPRESSED
        .try_with(|suppressed| *suppressed)
        .unwrap_or(false)
}

/// Keep build-host prefixes out of telemetry. Preserve useful paths that are
/// already relative (including monorepo crate prefixes); trim absolute build
/// paths only at a conventional source root.
fn safe_source_file(file: &str) -> Option<String> {
    if file.is_empty() || file.len() > 4096 {
        return None;
    }
    let normalized = file.replace('\\', "/");
    let parts: Vec<_> = normalized.split('/').collect();
    let is_absolute = normalized.starts_with('/')
        || parts
            .first()
            .is_some_and(|component| component.ends_with(':'));
    // Dependency source files are not part of the consumer's repository.
    // Mapping their inner `src/...` suffix to an application node could make
    // same-named library functions look like consumer functions.
    if parts
        .windows(2)
        .any(|pair| pair == [".cargo", "registry"] || pair == [".cargo", "git"])
    {
        return None;
    }
    if !is_absolute {
        if normalized.len() > 512
            || parts
                .iter()
                .any(|part| part.is_empty() || *part == "." || *part == "..")
        {
            return None;
        }
        return Some(normalized);
    }
    let start = parts
        .iter()
        .position(|part| {
            matches!(
                *part,
                "crates"
                    | "packages"
                    | "tests"
                    | "examples"
                    | "benches"
                    | "sdk"
                    | "apps"
                    | "services"
            )
        })
        .or_else(|| parts.iter().rposition(|part| *part == "src"))?;
    let suffix = parts[start..].join("/");
    if suffix.len() > 512
        || parts[start..]
            .iter()
            .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return None;
    }
    Some(suffix)
}

fn safe_source_symbol(symbol: &str) -> Option<&str> {
    (!symbol.is_empty() && symbol.len() <= 256).then_some(symbol)
}

// ── Internal extension types stored in span extensions ──────────────────────

/// Timing data attached to every span on creation.
struct SpanTiming {
    started: Instant,
    started_at_ms: i64,
    active_since: Option<Instant>,
    active_depth: usize,
    active_duration: Duration,
}

/// Trace context propagated down the span tree so all children share the
/// same trace_id. Named `BridgeTraceContext` to avoid collision with the
/// public `TraceContext` (traceparent parser) in lib.rs.
#[derive(Clone)]
struct BridgeTraceContext {
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
}

// ── TracingBridge ───────────────────────────────────────────────────────────

/// Controls which spans the bridge forwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    /// Only forward spans from known instrumented crates (sqlx, reqwest, hyper, tonic, tokio).
    KnownOnly,
    /// Forward ALL spans above the duration threshold, including user `#[instrument]` spans.
    All,
}

/// A `tracing_subscriber::Layer` that forwards relevant spans to the Radar
/// telemetry backend. Recognises spans from sqlx, reqwest, hyper, tonic,
/// tokio, and (in `All` mode) any user-instrumented span.
pub struct TracingBridge {
    config: Arc<ClientConfig>,
    min_duration_ms: u64,
    capture_mode: CaptureMode,
    export_slots: Arc<Semaphore>,
}

impl TracingBridge {
    /// Create a new bridge that will forward classified spans to the Radar
    /// endpoint described by `config`.
    pub fn new(config: ClientConfig) -> Self {
        let capture_mode = match std::env::var("XRADAR_CAPTURE_MODE").as_deref() {
            Ok("all") => CaptureMode::All,
            _ => CaptureMode::KnownOnly,
        };
        Self {
            config: Arc::new(config),
            min_duration_ms: 1,
            capture_mode,
            export_slots: Arc::new(Semaphore::new(64)),
        }
    }

    /// Set the minimum span duration (in milliseconds) below which spans are
    /// silently dropped. Default is 1 ms. Set to 0 to forward everything.
    pub fn min_duration_ms(mut self, ms: u64) -> Self {
        self.min_duration_ms = ms;
        self
    }

    /// Set capture mode. `All` forwards every span including user `#[instrument]`.
    pub fn capture_mode(mut self, mode: CaptureMode) -> Self {
        self.capture_mode = mode;
        self
    }

    /// Bound outstanding exporter requests. Values are clamped to 1..=256.
    pub fn max_in_flight(mut self, max: usize) -> Self {
        self.export_slots = Arc::new(Semaphore::new(max.clamp(1, 256)));
        self
    }

    /// Classify a tracing span by its metadata target. Returns
    /// `Some((span_kind, operation))` for spans we want to forward, or `None`
    /// for spans we should ignore.
    fn classify_span(
        target: &str,
        name: &str,
        mode: CaptureMode,
    ) -> Option<(&'static str, String)> {
        if target.starts_with("sqlx") {
            Some(("infra.db", format!("db.{}", Self::extract_sql_op(name))))
        } else if target.starts_with("reqwest") || target.starts_with("hyper::client") {
            // Span names can contain full URLs (including userinfo and query
            // strings). Keep exported operation names fixed and data-free.
            Some(("network.request", "http.client.request".to_string()))
        } else if target.starts_with("tonic") {
            Some(("network.grpc", format!("grpc.{name}")))
        } else if target.starts_with("tokio::task") || target.starts_with("tokio::runtime") {
            Some(("infra.runtime", format!("tokio.{name}")))
        } else if target.starts_with("redis") || target.starts_with("deadpool") {
            Some(("infra.cache", format!("cache.{name}")))
        } else if target.starts_with("tower_http")
            || target.starts_with("tower::")
            || target.starts_with("h2::")
            || target.starts_with("hyper::")
        {
            None
        } else if mode == CaptureMode::All {
            let module = target.split("::").next().unwrap_or(target);
            Some(("app.logic", format!("{module}.{name}")))
        } else {
            None
        }
    }

    /// Extract the SQL operation verb from a span name (which for sqlx is
    /// typically the SQL statement text or a summary).
    fn extract_sql_op(name: &str) -> &str {
        let trimmed = name.trim();
        if trimmed.starts_with("SELECT") || trimmed.starts_with("select") {
            return "select";
        }
        if trimmed.starts_with("INSERT") || trimmed.starts_with("insert") {
            return "insert";
        }
        if trimmed.starts_with("UPDATE") || trimmed.starts_with("update") {
            return "update";
        }
        if trimmed.starts_with("DELETE") || trimmed.starts_with("delete") {
            return "delete";
        }
        "query"
    }
}

impl<S> Layer<S> for TracingBridge
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, _attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        if export_suppressed() {
            return;
        }
        if let Some(span) = ctx.span(id) {
            let mut extensions = span.extensions_mut();

            // Record the start time so we can compute duration on close.
            extensions.insert(SpanTiming {
                started: Instant::now(),
                started_at_ms: current_time_millis(),
                active_since: None,
                active_depth: 0,
                active_duration: Duration::ZERO,
            });

            // Propagate or create trace context so the entire span tree
            // shares a single trace_id.
            let parent_ctx = span
                .parent()
                .and_then(|p| p.extensions().get::<BridgeTraceContext>().cloned());
            let scoped_ctx = XRADAR_TRACE_CONTEXT
                .try_with(|context| context.clone())
                .ok();
            let trace_id = parent_ctx
                .as_ref()
                .map(|p| p.trace_id.clone())
                .or_else(|| scoped_ctx.as_ref().map(|p| p.trace_id.clone()))
                .unwrap_or_else(|| hex_id(16));
            let parent_span_id = parent_ctx
                .map(|p| p.span_id)
                .or_else(|| scoped_ctx.map(|p| p.span_id));
            let trace_ctx = BridgeTraceContext {
                trace_id,
                span_id: hex_id(8),
                parent_span_id,
            };
            extensions.insert(trace_ctx);
        }
    }

    fn on_enter(&self, id: &Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            if let Some(timing) = span.extensions_mut().get_mut::<SpanTiming>() {
                if timing.active_depth == 0 {
                    timing.active_since = Some(Instant::now());
                }
                timing.active_depth += 1;
            }
        }
    }

    fn on_exit(&self, id: &Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            if let Some(timing) = span.extensions_mut().get_mut::<SpanTiming>() {
                timing.active_depth = timing.active_depth.saturating_sub(1);
                if timing.active_depth == 0 {
                    if let Some(entered) = timing.active_since.take() {
                        timing.active_duration += entered.elapsed();
                    }
                }
            }
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        if export_suppressed() {
            return;
        }
        let Some(span) = ctx.span(&id) else { return };
        let meta = span.metadata();
        let target = meta.target();
        let name = meta.name();

        // Classify -- bail early for spans we don't care about.
        let Some((span_kind, op)) = Self::classify_span(target, name, self.capture_mode) else {
            return;
        };

        let extensions = span.extensions();
        let Some(timing) = extensions.get::<SpanTiming>() else {
            return;
        };
        let duration_ms = timing.started.elapsed().as_millis() as u64;

        // Duration filter.
        if duration_ms < self.min_duration_ms {
            return;
        }

        let trace_ctx = extensions
            .get::<BridgeTraceContext>()
            .cloned()
            .unwrap_or_else(|| BridgeTraceContext {
                trace_id: hex_id(16),
                span_id: hex_id(8),
                parent_span_id: None,
            });
        let mut xspan = XRadarSpan::root(format!("profiling.{op}"), "internal");
        xspan = xspan.with_fixed_timing_for_test(
            &trace_ctx.trace_id,
            &trace_ctx.span_id,
            timing.started_at_ms,
            duration_ms,
        );
        xspan.parent_span_id = trace_ctx.parent_span_id;

        let extra: Value = json!({
            "span_kind": span_kind,
            "op": op,
            "target": target,
            "duration_ms": duration_ms,
            "active_duration_ms": timing.active_duration.as_millis() as u64,
            "auto_instrumented": true,
            "source_file": meta.file().and_then(safe_source_file),
            "source_line": meta.line(),
            "source_symbol": safe_source_symbol(name),
        });

        let config = Arc::clone(&self.config);
        let payload = build_span_payload(&config, &xspan, "ok", extra);

        // Fire-and-forget: telemetry must never block or crash the host.
        // The shared fallback keeps one connector pool across spans —
        // a per-span client threw away keep-alive and paid TCP+TLS per
        // traced operation.
        let endpoint = config.endpoint.clone();
        let Ok(permit) = self.export_slots.clone().try_acquire_owned() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(
            with_export_suppressed(async move {
                let client = crate::fallback_capture_client();
                let _ = client
                    .post(format!("{endpoint}/collect"))
                    .json(&payload)
                    .send()
                    .await;
                drop(permit);
            })
            .instrument(tracing::Span::none()),
        );
    }
}

// ── Unit-testable helpers ───────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    const INSTRUMENTED_SOURCE_PROBE_LINE: u32 = line!() + 1;
    #[tracing::instrument(skip_all)]
    async fn instrumented_source_probe() {}

    #[test]
    fn classify_sqlx_select() {
        let result = TracingBridge::classify_span(
            "sqlx::query",
            "SELECT * FROM users",
            CaptureMode::KnownOnly,
        );
        assert_eq!(result, Some(("infra.db", "db.select".to_string())));
    }

    #[test]
    fn source_locations_drop_build_host_prefixes_and_reject_traversal() {
        assert_eq!(
            safe_source_file("my-world-core/src/ai_analyzer.rs"),
            Some("my-world-core/src/ai_analyzer.rs".into())
        );
        assert_eq!(
            safe_source_file("/tmp/build-agent/work/world-monitor/src/w_world_monitor.rs"),
            Some("src/w_world_monitor.rs".into())
        );
        assert_eq!(
            safe_source_file("/tmp/build-agent/work/world-monitor/crates/wm/src/main.rs"),
            Some("crates/wm/src/main.rs".into())
        );
        assert_eq!(
            safe_source_file("/workspace/radar/sdk/rust/xradar/src/tracing_bridge.rs"),
            Some("sdk/rust/xradar/src/tracing_bridge.rs".into())
        );
        assert_eq!(safe_source_file("/tmp/private/build.rs"), None);
        assert_eq!(
            safe_source_file("/home/runner/.cargo/registry/src/index/library/src/ai_analyzer.rs"),
            None
        );
        assert_eq!(safe_source_file("C:/repo/src/../secret.rs"), None);
        assert_eq!(
            safe_source_file("C:/repo/src/main.rs"),
            Some("src/main.rs".into())
        );
        assert_eq!(safe_source_file("/repo/src/../secret.rs"), None);
        assert_eq!(safe_source_symbol("function"), Some("function"));
        assert_eq!(safe_source_symbol(&"x".repeat(257)), None);
    }

    #[tokio::test]
    async fn instrument_metadata_line_matches_the_instrument_attribute_line() {
        use std::sync::Mutex;
        use tracing::span::{Attributes, Id};
        use tracing_subscriber::layer::{Context, Layer};

        #[derive(Clone)]
        struct CallsiteCapture(Arc<Mutex<Vec<(String, Option<u32>)>>>);
        impl<S: Subscriber> Layer<S> for CallsiteCapture {
            fn on_new_span(&self, attrs: &Attributes<'_>, _id: &Id, _ctx: Context<'_, S>) {
                let meta = attrs.metadata();
                if meta.name() == "instrumented_source_probe" {
                    self.0.lock().unwrap().push((
                        safe_source_file(meta.file().unwrap_or_default()).unwrap_or_default(),
                        meta.line(),
                    ));
                }
            }
        }

        let callsites = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry()
            .with(CallsiteCapture(Arc::clone(&callsites)))
            .with(
                TracingBridge::new(ClientConfig::new("LINE-CHECK"))
                    .capture_mode(CaptureMode::All)
                    .min_duration_ms(0),
            );
        let _guard = tracing::subscriber::set_default(subscriber);
        instrumented_source_probe().await;
        let callsites = callsites.lock().unwrap();
        assert_eq!(callsites.len(), 1);
        assert_eq!(callsites[0].0, "src/tracing_bridge.rs");
        assert_eq!(callsites[0].1, Some(INSTRUMENTED_SOURCE_PROBE_LINE));
    }

    #[test]
    fn closing_a_span_without_a_tokio_runtime_is_safe() {
        let bridge = TracingBridge::new(ClientConfig::new("no-runtime"))
            .capture_mode(CaptureMode::All)
            .min_duration_ms(0);
        let subscriber = tracing_subscriber::registry().with(bridge);
        let _guard = tracing::subscriber::set_default(subscriber);
        drop(tracing::info_span!("plain_sync_span"));
    }

    #[tokio::test]
    async fn exporter_future_suppresses_new_reqwest_target_spans() {
        use axum::{
            extract::State, http::StatusCode, response::IntoResponse, routing::post, Json, Router,
        };
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Captured(Arc<Mutex<Vec<Value>>>);
        async fn handler(
            State(state): State<Captured>,
            Json(body): Json<Value>,
        ) -> impl IntoResponse {
            state.0.lock().unwrap().push(body);
            (StatusCode::OK, Json(json!({"ok": true})))
        }

        let captured = Captured(Arc::new(Mutex::new(Vec::new())));
        let app = Router::new()
            .route("/collect", post(handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let bridge = TracingBridge::new(ClientConfig::new("EXPORT-SUPPRESSION").endpoint(endpoint))
            .min_duration_ms(0);
        let subscriber = tracing_subscriber::registry().with(bridge);
        let _guard = tracing::subscriber::set_default(subscriber);

        with_export_suppressed(async {
            drop(tracing::info_span!(target: "reqwest::client", "nested_export_request"));
        })
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(
            captured.0.lock().unwrap().is_empty(),
            "the known-target span created by the exporter must not trigger a recursive POST"
        );
        server.abort();
    }

    #[test]
    fn classify_sqlx_insert() {
        let result = TracingBridge::classify_span(
            "sqlx::query",
            "INSERT INTO logs VALUES",
            CaptureMode::KnownOnly,
        );
        assert_eq!(result, Some(("infra.db", "db.insert".to_string())));
    }

    #[test]
    fn classify_sqlx_generic() {
        let result = TracingBridge::classify_span("sqlx::query", "BEGIN", CaptureMode::KnownOnly);
        assert_eq!(result, Some(("infra.db", "db.query".to_string())));
    }

    #[test]
    fn classify_reqwest() {
        let url_with_sensitive_markers =
            "https://user:password@example.com/path?token=secret-marker";
        let result = TracingBridge::classify_span(
            "reqwest::connect",
            url_with_sensitive_markers,
            CaptureMode::KnownOnly,
        );
        let (_, operation) = result.expect("reqwest spans are captured");
        assert_eq!(operation, "http.client.request");
        assert!(!operation.contains("user"));
        assert!(!operation.contains("password"));
        assert!(!operation.contains("secret-marker"));
    }

    #[test]
    fn classify_hyper_client() {
        let result =
            TracingBridge::classify_span("hyper::client", "request", CaptureMode::KnownOnly);
        assert_eq!(
            result,
            Some(("network.request", "http.client.request".to_string()))
        );
    }

    #[test]
    fn classify_tonic() {
        let result =
            TracingBridge::classify_span("tonic::transport", "send", CaptureMode::KnownOnly);
        assert_eq!(result, Some(("network.grpc", "grpc.send".to_string())));
    }

    #[test]
    fn classify_tokio_task() {
        let result = TracingBridge::classify_span("tokio::task", "spawn", CaptureMode::KnownOnly);
        assert_eq!(result, Some(("infra.runtime", "tokio.spawn".to_string())));
    }

    #[test]
    fn classify_redis() {
        let result = TracingBridge::classify_span("redis::cmd", "GET", CaptureMode::KnownOnly);
        assert_eq!(result, Some(("infra.cache", "cache.GET".to_string())));
    }

    #[test]
    fn classify_tower_http_returns_none() {
        let result =
            TracingBridge::classify_span("tower_http::trace", "request", CaptureMode::KnownOnly);
        assert!(result.is_none(), "tower_http should be skipped");
    }

    #[test]
    fn classify_h2_returns_none() {
        let result = TracingBridge::classify_span("h2::proto", "frame", CaptureMode::KnownOnly);
        assert!(result.is_none(), "h2 should be skipped");
    }

    #[test]
    fn classify_unknown_returns_none_in_known_mode() {
        let result = TracingBridge::classify_span(
            "my_app::handler",
            "process_request",
            CaptureMode::KnownOnly,
        );
        assert!(
            result.is_none(),
            "unknown targets should be skipped in KnownOnly"
        );
    }

    #[test]
    fn classify_unknown_captured_in_all_mode() {
        let result =
            TracingBridge::classify_span("my_app::handler", "process_request", CaptureMode::All);
        assert_eq!(
            result,
            Some(("app.logic", "my_app.process_request".to_string()))
        );
    }

    #[test]
    fn classify_all_mode_still_skips_tower() {
        let result = TracingBridge::classify_span("tower_http::trace", "request", CaptureMode::All);
        assert!(
            result.is_none(),
            "tower_http should be skipped even in All mode"
        );
    }

    #[test]
    fn extract_sql_ops() {
        assert_eq!(TracingBridge::extract_sql_op("SELECT id FROM t"), "select");
        assert_eq!(TracingBridge::extract_sql_op("select id FROM t"), "select");
        assert_eq!(
            TracingBridge::extract_sql_op("INSERT INTO t VALUES (1)"),
            "insert"
        );
        assert_eq!(
            TracingBridge::extract_sql_op("UPDATE t SET x = 1"),
            "update"
        );
        assert_eq!(TracingBridge::extract_sql_op("DELETE FROM t"), "delete");
        assert_eq!(TracingBridge::extract_sql_op("BEGIN"), "query");
        assert_eq!(TracingBridge::extract_sql_op("COMMIT"), "query");
    }

    #[test]
    fn bridge_construction() {
        let config = ClientConfig::new("test-code").endpoint("http://localhost:9999");
        let bridge = TracingBridge::new(config).min_duration_ms(5);
        assert_eq!(bridge.min_duration_ms, 5);
        assert_eq!(bridge.config.code, "test-code");
        assert_eq!(bridge.config.endpoint, "http://localhost:9999");
    }
}
