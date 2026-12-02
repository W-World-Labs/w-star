# xRadar Rust SDK

Rust client SDK for Radar telemetry. It builds `/collect` performance span and
architecture payloads, plus `/errors/capture` error payloads, from application
code.

`W_RADAR_ENDPOINT` (aliases `W_RADAR_URL`, `W_RADAR_ORIGIN`) is the Radar
**origin**, for example `https://radar.region-a.example.invalid`. The client appends
`/collect` and `/errors/capture`. Do not set it to a full capture path.

This crate is not published to crates.io. Depend on a path or git checkout of
`sdk/rust/xradar` in the Radar repository. See
`docs/integrations/getting-started.md`.

```toml
[dependencies]
xradar = { path = "sdk/rust/xradar", features = ["axum"] }
```

```rust
use serde_json::json;
use xradar::{
    build_error_payload_with_options,
    build_span_batch_payload,
    ClientConfig,
    ErrorPayloadOptions,
    Span,
    SpanBatchItem,
};

let tracking_code = std::env::var("W_RADAR_CODE").expect("W_RADAR_CODE is required");
let config = ClientConfig::new(tracking_code).service_name("orders-api");
let span = Span::root("job.run import-orders", "internal");
let db = span.child("db.query orders.find", "client");
let payload = build_span_batch_payload(&config, &[
    SpanBatchItem::new(&span, "ok", json!({"job": "import-orders"})),
    SpanBatchItem::new(&db, "ok", json!({"db.system": "postgresql"})),
]);
let error_payload = build_error_payload_with_options(
    &config,
    ErrorPayloadOptions::new("database timeout", "SqlTimeout")
        .severity("error")
        .stack("Traceback...")
        .screen("ImportOrdersJob")
        .breadcrumbs(json!([{"type": "db", "name": "orders.find"}]))
        .tags(json!({"team": "platform"}))
        .context(json!({"job": "import-orders"})),
);
```

Use `build_span_payload` or `record_span` for a single span. Use
`build_span_batch_payload` or `record_spans` when you want XRadar to show a
program graph or flamegraph from parent/child spans.
Error payloads can include `stack`, `url`, `screen`, `breadcrumbs`, `tags`, and
`context` for Agent debugging. Keep those fields sanitized.

## Function tracing

The optional `tracing-bridge` Cargo feature (enabled by default) exports spans
created by `tracing` instrumentation. Annotate selected functions with
`#[tracing::instrument(skip_all)]` to avoid capturing arguments, and enable
`XRADAR_CAPTURE_MODE=all` to include application spans:

```toml
[dependencies]
xradar = { version = "0.3.11", default-features = false, features = ["tracing-bridge"] }
```

```rust,ignore
#[tracing::instrument(skip_all)]
async fn refresh_catalog() {
    // Work is measured while this span is entered, plus its wall duration.
}
```

Use `TracingBridge::new(config).capture_mode(CaptureMode::All)
.min_duration_ms(0)` when the complete function tree matters. The 0 threshold
prevents short parent spans from disappearing while longer children remain.
`duration_ms` is wall time from span creation to close; `active_duration_ms`
is the sum of time the tracing span was entered/polled. It is not CPU time, and
concurrent task entries may overlap.

The bridge exports spans already emitted by application code or dependencies;
it does not inject instrumentation into every function at compile time. The
Axum request middleware scopes instrumented functions under its request trace.
It records the matched route template (or the fixed `/unmatched` fallback) and
omits query strings from both route and target attributes.
For another async scope, call `with_trace_context(&request_span, future)`.
Tokio tasks created with `tokio::spawn` do not inherit that scope automatically;
scope the spawned future explicitly when it should share the trace. `KnownOnly`
uses target-name heuristics and does not guarantee that a crate such as sqlx or
reqwest emits spans in a particular version or configuration.

When tracing callsite metadata provides a safe repository-relative path, the
bridge adds `source_file`, `source_line`, and `source_symbol` to the recorded
span. Absolute build-host prefixes are removed; paths without a conventional
source-root component are omitted. `source_line` is the tracing callsite line;
for `#[tracing::instrument]` spans this is the instrument attribute line. The
built-in graph records both the function declaration and directly preceding
Rust attribute lines for exact joins. These fields contain no function arguments.

## Process heartbeats

Start the capability heartbeat explicitly and retain its shutdown handle. See
[backend SDK heartbeats](../../../docs/integrations/sdk-heartbeat.md) for all
languages, deadlines and the distinction between capability freshness and
instance liveness.

## Live architecture snapshots

The high-level reporter separates stable deployment identity from metrics that
change on every sample. Configure it with:

| Variable | Required | Purpose |
| --- | --- | --- |
| `W_RADAR_CODE` | yes | Tracking code bound to the target Radar project |
| `W_RADAR_PROJECT_ID` | yes | Exact bound Radar project ID, not its display name |
| `W_RADAR_ARCHITECTURE_API_KEY` | yes | Server-side `write` or `admin` API key |
| `W_RADAR_INSTANCE_ID` | recommended | Stable, unique process or replica identity; falls back to `HOSTNAME` |
| `W_RADAR_ARCHITECTURE_INTERVAL_SECONDS` | no | Heartbeat cadence; default `10` |
| `W_RADAR_ARCHITECTURE_TTL_SECONDS` | no | Snapshot lifetime; default `30` and must exceed the cadence |

When the architecture catalog exposes both a readable `project_id` alias and a
`reporting_project_id`, configure the SDK with `reporting_project_id`. The alias
is only for dashboard URLs and snapshot reads.

`ArchitectureReporter::from_env` also honors the normal client variables such
as `W_RADAR_ENDPOINT`, `SERVICE_NAME`, `APP_RELEASE`, and `APP_ENV`.

```rust,no_run
use xradar::{
    ArchitectureEdge, ArchitectureLatencyMetrics, ArchitectureNode,
    ArchitectureNodeKind, ArchitectureNodeMetrics, ArchitectureNodeStatus,
    ArchitectureObservation, ArchitectureReporter,
};

# fn current_observation() -> ArchitectureObservation {
ArchitectureObservation::new()
    .node(
        ArchitectureNode::new(
            "api",
            "Orders API",
            ArchitectureNodeKind::Service,
            ArchitectureNodeStatus::Healthy,
        )
        .capacity_rps(500.0)
        .metrics(ArchitectureNodeMetrics {
            incoming_rps: Some(215.0),
            throughput_rps: Some(212.0),
            error_rate: Some(0.014),
            utilization: Some(0.43),
            latency_ms: Some(ArchitectureLatencyMetrics {
                p50: Some(18.0),
                p95: Some(42.0),
                p99: Some(75.0),
            }),
            ..Default::default()
        }),
    )
    .node(ArchitectureNode::new(
        "db",
        "PostgreSQL",
        ArchitectureNodeKind::Database,
        ArchitectureNodeStatus::Healthy,
    ))
    .edge(ArchitectureEdge::new("api-db", "api", "db", "query"))
# }

# async fn start() -> Result<(), Box<dyn std::error::Error>> {
let reporter = ArchitectureReporter::from_env()?;
let _architecture_heartbeat = reporter.spawn_heartbeat(current_observation);

// Keep the handle in application state and abort it only during graceful shutdown.
# Ok(())
# }
```

The first heartbeat is sent immediately. `spawn_heartbeat_with_handler` exposes
each send result when the host needs logging or alerting; the shorter
`spawn_heartbeat` deliberately swallows transport failures so telemetry cannot
terminate the application. `reporter.report(current_observation()).await` is the
one-shot async form. Blocking clients can call
`report_architecture_observation(&config, observation)`.

For explicit configuration, create an `XRadarClient` with the tracking code,
then bind `ArchitectureReporterConfig::new(project_id, api_key)` with optional
`.instance_id(...)`, `.report_interval(...)`, and `.ttl_seconds(...)`. The older
`report_architecture_snapshot(snapshot, api_key)` method remains supported for
callers that already construct the complete wire envelope themselves.

Nodes form one ordered chain and use `Gateway`, `Service`, `Queue`, `Cache`, or
`Database`. Edges are optional; when supplied, each must point to the next node
and each adjacent pair can have at most one edge. Process-wide cumulative
`counters` are optional. Snapshots are rejected locally when they have no nodes,
IDs are malformed, metrics are non-finite, ratios leave `0..=1`, TTL leaves
`1..=86400`, or the topology exceeds 64 nodes / 128 edges. Enable the
`blocking` feature to use the same method on `BlockingXRadarClient`.

The reporter creates a current Unix-millisecond timestamp and a unique snapshot
ID for every observation. Keep cumulative counters process-scoped and monotonic;
set a unique instance ID when multiple replicas share a project. Empty secrets
and invalid identity/cadence settings are rejected before network I/O, and the
API key is redacted from reporter debug output.

Schema v1 is intentionally closed: its stable deployment identity is
`project_id` plus optional `instance_id`. Do not add arbitrary fields to
`event.data`; Radar rejects unknown v1 fields. `service_name`, `release`, and
`environment` remain client configuration today. Richer deployment context must
be introduced through a coordinated optional-field change or a future schema
version so old receivers stay compatible. Keep read-side Radar credentials
separate from the architecture write key.
