//! Typed profiling span builders for the xRadar SDK.
//!
//! Each builder produces a `serde_json::Value` object with a `span_kind`
//! discriminator field, designed to be passed as `extra_data` to
//! `XRadarClient::record_span()`. The `span_kind` field is the discriminator
//! that the backend uses to route to the correct profiling panel.
//!
//! # Example
//!
//! ```rust
//! use xradar::profiling::LlmInferenceSpanBuilder;
//!
//! let profiling = LlmInferenceSpanBuilder::new("gpt-4o")
//!     .input_tokens(512)
//!     .output_tokens(128)
//!     .ttft_ms(45.3)
//!     .total_latency_ms(820.0)
//!     .tokens_per_second(156.1)
//!     .build();
//! // pass `profiling` as `extra_data` to `client.record_span()`
//! ```

use serde_json::{json, Map, Value};

// ─── helper inserts ───────────────────────────────────────────────────────────

fn insert_opt_f64(map: &mut Map<String, Value>, key: &str, val: Option<f64>) {
    if let Some(v) = val {
        map.insert(key.to_string(), json!(v));
    }
}

fn insert_opt_u16(map: &mut Map<String, Value>, key: &str, val: Option<u16>) {
    if let Some(v) = val {
        map.insert(key.to_string(), json!(v));
    }
}

fn insert_opt_u32(map: &mut Map<String, Value>, key: &str, val: Option<u32>) {
    if let Some(v) = val {
        map.insert(key.to_string(), json!(v));
    }
}

fn insert_opt_u64(map: &mut Map<String, Value>, key: &str, val: Option<u64>) {
    if let Some(v) = val {
        map.insert(key.to_string(), json!(v));
    }
}

fn insert_opt_bool(map: &mut Map<String, Value>, key: &str, val: Option<bool>) {
    if let Some(v) = val {
        map.insert(key.to_string(), json!(v));
    }
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(v) = val {
        map.insert(key.to_string(), json!(v));
    }
}

// ─── 1. LlmInferenceSpanBuilder ──────────────────────────────────────────────

/// Builder for `span_kind = "llm.inference"` profiling data.
#[derive(Debug, Default)]
pub struct LlmInferenceSpanBuilder {
    model: String,
    input_tokens: Option<u32>,
    output_tokens: Option<u32>,
    ttft_ms: Option<f64>,
    total_latency_ms: Option<f64>,
    tokens_per_second: Option<f64>,
    supplier: Option<String>,
    batch_size: Option<u32>,
    kv_cache_hit_ratio: Option<f64>,
    cost_usd: Option<f64>,
    gpu_id: Option<String>,
    stop_reason: Option<String>,
}

impl LlmInferenceSpanBuilder {
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            ..Default::default()
        }
    }

    pub fn input_tokens(mut self, v: u32) -> Self {
        self.input_tokens = Some(v);
        self
    }
    pub fn output_tokens(mut self, v: u32) -> Self {
        self.output_tokens = Some(v);
        self
    }
    pub fn ttft_ms(mut self, v: f64) -> Self {
        self.ttft_ms = Some(v);
        self
    }
    pub fn total_latency_ms(mut self, v: f64) -> Self {
        self.total_latency_ms = Some(v);
        self
    }
    pub fn tokens_per_second(mut self, v: f64) -> Self {
        self.tokens_per_second = Some(v);
        self
    }
    pub fn supplier(mut self, v: impl Into<String>) -> Self {
        self.supplier = Some(v.into());
        self
    }
    pub fn batch_size(mut self, v: u32) -> Self {
        self.batch_size = Some(v);
        self
    }
    pub fn kv_cache_hit_ratio(mut self, v: f64) -> Self {
        self.kv_cache_hit_ratio = Some(v);
        self
    }
    pub fn cost_usd(mut self, v: f64) -> Self {
        self.cost_usd = Some(v);
        self
    }
    pub fn gpu_id(mut self, v: impl Into<String>) -> Self {
        self.gpu_id = Some(v.into());
        self
    }
    pub fn stop_reason(mut self, v: impl Into<String>) -> Self {
        self.stop_reason = Some(v.into());
        self
    }

    pub fn build(self) -> Value {
        let mut m = Map::new();
        m.insert("span_kind".to_string(), json!("llm.inference"));
        m.insert("model".to_string(), json!(self.model));
        insert_opt_u32(&mut m, "input_tokens", self.input_tokens);
        insert_opt_u32(&mut m, "output_tokens", self.output_tokens);
        insert_opt_f64(&mut m, "ttft_ms", self.ttft_ms);
        insert_opt_f64(&mut m, "total_latency_ms", self.total_latency_ms);
        insert_opt_f64(&mut m, "tokens_per_second", self.tokens_per_second);
        insert_opt_str(&mut m, "supplier", self.supplier.as_deref());
        insert_opt_u32(&mut m, "batch_size", self.batch_size);
        insert_opt_f64(&mut m, "kv_cache_hit_ratio", self.kv_cache_hit_ratio);
        insert_opt_f64(&mut m, "cost_usd", self.cost_usd);
        insert_opt_str(&mut m, "gpu_id", self.gpu_id.as_deref());
        insert_opt_str(&mut m, "stop_reason", self.stop_reason.as_deref());
        Value::Object(m)
    }
}

// ─── 2. NetworkRequestSpanBuilder ────────────────────────────────────────────

/// Builder for `span_kind = "network.request"` profiling data.
#[derive(Debug, Default)]
pub struct NetworkRequestSpanBuilder {
    target_host: String,
    method: String,
    total_latency_ms: Option<f64>,
    dns_ms: Option<f64>,
    tcp_connect_ms: Option<f64>,
    tls_handshake_ms: Option<f64>,
    ttfb_ms: Option<f64>,
    transfer_ms: Option<f64>,
    response_status: Option<u16>,
    bytes_sent: Option<u64>,
    bytes_received: Option<u64>,
    tls_version: Option<String>,
    tls_session_reused: Option<bool>,
    cache_status: Option<String>,
    protocol: Option<String>,
}

impl NetworkRequestSpanBuilder {
    pub fn new(target_host: impl Into<String>, method: impl Into<String>) -> Self {
        Self {
            target_host: target_host.into(),
            method: method.into(),
            ..Default::default()
        }
    }

    pub fn total_latency_ms(mut self, v: f64) -> Self {
        self.total_latency_ms = Some(v);
        self
    }
    pub fn dns_ms(mut self, v: f64) -> Self {
        self.dns_ms = Some(v);
        self
    }
    pub fn tcp_connect_ms(mut self, v: f64) -> Self {
        self.tcp_connect_ms = Some(v);
        self
    }
    pub fn tls_handshake_ms(mut self, v: f64) -> Self {
        self.tls_handshake_ms = Some(v);
        self
    }
    pub fn ttfb_ms(mut self, v: f64) -> Self {
        self.ttfb_ms = Some(v);
        self
    }
    pub fn transfer_ms(mut self, v: f64) -> Self {
        self.transfer_ms = Some(v);
        self
    }
    pub fn response_status(mut self, v: u16) -> Self {
        self.response_status = Some(v);
        self
    }
    pub fn bytes_sent(mut self, v: u64) -> Self {
        self.bytes_sent = Some(v);
        self
    }
    pub fn bytes_received(mut self, v: u64) -> Self {
        self.bytes_received = Some(v);
        self
    }
    pub fn tls_version(mut self, v: impl Into<String>) -> Self {
        self.tls_version = Some(v.into());
        self
    }
    pub fn tls_session_reused(mut self, v: bool) -> Self {
        self.tls_session_reused = Some(v);
        self
    }
    pub fn cache_status(mut self, v: impl Into<String>) -> Self {
        self.cache_status = Some(v.into());
        self
    }
    pub fn protocol(mut self, v: impl Into<String>) -> Self {
        self.protocol = Some(v.into());
        self
    }

    pub fn build(self) -> Value {
        let mut m = Map::new();
        m.insert("span_kind".to_string(), json!("network.request"));
        m.insert("target_host".to_string(), json!(self.target_host));
        m.insert("method".to_string(), json!(self.method));
        insert_opt_f64(&mut m, "total_latency_ms", self.total_latency_ms);
        insert_opt_f64(&mut m, "dns_ms", self.dns_ms);
        insert_opt_f64(&mut m, "tcp_connect_ms", self.tcp_connect_ms);
        insert_opt_f64(&mut m, "tls_handshake_ms", self.tls_handshake_ms);
        insert_opt_f64(&mut m, "ttfb_ms", self.ttfb_ms);
        insert_opt_f64(&mut m, "transfer_ms", self.transfer_ms);
        insert_opt_u16(&mut m, "response_status", self.response_status);
        insert_opt_u64(&mut m, "bytes_sent", self.bytes_sent);
        insert_opt_u64(&mut m, "bytes_received", self.bytes_received);
        insert_opt_str(&mut m, "tls_version", self.tls_version.as_deref());
        insert_opt_bool(&mut m, "tls_session_reused", self.tls_session_reused);
        insert_opt_str(&mut m, "cache_status", self.cache_status.as_deref());
        insert_opt_str(&mut m, "protocol", self.protocol.as_deref());
        Value::Object(m)
    }
}

// ─── 3. VideoPipelineSpanBuilder ─────────────────────────────────────────────

/// Builder for `span_kind = "video.pipeline"` profiling data.
#[derive(Debug, Default)]
pub struct VideoPipelineSpanBuilder {
    camera_id: String,
    stage: String,
    stage_latency_ms: Option<f64>,
    algorithm_id: Option<String>,
    provider: Option<String>,
    fps: Option<f64>,
    frame_width: Option<u32>,
    frame_height: Option<u32>,
    frames_dropped: Option<u32>,
    gpu_memory_mb: Option<f64>,
    npu_core_id: Option<u32>,
}

impl VideoPipelineSpanBuilder {
    pub fn new(camera_id: impl Into<String>, stage: impl Into<String>) -> Self {
        Self {
            camera_id: camera_id.into(),
            stage: stage.into(),
            ..Default::default()
        }
    }

    pub fn stage_latency_ms(mut self, v: f64) -> Self {
        self.stage_latency_ms = Some(v);
        self
    }
    pub fn algorithm_id(mut self, v: impl Into<String>) -> Self {
        self.algorithm_id = Some(v.into());
        self
    }
    pub fn provider(mut self, v: impl Into<String>) -> Self {
        self.provider = Some(v.into());
        self
    }
    pub fn fps(mut self, v: f64) -> Self {
        self.fps = Some(v);
        self
    }
    pub fn frame_width(mut self, v: u32) -> Self {
        self.frame_width = Some(v);
        self
    }
    pub fn frame_height(mut self, v: u32) -> Self {
        self.frame_height = Some(v);
        self
    }
    pub fn frames_dropped(mut self, v: u32) -> Self {
        self.frames_dropped = Some(v);
        self
    }
    pub fn gpu_memory_mb(mut self, v: f64) -> Self {
        self.gpu_memory_mb = Some(v);
        self
    }
    pub fn npu_core_id(mut self, v: u32) -> Self {
        self.npu_core_id = Some(v);
        self
    }

    pub fn build(self) -> Value {
        let mut m = Map::new();
        m.insert("span_kind".to_string(), json!("video.pipeline"));
        m.insert("camera_id".to_string(), json!(self.camera_id));
        m.insert("stage".to_string(), json!(self.stage));
        insert_opt_f64(&mut m, "stage_latency_ms", self.stage_latency_ms);
        insert_opt_str(&mut m, "algorithm_id", self.algorithm_id.as_deref());
        insert_opt_str(&mut m, "provider", self.provider.as_deref());
        insert_opt_f64(&mut m, "fps", self.fps);
        insert_opt_u32(&mut m, "frame_width", self.frame_width);
        insert_opt_u32(&mut m, "frame_height", self.frame_height);
        insert_opt_u32(&mut m, "frames_dropped", self.frames_dropped);
        insert_opt_f64(&mut m, "gpu_memory_mb", self.gpu_memory_mb);
        insert_opt_u32(&mut m, "npu_core_id", self.npu_core_id);
        Value::Object(m)
    }
}

// ─── 4. PipelineStageSpanBuilder ─────────────────────────────────────────────

/// Builder for `span_kind = "pipeline.stage"` profiling data.
#[derive(Debug, Default)]
pub struct PipelineStageSpanBuilder {
    pipeline_id: String,
    stage_name: String,
    stage_latency_ms: Option<f64>,
    records_in: Option<u64>,
    records_out: Option<u64>,
    error_count: Option<u32>,
    quality_score: Option<f64>,
    storage_backend: Option<String>,
    bytes_processed: Option<u64>,
}

impl PipelineStageSpanBuilder {
    pub fn new(pipeline_id: impl Into<String>, stage_name: impl Into<String>) -> Self {
        Self {
            pipeline_id: pipeline_id.into(),
            stage_name: stage_name.into(),
            ..Default::default()
        }
    }

    pub fn stage_latency_ms(mut self, v: f64) -> Self {
        self.stage_latency_ms = Some(v);
        self
    }
    pub fn records_in(mut self, v: u64) -> Self {
        self.records_in = Some(v);
        self
    }
    pub fn records_out(mut self, v: u64) -> Self {
        self.records_out = Some(v);
        self
    }
    pub fn error_count(mut self, v: u32) -> Self {
        self.error_count = Some(v);
        self
    }
    pub fn quality_score(mut self, v: f64) -> Self {
        self.quality_score = Some(v);
        self
    }
    pub fn storage_backend(mut self, v: impl Into<String>) -> Self {
        self.storage_backend = Some(v.into());
        self
    }
    pub fn bytes_processed(mut self, v: u64) -> Self {
        self.bytes_processed = Some(v);
        self
    }

    pub fn build(self) -> Value {
        let mut m = Map::new();
        m.insert("span_kind".to_string(), json!("pipeline.stage"));
        m.insert("pipeline_id".to_string(), json!(self.pipeline_id));
        m.insert("stage_name".to_string(), json!(self.stage_name));
        insert_opt_f64(&mut m, "stage_latency_ms", self.stage_latency_ms);
        insert_opt_u64(&mut m, "records_in", self.records_in);
        insert_opt_u64(&mut m, "records_out", self.records_out);
        insert_opt_u32(&mut m, "error_count", self.error_count);
        insert_opt_f64(&mut m, "quality_score", self.quality_score);
        insert_opt_str(&mut m, "storage_backend", self.storage_backend.as_deref());
        insert_opt_u64(&mut m, "bytes_processed", self.bytes_processed);
        Value::Object(m)
    }
}

// ─── 5. InfraHealthSpanBuilder ───────────────────────────────────────────────

/// Builder for `span_kind = "infra.health"` profiling data.
#[derive(Debug, Default)]
pub struct InfraHealthSpanBuilder {
    component: String,
    status: String,
    pool_total: Option<u32>,
    pool_idle: Option<u32>,
    pool_waiting: Option<u32>,
    buffer_depth: Option<u64>,
    flush_rate_per_sec: Option<f64>,
    uptime_seconds: Option<u64>,
    panic_count: Option<u32>,
    detection_latency_ms: Option<f64>,
    rules_matched: Option<u32>,
    cache_hit_ratio: Option<f64>,
}

impl InfraHealthSpanBuilder {
    pub fn new(component: impl Into<String>, status: impl Into<String>) -> Self {
        Self {
            component: component.into(),
            status: status.into(),
            ..Default::default()
        }
    }

    pub fn pool_total(mut self, v: u32) -> Self {
        self.pool_total = Some(v);
        self
    }
    pub fn pool_idle(mut self, v: u32) -> Self {
        self.pool_idle = Some(v);
        self
    }
    pub fn pool_waiting(mut self, v: u32) -> Self {
        self.pool_waiting = Some(v);
        self
    }
    pub fn buffer_depth(mut self, v: u64) -> Self {
        self.buffer_depth = Some(v);
        self
    }
    pub fn flush_rate_per_sec(mut self, v: f64) -> Self {
        self.flush_rate_per_sec = Some(v);
        self
    }
    pub fn uptime_seconds(mut self, v: u64) -> Self {
        self.uptime_seconds = Some(v);
        self
    }
    pub fn panic_count(mut self, v: u32) -> Self {
        self.panic_count = Some(v);
        self
    }
    pub fn detection_latency_ms(mut self, v: f64) -> Self {
        self.detection_latency_ms = Some(v);
        self
    }
    pub fn rules_matched(mut self, v: u32) -> Self {
        self.rules_matched = Some(v);
        self
    }
    pub fn cache_hit_ratio(mut self, v: f64) -> Self {
        self.cache_hit_ratio = Some(v);
        self
    }

    pub fn build(self) -> Value {
        let mut m = Map::new();
        m.insert("span_kind".to_string(), json!("infra.health"));
        m.insert("component".to_string(), json!(self.component));
        m.insert("status".to_string(), json!(self.status));
        insert_opt_u32(&mut m, "pool_total", self.pool_total);
        insert_opt_u32(&mut m, "pool_idle", self.pool_idle);
        insert_opt_u32(&mut m, "pool_waiting", self.pool_waiting);
        insert_opt_u64(&mut m, "buffer_depth", self.buffer_depth);
        insert_opt_f64(&mut m, "flush_rate_per_sec", self.flush_rate_per_sec);
        insert_opt_u64(&mut m, "uptime_seconds", self.uptime_seconds);
        insert_opt_u32(&mut m, "panic_count", self.panic_count);
        insert_opt_f64(&mut m, "detection_latency_ms", self.detection_latency_ms);
        insert_opt_u32(&mut m, "rules_matched", self.rules_matched);
        insert_opt_f64(&mut m, "cache_hit_ratio", self.cache_hit_ratio);
        Value::Object(m)
    }
}

// ─── merge_profiling ─────────────────────────────────────────────────────────

/// Merge profiling fields produced by any builder into an existing span data
/// map. Existing keys are preserved; profiling keys are inserted (or overwrite
/// if they collide — the profiling data wins).
///
/// # Example
///
/// ```rust
/// use serde_json::{Map, Value, json};
/// use xradar::profiling::{LlmInferenceSpanBuilder, merge_profiling};
///
/// let mut base: Map<String, Value> = Map::new();
/// base.insert("http.route".to_string(), json!("/infer"));
///
/// let profiling = LlmInferenceSpanBuilder::new("mistral-7b").build();
/// merge_profiling(&mut base, profiling);
///
/// assert_eq!(base["span_kind"], "llm.inference");
/// assert_eq!(base["http.route"], "/infer");
/// ```
pub fn merge_profiling(base: &mut Map<String, Value>, profiling: Value) {
    if let Value::Object(extra) = profiling {
        base.extend(extra);
    }
}
