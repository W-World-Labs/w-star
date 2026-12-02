//! Architecture snapshot v1 types, validation, and `/collect` reporting.
//!
//! Applications publish a bounded view of their live topology. Radar can then
//! render the same nodes and edges as the simulator while replacing simulated
//! metrics with measurements from the running service.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ClientConfig;

const DEFAULT_ARCHITECTURE_REPORT_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_ARCHITECTURE_TTL_SECONDS: u64 = 30;
const ARCHITECTURE_PROJECT_ID_ENV: &str = "W_RADAR_PROJECT_ID";
const ARCHITECTURE_API_KEY_ENV: &str = "W_RADAR_ARCHITECTURE_API_KEY";
const ARCHITECTURE_INSTANCE_ID_ENV: &str = "W_RADAR_INSTANCE_ID";
const ARCHITECTURE_INTERVAL_ENV: &str = "W_RADAR_ARCHITECTURE_INTERVAL_SECONDS";
const ARCHITECTURE_TTL_ENV: &str = "W_RADAR_ARCHITECTURE_TTL_SECONDS";

pub const ARCHITECTURE_SNAPSHOT_TYPE: &str = "xradar_architecture_snapshot";
pub const ARCHITECTURE_SCHEMA_VERSION: u8 = 1;
pub const ARCHITECTURE_SOURCE: &str = "sdk";
pub const MAX_ARCHITECTURE_NODES: usize = 64;
pub const MAX_ARCHITECTURE_EDGES: usize = 128;
pub const MAX_ARCHITECTURE_TTL_SECONDS: u64 = 86_400;

const MAX_ID_LEN: usize = 128;
const MAX_SNAPSHOT_ID_LEN: usize = 128;
const ARCHITECTURE_SESSION_PREFIX: &str = "architecture_";

/// Dynamic topology and metrics collected by an application at one instant.
///
/// Stable reporting identity and timing belong in [`ArchitectureReporterConfig`],
/// so heartbeat callbacks only need to construct the values that can change
/// between observations.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ArchitectureObservation {
    pub nodes: Vec<ArchitectureNode>,
    pub edges: Vec<ArchitectureEdge>,
    pub counters: Option<ArchitectureCounters>,
}

impl ArchitectureObservation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn node(mut self, node: ArchitectureNode) -> Self {
        self.nodes.push(node);
        self
    }

    pub fn edge(mut self, edge: ArchitectureEdge) -> Self {
        self.edges.push(edge);
        self
    }

    pub fn counters(mut self, counters: ArchitectureCounters) -> Self {
        self.counters = Some(counters);
        self
    }
}

/// Stable application identity and cadence for architecture reporting.
///
/// The API key is intentionally private and is always redacted from `Debug`.
/// Construct this explicitly, or load the standard `W_RADAR_*` environment
/// variables with [`Self::from_env`]. The tracking code and endpoint remain in
/// [`ClientConfig`].
#[derive(Clone, PartialEq, Eq)]
pub struct ArchitectureReporterConfig {
    project_id: String,
    api_key: String,
    instance_id: Option<String>,
    report_interval: Duration,
    ttl_seconds: u64,
}

impl fmt::Debug for ArchitectureReporterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchitectureReporterConfig")
            .field("project_id", &self.project_id)
            .field("api_key", &"[REDACTED]")
            .field("instance_id", &self.instance_id)
            .field("report_interval", &self.report_interval)
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

impl ArchitectureReporterConfig {
    pub fn new(project_id: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            project_id: project_id.into(),
            api_key: api_key.into(),
            instance_id: None,
            report_interval: DEFAULT_ARCHITECTURE_REPORT_INTERVAL,
            ttl_seconds: DEFAULT_ARCHITECTURE_TTL_SECONDS,
        }
    }

    /// Load architecture identity and cadence from environment variables.
    ///
    /// Required: `W_RADAR_PROJECT_ID`, `W_RADAR_ARCHITECTURE_API_KEY`.
    /// Optional: `W_RADAR_INSTANCE_ID` (falling back to `HOSTNAME`),
    /// `W_RADAR_ARCHITECTURE_INTERVAL_SECONDS`, and
    /// `W_RADAR_ARCHITECTURE_TTL_SECONDS`.
    pub fn from_env() -> Result<Self, ArchitectureConfigError> {
        architecture_config_from_lookup(|name| std::env::var(name).ok())
    }

    pub fn instance_id(mut self, instance_id: impl Into<String>) -> Self {
        self.instance_id = Some(instance_id.into());
        self
    }

    pub fn report_interval(mut self, report_interval: Duration) -> Self {
        self.report_interval = report_interval;
        self
    }

    pub fn ttl_seconds(mut self, ttl_seconds: u64) -> Self {
        self.ttl_seconds = ttl_seconds;
        self
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub fn configured_instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }

    pub fn interval(&self) -> Duration {
        self.report_interval
    }

    pub fn ttl(&self) -> u64 {
        self.ttl_seconds
    }

    pub fn validate(&self) -> Result<(), ArchitectureConfigError> {
        validate_id("project_id", &self.project_id, MAX_ID_LEN)
            .map_err(ArchitectureConfigError::invalid_configuration)?;
        if let Some(instance_id) = &self.instance_id {
            validate_id("instance_id", instance_id, MAX_ID_LEN)
                .map_err(ArchitectureConfigError::invalid_configuration)?;
        }
        if self.api_key.trim().is_empty() {
            return Err(ArchitectureConfigError::invalid_configuration(
                "architecture API key must not be empty",
            ));
        }
        if self.report_interval < Duration::from_secs(1) {
            return Err(ArchitectureConfigError::invalid_configuration(
                "architecture report interval must be at least 1 second",
            ));
        }
        if self.ttl_seconds == 0 || self.ttl_seconds > MAX_ARCHITECTURE_TTL_SECONDS {
            return Err(ArchitectureConfigError::invalid_configuration(format!(
                "architecture TTL must be between 1 and {MAX_ARCHITECTURE_TTL_SECONDS} seconds"
            )));
        }
        if self.report_interval >= Duration::from_secs(self.ttl_seconds) {
            return Err(ArchitectureConfigError::invalid_configuration(
                "architecture report interval must be shorter than the snapshot TTL",
            ));
        }
        Ok(())
    }

    /// Wrap a dynamic observation in the canonical v1 wire envelope using the
    /// current Unix millisecond timestamp and a collision-resistant snapshot ID.
    pub fn snapshot(
        &self,
        observation: ArchitectureObservation,
    ) -> Result<ArchitectureSnapshot, ArchitectureValidationError> {
        self.snapshot_at(observation, current_time_millis())
    }

    /// Caller-supplied-time variant for observations whose timestamp was
    /// captured separately, and for deterministic tests.
    pub fn snapshot_at(
        &self,
        observation: ArchitectureObservation,
        observed_at: i64,
    ) -> Result<ArchitectureSnapshot, ArchitectureValidationError> {
        self.validate().map_err(|error| {
            ArchitectureValidationError::new(format!("invalid reporter configuration: {error}"))
        })?;
        let mut snapshot = ArchitectureSnapshot::new(
            generated_snapshot_id(observed_at),
            self.project_id.clone(),
            observed_at,
            self.ttl_seconds,
        );
        snapshot.instance_id = self.instance_id.clone();
        snapshot.nodes = observation.nodes;
        snapshot.edges = observation.edges;
        snapshot.counters = observation.counters;
        snapshot.validate()?;
        Ok(snapshot)
    }
}

/// Invalid or missing architecture reporter configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchitectureConfigError {
    message: String,
}

impl ArchitectureConfigError {
    fn missing_environment(name: &str) -> Self {
        Self {
            message: format!("required environment variable {name} is missing"),
        }
    }

    fn invalid_environment(name: &str, expected: &str) -> Self {
        Self {
            message: format!("environment variable {name} must be {expected}"),
        }
    }

    fn invalid_configuration(message: impl fmt::Display) -> Self {
        Self {
            message: message.to_string(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ArchitectureConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ArchitectureConfigError {}

fn architecture_config_from_lookup(
    mut lookup: impl FnMut(&str) -> Option<String>,
) -> Result<ArchitectureReporterConfig, ArchitectureConfigError> {
    let project_id = lookup(ARCHITECTURE_PROJECT_ID_ENV)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ArchitectureConfigError::missing_environment(ARCHITECTURE_PROJECT_ID_ENV))?;
    let api_key = lookup(ARCHITECTURE_API_KEY_ENV)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ArchitectureConfigError::missing_environment(ARCHITECTURE_API_KEY_ENV))?;
    let instance_id = lookup(ARCHITECTURE_INSTANCE_ID_ENV)
        .or_else(|| lookup("HOSTNAME"))
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let report_interval = parse_env_seconds(
        lookup(ARCHITECTURE_INTERVAL_ENV),
        ARCHITECTURE_INTERVAL_ENV,
        DEFAULT_ARCHITECTURE_REPORT_INTERVAL.as_secs(),
    )?;
    let ttl_seconds = parse_env_seconds(
        lookup(ARCHITECTURE_TTL_ENV),
        ARCHITECTURE_TTL_ENV,
        DEFAULT_ARCHITECTURE_TTL_SECONDS,
    )?;

    let mut config = ArchitectureReporterConfig::new(project_id, api_key)
        .report_interval(Duration::from_secs(report_interval))
        .ttl_seconds(ttl_seconds);
    config.instance_id = instance_id;
    config.validate()?;
    Ok(config)
}

fn parse_env_seconds(
    value: Option<String>,
    name: &str,
    default: u64,
) -> Result<u64, ArchitectureConfigError> {
    match value.map(|value| value.trim().to_string()) {
        None => Ok(default),
        Some(value) if value.is_empty() => Ok(default),
        Some(value) => value.parse::<u64>().map_err(|_| {
            ArchitectureConfigError::invalid_environment(name, "an integer in seconds")
        }),
    }
}

fn current_time_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

fn generated_snapshot_id(observed_at: i64) -> String {
    use rand::RngCore as _;

    let nonce = rand::thread_rng().next_u64();
    format!("architecture-{observed_at}-{nonce:016x}")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureSnapshot {
    #[serde(rename = "type")]
    pub snapshot_type: String,
    pub schema_version: u8,
    pub snapshot_id: String,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    pub source: String,
    pub observed_at: i64,
    pub ttl_seconds: u64,
    pub nodes: Vec<ArchitectureNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<ArchitectureEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters: Option<ArchitectureCounters>,
}

impl ArchitectureSnapshot {
    /// Create a v1 SDK snapshot. Add at least one node with [`Self::node`]
    /// before validating or reporting it.
    pub fn new(
        snapshot_id: impl Into<String>,
        project_id: impl Into<String>,
        observed_at: i64,
        ttl_seconds: u64,
    ) -> Self {
        Self {
            snapshot_type: ARCHITECTURE_SNAPSHOT_TYPE.to_string(),
            schema_version: ARCHITECTURE_SCHEMA_VERSION,
            snapshot_id: snapshot_id.into(),
            project_id: project_id.into(),
            instance_id: None,
            source: ARCHITECTURE_SOURCE.to_string(),
            observed_at,
            ttl_seconds,
            nodes: Vec::new(),
            edges: Vec::new(),
            counters: None,
        }
    }

    pub fn instance_id(mut self, instance_id: impl Into<String>) -> Self {
        self.instance_id = Some(instance_id.into());
        self
    }

    pub fn node(mut self, node: ArchitectureNode) -> Self {
        self.nodes.push(node);
        self
    }

    pub fn edge(mut self, edge: ArchitectureEdge) -> Self {
        self.edges.push(edge);
        self
    }

    pub fn counters(mut self, counters: ArchitectureCounters) -> Self {
        self.counters = Some(counters);
        self
    }

    pub fn validate(&self) -> Result<(), ArchitectureValidationError> {
        validate_architecture_snapshot(self)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureNode {
    pub id: String,
    pub name: String,
    pub kind: ArchitectureNodeKind,
    pub status: ArchitectureNodeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_rps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_ratio: Option<f64>,
    #[serde(default)]
    pub metrics: ArchitectureNodeMetrics,
}

impl ArchitectureNode {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        kind: ArchitectureNodeKind,
        status: ArchitectureNodeStatus,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            kind,
            status,
            capacity_rps: None,
            base_latency_ms: None,
            cache_hit_ratio: None,
            metrics: ArchitectureNodeMetrics::default(),
        }
    }

    pub fn capacity_rps(mut self, capacity_rps: f64) -> Self {
        self.capacity_rps = Some(capacity_rps);
        self
    }

    pub fn base_latency_ms(mut self, base_latency_ms: f64) -> Self {
        self.base_latency_ms = Some(base_latency_ms);
        self
    }

    pub fn cache_hit_ratio(mut self, cache_hit_ratio: f64) -> Self {
        self.cache_hit_ratio = Some(cache_hit_ratio);
        self
    }

    pub fn metrics(mut self, metrics: ArchitectureNodeMetrics) -> Self {
        self.metrics = metrics;
        self
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureNodeKind {
    Gateway,
    Service,
    Queue,
    Cache,
    Database,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureNodeStatus {
    Healthy,
    Degraded,
    Saturated,
    Failed,
    Unknown,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureNodeMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming_rps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_rps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilization: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<ArchitectureLatencyMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_depth: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_capacity: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_idle: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drops_total: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureLatencyMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: String,
    #[serde(default)]
    pub metrics: ArchitectureEdgeMetrics,
}

impl ArchitectureEdge {
    pub fn new(
        id: impl Into<String>,
        source: impl Into<String>,
        target: impl Into<String>,
        kind: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            source: source.into(),
            target: target.into(),
            kind: kind.into(),
            metrics: ArchitectureEdgeMetrics::default(),
        }
    }

    pub fn metrics(mut self, metrics: ArchitectureEdgeMetrics) -> Self {
        self.metrics = metrics;
        self
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureEdgeMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_rps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<ArchitectureLatencyMetrics>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureCounters {
    pub requests_total: u64,
    pub error_requests_total: u64,
    pub collected_events_total: u64,
    pub buffer_drops_total: u64,
    pub buffer_flushed_total: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchitectureValidationError {
    message: String,
}

impl ArchitectureValidationError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ArchitectureValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ArchitectureValidationError {}

#[derive(Debug)]
pub enum ArchitectureReportError {
    MissingApiKey,
    Validation(ArchitectureValidationError),
    Transport(String),
    HttpStatus { status: u16, body: String },
}

impl fmt::Display for ArchitectureReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingApiKey => f.write_str("architecture API key must not be empty"),
            Self::Validation(error) => write!(f, "invalid architecture snapshot: {error}"),
            Self::Transport(message) => write!(f, "transport error: {message}"),
            Self::HttpStatus { status, body } => write!(f, "HTTP {status}: {body}"),
        }
    }
}

impl std::error::Error for ArchitectureReportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ArchitectureValidationError> for ArchitectureReportError {
    fn from(error: ArchitectureValidationError) -> Self {
        Self::Validation(error)
    }
}

/// Validate a snapshot before serialization or network I/O.
pub fn validate_architecture_snapshot(
    snapshot: &ArchitectureSnapshot,
) -> Result<(), ArchitectureValidationError> {
    if snapshot.snapshot_type != ARCHITECTURE_SNAPSHOT_TYPE {
        return invalid(format!(
            "type must be {ARCHITECTURE_SNAPSHOT_TYPE:?}, got {:?}",
            snapshot.snapshot_type
        ));
    }
    if snapshot.schema_version != ARCHITECTURE_SCHEMA_VERSION {
        return invalid(format!(
            "schema_version must be {ARCHITECTURE_SCHEMA_VERSION}, got {}",
            snapshot.schema_version
        ));
    }
    if snapshot.source != ARCHITECTURE_SOURCE {
        return invalid(format!(
            "source must be {ARCHITECTURE_SOURCE:?}, got {:?}",
            snapshot.source
        ));
    }
    validate_id("snapshot_id", &snapshot.snapshot_id, MAX_SNAPSHOT_ID_LEN)?;
    validate_id("project_id", &snapshot.project_id, MAX_ID_LEN)?;
    if let Some(instance_id) = &snapshot.instance_id {
        validate_id("instance_id", instance_id, MAX_ID_LEN)?;
    }
    if snapshot.observed_at <= 0 {
        return invalid("observed_at must be a positive Unix timestamp in milliseconds");
    }
    if snapshot.ttl_seconds == 0 || snapshot.ttl_seconds > MAX_ARCHITECTURE_TTL_SECONDS {
        return invalid(format!(
            "ttl_seconds must be between 1 and {MAX_ARCHITECTURE_TTL_SECONDS}"
        ));
    }
    if snapshot.nodes.is_empty() {
        return invalid("nodes must contain at least one node");
    }
    if snapshot.nodes.len() > MAX_ARCHITECTURE_NODES {
        return invalid(format!(
            "nodes exceeds the limit of {MAX_ARCHITECTURE_NODES}"
        ));
    }
    if snapshot.edges.len() > MAX_ARCHITECTURE_EDGES {
        return invalid(format!(
            "edges exceeds the limit of {MAX_ARCHITECTURE_EDGES}"
        ));
    }

    let mut node_positions = HashMap::with_capacity(snapshot.nodes.len());
    for (index, node) in snapshot.nodes.iter().enumerate() {
        let path = format!("nodes[{index}]");
        validate_id(&format!("{path}.id"), &node.id, MAX_ID_LEN)?;
        validate_required_string(&format!("{path}.name"), &node.name, 200)?;
        if node_positions.insert(node.id.as_str(), index).is_some() {
            return invalid(format!("duplicate node id {:?}", node.id));
        }
        validate_non_negative(&format!("{path}.capacity_rps"), node.capacity_rps)?;
        validate_non_negative(&format!("{path}.base_latency_ms"), node.base_latency_ms)?;
        validate_ratio(&format!("{path}.cache_hit_ratio"), node.cache_hit_ratio)?;
        validate_node_metrics(&format!("{path}.metrics"), &node.metrics)?;
    }

    let mut edge_ids = HashSet::with_capacity(snapshot.edges.len());
    let mut linked_node_pairs = HashSet::with_capacity(snapshot.edges.len());
    for (index, edge) in snapshot.edges.iter().enumerate() {
        let path = format!("edges[{index}]");
        validate_id(&format!("{path}.id"), &edge.id, MAX_ID_LEN)?;
        validate_id(&format!("{path}.source"), &edge.source, MAX_ID_LEN)?;
        validate_id(&format!("{path}.target"), &edge.target, MAX_ID_LEN)?;
        validate_required_string(&format!("{path}.kind"), &edge.kind, 64)?;
        if !edge_ids.insert(edge.id.as_str()) {
            return invalid(format!("duplicate edge id {:?}", edge.id));
        }
        let source_position = node_positions.get(edge.source.as_str()).ok_or_else(|| {
            ArchitectureValidationError::new(format!(
                "{path}.source {:?} does not reference a node",
                edge.source
            ))
        })?;
        let target_position = node_positions.get(edge.target.as_str()).ok_or_else(|| {
            ArchitectureValidationError::new(format!(
                "{path}.target {:?} does not reference a node",
                edge.target
            ))
        })?;
        if source_position.checked_add(1) != Some(*target_position) {
            return invalid(format!(
                "{path} must connect forward-adjacent nodes in snapshot order"
            ));
        }
        if !linked_node_pairs.insert((*source_position, *target_position)) {
            return invalid(format!(
                "{path} duplicates the adjacent node pair {:?} -> {:?}",
                edge.source, edge.target
            ));
        }
        validate_non_negative(
            &format!("{path}.metrics.throughput_rps"),
            edge.metrics.throughput_rps,
        )?;
        validate_ratio(
            &format!("{path}.metrics.error_rate"),
            edge.metrics.error_rate,
        )?;
        if let Some(latency) = &edge.metrics.latency_ms {
            validate_latency_metrics(&format!("{path}.metrics.latency_ms"), latency)?;
        }
    }

    Ok(())
}

fn validate_node_metrics(
    path: &str,
    metrics: &ArchitectureNodeMetrics,
) -> Result<(), ArchitectureValidationError> {
    validate_non_negative(&format!("{path}.incoming_rps"), metrics.incoming_rps)?;
    validate_non_negative(&format!("{path}.throughput_rps"), metrics.throughput_rps)?;
    validate_ratio(&format!("{path}.error_rate"), metrics.error_rate)?;
    validate_ratio(&format!("{path}.utilization"), metrics.utilization)?;
    if let Some(latency) = &metrics.latency_ms {
        validate_latency_metrics(&format!("{path}.latency_ms"), latency)?;
    }
    if let (Some(depth), Some(capacity)) = (metrics.queue_depth, metrics.queue_capacity) {
        if depth > capacity {
            return invalid(format!(
                "{path}.queue_depth ({depth}) must not exceed queue_capacity ({capacity})"
            ));
        }
    }
    if let (Some(idle), Some(size)) = (metrics.pool_idle, metrics.pool_size) {
        if idle > size {
            return invalid(format!(
                "{path}.pool_idle ({idle}) must not exceed pool_size ({size})"
            ));
        }
    }
    Ok(())
}

fn validate_latency_metrics(
    path: &str,
    latency: &ArchitectureLatencyMetrics,
) -> Result<(), ArchitectureValidationError> {
    validate_non_negative(&format!("{path}.p50"), latency.p50)?;
    validate_non_negative(&format!("{path}.p95"), latency.p95)?;
    validate_non_negative(&format!("{path}.p99"), latency.p99)?;
    validate_percentile_order(path, "p50", latency.p50, "p95", latency.p95)?;
    validate_percentile_order(path, "p95", latency.p95, "p99", latency.p99)?;
    validate_percentile_order(path, "p50", latency.p50, "p99", latency.p99)?;
    Ok(())
}

fn validate_percentile_order(
    path: &str,
    lower_name: &str,
    lower: Option<f64>,
    upper_name: &str,
    upper: Option<f64>,
) -> Result<(), ArchitectureValidationError> {
    if let (Some(lower), Some(upper)) = (lower, upper) {
        if lower > upper {
            return invalid(format!(
                "{path}.{lower_name} ({lower}) must not exceed {upper_name} ({upper})"
            ));
        }
    }
    Ok(())
}

fn validate_id(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), ArchitectureValidationError> {
    if value.is_empty() || value.len() > max_len {
        return invalid(format!(
            "{field} must contain 1..={max_len} ASCII characters"
        ));
    }
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return invalid(format!("{field} must not be empty"));
    };
    if !first.is_ascii_alphanumeric() || !bytes.all(is_allowed_id_byte) {
        return invalid(format!(
            "{field} must start with an ASCII letter or digit and contain only letters, digits, '-', '_', '.', ':', or '/'"
        ));
    }
    Ok(())
}

fn is_allowed_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
}

fn validate_required_string(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), ArchitectureValidationError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return invalid(format!("{field} must not be empty"));
    }
    if trimmed.len() > max_len {
        return invalid(format!("{field} exceeds {max_len} bytes"));
    }
    if trimmed != value {
        return invalid(format!("{field} must not have surrounding whitespace"));
    }
    Ok(())
}

fn validate_non_negative(
    field: &str,
    value: Option<f64>,
) -> Result<(), ArchitectureValidationError> {
    if let Some(value) = value {
        if !value.is_finite() || value < 0.0 {
            return invalid(format!("{field} must be a finite, non-negative number"));
        }
    }
    Ok(())
}

fn validate_ratio(field: &str, value: Option<f64>) -> Result<(), ArchitectureValidationError> {
    if let Some(value) = value {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return invalid(format!("{field} must be a finite ratio between 0 and 1"));
        }
    }
    Ok(())
}

fn invalid<T>(message: impl Into<String>) -> Result<T, ArchitectureValidationError> {
    Err(ArchitectureValidationError::new(message))
}

/// Build the canonical `/collect` envelope for an architecture snapshot.
pub fn build_architecture_collect_payload(
    config: &ClientConfig,
    snapshot: &ArchitectureSnapshot,
) -> Result<Value, ArchitectureValidationError> {
    validate_architecture_snapshot(snapshot)?;
    let data = serde_json::to_value(snapshot)
        .map_err(|error| ArchitectureValidationError::new(error.to_string()))?;
    Ok(json!({
        "code": config.code,
        "session_id": architecture_session_id(config, snapshot),
        "visitor_id": format!("service:{}", config.service_name),
        "events": [{
            "type": "architecture_snapshot",
            "name": "architecture.snapshot",
            "url": Value::Null,
            "data": data,
            "ts": snapshot.observed_at,
        }],
        "session_info": {
            "client_kind": config.client_kind,
            "client_version": config.release,
        }
    }))
}

fn architecture_session_id(config: &ClientConfig, snapshot: &ArchitectureSnapshot) -> String {
    let instance = snapshot
        .instance_id
        .as_deref()
        .unwrap_or(config.service_name.as_str());
    let mut hasher = Sha256::new();
    hasher.update(config.code.as_bytes());
    hasher.update([0]);
    hasher.update(snapshot.project_id.as_bytes());
    hasher.update([0]);
    hasher.update(instance.as_bytes());
    format!("{ARCHITECTURE_SESSION_PREFIX}{:x}", hasher.finalize())
}

#[cfg(any(feature = "async-client", feature = "blocking"))]
fn validate_architecture_api_key(api_key: &str) -> Result<&str, ArchitectureReportError> {
    let api_key = api_key.trim();
    if api_key.is_empty() {
        return Err(ArchitectureReportError::MissingApiKey);
    }
    Ok(api_key)
}

/// High-level async architecture reporter for one application instance.
///
/// It owns validated stable configuration and turns each
/// [`ArchitectureObservation`] into a fresh v1 snapshot. Clone the reporter for
/// independent one-shot sends, or use [`Self::spawn_heartbeat`] for periodic
/// reporting.
#[cfg(feature = "async-client")]
#[derive(Clone)]
pub struct ArchitectureReporter {
    client: crate::XRadarClient,
    config: ArchitectureReporterConfig,
}

#[cfg(feature = "async-client")]
impl fmt::Debug for ArchitectureReporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchitectureReporter")
            .field("endpoint", &self.client.config.endpoint)
            .field("service_name", &self.client.config.service_name)
            .field("config", &self.config)
            .finish()
    }
}

#[cfg(feature = "async-client")]
impl ArchitectureReporter {
    pub fn new(
        client: crate::XRadarClient,
        config: ArchitectureReporterConfig,
    ) -> Result<Self, ArchitectureConfigError> {
        config.validate()?;
        Ok(Self { client, config })
    }

    /// Build the client and reporter from the standard environment variables.
    /// `W_RADAR_CODE` configures the tracking code through [`ClientConfig`];
    /// architecture-specific variables are documented on
    /// [`ArchitectureReporterConfig::from_env`].
    pub fn from_env() -> Result<Self, ArchitectureConfigError> {
        let client = crate::XRadarClient::from_env()
            .ok_or_else(|| ArchitectureConfigError::missing_environment("W_RADAR_CODE"))?;
        Self::new(client, ArchitectureReporterConfig::from_env()?)
    }

    pub fn config(&self) -> &ArchitectureReporterConfig {
        &self.config
    }

    /// Report one observation and return the exact accepted snapshot metadata.
    pub async fn report(
        &self,
        observation: ArchitectureObservation,
    ) -> Result<ArchitectureSnapshot, ArchitectureReportError> {
        self.client
            .report_architecture_observation(&self.config, observation)
            .await
    }

    /// Report immediately, then at the configured interval until the returned
    /// task is aborted. Failures are intentionally swallowed so telemetry never
    /// terminates the host application; use
    /// [`Self::spawn_heartbeat_with_handler`] when failures must be observed.
    pub fn spawn_heartbeat<F>(self, observe: F) -> tokio::task::JoinHandle<()>
    where
        F: Fn() -> ArchitectureObservation + Send + Sync + 'static,
    {
        self.spawn_heartbeat_with_handler(observe, |_| {})
    }

    /// Heartbeat variant that delivers each send result to `on_result`.
    pub fn spawn_heartbeat_with_handler<F, H>(
        self,
        observe: F,
        on_result: H,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn() -> ArchitectureObservation + Send + Sync + 'static,
        H: Fn(Result<ArchitectureSnapshot, ArchitectureReportError>) + Send + Sync + 'static,
    {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(self.config.report_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                on_result(self.report(observe()).await);
            }
        })
    }
}

#[cfg(feature = "async-client")]
impl crate::XRadarClient {
    /// Bind stable architecture identity and cadence to this client.
    pub fn architecture_reporter(
        &self,
        config: ArchitectureReporterConfig,
    ) -> Result<ArchitectureReporter, ArchitectureConfigError> {
        ArchitectureReporter::new(self.clone(), config)
    }

    /// Build and report a fresh snapshot from one dynamic observation.
    pub async fn report_architecture_observation(
        &self,
        config: &ArchitectureReporterConfig,
        observation: ArchitectureObservation,
    ) -> Result<ArchitectureSnapshot, ArchitectureReportError> {
        validate_architecture_api_key(&config.api_key)?;
        let snapshot = config.snapshot(observation)?;
        self.report_architecture_snapshot(&snapshot, &config.api_key)
            .await?;
        Ok(snapshot)
    }

    /// Validate and POST a v1 architecture snapshot to Radar's `/collect` endpoint.
    pub async fn report_architecture_snapshot(
        &self,
        snapshot: &ArchitectureSnapshot,
        api_key: &str,
    ) -> Result<(), ArchitectureReportError> {
        let api_key = validate_architecture_api_key(api_key)?;
        let payload = build_architecture_collect_payload(&self.config, snapshot)?;
        let response = self
            .http
            .post(format!("{}/collect", self.config.endpoint))
            .bearer_auth(api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|error| ArchitectureReportError::Transport(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response
                .text()
                .await
                .unwrap_or_else(|_| "<unreadable body>".to_string());
            return Err(ArchitectureReportError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }
}

#[cfg(feature = "blocking")]
impl crate::BlockingXRadarClient {
    /// Blocking one-shot reporter using the same stable reporter configuration.
    pub fn report_architecture_observation(
        &self,
        config: &ArchitectureReporterConfig,
        observation: ArchitectureObservation,
    ) -> Result<ArchitectureSnapshot, ArchitectureReportError> {
        validate_architecture_api_key(&config.api_key)?;
        let snapshot = config.snapshot(observation)?;
        self.report_architecture_snapshot(&snapshot, &config.api_key)?;
        Ok(snapshot)
    }

    /// Blocking twin of `XRadarClient::report_architecture_snapshot`.
    pub fn report_architecture_snapshot(
        &self,
        snapshot: &ArchitectureSnapshot,
        api_key: &str,
    ) -> Result<(), ArchitectureReportError> {
        let api_key = validate_architecture_api_key(api_key)?;
        let payload = build_architecture_collect_payload(&self.config, snapshot)?;
        let response = self
            .http
            .post(format!("{}/collect", self.config.endpoint))
            .bearer_auth(api_key)
            .json(&payload)
            .send()
            .map_err(|error| ArchitectureReportError::Transport(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response
                .text()
                .unwrap_or_else(|_| "<unreadable body>".to_string());
            return Err(ArchitectureReportError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod reporter_config_tests {
    use super::*;

    #[test]
    fn environment_config_uses_explicit_identity_and_cadence() {
        let values = HashMap::from([
            (ARCHITECTURE_PROJECT_ID_ENV, "orders-project"),
            (ARCHITECTURE_API_KEY_ENV, "architecture-secret"),
            (ARCHITECTURE_INSTANCE_ID_ENV, "orders-api-7"),
            ("HOSTNAME", "ignored-hostname"),
            (ARCHITECTURE_INTERVAL_ENV, "7"),
            (ARCHITECTURE_TTL_ENV, "21"),
        ]);

        let config = architecture_config_from_lookup(|name| {
            values.get(name).map(|value| (*value).to_string())
        })
        .unwrap();

        assert_eq!(config.project_id(), "orders-project");
        assert_eq!(config.configured_instance_id(), Some("orders-api-7"));
        assert_eq!(config.interval(), Duration::from_secs(7));
        assert_eq!(config.ttl(), 21);
    }

    #[test]
    fn environment_config_falls_back_to_hostname_and_reports_safe_errors() {
        let values = HashMap::from([
            (ARCHITECTURE_PROJECT_ID_ENV, "orders-project"),
            (ARCHITECTURE_API_KEY_ENV, "architecture-secret"),
            ("HOSTNAME", "orders-api-host"),
        ]);
        let config = architecture_config_from_lookup(|name| {
            values.get(name).map(|value| (*value).to_string())
        })
        .unwrap();
        assert_eq!(config.configured_instance_id(), Some("orders-api-host"));
        assert_eq!(config.interval(), DEFAULT_ARCHITECTURE_REPORT_INTERVAL);
        assert_eq!(config.ttl(), DEFAULT_ARCHITECTURE_TTL_SECONDS);

        let error = architecture_config_from_lookup(|name| {
            (name == ARCHITECTURE_PROJECT_ID_ENV).then(|| "orders-project".to_string())
        })
        .unwrap_err();
        assert!(error.to_string().contains(ARCHITECTURE_API_KEY_ENV));
        assert!(!error.to_string().contains("architecture-secret"));
    }
}
