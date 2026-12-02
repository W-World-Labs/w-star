//! Standardized `/health` envelope with **product passthrough**.
//!
//! # Design
//!
//! ```text
//! {
//!   "status":   "ok" | "degraded" | "error",   // platform vocabulary
//!   "service":  "w-search",                    // stable service id
//!   "version":  "0.1.2",                       // consumer CARGO_PKG_VERSION
//!   "git_hash": "abc1234",                     // build-baked (or "unknown")
//!   // --- passthrough (product-owned) ---
//!   "providers": [...],
//!   "db": true,
//!   "ok": true                                 // legacy clients, optional
//! }
//! ```
//!
//! | Layer | Keys | Owner |
//! |---|---|---|
//! | **Standard** | [`HEALTH_RESERVED_KEYS`] | platform — fixed semantics |
//! | **Passthrough** | everything else | product — free-form probes |
//!
//! Use [`health_json`] for the standard segment only. Use [`health_json_with`]
//! (or [`health_json_status`]) to attach custom fields. Reserved keys in
//! `extras` are **dropped** so a product cannot accidentally overwrite
//! `status` / `service` / `version` / `git_hash`.
//!
//! CRITICAL: `version` / `git_hash` are supplied BY THE CONSUMER
//! (`env!("CARGO_PKG_VERSION")` + build-baked `GIT_HASH`) so this crate's
//! version never leaks into a product's `/health`.

use axum::{http::StatusCode, response::IntoResponse, Json};
use serde_json::{json, Map, Value};

/// Platform-owned keys. Product passthrough must not set these; if present in
/// `extras` they are ignored by [`merge_passthrough`].
pub const HEALTH_RESERVED_KEYS: &[&str] = &["status", "service", "version", "git_hash"];

/// Fleet-wide health status vocabulary (wire string is lowercase).
///
/// Keep this short and stable — load balancers and Radar only need coarse
/// buckets. Detailed reasons go in passthrough fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthStatus {
    /// Serving traffic normally.
    #[default]
    Ok,
    /// Up but impaired (partial provider failure, elevated lag, …).
    /// HTTP still 200 by default so probes that only check status code pass.
    Degraded,
    /// Not ready / failing critical dependency. Default HTTP mapping is 503.
    Error,
}

impl HealthStatus {
    /// Wire value for the `status` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Error => "error",
        }
    }

    /// Suggested HTTP status for this health level.
    ///
    /// - `Ok` / `Degraded` → 200 (body carries the truth)
    /// - `Error` → 503
    ///
    /// Products may ignore this and always return 200 if they prefer LB-only
    /// body inspection.
    pub const fn http_status(self) -> StatusCode {
        match self {
            Self::Ok | Self::Degraded => StatusCode::OK,
            Self::Error => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// Static identity a consumer passes into health helpers.
///
/// All fields are `&'static str` because they come from compile-time `env!` /
/// baked constants.
#[derive(Clone, Copy, Debug)]
pub struct HealthInfo {
    /// Service id (`"w-search"`, `"legacy consumer"`, …) — stable across deploys.
    pub service: &'static str,
    /// Crate version — pass `env!("CARGO_PKG_VERSION")` from the **consumer**.
    pub version: &'static str,
    /// Build git hash — pass a `build.rs`-baked `GIT_HASH` (or `"unknown"`).
    pub git_hash: &'static str,
}

impl HealthInfo {
    /// `HealthInfo::new("w-search", env!("CARGO_PKG_VERSION"), GIT_HASH)`.
    pub const fn new(service: &'static str, version: &'static str, git_hash: &'static str) -> Self {
        Self {
            service,
            version,
            git_hash,
        }
    }
}

/// Canonical base envelope (standard segment only, `status = "ok"`).
///
/// ```
/// # use w_web_kit::health::{health_json, HealthInfo};
/// const INFO: HealthInfo = HealthInfo::new("demo", "1.0.0", "deadbeef");
/// let v = health_json(&INFO);
/// assert_eq!(v["status"], "ok");
/// assert_eq!(v["service"], "demo");
/// ```
pub fn health_json(info: &HealthInfo) -> Value {
    health_json_status(info, HealthStatus::Ok, Value::Null)
}

/// Standard envelope + product passthrough fields.
///
/// `extras` should be a JSON **object**. Non-objects are ignored. Keys listed
/// in [`HEALTH_RESERVED_KEYS`] are skipped so products cannot clobber the
/// platform segment.
///
/// ```
/// # use w_web_kit::health::{health_json_with, HealthInfo};
/// # use serde_json::json;
/// const INFO: HealthInfo = HealthInfo::new("demo", "1.0.0", "deadbeef");
/// let v = health_json_with(&INFO, json!({
///     "providers": ["brave"],
///     "db": true,
///     "status": "error",   // IGNORED — reserved
/// }));
/// assert_eq!(v["status"], "ok");          // still platform "ok"
/// assert_eq!(v["providers"][0], "brave"); // passthrough kept
/// assert_eq!(v["db"], true);
/// ```
pub fn health_json_with(info: &HealthInfo, extras: Value) -> Value {
    health_json_status(info, HealthStatus::Ok, extras)
}

/// Full control: platform status + identity + passthrough.
///
/// Prefer this when a dependency is down:
///
/// ```
/// # use w_web_kit::health::{health_json_status, HealthInfo, HealthStatus};
/// # use serde_json::json;
/// const INFO: HealthInfo = HealthInfo::new("demo", "1.0.0", "deadbeef");
/// let v = health_json_status(&INFO, HealthStatus::Degraded, json!({
///     "providers_up": 1,
///     "providers_total": 2,
/// }));
/// assert_eq!(v["status"], "degraded");
/// assert_eq!(v["providers_up"], 1);
/// ```
pub fn health_json_status(info: &HealthInfo, status: HealthStatus, extras: Value) -> Value {
    let mut body = json!({
        "status": status.as_str(),
        "service": info.service,
        "version": info.version,
        "git_hash": info.git_hash,
    });
    merge_passthrough(&mut body, extras);
    body
}

/// Merge product fields into the envelope without overwriting reserved keys.
///
/// Exposed for advanced handlers that already hold a `Value` and want the same
/// protection rules as [`health_json_with`].
pub fn merge_passthrough(envelope: &mut Value, extras: Value) {
    let Some(extra_map) = extras.as_object() else {
        return;
    };
    let Some(base) = envelope.as_object_mut() else {
        return;
    };
    for (key, value) in extra_map {
        if is_reserved_key(key) {
            continue;
        }
        base.insert(key.clone(), value.clone());
    }
}

/// `true` if `key` is platform-owned ([`HEALTH_RESERVED_KEYS`]).
pub fn is_reserved_key(key: &str) -> bool {
    HEALTH_RESERVED_KEYS.contains(&key)
}

/// Drop-in axum handler: standard segment only, HTTP 200.
///
/// ```ignore
/// const INFO: HealthInfo = HealthInfo::new("w-search", env!("CARGO_PKG_VERSION"), GIT_HASH);
/// router.route("/health", get(|| async { w_web_kit::health::handler(&INFO) }));
/// ```
pub fn handler(info: &HealthInfo) -> impl IntoResponse {
    Json(health_json(info))
}

/// Axum response with optional passthrough and status-derived HTTP code.
///
/// Returns `(StatusCode, Json<Value>)` so degraded stays 200 while error is 503
/// unless the product maps status differently.
pub fn response(info: &HealthInfo, status: HealthStatus, extras: Value) -> impl IntoResponse {
    (
        status.http_status(),
        Json(health_json_status(info, status, extras)),
    )
}

/// Collect passthrough fields from an iterator of `(key, value)` pairs.
///
/// Reserved keys are filtered out. Handy when building extras from several
/// probes without constructing a full `json!({...})` object first.
pub fn passthrough_from_iter<I, K>(iter: I) -> Value
where
    I: IntoIterator<Item = (K, Value)>,
    K: Into<String>,
{
    let mut map = Map::new();
    for (k, v) in iter {
        let key = k.into();
        if is_reserved_key(&key) {
            continue;
        }
        map.insert(key, v);
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::response::IntoResponse;

    const INFO: HealthInfo = HealthInfo::new("w-test", "9.9.9", "deadbeef");

    #[test]
    fn base_envelope_has_canonical_keys() {
        let v = health_json(&INFO);
        assert_eq!(v["status"], json!("ok"));
        assert_eq!(v["service"], json!("w-test"));
        assert_eq!(v["version"], json!("9.9.9"));
        assert_eq!(v["git_hash"], json!("deadbeef"));
        assert_eq!(v.as_object().unwrap().len(), 4);
    }

    #[test]
    fn passthrough_merges_product_fields() {
        let v = health_json_with(
            &INFO,
            json!({
                "db": true,
                "uptime_seconds": 42,
                "providers": ["a", "b"],
            }),
        );
        assert_eq!(v["db"], json!(true));
        assert_eq!(v["uptime_seconds"], json!(42));
        assert_eq!(v["providers"], json!(["a", "b"]));
        // base survives
        assert_eq!(v["status"], json!("ok"));
        assert_eq!(v["service"], json!("w-test"));
    }

    #[test]
    fn passthrough_cannot_overwrite_reserved_keys() {
        let v = health_json_with(
            &INFO,
            json!({
                "status": "error",
                "service": "evil",
                "version": "0.0.0",
                "git_hash": "0000000",
                "custom": 1,
            }),
        );
        assert_eq!(v["status"], json!("ok"));
        assert_eq!(v["service"], json!("w-test"));
        assert_eq!(v["version"], json!("9.9.9"));
        assert_eq!(v["git_hash"], json!("deadbeef"));
        assert_eq!(v["custom"], json!(1));
    }

    #[test]
    fn degraded_and_error_status_strings() {
        let d = health_json_status(&INFO, HealthStatus::Degraded, json!({"n": 1}));
        assert_eq!(d["status"], json!("degraded"));
        assert_eq!(d["n"], json!(1));

        let e = health_json_status(&INFO, HealthStatus::Error, Value::Null);
        assert_eq!(e["status"], json!("error"));
        assert_eq!(e.as_object().unwrap().len(), 4);
    }

    #[test]
    fn http_status_mapping() {
        assert_eq!(HealthStatus::Ok.http_status(), StatusCode::OK);
        assert_eq!(HealthStatus::Degraded.http_status(), StatusCode::OK);
        assert_eq!(
            HealthStatus::Error.http_status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn non_object_extras_are_ignored() {
        let v = health_json_with(&INFO, json!([1, 2, 3]));
        assert_eq!(v.as_object().unwrap().len(), 4);
        let v = health_json_with(&INFO, json!("nope"));
        assert_eq!(v.as_object().unwrap().len(), 4);
    }

    #[test]
    fn passthrough_from_iter_filters_reserved() {
        let extras = passthrough_from_iter([
            ("db", json!(true)),
            ("status", json!("error")),
            ("lag_ms", json!(12)),
        ]);
        let v = health_json_with(&INFO, extras);
        assert_eq!(v["db"], json!(true));
        assert_eq!(v["lag_ms"], json!(12));
        assert_eq!(v["status"], json!("ok"));
    }

    #[tokio::test]
    async fn handler_serializes_the_envelope() {
        let resp = handler(&INFO).into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["service"], json!("w-test"));
        assert_eq!(v["status"], json!("ok"));
    }

    #[tokio::test]
    async fn response_uses_503_for_error() {
        let resp = response(&INFO, HealthStatus::Error, json!({"reason": "db"})).into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["status"], json!("error"));
        assert_eq!(v["reason"], json!("db"));
    }
}
