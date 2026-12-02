//! Approach A audit emitter (observe-only).
//!
//! The agent observes each fully-buffered HTTP proxy exchange and emits a
//! best-effort [`AuditRecord`] to the control plane. This path NEVER blocks the
//! byte path and NEVER captures bodies:
//!
//! - [`StarAuditLogger`] holds a non-blocking `mpsc::Sender<AuditRecord>`; the
//!   hot path calls [`StarAuditLogger::try_send`] and drops the record if the
//!   channel is full (no backpressure on the proxy).
//! - [`spawn_drain`] runs a background task that batches records (flush every
//!   ~2s or every 50 records) and POSTs them to
//!   `{control}/v1/control/audit` with the agent enrollment token as a bearer.
//!   On any error the batch is dropped — never panic, never block.
//!
//! Privacy is enforced at the emitter: paths are truncated to 256 bytes and
//! sensitive query-param VALUES are redacted via [`truncate_path`] /
//! [`redact_query`] BEFORE the record leaves the process.

use serde::Serialize;
use std::time::Duration;
use tokio::sync::mpsc;

/// Max number of buffered records before the channel applies backpressure.
/// On a full channel the hot path drops the record (see [`StarAuditLogger::try_send`]).
const CHANNEL_CAPACITY: usize = 4096;
/// Flush the batch once it reaches this many records.
const BATCH_SIZE: usize = 50;
/// Flush the batch at least this often, even if it has not filled.
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
/// Max path length (in bytes) the emitter will send. Per the shared contract.
const MAX_PATH_BYTES: usize = 256;

/// One observed HTTP proxy exchange. Mirrors the shared audit contract event shape.
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    /// Unix seconds when the exchange was observed.
    pub ts: i64,
    /// The tunnel subdomain that served the request.
    pub subdomain: String,
    /// Raw W-ID subject of the tunnel owner (control HMACs this; never stored raw).
    /// `None` for the static-token debug path (unattributed).
    pub wid_sub: Option<String>,
    pub method: String,
    pub host: String,
    /// Already truncated (<=256B) and query-redacted by the emitter.
    pub path: String,
    pub status: u16,
    /// Request body length in bytes.
    pub req_bytes: u64,
    /// Raw response length in bytes (status line + headers + body as received).
    pub resp_bytes: u64,
    pub latency_ms: u64,
    /// Caller IP from `x-forwarded-for`, if present.
    pub caller_ip: Option<String>,
}

/// Wire body for `POST /v1/control/audit`.
#[derive(Debug, Serialize)]
struct AuditBatch<'a> {
    agent_id: &'a str,
    events: &'a [AuditRecord],
}

/// Non-blocking handle the proxy uses to emit audit records.
#[derive(Clone)]
pub struct StarAuditLogger {
    tx: mpsc::Sender<AuditRecord>,
}

impl StarAuditLogger {
    /// Create the logger + the receiver half. Pass the receiver to [`spawn_drain`].
    pub fn channel() -> (Self, mpsc::Receiver<AuditRecord>) {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        (Self { tx }, rx)
    }

    /// Emit a record without ever blocking. If the channel is full (drain task
    /// is behind / control is down), the record is silently dropped — the byte
    /// path must never wait on auditing.
    pub fn try_send(&self, record: AuditRecord) {
        // Ignore both `Full` and `Closed`: observe-only, never blocks/panics.
        let _ = self.tx.try_send(record);
    }
}

/// Background drain: batch records and POST them best-effort to the control plane.
///
/// Flushes when the batch reaches [`BATCH_SIZE`] or every [`FLUSH_INTERVAL`].
/// On HTTP/network error the batch is dropped. Returns when the channel closes.
pub async fn spawn_drain(
    mut rx: mpsc::Receiver<AuditRecord>,
    control_url: String,
    enrollment_token: String,
    agent_id: String,
) {
    let endpoint = format!("{}/v1/control/audit", control_url.trim_end_matches('/'));
    let http = w_http::client();
    let mut batch: Vec<AuditRecord> = Vec::with_capacity(BATCH_SIZE);
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(rec) => {
                        batch.push(rec);
                        if batch.len() >= BATCH_SIZE {
                            flush(&http, &endpoint, &enrollment_token, &agent_id, &mut batch).await;
                        }
                    }
                    None => {
                        // Sender dropped: final best-effort flush, then exit.
                        flush(&http, &endpoint, &enrollment_token, &agent_id, &mut batch).await;
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                flush(&http, &endpoint, &enrollment_token, &agent_id, &mut batch).await;
            }
        }
    }
}

/// POST the current batch (if non-empty) and clear it regardless of outcome.
/// Best-effort: any error drops the batch silently.
async fn flush(
    http: &reqwest::Client,
    endpoint: &str,
    token: &str,
    agent_id: &str,
    batch: &mut Vec<AuditRecord>,
) {
    if batch.is_empty() {
        return;
    }
    let body = AuditBatch {
        agent_id,
        events: batch,
    };
    let _ = http
        .post(endpoint)
        .bearer_auth(token)
        .json(&body)
        .send()
        .await;
    // Drop the batch whether or not the POST succeeded — never accumulate
    // unbounded memory while control is unreachable.
    batch.clear();
}

/// Truncate a path to at most [`MAX_PATH_BYTES`] bytes, respecting UTF-8 char
/// boundaries (never splits a multi-byte char).
pub fn truncate_path(path: &str) -> String {
    if path.len() <= MAX_PATH_BYTES {
        return path.to_string();
    }
    let mut end = MAX_PATH_BYTES;
    // Walk back to the nearest char boundary so we don't slice a UTF-8 char.
    while end > 0 && !path.is_char_boundary(end) {
        end -= 1;
    }
    path[..end].to_string()
}

/// Redact the VALUES of sensitive query params, leaving everything else intact.
///
/// Splits the input into a path and a query string at the first `?`. For each
/// `key=value` pair in the query, if the key (case-insensitive) contains any of
/// `token|key|password|secret|auth|session`, the value becomes `<redacted>`.
/// Pairs without `=` and the path portion are passed through untouched.
pub fn redact_query(path_and_query: &str) -> String {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => return path_and_query.to_string(),
    };

    let redacted: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _v)) if is_sensitive_key(k) => format!("{}=<redacted>", k),
            _ => pair.to_string(),
        })
        .collect();

    format!("{}?{}", path, redacted.join("&"))
}

/// True if `key` (case-insensitively) contains a sensitive substring.
fn is_sensitive_key(key: &str) -> bool {
    const SENSITIVE: [&str; 6] = ["token", "key", "password", "secret", "auth", "session"];
    let lk = key.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| lk.contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_path_passes_short_paths_through() {
        assert_eq!(truncate_path("/a/b/c"), "/a/b/c");
        assert_eq!(truncate_path(""), "");
    }

    #[test]
    fn truncate_path_caps_at_256_bytes() {
        let long = "/".to_string() + &"a".repeat(500);
        let out = truncate_path(&long);
        assert_eq!(out.len(), MAX_PATH_BYTES);
        assert!(long.starts_with(&out));
    }

    #[test]
    fn truncate_path_respects_char_boundaries() {
        // 255 ASCII bytes + a 3-byte char would land the 256-byte cut mid-char.
        let s = "x".repeat(255) + "€"; // '€' is 3 bytes
        assert!(s.len() > MAX_PATH_BYTES);
        let out = truncate_path(&s);
        // Must be valid UTF-8 (String guarantees it) and <= 256 bytes.
        assert!(out.len() <= MAX_PATH_BYTES);
        // The euro sign would have been split, so it must be dropped entirely.
        assert!(!out.contains('€'));
        assert_eq!(out.len(), 255);
    }

    #[test]
    fn redact_query_no_query_is_unchanged() {
        assert_eq!(redact_query("/path/only"), "/path/only");
    }

    #[test]
    fn redact_query_redacts_token_value() {
        assert_eq!(
            redact_query("/cb?token=abc123&page=2"),
            "/cb?token=<redacted>&page=2"
        );
    }

    #[test]
    fn redact_query_redacts_all_sensitive_keys() {
        let input = "/x?token=a&key=b&password=c&secret=d&auth=e&session=f&keep=g";
        let out = redact_query(input);
        assert_eq!(
            out,
            "/x?token=<redacted>&key=<redacted>&password=<redacted>&secret=<redacted>&auth=<redacted>&session=<redacted>&keep=g"
        );
    }

    #[test]
    fn redact_query_is_case_insensitive_and_substring() {
        // "api_key" contains "key"; "X-Auth-Token" contains "auth"/"token".
        assert_eq!(
            redact_query("/x?Api_Key=zzz&Normal=ok"),
            "/x?Api_Key=<redacted>&Normal=ok"
        );
        assert_eq!(
            redact_query("/x?access_token=zzz"),
            "/x?access_token=<redacted>"
        );
    }

    #[test]
    fn redact_query_leaves_non_sensitive_values() {
        assert_eq!(
            redact_query("/search?q=hello&page=3&sort=asc"),
            "/search?q=hello&page=3&sort=asc"
        );
    }

    #[test]
    fn redact_query_handles_flag_pairs_without_equals() {
        // A bare flag with no value and a non-sensitive key are passed through.
        assert_eq!(redact_query("/x?flag&page=1"), "/x?flag&page=1");
    }

    #[tokio::test]
    async fn try_send_never_blocks_when_full() {
        let (logger, _rx) = StarAuditLogger::channel();
        // Flood far beyond capacity; must not block/panic — excess is dropped.
        for i in 0..(CHANNEL_CAPACITY + 100) {
            logger.try_send(AuditRecord {
                ts: 0,
                subdomain: "s".into(),
                wid_sub: None,
                method: "GET".into(),
                host: "h".into(),
                path: format!("/{}", i),
                status: 200,
                req_bytes: 0,
                resp_bytes: 0,
                latency_ms: 0,
                caller_ip: None,
            });
        }
    }
}
