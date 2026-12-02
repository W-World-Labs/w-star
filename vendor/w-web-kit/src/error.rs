//! JSON error type (`error` feature).
//!
//! The faithful superset of the FOUR error idioms the survey found across 8
//! consumers:
//!
//! * thiserror enum + `IntoResponse` (legacy consumer `AppError`, w-search `AppError`,
//!   w-transfer `AppError`, legacy consumer `ApiError`),
//! * hand-rolled `struct {status, message[, hint]}` + ctors (legacy consumer `ApiError`,
//!   legacy consumer `ApiError`, omnitranslate `UsagePolicyError`),
//! * tuple type alias `(StatusCode, Json<Value>)` + free `api_err` fn
//!   (legacy consumer / OneMan-erp).
//!
//! and the THREE envelope shapes they emit:
//!
//! * `{"error": msg}` — the majority (6 of 8),
//! * `{"error": msg, "hint": hint}` — legacy consumer (optional second key),
//! * `{"success": false, "error": msg}` — w-transfer (load-bearing for its JS
//!   client; must be reproducible byte-for-byte, never silently normalized).
//!
//! [`WebError`] reproduces ALL THREE without depending on any consumer's DB / zip
//! / anyhow crate: those `From` impls live behind their own sub-features
//! (`error-sqlx`, `error-anyhow`, `error-serde`, `error-io`), and a consumer with
//! domain variants keeps a thin LOCAL `thiserror` enum that does
//! `impl From<LocalErr> for WebError`.

use axum::{
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Map, Value};

/// The envelope wrapper style.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Envelope {
    /// `{"error": msg, ..extra}` — the fleet default (6 of 8 consumers).
    #[default]
    Plain,
    /// `{"success": false, "error": msg, ..extra}` — w-transfer's branded shape.
    SuccessFalse,
}

/// The reconciled web error. Carries everything the union of consumers needs:
/// an HTTP status, a human message, an optional machine `code`, an optional
/// `hint` (legacy consumer), arbitrary extra envelope keys (w-transfer's `login_url`),
/// optional response headers (w-transfer's `x-anytransfer-login-url`), the
/// envelope style, and a `log` flag (w-transfer/legacy consumer log-then-hide on 500).
#[derive(Debug)]
pub struct WebError {
    /// HTTP status code for the response.
    pub status: StatusCode,
    /// Stable machine-readable code, emitted as `"code"` when present
    /// (w-transfer's `"authentication_required"`, etc.). `&'static str` because
    /// codes are compile-time constants, not formatted strings.
    pub code: Option<&'static str>,
    /// Human-readable message, emitted as `"error"`.
    pub message: String,
    /// Optional remediation hint, emitted as `"hint"` (legacy consumer only).
    pub hint: Option<String>,
    /// Extra top-level envelope keys beyond error/hint/code (w-transfer's
    /// `login_url`). Inserted verbatim.
    pub extra: Map<String, Value>,
    /// Extra response headers (w-transfer's branded login-url header).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Envelope style (Plain vs SuccessFalse).
    pub envelope: Envelope,
    /// When true, log via `tracing::error!` on `into_response`. The CALLER is
    /// responsible for substituting a generic public `message` first if it wants
    /// to hide internals (w-transfer/legacy consumer pattern). Default off so the
    /// leak-or-not policy stays the caller's choice (no double-logging).
    pub log: bool,
}

impl WebError {
    /// Construct from an explicit status + message. Plain envelope, no extras.
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code: None,
            message: message.into(),
            hint: None,
            extra: Map::new(),
            headers: Vec::new(),
            envelope: Envelope::Plain,
            log: false,
        }
    }

    // --- status-named ctors covering the UNION of all consumers' codes -------

    /// 400 — legacy consumer `InvalidArgument` / w-transfer `BadRequest` / legacy consumer `bad_request`.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    /// 401 — legacy consumer / w-transfer / legacy consumer.
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }
    /// 403 — legacy consumer `Forbidden` / legacy consumer / w-transfer.
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }
    /// 404 — every consumer.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }
    /// 409 — legacy consumer `AlreadyExists`.
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }
    /// 410 — w-transfer `Expired`/`LimitReached`/`Revoked`.
    pub fn gone(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::GONE, msg)
    }
    /// 422 — legacy consumer / w-search `UnprocessableEntity`.
    pub fn unprocessable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, msg)
    }
    /// 429 — legacy consumer `QueueFull`.
    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, msg)
    }
    /// 503 — legacy consumer `service_unavailable`.
    pub fn service_unavailable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, msg)
    }
    /// 507 — w-transfer `StorageQuotaExhausted`.
    pub fn insufficient_storage(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INSUFFICIENT_STORAGE, msg)
    }
    /// 500 — every consumer.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }

    // --- chainable builders --------------------------------------------------

    /// Set the optional `"hint"` key (legacy consumer).
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
    /// Set the optional `"code"` key (w-transfer's `"authentication_required"`).
    pub fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }
    /// Also emit the human text as top-level `"message"` (same string as `"error"`).
    ///
    /// Hospital-class clients read `message` rather than `error`. The fleet
    /// default remains `"error"`; this adds the alias without removing it:
    /// `{"error":"…","message":"…","code":?}`.
    ///
    /// ```
    /// # use w_web_kit::WebError;
    /// let e = WebError::not_found("resource not found")
    ///     .with_code("not_found")
    ///     .with_message_alias();
    /// assert_eq!(e.message, "resource not found");
    /// assert_eq!(e.extra.get("message").and_then(|v| v.as_str()), Some("resource not found"));
    /// ```
    pub fn with_message_alias(mut self) -> Self {
        let msg = self.message.clone();
        self.extra.insert("message".to_string(), json!(msg));
        self
    }
    /// Insert an arbitrary extra top-level envelope key (w-transfer `login_url`).
    pub fn with_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }
    /// Switch to w-transfer's `{"success": false, ...}` envelope.
    pub fn success_envelope(mut self) -> Self {
        self.envelope = Envelope::SuccessFalse;
        self
    }
    /// Attach a response header (w-transfer's `x-anytransfer-login-url`).
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }
    /// Mark this error to be logged via `tracing::error!` on response.
    pub fn logged(mut self) -> Self {
        self.log = true;
        self
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        if self.log {
            tracing_log(self.status, &self.message);
        }
        let mut obj = Map::new();
        if matches!(self.envelope, Envelope::SuccessFalse) {
            obj.insert("success".to_string(), json!(false));
        }
        obj.insert("error".to_string(), json!(self.message));
        if let Some(hint) = self.hint {
            obj.insert("hint".to_string(), json!(hint));
        }
        if let Some(code) = self.code {
            obj.insert("code".to_string(), json!(code));
        }
        for (k, v) in self.extra {
            obj.insert(k, v);
        }
        let mut resp = (self.status, Json(Value::Object(obj))).into_response();
        for (name, value) in self.headers {
            resp.headers_mut().insert(name, value);
        }
        resp
    }
}

// `tracing` is not a hard dep of this crate; route through a thin shim so the
// `log` path is a no-op cost when the consumer hasn't wired tracing. We emit via
// `eprintln!` only as the absolute fallback; consumers that want structured logs
// keep their own `tracing::error!` at the call site and leave `log = false`.
#[inline]
fn tracing_log(status: StatusCode, message: &str) {
    // Deliberately minimal: the canonical pattern (w-transfer/legacy consumer) is for the
    // CALLER to `tracing::error!` with full context then return a generic
    // message. `.logged()` is the escape hatch for call sites that don't.
    eprintln!("[w-web-kit] {status} {message}");
}

/// `Result<T, WebError>` — the reconciled alias (replaces legacy consumer/w-search
/// `AppResult`, legacy consumer `ApiResult`, w-transfer's `Result` shadow).
pub type WebResult<T> = Result<T, WebError>;

// --- optional, feature-gated `From` impls so each consumer keeps its `?`
// ergonomics WITHOUT the shared crate hard-depending on these crates -----------

#[cfg(feature = "error-serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "error-serde")))]
impl From<serde_json::Error> for WebError {
    /// legacy consumer maps JSON errors to 400. The body leaks the parse detail (as legacy consumer
    /// does); a consumer that wants to hide it returns `bad_request("...")`.
    fn from(e: serde_json::Error) -> Self {
        WebError::bad_request(e.to_string())
    }
}

#[cfg(feature = "error-io")]
#[cfg_attr(docsrs, doc(cfg(feature = "error-io")))]
impl From<std::io::Error> for WebError {
    /// legacy consumer maps IO errors to 500.
    fn from(e: std::io::Error) -> Self {
        WebError::internal(e.to_string())
    }
}

#[cfg(feature = "error-sqlx")]
#[cfg_attr(docsrs, doc(cfg(feature = "error-sqlx")))]
impl From<sqlx::Error> for WebError {
    /// legacy consumer/w-transfer pattern: log the full DB detail then HIDE it behind a
    /// generic 500 message (never leak SQL internals to the client). The public
    /// envelope is the generic `"Database error"`; the detail goes to the log.
    fn from(e: sqlx::Error) -> Self {
        tracing_log(StatusCode::INTERNAL_SERVER_ERROR, &format!("Database error: {e}"));
        WebError::internal("Database error")
    }
}

#[cfg(feature = "error-anyhow")]
#[cfg_attr(docsrs, doc(cfg(feature = "error-anyhow")))]
impl From<anyhow::Error> for WebError {
    /// legacy consumer maps anyhow → 400 (BadRequest); legacy consumer maps it → 500. We pick
    /// the SAFER 500 default (don't surface arbitrary anyhow chains as 400);
    /// legacy consumer keeps its 400 mapping in a local `From<anyhow::Error>` if it
    /// wants the old behavior. Logged, generic public message.
    fn from(e: anyhow::Error) -> Self {
        tracing_log(StatusCode::INTERNAL_SERVER_ERROR, &format!("Internal error: {e}"));
        WebError::internal("Internal server error")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::header;

    async fn body_json(err: WebError) -> (StatusCode, Value) {
        let resp = err.into_response();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        (status, v)
    }

    #[tokio::test]
    async fn plain_envelope_is_error_key_only() {
        let (status, v) = body_json(WebError::not_found("missing")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(v, json!({ "error": "missing" }));
    }

    #[tokio::test]
    async fn status_mapping_covers_the_union() {
        assert_eq!(WebError::bad_request("x").status, StatusCode::BAD_REQUEST);
        assert_eq!(WebError::unauthorized("x").status, StatusCode::UNAUTHORIZED);
        assert_eq!(WebError::forbidden("x").status, StatusCode::FORBIDDEN);
        assert_eq!(WebError::not_found("x").status, StatusCode::NOT_FOUND);
        assert_eq!(WebError::conflict("x").status, StatusCode::CONFLICT);
        assert_eq!(WebError::gone("x").status, StatusCode::GONE);
        assert_eq!(WebError::unprocessable("x").status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(WebError::too_many_requests("x").status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(WebError::service_unavailable("x").status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(WebError::insufficient_storage("x").status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(WebError::internal("x").status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn automl_hint_envelope() {
        let (status, v) = body_json(
            WebError::bad_request("bad input").with_hint("try a smaller file"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(v, json!({ "error": "bad input", "hint": "try a smaller file" }));
    }

    #[tokio::test]
    async fn code_key_is_emitted() {
        let (_status, v) = body_json(
            WebError::unauthorized("Sign in with W-ID").with_code("authentication_required"),
        )
        .await;
        assert_eq!(v["code"], json!("authentication_required"));
        assert_eq!(v["error"], json!("Sign in with W-ID"));
    }

    #[tokio::test]
    async fn message_alias_emits_both_error_and_message() {
        let (status, v) = body_json(
            WebError::not_found("resource not found")
                .with_code("not_found")
                .with_message_alias(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            v,
            json!({
                "error": "resource not found",
                "message": "resource not found",
                "code": "not_found",
            })
        );
    }

    #[tokio::test]
    async fn wtransfer_success_false_envelope_with_header_and_login_url() {
        let err = WebError::unauthorized("Sign in with W-ID to use AnyTransfer")
            .with_code("authentication_required")
            .with_field("login_url", json!("/auth/sso/login"))
            .with_header(
                HeaderName::from_static("x-anytransfer-login-url"),
                HeaderValue::from_static("/auth/sso/login"),
            )
            .success_envelope();
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("x-anytransfer-login-url").unwrap().to_str().unwrap(),
            "/auth/sso/login"
        );
        let ct = resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct.contains("application/json"), "got {ct}");
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v,
            json!({
                "success": false,
                "error": "Sign in with W-ID to use AnyTransfer",
                "code": "authentication_required",
                "login_url": "/auth/sso/login"
            })
        );
    }

    #[test]
    fn web_result_alias_compiles() {
        fn handler() -> WebResult<&'static str> {
            Err(WebError::conflict("already exists"))
        }
        assert!(handler().is_err());
    }

    #[cfg(feature = "error-serde")]
    #[test]
    fn from_serde_json_error_maps_to_400() {
        let bad: Result<Value, _> = serde_json::from_str("{not json");
        let err: WebError = bad.unwrap_err().into();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[cfg(feature = "error-io")]
    #[test]
    fn from_io_error_maps_to_500() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "nope");
        let err: WebError = io.into();
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    // A consumer with domain variants keeps a thin LOCAL enum + From<LocalErr>.
    #[derive(Debug, thiserror::Error)]
    enum DomainErr {
        #[error("entity not found: {0}")]
        NotFound(String),
        #[error("conflict: {0}")]
        Conflict(String),
    }
    impl From<DomainErr> for WebError {
        // The canonical pattern: map the variant to a status ctor and carry the
        // thiserror `Display` as the public message (so the `#[error("...")]`
        // string is what the client sees). A consumer that wants the raw inner
        // value instead just passes `s` rather than `e.to_string()`.
        fn from(e: DomainErr) -> Self {
            let msg = e.to_string();
            match e {
                DomainErr::NotFound(_) => WebError::not_found(msg),
                DomainErr::Conflict(_) => WebError::conflict(msg),
            }
        }
    }

    #[tokio::test]
    async fn local_domain_enum_converts_via_from() {
        let err: WebError = DomainErr::NotFound("doc-42".into()).into();
        let (status, v) = body_json(err).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(v, json!({ "error": "entity not found: doc-42" }));

        // Exercise the other arm too (and prove the 409 mapping survives).
        let err: WebError = DomainErr::Conflict("dup-key".into()).into();
        let (status, v) = body_json(err).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(v, json!({ "error": "conflict: dup-key" }));
    }
}
