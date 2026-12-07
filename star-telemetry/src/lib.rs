use std::sync::Arc;

use axum::{
    extract::{MatchedPath, State},
    http::{HeaderName, HeaderValue, Request},
    middleware::Next,
    response::Response,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use xradar::{ClientConfig, Span, XRadarClient};

const QUEUE_CAPACITY: usize = 512;
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

fn first_env(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    })
}

pub fn radar_enabled() -> bool {
    !first_env(&["W_RADAR_ENABLED", "RADAR_ENABLED"]).is_some_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "false" | "0" | "off" | "no"
        )
    })
}

pub fn radar_origin(value: &str) -> Option<String> {
    let uri: axum::http::Uri = value.trim().parse().ok()?;
    let authority = uri.authority()?;
    if !(uri.scheme_str() == Some("https")
        || (uri.scheme_str() == Some("http")
            && matches!(uri.host(), Some("localhost" | "127.0.0.1" | "[::1]"))))
        || authority.as_str().contains('@')
        || uri.query().is_some()
        || uri.path() != "/"
        || value.contains('#')
    {
        return None;
    }
    Some(format!("{}://{authority}", uri.scheme_str()?))
}

pub fn deployment_config(default_service: &str) -> Option<ClientConfig> {
    if !radar_enabled() {
        return None;
    }
    let endpoint = first_env(&["W_RADAR_ENDPOINT", "W_RADAR_URL", "W_RADAR_ORIGIN"])?;
    let mut config = ClientConfig::from_env()?.endpoint(radar_origin(&endpoint)?);
    if first_env(&["SERVICE_NAME"]).is_none() {
        config.service_name = default_service.to_owned();
    }
    if config.release.is_none() {
        config.release = Some(SERVICE_VERSION.to_owned());
    }
    Some(config)
}

#[derive(Clone)]
pub struct Telemetry {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    tx: mpsc::Sender<Event>,
    service: String,
    environment: String,
}

enum Event {
    Span {
        span: Span,
        status: &'static str,
        data: Value,
    },
    Error {
        message: &'static str,
        kind: &'static str,
        context: Value,
    },
}

pub struct Operation {
    telemetry: Telemetry,
    span: Option<Span>,
    data: Value,
}

impl Telemetry {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn from_env(default_service: &'static str) -> Self {
        match deployment_config(default_service) {
            Some(config) => Self::with_config(config),
            None => {
                if radar_enabled() {
                    tracing::warn!(
                        "Radar telemetry degraded: configure this region's tracking code and ingest origin"
                    );
                } else {
                    tracing::info!(
                        "Radar telemetry explicitly disabled by deployment configuration"
                    );
                }
                Self::disabled()
            }
        }
    }

    fn with_config(mut config: ClientConfig) -> Self {
        let service = config.service_name.clone();
        let environment = safe_environment(config.environment.as_deref());
        config.environment = Some(environment.clone());
        let (tx, mut rx) = mpsc::channel(QUEUE_CAPACITY);
        let client = XRadarClient::new(config);
        let worker_client = client.clone();
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                match event {
                    Event::Span { span, status, data } => {
                        worker_client.record_span(&span, status, data).await
                    }
                    Event::Error {
                        message,
                        kind,
                        context,
                    } => {
                        worker_client
                            .capture_error(message, kind, true, "error", context)
                            .await;
                    }
                }
            }
        });
        Self {
            inner: Some(Arc::new(Inner {
                tx,
                service,
                environment,
            })),
        }
    }

    pub fn init_tracing(service: &str) {
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let target = service.replace('-', "_");
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| format!("{target}=info,tower_http=info").into());
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_filter(filter))
            .init();
    }

    pub fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Record a non-blocking transport link quality snapshot (RTT, P99, Jitter,
    /// loss, datagram drops) to Radar telemetry when enabled.
    pub fn record_link_snapshot(
        &self,
        transport: &str,
        rtt_ms: Option<f32>,
        rtt_p99_ms: Option<f32>,
        jitter_ms: Option<f32>,
        loss_ppm: u32,
        datagram_drops: u64,
    ) {
        if self.inner.is_none() {
            return;
        }
        let op = self.operation("tunnel.link_quality", None);
        op.finish(
            "ok",
            json!({
                "tunnel.transport": transport,
                "tunnel.rtt_ms": rtt_ms,
                "tunnel.rtt_p99_ms": rtt_p99_ms,
                "tunnel.jitter_ms": jitter_ms,
                "tunnel.loss_ppm": loss_ppm,
                "tunnel.datagram_drops": datagram_drops,
            }),
        );
    }

    pub fn operation(&self, name: &'static str, parent: Option<&str>) -> Operation {
        let span = self.inner.as_ref().map(|_| {
            let parent = parent.and_then(xradar::parse_traceparent);
            Span::server_root(name, parent)
        });
        Operation {
            telemetry: self.clone(),
            span,
            data: self.base_data(),
        }
    }

    fn base_data(&self) -> Value {
        match &self.inner {
            Some(inner) => json!({
                "service.name": inner.service.as_str(),
                "service.version": SERVICE_VERSION,
                "deployment.environment": inner.environment.as_str(),
            }),
            None => Value::Null,
        }
    }

    fn submit(&self, event: Event) {
        if let Some(inner) = &self.inner
            && inner.tx.try_send(event).is_err()
        {
            tracing::warn!("Radar telemetry queue full; dropping telemetry event");
        }
    }
}

impl Operation {
    pub fn traceparent(&self) -> Option<String> {
        self.span.as_ref().map(Span::traceparent)
    }

    pub fn finish(mut self, status: &'static str, attributes: Value) {
        if let Some(span) = self.span.take() {
            merge(&mut self.data, attributes);
            if matches!(status, "error" | "timeout") {
                let mut context =
                    json!({"operation": span.span_name, "traceparent": span.traceparent()});
                for key in [
                    "service.version",
                    "http.method",
                    "http.route",
                    "http.status_code",
                    "error.type",
                ] {
                    if let Some(value) = self.data.get(key) {
                        context[key] = value.clone();
                    }
                }
                self.telemetry.submit(Event::Error {
                    message: "Star operation failed",
                    kind: "operation_error",
                    context,
                });
            }
            self.telemetry.submit(Event::Span {
                span,
                status,
                data: std::mem::take(&mut self.data),
            });
        }
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        if let Some(span) = self.span.take() {
            let mut data = self.data.clone();
            merge(&mut data, json!({"outcome": "cancelled"}));
            self.telemetry.submit(Event::Span {
                span,
                status: "cancelled",
                data,
            });
        }
    }
}

pub async fn track_request(
    State(telemetry): State<Telemetry>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let method = safe_method(request.method().as_str());
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str())
        .filter(|route| safe_route_template(route))
        .map(str::to_owned)
        .unwrap_or_else(|| route_label(&method, request.uri().path()).to_string());
    let parent = request
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok());
    let operation = telemetry.operation("http.server", parent);
    let child_traceparent = operation.traceparent();
    let response_traceparent = child_traceparent.clone();
    request
        .extensions_mut()
        .insert(Traceparent(child_traceparent));
    let response = next.run(request).await;
    let status_code = response.status().as_u16();
    let status = if status_code >= 500 {
        "error"
    } else if status_code >= 400 {
        "rejected"
    } else {
        "ok"
    };
    let mut attributes = json!({
        "http.method": method,
        "http.route": route,
        "http.status_code": status_code,
    });
    if let Some(cause) = response.extensions().get::<ProxyErrorKind>() {
        attributes["error.type"] = json!(cause.0);
    }
    operation.finish(status, attributes);
    let mut response = response;
    if let Some(traceparent) = response_traceparent
        && let Ok(value) = HeaderValue::from_str(&traceparent)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static("traceparent"), value);
    }
    response
}

#[derive(Clone, Copy)]
pub struct ProxyErrorKind(pub &'static str);

#[derive(Clone, Debug)]
pub struct Traceparent(pub Option<String>);

pub fn route_label(method: &str, path: &str) -> &'static str {
    match (method, path) {
        (_, "/v1/health") => "/v1/health",
        (_, "/v1/regions") => "/v1/regions",
        (_, "/ws") => "/ws",
        (_, "/openapi.json") => "/openapi.json",
        (_, "/") => "/",
        (_, p) if !p.starts_with("/v1/") && !p.starts_with("/api/") => "/route",
        (_, p) if p.starts_with("/v1/") => "/v1/{route}",
        (_, p) if p.starts_with("/api/") => "/api/{route}",
        _ => "/proxy",
    }
}

fn safe_route_template(route: &str) -> bool {
    !route.is_empty()
        && route.starts_with('/')
        && route
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_-:{}.*".contains(&byte))
}

fn safe_method(method: &str) -> String {
    match method {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => method.to_string(),
        _ => "OTHER".to_string(),
    }
}

fn safe_environment(value: Option<&str>) -> String {
    match value {
        Some(value @ ("production" | "staging" | "development" | "test" | "local")) => {
            value.to_string()
        }
        _ => "unknown".to_string(),
    }
}

fn merge(target: &mut Value, extra: Value) {
    if let (Some(target), Some(extra)) = (target.as_object_mut(), extra.as_object()) {
        target.extend(extra.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        routing::any,
    };
    use std::sync::Mutex;
    use tower::ServiceExt;

    #[test]
    fn route_labels_never_include_path_segments_or_queries() {
        assert_eq!(route_label("GET", "/v1/health?token=secret"), "/v1/{route}");
        assert_eq!(route_label("GET", "/v1/tunnels/secret-id"), "/v1/{route}");
        assert_eq!(
            route_label("GET", "/private.example/path?token=secret"),
            "/route"
        );
        assert_eq!(route_label("GET", "/v1/health"), "/v1/health");
        assert!(safe_route_template("/v1/tunnels/{id}"));
        assert!(!safe_route_template("/private.example/path?token=secret"));
        assert!(!safe_route_template("/v1/path?token=secret"));
    }

    #[tokio::test]
    async fn request_telemetry_uses_fixed_route_and_propagates_traceparent() {
        let events = Arc::new(Mutex::new(Vec::<Value>::new()));
        let collect_span = events.clone();
        let collect_error = events.clone();
        let collector = Router::new()
            .route(
                "/collect",
                axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                    let events = collect_span.clone();
                    async move {
                        events.lock().unwrap().push(body);
                        StatusCode::ACCEPTED
                    }
                }),
            )
            .route(
                "/errors/capture",
                axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                    let events = collect_error.clone();
                    async move {
                        events.lock().unwrap().push(body);
                        StatusCode::ACCEPTED
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let collector_task =
            tokio::spawn(async move { axum::serve(listener, collector).await.unwrap() });
        let config = ClientConfig::new("fixture-code")
            .endpoint(format!("http://{address}"))
            .service_name("star-control")
            .release("fixture-release")
            .environment("test");
        let telemetry = Telemetry::with_config(config);
        let app = Router::new()
            .route(
                "/v1/tunnels/{id}",
                any(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .fallback(any(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .layer(axum::middleware::from_fn_with_state(
                telemetry.clone(),
                track_request,
            ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/private.example/tunnel-path?token=secret-value")
                    .header(
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let child = response
            .headers()
            .get("traceparent")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(child.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert_ne!(
            child,
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );

        let app = Router::new()
            .route(
                "/v1/tunnels/{id}",
                any(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .fallback(any(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .layer(axum::middleware::from_fn_with_state(
                telemetry,
                track_request,
            ));
        let _ = app
            .oneshot(
                Request::builder()
                    .uri("/v1/tunnels/private-tunnel-id?access_token=secret-value")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        for _ in 0..40 {
            if events.lock().unwrap().len() >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        collector_task.abort();
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 4);
        for payload in events.iter() {
            if let Some(span) = payload.pointer("/events/0/data") {
                assert_eq!(span["release"], "fixture-release");
                assert_eq!(span["service.version"], SERVICE_VERSION);
            } else {
                assert_eq!(payload["release"], "fixture-release");
                assert_eq!(payload["context"]["service.version"], SERVICE_VERSION);
            }
        }
        let collected = serde_json::to_string(&*events).unwrap();
        assert!(collected.contains("http.route"));
        assert!(collected.contains("/route"));
        assert!(!collected.contains("private.example"));
        assert!(!collected.contains("tunnel-path"));
        assert!(!collected.contains("secret-value"));
        assert!(!collected.contains("private-tunnel-id"));
        assert!(collected.contains("/v1/tunnels/{id}"));
    }
}
