//! Request-id middleware (`request-id` feature).
//!
//! Ported verbatim from the survey's canonical implementation, w-maas's
//! `observability/middleware.rs` (`REQUEST_ID_HEADER` / `RequestId` /
//! `resolve_or_generate_request_id`): take an inbound `x-request-id` if present,
//! non-empty and trimmed, else mint a fresh UUID v4; stamp it into the request
//! headers + extensions (so handlers can read [`RequestId`]) and onto the
//! response headers.
//!
//! This is an axum 0.8 `from_fn` middleware (axum-coupled — the 0.7 holdouts
//! bump to adopt). w-radar's `req_<uuid.simple()>`-prefixed id lives in its JSON
//! error body, not a header; that cosmetic prefix stays in w-radar's error
//! envelope and is independent of this middleware.

use axum::{
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue},
    middleware::Next,
    response::Response,
};

/// The canonical request-id header name.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// The resolved request id, inserted into request extensions so a handler can
/// `Extension(RequestId(id))` it.
#[derive(Clone, Debug)]
pub struct RequestId(pub String);

/// Take the inbound `x-request-id` (trimmed, non-empty) or mint a fresh UUID v4.
pub fn resolve_or_generate_request_id(headers: &HeaderMap) -> String {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
}

/// The axum middleware. Wire with
/// `.layer(axum::middleware::from_fn(w_web_kit::request_id_middleware))`.
///
/// It resolves-or-generates the id, stamps it into the inbound request headers +
/// extensions (so downstream handlers and other layers see a consistent id) and
/// onto the outbound response headers.
pub async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let id = resolve_or_generate_request_id(request.headers());

    if let Ok(value) = HeaderValue::from_str(&id) {
        request
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), value);
    }
    request.extensions_mut().insert(RequestId(id.clone()));

    let mut response = next.run(request).await;

    if let Ok(value) = HeaderValue::from_str(&id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest, routing::get, Router};
    use tower::ServiceExt; // for `oneshot`

    #[test]
    fn generates_when_absent() {
        let headers = HeaderMap::new();
        let id = resolve_or_generate_request_id(&headers);
        // a UUID v4 string is 36 chars
        assert_eq!(id.len(), 36, "expected a fresh uuid, got {id:?}");
    }

    #[test]
    fn reuses_inbound_id() {
        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_static("abc-123"));
        assert_eq!(resolve_or_generate_request_id(&headers), "abc-123");
    }

    #[test]
    fn ignores_blank_inbound_id() {
        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_static("   "));
        let id = resolve_or_generate_request_id(&headers);
        assert_ne!(id.trim(), "");
        assert_eq!(id.len(), 36, "blank inbound id should be replaced by a uuid");
    }

    async fn echo_request_id(ext: axum::extract::Extension<RequestId>) -> String {
        ext.0 .0.clone()
    }

    #[tokio::test]
    async fn middleware_stamps_response_header_and_extension() {
        let app = Router::new()
            .route("/", get(echo_request_id))
            .layer(axum::middleware::from_fn(request_id_middleware));

        // No inbound id → middleware generates one; the handler echoes the
        // extension value, and the response carries the same header.
        let resp = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let header_id = resp
            .headers()
            .get(REQUEST_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body_id = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(header_id, body_id, "header id must match the extension the handler saw");
        assert_eq!(header_id.len(), 36);
    }

    #[tokio::test]
    async fn middleware_preserves_inbound_id() {
        let app = Router::new()
            .route("/", get(echo_request_id))
            .layer(axum::middleware::from_fn(request_id_middleware));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/")
                    .header(REQUEST_ID_HEADER, "client-supplied-id")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.headers().get(REQUEST_ID_HEADER).unwrap().to_str().unwrap(),
            "client-supplied-id"
        );
    }
}
