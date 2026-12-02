//! Dual OpenAPI discovery routes (`openapi` feature).
//!
//! Fleet convention (Radar / Gitea / automation): every public service exposes
//! the **same** OpenAPI 3.x document at both `/openapi.json` and
//! `/api/openapi.json`. Fifteen+ products re-register the pair by hand; this
//! module is the single mount helper. Document *content* stays product-local
//! (`serde_json::Value` built by the consumer or loaded from `include_str!`).
//!
//! ## State-preserving mount
//!
//! Handlers capture the document in an `Arc` — they do **not** call
//! [`Router::with_state`]. That way the returned [`Router`] stays generic over
//! the consumer's app state and can be `.merge()`d *before* `.with_state(app)`.

use std::sync::Arc;

use axum::{routing::get, Json, Router};
use serde_json::Value;

/// Canonical discovery paths — keep in sync with Caddy public-path allowlists.
pub const OPENAPI_PATHS: &[&str] = &["/openapi.json", "/api/openapi.json"];

/// Router mounting both discovery paths with the same document.
///
/// Generic over the consumer's app state `S` so it merges cleanly:
///
/// ```ignore
/// let app = Router::new()
///     .merge(w_web_kit::openapi_routes(my_document()))
///     .route("/api/health", get(health))
///     .with_state(state);
/// ```
pub fn routes<S>(doc: Value) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let doc = Arc::new(doc);
    let doc_a = Arc::clone(&doc);
    let doc_b = Arc::clone(&doc);
    Router::new()
        .route(
            "/openapi.json",
            get(move || {
                let doc = Arc::clone(&doc_a);
                async move { Json((*doc).clone()) }
            }),
        )
        .route(
            "/api/openapi.json",
            get(move || {
                let doc = Arc::clone(&doc_b);
                async move { Json((*doc).clone()) }
            }),
        )
}

/// True when `path` is one of the dual OpenAPI discovery paths (for auth
/// bypass middleware: OpenAPI stays anonymously readable by convention).
pub fn is_openapi_path(path: &str) -> bool {
    OPENAPI_PATHS.contains(&path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request;
    use serde_json::json;
    use tower::ServiceExt;

    #[tokio::test]
    async fn both_paths_return_same_document() {
        let doc = json!({"openapi":"3.1.0","info":{"title":"t","version":"1"}});
        let app = routes::<()>(doc.clone());
        for path in OPENAPI_PATHS {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(*path).body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), 200);
            let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            let got: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(got, doc);
        }
    }

    #[tokio::test]
    async fn merges_with_app_state_router() {
        #[derive(Clone)]
        struct App;
        async fn health() -> &'static str {
            "ok"
        }
        let doc = json!({"openapi":"3.1.0"});
        let app = Router::new()
            .merge(routes::<App>(doc))
            .route("/health", get(health))
            .with_state(App);
        let res = app
            .oneshot(Request::builder().uri("/openapi.json").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    #[test]
    fn path_predicate() {
        assert!(is_openapi_path("/openapi.json"));
        assert!(is_openapi_path("/api/openapi.json"));
        assert!(!is_openapi_path("/health"));
    }
}
