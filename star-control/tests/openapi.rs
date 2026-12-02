use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[tokio::test]
async fn openapi_lists_auth_and_tunnel_paths() {
    let app = star_control::test_support::control_router_for_tests().await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(doc["paths"]["/v1/auth/login"].is_object());
    assert!(doc["paths"]["/v1/auth/callback"].is_object());
    assert!(doc["paths"]["/v1/tunnels"]["get"].is_object());
    assert!(doc["paths"]["/v1/tunnels"]["post"].is_object());
    assert!(doc["paths"]["/v1/tunnels/temp"]["post"].is_object());
    assert!(doc["paths"]["/v1/tunnels/claim"]["post"].is_object());
    assert!(doc["paths"]["/v1/agents"]["get"].is_object());
    assert!(doc["paths"]["/v1/agents/enroll"]["post"].is_object());
    assert!(doc["paths"]["/v1/reports"]["post"].is_object());
    assert!(doc["paths"]["/v1/admin/moderation"]["get"].is_object());
    assert!(doc["paths"]["/v1/admin/moderation/tunnels/{id}/{action}"]["post"].is_object());
    assert!(doc["paths"]["/v1/admin/moderation/screenshots/{id}"]["get"].is_object());
    assert!(doc["paths"]["/v1/control/tunnels/verify"]["post"].is_object());
    assert!(doc["paths"]["/v1/regions"]["get"].is_object());
    assert_eq!(
        doc["info"]["x-trace-context"]["request-header"],
        "traceparent"
    );
    assert_eq!(
        doc["info"]["x-trace-context"]["response-header"],
        "traceparent"
    );
    // No CF-worker framing / legacy nodes path.
    let s = doc.to_string();
    assert!(
        !s.contains("/v1/control/nodes"),
        "legacy nodes path removed"
    );
    assert!(
        !s.to_lowercase().contains("cloudflare") && !s.to_lowercase().contains("worker"),
        "no CF-worker assumptions in OpenAPI"
    );
}
