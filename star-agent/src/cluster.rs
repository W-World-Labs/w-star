use std::sync::Arc;
use std::time::Duration;

use crate::registry::AgentRegistry;

/// Background task that periodically expires stale tunnels.
pub async fn run_expiry_loop(
    registry: Arc<AgentRegistry>,
    heartbeat_timeout_secs: u64,
    telemetry: star_telemetry::Telemetry,
) {
    let interval = Duration::from_secs(heartbeat_timeout_secs / 3).max(Duration::from_secs(10));

    loop {
        tokio::time::sleep(interval).await;
        let operation = telemetry.operation("agent.tunnel_expiry", None);
        let expired = registry.expire_stale(heartbeat_timeout_secs);
        if !expired.is_empty() {
            tracing::info!("Expired {} stale tunnel(s)", expired.len());
        }
        operation.finish("ok", serde_json::json!({"expired_count": expired.len()}));
        for mux in expired {
            mux.shutdown().await;
        }
    }
}
