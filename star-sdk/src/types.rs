use star_proto::message::TunnelProtocol;

#[derive(Debug, Clone)]
pub struct TunnelOptions {
    pub local_port: u16,
    pub protocol: TunnelProtocol,
    pub region: Option<String>,
    pub requested_subdomain: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TunnelInfo {
    pub tunnel_id: String,
    pub public_url: String,
    pub protocol: TunnelProtocol,
}

/// A handle to an active tunnel. Dropping it does NOT close the tunnel;
/// call `.close()` explicitly for graceful shutdown.
pub struct TunnelHandle {
    pub(crate) server_url: String,
    pub(crate) tunnel_id: String,
    pub(crate) public_url: String,
    pub(crate) mux: std::sync::Arc<star_tunnel::Multiplexer>,
    pub(crate) _heartbeat_task: tokio::task::JoinHandle<()>,
    pub(crate) _accept_task: tokio::task::JoinHandle<()>,
}

impl TunnelHandle {
    pub fn server_url(&self) -> &str {
        &self.server_url
    }
    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    pub fn tunnel_id(&self) -> &str {
        &self.tunnel_id
    }

    /// Close the tunnel and wait for its local forwarding tasks to stop.
    pub async fn close(self) {
        self.mux.shutdown().await;
        self._heartbeat_task.abort();
        let _ = self._heartbeat_task.await;
        let _ = self._accept_task.await;
    }
}
