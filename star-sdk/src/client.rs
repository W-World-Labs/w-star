use std::sync::Arc;
use std::time::Duration;

use star_proto::ControlMessage;
use star_proto::message::{ClientMetadata, TunnelProtocol};
use star_tunnel::Multiplexer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::SdkError;
use crate::transport::SdkWsTransport;
use crate::types::{TunnelHandle, TunnelInfo, TunnelOptions};

const SETUP_STAGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Star SDK client for programmatic tunnel creation.
///
/// # Example
/// ```no_run
/// use star_sdk::{StarClient, TunnelOptions};
/// use star_proto::message::TunnelProtocol;
///
/// # async fn example() {
/// let client = StarClient::new("wss://http.vg/ws", "my-token");
/// let tunnel = client.create_tunnel(TunnelOptions {
///     local_port: 8000,
///     protocol: TunnelProtocol::Tcp,
///     region: None,
///     requested_subdomain: None,
/// }).await.unwrap();
///
/// println!("Public URL: {}", tunnel.public_url());
/// # }
/// ```
pub struct StarClient {
    server_url: String,
    token: String,
}

impl StarClient {
    pub fn new(server_url: &str, token: &str) -> Self {
        Self {
            server_url: server_url.to_string(),
            token: token.to_string(),
        }
    }

    /// Create a tunnel that forwards traffic from the public URL to a local port.
    /// Connection and registration each have a five-second deadline. Failed or
    /// cancelled setup closes its transport; successful handles remain explicit-close.
    pub async fn create_tunnel(&self, opts: TunnelOptions) -> Result<TunnelHandle, SdkError> {
        if opts.local_port == 0 {
            return Err(SdkError::TunnelCreationFailed(
                "local target port must be nonzero".to_string(),
            ));
        }
        let connecting = async {
            let mux = if self.server_url.starts_with("kcp://") {
                let transport =
                    star_tunnel::transport::kcp::KcpTransport::connect_url(&self.server_url)
                        .await
                        .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            } else if self.server_url.starts_with("quic://") {
                let transport =
                    star_tunnel::transport::quic::QuicTransport::connect_url(&self.server_url)
                        .await
                        .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            } else if let Some(tcp_addr) = self.server_url.strip_prefix("tcp://") {
                let transport = star_tunnel::transport::tcp::TcpTransport::connect(tcp_addr)
                    .await
                    .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            } else {
                let transport = SdkWsTransport::connect(&self.server_url)
                    .await
                    .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            };
            Ok::<_, SdkError>(mux)
        };
        let mux = tokio::time::timeout(SETUP_STAGE_TIMEOUT, connecting)
            .await
            .map_err(|_| {
                SdkError::ConnectionFailed("transport connection timed out after 5 seconds".into())
            })??;

        // Dropping the setup future also drops this sender. A bounded setup
        // cannot leave its independent multiplexer loop running after cancellation.
        let (setup_done, setup_status) = tokio::sync::oneshot::channel::<()>();
        let cleanup_mux = mux.clone();
        tokio::spawn(async move {
            if setup_status.await.is_err() {
                cleanup_mux.shutdown().await;
            }
        });

        // Register
        let register = ControlMessage::Register {
            token: self.token.clone(),
            metadata: Some(ClientMetadata {
                hostname: std::env::var("HOSTNAME").ok(),
                os: Some(std::env::consts::OS.to_string()),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                models: vec![],
                gpu_info: None,
                region_preference: opts.region.clone(),
            }),
            protocol: Some(opts.protocol),
            requested_subdomain: opts.requested_subdomain.clone(),
        };

        // Sending registration and waiting for Assigned share one deadline.
        let registration = async {
            mux.send_control(register).await?;
            mux.recv_control().await
        };
        let response = tokio::time::timeout(SETUP_STAGE_TIMEOUT, registration)
            .await
            .map_err(|_| {
                SdkError::TunnelCreationFailed("registration timed out after 5 seconds".into())
            })??;
        let (tunnel_id, public_url) = match response {
            ControlMessage::Assigned {
                tunnel_id,
                public_url,
                ..
            } => (tunnel_id, public_url),
            ControlMessage::Error { code, message } => {
                return Err(SdkError::ServerError { code, message });
            }
            _ => {
                return Err(SdkError::TunnelCreationFailed(
                    "unexpected response".to_string(),
                ));
            }
        };

        // Spawn heartbeat task
        let mux_hb = mux.clone();
        let heartbeat_task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let msg = ControlMessage::Heartbeat {
                    metrics: None,
                    client_ts_ms: Some(star_tunnel::metrics::now_millis()),
                    link_stats: Some(mux_hb.metrics().snapshot().to_proto()),
                };
                if mux_hb.send_control(msg).await.is_err() {
                    break;
                }
            }
        });

        // Spawn accept task (forwards incoming streams to local port)
        let mux_accept = mux.clone();
        let local_port = opts.local_port;
        let local_protocol = opts.protocol;
        let accept_task = tokio::spawn(async move {
            while let Ok(stream) = mux_accept.accept_stream().await {
                tokio::spawn(async move {
                    match local_protocol {
                        TunnelProtocol::Udp => {
                            let local_addr = format!("127.0.0.1:{local_port}")
                                .parse()
                                .expect("valid local UDP address");
                            let _ = star_tunnel::datagram::bridge_udp_stream_to_local(
                                stream, local_addr,
                            )
                            .await;
                        }
                        TunnelProtocol::Tcp | TunnelProtocol::Http => {
                            bridge_to_local(stream, local_port).await;
                        }
                    }
                });
            }
        });

        let _ = setup_done.send(());
        Ok(TunnelHandle {
            tunnel_id,
            public_url,
            mux,
            _heartbeat_task: heartbeat_task,
            _accept_task: accept_task,
        })
    }

    /// List active tunnels (requires server-side API support).
    pub async fn list_tunnels(&self) -> Result<Vec<TunnelInfo>, SdkError> {
        // This would query the server's REST API
        Ok(vec![])
    }
}

async fn bridge_to_local(stream: star_tunnel::MuxStream, local_port: u16) {
    let tcp = match tokio::net::TcpStream::connect(format!("127.0.0.1:{}", local_port)).await {
        Ok(t) => t,
        Err(_) => {
            let _ = stream.shutdown().await;
            return;
        }
    };

    let (mut reader, writer) = stream.split();
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);

    let t1 = tokio::spawn(async move {
        let mut buf = [0u8; 32768];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if tcp_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });

    let t2 = tokio::spawn(async move {
        let mut buf = [0u8; 32768];
        loop {
            let n = match tcp_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if writer.write(&buf[..n]).await.is_err() {
                break;
            }
        }
    });

    let _ = tokio::join!(t1, t2);
}
