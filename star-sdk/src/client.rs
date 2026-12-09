use std::sync::Arc;
use std::time::Duration;

use star_proto::ControlMessage;
use star_proto::message::{ClientMetadata, TunnelProtocol};
use star_tunnel::Multiplexer;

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
    control_url: Option<String>,
}

impl StarClient {
    pub fn new(server_url: &str, token: &str) -> Self {
        Self {
            server_url: server_url.to_string(),
            token: token.to_string(),
            control_url: None,
        }
    }

    /// Resolve the current owner before every creation. Applications can close
    /// a failed handle and call `create_after_failure` with its `server_url()` and `tunnel_id()`.
    pub fn from_control(control_url: &str, token: &str) -> Self {
        Self {
            server_url: String::new(),
            token: token.to_owned(),
            control_url: Some(control_url.trim_end_matches('/').to_owned()),
        }
    }

    /// Create a tunnel that forwards traffic from the public URL to a local port.
    /// Connection and registration each have a five-second deadline. Failed or
    /// cancelled setup closes its transport; successful handles remain explicit-close.
    pub async fn create_tunnel(&self, opts: TunnelOptions) -> Result<TunnelHandle, SdkError> {
        self.create_after_failure(opts, None, None).await
    }

    /// One bounded attempt. Retry retryable errors with backoff; never replay
    /// application requests or writes. Pass the failed handle's endpoint only
    /// after detecting a failure, not when opening an additional healthy session.
    pub async fn create_after_failure(
        &self,
        mut opts: TunnelOptions,
        failed_ws_url: Option<&str>,
        failed_session_id: Option<&str>,
    ) -> Result<TunnelHandle, SdkError> {
        let mut server_url = self.server_url.clone();
        if let Some(base) = &self.control_url {
            star_tunnel::install_rustls_crypto_provider();
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(SETUP_STAGE_TIMEOUT)
                .build()
                .map_err(|_| SdkError::ConnectionFailed("cannot create control client".into()))?;
            let mut response = http
                .post(format!("{base}/v1/connect"))
                .json(&serde_json::json!({"auth_token":self.token,"failed_ws_url":failed_ws_url,"failed_session_id":failed_session_id}))
                .send()
                .await
                .map_err(|_| SdkError::ConnectionFailed("control unavailable".into()))?;
            if !response.status().is_success() {
                return Err(
                    if response.status().is_server_error()
                        || matches!(response.status().as_u16(), 409 | 429)
                    {
                        SdkError::ServerError {
                            code: 4004,
                            message: "ownership temporarily unavailable".into(),
                        }
                    } else {
                        SdkError::AuthFailed("control denied tunnel access".into())
                    },
                );
            }
            #[derive(serde::Deserialize)]
            struct Connect {
                ws_url: String,
                subdomain: String,
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| SdkError::ConnectionFailed("control read failure".into()))?
            {
                if bytes.len() + chunk.len() > 65536 {
                    return Err(SdkError::ConnectionFailed(
                        "control response exceeds 64 KiB".into(),
                    ));
                }
                bytes.extend_from_slice(&chunk);
            }
            let resolved: Connect = serde_json::from_slice(&bytes)
                .map_err(|_| SdkError::ConnectionFailed("invalid control response".into()))?;
            server_url = resolved.ws_url;
            opts.requested_subdomain = Some(resolved.subdomain);
        }
        self.create_at(&server_url, opts).await
    }

    async fn create_at(
        &self,
        server_url: &str,
        opts: TunnelOptions,
    ) -> Result<TunnelHandle, SdkError> {
        if opts.local_port == 0 {
            return Err(SdkError::TunnelCreationFailed(
                "local target port must be nonzero".to_string(),
            ));
        }
        let connecting = async {
            let mux = if server_url.starts_with("kcp://") {
                let transport = star_tunnel::transport::kcp::KcpTransport::connect_url(server_url)
                    .await
                    .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            } else if server_url.starts_with("quic://") {
                let transport =
                    star_tunnel::transport::quic::QuicTransport::connect_url(server_url)
                        .await
                        .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            } else if let Some(tcp_addr) = server_url.strip_prefix("tcp://") {
                let transport = star_tunnel::transport::tcp::TcpTransport::connect(tcp_addr)
                    .await
                    .map_err(SdkError::Tunnel)?;
                Arc::new(Multiplexer::client(transport))
            } else {
                let transport = SdkWsTransport::connect(server_url)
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
            mux.negotiate_flow_control().await?;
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
            mux_hb
                .run_heartbeat_probe_loop(Duration::from_secs(5), 3)
                .await;
            mux_hb.shutdown().await;
        });

        // Spawn accept task (forwards incoming streams to local port)
        let mux_accept = mux.clone();
        let local_port = opts.local_port;
        let local_protocol = opts.protocol;
        let accept_task = tokio::spawn(async move {
            let mut streams = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    stream = mux_accept.accept_stream() => match stream {
                        Ok(stream) => stream,
                        Err(_) => break,
                    },
                    result = streams.join_next(), if !streams.is_empty() => {
                        if let Some(Err(error)) = result {
                            tracing::warn!(%error, "local stream task failed");
                        }
                        continue;
                    }
                };
                let mux = mux_accept.clone();
                streams.spawn(async move {
                    let stream_id = stream.stream_id();
                    let local_addr = ([127, 0, 0, 1], local_port).into();
                    let result = match local_protocol {
                        TunnelProtocol::Udp => {
                            star_tunnel::datagram::bridge_udp_stream_to_local(stream, local_addr)
                                .await
                        }
                        TunnelProtocol::Tcp | TunnelProtocol::Http => {
                            stream.bridge_to_tcp(local_addr).await
                        }
                    };
                    if let Err(error) = result {
                        let _ = mux.reset_stream(stream_id).await;
                        tracing::debug!(%error, local_port, "local stream bridge stopped");
                    }
                });
            }
            streams.shutdown().await;
        });

        let _ = setup_done.send(());
        Ok(TunnelHandle {
            server_url: server_url.to_owned(),
            tunnel_id,
            public_url,
            mux,
            _heartbeat_task: heartbeat_task,
            _accept_task: accept_task,
        })
    }

    /// Listing requires a control-plane URL and W-ID user authentication, which
    /// this agent client does not hold. Returns `SdkError::UnsupportedOperation`.
    pub async fn list_tunnels(&self) -> Result<Vec<TunnelInfo>, SdkError> {
        Err(SdkError::UnsupportedOperation(
            "list tunnels through GET /v1/tunnels on the control plane with W-ID user authentication"
                .into(),
        ))
    }
}
