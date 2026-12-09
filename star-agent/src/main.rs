use std::sync::Arc;

use axum::{
    Router,
    extract::{State, WebSocketUpgrade, ws::WebSocket},
    response::IntoResponse,
    routing::{any, get},
};
use star_proto::ControlMessage;
use star_proto::message::TunnelProtocol;
use star_tunnel::Multiplexer;

mod audit;
mod authority;
#[allow(dead_code)]
mod cluster;
mod config;
mod control_client;
mod dechunker;
mod listener;
mod registry;
#[allow(dead_code)]
mod router;

use config::AgentConfig;
use control_client::{AdvertisedTransports, ControlClient};
use registry::AgentRegistry;

const CONTROL_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub struct AppState {
    pub config: AgentConfig,
    pub registry: Arc<AgentRegistry>,
    /// Subdomain admission authority (local FCFS for Phase 0; control-verify in Phase 1).
    pub authority: Arc<dyn authority::SubdomainAuthority>,
    /// Client for the control-plane /v1 API (register / heartbeat / verify).
    pub control: Option<Arc<ControlClient>>,
    /// Approach-A audit emitter. `None` when no control plane is configured
    /// (nothing to ship audit events to). Always non-blocking on the hot path.
    pub audit: Option<audit::StarAuditLogger>,
    pub telemetry: star_telemetry::Telemetry,
}

/// All post-admission exits (including cancellation and failed binding) fence
/// locally before attempting the same conditional control-plane release.
struct LeaseCleanup {
    control: Arc<ControlClient>,
    registry: Arc<AgentRegistry>,
    mux: Arc<Multiplexer>,
    lease: star_proto::TunnelLease,
}

impl Drop for LeaseCleanup {
    fn drop(&mut self) {
        self.mux.request_shutdown();
        self.registry.remove(&self.lease.session_id);
        let control = self.control.clone();
        let lease = self.lease.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ =
                    tokio::time::timeout(CONTROL_REQUEST_TIMEOUT, control.lease(&lease, "release"))
                        .await;
            });
        }
    }
}

#[tokio::main]
async fn main() {
    // Control/W-Domain HTTPS clients use Reqwest's `rustls-no-provider` mode.
    // Install Star's shared ring provider even when QUIC and KCP are disabled.
    star_tunnel::install_rustls_crypto_provider();

    star_telemetry::Telemetry::init_tracing("star-agent");

    w_self_update::check_update(w_self_update::UpdateConfig {
        repo: "W-World-Labs/w-star",
        gitea_url: "https://api.github.com",
        current_version: env!("CARGO_PKG_VERSION"),
        binary_name: "star-agent-linux-amd64",
        ..Default::default()
    });

    let config = AgentConfig::from_env();
    run_agent(config).await
}

// ─── Agent (data plane) ─────────────────────────────────────────────────────

async fn run_agent(config: AgentConfig) {
    let telemetry = star_telemetry::Telemetry::from_env("star-agent");
    tracing::info!(
        "⭐ Star Agent v{} (agent={}, region={}, domain={})",
        env!("CARGO_PKG_VERSION"),
        config.agent_id,
        config.region,
        config.l2_domain
    );

    let registry = Arc::new(AgentRegistry::new(
        config.l2_domain.clone(),
        config.tcp_port_start,
        config.tcp_port_end,
    ));

    // Build control client if a control URL + enrollment token are configured.
    let control: Option<Arc<ControlClient>> =
        if !config.control_url.is_empty() && !config.enrollment_token.is_empty() {
            Some(Arc::new(ControlClient::new(
                &config.control_url,
                config.enrollment_token.clone(),
            )))
        } else {
            None
        };

    let authority: Arc<dyn authority::SubdomainAuthority> = match (
        &config.authority_url,
        &config.authority_bearer_token,
    ) {
        (Some(url), Some(token)) => {
            tracing::info!("Using W-Domain Open API authority at {}", url);
            Arc::new(authority::WDomainAuthority::new(url.clone(), token.clone()))
        }
        (Some(_), None) | (None, Some(_)) => {
            tracing::warn!(
                "STAR_AUTHORITY_URL and STAR_AUTHORITY_BEARER_TOKEN must both be set; using control-plane admission"
            );
            Arc::new(authority::LocalFcfs)
        }
        (None, None) => Arc::new(authority::LocalFcfs),
    };

    // Approach-A audit emitter (observe-only). Only wire it up when a control
    // plane is configured — otherwise there's nowhere to ship events.
    let audit_logger: Option<audit::StarAuditLogger> =
        if !config.control_url.is_empty() && !config.enrollment_token.is_empty() {
            let (logger, rx) = audit::StarAuditLogger::channel();
            let control_url = config.control_url.clone();
            let token = config.enrollment_token.clone();
            let agent_id = config.agent_id.clone();
            tokio::spawn(async move {
                audit::spawn_drain(rx, control_url, token, agent_id).await;
            });
            Some(logger)
        } else {
            None
        };

    let state = Arc::new(AppState {
        config: config.clone(),
        registry: registry.clone(),
        authority,
        control: control.clone(),
        audit: audit_logger,
        telemetry: telemetry.clone(),
    });

    // Bind QUIC before advertising it. A missing/invalid certificate or a UDP
    // bind failure therefore fails closed to the established WS/TCP carriers.
    let quic_endpoint = start_quic_endpoint(&config);
    let kcp_server = start_kcp_server(&config).await;
    let stun_socket = start_stun_reflector(&config).await;

    // Spawn expiry loop
    let expiry_registry = registry.clone();
    let timeout = config.heartbeat_timeout_secs;
    let expiry_telemetry = telemetry.clone();
    tokio::spawn(async move {
        cluster::run_expiry_loop(expiry_registry, timeout, expiry_telemetry).await;
    });

    // Register + heartbeat with the control plane via /v1 (Task A2).
    if let Some(ctl) = control {
        let ws_url = if config.advertise_ws.trim().is_empty() {
            format!("ws://{}", config.listen)
        } else {
            config.advertise_ws.clone()
        };
        let tcp_url = match (
            config.listen_tcp_transport.as_ref(),
            config.advertise_tcp.as_ref(),
        ) {
            (Some(_), advertised) => advertised.cloned(),
            (None, Some(_)) => {
                tracing::warn!(
                    "STAR_AGENT_ADVERTISE_TCP ignored because STAR_AGENT_TCP_TRANSPORT_LISTEN is disabled"
                );
                None
            }
            (None, None) => None,
        };
        let announcement = AgentAnnouncement {
            agent_id: config.agent_id.clone(),
            region: config.region.clone(),
            l2_domain: config.l2_domain.clone(),
            ws_url,
            tcp_url,
            quic_url: if quic_endpoint.is_some() {
                config.advertise_quic.clone()
            } else {
                if config.advertise_quic.is_some() {
                    tracing::warn!(
                        "STAR_AGENT_ADVERTISE_QUIC ignored because the QUIC listener is unavailable"
                    );
                }
                None
            },
            kcp_url: if kcp_server.is_some() {
                config.advertise_kcp.clone()
            } else {
                if config.advertise_kcp.is_some() {
                    tracing::warn!(
                        "STAR_AGENT_ADVERTISE_KCP ignored because the KCP listener is unavailable"
                    );
                }
                None
            },
            stun_url: if stun_socket.is_some() {
                config.advertise_stun.clone()
            } else {
                None
            },
            isp: config.isp.clone(),
        };
        let heartbeat_secs = config.heartbeat_secs;
        let reg = registry.clone();
        let registration_telemetry = telemetry.clone();

        tokio::spawn(async move {
            register_and_heartbeat(
                ctl,
                announcement,
                heartbeat_secs,
                reg,
                registration_telemetry,
            )
            .await;
        });
    }

    if let Some(tcp_listen) = config.listen_tcp_transport.clone() {
        let tcp_state = state.clone();
        tokio::spawn(async move {
            run_raw_tcp_listener(&tcp_listen, tcp_state).await;
        });
    }

    if let Some(endpoint) = quic_endpoint {
        let quic_state = state.clone();
        tokio::spawn(async move {
            run_quic_listener(endpoint, quic_state).await;
        });
    }

    if let Some(server) = kcp_server {
        let kcp_state = state.clone();
        tokio::spawn(async move {
            run_kcp_listener(server, kcp_state).await;
        });
    }

    if let Some(socket) = stun_socket {
        tokio::spawn(async move {
            if let Err(error) = star_tunnel::p2p::run_reflector(socket).await {
                tracing::error!(%error, "STUN address reflector stopped");
            }
        });
    }

    let app = Router::new()
        .route("/v1/health", get(agent_health_check))
        .route("/v1/probe", get(agent_probe_handler))
        .route("/ws", get(ws_upgrade_handler))
        .fallback(any(router::handle_http_proxy))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            router::route_tunnel_host,
        ))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            telemetry,
            star_telemetry::track_request,
        ));

    let listen_addr = &config.listen;
    tracing::info!("Listening on {}", listen_addr);

    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .expect("Failed to bind listener");
    axum::serve(listener, app).await.expect("Server error");
}

async fn run_raw_tcp_listener(listen_addr: &str, state: Arc<AppState>) {
    let listener = match tokio::net::TcpListener::bind(listen_addr).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(listen_addr, %error, "failed to bind raw TCP transport");
            return;
        }
    };
    tracing::info!(listen_addr, "raw TCP transport listening");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::error!(%error, "raw TCP transport accept failed");
                break;
            }
        };
        if let Err(error) = stream.set_nodelay(true) {
            tracing::warn!(%peer, %error, "failed to set TCP_NODELAY");
        }
        let connection_state = state.clone();
        tokio::spawn(async move {
            let transport = star_tunnel::transport::tcp::TcpTransport::from_stream(stream);
            handle_transport_connection(transport, connection_state).await;
        });
    }
}

fn start_quic_endpoint(config: &AgentConfig) -> Option<quinn::Endpoint> {
    let Some(listen) = config.listen_quic.as_deref() else {
        if config.quic_cert_file.is_some() || config.quic_key_file.is_some() {
            tracing::warn!(
                "QUIC certificate settings ignored because STAR_AGENT_QUIC_LISTEN is disabled"
            );
        }
        return None;
    };
    let (Some(cert_file), Some(key_file)) = (
        config.quic_cert_file.as_deref(),
        config.quic_key_file.as_deref(),
    ) else {
        tracing::error!(
            "STAR_AGENT_QUIC_CERT_FILE and STAR_AGENT_QUIC_KEY_FILE are both required for QUIC"
        );
        return None;
    };

    let (certs, key) = load_tls_identity(cert_file, key_file, "QUIC")?;
    let mut server_config = match quinn::ServerConfig::with_single_cert(certs, key) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "failed to configure QUIC TLS");
            return None;
        }
    };
    server_config.transport_config(Arc::new(
        star_tunnel::transport::quic::star_quic_transport_config(),
    ));
    let listen_addr = match listen.parse() {
        Ok(address) => address,
        Err(error) => {
            tracing::error!(listen, %error, "invalid QUIC listen address");
            return None;
        }
    };
    match quinn::Endpoint::server(server_config, listen_addr) {
        Ok(endpoint) => {
            tracing::info!(listen_addr = %endpoint.local_addr().unwrap_or(listen_addr), "QUIC transport listening");
            Some(endpoint)
        }
        Err(error) => {
            tracing::error!(listen, %error, "failed to bind QUIC transport");
            None
        }
    }
}

fn load_tls_identity(
    cert_file: &str,
    key_file: &str,
    transport: &str,
) -> Option<(
    Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>,
)> {
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

    let certs = match CertificateDer::pem_file_iter(cert_file) {
        Ok(certs) => match certs.collect::<Result<Vec<_>, _>>() {
            Ok(certs) if !certs.is_empty() => certs,
            Ok(_) => {
                tracing::error!(cert_file, transport, "TLS certificate chain is empty");
                return None;
            }
            Err(error) => {
                tracing::error!(cert_file, transport, %error, "failed to parse TLS certificate chain");
                return None;
            }
        },
        Err(error) => {
            tracing::error!(cert_file, transport, %error, "failed to read TLS certificate chain");
            return None;
        }
    };
    let key = match PrivateKeyDer::from_pem_file(key_file) {
        Ok(key) => key,
        Err(error) => {
            tracing::error!(key_file, transport, %error, "failed to read TLS private key");
            return None;
        }
    };
    Some((certs, key))
}

struct KcpServer {
    listener: kcp_tokio::KcpListener,
    tls: Arc<tokio_rustls::rustls::ServerConfig>,
}

async fn start_kcp_server(config: &AgentConfig) -> Option<KcpServer> {
    let Some(listen) = config.listen_kcp.as_deref() else {
        if config.kcp_cert_file.is_some() || config.kcp_key_file.is_some() {
            tracing::warn!(
                "KCP certificate settings ignored because STAR_AGENT_KCP_LISTEN is disabled"
            );
        }
        return None;
    };
    let (Some(cert_file), Some(key_file)) = (
        config.kcp_cert_file.as_deref(),
        config.kcp_key_file.as_deref(),
    ) else {
        tracing::error!(
            "STAR_AGENT_KCP_CERT_FILE and STAR_AGENT_KCP_KEY_FILE are both required for KCP"
        );
        return None;
    };
    let (certs, key) = load_tls_identity(cert_file, key_file, "KCP")?;
    let mut tls = match tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
    {
        Ok(tls) => tls,
        Err(error) => {
            tracing::error!(%error, "failed to configure KCP TLS");
            return None;
        }
    };
    tls.alpn_protocols = vec![b"star-kcp/1".to_vec()];
    let listen_addr = match listen.parse() {
        Ok(address) => address,
        Err(error) => {
            tracing::error!(listen, %error, "invalid KCP listen address");
            return None;
        }
    };
    match kcp_tokio::KcpListener::bind(listen_addr, star_tunnel::transport::kcp::star_kcp_config())
        .await
    {
        Ok(listener) => {
            tracing::info!(listen_addr = %listener.local_addr(), "KCP/TLS transport listening");
            Some(KcpServer {
                listener,
                tls: Arc::new(tls),
            })
        }
        Err(error) => {
            tracing::error!(listen, %error, "failed to bind KCP transport");
            None
        }
    }
}

async fn run_kcp_listener(mut server: KcpServer, state: Arc<AppState>) {
    loop {
        let (stream, peer) = match server.listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::error!(%error, "KCP transport accept failed");
                break;
            }
        };
        let connection_state = state.clone();
        let tls = server.tls.clone();
        tokio::spawn(async move {
            match star_tunnel::transport::kcp::KcpTransport::accept(stream, tls).await {
                Ok(transport) => handle_transport_connection(transport, connection_state).await,
                Err(error) => tracing::warn!(%peer, %error, "KCP TLS handshake failed"),
            }
        });
    }
}

async fn start_stun_reflector(config: &AgentConfig) -> Option<Arc<tokio::net::UdpSocket>> {
    let listen = config.listen_stun.as_deref()?;
    match tokio::net::UdpSocket::bind(listen).await {
        Ok(socket) => {
            tracing::info!(
                listen_addr = %socket.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| listen.to_string()),
                "STUN P2P address reflector listening"
            );
            Some(Arc::new(socket))
        }
        Err(error) => {
            tracing::error!(listen, %error, "failed to bind STUN reflector");
            None
        }
    }
}

async fn run_quic_listener(endpoint: quinn::Endpoint, state: Arc<AppState>) {
    while let Some(incoming) = endpoint.accept().await {
        let connection_state = state.clone();
        tokio::spawn(async move {
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::warn!(%error, "QUIC TLS handshake failed");
                    return;
                }
            };
            let peer = connection.remote_address();
            match star_tunnel::transport::quic::QuicTransport::accept(connection).await {
                Ok(transport) => handle_transport_connection(transport, connection_state).await,
                Err(error) => tracing::warn!(%peer, %error, "QUIC stream accept failed"),
            }
        });
    }
    tracing::error!("QUIC endpoint stopped accepting connections");
}

/// Register with the control plane, retrying until success, then send periodic heartbeats.
struct AgentAnnouncement {
    agent_id: String,
    region: String,
    l2_domain: String,
    ws_url: String,
    tcp_url: Option<String>,
    quic_url: Option<String>,
    kcp_url: Option<String>,
    stun_url: Option<String>,
    isp: Option<String>,
}

async fn register_and_heartbeat(
    ctl: Arc<ControlClient>,
    announcement: AgentAnnouncement,
    heartbeat_secs: u64,
    registry: Arc<AgentRegistry>,
    telemetry: star_telemetry::Telemetry,
) {
    // Keep trying after an outage, but cap each retry burst at two retries.
    loop {
        let mut registered = false;
        for attempt in 0..3 {
            let operation = telemetry.operation("agent.control_register", None);
            let traceparent = operation.traceparent();
            let result = tokio::time::timeout(
                CONTROL_REQUEST_TIMEOUT,
                ctl.register(
                    &announcement.agent_id,
                    &announcement.region,
                    &announcement.l2_domain,
                    AdvertisedTransports {
                        ws_url: &announcement.ws_url,
                        tcp_url: announcement.tcp_url.as_deref(),
                        quic_url: announcement.quic_url.as_deref(),
                        kcp_url: announcement.kcp_url.as_deref(),
                        stun_url: announcement.stun_url.as_deref(),
                        isp: announcement.isp.as_deref(),
                    },
                    traceparent.as_deref(),
                ),
            )
            .await;
            if matches!(result, Ok(true)) {
                tracing::info!("Registered with control plane");
                operation.finish("ok", serde_json::json!({"outcome": "registered"}));
                registered = true;
                break;
            } else if result.is_err() {
                tracing::warn!("Control plane registration timed out");
                operation.finish(
                    "timeout",
                    serde_json::json!({"error_class": "control_timeout"}),
                );
            } else {
                tracing::warn!("Control plane registration failed");
                operation.finish(
                    "error",
                    serde_json::json!({"error_class": "control_request"}),
                );
            }
            if attempt < 2 {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
        if registered {
            break;
        }
        tracing::warn!("Control plane unavailable; retrying registration after cooldown");
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }

    // Periodic heartbeat with active subdomains.
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(heartbeat_secs)).await;
        let operation = telemetry.operation("agent.control_heartbeat", None);
        let traceparent = operation.traceparent();
        let active = registry.active_subdomains();
        let active_tunnel_ids = registry.active_control_tunnel_ids();
        let active_tunnels = registry.tunnel_count() as u32;
        let avg_rtt_p99_ms = registry.average_rtt_p99_ms();
        let mut response = Err("error");
        for attempt in 0..3 {
            response = match tokio::time::timeout(
                CONTROL_REQUEST_TIMEOUT,
                ctl.heartbeat(
                    &announcement.agent_id,
                    &active,
                    &active_tunnel_ids,
                    active_tunnels,
                    avg_rtt_p99_ms,
                    traceparent.as_deref(),
                ),
            )
            .await
            {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(())) => Err("error"),
                Err(_) => Err("timeout"),
            };
            if response.is_ok() || attempt == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        let (revoked, outcome, status) = match response {
            Ok(response) => (
                registry.revoke_control_tunnel_ids(&response.revoked_tunnel_ids),
                "ok",
                "ok",
            ),
            Err(status) => (Vec::new(), status, status),
        };
        for mux in revoked {
            mux.shutdown().await;
        }
        tracing::debug!(
            "Heartbeat sent (agent={}, active_subdomains={})",
            announcement.agent_id,
            active.len()
        );
        operation.finish(
            status,
            serde_json::json!({
                "active_count": active.len(),
                "outcome": outcome,
            }),
        );
    }
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

async fn agent_health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    const INFO: w_web_kit::HealthInfo =
        w_web_kit::HealthInfo::new("star-agent", env!("CARGO_PKG_VERSION"), "unknown");
    axum::Json(w_web_kit::health_json_with(
        &INFO,
        serde_json::json!({
            "mode": "agent",
            "agent_id": state.config.agent_id,
            "region": state.config.region,
            "tunnels": state.registry.tunnel_count(),
        }),
    ))
}

async fn agent_probe_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    axum::Json(serde_json::json!({
        "ok": true,
        "agent_id": state.config.agent_id,
        "region": state.config.region,
        "tunnels": state.registry.tunnel_count(),
        "server_time_ms": star_tunnel::metrics::now_millis(),
    }))
}

async fn ws_upgrade_handler(
    State(state): State<Arc<AppState>>,
    axum::Extension(traceparent): axum::Extension<star_telemetry::Traceparent>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, state, traceparent.0))
}

async fn handle_ws_connection(ws: WebSocket, state: Arc<AppState>, parent: Option<String>) {
    let transport = listener::WsTransport::from_axum_ws(ws);
    handle_transport_connection_with_parent(transport, state, parent).await;
}

async fn handle_transport_connection<T: star_tunnel::Transport>(
    transport: T,
    state: Arc<AppState>,
) {
    handle_transport_connection_with_parent(transport, state, None).await;
}

async fn handle_transport_connection_with_parent<T: star_tunnel::Transport>(
    transport: T,
    state: Arc<AppState>,
    parent: Option<String>,
) {
    let operation = state
        .telemetry
        .operation("tunnel.session", parent.as_deref());
    let traceparent = operation.traceparent();
    let outcome = handle_transport_connection_inner(transport, state, traceparent.as_deref()).await;
    operation.finish(outcome, serde_json::json!({"outcome": outcome}));
}

async fn handle_transport_connection_inner<T: star_tunnel::Transport>(
    transport: T,
    state: Arc<AppState>,
    traceparent: Option<&str>,
) -> &'static str {
    let mux = Arc::new(Multiplexer::server(transport));
    let (session_done, session_status) = tokio::sync::oneshot::channel::<()>();
    let cleanup_mux = mux.clone();
    let cleanup = tokio::spawn(async move {
        // Also runs when the handler is cancelled before normal cleanup.
        let _ = session_status.await;
        cleanup_mux.shutdown().await;
    });
    let outcome = handle_tunnel_session(mux, state, traceparent).await;
    let _ = session_done.send(());
    let _ = cleanup.await;
    outcome
}

/// Give a rejecting peer a bounded chance to read the reason and disconnect.
/// Multiplexer sends enqueue frames; immediate shutdown could discard the error.
async fn reject_tunnel(mux: &Multiplexer, code: u16, message: &str) {
    let rejection = async {
        if mux
            .send_control(ControlMessage::Error {
                code,
                message: message.to_string(),
            })
            .await
            .is_ok()
        {
            while mux.recv_control().await.is_ok() {}
        }
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), rejection).await;
}

async fn handle_tunnel_session(
    mux: Arc<Multiplexer>,
    state: Arc<AppState>,
    traceparent: Option<&str>,
) -> &'static str {
    let registration = async {
        mux.negotiate_flow_control().await?;
        mux.recv_control().await
    };
    let register_msg =
        match tokio::time::timeout(std::time::Duration::from_secs(10), registration).await {
            Ok(Ok(msg)) => msg,
            _ => {
                tracing::warn!("Client failed to register within timeout");
                return "timeout";
            }
        };

    let (token, metadata, protocol, requested_subdomain) = match register_msg {
        ControlMessage::Register {
            token,
            metadata,
            protocol,
            requested_subdomain,
        } => (
            token,
            metadata,
            protocol.unwrap_or(TunnelProtocol::Tcp),
            requested_subdomain,
        ),
        _ => {
            tracing::warn!("Expected Register message, got something else");
            return "rejected";
        }
    };

    let authority_enabled =
        state.config.authority_url.is_some() && state.config.authority_bearer_token.is_some();
    let lease_request_started = std::time::Instant::now();
    let session_id = uuid::Uuid::new_v4().to_string();

    let (approved_subdomain_str, wid_sub, control_tunnel_id, lease) = if authority_enabled {
        let authority_operation = state
            .telemetry
            .operation("agent.subdomain_authorize", traceparent);
        let authority_traceparent = authority_operation.traceparent();
        match tokio::time::timeout(
            CONTROL_REQUEST_TIMEOUT,
            state.authority.authorize(
                &token,
                requested_subdomain.as_deref(),
                protocol,
                authority_traceparent.as_deref(),
            ),
        )
        .await
        {
            Ok(Ok(authorized)) => {
                authority_operation.finish("ok", serde_json::json!({"outcome": "allowed"}));
                (authorized.subdomain, authorized.owner, None, None)
            }
            Ok(Err(authority::AuthorityError::Denied(_))) => {
                authority_operation.finish("rejected", serde_json::json!({"outcome": "denied"}));
                reject_tunnel(&mux, 4003, "tunnel token rejected").await;
                return "rejected";
            }
            Ok(Err(authority::AuthorityError::Unavailable(_))) => {
                authority_operation.finish(
                    "error",
                    serde_json::json!({"error_class": "authority_unavailable"}),
                );
                reject_tunnel(&mux, 4004, "tunnel authority unavailable").await;
                return "error";
            }
            Err(_) => {
                authority_operation.finish(
                    "timeout",
                    serde_json::json!({"error_class": "authority_timeout"}),
                );
                reject_tunnel(&mux, 4004, "tunnel authority unavailable").await;
                return "timeout";
            }
        }
    } else {
        // Admission: verify the client's tunnel token against the control plane.
        // If `allow_static_tokens` is configured (debug mode) and the token is in the
        // list, skip control-verify. Otherwise, call control's /v1/control/tunnels/verify.
        let static_ok = !state.config.allow_static_tokens.is_empty()
            && state.config.allow_static_tokens.contains(&token);

        let verify_resp = if static_ok {
            None
        } else {
            match &state.control {
                Some(ctl) => {
                    let verify_operation = state
                        .telemetry
                        .operation("agent.control_verify", traceparent);
                    let verify_traceparent = verify_operation.traceparent();
                    match tokio::time::timeout(
                        CONTROL_REQUEST_TIMEOUT,
                        ctl.verify(
                            &token,
                            requested_subdomain.as_deref().unwrap_or(""),
                            &session_id,
                            protocol,
                            verify_traceparent.as_deref(),
                        ),
                    )
                    .await
                    {
                        Ok(Ok(response)) => {
                            verify_operation.finish(
                                if response.ok { "ok" } else { "rejected" },
                                serde_json::json!({"outcome": if response.ok { "allowed" } else { "denied" }}),
                            );
                            Some(response)
                        }
                        Ok(Err(())) => {
                            verify_operation.finish(
                                "error",
                                serde_json::json!({"error_class": "control_request"}),
                            );
                            None
                        }
                        Err(_) => {
                            verify_operation.finish(
                                "timeout",
                                serde_json::json!({"error_class": "control_timeout"}),
                            );
                            None
                        }
                    }
                }
                None => None,
            }
        };

        if !static_ok && verify_resp.is_none() {
            reject_tunnel(&mux, 4004, "tunnel control temporarily unavailable").await;
            return "error";
        }

        let approved = match admit(
            verify_resp.as_ref(),
            requested_subdomain.as_deref(),
            static_ok,
        ) {
            Ok(sub) => sub,
            Err(_) => {
                reject_tunnel(&mux, 4003, "tunnel token rejected").await;
                return "rejected";
            }
        };
        let owner = verify_resp.as_ref().and_then(|v| v.wid_sub.clone());
        let control_tunnel_id = verify_resp.as_ref().and_then(|v| v.tunnel_id);
        let lease = verify_resp.as_ref().and_then(|v| v.lease.clone());
        if !static_ok
            && !lease.as_ref().is_some_and(|lease| {
                Some(lease.tunnel_id) == control_tunnel_id
                    && lease.session_id == session_id
                    && lease.node_id == state.config.agent_id
                    && lease.generation > 0
                    && lease.ttl_secs <= 60
            })
        {
            reject_tunnel(&mux, 4004, "lease-capable control required").await;
            return "error";
        }
        (approved, owner, control_tunnel_id, lease)
    };

    let _lease_cleanup = state
        .control
        .as_ref()
        .zip(lease.as_ref())
        .map(|(control, lease)| LeaseCleanup {
            control: control.clone(),
            registry: state.registry.clone(),
            mux: mux.clone(),
            lease: lease.clone(),
        });
    if let Some(lease) = &lease
        && !mux.set_lease_deadline(
            lease_request_started
                + std::time::Duration::from_secs(lease.ttl_secs.saturating_sub(5)),
        )
    {
        return "timeout";
    }

    let approved_subdomain = if approved_subdomain_str.is_empty() {
        None
    } else {
        Some(approved_subdomain_str)
    };

    let release_token = token.clone();
    let release_subdomain = approved_subdomain.clone();
    let info = match state.registry.register_with_control_id(
        mux.clone(),
        token,
        protocol,
        metadata,
        approved_subdomain,
        wid_sub,
        control_tunnel_id,
        lease,
    ) {
        Ok(info) => info,
        Err(error) => {
            tracing::warn!(%error, "tunnel registration failed");
            let code = if matches!(error, registry::RegistryError::StaleLease) {
                4004
            } else {
                5001
            };
            reject_tunnel(&mux, code, "tunnel registration failed").await;
            return "error";
        }
    };

    let outcome = run_registered_tunnel(mux.clone(), state.clone(), &info).await;
    // Fence all existing stream handles before telling control the lease is free.
    mux.request_shutdown();
    state.registry.remove(&info.tunnel_id);
    if authority_enabled && !info.is_superseded() {
        let release_operation = state
            .telemetry
            .operation("agent.subdomain_release", traceparent);
        let release_traceparent = release_operation.traceparent();
        match tokio::time::timeout(
            CONTROL_REQUEST_TIMEOUT,
            state.authority.release(
                &release_token,
                release_subdomain.as_deref(),
                release_traceparent.as_deref(),
            ),
        )
        .await
        {
            Ok(Ok(())) => {
                release_operation.finish("ok", serde_json::json!({"outcome": "released"}))
            }
            Ok(Err(_)) => release_operation.finish(
                "error",
                serde_json::json!({"error_class": "authority_unavailable"}),
            ),
            Err(_) => release_operation.finish(
                "timeout",
                serde_json::json!({"error_class": "authority_timeout"}),
            ),
        }
    }
    outcome
}

/// Bind before advertising the public address and keep all listener work scoped
/// to this session. Dropping the stop sender also cleans up a cancelled session.
async fn run_registered_tunnel(
    mux: Arc<Multiplexer>,
    state: Arc<AppState>,
    info: &registry::TunnelInfo,
) -> &'static str {
    let (listener_stop, stopped) = tokio::sync::oneshot::channel();
    let bound: std::io::Result<_> = async {
        let Some(port) = info.assigned_port else {
            return Ok(None);
        };
        match info.protocol {
            TunnelProtocol::Tcp => {
                let socket = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
                Ok(Some(tokio::spawn(router::serve_tcp_listener(
                    socket,
                    mux.clone(),
                    stopped,
                ))))
            }
            TunnelProtocol::Udp => {
                let socket = Arc::new(tokio::net::UdpSocket::bind(("0.0.0.0", port)).await?);
                Ok(Some(tokio::spawn(router::serve_udp_socket(
                    socket,
                    mux.clone(),
                    stopped,
                ))))
            }
            TunnelProtocol::Http => Ok(None),
        }
    }
    .await;
    let mut listener = match bound {
        Ok(listener) => listener,
        Err(error) => {
            tracing::warn!(%error, port = ?info.assigned_port, "failed to bind public tunnel port");
            reject_tunnel(&mux, 5001, "public tunnel port unavailable").await;
            return "error";
        }
    };

    if let (Some(ctl), Some(lease)) = (&state.control, &info.lease) {
        let started = std::time::Instant::now();
        let ready = tokio::time::timeout(CONTROL_REQUEST_TIMEOUT, ctl.lease(lease, "ready")).await;
        if !matches!(ready, Ok(Ok(ref updated)) if mux.set_lease_deadline(started + std::time::Duration::from_secs(updated.ttl_secs.saturating_sub(5))))
        {
            reject_tunnel(&mux, 4004, "tunnel lease no longer active").await;
            return "rejected";
        }
        if !state.registry.mark_ready(&info.tunnel_id) {
            return "rejected";
        }
    }
    let renewal_period = std::time::Duration::from_secs(15);
    let mut renewal =
        tokio::time::interval_at(tokio::time::Instant::now() + renewal_period, renewal_period);
    renewal.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    tracing::info!("Tunnel registered");
    let outcome = if mux
        .send_control(ControlMessage::Assigned {
            tunnel_id: info.tunnel_id.clone(),
            public_url: info.public_url.clone(),
            expires_at: None,
        })
        .await
        .is_err()
    {
        "closed"
    } else {
        loop {
            let message = tokio::select! {
                message = mux.recv_control() => message,
                _ = renewal.tick(), if info.lease.is_some() => {
                    if let (Some(ctl), Some(lease)) = (&state.control, &info.lease) {
                        let started = std::time::Instant::now();
                        if let Ok(Ok(updated)) = tokio::time::timeout(CONTROL_REQUEST_TIMEOUT, ctl.lease(lease, "renew")).await
                            && !mux.set_lease_deadline(started + std::time::Duration::from_secs(updated.ttl_secs.saturating_sub(5)))
                        {
                            break "expired";
                        }
                    }
                    continue;
                }
                result = async {
                    match listener.as_mut() {
                        Some(task) => task.await,
                        None => std::future::pending().await,
                    }
                } => {
                    listener = None;
                    tracing::warn!(?result, "public port listener stopped");
                    break "error";
                }
            };
            match message {
                Ok(ControlMessage::Heartbeat {
                    metrics,
                    client_ts_ms,
                    link_stats,
                }) => {
                    if let Some(ref stats) = link_stats {
                        state.telemetry.record_link_snapshot(
                            stats.transport.as_deref().unwrap_or(mux.transport_name()),
                            stats.rtt_ms,
                            stats.rtt_p99_ms,
                            stats.jitter_ms,
                            stats.loss_ppm.unwrap_or(0),
                            stats.datagram_drops.unwrap_or(0),
                        );
                    }
                    state
                        .registry
                        .update_heartbeat(&info.tunnel_id, metrics, link_stats);
                    let _ = mux
                        .send_control(ControlMessage::HeartbeatAck {
                            server_time: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                            client_ts_ms,
                        })
                        .await;
                }
                Ok(ControlMessage::Shutdown { .. }) => break "closed",
                Err(_) => break "closed",
                _ => {}
            }
        }
    };
    drop(listener_stop);
    if let Some(task) = listener {
        let _ = task.await;
    }
    outcome
}

// ─── Admission decision (pure; testable) ─────────────────────────────────────

/// Decide whether to admit a tunnel connection and return the approved subdomain.
///
/// Rules:
/// - If `static_ok` is `true` (the token is in the static-tokens list), admit with
///   `requested` (debug path).
/// - Otherwise, `verify_resp` must be `Some(r)` with `r.ok == true`, and the approved
///   subdomain is `r.subdomain` (as assigned by the control plane).
/// - Any other case → deny with an error string.
pub fn admit(
    verify_resp: Option<&control_client::VerifyResp>,
    requested: Option<&str>,
    static_ok: bool,
) -> Result<String, &'static str> {
    if static_ok {
        // Debug/offline path: accept whatever the client requested (may be None → empty).
        return Ok(requested.unwrap_or("").to_string());
    }
    match verify_resp {
        Some(r) if r.ok => {
            // Use the subdomain as confirmed by the control plane.
            Ok(r.subdomain
                .clone()
                .unwrap_or_else(|| requested.unwrap_or("").to_string()))
        }
        _ => Err("tunnel token rejected"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc as StdArc;

    use super::*;
    use control_client::VerifyResp;
    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::rustls::RootCertStore;
    use star_tunnel::transport::tcp::TcpTransport;

    fn ok_verify(subdomain: &str) -> VerifyResp {
        VerifyResp {
            ok: true,
            wid_sub: None,
            subdomain: Some(subdomain.to_string()),
            tunnel_id: None,
            review_status: Some("approved".to_string()),
            lease: None,
        }
    }
    fn fail_verify() -> VerifyResp {
        VerifyResp {
            ok: false,
            wid_sub: None,
            subdomain: None,
            tunnel_id: None,
            review_status: Some("suspended".to_string()),
            lease: None,
        }
    }

    #[test]
    fn admit_static_ok_uses_requested() {
        let result = admit(None, Some("myblog"), true);
        assert_eq!(result.unwrap(), "myblog");
    }

    #[test]
    fn admit_static_ok_no_subdomain_returns_empty() {
        let result = admit(None, None, true);
        assert_eq!(result.unwrap(), "");
    }

    #[test]
    fn admit_verify_ok_returns_control_subdomain() {
        let v = ok_verify("assigned-sub");
        let result = admit(Some(&v), Some("requested-sub"), false);
        // Control-plane returned "assigned-sub" — use that.
        assert_eq!(result.unwrap(), "assigned-sub");
    }

    #[test]
    fn admit_verify_false_is_denied() {
        let v = fail_verify();
        let result = admit(Some(&v), Some("x"), false);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "tunnel token rejected");
    }

    #[test]
    fn admit_no_verify_no_static_is_denied() {
        let result = admit(None, Some("x"), false);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn raw_tcp_transport_runs_the_agent_registration_contract() {
        let mut config = AgentConfig::from_env();
        config.l2_domain = "raw.test".to_string();
        config.allow_static_tokens = vec!["raw-token".to_string()];
        config.authority_url = None;
        config.authority_bearer_token = None;
        let registry = Arc::new(AgentRegistry::new(config.l2_domain.clone(), 40_000, 40_010));
        let state = Arc::new(AppState {
            config,
            registry,
            authority: Arc::new(authority::LocalFcfs),
            control: None,
            audit: None,
            telemetry: star_telemetry::Telemetry::disabled(),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_transport_connection(TcpTransport::from_stream(stream), state).await;
        });

        let transport = TcpTransport::connect(&addr.to_string()).await.unwrap();
        let mux = Multiplexer::client(transport);
        mux.send_control(ControlMessage::Register {
            token: "raw-token".to_string(),
            metadata: None,
            protocol: Some(TunnelProtocol::Http),
            requested_subdomain: Some("demo".to_string()),
        })
        .await
        .unwrap();
        let assigned = tokio::time::timeout(std::time::Duration::from_secs(3), mux.recv_control())
            .await
            .expect("raw TCP registration timed out")
            .unwrap();
        assert!(matches!(
            assigned,
            ControlMessage::Assigned { public_url, .. }
                if public_url == "https://demo.raw.test"
        ));
        mux.send_control(ControlMessage::Shutdown {
            reason: "test complete".to_string(),
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .expect("agent raw TCP handler did not stop")
            .unwrap();
    }

    #[tokio::test]
    async fn pem_configured_quic_runs_the_agent_registration_contract() {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let cert_path = temp.path().join("quic-cert.pem");
        let key_path = temp.path().join("quic-key.pem");
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.key_pair.serialize_pem()).unwrap();

        let mut config = AgentConfig::from_env();
        config.l2_domain = "quic.test".to_string();
        config.allow_static_tokens = vec!["quic-token".to_string()];
        config.authority_url = None;
        config.authority_bearer_token = None;
        config.listen_quic = Some("127.0.0.1:0".to_string());
        config.quic_cert_file = Some(cert_path.to_string_lossy().into_owned());
        config.quic_key_file = Some(key_path.to_string_lossy().into_owned());
        let endpoint = start_quic_endpoint(&config).expect("valid PEM config starts QUIC");
        let addr = endpoint.local_addr().unwrap();
        let registry = Arc::new(AgentRegistry::new(config.l2_domain.clone(), 40_000, 40_010));
        let state = Arc::new(AppState {
            config,
            registry,
            authority: Arc::new(authority::LocalFcfs),
            control: None,
            audit: None,
            telemetry: star_telemetry::Telemetry::disabled(),
        });
        let server = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let transport = star_tunnel::transport::quic::QuicTransport::accept(connection)
                .await
                .unwrap();
            handle_transport_connection(transport, state).await;
        });

        let mut roots = RootCertStore::empty();
        roots.add(generated.cert.der().clone()).unwrap();
        let rustls = quinn::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client_config =
            quinn::ClientConfig::new(StdArc::new(QuicClientConfig::try_from(rustls).unwrap()));
        let transport = star_tunnel::transport::quic::QuicTransport::connect_with_config(
            addr,
            "localhost",
            client_config,
        )
        .await
        .unwrap();
        let mux = Multiplexer::client(transport);
        mux.send_control(ControlMessage::Register {
            token: "quic-token".to_string(),
            metadata: None,
            protocol: Some(TunnelProtocol::Http),
            requested_subdomain: Some("demo".to_string()),
        })
        .await
        .unwrap();
        let assigned = tokio::time::timeout(std::time::Duration::from_secs(3), mux.recv_control())
            .await
            .expect("QUIC registration timed out")
            .unwrap();
        assert!(matches!(
            assigned,
            ControlMessage::Assigned { public_url, .. }
                if public_url == "https://demo.quic.test"
        ));
        mux.send_control(ControlMessage::Shutdown {
            reason: "test complete".to_string(),
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .expect("agent QUIC handler did not stop")
            .unwrap();
    }

    #[tokio::test]
    async fn pem_configured_kcp_tls_runs_the_agent_registration_contract() {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let cert_path = temp.path().join("kcp-cert.pem");
        let key_path = temp.path().join("kcp-key.pem");
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.key_pair.serialize_pem()).unwrap();

        let mut config = AgentConfig::from_env();
        config.l2_domain = "kcp.test".to_string();
        config.allow_static_tokens = vec!["kcp-token".to_string()];
        config.authority_url = None;
        config.authority_bearer_token = None;
        config.listen_kcp = Some("127.0.0.1:0".to_string());
        config.kcp_cert_file = Some(cert_path.to_string_lossy().into_owned());
        config.kcp_key_file = Some(key_path.to_string_lossy().into_owned());
        let mut kcp_server = start_kcp_server(&config)
            .await
            .expect("valid PEM config starts KCP/TLS");
        let addr = *kcp_server.listener.local_addr();
        let registry = Arc::new(AgentRegistry::new(config.l2_domain.clone(), 40_000, 40_010));
        let state = Arc::new(AppState {
            config,
            registry,
            authority: Arc::new(authority::LocalFcfs),
            control: None,
            audit: None,
            telemetry: star_telemetry::Telemetry::disabled(),
        });
        let server = tokio::spawn(async move {
            let (stream, _) = kcp_server.listener.accept().await.unwrap();
            let transport =
                star_tunnel::transport::kcp::KcpTransport::accept(stream, kcp_server.tls)
                    .await
                    .unwrap();
            handle_transport_connection(transport, state).await;
        });

        let mut roots = RootCertStore::empty();
        roots.add(generated.cert.der().clone()).unwrap();
        let mut tls = quinn::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"star-kcp/1".to_vec()];
        let transport = star_tunnel::transport::kcp::KcpTransport::connect_with_config(
            addr,
            "localhost",
            StdArc::new(tls),
        )
        .await
        .unwrap();
        let mux = Multiplexer::client(transport);
        mux.send_control(ControlMessage::Register {
            token: "kcp-token".to_string(),
            metadata: None,
            protocol: Some(TunnelProtocol::Http),
            requested_subdomain: Some("demo".to_string()),
        })
        .await
        .unwrap();
        let assigned = tokio::time::timeout(std::time::Duration::from_secs(5), mux.recv_control())
            .await
            .expect("KCP/TLS registration timed out")
            .unwrap();
        assert!(matches!(
            assigned,
            ControlMessage::Assigned { public_url, .. }
                if public_url == "https://demo.kcp.test"
        ));
        mux.send_control(ControlMessage::Shutdown {
            reason: "test complete".to_string(),
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("agent KCP/TLS handler did not stop")
            .unwrap();
    }
}
