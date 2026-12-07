use std::sync::Arc;
use std::time::{Duration, Instant};

use star_proto::ControlMessage;
use star_proto::message::{ClientMetadata, TunnelProtocol};
use star_tunnel::Multiplexer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ws_transport::ClientWsTransport;

const DEFAULT_HEARTBEAT_SECS: u64 = 5;
const DEFAULT_MAX_HEARTBEAT_MISSES: u32 = 3;
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// Output mode for tunnel lifecycle banners (`text` for humans, `json` for scripts/AI agents).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

/// Optional metadata included in the initial `ready` JSON event (e.g. for `--temp` / `star quick`).
#[derive(Clone, Debug, Default)]
pub struct TunnelBannerMeta {
    pub output: OutputFormat,
    pub claim_token: Option<String>,
    pub expires_at: Option<String>,
    pub is_temporary: bool,
}

/// Optional control-plane refresh hook so a disconnected tunnel can re-resolve
/// updated or healthier agent endpoints rather than retrying a dead node forever.
#[derive(Clone, Debug)]
pub struct RefreshTarget {
    pub control_url: String,
    pub auth_token: String,
    pub transport: String,
}

pub async fn run_tunnel(
    local_port: u16,
    protocol: TunnelProtocol,
    server_url: &str,
    token: Option<&str>,
    subdomain: Option<&str>,
) {
    run_tunnel_with_candidates(
        local_port,
        protocol,
        &[server_url.to_string()],
        token,
        subdomain,
        None,
    )
    .await;
}

pub async fn run_tunnel_with_candidates(
    local_port: u16,
    protocol: TunnelProtocol,
    initial_endpoints: &[String],
    token: Option<&str>,
    subdomain: Option<&str>,
    refresh: Option<RefreshTarget>,
) {
    run_tunnel_with_options(
        local_port,
        protocol,
        initial_endpoints,
        token,
        subdomain,
        refresh,
        TunnelBannerMeta::default(),
    )
    .await;
}

pub async fn run_tunnel_with_options(
    local_port: u16,
    protocol: TunnelProtocol,
    initial_endpoints: &[String],
    token: Option<&str>,
    subdomain: Option<&str>,
    refresh: Option<RefreshTarget>,
    meta: TunnelBannerMeta,
) {
    let base_delay = Duration::from_millis(500);
    let max_delay = Duration::from_secs(15);
    let heartbeat_interval = configured_heartbeat_interval();
    let max_misses = configured_max_misses();
    let mut attempt: u32 = 0;
    let mut endpoints: Vec<String> = initial_endpoints.to_vec();

    loop {
        if attempt > 0
            && let Some(ref target) = refresh
            && let Ok(updated) = refresh_connect_endpoints(target).await
            && !updated.is_empty()
        {
            endpoints = updated;
        }

        let Some((mux, active_endpoint)) = dial_first_available(&endpoints).await else {
            let retry_delay = w_util::backoff::backoff_delay(base_delay, attempt, max_delay);
            eprintln!(
                "All transport endpoints failed ({}). Retrying in {:?}...",
                endpoints.join(", "),
                retry_delay
            );
            tokio::time::sleep(retry_delay).await;
            attempt = attempt.saturating_add(1);
            continue;
        };

        let register = ControlMessage::Register {
            token: token.unwrap_or("anonymous").to_string(),
            metadata: Some(ClientMetadata {
                hostname: hostname(),
                os: Some(std::env::consts::OS.to_string()),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                models: vec![],
                gpu_info: None,
                region_preference: None,
            }),
            protocol: Some(protocol),
            requested_subdomain: subdomain.map(|s| s.to_string()),
        };

        let registration = async {
            mux.send_control(register).await?;
            mux.recv_control().await
        };
        match tokio::time::timeout(CONNECT_ATTEMPT_TIMEOUT, registration).await {
            Ok(Ok(ControlMessage::Assigned {
                tunnel_id,
                public_url,
                ..
            })) => {
                emit_ready_banner(
                    local_port,
                    protocol,
                    &public_url,
                    &tunnel_id,
                    &active_endpoint,
                    mux.transport_name(),
                    mux.supports_unreliable_datagrams(),
                    &meta,
                );
            }
            Ok(Ok(ControlMessage::Error { code, message })) => {
                eprintln!("Server rejected: [{}] {}", code, message);
                mux.shutdown().await;
                return;
            }
            _ => {
                eprintln!("Unexpected or timed-out response from server");
                mux.shutdown().await;
                let retry_delay = w_util::backoff::backoff_delay(base_delay, attempt, max_delay);
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(retry_delay).await;
                continue;
            }
        };

        attempt = 0;
        let mux_heartbeat = mux.clone();
        let heartbeat_task = async move {
            run_heartbeat_probe_loop(mux_heartbeat, heartbeat_interval, max_misses).await;
        };

        let mux_accept = mux.clone();
        let local_protocol = protocol;
        let accept_task = async move {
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
                let port = local_port;
                streams.spawn(async move {
                    match local_protocol {
                        TunnelProtocol::Udp => {
                            let local_addr = format!("127.0.0.1:{port}")
                                .parse()
                                .expect("valid local UDP address");
                            if let Err(error) = star_tunnel::datagram::bridge_udp_stream_to_local(
                                stream, local_addr,
                            )
                            .await
                            {
                                tracing::warn!(%error, port, "UDP peer bridge stopped");
                            }
                        }
                        TunnelProtocol::Tcp | TunnelProtocol::Http => {
                            bridge_stream_to_local(stream, port).await;
                        }
                    }
                });
            }
        };

        tokio::select! {
            _ = heartbeat_task => {}
            _ = accept_task => {}
        }

        let snap = mux.metrics().snapshot();
        mux.shutdown().await;
        eprintln!();
        let retry_delay = w_util::backoff::backoff_delay(base_delay, attempt, max_delay);
        eprintln!(
            "Connection lost (transport={}, rtt_p99={:.1}ms, jitter={:.1}ms, loss={:.2}%). Reconnecting in {:?}...",
            snap.transport,
            snap.rtt_p99_ms.unwrap_or(0.0),
            snap.jitter_ms.unwrap_or(0.0),
            snap.loss_ppm as f32 / 10_000.0,
            retry_delay
        );
        attempt = attempt.saturating_add(1);
        tokio::time::sleep(retry_delay).await;
    }
}

/// Active heartbeat probe loop: measures exact RTT/P99/Jitter via echoed
/// timestamps and trips fast blackhole failover after `max_misses` timeouts.
async fn run_heartbeat_probe_loop(mux: Arc<Multiplexer>, interval: Duration, max_misses: u32) {
    let metrics = mux.metrics();
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_sent_ms: u64 = 0;
    loop {
        ticks.tick().await;

        let sent_ms = star_tunnel::metrics::now_millis().max(last_sent_ms.saturating_add(1));
        last_sent_ms = sent_ms;
        let sent_at = Instant::now();
        let snap = metrics.snapshot();
        metrics.record_probe_sent();

        let msg = ControlMessage::Heartbeat {
            metrics: None,
            client_ts_ms: Some(sent_ms),
            link_stats: Some(snap.to_proto()),
        };
        let probe = async {
            mux.send_control(msg).await?;
            wait_for_heartbeat_ack(&mux, sent_ms).await
        };
        match tokio::time::timeout(interval, probe).await {
            Ok(Ok(true)) => {
                metrics.record_rtt(sent_at.elapsed());
                let updated = metrics.snapshot();
                tracing::debug!(
                    transport = %updated.transport,
                    rtt_ms = updated.rtt_ewma_ms.unwrap_or(0.0),
                    p99_ms = updated.rtt_p99_ms.unwrap_or(0.0),
                    jitter_ms = updated.jitter_ms.unwrap_or(0.0),
                    loss_ppm = updated.loss_ppm,
                    dgram_drops = updated.datagram_drops,
                    "link heartbeat ack"
                );
            }
            Ok(Ok(false)) => {
                // Server requested graceful shutdown.
                break;
            }
            Ok(Err(_)) => {
                // Control channel closed.
                break;
            }
            Err(_) => {
                let misses = metrics.record_probe_miss();
                tracing::warn!(
                    misses,
                    max_misses,
                    transport = metrics.transport_name(),
                    "heartbeat ack timed out"
                );
                if metrics.is_blackholed(max_misses) {
                    tracing::warn!(
                        transport = metrics.transport_name(),
                        misses,
                        "link blackhole detected; triggering fast failover"
                    );
                    break;
                }
            }
        }
    }
}

async fn wait_for_heartbeat_ack(
    mux: &Multiplexer,
    sent_ms: u64,
) -> Result<bool, star_tunnel::TunnelError> {
    loop {
        match mux.recv_control().await? {
            ControlMessage::HeartbeatAck { client_ts_ms, .. }
                if client_ts_ms.is_none_or(|echo| echo == sent_ms) =>
            {
                return Ok(true);
            }
            ControlMessage::Shutdown { reason } => {
                tracing::warn!(%reason, "server initiated tunnel shutdown");
                return Ok(false);
            }
            _ => continue,
        }
    }
}

async fn dial_first_available(endpoints: &[String]) -> Option<(Arc<Multiplexer>, String)> {
    for endpoint in endpoints {
        match tokio::time::timeout(CONNECT_ATTEMPT_TIMEOUT, dial_endpoint(endpoint)).await {
            Ok(Ok(mux)) => return Some((mux, endpoint.clone())),
            Ok(Err(error)) => {
                tracing::warn!(endpoint, %error, "transport dial failed; trying next candidate");
            }
            Err(_) => {
                tracing::warn!(endpoint, "transport dial timed out; trying next candidate");
            }
        }
    }
    None
}

async fn dial_endpoint(server_url: &str) -> Result<Arc<Multiplexer>, star_tunnel::TunnelError> {
    if server_url.starts_with("kcp://") {
        star_tunnel::transport::kcp::KcpTransport::connect_url(server_url)
            .await
            .map(|transport| Arc::new(Multiplexer::client(transport)))
    } else if server_url.starts_with("quic://") {
        star_tunnel::transport::quic::QuicTransport::connect_url(server_url)
            .await
            .map(|transport| Arc::new(Multiplexer::client(transport)))
    } else if let Some(tcp_addr) = server_url.strip_prefix("tcp://") {
        star_tunnel::transport::tcp::TcpTransport::connect(tcp_addr)
            .await
            .map(|transport| Arc::new(Multiplexer::client(transport)))
    } else {
        let ws_url = websocket_endpoint(server_url);
        ClientWsTransport::connect(&ws_url)
            .await
            .map(|transport| Arc::new(Multiplexer::client(transport)))
    }
}

async fn refresh_connect_endpoints(target: &RefreshTarget) -> anyhow::Result<Vec<String>> {
    let info = crate::resolve_connect_token(&target.control_url, &target.auth_token).await?;
    crate::choose_transport_candidates(
        &info.ws_url,
        info.tcp_url.as_deref(),
        info.quic_url.as_deref(),
        info.kcp_url.as_deref(),
        &target.transport,
    )
}

fn configured_heartbeat_interval() -> Duration {
    let secs = std::env::var("STAR_HEARTBEAT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_HEARTBEAT_SECS)
        .clamp(1, 60);
    Duration::from_secs(secs)
}

fn configured_max_misses() -> u32 {
    std::env::var("STAR_HEARTBEAT_MAX_MISSES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_MAX_HEARTBEAT_MISSES)
        .clamp(1, 10)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ready_json(
    local_port: u16,
    protocol: TunnelProtocol,
    public_url: &str,
    tunnel_id: &str,
    server_url: &str,
    transport_name: &str,
    unreliable_datagrams: bool,
    meta: &TunnelBannerMeta,
) -> serde_json::Value {
    let proto_str = match protocol {
        TunnelProtocol::Http => "http",
        TunnelProtocol::Tcp => "tcp",
        TunnelProtocol::Udp => "udp",
    };
    let mut obj = serde_json::json!({
        "event": "ready",
        "version": env!("CARGO_PKG_VERSION"),
        "url": public_url,
        "tunnel_id": tunnel_id,
        "protocol": proto_str,
        "transport": transport_name,
        "unreliable_datagrams": unreliable_datagrams,
        "agent": server_url,
        "local": format!("127.0.0.1:{local_port}"),
        "temporary": meta.is_temporary,
    });
    if let Some(ref claim) = meta.claim_token {
        obj["claim_token"] = serde_json::json!(claim);
    }
    if let Some(ref exp) = meta.expires_at {
        obj["expires_at"] = serde_json::json!(exp);
    }
    obj
}

#[allow(clippy::too_many_arguments)]
fn emit_ready_banner(
    local_port: u16,
    protocol: TunnelProtocol,
    public_url: &str,
    tunnel_id: &str,
    server_url: &str,
    transport_name: &str,
    unreliable_datagrams: bool,
    meta: &TunnelBannerMeta,
) {
    if meta.output == OutputFormat::Json {
        let json = build_ready_json(
            local_port,
            protocol,
            public_url,
            tunnel_id,
            server_url,
            transport_name,
            unreliable_datagrams,
            meta,
        );
        println!("{json}");
        return;
    }

    let proto_str = match protocol {
        TunnelProtocol::Http => "http",
        TunnelProtocol::Tcp => "tcp",
        TunnelProtocol::Udp => "udp",
    };
    let local = format!("localhost:{}", local_port);
    let version = env!("CARGO_PKG_VERSION");
    let dgram_str = if unreliable_datagrams {
        "quic-datagram (HoL-free)"
    } else {
        "stream-framed"
    };

    eprintln!();
    eprintln!("Star                                            (Ctrl+C to quit)");
    eprintln!();
    eprintln!("Version                       {}", version);
    eprintln!("Protocol                      {}", proto_str);
    eprintln!(
        "Transport                     {} ({})",
        transport_name, dgram_str
    );
    eprintln!("Tunnel ID                     {}", tunnel_id);
    eprintln!("Agent                         {}", server_url);
    eprintln!();
    eprintln!("Forwarding                    {} -> {}", public_url, local);
    eprintln!();
}

async fn bridge_stream_to_local(stream: star_tunnel::MuxStream, local_port: u16) {
    let local_addr = format!("127.0.0.1:{}", local_port);
    let tcp = match tokio::net::TcpStream::connect(&local_addr).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("Failed to connect to local port {}: {}", local_port, e);
            let _ = stream.shutdown().await;
            return;
        }
    };
    let _ = tcp.set_nodelay(true);

    let (mut reader, writer) = stream.split();
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);

    let tunnel_to_local = async move {
        let mut buf = [0u8; 32768];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            tcp_write.write_all(&buf[..n]).await?;
        }
        tcp_write.shutdown().await?;
        Ok::<(), star_tunnel::TunnelError>(())
    };

    let local_to_tunnel = async move {
        let mut buf = [0u8; 32768];
        loop {
            let n = tcp_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            writer.write(&buf[..n]).await?;
        }
        // Local origin finished (e.g. HTTP/1.0 close): half-close the tunnel
        // stream so the agent sees EOF and can return the full response.
        writer.shutdown().await
    };

    if let Err(error) = tokio::try_join!(tunnel_to_local, local_to_tunnel) {
        tracing::debug!(%error, local_port, "local TCP bridge stopped");
    }
}

fn hostname() -> Option<String> {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .ok()
}

fn websocket_endpoint(server_url: &str) -> String {
    let server_url = server_url.trim_end_matches('/');
    if server_url.ends_with("/ws") {
        server_url.to_string()
    } else {
        format!("{server_url}/ws")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use star_tunnel::transport::memory;

    #[test]
    fn websocket_endpoint_accepts_origin_or_explicit_path() {
        assert_eq!(
            websocket_endpoint("wss://agent.example.com"),
            "wss://agent.example.com/ws"
        );
        assert_eq!(
            websocket_endpoint("wss://agent.example.com/"),
            "wss://agent.example.com/ws"
        );
        assert_eq!(
            websocket_endpoint("wss://agent.example.com/ws"),
            "wss://agent.example.com/ws"
        );
        assert_eq!(
            websocket_endpoint("wss://agent.example.com/ws/"),
            "wss://agent.example.com/ws"
        );
    }

    #[tokio::test]
    async fn heartbeat_probe_loop_detects_blackhole_quickly() {
        let (a, _b_silent) = memory::pair(16);
        let mux = Arc::new(Multiplexer::client(a));

        let start = Instant::now();
        run_heartbeat_probe_loop(mux.clone(), Duration::from_millis(25), 2).await;
        let elapsed = start.elapsed();

        assert!(
            mux.metrics().is_blackholed(2),
            "expected blackhole state after 2 consecutive missed acks"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "blackhole detection took too long: {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn heartbeat_probe_loop_records_rtt_on_ack() {
        let (a, b) = memory::pair(32);
        let client_mux = Arc::new(Multiplexer::client(a));
        let server_mux = Arc::new(Multiplexer::server(b));

        let responder = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok(ControlMessage::Heartbeat { client_ts_ms, .. }) =
                    server_mux.recv_control().await
                {
                    let _ = server_mux
                        .send_control(ControlMessage::HeartbeatAck {
                            server_time: 100,
                            client_ts_ms,
                        })
                        .await;
                }
            }
            let _ = server_mux
                .send_control(ControlMessage::Shutdown {
                    reason: "done".to_string(),
                })
                .await;
        });

        run_heartbeat_probe_loop(client_mux.clone(), Duration::from_millis(20), 3).await;
        responder.await.unwrap();

        let snap = client_mux.metrics().snapshot();
        assert!(snap.sample_count >= 2, "expected >=2 RTT samples");
        assert!(snap.rtt_ewma_ms.is_some());
        assert_eq!(snap.consecutive_misses, 0);
    }

    #[test]
    fn ready_json_is_agent_readable_with_optional_temp_fields() {
        let meta = TunnelBannerMeta {
            output: OutputFormat::Json,
            claim_token: Some("claim_abc".to_string()),
            expires_at: Some("1800000000".to_string()),
            is_temporary: true,
        };
        let v = build_ready_json(
            8000,
            TunnelProtocol::Http,
            "https://swift-otter.http.vg",
            "t-123",
            "quic://http.vg:8844",
            "quic",
            true,
            &meta,
        );
        assert_eq!(v["event"], "ready");
        assert_eq!(v["url"], "https://swift-otter.http.vg");
        assert_eq!(v["transport"], "quic");
        assert_eq!(v["unreliable_datagrams"], true);
        assert_eq!(v["local"], "127.0.0.1:8000");
        assert_eq!(v["temporary"], true);
        assert_eq!(v["claim_token"], "claim_abc");
    }
}
