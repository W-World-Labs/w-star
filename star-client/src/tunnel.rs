use std::sync::Arc;
use std::time::Duration;

use star_proto::ControlMessage;
use star_proto::message::{ClientMetadata, TunnelProtocol};
use star_tunnel::Multiplexer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ws_transport::ClientWsTransport;

pub async fn run_tunnel(
    local_port: u16,
    protocol: TunnelProtocol,
    server_url: &str,
    token: Option<&str>,
    subdomain: Option<&str>,
) {
    let base_delay = Duration::from_secs(1);
    let max_delay = Duration::from_secs(60);
    // 0-based attempt counter feeding the shared exponential-backoff calculator.
    // `backoff_delay(base, attempt, max)` reproduces the previous
    // `(retry_delay * 2).min(max_delay)` accumulator exactly: attempt 0 -> 1s,
    // 1 -> 2s, 2 -> 4s, ... 5 -> 32s, 6+ -> 60s (capped), identical sequence.
    let mut attempt: u32 = 0;

    loop {
        let mux_result = if server_url.starts_with("kcp://") {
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
        };
        let mux = match mux_result {
            Ok(mux) => mux,
            Err(e) => {
                let retry_delay = w_util::backoff::backoff_delay(base_delay, attempt, max_delay);
                eprintln!("Connection failed: {}. Retrying in {:?}...", e, retry_delay);
                tokio::time::sleep(retry_delay).await;
                attempt = attempt.saturating_add(1);
                continue;
            }
        };

        attempt = 0;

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

        if mux.send_control(register).await.is_err() {
            eprintln!("Failed to send register. Reconnecting...");
            continue;
        }

        match mux.recv_control().await {
            Ok(ControlMessage::Assigned {
                tunnel_id,
                public_url,
                ..
            }) => {
                print_banner(local_port, protocol, &public_url, &tunnel_id, server_url);
            }
            Ok(ControlMessage::Error { code, message }) => {
                eprintln!("Server rejected: [{}] {}", code, message);
                return;
            }
            _ => {
                eprintln!("Unexpected response from server");
                continue;
            }
        };

        let mux_heartbeat = mux.clone();
        let heartbeat_task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let msg = ControlMessage::Heartbeat { metrics: None };
                if mux_heartbeat.send_control(msg).await.is_err() {
                    break;
                }
            }
        });

        let mux_accept = mux.clone();
        let local_protocol = protocol;
        let accept_task = tokio::spawn(async move {
            while let Ok(stream) = mux_accept.accept_stream().await {
                let port = local_port;
                tokio::spawn(async move {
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
        });

        tokio::select! {
            _ = heartbeat_task => {}
            _ = accept_task => {}
        }

        eprintln!();
        // After a successful connect `attempt` was reset to 0, so this matches
        // the previous reconnect delay of exactly `base_delay` (1s).
        let retry_delay = w_util::backoff::backoff_delay(base_delay, attempt, max_delay);
        eprintln!("Connection lost. Reconnecting in {:?}...", retry_delay);
        tokio::time::sleep(retry_delay).await;
    }
}

fn print_banner(
    local_port: u16,
    protocol: TunnelProtocol,
    public_url: &str,
    tunnel_id: &str,
    server_url: &str,
) {
    let proto_str = match protocol {
        TunnelProtocol::Http => "http",
        TunnelProtocol::Tcp => "tcp",
        TunnelProtocol::Udp => "udp",
    };
    let local = format!("localhost:{}", local_port);
    let version = env!("CARGO_PKG_VERSION");

    eprintln!();
    eprintln!("Star                                            (Ctrl+C to quit)");
    eprintln!();
    eprintln!("Version                       {}", version);
    eprintln!("Protocol                      {}", proto_str);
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

    let (mut reader, writer) = stream.split();
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);

    let tunnel_to_local = tokio::spawn(async move {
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

    let local_to_tunnel = tokio::spawn(async move {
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
        // Local origin finished (e.g. HTTP/1.0 close): half-close the tunnel
        // stream so the agent sees EOF and can return the full response.
        let _ = writer.shutdown().await;
    });

    let _ = tokio::join!(tunnel_to_local, local_to_tunnel);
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
    use super::websocket_endpoint;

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
}
