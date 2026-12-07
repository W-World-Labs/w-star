use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Method, Request, Response, StatusCode, Uri},
    response::IntoResponse,
};
use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::AppState;
use crate::audit::{AuditRecord, redact_query, truncate_path};
use crate::registry::AgentRegistry;

/// Max bytes per mux write. The mux frame length field is a `u16`
/// (`MAX_PAYLOAD_LEN` = 65535) and `MuxStreamWriter::write` emits exactly one
/// frame per call with no internal chunking, so any single write larger than
/// that is rejected as `PayloadTooLarge`. We split at 32 KiB (matching the
/// client bridge's read buffer) so streamed request bodies of any size go
/// through as a series of valid frames.
const TUNNEL_WRITE_CHUNK: usize = 32 * 1024;
// Guard the invariant at compile time: a chunk must never exceed the mux frame
// payload limit (star_proto MAX_PAYLOAD_LEN = 65535), or every write would fail.
const _: () = assert!(TUNNEL_WRITE_CHUNK <= 65535);

/// Write `data` to the tunnel stream in `<= TUNNEL_WRITE_CHUNK`-byte frames.
async fn write_tunnel_chunked(
    w: &star_tunnel::MuxStreamWriter,
    data: &[u8],
) -> Result<(), star_tunnel::TunnelError> {
    for piece in data.chunks(TUNNEL_WRITE_CHUNK) {
        w.write(piece).await?;
    }
    Ok(())
}

/// HTTP reverse proxy: routes inbound requests through the tunnel to the client's local port.
pub async fn handle_http_proxy(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> impl IntoResponse {
    // Approach-A audit: stamp the start the moment the request lands, so the
    // recorded latency covers the whole tunnel round-trip. Capture caller IP
    // from x-forwarded-for before the headers are consumed. This observation is
    // cheap and never affects the byte path.
    let start = Instant::now();
    let caller_ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // Extract subdomain from host
    let subdomain = match extract_subdomain(&host, &state.config.l2_domain) {
        Some(s) => s,
        None => return (StatusCode::NOT_FOUND, "tunnel not found").into_response(),
    };

    // Lookup tunnel
    let mux = match state.registry.lookup_by_subdomain(&subdomain) {
        Some(mux) => mux,
        None => {
            if state.registry.is_suspended_subdomain(&subdomain) {
                return (
                    StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                    "tunnel suspended by platform review",
                )
                    .into_response();
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Extension(star_telemetry::ProxyErrorKind("tunnel_disconnected")),
                format!("tunnel '{}' not connected", subdomain),
            )
                .into_response();
        }
    };

    // Open a stream to the client
    let stream = match mux.open_stream().await {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_GATEWAY, "failed to open tunnel stream").into_response(),
    };

    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();

    // Split the tunnel stream: write the request via `swriter`, read the
    // response via `sreader`. Both move into the streaming-body task at the end.
    let (mut sreader, swriter) = stream.split();

    // ── Stream the request through the tunnel (no whole-body buffering) ───
    // The head forces `Connection: close` (so the upstream closes after
    // responding — the EOF our response reader frames on) and drops inbound
    // connection-management / framing headers; content-length is set below.
    let head = build_forward_request_head(&method, &uri, &headers);
    let inbound_len = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let mut body_stream = req.into_body().into_data_stream();
    let mut req_bytes: u64 = 0;

    if let Some(len) = inbound_len {
        // Stream path: forward the inbound content-length, then pipe body
        // frames straight through — uploads of any size, no agent buffering.
        let head = format!("{head}content-length: {len}\r\n\r\n");
        if write_tunnel_chunked(&swriter, head.as_bytes())
            .await
            .is_err()
        {
            let _ = swriter.shutdown().await;
            return (StatusCode::BAD_GATEWAY, "failed to write to tunnel").into_response();
        }
        let mut truncated = false;
        while let Some(chunk) = body_stream.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(_) => {
                    truncated = true;
                    break;
                }
            };
            req_bytes += chunk.len() as u64;
            if write_tunnel_chunked(&swriter, &chunk).await.is_err() {
                let _ = swriter.shutdown().await;
                return (StatusCode::BAD_GATEWAY, "tunnel write failed mid-body").into_response();
            }
        }
        // We committed `content-length: len`; if the inbound body ended/aborted
        // short, the origin would block forever waiting for the missing bytes.
        // Send a Close frame (releases the client bridge) and fail fast instead
        // of reading a response that will never come.
        if truncated || req_bytes < len {
            let _ = swriter.shutdown().await;
            return (StatusCode::BAD_GATEWAY, "request body truncated").into_response();
        }
    } else {
        // Chunked / unknown-length inbound (rare — browsers send content-length):
        // buffer to learn the length, with a generous safety cap.
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = body_stream.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(_) => break,
            };
            if buf.len() + chunk.len() > 256 * 1024 * 1024 {
                let _ = swriter.shutdown().await;
                return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
            }
            buf.extend_from_slice(&chunk);
        }
        req_bytes = buf.len() as u64;
        let head = format!("{head}content-length: {}\r\n\r\n", buf.len());
        if write_tunnel_chunked(&swriter, head.as_bytes())
            .await
            .is_err()
            || write_tunnel_chunked(&swriter, &buf).await.is_err()
        {
            let _ = swriter.shutdown().await;
            return (StatusCode::BAD_GATEWAY, "failed to write to tunnel").into_response();
        }
    }

    // ── Read just the response head, then STREAM the body (no 16 MiB cap) ──
    const MAX_HEAD: usize = 64 * 1024;
    let mut head_buf: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut tmp = vec![0u8; 64 * 1024];
    let mut body_start: Option<usize> = None;
    loop {
        let n = match sreader.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        head_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_terminator(&head_buf) {
            body_start = Some(pos + 4);
            break;
        }
        if head_buf.len() > MAX_HEAD {
            break;
        }
    }

    // Origin accepted the stream but sent nothing back, then closed.
    if body_start.is_none() && head_buf.is_empty() {
        let _ = swriter.shutdown().await;
        return (StatusCode::BAD_GATEWAY, "no response from tunnel").into_response();
    }

    let (status, resp_headers, is_chunked, leftover) = match body_start {
        Some(bs) => {
            let (st, hs, chunked) = parse_response_head(&head_buf[..bs]);
            (st, hs, chunked, Bytes::copy_from_slice(&head_buf[bs..]))
        }
        // No parseable head (or none within the cap): treat all bytes as body.
        None => (
            StatusCode::OK,
            vec![(
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            )],
            false,
            Bytes::copy_from_slice(&head_buf),
        ),
    };

    // Producer task: emit the leftover + drain the tunnel to EOF into the body
    // channel, counting bytes; on completion emit the observe-only audit record
    // (full round-trip latency) and release the tunnel stream. The response
    // returns immediately and its body streams from `rx` — never buffered here.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let audit = state.audit.clone();
    let wid_sub = state.registry.wid_sub_for_subdomain(&subdomain);
    let audit_path = truncate_path(&redact_query(
        uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/"),
    ));
    let status_u16 = status.as_u16();
    let audit_subdomain = subdomain.clone();
    let audit_method = method.to_string();
    let audit_host = host.clone();
    tokio::spawn(async move {
        let mut resp_bytes: u64 = 0;
        if is_chunked {
            // De-chunk the upstream body before relaying. RFC 7230 chunk framing
            // ("5\r\nHello\r\n…0\r\n\r\n") must NOT leak into the public client's
            // stream. Accumulate raw bytes, peel off whole chunks, and forward
            // only the decoded payloads. `resp_bytes` counts decoded payload.
            let mut acc = bytes::BytesMut::new();
            acc.extend_from_slice(&leftover);
            let mut buf = vec![0u8; 64 * 1024];
            let mut done = false;
            'outer: loop {
                // Drain every complete chunk currently buffered.
                loop {
                    match crate::dechunker::dechunk_one(&acc) {
                        Some((consumed, Some(range))) => {
                            let payload = Bytes::copy_from_slice(&acc[range]);
                            resp_bytes += payload.len() as u64;
                            let _ = acc.split_to(consumed);
                            if tx.send(Ok(payload)).await.is_err() {
                                break 'outer; // public client hung up
                            }
                        }
                        Some((_, None)) => {
                            // Terminal 0-length chunk: body complete.
                            done = true;
                            break 'outer;
                        }
                        None => {
                            // Either a partial chunk (need more bytes) or a
                            // malformed size line. If the size line is already
                            // complete (a CRLF is present) yet parsing failed,
                            // the framing is illegal — stop rather than spin.
                            if find_crlf(&acc).is_some() {
                                tracing::warn!(
                                    "malformed chunked framing from upstream; truncating body"
                                );
                                break 'outer;
                            }
                            break; // partial size line: read more
                        }
                    }
                }
                match sreader.read(&mut buf).await {
                    Ok(0) => break, // upstream closed mid-body (no terminal chunk)
                    Ok(n) => acc.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            if !done && !acc.is_empty() && find_crlf(&acc).is_none() {
                // Trailing partial size line at EOF — nothing decodable left.
                tracing::warn!("truncated chunked body from upstream");
            }
        } else {
            if !leftover.is_empty() {
                resp_bytes += leftover.len() as u64;
                let _ = tx.send(Ok(leftover)).await;
            }
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match sreader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        resp_bytes += n as u64;
                        if tx
                            .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            break; // public client hung up
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        // Release the client's bridge.
        let _ = swriter.shutdown().await;
        if let Some(logger) = audit {
            logger.try_send(AuditRecord {
                ts: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                subdomain: audit_subdomain,
                wid_sub,
                method: audit_method,
                host: audit_host,
                path: audit_path,
                status: status_u16,
                req_bytes,
                resp_bytes,
                latency_ms: start.elapsed().as_millis() as u64,
                caller_ip,
            });
        }
    });

    let mut builder = Response::builder().status(status);
    if status.is_server_error() {
        builder = builder.extension(star_telemetry::ProxyErrorKind("tunnel_upstream_error"));
    }
    let mut has_ct = false;
    for (name, value) in &resp_headers {
        if name.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        builder = builder.header(name, value);
    }
    if !has_ct {
        builder = builder.header("content-type", "application/octet-stream");
    }
    builder
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| (StatusCode::BAD_GATEWAY, "bad upstream response").into_response())
}

/// Build the HEAD (request line + headers, NO body, NO content-length) of the
/// raw HTTP/1.1 request forwarded through the tunnel.
///
/// Forces `Connection: close` (and strips inbound connection-management /
/// framing headers) so the upstream origin closes the socket after responding —
/// the EOF the agent's response reader frames on. A keep-alive upstream
/// (HTTP/1.1 default — axum, nginx, most app servers, and `star serve`'s
/// embedded file server) would otherwise never signal end-of-response and the
/// request would hang. The caller appends `content-length: N\r\n\r\n` (it owns
/// the body framing decision: stream the inbound length, or buffer to learn it).
fn build_forward_request_head(method: &Method, uri: &Uri, headers: &HeaderMap) -> String {
    let mut raw = format!("{} {} HTTP/1.1\r\n", method, uri);
    for (name, value) in headers.iter() {
        let n = name.as_str();
        if n.eq_ignore_ascii_case("connection")
            || n.eq_ignore_ascii_case("keep-alive")
            || n.eq_ignore_ascii_case("proxy-connection")
            || n.eq_ignore_ascii_case("content-length")
            || n.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if let Ok(v) = value.to_str() {
            raw.push_str(&format!("{}: {}\r\n", name, v));
        }
    }
    raw.push_str("connection: close\r\n");
    raw
}

/// Find the `\r\n\r\n` header terminator, returning the index of its first byte.
fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Find the first `\r\n`, returning the index of its first byte. Used by the
/// chunked producer to tell a partial size line (no CRLF yet → read more) from a
/// malformed one (CRLF present but `dechunk_one` still failed → illegal framing).
fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Parse the response head section (everything up to and including the
/// `\r\n\r\n`) into a status, the headers to forward to the public client, and
/// a flag indicating whether the upstream framed the body as
/// `transfer-encoding: chunked`.
///
/// Drops framing/hop-by-hop headers (`content-length`, `transfer-encoding`,
/// `connection`, `keep-alive`): the body is relayed verbatim and re-framed by
/// axum for the public client, so the upstream's framing headers must not leak
/// through (matches the previous buffered behavior, minus the size cap).
///
/// When the dropped `transfer-encoding` header is `chunked`, the returned bool
/// is `true` so the response producer can de-chunk the body before relaying it
/// (the chunk framing must NOT leak into the public client's stream). Forcing
/// `Connection: close` on the request makes chunked responses uncommon (origins
/// prefer content-length / close-delimited when told to close), but it is not a
/// guarantee — chunked is now handled directly rather than corrupting the body.
fn parse_response_head(head: &[u8]) -> (StatusCode, Vec<(String, String)>, bool) {
    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    // "HTTP/1.x NNN reason"
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::OK);

    let mut out: Vec<(String, String)> = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            let lname = name.to_ascii_lowercase();
            // Detect chunked framing on the (dropped) transfer-encoding header so
            // the producer can de-chunk; `chunked` is the last coding per RFC 7230
            // §3.3.1, so a substring match tolerates e.g. "gzip, chunked".
            if lname == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            if matches!(
                lname.as_str(),
                "content-length" | "transfer-encoding" | "connection" | "keep-alive"
            ) {
                continue;
            }
            out.push((name.to_string(), value.to_string()));
        }
    }
    (status, out, is_chunked)
}

/// TCP proxy: bridge a TCP connection to a tunnel stream bidirectionally.
pub async fn bridge_tcp_connection(tcp: TcpStream, registry: Arc<AgentRegistry>, port: u16) {
    let mux = match registry.lookup_by_port(port) {
        Some(m) => m,
        None => return,
    };

    let stream = match mux.open_stream().await {
        Ok(s) => s,
        Err(_) => return,
    };

    let (mut reader, writer) = stream.split();
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);

    let tcp_to_tunnel = tokio::spawn(async move {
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

    let tunnel_to_tcp = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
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

    let _ = tokio::join!(tcp_to_tunnel, tunnel_to_tcp);
}

/// Spawn TCP listeners for allocated ports.
pub async fn spawn_tcp_port_listener(registry: Arc<AgentRegistry>, bind_addr: String, port: u16) {
    let addr = format!("{}:{}", bind_addr, port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("Failed to bind TCP listener on {}: {}", addr, e);
            return;
        }
    };

    tracing::info!("TCP listener active on {}", addr);

    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                tracing::debug!("TCP connection from {} on port {}", peer, port);
                let reg = registry.clone();
                tokio::spawn(async move {
                    bridge_tcp_connection(tcp, reg, port).await;
                });
            }
            Err(e) => {
                tracing::error!("TCP accept error on port {}: {}", port, e);
                break;
            }
        }
    }
}

const UDP_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_PEER_QUEUE_SIZE: usize = 64;

#[derive(Clone)]
struct UdpPeerSession {
    stream_id: u32,
    tx: mpsc::Sender<Bytes>,
}

type UdpPeerSessions = Arc<Mutex<HashMap<SocketAddr, UdpPeerSession>>>;

/// Bind a public UDP port and route every remote peer through an independent
/// multiplexed stream. A distinct stream is important: the client creates one
/// connected local UDP socket per public peer, so replies cannot cross between
/// callers.
pub async fn spawn_udp_port_listener(registry: Arc<AgentRegistry>, bind_addr: String, port: u16) {
    let addr = format!("{}:{}", bind_addr, port);
    let socket = match UdpSocket::bind(&addr).await {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            tracing::error!(%addr, %error, "failed to bind UDP listener");
            return;
        }
    };

    tracing::info!(%addr, "UDP listener active");
    if let Err(error) = serve_udp_socket(socket, registry, port).await {
        tracing::error!(%addr, %error, "UDP listener stopped");
    }
}

/// Serve an already-bound UDP socket. This split keeps the production bind
/// path small and allows an end-to-end test to use an OS-assigned port.
pub async fn serve_udp_socket(
    socket: Arc<UdpSocket>,
    registry: Arc<AgentRegistry>,
    port: u16,
) -> Result<(), std::io::Error> {
    let sessions: UdpPeerSessions = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; star_tunnel::datagram::MAX_UDP_DATAGRAM_LEN];

    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let payload = Bytes::copy_from_slice(&buf[..len]);

        let current = sessions.lock().await.get(&peer).cloned();
        if let Some(session) = current {
            match session.tx.try_send(payload.clone()) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // UDP is lossy by contract. Dropping one overloaded peer's
                    // packet avoids head-of-line blocking every other peer.
                    tracing::warn!(%peer, port, "dropping UDP datagram: peer queue full");
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    remove_udp_peer_if_current(&sessions, peer, session.stream_id).await;
                }
            }
        }

        let Some(mux) = registry.lookup_by_port(port) else {
            continue;
        };
        let stream = match mux.open_stream().await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%peer, port, %error, "failed to open UDP peer stream");
                continue;
            }
        };
        let stream_id = stream.stream_id();
        let (tx, rx) = mpsc::channel(UDP_PEER_QUEUE_SIZE);
        sessions.lock().await.insert(
            peer,
            UdpPeerSession {
                stream_id,
                tx: tx.clone(),
            },
        );

        let peer_socket = socket.clone();
        let peer_sessions = sessions.clone();
        tokio::spawn(async move {
            bridge_udp_peer(peer_socket, peer, stream, rx).await;
            remove_udp_peer_if_current(&peer_sessions, peer, stream_id).await;
        });

        // The channel was just created and is empty, so this cannot block the
        // listener. If the bridge failed immediately, dropping this first
        // datagram is the correct UDP failure behavior.
        let _ = tx.try_send(payload);
    }
}

async fn bridge_udp_peer(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    stream: star_tunnel::MuxStream,
    mut inbound: mpsc::Receiver<Bytes>,
) {
    let (mut reader, writer) = stream.split();
    let idle = tokio::time::sleep(UDP_PEER_IDLE_TIMEOUT);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            maybe_payload = inbound.recv() => {
                let Some(payload) = maybe_payload else { break };
                if star_tunnel::datagram::send_udp_payload(&writer, payload).await.is_err() {
                    break;
                }
                idle.as_mut().reset(tokio::time::Instant::now() + UDP_PEER_IDLE_TIMEOUT);
            }
            result = star_tunnel::datagram::recv_udp_payload(&mut reader) => {
                match result {
                    Ok(Some(payload)) => {
                        if socket.send_to(&payload, peer).await.is_err() {
                            break;
                        }
                        idle.as_mut().reset(tokio::time::Instant::now() + UDP_PEER_IDLE_TIMEOUT);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            _ = &mut idle => break,
        }
    }

    let _ = writer.shutdown().await;
}

async fn remove_udp_peer_if_current(sessions: &UdpPeerSessions, peer: SocketAddr, stream_id: u32) {
    let mut sessions = sessions.lock().await;
    if sessions
        .get(&peer)
        .is_some_and(|session| session.stream_id == stream_id)
    {
        sessions.remove(&peer);
    }
}

fn extract_subdomain(host: &str, domain: &str) -> Option<String> {
    let host = host.split(':').next().unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    host.strip_suffix(&format!(".{domain}"))
        .filter(|sub| !sub.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use star_proto::message::TunnelProtocol;
    use star_tunnel::Multiplexer;
    use star_tunnel::transport::memory;

    #[test]
    fn extract_subdomain_works() {
        assert_eq!(
            extract_subdomain("abc.star.example.com", "star.example.com"),
            Some("abc".to_string())
        );
        assert_eq!(
            extract_subdomain("star.example.com", "star.example.com"),
            None
        );
        assert_eq!(
            extract_subdomain("abc.star.example.com:443", "star.example.com"),
            Some("abc".to_string())
        );
        assert_eq!(
            extract_subdomain("AbC.STAR.example.com.:443", "Star.Example.com."),
            Some("abc".to_string())
        );
    }

    #[test]
    fn forward_request_head_forces_connection_close() {
        // Regression: the agent frames responses by reading until EOF, so it
        // must force the upstream to close after responding. A keep-alive
        // backend (HTTP/1.1 default — e.g. `star serve`'s axum server) hung
        // forever before this. The head forces `connection: close`, drops the
        // inbound keep-alive + (stale) content-length, and preserves the rest;
        // the caller appends the real content-length + blank line.
        let mut headers = HeaderMap::new();
        headers.insert("connection", "keep-alive".parse().unwrap());
        headers.insert("host", "files.a.example.com".parse().unwrap());
        headers.insert("content-length", "999".parse().unwrap()); // stale, must be dropped
        let uri: Uri = "/dir/file.txt?q=1".parse().unwrap();
        let head = build_forward_request_head(&Method::GET, &uri, &headers).to_lowercase();

        assert!(
            head.starts_with("get /dir/file.txt?q=1 http/1.1\r\n"),
            "request line wrong: {head}"
        );
        assert!(head.contains("connection: close\r\n"), "must force close");
        assert_eq!(
            head.matches("connection: ").count(),
            1,
            "exactly one connection header"
        );
        assert!(
            !head.contains("keep-alive"),
            "inbound keep-alive must be dropped"
        );
        assert!(
            !head.contains("content-length"),
            "stale content-length must be dropped (caller appends real one)"
        );
        assert!(!head.contains("999"), "stale inbound content-length leaked");
        assert!(
            head.contains("host: files.a.example.com\r\n"),
            "host preserved"
        );
        assert!(
            head.ends_with("connection: close\r\n"),
            "head ends without the blank line — caller terminates it"
        );
    }

    #[test]
    fn response_head_parse_and_terminator() {
        // Streaming path: parse just the head, drop framing/hop-by-hop headers,
        // and locate the body start so the rest can stream verbatim.
        let raw = b"HTTP/1.1 207 Multi-Status\r\ncontent-type: application/xml\r\ncontent-length: 5\r\nconnection: close\r\nx-foo: bar\r\n\r\nHELLO-BODY";
        let pos = find_header_terminator(raw).expect("terminator present");
        let (status, headers, is_chunked) = parse_response_head(&raw[..pos + 4]);

        assert_eq!(status, StatusCode::from_u16(207).unwrap());
        assert!(!is_chunked, "content-length response is not chunked");
        let has = |k: &str| headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k));
        assert!(has("content-type"), "content-type preserved");
        assert!(has("x-foo"), "arbitrary header preserved");
        assert!(!has("content-length"), "framing header dropped");
        assert!(!has("connection"), "hop-by-hop header dropped");
        // Body begins immediately after the terminator (streamed verbatim).
        assert_eq!(&raw[pos + 4..], b"HELLO-BODY");
    }

    #[test]
    fn response_head_detects_chunked() {
        // A chunked upstream must be flagged so the producer de-chunks the body;
        // the transfer-encoding header itself is still dropped (re-framed by axum).
        let raw =
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n";
        let pos = find_header_terminator(raw).expect("terminator present");
        let (status, headers, is_chunked) = parse_response_head(&raw[..pos + 4]);
        assert_eq!(status, StatusCode::OK);
        assert!(is_chunked, "transfer-encoding: chunked must set is_chunked");
        assert!(
            !headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding")),
            "transfer-encoding header still dropped"
        );
        assert!(
            headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("content-type")),
            "non-framing headers preserved"
        );
    }

    #[test]
    fn no_header_terminator_returns_none() {
        assert!(find_header_terminator(b"HTTP/1.1 200 OK\r\nx: y\r\n").is_none());
    }

    #[tokio::test]
    async fn udp_tunnel_round_trips_multiple_public_peers() {
        let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = {
            let echo = echo.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; star_tunnel::datagram::MAX_UDP_DATAGRAM_LEN];
                loop {
                    let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
                    echo.send_to(&buf[..len], peer).await.unwrap();
                }
            })
        };

        let public = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let public_addr = public.local_addr().unwrap();
        let port = public_addr.port();
        let registry = Arc::new(AgentRegistry::new(
            "udp.test".to_string(),
            port,
            port.checked_add(1).expect("ephemeral port below u16::MAX"),
        ));
        let (client_transport, agent_transport) = memory::pair(256);
        let client_mux = Arc::new(Multiplexer::client(client_transport));
        let agent_mux = Arc::new(Multiplexer::server(agent_transport));
        let info = registry
            .register(
                agent_mux,
                "test-token".to_string(),
                TunnelProtocol::Udp,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(info.assigned_port, Some(port));

        let listener_task = {
            let registry = registry.clone();
            tokio::spawn(async move {
                serve_udp_socket(public, registry, port).await.unwrap();
            })
        };
        let client_task = tokio::spawn(async move {
            while let Ok(stream) = client_mux.accept_stream().await {
                tokio::spawn(async move {
                    star_tunnel::datagram::bridge_udp_stream_to_local(stream, echo_addr)
                        .await
                        .unwrap();
                });
            }
        });

        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload_a = b"peer-a-first";
        // macOS limits UDP datagrams to 9216 bytes by default.
        let payload_len = if cfg!(target_os = "macos") {
            8 * 1024
        } else {
            32 * 1024
        };
        let payload_b = vec![0x5a; payload_len];

        peer_a.send_to(payload_a, public_addr).await.unwrap();
        peer_b.send_to(&payload_b, public_addr).await.unwrap();

        let mut recv_a = vec![0u8; 64 * 1024];
        let mut recv_b = vec![0u8; 64 * 1024];
        let (len_a, _) =
            tokio::time::timeout(Duration::from_secs(3), peer_a.recv_from(&mut recv_a))
                .await
                .expect("peer A response timed out")
                .unwrap();
        let (len_b, _) =
            tokio::time::timeout(Duration::from_secs(3), peer_b.recv_from(&mut recv_b))
                .await
                .expect("peer B response timed out")
                .unwrap();
        assert_eq!(&recv_a[..len_a], payload_a);
        assert_eq!(&recv_b[..len_b], payload_b);

        // Reuse peer A's established stream to prove datagram boundaries and
        // per-peer session state survive more than one request.
        let second = b"peer-a-second";
        peer_a.send_to(second, public_addr).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(3), peer_a.recv_from(&mut recv_a))
            .await
            .expect("peer A second response timed out")
            .unwrap();
        assert_eq!(&recv_a[..len], second);

        listener_task.abort();
        client_task.abort();
        echo_task.abort();
    }
}
