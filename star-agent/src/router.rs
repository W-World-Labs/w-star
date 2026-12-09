use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::{Body, HttpBody},
    extract::State,
    http::{HeaderMap, Method, Request, Response, StatusCode, Uri},
    response::IntoResponse,
};
use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::AppState;
use crate::audit::{AuditRecord, redact_query, truncate_path};
use star_proto::{ControlMessage, message::StreamProtocol};
use star_tunnel::Multiplexer;

/// Tunnel hostnames own their entire path space, including agent API paths.
/// Keep this inside telemetry so proxied reserved paths are still observed.
pub async fn route_tunnel_host(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response<Body> {
    let tunnel_host = req
        .headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| extract_subdomain(host, &state.config.l2_domain).is_some());
    if tunnel_host {
        handle_http_proxy(State(state), req).await.into_response()
    } else {
        next.run(req).await
    }
}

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

/// Own the logical stream through response production and cancellation.
struct HttpStreamCleanup {
    mux: Arc<Multiplexer>,
    stream_id: u32,
    armed: bool,
}

impl HttpStreamCleanup {
    async fn close(mut self) {
        let _ = self.mux.reset_stream(self.stream_id).await;
        self.armed = false;
    }
}

impl Drop for HttpStreamCleanup {
    fn drop(&mut self) {
        if self.armed
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let mux = self.mux.clone();
            let stream_id = self.stream_id;
            runtime.spawn(async move {
                let _ = mux.reset_stream(stream_id).await;
            });
        }
    }
}

/// HTTP reverse proxy: routes inbound requests through the tunnel to the client's local port.
pub async fn handle_http_proxy(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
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
    let expected = req
        .headers()
        .get("x-star-route")
        .and_then(|v| v.to_str().ok());
    if req.headers().get_all("x-star-route").iter().count() > 1
        || (req.headers().contains_key("x-star-route") && expected.is_none())
    {
        return (StatusCode::BAD_REQUEST, "invalid route identity").into_response();
    }
    let (mux, served_fence) = match state.registry.lookup_fenced(&subdomain, expected) {
        Some(route) => route,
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
    req.headers_mut().remove("x-star-route");

    let request_version = req.version();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();

    let websocket_upgrade = method == Method::GET
        && request_version == axum::http::Version::HTTP_11
        && websocket_upgrade_headers(&headers);
    let Some(mut head) = build_forward_request_head(&method, &uri, &headers, websocket_upgrade)
    else {
        return (StatusCode::BAD_REQUEST, "invalid connection header").into_response();
    };
    let on_upgrade = if websocket_upgrade {
        if headers.contains_key(axum::http::header::TRANSFER_ENCODING)
            || headers
                .get_all(axum::http::header::CONTENT_LENGTH)
                .iter()
                .any(|value| value != "0")
        {
            return (
                StatusCode::BAD_REQUEST,
                "WebSocket handshake must not have a body",
            )
                .into_response();
        }
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    // Open a stream to the client
    let stream = match mux.open_stream().await {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_GATEWAY, "failed to open tunnel stream").into_response(),
    };

    // Split the tunnel stream so uploads and upstream responses can progress
    // independently. The reader moves into the response-body task afterward.
    let stream_cleanup = HttpStreamCleanup {
        mux: mux.clone(),
        stream_id: stream.stream_id(),
        armed: true,
    };
    let (mut sreader, swriter) = stream.split();

    // Stream both known and unknown lengths without collecting the body.
    // The head requests upstream connection closure and strips hop-specific
    // framing headers; outbound body framing is added below.
    let inbound_len = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| req.body().is_end_stream().then_some(0));

    let mut req_bytes: u64 = 0;
    let mut upload_complete = false;
    // Read the response while uploading: an origin may reject an upload before
    // consuming its body. A final response cancels the remaining upload; no
    // detached request task may keep forwarding after the handler finishes.
    let parsed = {
        let upload = async {
            let mut body_stream = req.into_body().into_data_stream();

            if let Some(len) = inbound_len {
                // Stream path: forward the inbound content-length, then pipe body
                // frames straight through — uploads of any size, no agent buffering.
                head.extend_from_slice(format!("content-length: {len}\r\n\r\n").as_bytes());
                if write_tunnel_chunked(&swriter, &head).await.is_err() {
                    return Err((StatusCode::BAD_GATEWAY, "failed to write to tunnel"));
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
                        return Err((StatusCode::BAD_GATEWAY, "tunnel write failed mid-body"));
                    }
                }
                // We committed `content-length: len`; if the inbound body ended/aborted
                // short, the origin would block forever waiting for the missing bytes.
                // Reset the stream on failure instead of waiting for a response
                // that the origin cannot produce.
                if truncated || req_bytes < len {
                    return Err((StatusCode::BAD_GATEWAY, "request body truncated"));
                }
            } else {
                // Reframe decoded body data as HTTP/1.1 chunks. Forward the
                // head immediately so an origin can reject a paused upload.
                // Retain the unknown-length limit without a body-sized buffer.
                head.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
                if write_tunnel_chunked(&swriter, &head).await.is_err() {
                    return Err((StatusCode::BAD_GATEWAY, "failed to write to tunnel"));
                }
                while let Some(chunk) = body_stream.next().await {
                    let chunk = match chunk {
                        Ok(c) => c,
                        Err(_) => {
                            return Err((StatusCode::BAD_GATEWAY, "request body truncated"));
                        }
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    req_bytes += chunk.len() as u64;
                    if req_bytes > 256 * 1024 * 1024 {
                        return Err((StatusCode::PAYLOAD_TOO_LARGE, "request body too large"));
                    }
                    // Keep each HTTP chunk in one bounded mux write. Tiny
                    // framing-only frames waste receive credits and can arrive
                    // at the origin after it has already rejected the request.
                    for piece in chunk.chunks(TUNNEL_WRITE_CHUNK - 32) {
                        let mut framed = format!("{:x}\r\n", piece.len()).into_bytes();
                        framed.extend_from_slice(piece);
                        framed.extend_from_slice(b"\r\n");
                        if swriter.write(&framed).await.is_err() {
                            return Err((StatusCode::BAD_GATEWAY, "tunnel write failed mid-body"));
                        }
                    }
                }
                if write_tunnel_chunked(&swriter, b"0\r\n\r\n").await.is_err() {
                    return Err((StatusCode::BAD_GATEWAY, "tunnel write failed mid-body"));
                }
            }

            upload_complete = true;
            Ok::<(), (StatusCode, &str)>(())
        };
        let response = async {
            const MAX_HEAD: usize = 64 * 1024;
            let mut head_buf: Vec<u8> = Vec::with_capacity(8 * 1024);
            let mut tmp = vec![0u8; 64 * 1024];
            let mut head_bytes = 0;
            loop {
                if let Some(pos) = find_header_terminator(&head_buf) {
                    let end = pos + 4;
                    head_bytes += end;
                    if head_bytes > MAX_HEAD {
                        break None;
                    }
                    let Some((status, headers, framing)) = parse_response_head(&head_buf[..end])
                    else {
                        break None;
                    };
                    if status == StatusCode::SWITCHING_PROTOCOLS && !websocket_upgrade {
                        break None;
                    }
                    if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
                        head_buf.drain(..end);
                        continue;
                    }
                    break Some((
                        status,
                        headers,
                        framing,
                        Bytes::copy_from_slice(&head_buf[end..]),
                    ));
                }
                if head_bytes + head_buf.len() >= MAX_HEAD {
                    break None;
                }
                match sreader.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => head_buf.extend_from_slice(&tmp[..n]),
                }
            }
        };
        tokio::pin!(response);
        tokio::select! {
            biased;
            parsed = &mut response => Ok(parsed),
            result = upload => match result {
                Ok(()) => Ok(response.await),
                Err(error) => Err(error),
            },
        }
    };
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            stream_cleanup.close().await;
            return error.into_response();
        }
    };
    let Some((status, resp_headers, framing, leftover)) = parsed else {
        stream_cleanup.close().await;
        return (
            StatusCode::BAD_GATEWAY,
            "invalid or incomplete upstream response head",
        )
            .into_response();
    };

    let no_body = method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;

    let audit = state.audit.clone();
    let wid_sub = state.registry.wid_sub_for_subdomain(&subdomain);
    let audit_path = truncate_path(&redact_query(
        uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/"),
    ));
    let status_u16 = status.as_u16();
    let audit_subdomain = subdomain.clone();
    let audit_method = method.to_string();
    let audit_host = host.clone();
    let record_audit = move |req_bytes, resp_bytes| {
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
    };
    if let Some(on_upgrade) = on_upgrade.filter(|_| status == StatusCode::SWITCHING_PROTOCOLS) {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = status;
        *response.headers_mut() = resp_headers;
        response.headers_mut().remove("x-star-route");
        if let Some(fence) = served_fence
            && let Ok(value) = fence.parse()
        {
            response.headers_mut().insert("x-star-route", value);
        }
        tokio::spawn(async move {
            let mut sent_bytes = req_bytes;
            let mut received_bytes = 0;
            let result: Result<(), star_tunnel::TunnelError> = async {
                let upgraded = tokio::time::timeout(Duration::from_secs(5), on_upgrade)
                    .await
                    .map_err(|_| {
                        star_tunnel::TunnelError::Transport("HTTP upgrade timed out".into())
                    })?
                    .map_err(|error| star_tunnel::TunnelError::Transport(error.to_string()))?;
                let (mut public_read, mut public_write) =
                    tokio::io::split(hyper_util::rt::TokioIo::new(upgraded));
                let to_public = async {
                    public_write.write_all(&leftover).await?;
                    received_bytes += leftover.len() as u64;
                    let mut buffer = [0; TUNNEL_WRITE_CHUNK];
                    loop {
                        let count = sreader.read(&mut buffer).await?;
                        if count == 0 {
                            public_write.shutdown().await?;
                            return Ok::<(), star_tunnel::TunnelError>(());
                        }
                        public_write.write_all(&buffer[..count]).await?;
                        received_bytes += count as u64;
                    }
                };
                let to_origin = async {
                    let mut buffer = [0; TUNNEL_WRITE_CHUNK];
                    loop {
                        let count = public_read.read(&mut buffer).await?;
                        if count == 0 {
                            return swriter.shutdown().await;
                        }
                        swriter.write(&buffer[..count]).await?;
                        sent_bytes += count as u64;
                    }
                };
                tokio::try_join!(to_public, to_origin).map(|_| ())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "upgraded HTTP connection ended");
            }
            stream_cleanup.close().await;
            record_audit(sent_bytes, received_bytes);
        });
        return response;
    }
    // Stream the ordinary response body; retain the same audit and stream
    // cleanup ownership for both HTTP responses and upgraded connections.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    tokio::spawn(async move {
        let mut resp_bytes: u64 = 0;
        let result: std::io::Result<()> = async {
            if no_body {
                return Ok(());
            }
            if framing == ResponseFraming::Chunked {
                let mut decoder = crate::dechunker::ChunkDecoder::default();
                let mut acc = bytes::BytesMut::from(leftover.as_ref());
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    while let Some(payload) = decoder.decode(&mut acc)? {
                        resp_bytes += payload.len() as u64;
                        tx.send(Ok(payload)).await.map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "public client closed",
                            )
                        })?;
                    }
                    if decoder.is_done() {
                        return Ok(());
                    }
                    let n = tokio::select! {
                        _ = tx.closed() => return Ok(()),
                        result = sreader.read(&mut buf) => result.map_err(std::io::Error::other)?,
                    };
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "truncated chunked response",
                        ));
                    }
                    acc.extend_from_slice(&buf[..n]);
                }
            }
            let mut remaining = match framing {
                ResponseFraming::Length(length) => Some(length),
                _ => None,
            };
            let mut pending = leftover;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if remaining == Some(0) {
                    return Ok(());
                }
                if pending.is_empty() {
                    let n = tokio::select! {
                        _ = tx.closed() => return Ok(()),
                        result = sreader.read(&mut buf) => result.map_err(std::io::Error::other)?,
                    };
                    if n == 0 {
                        return if remaining.is_some() {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "upstream response shorter than content-length",
                            ))
                        } else {
                            Ok(())
                        };
                    }
                    pending = Bytes::copy_from_slice(&buf[..n]);
                }
                if let Some(left) = remaining.as_mut() {
                    let count = (*left).min(pending.len() as u64) as usize;
                    pending.truncate(count);
                    *left -= count as u64;
                }
                resp_bytes += pending.len() as u64;
                tx.send(Ok(pending)).await.map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "public client closed")
                })?;
                pending = Bytes::new();
            }
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "upstream response body failed");
            let _ = tx.send(Err(error)).await;
        }
        // Release the client's bridge.
        stream_cleanup.close().await;
        record_audit(req_bytes, resp_bytes);
    });

    let mut builder = Response::builder().status(status);
    if !upload_complete
        && matches!(
            request_version,
            axum::http::Version::HTTP_10 | axum::http::Version::HTTP_11
        )
    {
        // Unread request bytes must not become the next request on this socket.
        builder = builder.header(axum::http::header::CONNECTION, "close");
    }
    if let ResponseFraming::Length(length) = framing
        && status != StatusCode::NO_CONTENT
    {
        builder = builder.header(axum::http::header::CONTENT_LENGTH, length);
    }
    if status.is_server_error() {
        builder = builder.extension(star_telemetry::ProxyErrorKind("tunnel_upstream_error"));
    }
    let mut has_ct = false;
    for (name, value) in &resp_headers {
        if name.as_str().eq_ignore_ascii_case("x-star-route") {
            continue;
        }
        if name.as_str().eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        builder = builder.header(name, value);
    }
    if !has_ct {
        builder = builder.header("content-type", "application/octet-stream");
    }
    if let Some(fence) = served_fence {
        builder = builder.header("x-star-route", fence);
    }
    builder
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| (StatusCode::BAD_GATEWAY, "bad upstream response").into_response())
}

/// Build a raw HTTP/1.1 request head while preserving opaque field values.
/// The caller adds the body length after stripping hop-specific/original framing
/// headers. Request connection closure to release the local origin promptly.
fn build_forward_request_head(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    websocket_upgrade: bool,
) -> Option<Vec<u8>> {
    let mut headers = headers.clone();
    strip_forwarding_headers(&mut headers)?;
    let mut raw = format!("{} {} HTTP/1.1\r\n", method, uri).into_bytes();
    for (name, value) in &headers {
        raw.extend_from_slice(name.as_str().as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend_from_slice(value.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    // Rebuild only the negotiated upgrade fields after stripping hop headers.
    if websocket_upgrade {
        raw.extend_from_slice(b"connection: upgrade\r\nupgrade: websocket\r\n");
    } else {
        raw.extend_from_slice(b"connection: close\r\n");
    }
    Some(raw)
}

/// Find the `\r\n\r\n` header terminator, returning the index of its first byte.
fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn websocket_upgrade_headers(headers: &HeaderMap) -> bool {
    let mut protocols = headers.get_all(axum::http::header::UPGRADE).iter();
    protocols
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && protocols.next().is_none()
        && headers
            .get_all(axum::http::header::CONNECTION)
            .iter()
            .any(|value| {
                value
                    .as_bytes()
                    .split(|&b| b == b',')
                    .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
            })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFraming {
    Chunked,
    Length(u64),
    UntilClose,
}

/// Parse a complete HTTP/1 response head with the existing HTTP parser. Keep
/// opaque header values and repeated fields, but remove connection-level and
/// framing headers because Axum frames the decoded body for the public client.
fn parse_response_head(head: &[u8]) -> Option<(StatusCode, HeaderMap, ResponseFraming)> {
    let mut slots = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut slots);
    if response.parse(head).ok()? != httparse::Status::Complete(head.len()) {
        return None;
    }
    let status = StatusCode::from_u16(response.code?).ok()?;
    if status.as_u16() >= 600 {
        return None;
    }
    let mut headers = HeaderMap::new();
    let mut is_chunked = false;
    let mut content_length = None;
    for header in response.headers {
        let name = axum::http::HeaderName::from_bytes(header.name.as_bytes()).ok()?;
        let value = axum::http::HeaderValue::from_bytes(header.value).ok()?;
        if name == axum::http::header::TRANSFER_ENCODING {
            // Unsupported transfer codings cannot be silently stripped: their
            // bytes would otherwise be presented as a decoded entity body.
            if is_chunked || !value.to_str().ok()?.trim().eq_ignore_ascii_case("chunked") {
                return None;
            }
            is_chunked = true;
        }
        if name == axum::http::header::CONTENT_LENGTH {
            let raw = value.to_str().ok()?;
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let length = raw.parse::<u64>().ok()?;
            if content_length.is_some_and(|previous| previous != length) {
                return None;
            }
            content_length = Some(length);
        }
        headers.append(name, value);
    }
    if is_chunked && content_length.is_some() {
        return None;
    }
    let upgrade = status == StatusCode::SWITCHING_PROTOCOLS;
    if upgrade
        && (response.version != Some(1)
            || !websocket_upgrade_headers(&headers)
            || is_chunked
            || content_length.is_some())
    {
        return None;
    }
    strip_forwarding_headers(&mut headers)?;
    if upgrade {
        headers.insert(axum::http::header::CONNECTION, "upgrade".parse().ok()?);
        headers.insert(axum::http::header::UPGRADE, "websocket".parse().ok()?);
    }
    let framing = if is_chunked {
        ResponseFraming::Chunked
    } else if let Some(length) = content_length {
        ResponseFraming::Length(length)
    } else {
        ResponseFraming::UntilClose
    };
    Some((status, headers, framing))
}

/// Strip connection-specific fields and the body framing that this proxy rebuilds.
fn strip_forwarding_headers(headers: &mut HeaderMap) -> Option<()> {
    // Connection may name additional fields which apply to this hop only.
    let connection_fields: Vec<_> = headers
        .get_all(axum::http::header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .map(|field| field.trim_ascii())
        .filter(|field| !field.is_empty())
        .map(|field| axum::http::HeaderName::from_bytes(field).ok())
        .collect::<Option<_>>()?;
    for field in connection_fields {
        headers.remove(field);
    }
    for name in [
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Some(())
}

/// Serve a bound public TCP port for one tunnel. Peer tasks share its lifetime.
pub async fn serve_tcp_listener(
    listener: tokio::net::TcpListener,
    mux: Arc<Multiplexer>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let mut peers = tokio::task::JoinSet::new();
    let result = loop {
        tokio::select! {
            _ = &mut stop => break Ok(()),
            _ = peers.join_next(), if !peers.is_empty() => {}
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => break Err(error),
                };
                let mux = mux.clone();
                peers.spawn(async move {
                    if let Ok(stream) = mux.open_stream().await {
                        let stream_id = stream.stream_id();
                        if mux.send_control(ControlMessage::NewStream {
                            stream_id,
                            remote_addr: peer.to_string(),
                            protocol: StreamProtocol::Tcp,
                        }).await.is_err() {
                            let _ = mux.reset_stream(stream_id).await;
                            return;
                        }
                        if stream.bridge_tcp(tcp).await.is_err() {
                            let _ = mux.reset_stream(stream_id).await;
                        }
                    }
                });
            }
        }
    };
    peers.shutdown().await;
    result
}

const UDP_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_PEER_QUEUE_SIZE: usize = 64;

#[derive(Clone)]
struct UdpPeerSession {
    stream_id: u32,
    tx: mpsc::Sender<Bytes>,
}

type UdpPeerSessions = Arc<Mutex<HashMap<SocketAddr, UdpPeerSession>>>;

/// Serve a bound public UDP port for one tunnel. Each public peer gets its own
/// multiplexed stream and all peer tasks stop before the listener exits.
pub async fn serve_udp_socket(
    socket: Arc<UdpSocket>,
    mux: Arc<Multiplexer>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let sessions: UdpPeerSessions = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; star_tunnel::datagram::MAX_UDP_DATAGRAM_LEN];

    let mut peers = tokio::task::JoinSet::new();
    let result = loop {
        let received = tokio::select! {
            _ = &mut stop => break Ok(()),
            _ = peers.join_next(), if !peers.is_empty() => continue,
            received = socket.recv_from(&mut buf) => received,
        };
        let (len, peer) = match received {
            Ok(datagram) => datagram,
            Err(error) => break Err(error),
        };
        let payload = Bytes::copy_from_slice(&buf[..len]);

        let current = sessions.lock().await.get(&peer).cloned();
        if let Some(session) = current {
            match session.tx.try_send(payload.clone()) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // UDP is lossy by contract. Dropping one overloaded peer's
                    // packet avoids head-of-line blocking every other peer.
                    tracing::warn!(%peer, "dropping UDP datagram: peer queue full");
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    remove_udp_peer_if_current(&sessions, peer, session.stream_id).await;
                }
            }
        }

        let stream = match mux.open_stream().await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%peer, %error, "failed to open UDP peer stream");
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
        let peer_mux = mux.clone();
        peers.spawn(async move {
            bridge_udp_peer(peer_socket, peer, stream, rx).await;
            // UDP has no half-close: idle/error completion releases both sides.
            let _ = peer_mux.reset_stream(stream_id).await;
            remove_udp_peer_if_current(&peer_sessions, peer, stream_id).await;
        });

        // The channel was just created and is empty, so this cannot block the
        // listener. If the bridge failed immediately, dropping this first
        // datagram is the correct UDP failure behavior.
        let _ = tx.try_send(payload);
    };
    peers.shutdown().await;
    result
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
    use crate::registry::AgentRegistry;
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
        let head = String::from_utf8(
            build_forward_request_head(&Method::GET, &uri, &headers, false).unwrap(),
        )
        .unwrap()
        .to_lowercase();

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
        let (status, headers, framing) = parse_response_head(&raw[..pos + 4]).unwrap();

        assert_eq!(status, StatusCode::from_u16(207).unwrap());
        assert_eq!(framing, ResponseFraming::Length(5));
        let has = |k: &str| {
            headers
                .iter()
                .any(|(n, _)| n.as_str().eq_ignore_ascii_case(k))
        };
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
        let (status, headers, framing) = parse_response_head(&raw[..pos + 4]).unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(framing, ResponseFraming::Chunked);
        assert!(
            !headers
                .iter()
                .any(|(n, _)| n.as_str().eq_ignore_ascii_case("transfer-encoding")),
            "transfer-encoding header still dropped"
        );
        assert!(
            headers
                .iter()
                .any(|(n, _)| n.as_str().eq_ignore_ascii_case("content-type")),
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
                agent_mux.clone(),
                "test-token".to_string(),
                TunnelProtocol::Udp,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(info.assigned_port, Some(port));

        let (listener_stop, stopped) = tokio::sync::oneshot::channel();
        let listener_task = tokio::spawn(async move {
            serve_udp_socket(public, agent_mux, stopped).await.unwrap();
        });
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

        drop(listener_stop);
        listener_task.await.unwrap();
        client_task.abort();
        echo_task.abort();
    }
}
