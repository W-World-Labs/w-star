//! End-to-end regression for chunked-response de-framing (stage-0 缺陷1).
//!
//! Before the fix, the agent relayed `transfer-encoding: chunked` upstream
//! bodies verbatim, so the public client received the raw chunk framing
//! (`5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n`) instead of the decoded payload —
//! silent body corruption. This test stands up a real `star_tunnel` mux pair
//! (the same transport the agent uses), has a mock origin reply with a chunked
//! HTTP response, and drives the agent-side producer loop to prove the public
//! client receives exactly `Hello World`.
//!
//! ## Which layer this covers
//!
//! `star-agent` ships only a `[[bin]]` target (no `lib`), so an integration
//! test in `tests/` cannot import the bin-private `router`/`dechunker` modules.
//! Two layers are therefore tested at two places:
//!
//!  * **`dechunk_one` boundaries** — inline `#[cfg(test)]` unit tests in
//!    `src/dechunker.rs` (one_chunk / terminator / half_size_line / bad_hex /
//!    chunk_ext_skipped / data_not_complete).
//!  * **`parse_response_head` chunked detection** — inline unit tests in
//!    `src/router.rs` (`response_head_detects_chunked`).
//!  * **transport-level end-to-end (this file)** — the exact `parse_response_head`
//!    + dechunk producer-loop pipeline the router runs, exercised over a live
//!      `transport::memory::pair` + `Multiplexer`. Because the bin module is not
//!      importable, the pipeline under test is a faithful mirror of
//!      `router.rs::handle_http_proxy`'s response producer; it asserts the relayed
//!      bytes equal the decoded payload (`Hello World`), reproducing/closing the
//!      corruption bug at the byte level over the real tunnel substrate.

use std::ops::Range;

use bytes::{Bytes, BytesMut};
use star_tunnel::{Multiplexer, transport::memory};

// ── Mirrors of the bin-private logic under test (kept byte-identical) ────────

/// Mirror of `src/dechunker.rs::dechunk_one` (verified against its inline unit
/// tests). RFC 7230 §4.1 single-chunk peel.
fn dechunk_one(buf: &[u8]) -> Option<(usize, Option<Range<usize>>)> {
    let size_line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let size_str = &buf[..size_line_end];
    let hex = size_str.split(|&b| b == b';').next().unwrap_or(size_str);
    if hex.is_empty() {
        return None;
    }
    let size = usize::from_str_radix(std::str::from_utf8(hex).ok()?.trim(), 16).ok()?;
    let data_start = size_line_end + 2;
    if size == 0 {
        return Some((data_start, None));
    }
    let data_end = data_start + size;
    let frame_end = data_end + 2;
    if buf.len() < frame_end {
        return None;
    }
    Some((frame_end, Some(data_start..data_end)))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Mirror of `parse_response_head`'s chunked detection: returns the body offset
/// and whether transfer-encoding was chunked.
fn split_head(head_buf: &[u8]) -> (usize, bool) {
    let term = find_header_terminator(head_buf).expect("head terminator");
    let head = &head_buf[..term + 4];
    let head_str = String::from_utf8_lossy(head);
    let mut is_chunked = false;
    for line in head_str.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }
    (term + 4, is_chunked)
}

/// Drive the agent-side response producer (the loop in `handle_http_proxy`):
/// read the head, then either de-chunk or relay verbatim. Returns the bytes the
/// public client would receive.
async fn relay_through_agent(upstream: &[u8]) -> Vec<u8> {
    // Stand up a live tunnel: `server` mux = agent side, `client` mux = origin.
    let (a, b) = memory::pair(64);
    let agent_mux = Multiplexer::server(a);
    let origin_mux = Multiplexer::client(b);

    let upstream_owned = upstream.to_vec();

    // Origin task: accept the agent's stream, then send the raw HTTP response
    // (head + chunked body) and close (Close frame → EOF on the agent reader).
    let origin = tokio::spawn(async move {
        let stream = origin_mux.accept_stream().await.unwrap();
        let (_r, w) = stream.split();
        // Send in two writes to span a read boundary (head, then body), proving
        // the producer accumulates across reads.
        let split = find_header_terminator(&upstream_owned).unwrap() + 4;
        w.write(&upstream_owned[..split]).await.unwrap();
        w.write(&upstream_owned[split..]).await.unwrap();
        w.shutdown().await.unwrap();
        // Keep the mux event loop alive until the agent has drained everything.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    });

    // Agent side: open the stream to the origin (a real Data frame triggers the
    // origin's accept), then run the production response pipeline.
    let stream = agent_mux.open_stream().await.unwrap();
    let (mut sreader, swriter) = stream.split();
    // A trigger byte so the origin's `accept_stream` fires (mux accepts on first
    // inbound data frame for an unknown stream id).
    swriter
        .write(b"GET / HTTP/1.1\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();

    // ── Read the response head (mirrors handle_http_proxy) ──
    let mut head_buf: Vec<u8> = Vec::new();
    let mut body_start = None;
    let mut tmp = vec![0u8; 64 * 1024];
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
    }
    let bs = body_start.expect("response head terminated");
    let (_bs2, is_chunked) = split_head(&head_buf[..bs]);
    let leftover = Bytes::copy_from_slice(&head_buf[bs..]);

    // ── Producer loop (mirrors handle_http_proxy's tokio::spawn body) ──
    let mut out: Vec<u8> = Vec::new();
    if is_chunked {
        let mut acc = BytesMut::new();
        acc.extend_from_slice(&leftover);
        let mut buf = vec![0u8; 64 * 1024];
        'outer: loop {
            loop {
                match dechunk_one(&acc) {
                    Some((consumed, Some(range))) => {
                        out.extend_from_slice(&acc[range]);
                        let _ = acc.split_to(consumed);
                    }
                    Some((_, None)) => break 'outer,
                    None => {
                        if find_crlf(&acc).is_some() {
                            break 'outer; // malformed framing
                        }
                        break; // partial — read more
                    }
                }
            }
            match sreader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => acc.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
    } else {
        out.extend_from_slice(&leftover);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match sreader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
    }

    origin.await.unwrap();
    out
}

#[tokio::test]
async fn chunked_response_is_dechunked_end_to_end() {
    let upstream =
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
    let received_body = relay_through_agent(upstream).await;
    assert_eq!(
        received_body, b"Hello World",
        "chunk framing must be de-framed before reaching the public client"
    );
}

#[tokio::test]
async fn non_chunked_response_relayed_verbatim() {
    // The non-chunked path must be byte-for-byte unchanged: body relayed as-is.
    let upstream =
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 11\r\n\r\nHello World";
    let received_body = relay_through_agent(upstream).await;
    assert_eq!(
        received_body, b"Hello World",
        "non-chunked body relayed verbatim"
    );
}
