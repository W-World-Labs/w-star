//! Tunnel-level response relay checks using the production chunk decoder.
//! Full Agent HTTP behavior is also exercised by the manual wire smoke checks.
use bytes::{Bytes, BytesMut};
use star_tunnel::{Multiplexer, transport::memory};
#[path = "../src/dechunker.rs"]
mod dechunker;
use dechunker::ChunkDecoder;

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
        let mut decoder = ChunkDecoder::default();
        loop {
            while let Some(payload) = decoder.decode(&mut acc).unwrap() {
                out.extend_from_slice(&payload);
            }
            if decoder.is_done() {
                break;
            }
            let n = sreader.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "truncated chunked response");
            acc.extend_from_slice(&buf[..n]);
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

// Existing decoder checks live here so the production implementation is tested
// directly rather than duplicated in this integration target.
#[test]
fn one_chunk() {
    let mut decoder = ChunkDecoder::default();
    let mut buf = BytesMut::from(b"5\r\nHello\r\n".as_slice());
    assert_eq!(decoder.decode(&mut buf).unwrap().unwrap(), "Hello");
    assert!(decoder.decode(&mut buf).unwrap().is_none());
    assert!(buf.is_empty());
}
#[test]
fn terminator() {
    let mut decoder = ChunkDecoder::default();
    assert!(
        decoder
            .decode(&mut BytesMut::from(b"0\r\n\r\n".as_slice()))
            .unwrap()
            .is_none()
    );
    assert!(decoder.is_done());
}
#[test]
fn half_size_line() {
    assert!(
        ChunkDecoder::default()
            .decode(&mut BytesMut::from(b"5\r".as_slice()))
            .unwrap()
            .is_none()
    );
}
#[test]
fn bad_hex() {
    assert!(
        ChunkDecoder::default()
            .decode(&mut BytesMut::from(b"zz\r\n".as_slice()))
            .is_err()
    );
}
#[test]
fn chunk_ext_skipped() {
    assert_eq!(
        ChunkDecoder::default()
            .decode(&mut BytesMut::from(b"5;name=v\r\nHello\r\n".as_slice()))
            .unwrap()
            .unwrap(),
        "Hello"
    );
}
#[test]
fn data_not_complete() {
    let mut decoder = ChunkDecoder::default();
    let mut buf = BytesMut::from(b"5\r\nHel".as_slice());
    assert_eq!(decoder.decode(&mut buf).unwrap().unwrap(), "Hel");
    assert!(decoder.decode(&mut buf).unwrap().is_none());
    buf.extend_from_slice(b"lo\r\n0\r\n\r\n");
    assert_eq!(decoder.decode(&mut buf).unwrap().unwrap(), "lo");
    assert!(decoder.decode(&mut buf).unwrap().is_none());
    assert!(decoder.is_done());
}
