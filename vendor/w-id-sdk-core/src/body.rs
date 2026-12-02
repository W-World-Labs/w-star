//! Bounded upstream response-body reads shared by the SDK HTTP clients.
//!
//! `reqwest`'s `.text()` / `.json()` buffer the entire body: a misbehaving
//! or hostile peer could stream unbounded bytes into the consuming service's
//! memory inside the timeout window. W-ID API payloads — connection tokens,
//! bindings, secret reveals, error envelopes — are small; `RESPONSE_BODY_CAP`
//! is far above any legitimate one.

use std::io::Read as _;

/// Byte cap applied to every upstream response body the SDK reads.
pub(crate) const RESPONSE_BODY_CAP: usize = 256 * 1024;

/// Blocking bounded body read. `reqwest::blocking::Response` implements
/// `std::io::Read`, so `take(cap)` bounds the buffer. A body past the cap is
/// truncated — downstream JSON parsing of the prefix fails, keeping the
/// fail-closed semantics of an unbounded read that would have yielded the
/// same bytes.
pub(crate) fn read_bounded_text<R: std::io::Read>(reader: R) -> std::io::Result<String> {
    let mut buf = Vec::new();
    reader
        .take(RESPONSE_BODY_CAP as u64)
        .read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Blocking bounded JSON read: the body is capped, then parsed. Transport
/// and parse failures both surface as `Err(String)` so callers keep their
/// existing error mapping.
pub(crate) fn read_bounded_json<T: serde::de::DeserializeOwned>(
    response: reqwest::blocking::Response,
) -> Result<T, String> {
    let text = read_bounded_text(response).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("invalid response body: {e}"))
}

/// Async bounded body read for the `credential_ref` resolver: chunk-by-chunk
/// up to the cap, truncating over-cap bodies so the JSON parse fails closed.
pub(crate) async fn read_bounded_text_async(
    mut response: reqwest::Response,
) -> Result<String, reqwest::Error> {
    let mut buf = Vec::new();
    loop {
        let remaining = RESPONSE_BODY_CAP.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        match response.chunk().await? {
            Some(chunk) => buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]),
            None => break,
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounded_text_returns_small_body_verbatim() {
        let body = br#"{"access_token":"tok","n":7}"#.to_vec();
        let text = read_bounded_text(std::io::Cursor::new(body.clone())).unwrap();
        assert_eq!(text, String::from_utf8(body).unwrap());
    }

    #[test]
    fn read_bounded_text_truncates_at_cap() {
        let oversized = vec![b'x'; RESPONSE_BODY_CAP + 4096];
        let text = read_bounded_text(std::io::Cursor::new(oversized)).unwrap();
        assert_eq!(text.len(), RESPONSE_BODY_CAP);
        // The truncated prefix is not parseable — fail closed downstream.
        assert!(serde_json::from_str::<serde_json::Value>(&format!("\"{text}")).is_err());
    }

    #[tokio::test]
    async fn read_bounded_text_async_caps_body() {
        crate::ensure_rustls_crypto_provider();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let oversized = vec![b'x'; RESPONSE_BODY_CAP + 4096];
        std::thread::spawn(move || {
            use std::io::{Read as _, Write};
            let (mut stream, _) = listener.accept().unwrap();
            // Drain the request headers before answering so hyper doesn't see
            // a response racing its still-open request head.
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    oversized.len()
                )
                .as_bytes(),
            );
            let _ = stream.write_all(&oversized);
        });
        let response = reqwest::get(format!("http://{addr}/")).await.unwrap();
        let text = read_bounded_text_async(response).await.unwrap();
        assert_eq!(text.len(), RESPONSE_BODY_CAP);
    }

    #[test]
    fn sdk_response_bodies_are_byte_bounded() {
        // Source pin: response bodies must flow through the bounded helpers —
        // no unbounded `.text()` / `.json::<T>()` / `.json()` reads on
        // responses (request-builder `.json(&payload)` is unaffected).
        let connections = include_str!("connections.rs");
        let credential_ref = include_str!("credential_ref.rs");
        for (file, source) in [
            ("connections.rs", connections),
            ("credential_ref.rs", credential_ref),
        ] {
            let production = source.split("mod tests").next().unwrap_or(source);
            for pattern in [".text()", ".json()", ".json::<"] {
                assert!(
                    !production.contains(pattern),
                    "{file} still reads an upstream body via unbounded `{pattern}`"
                );
            }
        }
    }
}
