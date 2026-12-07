//! Incremental HTTP chunk decoding. Payload is emitted as it arrives, without
//! buffering an entire chunk; incomplete framing stays in the caller's buffer.
use bytes::{Bytes, BytesMut};
use std::io::{Error, ErrorKind, Result};

const MAX_SIZE_LINE: usize = 8 * 1024;
const MAX_TRAILERS: usize = 64 * 1024;

#[derive(Default)]
enum State {
    #[default]
    Size,
    Data(usize),
    DataEnd,
    Trailers,
    Done,
}

#[derive(Default)]
pub struct ChunkDecoder {
    state: State,
    trailer_bytes: usize,
}

impl ChunkDecoder {
    /// Returns a decoded payload, or None when more bytes are needed or done.
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Bytes>> {
        loop {
            match self.state {
                State::Size => {
                    let end = buf.windows(2).position(|w| w == b"\r\n");
                    if end.unwrap_or(buf.len()) > MAX_SIZE_LINE {
                        return Err(invalid("chunk size line too long"));
                    }
                    let Some(end) = end else { return Ok(None) };
                    let hex = buf[..end].split(|&b| b == b';').next().unwrap_or_default();
                    if hex.is_empty() || !hex.iter().all(u8::is_ascii_hexdigit) {
                        return Err(invalid("invalid chunk size"));
                    }
                    let size = usize::from_str_radix(std::str::from_utf8(hex).unwrap(), 16)
                        .map_err(|_| invalid("chunk size overflow"))?;
                    let _ = buf.split_to(end + 2);
                    self.state = if size == 0 {
                        State::Trailers
                    } else {
                        State::Data(size)
                    };
                }
                State::Data(remaining) => {
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    let count = remaining.min(buf.len());
                    self.state = if count == remaining {
                        State::DataEnd
                    } else {
                        State::Data(remaining - count)
                    };
                    return Ok(Some(buf.split_to(count).freeze()));
                }
                State::DataEnd => {
                    if buf.len() < 2 {
                        return Ok(None);
                    }
                    if &buf[..2] != b"\r\n" {
                        return Err(invalid("missing chunk data terminator"));
                    }
                    let _ = buf.split_to(2);
                    self.state = State::Size;
                }
                State::Trailers => {
                    let end = buf.windows(2).position(|w| w == b"\r\n");
                    if self.trailer_bytes + end.unwrap_or(buf.len()) > MAX_TRAILERS {
                        return Err(invalid("chunk trailers too long"));
                    }
                    let Some(end) = end else { return Ok(None) };
                    if end != 0 {
                        let line = &buf[..end];
                        let Some(colon) = line.iter().position(|&b| b == b':') else {
                            return Err(invalid("invalid chunk trailer"));
                        };
                        axum::http::HeaderName::from_bytes(&line[..colon])
                            .map_err(|_| invalid("invalid chunk trailer name"))?;
                        axum::http::HeaderValue::from_bytes(&line[colon + 1..])
                            .map_err(|_| invalid("invalid chunk trailer value"))?;
                    }
                    let _ = buf.split_to(end + 2);
                    self.trailer_bytes += end + 2;
                    if end == 0 {
                        self.state = State::Done;
                    }
                }
                State::Done => return Ok(None),
            }
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}
