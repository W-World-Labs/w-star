//! RFC 7230 §4.1 chunked-transfer-encoding 流式解帧器。无状态：从缓冲解一个 chunk，
//! 跨 read 边界的半截 chunk 由调用方续缓冲（返回 None = 需要更多字节）。
use std::ops::Range;

/// 解出 buf 起始处的一个 chunk。
/// Some((consumed, Some(range))) = 数据 chunk；Some((consumed, None)) = 终止 chunk(EOF)；None = 字节不足。
pub fn dechunk_one(buf: &[u8]) -> Option<(usize, Option<Range<usize>>)> {
    let size_line_end = find_crlf(buf)?;
    let size_str = &buf[..size_line_end];
    let hex = size_str.split(|&b| b == b';').next().unwrap_or(size_str);
    let size = parse_hex_usize(hex)?;
    let data_start = size_line_end + 2;
    if size == 0 {
        return Some((data_start, None));
    }
    let data_end = data_start + size;
    let frame_end = data_end + 2; // chunk-data 后的 CRLF
    if buf.len() < frame_end {
        return None;
    }
    Some((frame_end, Some(data_start..data_end)))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_hex_usize(b: &[u8]) -> Option<usize> {
    if b.is_empty() {
        return None;
    }
    usize::from_str_radix(std::str::from_utf8(b).ok()?.trim(), 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_chunk() {
        let b = b"5\r\nHello\r\n";
        let (c, r) = dechunk_one(b).unwrap();
        assert_eq!(c, b.len());
        assert_eq!(&b[r.unwrap()], b"Hello");
    }

    #[test]
    fn terminator() {
        assert_eq!(dechunk_one(b"0\r\n\r\n").unwrap().1, None);
    }

    #[test]
    fn half_size_line() {
        assert!(dechunk_one(b"5\r").is_none());
    }

    #[test]
    fn bad_hex() {
        assert!(dechunk_one(b"zz\r\n").is_none());
    }

    #[test]
    fn chunk_ext_skipped() {
        let b = b"5;name=v\r\nHello\r\n";
        let (_, r) = dechunk_one(b).unwrap();
        assert_eq!(&b[r.unwrap()], b"Hello");
    }

    #[test]
    fn data_not_complete() {
        assert!(dechunk_one(b"5\r\nHel").is_none());
    }
}
