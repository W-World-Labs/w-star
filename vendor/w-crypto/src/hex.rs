//! Hex encode / decode.
//!
//! Reconciles the `fn hex_encode` / `fn blob_to_hex` copy-paste (gpullmbench
//! `cli/src/tokenizer.rs`, legacy consumer `src/database.rs`, legacy consumer
//! `extract_images.rs`) — each a hand-rolled
//! `iter().map(|b| format!("{:02x}", b)).collect()`. One tested impl over the
//! `hex` crate replaces three. Output is **lowercase**, matching every copy.

/// Lowercase hex encoding of `bytes` (2 chars per byte, no separator).
pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Decode a hex string (lower- or upper-case, no separators) to bytes.
///
/// Returns [`hex::FromHexError`] on odd length or a non-hex char — the same
/// error type the `hex` crate already surfaces, so a consumer keeps `?`.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, hex::FromHexError> {
    hex::decode(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_known_bytes() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex_encode(b"obscura"), "6f627363757261");
    }

    #[test]
    fn encode_is_lowercase() {
        let h = hex_encode(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(h, "deadbeef");
    }

    #[test]
    fn decode_known_string() {
        assert_eq!(hex_decode("6f627363757261").unwrap(), b"obscura");
    }

    #[test]
    fn decode_accepts_uppercase() {
        assert_eq!(hex_decode("DEADBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn round_trip() {
        let data = b"\x00\x01\x02\xfe\xff some bytes";
        assert_eq!(hex_decode(&hex_encode(data)).unwrap(), data);
    }

    #[test]
    fn decode_rejects_odd_length() {
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn decode_rejects_non_hex() {
        assert!(hex_decode("zz").is_err());
    }
}
