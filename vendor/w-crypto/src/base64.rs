//! Standard Base64 encode / decode (padded).
//!
//! Reconciles the `fn base64_encode` / `fn base64_decode` copy-paste — w-monitor
//! `command/filesystem.rs`, omnitranslate `translate-server/src/main.rs`, w-cli
//! `cli.rs` — each a hand-rolled standard-alphabet
//! (`A-Za-z0-9+/`) loop with `=` padding. Backed by the audited `base64` crate's
//! `STANDARD` engine, which is the exact alphabet + padding those copies emit.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

/// Standard Base64 (alphabet `A-Za-z0-9+/`, `=`-padded) encoding of `bytes`.
pub fn base64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decode standard Base64 (padded) `input` to bytes.
///
/// Returns [`base64::DecodeError`] on an invalid char / bad padding — the same
/// error type the `base64` crate surfaces (so consumers keep `?`). Whitespace is
/// NOT stripped here; trim at the call site if your input may contain newlines
/// (the omnitranslate / w-monitor copies that filtered whitespace can do so
/// before calling, keeping this fn a faithful 1:1 of the engine).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4648 §10 standard Base64 test vectors.
    #[test]
    fn encode_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn decode_rfc4648_vectors() {
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
    }

    #[test]
    fn uses_standard_alphabet_plus_slash() {
        // 0xFB 0xFF 0xFE encodes to "+//+" under the STANDARD alphabet.
        assert_eq!(base64_encode(&[0xfb, 0xff, 0xfe]), "+//+");
    }

    #[test]
    fn round_trip_binary() {
        let data: Vec<u8> = (0u8..=255).collect();
        assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
    }

    #[test]
    fn decode_rejects_invalid() {
        assert!(base64_decode("not valid base64!!!").is_err());
    }
}
