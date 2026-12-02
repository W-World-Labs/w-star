//! SHA-256 → lowercase-hex digest.
//!
//! Reconciles the `fn sha256_hex` copy-paste found in 12+ files across legacy consumer
//! (8 files), w-radar (3), OneMan-erp, gpullmbench, legacy consumer,
//! omni-nvr, w-cli, legacy consumer. Every copy emits **lowercase** hex via one of
//! `format!("{:x}", finalize())`, `hex::encode(finalize())`, or
//! `iter().map(|b| format!("{:02x}", b))` — all byte-identical — so these are a
//! drop-in replacement that cannot change a previously stored digest.

use sha2::{Digest, Sha256};

/// Raw SHA-256 digest of `bytes` (32 bytes).
///
/// The building block both hex helpers sit on, exposed for the consumers that
/// want the raw digest (e.g. to slice the first N bytes, or feed another step).
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// SHA-256 of `bytes`, lowercase hex (64 chars).
///
/// The 8+-project majority signature: `pub fn sha256_hex(bytes: &[u8]) -> String`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 of `input`'s UTF-8 bytes, lowercase hex (64 chars).
///
/// The `&str` variant (gpullmbench `cli/src/tokenizer.rs`, w-radar test
/// support): `pub fn sha256_hex(input: &str) -> String`. Renamed `_str` because
/// Rust has no name overloading; identical output to `sha256_hex(input.as_bytes())`.
pub fn sha256_hex_str(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    // NIST FIPS-180-2 known-answer vector: SHA-256("abc").
    const ABC_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    // SHA-256("") — the empty-input vector.
    const EMPTY_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn sha256_hex_abc_matches_nist_vector() {
        assert_eq!(sha256_hex(b"abc"), ABC_HEX);
    }

    #[test]
    fn sha256_hex_empty_matches_vector() {
        assert_eq!(sha256_hex(b""), EMPTY_HEX);
    }

    #[test]
    fn sha256_hex_str_equals_bytes_variant() {
        assert_eq!(sha256_hex_str("abc"), ABC_HEX);
        assert_eq!(sha256_hex_str("abc"), sha256_hex(b"abc"));
    }

    #[test]
    fn sha256_hex_is_lowercase_64_chars() {
        let h = sha256_hex(b"obscura");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    fn sha256_raw_matches_hex() {
        let raw = sha256(b"abc");
        assert_eq!(raw.len(), 32);
        assert_eq!(hex::encode(raw), ABC_HEX);
    }
}
