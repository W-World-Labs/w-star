//! HMAC-SHA256 sign / hex / constant-time verify.
//!
//! Reconciles the `HmacSha256::new_from_slice(key).update(msg).finalize()`
//! copy-paste found across legacy consumer, w-maas, w-transfer, legacy consumer
//! and the codex projects. The consumers differ only in how they ENCODE the tag
//! (hex / base64 / url-safe-base64 / raw bytes / `sha256=`-prefixed), so the
//! genuinely shared, faithful primitive is the raw [`hmac_sha256`] tag, plus the
//! two encodings that >=2 first-party projects compute byte-for-byte:
//! [`hmac_sha256_hex`] (w-maas `caller signing helper`, legacy consumer
//! `verify_ingest_signature`, w-transfer `sign_body`'s inner hex) and the
//! constant-time [`hmac_sha256_verify`] (w-maas, legacy consumer, legacy consumer,
//! codex `verify_cache_payload`).
//!
//! HMAC accepts a key of ANY length (the well-known `new_from_slice` invariant
//! every consumer relies on with `.expect("HMAC accepts keys of any size")`),
//! so these fns are infallible in the key.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Raw HMAC-SHA256 tag of `msg` under `key` (32 bytes).
///
/// The universal core every consumer wraps. `key` may be any length.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HMAC-SHA256 tag of `msg` under `key`, lowercase hex (64 chars).
///
/// Matches w-maas `caller signing helper` / legacy consumer's expected
/// signature / the inner hex of w-transfer `sign_body` — all `hex::encode(tag)`.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    hex::encode(hmac_sha256(key, msg))
}

/// Constant-time verify: is `tag` the correct HMAC-SHA256 of `msg` under `key`?
///
/// Uses RustCrypto's `Mac::verify_slice`, which compares in constant time and
/// rejects a wrong-length `tag` — matching w-maas `verify_slice`,
/// legacy consumer `caller signing helper`, legacy consumer, and codex
/// `verify_cache_payload`. `tag` is the RAW 32-byte tag (decode hex/base64 at
/// the call site, exactly as those consumers do before verifying).
pub fn hmac_sha256_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(msg);
    mac.verify_slice(tag).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?".
    // Expected HMAC-SHA256 from the RFC.
    const RFC4231_TC2_TAG: &str =
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

    // RFC 4231 Test Case 1: key = 0x0b * 20, data = "Hi There".
    const RFC4231_TC1_TAG: &str =
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

    #[test]
    fn hmac_sha256_hex_matches_rfc4231_tc2() {
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            RFC4231_TC2_TAG
        );
    }

    #[test]
    fn hmac_sha256_hex_matches_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        assert_eq!(hmac_sha256_hex(&key, b"Hi There"), RFC4231_TC1_TAG);
    }

    #[test]
    fn hmac_sha256_raw_matches_hex() {
        let raw = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(raw.len(), 32);
        assert_eq!(hex::encode(raw), RFC4231_TC2_TAG);
    }

    #[test]
    fn verify_accepts_correct_tag() {
        let tag = hmac_sha256(b"secret", b"payload");
        assert!(hmac_sha256_verify(b"secret", b"payload", &tag));
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let tag = hmac_sha256(b"secret", b"payload");
        assert!(!hmac_sha256_verify(b"other", b"payload", &tag));
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let tag = hmac_sha256(b"secret", b"payload");
        assert!(!hmac_sha256_verify(b"secret", b"payloaD", &tag));
    }

    #[test]
    fn verify_rejects_wrong_length_tag() {
        assert!(!hmac_sha256_verify(b"secret", b"payload", b"too-short"));
    }

    #[test]
    fn any_key_length_is_accepted() {
        // Both shorter-than-block and longer-than-block keys must work.
        let _ = hmac_sha256(b"k", b"m");
        let long = [0x41u8; 200];
        let _ = hmac_sha256(&long, b"m");
    }
}
