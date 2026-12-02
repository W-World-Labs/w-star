//! Constant-time equality.
//!
//! Reconciles three hand-rolled copies of the same `fold(0u8, |d,(a,b)| d|(a^b))`
//! comparison — legacy consumer `timing_safe_bytes_equal`, w-monitor
//! `constant_time_eq`, w-transfer `constant_time_eq` — used to compare secrets /
//! tokens / MACs without leaking a length-prefix-match via early return. Backed
//! by the audited `subtle` crate's `ConstantTimeEq` instead of three home-rolled
//! folds.
//!
//! NOTE: like the original copies, a length MISMATCH short-circuits to `false`
//! (the length of a secret is not itself secret here); equal-length inputs are
//! then compared in constant time.

use subtle::ConstantTimeEq;

/// Constant-time byte-slice equality (`false` immediately on length mismatch).
///
/// Matches legacy consumer `timing_safe_bytes_equal(&[u8], &[u8]) -> bool`.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Constant-time string equality, comparing the UTF-8 bytes.
///
/// Matches w-monitor / w-transfer `constant_time_eq(&str, &str) -> bool`.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_bytes_are_equal() {
        assert!(ct_eq(b"correct horse", b"correct horse"));
    }

    #[test]
    fn different_bytes_are_unequal() {
        assert!(!ct_eq(b"correct horse", b"correct horsX"));
    }

    #[test]
    fn different_length_is_unequal() {
        assert!(!ct_eq(b"short", b"longer value"));
        assert!(!ct_eq(b"", b"x"));
    }

    #[test]
    fn empty_equals_empty() {
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn str_variant_matches() {
        assert!(ct_eq_str("token-abc", "token-abc"));
        assert!(!ct_eq_str("token-abc", "token-abd"));
        assert!(!ct_eq_str("a", "ab"));
    }
}
