//! UTF-8-safe string truncation with an ellipsis.
//!
//! Truncation is reimplemented 30+ times across the fleet in two shapes, and one
//! of them is **buggy**: `legacy consumer/output.rs` does `&s[..max - 3]` and `w-cli`'s
//! naive path does `&s[..max]` — both panic if the cut lands in the middle of a
//! multibyte UTF-8 character. These helpers are the correct, tested versions:
//!
//! - [`truncate_chars`] — budget in *characters* (the display/w-cli flavor).
//! - [`truncate_bytes`] — budget in *bytes*, snapped down to a char boundary
//!   (the codex-protocol flavor, used to bound serialized payloads).
//!
//! Both append the single-codepoint ellipsis `'…'` (U+2026) when they actually
//! shorten the input, matching the existing copies.

/// Truncate to at most `max_chars` characters; if shortened, the last retained
/// char is replaced by `'…'` so the result is never longer than `max_chars`
/// characters. Counts Unicode scalar values, never panics on multibyte input.
///
/// Mirrors `w-cli/model.rs::truncate`: `max_chars == 0` yields an empty string,
/// `max_chars == 1` yields just `"…"` for any over-long input.
#[must_use]
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Truncate so the returned string (excluding the appended ellipsis) is at most
/// `max_bytes` bytes, snapping the cut **down** to the nearest UTF-8 char
/// boundary. Appends `'…'` only when the input was actually longer than
/// `max_bytes` bytes. Never panics on a multibyte boundary.
///
/// Mirrors `codex-rs/protocol/src/error.rs::truncate_with_ellipsis`.
#[must_use]
pub fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chars_no_truncation_when_short() {
        assert_eq!(truncate_chars("hello", 5), "hello");
        assert_eq!(truncate_chars("hello", 99), "hello");
        assert_eq!(truncate_chars("", 0), "");
    }

    #[test]
    fn chars_truncates_with_ellipsis() {
        assert_eq!(truncate_chars("hello world", 5), "hell…");
        assert_eq!(truncate_chars("hello", 1), "…");
        assert_eq!(truncate_chars("hello", 0), "");
    }

    #[test]
    fn chars_counts_codepoints_not_bytes() {
        // "héllo" is 5 chars but 6 bytes (é is 2 bytes). Budget of 5 keeps it.
        assert_eq!(truncate_chars("héllo", 5), "héllo");
        // Budget 3 over a multibyte string must not panic and stays <=3 chars.
        let out = truncate_chars("héllo", 3);
        assert_eq!(out.chars().count(), 3);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn chars_handles_wide_unicode() {
        // CJK + emoji: pure char-count budget, never a byte-slice panic.
        let s = "日本語テスト";
        assert_eq!(truncate_chars(s, 3), "日本…");
    }

    #[test]
    fn bytes_no_truncation_when_short() {
        assert_eq!(truncate_bytes("hello", 5), "hello");
        assert_eq!(truncate_bytes("hello", 10), "hello");
    }

    #[test]
    fn bytes_snaps_down_to_char_boundary() {
        // "héllo": bytes = h(1) é(2) l(1) l(1) o(1). A byte budget of 2 would
        // land mid-'é'; it must snap down to 1 (after 'h') and never panic.
        let out = truncate_bytes("héllo", 2);
        assert_eq!(out, "h…");
        assert!(out.is_char_boundary(out.len()));
    }

    #[test]
    fn bytes_exact_boundary_is_kept() {
        // budget 3 lands exactly after 'é' (1 + 2 bytes) -> "hé…"
        assert_eq!(truncate_bytes("héllo", 3), "hé…");
    }

    #[test]
    fn bytes_multibyte_does_not_panic_at_zero() {
        // Budget smaller than the first char snaps all the way to 0.
        assert_eq!(truncate_bytes("日本", 1), "…");
    }
}
