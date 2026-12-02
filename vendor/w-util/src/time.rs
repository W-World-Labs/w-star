//! Infallible UNIX-epoch clocks.
//!
//! The fleet has 19+ copies of "milliseconds since the epoch". They diverge in
//! return type (`i64` vs `u64`), unit (ms vs s) and — most importantly — failure
//! mode:
//!
//! - `legacy consumer` / `legacy consumer` use `.expect("system clock is before unix epoch")`
//!   which **panics** the process if the clock is ever set before 1970.
//! - most (`quant`, `w-maas`, `legacy consumer`, …) use `.unwrap_or(0)` /
//!   `.unwrap_or_default()`.
//! - `w-vibe/session.rs` additionally clamps with `.min(u128::from(u64::MAX))`.
//!
//! These functions are the one **never-panicking, saturating** implementation:
//! a pre-epoch clock yields `0`, and a millisecond count beyond `u64::MAX`
//! saturates rather than wrapping. On any sane clock they return exactly what
//! every existing copy returns, so adopting them is a behavior-preserving
//! drop-in everywhere — including the panicking variants, for which it is also a
//! latent-bug fix.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the UNIX epoch as `u64`. Saturating + infallible:
/// pre-epoch clocks return `0`, overflow saturates at `u64::MAX`.
#[must_use]
pub fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Seconds since the UNIX epoch as `u64`. Saturating + infallible.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Milliseconds since the UNIX epoch as `i64` — the radar-telemetry
/// `current_time_millis() -> i64` majority shape (19+ projects). Saturating:
/// pre-epoch clocks return `0`, overflow saturates at `i64::MAX`.
#[must_use]
pub fn now_unix_millis_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Seconds since the UNIX epoch as `i64` — the `now_ts()` / `now_secs()` /
/// `now_epoch_seconds()` shape. Saturating + infallible.
#[must_use]
pub fn now_unix_secs_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A reference floor: 2025-01-01T00:00:00Z in seconds. Any real clock running
    // these tests is well past this, which lets us assert the clock is sane
    // without flaking on exact values.
    const Y2025_SECS: u64 = 1_735_689_600;

    #[test]
    fn millis_is_past_2025_and_roughly_1000x_secs() {
        let ms = now_unix_millis();
        let s = now_unix_secs();
        assert!(ms > Y2025_SECS * 1000, "millis {ms} should be past 2025");
        assert!(s > Y2025_SECS, "secs {s} should be past 2025");
        // ms/1000 must equal s within one second of sampling skew.
        let derived = ms / 1000;
        assert!(
            derived.abs_diff(s) <= 1,
            "ms/1000={derived} should track secs={s}"
        );
    }

    #[test]
    fn millis_is_monotonic_ish() {
        let a = now_unix_millis();
        let b = now_unix_millis();
        assert!(b >= a, "time went backwards: {a} -> {b}");
    }

    #[test]
    fn signed_and_unsigned_agree_on_a_sane_clock() {
        // On a post-2025 clock both signed and unsigned forms return the same
        // magnitude (no saturation, no sign issues).
        let u = now_unix_secs();
        let i = now_unix_secs_i64();
        assert_eq!(i64::try_from(u).unwrap(), i, "but allow 0..1s skew below");
        let um = now_unix_millis();
        let im = now_unix_millis_i64();
        assert!(im > 0 && u128::from(um).abs_diff(im as u128) <= 1000);
    }

    #[test]
    fn i64_millis_is_positive_and_past_2025() {
        let i = now_unix_millis_i64();
        assert!(i > 0);
        assert!(i as u64 > Y2025_SECS * 1000);
    }
}
