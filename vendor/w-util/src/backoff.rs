//! Exponential-backoff delay **calculator** (pure math, no async, no sleeping).
//!
//! Four projects reinvent the same line inline:
//!
//! - `tunnel-star`: `retry_delay = (retry_delay * 2).min(max_delay)`
//! - `legacy consumer`: `min(30, 1u64 << consecutive_errors.min(5))`
//! - `legacy consumer`: `backoff = (backoff * 2).min(30)`
//! - `w-monitor`: `Duration::from_millis(500 * 2_u64.pow((attempt-1).min(10)))`
//!   and `(2u64.pow(connect_attempts.min(5))).min(30)`
//!
//! It is always `base * 2^attempt`, capped at a maximum. This module owns that
//! math once — saturating so a huge `attempt` can never overflow or panic — and
//! deliberately stops there. It does **not** sleep, does **not** depend on a
//! runtime, and does **not** depend on `rand`: the jittered variant takes a
//! caller-supplied `f64 in [0,1)` so it stays deterministic and unit-testable
//! while letting the consumer keep its own `tokio::time::sleep` + retry loop and
//! its own RNG.

use std::time::Duration;

/// Exponential backoff: `base * 2^attempt`, saturating, capped at `max`.
///
/// `attempt` is 0-based: `attempt = 0` returns `min(base, max)`, `attempt = 1`
/// returns `min(base*2, max)`, and so on. Saturating throughout, so any
/// `attempt` (even `u32::MAX`) clamps to `max` rather than overflowing.
#[must_use]
pub fn backoff_delay(base: Duration, attempt: u32, max: Duration) -> Duration {
    let base_ms = base.as_millis() as u64;
    // 2^attempt, saturating: an attempt >= 64 means the shift would overflow, so
    // jump straight to the cap.
    let factor = if attempt >= 64 {
        u64::MAX
    } else {
        1u64 << attempt
    };
    let raw_ms = base_ms.saturating_mul(factor);
    let delay = Duration::from_millis(raw_ms);
    if delay > max {
        max
    } else {
        delay
    }
}

/// [`backoff_delay`] with full jitter applied via a caller-supplied random
/// fraction `rng01 ∈ [0,1)`. `jitter_frac ∈ [0,1]` is the magnitude of the
/// jitter window:
///
/// - `jitter_frac = 0.0` → no jitter, identical to [`backoff_delay`].
/// - `jitter_frac = 1.0` → "full jitter": the result is uniformly somewhere in
///   `[0, capped_delay]` depending on `rng01` (AWS-style full jitter).
///
/// Concretely the returned delay is `capped * (1 - jitter_frac + jitter_frac *
/// rng01)`. The caller owns the RNG (pass e.g. `rand::random::<f64>()`), keeping
/// this crate `rand`-free and the math deterministic in tests.
#[must_use]
pub fn backoff_delay_jittered(
    base: Duration,
    attempt: u32,
    max: Duration,
    jitter_frac: f64,
    rng01: f64,
) -> Duration {
    let capped = backoff_delay(base, attempt, max);
    let jitter_frac = jitter_frac.clamp(0.0, 1.0);
    let rng01 = rng01.clamp(0.0, 1.0);
    let scale = (1.0 - jitter_frac) + jitter_frac * rng01;
    let ms = (capped.as_millis() as f64 * scale).round() as u64;
    Duration::from_millis(ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn doubles_per_attempt() {
        let base = ms(500);
        let max = ms(60_000);
        assert_eq!(backoff_delay(base, 0, max), ms(500));
        assert_eq!(backoff_delay(base, 1, max), ms(1000));
        assert_eq!(backoff_delay(base, 2, max), ms(2000));
        assert_eq!(backoff_delay(base, 3, max), ms(4000));
    }

    #[test]
    fn caps_at_max() {
        let base = ms(1000);
        let max = ms(30_000);
        // 1s,2s,4s,8s,16s,32s(->cap 30s),...
        assert_eq!(backoff_delay(base, 4, max), ms(16_000));
        assert_eq!(backoff_delay(base, 5, max), ms(30_000)); // would be 32s
        assert_eq!(backoff_delay(base, 50, max), ms(30_000));
    }

    #[test]
    fn huge_attempt_saturates_not_panics() {
        let base = ms(1000);
        let max = ms(30_000);
        assert_eq!(backoff_delay(base, u32::MAX, max), ms(30_000));
        assert_eq!(backoff_delay(base, 1_000_000, max), ms(30_000));
    }

    #[test]
    fn matches_legacy_sequence() {
        // legacy consumer: backoff starts 1s, doubles, caps at 30s over attempts.
        let base = ms(1000);
        let max = ms(30_000);
        let seq: Vec<u64> = (0..7)
            .map(|a| backoff_delay(base, a, max).as_secs())
            .collect();
        assert_eq!(seq, vec![1, 2, 4, 8, 16, 30, 30]);
    }

    #[test]
    fn jitter_zero_is_identity() {
        let base = ms(1000);
        let max = ms(60_000);
        for a in 0..6 {
            assert_eq!(
                backoff_delay_jittered(base, a, max, 0.0, 0.42),
                backoff_delay(base, a, max),
            );
        }
    }

    #[test]
    fn full_jitter_spans_zero_to_capped() {
        let base = ms(1000);
        let max = ms(60_000);
        let capped = backoff_delay(base, 3, max); // 8s
                                                  // rng01 = 0 -> 0; rng01 -> 1 -> ~capped
        assert_eq!(backoff_delay_jittered(base, 3, max, 1.0, 0.0), ms(0));
        assert_eq!(backoff_delay_jittered(base, 3, max, 1.0, 0.5), ms(4000));
        // rng01 just under 1 lands essentially at the cap.
        let near = backoff_delay_jittered(base, 3, max, 1.0, 0.999);
        assert!(near <= capped && near >= ms(7900), "got {near:?}");
    }

    #[test]
    fn partial_jitter_stays_in_window() {
        // jitter_frac=0.1 keeps the delay within [90%,100%] of capped.
        let base = ms(1000);
        let max = ms(60_000);
        let capped = backoff_delay(base, 4, max).as_millis() as u64; // 16000
        for &r in &[0.0_f64, 0.25, 0.5, 0.75, 0.999] {
            let d = backoff_delay_jittered(base, 4, max, 0.1, r).as_millis() as u64;
            assert!(
                d >= capped * 9 / 10 && d <= capped,
                "r={r} d={d} capped={capped}"
            );
        }
    }

    #[test]
    fn out_of_range_args_are_clamped() {
        let base = ms(1000);
        let max = ms(60_000);
        // jitter_frac > 1 clamps to 1; rng01 < 0 clamps to 0 -> full jitter at 0.
        assert_eq!(backoff_delay_jittered(base, 2, max, 5.0, -1.0), ms(0));
    }
}
