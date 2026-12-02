//! Atomic counter helpers — the saturating `fetch_add` reinvented verbatim
//! across the fleet (legacy consumer, legacy consumer ×2, legacy consumer, legacy consumer
//! each ship an identical copy). One tested impl instead of five.

use std::sync::atomic::{AtomicU64, Ordering};

/// Add `value` to `counter`, saturating at `u64::MAX` instead of wrapping.
///
/// `AtomicU64::fetch_add` wraps on overflow, which silently corrupts a monotonic
/// counter (bytes/packets/events) on a long-running process. This does a
/// compare-exchange loop with `saturating_add` so the counter sticks at
/// `u64::MAX` — a stuck-high counter is an obvious "overflowed" signal, never a
/// wrapped-to-near-zero lie. All operations are `Relaxed` (a plain statistics
/// counter needs no ordering w.r.t. other memory).
pub fn saturating_fetch_add(counter: &AtomicU64, value: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(value);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_like_fetch_add_below_overflow() {
        let c = AtomicU64::new(10);
        saturating_fetch_add(&c, 5);
        assert_eq!(c.load(Ordering::Relaxed), 15);
        saturating_fetch_add(&c, 0);
        assert_eq!(c.load(Ordering::Relaxed), 15);
    }

    #[test]
    fn saturates_at_max_instead_of_wrapping() {
        let c = AtomicU64::new(u64::MAX - 3);
        saturating_fetch_add(&c, 10);
        assert_eq!(
            c.load(Ordering::Relaxed),
            u64::MAX,
            "must stick at MAX, never wrap toward zero"
        );
    }
}
