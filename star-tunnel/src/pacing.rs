//! Token-bucket packet pacer to smooth video I-frame micro-bursts and adapt
//! target send bitrate to real-time link P99 RTT, jitter, and packet loss.

use std::time::{Duration, Instant};

use crate::LinkSnapshot;

const DEFAULT_MAX_BURST_BYTES: usize = 6 * 1024;

/// Token-bucket pacer operating at byte granularity.
#[derive(Debug, Clone)]
pub struct Pacer {
    target_bps: u64,
    max_burst_bytes: f64,
    tokens_bytes: f64,
    last_refill: Instant,
}

impl Pacer {
    /// Create a pacer targeting `target_bps` bits/sec (`0` disables pacing).
    pub fn new(target_bps: u64) -> Self {
        Self::with_burst(target_bps, DEFAULT_MAX_BURST_BYTES)
    }

    pub fn with_burst(target_bps: u64, max_burst_bytes: usize) -> Self {
        let burst = max_burst_bytes.max(1200) as f64;
        Self {
            target_bps,
            max_burst_bytes: burst,
            tokens_bytes: burst,
            last_refill: Instant::now(),
        }
    }

    pub fn target_bps(&self) -> u64 {
        self.target_bps
    }

    pub fn set_target_bps(&mut self, target_bps: u64) {
        self.refill();
        if self.target_bps == 0 || target_bps == 0 {
            self.tokens_bytes = self.max_burst_bytes;
        }
        self.target_bps = target_bps;
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens_bytes =
            (self.tokens_bytes + elapsed * self.target_bps as f64 / 8.0).min(self.max_burst_bytes);
    }

    /// Compute how long to wait before emitting `packet_bytes` so instantaneous
    /// micro-bursts (e.g. video keyframes) do not overflow shallow router queues.
    pub fn reserve(&mut self, packet_bytes: usize) -> Duration {
        if self.target_bps == 0 || packet_bytes == 0 {
            return Duration::ZERO;
        }
        self.refill();
        let bytes_per_sec = (self.target_bps as f64) / 8.0;
        self.tokens_bytes -= packet_bytes as f64;

        if self.tokens_bytes >= 0.0 {
            Duration::ZERO
        } else {
            let deficit = -self.tokens_bytes;
            Duration::try_from_secs_f64(deficit / bytes_per_sec).unwrap_or(Duration::MAX)
        }
    }

    pub async fn pace(&mut self, packet_bytes: usize) {
        let delay = self.reserve(packet_bytes);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    /// Delay- and loss-driven bitrate adaptation (GCC/BBR-inspired):
    /// - Heavy loss (>= 3%) or severe jitter (> 20ms) cuts rate by 25%
    /// - Mild loss (1%..3%) or elevated jitter (> 10ms) trims rate by 10%
    /// - Clean link (< 0.5% loss and < 5ms jitter) probes upward by 5%
    pub fn adapt_to_link(&mut self, snap: &LinkSnapshot, min_bps: u64, max_bps: u64) -> u64 {
        let current = if self.target_bps == 0 {
            max_bps
        } else {
            self.target_bps
        };
        let jitter = snap.jitter_ms.unwrap_or(0.0);
        let next = if snap.loss_ppm >= 30_000 || jitter > 20.0 || snap.consecutive_misses > 0 {
            (current as f64 * 0.75) as u64
        } else if snap.loss_ppm >= 10_000 || jitter > 10.0 {
            (current as f64 * 0.90) as u64
        } else if snap.loss_ppm < 5_000 && jitter < 5.0 {
            (current as f64 * 1.05) as u64
        } else {
            current
        };
        self.set_target_bps(next.clamp(min_bps.min(max_bps), max_bps));
        self.target_bps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_throttles_burst_above_bucket_and_adapts_rate() {
        // 8 Mbps = 1 MB/s, 4 KiB burst ceiling.
        let mut pacer = Pacer::with_burst(8_000_000, 4096);
        assert_eq!(pacer.reserve(2048), Duration::ZERO);
        assert_eq!(pacer.reserve(2048), Duration::ZERO);
        // Next 4 KiB exceeds burst -> requires ~4ms pacing delay.
        let delay = pacer.reserve(4096);
        assert!(
            delay >= Duration::from_millis(3),
            "expected >=3ms pacing delay for burst, got {:?}",
            delay
        );

        let congested = LinkSnapshot {
            loss_ppm: 50_000,
            jitter_ms: Some(25.0),
            ..Default::default()
        };
        let cut = pacer.adapt_to_link(&congested, 2_000_000, 50_000_000);
        assert_eq!(cut, 6_000_000);

        let clean = LinkSnapshot {
            loss_ppm: 0,
            jitter_ms: Some(1.5),
            ..Default::default()
        };
        let probed = pacer.adapt_to_link(&clean, 2_000_000, 50_000_000);
        assert_eq!(probed, 6_300_000);
    }
}
