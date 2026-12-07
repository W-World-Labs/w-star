use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use star_proto::LinkStats;

const DEFAULT_RTT_WINDOW: usize = 64;

/// Point-in-time snapshot of real-time tunnel link quality.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkSnapshot {
    pub transport: String,
    pub sample_count: u64,
    pub rtt_min_ms: Option<f32>,
    pub rtt_ewma_ms: Option<f32>,
    pub rtt_p50_ms: Option<f32>,
    pub rtt_p95_ms: Option<f32>,
    pub rtt_p99_ms: Option<f32>,
    pub jitter_ms: Option<f32>,
    pub loss_ppm: u32,
    pub consecutive_misses: u32,
    pub tx_queue_depth: u32,
    pub datagram_drops: u64,
}

impl LinkSnapshot {
    pub fn to_proto(&self) -> LinkStats {
        LinkStats {
            transport: if self.transport.is_empty() {
                None
            } else {
                Some(self.transport.clone())
            },
            rtt_ms: self.rtt_ewma_ms,
            rtt_p99_ms: self.rtt_p99_ms,
            jitter_ms: self.jitter_ms,
            loss_ppm: Some(self.loss_ppm),
            tx_queue_depth: Some(self.tx_queue_depth),
            datagram_drops: Some(self.datagram_drops),
        }
    }

    /// Composite latency-first health score (lower is better) for node/path selection.
    /// Weighs P99 tail latency, jitter variance, and packet loss heavily to reflect
    /// real-time interactive feel rather than average RTT alone.
    pub fn health_score(&self) -> f32 {
        let base_rtt = self.rtt_p99_ms.or(self.rtt_ewma_ms).unwrap_or(500.0);
        let jitter = self.jitter_ms.unwrap_or(0.0);
        let loss_pct = self.loss_ppm as f32 / 10_000.0;
        let miss_penalty = self.consecutive_misses as f32 * 100.0;
        base_rtt + jitter * 2.0 + loss_pct * 25.0 + miss_penalty
    }
}

#[derive(Debug)]
struct WindowState {
    samples: VecDeque<f32>,
    // Recent probe outcomes; None is still in flight and is not counted as loss.
    probes: VecDeque<Option<bool>>,
    max_samples: usize,
    sample_count: u64,
    rtt_ewma_ms: Option<f32>,
    last_rtt_ms: Option<f32>,
    jitter_ms: f32,
    consecutive_misses: u32,
}

impl WindowState {
    fn new(max_samples: usize) -> Self {
        let max_samples = max_samples.max(1);
        Self {
            samples: VecDeque::with_capacity(max_samples),
            probes: VecDeque::with_capacity(max_samples),
            max_samples,
            sample_count: 0,
            rtt_ewma_ms: None,
            last_rtt_ms: None,
            jitter_ms: 0.0,
            consecutive_misses: 0,
        }
    }

    fn record_probe(&mut self, outcome: Option<bool>) {
        if outcome.is_some()
            && let Some(pending) = self.probes.iter_mut().find(|probe| probe.is_none())
        {
            *pending = outcome;
            return;
        }
        if self.probes.len() == self.max_samples {
            self.probes.pop_front();
        }
        self.probes.push_back(outcome);
    }
}

/// Thread-safe real-time link quality tracker attached to a tunnel connection.
#[derive(Debug)]
pub struct LinkMetrics {
    transport: &'static str,
    window: Mutex<WindowState>,
    tx_queue_depth: AtomicU32,
    datagram_drops: AtomicU64,
    received_frames: AtomicU64,
}

impl LinkMetrics {
    pub fn new(transport: &'static str) -> Self {
        Self::with_window(transport, DEFAULT_RTT_WINDOW)
    }

    pub fn with_window(transport: &'static str, max_samples: usize) -> Self {
        Self {
            transport,
            window: Mutex::new(WindowState::new(max_samples)),
            tx_queue_depth: AtomicU32::new(0),
            datagram_drops: AtomicU64::new(0),
            received_frames: AtomicU64::new(0),
        }
    }

    pub fn transport_name(&self) -> &'static str {
        self.transport
    }

    /// Record a probe/heartbeat transmission. Complete each probe with an RTT
    /// sample or timeout; outstanding probes are excluded from loss estimates.
    pub fn record_probe_sent(&self) {
        if let Ok(mut w) = self.window.lock() {
            w.record_probe(None);
        }
    }

    /// Record a missed probe/heartbeat timeout.
    pub fn record_probe_miss(&self) -> u32 {
        if let Ok(mut w) = self.window.lock() {
            w.record_probe(Some(false));
            w.consecutive_misses = w.consecutive_misses.saturating_add(1);
            w.consecutive_misses
        } else {
            0
        }
    }

    /// Record a probe/heartbeat RTT sample and reset consecutive miss count.
    pub fn record_rtt(&self, rtt: Duration) {
        let rtt_ms = rtt.as_secs_f64() as f32 * 1000.0;
        self.record_rtt_ms(rtt_ms);
    }

    pub fn record_rtt_ms(&self, rtt_ms: f32) {
        if !rtt_ms.is_finite() || rtt_ms < 0.0 {
            return;
        }
        if let Ok(mut w) = self.window.lock() {
            w.record_probe(Some(true));
            w.consecutive_misses = 0;
            w.sample_count = w.sample_count.saturating_add(1);

            if w.samples.len() == w.max_samples {
                w.samples.pop_front();
            }
            w.samples.push_back(rtt_ms);

            w.rtt_ewma_ms = Some(match w.rtt_ewma_ms {
                Some(ewma) => ewma * 0.875 + rtt_ms * 0.125,
                None => rtt_ms,
            });
            if let Some(prev) = w.last_rtt_ms {
                let delta = (rtt_ms - prev).abs();
                w.jitter_ms += (delta - w.jitter_ms) / 16.0;
            }
            w.last_rtt_ms = Some(rtt_ms);
        }
    }

    pub fn record_datagram_drop(&self) {
        self.datagram_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_received_frame(&self) {
        self.received_frames.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn received_frames(&self) -> u64 {
        self.received_frames.load(Ordering::Relaxed)
    }

    pub fn set_tx_queue_depth(&self, depth: u32) {
        self.tx_queue_depth.store(depth, Ordering::Relaxed);
    }

    pub fn datagram_drops(&self) -> u64 {
        self.datagram_drops.load(Ordering::Relaxed)
    }

    pub fn consecutive_misses(&self) -> u32 {
        self.window
            .lock()
            .map(|w| w.consecutive_misses)
            .unwrap_or(0)
    }

    pub fn is_blackholed(&self, max_consecutive_misses: u32) -> bool {
        self.consecutive_misses() >= max_consecutive_misses
    }

    pub fn snapshot(&self) -> LinkSnapshot {
        let tx_queue_depth = self.tx_queue_depth.load(Ordering::Relaxed);
        let datagram_drops = self.datagram_drops.load(Ordering::Relaxed);

        let Ok(w) = self.window.lock() else {
            return LinkSnapshot {
                transport: self.transport.to_string(),
                tx_queue_depth,
                datagram_drops,
                ..Default::default()
            };
        };

        let mut sorted: Vec<f32> = w.samples.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));

        let completed = w.probes.iter().flatten().count();
        let lost = w
            .probes
            .iter()
            .filter(|probe| **probe == Some(false))
            .count();
        let loss_ppm = if completed == 0 {
            0
        } else {
            ((lost as u128 * 1_000_000) / completed as u128) as u32
        };

        LinkSnapshot {
            transport: self.transport.to_string(),
            sample_count: w.sample_count,
            rtt_min_ms: sorted.first().copied(),
            rtt_ewma_ms: w.rtt_ewma_ms,
            rtt_p50_ms: percentile(&sorted, 0.50),
            rtt_p95_ms: percentile(&sorted, 0.95),
            rtt_p99_ms: percentile(&sorted, 0.99),
            jitter_ms: if w.sample_count >= 2 {
                Some(w.jitter_ms)
            } else {
                None
            },
            loss_ppm,
            consecutive_misses: w.consecutive_misses,
            tx_queue_depth,
            datagram_drops,
        }
    }
}

fn percentile(sorted: &[f32], q: f32) -> Option<f32> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() - 1) as f32 * q).ceil() as usize;
    sorted.get(idx.min(sorted.len() - 1)).copied()
}

/// Current wall-clock timestamp in milliseconds since UNIX_EPOCH for heartbeat RTT echo.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_percentiles_jitter_loss_and_blackhole() {
        let m = LinkMetrics::with_window("quic", 100);
        for i in 1..=100 {
            m.record_probe_sent();
            m.record_rtt_ms(i as f32);
        }
        let snap = m.snapshot();
        assert_eq!(snap.transport, "quic");
        assert_eq!(snap.sample_count, 100);
        assert_eq!(snap.rtt_min_ms, Some(1.0));
        assert_eq!(snap.rtt_p50_ms, Some(51.0));
        assert_eq!(snap.rtt_p95_ms, Some(96.0));
        assert_eq!(snap.rtt_p99_ms, Some(100.0));
        assert!(snap.jitter_ms.unwrap() > 0.0);
        assert_eq!(snap.loss_ppm, 0);
        assert!(!m.is_blackholed(3));

        for _ in 0..3 {
            m.record_probe_sent();
            m.record_probe_miss();
        }
        assert!(m.is_blackholed(3));
        let degraded = m.snapshot();
        assert!(degraded.loss_ppm > 20_000);
        assert!(degraded.health_score() > snap.health_score());

        m.record_probe_sent();
        m.record_rtt_ms(12.0);
        assert!(!m.is_blackholed(3));
    }
}
