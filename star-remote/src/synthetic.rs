//! Deterministic 60fps/120fps synthetic capture + codec backend for headless
//! end-to-end benchmarking and CI verification without display/GPU dependencies.

use std::time::Instant;

use bytes::Bytes;

use crate::traits::{
    DecodedFrame, EncodedFrame, RawFrame, ScreenCapturer, VideoDecoder, VideoEncoder,
};

pub struct SyntheticCapturer {
    width: u32,
    height: u32,
    origin: Instant,
}

impl SyntheticCapturer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            origin: Instant::now(),
        }
    }
}

impl ScreenCapturer for SyntheticCapturer {
    fn capture_next(&mut self) -> anyhow::Result<RawFrame> {
        let capture_ts_us = self.origin.elapsed().as_micros() as u64;
        Ok(RawFrame {
            width: self.width,
            height: self.height,
            capture_ts_us,
            data: Bytes::new(),
        })
    }

    fn backend_name(&self) -> &'static str {
        "synthetic-capture"
    }
}

/// Models realistic GOP bitrate dynamics: periodic I-frames (5x P-frame size)
/// scaling directly with `bitrate_bps` and `fps`.
pub struct SyntheticEncoder {
    fps: u32,
    bitrate_bps: u64,
    gop_interval: u32,
    next_frame_id: u32,
}

impl SyntheticEncoder {
    pub fn new(fps: u32, bitrate_bps: u64) -> Self {
        Self {
            fps: fps.max(1),
            bitrate_bps: bitrate_bps.max(1_000_000),
            gop_interval: fps.saturating_mul(2).max(30),
            next_frame_id: 1,
        }
    }
}

impl VideoEncoder for SyntheticEncoder {
    fn encode(&mut self, frame: &RawFrame, force_keyframe: bool) -> anyhow::Result<EncodedFrame> {
        let frame_id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);

        let is_keyframe =
            force_keyframe || frame_id == 1 || frame_id.is_multiple_of(self.gop_interval);
        let avg_bytes_per_frame = (self.bitrate_bps / 8 / self.fps as u64) as usize;
        let payload_len = if is_keyframe {
            (avg_bytes_per_frame * 3).clamp(4096, 32 * 1024)
        } else {
            avg_bytes_per_frame.clamp(1024, 12 * 1024)
        };
        // Simulated hardware encode time: ~4.5ms for I-frame, ~2.8ms for P-frame.
        let encode_us = if is_keyframe { 4_500 } else { 2_800 };
        let payload = Bytes::from(vec![(frame_id & 0xff) as u8; payload_len]);

        Ok(EncodedFrame {
            frame_id,
            is_keyframe,
            capture_ts_us: frame.capture_ts_us,
            encode_done_ts_us: frame.capture_ts_us.saturating_add(encode_us),
            payload,
        })
    }

    fn set_bitrate_bps(&mut self, bitrate_bps: u64) {
        self.bitrate_bps = bitrate_bps.clamp(1_000_000, 100_000_000);
    }

    fn bitrate_bps(&self) -> u64 {
        self.bitrate_bps
    }

    fn backend_name(&self) -> &'static str {
        "synthetic-hw-model"
    }
}

pub struct SyntheticDecoder {
    width: u32,
    height: u32,
}

impl SyntheticDecoder {
    pub fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }
}

impl VideoDecoder for SyntheticDecoder {
    fn decode(&mut self, frame: &EncodedFrame) -> anyhow::Result<DecodedFrame> {
        // Simulated zero-copy hardware decode time (3.2ms).
        Ok(DecodedFrame {
            frame_id: frame.frame_id,
            width: self.width,
            height: self.height,
            decode_ms: 3.2,
            payload_bytes: frame.payload.len(),
        })
    }

    fn backend_name(&self) -> &'static str {
        "synthetic-hw-decode"
    }
}
