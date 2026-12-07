//! Low-latency remote desktop media & HID input framing, ultra-shallow adaptive
//! jitter buffer, and Motion-to-Photon stage latency telemetry.
//!
//! Directly targets end-to-end interactive feel (35–55ms budget at 60fps):
//! - Separate `ChannelKind` tags for Video, Audio, HID Input, and Client-side Cursor
//! - 24-byte packet header carrying capture & encode timestamps for per-stage profiling
//! - Ultra-shallow `AdaptiveJitterBuffer` (0–33ms cap) that drops expired frames instead
//!   of accumulating delay
//! - High-priority HID input delivery with loss-triggered packet redundancy

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{LinkSnapshot, MuxStreamWriter, TunnelError};

pub const MEDIA_HEADER_LEN: usize = 24;
pub const MEDIA_FLAG_KEYFRAME: u8 = 0x01;
pub const MEDIA_FLAG_REDUNDANT: u8 = 0x02;
pub const MAX_VIDEO_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_VIDEO_SLICE_BYTES: usize = 1100;
const MAX_PENDING_FRAMES: usize = 8;
const RECENT_FRAME_WINDOW: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelKind {
    Video = 1,
    Audio = 2,
    HidInput = 3,
    Cursor = 4,
    Telemetry = 5,
}

impl ChannelKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Video),
            2 => Some(Self::Audio),
            3 => Some(Self::HidInput),
            4 => Some(Self::Cursor),
            5 => Some(Self::Telemetry),
            _ => None,
        }
    }
}

/// 24-byte real-time media/input packet header designed to fit comfortably
/// alongside Star's 8-byte frame header and 8-byte FEC header within 1200B MTU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPacketHeader {
    pub kind: ChannelKind,
    pub flags: u8,
    pub frame_id: u32,
    pub slice_idx: u16,
    pub slice_count: u16,
    /// Monotonic or epoch timestamp (microseconds) when the frame/event was captured.
    pub capture_ts_us: u64,
    /// Timestamp (microseconds) when hardware encoding finished (0 for HID/Audio).
    pub encode_done_ts_us: u64,
}

impl MediaPacketHeader {
    pub fn encode(&self, payload: &[u8]) -> Bytes {
        let mut buf = BytesMut::with_capacity(MEDIA_HEADER_LEN + payload.len());
        buf.put_u8(self.kind as u8);
        buf.put_u8(self.flags);
        buf.put_u16(0); // reserved
        buf.put_u32(self.frame_id);
        buf.put_u16(self.slice_idx);
        buf.put_u16(self.slice_count);
        buf.put_u32((self.capture_ts_us >> 32) as u32);
        buf.put_u32(self.capture_ts_us as u32);
        // Store encode duration delta (us) in 32 bits to keep header compact (24B).
        let encode_delta_us = self
            .encode_done_ts_us
            .saturating_sub(self.capture_ts_us)
            .min(u32::MAX as u64) as u32;
        buf.put_u32(encode_delta_us);
        buf.put_slice(payload);
        buf.freeze()
    }

    pub fn decode(raw: &[u8]) -> Result<(Self, Bytes), TunnelError> {
        if raw.len() < MEDIA_HEADER_LEN {
            return Err(TunnelError::Transport(
                "media packet shorter than header".into(),
            ));
        }
        let mut cursor = raw;
        let kind = ChannelKind::from_u8(cursor.get_u8())
            .ok_or_else(|| TunnelError::Transport("unknown media channel kind".into()))?;
        let flags = cursor.get_u8();
        let _reserved = cursor.get_u16();
        let frame_id = cursor.get_u32();
        let slice_idx = cursor.get_u16();
        let slice_count = cursor.get_u16();
        if slice_count == 0 || slice_idx >= slice_count {
            return Err(TunnelError::Transport(
                "invalid media slice index/count".into(),
            ));
        }
        let cap_hi = cursor.get_u32() as u64;
        let cap_lo = cursor.get_u32() as u64;
        let capture_ts_us = (cap_hi << 32) | cap_lo;
        let encode_delta_us = cursor.get_u32() as u64;
        let encode_done_ts_us = capture_ts_us.saturating_add(encode_delta_us);

        Ok((
            Self {
                kind,
                flags,
                frame_id,
                slice_idx,
                slice_count,
                capture_ts_us,
                encode_done_ts_us,
            },
            Bytes::copy_from_slice(cursor),
        ))
    }

    pub fn is_keyframe(&self) -> bool {
        self.flags & MEDIA_FLAG_KEYFRAME != 0
    }
}

/// Split an encoded video frame into MTU-safe media packets ready for QUIC Datagram + FEC.
/// Frames larger than 8 MiB are rejected rather than silently truncated.
pub fn packetize_video_frame(
    frame_id: u32,
    is_keyframe: bool,
    capture_ts_us: u64,
    encode_done_ts_us: u64,
    encoded_frame: &[u8],
    max_slice_payload: usize,
) -> Result<Vec<Bytes>, TunnelError> {
    if encoded_frame.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(TunnelError::Protocol(
            star_proto::ProtoError::PayloadTooLarge {
                size: encoded_frame.len(),
                max: MAX_VIDEO_FRAME_BYTES,
            },
        ));
    }
    let chunk_size = max_slice_payload.clamp(256, MAX_VIDEO_SLICE_BYTES);
    let slices: Vec<&[u8]> = if encoded_frame.is_empty() {
        vec![&[]]
    } else {
        encoded_frame.chunks(chunk_size).collect()
    };
    let slice_count = slices.len() as u16;
    let flags = if is_keyframe { MEDIA_FLAG_KEYFRAME } else { 0 };

    Ok(slices
        .into_iter()
        .enumerate()
        .map(|(idx, chunk)| {
            MediaPacketHeader {
                kind: ChannelKind::Video,
                flags,
                frame_id,
                slice_idx: idx as u16,
                slice_count,
                capture_ts_us,
                encode_done_ts_us,
            }
            .encode(chunk)
        })
        .collect())
}

/// Send an interactive HID input event (mouse/keyboard/gamepad) on the highest-priority
/// channel, automatically duplicating the packet when link loss exceeds 1%.
pub async fn send_hid_input(
    writer: &MuxStreamWriter,
    seq: u32,
    capture_ts_us: u64,
    hid_payload: &[u8],
    link_loss_ppm: u32,
) -> Result<(), TunnelError> {
    let redundant = link_loss_ppm >= 10_000;
    let pkt = MediaPacketHeader {
        kind: ChannelKind::HidInput,
        flags: if redundant { MEDIA_FLAG_REDUNDANT } else { 0 },
        frame_id: seq,
        slice_idx: 0,
        slice_count: 1,
        capture_ts_us,
        encode_done_ts_us: capture_ts_us,
    }
    .encode(hid_payload);

    writer.send_priority_datagram(pkt.clone()).await?;
    if redundant {
        writer.send_priority_datagram(pkt).await?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct AssembledFrame {
    pub frame_id: u32,
    pub is_keyframe: bool,
    pub capture_ts_us: u64,
    pub encode_done_ts_us: u64,
    pub first_rx_at: Instant,
    pub complete_rx_at: Instant,
    pub payload: Bytes,
}

#[derive(Debug)]
struct PendingFrame {
    is_keyframe: bool,
    capture_ts_us: u64,
    encode_done_ts_us: u64,
    slice_count: u16,
    first_rx_at: Instant,
    payload_bytes: usize,
    slices: BTreeMap<u16, Bytes>,
}

/// Ultra-shallow adaptive jitter buffer and frame reassembler for 60–120fps streaming.
///
/// Holds at most eight incomplete frames (8 MiB each) and two completed frames.
/// Frames older than 50ms are discarded; completed frames wait for a target
/// delay capped at 33ms. Sequence comparisons support u32 wraparound.
#[derive(Debug)]
pub struct AdaptiveJitterBuffer {
    pending: BTreeMap<u32, PendingFrame>,
    ready: VecDeque<AssembledFrame>,
    recent_frames: VecDeque<u32>,
    last_released_frame_id: Option<u32>,
    target_delay: Duration,
    max_frame_age: Duration,
    frames_completed: u64,
    frames_expired: u64,
}

impl AdaptiveJitterBuffer {
    pub fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            ready: VecDeque::new(),
            recent_frames: VecDeque::new(),
            last_released_frame_id: None,
            target_delay: Duration::ZERO,
            max_frame_age: Duration::from_millis(50),
            frames_completed: 0,
            frames_expired: 0,
        }
    }

    pub fn target_delay(&self) -> Duration {
        self.target_delay
    }

    pub fn frames_completed(&self) -> u64 {
        self.frames_completed
    }

    pub fn frames_expired(&self) -> u64 {
        self.frames_expired
    }

    /// Adapt jitter buffer depth from link jitter: `min(33ms, 2 * jitter_ms)`,
    /// shrinking to 0ms when link jitter is < 2ms.
    pub fn adapt_to_link(&mut self, snap: &LinkSnapshot) -> Duration {
        let jitter_ms = snap.jitter_ms.unwrap_or(0.0);
        if !jitter_ms.is_finite() || jitter_ms < 0.0 {
            return self.target_delay;
        }
        let delay_ms = if jitter_ms < 2.0 {
            0.0
        } else {
            (jitter_ms * 2.0).min(33.0)
        };
        self.target_delay = Duration::from_secs_f32(delay_ms / 1000.0);
        self.target_delay
    }

    /// Push one received video slice packet. Immediately moves completed frames
    /// to the ready queue and evicts expired stale frames.
    pub fn push_slice(&mut self, header: MediaPacketHeader, payload: Bytes) {
        if header.kind != ChannelKind::Video
            || header.slice_count == 0
            || header.slice_idx >= header.slice_count
            || payload.len() > MAX_VIDEO_SLICE_BYTES
        {
            return;
        }
        if let Some(last) = self.last_released_frame_id
            && !frame_is_newer(header.frame_id, last)
        {
            return;
        }

        let now = Instant::now();
        self.evict_stale(now);
        if self.recent_frames.contains(&header.frame_id) {
            return;
        }
        if !self.pending.contains_key(&header.frame_id)
            && self.pending.len() == MAX_PENDING_FRAMES
            && let Some((&oldest, _)) = self.pending.iter().min_by_key(|(_, f)| f.first_rx_at)
        {
            self.expire_pending(oldest);
        }
        let entry = self
            .pending
            .entry(header.frame_id)
            .or_insert_with(|| PendingFrame {
                is_keyframe: header.is_keyframe(),
                capture_ts_us: header.capture_ts_us,
                encode_done_ts_us: header.encode_done_ts_us,
                slice_count: header.slice_count,
                first_rx_at: now,
                payload_bytes: 0,
                slices: BTreeMap::new(),
            });
        if entry.slice_count != header.slice_count
            || entry.is_keyframe != header.is_keyframe()
            || entry.capture_ts_us != header.capture_ts_us
            || entry.encode_done_ts_us != header.encode_done_ts_us
            || entry.slices.contains_key(&header.slice_idx)
        {
            return;
        }
        if entry.payload_bytes + payload.len() > MAX_VIDEO_FRAME_BYTES {
            self.expire_pending(header.frame_id);
            return;
        }
        entry.payload_bytes += payload.len();
        entry.slices.insert(header.slice_idx, payload);

        if entry.slices.len() == entry.slice_count as usize
            && let Some(done) = self.pending.remove(&header.frame_id)
        {
            let mut merged = BytesMut::with_capacity(done.payload_bytes);
            for (_, slice) in done.slices {
                merged.extend_from_slice(&slice);
            }
            self.frames_completed += 1;
            self.remember_frame(header.frame_id);
            let position = self
                .ready
                .iter()
                .position(|frame| frame_is_newer(frame.frame_id, header.frame_id))
                .unwrap_or(self.ready.len());
            self.ready.insert(
                position,
                AssembledFrame {
                    frame_id: header.frame_id,
                    is_keyframe: done.is_keyframe,
                    capture_ts_us: done.capture_ts_us,
                    encode_done_ts_us: done.encode_done_ts_us,
                    first_rx_at: done.first_rx_at,
                    complete_rx_at: now,
                    payload: merged.freeze(),
                },
            );
            // Keep ready queue ultra-shallow (at most 2 frames) to forbid bufferbloat.
            while self.ready.len() > 2 {
                self.ready.pop_front();
                self.frames_expired += 1;
            }
        }
    }

    /// Pop the next ready frame whose jitter target delay has elapsed.
    pub fn pop_ready(&mut self) -> Option<AssembledFrame> {
        let now = Instant::now();
        self.evict_stale(now);
        if let Some(front) = self.ready.front()
            && now.duration_since(front.first_rx_at) >= self.target_delay
            && let Some(frame) = self.ready.pop_front()
        {
            self.last_released_frame_id = Some(frame.frame_id);
            self.evict_stale(now);
            return Some(frame);
        }
        None
    }

    fn evict_stale(&mut self, now: Instant) {
        let max_age = self.max_frame_age;
        let last_released = self.last_released_frame_id;
        let expired: Vec<u32> = self
            .pending
            .iter()
            .filter(|(id, f)| {
                now.duration_since(f.first_rx_at) > max_age
                    || last_released.is_some_and(|last| !frame_is_newer(**id, last))
            })
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            self.expire_pending(id);
        }
        let before = self.ready.len();
        self.ready.retain(|f| {
            now.duration_since(f.first_rx_at) <= max_age
                && last_released.is_none_or(|last| frame_is_newer(f.frame_id, last))
        });
        self.frames_expired += (before - self.ready.len()) as u64;
    }

    fn expire_pending(&mut self, id: u32) {
        if self.pending.remove(&id).is_some() {
            self.frames_expired += 1;
            self.remember_frame(id);
        }
    }

    fn remember_frame(&mut self, id: u32) {
        if self.recent_frames.len() == RECENT_FRAME_WINDOW {
            self.recent_frames.pop_front();
        }
        self.recent_frames.push_back(id);
    }
}

fn frame_is_newer(id: u32, previous: u32) -> bool {
    let distance = id.wrapping_sub(previous);
    distance != 0 && distance < (1 << 31)
}

impl Default for AdaptiveJitterBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// One frame's end-to-end Motion-to-Photon latency breakdown (milliseconds).
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameStageTimings {
    pub encode_ms: f32,
    pub network_ms: f32,
    pub jitter_buffer_ms: f32,
    pub decode_ms: f32,
    pub render_ms: f32,
}

impl FrameStageTimings {
    pub fn total_ms(&self) -> f32 {
        self.encode_ms + self.network_ms + self.jitter_buffer_ms + self.decode_ms + self.render_ms
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PipelineSummary {
    pub frames: u64,
    pub total_p50_ms: f32,
    pub total_p99_ms: f32,
    pub encode_p99_ms: f32,
    pub network_p99_ms: f32,
    pub decode_p99_ms: f32,
}

/// Sliding-window Motion-to-Photon stage telemetry profiler.
#[derive(Debug)]
pub struct PipelineTelemetry {
    max_samples: usize,
    frames: u64,
    totals: VecDeque<f32>,
    encodes: VecDeque<f32>,
    networks: VecDeque<f32>,
    decodes: VecDeque<f32>,
}

impl PipelineTelemetry {
    pub fn new(window: usize) -> Self {
        let cap = window.max(1);
        Self {
            max_samples: cap,
            frames: 0,
            totals: VecDeque::with_capacity(cap),
            encodes: VecDeque::with_capacity(cap),
            networks: VecDeque::with_capacity(cap),
            decodes: VecDeque::with_capacity(cap),
        }
    }

    pub fn record(&mut self, t: FrameStageTimings) {
        self.frames += 1;
        push_bounded(&mut self.totals, self.max_samples, t.total_ms());
        push_bounded(&mut self.encodes, self.max_samples, t.encode_ms);
        push_bounded(&mut self.networks, self.max_samples, t.network_ms);
        push_bounded(&mut self.decodes, self.max_samples, t.decode_ms);
    }

    pub fn summary(&self) -> PipelineSummary {
        PipelineSummary {
            frames: self.frames,
            total_p50_ms: p_of(&self.totals, 0.50),
            total_p99_ms: p_of(&self.totals, 0.99),
            encode_p99_ms: p_of(&self.encodes, 0.99),
            network_p99_ms: p_of(&self.networks, 0.99),
            decode_p99_ms: p_of(&self.decodes, 0.99),
        }
    }
}

fn push_bounded(q: &mut VecDeque<f32>, cap: usize, v: f32) {
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(v.max(0.0));
}

fn p_of(q: &VecDeque<f32>, quantile: f32) -> f32 {
    if q.is_empty() {
        return 0.0;
    }
    let mut vals: Vec<f32> = q.iter().copied().collect();
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((vals.len() - 1) as f32 * quantile).ceil() as usize;
    vals[idx.min(vals.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_header_roundtrips_and_packetizes_slices() {
        let frame = vec![0x7e; 2600];
        let pkts = packetize_video_frame(42, true, 1_000_000, 1_004_500, &frame, 1000).unwrap();
        assert_eq!(pkts.len(), 3);

        let mut jb = AdaptiveJitterBuffer::new();
        for pkt in &pkts {
            let (hdr, body) = MediaPacketHeader::decode(pkt).unwrap();
            assert_eq!(hdr.frame_id, 42);
            assert!(hdr.is_keyframe());
            assert_eq!(hdr.encode_done_ts_us - hdr.capture_ts_us, 4_500);
            jb.push_slice(hdr, body);
        }

        let assembled = jb.pop_ready().expect("frame should be immediately ready");
        assert_eq!(assembled.frame_id, 42);
        assert_eq!(assembled.payload.len(), 2600);
        assert_eq!(assembled.payload.as_ref(), frame.as_slice());
    }

    #[test]
    fn jitter_buffer_caps_depth_and_profiles_stages() {
        let mut jb = AdaptiveJitterBuffer::new();
        let high_jitter = LinkSnapshot {
            jitter_ms: Some(40.0),
            ..Default::default()
        };
        assert_eq!(jb.adapt_to_link(&high_jitter), Duration::from_millis(33));

        let clean = LinkSnapshot {
            jitter_ms: Some(1.0),
            ..Default::default()
        };
        assert_eq!(jb.adapt_to_link(&clean), Duration::ZERO);

        let mut prof = PipelineTelemetry::new(60);
        for i in 0..60 {
            prof.record(FrameStageTimings {
                encode_ms: 4.0,
                network_ms: 15.0 + (i % 10) as f32,
                jitter_buffer_ms: 2.0,
                decode_ms: 4.5,
                render_ms: 6.0,
            });
        }
        let s = prof.summary();
        assert_eq!(s.frames, 60);
        assert!(
            s.total_p99_ms < 45.0,
            "expected <45ms P99, got {}",
            s.total_p99_ms
        );
        assert!(s.total_p50_ms <= s.total_p99_ms);
    }
}
