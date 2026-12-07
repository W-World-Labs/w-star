//! Core hardware-agnostic traits for screen capture, zero-latency hardware
//! encoding/decoding, HID input injection, and client-side cursor sync.

use bytes::Bytes;

/// Raw captured desktop frame (BGRA or NV12).
#[derive(Debug, Clone)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub capture_ts_us: u64,
    pub data: Bytes,
}

/// Encoded H.264 / HEVC / AV1 (or synthetic) access unit.
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub frame_id: u32,
    pub is_keyframe: bool,
    pub capture_ts_us: u64,
    pub encode_done_ts_us: u64,
    pub payload: Bytes,
}

/// Decoded frame ready for low-latency presentation.
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub frame_id: u32,
    pub width: u32,
    pub height: u32,
    pub decode_ms: f32,
    pub payload_bytes: usize,
}

/// Compact client-side cursor update to hide network RTT during mouse movement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorShape {
    pub cursor_id: u32,
    pub visible: bool,
    pub hot_x: u16,
    pub hot_y: u16,
}

pub trait ScreenCapturer: Send {
    fn capture_next(&mut self) -> anyhow::Result<RawFrame>;
    fn backend_name(&self) -> &'static str;
}

pub trait VideoEncoder: Send {
    fn encode(&mut self, frame: &RawFrame, force_keyframe: bool) -> anyhow::Result<EncodedFrame>;
    fn set_bitrate_bps(&mut self, bitrate_bps: u64);
    fn bitrate_bps(&self) -> u64;
    fn backend_name(&self) -> &'static str;
}

pub trait VideoDecoder: Send {
    fn decode(&mut self, frame: &EncodedFrame) -> anyhow::Result<DecodedFrame>;
    fn backend_name(&self) -> &'static str;
}
