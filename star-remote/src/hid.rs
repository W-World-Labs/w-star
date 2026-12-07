//! Compact 12-byte binary HID input codec + duplicate filter (for loss-triggered
//! dual-send redundancy) + safe injector abstraction.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use bytes::{Buf, BufMut, Bytes, BytesMut};

pub const HID_EVENT_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidEvent {
    /// Normalized absolute pointer position (0..=65535 on both axes).
    MouseMoveAbs { x_norm: u16, y_norm: u16 },
    /// Relative mouse delta (for FPS / locked-cursor gaming).
    MouseMoveRel { dx: i16, dy: i16 },
    /// Mouse button press/release (1=Left, 2=Right, 3=Middle, 4/5=Side).
    MouseButton { button: u8, pressed: bool },
    /// Scroll wheel delta.
    MouseWheel { dx: i16, dy: i16 },
    /// Physical keyboard scancode press/release.
    Key { scancode: u16, pressed: bool },
    /// Gamepad compact state (bitmask + left/right sticks).
    Gamepad { buttons: u16, lx: i16, ly: i16 },
}

impl HidEvent {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(HID_EVENT_LEN);
        match *self {
            Self::MouseMoveAbs { x_norm, y_norm } => {
                buf.put_u8(1);
                buf.put_u8(0);
                buf.put_u16(x_norm);
                buf.put_u16(y_norm);
                buf.put_u32(0);
                buf.put_u16(0);
            }
            Self::MouseMoveRel { dx, dy } => {
                buf.put_u8(2);
                buf.put_u8(0);
                buf.put_i16(dx);
                buf.put_i16(dy);
                buf.put_u32(0);
                buf.put_u16(0);
            }
            Self::MouseButton { button, pressed } => {
                buf.put_u8(3);
                buf.put_u8(u8::from(pressed));
                buf.put_u8(button);
                buf.put_u8(0);
                buf.put_u64(0);
            }
            Self::MouseWheel { dx, dy } => {
                buf.put_u8(4);
                buf.put_u8(0);
                buf.put_i16(dx);
                buf.put_i16(dy);
                buf.put_u32(0);
                buf.put_u16(0);
            }
            Self::Key { scancode, pressed } => {
                buf.put_u8(5);
                buf.put_u8(u8::from(pressed));
                buf.put_u16(scancode);
                buf.put_u64(0);
            }
            Self::Gamepad { buttons, lx, ly } => {
                buf.put_u8(6);
                buf.put_u8(0);
                buf.put_u16(buttons);
                buf.put_i16(lx);
                buf.put_i16(ly);
                buf.put_u32(0);
            }
        }
        buf.freeze()
    }

    pub fn decode(raw: &[u8]) -> anyhow::Result<Self> {
        if raw.len() < HID_EVENT_LEN {
            anyhow::bail!("HID packet too short: {} < {}", raw.len(), HID_EVENT_LEN);
        }
        let mut cur = raw;
        let kind = cur.get_u8();
        let flag = cur.get_u8();
        match kind {
            1 => Ok(Self::MouseMoveAbs {
                x_norm: cur.get_u16(),
                y_norm: cur.get_u16(),
            }),
            2 => Ok(Self::MouseMoveRel {
                dx: cur.get_i16(),
                dy: cur.get_i16(),
            }),
            3 => Ok(Self::MouseButton {
                button: cur.get_u8(),
                pressed: flag != 0,
            }),
            4 => Ok(Self::MouseWheel {
                dx: cur.get_i16(),
                dy: cur.get_i16(),
            }),
            5 => Ok(Self::Key {
                scancode: cur.get_u16(),
                pressed: flag != 0,
            }),
            6 => Ok(Self::Gamepad {
                buttons: cur.get_u16(),
                lx: cur.get_i16(),
                ly: cur.get_i16(),
            }),
            other => anyhow::bail!("unknown HID event kind: {other}"),
        }
    }
}

/// Deduplicates the latest 256 sequence numbers, including reordered copies.
/// Older events are rejected. Sequences may wrap at `u32::MAX`; forward jumps
/// must be smaller than half the sequence space. Use a new instance per session.
#[derive(Debug, Default)]
pub struct HidDeduplicator {
    seen: VecDeque<u32>,
    latest: Option<u32>,
}

impl HidDeduplicator {
    const WINDOW: usize = 256;

    pub fn accept(&mut self, seq: u32) -> bool {
        match self.latest {
            Some(latest)
                if seq.wrapping_sub(latest) != 0 && seq.wrapping_sub(latest) < (1 << 31) =>
            {
                self.latest = Some(seq);
                self.seen
                    .retain(|seen| seq.wrapping_sub(*seen) < Self::WINDOW as u32);
            }
            Some(latest) if latest.wrapping_sub(seq) >= Self::WINDOW as u32 => return false,
            None => self.latest = Some(seq),
            _ => {}
        }
        if self.seen.contains(&seq) {
            return false;
        }
        self.seen.push_back(seq);
        true
    }
}

pub trait HidInjector: Send + Sync {
    fn inject(&self, event: HidEvent) -> anyhow::Result<()>;
}

/// Safe recording injector for headless benchmarking, dry-run hosts, and tests.
#[derive(Debug, Default, Clone)]
pub struct RecordingHidInjector {
    events: Arc<Mutex<Vec<HidEvent>>>,
}

impl RecordingHidInjector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<HidEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl HidInjector for RecordingHidInjector {
    fn inject(&self, event: HidEvent) -> anyhow::Result<()> {
        if let Ok(mut g) = self.events.lock() {
            g.push(event);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_events_roundtrip_and_deduplicate() {
        let cases = [
            HidEvent::MouseMoveAbs {
                x_norm: 32768,
                y_norm: 16384,
            },
            HidEvent::MouseMoveRel { dx: -12, dy: 45 },
            HidEvent::MouseButton {
                button: 1,
                pressed: true,
            },
            HidEvent::MouseWheel { dx: 0, dy: -120 },
            HidEvent::Key {
                scancode: 0x11,
                pressed: true,
            },
            HidEvent::Gamepad {
                buttons: 0x00ff,
                lx: -12000,
                ly: 24000,
            },
        ];
        for ev in cases {
            let enc = ev.encode();
            assert_eq!(enc.len(), HID_EVENT_LEN);
            assert_eq!(HidEvent::decode(&enc).unwrap(), ev);
        }

        let mut dedup = HidDeduplicator::default();
        assert!(dedup.accept(10));
        assert!(!dedup.accept(10));
        assert!(dedup.accept(11));
    }
}
