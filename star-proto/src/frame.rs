use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::ProtoError;

pub const FRAME_HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD_LEN: usize = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Control = 0,
    Data = 1,
    Heartbeat = 2,
    Close = 3,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0 => Ok(Self::Control),
            1 => Ok(Self::Data),
            2 => Ok(Self::Heartbeat),
            3 => Ok(Self::Close),
            other => Err(ProtoError::UnknownFrameType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameFlags(u8);

impl FrameFlags {
    pub const NONE: Self = Self(0);
    pub const FIN: Self = Self(0x01);
    pub const ACK: Self = Self(0x02);
    pub const RST: Self = Self(0x04);

    pub fn contains(self, flag: Self) -> bool {
        self.0 & flag.0 != 0
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn from_bits(bits: u8) -> Self {
        Self(bits)
    }
}

impl std::ops::BitOr for FrameFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    pub stream_id: u32,
    pub frame_type: FrameType,
    pub flags: FrameFlags,
    pub length: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Bytes,
}

impl Frame {
    pub fn new_data(stream_id: u32, payload: Bytes) -> Result<Self, ProtoError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        Ok(Self {
            header: FrameHeader {
                stream_id,
                frame_type: FrameType::Data,
                flags: FrameFlags::NONE,
                length: payload.len() as u16,
            },
            payload,
        })
    }

    pub fn new_control(payload: Bytes) -> Result<Self, ProtoError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        Ok(Self {
            header: FrameHeader {
                stream_id: 0,
                frame_type: FrameType::Control,
                flags: FrameFlags::NONE,
                length: payload.len() as u16,
            },
            payload,
        })
    }

    pub fn heartbeat() -> Self {
        Self {
            header: FrameHeader {
                stream_id: 0,
                frame_type: FrameType::Heartbeat,
                flags: FrameFlags::NONE,
                length: 0,
            },
            payload: Bytes::new(),
        }
    }

    pub fn close(stream_id: u32) -> Self {
        Self {
            header: FrameHeader {
                stream_id,
                frame_type: FrameType::Close,
                flags: FrameFlags::FIN,
                length: 0,
            },
            payload: Bytes::new(),
        }
    }

    pub fn encode(&self, dst: &mut BytesMut) {
        dst.reserve(FRAME_HEADER_LEN + self.payload.len());
        dst.put_u32(self.header.stream_id);
        dst.put_u8(self.header.frame_type as u8);
        dst.put_u8(self.header.flags.bits());
        dst.put_u16(self.header.length);
        dst.put_slice(&self.payload);
    }

    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        if src.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }

        let length = u16::from_be_bytes([src[6], src[7]]) as usize;
        let total = FRAME_HEADER_LEN + length;

        if src.len() < total {
            return Ok(None);
        }

        let mut header_buf = src.split_to(total);
        let stream_id = header_buf.get_u32();
        let frame_type = FrameType::from_u8(header_buf.get_u8())?;
        let flags = FrameFlags::from_bits(header_buf.get_u8());
        let _length = header_buf.get_u16();
        let payload = header_buf.freeze();

        Ok(Some(Frame {
            header: FrameHeader {
                stream_id,
                frame_type,
                flags,
                length: length as u16,
            },
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_data_frame() {
        let frame = Frame::new_data(42, Bytes::from("hello world")).unwrap();
        let mut buf = BytesMut::new();
        frame.encode(&mut buf);

        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.header.stream_id, 42);
        assert_eq!(decoded.header.frame_type, FrameType::Data);
        assert_eq!(decoded.payload, Bytes::from("hello world"));
    }

    #[test]
    fn roundtrip_heartbeat() {
        let frame = Frame::heartbeat();
        let mut buf = BytesMut::new();
        frame.encode(&mut buf);

        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.header.frame_type, FrameType::Heartbeat);
        assert_eq!(decoded.header.stream_id, 0);
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn partial_buffer_returns_none() {
        let frame = Frame::new_data(1, Bytes::from("test")).unwrap();
        let mut buf = BytesMut::new();
        frame.encode(&mut buf);

        let mut partial = buf.split_to(4);
        assert!(Frame::decode(&mut partial).unwrap().is_none());
    }

    #[test]
    fn payload_too_large_rejected() {
        let big = Bytes::from(vec![0u8; MAX_PAYLOAD_LEN + 1]);
        assert!(Frame::new_data(1, big).is_err());
    }

    #[test]
    fn close_frame_has_fin_flag() {
        let frame = Frame::close(7);
        assert!(frame.header.flags.contains(FrameFlags::FIN));
        assert_eq!(frame.header.frame_type, FrameType::Close);
    }
}
