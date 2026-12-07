//! Adaptive lightweight XOR block FEC for real-time unreliable datagrams.
//!
//! Design goals for low-latency remote desktop & interactive UDP traffic:
//! - **Zero added delay on clean packets**: data packets emit immediately on arrival.
//! - **Variable-length packet recovery**: XORing `orig_len` into the parity header
//!   recovers exact byte length of any single lost packet in a block.
//! - **Adaptive overhead**: disabled below 0.5% loss, scales smoothly from 10% (10:1)
//!   to 33% (3:1) redundancy as observed link loss climbs.

use std::collections::{HashMap, VecDeque};

use bytes::{BufMut, Bytes, BytesMut};

use crate::TunnelError;

pub const FEC_HEADER_LEN: usize = 8;
const FEC_MAGIC: u8 = 0x53; // 'S'
const FLAG_DATA: u8 = 0x01;
const FLAG_PARITY: u8 = 0x02;
const MAX_ACTIVE_GROUPS: usize = 32;

/// Chooses XOR block size (`data_shards` per 1 parity packet) from observed link loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveFecPolicy;

impl AdaptiveFecPolicy {
    /// Returns `None` when FEC should be disabled (0% overhead), or `Some(k)`
    /// meaning emit 1 parity packet for every `k` data packets.
    pub fn shards_for_loss_ppm(loss_ppm: u32) -> Option<u8> {
        match loss_ppm {
            0..5_000 => None,
            5_000..20_000 => Some(10),
            20_000..50_000 => Some(5),
            _ => Some(3),
        }
    }
}

/// Stateful single-parity XOR block FEC encoder.
#[derive(Debug)]
pub struct FecEncoder {
    data_shards: Option<u8>,
    group_id: u16,
    index_in_group: u8,
    parity_buf: Vec<u8>,
    parity_len_xor: u16,
}

impl FecEncoder {
    pub fn new(data_shards: Option<u8>) -> Self {
        Self {
            data_shards: data_shards.map(|k| k.clamp(2, 32)),
            group_id: 1,
            index_in_group: 0,
            parity_buf: Vec::new(),
            parity_len_xor: 0,
        }
    }

    pub fn data_shards(&self) -> Option<u8> {
        self.data_shards
    }

    /// Update FEC redundancy dynamically (e.g. driven by `LinkSnapshot::loss_ppm`).
    /// Takes effect cleanly at the next group boundary.
    pub fn set_data_shards(&mut self, data_shards: Option<u8>) {
        let clamped = data_shards.map(|k| k.clamp(2, 32));
        if clamped != self.data_shards {
            self.data_shards = clamped;
            self.reset_group();
        }
    }

    pub fn adapt_to_loss_ppm(&mut self, loss_ppm: u32) {
        self.set_data_shards(AdaptiveFecPolicy::shards_for_loss_ppm(loss_ppm));
    }

    /// Encode one application datagram into 1 data packet (+ 1 parity packet when
    /// a FEC group completes). When FEC is disabled (`data_shards == None`), wraps
    /// as a single ungrouped data shard (`data_shards = 1`) for uniform decoding.
    pub fn encode(&mut self, payload: &[u8]) -> Result<Vec<Bytes>, TunnelError> {
        if payload.len() > u16::MAX as usize {
            return Err(TunnelError::Protocol(
                star_proto::ProtoError::PayloadTooLarge {
                    size: payload.len(),
                    max: u16::MAX as usize,
                },
            ));
        }

        let Some(k) = self.data_shards else {
            let pkt = pack_packet(
                FLAG_DATA,
                self.group_id,
                0,
                1,
                payload.len() as u16,
                payload,
            );
            self.group_id = self.group_id.wrapping_add(1);
            return Ok(vec![pkt]);
        };

        let idx = self.index_in_group;
        let orig_len = payload.len() as u16;
        let data_pkt = pack_packet(FLAG_DATA, self.group_id, idx, k, orig_len, payload);

        if self.parity_buf.len() < payload.len() {
            self.parity_buf.resize(payload.len(), 0);
        }
        for (dst, &src) in self.parity_buf.iter_mut().zip(payload.iter()) {
            *dst ^= src;
        }
        self.parity_len_xor ^= orig_len;
        self.index_in_group += 1;

        let mut out = Vec::with_capacity(2);
        out.push(data_pkt);

        if self.index_in_group >= k {
            let parity_pkt = pack_packet(
                FLAG_PARITY,
                self.group_id,
                k,
                k,
                self.parity_len_xor,
                &self.parity_buf,
            );
            out.push(parity_pkt);
            self.reset_group();
        }

        Ok(out)
    }

    fn reset_group(&mut self) {
        self.group_id = self.group_id.wrapping_add(1);
        self.index_in_group = 0;
        self.parity_buf.clear();
        self.parity_len_xor = 0;
    }
}

#[derive(Debug, Default)]
struct GroupState {
    data_shards: u8,
    received: HashMap<u8, Bytes>,
    parity: Option<(u16, Bytes)>,
    recovered: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FecStats {
    pub data_received: u64,
    pub parity_received: u64,
    pub packets_recovered: u64,
    pub duplicates_ignored: u64,
}

/// Zero-delay XOR block FEC decoder with bounded group memory.
#[derive(Debug, Default)]
pub struct FecDecoder {
    groups: HashMap<u16, GroupState>,
    group_order: VecDeque<u16>,
    stats: FecStats,
}

impl FecDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stats(&self) -> FecStats {
        self.stats
    }

    /// Decode an incoming FEC packet.
    /// Returns 0, 1, or 2 application payloads (immediate data + optional reconstructed loss).
    pub fn decode(&mut self, raw: &[u8]) -> Result<Vec<Bytes>, TunnelError> {
        if raw.len() < FEC_HEADER_LEN || raw[0] != FEC_MAGIC {
            return Err(TunnelError::Transport("invalid FEC packet header".into()));
        }

        let flags = raw[1];
        let group_id = u16::from_be_bytes([raw[2], raw[3]]);
        let index = raw[4];
        let data_shards = raw[5];
        let orig_len = u16::from_be_bytes([raw[6], raw[7]]);
        let body = &raw[FEC_HEADER_LEN..];

        if !(1..=32).contains(&data_shards) || body.len() > u16::MAX as usize {
            return Err(TunnelError::Transport(
                "invalid FEC shard size or count".into(),
            ));
        }
        match flags {
            FLAG_DATA if index < data_shards && body.len() == orig_len as usize => {}
            FLAG_PARITY if data_shards > 1 && index == data_shards => {}
            _ => return Err(TunnelError::Transport("invalid FEC shard header".into())),
        }

        // Fast-path passthrough when FEC was disabled by sender (`data_shards == 1`).
        if flags == FLAG_DATA && data_shards == 1 {
            self.stats.data_received += 1;
            return Ok(vec![Bytes::copy_from_slice(&body[..orig_len as usize])]);
        }

        // Evict by arrival order, not numeric ID: group IDs wrap at u16::MAX.
        // Validate first so rejected packets cannot accumulate empty groups.
        if !self.groups.contains_key(&group_id) {
            if self.groups.len() == MAX_ACTIVE_GROUPS
                && let Some(oldest) = self.group_order.pop_front()
            {
                self.groups.remove(&oldest);
            }
            self.group_order.push_back(group_id);
        }
        let mut emitted = Vec::with_capacity(2);
        let group = self.groups.entry(group_id).or_insert_with(|| GroupState {
            data_shards,
            ..Default::default()
        });
        if group.data_shards != data_shards {
            return Err(TunnelError::Transport("inconsistent FEC group size".into()));
        }

        match flags {
            FLAG_DATA => {
                if group.received.contains_key(&index) {
                    self.stats.duplicates_ignored += 1;
                    return Ok(emitted);
                }
                let payload = Bytes::copy_from_slice(body);
                self.stats.data_received += 1;
                group.received.insert(index, payload.clone());
                emitted.push(payload);
            }
            FLAG_PARITY => {
                self.stats.parity_received += 1;
                group.parity = Some((orig_len, Bytes::copy_from_slice(body)));
            }
            _ => {
                return Err(TunnelError::Transport("unknown FEC packet flags".into()));
            }
        }

        // Attempt single-packet reconstruction if exactly 1 shard is missing and parity exists.
        if !group.recovered
            && group.received.len() == (group.data_shards as usize).saturating_sub(1)
            && let Some((parity_len_xor, ref parity_bytes)) = group.parity
        {
            let mut missing_idx = None;
            for i in 0..group.data_shards {
                if !group.received.contains_key(&i) {
                    missing_idx = Some(i);
                    break;
                }
            }
            if let Some(missing) = missing_idx {
                let mut rec_len = parity_len_xor;
                let mut buf = parity_bytes.to_vec();
                for pkt in group.received.values() {
                    rec_len ^= pkt.len() as u16;
                    if buf.len() < pkt.len() {
                        buf.resize(pkt.len(), 0);
                    }
                    for (dst, &src) in buf.iter_mut().zip(pkt.iter()) {
                        *dst ^= src;
                    }
                }
                let exact_len = rec_len as usize;
                if exact_len <= buf.len() {
                    buf.truncate(exact_len);
                    let recovered = Bytes::from(buf);
                    group.received.insert(missing, recovered.clone());
                    group.recovered = true;
                    self.stats.packets_recovered += 1;
                    emitted.push(recovered);
                }
            }
        }

        Ok(emitted)
    }
}

fn pack_packet(
    flags: u8,
    group_id: u16,
    index: u8,
    data_shards: u8,
    orig_len: u16,
    payload: &[u8],
) -> Bytes {
    let mut buf = BytesMut::with_capacity(FEC_HEADER_LEN + payload.len());
    buf.put_u8(FEC_MAGIC);
    buf.put_u8(flags);
    buf.put_u16(group_id);
    buf.put_u8(index);
    buf.put_u8(data_shards);
    buf.put_u16(orig_len);
    buf.put_slice(payload);
    buf.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_policy_scales_with_loss() {
        assert_eq!(AdaptiveFecPolicy::shards_for_loss_ppm(0), None);
        assert_eq!(AdaptiveFecPolicy::shards_for_loss_ppm(4_999), None);
        assert_eq!(AdaptiveFecPolicy::shards_for_loss_ppm(10_000), Some(10));
        assert_eq!(AdaptiveFecPolicy::shards_for_loss_ppm(30_000), Some(5));
        assert_eq!(AdaptiveFecPolicy::shards_for_loss_ppm(80_000), Some(3));
    }

    #[test]
    fn recovers_variable_length_lost_packet_with_zero_clean_delay() {
        let mut enc = FecEncoder::new(Some(4));
        let mut dec = FecDecoder::new();

        let inputs: Vec<&[u8]> = vec![
            b"frame-0-short",
            b"frame-1-this-packet-will-be-dropped-in-transit-and-is-longer!",
            b"frame-2-mid-length-slice",
            b"frame-3-end",
        ];

        let mut wire = Vec::new();
        for inp in &inputs {
            wire.extend(enc.encode(inp).unwrap());
        }
        assert_eq!(wire.len(), 5, "4 data shards + 1 parity shard");

        // Drop packet #1 completely!
        let mut delivered = Vec::new();
        for (i, pkt) in wire.iter().enumerate() {
            if i == 1 {
                continue;
            }
            delivered.extend(dec.decode(pkt).unwrap());
        }

        assert_eq!(dec.stats().packets_recovered, 1);
        assert_eq!(delivered.len(), 4);
        assert_eq!(delivered[0], Bytes::from_static(inputs[0]));
        assert_eq!(delivered[1], Bytes::from_static(inputs[2]));
        assert_eq!(delivered[2], Bytes::from_static(inputs[3]));
        assert_eq!(delivered[3], Bytes::from_static(inputs[1]));
    }
}
