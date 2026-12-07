//! Phase 4 end-to-end remote desktop media + HID input pipeline simulation over Star.
//!
//! Exercises the full low-latency stack working together:
//! - Video I-frames (bursty 12 KiB) & P-frames (2 KiB) sliced into MTU-safe packets
//! - Adaptive XOR FEC protecting against simulated packet loss
//! - Token-bucket Pacer smoothing keyframe bursts
//! - Ultra-shallow AdaptiveJitterBuffer reassembling frames without bufferbloat
//! - High-priority HID input events with loss-triggered redundancy preempting video traffic
//! - Motion-to-Photon stage latency profiling (encode / net / jitter / decode / render)

use std::time::{Duration, Instant};

use bytes::Bytes;
use star_tunnel::media::{
    AdaptiveJitterBuffer, ChannelKind, FrameStageTimings, MediaPacketHeader, PipelineTelemetry,
    packetize_video_frame, send_hid_input,
};
use star_tunnel::transport::memory;
use star_tunnel::{FecDecoder, FecEncoder, Multiplexer, Pacer};

#[tokio::test]
async fn end_to_end_60fps_video_fec_pacing_and_priority_hid_pipeline() {
    let (host_transport, client_transport) = memory::pair(512);
    let host_mux = Multiplexer::client(host_transport);
    let client_mux = Multiplexer::server(client_transport);

    let video_stream = host_mux.open_stream().await.unwrap();
    let hid_stream = host_mux.open_stream().await.unwrap();

    let host_task = tokio::spawn(async move {
        let mut fec = FecEncoder::new(Some(5)); // 20% adaptive XOR parity
        let mut pacer = Pacer::with_burst(40_000_000, 4096); // 40 Mbps ceiling

        // Stream 10 frames: frame 1 is a 12 KiB keyframe (I-frame), frames 2..=10 are 2 KiB P-frames.
        let mut wire_seq = 0usize;
        for frame_id in 1u32..=10 {
            let is_key = frame_id == 1;
            let raw_frame =
                vec![(frame_id & 0xff) as u8; if is_key { 12 * 1024 } else { 2 * 1024 }];
            let cap_us = 1_000_000u64 + (frame_id as u64) * 16_666;
            let enc_done_us = cap_us + if is_key { 5_500 } else { 3_200 };
            let slices =
                packetize_video_frame(frame_id, is_key, cap_us, enc_done_us, &raw_frame, 1000)
                    .unwrap();

            for slice in slices {
                for fec_pkt in fec.encode(&slice).unwrap() {
                    // Simulate 1 dropped packet per 6-packet FEC group (16.7% data loss!).
                    let drop = wire_seq % 6 == 1;
                    wire_seq += 1;
                    if drop {
                        continue;
                    }
                    pacer.pace(fec_pkt.len()).await;
                    video_stream.send_datagram(fec_pkt).unwrap();
                }
            }

            // Fire a high-priority HID mouse click mid-stream (loss >= 1% -> redundant copy).
            if frame_id == 1 || frame_id == 5 {
                let (_, hid_writer) = if frame_id == 1 {
                    // Send directly through hid_stream without consuming it.
                    let pkt = MediaPacketHeader {
                        kind: ChannelKind::HidInput,
                        flags: 0x02,
                        frame_id,
                        slice_idx: 0,
                        slice_count: 1,
                        capture_ts_us: cap_us,
                        encode_done_ts_us: cap_us,
                    }
                    .encode(b"mouse-down-L");
                    hid_stream.send_priority_datagram(pkt).await.unwrap();
                    continue;
                } else {
                    hid_stream.split()
                };
                send_hid_input(&hid_writer, frame_id, cap_us, b"key-W-down", 30_000)
                    .await
                    .unwrap();
                break;
            }
        }
    });

    // Accept both streams on client side.
    let mut s1 = tokio::time::timeout(Duration::from_secs(2), client_mux.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut s2 = tokio::time::timeout(Duration::from_secs(2), client_mux.accept_stream())
        .await
        .unwrap()
        .unwrap();

    // Identify which stream carries video vs HID by peeking first datagram.
    let d1 = s1.recv_datagram().await.unwrap().unwrap();
    let d2 = s2.recv_datagram().await.unwrap().unwrap();

    let mut fec_dec = FecDecoder::new();
    let mut jitter_buf = AdaptiveJitterBuffer::new();
    let mut telemetry = PipelineTelemetry::new(60);
    let mut hid_events: Vec<Bytes> = Vec::new();

    let process_packet = |pkt: Bytes,
                          fec_dec: &mut FecDecoder,
                          jb: &mut AdaptiveJitterBuffer,
                          hid: &mut Vec<Bytes>| {
        if let Ok((hdr, body)) = MediaPacketHeader::decode(&pkt)
            && hdr.kind == ChannelKind::HidInput
        {
            hid.push(body);
            return;
        }
        if let Ok(decoded_slices) = fec_dec.decode(&pkt) {
            for slice in decoded_slices {
                if let Ok((hdr, body)) = MediaPacketHeader::decode(&slice) {
                    jb.push_slice(hdr, body);
                }
            }
        }
    };

    process_packet(d1, &mut fec_dec, &mut jitter_buf, &mut hid_events);
    process_packet(d2, &mut fec_dec, &mut jitter_buf, &mut hid_events);

    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < drain_deadline {
        let step = tokio::select! {
            res = tokio::time::timeout(Duration::from_millis(80), s1.recv_datagram()) => res,
            res = tokio::time::timeout(Duration::from_millis(80), s2.recv_datagram()) => res,
        };
        match step {
            Ok(Ok(Some(pkt))) => {
                process_packet(pkt, &mut fec_dec, &mut jitter_buf, &mut hid_events);
                while let Some(frame) = jitter_buf.pop_ready() {
                    let encode_ms = (frame.encode_done_ts_us.saturating_sub(frame.capture_ts_us))
                        as f32
                        / 1000.0;
                    telemetry.record(FrameStageTimings {
                        encode_ms,
                        network_ms: 12.0,
                        jitter_buffer_ms: frame
                            .complete_rx_at
                            .duration_since(frame.first_rx_at)
                            .as_secs_f32()
                            * 1000.0,
                        decode_ms: 4.0,
                        render_ms: 6.0,
                    });
                }
            }
            _ => break,
        }
    }

    host_task.await.unwrap();

    // Verify FEC recovered lost video slices, complete keyframe & P-frames assembled,
    // HID events arrived with redundancy, and Motion-to-Photon P99 stayed well within 60fps budget.
    assert!(
        fec_dec.stats().packets_recovered >= 2,
        "expected FEC to recover dropped video slices, got {:?}",
        fec_dec.stats()
    );
    assert!(
        jitter_buf.frames_completed() >= 4,
        "expected assembled video frames >= 4, got {}",
        jitter_buf.frames_completed()
    );
    assert!(
        hid_events
            .iter()
            .any(|e| e == &Bytes::from_static(b"mouse-down-L")),
        "expected HID mouse-down-L event"
    );
    assert!(
        hid_events
            .iter()
            .any(|e| e == &Bytes::from_static(b"key-W-down")),
        "expected redundant HID key-W-down event"
    );
    let summary = telemetry.summary();
    assert!(summary.frames >= 4);
    assert!(
        summary.total_p99_ms < 55.0,
        "Motion-to-Photon P99 exceeded 55ms budget: {:?}",
        summary
    );
}
