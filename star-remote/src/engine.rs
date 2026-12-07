//! Closed-loop remote desktop Host & Viewer engine running over Star Tunnel's
//! QUIC BBR + RFC 9221 Unreliable Datagram + Priority QoS + Adaptive FEC + Pacing stack.

use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::QuicClientConfig;
use quinn::rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use star_proto::ControlMessage;
use star_tunnel::media::{
    AdaptiveJitterBuffer, ChannelKind, FrameStageTimings, MediaPacketHeader, PipelineSummary,
    PipelineTelemetry, packetize_video_frame, send_hid_input,
};
use star_tunnel::transport::quic::{QuicTransport, star_quic_transport_config};
use star_tunnel::{FecDecoder, FecEncoder, LinkMetrics, Multiplexer, Pacer, Transport};

use crate::hid::{HidDeduplicator, HidEvent, HidInjector, RecordingHidInjector};
use crate::synthetic::{SyntheticCapturer, SyntheticDecoder, SyntheticEncoder};
use crate::traits::{EncodedFrame, ScreenCapturer, VideoDecoder, VideoEncoder};

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub fps: u32,
    pub total_frames: u32,
    pub bitrate_mbps: u64,
    pub simulated_loss_pct: u8,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone)]
pub struct BenchReport {
    pub transport: String,
    pub unreliable_datagrams: bool,
    pub frames_sent: u32,
    pub frames_decoded: u64,
    pub frames_expired: u64,
    pub fec_recovered: u64,
    pub hid_events_injected: usize,
    pub final_bitrate_bps: u64,
    pub link_rtt_p50_ms: f32,
    pub link_rtt_p99_ms: f32,
    pub link_jitter_ms: f32,
    pub pipeline: PipelineSummary,
}

impl BenchReport {
    pub fn format_hud(&self) -> String {
        format!(
            "=== Star Remote Desktop HUD (Closed-Loop QUIC) ===\n\
             Transport       : {} (RFC 9221 Datagram: {})\n\
             Frames          : sent={} | decoded={} | expired={}\n\
             FEC Recovered   : {} packet(s)\n\
             HID Injected    : {} event(s) (deduplicated, priority lane)\n\
             Adapted Bitrate : {:.2} Mbps\n\
             Link RTT        : P50={:.2}ms | P99={:.2}ms | Jitter={:.2}ms\n\
             Motion-to-Photon: P50={:.2}ms | P99={:.2}ms (Encode P99={:.2}ms | Net P99={:.2}ms | Decode P99={:.2}ms)\n",
            self.transport,
            self.unreliable_datagrams,
            self.frames_sent,
            self.frames_decoded,
            self.frames_expired,
            self.fec_recovered,
            self.hid_events_injected,
            self.final_bitrate_bps as f64 / 1_000_000.0,
            self.link_rtt_p50_ms,
            self.link_rtt_p99_ms,
            self.link_jitter_ms,
            self.pipeline.total_p50_ms,
            self.pipeline.total_p99_ms,
            self.pipeline.encode_p99_ms,
            self.pipeline.network_p99_ms,
            self.pipeline.decode_p99_ms,
        )
    }
}

/// Run a complete loopback Host <-> Viewer closed-loop remote desktop session
/// over real Quinn QUIC (BBR + 1200B MTU + RFC 9221 Unreliable Datagram).
pub async fn run_quic_loopback_bench(cfg: BenchConfig) -> anyhow::Result<BenchReport> {
    star_tunnel::install_rustls_crypto_provider();

    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = generated.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
    let mut server_cfg = quinn::ServerConfig::with_single_cert(vec![cert.clone()], key.into())?;
    let transport_cfg = Arc::new(star_quic_transport_config());
    server_cfg.transport_config(transport_cfg.clone());

    let mut roots = RootCertStore::empty();
    roots.add(cert)?;
    let rustls = quinn::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(rustls)?));
    client_cfg.transport_config(transport_cfg);

    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse()?)?;
    let addr = endpoint.local_addr()?;

    let hid_injector = RecordingHidInjector::new();
    let host_injector = hid_injector.clone();
    let host_cfg = cfg.clone();

    let host_task = tokio::spawn(async move {
        let conn = endpoint
            .accept()
            .await
            .ok_or_else(|| anyhow::anyhow!("QUIC endpoint closed"))?
            .await?;
        let transport = QuicTransport::accept(conn).await?;
        let mux = Arc::new(Multiplexer::server(transport));

        // Handshake heartbeat primes QUIC bidirectional stream and measures initial RTT.
        if let Ok(ControlMessage::Heartbeat { client_ts_ms, .. }) = mux.recv_control().await {
            let _ = mux
                .send_control(ControlMessage::HeartbeatAck {
                    server_time: 1,
                    client_ts_ms,
                })
                .await;
        }

        let video_stream = mux.open_stream().await?;
        let hid_mux = mux.clone();
        let hid_loop = tokio::spawn(async move {
            let Ok(hid_stream) = hid_mux.accept_stream().await else {
                return;
            };
            let (mut hid_reader, _) = hid_stream.split();
            let mut dedup = HidDeduplicator::default();
            while let Ok(Some(pkt)) = hid_reader.recv_datagram().await {
                if let Ok((hdr, body)) = MediaPacketHeader::decode(&pkt)
                    && hdr.kind == ChannelKind::HidInput
                    && dedup.accept(hdr.frame_id)
                    && let Ok(ev) = HidEvent::decode(&body)
                {
                    let _ = host_injector.inject(ev);
                }
            }
        });

        let mut capturer = SyntheticCapturer::new(host_cfg.width, host_cfg.height);
        let target_bps = host_cfg.bitrate_mbps.saturating_mul(1_000_000);
        let mut encoder = SyntheticEncoder::new(host_cfg.fps, target_bps);
        let mut pacer = Pacer::with_burst(target_bps, 8 * 1024);
        let mut fec = FecEncoder::new(None);
        let sim_loss_ppm = (host_cfg.simulated_loss_pct as u32).saturating_mul(10_000);
        fec.adapt_to_loss_ppm(sim_loss_ppm);

        let drop_mod = if host_cfg.simulated_loss_pct == 0 {
            0usize
        } else {
            (100usize / host_cfg.simulated_loss_pct as usize).max(6)
        };

        let frame_interval = Duration::from_secs_f64(1.0 / host_cfg.fps.max(1) as f64);
        let mut wire_seq = 0usize;

        for frame_idx in 0..host_cfg.total_frames {
            let tick_start = Instant::now();
            let raw = capturer.capture_next()?;
            let encoded = encoder.encode(&raw, frame_idx == 0)?;
            let slices = packetize_video_frame(
                encoded.frame_id,
                encoded.is_keyframe,
                encoded.capture_ts_us,
                encoded.encode_done_ts_us,
                &encoded.payload,
                950,
            );

            for slice in slices {
                for fec_pkt in fec.encode(&slice)? {
                    wire_seq += 1;
                    if drop_mod > 0 && wire_seq.is_multiple_of(drop_mod) {
                        continue;
                    }
                    pacer.pace(fec_pkt.len()).await;
                    video_stream.send_datagram(fec_pkt)?;
                }
            }

            // Closed-loop feedback check every 10 frames.
            if frame_idx > 0
                && frame_idx.is_multiple_of(10)
                && let Ok(Ok(ControlMessage::Heartbeat {
                    client_ts_ms,
                    link_stats,
                    ..
                })) = tokio::time::timeout(Duration::from_millis(2), mux.recv_control()).await
            {
                let _ = mux
                    .send_control(ControlMessage::HeartbeatAck {
                        server_time: 1,
                        client_ts_ms,
                    })
                    .await;
                if let Some(stats) = link_stats {
                    let snap = star_tunnel::LinkSnapshot {
                        jitter_ms: stats.jitter_ms,
                        loss_ppm: stats.loss_ppm.unwrap_or(sim_loss_ppm),
                        ..Default::default()
                    };
                    let adapted = pacer.adapt_to_link(&snap, 4_000_000, target_bps);
                    encoder.set_bitrate_bps(adapted);
                    fec.adapt_to_loss_ppm(snap.loss_ppm.max(sim_loss_ppm));
                }
            }

            let spent = tick_start.elapsed();
            if spent < frame_interval {
                tokio::time::sleep(frame_interval - spent).await;
            }
        }

        // Signal graceful end of stream.
        let _ = mux
            .send_control(ControlMessage::Shutdown {
                reason: "bench_complete".into(),
            })
            .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        hid_loop.abort();
        Ok::<u64, anyhow::Error>(encoder.bitrate_bps())
    });

    // Viewer side
    let transport = QuicTransport::connect_with_config(addr, "localhost", client_cfg).await?;
    let unreliable_datagrams = transport.supports_unreliable_datagrams();
    let transport_name = transport.transport_name().to_string();
    let mux = Arc::new(Multiplexer::client(transport));
    let link_metrics = Arc::new(LinkMetrics::new("quic"));

    // Initial RTT probe
    let t0 = Instant::now();
    link_metrics.record_probe_sent();
    mux.send_control(ControlMessage::Heartbeat {
        metrics: None,
        client_ts_ms: Some(1),
        link_stats: None,
    })
    .await?;
    let _ = tokio::time::timeout(Duration::from_secs(2), mux.recv_control()).await??;
    link_metrics.record_rtt(t0.elapsed());

    let hid_stream = mux.open_stream().await?;
    let (_, hid_writer) = hid_stream.split();
    let mut video_stream =
        tokio::time::timeout(Duration::from_secs(2), mux.accept_stream()).await??;

    // Send 10 interactive HID events (mouse + keyboard) concurrently with video!
    let loss_ppm = (cfg.simulated_loss_pct as u32).saturating_mul(10_000);
    let hid_sender = tokio::spawn(async move {
        for seq in 1u32..=10 {
            let ev = if seq % 2 == 0 {
                HidEvent::MouseMoveAbs {
                    x_norm: (seq as u16) * 4000,
                    y_norm: (seq as u16) * 2000,
                }
            } else {
                HidEvent::Key {
                    scancode: 0x11,
                    pressed: seq % 4 == 1,
                }
            };
            let _ = send_hid_input(
                &hid_writer,
                seq,
                seq as u64 * 10_000,
                &ev.encode(),
                loss_ppm,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
    });

    let mut fec_dec = FecDecoder::new();
    let mut jb = AdaptiveJitterBuffer::new();
    let mut decoder = SyntheticDecoder::new(cfg.width, cfg.height);
    let mut telemetry = PipelineTelemetry::new(cfg.total_frames as usize);
    let mut probe_tick = tokio::time::interval(Duration::from_millis(150));

    let max_wait = Duration::from_secs_f64((cfg.total_frames as f64 / cfg.fps.max(1) as f64) + 3.0);
    let deadline = Instant::now() + max_wait;

    while Instant::now() < deadline {
        tokio::select! {
            _ = probe_tick.tick() => {
                let pt = Instant::now();
                link_metrics.record_probe_sent();
                let mut proto_stats = link_metrics.snapshot().to_proto();
                proto_stats.loss_ppm = Some(loss_ppm);
                if mux.send_control(ControlMessage::Heartbeat {
                    metrics: None,
                    client_ts_ms: Some(star_tunnel::metrics::now_millis()),
                    link_stats: Some(proto_stats),
                }).await.is_err() {
                    break;
                }
                if let Ok(Ok(msg)) = tokio::time::timeout(Duration::from_millis(30), mux.recv_control()).await {
                    match msg {
                        ControlMessage::HeartbeatAck { .. } => {
                            link_metrics.record_rtt(pt.elapsed());
                            jb.adapt_to_link(&link_metrics.snapshot());
                        }
                        ControlMessage::Shutdown { .. } => break,
                        _ => {}
                    }
                }
            }
            pkt = tokio::time::timeout(Duration::from_millis(120), video_stream.recv_datagram()) => {
                match pkt {
                    Ok(Ok(Some(raw))) => {
                        if let Ok(slices) = fec_dec.decode(&raw) {
                            for slice in slices {
                                if let Ok((hdr, body)) = MediaPacketHeader::decode(&slice) {
                                    jb.push_slice(hdr, body);
                                }
                            }
                        }
                        while let Some(assembled) = jb.pop_ready() {
                            let enc_frame = EncodedFrame {
                                frame_id: assembled.frame_id,
                                is_keyframe: assembled.is_keyframe,
                                capture_ts_us: assembled.capture_ts_us,
                                encode_done_ts_us: assembled.encode_done_ts_us,
                                payload: assembled.payload,
                            };
                            let decoded = decoder.decode(&enc_frame)?;
                            let encode_ms = (enc_frame
                                .encode_done_ts_us
                                .saturating_sub(enc_frame.capture_ts_us)) as f32
                                / 1000.0;
                            let one_way_net_ms = link_metrics
                                .snapshot()
                                .rtt_ewma_ms
                                .unwrap_or(1.0)
                                / 2.0;
                            let jb_ms = assembled
                                .complete_rx_at
                                .duration_since(assembled.first_rx_at)
                                .as_secs_f32()
                                * 1000.0;
                            telemetry.record(FrameStageTimings {
                                encode_ms,
                                network_ms: one_way_net_ms,
                                jitter_buffer_ms: jb_ms,
                                decode_ms: decoded.decode_ms,
                                render_ms: 4.0,
                            });
                        }
                    }
                    _ => {
                        if jb.frames_completed() >= cfg.total_frames as u64 {
                            break;
                        }
                        // Check if shutdown already arrived.
                        if let Ok(Ok(ControlMessage::Shutdown { .. })) =
                            tokio::time::timeout(Duration::from_millis(5), mux.recv_control()).await
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = hid_sender.await;
    let final_bitrate_bps = host_task.await??;
    let link_snap = link_metrics.snapshot();

    Ok(BenchReport {
        transport: transport_name,
        unreliable_datagrams,
        frames_sent: cfg.total_frames,
        frames_decoded: jb.frames_completed(),
        frames_expired: jb.frames_expired(),
        fec_recovered: fec_dec.stats().packets_recovered,
        hid_events_injected: hid_injector.snapshot().len(),
        final_bitrate_bps,
        link_rtt_p50_ms: link_snap.rtt_p50_ms.unwrap_or(0.0),
        link_rtt_p99_ms: link_snap.rtt_p99_ms.unwrap_or(0.0),
        link_jitter_ms: link_snap.jitter_ms.unwrap_or(0.0),
        pipeline: telemetry.summary(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_loop_quic_remote_desktop_bench_meets_budget() {
        let report = run_quic_loopback_bench(BenchConfig {
            fps: 60,
            total_frames: 24,
            bitrate_mbps: 18,
            simulated_loss_pct: 3,
            width: 1920,
            height: 1080,
        })
        .await
        .unwrap();

        assert_eq!(report.transport, "quic");
        assert!(report.unreliable_datagrams);
        assert!(
            report.frames_decoded >= 18,
            "expected most frames decoded under 3% loss with FEC, got {}",
            report.frames_decoded
        );
        assert!(
            report.fec_recovered > 0,
            "expected adaptive XOR FEC to recover simulated losses"
        );
        assert_eq!(
            report.hid_events_injected, 10,
            "expected all 10 unique HID events injected with deduplication"
        );
        assert!(
            report.pipeline.total_p99_ms < 55.0,
            "Motion-to-Photon P99 exceeded 55ms target: {}",
            report.pipeline.total_p99_ms
        );
    }
}
