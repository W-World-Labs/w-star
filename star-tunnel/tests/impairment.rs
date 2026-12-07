//! Weak-network impairment, priority QoS, and QUIC RFC 9221 datagram regression suite.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use star_proto::{ControlMessage, Frame};
use star_tunnel::datagram::{recv_udp_payload, send_udp_payload};
use star_tunnel::transport::Transport;
use star_tunnel::transport::quic::{QuicTransport, star_quic_transport_config};
use star_tunnel::{LinkMetrics, Multiplexer, TunnelError};
use tokio::sync::mpsc;

#[derive(Clone)]
struct ImpairmentProfile {
    send_pacing: Duration,
    jitter_step: Duration,
    drop_unreliable_every_n: u64,
    supports_datagrams: bool,
}

struct ImpairedTransport {
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
    profile: ImpairmentProfile,
    seq: Arc<AtomicU64>,
    alive: bool,
}

fn impaired_pair(
    buffer: usize,
    client_profile: ImpairmentProfile,
    server_profile: ImpairmentProfile,
) -> (ImpairedTransport, ImpairedTransport) {
    let (tx_a, rx_a) = mpsc::channel(buffer);
    let (tx_b, rx_b) = mpsc::channel(buffer);
    (
        ImpairedTransport {
            tx: tx_a,
            rx: rx_b,
            profile: client_profile,
            seq: Arc::new(AtomicU64::new(0)),
            alive: true,
        },
        ImpairedTransport {
            tx: tx_b,
            rx: rx_a,
            profile: server_profile,
            seq: Arc::new(AtomicU64::new(0)),
            alive: true,
        },
    )
}

impl Transport for ImpairedTransport {
    async fn send_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let jitter = self.profile.jitter_step * ((n % 4) as u32);
        let delay = self.profile.send_pacing + jitter;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if frame.is_unreliable()
            && self.profile.drop_unreliable_every_n > 0
            && n.is_multiple_of(self.profile.drop_unreliable_every_n)
        {
            return Ok(());
        }
        self.tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    async fn recv_frame(&mut self) -> Result<Frame, TunnelError> {
        self.rx.recv().await.ok_or(TunnelError::ConnectionClosed)
    }

    fn is_alive(&self) -> bool {
        self.alive
    }

    async fn close(&mut self) -> Result<(), TunnelError> {
        self.alive = false;
        Ok(())
    }

    fn transport_name(&self) -> &'static str {
        "impaired"
    }

    fn supports_unreliable_datagrams(&self) -> bool {
        self.profile.supports_datagrams
    }

    fn max_datagram_frame_size(&self) -> Option<usize> {
        if self.profile.supports_datagrams {
            Some(1200)
        } else {
            None
        }
    }
}

#[tokio::test]
async fn priority_control_and_input_preempt_bulk_flood() {
    let slow = ImpairmentProfile {
        send_pacing: Duration::from_millis(8),
        jitter_step: Duration::ZERO,
        drop_unreliable_every_n: 0,
        supports_datagrams: false,
    };
    let fast = ImpairmentProfile {
        send_pacing: Duration::ZERO,
        jitter_step: Duration::ZERO,
        drop_unreliable_every_n: 0,
        supports_datagrams: false,
    };
    let (a, b) = impaired_pair(256, slow, fast);
    let client = Multiplexer::client(a);
    let server = Multiplexer::server(b);

    let bulk_stream = client.open_stream().await.unwrap();
    let input_stream = client.open_stream().await.unwrap();

    // Flood 60 bulk frames (~480ms worth of link pacing if queued FIFO).
    let bulk_payload = vec![0xAA; 16 * 1024];
    for _ in 0..60 {
        bulk_stream.write(&bulk_payload).await.unwrap();
    }

    // Immediately fire high-priority control heartbeat and high-priority input packet.
    let start = Instant::now();
    client
        .send_control(ControlMessage::Heartbeat {
            metrics: None,
            client_ts_ms: Some(12345),
            link_stats: None,
        })
        .await
        .unwrap();
    input_stream.write_priority(b"mouse-click").await.unwrap();

    // Control message MUST preempt the 480ms bulk backlog.
    let ctrl = tokio::time::timeout(Duration::from_millis(120), server.recv_control())
        .await
        .expect("priority control frame starved behind bulk flood")
        .unwrap();
    assert!(matches!(
        ctrl,
        ControlMessage::Heartbeat {
            client_ts_ms: Some(12345),
            ..
        }
    ));
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(120),
        "expected preemption well under 480ms bulk drain, took {:?}",
        elapsed
    );

    // Input stream's priority payload must also arrive quickly.
    let got_input = tokio::time::timeout(Duration::from_millis(150), async {
        let mut buf = [0u8; 64];
        loop {
            let mut s = server.accept_stream().await.unwrap();
            if s.stream_id() == input_stream.stream_id() {
                let n = s.read(&mut buf).await.unwrap();
                return buf[..n].to_vec();
            }
        }
    })
    .await
    .expect("priority input stream starved behind bulk flood");
    assert_eq!(got_input, b"mouse-click");
}

#[tokio::test]
async fn datagram_drop_oldest_prevents_bufferbloat_under_congestion() {
    let congested = ImpairmentProfile {
        send_pacing: Duration::from_millis(5),
        jitter_step: Duration::ZERO,
        drop_unreliable_every_n: 0,
        supports_datagrams: true,
    };
    let fast = ImpairmentProfile {
        send_pacing: Duration::ZERO,
        jitter_step: Duration::ZERO,
        drop_unreliable_every_n: 0,
        supports_datagrams: true,
    };
    let (a, b) = impaired_pair(256, congested, fast);
    let client = Multiplexer::client(a);
    let server = Multiplexer::server(b);

    let stream = client.open_stream().await.unwrap();
    // Blast 180 datagrams non-blockingly into a congested link.
    let burst_start = Instant::now();
    for seq in 0u32..180 {
        stream
            .send_datagram(Bytes::from(seq.to_be_bytes().to_vec()))
            .unwrap();
    }
    // Sending must never block waiting on congested link.
    assert!(
        burst_start.elapsed() < Duration::from_millis(50),
        "send_datagram blocked sender"
    );
    assert!(
        client.metrics().datagram_drops() > 0,
        "expected oldest datagrams to be evicted under congestion"
    );

    let mut server_stream = tokio::time::timeout(Duration::from_secs(2), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut received_seqs = Vec::new();
    while let Ok(Ok(Some(pkt))) =
        tokio::time::timeout(Duration::from_millis(60), server_stream.recv_datagram()).await
    {
        received_seqs.push(u32::from_be_bytes(pkt.as_ref().try_into().unwrap()));
    }
    assert!(
        !received_seqs.is_empty(),
        "expected fresh datagrams to arrive"
    );
    assert_eq!(
        *received_seqs.last().unwrap(),
        179,
        "latest datagram must be preserved by drop-oldest policy"
    );
    assert!(
        received_seqs.len() < 180,
        "stale datagrams should have been dropped to cap latency"
    );
}

#[tokio::test]
async fn quic_unreliable_datagram_and_oversized_fallback_roundtrip() {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = generated.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
    let mut server_cfg =
        quinn::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();
    let transport_cfg = Arc::new(star_quic_transport_config());
    server_cfg.transport_config(transport_cfg.clone());

    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let rustls = quinn::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client_cfg =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(rustls).unwrap()));
    client_cfg.transport_config(transport_cfg);

    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let transport = QuicTransport::accept(conn).await.unwrap();
        assert!(transport.supports_unreliable_datagrams());
        let mux = Multiplexer::server(transport);
        // Consume initial control handshake (primes QUIC bidirectional stream).
        let _ = mux.recv_control().await.unwrap();
        let stream = mux.accept_stream().await.unwrap();
        let (mut reader, writer) = stream.split();

        let first = recv_udp_payload(&mut reader).await.unwrap().unwrap();
        send_udp_payload(&writer, first).await.unwrap();

        let second = recv_udp_payload(&mut reader).await.unwrap().unwrap();
        send_udp_payload(&writer, second).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let transport = QuicTransport::connect_with_config(addr, "localhost", client_cfg)
        .await
        .unwrap();
    assert!(transport.supports_unreliable_datagrams());
    let max_payload = transport
        .max_datagram_frame_size()
        .expect("QUIC must negotiate datagram support");
    assert!(
        max_payload >= 1000,
        "expected >= 1000B QUIC datagram budget, got {max_payload}"
    );

    let client_mux = Multiplexer::client(transport);
    client_mux
        .send_control(ControlMessage::Heartbeat {
            metrics: None,
            client_ts_ms: Some(1),
            link_stats: None,
        })
        .await
        .unwrap();
    let stream = client_mux.open_stream().await.unwrap();
    let (mut reader, writer) = stream.split();

    // 1. MTU-safe real-time packet -> native QUIC RFC 9221 unreliable DATAGRAM.
    let small = Bytes::from_static(b"video-rtp-slice-1024");
    send_udp_payload(&writer, small.clone()).await.unwrap();
    let echo_small = tokio::time::timeout(Duration::from_secs(3), recv_udp_payload(&mut reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo_small, small);

    // 2. Oversized UDP packet (> PMTU) -> graceful fallback to reliable length-prefixed framing.
    let oversized = Bytes::from(vec![0x5c; 4096]);
    send_udp_payload(&writer, oversized.clone()).await.unwrap();
    let echo_big = tokio::time::timeout(Duration::from_secs(3), recv_udp_payload(&mut reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo_big, oversized);

    server_task.await.unwrap();
}

#[tokio::test]
async fn link_metrics_detects_jitter_tail_latency_and_blackhole() {
    let jittery = ImpairmentProfile {
        send_pacing: Duration::from_millis(4),
        jitter_step: Duration::from_millis(3),
        drop_unreliable_every_n: 0,
        supports_datagrams: false,
    };
    let (a, b) = impaired_pair(64, jittery.clone(), jittery);
    let client = Multiplexer::client(a);
    let server = Multiplexer::server(b);

    let responder = tokio::spawn(async move {
        while let Ok(msg) = server.recv_control().await {
            if let ControlMessage::Heartbeat { client_ts_ms, .. } = msg {
                let _ = server
                    .send_control(ControlMessage::HeartbeatAck {
                        server_time: 1,
                        client_ts_ms,
                    })
                    .await;
            }
        }
    });

    let metrics = LinkMetrics::new(client.transport_name());
    for i in 1u64..=12 {
        metrics.record_probe_sent();
        let t0 = Instant::now();
        client
            .send_control(ControlMessage::Heartbeat {
                metrics: None,
                client_ts_ms: Some(i),
                link_stats: None,
            })
            .await
            .unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(2), client.recv_control())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack,
            ControlMessage::HeartbeatAck {
                client_ts_ms: Some(ts),
                ..
            } if ts == i
        ));
        metrics.record_rtt(t0.elapsed());
    }

    let snap = metrics.snapshot();
    assert_eq!(snap.sample_count, 12);
    assert!(snap.rtt_p50_ms.unwrap() >= 8.0);
    assert!(snap.rtt_p99_ms.unwrap() >= snap.rtt_p50_ms.unwrap());
    assert!(snap.jitter_ms.unwrap() > 0.0);
    assert_eq!(snap.loss_ppm, 0);
    assert!(!metrics.is_blackholed(3));

    responder.abort();
}
