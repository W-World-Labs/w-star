//! Phase 3 integration suite:
//! - STUN-style UDP public address reflection
//! - Simultaneous bidirectional UDP hole punching
//! - Hybrid P2P Direct -> Star Relay millisecond hot failover
//! - Adaptive XOR FEC loss recovery over variable-length video/UDP slices
//! - Token-bucket keyframe micro-burst pacing

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use star_tunnel::datagram::recv_udp_payload;
use star_tunnel::p2p::{
    ActivePath, HybridDatagramPath, decode_direct_datagram, discover_reflexive_addr,
    punch_udp_hole, run_reflector,
};
use star_tunnel::transport::memory;
use star_tunnel::{FecDecoder, FecEncoder, Multiplexer, Pacer};
use tokio::net::UdpSocket;

#[tokio::test]
async fn stun_reflector_discovers_exact_socket_address() {
    let reflector_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let reflector_addr = reflector_sock.local_addr().unwrap();
    let reflector_task = tokio::spawn(async move {
        let _ = run_reflector(reflector_sock).await;
    });

    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let expected = client_sock.local_addr().unwrap();
    let nonce = [0x42u8; 15];
    let observed =
        discover_reflexive_addr(&client_sock, reflector_addr, nonce, Duration::from_secs(2))
            .await
            .expect("STUN reflection should succeed on loopback");
    assert_eq!(observed, expected);

    reflector_task.abort();
}

#[tokio::test]
async fn simultaneous_udp_hole_punching_and_direct_datagrams() {
    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let token = *b"star-p2p-token16";

    let a_punch = {
        let sock = sock_a.clone();
        tokio::spawn(async move {
            punch_udp_hole(&sock, &[addr_b], token, Duration::from_secs(2)).await
        })
    };
    let b_punch = {
        let sock = sock_b.clone();
        tokio::spawn(async move {
            punch_udp_hole(&sock, &[addr_a], token, Duration::from_secs(2)).await
        })
    };

    let (res_a, res_b) = tokio::join!(a_punch, b_punch);
    assert_eq!(res_a.unwrap().unwrap(), addr_b);
    assert_eq!(res_b.unwrap().unwrap(), addr_a);
}

#[tokio::test]
async fn hybrid_path_hot_switches_from_p2p_direct_to_star_relay_without_session_loss() {
    // 1. Warm Star Relay tunnel.
    let (a_transport, b_transport) = memory::pair(64);
    let client_mux = Multiplexer::client(a_transport);
    let server_mux = Multiplexer::server(b_transport);

    let relay_stream = client_mux.open_stream().await.unwrap();
    let (_, relay_writer) = relay_stream.split();
    let hybrid = HybridDatagramPath::relay_only(relay_writer);
    assert_eq!(hybrid.active_path(), ActivePath::Relay);

    // 2. Promote verified direct P2P UDP sockets.
    let peer_tx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let peer_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_rx_addr = peer_rx.local_addr().unwrap();
    let token = *b"0123456789abcdef";
    hybrid.promote_direct(peer_tx, peer_rx_addr, token);
    assert_eq!(hybrid.active_path(), ActivePath::Direct);

    // Send #1 -> flows directly over P2P UDP.
    let used = hybrid
        .send(Bytes::from_static(b"direct-frame-1"))
        .await
        .unwrap();
    assert_eq!(used, ActivePath::Direct);
    let mut udp_buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), peer_rx.recv_from(&mut udp_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_direct_datagram(&udp_buf[..n], &token).unwrap(),
        Bytes::from_static(b"direct-frame-1")
    );

    // 3. Simulate direct path blackhole (3 consecutive probe misses).
    let dm = hybrid.direct_metrics();
    for _ in 0..3 {
        dm.record_probe_sent();
        dm.record_probe_miss();
    }

    // Send #2 -> automatically hot-switches to Star Relay with zero session loss!
    let used_after = hybrid
        .send(Bytes::from_static(b"relay-fallback-frame-2"))
        .await
        .unwrap();
    assert_eq!(used_after, ActivePath::Relay);
    assert_eq!(hybrid.active_path(), ActivePath::Relay);

    let server_stream = tokio::time::timeout(Duration::from_secs(1), server_mux.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let (mut server_reader, _) = server_stream.split();
    let relayed =
        tokio::time::timeout(Duration::from_secs(1), recv_udp_payload(&mut server_reader))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    assert_eq!(relayed, Bytes::from_static(b"relay-fallback-frame-2"));
}

#[test]
fn adaptive_fec_recovers_simulated_packet_loss_stream() {
    let mut encoder = FecEncoder::new(None);
    // Simulate 3% link loss -> policy selects 5:1 XOR redundancy.
    encoder.adapt_to_loss_ppm(30_000);
    assert_eq!(encoder.data_shards(), Some(5));

    let mut decoder = FecDecoder::new();
    let total_frames = 50usize;
    let mut originals = Vec::with_capacity(total_frames);
    let mut delivered = Vec::with_capacity(total_frames);

    for i in 0..total_frames {
        let len = 200 + (i * 37) % 800;
        let mut frame = vec![(i & 0xff) as u8; len];
        frame[0] = (i as u8).wrapping_mul(7);
        originals.push(Bytes::from(frame));
    }

    // Drop exactly 1 data packet from every 5-packet group (16.7% data loss!).
    let mut wire_index = 0usize;
    for orig in &originals {
        for pkt in encoder.encode(orig).unwrap() {
            let drop_this = wire_index % 6 == 2;
            wire_index += 1;
            if drop_this {
                continue;
            }
            delivered.extend(decoder.decode(&pkt).unwrap());
        }
    }

    assert_eq!(decoder.stats().packets_recovered, 10);
    assert_eq!(delivered.len(), total_frames);
    for orig in &originals {
        assert!(
            delivered.contains(orig),
            "expected every dropped frame to be reconstructed byte-identically"
        );
    }
}

#[tokio::test]
async fn pacer_smooths_simulated_keyframe_microburst() {
    // 16 Mbps = 2 MB/s, 4 KiB burst allowance; 32 KiB keyframe needs >= 12ms smoothing.
    let mut pacer = Pacer::with_burst(16_000_000, 4 * 1024);
    let start = Instant::now();
    for _ in 0..32 {
        pacer.pace(1024).await;
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(10),
        "expected smoothed keyframe pacing >= 10ms, got {:?}",
        elapsed
    );
}
