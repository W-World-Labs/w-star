//! Regression test for the stage0 mux backpressure deadlock (缺陷2).
//!
//! Before the fix, `dispatch_inbound_frame`'s `FrameType::Data` branch held the
//! global `MuxState` Mutex across `entry.data_tx.send(payload).await`. A stream
//! whose reader stops consuming fills its bounded buffer; the next `send` then
//! blocks *while holding the global lock*, freezing the entire event loop and
//! every other stream — a connection-level deadlock.
//!
//! This test floods one stream whose server side never reads, overflowing its
//! buffer, then asserts a second independent stream can still be accepted and
//! read within a short timeout. Pre-fix: times out (red). Post-fix: passes.

use star_tunnel::{Multiplexer, transport::memory};
use std::time::Duration;

#[tokio::test]
async fn slow_reader_on_one_stream_does_not_freeze_others() {
    let (a, b) = memory::pair(1024);
    let client = Multiplexer::client(a);
    let server = Multiplexer::server(b);

    // Stream A: opened by client; the server side is never read (slow reader).
    let sa = client.open_stream().await.unwrap();
    // Flood A far past STREAM_BUFFER_SIZE (=64) to overflow its buffer. With the
    // pre-fix lock-across-await, the event loop wedges partway through these.
    for _ in 0..200 {
        let _ = sa.write(&[0u8; 1024]).await;
    }

    // Stream B: opened by client and written; the server MUST be able to accept
    // and read it despite stream A's stalled backpressure.
    let sb = client.open_stream().await.unwrap();
    sb.write(b"ping-B").await.unwrap();

    let got_b = tokio::time::timeout(Duration::from_secs(3), async {
        // Pre-fix: the event loop is frozen sending into A's full buffer while
        // holding the global lock, so accept never returns and this hangs until
        // the outer timeout fires.
        let mut s = server.accept_stream().await.unwrap();
        let mut buf = [0u8; 64];
        loop {
            let n = match s.read(&mut buf).await {
                Ok(n) => n,
                Err(star_tunnel::TunnelError::StreamReset) => 0,
                Err(error) => panic!("unexpected stream error: {error}"),
            };
            if &buf[..n] == b"ping-B" {
                return true;
            }
            // We accepted some other stream first (e.g. A). Move on to the next
            // accepted stream until we find B.
            s = server.accept_stream().await.unwrap();
        }
    })
    .await;

    assert!(
        got_b.is_ok() && got_b.unwrap(),
        "stream B must not be frozen by stream A's backpressure"
    );
}
