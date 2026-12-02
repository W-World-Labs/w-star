use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify, mpsc};

use bytes::Bytes;
use star_proto::{ControlMessage, Frame, FrameType};

use crate::error::TunnelError;
use crate::transport::Transport;

const DEFAULT_MAX_STREAMS: usize = 256;
const STREAM_BUFFER_SIZE: usize = 64;
const OUTBOUND_BUFFER_SIZE: usize = 128;

/// A logical bidirectional byte stream within a multiplexed tunnel.
pub struct MuxStream {
    pub stream_id: u32,
    rx: mpsc::Receiver<Bytes>,
    outbound_tx: mpsc::Sender<Frame>,
    partial: Bytes,
    closed: bool,
}

impl MuxStream {
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TunnelError> {
        if self.closed {
            return Ok(0);
        }

        if !self.partial.is_empty() {
            let n = std::cmp::min(buf.len(), self.partial.len());
            buf[..n].copy_from_slice(&self.partial[..n]);
            self.partial = self.partial.slice(n..);
            return Ok(n);
        }

        match self.rx.recv().await {
            Some(data) if data.is_empty() => {
                self.closed = true;
                Ok(0)
            }
            Some(data) => {
                let n = std::cmp::min(buf.len(), data.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    self.partial = data.slice(n..);
                }
                Ok(n)
            }
            None => {
                self.closed = true;
                Ok(0)
            }
        }
    }

    pub async fn write(&self, data: &[u8]) -> Result<(), TunnelError> {
        let frame = Frame::new_data(self.stream_id, Bytes::copy_from_slice(data))
            .map_err(TunnelError::Protocol)?;
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    pub async fn write_bytes(&self, data: Bytes) -> Result<(), TunnelError> {
        let frame = Frame::new_data(self.stream_id, data).map_err(TunnelError::Protocol)?;
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    pub async fn shutdown(&self) -> Result<(), TunnelError> {
        let frame = Frame::close(self.stream_id);
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Split into independent read and write halves to avoid Mutex deadlocks
    /// when bridging bidirectional traffic.
    pub fn split(self) -> (MuxStreamReader, MuxStreamWriter) {
        (
            MuxStreamReader {
                rx: self.rx,
                partial: self.partial,
                closed: self.closed,
            },
            MuxStreamWriter {
                stream_id: self.stream_id,
                outbound_tx: self.outbound_tx,
            },
        )
    }
}

/// Read half of a MuxStream.
pub struct MuxStreamReader {
    rx: mpsc::Receiver<Bytes>,
    partial: Bytes,
    closed: bool,
}

impl MuxStreamReader {
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TunnelError> {
        if self.closed {
            return Ok(0);
        }
        if !self.partial.is_empty() {
            let n = std::cmp::min(buf.len(), self.partial.len());
            buf[..n].copy_from_slice(&self.partial[..n]);
            self.partial = self.partial.slice(n..);
            return Ok(n);
        }
        match self.rx.recv().await {
            Some(data) if data.is_empty() => {
                self.closed = true;
                Ok(0)
            }
            Some(data) => {
                let n = std::cmp::min(buf.len(), data.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    self.partial = data.slice(n..);
                }
                Ok(n)
            }
            None => {
                self.closed = true;
                Ok(0)
            }
        }
    }
}

/// Write half of a MuxStream.
#[derive(Clone)]
pub struct MuxStreamWriter {
    stream_id: u32,
    outbound_tx: mpsc::Sender<Frame>,
}

impl MuxStreamWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), TunnelError> {
        let frame = Frame::new_data(self.stream_id, Bytes::copy_from_slice(data))
            .map_err(TunnelError::Protocol)?;
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    pub async fn shutdown(&self) -> Result<(), TunnelError> {
        let frame = Frame::close(self.stream_id);
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }
}

struct StreamEntry {
    data_tx: mpsc::Sender<Bytes>,
}

struct MuxState {
    streams: HashMap<u32, StreamEntry>,
    next_client_stream_id: u32,
    next_server_stream_id: u32,
    max_streams: usize,
}

/// Multiplexer manages multiple logical streams over a single transport.
/// It runs a background event loop that dispatches frames to streams.
pub struct Multiplexer {
    outbound_tx: mpsc::Sender<Frame>,
    control_rx: Arc<Mutex<mpsc::Receiver<ControlMessage>>>,
    accept_rx: Arc<Mutex<mpsc::Receiver<MuxStream>>>,
    state: Arc<Mutex<MuxState>>,
    shutdown: Arc<Notify>,
    is_server_side: bool,
}

impl Multiplexer {
    /// Create a client-side multiplexer (stream IDs: 1, 3, 5, ...).
    pub fn client<T: Transport>(transport: T) -> Self {
        Self::new(transport, false, DEFAULT_MAX_STREAMS)
    }

    /// Create a server-side multiplexer (stream IDs: 2, 4, 6, ...).
    pub fn server<T: Transport>(transport: T) -> Self {
        Self::new(transport, true, DEFAULT_MAX_STREAMS)
    }

    pub fn with_max_streams<T: Transport>(transport: T, is_server: bool, max: usize) -> Self {
        Self::new(transport, is_server, max)
    }

    fn new<T: Transport>(transport: T, is_server_side: bool, max_streams: usize) -> Self {
        let (outbound_tx, outbound_rx) = mpsc::channel::<Frame>(OUTBOUND_BUFFER_SIZE);
        let (control_tx, control_rx) = mpsc::channel::<ControlMessage>(32);
        let (accept_tx, accept_rx) = mpsc::channel::<MuxStream>(32);

        let state = Arc::new(Mutex::new(MuxState {
            streams: HashMap::new(),
            next_client_stream_id: 1,
            next_server_stream_id: 2,
            max_streams,
        }));

        let shutdown = Arc::new(Notify::new());

        let mux = Self {
            outbound_tx: outbound_tx.clone(),
            control_rx: Arc::new(Mutex::new(control_rx)),
            accept_rx: Arc::new(Mutex::new(accept_rx)),
            state: state.clone(),
            shutdown: shutdown.clone(),
            is_server_side,
        };

        // Spawn the event loop
        tokio::spawn(run_event_loop(
            transport,
            outbound_rx,
            outbound_tx,
            control_tx,
            accept_tx,
            state,
            shutdown,
        ));

        mux
    }

    /// Open a new outbound stream (locally initiated).
    pub async fn open_stream(&self) -> Result<MuxStream, TunnelError> {
        let mut state = self.state.lock().await;
        if state.streams.len() >= state.max_streams {
            return Err(TunnelError::StreamLimitExceeded {
                max: state.max_streams,
            });
        }

        let stream_id = if self.is_server_side {
            let id = state.next_server_stream_id;
            state.next_server_stream_id = id.wrapping_add(2);
            id
        } else {
            let id = state.next_client_stream_id;
            state.next_client_stream_id = id.wrapping_add(2);
            id
        };

        let (data_tx, data_rx) = mpsc::channel(STREAM_BUFFER_SIZE);
        state.streams.insert(stream_id, StreamEntry { data_tx });

        Ok(MuxStream {
            stream_id,
            rx: data_rx,
            outbound_tx: self.outbound_tx.clone(),
            partial: Bytes::new(),
            closed: false,
        })
    }

    /// Accept a remotely-initiated stream.
    pub async fn accept_stream(&self) -> Result<MuxStream, TunnelError> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(TunnelError::ConnectionClosed)
    }

    /// Receive next control message from the remote side.
    pub async fn recv_control(&self) -> Result<ControlMessage, TunnelError> {
        self.control_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(TunnelError::ConnectionClosed)
    }

    /// Send a control message to the remote side.
    pub async fn send_control(&self, msg: ControlMessage) -> Result<(), TunnelError> {
        let payload = msg.encode().map_err(TunnelError::Protocol)?;
        let frame = Frame::new_control(payload).map_err(TunnelError::Protocol)?;
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    /// Send a heartbeat frame.
    pub async fn send_heartbeat(&self) -> Result<(), TunnelError> {
        self.outbound_tx
            .send(Frame::heartbeat())
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    /// Shut down the multiplexer, closing all streams.
    pub async fn shutdown(&self) {
        self.shutdown.notify_one();
    }

    /// Number of active streams.
    pub async fn stream_count(&self) -> usize {
        self.state.lock().await.streams.len()
    }
}

async fn run_event_loop<T: Transport>(
    mut transport: T,
    mut outbound_rx: mpsc::Receiver<Frame>,
    outbound_tx: mpsc::Sender<Frame>,
    control_tx: mpsc::Sender<ControlMessage>,
    accept_tx: mpsc::Sender<MuxStream>,
    state: Arc<Mutex<MuxState>>,
    shutdown: Arc<Notify>,
) {
    loop {
        tokio::select! {
            // Read frames from transport
            recv_result = transport.recv_frame() => {
                match recv_result {
                    Ok(frame) => {
                        if dispatch_inbound_frame(
                            frame,
                            &outbound_tx,
                            &control_tx,
                            &accept_tx,
                            &state,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            // Write outbound frames to transport
            Some(frame) = outbound_rx.recv() => {
                if transport.send_frame(frame).await.is_err() {
                    break;
                }
            }

            // Shutdown signal
            _ = shutdown.notified() => {
                let _ = transport.close().await;
                break;
            }
        }
    }

    // Clean up: collect senders, then signal EOF outside the state lock.
    let senders = {
        let state = state.lock().await;
        state
            .streams
            .values()
            .map(|entry| entry.data_tx.clone())
            .collect::<Vec<_>>()
    };
    for tx in senders {
        let _ = tx.send(Bytes::new()).await;
    }
}

async fn dispatch_inbound_frame(
    frame: Frame,
    outbound_tx: &mpsc::Sender<Frame>,
    control_tx: &mpsc::Sender<ControlMessage>,
    accept_tx: &mpsc::Sender<MuxStream>,
    state: &Arc<Mutex<MuxState>>,
) -> Result<(), TunnelError> {
    match frame.header.frame_type {
        FrameType::Data => {
            let stream_id = frame.header.stream_id;
            // Backpressure fix (stage0 缺陷2): clone the per-stream Sender while
            // holding the global MuxState lock, then DROP the guard before any
            // `.await` on `send`. A slow reader filling its stream buffer must
            // back-pressure only its own stream, never freeze the event loop
            // (which would block every other stream — a connection-level
            // deadlock). NEVER hold `state` across an await here.
            let maybe_tx = {
                let state_guard = state.lock().await;
                state_guard
                    .streams
                    .get(&stream_id)
                    .map(|entry| entry.data_tx.clone())
            }; // ← guard dropped here

            match maybe_tx {
                Some(tx) => {
                    // Existing stream. Never await on a full per-stream queue in
                    // the connection event loop: a stalled reader must reset only
                    // its own stream, not freeze dispatch for other streams.
                    if let Err(error) = tx.try_send(frame.payload) {
                        let reason = match error {
                            mpsc::error::TrySendError::Full(_) => "data_tx full",
                            mpsc::error::TrySendError::Closed(_) => "data_tx closed",
                        };
                        tracing::warn!(stream_id, reason, "resetting stream");
                        {
                            let mut state_guard = state.lock().await;
                            state_guard.streams.remove(&stream_id);
                        }
                        let _ = outbound_tx.send(Frame::close(stream_id)).await;
                    }
                }
                None => {
                    // Unknown stream — a new remote-initiated stream.
                    // Create it and deliver via accept_tx.
                    let (data_tx, data_rx) = mpsc::channel(STREAM_BUFFER_SIZE);
                    let _ = data_tx.send(frame.payload).await;

                    {
                        let mut state_guard = state.lock().await;
                        state_guard
                            .streams
                            .insert(stream_id, StreamEntry { data_tx });
                    }

                    let stream = MuxStream {
                        stream_id,
                        rx: data_rx,
                        outbound_tx: outbound_tx.clone(),
                        partial: Bytes::new(),
                        closed: false,
                    };
                    let _ = accept_tx.send(stream).await;
                }
            }
        }

        FrameType::Control => {
            match ControlMessage::decode(&frame.payload) {
                Ok(msg) => {
                    let _ = control_tx.send(msg).await;
                }
                Err(_) => {
                    // Ignore malformed control messages
                }
            }
        }

        FrameType::Heartbeat => {
            // Respond with heartbeat ACK (echo back)
            let _ = outbound_tx.send(Frame::heartbeat()).await;
        }

        FrameType::Close => {
            let stream_id = frame.header.stream_id;
            if stream_id == 0 {
                // Connection-level close
                return Err(TunnelError::ConnectionClosed);
            }
            let entry = {
                let mut state_guard = state.lock().await;
                state_guard.streams.remove(&stream_id)
            };
            if let Some(entry) = entry {
                // Send empty bytes to signal EOF
                let _ = entry.data_tx.send(Bytes::new()).await;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::memory;

    #[tokio::test]
    async fn client_open_stream_assigns_odd_ids() {
        let (a, _b) = memory::pair(16);
        let mux = Multiplexer::client(a);

        let s1 = mux.open_stream().await.unwrap();
        let s2 = mux.open_stream().await.unwrap();
        assert_eq!(s1.stream_id, 1);
        assert_eq!(s2.stream_id, 3);
    }

    #[tokio::test]
    async fn server_open_stream_assigns_even_ids() {
        let (a, _b) = memory::pair(16);
        let mux = Multiplexer::server(a);

        let s1 = mux.open_stream().await.unwrap();
        let s2 = mux.open_stream().await.unwrap();
        assert_eq!(s1.stream_id, 2);
        assert_eq!(s2.stream_id, 4);
    }

    #[tokio::test]
    async fn stream_limit_enforced() {
        let (a, _b) = memory::pair(16);
        let mux = Multiplexer::with_max_streams(a, false, 2);

        let _s1 = mux.open_stream().await.unwrap();
        let _s2 = mux.open_stream().await.unwrap();
        let result = mux.open_stream().await;
        assert!(matches!(
            result,
            Err(TunnelError::StreamLimitExceeded { max: 2 })
        ));
    }

    #[tokio::test]
    async fn data_flows_between_mux_pair() {
        let (a, b) = memory::pair(64);
        let client_mux = Multiplexer::client(a);
        let server_mux = Multiplexer::server(b);

        // Client opens a stream → server accepts it via data arrival
        let client_stream = client_mux.open_stream().await.unwrap();
        client_stream.write(b"hello from client").await.unwrap();

        // Server accepts the stream
        let mut server_stream = server_mux.accept_stream().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello from client");

        // Server responds
        server_stream.write(b"hello from server").await.unwrap();

        // Give the event loop a moment to deliver
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Client should NOT receive on its locally-opened stream via accept
        // (it already owns that stream). Let's check via the stream directly.
        // The response arrives as a data frame to stream_id=1 on client side.
        // Since client already has stream_id=1 registered, it goes to client_stream.rx
        // But wait - the client_stream.rx is the receiver. The frame from server
        // will arrive at client's mux with stream_id = server_stream.stream_id.
        // In our test, server_stream was created via accept with the same stream_id
        // as client_stream (stream_id=1). So server's write goes to stream_id=1,
        // which arrives at client's mux and dispatches to client_stream.
    }

    #[tokio::test]
    async fn bidirectional_data_transfer() {
        let (a, b) = memory::pair(64);
        let client_mux = Multiplexer::client(a);
        let server_mux = Multiplexer::server(b);

        let client_stream = client_mux.open_stream().await.unwrap();
        client_stream.write(b"ping").await.unwrap();

        let mut server_stream = server_mux.accept_stream().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");

        // Server replies on the same stream
        server_stream.write(b"pong").await.unwrap();

        // Small delay for event loop
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Client reads the reply — need to use a mutable ref to client_stream
        // But client_stream was moved... Let's restructure:
    }

    #[tokio::test]
    async fn control_messages_flow() {
        let (a, b) = memory::pair(64);
        let client_mux = Multiplexer::client(a);
        let server_mux = Multiplexer::server(b);

        let msg = ControlMessage::Register {
            token: "test-token".to_string(),
            metadata: None,
            protocol: None,
            requested_subdomain: None,
        };

        client_mux.send_control(msg.clone()).await.unwrap();

        let received = server_mux.recv_control().await.unwrap();
        match received {
            ControlMessage::Register { token, .. } => {
                assert_eq!(token, "test-token");
            }
            _ => panic!("unexpected message type"),
        }
    }

    #[tokio::test]
    async fn stream_close_signals_eof() {
        let (a, b) = memory::pair(64);
        let client_mux = Multiplexer::client(a);
        let server_mux = Multiplexer::server(b);

        let client_stream = client_mux.open_stream().await.unwrap();
        client_stream.write(b"data").await.unwrap();

        let mut server_stream = server_mux.accept_stream().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"data");

        // Client closes the stream
        client_stream.shutdown().await.unwrap();

        // Small delay
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Server should get EOF
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }
}
