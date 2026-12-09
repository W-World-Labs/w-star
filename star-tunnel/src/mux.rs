use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Notify, Semaphore, mpsc, watch};

use bytes::Bytes;
use star_proto::{ControlMessage, FRAME_HEADER_LEN, Frame, FrameFlags, FrameType};

use crate::error::TunnelError;
use crate::metrics::LinkMetrics;
use crate::transport::Transport;

const DEFAULT_MAX_STREAMS: usize = 256;
const STREAM_BUFFER_SIZE: usize = 64;
// Frames, not bytes: every DATA payload already has a 65535-byte protocol cap.
const STREAM_WINDOW: usize = STREAM_BUFFER_SIZE / 2;
const WINDOW_UPDATE_BATCH: usize = STREAM_WINDOW / 2;
const OUTBOUND_BUFFER_SIZE: usize = 128;
const PRIORITY_BUFFER_SIZE: usize = 64;
const DATAGRAM_QUEUE_SIZE: usize = 64;
// Consecutive retired IDs coalesce; bound fragmented/malicious ID histories.
const MAX_RETIRED_STREAM_RANGES: usize = 4096;

/// Bounded drop-oldest FIFO queue for unreliable real-time datagrams.
/// Prevents bufferbloat by evicting stale packets instead of stalling senders.
#[derive(Debug)]
struct QueueState<T> {
    buf: VecDeque<T>,
    closed: bool,
}

#[derive(Debug)]
pub(crate) struct DatagramQueue<T> {
    cap: usize,
    state: StdMutex<QueueState<T>>,
    notify: Notify,
}

impl<T> DatagramQueue<T> {
    pub(crate) fn new(cap: usize) -> Arc<Self> {
        let cap = cap.max(1);
        Arc::new(Self {
            cap,
            state: StdMutex::new(QueueState {
                buf: VecDeque::with_capacity(cap),
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    /// Push a new item, dropping the oldest queued item if full.
    /// Returns `Ok(true)` if an older item was evicted, `Ok(false)` if appended cleanly,
    /// or `Err(())` if the queue is closed.
    pub(crate) fn push_drop_oldest(&self, item: T) -> Result<bool, ()> {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if q.closed {
            return Err(());
        }
        let evicted = if q.buf.len() >= self.cap {
            q.buf.pop_front();
            true
        } else {
            false
        };
        q.buf.push_back(item);
        drop(q);
        self.notify.notify_one();
        Ok(evicted)
    }

    /// Cancel-safe async pop: never consumes an item unless ready immediately.
    pub(crate) async fn pop_async(&self) -> Option<T> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(item) = q.buf.pop_front() {
                    return Some(item);
                }
                if q.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.state.lock().map(|q| q.buf.len()).unwrap_or(0)
    }

    pub(crate) fn close(&self) {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        drop(q);
        self.notify.notify_waiters();
    }
}

#[derive(Clone)]
struct OutboundRouter {
    lease_deadline: watch::Sender<Option<Instant>>,
    priority_tx: mpsc::Sender<Frame>,
    normal_tx: mpsc::Sender<Frame>,
    datagram_q: Arc<DatagramQueue<Frame>>,
    metrics: Arc<LinkMetrics>,
    supports_unreliable_datagrams: bool,
    max_datagram_payload: Option<usize>,
    flow_advertised: Arc<AtomicBool>,
    flow_control: Arc<AtomicBool>,
}

impl OutboundRouter {
    fn check_lease(&self) -> Result<(), TunnelError> {
        if self
            .lease_deadline
            .borrow()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            Err(TunnelError::ConnectionClosed)
        } else {
            Ok(())
        }
    }

    async fn send_stream_data(
        &self,
        frame: Frame,
        credits: &Semaphore,
        closed: &AtomicBool,
    ) -> Result<(), TunnelError> {
        if frame.payload.is_empty() {
            return Ok(());
        }
        let permit = if self.flow_control.load(Ordering::Acquire) {
            Some(credits.acquire().await.map_err(|_| {
                if closed.load(Ordering::Acquire) {
                    std::io::Error::from(std::io::ErrorKind::BrokenPipe).into()
                } else {
                    TunnelError::ConnectionClosed
                }
            })?)
        } else {
            None
        };
        if closed.load(Ordering::Acquire) {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
        }
        if frame.is_high_priority() {
            self.send_priority(frame).await?;
        } else {
            self.send_normal(frame).await?;
        }
        // Cancellation before enqueue returns the permit automatically.
        if let Some(permit) = permit {
            permit.forget();
        }
        Ok(())
    }

    fn reset_stream(&self, stream_id: u32) -> Result<(), TunnelError> {
        self.priority_tx
            .try_send(Frame::reset(stream_id))
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    async fn send_priority(&self, frame: Frame) -> Result<(), TunnelError> {
        self.check_lease()?;
        if frame.header.frame_type == FrameType::Data && frame.payload.is_empty() {
            return Ok(());
        }
        self.priority_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    async fn send_normal(&self, frame: Frame) -> Result<(), TunnelError> {
        self.check_lease()?;
        if frame.header.frame_type == FrameType::Data && frame.payload.is_empty() {
            return Ok(());
        }
        self.normal_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    fn send_datagram(&self, frame: Frame) -> Result<(), TunnelError> {
        self.check_lease()?;
        match self.datagram_q.push_drop_oldest(frame) {
            Ok(evicted) => {
                if evicted {
                    self.metrics.record_datagram_drop();
                }
                Ok(())
            }
            Err(()) => Err(TunnelError::ConnectionClosed),
        }
    }
}

/// Credits return only as this stream's application consumes queued frames.
/// Waiting for an update's outbound slot never blocks the mux receive loop.
struct StreamReceiver {
    rx: mpsc::Receiver<Bytes>,
    stream_id: u32,
    consumed: usize,
    outbound: OutboundRouter,
}

impl StreamReceiver {
    async fn recv(&mut self) -> Result<Option<Bytes>, TunnelError> {
        if self.consumed >= WINDOW_UPDATE_BATCH
            && self.outbound.flow_control.load(Ordering::Acquire)
        {
            let payload = ControlMessage::StreamWindow {
                stream_id: self.stream_id,
                credits: self.consumed as u16,
            }
            .encode()?;
            self.outbound
                .send_priority(Frame::new_control(payload)?)
                .await?;
            self.consumed = 0;
        }
        let data = self.rx.recv().await;
        self.outbound.check_lease()?;
        if data.as_ref().is_some_and(|data| !data.is_empty())
            && self.outbound.flow_control.load(Ordering::Acquire)
        {
            self.consumed += 1;
        }
        Ok(data)
    }
}

async fn stream_io<T>(
    reset: &watch::Receiver<bool>,
    operation: impl std::future::Future<Output = Result<T, TunnelError>>,
) -> Result<T, TunnelError> {
    let mut reset = reset.clone();
    tokio::select! {
        biased;
        _ = async {
            if reset.wait_for(|reset| *reset).await.is_err() {
                // Normal completion drops the sender without signaling a reset.
                std::future::pending::<()>().await;
            }
        } => Err(TunnelError::StreamReset),
        result = operation => result,
    }
}

fn check_stream_write(
    reset: &watch::Receiver<bool>,
    closed: &AtomicBool,
) -> Result<(), TunnelError> {
    if *reset.borrow() {
        return Err(TunnelError::StreamReset);
    }
    if closed.load(Ordering::Acquire) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "stream write side is closed",
        )
        .into());
    }
    Ok(())
}

async fn shutdown_stream_write(
    stream_id: u32,
    reset: &watch::Receiver<bool>,
    closed: &AtomicBool,
    credits: &Semaphore,
    outbound: &OutboundRouter,
) -> Result<(), TunnelError> {
    if *reset.borrow() {
        return Err(TunnelError::StreamReset);
    }
    if !closed.load(Ordering::Acquire) {
        stream_io(reset, outbound.send_normal(Frame::close(stream_id))).await?;
        // A cancelled/failed send must not leave an unsent FIN marked complete.
        closed.store(true, Ordering::Release);
        credits.close();
    }
    Ok(())
}

/// A logical bidirectional byte & datagram stream within a multiplexed tunnel.
/// Congestion/rejection resets fail pending I/O with `TunnelError::StreamReset`;
/// a normal FIN only ends the receive direction and still permits replies.
/// After successful local shutdown, new sends return an I/O BrokenPipe error;
/// receiving a reply remains possible.
pub struct MuxStream {
    pub stream_id: u32,
    reset: watch::Receiver<bool>,
    write_closed: Arc<AtomicBool>,
    write_credits: Arc<Semaphore>,
    rx: StreamReceiver,
    dgram_rx: Arc<DatagramQueue<Bytes>>,
    outbound: OutboundRouter,
    partial: Bytes,
    closed: bool,
}

impl MuxStream {
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TunnelError> {
        self.outbound.check_lease()?;
        if *self.reset.borrow() {
            return Err(TunnelError::StreamReset);
        }
        if self.closed || buf.is_empty() {
            return Ok(0);
        }

        if !self.partial.is_empty() {
            let n = std::cmp::min(buf.len(), self.partial.len());
            buf[..n].copy_from_slice(&self.partial[..n]);
            self.partial = self.partial.slice(n..);
            return Ok(n);
        }

        match stream_io(&self.reset, self.rx.recv()).await? {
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

    pub async fn recv_datagram(&mut self) -> Result<Option<Bytes>, TunnelError> {
        let data = stream_io(&self.reset, async { Ok(self.dgram_rx.pop_async().await) }).await?;
        self.outbound.check_lease()?;
        Ok(data)
    }

    pub async fn write(&self, data: &[u8]) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_data(self.stream_id, Bytes::copy_from_slice(data))
            .map_err(TunnelError::Protocol)?;
        stream_io(
            &self.reset,
            self.outbound
                .send_stream_data(frame, &self.write_credits, &self.write_closed),
        )
        .await
    }

    pub async fn write_bytes(&self, data: Bytes) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_data(self.stream_id, data).map_err(TunnelError::Protocol)?;
        stream_io(
            &self.reset,
            self.outbound
                .send_stream_data(frame, &self.write_credits, &self.write_closed),
        )
        .await
    }

    /// Write a reliable payload on the high-priority lane (jumps ahead of bulk data).
    pub async fn write_priority(&self, data: &[u8]) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_priority_data(self.stream_id, Bytes::copy_from_slice(data))
            .map_err(TunnelError::Protocol)?;
        stream_io(
            &self.reset,
            self.outbound
                .send_stream_data(frame, &self.write_credits, &self.write_closed),
        )
        .await
    }

    /// Send an unreliable real-time datagram (drop-oldest on congestion, native QUIC DATAGRAM when available).
    pub fn send_datagram(&self, data: Bytes) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_datagram(self.stream_id, data).map_err(TunnelError::Protocol)?;
        self.outbound.send_datagram(frame)
    }

    /// Send a high-priority unreliable datagram (e.g., HID mouse/keyboard/gamepad input).
    pub async fn send_priority_datagram(&self, data: Bytes) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame =
            Frame::new_priority_datagram(self.stream_id, data).map_err(TunnelError::Protocol)?;
        stream_io(&self.reset, self.outbound.send_priority(frame)).await
    }

    pub async fn shutdown(&self) -> Result<(), TunnelError> {
        shutdown_stream_write(
            self.stream_id,
            &self.reset,
            &self.write_closed,
            &self.write_credits,
            &self.outbound,
        )
        .await
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn supports_unreliable_datagrams(&self) -> bool {
        self.outbound.supports_unreliable_datagrams
    }

    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.outbound.max_datagram_payload
    }

    /// Bridge this stream to TCP, forwarding EOF independently in each direction.
    /// Both directions stop on error or when this future is cancelled.
    /// The owner must reset the stream on error, or close the mux on cancellation.
    pub async fn bridge_to_tcp(self, local_addr: SocketAddr) -> Result<(), TunnelError> {
        let tcp = tokio::net::TcpStream::connect(local_addr).await?;
        self.bridge_tcp(tcp).await
    }

    /// Bridge an already-connected TCP socket, including independent half-close.
    /// Cancelling this future drops both directions without detached tasks.
    /// The owner must reset the stream on error, or close the mux on cancellation.
    pub async fn bridge_tcp(self, tcp: tokio::net::TcpStream) -> Result<(), TunnelError> {
        let _ = tcp.set_nodelay(true);

        let (mut reader, writer) = self.split();
        let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);

        let tunnel_to_local = async move {
            let mut buf = [0u8; 32768];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                tcp_write.write_all(&buf[..n]).await?;
            }
            tcp_write.shutdown().await?;
            Ok::<(), TunnelError>(())
        };

        let local_to_tunnel = async move {
            let mut buf = [0u8; 32768];
            loop {
                let n = tcp_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                writer.write(&buf[..n]).await?;
            }
            // Local origin finished (e.g. HTTP/1.0 close): half-close the tunnel
            // stream so the agent sees EOF and can return the full response.
            writer.shutdown().await
        };

        tokio::try_join!(tunnel_to_local, local_to_tunnel).map(|_| ())
    }

    /// Split into independent read and write halves to avoid Mutex deadlocks
    /// when bridging bidirectional traffic.
    pub fn split(self) -> (MuxStreamReader, MuxStreamWriter) {
        (
            MuxStreamReader {
                reset: self.reset.clone(),
                rx: self.rx,
                dgram_rx: self.dgram_rx,
                partial: self.partial,
                framed_buf: bytes::BytesMut::new(),
                closed: self.closed,
            },
            MuxStreamWriter {
                stream_id: self.stream_id,
                reset: self.reset,
                write_closed: self.write_closed,
                write_credits: self.write_credits,
                outbound: self.outbound,
            },
        )
    }
}

/// Read half of a MuxStream.
pub struct MuxStreamReader {
    reset: watch::Receiver<bool>,
    rx: StreamReceiver,
    dgram_rx: Arc<DatagramQueue<Bytes>>,
    partial: Bytes,
    framed_buf: bytes::BytesMut,
    closed: bool,
}

impl MuxStreamReader {
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TunnelError> {
        self.rx.outbound.check_lease()?;
        if *self.reset.borrow() {
            return Err(TunnelError::StreamReset);
        }
        if self.closed || buf.is_empty() {
            return Ok(0);
        }
        if !self.partial.is_empty() {
            let n = std::cmp::min(buf.len(), self.partial.len());
            buf[..n].copy_from_slice(&self.partial[..n]);
            self.partial = self.partial.slice(n..);
            return Ok(n);
        }
        match stream_io(&self.reset, self.rx.recv()).await? {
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

    pub async fn recv_datagram(&mut self) -> Result<Option<Bytes>, TunnelError> {
        let data = stream_io(&self.reset, async { Ok(self.dgram_rx.pop_async().await) }).await?;
        self.rx.outbound.check_lease()?;
        Ok(data)
    }

    /// Cancel-safe receive of either an unreliable datagram or a 2-byte length-prefixed
    /// UDP payload on the reliable fallback stream.
    pub async fn recv_udp_payload(&mut self, max_len: usize) -> Result<Option<Bytes>, TunnelError> {
        self.rx.outbound.check_lease()?;
        let dgram_rx = &self.dgram_rx;
        let rx = &mut self.rx;
        let partial = &mut self.partial;
        let framed_buf = &mut self.framed_buf;
        let closed = &mut self.closed;

        if !partial.is_empty() {
            framed_buf.extend_from_slice(partial);
            *partial = Bytes::new();
        }

        let data = stream_io(&self.reset, async {
            tokio::select! {
                biased;
                dgram = dgram_rx.pop_async() => match dgram {
                    Some(payload) => Ok(Some(payload)),
                    // FIN closes both receive lanes, but reliable UDP payloads
                    // already queued before it still need to be consumed.
                    None => recv_length_prefixed(rx, framed_buf, closed, max_len).await,
                },
                framed = recv_length_prefixed(rx, framed_buf, closed, max_len) => framed,
            }
        })
        .await?;
        self.rx.outbound.check_lease()?;
        Ok(data)
    }
}

async fn recv_length_prefixed(
    rx: &mut StreamReceiver,
    buf: &mut bytes::BytesMut,
    closed: &mut bool,
    max_len: usize,
) -> Result<Option<Bytes>, TunnelError> {
    loop {
        if buf.len() >= 2 {
            let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if len > max_len {
                return Err(TunnelError::Protocol(
                    star_proto::ProtoError::PayloadTooLarge {
                        size: len,
                        max: max_len,
                    },
                ));
            }
            if buf.len() >= 2 + len {
                let mut frame = buf.split_to(2 + len);
                let _ = frame.split_to(2);
                return Ok(Some(frame.freeze()));
            }
        }
        if *closed {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "UDP datagram frame ended before its declared length",
                )
                .into())
            };
        }
        match rx.recv().await? {
            Some(data) if data.is_empty() => {
                *closed = true;
            }
            Some(data) => {
                buf.extend_from_slice(&data);
            }
            None => {
                *closed = true;
            }
        }
    }
}

/// Write half of a MuxStream.
/// Clones share the local shutdown state and reject new sends after FIN is queued.
#[derive(Clone)]
pub struct MuxStreamWriter {
    stream_id: u32,
    reset: watch::Receiver<bool>,
    write_closed: Arc<AtomicBool>,
    write_credits: Arc<Semaphore>,
    outbound: OutboundRouter,
}

impl MuxStreamWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_data(self.stream_id, Bytes::copy_from_slice(data))
            .map_err(TunnelError::Protocol)?;
        stream_io(
            &self.reset,
            self.outbound
                .send_stream_data(frame, &self.write_credits, &self.write_closed),
        )
        .await
    }

    pub async fn write_priority(&self, data: &[u8]) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_priority_data(self.stream_id, Bytes::copy_from_slice(data))
            .map_err(TunnelError::Protocol)?;
        stream_io(
            &self.reset,
            self.outbound
                .send_stream_data(frame, &self.write_credits, &self.write_closed),
        )
        .await
    }

    pub fn send_datagram(&self, data: Bytes) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame = Frame::new_datagram(self.stream_id, data).map_err(TunnelError::Protocol)?;
        self.outbound.send_datagram(frame)
    }

    pub async fn send_priority_datagram(&self, data: Bytes) -> Result<(), TunnelError> {
        check_stream_write(&self.reset, &self.write_closed)?;
        let frame =
            Frame::new_priority_datagram(self.stream_id, data).map_err(TunnelError::Protocol)?;
        stream_io(&self.reset, self.outbound.send_priority(frame)).await
    }

    pub fn supports_unreliable_datagrams(&self) -> bool {
        self.outbound.supports_unreliable_datagrams
    }

    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.outbound.max_datagram_payload
    }

    pub async fn shutdown(&self) -> Result<(), TunnelError> {
        shutdown_stream_write(
            self.stream_id,
            &self.reset,
            &self.write_closed,
            &self.write_credits,
            &self.outbound,
        )
        .await
    }
}

#[derive(Clone)]
struct StreamEntry {
    write_credits: Arc<Semaphore>,
    reset: watch::Sender<bool>,
    // Retain reset signaling until both halves close. None means remote FIN.
    data_tx: Option<mpsc::Sender<Bytes>>,
    dgram_q: Arc<DatagramQueue<Bytes>>,
    local_closed: bool,
}

struct MuxState {
    streams: HashMap<u32, StreamEntry>,
    retired: [BTreeMap<u32, u32>; 2],
    next_client_stream_id: u32,
    next_server_stream_id: u32,
    max_streams: usize,
}

impl MuxState {
    fn discard_closed_handles(&mut self) {
        self.streams
            .retain(|_, entry| entry.data_tx.is_some() || entry.reset.receiver_count() != 0);
    }

    fn is_retired(&self, stream_id: u32) -> bool {
        let id = stream_id / 2;
        self.retired[(stream_id % 2) as usize]
            .range(..=id)
            .next_back()
            .is_some_and(|(_, end)| id <= *end)
    }

    fn retire(&mut self, stream_id: u32) -> Result<(), TunnelError> {
        let id = stream_id / 2;
        let ranges = &mut self.retired[(stream_id % 2) as usize];
        let mut start = id;
        let mut end = id;
        if let Some((&previous_start, &previous_end)) = ranges.range(..=id).next_back() {
            if id <= previous_end {
                return Ok(());
            }
            if previous_end + 1 == id {
                start = previous_start;
                ranges.remove(&previous_start);
            }
        }
        if let Some((&next_start, &next_end)) = ranges.range(id..).next()
            && next_start == id + 1
        {
            end = next_end;
            ranges.remove(&next_start);
        }
        ranges.insert(start, end);
        if self.retired.iter().map(BTreeMap::len).sum::<usize>() > MAX_RETIRED_STREAM_RANGES {
            return Err(TunnelError::ConnectionClosed);
        }
        Ok(())
    }
}

/// Multiplexer manages multiple logical streams and unreliable datagrams over a
/// single transport with priority QoS scheduling and real-time link metrics.
pub struct Multiplexer {
    outbound: OutboundRouter,
    control_rx: Arc<Mutex<mpsc::Receiver<ControlMessage>>>,
    accept_rx: Arc<Mutex<mpsc::Receiver<MuxStream>>>,
    state: Arc<Mutex<MuxState>>,
    shutdown: Arc<Notify>,
    closed: Arc<AtomicBool>,
    metrics: Arc<LinkMetrics>,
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
        let (priority_tx, priority_rx) = mpsc::channel::<Frame>(PRIORITY_BUFFER_SIZE);
        let (normal_tx, normal_rx) = mpsc::channel::<Frame>(OUTBOUND_BUFFER_SIZE);
        let datagram_q = DatagramQueue::<Frame>::new(DATAGRAM_QUEUE_SIZE);
        let (control_tx, control_rx) = mpsc::channel::<ControlMessage>(64);
        let (accept_tx, accept_rx) = mpsc::channel::<MuxStream>(64);

        let metrics = Arc::new(LinkMetrics::new(transport.transport_name()));
        let supports_unreliable_datagrams = transport.supports_unreliable_datagrams();
        let max_datagram_payload = transport
            .max_datagram_frame_size()
            .and_then(|n| n.checked_sub(FRAME_HEADER_LEN));

        let outbound = OutboundRouter {
            lease_deadline: watch::channel(None).0,
            priority_tx,
            normal_tx,
            datagram_q: datagram_q.clone(),
            metrics: metrics.clone(),
            supports_unreliable_datagrams,
            max_datagram_payload,
            flow_advertised: Arc::new(AtomicBool::new(false)),
            flow_control: Arc::new(AtomicBool::new(false)),
        };

        let state = Arc::new(Mutex::new(MuxState {
            streams: HashMap::new(),
            retired: Default::default(),
            next_client_stream_id: 1,
            next_server_stream_id: 2,
            max_streams,
        }));

        let shutdown = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));

        let mux = Self {
            outbound: outbound.clone(),
            control_rx: Arc::new(Mutex::new(control_rx)),
            accept_rx: Arc::new(Mutex::new(accept_rx)),
            state: state.clone(),
            shutdown: shutdown.clone(),
            closed: closed.clone(),
            metrics: metrics.clone(),
            is_server_side,
        };

        tokio::spawn(run_event_loop(
            transport,
            priority_rx,
            normal_rx,
            outbound,
            control_tx,
            accept_tx,
            state,
            shutdown,
            closed,
            metrics,
        ));

        mux
    }

    /// Open a new outbound stream (locally initiated).
    pub async fn open_stream(&self) -> Result<MuxStream, TunnelError> {
        self.outbound.check_lease()?;
        let mut state = self.state.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(TunnelError::ConnectionClosed);
        }
        state.discard_closed_handles();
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

        if stream_id == 0 || state.is_retired(stream_id) || state.streams.contains_key(&stream_id) {
            self.request_shutdown();
            return Err(TunnelError::ConnectionClosed);
        }
        let write_credits = Arc::new(Semaphore::new(STREAM_WINDOW));
        let (reset_tx, reset_rx) = watch::channel(false);
        let (data_tx, data_rx) = mpsc::channel(STREAM_BUFFER_SIZE);
        let dgram_q = DatagramQueue::new(DATAGRAM_QUEUE_SIZE);
        state.streams.insert(
            stream_id,
            StreamEntry {
                write_credits: write_credits.clone(),
                reset: reset_tx,
                data_tx: Some(data_tx),
                dgram_q: dgram_q.clone(),
                local_closed: false,
            },
        );

        Ok(MuxStream {
            stream_id,
            reset: reset_rx,
            write_closed: Arc::new(AtomicBool::new(false)),
            write_credits,
            rx: StreamReceiver {
                rx: data_rx,
                stream_id,
                consumed: 0,
                outbound: self.outbound.clone(),
            },
            dgram_rx: dgram_q,
            outbound: self.outbound.clone(),
            partial: Bytes::new(),
            closed: false,
        })
    }

    /// Abort a logical stream in both directions and immediately release its slot.
    /// Unlike stream shutdown (a write-side FIN), reset also cancels pending I/O.
    pub async fn reset_stream(&self, stream_id: u32) -> Result<(), TunnelError> {
        let (entry, retired) = {
            let mut state = self.state.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(TunnelError::ConnectionClosed);
            }
            if !state.streams.contains_key(&stream_id) && !state.is_retired(stream_id) {
                return Err(TunnelError::StreamNotFound(stream_id));
            }
            let entry = state.streams.remove(&stream_id);
            (entry, state.retire(stream_id))
        };
        if let Some(entry) = entry {
            let _ = entry.reset.send(true);
            entry.dgram_q.close();
        }
        let result = retired.and_then(|()| self.outbound.reset_stream(stream_id));
        if result.is_err() {
            self.request_shutdown();
        }
        result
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

    /// Send a control message to the remote side on the high-priority lane.
    pub async fn send_control(&self, msg: ControlMessage) -> Result<(), TunnelError> {
        let payload = msg.encode().map_err(TunnelError::Protocol)?;
        let frame = Frame::new_control(payload).map_err(TunnelError::Protocol)?;
        self.outbound.send_priority(frame).await
    }

    /// Advertise bounded reliable-stream credits before application registration.
    /// Peers that do not understand the message retain the legacy queue policy.
    /// A new peer answers before forwarding subsequent application control messages.
    pub async fn negotiate_flow_control(&self) -> Result<(), TunnelError> {
        if !self.state.lock().await.streams.is_empty() {
            return Err(TunnelError::ConnectionClosed);
        }
        if !self.outbound.flow_advertised.swap(true, Ordering::AcqRel) {
            self.send_control(ControlMessage::StreamFlowControl { version: 1 })
                .await?;
        }
        Ok(())
    }

    /// Probe link health with correlated acknowledgments and bounded sends.
    /// This must be the sole control-message consumer after registration.
    /// Returns on shutdown, a closed channel, or `max_misses` silent probe intervals;
    /// the caller then closes the multiplexer. The interval must be nonzero.
    pub async fn run_heartbeat_probe_loop(&self, interval: Duration, max_misses: u32) {
        let metrics = self.metrics();
        let mut ticks = tokio::time::interval(interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_sent_ms: u64 = 0;
        let mut silent_intervals: u32 = 0;
        loop {
            ticks.tick().await;

            let sent_ms = crate::metrics::now_millis().max(last_sent_ms.saturating_add(1));
            last_sent_ms = sent_ms;
            let sent_at = Instant::now();
            let received_before = metrics.received_frames();
            let snap = metrics.snapshot();
            metrics.record_probe_sent();

            let msg = ControlMessage::Heartbeat {
                metrics: None,
                client_ts_ms: Some(sent_ms),
                link_stats: Some(snap.to_proto()),
            };
            let probe = async {
                self.send_control(msg).await?;
                self.wait_for_heartbeat_ack(sent_ms).await
            };
            match tokio::time::timeout(interval, probe).await {
                Ok(Ok(true)) => {
                    silent_intervals = 0;
                    metrics.record_rtt(sent_at.elapsed());
                    let updated = metrics.snapshot();
                    tracing::debug!(
                        transport = %updated.transport,
                        rtt_ms = updated.rtt_ewma_ms.unwrap_or(0.0),
                        p99_ms = updated.rtt_p99_ms.unwrap_or(0.0),
                        jitter_ms = updated.jitter_ms.unwrap_or(0.0),
                        loss_ppm = updated.loss_ppm,
                        dgram_drops = updated.datagram_drops,
                        "link heartbeat ack"
                    );
                }
                Ok(Ok(false)) => {
                    // Server requested graceful shutdown.
                    break;
                }
                Ok(Err(_)) => {
                    // Control channel closed.
                    break;
                }
                Err(_) => {
                    let misses = metrics.record_probe_miss();
                    // Ordered carriers can queue an ACK behind bulk data. Keep
                    // reporting that missed probe, but receiving frames proves
                    // the peer is alive even when the ACK misses its deadline.
                    if metrics.received_frames() != received_before {
                        silent_intervals = 0;
                    } else {
                        silent_intervals = silent_intervals.saturating_add(1);
                    }
                    tracing::warn!(
                        misses,
                        silent_intervals,
                        max_misses,
                        transport = metrics.transport_name(),
                        "heartbeat ack timed out"
                    );
                    if silent_intervals >= max_misses {
                        tracing::warn!(
                            transport = metrics.transport_name(),
                            misses,
                            silent_intervals,
                            "link blackhole detected; triggering fast failover"
                        );
                        break;
                    }
                }
            }
        }
    }

    async fn wait_for_heartbeat_ack(&self, sent_ms: u64) -> Result<bool, TunnelError> {
        loop {
            match self.recv_control().await? {
                ControlMessage::HeartbeatAck { client_ts_ms, .. }
                    if client_ts_ms.is_none_or(|echo| echo == sent_ms) =>
                {
                    return Ok(true);
                }
                ControlMessage::Shutdown { reason } => {
                    tracing::warn!(%reason, "server initiated tunnel shutdown");
                    return Ok(false);
                }
                _ => continue,
            }
        }
    }

    /// Send a heartbeat frame on the high-priority lane.
    pub async fn send_heartbeat(&self) -> Result<(), TunnelError> {
        self.outbound.send_priority(Frame::heartbeat()).await
    }

    /// Request shutdown of the multiplexer and all streams without waiting for I/O.
    pub fn request_shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.outbound.lease_deadline.send_modify(|deadline| {
            if deadline.is_some() {
                *deadline = Some(Instant::now());
            }
        });
        self.shutdown.notify_one();
    }

    /// A lease is local authorization, separate from liveness/traffic. An expired
    /// connection cannot be revived by a delayed renewal response.
    pub fn set_lease_deadline(&self, deadline: Instant) -> bool {
        let mut accepted = false;
        self.outbound.lease_deadline.send_modify(|current| {
            let now = Instant::now();
            if !self.closed.load(Ordering::Acquire)
                && deadline > now
                && current.is_none_or(|old| old > now)
            {
                *current = Some(deadline);
                accepted = true;
            }
        });
        accepted
    }

    /// Shut down the multiplexer, closing all streams.
    pub async fn shutdown(&self) {
        self.request_shutdown();
    }

    /// Number of active streams, including half-closed streams that can reply.
    pub async fn stream_count(&self) -> usize {
        let mut state = self.state.lock().await;
        state.discard_closed_handles();
        state.streams.len()
    }

    pub fn metrics(&self) -> Arc<LinkMetrics> {
        self.metrics.clone()
    }

    pub fn transport_name(&self) -> &'static str {
        self.metrics.transport_name()
    }

    pub fn supports_unreliable_datagrams(&self) -> bool {
        self.outbound.supports_unreliable_datagrams
    }

    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.outbound.max_datagram_payload
    }
}

async fn send_outbound_frame<T: Transport>(
    transport: &mut T,
    frame: Frame,
    state: &Mutex<MuxState>,
) -> Result<(), TunnelError> {
    let local_fin = (frame.header.frame_type == FrameType::Close
        && !frame.header.flags.contains(FrameFlags::RST))
    .then_some(frame.header.stream_id);
    if frame.is_unreliable() && transport.supports_unreliable_datagrams() {
        transport.send_datagram_frame(frame).await?;
    } else {
        transport.send_frame(frame).await?;
    }
    if let Some(stream_id) = local_fin {
        let mut state = state.lock().await;
        if let Some(entry) = state.streams.get_mut(&stream_id) {
            entry.local_closed = true;
            if entry.data_tx.is_none() {
                state.streams.remove(&stream_id);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_event_loop<T: Transport>(
    mut transport: T,
    mut priority_rx: mpsc::Receiver<Frame>,
    mut normal_rx: mpsc::Receiver<Frame>,
    outbound: OutboundRouter,
    control_tx: mpsc::Sender<ControlMessage>,
    accept_tx: mpsc::Sender<MuxStream>,
    state: Arc<Mutex<MuxState>>,
    shutdown: Arc<Notify>,
    closed: Arc<AtomicBool>,
    metrics: Arc<LinkMetrics>,
) {
    let mut lease = outbound.lease_deadline.subscribe();
    let expire_lease = async move {
        loop {
            let deadline = *lease.borrow_and_update();
            tokio::select! {
                biased;
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending().await,
                    }
                } => break,
                changed = lease.changed() => if changed.is_err() { break; },
            }
        }
    };
    let forward = async {
        loop {
            if outbound.check_lease().is_err() {
                break;
            }
            let depth = (PRIORITY_BUFFER_SIZE.saturating_sub(outbound.priority_tx.capacity()))
                + (OUTBOUND_BUFFER_SIZE.saturating_sub(outbound.normal_tx.capacity()))
                + outbound.datagram_q.len();
            metrics.set_tx_queue_depth(depth as u32);

            // Drain high-priority frames (Control, Heartbeat, Close, HID input) first so
            // bulk stream traffic can never starve interactive control or input paths.
            if let Ok(frame) = priority_rx.try_recv() {
                if send_outbound_frame(&mut transport, frame, &state)
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }

            tokio::select! {
                biased;

                recv_result = transport.recv_next() => {
                    match recv_result {
                        Ok(frame) => {
                            if outbound.check_lease().is_err() { break; }
                            metrics.record_received_frame();
                            if dispatch_inbound_frame(
                                frame,
                                &outbound,
                                &control_tx,
                                &accept_tx,
                                &state,
                                &metrics,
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

                Some(frame) = priority_rx.recv() => {
                    if outbound.check_lease().is_err() { break; }
                    if send_outbound_frame(&mut transport, frame, &state).await.is_err() {
                        break;
                    }
                }

                Some(frame) = outbound.datagram_q.pop_async() => {
                    if outbound.check_lease().is_err() { break; }
                    if send_outbound_frame(&mut transport, frame, &state).await.is_err() {
                        break;
                    }
                }

                Some(frame) = normal_rx.recv() => {
                    if outbound.check_lease().is_err() { break; }
                    if send_outbound_frame(&mut transport, frame, &state).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    // Cancellation must also interrupt a blocked send or inbound dispatch.
    tokio::select! {
        biased;
        _ = shutdown.notified() => {}
        _ = expire_lease => {}
        _ = forward => {}
    }

    closed.store(true, Ordering::Release);
    priority_rx.close();
    normal_rx.close();
    outbound.datagram_q.close();

    // Clean up: collect senders, then signal EOF outside the state lock.
    let entries = {
        let mut state = state.lock().await;
        state
            .streams
            .drain()
            .map(|(_, entry)| {
                entry.write_credits.close();
                (entry.data_tx, entry.dgram_q)
            })
            .collect::<Vec<_>>()
    };
    for (tx, dq) in entries {
        dq.close();
        if let Some(tx) = tx {
            let _ = tx.try_send(Bytes::new());
        }
    }
    drop(control_tx);
    drop(accept_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), transport.close()).await;
}

/// Admit new inbound streams without letting a full accept queue block control traffic.
async fn inbound_stream_entry(
    stream_id: u32,
    outbound: &OutboundRouter,
    accept_tx: &mpsc::Sender<MuxStream>,
    state: &Mutex<MuxState>,
) -> Result<Option<StreamEntry>, TunnelError> {
    let mut state = state.lock().await;
    if state.is_retired(stream_id) {
        return Ok(None);
    }
    if let Some(entry) = state.streams.get(&stream_id) {
        return Ok(Some(entry.clone()));
    }
    state.discard_closed_handles();
    if state.streams.len() >= state.max_streams {
        state.retire(stream_id)?;
        outbound.reset_stream(stream_id)?;
        return Ok(None);
    }

    let write_credits = Arc::new(Semaphore::new(STREAM_WINDOW));
    let (reset_tx, reset_rx) = watch::channel(false);
    let (data_tx, data_rx) = mpsc::channel(STREAM_BUFFER_SIZE);
    let dgram_q = DatagramQueue::new(DATAGRAM_QUEUE_SIZE);
    let entry = StreamEntry {
        write_credits: write_credits.clone(),
        reset: reset_tx,
        data_tx: Some(data_tx),
        dgram_q: dgram_q.clone(),
        local_closed: false,
    };
    let stream = MuxStream {
        stream_id,
        reset: reset_rx,
        write_closed: Arc::new(AtomicBool::new(false)),
        write_credits,
        rx: StreamReceiver {
            rx: data_rx,
            stream_id,
            consumed: 0,
            outbound: outbound.clone(),
        },
        dgram_rx: dgram_q,
        outbound: outbound.clone(),
        partial: Bytes::new(),
        closed: false,
    };
    if accept_tx.try_send(stream).is_err() {
        state.retire(stream_id)?;
        outbound.reset_stream(stream_id)?;
        return Ok(None);
    }
    state.streams.insert(stream_id, entry.clone());
    Ok(Some(entry))
}

async fn dispatch_inbound_frame(
    frame: Frame,
    outbound: &OutboundRouter,
    control_tx: &mpsc::Sender<ControlMessage>,
    accept_tx: &mpsc::Sender<MuxStream>,
    state: &Arc<Mutex<MuxState>>,
    metrics: &Arc<LinkMetrics>,
) -> Result<(), TunnelError> {
    match frame.header.frame_type {
        FrameType::Data | FrameType::Datagram => {
            let stream_id = frame.header.stream_id;
            if stream_id == 0 {
                return Err(TunnelError::ConnectionClosed);
            }
            // Empty byte-stream writes are no-ops. Only Close carries EOF;
            // zero-length datagrams remain valid application messages.
            if frame.header.frame_type == FrameType::Data && frame.payload.is_empty() {
                return Ok(());
            }
            let Some(entry) = inbound_stream_entry(stream_id, outbound, accept_tx, state).await?
            else {
                return Ok(());
            };

            if frame.header.frame_type == FrameType::Datagram {
                if let Ok(true) = entry.dgram_q.push_drop_oldest(frame.payload) {
                    metrics.record_datagram_drop();
                }
            } else if let Some(data_tx) = &entry.data_tx
                && let Err(error) = data_tx.try_send(frame.payload)
            {
                let reason = match error {
                    mpsc::error::TrySendError::Full(_) => "data_tx full",
                    mpsc::error::TrySendError::Closed(_) => "data_tx closed",
                };
                tracing::warn!(stream_id, reason, "resetting stream");
                let mut state = state.lock().await;
                state.streams.remove(&stream_id);
                state.retire(stream_id)?;
                let _ = entry.reset.send(true);
                entry.dgram_q.close();
                outbound.reset_stream(stream_id)?;
            }
        }

        FrameType::Control => match ControlMessage::decode(&frame.payload) {
            Ok(ControlMessage::StreamFlowControl { version: 1 }) => {
                let state = state.lock().await;
                if !outbound.flow_control.load(Ordering::Acquire) && !state.streams.is_empty() {
                    // Switching credit accounting halfway through a stream would
                    // count frames inconsistently between its two endpoints.
                    return Err(TunnelError::ConnectionClosed);
                }
                if !outbound.flow_advertised.swap(true, Ordering::AcqRel) {
                    let payload = ControlMessage::StreamFlowControl { version: 1 }.encode()?;
                    outbound
                        .priority_tx
                        .try_send(Frame::new_control(payload)?)
                        .map_err(|_| TunnelError::ConnectionClosed)?;
                }
                outbound.flow_control.store(true, Ordering::Release);
            }
            Ok(ControlMessage::StreamFlowControl { .. }) => {}
            Ok(ControlMessage::StreamWindow { stream_id, credits }) => {
                if !outbound.flow_control.load(Ordering::Acquire) {
                    return Ok(());
                }
                let state = state.lock().await;
                if let Some(entry) = state.streams.get(&stream_id)
                    && !entry.write_credits.is_closed()
                {
                    let credits = usize::from(credits);
                    if credits == 0
                        || credits > STREAM_WINDOW
                        || entry.write_credits.available_permits() + credits > STREAM_WINDOW
                    {
                        return Err(TunnelError::ConnectionClosed);
                    }
                    entry.write_credits.add_permits(credits);
                }
            }
            Ok(ControlMessage::NewStream { stream_id, .. }) => {
                if stream_id == 0 {
                    return Err(TunnelError::ConnectionClosed);
                }
                // A TCP service can speak first, before either peer has sent DATA.
                inbound_stream_entry(stream_id, outbound, accept_tx, state).await?;
            }
            Ok(msg) => {
                control_tx
                    .try_send(msg)
                    .map_err(|_| TunnelError::ConnectionClosed)?;
            }
            Err(_) => {
                // Ignore malformed control messages
            }
        },

        FrameType::Heartbeat => {
            if !frame.header.flags.contains(FrameFlags::ACK) {
                let mut ack = Frame::heartbeat();
                ack.header.flags = FrameFlags::ACK;
                let _ = outbound.priority_tx.try_send(ack);
            }
        }

        FrameType::Close => {
            let stream_id = frame.header.stream_id;
            if stream_id == 0 {
                return Err(TunnelError::ConnectionClosed);
            }
            let mut state = state.lock().await;
            state.retire(stream_id)?;
            if let Some(mut entry) = state.streams.remove(&stream_id) {
                if frame.header.flags.contains(FrameFlags::RST) {
                    let _ = entry.reset.send(true);
                } else {
                    if let Some(tx) = entry.data_tx.take() {
                        let _ = tx.try_send(Bytes::new());
                    }
                    entry.dgram_q.close();
                    if !entry.local_closed {
                        state.streams.insert(stream_id, entry);
                    }
                    return Ok(());
                }
                entry.dgram_q.close();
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
    async fn lease_expiry_fences_existing_streams_and_late_renewal() {
        let (a, b) = memory::pair(16);
        let client = Multiplexer::client(a);
        let server = Multiplexer::server(b);
        let mut stream = client.open_stream().await.unwrap();
        stream.write(b"before").await.unwrap();
        let mut remote = server.accept_stream().await.unwrap();
        let mut buf = [0; 8];
        assert_eq!(remote.read(&mut buf).await.unwrap(), 6);
        assert!(server.set_lease_deadline(Instant::now() + Duration::from_millis(30)));
        // A renewal before expiry may extend the lease; a response after it cannot.
        assert!(server.set_lease_deadline(Instant::now() + Duration::from_millis(60)));
        // Block the current-thread runtime: expiry must hold before its timer task
        // gets to run after a process-like pause.
        std::thread::sleep(Duration::from_millis(80));
        assert!(!server.set_lease_deadline(Instant::now() + Duration::from_secs(60)));
        assert!(server.open_stream().await.is_err());
        assert!(remote.read(&mut buf).await.is_err());
        assert!(remote.write(b"after").await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
                .await
                .is_ok()
        );
        server.shutdown().await;
        client.shutdown().await;
    }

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

        let client_stream = client_mux.open_stream().await.unwrap();
        client_stream.write(b"hello from client").await.unwrap();

        let mut server_stream = server_mux.accept_stream().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello from client");

        server_stream.write(b"hello from server").await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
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

        server_stream.write(b"pong").await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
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
        client_stream.write(b"before close").await.unwrap();
        client_stream.shutdown().await.unwrap();

        let mut server_stream = server_mux.accept_stream().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"before close");

        let n2 = server_stream.read(&mut buf).await.unwrap();
        assert_eq!(n2, 0);
    }

    #[tokio::test]
    async fn datagram_queue_drops_oldest_on_overflow_without_closing_stream() {
        let (a, b) = memory::pair(512);
        let client_mux = Multiplexer::client(a);
        let server_mux = Multiplexer::server(b);

        let client_stream = client_mux.open_stream().await.unwrap();
        for i in 0u32..200 {
            client_stream
                .send_datagram(Bytes::from(i.to_be_bytes().to_vec()))
                .unwrap();
        }
        // Let event loop deliver everything to server's bounded drop-oldest queue.
        tokio::time::sleep(tokio::time::Duration::from_millis(30)).await;

        let mut server_stream = server_mux.accept_stream().await.unwrap();
        let first = server_stream.recv_datagram().await.unwrap().unwrap();
        let seq = u32::from_be_bytes(first.as_ref().try_into().unwrap());
        assert!(
            seq > 0,
            "expected oldest datagrams to be evicted; got seq={seq}"
        );
        assert!(
            server_mux.metrics().datagram_drops() > 0 || client_mux.metrics().datagram_drops() > 0,
            "expected datagram drop counter to increment on overflow"
        );
    }
}
