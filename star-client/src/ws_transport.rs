use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use star_proto::Frame;
use star_tunnel::TunnelError;
use star_tunnel::transport::Transport;
use tokio::sync::mpsc;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

/// Client-side WebSocket transport.
pub struct ClientWsTransport {
    frame_tx: mpsc::Sender<Frame>,
    frame_rx: mpsc::Receiver<Frame>,
    io_tasks: tokio::task::JoinSet<()>,
    alive: bool,
}

impl ClientWsTransport {
    pub async fn connect(url: &str) -> Result<Self, TunnelError> {
        let (ws, _) = connect_async(url)
            .await
            .map_err(|e| TunnelError::Transport(e.to_string()))?;

        Ok(Self::from_ws(ws))
    }

    fn from_ws(ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>) -> Self {
        let (mut ws_sink, mut ws_stream) = ws.split();
        let (inbound_tx, inbound_rx) = mpsc::channel::<Frame>(128);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Frame>(128);
        let mut io_tasks = tokio::task::JoinSet::new();

        // Read loop
        io_tasks.spawn(async move {
            while let Some(Ok(msg)) = ws_stream.next().await {
                match msg {
                    Message::Binary(data) => {
                        let mut buf = BytesMut::from(&data[..]);
                        while let Ok(Some(frame)) = Frame::decode(&mut buf) {
                            if inbound_tx.send(frame).await.is_err() {
                                return;
                            }
                        }
                    }
                    Message::Close(_) => return,
                    _ => {}
                }
            }
        });

        // Write loop
        io_tasks.spawn(async move {
            while let Some(frame) = outbound_rx.recv().await {
                let mut buf = BytesMut::new();
                frame.encode(&mut buf);
                if ws_sink
                    .send(Message::Binary(buf.freeze().to_vec().into()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });

        Self {
            frame_tx: outbound_tx,
            frame_rx: inbound_rx,
            io_tasks,
            alive: true,
        }
    }
}

impl Transport for ClientWsTransport {
    async fn send_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
        self.frame_tx
            .send(frame)
            .await
            .map_err(|_| TunnelError::ConnectionClosed)
    }

    async fn recv_frame(&mut self) -> Result<Frame, TunnelError> {
        self.frame_rx
            .recv()
            .await
            .ok_or(TunnelError::ConnectionClosed)
    }

    fn is_alive(&self) -> bool {
        self.alive
    }

    async fn close(&mut self) -> Result<(), TunnelError> {
        self.alive = false;
        self.io_tasks.shutdown().await;
        Ok(())
    }

    fn transport_name(&self) -> &'static str {
        "ws"
    }
}
