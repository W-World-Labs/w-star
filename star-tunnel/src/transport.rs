use star_proto::Frame;

use crate::error::TunnelError;

/// Trait for physical connections that carry multiplexed frames.
/// Implementations: WebSocket, raw TCP, QUIC, KCP/TLS.
pub trait Transport: Send + 'static {
    fn send_frame(
        &mut self,
        frame: Frame,
    ) -> impl std::future::Future<Output = Result<(), TunnelError>> + Send;

    fn recv_frame(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Frame, TunnelError>> + Send;

    fn is_alive(&self) -> bool;

    fn close(&mut self) -> impl std::future::Future<Output = Result<(), TunnelError>> + Send;

    /// Short identifier for link metrics and telemetry (e.g. `"quic"`, `"kcp"`, `"tcp"`, `"ws"`).
    fn transport_name(&self) -> &'static str {
        "unknown"
    }

    /// Whether this carrier provides an unordered, unreliable datagram channel
    /// (such as QUIC RFC 9221 DATAGRAM) immune to head-of-line blocking.
    fn supports_unreliable_datagrams(&self) -> bool {
        false
    }

    /// Maximum encoded Star frame size (header + payload) that fits in a single
    /// unreliable datagram without IP fragmentation, if supported.
    fn max_datagram_frame_size(&self) -> Option<usize> {
        None
    }

    /// Send an encoded Star frame via the unreliable datagram channel when supported.
    /// Carriers without native datagrams fall back to `send_frame`.
    fn send_datagram_frame(
        &mut self,
        frame: Frame,
    ) -> impl std::future::Future<Output = Result<(), TunnelError>> + Send {
        self.send_frame(frame)
    }

    /// Receive the next inbound Star frame from any carrier lane (ordered stream
    /// or unreliable datagram). Default delegates to `recv_frame`.
    fn recv_next(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Frame, TunnelError>> + Send {
        self.recv_frame()
    }
}

/// In-memory transport for testing (loopback pair).
pub mod memory {
    use super::*;
    use tokio::sync::mpsc;

    pub struct MemoryTransport {
        tx: mpsc::Sender<Frame>,
        rx: mpsc::Receiver<Frame>,
        alive: bool,
    }

    pub fn pair(buffer: usize) -> (MemoryTransport, MemoryTransport) {
        let (tx_a, rx_a) = mpsc::channel(buffer);
        let (tx_b, rx_b) = mpsc::channel(buffer);
        (
            MemoryTransport {
                tx: tx_a,
                rx: rx_b,
                alive: true,
            },
            MemoryTransport {
                tx: tx_b,
                rx: rx_a,
                alive: true,
            },
        )
    }

    impl Transport for MemoryTransport {
        async fn send_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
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
            "memory"
        }
    }
}

/// Raw TCP transport. Star frames are already self-delimiting, so TCP only
/// needs to read the fixed header followed by the declared payload. No HTTP or
/// WebSocket envelope is involved.
pub mod tcp {
    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    pub struct TcpTransport {
        stream: TcpStream,
        read_buf: BytesMut,
        alive: bool,
    }

    impl TcpTransport {
        pub async fn connect(addr: &str) -> Result<Self, TunnelError> {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Self::from_stream(stream))
        }

        pub fn from_stream(stream: TcpStream) -> Self {
            Self {
                stream,
                read_buf: BytesMut::with_capacity(64 * 1024),
                alive: true,
            }
        }
    }

    impl Transport for TcpTransport {
        async fn send_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
            let mut encoded = BytesMut::new();
            frame.encode(&mut encoded);
            self.stream.write_all(&encoded).await?;
            Ok(())
        }

        async fn recv_frame(&mut self) -> Result<Frame, TunnelError> {
            loop {
                if let Some(frame) =
                    Frame::decode(&mut self.read_buf).map_err(TunnelError::Protocol)?
                {
                    return Ok(frame);
                }
                match self.stream.read_buf(&mut self.read_buf).await {
                    Ok(0) => {
                        self.alive = false;
                        return Err(TunnelError::ConnectionClosed);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.alive = false;
                        return Err(error.into());
                    }
                }
            }
        }

        fn is_alive(&self) -> bool {
            self.alive
        }

        async fn close(&mut self) -> Result<(), TunnelError> {
            self.alive = false;
            self.stream.shutdown().await?;
            Ok(())
        }

        fn transport_name(&self) -> &'static str {
            "tcp"
        }
    }

    #[cfg(test)]
    mod tests {
        use std::time::Duration;

        use star_proto::ControlMessage;
        use tokio::net::TcpListener;

        use super::*;
        use crate::Multiplexer;

        #[tokio::test]
        async fn raw_tcp_carries_control_and_stream_frames() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                stream.set_nodelay(true).unwrap();
                let mux = Multiplexer::server(TcpTransport::from_stream(stream));
                assert!(matches!(
                    mux.recv_control().await.unwrap(),
                    ControlMessage::Heartbeat { .. }
                ));
                let mut logical = mux.accept_stream().await.unwrap();
                let mut buf = [0u8; 16];
                let len = logical.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"over raw tcp");
                logical.write(b"reply").await.unwrap();
            });

            let transport = TcpTransport::connect(&addr.to_string()).await.unwrap();
            let mux = Multiplexer::client(transport);
            mux.send_control(ControlMessage::Heartbeat {
                metrics: None,
                client_ts_ms: None,
                link_stats: None,
            })
            .await
            .unwrap();
            let mut logical = mux.open_stream().await.unwrap();
            logical.write(b"over raw tcp").await.unwrap();
            let mut buf = [0u8; 16];
            let len = tokio::time::timeout(Duration::from_secs(3), logical.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], b"reply");
            server.await.unwrap();
        }
    }
}

/// TLS-authenticated QUIC transport with BBR congestion control, DPLPMTUD, and
/// RFC 9221 unreliable DATAGRAM support. Reliable streams travel over the
/// multiplexed QUIC bidirectional stream while real-time unreliable datagrams
/// bypass stream ordering via QUIC DATAGRAM frames to eliminate HoL blocking.
pub mod quic {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::BytesMut;
    use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream};

    use super::*;

    /// Shared low-latency QUIC transport tuning used by both client and agent.
    ///
    /// - BBR congestion control limits router queue build-up (bufferbloat)
    /// - 1200-byte initial MTU + DPLPMTUD avoids IP fragmentation on PPPoE/IPv6
    /// - Bounded 256 KiB RFC 9221 datagram buffers allow HoL-free real-time UDP
    /// - 5s keepalive + 15s idle timeout catches silent network blackholes fast
    pub fn star_quic_transport_config() -> quinn::TransportConfig {
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport.initial_mtu(1200);
        transport.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
        transport.datagram_receive_buffer_size(Some(256 * 1024));
        transport.datagram_send_buffer_size(256 * 1024);
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        transport.max_idle_timeout(Some(
            Duration::from_secs(15)
                .try_into()
                .expect("15 second QUIC timeout is valid"),
        ));
        transport.stream_receive_window((4 * 1024 * 1024u32).into());
        transport.receive_window((8 * 1024 * 1024u32).into());
        transport.send_window(4 * 1024 * 1024);
        transport
    }

    pub struct QuicTransport {
        // A client-created endpoint must remain alive for the connection. The
        // server listener owns its endpoint outside individual transports.
        _endpoint: Option<Endpoint>,
        connection: Connection,
        send: SendStream,
        recv: RecvStream,
        read_buf: BytesMut,
        alive: bool,
    }

    impl QuicTransport {
        /// Connect to `quic://host:port` using the operating system trust store.
        /// Certificate and server-name verification are always enabled.
        pub async fn connect_url(url: &str) -> Result<Self, TunnelError> {
            let authority = url.strip_prefix("quic://").ok_or_else(|| {
                TunnelError::Transport("QUIC endpoint must start with quic://".to_string())
            })?;
            if authority.is_empty() || authority.contains('/') {
                return Err(TunnelError::Transport(
                    "QUIC endpoint must be quic://host:port without a path".to_string(),
                ));
            }

            let server_name = server_name(authority)?;
            let remote = tokio::net::lookup_host(authority)
                .await?
                .next()
                .ok_or_else(|| TunnelError::Transport("QUIC host resolved no addresses".into()))?;
            let mut config = ClientConfig::try_with_platform_verifier().map_err(|error| {
                TunnelError::Transport(format!("failed to load platform trust store: {error}"))
            })?;
            config.transport_config(Arc::new(star_quic_transport_config()));
            Self::connect_with_config(remote, &server_name, config).await
        }

        /// Connect with an explicit TLS configuration. This is primarily useful
        /// for private PKI deployments and deterministic certificate tests.
        pub async fn connect_with_config(
            remote: SocketAddr,
            server_name: &str,
            config: ClientConfig,
        ) -> Result<Self, TunnelError> {
            let bind_ip = if remote.is_ipv6() {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let mut endpoint = Endpoint::client(SocketAddr::new(bind_ip, 0))
                .map_err(|error| TunnelError::Transport(error.to_string()))?;
            endpoint.set_default_client_config(config);
            let connection = endpoint
                .connect(remote, server_name)
                .map_err(|error| TunnelError::Transport(error.to_string()))?
                .await
                .map_err(|error| TunnelError::Transport(error.to_string()))?;
            let (send, recv) = connection
                .open_bi()
                .await
                .map_err(|error| TunnelError::Transport(error.to_string()))?;
            Ok(Self {
                _endpoint: Some(endpoint),
                connection,
                send,
                recv,
                read_buf: BytesMut::with_capacity(64 * 1024),
                alive: true,
            })
        }

        /// Accept the first Star bidirectional stream on an authenticated QUIC
        /// connection. TLS authentication has already completed at this point.
        pub async fn accept(connection: Connection) -> Result<Self, TunnelError> {
            let (send, recv) = connection
                .accept_bi()
                .await
                .map_err(|error| TunnelError::Transport(error.to_string()))?;
            Ok(Self {
                _endpoint: None,
                connection,
                send,
                recv,
                read_buf: BytesMut::with_capacity(64 * 1024),
                alive: true,
            })
        }

        pub fn connection(&self) -> &Connection {
            &self.connection
        }
    }

    fn server_name(authority: &str) -> Result<String, TunnelError> {
        if let Some(rest) = authority.strip_prefix('[') {
            let (host, port) = rest.rsplit_once("]:").ok_or_else(|| {
                TunnelError::Transport("invalid bracketed QUIC endpoint".to_string())
            })?;
            if host.is_empty() || port.parse::<u16>().is_err() {
                return Err(TunnelError::Transport("invalid QUIC endpoint".to_string()));
            }
            return Ok(host.to_string());
        }
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| TunnelError::Transport("QUIC endpoint requires a port".to_string()))?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err(TunnelError::Transport("invalid QUIC endpoint".to_string()));
        }
        Ok(host.to_string())
    }

    impl Transport for QuicTransport {
        async fn send_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
            let mut encoded = BytesMut::new();
            frame.encode(&mut encoded);
            if let Err(error) = self.send.write_all(&encoded).await {
                self.alive = false;
                return Err(TunnelError::Transport(error.to_string()));
            }
            Ok(())
        }

        async fn recv_frame(&mut self) -> Result<Frame, TunnelError> {
            match recv_quic_stream_frame(&mut self.recv, &mut self.read_buf).await {
                Ok(frame) => Ok(frame),
                Err(error) => {
                    self.alive = false;
                    Err(error)
                }
            }
        }

        async fn recv_next(&mut self) -> Result<Frame, TunnelError> {
            let conn = &self.connection;
            let recv = &mut self.recv;
            let read_buf = &mut self.read_buf;
            let result = tokio::select! {
                biased;
                dgram = recv_quic_datagram_frame(conn) => dgram,
                frame = recv_quic_stream_frame(recv, read_buf) => frame,
            };
            if result.is_err() {
                self.alive = false;
            }
            result
        }

        fn is_alive(&self) -> bool {
            self.alive && self.connection.close_reason().is_none()
        }

        async fn close(&mut self) -> Result<(), TunnelError> {
            self.alive = false;
            let _ = self.send.finish();
            self.connection.close(0u32.into(), b"Star transport closed");
            Ok(())
        }

        fn transport_name(&self) -> &'static str {
            "quic"
        }

        fn supports_unreliable_datagrams(&self) -> bool {
            self.connection.max_datagram_size().is_some()
        }

        fn max_datagram_frame_size(&self) -> Option<usize> {
            self.connection.max_datagram_size()
        }

        async fn send_datagram_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
            let mut encoded =
                BytesMut::with_capacity(star_proto::FRAME_HEADER_LEN + frame.payload.len());
            frame.encode(&mut encoded);
            let max_size = self.connection.max_datagram_size().unwrap_or(0);
            if max_size >= encoded.len() {
                match self.connection.send_datagram(encoded.freeze()) {
                    Ok(()) => return Ok(()),
                    Err(quinn::SendDatagramError::TooLarge) => {
                        // Fall back to ordered stream for oversized frames.
                    }
                    Err(quinn::SendDatagramError::Disabled)
                    | Err(quinn::SendDatagramError::UnsupportedByPeer) => {
                        // Peer does not advertise RFC 9221 datagrams.
                    }
                    Err(quinn::SendDatagramError::ConnectionLost(error)) => {
                        self.alive = false;
                        return Err(TunnelError::Transport(error.to_string()));
                    }
                }
            }
            self.send_frame(frame).await
        }
    }

    async fn recv_quic_stream_frame(
        recv: &mut RecvStream,
        read_buf: &mut BytesMut,
    ) -> Result<Frame, TunnelError> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if let Some(frame) = Frame::decode(read_buf).map_err(TunnelError::Protocol)? {
                return Ok(frame);
            }
            match recv.read(&mut chunk).await {
                Ok(Some(n)) => read_buf.extend_from_slice(&chunk[..n]),
                Ok(None) => return Err(TunnelError::ConnectionClosed),
                Err(error) => return Err(TunnelError::Transport(error.to_string())),
            }
        }
    }

    async fn recv_quic_datagram_frame(connection: &Connection) -> Result<Frame, TunnelError> {
        if connection.max_datagram_size().is_none() {
            return std::future::pending().await;
        }
        loop {
            match connection.read_datagram().await {
                Ok(data) => {
                    let mut buf = BytesMut::from(data.as_ref());
                    match Frame::decode(&mut buf) {
                        Ok(Some(frame)) => return Ok(frame),
                        Ok(None) | Err(_) => {
                            tracing::debug!("ignoring malformed QUIC datagram frame");
                        }
                    }
                }
                Err(error) => return Err(TunnelError::Transport(error.to_string())),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;
        use std::time::Duration;

        use quinn::crypto::rustls::QuicClientConfig;
        use quinn::rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
        use star_proto::ControlMessage;

        use super::*;
        use crate::Multiplexer;

        fn test_configs() -> (quinn::ServerConfig, quinn::ClientConfig) {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let cert = generated.cert.der().clone();
            let key = PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
            let mut server =
                quinn::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();
            let transport = Arc::new(star_quic_transport_config());
            server.transport_config(transport.clone());

            let mut roots = RootCertStore::empty();
            roots.add(cert).unwrap();
            let rustls = quinn::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut client =
                quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(rustls).unwrap()));
            client.transport_config(transport);
            (server, client)
        }

        #[tokio::test]
        async fn quic_carries_control_and_stream_frames() {
            let (server_config, client_config) = test_configs();
            let endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                let transport = QuicTransport::accept(connection).await.unwrap();
                let mux = Multiplexer::server(transport);
                assert!(matches!(
                    mux.recv_control().await.unwrap(),
                    ControlMessage::Heartbeat { .. }
                ));
                let mut logical = mux.accept_stream().await.unwrap();
                let mut buf = [0u8; 16];
                let len = logical.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"over quic");
                logical.write(b"reply").await.unwrap();
            });

            let transport = QuicTransport::connect_with_config(addr, "localhost", client_config)
                .await
                .unwrap();
            let mux = Multiplexer::client(transport);
            mux.send_control(ControlMessage::Heartbeat {
                metrics: None,
                client_ts_ms: None,
                link_stats: None,
            })
            .await
            .unwrap();
            let mut logical = mux.open_stream().await.unwrap();
            logical.write(b"over quic").await.unwrap();
            let mut buf = [0u8; 16];
            let len = tokio::time::timeout(Duration::from_secs(3), logical.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], b"reply");
            server.await.unwrap();
        }

        #[tokio::test]
        async fn quic_rejects_wrong_server_name() {
            let (server_config, client_config) = test_configs();
            let endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                if let Some(incoming) = endpoint.accept().await {
                    let _ = incoming.await;
                }
            });

            let result =
                QuicTransport::connect_with_config(addr, "not-localhost", client_config).await;
            assert!(result.is_err(), "TLS server-name mismatch must fail closed");
            server.await.unwrap();
        }

        #[test]
        fn quic_url_requires_an_explicit_port() {
            assert!(server_name("node.example.com").is_err());
            assert_eq!(
                server_name("node.example.com:4433").unwrap(),
                "node.example.com"
            );
            assert_eq!(server_name("[::1]:4433").unwrap(), "::1");
        }
    }
}

/// KCP transport secured with an inner TLS 1.3 session. KCP supplies reliable,
/// ordered delivery over UDP but has no native authentication or encryption;
/// the mandatory TLS layer protects Star credentials and verifies the server.
pub mod kcp {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::BytesMut;
    use kcp_tokio::{
        KcpStream,
        config::{KcpConfig, NodeDelayConfig},
    };
    use rustls_platform_verifier::ConfigVerifierExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

    use super::*;

    const STAR_KCP_ALPN: &[u8] = b"star-kcp/1";

    pub struct KcpTransport {
        stream: TlsStream<KcpStream>,
        read_buf: BytesMut,
        alive: bool,
    }

    impl KcpTransport {
        /// Connect to `kcp://host:port`. KCP is always wrapped in TLS 1.3 and
        /// validates the endpoint against the operating-system trust store.
        pub async fn connect_url(url: &str) -> Result<Self, TunnelError> {
            let authority = url.strip_prefix("kcp://").ok_or_else(|| {
                TunnelError::Transport("KCP endpoint must start with kcp://".to_string())
            })?;
            if authority.is_empty() || authority.contains('/') {
                return Err(TunnelError::Transport(
                    "KCP endpoint must be kcp://host:port without a path".to_string(),
                ));
            }
            let server_name = endpoint_server_name(authority)?;
            let remote = tokio::net::lookup_host(authority)
                .await?
                .next()
                .ok_or_else(|| TunnelError::Transport("KCP host resolved no addresses".into()))?;
            let mut tls =
                tokio_rustls::rustls::ClientConfig::with_platform_verifier().map_err(|error| {
                    TunnelError::Transport(format!("failed to load platform trust store: {error}"))
                })?;
            tls.alpn_protocols = vec![STAR_KCP_ALPN.to_vec()];
            Self::connect_with_config(remote, &server_name, Arc::new(tls)).await
        }

        /// Connect using an explicit verified TLS configuration, for private
        /// PKI deployments and deterministic tests.
        pub async fn connect_with_config(
            remote: SocketAddr,
            server_name: &str,
            tls: Arc<tokio_rustls::rustls::ClientConfig>,
        ) -> Result<Self, TunnelError> {
            let kcp = KcpStream::connect(remote, star_kcp_config())
                .await
                .map_err(|error| TunnelError::Transport(error.to_string()))?;
            let name = ServerName::try_from(server_name.to_string())
                .map_err(|error| TunnelError::Transport(error.to_string()))?;
            let stream = tokio::time::timeout(
                Duration::from_secs(10),
                TlsConnector::from(tls).connect(name, kcp),
            )
            .await
            .map_err(|_| TunnelError::Transport("KCP TLS handshake timed out".to_string()))?
            .map_err(|error| TunnelError::Transport(error.to_string()))?;
            Ok(Self {
                stream: stream.into(),
                read_buf: BytesMut::with_capacity(64 * 1024),
                alive: true,
            })
        }

        /// Complete a mandatory TLS handshake on a server-accepted KCP stream.
        pub async fn accept(
            stream: KcpStream,
            tls: Arc<tokio_rustls::rustls::ServerConfig>,
        ) -> Result<Self, TunnelError> {
            let stream = tokio::time::timeout(
                Duration::from_secs(10),
                TlsAcceptor::from(tls).accept(stream),
            )
            .await
            .map_err(|_| TunnelError::Transport("KCP TLS handshake timed out".to_string()))?
            .map_err(|error| TunnelError::Transport(error.to_string()))?;
            Ok(Self {
                stream: stream.into(),
                read_buf: BytesMut::with_capacity(64 * 1024),
                alive: true,
            })
        }
    }

    /// Shared KCP tuning for both peers. A conservative 1200-byte MTU avoids
    /// IP fragmentation on common IPv4/IPv6 paths. Keep fast ACK recovery and
    /// congestion control, with the normal RTO margin so small RTT variations
    /// do not repeatedly collapse the send window on a long-distance link.
    pub fn star_kcp_config() -> KcpConfig {
        star_kcp_config_with(1200, 128, 128)
    }

    pub fn star_kcp_config_with(mtu: u32, snd_wnd: u32, rcv_wnd: u32) -> KcpConfig {
        KcpConfig::new()
            .nodelay_config(NodeDelayConfig::custom(false, 8, 2, false))
            .window_size(snd_wnd.clamp(32, 512), rcv_wnd.clamp(32, 512))
            .mtu(mtu.clamp(576, 1400))
            .stream_mode(true)
            .connect_timeout(Duration::from_secs(8))
            .keep_alive(Some(Duration::from_secs(5)))
    }

    fn endpoint_server_name(authority: &str) -> Result<String, TunnelError> {
        if let Some(rest) = authority.strip_prefix('[') {
            let (host, port) = rest.rsplit_once("]:").ok_or_else(|| {
                TunnelError::Transport("invalid bracketed KCP endpoint".to_string())
            })?;
            if host.is_empty() || port.parse::<u16>().is_err() {
                return Err(TunnelError::Transport("invalid KCP endpoint".to_string()));
            }
            return Ok(host.to_string());
        }
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| TunnelError::Transport("KCP endpoint requires a port".to_string()))?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err(TunnelError::Transport("invalid KCP endpoint".to_string()));
        }
        Ok(host.to_string())
    }

    impl Transport for KcpTransport {
        async fn send_frame(&mut self, frame: Frame) -> Result<(), TunnelError> {
            let mut encoded = BytesMut::new();
            frame.encode(&mut encoded);
            if let Err(error) = self.stream.write_all(&encoded).await {
                self.alive = false;
                return Err(error.into());
            }
            self.stream.flush().await?;
            Ok(())
        }

        async fn recv_frame(&mut self) -> Result<Frame, TunnelError> {
            loop {
                if let Some(frame) =
                    Frame::decode(&mut self.read_buf).map_err(TunnelError::Protocol)?
                {
                    return Ok(frame);
                }
                match self.stream.read_buf(&mut self.read_buf).await {
                    Ok(0) => {
                        self.alive = false;
                        return Err(TunnelError::ConnectionClosed);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.alive = false;
                        return Err(error.into());
                    }
                }
            }
        }

        fn is_alive(&self) -> bool {
            self.alive
        }

        async fn close(&mut self) -> Result<(), TunnelError> {
            self.alive = false;
            self.stream.shutdown().await?;
            Ok(())
        }

        fn transport_name(&self) -> &'static str {
            "kcp"
        }
    }

    #[cfg(test)]
    mod tests {
        use tokio_rustls::rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};

        use super::*;
        use crate::Multiplexer;
        use star_proto::ControlMessage;

        fn test_tls_configs() -> (
            Arc<tokio_rustls::rustls::ServerConfig>,
            Arc<tokio_rustls::rustls::ClientConfig>,
        ) {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let cert = generated.cert.der().clone();
            let key = PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
            let mut server = tokio_rustls::rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key.into())
                .unwrap();
            server.alpn_protocols = vec![STAR_KCP_ALPN.to_vec()];

            let mut roots = RootCertStore::empty();
            roots.add(cert).unwrap();
            let mut client = tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            client.alpn_protocols = vec![STAR_KCP_ALPN.to_vec()];
            (Arc::new(server), Arc::new(client))
        }

        #[tokio::test]
        async fn tls_kcp_carries_control_and_stream_frames() {
            let (server_tls, client_tls) = test_tls_configs();
            let mut listener =
                kcp_tokio::KcpListener::bind("127.0.0.1:0".parse().unwrap(), star_kcp_config())
                    .await
                    .unwrap();
            let addr = *listener.local_addr();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let transport = KcpTransport::accept(stream, server_tls).await.unwrap();
                let mux = Multiplexer::server(transport);
                assert!(matches!(
                    mux.recv_control().await.unwrap(),
                    ControlMessage::Heartbeat { .. }
                ));
                let mut logical = mux.accept_stream().await.unwrap();
                let mut buf = [0u8; 16];
                let len = logical.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"over kcp tls");
                logical.write(b"reply").await.unwrap();
            });

            let transport = KcpTransport::connect_with_config(addr, "localhost", client_tls)
                .await
                .unwrap();
            let mux = Multiplexer::client(transport);
            mux.send_control(ControlMessage::Heartbeat {
                metrics: None,
                client_ts_ms: None,
                link_stats: None,
            })
            .await
            .unwrap();
            let mut logical = mux.open_stream().await.unwrap();
            logical.write(b"over kcp tls").await.unwrap();
            let mut buf = [0u8; 16];
            let len = tokio::time::timeout(Duration::from_secs(5), logical.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], b"reply");
            server.await.unwrap();
        }

        #[tokio::test]
        async fn tls_kcp_rejects_wrong_server_name() {
            let (server_tls, client_tls) = test_tls_configs();
            let mut listener =
                kcp_tokio::KcpListener::bind("127.0.0.1:0".parse().unwrap(), star_kcp_config())
                    .await
                    .unwrap();
            let addr = *listener.local_addr();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                assert!(KcpTransport::accept(stream, server_tls).await.is_err());
            });
            assert!(
                KcpTransport::connect_with_config(addr, "not-localhost", client_tls)
                    .await
                    .is_err()
            );
            server.await.unwrap();
        }

        #[test]
        fn kcp_url_requires_an_explicit_port() {
            assert!(endpoint_server_name("node.example.com").is_err());
            assert_eq!(
                endpoint_server_name("node.example.com:4433").unwrap(),
                "node.example.com"
            );
            assert_eq!(endpoint_server_name("[::1]:4433").unwrap(), "::1");
        }
    }
}
