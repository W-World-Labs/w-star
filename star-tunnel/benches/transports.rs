use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use futures_util::{SinkExt, StreamExt};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use star_proto::Frame;
use star_tunnel::transport::Transport;
use star_tunnel::transport::kcp::{KcpTransport, star_kcp_config};
use star_tunnel::transport::quic::QuicTransport;
use star_tunnel::transport::tcp::TcpTransport;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{WebSocketStream, accept_async, client_async, tungstenite::Message};

const PAYLOAD_SIZE: usize = 16 * 1024;

struct BenchWsTransport {
    stream: WebSocketStream<TcpStream>,
    alive: bool,
}

impl Transport for BenchWsTransport {
    async fn send_frame(&mut self, frame: Frame) -> Result<(), star_tunnel::TunnelError> {
        let mut encoded = BytesMut::new();
        frame.encode(&mut encoded);
        self.stream
            .send(Message::Binary(encoded.freeze()))
            .await
            .map_err(|error| star_tunnel::TunnelError::Transport(error.to_string()))
    }

    async fn recv_frame(&mut self) -> Result<Frame, star_tunnel::TunnelError> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Binary(data))) => {
                    let mut encoded = BytesMut::from(data.as_ref());
                    return Frame::decode(&mut encoded)
                        .map_err(star_tunnel::TunnelError::Protocol)?
                        .ok_or_else(|| {
                            star_tunnel::TunnelError::Transport(
                                "complete WebSocket frame failed to decode".into(),
                            )
                        });
                }
                Some(Ok(_)) => continue,
                Some(Err(error)) => {
                    self.alive = false;
                    return Err(star_tunnel::TunnelError::Transport(error.to_string()));
                }
                None => {
                    self.alive = false;
                    return Err(star_tunnel::TunnelError::ConnectionClosed);
                }
            }
        }
    }

    fn is_alive(&self) -> bool {
        self.alive
    }

    async fn close(&mut self) -> Result<(), star_tunnel::TunnelError> {
        self.alive = false;
        self.stream
            .close(None)
            .await
            .map_err(|error| star_tunnel::TunnelError::Transport(error.to_string()))
    }
}

async fn round_trip<C: Transport, S: Transport>(client: &mut C, server: &mut S, payload: &Bytes) {
    client
        .send_frame(Frame::new_data(1, payload.clone()).unwrap())
        .await
        .unwrap();
    let request = server.recv_frame().await.unwrap();
    server
        .send_frame(Frame::new_data(2, request.payload).unwrap())
        .await
        .unwrap();
    let response = client.recv_frame().await.unwrap();
    std::hint::black_box(response.payload.len());
}

async fn setup_tcp() -> (TcpTransport, TcpTransport) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let addr_string = addr.to_string();
    let (client, accepted) = tokio::join!(TcpTransport::connect(&addr_string), async {
        let (stream, _) = listener.accept().await.unwrap();
        TcpTransport::from_stream(stream)
    });
    (client.unwrap(), accepted)
}

async fn setup_websocket() -> (BenchWsTransport, BenchWsTransport) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(
        async {
            let stream = TcpStream::connect(addr).await.unwrap();
            client_async("ws://localhost/bench", stream)
                .await
                .unwrap()
                .0
        },
        async {
            let (stream, _) = listener.accept().await.unwrap();
            accept_async(stream).await.unwrap()
        }
    );
    (
        BenchWsTransport {
            stream: client,
            alive: true,
        },
        BenchWsTransport {
            stream: server,
            alive: true,
        },
    )
}

fn test_quic_configs() -> (quinn::ServerConfig, quinn::ClientConfig) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = generated.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der());
    let server = quinn::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let rustls = quinn::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(rustls).unwrap()));
    (server, client)
}

async fn setup_quic() -> (QuicTransport, QuicTransport, quinn::Endpoint) {
    let (server_config, client_config) = test_quic_configs();
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let server_endpoint = endpoint.clone();
    let server_task = tokio::spawn(async move {
        let connection = server_endpoint.accept().await.unwrap().await.unwrap();
        QuicTransport::accept(connection).await.unwrap()
    });
    let mut client = QuicTransport::connect_with_config(addr, "localhost", client_config)
        .await
        .unwrap();
    // QUIC does not expose a newly opened bidirectional stream to the peer
    // until the first bytes are written. Prime and consume one frame outside
    // the timed benchmark so setup cannot deadlock on accept_bi().
    client.send_frame(Frame::heartbeat()).await.unwrap();
    let mut server = server_task.await.unwrap();
    server.recv_frame().await.unwrap();
    (client, server, endpoint)
}

fn test_kcp_tls_configs() -> (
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
    server.alpn_protocols = vec![b"star-kcp/1".to_vec()];
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"star-kcp/1".to_vec()];
    (Arc::new(server), Arc::new(client))
}

async fn setup_kcp() -> (KcpTransport, KcpTransport, kcp_tokio::KcpListener) {
    let (server_tls, client_tls) = test_kcp_tls_configs();
    let mut listener =
        kcp_tokio::KcpListener::bind("127.0.0.1:0".parse().unwrap(), star_kcp_config())
            .await
            .unwrap();
    let addr = *listener.local_addr();
    let (client, server) = tokio::join!(
        KcpTransport::connect_with_config(addr, "localhost", client_tls),
        async {
            let (stream, _) = listener.accept().await.unwrap();
            KcpTransport::accept(stream, server_tls).await
        }
    );
    (client.unwrap(), server.unwrap(), listener)
}

fn transport_roundtrips(c: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let payload = Bytes::from(vec![0x5a; PAYLOAD_SIZE]);
    let mut group = c.benchmark_group("transport_roundtrip_16k");
    group.throughput(Throughput::Bytes((PAYLOAD_SIZE * 2) as u64));
    group.sample_size(20);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    let tcp = Arc::new(tokio::sync::Mutex::new(runtime.block_on(setup_tcp())));
    group.bench_function("tcp", |b| {
        b.to_async(&runtime).iter(|| {
            let tcp = tcp.clone();
            let payload = payload.clone();
            async move {
                let mut pair = tcp.lock().await;
                let (client, server) = &mut *pair;
                round_trip(client, server, &payload).await;
            }
        });
    });

    let websocket = Arc::new(tokio::sync::Mutex::new(runtime.block_on(setup_websocket())));
    group.bench_function("websocket", |b| {
        b.to_async(&runtime).iter(|| {
            let websocket = websocket.clone();
            let payload = payload.clone();
            async move {
                let mut pair = websocket.lock().await;
                let (client, server) = &mut *pair;
                round_trip(client, server, &payload).await;
            }
        });
    });

    let (quic_client, quic_server, _quic_endpoint) = runtime.block_on(setup_quic());
    let quic = Arc::new(tokio::sync::Mutex::new((quic_client, quic_server)));
    group.bench_function("quic", |b| {
        b.to_async(&runtime).iter(|| {
            let quic = quic.clone();
            let payload = payload.clone();
            async move {
                let mut pair = quic.lock().await;
                let (client, server) = &mut *pair;
                round_trip(client, server, &payload).await;
            }
        });
    });

    let (kcp_client, kcp_server, _kcp_listener) = runtime.block_on(setup_kcp());
    let kcp = Arc::new(tokio::sync::Mutex::new((kcp_client, kcp_server)));
    group.bench_function("kcp_tls", |b| {
        b.to_async(&runtime).iter(|| {
            let kcp = kcp.clone();
            let payload = payload.clone();
            async move {
                let mut pair = kcp.lock().await;
                let (client, server) = &mut *pair;
                round_trip(client, server, &payload).await;
            }
        });
    });
    group.finish();
}

criterion_group!(benches, transport_roundtrips);
criterion_main!(benches);
