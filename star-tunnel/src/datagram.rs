use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::net::UdpSocket;

use crate::{MuxStream, MuxStreamReader, MuxStreamWriter, TunnelError};

/// Largest UDP payload accepted by IPv4. IPv6 has a smaller guaranteed
/// minimum, but operating systems reject oversized datagrams for the selected
/// route before they reach this layer.
pub const MAX_UDP_DATAGRAM_LEN: usize = 65_507;
const DATAGRAM_HEADER_LEN: usize = 2;

/// Write one UDP datagram to a multiplexed byte stream while preserving its
/// message boundary.
pub async fn write_datagram(writer: &MuxStreamWriter, payload: &[u8]) -> Result<(), TunnelError> {
    if payload.len() > MAX_UDP_DATAGRAM_LEN {
        return Err(TunnelError::Protocol(
            star_proto::ProtoError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_UDP_DATAGRAM_LEN,
            },
        ));
    }

    let mut encoded = BytesMut::with_capacity(DATAGRAM_HEADER_LEN + payload.len());
    encoded.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    encoded.extend_from_slice(payload);
    writer.write(&encoded).await
}

/// Read one length-prefixed UDP datagram from a multiplexed byte stream.
/// `None` means the logical stream was closed cleanly before another datagram
/// began.
pub async fn read_datagram(reader: &mut MuxStreamReader) -> Result<Option<Bytes>, TunnelError> {
    let mut header = [0u8; DATAGRAM_HEADER_LEN];
    if !read_exact(reader, &mut header, true).await? {
        return Ok(None);
    }

    let len = u16::from_be_bytes(header) as usize;
    if len > MAX_UDP_DATAGRAM_LEN {
        return Err(TunnelError::Protocol(
            star_proto::ProtoError::PayloadTooLarge {
                size: len,
                max: MAX_UDP_DATAGRAM_LEN,
            },
        ));
    }

    let mut payload = vec![0u8; len];
    read_exact(reader, &mut payload, false).await?;
    Ok(Some(Bytes::from(payload)))
}

async fn read_exact(
    reader: &mut MuxStreamReader,
    mut buf: &mut [u8],
    allow_clean_eof: bool,
) -> Result<bool, TunnelError> {
    let mut read_any = false;
    while !buf.is_empty() {
        let n = reader.read(buf).await?;
        if n == 0 {
            if allow_clean_eof && !read_any {
                return Ok(false);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "UDP datagram frame ended before its declared length",
            )
            .into());
        }
        read_any = true;
        buf = &mut buf[n..];
    }
    Ok(true)
}

/// Bridge one public UDP peer's logical stream to a local UDP service.
///
/// The caller gives every public peer its own stream, so this function also
/// creates a distinct connected local socket. Replies from a local UDP service
/// therefore return to the correct public peer even when many peers use the
/// same tunnel concurrently.
pub async fn bridge_udp_stream_to_local(
    stream: MuxStream,
    local_addr: SocketAddr,
) -> Result<(), TunnelError> {
    let bind_addr: SocketAddr = if local_addr.is_ipv6() {
        "[::1]:0".parse().expect("valid IPv6 loopback address")
    } else {
        "127.0.0.1:0".parse().expect("valid IPv4 loopback address")
    };
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    socket.connect(local_addr).await?;

    let (mut reader, writer) = stream.split();
    let inbound_socket = socket.clone();
    let outbound_socket = socket;

    tokio::select! {
        result = async move {
            while let Some(payload) = read_datagram(&mut reader).await? {
                inbound_socket.send(&payload).await?;
            }
            Ok::<(), TunnelError>(())
        } => result,
        result = async move {
            let mut buf = vec![0u8; MAX_UDP_DATAGRAM_LEN];
            loop {
                let n = outbound_socket.recv(&mut buf).await?;
                write_datagram(&writer, &buf[..n]).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), TunnelError>(())
        } => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Multiplexer;
    use crate::transport::memory;

    #[tokio::test]
    async fn datagram_codec_preserves_boundaries_and_empty_payloads() {
        let (client_transport, server_transport) = memory::pair(16);
        let client = Multiplexer::client(client_transport);
        let server = Multiplexer::server(server_transport);

        let stream = client.open_stream().await.unwrap();
        let (_, writer) = stream.split();
        write_datagram(&writer, b"first").await.unwrap();
        write_datagram(&writer, b"").await.unwrap();
        write_datagram(&writer, b"third").await.unwrap();

        let remote = server.accept_stream().await.unwrap();
        let (mut reader, _) = remote.split();
        assert_eq!(read_datagram(&mut reader).await.unwrap().unwrap(), "first");
        assert_eq!(read_datagram(&mut reader).await.unwrap().unwrap(), "");
        assert_eq!(read_datagram(&mut reader).await.unwrap().unwrap(), "third");
    }

    #[tokio::test]
    async fn rejects_payload_larger_than_a_udp_datagram() {
        let (client_transport, _server_transport) = memory::pair(4);
        let client = Multiplexer::client(client_transport);
        let stream = client.open_stream().await.unwrap();
        let (_, writer) = stream.split();

        let error = write_datagram(&writer, &vec![0; MAX_UDP_DATAGRAM_LEN + 1])
            .await
            .unwrap_err();
        assert!(matches!(error, TunnelError::Protocol(_)));
    }
}
