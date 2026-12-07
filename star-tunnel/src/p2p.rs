//! P2P NAT traversal primitives:
//! 1. Lightweight STUN-style UDP public address reflection (`run_reflector` / `discover_reflexive_addr`)
//! 2. Simultaneous bidirectional UDP hole punching (`punch_udp_hole`)
//! 3. `HybridDatagramPath`: millisecond hot-switching between direct P2P UDP and Star Relay fallback.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use star_proto::{CandidateKind, PeerCandidate};
use tokio::net::UdpSocket;

use crate::datagram::send_udp_payload;
use crate::{FecDecoder, FecEncoder, LinkMetrics, MuxStreamWriter, Pacer, TunnelError};

const STUN_MAGIC: &[u8; 8] = b"STARSTUN";
const STUN_REQ: u8 = 0x01;
const STUN_RESP: u8 = 0x02;
const STUN_NONCE_LEN: usize = 15;
const STUN_REQ_LEN: usize = 8 + 1 + STUN_NONCE_LEN;

const PUNCH_MAGIC: &[u8; 8] = b"STARPNCH";
const PUNCH_SYN: u8 = 0x01;
const PUNCH_ACK: u8 = 0x02;
const PUNCH_TOKEN_LEN: usize = 16;
const PUNCH_PKT_LEN: usize = 8 + 1 + PUNCH_TOKEN_LEN;

const DATA_MAGIC: &[u8; 8] = b"STARDATA";
const DATA_HEADER_LEN: usize = 8 + PUNCH_TOKEN_LEN;

const MODE_RELAY: u8 = 0;
const MODE_DIRECT: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePath {
    Relay,
    Direct,
}

/// Stateless UDP address reflector (STUN-like) intended to run on `star-agent`.
/// Echoes the requester's observed public `SocketAddr` back in a single UDP RTT.
pub async fn run_reflector(socket: Arc<UdpSocket>) -> Result<(), std::io::Error> {
    let mut buf = [0u8; 128];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        if len == STUN_REQ_LEN && &buf[..8] == STUN_MAGIC && buf[8] == STUN_REQ {
            let mut resp = BytesMut::with_capacity(STUN_REQ_LEN + 19);
            resp.put_slice(STUN_MAGIC);
            resp.put_u8(STUN_RESP);
            resp.put_slice(&buf[9..STUN_REQ_LEN]);
            match peer.ip() {
                IpAddr::V4(v4) => {
                    resp.put_u8(4);
                    resp.put_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    resp.put_u8(6);
                    resp.put_slice(&v6.octets());
                }
            }
            resp.put_u16(peer.port());
            let _ = socket.send_to(&resp, peer).await;
        }
    }
}

/// Discover this UDP socket's reflexive (NAT-mapped) public address via a Star reflector.
/// Reuses the exact `local_socket` that will perform hole punching so the NAT mapping matches.
pub async fn discover_reflexive_addr(
    local_socket: &UdpSocket,
    reflector: SocketAddr,
    nonce: [u8; STUN_NONCE_LEN],
    timeout: Duration,
) -> Result<SocketAddr, TunnelError> {
    let mut req = [0u8; STUN_REQ_LEN];
    req[..8].copy_from_slice(STUN_MAGIC);
    req[8] = STUN_REQ;
    req[9..].copy_from_slice(&nonce);

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 128];

    loop {
        local_socket.send_to(&req, reflector).await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TunnelError::Transport("P2P operation timed out".into()));
        }
        let step = remaining.min(Duration::from_millis(200));
        match tokio::time::timeout(step, local_socket.recv_from(&mut buf)).await {
            Ok(Ok((len, peer))) => {
                if peer == reflector
                    && let Some(addr) = parse_stun_response(&buf[..len], &nonce)
                {
                    return Ok(addr);
                }
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(TunnelError::Transport("P2P operation timed out".into()));
                }
            }
        }
    }
}

fn parse_stun_response(buf: &[u8], expected_nonce: &[u8; STUN_NONCE_LEN]) -> Option<SocketAddr> {
    if buf.len() < STUN_REQ_LEN + 1
        || &buf[..8] != STUN_MAGIC
        || buf[8] != STUN_RESP
        || &buf[9..STUN_REQ_LEN] != expected_nonce
    {
        return None;
    }
    let family = buf[STUN_REQ_LEN];
    let rest = &buf[STUN_REQ_LEN + 1..];
    match family {
        4 if rest.len() == 6 => {
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        6 if rest.len() == 18 => {
            let octets: [u8; 16] = rest[..16].try_into().ok()?;
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Gather usable addresses for this socket, preserving its NAT mapping and port.
pub async fn gather_candidates(
    socket: &UdpSocket,
    reflectors: &[SocketAddr],
) -> Vec<PeerCandidate> {
    let mut candidates = Vec::new();
    let Ok(local) = socket.local_addr() else {
        return candidates;
    };
    let mut addresses = Vec::new();
    if local.ip().is_unspecified() {
        if let Ok(interfaces) = if_addrs::get_if_addrs() {
            for interface in interfaces {
                let ip = interface.ip();
                if interface.is_oper_up()
                    && !interface.is_loopback()
                    && ip.is_ipv4() == local.is_ipv4()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
                {
                    let addr = SocketAddr::new(ip, local.port());
                    if !addresses.contains(&addr) {
                        addresses.push(addr);
                    }
                }
            }
        }
    } else {
        addresses.push(local);
    }
    // Leave a slot for the public reflected address within the 16-candidate limit.
    candidates.extend(addresses.into_iter().take(15).map(|addr| PeerCandidate {
        addr: addr.to_string(),
        kind: CandidateKind::Host,
        priority: 100,
    }));
    crate::install_rustls_crypto_provider();
    let Some(provider) = tokio_rustls::rustls::crypto::CryptoProvider::get_default() else {
        return candidates;
    };
    for &reflector in reflectors
        .iter()
        .filter(|addr| addr.is_ipv4() == local.is_ipv4())
        .take(2)
    {
        let mut nonce = [0u8; STUN_NONCE_LEN];
        if provider.secure_random.fill(&mut nonce).is_err() {
            continue;
        }
        if let Ok(addr) =
            discover_reflexive_addr(socket, reflector, nonce, Duration::from_secs(2)).await
        {
            candidates.push(PeerCandidate {
                addr: addr.to_string(),
                kind: CandidateKind::Srflx,
                priority: 200,
            });
            break;
        }
    }
    candidates
}

/// Perform simultaneous bidirectional UDP hole punching against peer candidates.
/// Returns the reachable peer `SocketAddr` after a token-matched SYN/ACK exchange.
pub async fn punch_udp_hole(
    local_socket: &UdpSocket,
    candidates: &[SocketAddr],
    session_token: [u8; PUNCH_TOKEN_LEN],
    timeout: Duration,
) -> Result<SocketAddr, TunnelError> {
    if candidates.is_empty() {
        return Err(TunnelError::Transport("no P2P peer candidates".into()));
    }

    let syn = build_punch_packet(PUNCH_SYN, &session_token);
    let ack = build_punch_packet(PUNCH_ACK, &session_token);

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 128];

    loop {
        for &cand in candidates {
            let _ = local_socket.send_to(&syn, cand).await;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TunnelError::Transport("P2P operation timed out".into()));
        }
        let step = remaining.min(Duration::from_millis(40));
        match tokio::time::timeout(step, local_socket.recv_from(&mut buf)).await {
            Ok(Ok((len, peer))) => {
                match punch_packet_kind(&buf[..len], &session_token) {
                    Some(PUNCH_SYN) => {
                        let _ = local_socket.send_to(&ack, peer).await;
                    }
                    Some(PUNCH_ACK) => {
                        // Reply once more so the peer exits its punch loop promptly too.
                        let _ = local_socket.send_to(&ack, peer).await;
                        return Ok(peer);
                    }
                    _ => {}
                }
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(TunnelError::Transport("P2P operation timed out".into()));
                }
            }
        }
    }
}

fn build_punch_packet(kind: u8, token: &[u8; PUNCH_TOKEN_LEN]) -> [u8; PUNCH_PKT_LEN] {
    let mut pkt = [0u8; PUNCH_PKT_LEN];
    pkt[..8].copy_from_slice(PUNCH_MAGIC);
    pkt[8] = kind;
    pkt[9..].copy_from_slice(token);
    pkt
}

fn punch_packet_kind(raw: &[u8], token: &[u8; PUNCH_TOKEN_LEN]) -> Option<u8> {
    if raw.len() == PUNCH_PKT_LEN && &raw[..8] == PUNCH_MAGIC && &raw[9..] == token {
        Some(raw[8])
    } else {
        None
    }
}

/// Encode a direct P2P data packet bound to `session_token`.
pub fn encode_direct_datagram(token: &[u8; PUNCH_TOKEN_LEN], payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(DATA_HEADER_LEN + payload.len());
    buf.put_slice(DATA_MAGIC);
    buf.put_slice(token);
    buf.put_slice(payload);
    buf.freeze()
}

/// Decode a direct P2P data packet, verifying its 16-byte `session_token`.
pub fn decode_direct_datagram(raw: &[u8], expected_token: &[u8; PUNCH_TOKEN_LEN]) -> Option<Bytes> {
    if raw.len() < DATA_HEADER_LEN
        || &raw[..8] != DATA_MAGIC
        || &raw[8..DATA_HEADER_LEN] != expected_token
    {
        return None;
    }
    Some(Bytes::copy_from_slice(&raw[DATA_HEADER_LEN..]))
}

/// Bridge a connected local UDP service or a local listener to a punched peer.
/// Both directions stop together on error, cancellation, or 60 seconds of inactivity.
/// A listener accepts one local client for the lifetime of this bridge.
pub async fn bridge_direct_udp(
    local: Arc<UdpSocket>,
    p2p: Arc<UdpSocket>,
    peer: SocketAddr,
    token: [u8; PUNCH_TOKEN_LEN],
    bitrate_bps: u64,
    fec_enabled: bool,
) -> Result<(), TunnelError> {
    let connected_peer = local.peer_addr().ok();
    let caller = std::sync::Mutex::new(connected_peer);
    let activity = tokio::sync::Notify::new();
    let outbound = async {
        let mut buf = vec![0u8; 65_535];
        let mut fec = FecEncoder::new(if fec_enabled { Some(5) } else { None });
        let mut pacer = Pacer::new(bitrate_bps);
        loop {
            let (n, source) = local.recv_from(&mut buf).await?;
            {
                let mut caller = caller.lock().unwrap();
                match *caller {
                    Some(expected) if expected != source => continue,
                    None => *caller = Some(source),
                    _ => {}
                }
            }
            activity.notify_one();
            for packet in fec.encode(&buf[..n])? {
                let wire = encode_direct_datagram(&token, &packet);
                pacer.pace(wire.len()).await;
                p2p.send_to(&wire, peer).await?;
            }
        }
    };
    let inbound = async {
        let mut buf = vec![0u8; 65_535];
        let mut fec = FecDecoder::new();
        loop {
            let (n, source) = p2p.recv_from(&mut buf).await?;
            if source != peer {
                continue;
            }
            if punch_packet_kind(&buf[..n], &token) == Some(PUNCH_SYN) {
                // The peer may still be punching after its final ACK was lost.
                // Acknowledge SYNs only; reflecting ACKs would create an echo loop.
                p2p.send_to(&build_punch_packet(PUNCH_ACK, &token), peer)
                    .await?;
                continue;
            }
            let Some(payload) = decode_direct_datagram(&buf[..n], &token) else {
                continue;
            };
            if let Ok(frames) = fec.decode(&payload) {
                activity.notify_one();
                let target = *caller.lock().unwrap();
                if let Some(target) = target {
                    for frame in frames {
                        if connected_peer.is_some() {
                            local.send(&frame).await?;
                        } else {
                            local.send_to(&frame, target).await?;
                        }
                    }
                }
            }
        }
    };
    let idle = async {
        while tokio::time::timeout(Duration::from_secs(60), activity.notified())
            .await
            .is_ok()
        {}
    };
    tokio::select! {
        result = outbound => result,
        result = inbound => result,
        () = idle => Err(TunnelError::Transport("P2P UDP bridge idle timeout".into())),
    }
}

struct DirectChannel {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    token: [u8; PUNCH_TOKEN_LEN],
}

/// Hybrid P2P + Star Relay datagram sender with zero-teardown millisecond failover.
///
/// Prefers direct P2P UDP when established and healthy; immediately hot-switches
/// to the warm Star Relay `MuxStreamWriter` if the direct link blackholes,
/// degrades beyond the loss threshold, or hits a socket error.
pub struct HybridDatagramPath {
    relay_writer: MuxStreamWriter,
    direct: std::sync::RwLock<Option<DirectChannel>>,
    active_mode: AtomicU8,
    direct_metrics: Arc<LinkMetrics>,
    max_direct_misses: u32,
    max_direct_loss_ppm: u32,
}

impl HybridDatagramPath {
    pub fn relay_only(relay_writer: MuxStreamWriter) -> Self {
        Self {
            relay_writer,
            direct: std::sync::RwLock::new(None),
            active_mode: AtomicU8::new(MODE_RELAY),
            direct_metrics: Arc::new(LinkMetrics::new("p2p-udp")),
            max_direct_misses: 3,
            max_direct_loss_ppm: 80_000, // 8%
        }
    }

    /// Promote a verified P2P UDP path to active immediately.
    pub fn promote_direct(
        &self,
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        token: [u8; PUNCH_TOKEN_LEN],
    ) {
        if let Ok(mut guard) = self.direct.write() {
            *guard = Some(DirectChannel {
                socket,
                peer,
                token,
            });
            self.active_mode.store(MODE_DIRECT, Ordering::Release);
        }
    }

    /// Immediately hot-switch traffic back to Star Relay without tearing down the session.
    pub fn fallback_to_relay(&self) {
        self.active_mode.store(MODE_RELAY, Ordering::Release);
    }

    pub fn active_path(&self) -> ActivePath {
        if self.active_mode.load(Ordering::Acquire) == MODE_DIRECT {
            ActivePath::Direct
        } else {
            ActivePath::Relay
        }
    }

    pub fn direct_metrics(&self) -> Arc<LinkMetrics> {
        self.direct_metrics.clone()
    }

    /// Evaluate direct path health and hot-switch to Relay if degraded/blackholed.
    pub fn evaluate_direct_health(&self) -> ActivePath {
        if self.active_path() == ActivePath::Direct {
            let snap = self.direct_metrics.snapshot();
            if self.direct_metrics.is_blackholed(self.max_direct_misses)
                || (snap.sample_count >= 5 && snap.loss_ppm >= self.max_direct_loss_ppm)
            {
                tracing::warn!(
                    misses = snap.consecutive_misses,
                    loss_ppm = snap.loss_ppm,
                    "P2P direct link degraded; hot-switching to Star Relay"
                );
                self.fallback_to_relay();
            }
        }
        self.active_path()
    }

    /// Send an application datagram over the currently optimal path (P2P Direct or Relay).
    pub async fn send(&self, payload: Bytes) -> Result<ActivePath, TunnelError> {
        if self.evaluate_direct_health() == ActivePath::Direct {
            let direct_target = self
                .direct
                .read()
                .ok()
                .and_then(|g| g.as_ref().map(|d| (d.socket.clone(), d.peer, d.token)));
            if let Some((socket, peer, token)) = direct_target {
                let encoded = encode_direct_datagram(&token, &payload);
                match socket.send_to(&encoded, peer).await {
                    Ok(_) => return Ok(ActivePath::Direct),
                    Err(error) => {
                        tracing::warn!(%error, %peer, "P2P direct send failed; failing over to Relay");
                        self.fallback_to_relay();
                    }
                }
            } else {
                self.fallback_to_relay();
            }
        }

        send_udp_payload(&self.relay_writer, payload).await?;
        Ok(ActivePath::Relay)
    }
}
