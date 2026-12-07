//! Client-side P2P NAT traversal accelerator (`star p2p host|join`) and multi-region
//! active latency/jitter/P99 prober (`star probe`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use star_proto::{CandidateKind, PeerCandidate};
use star_tunnel::p2p::{
    decode_direct_datagram, discover_reflexive_addr, encode_direct_datagram, punch_udp_hole,
};
use star_tunnel::{FecDecoder, FecEncoder, LinkMetrics, Pacer};
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct P2pBridgeOptions {
    pub bitrate_mbps: u64,
    pub fec_enabled: bool,
    pub stun_override: Option<String>,
}

/// Probe all online agents listed by `{control_url}/v1/regions` and print a ranked
/// RTT / P99 / Jitter / capability diagnostic table.
pub async fn run_probe(control_url: &str, samples: usize) -> anyhow::Result<()> {
    let samples = samples.clamp(1, 20);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let url = format!("{}/v1/regions", control_url.trim_end_matches('/'));
    let body: serde_json::Value = http.get(&url).send().await?.json().await?;
    let regions = body
        .get("regions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow::anyhow!("invalid /v1/regions response"))?;

    if regions.is_empty() {
        eprintln!("No online Star agents reported by {control_url}.");
        return Ok(());
    }

    let mut tasks = Vec::with_capacity(regions.len());
    for r in regions {
        let agent_id = r
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let region = r
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        let isp = r
            .get("isp")
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        let ws_url = r
            .get("ws_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let tunnels = r
            .get("active_tunnels")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let mut caps = Vec::new();
        if r.get("quic_url").and_then(|v| v.as_str()).is_some() {
            caps.push("QUIC");
        }
        if r.get("kcp_url").and_then(|v| v.as_str()).is_some() {
            caps.push("KCP");
        }
        if r.get("stun_url").and_then(|v| v.as_str()).is_some() {
            caps.push("STUN");
        }
        caps.push("WSS");
        let caps_str = caps.join("/");

        let probe_url = format!(
            "{}/v1/probe",
            crate::ws_to_http(&ws_url).trim_end_matches('/')
        );
        let client = http.clone();
        tasks.push(tokio::spawn(async move {
            let metrics = LinkMetrics::with_window("probe", samples);
            for _ in 0..samples {
                metrics.record_probe_sent();
                let t0 = Instant::now();
                match client.get(&probe_url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        metrics.record_rtt(t0.elapsed());
                    }
                    _ => {
                        metrics.record_probe_miss();
                    }
                }
            }
            let snap = metrics.snapshot();
            (agent_id, region, isp, caps_str, tunnels, snap)
        }));
    }

    let mut rows = Vec::new();
    for t in tasks {
        if let Ok(row) = t.await {
            rows.push(row);
        }
    }
    rows.sort_by(|a, b| a.5.health_score().total_cmp(&b.5.health_score()));

    println!(
        "{:<18} {:<10} {:<6} {:<18} {:>7} {:>8} {:>8} {:>8} {:>7} {:>7}",
        "AGENT",
        "REGION",
        "ISP",
        "CAPABILITIES",
        "TUNNELS",
        "MIN",
        "P99",
        "JITTER",
        "LOSS",
        "SCORE"
    );
    for (agent_id, region, isp, caps, tunnels, snap) in rows {
        let fmt_ms = |v: Option<f32>| match v {
            Some(ms) => format!("{ms:.1}ms"),
            None => "-".to_string(),
        };
        println!(
            "{:<18} {:<10} {:<6} {:<18} {:>7} {:>8} {:>8} {:>8} {:>6.1}% {:>7.1}",
            agent_id,
            region,
            isp,
            caps,
            tunnels,
            fmt_ms(snap.rtt_min_ms),
            fmt_ms(snap.rtt_p99_ms),
            fmt_ms(snap.jitter_ms),
            snap.loss_ppm as f32 / 10_000.0,
            snap.health_score(),
        );
    }
    Ok(())
}

/// Host side of a P2P-accelerated UDP tunnel (e.g. Sunshine / Moonlight / game stream).
pub async fn run_p2p_host(
    local_udp_port: u16,
    control_url: &str,
    w_id_token: &str,
    region: Option<&str>,
    opts: P2pBridgeOptions,
) -> anyhow::Result<()> {
    let p2p_socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let stun_addrs = resolve_stun_addrs(control_url, opts.stun_override.as_deref()).await;
    let candidates = gather_candidates(&p2p_socket, &stun_addrs).await;

    let http = reqwest::Client::new();
    let create_url = format!("{}/v1/p2p/sessions", control_url.trim_end_matches('/'));
    let resp = http
        .post(&create_url)
        .bearer_auth(w_id_token)
        .json(&serde_json::json!({
            "candidates": candidates,
            "region": region,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "control plane rejected P2P session ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let created: serde_json::Value = resp.json().await?;
    let session_id = created["session_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing session_id"))?
        .to_string();
    let session_token = created["session_token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing session_token"))?
        .to_string();
    let token_bytes = parse_session_token_16(&session_token)?;

    eprintln!();
    eprintln!("Star P2P Host ready (local 127.0.0.1:{local_udp_port})");
    eprintln!("  Session ID    : {session_id}");
    eprintln!("  Candidates    : {}", candidates.len());
    eprintln!();
    eprintln!("Run on the remote peer:");
    eprintln!(
        "  star p2p join {session_id} --session-token {session_token} --control {control_url}"
    );
    eprintln!();

    // Poll until peer answers (up to 60s).
    let poll_url = format!(
        "{}/v1/p2p/sessions/{session_id}",
        control_url.trim_end_matches('/')
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let peer_candidates = loop {
        if Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for peer to join P2P session");
        }
        let poll = http
            .get(&poll_url)
            .header("x-p2p-token", &session_token)
            .send()
            .await?;
        if poll.status().is_success() {
            let body: serde_json::Value = poll.json().await?;
            if body["answered"].as_bool() == Some(true) {
                let cands: Vec<PeerCandidate> =
                    serde_json::from_value(body["responder_candidates"].clone())
                        .unwrap_or_default();
                break parse_candidate_addrs(&cands);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };

    eprintln!(
        "Peer joined ({} candidate(s)). Starting simultaneous UDP hole punch...",
        peer_candidates.len()
    );
    let peer_addr = match punch_udp_hole(
        &p2p_socket,
        &peer_candidates,
        token_bytes,
        Duration::from_secs(8),
    )
    .await
    {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("Direct P2P hole punch failed ({error}).");
            if let Some(relay_ws) = created["relay"]["ws_url"].as_str() {
                eprintln!(
                    "Symmetric NAT fallback: run `star udp {local_udp_port} --transport auto --server {relay_ws}`"
                );
            }
            return Err(error.into());
        }
    };

    eprintln!("Direct P2P path established with {peer_addr} (0 relay hops)!");
    let local_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let target: SocketAddr = format!("127.0.0.1:{local_udp_port}").parse()?;
    local_socket.connect(target).await?;
    bridge_direct_udp_connected(local_socket, p2p_socket, peer_addr, token_bytes, opts).await
}

/// Client/joiner side of a P2P-accelerated UDP tunnel.
pub async fn run_p2p_join(
    session_id: &str,
    session_token: &str,
    listen_port: u16,
    control_url: &str,
    opts: P2pBridgeOptions,
) -> anyhow::Result<()> {
    let token_bytes = parse_session_token_16(session_token)?;
    let p2p_socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let stun_addrs = resolve_stun_addrs(control_url, opts.stun_override.as_deref()).await;
    let candidates = gather_candidates(&p2p_socket, &stun_addrs).await;

    let http = reqwest::Client::new();
    let answer_url = format!(
        "{}/v1/p2p/sessions/{session_id}/answer",
        control_url.trim_end_matches('/')
    );
    let resp = http
        .post(&answer_url)
        .json(&serde_json::json!({
            "session_token": session_token,
            "candidates": candidates,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "control plane rejected P2P answer ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let answered: serde_json::Value = resp.json().await?;
    let host_cands: Vec<PeerCandidate> =
        serde_json::from_value(answered["initiator_candidates"].clone()).unwrap_or_default();
    let host_addrs = parse_candidate_addrs(&host_cands);

    eprintln!(
        "Starting simultaneous UDP hole punch against {} host candidate(s)...",
        host_addrs.len()
    );
    let peer_addr = punch_udp_hole(
        &p2p_socket,
        &host_addrs,
        token_bytes,
        Duration::from_secs(8),
    )
    .await?;

    let local_listen = Arc::new(UdpSocket::bind(format!("127.0.0.1:{listen_port}")).await?);
    eprintln!(
        "Direct P2P path established with {peer_addr}! Point your client to 127.0.0.1:{listen_port}"
    );
    bridge_direct_udp_listener(local_listen, p2p_socket, peer_addr, token_bytes, opts).await
}

async fn bridge_direct_udp_connected(
    local: Arc<UdpSocket>,
    p2p: Arc<UdpSocket>,
    peer: SocketAddr,
    token: [u8; 16],
    opts: P2pBridgeOptions,
) -> anyhow::Result<()> {
    let local_tx = local.clone();
    let p2p_rx = p2p.clone();
    let fec_on = opts.fec_enabled;
    let target_bps = opts.bitrate_mbps.saturating_mul(1_000_000);

    let outbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut fec = FecEncoder::new(if fec_on { Some(5) } else { None });
        let mut pacer = Pacer::new(target_bps);
        loop {
            let Ok(n) = local.recv(&mut buf).await else {
                break;
            };
            let pkts = match fec.encode(&buf[..n]) {
                Ok(p) => p,
                Err(_) => continue,
            };
            for pkt in pkts {
                pacer.pace(pkt.len()).await;
                let wire = encode_direct_datagram(&token, &pkt);
                let _ = p2p.send_to(&wire, peer).await;
            }
        }
    });

    let inbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut dec = FecDecoder::new();
        loop {
            let Ok((n, _)) = p2p_rx.recv_from(&mut buf).await else {
                break;
            };
            let Some(payload) = decode_direct_datagram(&buf[..n], &token) else {
                continue;
            };
            if let Ok(frames) = dec.decode(&payload) {
                for frame in frames {
                    let _ = local_tx.send(&frame).await;
                }
            }
        }
    });

    let _ = tokio::join!(outbound, inbound);
    Ok(())
}

async fn bridge_direct_udp_listener(
    local_listen: Arc<UdpSocket>,
    p2p: Arc<UdpSocket>,
    peer: SocketAddr,
    token: [u8; 16],
    opts: P2pBridgeOptions,
) -> anyhow::Result<()> {
    let last_local_caller = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));
    let caller_tx = last_local_caller.clone();
    let local_rx = local_listen.clone();
    let p2p_rx = p2p.clone();
    let fec_on = opts.fec_enabled;
    let target_bps = opts.bitrate_mbps.saturating_mul(1_000_000);

    let outbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut fec = FecEncoder::new(if fec_on { Some(5) } else { None });
        let mut pacer = Pacer::new(target_bps);
        loop {
            let Ok((n, src)) = local_rx.recv_from(&mut buf).await else {
                break;
            };
            *last_local_caller.write().await = Some(src);
            let pkts = match fec.encode(&buf[..n]) {
                Ok(p) => p,
                Err(_) => continue,
            };
            for pkt in pkts {
                pacer.pace(pkt.len()).await;
                let wire = encode_direct_datagram(&token, &pkt);
                let _ = p2p.send_to(&wire, peer).await;
            }
        }
    });

    let inbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut dec = FecDecoder::new();
        loop {
            let Ok((n, _)) = p2p_rx.recv_from(&mut buf).await else {
                break;
            };
            let Some(payload) = decode_direct_datagram(&buf[..n], &token) else {
                continue;
            };
            if let Ok(frames) = dec.decode(&payload)
                && let Some(target) = *caller_tx.read().await
            {
                for frame in frames {
                    let _ = local_listen.send_to(&frame, target).await;
                }
            }
        }
    });

    let _ = tokio::join!(outbound, inbound);
    Ok(())
}

async fn resolve_stun_addrs(control_url: &str, override_stun: Option<&str>) -> Vec<SocketAddr> {
    let mut raw = Vec::new();
    if let Some(s) = override_stun {
        raw.push(s.to_string());
    } else if let Ok(resp) =
        reqwest::get(format!("{}/v1/regions", control_url.trim_end_matches('/'))).await
        && let Ok(body) = resp.json::<serde_json::Value>().await
        && let Some(regions) = body["regions"].as_array()
    {
        for r in regions {
            if let Some(stun) = r["stun_url"].as_str() {
                raw.push(stun.to_string());
            }
        }
    }

    let mut out = Vec::new();
    for entry in raw {
        let authority = entry
            .strip_prefix("udp://")
            .or_else(|| entry.strip_prefix("stun://"))
            .unwrap_or(&entry);
        if let Ok(mut resolved) = tokio::net::lookup_host(authority).await
            && let Some(addr) = resolved.next()
        {
            out.push(addr);
        }
    }
    out
}

async fn gather_candidates(socket: &UdpSocket, stun_addrs: &[SocketAddr]) -> Vec<PeerCandidate> {
    let mut cands = Vec::new();
    if let Ok(local) = socket.local_addr() {
        cands.push(PeerCandidate {
            addr: local.to_string(),
            kind: CandidateKind::Host,
            priority: 100,
        });
    }
    for &stun in stun_addrs.iter().take(2) {
        let mut nonce = [0u8; 15];
        let ts = star_tunnel::metrics::now_millis().to_be_bytes();
        nonce[..8].copy_from_slice(&ts);
        if let Ok(reflexive) =
            discover_reflexive_addr(socket, stun, nonce, Duration::from_secs(2)).await
        {
            cands.push(PeerCandidate {
                addr: reflexive.to_string(),
                kind: CandidateKind::Srflx,
                priority: 200,
            });
            break;
        }
    }
    cands
}

fn parse_candidate_addrs(cands: &[PeerCandidate]) -> Vec<SocketAddr> {
    let mut sorted = cands.to_vec();
    sorted.sort_by_key(|b| std::cmp::Reverse(b.priority));
    sorted
        .into_iter()
        .filter_map(|c| c.addr.parse::<SocketAddr>().ok())
        .collect()
}

pub(crate) fn parse_session_token_16(hex_token: &str) -> anyhow::Result<[u8; 16]> {
    let bytes = hex_token.as_bytes();
    if bytes.len() != 32 {
        anyhow::bail!("session_token must be 32 hex characters");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let chunk = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])?;
        out[i] = u8::from_str_radix(chunk, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex in session_token"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_32_hex_session_token() {
        let parsed = parse_session_token_16("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(
            parsed,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert!(parse_session_token_16("too-short").is_err());
    }
}
