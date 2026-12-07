//! Authenticated host daemon (`star-remote host --machine-token ... --control ...`):
//! - Automatically detects local OS/arch/hardware encoder (`VideoToolbox`/`NVENC`/`QSV`/`AMF`/`VAAPI`)
//! - Sends periodic heartbeats to `POST /v1/machines/heartbeat` using the per-machine bearer token
//! - Picks up owner-initiated `pending_connect` invitations, discovers STUN reflexive candidates,
//!   answers `/v1/p2p/sessions/{id}/answer`, punches UDP hole, and bridges the local UDP target
//!   (e.g. Sunshine / Moonlight) with adaptive FEC + Pacing!

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use star_proto::{CandidateKind, PeerCandidate};
use star_tunnel::p2p::{
    decode_direct_datagram, discover_reflexive_addr, encode_direct_datagram, punch_udp_hole,
};
use star_tunnel::{FecDecoder, FecEncoder, Pacer};
use tokio::net::UdpSocket;

use crate::ffmpeg_hw::HardwareCapabilities;

#[derive(Debug, Clone)]
pub struct HostDaemonConfig {
    pub control_url: String,
    pub machine_token: String,
    pub local_udp_port: u16,
    pub heartbeat_secs: u64,
    pub bitrate_mbps: u64,
    pub fec_enabled: bool,
}

pub async fn run_host_daemon(cfg: HostDaemonConfig) -> anyhow::Result<()> {
    star_tunnel::install_rustls_crypto_provider();
    let caps = HardwareCapabilities::detect();
    let hw_encoder = caps
        .recommended_encoder
        .map(|e| e.ffmpeg_name().to_string());
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .ok();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let hb_url = format!(
        "{}/v1/machines/heartbeat",
        cfg.control_url.trim_end_matches('/')
    );
    let interval = Duration::from_secs(cfg.heartbeat_secs.clamp(2, 30));

    eprintln!(
        "Star Remote Host online (control={}, encoder={}, local_udp=127.0.0.1:{})",
        cfg.control_url,
        hw_encoder.as_deref().unwrap_or("synthetic"),
        cfg.local_udp_port
    );

    loop {
        let resp = http
            .post(&hb_url)
            .bearer_auth(&cfg.machine_token)
            .json(&serde_json::json!({
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "hostname": hostname,
                "hw_encoder": hw_encoder,
            }))
            .send()
            .await;

        match resp {
            Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => {
                anyhow::bail!("machine token rejected or revoked by control plane (401)");
            }
            Ok(r) if r.status().is_success() => {
                if let Ok(body) = r.json::<serde_json::Value>().await
                    && let Some(invite) = body.get("pending_connect").filter(|v| !v.is_null())
                    && let (Some(sid), Some(tok)) = (
                        invite["session_id"].as_str(),
                        invite["session_token"].as_str(),
                    )
                {
                    let stun_servers: Vec<String> = invite["stun_servers"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let session_id = sid.to_string();
                    let session_token = tok.to_string();
                    let ctl = cfg.control_url.clone();
                    let local_port = cfg.local_udp_port;
                    let bitrate_mbps = cfg.bitrate_mbps;
                    let fec_enabled = cfg.fec_enabled;
                    let client = http.clone();
                    tokio::spawn(async move {
                        if let Err(e) = accept_p2p_invite(
                            client,
                            &ctl,
                            &session_id,
                            &session_token,
                            &stun_servers,
                            local_port,
                            bitrate_mbps,
                            fec_enabled,
                        )
                        .await
                        {
                            eprintln!("P2P invite {session_id} ended: {e}");
                        }
                    });
                }
            }
            Ok(r) => {
                eprintln!("Heartbeat failed with HTTP {}", r.status());
            }
            Err(e) => {
                eprintln!("Heartbeat error: {e}");
            }
        }

        tokio::time::sleep(interval).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_p2p_invite(
    http: reqwest::Client,
    control_url: &str,
    session_id: &str,
    session_token: &str,
    stun_servers: &[String],
    local_udp_port: u16,
    bitrate_mbps: u64,
    fec_enabled: bool,
) -> anyhow::Result<()> {
    let token_bytes = parse_hex_token_16(session_token)?;
    let p2p_socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);

    let mut cands = Vec::new();
    if let Ok(local) = p2p_socket.local_addr() {
        cands.push(PeerCandidate {
            addr: local.to_string(),
            kind: CandidateKind::Host,
            priority: 100,
        });
    }
    for stun in stun_servers.iter().take(2) {
        let authority = stun
            .strip_prefix("udp://")
            .or_else(|| stun.strip_prefix("stun://"))
            .unwrap_or(stun);
        if let Ok(mut resolved) = tokio::net::lookup_host(authority).await
            && let Some(addr) = resolved.next()
        {
            let mut nonce = [0u8; 15];
            let ts = star_tunnel::metrics::now_millis().to_be_bytes();
            nonce[..8].copy_from_slice(&ts);
            if let Ok(srflx) =
                discover_reflexive_addr(&p2p_socket, addr, nonce, Duration::from_secs(2)).await
            {
                cands.push(PeerCandidate {
                    addr: srflx.to_string(),
                    kind: CandidateKind::Srflx,
                    priority: 200,
                });
                break;
            }
        }
    }

    let answer_url = format!(
        "{}/v1/p2p/sessions/{session_id}/answer",
        control_url.trim_end_matches('/')
    );
    let resp = http
        .post(&answer_url)
        .json(&serde_json::json!({
            "session_token": session_token,
            "candidates": cands,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("answer failed ({})", resp.status());
    }
    let body: serde_json::Value = resp.json().await?;
    let peer_cands: Vec<PeerCandidate> =
        serde_json::from_value(body["initiator_candidates"].clone()).unwrap_or_default();
    let peer_addrs: Vec<SocketAddr> = peer_cands
        .into_iter()
        .filter_map(|c| c.addr.parse::<SocketAddr>().ok())
        .collect();

    if peer_addrs.is_empty() {
        eprintln!(
            "Owner opened session {session_id}; waiting for viewer join candidates or direct connect."
        );
        return Ok(());
    }

    let peer = punch_udp_hole(
        &p2p_socket,
        &peer_addrs,
        token_bytes,
        Duration::from_secs(8),
    )
    .await?;
    eprintln!("Accepted owner P2P session {session_id} from {peer}!");

    let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let target: SocketAddr = format!("127.0.0.1:{local_udp_port}").parse()?;
    local.connect(target).await?;

    let local_tx = local.clone();
    let p2p_rx = p2p_socket.clone();
    let target_bps = bitrate_mbps.saturating_mul(1_000_000);

    let out = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut fec = FecEncoder::new(if fec_enabled { Some(5) } else { None });
        let mut pacer = Pacer::new(target_bps);
        loop {
            let Ok(n) = local.recv(&mut buf).await else {
                break;
            };
            if let Ok(pkts) = fec.encode(&buf[..n]) {
                for pkt in pkts {
                    pacer.pace(pkt.len()).await;
                    let wire = encode_direct_datagram(&token_bytes, &pkt);
                    let _ = p2p_socket.send_to(&wire, peer).await;
                }
            }
        }
    });

    let inc = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut dec = FecDecoder::new();
        loop {
            let Ok((n, _)) = p2p_rx.recv_from(&mut buf).await else {
                break;
            };
            let Some(payload) = decode_direct_datagram(&buf[..n], &token_bytes) else {
                continue;
            };
            if let Ok(frames) = dec.decode(&payload) {
                for frame in frames {
                    let _ = local_tx.send(&frame).await;
                }
            }
        }
    });

    let _ = tokio::join!(out, inc);
    Ok(())
}

fn parse_hex_token_16(hex_token: &str) -> anyhow::Result<[u8; 16]> {
    let bytes = hex_token.as_bytes();
    if bytes.len() != 32 {
        anyhow::bail!("session_token must be 32 hex chars");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let chunk = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])?;
        out[i] = u8::from_str_radix(chunk, 16)?;
    }
    Ok(out)
}
