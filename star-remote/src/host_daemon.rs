//! Authenticated host daemon (`star-remote host --machine-token ... --control ...`):
//! - Automatically detects local OS/arch/hardware encoder (`VideoToolbox`/`NVENC`/`QSV`/`AMF`/`VAAPI`)
//! - Sends periodic heartbeats to `POST /v1/machines/heartbeat` using the per-machine bearer token
//! - Picks up owner-initiated `pending_connect` invitations, discovers STUN reflexive candidates,
//!   publishes initiator candidates, punches UDP hole, and bridges one local UDP service.
//! - Stops all sessions on token revocation or Ctrl+C; heartbeat requests share a fixed cadence.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use star_proto::PeerCandidate;
use star_tunnel::p2p::{bridge_direct_udp, gather_candidates, punch_udp_hole};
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
    anyhow::ensure!(
        cfg.local_udp_port != 0,
        "local UDP target port must be nonzero"
    );
    star_tunnel::install_rustls_crypto_provider();
    let caps = HardwareCapabilities::detect().await?;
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
        "Star Remote Host starting (control={}, encoder={}, local_udp=127.0.0.1:{})",
        cfg.control_url,
        hw_encoder.as_deref().unwrap_or("unavailable"),
        cfg.local_udp_port
    );

    let mut sessions = tokio::task::JoinSet::new();
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut announced_online = false;
    let result = tokio::select! {
        result = async {
            loop {
                ticks.tick().await;
                while let Some(result) = sessions.try_join_next() {
                    if let Err(error) = result {
                        eprintln!("P2P session task failed: {error}");
                    }
                }
                let resp = http
                    .post(&hb_url)
                    .timeout(interval.min(Duration::from_secs(10)))
                    .bearer_auth(&cfg.machine_token)
                    .json(&serde_json::json!({
                        "accept_connections": sessions.len() < 4,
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
                        let body = match r.json::<serde_json::Value>().await {
                            Ok(body) => body,
                            Err(error) => {
                                eprintln!("Invalid heartbeat response: {error}");
                                continue;
                            }
                        };
                        if body.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                            eprintln!("Invalid heartbeat response: missing success acknowledgement");
                            continue;
                        }
                        if !announced_online {
                            eprintln!("Star Remote Host online; waiting for owner connections");
                            announced_online = true;
                        }
                        if let Some(invite) = body.get("pending_connect").filter(|v| !v.is_null())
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
                            if sessions.len() >= 4 {
                                eprintln!(
                                    "Host already has four active P2P sessions; invite {session_id} skipped"
                                );
                                continue;
                            }
                            sessions.spawn(async move {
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
            }
        } => result,
        signal = tokio::signal::ctrl_c() => {
            signal?;
            eprintln!("Stopping Star Remote Host and active P2P sessions");
            Ok(())
        }
    };
    sessions.shutdown().await;
    result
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

    let mut reflectors = Vec::new();
    for stun in stun_servers.iter().take(2) {
        let authority = stun
            .strip_prefix("udp://")
            .or_else(|| stun.strip_prefix("stun://"))
            .unwrap_or(stun);
        if let Ok(Ok(mut resolved)) =
            tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(authority)).await
            && let Some(addr) = resolved.find(SocketAddr::is_ipv4)
        {
            reflectors.push(addr);
        }
    }
    let cands = gather_candidates(&p2p_socket, &reflectors).await;

    let answer_url = format!(
        "{}/v1/p2p/sessions/{session_id}/answer",
        control_url.trim_end_matches('/')
    );
    let resp = http
        .post(&answer_url)
        .json(&serde_json::json!({
            "session_token": session_token,
            "initiator": true,
            "candidates": cands,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("answer failed ({})", resp.status());
    }
    let mut body: serde_json::Value = resp.json().await?;
    let poll_url = format!(
        "{}/v1/p2p/sessions/{session_id}",
        control_url.trim_end_matches('/')
    );
    let peer_addrs = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(candidates) = body.get("responder_candidates").filter(|v| !v.is_null()) {
                let candidates: Vec<PeerCandidate> = serde_json::from_value(candidates.clone())?;
                let addresses: Vec<SocketAddr> = candidates
                    .iter()
                    .filter_map(|candidate| candidate.addr.parse().ok())
                    .collect();
                if !addresses.is_empty() {
                    return Ok::<_, anyhow::Error>(addresses);
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            body = http
                .get(&poll_url)
                .header("x-p2p-token", session_token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out waiting for the owner viewer"))??;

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

    bridge_direct_udp(
        local,
        p2p_socket,
        peer,
        token_bytes,
        bitrate_mbps.saturating_mul(1_000_000),
        fec_enabled,
    )
    .await?;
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
