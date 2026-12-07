//! W-ID authenticated user machine management CLI (`star machines list|add|rename|remove|connect`).

use std::time::Duration;

use crate::p2p::{P2pBridgeOptions, parse_session_token_16, run_p2p_join};

fn machine_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()?)
}

fn required_string<'a>(body: &'a serde_json::Value, pointer: &str) -> anyhow::Result<&'a str> {
    body.pointer(pointer)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("invalid machine response: missing or empty {pointer}"))
}

fn machine_name(name: &str) -> anyhow::Result<&str> {
    let name = name.trim();
    anyhow::ensure!(
        !name.is_empty() && name.chars().count() <= 64,
        "machine name must be 1..=64 characters"
    );
    Ok(name)
}

pub async fn list_machines(control_url: &str, w_id_token: &str) -> anyhow::Result<()> {
    let http = machine_client()?;
    let url = format!("{}/v1/machines", control_url.trim_end_matches('/'));
    let resp = http.get(&url).bearer_auth(w_id_token).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "GET /v1/machines failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let body: serde_json::Value = resp.json().await?;
    let machines = body["machines"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("invalid machine response: missing machines array"))?;
    if machines.is_empty() {
        println!("No machines bound to your account yet. Run `star machines add <NAME>`.");
        return Ok(());
    }
    println!(
        "{:<18} {:<20} {:<8} {:<16} {:<18} {:>8}",
        "ID", "NAME", "STATUS", "OS/ARCH", "ENCODER", "P99 RTT"
    );
    for m in machines {
        let id = required_string(m, "/id")?;
        let name = required_string(m, "/name")?;
        let status = required_string(m, "/status")?;
        let os_arch = match (m["os"].as_str(), m["arch"].as_str()) {
            (Some(o), Some(a)) => format!("{o}/{a}"),
            (Some(o), None) => o.to_string(),
            _ => "-".to_string(),
        };
        let enc = m["hw_encoder"].as_str().unwrap_or("-");
        let p99 = m["last_rtt_p99_ms"]
            .as_f64()
            .map(|v| format!("{v:.1}ms"))
            .unwrap_or_else(|| "-".to_string());
        println!("{id:<18} {name:<20} {status:<8} {os_arch:<16} {enc:<18} {p99:>8}");
    }
    Ok(())
}

pub async fn add_machine(control_url: &str, w_id_token: &str, name: &str) -> anyhow::Result<()> {
    let name = machine_name(name)?;
    let http = machine_client()?;
    let url = format!("{}/v1/machines", control_url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .bearer_auth(w_id_token)
        .json(&serde_json::json!({
            "name": name,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "POST /v1/machines failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let body: serde_json::Value = resp.json().await?;
    let id = required_string(&body, "/machine/id")?;
    let name = required_string(&body, "/machine/name")?;
    let tok = required_string(&body, "/machine_token")?;
    println!();
    println!("Machine bound to your W-ID account:");
    println!("  Machine ID    : {id}");
    println!("  Name          : {name}");
    println!("  Host Token    : {tok}  (shown ONCE — keep secret)");
    println!();
    println!("Start the host daemon on that machine:");
    println!("  star-remote host --control {control_url} --machine-token {tok}");
    println!();
    Ok(())
}

pub async fn rename_machine(
    control_url: &str,
    w_id_token: &str,
    machine_id: &str,
    new_name: &str,
) -> anyhow::Result<()> {
    let new_name = machine_name(new_name)?;
    let http = machine_client()?;
    let url = format!(
        "{}/v1/machines/{machine_id}",
        control_url.trim_end_matches('/')
    );
    let resp = http
        .patch(&url)
        .bearer_auth(w_id_token)
        .json(&serde_json::json!({ "name": new_name }))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "PATCH /v1/machines/{machine_id} failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let body: serde_json::Value = resp.json().await?;
    anyhow::ensure!(
        required_string(&body, "/machine/id")? == machine_id,
        "rename response identifies a different machine"
    );
    let name = required_string(&body, "/machine/name")?;
    println!("Renamed {machine_id} -> {name}");
    Ok(())
}

pub async fn remove_machine(
    control_url: &str,
    w_id_token: &str,
    machine_id: &str,
) -> anyhow::Result<()> {
    let http = machine_client()?;
    let url = format!(
        "{}/v1/machines/{machine_id}",
        control_url.trim_end_matches('/')
    );
    let resp = http.delete(&url).bearer_auth(w_id_token).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "DELETE /v1/machines/{machine_id} failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let body: serde_json::Value = resp.json().await?;
    anyhow::ensure!(
        body["ok"].as_bool() == Some(true) && required_string(&body, "/deleted")? == machine_id,
        "delete response did not confirm the requested machine"
    );
    println!("Unbound and revoked {machine_id}");
    Ok(())
}

pub async fn connect_machine(
    control_url: &str,
    w_id_token: &str,
    machine_id: &str,
    listen_port: u16,
    auto_join: bool,
    opts: P2pBridgeOptions,
) -> anyhow::Result<()> {
    let http = machine_client()?;
    let url = format!(
        "{}/v1/machines/{machine_id}/connect",
        control_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .bearer_auth(w_id_token)
        .json(&serde_json::json!({}))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "POST /v1/machines/{machine_id}/connect failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }
    let body: serde_json::Value = resp.json().await?;
    let session_id = required_string(&body, "/session_id")?;
    let session_token = required_string(&body, "/session_token")?;
    parse_session_token_16(session_token)?;
    anyhow::ensure!(
        required_string(&body, "/machine/id")? == machine_id,
        "connect response identifies a different machine"
    );
    let name = required_string(&body, "/machine/name")?;

    eprintln!("Queued remote connect wake signal for '{name}' ({machine_id})");
    eprintln!("  Session ID : {session_id}");
    if let Some(relay_url) = body["relay"]["quic_url"]
        .as_str()
        .or_else(|| body["relay"]["ws_url"].as_str())
    {
        eprintln!("  Relay Hint : {relay_url}");
    }

    if auto_join {
        run_p2p_join(session_id, session_token, listen_port, control_url, opts).await
    } else {
        println!(
            "star p2p join {session_id} --session-token {session_token} --listen-port {listen_port} --control {control_url}"
        );
        Ok(())
    }
}
