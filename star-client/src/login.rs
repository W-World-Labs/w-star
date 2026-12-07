use std::path::PathBuf;
use std::time::Duration;

use w_id_sdk::{DeviceTokenPoll, SsoConfig};

/// Path where we persist the W-ID access token.
pub fn credentials_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("star")
        .join("credentials")
}

/// Atomically persist `access_token` at the platform credentials path (0600 on Unix).
pub fn save_token(access_token: &str) -> std::io::Result<()> {
    if access_token.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty access token",
        ));
    }
    crate::config::write_private_file(&credentials_path(), access_token.as_bytes())
}

/// Load the persisted W-ID access token, if any.
pub fn load_token() -> Option<String> {
    let path = credentials_path();
    std::fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Run the full W-ID device-flow via the SDK: request a device + user code, print
/// instructions, poll the token endpoint at `interval` seconds until the user
/// approves (or the code expires). Persists the token and returns it.
pub async fn device_login(w_id_url: &str, client_id: &str) -> anyhow::Result<String> {
    let cfg = SsoConfig::new(w_id_url, client_id, "", "", "");

    let authorize = async {
        // Count request time against the server-issued code's lifetime too.
        let started = tokio::time::Instant::now();
        let da = cfg.device_authorization().await?;
        anyhow::ensure!(
            !da.device_code.trim().is_empty()
                && !da.user_code.trim().is_empty()
                && !da.verification_uri.trim().is_empty(),
            "invalid device authorization response"
        );
        let deadline = started
            .checked_add(Duration::from_secs(da.expires_in))
            .ok_or_else(|| anyhow::anyhow!("invalid device authorization lifetime"))?;
        anyhow::ensure!(
            deadline > tokio::time::Instant::now(),
            "Device code expired. Run `star login` again."
        );

        eprintln!();
        eprintln!(
            "  Open: {}",
            da.verification_uri_complete
                .as_deref()
                .filter(|uri| !uri.trim().is_empty())
                .unwrap_or(&da.verification_uri)
        );
        eprintln!("  Code: {}", da.user_code);
        eprintln!("  Waiting for authorization...");

        let polling = async {
            let mut interval = da.interval.max(5);
            loop {
                tokio::time::sleep(Duration::from_secs(interval)).await;
                match cfg
                    .poll_device_token_interval(&da.device_code, interval)
                    .await?
                {
                    DeviceTokenPoll::Complete { access_token } => {
                        return Ok::<_, anyhow::Error>(access_token);
                    }
                    DeviceTokenPoll::Pending { next_interval } => interval = next_interval,
                    DeviceTokenPoll::Denied => {
                        anyhow::bail!("Authorization denied or expired. Run `star login` again.")
                    }
                }
            }
        };
        // The deadline bounds both interval sleeps and a token request in flight.
        tokio::time::timeout_at(deadline, polling)
            .await
            .map_err(|_| anyhow::anyhow!("Device code expired. Run `star login` again."))?
    };

    let access_token = tokio::select! {
        result = authorize => result?,
        signal = tokio::signal::ctrl_c() => {
            signal?;
            anyhow::bail!("Login cancelled; existing credentials were kept");
        }
    };
    save_token(&access_token)?;
    eprintln!(
        "  Logged in! Token saved to {}",
        credentials_path().display()
    );
    Ok(access_token)
}
