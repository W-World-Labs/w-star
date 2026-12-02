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

/// Persist `access_token` to `~/.config/star/credentials` with mode 0600.
pub fn save_token(access_token: &str) -> std::io::Result<()> {
    let path = credentials_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, access_token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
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

    // Step 1: request device + user code
    let da = cfg.device_authorization().await?;

    // Step 2: instruct user
    eprintln!();
    eprintln!("  Open this URL and enter the code below:");
    eprintln!("    {}  (or: {})", da.verification_uri, da.user_code);
    eprintln!();
    eprintln!("  Waiting for authorization...");

    let mut interval = da.interval.max(5);
    let deadline = std::time::Instant::now() + Duration::from_secs(da.expires_in);

    // Step 3: poll
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;

        if std::time::Instant::now() > deadline {
            anyhow::bail!("Device code expired. Run `star login` again.");
        }

        match cfg
            .poll_device_token_interval(&da.device_code, interval)
            .await?
        {
            DeviceTokenPoll::Complete { access_token } => {
                save_token(&access_token)?;
                eprintln!(
                    "  Logged in! Token saved to {}",
                    credentials_path().display()
                );
                return Ok(access_token);
            }
            DeviceTokenPoll::Pending { next_interval } => {
                interval = next_interval;
            }
            DeviceTokenPoll::Denied => {
                anyhow::bail!("Authorization denied. Run `star login` again.");
            }
        }
    }
}
