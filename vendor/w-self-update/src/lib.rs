//! Self-update library for W-Series binaries via Gitea and GitHub Releases.
//!
//! # Usage
//!
//! ```rust,no_run
//! w_self_update::check_update(w_self_update::UpdateConfig {
//!     repo: "example/my-project",
//!     current_version: env!("CARGO_PKG_VERSION"),
//!     binary_name: "my-binary-linux-amd64",
//!     ..Default::default()
//! });
//! ```

use serde::Deserialize;
use tracing::{info, warn};

use sha2::Digest;
use tokio::io::AsyncWriteExt;

const DEFAULT_GITEA_URL: &str = "https://git.example.invalid";
const DEFAULT_TOKEN_ENV: &str = "W_SELF_UPDATE_TOKEN";
const FALLBACK_TOKEN_ENVS: &[&str] = &["W_SELF_UPDATE_TOKEN", "W_GITEA_TOKEN", "GITEA_TOKEN"];
/// Control-plane v2 per-deployment pin. When set, self-update converges to
/// the pinned release (up or down) and never follows latest.
const PIN_ENV: &str = "W_PINNED_VERSION";
const UPDATE_TIMEOUT_SECS: u64 = 15;
const DOWNLOAD_TIMEOUT_SECS: u64 = 300;
const MAX_BINARY_SIZE: u64 = 256 * 1024 * 1024;
const MAX_METADATA_SIZE: u64 = 4 * 1024 * 1024;
const MAX_CHECKSUM_SIZE: u64 = 1024 * 1024;
const MAX_DOWNLOAD_REDIRECTS: usize = 2;

fn ensure_rustls_crypto_provider() {
    // Respect a provider already selected by the host process. Installing ring
    // is idempotent from this crate's perspective and never needs to panic.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[derive(Clone)]
pub struct UpdateConfig {
    pub repo: &'static str,
    pub current_version: &'static str,
    pub binary_name: &'static str,
    pub gitea_url: &'static str,
    pub token_env: &'static str,
    pub auto_apply: bool,
    /// Explicit version pin. When None, `W_PINNED_VERSION` is consulted.
    pub pinned_version: Option<String>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            repo: "",
            current_version: "0.0.0",
            binary_name: "",
            gitea_url: DEFAULT_GITEA_URL,
            token_env: DEFAULT_TOKEN_ENV,
            auto_apply: false,
            pinned_version: None,
        }
    }
}

/// The deployment's effective pin: explicit config wins, then W_PINNED_VERSION.
/// Values are normalized ("v1.2.3" → "1.2.3"); empty means unpinned.
pub fn resolve_pinned_version(config: &UpdateConfig) -> Option<String> {
    config
        .pinned_version
        .clone()
        .or_else(|| std::env::var(PIN_ENV).ok())
        .map(|value| value.trim().trim_start_matches('v').to_string())
        .filter(|value| !value.is_empty())
}

#[derive(Debug)]
pub struct UpdateAvailable {
    pub current: String,
    pub latest: String,
    pub download_url: String,
    pub tag: String,
}

#[derive(Debug, Deserialize)]
struct GiteaRelease {
    tag_name: String,
    assets: Vec<GiteaAsset>,
}

#[derive(Debug, Deserialize)]
struct GiteaAsset {
    name: String,
    browser_download_url: String,
}

/// Resolve release authentication. GitHub requires a dedicated `token_env`;
/// legacy Gitea token names and fallback variables are never used for GitHub.
pub fn resolve_release_token(config: &UpdateConfig) -> Option<String> {
    resolve_release_token_with(config, |key| std::env::var(key).ok())
}

/// Resolve release authentication using a caller-supplied environment lookup.
pub fn resolve_release_token_with<F>(config: &UpdateConfig, mut lookup: F) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut candidates = Vec::new();
    if !config.token_env.trim().is_empty()
        && (!uses_github(config) || !FALLBACK_TOKEN_ENVS.contains(&config.token_env))
    {
        candidates.push(config.token_env);
    }
    if !uses_github(config) {
        for env in FALLBACK_TOKEN_ENVS {
            if !candidates.contains(env) {
                candidates.push(env);
            }
        }
    }

    candidates.into_iter().find_map(|key| {
        lookup(key).and_then(|value| {
            let token = value.trim();
            if token.is_empty() {
                None
            } else {
                Some(token.to_string())
            }
        })
    })
}

/// Build the Gitea API authorization header from a token or already-schemed value.
pub fn gitea_authorization_header(raw_token: &str) -> Option<String> {
    let token = raw_token.trim();
    if token.is_empty() {
        return None;
    }

    let lower = token.to_ascii_lowercase();
    if lower.starts_with("token ") || lower.starts_with("bearer ") || lower.starts_with("basic ") {
        Some(token.to_string())
    } else {
        Some(format!("token {token}"))
    }
}

fn uses_github(config: &UpdateConfig) -> bool {
    reqwest::Url::parse(config.gitea_url).is_ok_and(|url| {
        url.host_str()
            .is_some_and(|host| host == "github.com" || host.ends_with(".github.com"))
    })
}

fn release_api_url(config: &UpdateConfig, path: &str) -> Result<reqwest::Url, String> {
    let mut parts = config.repo.split('/');
    if !parts.clone().all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    }) || parts.by_ref().count() != 2
    {
        return Err("Release repository must be owner/name".to_string());
    }
    let base =
        reqwest::Url::parse(config.gitea_url).map_err(|_| "Invalid release API URL".to_string())?;
    validate_transport(&base)?;
    if uses_github(config)
        && (base.scheme() != "https"
            || base.host_str() != Some("api.github.com")
            || base.port_or_known_default() != Some(443)
            || base.path() != "/")
    {
        return Err("GitHub Releases requires https://api.github.com".into());
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err("Release API URL must have no query or fragment".to_string());
    }
    let prefix = if uses_github(config) {
        "repos"
    } else {
        "api/v1/repos"
    };
    let path = if uses_github(config) && path == "releases?limit=1" {
        "releases/latest"
    } else {
        path
    };
    reqwest::Url::parse(&format!(
        "{}/{}/{}/{}",
        config.gitea_url.trim_end_matches('/'),
        prefix,
        config.repo,
        path
    ))
    .map_err(|_| "Invalid release API path".to_string())
}

fn validate_transport(url: &reqwest::Url) -> Result<(), String> {
    let loopback_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
    if (url.scheme() != "https" && !loopback_http)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "Release URLs require HTTPS or loopback HTTP and no embedded credentials".into(),
        );
    }
    Ok(())
}

fn apply_release_auth(
    request: reqwest::RequestBuilder,
    config: &UpdateConfig,
) -> reqwest::RequestBuilder {
    let Some(token) = resolve_release_token(config) else {
        return request;
    };
    if uses_github(config) {
        let token = token
            .strip_prefix("Bearer ")
            .or_else(|| token.strip_prefix("bearer "))
            .unwrap_or(&token);
        request.bearer_auth(token)
    } else {
        match gitea_authorization_header(&token) {
            Some(header) => request.header(reqwest::header::AUTHORIZATION, header),
            None => request,
        }
    }
}

async fn read_bounded(mut response: reqwest::Response, limit: u64) -> Result<Vec<u8>, String> {
    if response.content_length().is_some_and(|size| size > limit) {
        return Err("Release response exceeds its size limit".to_string());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Release body read failed")?
    {
        if chunk.len() as u64 > limit.saturating_sub(body.len() as u64) {
            return Err("Release response exceeds its size limit".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn download_asset(
    client: &reqwest::Client,
    config: &UpdateConfig,
    url: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let api = release_api_url(config, "releases/latest")?;
    let mut current = reqwest::Url::parse(url).map_err(|_| "Invalid release asset URL")?;
    validate_transport(&current)?;
    if uses_github(config) {
        let expected = format!("/{}/releases/download/", config.repo);
        if current.host_str() != Some("github.com") || !current.path().starts_with(&expected) {
            return Err("GitHub asset URL must belong to the configured repository".into());
        }
    } else if current.origin() != api.origin() {
        return Err("Gitea asset URL must belong to the configured origin".into());
    }
    let mut credentials_allowed = current.origin() == api.origin();
    for redirects in 0..=MAX_DOWNLOAD_REDIRECTS {
        validate_transport(&current)?;
        let request = client.get(current.clone());
        let request = if credentials_allowed {
            apply_release_auth(request, config)
        } else {
            request
        };
        let response = request
            .send()
            .await
            .map_err(|_| "Release asset download failed")?;
        if !response.status().is_redirection() {
            if !response.status().is_success() {
                return Err(format!("Release asset returned {}", response.status()));
            }
            return read_bounded(response, limit).await;
        }
        if redirects == MAX_DOWNLOAD_REDIRECTS {
            return Err("Release asset exceeded the redirect limit".into());
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or("Release redirect has no valid location")?;
        let next = current
            .join(location)
            .map_err(|_| "Invalid release redirect")?;
        validate_transport(&next)?;
        if current.scheme() == "https" && next.scheme() != "https" {
            return Err("Release redirects cannot downgrade HTTPS".into());
        }
        credentials_allowed &= next.origin() == current.origin();
        current = next;
    }
    Err("Release asset redirect failed".into())
}

/// Spawn a background task that checks for updates on startup.
/// Logs the result but never blocks or panics.
pub fn check_update(config: UpdateConfig) {
    tokio::spawn(async move {
        match check_latest(&config).await {
            Ok(Some(update)) => {
                info!(
                    "🆕 Update available: v{} → v{} (current: v{})",
                    update.current, update.latest, config.current_version
                );
                info!("   Download: {}", update.download_url);
                if config.auto_apply {
                    match apply_update(&config, &update).await {
                        Ok(()) => {
                            info!("✅ Binary updated to v{}. Restart to apply.", update.latest)
                        }
                        Err(e) => warn!("Update apply failed: {e}"),
                    }
                }
            }
            Ok(None) => {
                info!("✅ Running latest version v{}", config.current_version);
            }
            Err(e) => {
                warn!("Update check failed (non-fatal): {e}");
            }
        }
    });
}

/// Check the configured Release API for the version to run: the deployment pin
/// when one is set (converging up or down), otherwise the newest release.
pub async fn check_latest(config: &UpdateConfig) -> Result<Option<UpdateAvailable>, String> {
    if let Some(pin) = resolve_pinned_version(config) {
        semver::Version::parse(&pin).map_err(|_| "Invalid pinned release version")?;
        if pin == config.current_version.trim_start_matches('v') {
            info!("📌 Pinned to v{pin}; already running it, skipping update check");
            return Ok(None);
        }
        info!(
            "📌 Pinned to v{pin} but running v{}; converging to the pin",
            config.current_version
        );
        let release = fetch_release(config, &format!("releases/tags/v{pin}")).await?;
        let Some(release) = release else {
            return Err(format!(
                "Pinned release v{pin} not found in {}",
                config.repo
            ));
        };
        if release.tag_name.trim_start_matches('v') != pin {
            return Err("Release API did not return the pinned version".into());
        }
        return release_to_update(config, release, /* allow_downgrade */ true).map(Some);
    }

    let release = fetch_release(config, "releases?limit=1").await?;
    let release = match release {
        Some(r) => r,
        None => return Ok(None),
    };

    let latest_version = release.tag_name.trim_start_matches('v');
    let current = semver::Version::parse(config.current_version)
        .map_err(|e| format!("Bad current version '{}': {e}", config.current_version))?;
    let latest = semver::Version::parse(latest_version)
        .map_err(|e| format!("Bad release version '{}': {e}", latest_version))?;

    if latest <= current {
        return Ok(None);
    }

    release_to_update(config, release, false).map(Some)
}

async fn fetch_release(config: &UpdateConfig, path: &str) -> Result<Option<GiteaRelease>, String> {
    let url = release_api_url(config, path)?;
    ensure_rustls_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(UPDATE_TIMEOUT_SECS))
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("w-self-update/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "HTTP client could not be created")?;
    let response = apply_release_auth(client.get(url), config)
        .send()
        .await
        .map_err(|_| "Release API request failed")?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(format!("Release API returned {}", response.status()));
    }
    let bytes = read_bounded(response, MAX_METADATA_SIZE).await?;
    if path.starts_with("releases?") && !uses_github(config) {
        let releases: Vec<GiteaRelease> =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid release list JSON")?;
        Ok(releases.into_iter().next())
    } else {
        let release = serde_json::from_slice(&bytes).map_err(|_| "Invalid release JSON")?;
        Ok(Some(release))
    }
}

fn release_to_update(
    config: &UpdateConfig,
    release: GiteaRelease,
    allow_downgrade: bool,
) -> Result<UpdateAvailable, String> {
    let target_version = release.tag_name.trim_start_matches('v');
    if !allow_downgrade {
        // Callers have already compared versions; this is a defensive recheck.
        let current = semver::Version::parse(config.current_version)
            .map_err(|e| format!("Bad current version '{}': {e}", config.current_version))?;
        let target = semver::Version::parse(target_version)
            .map_err(|e| format!("Bad release version '{target_version}': {e}"))?;
        if target <= current {
            return Err(format!("Refusing non-pin downgrade v{current} → v{target}"));
        }
    }

    let asset = release
        .assets
        .iter()
        .find(|a| a.name == config.binary_name)
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|a| a.name.contains("linux") && a.name.contains("amd64"))
        });

    let asset = match asset {
        Some(a) => a,
        None => {
            return Err(format!(
                "Release {} has no asset matching '{}'",
                release.tag_name, config.binary_name
            ));
        }
    };

    Ok(UpdateAvailable {
        current: config.current_version.trim_start_matches('v').to_string(),
        latest: target_version.to_string(),
        download_url: asset.browser_download_url.clone(),
        tag: release.tag_name.clone(),
    })
}

/// Download the new binary, verify SHA256, and replace the current executable.
pub async fn apply_update(config: &UpdateConfig, update: &UpdateAvailable) -> Result<(), String> {
    let target = update.tag.trim_start_matches('v');
    semver::Version::parse(target).map_err(|_| "Invalid target release version")?;
    let release = fetch_release(config, &format!("releases/tags/{}", update.tag))
        .await?
        .ok_or("Target release was not found")?;
    if release.tag_name != update.tag {
        return Err("Release API returned another tag".into());
    }
    let pin = resolve_pinned_version(config);
    if let Some(pin) = pin.as_deref() {
        semver::Version::parse(pin).map_err(|_| "Invalid pinned release version")?;
        if pin != target {
            return Err("Selected update does not match the pinned version".into());
        }
    }
    let allow_downgrade = pin.is_some();
    let selected = release_to_update(
        config,
        GiteaRelease {
            tag_name: release.tag_name.clone(),
            assets: release
                .assets
                .iter()
                .map(|asset| GiteaAsset {
                    name: asset.name.clone(),
                    browser_download_url: asset.browser_download_url.clone(),
                })
                .collect(),
        },
        allow_downgrade,
    )?;
    if selected.latest != update.latest || selected.download_url != update.download_url {
        return Err("Selected release asset changed since the update check".into());
    }
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.browser_download_url == selected.download_url)
        .ok_or("Selected release asset is missing")?;
    if asset.name.is_empty()
        || asset.name.contains(['/', '\\'])
        || asset.name == "."
        || asset.name == ".."
    {
        return Err("Invalid release asset name".into());
    }
    ensure_rustls_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("w-self-update/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "HTTP client could not be created")?;
    let expected = fetch_expected_sha256(&client, config, &release, &asset.name).await?;
    let bytes = download_asset(
        &client,
        config,
        &asset.browser_download_url,
        MAX_BINARY_SIZE,
    )
    .await?;
    if bytes.len() < 1024 {
        return Err("Downloaded binary is too small".into());
    }
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if actual != expected {
        return Err("Downloaded binary failed SHA256 verification".into());
    }
    info!("SHA256 verified: {actual}");

    let current_exe = std::env::current_exe().map_err(|_| "Current executable path unavailable")?;
    let new_path = current_exe.with_extension("new");
    let backup_path = current_exe.with_extension("bak");
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&new_path)
        .await
        .map_err(|_| "Update staging path is already in use or unavailable")?;
    let staged = async {
        file.write_all(&bytes)
            .await
            .map_err(|_| "Update staging write failed")?;
        file.sync_all()
            .await
            .map_err(|_| "Update staging sync failed")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o755))
                .await
                .map_err(|_| "Update staging chmod failed")?;
        }
        Ok::<(), &str>(())
    }
    .await;
    drop(file);
    if let Err(error) = staged {
        let _ = tokio::fs::remove_file(&new_path).await;
        return Err(error.into());
    }
    if tokio::fs::rename(&current_exe, &backup_path).await.is_err() {
        let _ = tokio::fs::remove_file(&new_path).await;
        return Err("Current binary backup failed".into());
    }
    if tokio::fs::rename(&new_path, &current_exe).await.is_err() {
        let restore = tokio::fs::rename(&backup_path, &current_exe).await;
        let _ = tokio::fs::remove_file(&new_path).await;
        return Err(if restore.is_ok() {
            "Binary replacement failed; previous binary restored"
        } else {
            "Binary replacement and backup restoration failed"
        }
        .into());
    }
    Ok(())
}

async fn fetch_expected_sha256(
    client: &reqwest::Client,
    config: &UpdateConfig,
    release: &GiteaRelease,
    binary_name: &str,
) -> Result<String, String> {
    let sidecar_name = format!("{binary_name}.sha256");
    let checksum = release
        .assets
        .iter()
        .find(|asset| asset.name == "SHA256SUMS")
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|asset| asset.name == sidecar_name)
        })
        .ok_or("Release requires SHA256SUMS or an asset-specific .sha256 file")?;
    if release
        .assets
        .iter()
        .filter(|asset| asset.name == checksum.name)
        .count()
        != 1
    {
        return Err("Release has duplicate checksum assets".into());
    }
    let bytes = download_asset(
        client,
        config,
        &checksum.browser_download_url,
        MAX_CHECKSUM_SIZE,
    )
    .await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "Checksum file is not UTF-8")?;
    let mut expected = None;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let hash = fields[0];
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Checksum file contains an invalid SHA256 value".into());
        }
        let matches = match fields.as_slice() {
            [_, name] => name.trim_start_matches('*') == binary_name,
            [_] if checksum.name == sidecar_name => true,
            _ => return Err("Checksum file contains an invalid entry".into()),
        };
        if matches && expected.replace(hash.to_ascii_lowercase()).is_some() {
            return Err("Checksum file contains duplicate entries for the selected asset".into());
        }
    }
    expected.ok_or_else(|| "Checksum file has no entry for the selected asset".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_newer() {
        let current = semver::Version::parse("0.1.0").unwrap();
        let latest = semver::Version::parse("0.2.0").unwrap();
        assert!(latest > current);
    }

    #[test]
    fn version_comparison_same() {
        let current = semver::Version::parse("0.1.0").unwrap();
        let latest = semver::Version::parse("0.1.0").unwrap();
        assert!(latest <= current);
    }

    #[test]
    fn version_comparison_older() {
        let current = semver::Version::parse("0.2.0").unwrap();
        let latest = semver::Version::parse("0.1.0").unwrap();
        assert!(latest <= current);
    }

    #[test]
    fn sha256_hex_works() {
        let hash = format!("{:x}", sha2::Sha256::digest(b"hello"));
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn default_config() {
        let c = UpdateConfig::default();
        assert_eq!(c.gitea_url, "https://git.example.invalid");
        assert_eq!(c.token_env, "W_SELF_UPDATE_TOKEN");
        assert!(!c.auto_apply);
        assert!(c.pinned_version.is_none());
    }

    #[test]
    fn explicit_pin_wins_and_is_normalized() {
        let config = UpdateConfig {
            pinned_version: Some(" v1.0.0 ".to_string()),
            ..Default::default()
        };
        assert_eq!(resolve_pinned_version(&config).as_deref(), Some("1.0.0"));
    }

    #[test]
    fn empty_pin_means_unpinned() {
        let config = UpdateConfig {
            pinned_version: Some("   ".to_string()),
            ..Default::default()
        };
        assert_eq!(resolve_pinned_version(&config), None);
    }

    #[test]
    fn pinned_release_allows_downgrade() {
        let config = UpdateConfig {
            current_version: "2.0.0",
            binary_name: "app-linux-amd64",
            ..Default::default()
        };
        let release = GiteaRelease {
            tag_name: "v1.0.0".to_string(),
            assets: vec![GiteaAsset {
                name: "app-linux-amd64".to_string(),
                browser_download_url: "https://example/app".to_string(),
            }],
        };

        let update = release_to_update(&config, release, true).unwrap();
        assert_eq!(update.latest, "1.0.0");
        assert_eq!(update.current, "2.0.0");
    }

    #[test]
    fn non_pin_path_refuses_downgrade() {
        let config = UpdateConfig {
            current_version: "2.0.0",
            binary_name: "app-linux-amd64",
            ..Default::default()
        };
        let release = GiteaRelease {
            tag_name: "v1.0.0".to_string(),
            assets: vec![GiteaAsset {
                name: "app-linux-amd64".to_string(),
                browser_download_url: "https://example/app".to_string(),
            }],
        };

        assert!(release_to_update(&config, release, false).is_err());
    }

    #[test]
    fn release_token_prefers_configured_env_and_trims_value() {
        let config = UpdateConfig {
            token_env: "W_MONITOR_RELEASE_TOKEN",
            ..Default::default()
        };

        let token = resolve_release_token_with(&config, |key| match key {
            "W_MONITOR_RELEASE_TOKEN" => Some("  private-token  ".to_string()),
            "W_SELF_UPDATE_TOKEN" => Some("fallback-token".to_string()),
            _ => None,
        });

        assert_eq!(token.as_deref(), Some("private-token"));
    }

    #[test]
    fn release_token_uses_generic_fallbacks_when_configured_env_is_missing() {
        let config = UpdateConfig {
            token_env: "MISSING_RELEASE_TOKEN",
            ..Default::default()
        };

        let token = resolve_release_token_with(&config, |key| match key {
            "W_GITEA_TOKEN" => Some("gitea-token".to_string()),
            _ => None,
        });

        assert_eq!(token.as_deref(), Some("gitea-token"));
    }

    #[test]
    fn gitea_authorization_header_uses_token_scheme_for_plain_tokens() {
        assert_eq!(
            gitea_authorization_header("private-token").as_deref(),
            Some("token private-token")
        );
        assert_eq!(
            gitea_authorization_header("Bearer already-schemed").as_deref(),
            Some("Bearer already-schemed")
        );
        assert_eq!(gitea_authorization_header("   "), None);
    }

    #[test]
    fn tag_name_strips_v_prefix() {
        let tag = "v0.3.10";
        let version = tag.trim_start_matches('v');
        assert_eq!(version, "0.3.10");
        assert!(semver::Version::parse(version).is_ok());
    }
}
