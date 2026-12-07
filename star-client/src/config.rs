use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct StarConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authtoken: Option<String>,
    /// Direct WS server URL (debug/legacy mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    /// Control-plane base URL (e.g. https://star.example.com).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

fn config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("star")
        .join("config.json")
}

impl StarConfig {
    pub fn load() -> Self {
        Self::try_load().unwrap_or_default()
    }

    /// Missing configuration is normal; an unreadable or malformed file must
    /// not be treated as empty when updating an existing configuration.
    pub fn try_load() -> std::io::Result<Self> {
        let path = config_path();
        match std::fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = config_path();
        let content = serde_json::to_string_pretty(self)?;
        write_private_file(&path, content.as_bytes())
    }

    pub fn set_authtoken(token: &str) -> std::io::Result<()> {
        let mut cfg = Self::try_load()?;
        cfg.authtoken = Some(token.to_string());
        cfg.save()?;
        eprintln!("Authtoken saved to {}", config_path().display());
        Ok(())
    }

    pub fn set_server(url: &str) -> std::io::Result<()> {
        let mut cfg = Self::try_load()?;
        cfg.server_url = Some(url.to_string());
        cfg.save()?;
        eprintln!("Server URL saved to {}", config_path().display());
        Ok(())
    }
}

/// Write a complete replacement in the same directory, with private permissions
/// from creation (0600 on Unix). A failed write leaves the previous file intact.
pub(crate) fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(content)?;
    file.as_file().sync_all()?;
    file.persist(path).map(|_| ()).map_err(|error| error.error)
}
