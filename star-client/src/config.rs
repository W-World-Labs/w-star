use std::path::PathBuf;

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
        let path = config_path();
        match std::fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, content)
    }

    pub fn set_authtoken(token: &str) -> std::io::Result<()> {
        let mut cfg = Self::load();
        cfg.authtoken = Some(token.to_string());
        cfg.save()?;
        eprintln!("Authtoken saved to {}", config_path().display());
        Ok(())
    }

    pub fn set_server(url: &str) -> std::io::Result<()> {
        let mut cfg = Self::load();
        cfg.server_url = Some(url.to_string());
        cfg.save()?;
        eprintln!("Server URL saved to {}", config_path().display());
        Ok(())
    }
}
