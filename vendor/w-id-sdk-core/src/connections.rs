//! Platform connector helpers — read user OAuth tokens (GitHub etc.) and
//! per-product bindings from W-ID, using an API key with the right scopes.
//!
//! Typical product usage (DaaS, Radar, …):
//!
//! ```no_run
//! use w_id_sdk_core::{NewBinding, WidConnections};
//! let client = WidConnections::new(
//!     "https://identity.example.invalid",
//!     std::env::var("WID_CONNECTORS_API_KEY").unwrap(),
//! );
//! // Pull the user's GitHub access token, e.g. to call GitHub on their behalf.
//! let conn = client
//!     .get_token("github", "user_alice")
//!     .expect("transport ok")
//!     .expect("user has connected GitHub");
//! let github_token = conn.access_token.unwrap();
//! // Bind a specific repo to this product so it shows in audit / revoke flows.
//! client
//!     .create_binding(
//!         "github",
//!         NewBinding {
//!             user_sub: "user_alice".into(),
//!             product: "data-asset-platform".into(),
//!             resource_type: "github_repo".into(),
//!             resource_id: "anthropics/claude-code".into(),
//!             resource_label: Some("Claude Code".into()),
//!             granted_scopes: vec!["repo:read".into()],
//!             product_resource_id: Some("notebook_q_abc123".into()),
//!             metadata: serde_json::json!({"attached_via": "ui"}),
//!         },
//!     )
//!     .expect("binding created");
//! ```

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum ConnectionsError {
    #[error("HTTP transport failed: {0}")]
    Transport(String),
    #[error("W-ID returned {status}: {body}")]
    Upstream { status: u16, body: String },
    #[error("response parse failed: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ConnectionToken {
    pub identity_id: String,
    pub provider: String,
    pub provider_user_id: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub raw_profile: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ConnectionBinding {
    pub binding_id: String,
    pub user_sub: String,
    pub identity_id: Option<String>,
    pub provider: String,
    pub product: String,
    pub resource_type: String,
    pub resource_id: String,
    pub resource_label: Option<String>,
    pub granted_scopes: Value,
    pub product_resource_id: Option<String>,
    pub metadata: Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewBinding {
    pub user_sub: String,
    pub product: String,
    pub resource_type: String,
    pub resource_id: String,
    pub resource_label: Option<String>,
    pub granted_scopes: Vec<String>,
    pub product_resource_id: Option<String>,
    pub metadata: Value,
}

pub struct WidConnections {
    base_url: String,
    api_key: String,
    client: reqwest::blocking::Client,
}

impl WidConnections {
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        crate::ensure_rustls_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(DEFAULT_TIMEOUT)
            .user_agent(crate::SDK_USER_AGENT)
            .build()
            .expect("HTTP client build");
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key: api_key.into(),
            client,
        }
    }

    /// Fetch the user's most recent OAuth token for `provider`. `Ok(None)`
    /// means the user has not connected that provider; `Err` is reserved
    /// for transport / 5xx failures so the caller can decide on retry.
    pub fn get_token(
        &self,
        provider: &str,
        user_sub: &str,
    ) -> Result<Option<ConnectionToken>, ConnectionsError> {
        let url = format!("{}/api/connections/{}/token", self.base_url, provider);
        let response = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&serde_json::json!({ "user_sub": user_sub }))
            .send()
            .map_err(|e| ConnectionsError::Transport(e.to_string()))?;
        let status = response.status();
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            let body = crate::body::read_bounded_text(response).unwrap_or_default();
            return Err(ConnectionsError::Upstream {
                status: status.as_u16(),
                body,
            });
        }
        let body: ConnectionToken =
            crate::body::read_bounded_json(response).map_err(ConnectionsError::Parse)?;
        Ok(Some(body))
    }

    /// Create (or upsert by unique key) a per-product binding.
    pub fn create_binding(
        &self,
        provider: &str,
        new_binding: NewBinding,
    ) -> Result<ConnectionBinding, ConnectionsError> {
        let url = format!("{}/api/connections/{}/bindings", self.base_url, provider);
        let payload = serde_json::json!({
            "user_sub": new_binding.user_sub,
            "product": new_binding.product,
            "resource_type": new_binding.resource_type,
            "resource_id": new_binding.resource_id,
            "resource_label": new_binding.resource_label,
            "granted_scopes": new_binding.granted_scopes,
            "product_resource_id": new_binding.product_resource_id,
            "metadata": new_binding.metadata,
        });
        let response = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&payload)
            .send()
            .map_err(|e| ConnectionsError::Transport(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = crate::body::read_bounded_text(response).unwrap_or_default();
            return Err(ConnectionsError::Upstream {
                status: status.as_u16(),
                body,
            });
        }
        #[derive(Deserialize)]
        struct Envelope {
            binding: ConnectionBinding,
        }
        let envelope: Envelope =
            crate::body::read_bounded_json(response).map_err(ConnectionsError::Parse)?;
        Ok(envelope.binding)
    }

    /// List per-product bindings. All filters are optional.
    pub fn list_bindings(
        &self,
        provider: &str,
        user_sub: Option<&str>,
        product: Option<&str>,
        resource_type: Option<&str>,
    ) -> Result<Vec<ConnectionBinding>, ConnectionsError> {
        let url = format!("{}/api/connections/{}/bindings", self.base_url, provider);
        let mut req = self.client.get(&url).bearer_auth(&self.api_key);
        let mut query: Vec<(&str, String)> = Vec::new();
        if let Some(v) = user_sub {
            query.push(("user_sub", v.to_string()));
        }
        if let Some(v) = product {
            query.push(("product", v.to_string()));
        }
        if let Some(v) = resource_type {
            query.push(("resource_type", v.to_string()));
        }
        if !query.is_empty() {
            req = req.query(&query);
        }
        let response = req
            .send()
            .map_err(|e| ConnectionsError::Transport(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = crate::body::read_bounded_text(response).unwrap_or_default();
            return Err(ConnectionsError::Upstream {
                status: status.as_u16(),
                body,
            });
        }
        #[derive(Deserialize)]
        struct Envelope {
            bindings: Vec<ConnectionBinding>,
        }
        let envelope: Envelope =
            crate::body::read_bounded_json(response).map_err(ConnectionsError::Parse)?;
        Ok(envelope.bindings)
    }

    pub fn delete_binding(&self, binding_id: &str) -> Result<(), ConnectionsError> {
        let url = format!("{}/api/connections/bindings/{}", self.base_url, binding_id);
        let response = self
            .client
            .delete(&url)
            .bearer_auth(&self.api_key)
            .send()
            .map_err(|e| ConnectionsError::Transport(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = crate::body::read_bounded_text(response).unwrap_or_default();
            return Err(ConnectionsError::Upstream {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }
}
