//! Workspace API-key introspection for resource servers.
//!
//! Resource servers that accept W-ID workspace `sk_` keys can validate them
//! against `POST /api/workspaces/{id}/api-keys/introspect`. The token under
//! test is sent in the `Authorization: Bearer` header; an optional
//! `required_scope` narrows `active: true` to keys that can perform one action.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{SsoError, DEFAULT_HTTP_TIMEOUT, DEFAULT_W_ID_SSO_URL};

/// Wire response from `/api/workspaces/{id}/api-keys/introspect`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceApiKeyIntrospection {
    #[serde(default)]
    pub success: bool,
    pub active: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
}

impl WorkspaceApiKeyIntrospection {
    fn inactive(reason: impl Into<String>) -> Self {
        Self {
            success: true,
            active: false,
            reason: Some(reason.into()),
            workspace_id: None,
            key_id: None,
            scopes: Vec::new(),
            scope: None,
            token_type: None,
        }
    }
}

/// Configuration for [`WidWorkspaceKeyIntrospector`].
#[derive(Clone, Debug)]
pub struct WidWorkspaceKeyIntrospectConfig {
    /// W-ID origin, e.g. `https://identity.example.invalid`.
    pub base_url: String,
    /// Workspace that owns the accepted `sk_` keys.
    pub workspace_id: String,
    /// How long active/inactive results stay cached.
    pub cache_ttl: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
    /// Maximum number of cached introspection results. Bounds memory when a
    /// caller presents a stream of distinct keys; `0` disables caching.
    /// When the cache is full of unexpired entries the new result is still
    /// returned to the caller but not stored — live entries are never
    /// evicted early, so a unique-key flood cannot flush legitimate hits.
    pub cache_max_entries: usize,
}

impl WidWorkspaceKeyIntrospectConfig {
    /// Convenience constructor with default 60s TTL / 10s timeout.
    pub fn new(base_url: impl Into<String>, workspace_id: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            workspace_id: workspace_id.into(),
            cache_ttl: Duration::from_secs(60),
            request_timeout: DEFAULT_HTTP_TIMEOUT,
            cache_max_entries: crate::DEFAULT_CACHE_MAX_ENTRIES,
        }
    }

    /// Build from environment. Requires `W_ID_WORKSPACE_ID`; reads
    /// `W_ID_SSO_URL`/`W_ID_BASE_URL` for the W-ID origin.
    pub fn from_env() -> Option<Self> {
        let workspace_id = std::env::var("W_ID_WORKSPACE_ID")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())?;
        let base_url = std::env::var("W_ID_SSO_URL")
            .ok()
            .or_else(|| std::env::var("W_ID_BASE_URL").ok())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_W_ID_SSO_URL.to_string());
        let cache_ttl = Duration::from_secs(
            std::env::var("W_ID_WORKSPACE_KEY_INTROSPECT_CACHE_TTL_SECONDS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(60),
        );
        let cache_max_entries = std::env::var("W_ID_WORKSPACE_KEY_INTROSPECT_CACHE_MAX_ENTRIES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(crate::DEFAULT_CACHE_MAX_ENTRIES);
        Some(Self {
            base_url,
            workspace_id,
            cache_ttl,
            request_timeout: DEFAULT_HTTP_TIMEOUT,
            cache_max_entries,
        })
    }

    fn endpoint_url(&self) -> String {
        format!(
            "{}/api/workspaces/{}/api-keys/introspect",
            self.base_url.trim_end_matches('/'),
            self.workspace_id
        )
    }
}

#[derive(Hash, PartialEq, Eq)]
struct CacheKey {
    api_key: String,
    required_scope: Option<String>,
}

struct CachedEntry {
    value: WorkspaceApiKeyIntrospection,
    expires_at: Instant,
}

/// Workspace `sk_` key introspector with a TTL cache. Hold one per process.
pub struct WidWorkspaceKeyIntrospector {
    config: WidWorkspaceKeyIntrospectConfig,
    client: reqwest::Client,
    cache: Mutex<HashMap<CacheKey, CachedEntry>>,
}

impl WidWorkspaceKeyIntrospector {
    pub fn new(config: WidWorkspaceKeyIntrospectConfig) -> Self {
        crate::ensure_rustls_crypto_provider();
        let client = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .user_agent(crate::SDK_USER_AGENT)
            .build()
            .expect("HTTP client build");
        Self {
            config,
            client,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Introspect a workspace API key. `active: false` is a normal result;
    /// transport failures and upstream non-2xx responses are `Err`.
    pub async fn introspect(
        &self,
        api_key: &str,
        required_scope: Option<&str>,
    ) -> Result<WorkspaceApiKeyIntrospection, SsoError> {
        let api_key = api_key.trim();
        if api_key.is_empty() {
            return Ok(WorkspaceApiKeyIntrospection::inactive("missing_api_key"));
        }
        let scope = required_scope
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let cache_key = CacheKey {
            api_key: api_key.to_string(),
            required_scope: scope.clone(),
        };
        if let Some(hit) = self.cache_get(&cache_key) {
            return Ok(hit);
        }

        let payload = match &scope {
            Some(required_scope) => serde_json::json!({ "required_scope": required_scope }),
            None => serde_json::json!({}),
        };
        let response = self
            .client
            .post(self.config.endpoint_url())
            .bearer_auth(api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|e| SsoError::UserInfo(format!("workspace api key introspect: {e}")))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| SsoError::UserInfo(format!("workspace api key introspect read: {e}")))?;
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "workspace api key introspect",
                status: status.as_u16(),
                body,
            });
        }
        let parsed: WorkspaceApiKeyIntrospection = serde_json::from_str(&body).map_err(|e| {
            SsoError::UserInfo(format!(
                "parse workspace api key introspection: {e}; body={body}"
            ))
        })?;
        self.cache_put(cache_key, parsed.clone());
        Ok(parsed)
    }

    /// Number of cached keys (active + inactive), mostly for tests / metrics.
    pub fn cache_size(&self) -> usize {
        self.cache.lock().map(|cache| cache.len()).unwrap_or(0)
    }

    fn cache_get(&self, key: &CacheKey) -> Option<WorkspaceApiKeyIntrospection> {
        let now = Instant::now();
        let mut cache = self.cache.lock().ok()?;
        match cache.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            Some(_) => {
                cache.remove(key);
                None
            }
            None => None,
        }
    }

    fn cache_put(&self, key: CacheKey, value: WorkspaceApiKeyIntrospection) {
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= self.config.cache_max_entries {
                let now = Instant::now();
                cache.retain(|_, entry| entry.expires_at > now);
                if cache.len() >= self.config.cache_max_entries {
                    return;
                }
            }
            cache.insert(
                key,
                CachedEntry {
                    value,
                    expires_at: Instant::now() + self.config.cache_ttl,
                },
            );
        }
    }
}
