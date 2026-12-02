//! Resource-server bearer-token introspection (RFC 7662) with a TTL cache.
//!
//! APIs that *accept* W-ID-issued bearer tokens (agents, CLIs, third parties)
//! validate them against W-ID's `POST /oauth/introspect` so the API never holds
//! users' or apps' keys — W-ID stays the single source of truth for issuing,
//! revoking, scoping and metering tokens. A short TTL cache keyed by the token
//! string keeps a hot caller from hammering the auth service.
//!
//! This is the extracted, single-interface version of the previously
//! per-project `WidIntrospector` (w-search, DaaS) — same behaviour, one
//! implementation. It is intentionally framework-agnostic: it returns an
//! [`Introspection`]; each project wires its own thin middleware around it
//! (extract the `Bearer` header, map [`crate::tenancy::Principal::from_introspection`],
//! reject on `None`).

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::{Introspection, SsoError};

/// Configuration for [`WidIntrospector`].
#[derive(Clone, Debug)]
pub struct WidIntrospectConfig {
    /// Full introspection endpoint, e.g. `https://identity.example.invalid/oauth/introspect`.
    pub introspect_url: String,
    /// How long a positive/negative result stays cached.
    pub cache_ttl: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
    /// Optional RFC 7662 client authentication for the introspect endpoint.
    /// `None` (default) posts the token as a bare form field — the W-ID
    /// resource-server model. Set both to send HTTP Basic client auth.
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// Maximum number of cached introspection results. Bounds memory when a
    /// caller presents a stream of distinct tokens; `0` disables caching.
    /// When the cache is full of unexpired entries the new result is still
    /// returned to the caller but not stored — live entries are never
    /// evicted early, so a unique-token flood cannot flush legitimate hits.
    pub cache_max_entries: usize,
}

impl WidIntrospectConfig {
    /// Build from the conventional environment variables. `WID_INTROSPECT_URL`
    /// wins; otherwise `W_ID_SSO_URL` + `/oauth/introspect`. TTL from
    /// `WID_INTROSPECT_CACHE_TTL_SECONDS` (default 60). Returns `None` when no
    /// endpoint can be resolved (introspection not configured).
    pub fn from_env() -> Option<Self> {
        let introspect_url = std::env::var("WID_INTROSPECT_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("W_ID_SSO_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|base| format!("{}/oauth/introspect", base.trim_end_matches('/')))
            })?;
        let cache_ttl = Duration::from_secs(
            std::env::var("WID_INTROSPECT_CACHE_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(60),
        );
        let cache_max_entries = std::env::var("WID_INTROSPECT_CACHE_MAX_ENTRIES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(crate::DEFAULT_CACHE_MAX_ENTRIES);
        Some(Self {
            introspect_url,
            cache_ttl,
            request_timeout: Duration::from_secs(5),
            client_id: None,
            client_secret: None,
            cache_max_entries,
        })
    }

    /// Convenience constructor with default 60s TTL / 5s timeout, no client auth.
    pub fn new(introspect_url: impl Into<String>) -> Self {
        Self {
            introspect_url: introspect_url.into(),
            cache_ttl: Duration::from_secs(60),
            request_timeout: Duration::from_secs(5),
            client_id: None,
            client_secret: None,
            cache_max_entries: crate::DEFAULT_CACHE_MAX_ENTRIES,
        }
    }
}

struct CachedEntry {
    value: Option<Introspection>,
    expires_at: Instant,
}

/// RFC 7662 introspector with a TTL cache. Hold one per process (e.g. in app
/// state); cheap to share behind an `Arc`. Async (uses the SDK's async reqwest).
pub struct WidIntrospector {
    config: WidIntrospectConfig,
    client: reqwest::Client,
    cache: Mutex<HashMap<String, CachedEntry>>,
}

impl WidIntrospector {
    /// Build an introspector with the configured per-request timeout.
    pub fn new(config: WidIntrospectConfig) -> Self {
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

    /// Introspect a bearer `token`.
    ///
    /// * `Ok(Some(intro))` — an active token (full [`Introspection`]).
    /// * `Ok(None)` — `active:false`, empty token, or a token the endpoint
    ///   rejects as inactive.
    /// * `Err(_)` — transport / non-2xx error, so the caller can choose to fail
    ///   open or closed.
    ///
    /// Both the positive and negative outcomes are cached for `cache_ttl`.
    pub async fn introspect(&self, token: &str) -> Result<Option<Introspection>, SsoError> {
        if token.trim().is_empty() {
            return Ok(None);
        }
        if let Some(hit) = self.cache_get(token) {
            return Ok(hit);
        }
        let mut req = self
            .client
            .post(&self.config.introspect_url)
            .form(&[("token", token), ("token_type_hint", "access_token")]);
        if let (Some(id), Some(secret)) = (&self.config.client_id, &self.config.client_secret) {
            req = req.basic_auth(id, Some(secret));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SsoError::UserInfo(format!("introspect request failed: {e}")))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::UserInfo(format!("introspect read failed: {e}")))?;
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "introspect",
                status: status.as_u16(),
                body,
            });
        }
        let intro: Introspection = serde_json::from_str(&body)
            .map_err(|e| SsoError::UserInfo(format!("parse introspection: {e}; body={body}")))?;
        let value = if intro.active { Some(intro) } else { None };
        self.cache_put(token, value.clone());
        Ok(value)
    }

    /// Number of cached tokens (positive + negative). Mostly for tests / metrics.
    pub fn cache_size(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    fn cache_get(&self, token: &str) -> Option<Option<Introspection>> {
        let now = Instant::now();
        let mut cache = self.cache.lock().ok()?;
        match cache.get(token) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            Some(_) => {
                cache.remove(token);
                None
            }
            None => None,
        }
    }

    fn cache_put(&self, token: &str, value: Option<Introspection>) {
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= self.config.cache_max_entries {
                let now = Instant::now();
                cache.retain(|_, entry| entry.expires_at > now);
                if cache.len() >= self.config.cache_max_entries {
                    return;
                }
            }
            cache.insert(
                token.to_string(),
                CachedEntry {
                    value,
                    expires_at: Instant::now() + self.config.cache_ttl,
                },
            );
        }
    }
}
