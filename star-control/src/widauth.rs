//! W-ID access-token validation + bounded in-memory cache.
//!
//! Only identities validated by W-ID are cached. The caller caps the five-minute
//! memo at the verified bearer token's expiry; opaque/missing-exp tokens stay
//! compatible through fresh userinfo checks instead of entering the cache.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::http::StatusCode;
use base64::Engine;
use w_id_sdk::SsoConfig;

const CACHE_CAPACITY: usize = 4096;

/// Identity resolved from a validated W-ID access token.
#[derive(Debug, Clone)]
pub struct WidIdentity {
    pub sub: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

/// Token → identity cache. The mutex keeps the capacity bound atomic on insert.
#[derive(Default)]
pub struct TokenCache {
    inner: Mutex<HashMap<String, (WidIdentity, i64)>>,
}

impl TokenCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store an already-validated identity for at most `ttl` seconds.
    pub fn put(&self, token: &str, id: WidIdentity, now: i64, ttl: i64) {
        let expires_at = now.saturating_add(ttl);
        if expires_at <= now {
            return;
        }
        let Ok(mut cache) = self.inner.lock() else {
            return;
        };
        cache.retain(|_, (_, expires)| *expires > now);
        if cache.len() >= CACHE_CAPACITY
            && !cache.contains_key(token)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, expires))| *expires)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(token.to_string(), (id, expires_at));
    }

    /// Return a live cached identity, removing an expired entry on lookup.
    pub fn get(&self, token: &str, now: i64) -> Option<WidIdentity> {
        let mut cache = self.inner.lock().ok()?;
        if let Some((id, expires_at)) = cache.get(token)
            && *expires_at > now
        {
            return Some(id.clone());
        }
        cache.remove(token);
        None
    }
}

/// Read `exp` only AFTER W-ID has validated this exact token. These claims never
/// grant access: they only shorten the memo deadline (or disable caching).
pub fn authenticated_token_expiry(token: &str) -> Option<i64> {
    let mut parts = token.split('.');
    parts.next()?;
    let payload = parts.next()?;
    parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("exp")?.as_i64()
}

/// Authenticate remotely without collapsing dependency failures into 401.
/// The `cfg` only needs a valid SSO URL for `fetch_userinfo`.
pub async fn validate_token(
    cfg: &SsoConfig,
    token: &str,
) -> Result<Option<WidIdentity>, StatusCode> {
    match cfg.fetch_userinfo(token).await {
        Ok(user) if !user.sub.trim().is_empty() => Ok(Some(WidIdentity {
            sub: user.sub,
            email: user.email,
            name: user.name,
        })),
        Err(error) if matches!(error.status(), Some(401 | 403)) => Ok(None),
        Ok(_) | Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_returns_stored_identity_within_ttl() {
        let cache = TokenCache::new();
        cache.put(
            "tok_a",
            WidIdentity {
                sub: "wid_1".into(),
                email: None,
                name: None,
            },
            1000,
            300,
        );
        assert_eq!(cache.get("tok_a", 1100).unwrap().sub, "wid_1");
        assert!(cache.get("tok_a", 2000).is_none(), "expired past ttl");
        assert!(cache.get("tok_unknown", 1100).is_none());
    }
}
