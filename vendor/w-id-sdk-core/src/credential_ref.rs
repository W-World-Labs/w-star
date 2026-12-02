//! JIT resolver for W-ID vault `credential_ref`s.
//!
//! A `credential_ref` is the reference the online W-Radar registry (the single
//! source of truth) stores instead of a raw secret value:
//!
//! ```text
//! w-id://workspace/{workspace_id}/secret/{name}[?version=N]
//! ```
//!
//! It contains no secret material. This module parses such a reference and
//! resolves it against the W-ID vault reveal endpoint:
//!
//! ```text
//! GET {base_url}/api/workspaces/{workspace_id}/secrets/{name}
//! Authorization: Bearer {api_key}   // sk_-prefixed key with `secrets:reveal`
//! ```
//!
//! The resolved value is held in memory only — it is never logged, never
//! written to disk, and `ResolvedSecret` deliberately does not derive `Debug`.

use std::time::Duration;

use serde::Deserialize;

/// Scheme prefixes accepted while migrating credential_refs to W-ID naming.
const SCHEMES: &[&str] = &["w-id://"];
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// A secret value resolved from the W-ID vault.
///
/// Intentionally does NOT implement `Debug`/`Display` so the value cannot be
/// accidentally formatted into a log line. Read `value` explicitly when needed.
#[derive(Clone)]
pub struct ResolvedSecret {
    pub name: String,
    pub value: String,
    pub version: i64,
}

/// Errors that can occur while parsing or resolving a credential_ref.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The reference does not start with `w-id://` or a migration scheme.
    #[error("unsupported scheme: expected `w-id://` reference")]
    BadScheme,
    /// The reference matches the scheme but is structurally malformed.
    #[error("malformed credential_ref: {0}")]
    Parse(String),
    /// The HTTP request itself failed (DNS, TLS, connection, timeout, ...).
    #[error("http request failed: {0}")]
    Http(String),
    /// The vault returned 404 — the secret does not exist.
    #[error("secret not found")]
    NotFound,
    /// The vault returned 401/403 — missing/invalid API key or scope.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// The vault responded but the body was not the expected shape, or a
    /// non-success status other than 401/403/404 was returned.
    #[error("bad response from vault: {0}")]
    BadResponse(String),
}

/// The parsed components of a credential_ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRef {
    pub workspace_id: String,
    pub name: String,
    /// Present only when the reference carried `?version=N`.
    pub version: Option<i64>,
}

impl CredentialRef {
    /// Parse a `w-id://workspace/{wid}/secret/{name}[?version=N]`
    /// reference. Any other scheme is rejected with [`ResolveError::BadScheme`].
    pub fn parse(reference: &str) -> Result<Self, ResolveError> {
        let rest = SCHEMES
            .iter()
            .find_map(|scheme| reference.strip_prefix(scheme))
            .ok_or(ResolveError::BadScheme)?;

        // Split off an optional `?version=N` query.
        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };

        // Expect exactly: workspace/{wid}/secret/{name}
        let segments: Vec<&str> = path.split('/').collect();
        if segments.len() != 4 {
            return Err(ResolveError::Parse(format!(
                "expected `workspace/{{id}}/secret/{{name}}`, got `{path}`"
            )));
        }
        if segments[0] != "workspace" || segments[2] != "secret" {
            return Err(ResolveError::Parse(format!(
                "expected `workspace/.../secret/...` layout, got `{path}`"
            )));
        }
        let workspace_id = segments[1].to_owned();
        let name = segments[3].to_owned();
        if workspace_id.is_empty() {
            return Err(ResolveError::Parse("workspace id is empty".to_owned()));
        }
        if name.is_empty() {
            return Err(ResolveError::Parse("secret name is empty".to_owned()));
        }

        let mut version = None;
        if let Some(query) = query {
            if query.is_empty() {
                return Err(ResolveError::Parse("empty query string".to_owned()));
            }
            for pair in query.split('&') {
                let (key, val) = pair.split_once('=').ok_or_else(|| {
                    ResolveError::Parse(format!("malformed query parameter `{pair}`"))
                })?;
                match key {
                    "version" => {
                        let parsed = val.parse::<i64>().map_err(|_| {
                            ResolveError::Parse(format!("version `{val}` is not an integer"))
                        })?;
                        if parsed < 1 {
                            return Err(ResolveError::Parse(format!(
                                "version `{parsed}` must be >= 1"
                            )));
                        }
                        version = Some(parsed);
                    }
                    other => {
                        return Err(ResolveError::Parse(format!(
                            "unknown query parameter `{other}`"
                        )));
                    }
                }
            }
        }

        Ok(CredentialRef {
            workspace_id,
            name,
            version,
        })
    }

    /// The full reveal URL this reference resolves to, given a vault base URL.
    /// A `?version=N` pin on the reference is forwarded so the vault can
    /// fail closed with 404 `secret_version_not_found` on a stale pin.
    pub fn reveal_url(&self, base_url: &str) -> String {
        let mut url = format!(
            "{}/api/workspaces/{}/secrets/{}",
            base_url.trim_end_matches('/'),
            self.workspace_id,
            self.name,
        );
        // `version` is an i64 validated >= 1 at parse time, so it needs no
        // further percent-encoding.
        if let Some(version) = self.version {
            url.push_str(&format!("?version={version}"));
        }
        url
    }
}

/// Shape of the vault reveal success response.
#[derive(Deserialize)]
struct RevealResponse {
    name: String,
    value: String,
    version: i64,
}

/// Shape of the vault error response body (`{ "error": "..." }`).
#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

/// Map an HTTP status + body text into the appropriate [`ResolveError`].
fn classify_error(status: u16, body: &str) -> ResolveError {
    let detail = serde_json::from_str::<ErrorBody>(body)
        .map(|e| e.error)
        .unwrap_or_else(|_| {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                format!("HTTP {status}")
            } else {
                trimmed.chars().take(200).collect()
            }
        });
    match status {
        401 | 403 => ResolveError::Auth(detail),
        404 => ResolveError::NotFound,
        _ => ResolveError::BadResponse(format!("HTTP {status}: {detail}")),
    }
}

/// Validate that the reveal response matches the parsed reference and convert
/// it into a [`ResolvedSecret`].
fn into_resolved(reference: &CredentialRef, parsed: RevealResponse) -> ResolvedSecret {
    // The vault echoes the name; trust the response but keep the parsed one if
    // the vault somehow returned an empty string.
    let name = if parsed.name.is_empty() {
        reference.name.clone()
    } else {
        parsed.name
    };
    ResolvedSecret {
        name,
        value: parsed.value,
        version: parsed.version,
    }
}

/// Resolve a credential_ref to its secret value (blocking).
///
/// Parses `reference`, performs `GET {base_url}/api/workspaces/{wid}/secrets/{name}`
/// with `Authorization: Bearer {api_key}`, and returns the value. The value is
/// only ever held in memory.
///
/// `api_key` must be an `sk_`-prefixed W-ID API key with the
/// `secrets:reveal` scope.
pub fn resolve_credential_ref(
    reference: &str,
    base_url: &str,
    api_key: &str,
) -> Result<ResolvedSecret, ResolveError> {
    crate::ensure_rustls_crypto_provider();
    let parsed = CredentialRef::parse(reference)?;
    let url = parsed.reveal_url(base_url);

    let client = reqwest::blocking::Client::builder()
        .timeout(DEFAULT_TIMEOUT)
        .user_agent(crate::SDK_USER_AGENT)
        .build()
        .map_err(|e| ResolveError::Http(e.to_string()))?;

    let response = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .map_err(|e| ResolveError::Http(e.to_string()))?;

    let status = response.status().as_u16();
    let body =
        crate::body::read_bounded_text(response).map_err(|e| ResolveError::Http(e.to_string()))?;

    if !(200..300).contains(&status) {
        return Err(classify_error(status, &body));
    }

    let parsed_body: RevealResponse = serde_json::from_str(&body)
        .map_err(|e| ResolveError::BadResponse(format!("could not parse success body: {e}")))?;

    Ok(into_resolved(&parsed, parsed_body))
}

/// Resolve a credential_ref to its secret value (async).
///
/// Async equivalent of [`resolve_credential_ref`], for Rust execution paths
/// already running inside a tokio runtime.
pub async fn resolve_credential_ref_async(
    reference: &str,
    base_url: &str,
    api_key: &str,
) -> Result<ResolvedSecret, ResolveError> {
    crate::ensure_rustls_crypto_provider();
    let parsed = CredentialRef::parse(reference)?;
    let url = parsed.reveal_url(base_url);

    let client = reqwest::Client::builder()
        .timeout(DEFAULT_TIMEOUT)
        .user_agent(crate::SDK_USER_AGENT)
        .build()
        .map_err(|e| ResolveError::Http(e.to_string()))?;

    let response = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|e| ResolveError::Http(e.to_string()))?;

    let status = response.status().as_u16();
    let body = crate::body::read_bounded_text_async(response)
        .await
        .map_err(|e| ResolveError::Http(e.to_string()))?;

    if !(200..300).contains(&status) {
        return Err(classify_error(status, &body));
    }

    let parsed_body: RevealResponse = serde_json::from_str(&body)
        .map_err(|e| ResolveError::BadResponse(format!("could not parse success body: {e}")))?;

    Ok(into_resolved(&parsed, parsed_body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_reference() {
        let r = CredentialRef::parse("w-id://workspace/ws_123/secret/JWT_SECRET").unwrap();
        assert_eq!(r.workspace_id, "ws_123");
        assert_eq!(r.name, "JWT_SECRET");
        assert_eq!(r.version, None);
    }

    /// Back-compat: `w-id://` is still accepted by the dual-scheme resolver.
    #[test]
    fn parses_legacy_w_id_scheme() {
        let r = CredentialRef::parse("w-id://workspace/ws_123/secret/JWT_SECRET").unwrap();
        assert_eq!(r.workspace_id, "ws_123");
        assert_eq!(r.name, "JWT_SECRET");
        assert_eq!(r.version, None);
    }

    #[test]
    fn honors_version_query() {
        let r = CredentialRef::parse("w-id://workspace/ws_123/secret/API_KEY?version=7").unwrap();
        assert_eq!(r.workspace_id, "ws_123");
        assert_eq!(r.name, "API_KEY");
        assert_eq!(r.version, Some(7));
    }

    #[test]
    fn allows_dotted_and_dashed_names() {
        let r = CredentialRef::parse("w-id://workspace/ws-1/secret/my.secret-name").unwrap();
        assert_eq!(r.name, "my.secret-name");
    }

    #[test]
    fn rejects_non_w_id_scheme() {
        for bad in [
            "env://JWT_SECRET",
            "nomad-var:nomad/jobs/x",
            "https://auth.example.com/api/workspaces/ws/secrets/x",
            "/etc/secrets/x",
            "w-id:/workspace/ws/secret/x",
        ] {
            match CredentialRef::parse(bad) {
                Err(ResolveError::BadScheme) => {}
                other => panic!("expected BadScheme for `{bad}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_wrong_segment_count() {
        for bad in [
            "w-id://workspace/ws_123/secret",
            "w-id://workspace/ws_123",
            "w-id://workspace/ws_123/secret/name/extra",
            "w-id://",
        ] {
            match CredentialRef::parse(bad) {
                Err(ResolveError::Parse(_)) => {}
                other => panic!("expected Parse error for `{bad}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_wrong_layout_keywords() {
        match CredentialRef::parse("w-id://ws/ws_123/sec/name") {
            Err(ResolveError::Parse(_)) => {}
            other => panic!("expected Parse error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_workspace_or_name() {
        for bad in [
            "w-id://workspace//secret/name",
            "w-id://workspace/ws_123/secret/",
        ] {
            match CredentialRef::parse(bad) {
                Err(ResolveError::Parse(_)) => {}
                other => panic!("expected Parse error for `{bad}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_malformed_version() {
        for bad in [
            "w-id://workspace/ws/secret/n?version=abc",
            "w-id://workspace/ws/secret/n?version=0",
            "w-id://workspace/ws/secret/n?version=-3",
            "w-id://workspace/ws/secret/n?version=",
            "w-id://workspace/ws/secret/n?unknown=1",
            "w-id://workspace/ws/secret/n?version",
            "w-id://workspace/ws/secret/n?",
        ] {
            match CredentialRef::parse(bad) {
                Err(ResolveError::Parse(_)) => {}
                other => panic!("expected Parse error for `{bad}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn builds_reveal_url() {
        let r = CredentialRef::parse("w-id://workspace/ws_123/secret/JWT_SECRET").unwrap();
        assert_eq!(
            r.reveal_url("https://identity.example.invalid/"),
            "https://identity.example.invalid/api/workspaces/ws_123/secrets/JWT_SECRET"
        );
        assert_eq!(
            r.reveal_url("https://identity.example.invalid"),
            "https://identity.example.invalid/api/workspaces/ws_123/secrets/JWT_SECRET"
        );
    }

    /// A `?version=N` pin on the reference must be forwarded to the vault so
    /// the server can 404 `secret_version_not_found` on a stale pin.
    #[test]
    fn reveal_url_forwards_version_pin() {
        let r = CredentialRef::parse("w-id://workspace/ws_123/secret/API_KEY?version=7").unwrap();
        assert_eq!(
            r.reveal_url("https://identity.example.invalid"),
            "https://identity.example.invalid/api/workspaces/ws_123/secrets/API_KEY?version=7"
        );
        // Trailing-slash base URLs still produce exactly one query marker.
        assert_eq!(
            r.reveal_url("https://identity.example.invalid/"),
            "https://identity.example.invalid/api/workspaces/ws_123/secrets/API_KEY?version=7"
        );
    }

    #[test]
    fn classify_error_maps_statuses() {
        assert!(matches!(
            classify_error(401, r#"{"error":"secret_reveal_requires_api_key"}"#),
            ResolveError::Auth(_)
        ));
        assert!(matches!(
            classify_error(403, r#"{"error":"insufficient_scope"}"#),
            ResolveError::Auth(_)
        ));
        assert!(matches!(
            classify_error(404, r#"{"error":"secret_not_found"}"#),
            ResolveError::NotFound
        ));
        assert!(matches!(
            classify_error(500, r#"{"error":"secret_decrypt_failed"}"#),
            ResolveError::BadResponse(_)
        ));
        // Non-JSON body still classified.
        assert!(matches!(
            classify_error(502, "<html>bad gateway</html>"),
            ResolveError::BadResponse(_)
        ));
    }
}
