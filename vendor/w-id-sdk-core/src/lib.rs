//! W-ID SDK core (`w-id-sdk-core`).
//!
//! Internal implementation crate for the W-ID Rust SDK: the workspace
//! connection-token client (`WidConnections`) and the JIT secret vault
//! `credential_ref` resolver (`resolve_credential_ref`). These are re-exported
//! by the consumer-facing `w-id-sdk` facade — products depend on `w-id-sdk`,
//! never on this crate directly.

mod body;
mod connections;
mod credential_ref;

pub use connections::{
    ConnectionBinding, ConnectionToken, ConnectionsError, NewBinding, WidConnections,
};
pub use credential_ref::{
    CredentialRef, ResolveError, ResolvedSecret, resolve_credential_ref,
    resolve_credential_ref_async,
};

/// Canonical identifier attached to every Rust SDK-managed HTTP request.
pub const SDK_USER_AGENT: &str = concat!("w-id-sdk-rust/", env!("CARGO_PKG_VERSION"));

/// Install the fleet-standard rustls/ring provider once per process.
///
/// Reqwest 0.13's `rustls-no-provider` feature deliberately avoids selecting
/// AWS-LC or any other provider. Every W-ID HTTP entry point calls this before
/// constructing a client, making provider choice deterministic for direct
/// core consumers as well as the facade SDK and server.
pub fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

// NOTE: the legacy `WIdClient` helper (authorize_url only) was superseded by
// `w_id_sdk::SsoConfig` and is unused by the facade. It is intentionally left in
// the published core surface. Removing it would be a breaking change for any
// direct core users, even though normal consumers should use the `w-id-sdk` facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WIdClient {
    base_url: String,
}

impl WIdClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
        }
    }

    pub fn authorize_url(&self) -> String {
        format!("{}/oauth/authorize", self.base_url)
    }
}

#[cfg(test)]
mod tests {
    use super::WIdClient;

    #[test]
    fn trims_base_url_for_authorize_url() {
        let client = WIdClient::new("https://auth.example.com/");
        assert_eq!(
            client.authorize_url(),
            "https://auth.example.com/oauth/authorize"
        );
    }
}
