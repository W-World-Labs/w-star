//! W-ID SDK for Rust projects.
//!
//! This crate integrates products with W-ID SSO through the hosted OAuth2/OIDC
//! login flow. W-ID owns password, passkey, Magic Link, MFA, and social login
//! methods on the hosted login page; product apps receive normalized userinfo
//! and workspace claims. The crate is **axum-version agnostic**: it exposes
//! plain functions and types, so each project wires its own thin HTTP handlers
//! with whatever axum version it already uses.
//!
//! Typical project integration (three small handlers):
//!
//! 1. `GET /auth/login`   -> [`SsoConfig::authorize_url`], 302 to the returned URL,
//!    store the CSRF state in a short-lived cookie.
//! 2. `GET /auth/callback` -> verify the CSRF state, call
//!    [`SsoConfig::exchange_code`], then [`SsoConfig::issue_session`] and set the
//!    resulting JWT as an `HttpOnly` cookie.
//! 3. protected routes / middleware -> [`SsoConfig::verify_session`] on the cookie.
//!
//! The OAuth client must be registered in W-ID (see `BOOTSTRAP_CLIENTS_JSON`)
//! as `is_first_party = true` with `allowed_scopes` including `workspace` if the
//! project needs the user's workspace list.

//! # JWT backend selection
//!
//! The public distribution defaults to the existing ring HMAC provider for
//! HS256/384/512 sessions. `aws_lc_rs` remains an explicit opt-in for full
//! asymmetric JWT support. The legacy RustCrypto feature is not distributed.
//! `schema` is independent of backend selection.

#[cfg(not(any(feature = "ring_hmac", feature = "aws_lc_rs")))]
compile_error!("w-id-sdk: enable ring_hmac (default) or aws_lc_rs");

use std::{
    collections::BTreeMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use oauth2::{
    basic::BasicClient, AuthType, AuthUrl, ClientId, ClientSecret, CsrfToken, EndpointSet,
    RedirectUrl, Scope, TokenUrl,
};
use serde::{Deserialize, Serialize};

fn deserialize_positive_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = i64::deserialize(deserializer)?;
    if value > 0 {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("expected positive integer"))
    }
}

// Re-export the low-level vault / connections API through this SDK facade, so
// downstream products depend on `w-id-sdk` only. Renaming or refactoring the
// internal `w-id-sdk-core` crate then never ripples into consumers — they keep
// calling `w_id_sdk::WidConnections`, `w_id_sdk::resolve_credential_ref`, etc.
pub use w_id_sdk_core::{
    ensure_rustls_crypto_provider, resolve_credential_ref, resolve_credential_ref_async,
    ConnectionBinding, ConnectionToken, ConnectionsError, CredentialRef, NewBinding, ResolveError,
    ResolvedSecret, WidConnections,
};

/// Canonical production W-ID origin.
pub const DEFAULT_W_ID_SSO_URL: &str = "https://identity.example.invalid";

/// SDK package version, sourced from Cargo metadata.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Canonical identifier attached to every SDK-managed HTTP request.
pub const SDK_USER_AGENT: &str = concat!("w-id-sdk-rust/", env!("CARGO_PKG_VERSION"));

/// Default outbound HTTP timeout for SDK-managed requests.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// RFC 8628 default token-poll interval when the authorization response omits it.
pub const DEFAULT_DEVICE_POLL_INTERVAL: u64 = 5;

/// Seconds of clock skew tolerated when verifying local session JWTs.
pub const SESSION_CLOCK_SKEW_LEEWAY_SECS: u64 = 60;

/// Default capacity bound for the introspection caches
/// ([`introspect::WidIntrospector`], [`workspace_keys::WidWorkspaceKeyIntrospector`]).
/// Bounds memory on resource servers facing a stream of distinct tokens;
/// `0` disables caching.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 4096;

/// Default OAuth scopes: identity + workspace list for the product matrix.
pub fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email", "workspace"]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Errors surfaced by the SSO client.
#[derive(Debug, thiserror::Error)]
pub enum SsoError {
    #[error("missing required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("invalid SSO configuration: {0}")]
    Config(String),
    #[error("oauth token exchange failed: {0}")]
    TokenExchange(String),
    #[error("userinfo request failed: {0}")]
    UserInfo(String),
    #[error("session token error: {0}")]
    Session(String),
    #[error("credential_ref resolution failed for {0}: {1}")]
    SecretResolve(&'static str, String),
    #[error("project config resolve failed: {0}")]
    ProjectConfig(String),
    #[error("{operation} failed: HTTP {status}: {body}")]
    HttpStatus {
        operation: &'static str,
        status: u16,
        body: String,
    },
    /// Structured OAuth/HTTP failure. [`SsoError::status`] is always `Some`.
    /// Display never includes access/refresh tokens.
    #[error("{message}")]
    OAuth {
        message: String,
        status: u16,
        error: Option<String>,
        error_description: Option<String>,
    },
}

impl SsoError {
    /// HTTP status for upstream non-2xx responses, when the SDK has one.
    pub fn status(&self) -> Option<u16> {
        match self {
            SsoError::HttpStatus { status, .. } | SsoError::OAuth { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// OAuth `error` code (`invalid_grant`, `invalid_client`, …) when parsed.
    pub fn oauth_error(&self) -> Option<&str> {
        match self {
            SsoError::OAuth { error, .. } => error.as_deref(),
            _ => None,
        }
    }

    /// OAuth `error_description` when parsed from the response body.
    pub fn oauth_error_description(&self) -> Option<&str> {
        match self {
            SsoError::OAuth {
                error_description, ..
            } => error_description.as_deref(),
            _ => None,
        }
    }

    fn oauth(operation: &'static str, status: u16, body: &str) -> Self {
        let (error, error_description) = parse_oauth_error_fields(body);
        let message = format_oauth_error(operation, status, &error, &error_description);
        SsoError::OAuth {
            message,
            status,
            error,
            error_description,
        }
    }
}

fn parse_oauth_error_fields(body: &str) -> (Option<String>, Option<String>) {
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    let error = parsed
        .get("error")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let error_description = parsed
        .get("error_description")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    (error, error_description)
}

fn format_oauth_error(
    operation: &str,
    status: u16,
    error: &Option<String>,
    error_description: &Option<String>,
) -> String {
    match (error, error_description) {
        (Some(code), Some(desc)) => format!("{operation} failed: HTTP {status}: {code}: {desc}"),
        (Some(code), None) => format!("{operation} failed: HTTP {status}: {code}"),
        (None, Some(desc)) => format!("{operation} failed: HTTP {status}: {desc}"),
        (None, None) => format!("{operation} failed: HTTP {status}"),
    }
}

#[cfg(all(feature = "ring_hmac", not(feature = "aws_lc_rs")))]
mod ring_hmac;

/// Initialize the selected session JWT provider without issuing a token.
/// An explicitly installed process provider keeps ownership. Consumers that
/// also use jsonwebtoken directly can call this once during startup.
pub fn ensure_session_crypto_provider() {
    #[cfg(all(feature = "ring_hmac", not(feature = "aws_lc_rs")))]
    ring_hmac::install();
}

fn session_jwt_validation() -> Validation {
    ensure_session_crypto_provider();
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = SESSION_CLOCK_SKEW_LEEWAY_SECS;
    validation
}

fn default_device_interval() -> u64 {
    DEFAULT_DEVICE_POLL_INTERVAL
}

pub mod introspect;
pub mod tenancy;
pub mod workspace_keys;

// Single entry point: flatten the workspace tenancy ACL primitives onto the
// crate root so consumers write `w_id_sdk::Principal` / `w_id_sdk::Membership`
// instead of `w_id_sdk::tenancy::Principal`. The `tenancy` module stays public
// for back-compat, so existing `w_id_sdk::tenancy::*` paths keep working.
pub use tenancy::{Identity, Membership, Principal, RECOMMENDED_SCHEMA};

// The resource-server introspection helper (RFC 7662 + TTL cache) is likewise
// re-exported at the crate root: `w_id_sdk::WidIntrospector`.
pub use introspect::{WidIntrospectConfig, WidIntrospector};
pub use workspace_keys::{
    WidWorkspaceKeyIntrospectConfig, WidWorkspaceKeyIntrospector, WorkspaceApiKeyIntrospection,
};

/// One workspace entry from W-ID userinfo `workspaces[]`. Emitted for
/// first-party clients requesting the `profile` or `workspace` scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SsoWorkspace {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub workspace_type: String,
    #[serde(default)]
    pub role: String,
    #[serde(default = "default_tier")]
    pub tier: String,
}

/// Browser-safe request for the explicit Workspace ownership handoff API.
/// The authenticated caller must be the exact Workspace's active owner.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceOwnershipTransferRequest {
    #[serde(alias = "new_owner_id")]
    pub new_owner_id: String,
}

/// Success projection returned by the ownership handoff API. No credential or
/// platform-role information is exposed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceOwnershipTransferResult {
    pub success: bool,
    #[serde(alias = "owner_id")]
    pub owner_id: String,
}

/// Success projection returned after a non-owner leaves a Workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceLeaveResult {
    pub success: bool,
}

/// Minimum-disclosure MFA posture for one exact-project app user.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectAuthMfaStatus {
    pub user_id: String,
    pub mfa_enabled: bool,
}

/// One audience-bound OAuth session visible to a project owner/admin. IP
/// address and W-ID browser-session fields are intentionally absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectAuthSession {
    pub session_id: String,
    pub user_agent: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Result of an exact-project disable/restore operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectAuthUserSecurityStatus {
    pub user_id: String,
    pub status: String,
    pub revoked_sessions: u64,
    pub revoked_refresh_tokens: u64,
}

fn default_tier() -> String {
    "free".to_string()
}

/// Minimal RFC 3986 component encoder (unreserved chars pass through) — keeps
/// the crate free of a urlencoding dependency for one query parameter.
fn urlencode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The userinfo payload W-ID returns from `/oauth/userinfo`.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SsoUser {
    /// OIDC subject identifier: the stable W-ID user id.
    pub sub: String,
    /// Workspace selected by the workspace-bound OAuth project client.
    /// Present only when the subject has active membership in that exact
    /// workspace; W-ID never substitutes the user's primary workspace.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Login / username. Optional on the wire; see [`SsoUser::username`].
    #[serde(default)]
    pub login: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
    /// Optional legacy role claim emitted by older first-party clients.
    #[serde(default)]
    pub role: Option<String>,
    /// Platform admin flag (`is_platform_admin` claim).
    #[serde(default)]
    pub is_platform_admin: bool,
    /// Workspaces the user belongs to. Present for first-party clients with the
    /// `profile`/`workspace` scope; empty otherwise.
    #[serde(default)]
    pub workspaces: Vec<SsoWorkspace>,
    /// Demo workspaces the user may *read* but is not a member of. Parsed from
    /// the userinfo `demo_workspaces` JSON array (same shape as `workspaces`).
    /// These grant read-only visibility (see [`tenancy::Principal::can_read`])
    /// and are intentionally NOT mirrored into `workspace_members`.
    #[serde(default)]
    pub demo_workspaces: Vec<SsoWorkspace>,
    /// Effective tier for the requesting client (workspace-app clients get the
    /// product tier; first-party clients the workspace plan tier). Absent for
    /// clients without the relevant scopes.
    #[serde(default)]
    pub tier: Option<String>,
    /// The workspace plan tier underlying `tier`, when emitted.
    #[serde(default)]
    pub workspace_tier: Option<String>,
    /// Product access summary (effective tier, limits, grants) for
    /// workspace-app clients with `profile`/`workspace`/`quotas` scope.
    #[serde(default)]
    pub product: Option<ProductAccess>,
    /// Per-resource `used` counters for the active workspace
    /// (`quotas`/`profile` scope).
    #[serde(default)]
    pub quotas: std::collections::BTreeMap<String, i64>,
    /// Conditional entitlement grants backing the product tier.
    #[serde(default)]
    pub entitlements: Vec<EntitlementGrant>,
}

impl SsoUser {
    /// A best-effort username: the `login` claim, else the email local-part,
    /// else the subject id. Never empty.
    pub fn username(&self) -> String {
        self.login
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.email
                    .as_deref()
                    .and_then(|e| e.split('@').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| self.sub.clone())
    }
}

/// A verified local session, decoded from the project's session cookie.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SsoSession {
    /// W-ID subject id.
    pub sub: String,
    /// Display username at login time.
    #[serde(default)]
    pub login: String,
    /// Whether the user was a platform admin at login time.
    #[serde(default)]
    pub is_admin: bool,
    /// Unix expiry timestamp.
    pub exp: i64,
}

/// RFC 7662 token-introspection response from `/oauth/introspect`. `active` is
/// the only guaranteed field; the rest are present for active tokens.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Introspection {
    pub active: bool,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub exp: Option<i64>,
    /// W-ID extension: the workspace the token is scoped to, when the token was
    /// issued for a single workspace. Resource servers map this onto the
    /// tenant/workspace dimension (see [`tenancy::Principal::from_introspection`]).
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// W-ID extension: the full workspace summary (id, name, role, tier).
    #[serde(default)]
    pub workspace: Option<SsoWorkspace>,
    /// W-ID extension: the user's effective product tier for the token's
    /// client (base member tier vs active conditional grants, highest rank
    /// wins). Lets resource servers gate by tier without a second call.
    #[serde(default)]
    pub tier: Option<String>,
}

/// Versioned, non-secret authorization decision for one exact W-ID project.
/// Resource servers submit an existing user access token; W-ID derives this
/// result from token audience plus exact active workspace membership.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectAuthorizationDecision {
    pub schema_version: String,
    pub active: bool,
    pub sub: Option<String>,
    pub workspace_id: Option<String>,
    pub project_id: String,
    pub role: Option<String>,
    pub status: Option<String>,
    pub capabilities: Vec<String>,
}

impl ProjectAuthorizationDecision {
    pub fn allows(&self, capability: &str) -> bool {
        self.active
            && self
                .capabilities
                .iter()
                .any(|allowed| allowed == capability)
    }
}

/// One conditional entitlement grant from the product access summary
/// (`entitlements` array): the per-user state of an entitlement rule
/// (e.g. "starred the repo → technical_member tier").
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EntitlementGrant {
    #[serde(default)]
    pub grant_id: String,
    #[serde(default)]
    pub rule_id: String,
    /// Tier this grant confers while effective.
    #[serde(default)]
    pub tier_key: String,
    /// `active` | `grace` | `not_met` | `revoked` | `error`.
    #[serde(default)]
    pub status: String,
    /// Whether the grant currently counts toward the effective tier
    /// (status is `active` or `grace`).
    #[serde(default)]
    pub effective: bool,
    #[serde(default)]
    pub verified_at: Option<i64>,
    #[serde(default)]
    pub grace_started_at: Option<i64>,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    /// Earliest normal scheduler time for the next provider check.
    #[serde(default)]
    pub next_verify_at: Option<i64>,
    /// Durable provider/user cooldown deadline after a transient failure.
    #[serde(default)]
    pub retry_after_until: Option<i64>,
    #[serde(default)]
    pub consecutive_failures: i64,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub verification_status: String,
    #[serde(default)]
    pub reconnect_required: bool,
    #[serde(default)]
    pub permission_required: bool,
    #[serde(default)]
    pub retry_after_secs: Option<i64>,
}

/// One configured non-X condition a product may ask an end user to satisfy.
/// X actions are policy-barred from product entitlement rules.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EntitlementRule {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target_type: String,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub target_label: Option<String>,
    #[serde(default)]
    pub tier_key: String,
    #[serde(default)]
    pub grace_period_secs: i64,
    #[serde(default)]
    pub reverify_interval_secs: i64,
    /// Monotonic lifecycle fence. Every rule mutation increments this value.
    #[serde(default)]
    pub rule_revision: i64,
}

/// Current variable-price base-plan quote and activated code/social promotion.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProductBasePlanOffer {
    pub tier_key: String,
    pub billing_interval: String,
    pub currency: String,
    pub list_price_minor: i64,
    pub discount_minor: i64,
    pub amount_due_minor: i64,
    pub price_revision: i64,
    pub price_effective_at: i64,
    pub price_variable: bool,
    #[serde(default)]
    pub promotion_code: Option<String>,
    #[serde(default)]
    pub promotion_discount_bps: Option<i64>,
    #[serde(default)]
    pub promotion_issued_at: Option<i64>,
    #[serde(default)]
    pub activation_method: Option<String>,
    #[serde(default)]
    pub promotion_valid_until: Option<i64>,
    #[serde(default)]
    pub promotion_terms_version: Option<i64>,
    pub auto_applied: bool,
    pub activated: bool,
    pub follow_required: bool,
    pub positive_price_requires_acceptance: bool,
    pub paid_renewal_authorized: bool,
    pub terms_url: String,
}

impl ProductBasePlanOffer {
    fn is_valid_quote(&self) -> bool {
        let promotion_fields_valid = match self.promotion_code.as_deref() {
            Some(code) => {
                !code.is_empty()
                    && self.auto_applied
                    && self.activated
                    && self.activation_method.as_deref().is_some_and(|method| {
                        matches!(method, "activation_code" | "github_identity" | "x_identity")
                    })
                    && self
                        .promotion_discount_bps
                        .is_some_and(|value| (0..=10_000).contains(&value))
                    && self.promotion_issued_at.is_some_and(|value| value > 0)
                    && self.promotion_terms_version.is_some_and(|value| value > 0)
            }
            None => {
                !self.auto_applied
                    && !self.activated
                    && self.activation_method.is_none()
                    && self.promotion_discount_bps.is_none()
                    && self.promotion_issued_at.is_none()
                    && self.promotion_valid_until.is_none()
                    && self.promotion_terms_version.is_none()
            }
        };
        self.tier_key == "free"
            && self.billing_interval == "month"
            && self.currency.len() == 3
            && self.currency.bytes().all(|byte| byte.is_ascii_uppercase())
            && self.list_price_minor >= 0
            && self.discount_minor >= 0
            && self.discount_minor <= self.list_price_minor
            && self.amount_due_minor == self.list_price_minor - self.discount_minor
            && self.price_revision > 0
            && self.price_effective_at > 0
            && self.price_variable
            && !self.follow_required
            && self.positive_price_requires_acceptance
            && !self.paid_renewal_authorized
            && !self.terms_url.is_empty()
            && promotion_fields_valid
    }
}

/// Product access summary for one (workspace, client): the effective tier W-ID
/// computed for the user plus that tier's quota limits and the grants that
/// produced it. Emitted in userinfo (`product` claim), `/oauth/subscription`
/// and `/oauth/app-quotas` for workspace-app clients.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProductAccess {
    #[cfg_attr(feature = "schema", schemars(required))]
    pub workspace_id: Option<String>,
    #[cfg_attr(feature = "schema", schemars(required))]
    pub client_id: Option<String>,
    /// Monotonic version of this exact user/workspace/client projection.
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub access_revision: i64,
    /// Compatibility alias of `access_revision` in JSON responses.
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub generation: i64,
    /// Server time when this projection was evaluated.
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub evaluated_at: i64,
    /// Consumers must not retain the effective tier past this timestamp.
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub effective_until: i64,
    /// Recommended time to refresh, which can precede `effective_until`.
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub next_refresh_at: i64,
    /// Effective tier key (highest rank of base tier + effective grants).
    pub tier: String,
    /// The user's base tier in the workspace (`workspace_members.tier`).
    pub base_tier: String,
    /// Per-resource quota limits of the effective tier. Values are
    /// conventionally integers with `-1` meaning unlimited, but the catalog
    /// is admin-edited JSON — use [`ProductAccess::limit`] for safe reads.
    pub limits: std::collections::BTreeMap<String, serde_json::Value>,
    /// Additional concurrent credit windows (for example a rolling five-hour
    /// window and an account-anchored weekly window). The UTC monthly credits
    /// limit remains in `limits["credits"]` for compatibility.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub credit_policies: Vec<serde_json::Value>,
    /// Whether the suite-wide base package was activated by a distributed code
    /// or verified X/GitHub OAuth identity. Missing legacy fields fail closed.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub base_plan_activated: bool,
    /// Current variable-price quote for the product's base package. Optional
    /// only for compatibility with W-ID servers predating this contract.
    #[serde(default)]
    pub base_plan_offer: Option<ProductBasePlanOffer>,
    pub entitlements: Vec<EntitlementGrant>,
    /// Enabled conditions available to this exact workspace/client.
    pub rules: Vec<EntitlementRule>,
}

impl ProductAccess {
    fn validate_freshness(&self) -> Result<(), SsoError> {
        if self
            .workspace_id
            .as_deref()
            .is_none_or(|value| value.is_empty())
            || self
                .client_id
                .as_deref()
                .is_none_or(|value| value.is_empty())
            || self.generation != self.access_revision
            || self.effective_until < self.evaluated_at
            || self.next_refresh_at <= self.evaluated_at
            || self
                .base_plan_offer
                .as_ref()
                .is_some_and(|offer| !offer.is_valid_quote())
            || self
                .base_plan_offer
                .as_ref()
                .is_some_and(|offer| offer.activated != self.base_plan_activated)
            || (!self.base_plan_activated
                && self.tier == "free"
                && self
                    .limits
                    .values()
                    .filter_map(serde_json::Value::as_i64)
                    .any(|limit| limit != 0))
            || (!self.base_plan_activated
                && self.tier == "free"
                && self.credit_policies.iter().any(|policy| {
                    policy.get("limit").and_then(serde_json::Value::as_i64) != Some(0)
                }))
        {
            return Err(SsoError::UserInfo(
                "invalid product access response".to_owned(),
            ));
        }
        Ok(())
    }

    /// Integer limit for `resource`, if configured as a number
    /// (`-1` = unlimited).
    pub fn limit(&self, resource: &str) -> Option<i64> {
        self.limits.get(resource).and_then(|value| value.as_i64())
    }
}

/// Response of `GET /oauth/subscription`: workspace plan + usage counters +
/// (for workspace-app clients) the product access summary.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SubscriptionInfo {
    #[serde(default)]
    pub user_id: Option<String>,
    /// Effective tier for the requesting client (product tier when the client
    /// is a workspace app, else the workspace plan tier).
    #[serde(default = "default_tier")]
    pub tier: String,
    /// The workspace plan tier (base).
    #[serde(default = "default_tier")]
    pub workspace_tier: String,
    #[serde(default)]
    pub product: Option<ProductAccess>,
    /// Per-resource `used` counters for the token's workspace.
    #[serde(default)]
    pub quotas: std::collections::BTreeMap<String, i64>,
    /// Per-resource limits for the effective tier (`-1` = unlimited).
    #[serde(default)]
    pub limits: std::collections::BTreeMap<String, serde_json::Value>,
}

/// One per-app quota row from `GET /oauth/app-quotas`: how much of a resource
/// is allocated to the app within its workspace, and how much it has used.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AppQuotaEntry {
    /// `-1` unlimited, `0` workspace default, `>0` explicit cap.
    #[serde(default)]
    pub allocated: i64,
    #[serde(default)]
    pub used: i64,
}

/// Response of `GET /oauth/app-quotas`.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AppQuotasInfo {
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default = "default_tier")]
    pub tier: String,
    #[serde(default = "default_tier")]
    pub workspace_tier: String,
    #[serde(default)]
    pub product: Option<ProductAccess>,
    /// Per-resource limits for the effective tier (`-1` = unlimited).
    #[serde(default)]
    pub limits: std::collections::BTreeMap<String, serde_json::Value>,
    /// Keyed by resource when scoped to one client (the third-party default);
    /// keyed `"{client_id}:{resource}"` for first-party workspace-wide reads.
    #[serde(default)]
    pub app_quotas: std::collections::BTreeMap<String, AppQuotaEntry>,
}

/// One side of a usage-report verdict (the app or the workspace counter).
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UsageCounter {
    pub used: i64,
    /// Present on the app side (`-1` unlimited, `0` workspace default).
    #[serde(default)]
    pub allocated: Option<i64>,
    /// Present on the workspace side (`-1` = unlimited).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Start of this UTC calendar-month app/workspace credit window.
    pub window_start: i64,
    /// Absolute Unix time when this app/workspace credit window resets.
    pub reset_at: i64,
    /// Whether headroom remains after this report.
    pub allowed: bool,
}

/// One concurrent product credit limit and its next reset.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CreditUsageWindow {
    pub policy_key: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub limit: i64,
    pub used: i64,
    pub remaining: i64,
    pub allowed: bool,
    pub reset_strategy: String,
    #[serde(default)]
    pub anchor: Option<String>,
    #[serde(default)]
    pub window_seconds: Option<i64>,
    pub window_start: i64,
    pub reset_at: i64,
    pub primary: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProductUsageCounter {
    pub tier: String,
    pub used: i64,
    pub limit: i64,
    pub allowed: bool,
    pub window_start: i64,
    pub reset_at: i64,
    pub credit_windows: Vec<CreditUsageWindow>,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub access_revision: i64,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub evaluated_at: i64,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub effective_until: i64,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub next_refresh_at: i64,
}

/// Response of `POST /oauth/usage/report` — the post-increment snapshot.
/// `allowed == false` means the report was still recorded but the app or
/// workspace is now over budget; the product decides whether to degrade.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UsageReport {
    pub success: bool,
    pub resource: String,
    pub meter: String,
    pub amount: i64,
    pub credits: i64,
    #[serde(default)]
    pub source_event_id: Option<String>,
    pub deduplicated: bool,
    pub workspace_id: String,
    pub client_id: String,
    /// Product, app, and workspace quota decisions all allow the increment.
    pub allowed: bool,
    pub used: i64,
    pub limit: i64,
    pub window_start: i64,
    pub reset_at: i64,
    pub credit_windows: Vec<CreditUsageWindow>,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub access_revision: i64,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub evaluated_at: i64,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub effective_until: i64,
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub next_refresh_at: i64,
    pub product: ProductUsageCounter,
    pub app: UsageCounter,
    pub workspace: UsageCounter,
}

/// RFC 8628 device-authorization response from `POST /oauth/device_authorization`.
/// Returned by [`SsoConfig::device_authorization`] for CLI / TV / headless clients
/// that cannot host a redirect URI.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DeviceAuth {
    /// Opaque code the client polls the token endpoint with.
    pub device_code: String,
    /// Short human code the user types on the verification page.
    pub user_code: String,
    /// URL the user opens to enter `user_code`.
    pub verification_uri: String,
    /// Optional URL that embeds the code (`verification_uri?user_code=…`).
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    /// Minimum seconds to wait between polls. Defaults to 5 when omitted (RFC 8628).
    #[serde(default = "default_device_interval")]
    pub interval: u64,
    /// Seconds until `device_code` expires.
    pub expires_in: u64,
}

/// Outcome of a device-flow token poll ([`SsoConfig::poll_device_token`] /
/// [`SsoConfig::poll_device_token_until`]).
#[derive(Debug, Clone)]
pub enum DeviceTokenPoll {
    /// Authorization complete; the access token is ready.
    Complete { access_token: String },
    /// User has not approved yet (`authorization_pending` / `slow_down`).
    /// `next_interval` is the RFC 8628 wait before the next poll (includes
    /// `slow_down` back-off). The caller that drives the loop must honor it.
    Pending { next_interval: u64 },
    /// The device code expired or was denied — stop polling and restart the flow.
    Denied,
}

/// The shape of a single token-endpoint reply, normalized away from HTTP into
/// just the two fields the device-flow polling state machine cares about: the
/// HTTP success bit, and the OAuth `access_token` / `error` strings. This is the
/// **input** to the language-agnostic state machine ([`device_poll_decision`])
/// and is what the golden vectors in `sdk/vectors/device_flow.json` encode.
#[derive(Debug, Clone)]
pub struct DeviceTokenResponse<'a> {
    /// Whether the HTTP status was 2xx.
    pub http_ok: bool,
    /// `access_token`, when the body carried one.
    pub access_token: Option<&'a str>,
    /// OAuth `error` code, when the body carried one (`authorization_pending`,
    /// `slow_down`, `expired_token`, `access_denied`, `invalid_grant`, …).
    pub error: Option<&'a str>,
}

/// The action a device-flow poller takes after one token-endpoint reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePollAction {
    /// Keep polling after waiting `next_interval` seconds.
    Wait,
    /// Authorization completed; stop with the access token.
    Done,
    /// Terminal failure (denied / expired / hard error); stop the flow.
    Error,
}

/// The decision the polling state machine emits for one token-endpoint reply.
/// `next_interval` is the interval to wait *before the next poll* (only
/// meaningful for [`DevicePollAction::Wait`]; carried through unchanged for the
/// terminal actions so the vector format stays uniform).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePollDecision {
    pub action: DevicePollAction,
    pub next_interval: u64,
}

/// Pure, network-free device-flow polling state machine (RFC 8628 §3.5).
///
/// Given the previous token-endpoint reply and the *current* poll interval,
/// decide what to do next:
///
/// - success (2xx + `access_token`) → [`DevicePollAction::Done`].
/// - `authorization_pending` (or a 2xx without a token yet) → [`DevicePollAction::Wait`],
///   interval unchanged.
/// - `slow_down` → [`DevicePollAction::Wait`], `next_interval = interval + 5`.
/// - `expired_token` / `access_denied` / `invalid_grant` → [`DevicePollAction::Error`].
/// - any other non-2xx reply → [`DevicePollAction::Error`] (hard failure).
///
/// This is the oracle behind `sdk/vectors/device_flow.json`; the JS and Python
/// SDKs reimplement exactly this transition table and assert against the same
/// vectors. Keeping it pure (no I/O, no clock) is what makes it vectorisable.
pub fn device_poll_decision(reply: &DeviceTokenResponse, interval: u64) -> DevicePollDecision {
    if reply.http_ok && reply.access_token.is_some() {
        return DevicePollDecision {
            action: DevicePollAction::Done,
            next_interval: interval,
        };
    }
    match reply.error {
        Some("authorization_pending") => DevicePollDecision {
            action: DevicePollAction::Wait,
            next_interval: interval,
        },
        Some("slow_down") => DevicePollDecision {
            action: DevicePollAction::Wait,
            next_interval: interval + 5,
        },
        Some("expired_token") | Some("access_denied") | Some("invalid_grant") => {
            DevicePollDecision {
                action: DevicePollAction::Error,
                next_interval: interval,
            }
        }
        // A 2xx body without an access_token (and without an error) is treated
        // as still-pending — defensive, matches the old poll_device_token.
        _ if reply.http_ok => DevicePollDecision {
            action: DevicePollAction::Wait,
            next_interval: interval,
        },
        // Any other non-2xx reply (unknown error / no error field) is a hard
        // failure for the caller to surface.
        _ => DevicePollDecision {
            action: DevicePollAction::Error,
            next_interval: interval,
        },
    }
}

/// Trusted backend client for W-ID's project-scoped personal credit API.
/// Keep its server key in the backend; never construct it from browser input.
#[derive(Clone)]
pub struct ProjectCreditClient {
    base_url: String,
    project_id: String,
    server_key: String,
    http: reqwest::Client,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreditReservationResponse {
    pub status: String,
    pub reservation_id: String,
    #[serde(default)]
    pub allowed: Option<bool>,
    #[serde(default)]
    pub reserved_credits: Option<i64>,
    #[serde(default)]
    pub actual_credits: Option<i64>,
    #[serde(default)]
    pub used: Option<i64>,
    #[serde(default)]
    pub reserved: Option<i64>,
    #[serde(default)]
    pub remaining: Option<i64>,
    #[serde(default)]
    pub monthly_allowance: Option<i64>,
    #[serde(default)]
    pub default_monthly_allowance: Option<i64>,
    #[serde(default)]
    pub period_start: Option<i64>,
    #[serde(default)]
    pub reset_at: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ProjectCreditClient {
    pub fn new(
        base_url: impl Into<String>,
        project_id: impl Into<String>,
        server_key: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            project_id: project_id.into(),
            server_key: server_key.into(),
            http: default_http_client(),
        }
    }
    async fn post_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: serde_json::Value,
        operation: &'static str,
    ) -> Result<T, SsoError> {
        let url = if path.starts_with("/api/") {
            format!("{}{}", self.base_url, path)
        } else {
            format!(
                "{}/api/projects/{}/credits{}",
                self.base_url, self.project_id, path
            )
        };
        for attempt in 0..=2 {
            let response = self
                .http
                .post(&url)
                .bearer_auth(&self.server_key)
                .json(&body)
                .send()
                .await;
            match response {
                Ok(resp) if resp.status().is_server_error() && attempt < 2 => {
                    tokio::time::sleep(Duration::from_millis(100 * (attempt + 1))).await
                }
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    if !status.is_success() {
                        return Err(SsoError::HttpStatus {
                            operation,
                            status: status.as_u16(),
                            body: text.chars().take(512).collect(),
                        });
                    }
                    return serde_json::from_str(&text).map_err(|_| {
                        SsoError::UserInfo("invalid project credit response".to_owned())
                    });
                }
                Err(_) if attempt < 2 => {
                    tokio::time::sleep(Duration::from_millis(100 * (attempt + 1))).await
                }
                Err(_) => {
                    return Err(SsoError::UserInfo(
                        "credit reservation request failed".to_owned(),
                    ))
                }
            }
        }
        Err(SsoError::UserInfo(
            "credit reservation request failed".to_owned(),
        ))
    }
    async fn post(
        &self,
        path: &str,
        body: serde_json::Value,
        operation: &'static str,
    ) -> Result<CreditReservationResponse, SsoError> {
        let value: CreditReservationResponse = self.post_json(path, body, operation).await?;
        if !matches!(
            value.status.as_str(),
            "reserved"
                | "denied"
                | "in_progress"
                | "reconciliation_required"
                | "settled"
                | "released"
        ) || value.reservation_id.is_empty()
            || (value.status == "denied" && value.allowed != Some(false))
        {
            return Err(SsoError::UserInfo(
                "invalid credit reservation response".to_owned(),
            ));
        }
        Ok(value)
    }
    pub async fn ensure_user(&self, user_id: &str) -> Result<ProjectCreditUserResponse, SsoError> {
        let path = format!("/api/projects/{}/users/ensure", self.project_id);
        let response: ProjectCreditUserResponse = self
            .post_json(
                &path,
                serde_json::json!({"user_id":user_id}),
                "project user ensure",
            )
            .await?;
        if response.user_id != user_id
            || !matches!(response.status.as_str(), "active" | "blocked")
            || response.eligible != (response.status == "active")
        {
            return Err(SsoError::UserInfo(
                "invalid project credit user response".to_owned(),
            ));
        }
        Ok(response)
    }
    pub async fn reserve(
        &self,
        request: &CreditReservationCreate,
    ) -> Result<CreditReservationResponse, SsoError> {
        self.post(
            "/reservations",
            serde_json::to_value(request).expect("serializable request"),
            "credit reserve",
        )
        .await
    }
    pub async fn start(
        &self,
        reservation_id: &str,
        user_id: &str,
        period_start: i64,
    ) -> Result<CreditReservationResponse, SsoError> {
        self.post(
            &format!("/reservations/{reservation_id}/start"),
            serde_json::json!({"user_id":user_id,"period_start":period_start}),
            "credit start",
        )
        .await
    }
    pub async fn settle(
        &self,
        reservation_id: &str,
        request: &CreditReservationSettle,
    ) -> Result<CreditReservationResponse, SsoError> {
        self.post(
            &format!("/reservations/{reservation_id}/settle"),
            serde_json::to_value(request).expect("serializable request"),
            "credit settle",
        )
        .await
    }
    pub async fn release(
        &self,
        reservation_id: &str,
        request: &CreditReservationRelease,
    ) -> Result<CreditReservationResponse, SsoError> {
        self.post(
            &format!("/reservations/{reservation_id}/release"),
            serde_json::to_value(request).expect("serializable request"),
            "credit release",
        )
        .await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectCreditUserResponse {
    pub user_id: String,
    pub created: bool,
    pub status: String,
    pub eligible: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditReservationCreate {
    pub user_id: String,
    pub reservation_id: String,
    pub meter: String,
    pub credits: i64,
    pub period_start: i64,
    pub price_version: String,
    pub lease_seconds: i32,
    #[serde(default = "empty_credit_audit_object")]
    pub metadata: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditReservationSettle {
    pub user_id: String,
    pub settlement_id: String,
    pub actual_credits: i64,
    #[serde(default = "empty_credit_audit_object")]
    pub usage: serde_json::Value,
}
fn empty_credit_audit_object() -> serde_json::Value {
    serde_json::json!({})
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditReservationRelease {
    pub user_id: String,
    pub release_id: String,
    pub reason: String,
    pub confirmed_no_usage: bool,
}

/// SSO client configuration. One per project; cheap to clone.
#[derive(Clone)]
pub struct SsoConfig {
    sso_url: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    jwt_secret: String,
    scopes: Vec<String>,
    session_days: i64,
    http_client: reqwest::Client,
}

fn default_http_client() -> reqwest::Client {
    ensure_rustls_crypto_provider();
    reqwest::Client::builder()
        .timeout(DEFAULT_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(SDK_USER_AGENT)
        .build()
        .expect("HTTP client build")
}

fn env_trim_dynamic(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_trim(key: &'static str) -> Option<String> {
    env_trim_dynamic(key)
}

fn env_trim_any(keys: &[&'static str]) -> Option<String> {
    keys.iter().find_map(|key| env_trim(key))
}

fn required_env_any(keys: &[&'static str]) -> Result<String, SsoError> {
    env_trim_any(keys).ok_or(SsoError::MissingEnv(keys[0]))
}

/// Default W-ID vault origin used when `W_ID_URL` is unset.
const DEFAULT_W_ID_URL: &str = "https://identity.example.invalid";

/// Resolve a SECRET environment variable, honouring an optional `<var>_REF`
/// vault pointer.
///
/// Precedence:
/// 1. If `<var>_REF` is set (and non-empty) it is treated as a vault
///    `credential_ref` and resolved against the W-ID reveal endpoint.
///    **Resolution failure is a hard error** — we never silently fall through
///    to a stale/empty plaintext value.
/// 2. Else if `<var>` is set, its plaintext value is used.
/// 3. Else the existing missing-required-env error is returned.
///
/// Resolution reads `W_ID_URL` (default [`DEFAULT_W_ID_URL`]) and
/// `W_ID_API_KEY` (required whenever a `*_REF` is in use — an `sk_`-prefixed
/// key with the `secrets:reveal` scope).
fn resolve_secret_var_any(vars: &[&'static str]) -> Result<String, SsoError> {
    for var in vars {
        let ref_key = format!("{var}_REF");
        if let Some(reference) = env_trim_dynamic(&ref_key) {
            let base_url = env_trim("W_ID_URL").unwrap_or_else(|| DEFAULT_W_ID_URL.to_string());
            let api_key = env_trim("W_ID_API_KEY").ok_or_else(|| {
                SsoError::Config(format!(
                    "{ref_key} is set but W_ID_API_KEY is missing — \
                     a credential_ref needs an sk_ key with the secrets:reveal scope"
                ))
            })?;
            let resolved = w_id_sdk_core::resolve_credential_ref(&reference, &base_url, &api_key)
                .map_err(|e| SsoError::SecretResolve(var, e.to_string()))?;
            return Ok(resolved.value);
        }
    }

    for var in vars {
        if let Some(value) = env_trim(var) {
            return Ok(value);
        }
    }
    Err(SsoError::MissingEnv(vars[0]))
}

fn resolve_secret_var(var: &'static str) -> Result<String, SsoError> {
    resolve_secret_var_any(&[var])
}

fn encode_query_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn project_config_resolve_url(
    base_url: &str,
    workspace_id: &str,
    project_id: &str,
    environment: &str,
) -> String {
    format!(
        "{}/api/workspaces/{}/projects/{}/config/resolve?environment={}",
        base_url.trim_end_matches('/'),
        workspace_id,
        project_id,
        encode_query_component(environment)
    )
}

/// Resolve a **legacy/bootstrap** project config bundle from W-ID.
///
/// # Deprecation (W-ID #31)
///
/// Formal W-series **runtime deployment config** is owned by **Radar project env KV**
/// (`w-cli radar env materialize` / Radar `/api/platform/projects/{id}/env`).
/// W-ID remains vault authority for JIT secret reveal (`secrets:reveal`), not
/// startup env materialization.
///
/// Prefer Radar KV for new integrations. This helper remains for bootstrap /
/// migration compatibility only.
pub async fn resolve_project_config(
    base_url: &str,
    workspace_id: &str,
    project_id: &str,
    environment: &str,
    api_key: &str,
) -> Result<BTreeMap<String, String>, SsoError> {
    let url = project_config_resolve_url(base_url, workspace_id, project_id, environment);
    let client = default_http_client();
    let resp = client
        .post(url)
        .header("Authorization", format!("Bearer {api_key}"))
        .header("Accept", "application/json")
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|error| SsoError::ProjectConfig(error.to_string()))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|error| SsoError::ProjectConfig(error.to_string()))?;
    if !status.is_success() {
        return Err(SsoError::HttpStatus {
            operation: "project config resolve (legacy)",
            status: status.as_u16(),
            body,
        });
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&body).map_err(|error| SsoError::ProjectConfig(error.to_string()))?;
    let env = parsed
        .get("env")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| SsoError::ProjectConfig("response missing env object".to_owned()))?;
    Ok(env
        .iter()
        .map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_owned()))
        .collect())
}

/// Contract check: docs/SDK must not present W-ID project_config as deployment authority.
#[cfg(test)]
mod project_config_authority_tests {
    #[test]
    fn resolve_project_config_docs_point_at_radar_kv() {
        // Only inspect the function doc region (avoid matching this test's own strings).
        let src = include_str!("lib.rs");
        let start = src
            .find("/// Resolve a **legacy/bootstrap** project config bundle from W-ID.")
            .expect("legacy resolve_project_config docs");
        let region = &src[start..start + 800];
        assert!(
            region.contains("Radar project env KV"),
            "resolve_project_config docs must name Radar KV as runtime authority"
        );
        assert!(
            region.contains("legacy/bootstrap"),
            "resolve_project_config must be documented as legacy/bootstrap"
        );
        assert!(
            region.contains("Prefer Radar KV for new integrations"),
            "docs must steer new integrations to Radar KV"
        );
    }
}

impl SsoConfig {
    /// Build configuration from the conventional environment variables.
    /// Canonical names are `W_ID_SSO_URL`/`W_ID_BASE_URL`, `W_ID_CLIENT_ID`,
    /// `W_ID_CLIENT_SECRET`, and `W_ID_REDIRECT_URI`. `JWT_SECRET` remains
    /// project-local. Optional: `W_ID_SCOPES` and `W_ID_SESSION_DAYS`.
    pub fn from_env() -> Result<Self, SsoError> {
        let client_id = required_env_any(&["W_ID_CLIENT_ID"])?;
        // SECRET vars: honour an optional `<VAR>_REF` vault pointer (hard-fail
        // on resolution error), else fall back to the plaintext value.
        let client_secret = resolve_secret_var("W_ID_CLIENT_SECRET")?;
        let redirect_uri = required_env_any(&["W_ID_REDIRECT_URI"])?;
        let jwt_secret = resolve_secret_var("JWT_SECRET")?;
        let scopes = env_trim("W_ID_SCOPES")
            .map(|raw| {
                raw.replace('\\', " ")
                    .split_whitespace()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_else(default_scopes);
        let session_days = env_trim("W_ID_SESSION_DAYS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(7);
        ensure_session_crypto_provider();
        Ok(Self {
            sso_url: env_trim_any(&["W_ID_SSO_URL", "W_ID_BASE_URL"])
                .unwrap_or_else(|| DEFAULT_W_ID_SSO_URL.to_string()),
            client_id,
            client_secret,
            redirect_uri,
            jwt_secret,
            scopes,
            session_days,
            http_client: default_http_client(),
        })
    }

    /// Build configuration explicitly (useful for tests or non-env wiring).
    pub fn new(
        sso_url: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
        jwt_secret: impl Into<String>,
    ) -> Self {
        ensure_session_crypto_provider();
        Self {
            sso_url: sso_url.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            jwt_secret: jwt_secret.into(),
            scopes: default_scopes(),
            session_days: 7,
            http_client: default_http_client(),
        }
    }

    /// Lifetime of issued session tokens, in days.
    pub fn session_days(&self) -> i64 {
        self.session_days
    }

    /// Return a copy of this SSO config with a request-specific redirect URI.
    ///
    /// This is useful for one service exposed through multiple public hostnames:
    /// OAuth authorize and token exchange must use the same registered callback
    /// URI, but the local session cookie still needs to be issued on the
    /// hostname the browser is currently visiting.
    pub fn with_redirect_uri(&self, redirect_uri: impl Into<String>) -> Self {
        let mut next = self.clone();
        next.redirect_uri = redirect_uri.into();
        next
    }

    fn oauth_client(
        &self,
    ) -> Result<
        BasicClient<
            EndpointSet,
            oauth2::EndpointNotSet,
            oauth2::EndpointNotSet,
            oauth2::EndpointNotSet,
            EndpointSet,
        >,
        SsoError,
    > {
        let auth_url = AuthUrl::new(format!("{}/oauth/authorize", self.sso_url))
            .map_err(|e| SsoError::Config(format!("authorize url: {e}")))?;
        let token_url = TokenUrl::new(format!("{}/oauth/token", self.sso_url))
            .map_err(|e| SsoError::Config(format!("token url: {e}")))?;
        let redirect = RedirectUrl::new(self.redirect_uri.clone())
            .map_err(|e| SsoError::Config(format!("redirect uri: {e}")))?;
        Ok(BasicClient::new(ClientId::new(self.client_id.clone()))
            .set_client_secret(ClientSecret::new(self.client_secret.clone()))
            .set_auth_uri(auth_url)
            .set_token_uri(token_url)
            // W-ID expects client credentials in the POST body.
            .set_auth_type(AuthType::RequestBody)
            .set_redirect_uri(redirect))
    }

    /// Build the W-ID authorize URL to redirect the browser to. Returns
    /// `(url, csrf_state)`; persist `csrf_state` (e.g. a short-lived cookie) and
    /// require it to match on the callback.
    pub fn authorize_url(&self) -> Result<(String, String), SsoError> {
        let client = self.oauth_client()?;
        let mut req = client.authorize_url(CsrfToken::new_random);
        for scope in &self.scopes {
            req = req.add_scope(Scope::new(scope.clone()));
        }
        let (url, csrf) = req.url();
        Ok((url.to_string(), csrf.secret().to_string()))
    }

    /// Build a PKCE (S256) authorize URL for public/native clients. Returns
    /// `(url, csrf_state, pkce_verifier)`; persist BOTH `csrf_state` and
    /// `pkce_verifier` (e.g. short-lived cookies) and pass the verifier to
    /// [`SsoConfig::exchange_code_pkce`] on the callback.
    pub fn authorize_url_pkce(&self) -> Result<(String, String, String), SsoError> {
        let client = self.oauth_client()?;
        let (challenge, verifier) = oauth2::PkceCodeChallenge::new_random_sha256();
        let mut req = client
            .authorize_url(CsrfToken::new_random)
            .set_pkce_challenge(challenge);
        for scope in &self.scopes {
            req = req.add_scope(Scope::new(scope.clone()));
        }
        let (url, csrf) = req.url();
        Ok((
            url.to_string(),
            csrf.secret().to_string(),
            verifier.secret().to_string(),
        ))
    }

    /// Deprecated alias of [`SsoConfig::authorize_url_pkce`].
    #[deprecated(note = "renamed to `authorize_url_pkce`")]
    pub fn authorize_url_with_pkce(&self) -> Result<(String, String, String), SsoError> {
        self.authorize_url_pkce()
    }

    /// Exchange an authorization code for tokens and fetch the userinfo profile.
    pub async fn exchange_code(&self, code: &str) -> Result<SsoUser, SsoError> {
        let access_token = self
            .request_access_token(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_id", self.client_id.as_str()),
            ])
            .await?;
        self.fetch_userinfo(&access_token).await
    }

    /// PKCE variant of [`SsoConfig::exchange_code`]: pass the `pkce_verifier`
    /// returned by [`SsoConfig::authorize_url_pkce`].
    pub async fn exchange_code_pkce(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<SsoUser, SsoError> {
        let access_token = self
            .request_access_token(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_id", self.client_id.as_str()),
                ("code_verifier", pkce_verifier),
            ])
            .await?;
        self.fetch_userinfo(&access_token).await
    }

    async fn request_access_token(&self, form: &[(&str, &str)]) -> Result<String, SsoError> {
        let url = format!("{}/oauth/token", self.sso_url);
        let mut form = form.to_vec();
        // Public clients have no secret; an empty secret is still authentication.
        if !self.client_secret.is_empty() {
            form.push(("client_secret", self.client_secret.as_str()));
        }
        let resp = self
            .http_client
            .post(&url)
            .form(&form)
            .send()
            .await
            .map_err(|e| SsoError::TokenExchange(e.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::TokenExchange(e.to_string()))?;
        if !status.is_success() {
            return Err(SsoError::oauth(
                "oauth token exchange",
                status.as_u16(),
                &body,
            ));
        }
        let parsed: serde_json::Value = serde_json::from_str(&body)
            .map_err(|_| SsoError::TokenExchange("parse token response".to_owned()))?;
        parsed
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| SsoError::TokenExchange("no access_token in response".to_owned()))
    }

    /// Fetch + parse the `/oauth/userinfo` profile for a W-ID access token.
    ///
    /// Use this to validate a `Bearer <access_token>` against W-ID and obtain the
    /// full [`SsoUser`] profile — the resource-server / API-token path — without
    /// running the hosted-login code exchange yourself. (The login flow calls
    /// this internally after [`SsoConfig::exchange_code`].)
    pub async fn fetch_userinfo(&self, access_token: &str) -> Result<SsoUser, SsoError> {
        let userinfo_url = format!("{}/oauth/userinfo", self.sso_url);
        let resp = self
            .http_client
            .get(&userinfo_url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        if !status.is_success() {
            return Err(SsoError::oauth("userinfo request", status.as_u16(), &body));
        }
        let user = serde_json::from_str::<SsoUser>(&body)
            .map_err(|_| SsoError::UserInfo("parse userinfo".to_owned()))?;
        if let Some(product) = &user.product {
            product.validate_freshness()?;
        }
        Ok(user)
    }

    /// Ask W-ID for a non-secret authorization decision bound to one exact
    /// project. No project/server secret or caller-selected role is sent.
    pub async fn authorize_project_user(
        &self,
        access_token: &str,
        project_id: &str,
    ) -> Result<ProjectAuthorizationDecision, SsoError> {
        let path = format!(
            "/api/projects/{}/authorize-user",
            urlencode_component(project_id)
        );
        let url = format!("{}{}", self.sso_url, path);
        let resp = self
            .http_client
            .post(&url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|error| SsoError::UserInfo(error.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|error| SsoError::UserInfo(error.to_string()))?;
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "project authorization",
                status: status.as_u16(),
                body,
            });
        }
        serde_json::from_str(&body).map_err(|error| {
            SsoError::UserInfo(format!("parse project authorization: {error}; body={body}"))
        })
    }

    /// Fetch the workspace subscription view for a W-ID access token:
    /// effective tier, plan tier, per-resource usage counters and limits, and
    /// (for workspace-app clients) the product access summary.
    pub async fn fetch_subscription(
        &self,
        access_token: &str,
    ) -> Result<SubscriptionInfo, SsoError> {
        let subscription: SubscriptionInfo = self
            .fetch_oauth_json("/oauth/subscription", access_token)
            .await?;
        if let Some(product) = &subscription.product {
            product.validate_freshness()?;
        }
        Ok(subscription)
    }

    /// Fetch per-app quota allocations (`allocated`/`used` per resource) for a
    /// W-ID access token. Third-party workspace clients are scoped to
    /// themselves; first-party clients may pass `client_id` to read another
    /// app in the workspace.
    pub async fn fetch_app_quotas(
        &self,
        access_token: &str,
        client_id: Option<&str>,
    ) -> Result<AppQuotasInfo, SsoError> {
        let path = match client_id {
            Some(client_id) => format!(
                "/oauth/app-quotas?client_id={}",
                urlencode_component(client_id)
            ),
            None => "/oauth/app-quotas".to_string(),
        };
        let quotas: AppQuotasInfo = self.fetch_oauth_json(&path, access_token).await?;
        if let Some(product) = &quotas.product {
            product.validate_freshness()?;
        }
        Ok(quotas)
    }

    /// Compatibility wrapper: `resource` is retained as the attribution meter,
    /// while `amount` is charged as unified credits.
    pub async fn report_usage(
        &self,
        access_token: &str,
        resource: &str,
        amount: i64,
    ) -> Result<UsageReport, SsoError> {
        self.report_credits(access_token, resource, amount, None)
            .await
    }

    /// Charge unified credits, retaining `meter` only for product attribution.
    /// `source_event_id` makes backend retries idempotent for this user/product.
    pub async fn report_credits(
        &self,
        access_token: &str,
        meter: &str,
        credits: i64,
        source_event_id: Option<&str>,
    ) -> Result<UsageReport, SsoError> {
        let url = format!("{}/oauth/usage/report", self.sso_url);
        let resp = self
            .http_client
            .post(&url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "meter": meter,
                "credits": credits,
                "sourceEventId": source_event_id
            }))
            .send()
            .await
            .map_err(|_| SsoError::UserInfo("usage report request failed".to_owned()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "usage report",
                status: status.as_u16(),
                body: String::new(),
            });
        }
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        let value = serde_json::from_str::<serde_json::Value>(&body)
            .map_err(|_| SsoError::UserInfo("parse usage report".to_owned()))?;
        let has_exact_keys = |value: &serde_json::Value, expected: &[&str]| {
            let Some(object) = value.as_object() else {
                return false;
            };
            object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
        };
        if !has_exact_keys(
            &value,
            &[
                "success",
                "resource",
                "meter",
                "amount",
                "credits",
                "sourceEventId",
                "source_event_id",
                "deduplicated",
                "workspaceId",
                "workspace_id",
                "clientId",
                "client_id",
                "used",
                "limit",
                "windowStart",
                "window_start",
                "resetAt",
                "reset_at",
                "creditWindows",
                "credit_windows",
                "accessRevision",
                "access_revision",
                "evaluatedAt",
                "evaluated_at",
                "effectiveUntil",
                "effective_until",
                "nextRefreshAt",
                "next_refresh_at",
                "product",
                "app",
                "workspace",
                "allowed",
            ],
        ) || !has_exact_keys(
            &value["product"],
            &[
                "tier",
                "used",
                "limit",
                "allowed",
                "windowStart",
                "window_start",
                "resetAt",
                "reset_at",
                "creditWindows",
                "credit_windows",
                "accessRevision",
                "access_revision",
                "evaluatedAt",
                "evaluated_at",
                "effectiveUntil",
                "effective_until",
                "nextRefreshAt",
                "next_refresh_at",
            ],
        ) || !has_exact_keys(
            &value["app"],
            &[
                "used",
                "allocated",
                "windowStart",
                "window_start",
                "resetAt",
                "reset_at",
                "allowed",
            ],
        ) || !has_exact_keys(
            &value["workspace"],
            &[
                "used",
                "limit",
                "windowStart",
                "window_start",
                "resetAt",
                "reset_at",
                "allowed",
            ],
        ) {
            return Err(SsoError::UserInfo("parse usage report".to_owned()));
        }
        let valid_counter = |value: Option<&serde_json::Value>, limit_key: &str| {
            value.is_some_and(|value| {
                value
                    .get("used")
                    .and_then(serde_json::Value::as_i64)
                    .is_some()
                    && value
                        .get("allowed")
                        .and_then(serde_json::Value::as_bool)
                        .is_some()
                    && value
                        .get(limit_key)
                        .and_then(serde_json::Value::as_i64)
                        .is_some()
                    && value
                        .get("window_start")
                        .and_then(serde_json::Value::as_i64)
                        .is_some()
                    && value
                        .get("reset_at")
                        .and_then(serde_json::Value::as_i64)
                        .is_some()
            })
        };
        let valid_product = value.get("product").is_some_and(|product| {
            product
                .get("tier")
                .and_then(serde_json::Value::as_str)
                .is_some()
                && product
                    .get("allowed")
                    .and_then(serde_json::Value::as_bool)
                    .is_some()
                && [
                    "used",
                    "limit",
                    "window_start",
                    "reset_at",
                    "access_revision",
                    "evaluated_at",
                    "effective_until",
                    "next_refresh_at",
                ]
                .iter()
                .all(|key| {
                    product
                        .get(*key)
                        .and_then(serde_json::Value::as_i64)
                        .is_some()
                })
                && product
                    .get("credit_windows")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|windows| !windows.is_empty())
        });
        if value.get("success").and_then(serde_json::Value::as_bool) != Some(true)
            || value.get("resource").and_then(serde_json::Value::as_str) != Some("credits")
            || value.get("meter").and_then(serde_json::Value::as_str) != Some(meter)
            || value.get("amount").and_then(serde_json::Value::as_i64) != Some(credits)
            || value.get("credits").and_then(serde_json::Value::as_i64) != Some(credits)
            || value
                .get("source_event_id")
                .and_then(serde_json::Value::as_str)
                != source_event_id
            || value
                .get("workspace_id")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty)
            || value
                .get("client_id")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty)
            || value
                .get("allowed")
                .and_then(serde_json::Value::as_bool)
                .is_none()
            || [
                "used",
                "limit",
                "window_start",
                "reset_at",
                "access_revision",
                "evaluated_at",
                "effective_until",
                "next_refresh_at",
            ]
            .iter()
            .any(|key| {
                value
                    .get(*key)
                    .and_then(serde_json::Value::as_i64)
                    .is_none()
            })
            || !valid_counter(value.get("app"), "allocated")
            || !valid_counter(value.get("workspace"), "limit")
            || !valid_product
        {
            return Err(SsoError::UserInfo("parse usage report".to_owned()));
        }
        let product = value.get("product").expect("validated product");
        let product_allowed = product
            .get("allowed")
            .and_then(serde_json::Value::as_bool)
            .expect("validated product allowed");
        let app_allowed = value["app"]["allowed"]
            .as_bool()
            .expect("validated app allowed");
        let workspace_allowed = value["workspace"]["allowed"]
            .as_bool()
            .expect("validated workspace allowed");
        let evaluated_at = product["evaluated_at"]
            .as_i64()
            .expect("validated evaluated_at");
        if value["workspaceId"] != value["workspace_id"]
            || value["clientId"] != value["client_id"]
            || value["amount"] != value["credits"]
            || value["sourceEventId"] != value["source_event_id"]
            || value["windowStart"] != value["window_start"]
            || value["resetAt"] != value["reset_at"]
            || value["creditWindows"] != value["credit_windows"]
            || value["accessRevision"] != value["access_revision"]
            || value["evaluatedAt"] != value["evaluated_at"]
            || value["effectiveUntil"] != value["effective_until"]
            || value["nextRefreshAt"] != value["next_refresh_at"]
            || product["accessRevision"] != product["access_revision"]
            || product["evaluatedAt"] != product["evaluated_at"]
            || product["effectiveUntil"] != product["effective_until"]
            || product["nextRefreshAt"] != product["next_refresh_at"]
            || product["windowStart"] != product["window_start"]
            || product["resetAt"] != product["reset_at"]
            || product["creditWindows"] != product["credit_windows"]
            || value["app"]["windowStart"] != value["app"]["window_start"]
            || value["app"]["resetAt"] != value["app"]["reset_at"]
            || value["workspace"]["windowStart"] != value["workspace"]["window_start"]
            || value["workspace"]["resetAt"] != value["workspace"]["reset_at"]
            || product["access_revision"].as_i64().unwrap_or(0) < 1
            || evaluated_at < 1
            || product["effective_until"].as_i64().unwrap_or(0) < evaluated_at
            || product["next_refresh_at"].as_i64().unwrap_or(0) <= evaluated_at
            || value["used"] != product["used"]
            || value["limit"] != product["limit"]
            || value["window_start"] != product["window_start"]
            || value["reset_at"] != product["reset_at"]
            || value["credit_windows"] != product["credit_windows"]
            || value["access_revision"] != product["access_revision"]
            || value["evaluated_at"] != product["evaluated_at"]
            || value["effective_until"] != product["effective_until"]
            || value["next_refresh_at"] != product["next_refresh_at"]
            || value["allowed"].as_bool()
                != Some(product_allowed && app_allowed && workspace_allowed)
        {
            return Err(SsoError::UserInfo("parse usage report".to_owned()));
        }
        serde_json::from_value::<UsageReport>(value)
            .map_err(|_| SsoError::UserInfo("parse usage report".to_owned()))
    }

    /// Shared GET-with-bearer JSON fetch for the `/oauth/*` read endpoints.
    async fn fetch_oauth_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        access_token: &str,
    ) -> Result<T, SsoError> {
        let url = format!("{}{}", self.sso_url, path);
        let resp = self
            .http_client
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "oauth read",
                status: status.as_u16(),
                body: String::new(),
            });
        }
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        serde_json::from_str::<T>(&body).map_err(|_| SsoError::UserInfo(format!("parse {path}")))
    }

    /// Resource-server token introspection (RFC 7662). Validates a bearer
    /// `token` against `{sso_url}/oauth/introspect` using this client's
    /// credentials. For APIs that *accept* W-ID-issued access tokens rather
    /// than running the hosted-login flow themselves.
    pub async fn introspect_token(&self, token: &str) -> Result<Introspection, SsoError> {
        let url = format!("{}/oauth/introspect", self.sso_url);
        let resp = self
            .http_client
            .post(&url)
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[("token", token)])
            .send()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::UserInfo(e.to_string()))?;
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "introspect",
                status: status.as_u16(),
                body,
            });
        }
        serde_json::from_str::<Introspection>(&body)
            .map_err(|e| SsoError::UserInfo(format!("parse introspection: {e}; body={body}")))
    }

    /// Begin the RFC 8628 device-authorization flow: `POST
    /// /oauth/device_authorization` with this client's `client_id` and scopes.
    /// Show the returned `user_code` + `verification_uri` to the user, then poll
    /// [`SsoConfig::poll_device_token`] with the `device_code` until it resolves.
    /// For CLI / headless clients that cannot host a redirect URI.
    pub async fn device_authorization(&self) -> Result<DeviceAuth, SsoError> {
        let url = format!("{}/oauth/device_authorization", self.sso_url);
        let scope = self.scopes.join(" ");
        let resp = self
            .http_client
            .post(&url)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("scope", scope.as_str()),
            ])
            .send()
            .await
            .map_err(|e| SsoError::TokenExchange(e.to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SsoError::TokenExchange(e.to_string()))?;
        if !status.is_success() {
            return Err(SsoError::HttpStatus {
                operation: "device authorization",
                status: status.as_u16(),
                body,
            });
        }
        serde_json::from_str::<DeviceAuth>(&body).map_err(|e| {
            SsoError::TokenExchange(format!("parse device_authorization: {e}; body={body}"))
        })
    }

    /// Poll the token endpoint once during the device flow (grant
    /// `urn:ietf:params:oauth:grant-type:device_code`). Returns
    /// [`DeviceTokenPoll::Pending`] while the user has not approved (with the
    /// RFC 8628 `next_interval`, including `slow_down` back-off),
    /// [`DeviceTokenPoll::Complete`] with the access token on success, and
    /// [`DeviceTokenPoll::Denied`] when the code expired or was rejected.
    ///
    /// Callers that drive the loop themselves must wait `next_interval` seconds
    /// before the next poll. Prefer [`SsoConfig::poll_device_token_until`] when
    /// you want the SDK to run the loop.
    pub async fn poll_device_token(&self, device_code: &str) -> Result<DeviceTokenPoll, SsoError> {
        self.poll_device_token_interval(device_code, DEFAULT_DEVICE_POLL_INTERVAL)
            .await
    }

    /// Single device-flow poll using an explicit current interval so `slow_down`
    /// can bump the next wait.
    pub async fn poll_device_token_interval(
        &self,
        device_code: &str,
        interval: u64,
    ) -> Result<DeviceTokenPoll, SsoError> {
        let url = format!("{}/oauth/token", self.sso_url);
        let resp = self
            .http_client
            .post(&url)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device_code),
                ("client_id", self.client_id.as_str()),
            ])
            .send()
            .await
            .map_err(|e| SsoError::TokenExchange(e.to_string()))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let parsed: serde_json::Value =
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);

        let access_token = parsed.get("access_token").and_then(|v| v.as_str());
        let error = parsed.get("error").and_then(|v| v.as_str());
        let reply = DeviceTokenResponse {
            http_ok: status.is_success(),
            access_token,
            error,
        };

        let interval = if interval == 0 {
            DEFAULT_DEVICE_POLL_INTERVAL
        } else {
            interval
        };
        let decision = device_poll_decision(&reply, interval);
        match decision.action {
            DevicePollAction::Done => Ok(DeviceTokenPoll::Complete {
                access_token: access_token.unwrap_or_default().to_string(),
            }),
            DevicePollAction::Wait => Ok(DeviceTokenPoll::Pending {
                next_interval: decision.next_interval,
            }),
            DevicePollAction::Error => match error {
                Some("expired_token") | Some("access_denied") | Some("invalid_grant") => {
                    Ok(DeviceTokenPoll::Denied)
                }
                _ => Err(SsoError::oauth("device token poll", status.as_u16(), &body)),
            },
        }
    }

    /// Drive the RFC 8628 token-polling loop until it completes, is denied, or
    /// the `expires_in` deadline is exceeded (then [`SsoError`]). Honors
    /// `authorization_pending` / `slow_down` and defaults a missing/zero
    /// interval to 5 seconds.
    pub async fn poll_device_token_until(
        &self,
        device_auth: &DeviceAuth,
    ) -> Result<DeviceTokenPoll, SsoError> {
        let mut interval = if device_auth.interval == 0 {
            DEFAULT_DEVICE_POLL_INTERVAL
        } else {
            device_auth.interval
        };
        let deadline = Instant::now() + Duration::from_secs(device_auth.expires_in);
        loop {
            if Instant::now() >= deadline {
                return Err(SsoError::TokenExchange(
                    "device token poll timed out: expires_in deadline exceeded".to_owned(),
                ));
            }
            match self
                .poll_device_token_interval(&device_auth.device_code, interval)
                .await?
            {
                DeviceTokenPoll::Complete { access_token } => {
                    return Ok(DeviceTokenPoll::Complete { access_token });
                }
                DeviceTokenPoll::Denied => return Ok(DeviceTokenPoll::Denied),
                DeviceTokenPoll::Pending { next_interval } => {
                    interval = next_interval;
                    if Instant::now() + Duration::from_secs(interval) > deadline {
                        return Err(SsoError::TokenExchange(
                            "device token poll timed out: expires_in deadline exceeded".to_owned(),
                        ));
                    }
                    tokio::time::sleep(Duration::from_secs(interval)).await;
                }
            }
        }
    }

    /// Sign a local session token (JWT, HS256) for the authenticated user.
    /// Store it as an `HttpOnly`, `Secure` cookie.
    pub fn issue_session(&self, user: &SsoUser) -> Result<String, SsoError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let session = SsoSession {
            sub: user.sub.clone(),
            login: user.username(),
            is_admin: user.is_platform_admin,
            exp: now + self.session_days * 24 * 60 * 60,
        };
        self.sign_session_claims(&session)
    }

    /// Verify and decode a session token. Returns `None` for missing, malformed,
    /// or expired tokens. Clock skew of [`SESSION_CLOCK_SKEW_LEEWAY_SECS`] is
    /// tolerated so a token that just expired still verifies.
    pub fn verify_session(&self, token: &str) -> Option<SsoSession> {
        decode::<SsoSession>(
            token,
            &DecodingKey::from_secret(self.jwt_secret.as_bytes()),
            &session_jwt_validation(),
        )
        .ok()
        .map(|data| data.claims)
    }

    /// Sign arbitrary session claims (HMAC-SHA256) with the project's
    /// `jwt_secret`. For products whose session carries more than
    /// [`SsoSession`] (profile fields, re-auth markers, …): define your own
    /// `Serialize` claims (include an `exp` unix-seconds field) and sign them
    /// here instead of hand-rolling `jsonwebtoken`. Pairs with
    /// [`SsoConfig::verify_session_claims`].
    pub fn sign_session_claims<T: Serialize>(&self, claims: &T) -> Result<String, SsoError> {
        ensure_session_crypto_provider();
        encode(
            &Header::new(Algorithm::HS256),
            claims,
            &EncodingKey::from_secret(self.jwt_secret.as_bytes()),
        )
        .map_err(|e| SsoError::Session(e.to_string()))
    }

    /// Verify + decode arbitrary session claims signed by
    /// [`SsoConfig::sign_session_claims`]. Returns `None` for missing,
    /// malformed, wrong-secret, or expired tokens (the claims type must carry
    /// an `exp` field; expired `exp` is rejected by default).
    pub fn verify_session_claims<T: serde::de::DeserializeOwned>(&self, token: &str) -> Option<T> {
        decode::<T>(
            token,
            &DecodingKey::from_secret(self.jwt_secret.as_bytes()),
            &session_jwt_validation(),
        )
        .ok()
        .map(|data| data.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> SsoConfig {
        SsoConfig::new(
            "https://auth.example.com",
            "client-abc",
            "secret-xyz",
            "https://app.example.com/auth/callback",
            "test-jwt-secret",
        )
    }

    #[test]
    fn authorize_url_includes_client_and_scopes() {
        let (url, csrf) = test_config().authorize_url().expect("authorize url");
        assert!(url.starts_with("https://auth.example.com/oauth/authorize"));
        assert!(url.contains("client_id=client-abc"));
        assert!(url.contains("scope=openid")); // scopes joined
        assert!(url.contains("workspace"));
        assert!(!csrf.is_empty());
    }

    #[test]
    fn with_redirect_uri_builds_authorize_url_for_current_hostname() {
        let cfg = test_config().with_redirect_uri("https://app.example.invalid/auth/callback");
        let (url, _) = cfg.authorize_url().expect("authorize url");

        assert!(url.contains("redirect_uri=https%3A%2F%2Fapp.example.invalid%2Fauth%2Fcallback"));
    }

    #[test]
    fn session_round_trip() {
        let cfg = test_config();
        let user = SsoUser {
            sub: "user_1".into(),
            workspace_id: None,
            login: Some("ada".into()),
            email: Some("ada@example.com".into()),
            name: None,
            picture: None,
            role: None,
            is_platform_admin: true,
            workspaces: vec![],
            demo_workspaces: vec![],
            tier: None,
            workspace_tier: None,
            product: None,
            quotas: Default::default(),
            entitlements: vec![],
        };
        let token = cfg.issue_session(&user).expect("issue");
        let header = jsonwebtoken::decode_header(&token).expect("JWT header");
        assert_eq!(header.alg, Algorithm::HS256);
        let session = cfg.verify_session(&token).expect("verify");
        assert_eq!(session.sub, "user_1");
        assert_eq!(session.login, "ada");
        assert!(session.is_admin);
    }

    #[test]
    fn verify_rejects_garbage_and_wrong_secret() {
        let cfg = test_config();
        assert!(cfg.verify_session("not-a-jwt").is_none());

        let user = SsoUser {
            sub: "u".into(),
            workspace_id: None,
            login: None,
            email: None,
            name: None,
            picture: None,
            role: None,
            is_platform_admin: false,
            workspaces: vec![],
            demo_workspaces: vec![],
            tier: None,
            workspace_tier: None,
            product: None,
            quotas: Default::default(),
            entitlements: vec![],
        };
        let token = cfg.issue_session(&user).unwrap();
        let other = SsoConfig::new("https://a", "c", "s", "https://r/cb", "DIFFERENT-secret");
        assert!(other.verify_session(&token).is_none());

        // Algorithm selection is part of the W-ID cookie contract. A token
        // signed with the same secret but a different HMAC algorithm must not
        // be accepted (prevents algorithm-confusion regressions while crypto
        // providers change underneath jsonwebtoken).
        let hs384_token = encode(
            &Header::new(Algorithm::HS384),
            &SsoSession {
                sub: "u".into(),
                login: "u".into(),
                is_admin: false,
                exp: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    + 3600,
            },
            &EncodingKey::from_secret(b"test-jwt-secret"),
        )
        .expect("HS384 fixture");
        assert!(cfg.verify_session(&hs384_token).is_none());
    }

    #[test]
    fn username_falls_back_through_login_email_sub() {
        let mut user = SsoUser {
            sub: "user_sub".into(),
            workspace_id: None,
            login: Some("  ".into()),
            email: Some("ada@example.com".into()),
            name: None,
            picture: None,
            role: None,
            is_platform_admin: false,
            workspaces: vec![],
            demo_workspaces: vec![],
            tier: None,
            workspace_tier: None,
            product: None,
            quotas: Default::default(),
            entitlements: vec![],
        };
        assert_eq!(user.username(), "ada"); // blank login -> email local-part
        user.email = None;
        assert_eq!(user.username(), "user_sub"); // no email -> subject id
        user.login = Some("ada-gh".into());
        assert_eq!(user.username(), "ada-gh"); // login wins
    }

    #[test]
    fn userinfo_parses_wid_payload_with_workspaces() {
        let body = serde_json::json!({
            "sub": "user_abc",
            "workspace_id": "ws_t",
            "email": "ada@example.com",
            "name": "Ada",
            "login": "ada",
            "is_platform_admin": true,
            "workspaces": [
                { "id": "ws_p", "name": "Ada", "workspace_type": "personal", "role": "owner", "tier": "free" },
                { "id": "ws_t", "name": "Team", "workspace_type": "org", "role": "member", "tier": "enterprise" }
            ]
        })
        .to_string();
        let user: SsoUser = serde_json::from_str(&body).expect("parse");
        assert_eq!(user.sub, "user_abc");
        assert_eq!(user.workspace_id.as_deref(), Some("ws_t"));
        assert!(user.is_platform_admin);
        assert_eq!(user.workspaces.len(), 2);
        assert_eq!(user.workspaces[1].workspace_type, "org");
        assert_eq!(user.workspaces[1].tier, "enterprise");
    }

    #[test]
    fn userinfo_tolerates_thin_payload() {
        let user: SsoUser =
            serde_json::from_str(r#"{ "sub": "u", "email": "u@e.com" }"#).expect("parse");
        assert!(user.login.is_none());
        assert!(user.workspace_id.is_none());
        assert!(!user.is_platform_admin);
        assert!(user.workspaces.is_empty());
    }

    #[test]
    fn product_access_requires_revision_and_freshness_contract() {
        let valid = serde_json::json!({
            "workspace_id": "ws-1",
            "client_id": "client-1",
            "access_revision": 7,
            "generation": 7,
            "evaluated_at": 100,
            "effective_until": 200,
            "next_refresh_at": 150,
            "tier": "member",
            "base_tier": "free",
            "limits": {"credits": 1000},
            "credit_policies": [],
            "base_plan_activated": true,
            "base_plan_offer": {
                "tier_key": "free",
                "billing_interval": "month",
                "currency": "USD",
                "list_price_minor": 1900,
                "discount_minor": 1900,
                "amount_due_minor": 0,
                "price_revision": 1,
                "price_effective_at": 100,
                "price_variable": true,
                "promotion_code": "WID-BASE-LAUNCH",
                "promotion_discount_bps": 10000,
                "promotion_issued_at": 100,
                "activation_method": "github_identity",
                "promotion_valid_until": null,
                "promotion_terms_version": 3,
                "auto_applied": true,
                "activated": true,
                "follow_required": false,
                "positive_price_requires_acceptance": true,
                "paid_renewal_authorized": false,
                "terms_url": "/terms"
            },
            "entitlements": [],
            "rules": []
        });
        let access: ProductAccess = serde_json::from_value(valid.clone()).expect("valid product");
        access.validate_freshness().expect("freshness contract");
        assert_eq!(
            access
                .base_plan_offer
                .as_ref()
                .and_then(|offer| offer.promotion_code.as_deref()),
            Some("WID-BASE-LAUNCH")
        );

        let mut missing_revision = valid.clone();
        missing_revision
            .as_object_mut()
            .expect("object")
            .remove("access_revision");
        assert!(serde_json::from_value::<ProductAccess>(missing_revision).is_err());

        let mut unauthorized_paid_renewal = valid.clone();
        unauthorized_paid_renewal["base_plan_offer"]["paid_renewal_authorized"] =
            serde_json::json!(true);
        let access: ProductAccess =
            serde_json::from_value(unauthorized_paid_renewal).expect("typed product quote");
        assert!(access.validate_freshness().is_err());

        let mut mismatched_activation = valid.clone();
        mismatched_activation["base_plan_activated"] = serde_json::json!(false);
        let access: ProductAccess =
            serde_json::from_value(mismatched_activation).expect("typed product activation");
        assert!(access.validate_freshness().is_err());

        let mut mismatched_generation = valid;
        mismatched_generation["generation"] = serde_json::json!(6);
        let access: ProductAccess =
            serde_json::from_value(mismatched_generation).expect("typed product");
        assert!(access.validate_freshness().is_err());
    }

    // --- resolve_secret_var / from_env env-var handling -------------------
    // These mutate process env, so they share a mutex to run serially. Live
    // vault resolution needs a server, so (like credential_ref.rs) we only
    // exercise the offline paths: plaintext fallback and the missing-env error.
    use std::sync::Mutex;
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const SECRET_VARS: &[&str] = &["W_ID_CLIENT_SECRET", "SSO_CLIENT_SECRET", "JWT_SECRET"];
    const PLAIN_VARS: &[&str] = &[
        "W_ID_CLIENT_ID",
        "W_ID_REDIRECT_URI",
        "W_ID_SSO_URL",
        "W_ID_BASE_URL",
        "W_ID_SCOPES",
        "W_ID_SESSION_DAYS",
        "SSO_CLIENT_ID",
        "SSO_REDIRECT_URI",
        "SSO_URL",
        "SSO_SCOPES",
        "SSO_SESSION_DAYS",
        "W_ID_URL",
        "W_ID_API_KEY",
    ];

    fn clear_all_sso_env() {
        for v in SECRET_VARS {
            std::env::remove_var(v);
            std::env::remove_var(format!("{v}_REF"));
        }
        for v in PLAIN_VARS {
            std::env::remove_var(v);
        }
    }

    #[test]
    fn resolve_secret_var_uses_plaintext_when_ref_unset() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var("W_ID_CLIENT_SECRET", "plain-secret-value");
        let got = resolve_secret_var("W_ID_CLIENT_SECRET").expect("plaintext env");
        assert_eq!(got, "plain-secret-value");
        clear_all_sso_env();
    }

    #[test]
    fn resolve_secret_var_missing_everything_is_missing_env() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        match resolve_secret_var("JWT_SECRET") {
            Err(SsoError::MissingEnv("JWT_SECRET")) => {}
            other => panic!("expected MissingEnv(JWT_SECRET), got {other:?}"),
        }
        clear_all_sso_env();
    }

    #[test]
    fn resolve_secret_var_ref_without_api_key_is_config_error() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var(
            "W_ID_CLIENT_SECRET_REF",
            "w-id://workspace/ws_platform/secret/x__W_ID_CLIENT_SECRET",
        );
        // No W_ID_API_KEY -> clear config error, never a fall-through.
        match resolve_secret_var("W_ID_CLIENT_SECRET") {
            Err(SsoError::Config(msg)) => assert!(msg.contains("W_ID_API_KEY")),
            other => panic!("expected Config error about W_ID_API_KEY, got {other:?}"),
        }
        clear_all_sso_env();
    }

    #[test]
    fn project_config_resolve_url_trims_base_and_encodes_environment() {
        assert_eq!(
            project_config_resolve_url(
                "https://auth.example.com/",
                "ws_platform",
                "radar",
                "staging env"
            ),
            "https://auth.example.com/api/workspaces/ws_platform/projects/radar/config/resolve?environment=staging%20env"
        );
    }

    #[test]
    fn from_env_works_with_plaintext_secrets() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var("W_ID_CLIENT_ID", "client-abc");
        std::env::set_var("W_ID_CLIENT_SECRET", "secret-xyz");
        std::env::set_var("W_ID_REDIRECT_URI", "https://app.example.com/auth/callback");
        std::env::set_var("JWT_SECRET", "jwt-secret-value");
        let cfg = SsoConfig::from_env().expect("from_env with plaintext secrets");
        assert_eq!(cfg.client_id, "client-abc");
        assert_eq!(cfg.client_secret, "secret-xyz");
        assert_eq!(cfg.jwt_secret, "jwt-secret-value");
        clear_all_sso_env();
    }

    #[test]
    fn from_env_uses_w_id_names_even_when_legacy_sso_names_exist() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var("SSO_CLIENT_ID", "legacy-client");
        std::env::set_var("SSO_CLIENT_SECRET", "legacy-secret");
        std::env::set_var(
            "SSO_REDIRECT_URI",
            "https://legacy.example.com/auth/callback",
        );
        std::env::set_var("SSO_URL", "https://legacy-auth.example.com");
        std::env::set_var("SSO_SCOPES", "openid legacy");
        std::env::set_var("SSO_SESSION_DAYS", "3");
        std::env::set_var("W_ID_CLIENT_ID", "w-id-client");
        std::env::set_var("W_ID_CLIENT_SECRET", "w-id-secret");
        std::env::set_var("W_ID_REDIRECT_URI", "https://app.example.com/auth/callback");
        std::env::set_var("W_ID_SSO_URL", "https://auth.example.com");
        std::env::set_var("W_ID_SCOPES", "openid profile workspace");
        std::env::set_var("W_ID_SESSION_DAYS", "9");
        std::env::set_var("JWT_SECRET", "jwt-secret-value");

        let cfg = SsoConfig::from_env().expect("from_env with W-ID aliases");

        assert_eq!(cfg.client_id, "w-id-client");
        assert_eq!(cfg.client_secret, "w-id-secret");
        assert_eq!(cfg.redirect_uri, "https://app.example.com/auth/callback");
        assert_eq!(cfg.sso_url, "https://auth.example.com");
        assert_eq!(cfg.scopes, ["openid", "profile", "workspace"]);
        assert_eq!(cfg.session_days, 9);
        clear_all_sso_env();
    }

    #[test]
    fn from_env_missing_secret_is_missing_env() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var("W_ID_CLIENT_ID", "client-abc");
        std::env::set_var("W_ID_REDIRECT_URI", "https://app.example.com/auth/callback");
        std::env::set_var("SSO_CLIENT_SECRET", "legacy-secret");
        std::env::set_var("JWT_SECRET", "jwt-secret-value");
        // W_ID_CLIENT_SECRET (and its _REF) unset. Note SsoConfig has no Debug
        // (deliberate — keeps secrets out of logs), so match only the Err arm.
        match SsoConfig::from_env() {
            Err(SsoError::MissingEnv("W_ID_CLIENT_SECRET")) => {}
            Err(other) => panic!("expected MissingEnv(W_ID_CLIENT_SECRET), got {other:?}"),
            Ok(_) => panic!("expected MissingEnv(W_ID_CLIENT_SECRET), got Ok"),
        }
        clear_all_sso_env();
    }

    #[test]
    fn from_env_ignores_legacy_sso_names() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var("SSO_CLIENT_ID", "legacy-client");
        std::env::set_var("SSO_CLIENT_SECRET", "legacy-secret");
        std::env::set_var(
            "SSO_REDIRECT_URI",
            "https://legacy.example.com/auth/callback",
        );
        std::env::set_var("SSO_URL", "https://legacy-auth.example.com");
        std::env::set_var("JWT_SECRET", "jwt-secret-value");

        match SsoConfig::from_env() {
            Err(SsoError::MissingEnv("W_ID_CLIENT_ID")) => {}
            Err(other) => panic!("expected MissingEnv(W_ID_CLIENT_ID), got {other:?}"),
            Ok(_) => panic!("expected MissingEnv(W_ID_CLIENT_ID), got Ok"),
        }
        clear_all_sso_env();
    }

    // --- generic session claims (apps with richer-than-SsoSession sessions) --
    #[test]
    fn sign_and_verify_custom_session_claims_round_trip() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct AppClaims {
            sub: String,
            email: String,
            reauth_purpose: Option<String>,
            exp: usize,
        }
        let cfg = test_config();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;
        let claims = AppClaims {
            sub: "u1".into(),
            email: "a@b.com".into(),
            reauth_purpose: Some("delete".into()),
            exp: now + 3600,
        };
        let token = cfg.sign_session_claims(&claims).expect("sign");
        let decoded: AppClaims = cfg.verify_session_claims(&token).expect("verify");
        assert_eq!(decoded, claims);
        // expired claims rejected (exp well past the 60s default leeway)
        let etoken = cfg
            .sign_session_claims(&AppClaims {
                sub: "u1".into(),
                email: "a@b.com".into(),
                reauth_purpose: None,
                exp: now - 120,
            })
            .unwrap();
        assert!(cfg.verify_session_claims::<AppClaims>(&etoken).is_none());
        // wrong secret rejected
        let other = SsoConfig::new("https://a", "c", "s", "https://r/cb", "DIFFERENT");
        assert!(other.verify_session_claims::<AppClaims>(&token).is_none());
    }

    // --- PKCE authorize url (tunnel-star and other PKCE clients) -------------
    #[test]
    fn authorize_url_pkce_includes_challenge_and_verifier() {
        let (url, state, verifier) = test_config().authorize_url_pkce().expect("pkce url");
        assert!(url.starts_with("https://auth.example.com/oauth/authorize"));
        assert!(url.contains("code_challenge="));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(!state.is_empty());
        assert!(verifier.len() >= 43); // RFC 7636 minimum verifier length
    }

    #[test]
    #[allow(deprecated)]
    fn authorize_url_with_pkce_aliases_authorize_url_pkce() {
        let (url, _, verifier) = test_config()
            .authorize_url_with_pkce()
            .expect("deprecated alias");
        assert!(url.contains("code_challenge_method=S256"));
        assert!(verifier.len() >= 43);
    }

    #[test]
    fn device_auth_defaults_omitted_interval_to_five() {
        let da: DeviceAuth = serde_json::from_str(
            r#"{"device_code":"d","user_code":"u","verification_uri":"https://x","expires_in":600}"#,
        )
        .expect("parse");
        assert_eq!(da.interval, 5);
    }

    #[test]
    fn from_env_ignores_legacy_sso_scopes() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_all_sso_env();
        std::env::set_var("W_ID_CLIENT_ID", "w-id-client");
        std::env::set_var("W_ID_CLIENT_SECRET", "w-id-secret");
        std::env::set_var("W_ID_REDIRECT_URI", "https://app.example.com/auth/callback");
        std::env::set_var("JWT_SECRET", "jwt-secret-value");
        std::env::set_var("SSO_SCOPES", "openid legacy");
        let cfg = SsoConfig::from_env().expect("from_env");
        assert_eq!(cfg.scopes, default_scopes());
        clear_all_sso_env();
    }
}
