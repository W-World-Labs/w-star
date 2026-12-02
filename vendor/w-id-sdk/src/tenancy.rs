//! Tenancy primitives shared across every W-series SaaS product.
//!
//! W-ID owns the canonical `workspaces` + `workspace_members` tables.
//! Each downstream product mirrors a slim subset locally so it can enforce
//! ACL on every request without an extra round-trip to W-ID. This
//! module provides the *shape* of that mirror plus the pure-logic
//! primitives (Identity, Principal, can_access). The DB plumbing stays in
//! each project — this SDK does not impose a particular Postgres / SQLite
//! / sqlx / diesel client.
//!
//! ## Recommended product integration
//!
//! 1. Embed [`RECOMMENDED_SCHEMA`] into your `INIT_SQL` (or migrations).
//! 2. In `/auth/callback`, after `SsoConfig::exchange_code(...)` returns an
//!    `SsoUser`, call [`Membership::from_user`] and upsert each row into
//!    the mirror table.
//! 3. On every request, after `require_session(...)` yields a
//!    [`crate::SsoSession`], query the mirror for the user's
//!    `workspace_id`s and build an [`Identity`].
//! 4. Resolve a [`Principal`] (Service vs User), then check ACL with
//!    [`Principal::can_read`] (reads) / [`Principal::can_write`] (mutations).
//!    `can_access` remains as a deprecated alias of `can_write`.
//!
//! ## ACL semantics
//!
//! - **Service principal**: blanket access (it's a trusted backend caller).
//! - **User principal** (write — [`Principal::can_write`]):
//!     - admin (`is_admin`) → blanket access
//!     - resource has a `workspace_id` and the user is a member of it → access
//!     - resource has an `owner_user_id` matching the user's `sub` → access
//!     - otherwise → denied
//! - **User principal** (read — [`Principal::can_read`]): everything
//!   `can_write` grants, **plus** read-only visibility when the resource's
//!   `workspace_id` is one of the user's demo workspaces. Demo workspaces
//!   come from the userinfo `demo_workspaces` claim and are never mirrored.
//!
//! "Denied" should surface as **404, not 403**, so consumers don't leak
//! existence ("project doesn't exist OR you can't see it" indistinguishably).

use serde::{Deserialize, Serialize};

use crate::{SsoSession, SsoUser};

/// Workspace-member mirror schema. Embed verbatim in the product's
/// `INIT_SQL` (or run as a one-shot migration). Idempotent.
///
/// Columns map 1:1 to fields produced by [`Membership::from_user`].
pub const RECOMMENDED_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS workspace_members (
    user_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    workspace_name TEXT,
    workspace_type TEXT,
    role TEXT NOT NULL DEFAULT 'member',
    tier TEXT NOT NULL DEFAULT 'free',
    synced_at TEXT NOT NULL,
    PRIMARY KEY (user_id, workspace_id)
);
CREATE INDEX IF NOT EXISTS idx_workspace_members_user
ON workspace_members(user_id);
CREATE INDEX IF NOT EXISTS idx_workspace_members_workspace
ON workspace_members(workspace_id);
"#;

/// One row of the local `workspace_members` mirror. Build via
/// [`Membership::from_user`] from a freshly-exchanged `SsoUser` and upsert
/// at `/auth/callback`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Membership {
    pub user_id: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub workspace_type: String,
    pub role: String,
    pub tier: String,
}

impl Membership {
    /// Build the membership rows that should exist for this user after a
    /// successful `/auth/callback`. Returns an empty vec when the user
    /// has no workspaces (e.g., the SSO client doesn't have the
    /// `workspace` scope).
    pub fn from_user(user: &SsoUser) -> Vec<Self> {
        user.workspaces
            .iter()
            .map(|ws| Membership {
                user_id: user.sub.clone(),
                workspace_id: ws.id.clone(),
                workspace_name: ws.name.clone(),
                workspace_type: ws.workspace_type.clone(),
                role: if ws.role.is_empty() {
                    "member".into()
                } else {
                    ws.role.clone()
                },
                tier: ws.tier.clone(),
            })
            .collect()
    }
}

/// A user's request-time identity: their session sub + the workspaces the
/// product's local mirror knows about. Build from a [`SsoSession`] plus the
/// `workspace_id`s loaded from `workspace_members`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Identity {
    pub sub: String,
    pub login: String,
    pub is_admin: bool,
    pub workspaces: Vec<String>,
    /// Demo workspace ids the user may **read** (but not write) without being
    /// a member. These come straight from the userinfo `demo_workspaces`
    /// claim and are intentionally NOT mirrored into `workspace_members` —
    /// there is no new mirror column. Populate at request time from the
    /// freshly-exchanged `SsoUser`'s `demo_workspaces` (see
    /// [`Identity::from_session_with_demo`]). Grants read access via
    /// [`Principal::can_read`]; never grants write.
    #[serde(default)]
    pub demo_workspaces: Vec<String>,
}

impl Identity {
    /// Compose an Identity from a verified session and the workspace ids
    /// the product's mirror table holds for that session's `sub`.
    ///
    /// Back-compat: this leaves `demo_workspaces` empty. Use
    /// [`Identity::from_session_with_demo`] to also carry the read-only demo
    /// workspaces from the userinfo claim.
    pub fn from_session(session: &SsoSession, workspaces: Vec<String>) -> Self {
        Self {
            sub: session.sub.clone(),
            login: session.login.clone(),
            is_admin: session.is_admin,
            workspaces,
            demo_workspaces: Vec::new(),
        }
    }

    /// Like [`Identity::from_session`] but also carries the demo workspace ids
    /// (read-only visibility). Pass the `demo_workspaces[].id`s from the
    /// userinfo payload.
    pub fn from_session_with_demo(
        session: &SsoSession,
        workspaces: Vec<String>,
        demo_workspaces: Vec<String>,
    ) -> Self {
        Self {
            sub: session.sub.clone(),
            login: session.login.clone(),
            is_admin: session.is_admin,
            workspaces,
            demo_workspaces,
        }
    }

    pub fn is_member_of(&self, workspace_id: &str) -> bool {
        self.workspaces.iter().any(|w| w == workspace_id)
    }

    /// True iff `workspace_id` is one of the user's read-only demo workspaces.
    pub fn is_demo_of(&self, workspace_id: &str) -> bool {
        self.demo_workspaces.iter().any(|w| w == workspace_id)
    }
}

/// A request-time principal: either a trusted backend caller (e.g.
/// `DAAS_SERVICE_TOKEN`) or an authenticated end-user.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Principal {
    /// Backend-to-backend: blanket access.
    Service,
    /// End-user: ACL enforced via [`Principal::can_access`].
    User(Identity),
}

impl Principal {
    /// Build a `Principal::User` from a resource-server introspection result
    /// (see [`crate::WidIntrospector`]). The token's `workspace_id`, if present,
    /// becomes the single entry in the identity's `workspaces`; bearer
    /// introspection carries no demo workspaces and never marks the user admin.
    /// The local mirror can enrich `workspaces` further afterwards if needed.
    pub fn from_introspection(intro: &crate::Introspection) -> Self {
        let sub = intro.sub.clone().unwrap_or_default();
        let workspaces = intro.workspace_id.clone().into_iter().collect();
        Principal::User(Identity {
            sub: sub.clone(),
            login: sub,
            is_admin: false,
            workspaces,
            demo_workspaces: Vec::new(),
        })
    }

    /// Sub identifier — `_service` for service callers; SSO sub for users.
    pub fn sub(&self) -> &str {
        match self {
            Principal::Service => "_service",
            Principal::User(id) => &id.sub,
        }
    }

    /// True iff the principal should bypass ownership/membership checks.
    pub fn is_admin(&self) -> bool {
        match self {
            Principal::Service => true,
            Principal::User(id) => id.is_admin,
        }
    }

    /// Core **write** ACL check.
    ///
    /// `owner_user_id` and `workspace_id` describe the resource being
    /// accessed. Either may be `None` (legacy rows). At least one should
    /// be `Some` for an authenticated user to have any chance of access.
    ///
    /// Rules:
    /// - Service principals → always allowed.
    /// - Admin users → always allowed.
    /// - If the resource has a `workspace_id` and the user is a member
    ///   → allowed.
    /// - If the resource has an `owner_user_id` matching the user's `sub`
    ///   → allowed.
    /// - Otherwise → denied (return 404 at the API edge).
    ///
    /// Demo workspaces grant **read only** and never satisfy this check.
    pub fn can_write(&self, owner_user_id: Option<&str>, workspace_id: Option<&str>) -> bool {
        match self {
            Principal::Service => true,
            Principal::User(id) => {
                if id.is_admin {
                    return true;
                }
                if let Some(ws) = workspace_id {
                    if id.is_member_of(ws) {
                        return true;
                    }
                }
                if let Some(owner) = owner_user_id {
                    if owner == id.sub {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// **Read** ACL check.
    ///
    /// Grants access when [`Principal::can_write`] would, *or* when the
    /// resource's `workspace_id` is one of the user's read-only demo
    /// workspaces. Service principals are always allowed.
    pub fn can_read(&self, owner_user_id: Option<&str>, workspace_id: Option<&str>) -> bool {
        if self.can_write(owner_user_id, workspace_id) {
            return true;
        }
        match self {
            Principal::Service => true,
            Principal::User(id) => match workspace_id {
                Some(ws) => id.is_demo_of(ws),
                None => false,
            },
        }
    }

    /// Deprecated back-compat alias for [`Principal::can_write`]. Identical
    /// behavior to the pre-0.4.0 `can_access`. New code should call
    /// [`Principal::can_write`] (mutations) or [`Principal::can_read`]
    /// (reads, which additionally honor demo workspaces).
    #[deprecated(
        since = "0.4.0",
        note = "use can_write (mutations) or can_read (reads); can_access aliases can_write"
    )]
    pub fn can_access(&self, owner_user_id: Option<&str>, workspace_id: Option<&str>) -> bool {
        self.can_write(owner_user_id, workspace_id)
    }
}

#[cfg(test)]
#[allow(deprecated)] // exercises the can_access back-compat alias on purpose
mod tests {
    use super::*;
    use crate::SsoWorkspace;

    fn sample_user() -> SsoUser {
        SsoUser {
            sub: "user_a".into(),
            workspace_id: None,
            login: Some("alice".into()),
            email: Some("alice@example.com".into()),
            name: Some("Alice".into()),
            picture: None,
            role: None,
            is_platform_admin: false,
            workspaces: vec![
                SsoWorkspace {
                    id: "ws_personal_a".into(),
                    name: "Alice (personal)".into(),
                    workspace_type: "personal".into(),
                    role: "owner".into(),
                    tier: "free".into(),
                },
                SsoWorkspace {
                    id: "ws_team_acme".into(),
                    name: "Team Acme".into(),
                    workspace_type: "org".into(),
                    role: "admin".into(),
                    tier: "enterprise".into(),
                },
            ],
            demo_workspaces: vec![SsoWorkspace {
                id: "ws_demo_pub".into(),
                name: "Public Demo".into(),
                workspace_type: "demo".into(),
                role: String::new(),
                tier: "free".into(),
            }],
            tier: None,
            workspace_tier: None,
            product: None,
            quotas: Default::default(),
            entitlements: vec![],
        }
    }

    #[test]
    fn membership_from_user_yields_one_row_per_workspace() {
        let rows = Membership::from_user(&sample_user());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].user_id, "user_a");
        assert_eq!(rows[0].workspace_id, "ws_personal_a");
        assert_eq!(rows[1].workspace_id, "ws_team_acme");
        assert_eq!(rows[1].tier, "enterprise");
    }

    #[test]
    fn membership_defaults_blank_role_to_member() {
        let mut u = sample_user();
        u.workspaces[0].role.clear();
        let rows = Membership::from_user(&u);
        assert_eq!(rows[0].role, "member");
        assert_eq!(rows[1].role, "admin"); // existing role kept
    }

    fn alice_identity() -> Identity {
        Identity {
            sub: "user_a".into(),
            login: "alice".into(),
            is_admin: false,
            workspaces: vec!["ws_personal_a".into(), "ws_team_acme".into()],
            demo_workspaces: vec!["ws_demo_pub".into()],
        }
    }

    #[test]
    fn identity_is_member_of_matches() {
        let id = alice_identity();
        assert!(id.is_member_of("ws_team_acme"));
        assert!(!id.is_member_of("ws_team_other"));
    }

    #[test]
    fn service_principal_allows_everything() {
        let p = Principal::Service;
        assert!(p.can_access(Some("anybody"), Some("anything")));
        assert!(p.can_access(None, None));
        assert!(p.is_admin());
        assert_eq!(p.sub(), "_service");
    }

    #[test]
    fn admin_user_allows_everything() {
        let p = Principal::User(Identity {
            sub: "u".into(),
            login: "admin".into(),
            is_admin: true,
            workspaces: vec![],
            demo_workspaces: vec![],
        });
        assert!(p.can_access(Some("someone_else"), Some("ws_other")));
        assert!(p.is_admin());
    }

    #[test]
    fn user_can_access_via_owner_match() {
        let p = Principal::User(alice_identity());
        assert!(p.can_access(Some("user_a"), None));
        assert!(p.can_access(Some("user_a"), Some("ws_other"))); // owner wins
    }

    #[test]
    fn user_can_access_via_workspace_membership() {
        let p = Principal::User(alice_identity());
        assert!(p.can_access(Some("user_b"), Some("ws_team_acme")));
        assert!(p.can_access(None, Some("ws_personal_a")));
    }

    #[test]
    fn user_denied_when_neither_matches() {
        let p = Principal::User(alice_identity());
        assert!(!p.can_access(Some("user_b"), Some("ws_other")));
        assert!(!p.can_access(Some("user_b"), None));
        assert!(!p.can_access(None, None));
    }

    #[test]
    fn identity_from_session_round_trips() {
        let session = SsoSession {
            sub: "user_a".into(),
            login: "alice".into(),
            is_admin: false,
            exp: 0,
        };
        let id = Identity::from_session(&session, vec!["ws_team_acme".into()]);
        assert_eq!(id.sub, "user_a");
        assert_eq!(id.login, "alice");
        assert!(!id.is_admin);
        assert_eq!(id.workspaces, vec!["ws_team_acme"]);
        // Back-compat: from_session leaves demo_workspaces empty.
        assert!(id.demo_workspaces.is_empty());
    }

    #[test]
    fn from_session_with_demo_carries_demo_workspaces() {
        let session = SsoSession {
            sub: "user_a".into(),
            login: "alice".into(),
            is_admin: false,
            exp: 0,
        };
        let id = Identity::from_session_with_demo(
            &session,
            vec!["ws_team_acme".into()],
            vec!["ws_demo_pub".into()],
        );
        assert_eq!(id.workspaces, vec!["ws_team_acme"]);
        assert_eq!(id.demo_workspaces, vec!["ws_demo_pub"]);
        assert!(id.is_demo_of("ws_demo_pub"));
        assert!(!id.is_demo_of("ws_team_acme"));
    }

    #[test]
    fn membership_ignores_demo_workspaces() {
        // Demo workspaces are NOT mirrored: from_user only emits real ones.
        let rows = Membership::from_user(&sample_user());
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.workspace_id != "ws_demo_pub"));
    }

    #[test]
    fn can_read_grants_demo_workspace_to_non_member() {
        let p = Principal::User(alice_identity());
        // Alice is NOT a member of ws_demo_pub, but it is in her demo list.
        assert!(!Principal::User(alice_identity()).can_write(None, Some("ws_demo_pub")));
        assert!(p.can_read(None, Some("ws_demo_pub")));
    }

    #[test]
    fn can_write_denies_demo_workspace() {
        let p = Principal::User(alice_identity());
        assert!(!p.can_write(None, Some("ws_demo_pub")));
        assert!(!p.can_write(Some("user_b"), Some("ws_demo_pub")));
    }

    #[test]
    fn can_access_equals_can_write_back_compat() {
        let p = Principal::User(alice_identity());
        // Owner / membership / denial all behave identically to can_write.
        for (owner, ws) in [
            (Some("user_a"), None),
            (Some("user_b"), Some("ws_team_acme")),
            (None, Some("ws_personal_a")),
            (Some("user_b"), Some("ws_other")),
            (None, Some("ws_demo_pub")), // demo: write/access deny, read allows
            (None, None),
        ] {
            assert_eq!(
                p.can_access(owner, ws),
                p.can_write(owner, ws),
                "can_access must alias can_write for ({owner:?}, {ws:?})"
            );
        }
        // Service unaffected.
        let s = Principal::Service;
        assert_eq!(s.can_access(None, None), s.can_write(None, None));
    }

    #[test]
    fn non_demo_workspace_read_behaves_as_before() {
        let p = Principal::User(alice_identity());
        // A workspace that is neither a member workspace nor a demo workspace.
        assert!(!p.can_read(Some("user_b"), Some("ws_other")));
        assert!(!p.can_write(Some("user_b"), Some("ws_other")));
        // Member workspace: read still granted (via can_write path).
        assert!(p.can_read(Some("user_b"), Some("ws_team_acme")));
    }

    #[test]
    fn can_read_for_service_always_true() {
        let s = Principal::Service;
        assert!(s.can_read(None, None));
        assert!(s.can_read(Some("x"), Some("y")));
    }
}
