use serde::Serialize;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{FromRow, SqlitePool};

/// HMAC-SHA256 of `wid_sub` keyed by `secret`, hex-encoded. Used to store the
/// tunnel-visitor's W-ID subject in the audit log *without* keeping it in the
/// clear (it is a pseudonymous, non-reversible token scoped to `secret`).
///
/// Delegates to the shared `w-crypto` crate. Byte-identical to the previous
/// hand-rolled `Hmac<Sha256>` + lowercase `{:02x}` loop (RFC 4231 vectors in
/// `hmac_wid_sub_is_stable_keyed_and_never_plaintext` are the regression proof),
/// so audit-log subject hashes written before this migration still match.
pub fn hmac_wid_sub(wid_sub: &str, secret: &str) -> String {
    w_crypto::hmac_sha256_hex(secret.as_bytes(), wid_sub.as_bytes())
}

/// One row to be inserted into `tunnel_audit_log` (control resolves
/// `owner_user_id` and hashes `wid_sub` before building these).
#[derive(Debug, Clone)]
pub struct AuditInsert {
    pub ts: i64,
    pub agent_id: String,
    pub subdomain: String,
    pub owner_user_id: Option<i64>,
    pub wid_sub_hash: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: i64,
    pub req_bytes: i64,
    pub resp_bytes: i64,
    pub latency_ms: i64,
    pub caller_ip: Option<String>,
}

/// A stored audit event, returned by the owner query API.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts: i64,
    pub agent_id: String,
    pub subdomain: String,
    pub owner_user_id: Option<i64>,
    pub wid_sub_hash: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: i64,
    pub req_bytes: i64,
    pub resp_bytes: i64,
    pub latency_ms: i64,
    pub caller_ip: Option<String>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct User {
    pub id: i64,
    pub wid_sub: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub is_super_admin: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Tunnel {
    pub id: i64,
    pub owner_user_id: i64,
    pub node_id: String,
    pub subdomain: String,
    pub public_url: String,
    pub protocol: String,
    pub created_at: i64,
    pub last_seen: Option<i64>,
    pub auth_token: Option<String>,
    /// 1 = guest/temporary tunnel awaiting claim (owner_user_id = 0 sentinel).
    #[serde(default)]
    pub is_temporary: bool,
    /// Unix seconds when a temporary tunnel expires; None for permanent tunnels.
    pub expires_at: Option<i64>,
    /// One-time claim secret (shown once at create); cleared after claim.
    pub claim_token: Option<String>,
    /// Best-effort client IP of the guest who created a temp tunnel (rate limit).
    pub creator_ip: Option<String>,
    /// Moderation lifecycle: approved/unreviewed/manual_review/suspended/rejected.
    pub review_status: String,
}

#[derive(Debug)]
pub enum TunnelSetupConsumeError {
    Database(sqlx::Error),
    QuotaExceeded,
}

impl From<sqlx::Error> for TunnelSetupConsumeError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl Tunnel {
    /// True when this is a temporary tunnel past its expiry.
    pub fn is_expired(&self, now: i64) -> bool {
        self.is_temporary && self.expires_at.map(|e| e < now).unwrap_or(false)
    }

    pub fn access_allowed(&self) -> bool {
        matches!(
            self.review_status.as_str(),
            "approved" | "unreviewed" | "manual_review" | "active"
        )
    }
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ModerationTunnel {
    pub id: i64,
    pub owner_user_id: i64,
    pub owner_wid_sub: Option<String>,
    pub owner_email: Option<String>,
    pub node_id: String,
    pub subdomain: String,
    pub public_url: String,
    pub protocol: String,
    pub review_status: String,
    pub created_at: i64,
    pub last_seen: Option<i64>,
    pub report_count: i64,
    pub latest_decision: Option<String>,
    pub latest_summary: Option<String>,
    pub latest_screenshot_id: Option<i64>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct TunnelReview {
    pub id: i64,
    pub tunnel_id: i64,
    pub trigger: String,
    pub decision: String,
    pub reason_codes_json: String,
    pub summary: String,
    pub actor_user_id: Option<i64>,
    pub screenshot_id: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct TunnelReport {
    pub id: i64,
    pub tunnel_id: i64,
    pub reason: String,
    pub details: String,
    pub reporter_ip: Option<String>,
    pub status: String,
    pub screenshot_id: Option<i64>,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct ReviewScreenshot {
    pub id: i64,
    pub tunnel_id: i64,
    pub report_id: Option<i64>,
    pub source: String,
    pub sha256: String,
    pub content_type: String,
    pub byte_size: i64,
    pub storage_path: String,
    pub created_at: i64,
}

/// A user-owned remote machine registered for low-latency remote access.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Machine {
    pub id: String,
    pub owner_user_id: i64,
    pub name: String,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub hostname: Option<String>,
    pub hw_encoder: Option<String>,
    pub agent_id: Option<String>,
    pub last_seen: Option<i64>,
    pub last_rtt_p99_ms: Option<f64>,
    pub last_candidates_json: Option<String>,
    #[serde(skip)]
    pub machine_token_hash: String,
    pub created_at: i64,
}

/// A data-plane agent registered with the control plane.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub region: String,
    pub l2_domain: String,
    pub status: String,
    #[serde(skip)]
    pub enrollment_token_hash: String,
    pub created_at: i64,
}

#[derive(Clone)]
pub struct Db {
    pub pool: SqlitePool,
}

impl Db {
    /// Connect and bootstrap the schema. For `sqlite::memory:` the pool is capped
    /// at 1 connection so the in-memory schema survives across queries.
    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        let max = if url.contains(":memory:") { 1 } else { 5 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max)
            .connect(url)
            .await?;
        let db = Self { pool };
        db.bootstrap().await?;
        Ok(db)
    }

    async fn bootstrap(&self) -> Result<(), sqlx::Error> {
        sqlx::raw_sql(
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wid_sub TEXT NOT NULL UNIQUE,
                email TEXT,
                name TEXT,
                is_super_admin INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT 'local',
                l2_domain TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'offline',
                enrollment_token_hash TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tunnels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_user_id INTEGER NOT NULL,
                node_id TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                public_url TEXT NOT NULL,
                protocol TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen INTEGER,
                auth_token TEXT,
                is_temporary INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER,
                claim_token TEXT,
                creator_ip TEXT,
                review_status TEXT NOT NULL DEFAULT 'approved',
                UNIQUE(node_id, subdomain)
            );
            CREATE TABLE IF NOT EXISTS tunnel_setups (
                code_hash TEXT PRIMARY KEY,
                owner_user_id INTEGER NOT NULL,
                subdomain TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                consumed_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS tunnel_sessions (
                tunnel_id INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                session_id TEXT NOT NULL UNIQUE,
                authority_epoch TEXT NOT NULL,
                node_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending', 'ready', 'released')),
                PRIMARY KEY(tunnel_id, generation)
            );
            CREATE INDEX IF NOT EXISTS idx_tunnel_setups_owner_expiry
                ON tunnel_setups (owner_user_id, expires_at);
            CREATE TABLE IF NOT EXISTS tunnel_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                agent_id TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                owner_user_id INTEGER,
                wid_sub_hash TEXT,
                method TEXT NOT NULL,
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                status INTEGER NOT NULL,
                req_bytes INTEGER NOT NULL,
                resp_bytes INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL,
                caller_ip TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_owner_ts
                ON tunnel_audit_log (owner_user_id, ts DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_ts
                ON tunnel_audit_log (ts DESC);
            CREATE INDEX IF NOT EXISTS idx_tunnels_owner
                ON tunnels (owner_user_id);
            CREATE TABLE IF NOT EXISTS review_screenshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tunnel_id INTEGER NOT NULL,
                report_id INTEGER,
                source TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                content_type TEXT NOT NULL,
                byte_size INTEGER NOT NULL,
                storage_path TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_review_screenshots_tunnel
                ON review_screenshots (tunnel_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS tunnel_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tunnel_id INTEGER NOT NULL,
                trigger TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason_codes_json TEXT NOT NULL DEFAULT '[]',
                summary TEXT NOT NULL DEFAULT '',
                actor_user_id INTEGER,
                screenshot_id INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_tunnel_reviews_tunnel
                ON tunnel_reviews (tunnel_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS tunnel_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tunnel_id INTEGER NOT NULL,
                reason TEXT NOT NULL,
                details TEXT NOT NULL,
                reporter_ip TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                screenshot_id INTEGER,
                created_at INTEGER NOT NULL,
                resolved_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_tunnel_reports_tunnel
                ON tunnel_reports (tunnel_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_tunnel_reports_ip_created
                ON tunnel_reports (reporter_ip, created_at DESC);
            CREATE TABLE IF NOT EXISTS machines (
                id TEXT PRIMARY KEY,
                owner_user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                os TEXT,
                arch TEXT,
                hostname TEXT,
                hw_encoder TEXT,
                agent_id TEXT,
                last_seen INTEGER,
                last_rtt_p99_ms REAL,
                last_candidates_json TEXT,
                machine_token_hash TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_machines_owner
                ON machines (owner_user_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS routing_clock (
                id INTEGER PRIMARY KEY CHECK(id = 1), revision INTEGER NOT NULL
            );
            INSERT INTO routing_clock VALUES (1, 1) ON CONFLICT(id) DO UPDATE SET revision = revision + 1;
            CREATE TABLE IF NOT EXISTS external_tunnels (
                tunnel_id INTEGER PRIMARY KEY, authority TEXT NOT NULL, resource_id TEXT NOT NULL,
                owner TEXT NOT NULL, fqdn TEXT NOT NULL, UNIQUE(authority, resource_id)
            );
            CREATE TABLE IF NOT EXISTS tunnel_bindings (
                tunnel_id INTEGER PRIMARY KEY, domain TEXT NOT NULL UNIQUE, read_token_hash TEXT NOT NULL UNIQUE,
                agents_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                cooldowns_json TEXT NOT NULL DEFAULT '{}', migrated_at INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS draining_agents (node_id TEXT PRIMARY KEY);
            "#,
        )
        .execute(&self.pool)
        .await?;

        // Additive migrations for DBs created before guest temp tunnels.
        // SQLite has no IF NOT EXISTS for ADD COLUMN; ignore duplicate-column errors.
        for sql in [
            "ALTER TABLE tunnels ADD COLUMN is_temporary INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE tunnels ADD COLUMN expires_at INTEGER",
            "ALTER TABLE tunnels ADD COLUMN claim_token TEXT",
            "ALTER TABLE tunnels ADD COLUMN creator_ip TEXT",
            "ALTER TABLE tunnels ADD COLUMN review_status TEXT NOT NULL DEFAULT 'approved'",
            "ALTER TABLE tunnel_sessions ADD COLUMN credential_hash TEXT NOT NULL DEFAULT ''",
        ] {
            let _ = sqlx::query(sql).execute(&self.pool).await;
        }
        for table in [
            "tunnels",
            "tunnel_sessions",
            "external_tunnels",
            "tunnel_bindings",
            "draining_agents",
        ] {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "CREATE TRIGGER IF NOT EXISTS routing_{table}_{event} AFTER {event} ON {table}
                    BEGIN UPDATE routing_clock SET revision = revision + 1 WHERE id = 1; END"
                )))
                .execute(&self.pool)
                .await?;
            }
        }
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_tunnels_claim_token \
             ON tunnels (claim_token) WHERE claim_token IS NOT NULL",
        )
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_tunnels_temp_expires \
             ON tunnels (is_temporary, expires_at) WHERE is_temporary = 1",
        )
        .execute(&self.pool)
        .await;

        Ok(())
    }

    /// Upsert by `wid_sub`; returns the stored user (with super-admin flag applied).
    pub async fn upsert_user(
        &self,
        wid_sub: &str,
        email: Option<&str>,
        name: Option<&str>,
        is_super_admin: bool,
        now: i64,
    ) -> Result<User, sqlx::Error> {
        sqlx::query(
            r#"INSERT INTO users (wid_sub, email, name, is_super_admin, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5)
               ON CONFLICT(wid_sub) DO UPDATE SET
                 email = excluded.email,
                 name = excluded.name,
                 is_super_admin = excluded.is_super_admin"#,
        )
        .bind(wid_sub)
        .bind(email)
        .bind(name)
        .bind(is_super_admin as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;

        sqlx::query_as::<_, User>("SELECT * FROM users WHERE wid_sub = ?1")
            .bind(wid_sub)
            .fetch_one(&self.pool)
            .await
    }

    /// Insert (or update by id) an agent with its enrollment-token hash.
    pub async fn insert_agent(
        &self,
        id: &str,
        name: &str,
        region: &str,
        l2_domain: &str,
        token_hash: &str,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"INSERT INTO agents (id, name, region, l2_domain, status, enrollment_token_hash, created_at)
               VALUES (?1, ?2, ?3, ?4, 'offline', ?5, ?6)
               ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 region = excluded.region,
                 l2_domain = excluded.l2_domain,
                 enrollment_token_hash = excluded.enrollment_token_hash"#,
        )
        .bind(id)
        .bind(name)
        .bind(region)
        .bind(l2_domain)
        .bind(token_hash)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The stored enrollment-token hash for an agent, if it exists.
    pub async fn find_agent_hash(&self, id: &str) -> Result<Option<String>, sqlx::Error> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT enrollment_token_hash FROM agents WHERE id = ?1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.0))
    }

    /// Mark an agent's status (e.g. "online"); upserts the l2_domain/region too.
    pub async fn set_agent_status(
        &self,
        id: &str,
        region: &str,
        l2_domain: &str,
        status: &str,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"INSERT INTO agents (id, name, region, l2_domain, status, enrollment_token_hash, created_at)
               VALUES (?1, '', ?2, ?3, ?4, '', ?5)
               ON CONFLICT(id) DO UPDATE SET
                 region = excluded.region,
                 l2_domain = excluded.l2_domain,
                 status = excluded.status"#,
        )
        .bind(id)
        .bind(region)
        .bind(l2_domain)
        .bind(status)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_agents(&self) -> Result<Vec<Agent>, sqlx::Error> {
        sqlx::query_as::<_, Agent>("SELECT * FROM agents ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_tunnel(
        &self,
        owner_user_id: i64,
        node_id: &str,
        subdomain: &str,
        public_url: &str,
        protocol: &str,
        auth_token: &str,
        now: i64,
    ) -> Result<Tunnel, sqlx::Error> {
        sqlx::query(
            r#"INSERT INTO tunnels (owner_user_id, node_id, subdomain, public_url, protocol, auth_token, created_at,
                                    is_temporary, expires_at, claim_token, creator_ip, review_status)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, NULL, NULL, 'unreviewed')"#,
        )
        .bind(owner_user_id)
        .bind(node_id)
        .bind(subdomain)
        .bind(public_url)
        .bind(protocol)
        .bind(auth_token)
        .bind(now)
        .execute(&self.pool)
        .await?;

        sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE node_id = ?1 AND subdomain = ?2")
            .bind(node_id)
            .bind(subdomain)
            .fetch_one(&self.pool)
            .await
    }

    /// Store a short-lived, one-time integration setup code by hash only.
    pub async fn insert_tunnel_setup(
        &self,
        code_hash: &str,
        owner_user_id: i64,
        subdomain: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM tunnel_setups WHERE expires_at <= ?1")
            .bind(now)
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "INSERT INTO tunnel_setups (code_hash, owner_user_id, subdomain, expires_at) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(code_hash)
        .bind(owner_user_id)
        .bind(subdomain)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Return the stored subdomain, expiry and consumed state for a setup code.
    pub async fn tunnel_setup_status(
        &self,
        code_hash: &str,
    ) -> Result<Option<(String, i64, bool)>, sqlx::Error> {
        sqlx::query_as::<_, (String, i64, Option<i64>)>(
            "SELECT subdomain, expires_at, consumed_at FROM tunnel_setups WHERE code_hash = ?1",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map(|row| {
            row.map(|(subdomain, expires_at, consumed_at)| {
                (subdomain, expires_at, consumed_at.is_some())
            })
        })
    }

    /// Consume a setup code and create its owner-scoped tunnel atomically.
    /// A failed insert rolls back consumption so callers may safely retry.
    #[allow(clippy::too_many_arguments)]
    pub async fn consume_tunnel_setup(
        &self,
        code_hash: &str,
        node_id: &str,
        public_url: &str,
        protocol: &str,
        auth_token: &str,
        now: i64,
        max_tunnels_per_user: usize,
    ) -> Result<Option<Tunnel>, TunnelSetupConsumeError> {
        let mut tx = self.pool.begin().await?;
        let setup = sqlx::query_as::<_, (i64, String)>(
            "UPDATE tunnel_setups SET consumed_at = ?1 WHERE code_hash = ?2 AND consumed_at IS NULL AND expires_at > ?1 RETURNING owner_user_id, subdomain",
        )
        .bind(now)
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((owner_user_id, subdomain)) = setup else {
            tx.rollback().await?;
            return Ok(None);
        };

        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM tunnels WHERE owner_user_id = ?1 AND is_temporary = 0",
        )
        .bind(owner_user_id)
        .fetch_one(&mut *tx)
        .await?;
        if count >= max_tunnels_per_user as i64 {
            tx.rollback().await?;
            return Err(TunnelSetupConsumeError::QuotaExceeded);
        }

        let tunnel = sqlx::query(
            r#"INSERT INTO tunnels (owner_user_id, node_id, subdomain, public_url, protocol, auth_token, created_at,
                                    is_temporary, expires_at, claim_token, creator_ip, review_status)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, NULL, NULL, 'unreviewed')"#,
        )
        .bind(owner_user_id)
        .bind(node_id)
        .bind(&subdomain)
        .bind(public_url)
        .bind(protocol)
        .bind(auth_token)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let tunnel_id = tunnel.last_insert_rowid();
        let tunnel = sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE id = ?1")
            .bind(tunnel_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(tunnel))
    }

    /// Insert a guest temporary tunnel (`owner_user_id = 0` unclaimed sentinel).
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_temp_tunnel(
        &self,
        node_id: &str,
        subdomain: &str,
        public_url: &str,
        protocol: &str,
        auth_token: &str,
        claim_token: &str,
        expires_at: i64,
        creator_ip: Option<&str>,
        now: i64,
    ) -> Result<Tunnel, sqlx::Error> {
        // owner_user_id = 0 is the unclaimed guest sentinel (no users FK).
        sqlx::query(
            r#"INSERT INTO tunnels (owner_user_id, node_id, subdomain, public_url, protocol, auth_token, created_at,
                                    is_temporary, expires_at, claim_token, creator_ip, review_status)
               VALUES (0, ?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, 'unreviewed')"#,
        )
        .bind(node_id)
        .bind(subdomain)
        .bind(public_url)
        .bind(protocol)
        .bind(auth_token)
        .bind(now)
        .bind(expires_at)
        .bind(claim_token)
        .bind(creator_ip)
        .execute(&self.pool)
        .await?;

        sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE node_id = ?1 AND subdomain = ?2")
            .bind(node_id)
            .bind(subdomain)
            .fetch_one(&self.pool)
            .await
    }

    /// Look up a tunnel by its issued `auth_token` (used by /v1/control/tunnels/verify).
    /// Does **not** filter expiry — callers (verify/connect) must reject expired temps.
    pub async fn find_tunnel_by_token(&self, token: &str) -> Result<Option<Tunnel>, sqlx::Error> {
        sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE auth_token = ?1")
            .bind(token)
            .fetch_optional(&self.pool)
            .await
    }

    /// Look up a tunnel by its one-time claim secret.
    pub async fn find_tunnel_by_claim_token(
        &self,
        claim_token: &str,
    ) -> Result<Option<Tunnel>, sqlx::Error> {
        sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE claim_token = ?1")
            .bind(claim_token)
            .fetch_optional(&self.pool)
            .await
    }

    /// Claim an unclaimed temporary tunnel for `owner_user_id`.
    /// Clears `is_temporary`, `claim_token`, and `expires_at`.
    /// Returns the updated row, or None if the row was not claimable (race / already claimed).
    pub async fn claim_tunnel(
        &self,
        tunnel_id: i64,
        owner_user_id: i64,
    ) -> Result<Option<Tunnel>, sqlx::Error> {
        let res = sqlx::query(
            r#"UPDATE tunnels
               SET owner_user_id = ?1,
                   is_temporary = 0,
                   claim_token = NULL,
                   expires_at = NULL
               WHERE id = ?2
                 AND is_temporary = 1
                 AND owner_user_id = 0"#,
        )
        .bind(owner_user_id)
        .bind(tunnel_id)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(None);
        }

        sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE id = ?1")
            .bind(tunnel_id)
            .fetch_optional(&self.pool)
            .await
    }

    /// Count non-expired temporary tunnels globally.
    pub async fn count_temp_tunnels(&self, now: i64) -> Result<usize, sqlx::Error> {
        let (n,): (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM tunnels
               WHERE is_temporary = 1
                 AND owner_user_id = 0
                 AND (expires_at IS NULL OR expires_at >= ?1)"#,
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(n as usize)
    }

    /// Count non-expired temporary tunnels created from `creator_ip`.
    pub async fn count_temp_tunnels_by_ip(
        &self,
        creator_ip: &str,
        now: i64,
    ) -> Result<usize, sqlx::Error> {
        let (n,): (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM tunnels
               WHERE is_temporary = 1
                 AND owner_user_id = 0
                 AND creator_ip = ?1
                 AND (expires_at IS NULL OR expires_at >= ?2)"#,
        )
        .bind(creator_ip)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(n as usize)
    }

    /// Delete temporary tunnels whose `expires_at` is strictly before `now`.
    /// Returns the number of rows removed.
    pub async fn delete_expired_temp_tunnels(&self, now: i64) -> Result<u64, sqlx::Error> {
        let res = sqlx::query(
            r#"DELETE FROM tunnels
               WHERE is_temporary = 1
                 AND expires_at IS NOT NULL
                 AND expires_at < ?1"#,
        )
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Set `last_seen = now` for every tunnel owned by `node_id` whose subdomain
    /// is in the list. Scoped by `node_id` because the unique key is
    /// `(node_id, subdomain)` — the same subdomain may exist on other agents.
    pub async fn touch_tunnels_last_seen(
        &self,
        node_id: &str,
        subdomains: &[String],
        now: i64,
    ) -> Result<(), sqlx::Error> {
        for s in subdomains {
            sqlx::query("UPDATE tunnels SET last_seen = ?1 WHERE subdomain = ?2 AND node_id = ?3")
                .bind(now)
                .bind(s)
                .bind(node_id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// W-ID subject of the tunnel owner (join tunnels→users), if found.
    pub async fn tunnel_owner_wid_sub(
        &self,
        tunnel_id: i64,
    ) -> Result<Option<String>, sqlx::Error> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT u.wid_sub FROM tunnels t JOIN users u ON u.id = t.owner_user_id WHERE t.id = ?1",
        )
        .bind(tunnel_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.0))
    }

    pub async fn list_tunnels_by_owner(
        &self,
        owner_user_id: i64,
    ) -> Result<Vec<Tunnel>, sqlx::Error> {
        sqlx::query_as::<_, Tunnel>(
            "SELECT * FROM tunnels WHERE owner_user_id = ?1 ORDER BY created_at DESC",
        )
        .bind(owner_user_id)
        .fetch_all(&self.pool)
        .await
    }

    /// Number of tunnels currently owned by `owner_user_id` (quota enforcement).
    pub async fn count_tunnels_by_owner(&self, owner_user_id: i64) -> Result<usize, sqlx::Error> {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM tunnels WHERE owner_user_id = ?1")
            .bind(owner_user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(n as usize)
    }

    /// Resolve the owner `users.id` for a tunnel owned by `(subdomain, node_id)`.
    /// The unique key `(node_id, subdomain)` guarantees at most one matching row,
    /// so there is no ambiguity. Returns `None` when no such tunnel exists on
    /// that specific node — callers should skip/reject the event in that case.
    pub async fn owner_for_subdomain_on_node(
        &self,
        subdomain: &str,
        node_id: &str,
    ) -> Result<Option<i64>, sqlx::Error> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT owner_user_id FROM tunnels WHERE subdomain = ?1 AND node_id = ?2",
        )
        .bind(subdomain)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.0))
    }

    /// Batch-insert audit rows. Skips rows on individual failure-free path; the
    /// whole call returns the number of rows successfully inserted.
    pub async fn insert_audit_events(&self, rows: &[AuditInsert]) -> Result<u64, sqlx::Error> {
        let mut inserted = 0u64;
        for r in rows {
            sqlx::query(
                r#"INSERT INTO tunnel_audit_log
                   (ts, agent_id, subdomain, owner_user_id, wid_sub_hash, method, host, path,
                    status, req_bytes, resp_bytes, latency_ms, caller_ip)
                   VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"#,
            )
            .bind(r.ts)
            .bind(&r.agent_id)
            .bind(&r.subdomain)
            .bind(r.owner_user_id)
            .bind(&r.wid_sub_hash)
            .bind(&r.method)
            .bind(&r.host)
            .bind(&r.path)
            .bind(r.status)
            .bind(r.req_bytes)
            .bind(r.resp_bytes)
            .bind(r.latency_ms)
            .bind(&r.caller_ip)
            .execute(&self.pool)
            .await?;
            inserted += 1;
        }
        Ok(inserted)
    }

    /// Most-recent audit events whose tunnels are owned by `owner_id`.
    pub async fn list_audit_for_owner(
        &self,
        owner_id: i64,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, sqlx::Error> {
        sqlx::query_as::<_, AuditEvent>(
            "SELECT * FROM tunnel_audit_log WHERE owner_user_id = ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
        )
        .bind(owner_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    /// Most-recent audit events across all owners (super-admin view).
    pub async fn list_audit_all(&self, limit: i64) -> Result<Vec<AuditEvent>, sqlx::Error> {
        sqlx::query_as::<_, AuditEvent>(
            "SELECT * FROM tunnel_audit_log ORDER BY ts DESC, id DESC LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn user_is_super_admin(&self, user_id: i64) -> Result<bool, sqlx::Error> {
        let row: Option<(bool,)> = sqlx::query_as("SELECT is_super_admin FROM users WHERE id = ?1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.0).unwrap_or(false))
    }

    pub async fn find_tunnel_by_id(&self, tunnel_id: i64) -> Result<Option<Tunnel>, sqlx::Error> {
        sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE id = ?1")
            .bind(tunnel_id)
            .fetch_optional(&self.pool)
            .await
    }

    /// Resolve a report target from its exact public URL, host, or subdomain.
    /// Public URLs are generated by Star, so the returned target is never an
    /// arbitrary URL supplied by a reporter.
    pub async fn find_tunnel_for_report(&self, site: &str) -> Result<Option<Tunnel>, sqlx::Error> {
        let trimmed = site.trim().trim_end_matches('/');
        let host = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed)
            .split('/')
            .next()
            .unwrap_or(trimmed)
            .split(':')
            .next()
            .unwrap_or(trimmed);
        if host.contains('.') {
            // A hostname must match the complete Star-generated public URL.
            // Never reduce an attacker-supplied FQDN to its first label.
            let https_url = format!("https://{host}");
            let http_url = format!("http://{host}");
            sqlx::query_as::<_, Tunnel>(
                r#"SELECT * FROM tunnels
                   WHERE lower(public_url) = lower(?1)
                      OR lower(public_url) = lower(?2)
                      OR lower(public_url) = lower(?3)
                   ORDER BY last_seen DESC, created_at DESC
                   LIMIT 1"#,
            )
            .bind(trimmed)
            .bind(https_url)
            .bind(http_url)
            .fetch_optional(&self.pool)
            .await
        } else {
            // Bare labels are accepted as a convenience for operators.
            sqlx::query_as::<_, Tunnel>(
                r#"SELECT * FROM tunnels
                   WHERE lower(subdomain) = lower(?1)
                   ORDER BY last_seen DESC, created_at DESC
                   LIMIT 1"#,
            )
            .bind(host)
            .fetch_optional(&self.pool)
            .await
        }
    }

    pub async fn count_recent_reports_from_ip(
        &self,
        ip: &str,
        since: i64,
    ) -> Result<usize, sqlx::Error> {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM tunnel_reports WHERE reporter_ip = ?1 AND created_at >= ?2",
        )
        .bind(ip)
        .bind(since)
        .fetch_one(&self.pool)
        .await?;
        Ok(count as usize)
    }

    pub async fn insert_report(
        &self,
        tunnel_id: i64,
        reason: &str,
        details: &str,
        reporter_ip: Option<&str>,
        now: i64,
    ) -> Result<TunnelReport, sqlx::Error> {
        let result = sqlx::query(
            r#"INSERT INTO tunnel_reports
               (tunnel_id, reason, details, reporter_ip, status, created_at)
               VALUES (?1, ?2, ?3, ?4, 'pending', ?5)"#,
        )
        .bind(tunnel_id)
        .bind(reason)
        .bind(details)
        .bind(reporter_ip)
        .bind(now)
        .execute(&self.pool)
        .await?;
        sqlx::query_as::<_, TunnelReport>("SELECT * FROM tunnel_reports WHERE id = ?1")
            .bind(result.last_insert_rowid())
            .fetch_one(&self.pool)
            .await
    }

    pub async fn mark_tunnel_manual_review(&self, tunnel_id: i64) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"UPDATE tunnels SET review_status = 'manual_review'
               WHERE id = ?1 AND review_status IN ('approved', 'unreviewed', 'active')"#,
        )
        .bind(tunnel_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_review_screenshot(
        &self,
        tunnel_id: i64,
        report_id: Option<i64>,
        source: &str,
        sha256: &str,
        content_type: &str,
        byte_size: i64,
        storage_path: &str,
        now: i64,
    ) -> Result<ReviewScreenshot, sqlx::Error> {
        let result = sqlx::query(
            r#"INSERT INTO review_screenshots
               (tunnel_id, report_id, source, sha256, content_type, byte_size, storage_path, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"#,
        )
        .bind(tunnel_id)
        .bind(report_id)
        .bind(source)
        .bind(sha256)
        .bind(content_type)
        .bind(byte_size)
        .bind(storage_path)
        .bind(now)
        .execute(&self.pool)
        .await?;
        sqlx::query_as::<_, ReviewScreenshot>("SELECT * FROM review_screenshots WHERE id = ?1")
            .bind(result.last_insert_rowid())
            .fetch_one(&self.pool)
            .await
    }

    pub async fn attach_report_screenshot(
        &self,
        report_id: i64,
        screenshot_id: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE tunnel_reports SET screenshot_id = ?1 WHERE id = ?2")
            .bind(screenshot_id)
            .bind(report_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn find_review_screenshot(
        &self,
        screenshot_id: i64,
    ) -> Result<Option<ReviewScreenshot>, sqlx::Error> {
        sqlx::query_as::<_, ReviewScreenshot>("SELECT * FROM review_screenshots WHERE id = ?1")
            .bind(screenshot_id)
            .fetch_optional(&self.pool)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn apply_moderation_action(
        &self,
        tunnel_id: i64,
        review_status: &str,
        decision: &str,
        summary: &str,
        actor_user_id: i64,
        screenshot_id: Option<i64>,
        now: i64,
    ) -> Result<TunnelReview, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE tunnels SET review_status = ?1 WHERE id = ?2")
            .bind(review_status)
            .bind(tunnel_id)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query(
            r#"INSERT INTO tunnel_reviews
               (tunnel_id, trigger, decision, reason_codes_json, summary, actor_user_id, screenshot_id, created_at)
               VALUES (?1, 'manual', ?2, '[]', ?3, ?4, ?5, ?6)"#,
        )
        .bind(tunnel_id)
        .bind(decision)
        .bind(summary)
        .bind(actor_user_id)
        .bind(screenshot_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"UPDATE tunnel_reports
               SET status = ?1, resolved_at = ?2
               WHERE tunnel_id = ?3 AND status = 'pending'"#,
        )
        .bind(decision)
        .bind(now)
        .bind(tunnel_id)
        .execute(&mut *tx)
        .await?;
        let review =
            sqlx::query_as::<_, TunnelReview>("SELECT * FROM tunnel_reviews WHERE id = ?1")
                .bind(result.last_insert_rowid())
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(review)
    }

    pub async fn list_moderation_tunnels(&self) -> Result<Vec<ModerationTunnel>, sqlx::Error> {
        sqlx::query_as::<_, ModerationTunnel>(
            r#"SELECT
                 t.id, t.owner_user_id, u.wid_sub AS owner_wid_sub, u.email AS owner_email,
                 t.node_id, t.subdomain, t.public_url, t.protocol, t.review_status,
                 t.created_at, t.last_seen,
                 (SELECT COUNT(*) FROM tunnel_reports rp WHERE rp.tunnel_id = t.id) AS report_count,
                 (SELECT decision FROM tunnel_reviews rv WHERE rv.tunnel_id = t.id ORDER BY rv.created_at DESC, rv.id DESC LIMIT 1) AS latest_decision,
                 (SELECT summary FROM tunnel_reviews rv WHERE rv.tunnel_id = t.id ORDER BY rv.created_at DESC, rv.id DESC LIMIT 1) AS latest_summary,
                 (SELECT id FROM review_screenshots ss WHERE ss.tunnel_id = t.id ORDER BY ss.created_at DESC, ss.id DESC LIMIT 1) AS latest_screenshot_id
               FROM tunnels t
               LEFT JOIN users u ON u.id = t.owner_user_id
               ORDER BY CASE t.review_status WHEN 'manual_review' THEN 0 WHEN 'unreviewed' THEN 1 WHEN 'suspended' THEN 2 ELSE 3 END,
                        t.created_at DESC"#,
        )
        .fetch_all(&self.pool)
        .await
    }

    pub async fn list_moderation_reviews(
        &self,
        limit: i64,
    ) -> Result<Vec<TunnelReview>, sqlx::Error> {
        sqlx::query_as::<_, TunnelReview>(
            "SELECT * FROM tunnel_reviews ORDER BY created_at DESC, id DESC LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn list_moderation_reports(
        &self,
        limit: i64,
    ) -> Result<Vec<TunnelReport>, sqlx::Error> {
        sqlx::query_as::<_, TunnelReport>(
            "SELECT * FROM tunnel_reports ORDER BY created_at DESC, id DESC LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn revoked_tunnel_ids_for_node(
        &self,
        node_id: &str,
    ) -> Result<Vec<i64>, sqlx::Error> {
        let rows: Vec<(i64,)> = sqlx::query_as(
            r#"SELECT id FROM tunnels
               WHERE node_id = ?1 AND review_status IN ('suspended', 'rejected')"#,
        )
        .bind(node_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Returns `true` iff at least one tunnel row exists whose `subdomain`
    /// equals `sub` (case-sensitive). Used by the Caddy on-demand-TLS ask gate
    /// to allow cert issuance only for real registered tunnel subdomains.
    pub async fn tunnel_exists_for_subdomain(&self, sub: &str) -> bool {
        let row: Option<(i64,)> =
            sqlx::query_as("SELECT 1 FROM tunnels WHERE subdomain = ?1 LIMIT 1")
                .bind(sub)
                .fetch_optional(&self.pool)
                .await
                .unwrap_or(None);
        row.is_some()
    }

    // ─── User-owned machines (remote desktop hosts) ────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_machine(
        &self,
        id: &str,
        owner_user_id: i64,
        name: &str,
        os: Option<&str>,
        arch: Option<&str>,
        hostname: Option<&str>,
        hw_encoder: Option<&str>,
        machine_token_hash: &str,
        created_at: i64,
        max_machines: i64,
    ) -> Result<Option<Machine>, sqlx::Error> {
        sqlx::query_as::<_, Machine>(
            r#"INSERT INTO machines
               (id, owner_user_id, name, os, arch, hostname, hw_encoder, machine_token_hash, created_at)
               SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
               WHERE (SELECT COUNT(*) FROM machines WHERE owner_user_id = ?2) < ?10
               RETURNING *"#,
        )
        .bind(id)
        .bind(owner_user_id)
        .bind(name)
        .bind(os)
        .bind(arch)
        .bind(hostname)
        .bind(hw_encoder)
        .bind(machine_token_hash)
        .bind(created_at)
        .bind(max_machines)
        .fetch_optional(&self.pool)
        .await
    }

    pub async fn list_machines_by_owner(
        &self,
        owner_user_id: i64,
    ) -> Result<Vec<Machine>, sqlx::Error> {
        sqlx::query_as::<_, Machine>(
            "SELECT * FROM machines WHERE owner_user_id = ?1 ORDER BY created_at DESC",
        )
        .bind(owner_user_id)
        .fetch_all(&self.pool)
        .await
    }

    pub async fn find_machine_by_owner(
        &self,
        id: &str,
        owner_user_id: i64,
    ) -> Result<Option<Machine>, sqlx::Error> {
        sqlx::query_as::<_, Machine>("SELECT * FROM machines WHERE id = ?1 AND owner_user_id = ?2")
            .bind(id)
            .bind(owner_user_id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn find_machine_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<Machine>, sqlx::Error> {
        sqlx::query_as::<_, Machine>("SELECT * FROM machines WHERE machine_token_hash = ?1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn rename_machine(
        &self,
        id: &str,
        owner_user_id: i64,
        new_name: &str,
    ) -> Result<Option<Machine>, sqlx::Error> {
        let res = sqlx::query("UPDATE machines SET name = ?1 WHERE id = ?2 AND owner_user_id = ?3")
            .bind(new_name)
            .bind(id)
            .bind(owner_user_id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.find_machine_by_owner(id, owner_user_id).await
    }

    pub async fn delete_machine(&self, id: &str, owner_user_id: i64) -> Result<bool, sqlx::Error> {
        let res = sqlx::query("DELETE FROM machines WHERE id = ?1 AND owner_user_id = ?2")
            .bind(id)
            .bind(owner_user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn touch_machine_heartbeat(
        &self,
        id: &str,
        os: Option<&str>,
        arch: Option<&str>,
        hostname: Option<&str>,
        hw_encoder: Option<&str>,
        agent_id: Option<&str>,
        rtt_p99_ms: Option<f64>,
        candidates_json: Option<&str>,
        now: i64,
    ) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            r#"UPDATE machines
               SET last_seen = ?1,
                   os = COALESCE(?2, os),
                   arch = COALESCE(?3, arch),
                   hostname = COALESCE(?4, hostname),
                   hw_encoder = COALESCE(?5, hw_encoder),
                   agent_id = COALESCE(?6, agent_id),
                   last_rtt_p99_ms = COALESCE(?7, last_rtt_p99_ms),
                   last_candidates_json = COALESCE(?8, last_candidates_json)
               WHERE id = ?9"#,
        )
        .bind(now)
        .bind(os)
        .bind(arch)
        .bind(hostname)
        .bind(hw_encoder)
        .bind(agent_id)
        .bind(rtt_p99_ms)
        .bind(candidates_json)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mem_db() -> Db {
        Db::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn upsert_user_is_idempotent_by_sub() {
        let db = mem_db().await;
        let u1 = db
            .upsert_user("wid_abc", Some("a@b.c"), Some("Alice"), false, 100)
            .await
            .unwrap();
        let u2 = db
            .upsert_user("wid_abc", Some("a2@b.c"), Some("Alice2"), true, 200)
            .await
            .unwrap();
        assert_eq!(u1.id, u2.id, "same sub must map to same row");
        assert_eq!(u2.email.as_deref(), Some("a2@b.c"));
        assert!(u2.is_super_admin);
    }

    #[tokio::test]
    async fn setup_code_is_hashed_and_consumed_once_with_owner_scope() {
        let db = mem_db().await;
        let user = db
            .upsert_user("wid_setup", None, None, false, 100)
            .await
            .unwrap();
        let raw_code = "a".repeat(64);
        let code_hash = crate::agents::sha256_hex(&raw_code);
        db.insert_tunnel_setup(&code_hash, user.id, "bench-test", 700, 100)
            .await
            .unwrap();
        assert!(db.tunnel_setup_status(&raw_code).await.unwrap().is_none());

        let tunnel = db
            .consume_tunnel_setup(
                &code_hash,
                "agent-1",
                "https://bench-test.example.com",
                "http",
                "long-lived-tunnel-only-token",
                101,
                10,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tunnel.owner_user_id, user.id);
        assert_eq!(tunnel.subdomain, "bench-test");
        assert_eq!(
            tunnel.auth_token.as_deref(),
            Some("long-lived-tunnel-only-token")
        );
        assert!(
            db.consume_tunnel_setup(
                &code_hash,
                "agent-1",
                "https://bench-test.example.com",
                "http",
                "second-token",
                102,
                10,
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    #[tokio::test]
    async fn setup_code_expiry_and_quota_do_not_issue_tunnels() {
        let db = mem_db().await;
        let user = db
            .upsert_user("wid_setup_limits", None, None, false, 100)
            .await
            .unwrap();
        let expired_hash = crate::agents::sha256_hex(&"b".repeat(64));
        db.insert_tunnel_setup(&expired_hash, user.id, "expired", 200, 100)
            .await
            .unwrap();
        assert!(
            db.consume_tunnel_setup(
                &expired_hash,
                "agent-1",
                "https://expired.example.com",
                "http",
                "token",
                200,
                10
            )
            .await
            .unwrap()
            .is_none()
        );

        let quota_hash = crate::agents::sha256_hex(&"c".repeat(64));
        db.insert_tunnel_setup(&quota_hash, user.id, "quota", 900, 100)
            .await
            .unwrap();
        let error = db
            .consume_tunnel_setup(
                &quota_hash,
                "agent-1",
                "https://quota.example.com",
                "http",
                "token",
                201,
                0,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, TunnelSetupConsumeError::QuotaExceeded));
        assert_eq!(
            db.tunnel_setup_status(&quota_hash).await.unwrap(),
            Some(("quota".into(), 900, false))
        );
    }

    #[tokio::test]
    async fn tunnels_are_owner_scoped_and_unique_per_node_subdomain() {
        let db = mem_db().await;
        let u = db.upsert_user("wid_x", None, None, false, 0).await.unwrap();
        let other = db.upsert_user("wid_y", None, None, false, 0).await.unwrap();

        db.insert_tunnel(
            u.id,
            "nodeA",
            "myapp",
            "https://myapp.a.example.com",
            "http",
            "tok1",
            1,
        )
        .await
        .unwrap();
        let dup = db
            .insert_tunnel(
                u.id,
                "nodeA",
                "myapp",
                "https://myapp.a.example.com",
                "http",
                "tok2",
                2,
            )
            .await;
        assert!(dup.is_err(), "duplicate (node_id, subdomain) must fail");
        db.insert_tunnel(
            u.id,
            "nodeB",
            "myapp",
            "https://myapp.b.example.com",
            "http",
            "tok3",
            3,
        )
        .await
        .unwrap();

        let mine = db.list_tunnels_by_owner(u.id).await.unwrap();
        assert_eq!(mine.len(), 2);
        let theirs = db.list_tunnels_by_owner(other.id).await.unwrap();
        assert_eq!(theirs.len(), 0, "tunnels must be owner-scoped");
    }

    #[tokio::test]
    async fn find_tunnel_by_token_roundtrips() {
        let db = mem_db().await;
        let u = db.upsert_user("wid_t", None, None, false, 0).await.unwrap();
        db.insert_tunnel(
            u.id,
            "nodeA",
            "myapp",
            "https://myapp.a.example.com",
            "http",
            "secret_tok",
            1,
        )
        .await
        .unwrap();

        let found = db.find_tunnel_by_token("secret_tok").await.unwrap();
        assert!(found.is_some(), "known token must resolve a tunnel");
        assert_eq!(found.unwrap().subdomain, "myapp");
        assert!(
            db.find_tunnel_by_token("wrong").await.unwrap().is_none(),
            "unknown token must be None"
        );
    }

    #[tokio::test]
    async fn report_target_requires_a_complete_hostname_match() {
        let db = mem_db().await;
        let u = db
            .upsert_user("wid_report", None, None, false, 0)
            .await
            .unwrap();
        db.insert_tunnel(
            u.id,
            "nodeA",
            "demo",
            "https://demo.a.example.com",
            "http",
            "report_tok",
            1,
        )
        .await
        .unwrap();

        assert!(
            db.find_tunnel_for_report("https://demo.a.example.com/path")
                .await
                .unwrap()
                .is_some()
        );
        assert!(db.find_tunnel_for_report("demo").await.unwrap().is_some());
        assert!(
            db.find_tunnel_for_report("demo.attacker.example")
                .await
                .unwrap()
                .is_none(),
            "an unrelated hostname sharing the first label must not resolve"
        );
    }

    #[tokio::test]
    async fn touch_tunnels_last_seen_sets_now() {
        let db = mem_db().await;
        let u = db.upsert_user("wid_h", None, None, false, 0).await.unwrap();
        db.insert_tunnel(
            u.id,
            "nodeA",
            "live",
            "https://live.a.example.com",
            "http",
            "tk",
            1,
        )
        .await
        .unwrap();
        db.touch_tunnels_last_seen("nodeA", &["live".to_string()], 4242)
            .await
            .unwrap();
        let t = db.list_tunnels_by_owner(u.id).await.unwrap();
        assert_eq!(t[0].last_seen, Some(4242));
    }

    #[test]
    fn hmac_wid_sub_is_stable_keyed_and_never_plaintext() {
        // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?".
        assert_eq!(
            hmac_wid_sub("what do ya want for nothing?", "Jefe"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Different secret → different digest (keying is honored).
        assert_ne!(
            hmac_wid_sub("wid_abc", "secret1"),
            hmac_wid_sub("wid_abc", "secret2")
        );
        // Output is a hex digest, never the raw subject.
        let h = hmac_wid_sub("wid_secret_subject", "k");
        assert_eq!(h.len(), 64);
        assert!(!h.contains("wid_secret_subject"));
    }

    #[tokio::test]
    async fn owner_for_subdomain_on_node_resolves_correctly() {
        let db = mem_db().await;
        let u = db.upsert_user("wid_o", None, None, false, 0).await.unwrap();
        let other = db
            .upsert_user("wid_o2", None, None, false, 0)
            .await
            .unwrap();
        db.insert_tunnel(
            u.id,
            "nodeA",
            "demo",
            "https://demo.a.example.com",
            "http",
            "t1",
            1,
        )
        .await
        .unwrap();
        db.insert_tunnel(
            other.id,
            "nodeB",
            "demo",
            "https://demo.b.example.com",
            "http",
            "t2",
            2,
        )
        .await
        .unwrap();

        // Exact (subdomain, node_id) match resolves the correct owner.
        assert_eq!(
            db.owner_for_subdomain_on_node("demo", "nodeA")
                .await
                .unwrap(),
            Some(u.id)
        );
        assert_eq!(
            db.owner_for_subdomain_on_node("demo", "nodeB")
                .await
                .unwrap(),
            Some(other.id)
        );
        // Node not in the DB → None.
        assert_eq!(
            db.owner_for_subdomain_on_node("demo", "nodeC")
                .await
                .unwrap(),
            None
        );
        // Subdomain not registered on that node → None.
        assert_eq!(
            db.owner_for_subdomain_on_node("nope", "nodeA")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn audit_events_insert_and_owner_scoped_list() {
        let db = mem_db().await;
        let u = db
            .upsert_user("wid_au", None, None, false, 0)
            .await
            .unwrap();
        let other = db
            .upsert_user("wid_ot", None, None, false, 0)
            .await
            .unwrap();

        let row = AuditInsert {
            ts: 1000,
            agent_id: "agentA".into(),
            subdomain: "demo".into(),
            owner_user_id: Some(u.id),
            wid_sub_hash: Some(hmac_wid_sub("visitor", "k")),
            method: "GET".into(),
            host: "demo.a.example.com".into(),
            path: "/api/x".into(),
            status: 200,
            req_bytes: 10,
            resp_bytes: 20,
            latency_ms: 5,
            caller_ip: Some("1.2.3.4".into()),
        };
        let n = db.insert_audit_events(&[row]).await.unwrap();
        assert_eq!(n, 1);

        let mine = db.list_audit_for_owner(u.id, 50).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].subdomain, "demo");
        assert_eq!(mine[0].method, "GET");
        assert_eq!(mine[0].status, 200);

        let theirs = db.list_audit_for_owner(other.id, 50).await.unwrap();
        assert_eq!(theirs.len(), 0, "audit must be owner-scoped");

        let all = db.list_audit_all(50).await.unwrap();
        assert_eq!(all.len(), 1, "super-admin view sees every row");
    }

    #[tokio::test]
    async fn list_audit_respects_limit_and_recency() {
        let db = mem_db().await;
        let u = db
            .upsert_user("wid_lim", None, None, false, 0)
            .await
            .unwrap();
        let rows: Vec<AuditInsert> = (0..5)
            .map(|i| AuditInsert {
                ts: 1000 + i,
                agent_id: "a".into(),
                subdomain: "demo".into(),
                owner_user_id: Some(u.id),
                wid_sub_hash: None,
                method: "GET".into(),
                host: "h".into(),
                path: format!("/{i}"),
                status: 200,
                req_bytes: 0,
                resp_bytes: 0,
                latency_ms: 0,
                caller_ip: None,
            })
            .collect();
        db.insert_audit_events(&rows).await.unwrap();
        let recent = db.list_audit_for_owner(u.id, 2).await.unwrap();
        assert_eq!(recent.len(), 2, "limit must cap the result");
        assert_eq!(recent[0].ts, 1004, "newest first");
        assert_eq!(recent[1].ts, 1003);
    }

    #[tokio::test]
    async fn tunnel_exists_for_subdomain_returns_correct_bool() {
        let db = mem_db().await;
        let u = db
            .upsert_user("wid_ex", None, None, false, 0)
            .await
            .unwrap();
        db.insert_tunnel(
            u.id,
            "nodeA",
            "myapp",
            "https://myapp.a.example.com",
            "http",
            "tok",
            1,
        )
        .await
        .unwrap();
        assert!(
            db.tunnel_exists_for_subdomain("myapp").await,
            "known subdomain must return true"
        );
        assert!(
            !db.tunnel_exists_for_subdomain("unknown").await,
            "unknown subdomain must return false"
        );
        assert!(
            !db.tunnel_exists_for_subdomain("").await,
            "empty subdomain must return false"
        );
    }

    #[tokio::test]
    async fn temp_tunnel_insert_claim_and_expiry() {
        let db = mem_db().await;
        let t = db
            .insert_temp_tunnel(
                "nodeA",
                "guest1",
                "https://guest1.a.example.com",
                "http",
                "auth_tmp",
                "claim_secret",
                5000,
                Some("1.2.3.4"),
                1000,
            )
            .await
            .unwrap();
        assert_eq!(t.owner_user_id, 0);
        assert!(t.is_temporary);
        assert_eq!(t.expires_at, Some(5000));
        assert_eq!(t.claim_token.as_deref(), Some("claim_secret"));
        assert_eq!(t.creator_ip.as_deref(), Some("1.2.3.4"));

        assert_eq!(db.count_temp_tunnels(1000).await.unwrap(), 1);
        assert_eq!(
            db.count_temp_tunnels_by_ip("1.2.3.4", 1000).await.unwrap(),
            1
        );
        // Past expiry: not counted as active.
        assert_eq!(db.count_temp_tunnels(6000).await.unwrap(), 0);

        let found = db
            .find_tunnel_by_claim_token("claim_secret")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, t.id);

        let u = db
            .upsert_user("wid_claim", None, None, false, 0)
            .await
            .unwrap();
        let claimed = db.claim_tunnel(t.id, u.id).await.unwrap().unwrap();
        assert_eq!(claimed.owner_user_id, u.id);
        assert!(!claimed.is_temporary);
        assert!(claimed.claim_token.is_none());
        assert!(claimed.expires_at.is_none());

        // Token gone after claim.
        assert!(
            db.find_tunnel_by_claim_token("claim_secret")
                .await
                .unwrap()
                .is_none()
        );
        // Appears in owner's list; guest sentinel owner 0 is empty after claim.
        let mine = db.list_tunnels_by_owner(u.id).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(db.list_tunnels_by_owner(0).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn delete_expired_temp_tunnels_only_removes_expired() {
        let db = mem_db().await;
        db.insert_temp_tunnel(
            "nodeA",
            "alive",
            "https://alive.a.example.com",
            "http",
            "a1",
            "c1",
            9000,
            None,
            1000,
        )
        .await
        .unwrap();
        db.insert_temp_tunnel(
            "nodeA",
            "dead",
            "https://dead.a.example.com",
            "http",
            "a2",
            "c2",
            2000,
            None,
            1000,
        )
        .await
        .unwrap();
        // Permanent must never be swept.
        let u = db
            .upsert_user("wid_perm", None, None, false, 0)
            .await
            .unwrap();
        db.insert_tunnel(
            u.id,
            "nodeA",
            "perm",
            "https://perm.a.example.com",
            "http",
            "a3",
            1000,
        )
        .await
        .unwrap();

        let n = db.delete_expired_temp_tunnels(5000).await.unwrap();
        assert_eq!(n, 1, "only the expired temp tunnel is deleted");
        assert!(
            db.find_tunnel_by_token("a1").await.unwrap().is_some(),
            "non-expired temp remains"
        );
        assert!(
            db.find_tunnel_by_token("a2").await.unwrap().is_none(),
            "expired temp removed"
        );
        assert!(
            db.find_tunnel_by_token("a3").await.unwrap().is_some(),
            "permanent tunnel untouched"
        );
    }

    #[tokio::test]
    async fn touch_tunnels_last_seen_is_scoped_by_node() {
        // Two agents each own a tunnel with the SAME subdomain "x"; touching
        // (nodeA, ["x"]) must only update nodeA's tunnel.
        let db = mem_db().await;
        let owner_a = db
            .upsert_user("wid_na", None, None, false, 0)
            .await
            .unwrap();
        let owner_b = db
            .upsert_user("wid_nb", None, None, false, 0)
            .await
            .unwrap();
        db.insert_tunnel(
            owner_a.id,
            "nodeA",
            "x",
            "https://x.a.example.com",
            "http",
            "ta",
            1,
        )
        .await
        .unwrap();
        db.insert_tunnel(
            owner_b.id,
            "nodeB",
            "x",
            "https://x.b.example.com",
            "http",
            "tb",
            1,
        )
        .await
        .unwrap();

        db.touch_tunnels_last_seen("nodeA", &["x".to_string()], 7777)
            .await
            .unwrap();

        let a = db.list_tunnels_by_owner(owner_a.id).await.unwrap();
        let b = db.list_tunnels_by_owner(owner_b.id).await.unwrap();
        assert_eq!(a[0].last_seen, Some(7777), "nodeA's tunnel must be touched");
        assert_eq!(
            b[0].last_seen, None,
            "nodeB's same-subdomain tunnel must stay untouched"
        );
    }
}
