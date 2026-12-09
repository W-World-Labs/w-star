//! Owner-authorized CDN bindings and a single control-plane authority for native
//! and W-Domain sessions. CDN credentials can only read one bound route.
use crate::{
    WebState,
    agents::{AgentNode, sha256_hex},
    db::Tunnel,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

type Failure = (StatusCode, Json<serde_json::Value>);
type Result<T> = std::result::Result<T, Failure>;
fn fail(status: StatusCode, reason: &str) -> Failure {
    (status, Json(serde_json::json!({"error": reason})))
}
fn db_error(_: sqlx::Error) -> Failure {
    fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable")
}
fn unavailable() -> Failure {
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "ownership temporarily unavailable",
    )
}

pub fn hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
pub fn origin_url(value: &str) -> bool {
    let (secure, address) = match value.strip_prefix("https://") {
        Some(v) => (true, v),
        None => match value.strip_prefix("http://") {
            Some(v) => (false, v),
            None => return false,
        },
    };
    address.parse::<std::net::SocketAddr>().is_ok_and(|a| {
        a.port() != 0
            && !a.ip().is_unspecified()
            && !a.ip().is_multicast()
            && (secure || a.ip().is_loopback())
    })
}

#[derive(Deserialize)]
struct Permission {
    allow: bool,
    owner: Option<String>,
    fqdn: Option<String>,
    resource_id: Option<String>,
    credential_id: Option<String>,
    permission_ttl_secs: Option<u64>,
}
struct Grant {
    owner: String,
    fqdn: String,
    resource: String,
}

async fn external_permission(st: &WebState, token: &str, subdomain: &str) -> Result<Grant> {
    let cfg = &st.config.routing;
    let base = cfg
        .authority_url
        .as_deref()
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "invalid token"))?;
    let bearer = cfg
        .authority_bearer_token
        .as_deref()
        .ok_or_else(unavailable)?;
    let url = reqwest::Url::parse(base).map_err(|_| unavailable())?;
    if !(url.scheme() == "https"
        || (url.scheme() == "http"
            && url.host_str().is_some_and(|h| {
                h == "localhost"
                    || h.parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            })))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(unavailable());
    }
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|_| unavailable())?;
    let mut response = http
        .post(format!(
            "{}/api/tunnel/claims/verify",
            base.trim_end_matches('/')
        ))
        .bearer_auth(bearer)
        .json(&serde_json::json!({"token":token,"subdomain":subdomain,"protocol":"HTTP"}))
        .send()
        .await
        .map_err(|_| unavailable())?;
    if !response.status().is_success() {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    let p: Permission = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if !p.allow {
        return Err(fail(StatusCode::FORBIDDEN, "external permission denied"));
    }
    let (Some(owner), Some(fqdn), Some(resource), Some(credential)) =
        (p.owner, p.fqdn, p.resource_id, p.credential_id)
    else {
        return Err(unavailable());
    };
    if owner.is_empty()
        || owner.len() > 256
        || !hostname(&fqdn)
        || uuid::Uuid::parse_str(&resource).is_err()
        || uuid::Uuid::parse_str(&credential).is_err()
        || p.permission_ttl_secs != Some(60)
    {
        return Err(unavailable());
    }
    Ok(Grant {
        owner,
        fqdn,
        resource,
    })
}

/// Fresh permission check on every admission, activation and lease renewal.
pub async fn check_permission(st: &WebState, tunnel: &Tunnel) -> Result<()> {
    let external = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT authority, resource_id, owner, fqdn FROM external_tunnels WHERE tunnel_id = ?",
    )
    .bind(tunnel.id)
    .fetch_optional(&st.db.pool)
    .await
    .map_err(db_error)?;
    if let Some((authority, resource, owner, fqdn)) = external {
        if st.config.routing.authority_url.as_deref() != Some(&authority) {
            return Err(unavailable());
        }
        let grant = external_permission(
            st,
            tunnel.auth_token.as_deref().unwrap_or(""),
            &tunnel.subdomain,
        )
        .await?;
        if grant.resource != resource || grant.owner != owner || grant.fqdn != fqdn {
            return Err(fail(StatusCode::FORBIDDEN, "external identity changed"));
        }
    }
    Ok(())
}

pub async fn resolve_token(st: &WebState, token: &str, preferred: Option<&str>) -> Result<Tunnel> {
    if let Some(tunnel) = st.db.find_tunnel_by_token(token).await.map_err(db_error)? {
        check_permission(st, &tunnel).await?;
        return Ok(tunnel);
    }
    let grant = external_permission(st, token, "").await?;
    let _guard = st.cp.lease_lock.lock().await;
    let authority = st
        .config
        .routing
        .authority_url
        .as_deref()
        .ok_or_else(unavailable)?;
    let existing = sqlx::query_as::<_, (i64,String,String)>(
        "SELECT tunnel_id, owner, fqdn FROM external_tunnels WHERE authority = ? AND resource_id = ?")
        .bind(authority).bind(&grant.resource).fetch_optional(&st.db.pool).await.map_err(db_error)?;
    if let Some((id, owner, fqdn)) = existing {
        if owner != grant.owner || fqdn != grant.fqdn {
            return Err(fail(StatusCode::FORBIDDEN, "external identity changed"));
        }
        sqlx::query("UPDATE tunnels SET auth_token = ? WHERE id = ?")
            .bind(token)
            .bind(id)
            .execute(&st.db.pool)
            .await
            .map_err(db_error)?;
        return st
            .db
            .find_tunnel_by_id(id)
            .await
            .map_err(db_error)?
            .ok_or_else(unavailable);
    }
    let agent = match preferred {
        Some(id) => st.cp.find_agent(id),
        None => st
            .cp
            .list_online_agents()
            .into_iter()
            .filter(|a| a.supports_leases)
            .min_by_key(|a| (a.active_tunnels, a.agent_id.clone())),
    }
    .filter(|a| a.supports_leases)
    .ok_or_else(unavailable)?;
    let subdomain = grant.fqdn.split('.').next().unwrap_or("");
    let owner = st
        .db
        .upsert_user(&grant.owner, None, None, false, crate::auth::now_secs_pub())
        .await
        .map_err(db_error)?;
    let mut tx = st.db.pool.begin().await.map_err(db_error)?;
    let id: i64 = sqlx::query_scalar("INSERT INTO tunnels (owner_user_id,node_id,subdomain,public_url,protocol,auth_token,created_at)
        VALUES (?,?,?,?,'http',?,?) RETURNING id")
        .bind(owner.id).bind(&agent.agent_id).bind(subdomain).bind(format!("https://{subdomain}.{}",agent.l2_domain))
        .bind(token).bind(crate::auth::now_secs_pub()).fetch_one(&mut *tx).await.map_err(|_| fail(StatusCode::CONFLICT, "Agent subdomain already reserved"))?;
    sqlx::query("INSERT INTO external_tunnels VALUES (?,?,?,?,?)")
        .bind(id)
        .bind(authority)
        .bind(&grant.resource)
        .bind(&grant.owner)
        .bind(&grant.fqdn)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    st.db
        .find_tunnel_by_id(id)
        .await
        .map_err(db_error)?
        .ok_or_else(unavailable)
}

#[derive(sqlx::FromRow)]
struct Binding {
    tunnel_id: i64,
    domain: String,
    agents_json: String,
    enabled: bool,
    cooldowns_json: String,
    migrated_at: i64,
}

#[derive(Deserialize)]
pub struct BindRequest {
    auth_token: String,
    domain: String,
    agents: Vec<String>,
    #[serde(default = "enabled")]
    enabled: bool,
}
fn enabled() -> bool {
    true
}

pub async fn bind(
    State(st): State<WebState>,
    Json(body): Json<BindRequest>,
) -> Result<Json<serde_json::Value>> {
    if !hostname(&body.domain) || body.agents.is_empty() || body.agents.len() > 32 {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "domain and bounded Agent pool required",
        ));
    }
    let tunnel = resolve_token(&st, &body.auth_token, None).await?;
    if !tunnel.access_allowed() || tunnel.is_expired(crate::auth::now_secs_pub()) {
        return Err(fail(StatusCode::FORBIDDEN, "tunnel permission denied"));
    }
    if tunnel.protocol != "http" {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "only HTTP bindings are supported",
        ));
    }
    let fqdn: Option<String> =
        sqlx::query_scalar("SELECT fqdn FROM external_tunnels WHERE tunnel_id = ?")
            .bind(tunnel.id)
            .fetch_optional(&st.db.pool)
            .await
            .map_err(db_error)?;
    if fqdn.is_some_and(|fqdn| fqdn != body.domain) {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "external binding must use the verified FQDN",
        ));
    }
    for id in &body.agents {
        if !st
            .cp
            .find_agent(id)
            .is_some_and(|a| a.supports_leases && hostname(&a.l2_domain))
            || !st
                .config
                .routing
                .origins
                .get(id)
                .is_some_and(|url| origin_url(url))
        {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "pool requires lease-capable Agents and configured dedicated origins",
            ));
        }
    }
    let token = format!(
        "route_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let _guard = st.cp.lease_lock.lock().await;
    let mut tx = st.db.pool.begin().await.map_err(db_error)?;
    sqlx::query("INSERT INTO tunnel_bindings (tunnel_id,domain,read_token_hash,agents_json,enabled) VALUES (?,?,?,?,?)
        ON CONFLICT(tunnel_id) DO UPDATE SET domain=excluded.domain,read_token_hash=excluded.read_token_hash,
          agents_json=excluded.agents_json,enabled=excluded.enabled")
        .bind(tunnel.id).bind(&body.domain).bind(sha256_hex(&token)).bind(serde_json::to_string(&body.agents).unwrap())
        .bind(body.enabled).execute(&mut *tx).await.map_err(db_error)?;
    if body.enabled {
        sqlx::query("UPDATE tunnels SET public_url = ? WHERE id = ?")
            .bind(format!("https://{}", body.domain))
            .bind(tunnel.id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(Json(
        serde_json::json!({"tunnel_id":tunnel.id,"domain":body.domain,"read_token":token,"enabled":body.enabled}),
    ))
}

/// Reported connection failures can drain an owner, but can never shorten an
/// outstanding grant. One failed node stays out of this tunnel's pool for 120s.
pub async fn select_owner(
    st: &WebState,
    tunnel: &Tunnel,
    failed_ws_url: Option<&str>,
    failed_session_id: Option<&str>,
) -> Result<(Tunnel, AgentNode)> {
    let _guard = st.cp.lease_lock.lock().await;
    let mut tx = st.db.pool.begin().await.map_err(db_error)?;
    let tunnel = sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE id = ?")
        .bind(tunnel.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(unavailable)?;
    let binding = sqlx::query_as::<_, Binding>(
        "SELECT * FROM tunnel_bindings WHERE tunnel_id = ? AND enabled = 1",
    )
    .bind(tunnel.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(binding) = binding else {
        return st
            .cp
            .find_agent(&tunnel.node_id)
            .map(|a| (tunnel.clone(), a))
            .ok_or_else(|| fail(StatusCode::NOT_FOUND, "agent offline"));
    };
    let now = st.cp.lease_now();
    let mut cooldowns: BTreeMap<String, i64> =
        serde_json::from_str(&binding.cooldowns_json).map_err(|_| unavailable())?;
    cooldowns.retain(|_, until| *until > now);
    let current = st.cp.find_agent(&tunnel.node_id);
    let latest: Option<(String,String,i64)> = sqlx::query_as("SELECT session_id,state,expires_at FROM tunnel_sessions WHERE tunnel_id = ? ORDER BY generation DESC LIMIT 1")
        .bind(tunnel.id).fetch_optional(&mut *tx).await.map_err(db_error)?;
    // A delayed failure report from an old session cannot drain its replacement.
    let current_failure = latest.as_ref().is_none_or(|(session, state, expires)| {
        state == "released" || *expires <= now || failed_session_id == Some(session.as_str())
    });
    if current_failure
        && failed_ws_url.is_some_and(|failed| current.as_ref().is_some_and(|a| a.ws_url == failed))
    {
        cooldowns.entry(tunnel.node_id.clone()).or_insert(now + 120);
        sqlx::query("UPDATE tunnel_bindings SET cooldowns_json = ? WHERE tunnel_id = ?")
            .bind(serde_json::to_string(&cooldowns).unwrap())
            .bind(tunnel.id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    let draining: Vec<String> = sqlx::query_scalar("SELECT node_id FROM draining_agents")
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
    let pool: Vec<String> =
        serde_json::from_str(&binding.agents_json).map_err(|_| unavailable())?;
    if let Some(current) = current.filter(|a| {
        a.supports_leases
            && pool.contains(&a.agent_id)
            && !draining.contains(&a.agent_id)
            && !cooldowns.contains_key(&a.agent_id)
    }) {
        tx.commit().await.map_err(db_error)?;
        return Ok((tunnel.clone(), current));
    }
    let old_epoch: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tunnel_sessions WHERE tunnel_id = ? AND authority_epoch != ?",
    )
    .bind(tunnel.id)
    .bind(&st.cp.lease_epoch)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    let outstanding: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tunnel_sessions WHERE tunnel_id = ? AND authority_epoch = ? AND state != 'released' AND expires_at > ?")
        .bind(tunnel.id).bind(&st.cp.lease_epoch).bind(now).fetch_one(&mut *tx).await.map_err(db_error)?;
    if outstanding > 0
        || (old_epoch > 0 && st.cp.lease_started.elapsed().as_secs() < 60)
        || (binding.migrated_at != 0 && now - binding.migrated_at < 30)
    {
        tx.commit().await.map_err(db_error)?;
        return Err(unavailable());
    }
    let mut candidates = st.cp.list_online_agents();
    candidates.sort_by_key(|a| (a.active_tunnels, a.agent_id.clone()));
    for candidate in candidates.into_iter().filter(|a| {
        a.supports_leases
            && pool.contains(&a.agent_id)
            && !draining.contains(&a.agent_id)
            && !cooldowns.contains_key(&a.agent_id)
            && st
                .config
                .routing
                .origins
                .get(&a.agent_id)
                .is_some_and(|u| origin_url(u))
    }) {
        let conflicts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tunnels WHERE node_id = ? AND subdomain = ? AND id != ?",
        )
        .bind(&candidate.agent_id)
        .bind(&tunnel.subdomain)
        .bind(tunnel.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        if conflicts > 0 {
            continue;
        }
        let public_url = format!("https://{}", binding.domain);
        sqlx::query("UPDATE tunnels SET node_id = ?, public_url = ? WHERE id = ? AND node_id = ?")
            .bind(&candidate.agent_id)
            .bind(&public_url)
            .bind(tunnel.id)
            .bind(&tunnel.node_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        sqlx::query("UPDATE tunnel_bindings SET migrated_at = ? WHERE tunnel_id = ?")
            .bind(now)
            .bind(tunnel.id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        let mut updated = tunnel.clone();
        updated.node_id = candidate.agent_id.clone();
        updated.public_url = public_url;
        return Ok((updated, candidate));
    }
    tx.commit().await.map_err(db_error)?;
    Err(unavailable())
}

pub async fn renewal_allowed(st: &WebState, tunnel: &Tunnel) -> Result<()> {
    check_permission(st, tunnel).await?;
    if !tunnel.access_allowed() || tunnel.is_expired(crate::auth::now_secs_pub()) {
        return Err(fail(StatusCode::CONFLICT, "tunnel permission denied"));
    }
    let draining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM draining_agents WHERE node_id = ?")
            .bind(&tunnel.node_id)
            .fetch_one(&st.db.pool)
            .await
            .map_err(db_error)?;
    let cooldowns: Option<String> = sqlx::query_scalar(
        "SELECT cooldowns_json FROM tunnel_bindings WHERE tunnel_id = ? AND enabled = 1",
    )
    .bind(tunnel.id)
    .fetch_optional(&st.db.pool)
    .await
    .map_err(db_error)?;
    let blocked = cooldowns
        .map(|s| serde_json::from_str::<BTreeMap<String, i64>>(&s))
        .transpose()
        .map_err(|_| unavailable())?
        .is_some_and(|m| {
            m.get(&tunnel.node_id)
                .is_some_and(|until| *until > st.cp.lease_now())
        });
    if draining > 0 || blocked {
        return Err(fail(StatusCode::CONFLICT, "owner draining"));
    }
    Ok(())
}

#[derive(Serialize, sqlx::FromRow)]
struct Route {
    tunnel_id: i64,
    generation: i64,
    session_id: String,
    authority_epoch: String,
    node_id: String,
    #[serde(skip)]
    expires_at: i64,
    #[serde(skip)]
    state: String,
    #[sqlx(default)]
    origin_url: String,
    #[sqlx(default)]
    origin_host: String,
    #[sqlx(default)]
    valid_for_secs: i64,
}

pub async fn snapshot(
    State(st): State<WebState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.starts_with("route_"))
        .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "routing credential required"))?;
    let binding =
        sqlx::query_as::<_, Binding>("SELECT * FROM tunnel_bindings WHERE read_token_hash = ?")
            .bind(sha256_hex(token))
            .fetch_optional(&st.db.pool)
            .await
            .map_err(db_error)?
            .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "invalid routing credential"))?;
    let tunnel = st
        .db
        .find_tunnel_by_id(binding.tunnel_id)
        .await
        .map_err(db_error)?;
    let allowed = if let Some(tunnel) = &tunnel {
        match check_permission(&st, tunnel).await {
            Ok(()) => tunnel.access_allowed() && !tunnel.is_expired(crate::auth::now_secs_pub()),
            Err((code, _)) if code == StatusCode::FORBIDDEN => false,
            Err(e) => return Err(e),
        }
    } else {
        false
    };
    let _guard = st.cp.lease_lock.lock().await;
    let mut tx = st.db.pool.begin().await.map_err(db_error)?;
    // Snapshot sequence is durable, including expiry/permission observations.
    // This increments bookkeeping only; the credential cannot mutate a resource.
    let revision: i64 = sqlx::query_scalar(
        "UPDATE routing_clock SET revision = revision + 1 WHERE id = 1 RETURNING revision",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    let current =
        sqlx::query_as::<_, Binding>("SELECT * FROM tunnel_bindings WHERE read_token_hash = ?")
            .bind(sha256_hex(token))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?
            .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "binding changed"))?;
    let durable = sqlx::query_as::<_, Tunnel>("SELECT * FROM tunnels WHERE id = ?")
        .bind(current.tunnel_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
    // A permission response obtained before the lock cannot authorize a new
    // credential or a concurrent moderation change.
    let allowed = allowed
        && durable
            .as_ref()
            .zip(tunnel.as_ref())
            .is_some_and(|(new, old)| {
                new.auth_token == old.auth_token
                    && new.access_allowed()
                    && !new.is_expired(crate::auth::now_secs_pub())
            });
    let tunnel = durable;
    let mut route = sqlx::query_as::<_, Route>(
        "SELECT * FROM tunnel_sessions WHERE tunnel_id = ? ORDER BY generation DESC LIMIT 1",
    )
    .bind(binding.tunnel_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    if let (Some(route), Some(tunnel)) = (&mut route, &tunnel) {
        let domain: Option<String> =
            sqlx::query_scalar("SELECT l2_domain FROM agents WHERE id = ?")
                .bind(&route.node_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?;
        route.origin_host = format!("{}.{}", tunnel.subdomain, domain.unwrap_or_default());
        route.origin_url = st
            .config
            .routing
            .origins
            .get(&route.node_id)
            .cloned()
            .unwrap_or_default();
        route.valid_for_secs = route
            .expires_at
            .saturating_sub(st.cp.lease_now())
            .saturating_sub(5)
            .clamp(0, 55);
    }
    let route = route.filter(|r| {
        allowed
            && current.enabled
            && r.state == "ready"
            && r.authority_epoch == st.cp.lease_epoch
            && r.valid_for_secs > 0
            && origin_url(&r.origin_url)
            && hostname(&r.origin_host)
            && tunnel.as_ref().is_some_and(|t| t.node_id == r.node_id)
    });
    tx.commit().await.map_err(db_error)?;
    Ok(Json(
        serde_json::json!({"complete":true,"authority_epoch":st.cp.lease_epoch,"revision":revision,
        "tunnel_id":binding.tunnel_id,"domain":current.domain,"route":route}),
    ))
}

#[derive(Deserialize)]
pub struct DrainRequest {
    draining: bool,
}
pub async fn drain(
    State(st): State<WebState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DrainRequest>,
) -> Result<Json<serde_json::Value>> {
    let jar = axum_extra::extract::cookie::CookieJar::from_headers(&headers);
    let user = crate::auth::resolve_user(&st, &jar, &headers)
        .await
        .map_err(|s| fail(s, "authentication failed"))?
        .ok_or_else(|| fail(StatusCode::FORBIDDEN, "admin required"))?;
    let admin: bool = sqlx::query_scalar("SELECT is_super_admin FROM users WHERE id = ?")
        .bind(user)
        .fetch_one(&st.db.pool)
        .await
        .map_err(db_error)?;
    if !admin {
        return Err(fail(StatusCode::FORBIDDEN, "admin required"));
    }
    let query = if body.draining {
        "INSERT INTO draining_agents VALUES (?) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM draining_agents WHERE node_id = ?"
    };
    sqlx::query(query)
        .bind(&id)
        .execute(&st.db.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        serde_json::json!({"agent_id":id,"draining":body.draining}),
    ))
}
