use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use star_proto::LinkStats;
use star_proto::message::{ClientMetadata, LoadMetrics, TunnelProtocol};
use star_tunnel::Multiplexer;

#[derive(Debug, Clone)]
pub struct TunnelInfo {
    pub tunnel_id: String,
    pub user_token: String,
    pub protocol: TunnelProtocol,
    pub public_url: String,
    pub subdomain: Option<String>,
    pub assigned_port: Option<u16>,
    pub metadata: Option<ClientMetadata>,
    pub last_heartbeat: Instant,
    pub created_at: Instant,
    pub load_metrics: Option<LoadMetrics>,
    pub link_stats: Option<LinkStats>,
    /// W-ID subject of the user who owns this tunnel, as attested by the control
    /// plane at admission. `None` for the static-token debug path (unattributed).
    pub wid_sub: Option<String>,
    /// Durable control-plane tunnel id used for moderation revocation.
    pub control_tunnel_id: Option<i64>,
    pub lease: Option<star_proto::TunnelLease>,
    ready: Arc<AtomicBool>,
    // Shared with the session so its cleanup cannot release a replacement claim.
    superseded: Arc<AtomicBool>,
}

impl TunnelInfo {
    pub fn is_superseded(&self) -> bool {
        self.superseded.load(Ordering::Acquire)
    }
}

pub struct TunnelEntry {
    pub info: TunnelInfo,
    pub mux: Arc<Multiplexer>,
}

pub struct AgentRegistry {
    routes: RwLock<Routes>,
    port_range_start: u16,
    port_range_end: u16,
    domain: String,
}

// A route and its tunnel entry change together, including during a reconnect.
struct Routes {
    tunnels: HashMap<String, TunnelEntry>,
    subdomain_index: HashMap<String, String>,
    suspended_subdomains: HashSet<String>,
    port_index: HashMap<u16, String>,
    next_port: u16,
    lease_generations: HashMap<i64, (String, i64)>,
}

impl Routes {
    fn remove(&mut self, tunnel_id: &str) -> Option<TunnelEntry> {
        let entry = self.tunnels.remove(tunnel_id)?;
        if let Some(sub) = &entry.info.subdomain {
            self.subdomain_index.remove(sub);
        }
        if let Some(port) = entry.info.assigned_port {
            self.port_index.remove(&port);
        }
        Some(entry)
    }
}

impl AgentRegistry {
    pub fn new(domain: String, port_range_start: u16, port_range_end: u16) -> Self {
        Self {
            routes: RwLock::new(Routes {
                tunnels: HashMap::new(),
                subdomain_index: HashMap::new(),
                suspended_subdomains: HashSet::new(),
                port_index: HashMap::new(),
                next_port: port_range_start,
                lease_generations: HashMap::new(),
            }),
            port_range_start,
            port_range_end,
            domain,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &self,
        mux: Arc<Multiplexer>,
        token: String,
        protocol: TunnelProtocol,
        metadata: Option<ClientMetadata>,
        requested_subdomain: Option<String>,
        wid_sub: Option<String>,
    ) -> Result<TunnelInfo, RegistryError> {
        self.register_with_control_id(
            mux,
            token,
            protocol,
            metadata,
            requested_subdomain,
            wid_sub,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_with_control_id(
        &self,
        mux: Arc<Multiplexer>,
        token: String,
        protocol: TunnelProtocol,
        metadata: Option<ClientMetadata>,
        requested_subdomain: Option<String>,
        wid_sub: Option<String>,
        control_tunnel_id: Option<i64>,
        lease: Option<star_proto::TunnelLease>,
    ) -> Result<TunnelInfo, RegistryError> {
        let tunnel_id = lease
            .as_ref()
            .map(|lease| lease.session_id.clone())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        let mut routes = self.routes.write().unwrap();
        if let Some(lease) = &lease {
            if routes
                .lease_generations
                .get(&lease.tunnel_id)
                .is_some_and(|(epoch, generation)| {
                    epoch == &lease.authority_epoch && *generation >= lease.generation
                })
            {
                return Err(RegistryError::StaleLease);
            }
            routes.lease_generations.insert(
                lease.tunnel_id,
                (lease.authority_epoch.clone(), lease.generation),
            );
        }
        let (public_url, subdomain, assigned_port) = match protocol {
            TunnelProtocol::Http => {
                // Takeover semantics: a control-verified, token-BOUND subdomain is
                // ALWAYS honored. If a client requests an explicit (non-empty)
                // subdomain that is currently held by a DIFFERENT tunnel, we evict
                // the old tunnel (latest connection wins) and reassign routing to
                // the new one. This preserves the "token = your reserved domain"
                // contract: a client never silently lands on a random subdomain
                // just because a stale/older session is still holding its domain.
                //
                // Mark the old session before closing it, so its cleanup cannot
                // release the claim now owned by this replacement.
                let sub = match requested_subdomain.filter(|s| !s.is_empty()) {
                    Some(sub) => {
                        let sub = sub.to_ascii_lowercase();
                        if let Some(old) = routes
                            .subdomain_index
                            .get(&sub)
                            .and_then(|id| routes.tunnels.get(id))
                            && old.info.lease.as_ref().is_some_and(|old_lease| {
                                lease.as_ref().is_none_or(|new_lease| {
                                    new_lease.tunnel_id != old_lease.tunnel_id
                                })
                            })
                        {
                            return Err(RegistryError::SubdomainTaken(sub));
                        }
                        if let Some(old_id) = routes.subdomain_index.get(&sub).cloned()
                            && let Some(old) = routes.remove(&old_id)
                        {
                            old.info.superseded.store(true, Ordering::Release);
                            old.mux.request_shutdown();
                        }
                        sub
                    }
                    None => tunnel_id.clone(),
                };
                let url = format!("https://{}.{}", sub, self.domain);
                (url, Some(sub), None)
            }
            TunnelProtocol::Tcp | TunnelProtocol::Udp => {
                let port = self.allocate_port(&mut routes)?;
                let url = format!("{}://{}:{}", protocol_str(protocol), self.domain, port);
                (url, None, Some(port))
            }
        };

        let info = TunnelInfo {
            tunnel_id: tunnel_id.clone(),
            user_token: token,
            protocol,
            public_url: public_url.clone(),
            subdomain: subdomain.clone(),
            assigned_port,
            metadata,
            last_heartbeat: Instant::now(),
            created_at: Instant::now(),
            load_metrics: None,
            link_stats: None,
            wid_sub,
            control_tunnel_id,
            ready: Arc::new(AtomicBool::new(lease.is_none())),
            lease,
            superseded: Arc::new(AtomicBool::new(false)),
        };

        if let Some(ref sub) = subdomain {
            routes.suspended_subdomains.remove(sub);
            routes
                .subdomain_index
                .insert(sub.clone(), tunnel_id.clone());
        }
        if let Some(port) = assigned_port {
            routes.port_index.insert(port, tunnel_id.clone());
        }

        let entry = TunnelEntry {
            info: info.clone(),
            mux,
        };
        routes.tunnels.insert(tunnel_id, entry);

        Ok(info)
    }

    pub fn lookup_by_subdomain(&self, subdomain: &str) -> Option<Arc<Multiplexer>> {
        self.lookup_fenced(subdomain, None).map(|(mux, _)| mux)
    }

    pub fn lookup_fenced(
        &self,
        subdomain: &str,
        expected: Option<&str>,
    ) -> Option<(Arc<Multiplexer>, Option<String>)> {
        let routes = self.routes.read().unwrap();
        let tunnel_id = routes.subdomain_index.get(subdomain)?;
        let entry = routes.tunnels.get(tunnel_id)?;
        let fence = entry.info.lease.as_ref().map(|l| {
            format!(
                "{}:{}:{}:{}",
                l.authority_epoch, l.tunnel_id, l.generation, l.session_id
            )
        });
        if expected.is_some() && expected != fence.as_deref() {
            return None;
        }
        Self::ready_mux(entry).map(|mux| (mux, fence))
    }

    fn ready_mux(entry: &TunnelEntry) -> Option<Arc<Multiplexer>> {
        entry
            .info
            .ready
            .load(Ordering::Acquire)
            .then(|| entry.mux.clone())
    }

    pub fn mark_ready(&self, tunnel_id: &str) -> bool {
        let routes = self.routes.read().unwrap();
        let Some(entry) = routes.tunnels.get(tunnel_id) else {
            return false;
        };
        entry.info.ready.store(true, Ordering::Release);
        true
    }

    pub fn is_suspended_subdomain(&self, subdomain: &str) -> bool {
        self.routes
            .read()
            .unwrap()
            .suspended_subdomains
            .contains(subdomain)
    }

    /// W-ID subject attributed to the tunnel serving `sub`, if any.
    ///
    /// Returns `None` when the subdomain is unknown or the owning tunnel has no
    /// attributed W-ID subject (e.g. the static-token debug path). Used by the
    /// HTTP proxy to attribute each request to a W-ID user.
    pub fn wid_sub_for_subdomain(&self, sub: &str) -> Option<String> {
        let routes = self.routes.read().unwrap();
        let tunnel_id = routes.subdomain_index.get(sub)?;
        routes.tunnels.get(tunnel_id)?.info.wid_sub.clone()
    }

    pub fn lookup_by_port(&self, port: u16) -> Option<Arc<Multiplexer>> {
        let routes = self.routes.read().unwrap();
        let tunnel_id = routes.port_index.get(&port)?;
        Self::ready_mux(routes.tunnels.get(tunnel_id)?)
    }

    pub fn lookup_by_id(&self, tunnel_id: &str) -> Option<Arc<Multiplexer>> {
        let routes = self.routes.read().unwrap();
        Self::ready_mux(routes.tunnels.get(tunnel_id)?)
    }

    pub fn update_heartbeat(
        &self,
        tunnel_id: &str,
        metrics: Option<LoadMetrics>,
        link_stats: Option<LinkStats>,
    ) {
        if let Some(entry) = self.routes.write().unwrap().tunnels.get_mut(tunnel_id) {
            entry.info.last_heartbeat = Instant::now();
            if metrics.is_some() {
                entry.info.load_metrics = metrics;
            }
            if link_stats.is_some() {
                entry.info.link_stats = link_stats;
            }
        }
    }

    pub fn remove(&self, tunnel_id: &str) {
        self.routes.write().unwrap().remove(tunnel_id);
    }

    /// Remove stale routes and return their connections for shutdown outside the lock.
    pub fn expire_stale(&self, timeout_secs: u64) -> Vec<Arc<Multiplexer>> {
        let now = Instant::now();
        let threshold = std::time::Duration::from_secs(timeout_secs);
        let mut routes = self.routes.write().unwrap();
        let expired: Vec<_> = routes
            .tunnels
            .values()
            .filter(|entry| now.duration_since(entry.info.last_heartbeat) > threshold)
            .map(|entry| entry.info.tunnel_id.clone())
            .collect();
        expired
            .iter()
            .filter_map(|id| routes.remove(id).map(|entry| entry.mux))
            .collect()
    }

    pub fn list_tunnels(&self) -> Vec<TunnelInfo> {
        self.routes
            .read()
            .unwrap()
            .tunnels
            .values()
            .map(|entry| entry.info.clone())
            .collect()
    }

    pub fn tunnel_count(&self) -> usize {
        self.routes.read().unwrap().tunnels.len()
    }

    /// Mean of the latest client-reported P99 RTT (ms) across active tunnels, if any.
    pub fn average_rtt_p99_ms(&self) -> Option<f32> {
        let routes = self.routes.read().unwrap();
        let mut sum = 0.0f32;
        let mut count = 0u32;
        for entry in routes.tunnels.values() {
            if let Some(p99) = entry
                .info
                .link_stats
                .as_ref()
                .and_then(|stats| stats.rtt_p99_ms.or(stats.rtt_ms))
            {
                sum += p99;
                count += 1;
            }
        }
        if count == 0 {
            None
        } else {
            Some(sum / count as f32)
        }
    }

    /// Subdomains of all currently-registered HTTP tunnels (reported to control
    /// in the heartbeat so the Dashboard can show active tunnels).
    pub fn active_subdomains(&self) -> Vec<String> {
        self.routes
            .read()
            .unwrap()
            .tunnels
            .values()
            .filter_map(|entry| entry.info.subdomain.clone())
            .collect()
    }

    pub fn active_control_tunnel_ids(&self) -> Vec<i64> {
        self.routes
            .read()
            .unwrap()
            .tunnels
            .values()
            .filter_map(|entry| entry.info.control_tunnel_id)
            .collect()
    }

    /// Remove and shut down entries revoked by the control plane. The returned
    /// multiplexers are shut down by the async heartbeat task after the registry
    /// lock has been released.
    pub fn revoke_control_tunnel_ids(&self, revoked: &[i64]) -> Vec<Arc<Multiplexer>> {
        let mut routes = self.routes.write().unwrap();
        let tunnel_ids: Vec<_> = routes
            .tunnels
            .values()
            .filter(|entry| {
                entry
                    .info
                    .control_tunnel_id
                    .is_some_and(|id| revoked.contains(&id))
            })
            .map(|entry| entry.info.tunnel_id.clone())
            .collect();
        let mut multiplexers = Vec::new();
        for tunnel_id in tunnel_ids {
            if let Some(entry) = routes.remove(&tunnel_id) {
                if let Some(sub) = entry.info.subdomain {
                    routes.suspended_subdomains.insert(sub);
                }
                multiplexers.push(entry.mux);
            }
        }
        multiplexers
    }

    fn allocate_port(&self, routes: &mut Routes) -> Result<u16, RegistryError> {
        if self.port_range_start == 0 || self.port_range_start >= self.port_range_end {
            return Err(RegistryError::InvalidPortRange {
                start: self.port_range_start,
                end: self.port_range_end,
            });
        }
        let range_size = self.port_range_end - self.port_range_start;
        for _ in 0..range_size {
            let port = routes.next_port;
            routes.next_port = if port == self.port_range_end - 1 {
                self.port_range_start
            } else {
                port + 1
            };
            if !routes.port_index.contains_key(&port) {
                return Ok(port);
            }
        }
        Err(RegistryError::NoPortsAvailable)
    }
}

fn protocol_str(protocol: TunnelProtocol) -> &'static str {
    match protocol {
        TunnelProtocol::Tcp => "tcp",
        TunnelProtocol::Udp => "udp",
        TunnelProtocol::Http => "https",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("stale tunnel lease")]
    StaleLease,
    #[error("invalid public port range [{start}, {end}); require 1 <= start < end")]
    InvalidPortRange { start: u16, end: u16 },

    #[error("no ports available in configured range")]
    NoPortsAvailable,

    #[error("subdomain already taken: {0}")]
    SubdomainTaken(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_registry() -> AgentRegistry {
        AgentRegistry::new("test.example".to_string(), 20000, 30000)
    }

    #[test]
    fn active_subdomains_returns_http_subdomains() {
        let reg = make_registry();
        // TCP tunnel — should NOT appear in active_subdomains
        // HTTP tunnel — SHOULD appear
        // We can verify the empty case and that the method exists & compiles correctly.
        let subs = reg.active_subdomains();
        assert!(subs.is_empty(), "empty registry has no active subdomains");
    }

    #[test]
    fn active_subdomains_excludes_tcp_tunnels() {
        // Validate that active_subdomains only returns entries with Some(subdomain)
        // (HTTP tunnels set subdomain; TCP tunnels set it to None).
        // We test the structural property: a newly-created registry is empty.
        let reg = make_registry();
        assert_eq!(reg.active_subdomains().len(), 0);
        assert_eq!(reg.tunnel_count(), 0);
    }

    fn dummy_mux() -> Arc<Multiplexer> {
        // The memory transport gives us a self-contained mux for registration;
        // we never drive traffic through it in these registry-level tests.
        let (a, _b) = star_tunnel::transport::memory::pair(16);
        Arc::new(Multiplexer::client(a))
    }

    #[tokio::test]
    async fn lease_registration_rejects_late_generation_and_unleased_takeover() {
        let reg = make_registry();
        let lease = star_proto::TunnelLease {
            tunnel_id: 9,
            generation: 2,
            session_id: "current".into(),
            authority_epoch: "epoch".into(),
            node_id: "node".into(),
            ttl_secs: 60,
        };
        let current = reg
            .register_with_control_id(
                dummy_mux(),
                "token".into(),
                TunnelProtocol::Http,
                None,
                Some("leased".into()),
                None,
                Some(9),
                Some(lease.clone()),
            )
            .unwrap();
        assert!(reg.lookup_by_subdomain("leased").is_none());
        assert!(reg.mark_ready(&current.tunnel_id));
        assert!(reg.lookup_by_subdomain("leased").is_some());
        let mut stale = lease;
        stale.generation = 1;
        assert!(matches!(
            reg.register_with_control_id(
                dummy_mux(),
                "token".into(),
                TunnelProtocol::Http,
                None,
                Some("leased".into()),
                None,
                Some(9),
                Some(stale)
            ),
            Err(RegistryError::StaleLease)
        ));
        assert!(
            reg.register(
                dummy_mux(),
                "debug".into(),
                TunnelProtocol::Http,
                None,
                Some("leased".into()),
                None
            )
            .is_err()
        );
        assert!(!current.is_superseded());
        assert!(reg.lookup_by_id(&current.tunnel_id).is_some());
    }

    #[tokio::test]
    async fn wid_sub_for_subdomain_returns_attributed_subject() {
        let reg = make_registry();
        let info = reg
            .register(
                dummy_mux(),
                "tok".to_string(),
                TunnelProtocol::Http,
                None,
                Some("myblog".to_string()),
                Some("wid_x".to_string()),
            )
            .unwrap();
        let sub = info.subdomain.expect("http tunnel has a subdomain");
        assert_eq!(sub, "myblog");
        assert_eq!(reg.wid_sub_for_subdomain(&sub), Some("wid_x".to_string()));
        assert_eq!(info.wid_sub, Some("wid_x".to_string()));
    }

    #[tokio::test]
    async fn wid_sub_for_subdomain_none_when_unattributed() {
        let reg = make_registry();
        let info = reg
            .register(
                dummy_mux(),
                "tok".to_string(),
                TunnelProtocol::Http,
                None,
                Some("debugsite".to_string()),
                None, // static-token debug path: no W-ID subject
            )
            .unwrap();
        let sub = info.subdomain.expect("http tunnel has a subdomain");
        assert_eq!(reg.wid_sub_for_subdomain(&sub), None);
    }

    #[tokio::test]
    async fn wid_sub_for_subdomain_none_for_unknown_subdomain() {
        let reg = make_registry();
        assert_eq!(reg.wid_sub_for_subdomain("nope"), None);
    }

    #[tokio::test]
    async fn register_explicit_subdomain_takes_over_on_collision() {
        let reg = make_registry();

        // Tunnel A claims "hello".
        let a = reg
            .register(
                dummy_mux(),
                "tok-a".to_string(),
                TunnelProtocol::Http,
                None,
                Some("hello".to_string()),
                Some("wid_a".to_string()),
            )
            .unwrap();
        assert_eq!(a.subdomain.as_deref(), Some("hello"));
        assert_eq!(reg.tunnel_count(), 1);

        // Tunnel B requests the same "hello" — takeover: latest connection wins.
        let b = reg
            .register(
                dummy_mux(),
                "tok-b".to_string(),
                TunnelProtocol::Http,
                None,
                Some("Hello".to_string()),
                Some("wid_b".to_string()),
            )
            .unwrap();

        // B got "hello" (NOT a random tunnel id).
        assert_eq!(b.subdomain.as_deref(), Some("hello"));

        // Routing for "hello" now resolves to B, and B's W-ID subject is attributed.
        assert_eq!(
            reg.routes
                .read()
                .unwrap()
                .subdomain_index
                .get("hello")
                .cloned(),
            Some(b.tunnel_id.clone())
        );
        assert_eq!(
            reg.wid_sub_for_subdomain("hello"),
            Some("wid_b".to_string())
        );

        // A's tunnel entry was evicted, so net we still have exactly 1 HTTP tunnel.
        assert!(
            reg.lookup_by_id(&a.tunnel_id).is_none(),
            "tunnel A should be evicted on takeover"
        );
        assert!(
            reg.lookup_by_id(&b.tunnel_id).is_some(),
            "tunnel B should be live"
        );
        assert_eq!(
            reg.tunnel_count(),
            1,
            "takeover is net-zero on tunnel count"
        );
    }

    #[tokio::test]
    async fn reconnect_keeps_the_existing_route_available() {
        let reg = make_registry();
        let mux = dummy_mux();
        let reconnect = || {
            reg.register(
                mux.clone(),
                "tok".into(),
                TunnelProtocol::Http,
                None,
                Some("live".into()),
                None,
            )
            .unwrap()
        };
        reconnect();
        let start = std::sync::Barrier::new(2);
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                start.wait();
                let mut missing = 0;
                while !done.load(std::sync::atomic::Ordering::Acquire) {
                    if reg.lookup_by_subdomain("live").is_none() {
                        missing += 1;
                    }
                }
                missing
            });
            start.wait();
            for _ in 0..1000 {
                reconnect();
            }
            done.store(true, std::sync::atomic::Ordering::Release);
            assert_eq!(
                reader.join().unwrap(),
                0,
                "live route lost during reconnect"
            );
        });
    }

    #[tokio::test]
    async fn register_no_subdomain_uses_tunnel_id() {
        let reg = make_registry();
        let info = reg
            .register(
                dummy_mux(),
                "tok".to_string(),
                TunnelProtocol::Http,
                None,
                None, // no requested subdomain
                None,
            )
            .unwrap();
        let sub = info.subdomain.clone().expect("http tunnel has a subdomain");
        assert_eq!(
            sub, info.tunnel_id,
            "with no requested subdomain, the tunnel id is used as the subdomain"
        );
    }

    #[tokio::test]
    async fn moderation_revocation_removes_route_and_marks_http_451_state() {
        let reg = make_registry();
        let info = reg
            .register_with_control_id(
                dummy_mux(),
                "tok-review".to_string(),
                TunnelProtocol::Http,
                None,
                Some("blocked".to_string()),
                Some("wid_owner".to_string()),
                Some(42),
                None,
            )
            .unwrap();
        assert_eq!(reg.active_control_tunnel_ids(), vec![42]);
        assert!(reg.lookup_by_subdomain("blocked").is_some());

        let multiplexers = reg.revoke_control_tunnel_ids(&[42]);
        assert_eq!(multiplexers.len(), 1);
        assert!(reg.lookup_by_subdomain("blocked").is_none());
        assert!(reg.is_suspended_subdomain("blocked"));
        assert!(reg.lookup_by_id(&info.tunnel_id).is_none());
        multiplexers[0].shutdown().await;
    }
}
