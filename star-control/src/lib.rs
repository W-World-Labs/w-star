#![recursion_limit = "256"]

pub mod agents;
pub mod auth;
pub mod config;
pub mod db;
pub mod moderation;
pub mod openapi;
pub mod ownership;
pub mod p2p;
pub mod routes;
pub mod web_audit;
pub mod web_connect;
pub mod web_machines;
pub mod web_tunnels;
pub mod widauth;

use std::sync::Arc;

#[derive(Clone)]
pub struct WebState {
    pub cp: Arc<agents::ControlPlane>,
    pub db: db::Db,
    pub config: Arc<config::ServerConfig>,
    pub wid_cache: Arc<widauth::TokenCache>,
}

pub fn control_router(state: WebState) -> axum::Router {
    routes::control_router(state)
}

pub mod test_support {
    use super::*;

    pub async fn control_router_and_db_for_tests() -> (axum::Router, db::Db) {
        let db = db::Db::connect("sqlite::memory:").await.unwrap();
        let mut cfg = config::ServerConfig::from_env();
        cfg.web.jwt_secret = "test-secret".into();
        cfg.web.public_url = "http://localhost:8443".into();
        cfg.moderation.evidence_dir = std::env::temp_dir()
            .join(format!("star-review-test-{}", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .into_owned();
        cfg.moderation.auto_capture_reports = false;
        cfg.moderation.screenshot_endpoint = None;
        cfg.moderation.screenshot_api_token = None;
        let state = WebState {
            cp: Arc::new(agents::ControlPlane::new(None)),
            db: db.clone(),
            config: Arc::new(cfg),
            wid_cache: Arc::new(widauth::TokenCache::new()),
        };
        (control_router(state), db)
    }

    pub async fn control_router_and_db_with_wid_token(
        token: &str,
        wid_sub: &str,
    ) -> (axum::Router, db::Db) {
        let db = db::Db::connect("sqlite::memory:").await.unwrap();
        let mut cfg = config::ServerConfig::from_env();
        cfg.web.jwt_secret = "test-secret".into();
        cfg.web.public_url = "http://localhost:8443".into();
        cfg.moderation.evidence_dir = std::env::temp_dir()
            .join(format!("star-review-test-{}", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .into_owned();
        cfg.moderation.auto_capture_reports = false;
        cfg.moderation.screenshot_endpoint = None;
        cfg.moderation.screenshot_api_token = None;
        let wid_cache = Arc::new(widauth::TokenCache::new());
        wid_cache.put(
            token,
            widauth::WidIdentity {
                sub: wid_sub.to_string(),
                email: None,
                name: None,
            },
            auth::now_secs_pub(),
            300,
        );
        let state = WebState {
            cp: Arc::new(agents::ControlPlane::new(None)),
            db: db.clone(),
            config: Arc::new(cfg),
            wid_cache,
        };
        (control_router(state), db)
    }

    pub async fn control_router_for_tests() -> axum::Router {
        control_router_and_db_for_tests().await.0
    }
}
