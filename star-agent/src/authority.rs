//! Subdomain admission authority. Lets an external service (W-Domain) gate
//! which subdomains a tunnel may claim, while keeping the default local
//! first-come-first-served behavior when no authority is configured.

use async_trait::async_trait;
use star_proto::message::TunnelProtocol;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    pub subdomain: String,
    pub owner: Option<String>,
}

#[derive(Debug)]
pub enum AuthorityError {
    Denied(String),
    Unavailable(String),
}

#[async_trait]
pub trait SubdomainAuthority: Send + Sync {
    async fn authorize(
        &self,
        token: &str,
        requested_subdomain: Option<&str>,
        protocol: TunnelProtocol,
        traceparent: Option<&str>,
    ) -> Result<Authorized, AuthorityError>;

    async fn release(
        &self,
        _token: &str,
        _subdomain: Option<&str>,
        _traceparent: Option<&str>,
    ) -> Result<(), AuthorityError> {
        Ok(())
    }
}

/// Default: keep current first-come-first-served behavior (no external authority).
pub struct LocalFcfs;

#[async_trait]
impl SubdomainAuthority for LocalFcfs {
    async fn authorize(
        &self,
        _token: &str,
        requested_subdomain: Option<&str>,
        _protocol: TunnelProtocol,
        _traceparent: Option<&str>,
    ) -> Result<Authorized, AuthorityError> {
        Ok(Authorized {
            subdomain: requested_subdomain.unwrap_or("").to_string(),
            owner: None,
        })
    }
}

/// W-Domain-backed authority: call the public tunnel-claim Open API with a W-ID
/// bearer token.
pub struct WDomainAuthority {
    base_url: String,
    bearer_token: String,
    client: reqwest::Client,
}

impl WDomainAuthority {
    pub fn new(base_url: String, bearer_token: String) -> Self {
        Self {
            base_url,
            bearer_token,
            client: w_http::client(),
        }
    }

    pub fn verify_url(&self) -> String {
        format!(
            "{}/api/tunnel/claims/verify",
            self.base_url.trim_end_matches('/')
        )
    }

    pub fn release_url(&self) -> String {
        format!(
            "{}/api/tunnel/claims/release",
            self.base_url.trim_end_matches('/')
        )
    }

    pub fn proto_str(p: TunnelProtocol) -> &'static str {
        match p {
            TunnelProtocol::Http => "HTTP",
            TunnelProtocol::Tcp => "TCP",
            TunnelProtocol::Udp => "UDP",
        }
    }
}

#[async_trait]
impl SubdomainAuthority for WDomainAuthority {
    async fn authorize(
        &self,
        token: &str,
        requested_subdomain: Option<&str>,
        protocol: TunnelProtocol,
        traceparent: Option<&str>,
    ) -> Result<Authorized, AuthorityError> {
        let sub = requested_subdomain.unwrap_or("");
        let mut request = self
            .client
            .post(self.verify_url())
            .bearer_auth(&self.bearer_token)
            .json(&serde_json::json!({
                "token": token,
                "subdomain": sub,
                "protocol": Self::proto_str(protocol),
            }));
        if let Some(value) = traceparent {
            request = request.header("traceparent", value);
        }
        let resp = request
            .send()
            .await
            .map_err(|e| AuthorityError::Unavailable(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AuthorityError::Unavailable(format!(
                "authority verification returned HTTP {}",
                resp.status()
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AuthorityError::Unavailable(e.to_string()))?;
        if json["allow"].as_bool() == Some(true) {
            Ok(Authorized {
                subdomain: sub.to_string(),
                owner: json["owner"].as_str().map(str::to_string),
            })
        } else {
            Err(AuthorityError::Denied(
                json["reason"].as_str().unwrap_or("denied").to_string(),
            ))
        }
    }

    async fn release(
        &self,
        token: &str,
        subdomain: Option<&str>,
        traceparent: Option<&str>,
    ) -> Result<(), AuthorityError> {
        let mut request = self
            .client
            .post(self.release_url())
            .bearer_auth(&self.bearer_token)
            .json(&serde_json::json!({
                "token": token,
                "subdomain": subdomain.unwrap_or(""),
            }));
        if let Some(value) = traceparent {
            request = request.header("traceparent", value);
        }
        let resp = request
            .send()
            .await
            .map_err(|e| AuthorityError::Unavailable(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AuthorityError::Unavailable(format!(
                "authority release returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_open_api_urls() {
        let a = WDomainAuthority::new("https://domain.example/".into(), "s".into());
        assert_eq!(
            a.verify_url(),
            "https://domain.example/api/tunnel/claims/verify"
        );
        assert_eq!(
            a.release_url(),
            "https://domain.example/api/tunnel/claims/release"
        );
    }

    #[test]
    fn proto_strings() {
        assert_eq!(WDomainAuthority::proto_str(TunnelProtocol::Http), "HTTP");
        assert_eq!(WDomainAuthority::proto_str(TunnelProtocol::Tcp), "TCP");
        assert_eq!(WDomainAuthority::proto_str(TunnelProtocol::Udp), "UDP");
    }

    #[tokio::test]
    async fn local_fcfs_passes_requested_subdomain() {
        let a = LocalFcfs;
        let r = a
            .authorize("tok", Some("blog"), TunnelProtocol::Http, None)
            .await
            .unwrap();
        assert_eq!(r.subdomain, "blog");
        assert_eq!(r.owner, None);
    }
}
