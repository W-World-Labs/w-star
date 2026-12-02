//! # w-http
//!
//! The W fleet's shared **thin reqwest kit** — the single home for the
//! `reqwest::Client` builders and the transient-retry/backoff loops that were
//! copy-pasted byte-near-identically across ~15 projects (gpullmbench's 4 Lazy
//! clients, legacy consumer's `for attempt in 0..4` upstream loop, legacy consumer's
//! `retryable_audit_status`, quant's `no_proxy().timeout(30s)` provider
//! constructors, w-search's `builder().timeout(15s).user_agent(..)`, the
//! `struct Client { base_url, http, token }` REST-client family in w-domain /
//! OneMan / tunnel-star / omnitranslate, …).
//!
//! It is deliberately **thin and un-opinionated about errors**: builders return
//! a bare `reqwest::Client`, the retry kernel returns `reqwest::Result`, and the
//! JSON helpers return `reqwest::Result<R>`. No `w-http` error enum is imposed,
//! so a consumer can adopt one piece (just the retry loop, just the builder)
//! without converting every call site.
//!
//! `w-maas-sdk` re-platforms onto this: its generic `RetryConfig` → [`RetryPolicy`]
//! and `classify_status` → [`is_retryable_status`] move down here; its
//! LLM-specific `FallbackPolicy`/`CredentialPool`/vision-escalation stay local.
//!
//! reqwest 0.13 + rustls/ring only — no native-tls / openssl / aws-lc-sys.

use std::time::Duration;

use reqwest::{Client, ClientBuilder, Response, StatusCode};

/// User-agent stamped on every client built here: `obscura-w-http/<version>`.
pub const USER_AGENT: &str = concat!("obscura-w-http/", env!("CARGO_PKG_VERSION"));

/// The fleet default request timeout (total) — the `timeout(30s)` the majority
/// of the surveyed clients used.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

fn install_default_crypto_provider() {
    // Installing is process-global and idempotent. If another component already
    // selected a provider, rustls keeps that choice and this returns Err.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// A pre-seeded [`ClientBuilder`]: fleet [`USER_AGENT`] + pooled keep-alive, but
/// NO timeout yet — the caller adds `.timeout(..)` / `.no_proxy()` / a custom CA
/// / auth defaults (quant uses `.no_proxy()`, some pin a custom root store).
pub fn builder() -> ClientBuilder {
    // reqwest's provider-neutral rustls feature deliberately does not choose a
    // process-wide crypto backend. Installing ring is idempotent: another W
    // component may already have installed the same (or another) provider.
    install_default_crypto_provider();
    Client::builder()
        .user_agent(USER_AGENT)
        .pool_max_idle_per_host(8)
}

/// The fleet-default client: [`DEFAULT_TIMEOUT`] (30s) total timeout + UA + pool.
pub fn client() -> Client {
    client_with_timeout(DEFAULT_TIMEOUT)
}

/// A client with a custom total timeout (+ fleet UA + pool).
pub fn client_with_timeout(timeout: Duration) -> Client {
    builder()
        .timeout(timeout)
        .build()
        .expect("default reqwest client always builds")
}

/// An SSE/streaming-safe client: a *connect* timeout but **no global timeout** —
/// a global timeout would abort a long-lived streamed (chat-completions SSE)
/// response. This is the w-maas-sdk / omnitranslate streaming posture, first
/// class rather than an afterthought.
pub fn streaming_client(connect_timeout: Duration) -> Client {
    builder()
        .connect_timeout(connect_timeout)
        .build()
        .expect("default reqwest client always builds")
}

/// How a transient operation is retried: attempt count + exponential-backoff
/// bounds. `Default` = 3 retries, 1s base, 30s cap (the legacy consumer/w-maas idiom).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Number of retries AFTER the first attempt (so total tries = 1 + max_retries).
    pub max_retries: u32,
    /// Base backoff delay; doubles each attempt up to `max`.
    pub base: Duration,
    /// Backoff cap.
    pub max: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

/// The fleet's single definition of a transient/retryable HTTP status: any 5xx
/// server error, 429 Too Many Requests, or 408 Request Timeout. (Reconciles
/// legacy consumer's `retryable_audit_status` and w-maas's `classify_status` — one rule.)
pub fn is_retryable_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

/// A transport-level error worth retrying: connect / timeout / request-build
/// (i.e. the request never got a complete response). A decode/redirect error is
/// not retried (the peer answered).
pub fn is_transient_error(e: &reqwest::Error) -> bool {
    e.is_timeout() || e.is_connect() || e.is_request()
}

/// Send a request with retry on transient status or transport error. `make_req`
/// is invoked **fresh each attempt** so a streamed / non-`try_clone`-able body is
/// rebuilt rather than hitting reqwest's `try_clone() -> None` trap. Backs off
/// between attempts via [`w_util::backoff::backoff_delay`]. Returns the last
/// result once retries are exhausted (success, non-retryable status, or error).
pub async fn send_with_retry(
    make_req: impl Fn() -> reqwest::RequestBuilder,
    policy: &RetryPolicy,
) -> reqwest::Result<Response> {
    let mut attempt: u32 = 0;
    loop {
        let result = make_req().send().await;
        let should_retry = match &result {
            Ok(resp) => is_retryable_status(resp.status()),
            Err(e) => is_transient_error(e),
        };
        if !should_retry || attempt >= policy.max_retries {
            return result;
        }
        let delay = w_util::backoff::backoff_delay(policy.base, attempt, policy.max);
        tokio::time::sleep(delay).await;
        attempt += 1;
    }
}

/// Generic op-level retry for any fallible async operation. Retries up to
/// `policy.max_retries` with the same backoff while `is_transient(&err)` holds;
/// returns the first `Ok` or the last `Err`. (For non-reqwest transient ops:
/// legacy consumer's requeue loop, a DB connect, etc.)
pub async fn retry<T, E, Fut>(
    policy: &RetryPolicy,
    is_transient: impl Fn(&E) -> bool,
    op: impl Fn() -> Fut,
) -> Result<T, E>
where
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut attempt: u32 = 0;
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                if attempt >= policy.max_retries || !is_transient(&e) {
                    return Err(e);
                }
                let delay = w_util::backoff::backoff_delay(policy.base, attempt, policy.max);
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        }
    }
}

#[cfg(feature = "json")]
mod json_helpers {
    use super::{Client, StatusCode};
    use serde::{de::DeserializeOwned, Serialize};

    /// POST `body` as JSON to `url` (optional bearer `auth` token), error on a
    /// non-2xx status, then deserialize the JSON response into `R`.
    pub async fn post_json<B: Serialize + ?Sized, R: DeserializeOwned>(
        client: &Client,
        url: &str,
        auth: Option<&str>,
        body: &B,
    ) -> reqwest::Result<R> {
        let mut req = client.post(url).json(body);
        if let Some(token) = auth {
            req = req.bearer_auth(token);
        }
        req.send().await?.error_for_status()?.json::<R>().await
    }

    /// GET `url` (optional bearer `auth` token), error on non-2xx, deserialize
    /// the JSON response into `R`.
    pub async fn get_json<R: DeserializeOwned>(
        client: &Client,
        url: &str,
        auth: Option<&str>,
    ) -> reqwest::Result<R> {
        let mut req = client.get(url);
        if let Some(token) = auth {
            req = req.bearer_auth(token);
        }
        req.send().await?.error_for_status()?.json::<R>().await
    }

    // Suppress an unused-import warning when only one helper is exercised.
    #[allow(unused_imports)]
    use StatusCode as _;
}

#[cfg(feature = "json")]
pub use json_helpers::{get_json, post_json};

/// Build a [`reqwest::blocking::Client`] **without panicking when called from
/// inside a Tokio runtime**.
///
/// `reqwest::blocking` spins up (and immediately drops) its own background Tokio
/// runtime when a client is built. If that drop happens on a thread that already
/// carries a runtime handle in TLS — a server constructing a client during boot
/// under [`tokio::runtime::Runtime::block_on`], or *inside* a
/// [`tokio::task::spawn_blocking`] closure (those threads still carry the parent
/// runtime handle) — it panics with *"Cannot drop a runtime in a context where
/// blocking is not allowed"*. Note that `spawn_blocking` does **not** avoid this:
/// the construction still happens under a runtime handle.
///
/// This builds the client on a dedicated, runtime-handle-free OS thread and joins
/// the result, so it is safe from any context. The caller passes a
/// fully-configured [`reqwest::blocking::ClientBuilder`] — timeouts/user-agent/TLS
/// are the caller's; nothing is baked in here.
///
/// The whole fleet hand-rolled this `std::thread::spawn(|| builder.build()).join()`
/// dance independently (legacy consumer's `download_to_file`, legacy consumer's
/// `shared::http`, and latently-buggy direct builds like gpullmbench's
/// `reqwest::blocking::Client::builder()` inside a `spawn_blocking`).
///
/// ```no_run
/// # #[cfg(feature = "blocking")] {
/// use std::time::Duration;
/// let client = w_http::build_blocking_client(
///     reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)),
/// )?;
/// # let _ = client; }
/// # Ok::<(), reqwest::Error>(())
/// ```
#[cfg(feature = "blocking")]
pub fn build_blocking_client(
    builder: reqwest::blocking::ClientBuilder,
) -> reqwest::Result<reqwest::blocking::Client> {
    std::thread::spawn(move || {
        install_default_crypto_provider();
        builder.build()
    })
    .join()
    .expect("reqwest blocking client builder thread panicked")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_status_is_5xx_429_408_only() {
        for s in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::REQUEST_TIMEOUT,
        ] {
            assert!(is_retryable_status(s), "{s} should be retryable");
        }
        for s in [
            StatusCode::OK,
            StatusCode::CREATED,
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::CONFLICT,
        ] {
            assert!(!is_retryable_status(s), "{s} should NOT be retryable");
        }
    }

    #[test]
    fn default_policy_is_3_retries_1s_30s() {
        let p = RetryPolicy::default();
        assert_eq!(p.max_retries, 3);
        assert_eq!(p.base, Duration::from_secs(1));
        assert_eq!(p.max, Duration::from_secs(30));
    }

    #[test]
    fn builders_construct() {
        let _ = client();
        let _ = client_with_timeout(Duration::from_secs(5));
        let _ = streaming_client(Duration::from_secs(10));
        let _ = builder().build().expect("builder builds");
    }

    // Regression: building a reqwest::blocking::Client from INSIDE a Tokio
    // runtime must not panic with "Cannot drop a runtime in a context where
    // blocking is not allowed". A direct `builder.build()` here would; the
    // OS-thread hop in build_blocking_client makes it safe. (Reproduces the
    // exact context — a runtime-handle-carrying thread — the fleet hit.)
    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_client_builds_inside_tokio_runtime() {
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let client = build_blocking_client(
                reqwest::blocking::Client::builder().timeout(Duration::from_secs(5)),
            );
            assert!(client.is_ok(), "blocking client must build under a runtime");
        });
    }

    #[tokio::test]
    async fn retry_does_initial_plus_max_retries_then_returns_last_err() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let policy = RetryPolicy {
            max_retries: 2,
            base: Duration::from_millis(1),
            max: Duration::from_millis(4),
        };
        let r: Result<(), &str> = retry(
            &policy,
            |_| true, // always transient
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err("boom") }
            },
        )
        .await;
        assert_eq!(r, Err("boom"));
        // 1 initial attempt + 2 retries.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_stops_immediately_on_non_transient() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let r: Result<(), &str> = retry(
            &RetryPolicy::default(),
            |_| false, // never transient
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err("nope") }
            },
        )
        .await;
        assert_eq!(r, Err("nope"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
