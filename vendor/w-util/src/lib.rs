//! # w-util
//!
//! The W fleet's shared **small-but-non-trivial** helpers — the grab-bag
//! of functions that are copy-pasted across the workspace and that carry enough
//! logic (or fix enough latent bugs) to be worth owning in one tested place.
//!
//! This crate is deliberately *narrow*. Bare one-liners that everyone inlines
//! (`Uuid::new_v4().to_string()`, a raw `SystemTime::now()` read) are **not**
//! here — wrapping those buys nothing. What IS here either has real logic or
//! enforces a consistency the fleet currently gets wrong ad-hoc:
//!
//! - [`time`] — infallible, saturating UNIX-epoch clocks. One impl instead of
//!   the i64/u64 × `.unwrap_or(0)`/`.expect()`-**panic**/`.min(MAX)` divergence
//!   found across 19+ projects. (feature `time`)
//! - [`bytes`] — human-readable byte sizes (the substantial KB/MB/GB ladder
//!   duplicated byte-near-identical in 7 projects), in both IEC and SI-labeled
//!   flavors so every consumer is a drop-in. (feature `bytes`)
//! - [`text`] — UTF-8-char-boundary-safe truncation, replacing the naive
//!   `&s[..max]` slices that **panic** on multibyte input. (feature `text`)
//! - [`backoff`] — the exponential `(base * 2^attempt).min(max)` delay
//!   calculator reinvented inline in 4 projects. Pure math, no async, no `rand`.
//!   (feature `backoff`)
//! - [`cache`] — an in-memory TTL cache: the faithful superset of the
//!   `Mutex<HashMap<K,(V,Instant)>>` + manual-expiry map ~10 projects hand-roll,
//!   covering both store-time and read-time TTL **and fixing the unbounded-growth
//!   leak** the lazy-prune copies share. std-only `TtlCache` (feature `cache`);
//!   an optional tokio-backed `AsyncTtlCache` (feature `cache-async`).
//!
//! Everything is **std-only with ZERO external crates** — no openssl/native-tls,
//! no cmake, no async runtime, no `rand` — with a **single opt-in exception**:
//! feature `cache-async` pulls `tokio` (the `sync` feature only) for the async
//! cache twin. The default and every other feature stay zero-dep. It is meant to
//! be the cheapest possible dependency for a CLI, agent, Tauri surface or axum
//! server.
//!
//! Each group is its own cargo feature (`default = []`); a consumer enables only
//! what it duplicates today.
//!
//! ## What this crate deliberately does NOT include
//!
//! - **Prefixed-ID / slug generation** — every project's prefix, truncation
//!   length and charset diverge (`hyp_…[..12]`, `evt_…[..8]`, `rk_<base62-32>`);
//!   a shared signature would be a lie. Keep those domain-local.
//! - **env-var parsing** — the helpers diverge in argument shape (`&str` key vs
//!   `Option<&str>` raw), trimming, empty-filtering and validation; the one
//!   genuinely-generic `env_parse<T>` lives in a single project. Not shared.

#[cfg(feature = "time")]
pub mod time;

#[cfg(feature = "bytes")]
pub mod bytes;

#[cfg(feature = "text")]
pub mod text;

#[cfg(feature = "backoff")]
pub mod backoff;

#[cfg(feature = "mime")]
pub mod mime;

#[cfg(feature = "cache")]
pub mod cache;

#[cfg(feature = "metrics")]
pub mod metrics;
#[cfg(feature = "metrics")]
pub use metrics::saturating_fetch_add;
