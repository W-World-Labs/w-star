//! # w-crypto
//!
//! The shared **pure-Rust crypto primitives** for the W fleet — the
//! faithful, drop-in superset of the hashing / HMAC / encoding helpers a
//! workspace survey found copy-pasted, byte-near-identical, across ~14
//! first-party projects (legacy consumer, w-radar, w-transfer, w-maas, legacy consumer,
//! OneMan-erp, gpullmbench, omni-nvr, legacy consumer, w-monitor,
//! omnitranslate, legacy consumer, legacy consumer, w-cli, …).
//!
//! Each primitive group is its own cargo feature so a consumer takes only what
//! it duplicates today:
//!
//! | feature    | gives                                                                          |
//! |------------|--------------------------------------------------------------------------------|
//! | [`hash`]   | [`sha256_hex`] / [`sha256_hex_str`] — SHA-256 → lowercase hex                    |
//! | [`hmac`]   | [`hmac_sha256`] / [`hmac_sha256_hex`] / [`hmac_sha256_verify`]                   |
//! | [`hex`]    | [`hex_encode`] / [`hex_decode`]                                                  |
//! | [`base64`] | [`base64_encode`] / [`base64_decode`] — standard engine, padded                 |
//! | [`ct`]     | [`ct_eq`] / [`ct_eq_str`] — constant-time equality                               |
//!
//! [`hash`]: crate::hash
//! [`hmac`]: crate::hmac
//! [`hex`]: crate::hex
//! [`base64`]: crate::base64
//! [`ct`]: crate::ct
//!
//! ## Faithful signatures
//!
//! The public fns match what the consumers call today, so migration is a
//! near-drop-in `use w_crypto::sha256_hex;`. The output is byte-identical: every
//! surveyed copy emits **lowercase** hex (`format!("{:x}", ..)` / `hex::encode`
//! / `{:02x}`), so swapping in [`sha256_hex`] cannot change a stored digest.
//!
//! The one name-collision the fleet has — `sha256_hex(&[u8])` (the 8+-project
//! majority) vs `sha256_hex(&str)` (gpullmbench, w-radar tests) — is reconciled
//! by offering BOTH as separate fns ([`sha256_hex`] + [`sha256_hex_str`]) rather
//! than inventing a clever generic, exactly as the brief requires.
//!
//! ## Pure-Rust / rustls
//!
//! RustCrypto only: `sha2`, `hmac`, `hex`, `base64`, `subtle`. No openssl, no
//! native-tls, no aws-lc-sys — nothing that needs cmake or a system C library,
//! so the whole crate builds on the cmake-less Gitea CI runner.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

#[cfg(feature = "hash")]
pub mod hash;

#[cfg(feature = "hmac")]
pub mod hmac;

#[cfg(feature = "hex")]
pub mod hex;

#[cfg(feature = "base64")]
pub mod base64;

#[cfg(feature = "ct")]
pub mod ct;

// --- Flat re-exports so a consumer migrating `fn sha256_hex` writes just
// `use w_crypto::sha256_hex;` — no module path to learn. ---------------------

#[cfg(feature = "hash")]
pub use hash::{sha256, sha256_hex, sha256_hex_str};

#[cfg(feature = "hmac")]
pub use hmac::{hmac_sha256, hmac_sha256_hex, hmac_sha256_verify};

#[cfg(feature = "hex")]
pub use hex::{hex_decode, hex_encode};

#[cfg(feature = "base64")]
pub use base64::{base64_decode, base64_encode};

#[cfg(feature = "ct")]
pub use ct::{ct_eq, ct_eq_str};
