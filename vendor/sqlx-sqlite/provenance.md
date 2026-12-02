# SQLx SQLite binding compatibility backport

This directory contains the published `sqlx-sqlite` 0.9.0 crate from
<https://crates.io/api/v1/crates/sqlx-sqlite/0.9.0/download>.
The original archive SHA-256 is
`488e99c397a62007e4229aec669a179816339afc6d2620ca6fa420dbee2e982c`.
All 56 original source/license files are retained, including the license link markers and VCS
metadata; all 51 `src/` files are byte-for-byte unchanged. The archive's
`LICENSE-MIT` and `LICENSE-APACHE` contain `../LICENSE-MIT` and
`../LICENSE-APACHE`, respectively. The complete texts are supplied at those
relative paths, fetched from the original published source commit
`003b698e99e024f3621b8043a2426fde5b741171` recorded in `.cargo_vcs_info.json`:

| Complete text | SHA-256 |
| --- | --- |
| [MIT](../LICENSE-MIT) ([upstream](https://github.com/launchbadge/sqlx/blob/003b698e99e024f3621b8043a2426fde5b741171/LICENSE-MIT)) | `5abbdd842310c8f1650fcde3a5a51a3e09412b9e5a6eea87519e0db9e32b339d` |
| [Apache 2.0](../LICENSE-APACHE) ([upstream](https://github.com/launchbadge/sqlx/blob/003b698e99e024f3621b8043a2426fde5b741171/LICENSE-APACHE)) | `c8f5453612253e8ea8bad241617fe74c4a6d5d592ba64ff881668c211b50ac99` |

The only retained original-file change is the normalized `Cargo.toml` dependency range
for `libsqlite3-sys`: `>=0.30.1, <0.38.0` becomes `>=0.30.1, <0.40.0`.
This is the range used by the [official upstream manifest](https://github.com/launchbadge/sqlx/blob/ae659a0ca4e5e6708e589abc216f734deddb8e29/sqlx-sqlite/Cargo.toml)
when verified on 2026-11-10. The published 0.9.0 driver otherwise excludes the
binding that fixes [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).
The application's root lockfile selects `libsqlite3-sys` 0.39.1, with bundled
SQLite 3.54.1. PostgreSQL and the existing read-only domain-admin queries keep
their published SQLx 0.9.0 code and behavior. No system SQLite is required.

The application root `Cargo.lock` exclusively selects the build and audit graph.
The unused upstream `Cargo.lock` is omitted because it pins the vulnerable
pre-patch SQLite binding. The exact original archive can still be verified with
the hash above. Build and audit from the application root; the standalone SDK
locks are audited separately. No advisory exception is added.
Remove this directory and the root patch once a published stable SQLx driver
accepts the patched binding, then resolve the root lockfile and pass all normal
CI and static-release gates.
