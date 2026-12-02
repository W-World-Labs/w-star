# w-self-update

Small Rust self-update library for Gitea and public GitHub Releases. MIT licensed.

## GitHub

```rust,no_run
w_self_update::check_update(w_self_update::UpdateConfig {
    repo: "example/my-project",
    current_version: env!("CARGO_PKG_VERSION"),
    binary_name: "my-project-linux-amd64",
    gitea_url: "https://api.github.com",
    token_env: "", // Public releases need no token.
    ..Default::default()
});
```

The legacy `gitea_url` field identifies the provider; no API migration is needed.
GitHub uses `/repos/{owner}/{repo}/releases/latest` or an exact `v{pin}` tag.
Optionally set `token_env` to a dedicated name such as `MY_PROJECT_GITHUB_TOKEN`
for authenticated metadata requests. GitHub never reads `W_SELF_UPDATE_TOKEN`,
`W_GITEA_TOKEN`, or `GITEA_TOKEN`, even when selected as `token_env`.
GitHub browser downloads and their CDN redirects receive no authorization.
Private GitHub release downloads and GitHub Enterprise are not supported.
See the [GitHub release API documentation](https://docs.github.com/en/rest/releases/releases).

## Gitea compatibility

Set `gitea_url` to your Gitea origin. The existing `UpdateConfig`, `check_update`,
`check_latest`, `apply_update`, `resolve_pinned_version`, `resolve_release_token`,
`resolve_release_token_with`, and `gitea_authorization_header` APIs are retained.
For Gitea, the configured environment name is checked first, followed by
`W_SELF_UPDATE_TOKEN`, `W_GITEA_TOKEN`, and `GITEA_TOKEN`. A token is sent only to
the configured origin. A cross-origin download redirect permanently drops it.
Use HTTPS; HTTP is accepted only for loopback development endpoints.

## Release requirements and safety

- Publish the exact `binary_name` asset. The existing Linux/amd64 name fallback
  remains for compatibility.
- Also publish `SHA256SUMS` with `hex_digest  asset-name` entries, or
  `asset-name.sha256` containing that format or a single hex digest. Checksums
  must be 64 hexadecimal characters. Missing, malformed, duplicate, or mismatched
  checksum entries stop the update before the current binary is touched.
- Automatic application is disabled by default. Explicit `pinned_version` takes
  precedence over `W_PINNED_VERSION`; a pin allows upgrade or downgrade only to
  that version. Unpinned updates accept only newer semver releases.
- API requests have a 15-second timeout and a 4 MiB response limit. Downloads have
  a 300-second timeout, at most two redirects, and 256 MiB binary / 1 MiB checksum
  limits, enforced while reading even without `Content-Length`. HTTPS redirects
  cannot downgrade to HTTP. The new executable is staged exclusively, synced,
  and installed with a backup; a failed installation attempts backup restoration.

**0.2.4 security behavior change:** previous versions could continue after
checksum lookup failed. Applying an update now requires a valid checksum. SHA256
checks integrity against the authenticated release source; applications that
require publisher signatures must retain their signature verification.

## Build and releases

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo audit --file Cargo.lock
cargo package --locked
```

The local Gitea [source checks](.gitea/workflows/source-check.yml) are started
manually with `workflow_dispatch` and `runner_label: lan-rust196`. This label is
reserved for the preinstalled Rust 1.96.0 image, including rustfmt, clippy,
cargo-audit 0.22.2,
Gitleaks 8.30.1, Git, Python 3.11 or newer, and a C compiler for ring. Jobs do not
install the toolchain, publish a release, upload packages, or deploy services.
The existing tests are retained; no tests are added by this CI migration.

CI fetches locked dependencies once for the compiler's host target, then runs
the compiler checks and package verification offline. The package's normal
verification build remains enabled. Cargo's registry index, compressed crate
cache, and Git database are cached separately from build output. Build keys
require a nonempty image-supplied `W_CI_TOOLCHAIN_PROFILE` and include it with
the compiler and C compiler fingerprints, target, locked dependency and
manifest hashes, build settings, and source commit; a matching dependency prefix
can restore output from the previous commit. The audit database has its own
daily key scoped to the same image profile and tools, and is updated by the
audit step. Credentials and the complete Cargo
home are never cached. Runner supplies the cache endpoint and runtime token.
Actual cache hits and timing must be checked in the cold and warm job logs.

Release publication is paused while source CI is restored on the private forge.
Consumers can still pin an exact source commit in their Cargo dependency.

## Origin

Extracted from the already-public W-Radar SDK; see [NOTICE.md](NOTICE.md).

## External code and data attribution

The implementation is extracted and adapted from the W-World Labs-owned public
W-Radar SDK at commit `111cc44c328e0fea11e9f4aba7e3874b598d0a9c`;
[NOTICE.md](NOTICE.md) identifies the exact source path and retained MIT copyright.
No third-party implementation source is copied or vendored, and no third-party
datasets, user data, production settings, or model weights are distributed.
The existing tests use small inline strings as examples.

Direct Cargo dependencies resolved by the committed lockfile:

| Dependency | Locked version | SPDX license expression |
| --- | --- | --- |
| [reqwest](https://crates.io/crates/reqwest/0.13.5) | 0.13.5 | MIT OR Apache-2.0 |
| [rustls](https://crates.io/crates/rustls/0.23.46) | 0.23.46 | Apache-2.0 OR ISC OR MIT |
| [semver](https://crates.io/crates/semver/1.0.28) | 1.0.28 | MIT OR Apache-2.0 |
| [serde](https://crates.io/crates/serde/1.0.229) | 1.0.229 | MIT OR Apache-2.0 |
| [serde_json](https://crates.io/crates/serde_json/1.0.154) | 1.0.154 | MIT OR Apache-2.0 |
| [sha2](https://crates.io/crates/sha2/0.10.9) | 0.10.9 | MIT OR Apache-2.0 |
| [tokio](https://crates.io/crates/tokio/1.54.1) | 1.54.1 | MIT |
| [tracing](https://crates.io/crates/tracing/0.1.44) | 0.1.44 | MIT |

[Cargo.lock](Cargo.lock) records the entire resolved dependency closure, package
sources, and registry checksums. `cargo tree --locked` displays its graph;
`cargo metadata --locked --format-version 1` includes upstream license metadata
for transitive packages. Dependencies retain their upstream license obligations;
MIT here licenses this project's source, not the entire dependency closure.
The GitHub API protocol follows the linked official documentation; it is not
vendored implementation code. The cache action is pinned by full commit SHA in
[source-check.yml](.gitea/workflows/source-check.yml); Rust 1.96.0, cargo-audit
0.22.2, and Gitleaks 8.30.1 are build/verification tools, not library dependencies
or distributed data.
