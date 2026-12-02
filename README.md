# W-Star

W-Star is a self-hosted HTTP, TCP and UDP tunnel service. The control plane handles accounts and tunnel issuance, the agent handles traffic, and the Star client connects a local service to a registered agent.

The hosted control plane is https://http.vg. With a local HTTP service running on port 3000, run `star http 3000 --temp` to open a temporary tunnel, or sign in with `star login` and run `star http 3000`. Self-hosted deployments can override the endpoint with `--control`.

## Build

Build the dashboard with `npm ci && npm run build` in `star-control/web`, then run `cargo build --workspace --release --locked` from the repository root. The nine shared libraries in `vendor/` are pinned to the versions in Cargo.lock. Their license texts and notices are included alongside the source.

## Releases and updates

Stable GitHub Releases contain three Linux x86_64 executables and SHA256SUMS. The release workflow tests the packaged executables together before publication.

A co-located systemd deployment can invoke `star-control self-update` with the supplied timer. The updater uses Python 3.8+, expects root-owned release directories under `/opt/w/apps/star/releases`, and switches the `current` symlink after checking every binary. Configure the two services to use binaries through that link and provide health endpoints on loopback ports 8801 and 8802. The updater checks both running versions and agent registration, and restores the previous release if activation fails. Back up production data separately before a release with a schema change.

For a deployment predating the built-in self-update command, run the identical bundled `star-control/self_update.py` through systemd once to bootstrap the first upgrade. Install `deploy/star-update.service` and `deploy/star-update.timer` and enable the timer for subsequent releases.
