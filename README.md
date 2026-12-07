# W-Star

W-Star is a self-hosted HTTP, TCP and UDP tunnel service. The control plane handles accounts and tunnel issuance, the agent handles traffic, and the Star client connects a local service to a registered agent.

The hosted control plane is https://http.vg. With a local HTTP service running on port 3000, run `star http 3000 --temp` to open a temporary tunnel, or sign in with `star login` and run `star http 3000`. Self-hosted deployments can override the endpoint with `--control`.

The control plane serves its current API contract at `/openapi.json` (also `/api/openapi.json` and `/v1/openapi.json`). The repository's [OpenAPI snapshot](openapi.json) is exported from that endpoint and includes machine registration, host heartbeats and P2P signaling.

## Relay clusters and CDN integration

Agents currently own their tunnel connections locally. A load balancer must send a tunnel to its owning agent; cross-agent forwarding and automatic ownership migration are not implemented. W-CDN now supports an explicitly bound, uncached tunnel origin with streaming uploads and WebSocket forwarding. The [relay and W-CDN integration guide](docs/relay-cdn-integration.md) describes configuration, compatibility boundaries and the remaining ownership work.

## Build

Build the dashboard with `npm ci && npm run build` in `star-control/web`, then run `cargo build --workspace --release --locked` from the repository root. The nine shared libraries in `vendor/` are pinned to the versions in Cargo.lock. Their license texts and notices are included alongside the source.

## Releases and updates

Stable GitHub Releases contain three Linux x86_64 executables and SHA256SUMS. The release workflow tests the packaged executables together before publication.

A co-located systemd deployment can invoke `star-control self-update` with the supplied timer. The updater uses Python 3.8+, expects root-owned release directories under `/opt/w/apps/star/releases`, and switches the `current` symlink after checking every binary. Configure the two services to use binaries through that link and provide health endpoints on loopback ports 8801 and 8802. The updater checks both running versions and agent registration, and restores the previous release if activation fails. Back up production data separately before a release with a schema change.

For a deployment predating the built-in self-update command, run the identical bundled `star-control/self_update.py` through systemd once to bootstrap the first upgrade. Install `deploy/star-update.service` and `deploy/star-update.timer` and enable the timer for subsequent releases.

## Local configuration

New credential and configuration writes use a private temporary file in the destination directory, flush its contents, then atomically replace the previous file. Files are created with mode 0600 on Unix. Configuration updates stop with an error if the existing JSON cannot be read or parsed, preserving the file for repair.

`star config show` exits with status 1 when an existing configuration cannot be read or parsed. A missing configuration still displays an empty object successfully.

`star login` keeps existing credentials until a nonempty approved token is ready to save. The device-code deadline covers both polling waits and requests in flight, and Ctrl+C cancels authorization. The CLI displays the provider's complete verification link when supplied and honors its polling backoff.

## Remote UDP hosts

Sign in with `star login`, then register a host using `star machines add "Office PC"` or the dashboard's Machines page. Save the returned machine token on that host. Build its standalone daemon with `cargo build --manifest-path star-remote/Cargo.toml --release --locked`, then run:

```sh
star-remote host --machine-token "$STAR_MACHINE_TOKEN" --local-udp-port 9000
```

Machine management commands use a 5-second connection timeout and a 10-second total request timeout, including response bodies. They reject incomplete responses instead of printing empty credentials or reporting an unconfirmed operation as successful. Names are trimmed and limited to 64 Unicode characters.

On the viewer machine, run `star machines connect <machine-id> --join --listen-port 9000` and point the local UDP application at `127.0.0.1:9000`. The dashboard also provides a short-lived `star p2p join` command. Either peer can arrive first; the host and viewer wait for each other's candidates. Multiple active interfaces are advertised so a VPN's default route does not hide the LAN address. Self-hosted installations should pass the same `--control` URL on both ends.

This forwards one UDP service. The direct bridge uses application-provided encryption; full desktop capture, audio and input integration remains a separate prototype. Automatic relay fallback for this CLI flow is not implemented. An inactive bridge closes after 60 seconds; revoking the machine token stops the host at its next heartbeat. Hosts allow at most four simultaneous sessions.

A machine keeps one unconsumed connection invitation at a time. Another connect request returns HTTP 409 and preserves the existing invitation. Current hosts report their capacity in each heartbeat; when all four slots are occupied, the control plane rejects the next invitation and its viewer receives a host-busy error while answering or polling. Request a new invitation after a session ends. Older hosts that omit the capacity field retain their existing behavior.

Each viewer bridge accepts the first local UDP client and keeps replies bound to that client's address and port. Restart the bridge if the application changes its source port. `--listen-port 0` chooses a free port and prints the actual listening address. An established bridge continues to acknowledge its peer's matching punch requests so a lost final handshake reply can be retried.

Host heartbeats follow a fixed cadence (`--heartbeat-secs`, 2–30 seconds, default 5); requests time out within the cadence or 10 seconds, whichever is shorter. The host reports online only after a successful control-plane acknowledgement. Ctrl+C cancels pending requests and closes all active bridges.

## Tunnel readiness

Tunnel commands accept `--output json` (or `STAR_OUTPUT=json`): `star <port>`, `tcp`, `udp`, `tunnel`, every `http` connection mode, `quick`, and `serve`. Each successful agent registration, including reconnections, emits one JSON `ready` event on stdout with the assigned URL, tunnel ID, protocol, active transport and agent, and local forwarding address. Logs and human-readable diagnostics go to stderr. Temporary tunnels include their claim token and expiry; `serve` reports the actual dynamically assigned local port. A ready event confirms agent registration, not the health of the local application.

An explicit registration rejection exits with status 1 and explains the failure on stderr, including rejection during reconnection. Transient transport failures retain the existing retry behavior. The main tunnel commands reject local target port 0 and unsupported `--proto` values during argument parsing (status 2); P2P's `--listen-port 0` still requests a dynamic listener port.

TCP tunnels connect to the local service as soon as a public connection arrives, so services can send a greeting before the public client writes. This requires an updated agent and client or SDK; older clients still open the local connection on the first incoming payload.

Updated agents, clients and SDKs negotiate per-stream flow control during registration. Reliable DATA waits for receive credits when an application is slow, while other streams and control messages can continue. Each stream permits 32 outstanding frames and returns credits in batches as data is consumed; unreliable datagrams retain their existing drop policy. Older peers that ignore the negotiation keep the legacy bounded queue/reset behavior, so both ends need updating for reliable-stream backpressure. Low-level Multiplexer users advertise support with `negotiate_flow_control` before their application registration exchange.

HTTP tunnels support HTTP/1.1 WebSocket upgrades, including subprotocols, authentication headers and opaque bidirectional frames. Upgrade requests must not contain a body. The local application handles WebSocket authentication and protocol negotiation; HTTP/2 extended CONNECT and other upgrade protocols are not supported. Tunnel hostnames below `STAR_AGENT_DOMAIN` own their full path space, including `/ws`, `/v1/health` and `/v1/probe`; agent endpoints remain available on the agent host.

Front proxies must also support early responses during an incomplete upload. See the [HTTP ingress notes](docs/http-ingress.md) for Caddy's HTTP/1 duplex option and end-to-end acceptance boundaries.

`star serve` streams file downloads through its existing WebDAV handler. Downloads support byte ranges for resuming, ETags and conditional requests, while retaining the directory listing, password authentication and path confinement.

Browser uploads accept one file per request and replace the destination only after the complete form is valid. Failed or interrupted uploads remove their temporary files and preserve the previous destination. The directory field must be valid UTF-8 and at most 4096 bytes; duplicate file or directory fields are rejected.

Control-plane requests for tunnel creation, connect-token resolution, machine management, status and regions use a 5-second connection timeout and a 10-second total timeout, including response bodies. `status` and `regions` exit with status 1 on HTTP failures or invalid JSON. Optional direct-connection region lookup uses the same deadline and retains its fallback to the configured server.

Applicable commands accept `--server`, `--token`, `--region`, and `--subdomain` before or after the subcommand. Explicit options override environment values; repeating an option uses its last value. For example, `star --server ws://localhost:8443 --token TOKEN http 3000` and `star http 3000 --server ws://localhost:8443 --token TOKEN` use the same connection settings.

Control-plane address selection prefers `--control` / `STAR_CONTROL_URL`, then `--server` / `STAR_SERVER_URL` (converted to HTTP), then the saved control URL, then the saved server URL. An explicit server therefore overrides a saved control URL.

`star status` uses the W-ID credential saved by `star login` to list the signed-in user's tunnels. Missing or invalid credentials exit with status 1 and a login prompt. Public region discovery does not attach that credential.

Direct tunnel commands (`star <port>`, `tcp`, `udp`, `tunnel`, and `http --server --token`) honor `--region`, including server URLs ending in `/ws`. The last explicit region option takes precedence over `star config set-region`. HTTP agent probing also uses the saved region when no option is supplied. Unknown or unavailable regions retain the direct-server fallback.

`star p2p host` also sends the saved default region when no `--region` is supplied. An explicit region before or after the subcommand takes precedence.

For control-plane tunnel commands, an explicit `--transport` takes precedence over `STAR_TRANSPORT`. When neither is set, `quick` uses `auto` (QUIC, then KCP when advertised, then WebSocket); other commands use WebSocket. `star quick --transport websocket` connects directly over WebSocket without attempting UDP transports first.

## Rust SDK

`StarClient` connects to an agent with a tunnel registration token. Connection and registration each have a 5-second deadline; failed or cancelled creation closes the connection. Active tunnels probe every 5 seconds, process heartbeat acknowledgements and server shutdown requests, and close after three consecutive probe intervals without receiving any frames. An acknowledgement delayed behind bulk traffic still counts as a missed probe, but incoming data keeps the connection alive without creating a successful RTT sample. Call `TunnelHandle::close().await` to close the tunnel and wait for local forwarding tasks to stop. Dropping a successful handle retains the existing explicit-close behavior.

`list_tunnels()` returns `SdkError::UnsupportedOperation`. Listing account tunnels uses `GET /v1/tunnels` on the control plane with W-ID user authentication; this agent client does not hold that URL or user credential.

## Agent probes

`star probe --samples 5` ranks agents using complete HTTP probe responses. Samples include connection setup, server processing and body transfer; a successful sample requires the expected agent ID and a positive acknowledgement. HTTP errors, malformed replies and timeouts count as failed probes. The HTTP tunnel agent selector uses the same checks with two samples per candidate and considers latency, jitter and failures together. Cancelling selection also cancels its outstanding probes.

## Encoder listing and capture command preview

`star-remote probe-hw --show-cmd` lists encoders compiled into FFmpeg and prints a capture command. The listing has a 3-second timeout and supports Ctrl+C; GPU usability and screen-capture permission remain unverified. The host's encoder metadata comes from this listing. On macOS the preview selects `Capture screen 0:none` by name; use `--input` to choose a different [AVFoundation input](https://ffmpeg.org/ffmpeg-devices.html#avfoundation). Command arguments are quoted for a POSIX shell on Unix or PowerShell on Windows.

The prototype's H.264 Annex-B splitter accepts mixed three- and four-byte start codes across input chunks. It emits individual NAL units, not complete frames, and marks only IDR slices as keyframes. `push` and `flush` return an error and reset the splitter if a NAL exceeds 8MiB including its start code; bytes before the first start code are discarded. HEVC parsing and grouping NALs into complete access units are not implemented.

## Synthetic media benchmark

Run `star-remote bench --frames 120 --fps 60 --bitrate-mbps 20 --loss-pct 3` to exercise real loopback QUIC, packet pacing, FEC, frame reassembly and recorded input. Supported bitrate is 1–100 Mbps and simulated video packet loss is 0–15%; frames and FPS must be positive. Loss is deterministic, not a model of burst loss or public-network conditions. The input lane is not subjected to this loss simulation.

The HUD counts frames actually decoded and drains the final buffered frame on a timer. RTT probes run alongside media reception and match acknowledgements by timestamp. The total latency is an estimate: capture and codec are synthetic, one-way network latency is RTT/2, and rendering assumes 4 ms. It does not capture or display a screen, inject OS input, or measure physical motion-to-photon latency.

Input deduplication tracks the most recent 256 sequence numbers per session, accepting unseen reordered events inside that window and rejecting older events. Sequence numbers may wrap at `u32::MAX`; forward jumps must be smaller than half the sequence space. This prevents a late redundant key press from being recorded again after it has left the window; it does not reorder events or implement OS input injection.
