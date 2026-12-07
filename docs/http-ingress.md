# HTTP ingress

An HTTP tunnel needs streaming behavior through every proxy between its visitor
and the agent. Test the complete public route: direct agent acceptance alone does
not prove that an ingress forwards early responses or WebSocket messages.

## Caddy

For a Caddy version supporting `enable_full_duplex`, add this to the existing
global options block. Preserve the deployment's other options and routes:

```caddyfile
{
    servers :443 {
        enable_full_duplex
    }
}
```

This allows an HTTP/1 client to receive an upstream final response while its
request upload is still incomplete. Without it, the front server can wait for
the remaining body before returning a response which Star has already received.
HTTP/2 already permits concurrent request reads and responses. See the
[Caddy option reference](https://caddyserver.com/docs/caddyfile/options#enable-full-duplex).

The option is scoped to the listener, including other sites on that listener.
Validate the candidate configuration with the exact executable that systemd will
run, preserve file ownership and mode during atomic replacement, and keep the
previous executable and configuration for rollback. Renewal hooks and reload
commands must use the same supported Caddy version.

For streamed responses with a known Content-Length, also set a short positive
flush interval on the tunnel host's existing reverse proxy:

```caddyfile
reverse_proxy 127.0.0.1:8802 {
    flush_interval 10ms
    header_up Host {host}
}
```

The positive interval periodically releases small partial responses while retaining
normal backend request cancellation when the visitor disconnects. Caddy's negative
low-latency interval also changes cancellation behavior, so it is not used here.
See the [reverse proxy streaming reference](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#streaming).
This setting belongs on the tunnel route, not the control-plane API.

Keep the control host's transport `/ws` route separate from wildcard tunnel
hosts. Every path under a tunnel host, including `/ws` and `/v1/health`, goes to
the agent with its original Host. A `101` response alone is insufficient: an
accidental agent WebSocket handshake can also return `101`; verify a message
from the actual local application.

On 2026-12-08, the remote test deployment was verified with Star `ab27ae4` and
Caddy 2.11.9. The prior Caddy 2.6.2 path timed out on a paused upload despite the
direct agent returning 413. The supported option resolved that public-path
failure. This does not resolve Star's separate intermittent burst-upload queue
congestion, nor establish long-running load acceptance.

## CDN ingress

W-CDN now has an explicit `tunnel` site mode with one fixed Agent origin,
no cache or upstream retries, and streaming request/response forwarding. Ordinary
CDN sites retain their existing caching and method restrictions. Use the
[relay and CDN integration guide](relay-cdn-integration.md) to configure the tunnel
mode and upgrade compatible edges before assigning sites.

Unknown-length HTTP request bodies are forwarded as HTTP/1.1 chunks to the
local service. The Agent sends the request head immediately, allowing an origin
to reject a paused chunked upload. It retains the 256 MiB decoded-body limit
without collecting the entire request in memory. Known-length bodies retain
their existing streaming path; empty requests and WebSocket handshakes use zero
Content-Length. Every ingress layer must allow streaming for early responses.
