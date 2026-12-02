use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

mod config;
mod fileserver;
mod login;
mod tunnel;
mod ws_transport;

/// W-ID SSO base URL (e.g. https://id.example.com)
const DEFAULT_W_ID_URL: &str = "https://id.w.aiot.ml";
/// Public OAuth2 client_id for the Star CLI device flow
const DEFAULT_CLIENT_ID: &str = "star-cli";
/// Fallback WS server (debug / no-control mode)
const DEFAULT_SERVER: &str = "ws://127.0.0.1:8443";
/// Default control-plane base URL (used by `star serve` when none is supplied)
const DEFAULT_CONTROL_URL: &str = "https://star.myfastools.com";

#[derive(Parser)]
#[command(
    name = "star",
    version,
    about = "Star — expose local services to the internet",
    after_help = "EXAMPLES:\n  star login              Log in with your W-ID account\n  star http 3000          Expose local HTTP service on port 3000\n  star tcp 22             Expose local SSH on port 22\n  star authtoken TOKEN    Save a debug auth token (bypasses W-ID)\n  star status             List active tunnels\n  star regions            List available regions"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Shortcut: `star <port>` is equivalent to `star tcp <port>`
    #[arg(global = false)]
    port: Option<u16>,

    /// Star server URL (debug: direct WS, bypasses control-plane)
    #[arg(long, env = "STAR_SERVER_URL")]
    server: Option<String>,

    /// Authentication token (debug: bypasses W-ID login)
    #[arg(long, env = "STAR_TOKEN")]
    token: Option<String>,

    /// Preferred region
    #[arg(long, short)]
    region: Option<String>,

    /// Request a specific subdomain (HTTP mode)
    #[arg(long)]
    subdomain: Option<String>,

    /// Physical tunnel transport selected from the control-plane agent endpoints
    #[arg(
        long,
        env = "STAR_TRANSPORT",
        default_value = "websocket",
        value_parser = ["websocket", "tcp", "quic", "kcp"],
        global = true
    )]
    transport: String,
}

#[derive(Subcommand)]
enum Commands {
    /// Log in with your W-ID account (device flow)
    Login {
        /// W-ID SSO base URL
        #[arg(long, env = "W_ID_SSO_URL", default_value = DEFAULT_W_ID_URL)]
        w_id_url: String,
        /// OAuth2 client_id for device flow
        #[arg(long, env = "STAR_CLIENT_ID", default_value = DEFAULT_CLIENT_ID)]
        client_id: String,
    },

    /// Expose a local HTTP service via the control plane
    Http {
        /// Local port to expose
        port: u16,
        /// Control-plane base URL (e.g. https://star.example.com)
        #[arg(long, env = "STAR_CONTROL_URL")]
        control: Option<String>,
        /// Direct WS server URL (debug: skip control-plane token request)
        #[arg(long, env = "STAR_SERVER_URL")]
        server: Option<String>,
        /// Debug auth token (bypasses W-ID; requires --server)
        #[arg(long, env = "STAR_TOKEN")]
        token: Option<String>,
        #[arg(long, short)]
        region: Option<String>,
        /// Request a specific subdomain
        #[arg(long)]
        subdomain: Option<String>,
        /// Agent ID to use for this tunnel (default: picked by control from online agents)
        #[arg(long, env = "STAR_AGENT_ID")]
        agent_id: Option<String>,
        /// Mint a temporary tunnel via POST /v1/tunnels/temp (no W-ID login).
        /// Prints claim_token once so you can bind it later after login.
        #[arg(long)]
        temp: bool,
    },

    /// Host a directory as a web file manager + WebDAV, tunneled out
    Serve {
        /// Directory to serve (default: current working directory)
        #[arg(default_value = ".")]
        dir: Option<PathBuf>,
        /// Connect token (per-tunnel; carries the domain)
        #[arg(long, env = "STAR_TOKEN")]
        token: Option<String>,
        /// Control-plane base URL (e.g. https://star.example.com)
        #[arg(long, env = "STAR_CONTROL_URL")]
        control: Option<String>,
        /// HTTP Basic-auth password (required)
        #[arg(long)]
        password: Option<String>,
        /// Read-only: browse / download / PROPFIND only; reject all writes
        #[arg(long)]
        read_only: bool,
    },

    /// Expose a local TCP port
    Tcp {
        /// Local port to expose
        port: u16,
        #[arg(long, env = "STAR_SERVER_URL")]
        server: Option<String>,
        #[arg(long, env = "STAR_TOKEN")]
        token: Option<String>,
        #[arg(long, short)]
        region: Option<String>,
    },

    /// Expose a local UDP port
    Udp {
        /// Local port to expose
        port: u16,
        #[arg(long, env = "STAR_SERVER_URL")]
        server: Option<String>,
        #[arg(long, env = "STAR_TOKEN")]
        token: Option<String>,
        #[arg(long, short)]
        region: Option<String>,
    },

    /// Save a debug authentication token (bypasses W-ID — use `star login` instead)
    Authtoken {
        /// Your Star authentication token
        token: String,
    },

    /// Configuration helpers
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Create a tunnel (advanced: specify --proto manually)
    Tunnel {
        port: u16,
        #[arg(long, default_value = "tcp")]
        proto: String,
        #[arg(long, env = "STAR_SERVER_URL")]
        server: Option<String>,
        #[arg(long, env = "STAR_TOKEN")]
        token: Option<String>,
        #[arg(long, short)]
        region: Option<String>,
        #[arg(long)]
        subdomain: Option<String>,
    },

    /// List active tunnels on the server
    Status {
        #[arg(long, env = "STAR_CONTROL_URL")]
        control: Option<String>,
        #[arg(long, env = "STAR_SERVER_URL")]
        server: Option<String>,
    },

    /// List available regions
    Regions {
        #[arg(long, env = "STAR_CONTROL_URL")]
        control: Option<String>,
        #[arg(long, env = "STAR_SERVER_URL")]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Set the default server URL
    SetServer { url: String },
    /// Set the default region
    SetRegion { region: String },
    /// Show current configuration
    Show,
}

// ─── tunnel request via control plane ──────────────────────────────────────

#[derive(serde::Serialize)]
struct TunnelRequest<'a> {
    subdomain: &'a str,
    agent_id: &'a str,
    protocol: &'a str,
}

/// POST /v1/tunnels to the control plane; returns (ws_url, authtoken).
async fn request_tunnel_token(
    control_url: &str,
    w_id_token: &str,
    subdomain: Option<&str>,
    agent_id: Option<&str>,
    protocol: &str,
    transport: &str,
) -> anyhow::Result<(String, String, Option<String>)> {
    let http = reqwest::Client::new();
    let url = format!("{}/v1/tunnels", control_url.trim_end_matches('/'));
    let body = TunnelRequest {
        subdomain: subdomain.unwrap_or(""),
        agent_id: agent_id.unwrap_or("auto"),
        protocol,
    };
    let resp = http
        .post(&url)
        .bearer_auth(w_id_token)
        .json(&body)
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("Control plane rejected tunnel request ({status}): {body}");
    }

    // The control plane wraps the response:
    // { "subdomain": "...", "tunnel": {...}, "authtoken": "...", "public_url": "...", "ws_url": "..." }
    let raw: serde_json::Value = resp.json().await?;
    let authtoken = raw
        .get("authtoken")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Missing authtoken in response"))?
        .to_string();
    let ws_url = raw
        .get("ws_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Missing ws_url in response"))?
        .to_string();
    let tcp_url = raw
        .get("tcp_url")
        .and_then(|v| v.as_str())
        .filter(|value| !value.is_empty());
    let quic_url = raw
        .get("quic_url")
        .and_then(|v| v.as_str())
        .filter(|value| !value.is_empty());
    let kcp_url = raw
        .get("kcp_url")
        .and_then(|v| v.as_str())
        .filter(|value| !value.is_empty());
    let endpoint =
        choose_transport_endpoint(&ws_url, tcp_url, quic_url, kcp_url, transport)?.to_string();
    // Canonical subdomain assigned by control (fall back to tunnel.subdomain).
    let canonical_subdomain = raw
        .get("subdomain")
        .and_then(|v| v.as_str())
        .or_else(|| {
            raw.get("tunnel")
                .and_then(|t| t.get("subdomain"))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    Ok((endpoint, authtoken, canonical_subdomain))
}

// ─── connect-token path (start.sh / per-tunnel token) ───────────────────────

/// Connection info resolved from `POST /v1/connect` using a per-tunnel token.
#[derive(Debug, Clone, PartialEq)]
struct ConnectInfo {
    ws_url: String,
    tcp_url: Option<String>,
    quic_url: Option<String>,
    kcp_url: Option<String>,
    subdomain: String,
    /// Public URL the control plane advertises for this tunnel (e.g.
    /// `https://<subdomain>.<node-domain>`). Optional: older control planes
    /// may omit it, in which case callers fall back to the subdomain alone.
    public_url: Option<String>,
}

/// Parse the `/v1/connect` response body into connection info.
///
/// Expected shape: `{ "ws_url": str, "subdomain": str, "public_url": str, "protocol": str }`.
/// Only `ws_url` + `subdomain` are required here; `public_url` is captured when
/// present and any other extra fields are ignored.
fn parse_connect_response(raw: &serde_json::Value) -> anyhow::Result<ConnectInfo> {
    let ws_url = raw
        .get("ws_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Missing ws_url in /v1/connect response"))?
        .to_string();
    let tcp_url = raw
        .get("tcp_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let quic_url = raw
        .get("quic_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let kcp_url = raw
        .get("kcp_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let subdomain = raw
        .get("subdomain")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Missing subdomain in /v1/connect response"))?
        .to_string();
    let public_url = raw
        .get("public_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    Ok(ConnectInfo {
        ws_url,
        tcp_url,
        quic_url,
        kcp_url,
        subdomain,
        public_url,
    })
}

/// Which dispatch path `star http` should take, given the resolved args.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpPath {
    /// `--server` + `--token` present: direct WS, bypasses control plane.
    DirectServer,
    /// `--token` + control URL present, no `--server`: resolve via `/v1/connect`.
    ConnectToken,
    /// `--temp`: anonymous temporary tunnel via `POST /v1/tunnels/temp`.
    TempMint,
    /// Otherwise: W-ID login + mint a tunnel via `/v1/tunnels`.
    WidMint,
}

/// Decide the `star http` dispatch path purely from presence of args.
///
/// - `--server` + `--token` → debug direct path (highest precedence; unchanged).
/// - else `--token` + a control URL (arg or env) → connect-token path (start.sh).
/// - else `--temp` → temporary tunnel (no W-ID).
/// - else → W-ID login + mint.
fn select_http_path(
    has_server: bool,
    has_token: bool,
    has_control: bool,
    force_temp: bool,
) -> HttpPath {
    if has_server && has_token {
        HttpPath::DirectServer
    } else if has_token && has_control && !has_server {
        HttpPath::ConnectToken
    } else if force_temp {
        HttpPath::TempMint
    } else {
        HttpPath::WidMint
    }
}

/// Info returned by `POST /v1/tunnels/temp`.
#[derive(Debug, Clone, PartialEq)]
struct TempTunnelInfo {
    ws_url: String,
    tcp_url: Option<String>,
    quic_url: Option<String>,
    kcp_url: Option<String>,
    authtoken: String,
    public_url: Option<String>,
    claim_token: Option<String>,
    subdomain: Option<String>,
    expires_at: Option<String>,
}

/// Parse a resilient `/v1/tunnels/temp` JSON body.
fn parse_temp_tunnel_response(raw: &serde_json::Value) -> anyhow::Result<TempTunnelInfo> {
    let authtoken = raw
        .get("authtoken")
        .and_then(|v| v.as_str())
        .or_else(|| {
            raw.get("tunnel")
                .and_then(|t| t.get("auth_token").or_else(|| t.get("authtoken")))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Missing authtoken in /v1/tunnels/temp response"))?
        .to_string();
    let ws_url = raw
        .get("ws_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Missing ws_url in /v1/tunnels/temp response"))?
        .to_string();
    let tcp_url = raw
        .get("tcp_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let quic_url = raw
        .get("quic_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let kcp_url = raw
        .get("kcp_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let public_url = raw
        .get("public_url")
        .and_then(|v| v.as_str())
        .or_else(|| {
            raw.get("tunnel")
                .and_then(|t| t.get("public_url"))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let claim_token = raw
        .get("claim_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let subdomain = raw
        .get("subdomain")
        .and_then(|v| v.as_str())
        .or_else(|| {
            raw.get("tunnel")
                .and_then(|t| t.get("subdomain"))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let expires_at = raw.get("expires_at").and_then(|v| match v {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    Ok(TempTunnelInfo {
        ws_url,
        tcp_url,
        quic_url,
        kcp_url,
        authtoken,
        public_url,
        claim_token,
        subdomain,
        expires_at,
    })
}

/// POST /v1/tunnels/temp — no auth. Mint a temporary tunnel.
async fn request_temp_tunnel(control_url: &str) -> anyhow::Result<TempTunnelInfo> {
    let http = reqwest::Client::new();
    let url = format!("{}/v1/tunnels/temp", control_url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .json(&serde_json::json!({ "protocol": "http" }))
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("Control plane rejected temp tunnel ({status}): {body}");
    }

    let raw: serde_json::Value = resp.json().await?;
    parse_temp_tunnel_response(&raw)
}

/// POST /v1/connect to the control plane with a per-tunnel connect token.
/// Returns the resolved `{ ws_url, subdomain }`. No W-ID / session required.
async fn resolve_connect_token(control_url: &str, token: &str) -> anyhow::Result<ConnectInfo> {
    let http = reqwest::Client::new();
    let url = format!("{}/v1/connect", control_url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .json(&serde_json::json!({ "auth_token": token }))
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("Control plane rejected connect token ({status}): {body}");
    }

    let raw: serde_json::Value = resp.json().await?;
    parse_connect_response(&raw)
}

/// Resolve a per-tunnel connect token via `POST {control}/v1/connect`, then run
/// an HTTP tunnel forwarding to `port`. This is the single connect-token code
/// path shared by `star http` (the [`HttpPath::ConnectToken`] branch) and
/// `star serve` (which first stands up a local file server, then tunnels it).
///
/// `on_connected` is invoked once with the resolved [`ConnectInfo`] BEFORE the
/// long-running tunnel loop starts, so callers can print a public-URL banner.
/// On resolution failure this returns the error so the caller decides how to
/// report it. The tunnel loop runs until the process is killed; reaching the
/// end means the server issued an unrecoverable rejection.
pub(crate) async fn connect_tunnel(
    control: &str,
    token: &str,
    port: u16,
    transport: &str,
    on_connected: impl FnOnce(&ConnectInfo),
) -> anyhow::Result<()> {
    let info = resolve_connect_token(control, token).await?;
    let endpoint = choose_transport_endpoint(
        &info.ws_url,
        info.tcp_url.as_deref(),
        info.quic_url.as_deref(),
        info.kcp_url.as_deref(),
        transport,
    )?;
    on_connected(&info);
    tunnel::run_tunnel(
        port,
        star_proto::message::TunnelProtocol::Http,
        endpoint,
        Some(token),
        Some(&info.subdomain),
    )
    .await;
    Ok(())
}

fn choose_transport_endpoint<'a>(
    ws_url: &'a str,
    tcp_url: Option<&'a str>,
    quic_url: Option<&'a str>,
    kcp_url: Option<&'a str>,
    transport: &str,
) -> anyhow::Result<&'a str> {
    match transport {
        "websocket" | "ws" => Ok(ws_url),
        "tcp" => tcp_url
            .ok_or_else(|| anyhow::anyhow!("selected agent does not advertise raw TCP transport")),
        "quic" => quic_url
            .ok_or_else(|| anyhow::anyhow!("selected agent does not advertise QUIC transport")),
        "kcp" => kcp_url
            .ok_or_else(|| anyhow::anyhow!("selected agent does not advertise KCP transport")),
        other => anyhow::bail!("unsupported Star transport: {other}"),
    }
}

// ─── main ──────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    // Reqwest is built with `rustls-no-provider` so all Star transports share
    // ring without linking a second crypto backend. This must happen before
    // the first HTTPS client is constructed.
    star_tunnel::install_rustls_crypto_provider();

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("star=info".parse().unwrap()))
        .with_target(false)
        .with_level(false)
        .without_time()
        .init();

    let cli = Cli::parse();
    let saved = config::StarConfig::load();
    let transport = cli.transport.clone();

    // Bare `star <port>` shortcut → tcp tunnel (debug mode)
    if let Some(port) = cli.port {
        let ctx = DebugCtx::new(cli.server, cli.token, cli.region, cli.subdomain, &saved);
        start_debug_tunnel(port, star_proto::message::TunnelProtocol::Tcp, ctx).await;
        return;
    }

    match cli.command {
        // ── star login ──────────────────────────────────────────────────
        Some(Commands::Login {
            w_id_url,
            client_id,
        }) => match login::device_login(&w_id_url, &client_id).await {
            Ok(_) => {}
            Err(e) => {
                eprintln!("Login failed: {}", e);
                std::process::exit(1);
            }
        },

        // ── star http ───────────────────────────────────────────────────
        Some(Commands::Http {
            port,
            control,
            server,
            token,
            region,
            subdomain,
            agent_id,
            temp,
        }) => {
            // Resolve a control URL up-front (used by connect-token, temp, and
            // W-ID-mint paths). Prefer the explicit arg, then saved config, then env.
            let resolved_control = control
                .clone()
                .or_else(|| saved.control_url.clone())
                .or_else(|| std::env::var("STAR_CONTROL_URL").ok());

            // Decide which path to take based purely on which args were supplied
            // (debug-server / connect-token / temp-mint / W-ID-mint).
            match select_http_path(
                server.is_some(),
                token.is_some(),
                resolved_control.is_some(),
                temp,
            ) {
                // Debug mode: --server + --token bypasses control plane entirely.
                HttpPath::DirectServer => {
                    let server_url = server.as_ref().expect("DirectServer implies --server");
                    let tok = token.as_ref().expect("DirectServer implies --token");
                    let server_url = resolve_ws_server(server_url, region.as_deref(), &saved).await;
                    tunnel::run_tunnel(
                        port,
                        star_proto::message::TunnelProtocol::Http,
                        &server_url,
                        Some(tok.as_str()),
                        subdomain.as_deref(),
                    )
                    .await;
                    return;
                }

                // Connect-token mode (start.sh): --token + --control, no --server,
                // no W-ID login. Treat --token as a per-tunnel CONNECT token.
                HttpPath::ConnectToken => {
                    let control_url = resolved_control.expect("ConnectToken implies a control URL");
                    let tok = token.as_ref().expect("ConnectToken implies --token");
                    if let Err(e) =
                        connect_tunnel(&control_url, tok, port, &transport, |_| {}).await
                    {
                        eprintln!("Failed to resolve connect token: {}", e);
                        std::process::exit(1);
                    }
                    return;
                }

                // Temporary tunnel: POST /v1/tunnels/temp (no W-ID login).
                HttpPath::TempMint => {
                    let control_url =
                        resolved_control.unwrap_or_else(|| DEFAULT_CONTROL_URL.to_string());
                    let info = match request_temp_tunnel(&control_url).await {
                        Ok(i) => i,
                        Err(e) => {
                            eprintln!("Failed to create temporary tunnel: {}", e);
                            std::process::exit(1);
                        }
                    };
                    eprintln!();
                    eprintln!("Temporary tunnel created (no account)");
                    if let Some(url) = &info.public_url {
                        eprintln!("  Public URL : {}", url);
                    }
                    if let Some(exp) = &info.expires_at {
                        eprintln!("  Expires    : {}", exp);
                    }
                    if let Some(claim) = &info.claim_token {
                        eprintln!("  Claim token: {}  (save once — claim after login)", claim);
                    }
                    eprintln!("  Control    : {}", control_url);
                    eprintln!();
                    let endpoint = match choose_transport_endpoint(
                        &info.ws_url,
                        info.tcp_url.as_deref(),
                        info.quic_url.as_deref(),
                        info.kcp_url.as_deref(),
                        &transport,
                    ) {
                        Ok(endpoint) => endpoint,
                        Err(error) => {
                            eprintln!("Failed to select tunnel transport: {error}");
                            std::process::exit(1);
                        }
                    };
                    tunnel::run_tunnel(
                        port,
                        star_proto::message::TunnelProtocol::Http,
                        endpoint,
                        Some(&info.authtoken),
                        info.subdomain.as_deref().or(subdomain.as_deref()),
                    )
                    .await;
                    return;
                }

                // W-ID-mint mode: fall through to the login + /v1/tunnels path below.
                HttpPath::WidMint => {}
            }

            // Control-plane (W-ID-mint) path
            let control_url = resolved_control.unwrap_or_else(|| {
                // Derive HTTP control URL from STAR_SERVER_URL if set
                server
                    .as_ref()
                    .or(saved.server_url.as_ref())
                    .map(|s| ws_to_http(s))
                    .unwrap_or_else(|| "http://127.0.0.1:9100".to_string())
            });

            // Load W-ID token
            let w_id_token = login::load_token().unwrap_or_else(|| {
                eprintln!("Not logged in. Run `star login` first.");
                std::process::exit(1);
            });

            // Pick region / agent
            let effective_agent_id = agent_id.unwrap_or_else(|| {
                region
                    .as_deref()
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "auto".to_string())
            });

            let (ws_url, authtoken, canonical_subdomain) = match request_tunnel_token(
                &control_url,
                &w_id_token,
                subdomain.as_deref(),
                Some(&effective_agent_id),
                "http",
                &transport,
            )
            .await
            {
                Ok(tuple) => tuple,
                Err(e) => {
                    eprintln!("Failed to get tunnel token: {}", e);
                    std::process::exit(1);
                }
            };

            // Use the authoritative subdomain returned by control (not the raw arg).
            let register_subdomain = canonical_subdomain.or_else(|| subdomain.clone());

            tunnel::run_tunnel(
                port,
                star_proto::message::TunnelProtocol::Http,
                &ws_url,
                Some(&authtoken),
                register_subdomain.as_deref(),
            )
            .await;
        }

        // ── star serve ──────────────────────────────────────────────────
        Some(Commands::Serve {
            dir,
            token,
            control,
            password,
            read_only,
        }) => {
            // Password is mandatory: the public exposure boundary is the tunnel
            // URL plus this password (Basic auth). No password → refuse to start.
            let password = match password {
                Some(p) => p,
                None => {
                    eprintln!("--password is required");
                    std::process::exit(2);
                }
            };

            // A connect token is mandatory: it carries the tunnel's domain and
            // is the credential the agent verifies. (`--token` or STAR_TOKEN.)
            let token = match token.or_else(|| std::env::var("STAR_TOKEN").ok()) {
                Some(t) if !t.is_empty() => t,
                _ => {
                    eprintln!("--token (or STAR_TOKEN) is required");
                    std::process::exit(2);
                }
            };

            // Control URL: explicit arg, then saved config, then env, then the
            // public default.
            let control = control
                .or_else(|| saved.control_url.clone())
                .or_else(|| std::env::var("STAR_CONTROL_URL").ok())
                .unwrap_or_else(|| DEFAULT_CONTROL_URL.to_string());

            // Canonicalize the served directory up front so confinement
            // comparisons inside the file server are stable.
            let raw_dir = dir.unwrap_or_else(|| PathBuf::from("."));
            let dir = match raw_dir.canonicalize() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Cannot serve {}: {e}", raw_dir.display());
                    std::process::exit(1);
                }
            };

            let cfg = fileserver::ServeConfig {
                dir,
                password,
                read_only,
            };
            if let Err(e) = fileserver::serve_and_tunnel(cfg, &token, &control, &transport).await {
                eprintln!("star serve failed: {e}");
                std::process::exit(1);
            }
        }

        // ── star tcp / udp (debug/direct mode) ─────────────────────────
        Some(Commands::Tcp {
            port,
            server,
            token,
            region,
        }) => {
            let ctx = DebugCtx::new(server, token, region, None, &saved);
            start_debug_tunnel(port, star_proto::message::TunnelProtocol::Tcp, ctx).await;
        }
        Some(Commands::Udp {
            port,
            server,
            token,
            region,
        }) => {
            let ctx = DebugCtx::new(server, token, region, None, &saved);
            start_debug_tunnel(port, star_proto::message::TunnelProtocol::Udp, ctx).await;
        }
        Some(Commands::Tunnel {
            port,
            proto,
            server,
            token,
            region,
            subdomain,
        }) => {
            let protocol = parse_proto(&proto);
            let ctx = DebugCtx::new(server, token, region, subdomain, &saved);
            start_debug_tunnel(port, protocol, ctx).await;
        }

        // ── star authtoken (debug) ──────────────────────────────────────
        Some(Commands::Authtoken { token }) => {
            if let Err(e) = config::StarConfig::set_authtoken(&token) {
                eprintln!("Failed to save authtoken: {}", e);
                std::process::exit(1);
            }
        }

        // ── star config ─────────────────────────────────────────────────
        Some(Commands::Config { action }) => match action {
            ConfigAction::SetServer { url } => {
                if let Err(e) = config::StarConfig::set_server(&url) {
                    eprintln!("Failed to save server URL: {}", e);
                    std::process::exit(1);
                }
            }
            ConfigAction::SetRegion { region } => {
                let mut cfg = saved;
                cfg.region = Some(region);
                if let Err(e) = cfg.save() {
                    eprintln!("Failed to save region: {}", e);
                    std::process::exit(1);
                }
                eprintln!("Default region saved.");
            }
            ConfigAction::Show => {
                let cfg = config::StarConfig::load();
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            }
        },

        // ── star status ─────────────────────────────────────────────────
        Some(Commands::Status { control, server }) => {
            let base = effective_http_server(control, server, &saved);
            let url = format!("{}/v1/tunnels", base.trim_end_matches('/'));
            match reqwest::get(&url).await {
                Ok(resp) => {
                    let body: serde_json::Value = resp.json().await.unwrap_or_default();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&body).unwrap_or_default()
                    );
                }
                Err(e) => eprintln!("Failed to query server: {}", e),
            }
        }

        // ── star regions ────────────────────────────────────────────────
        Some(Commands::Regions { control, server }) => {
            let base = effective_http_server(control, server, &saved);
            let url = format!("{}/v1/regions", base.trim_end_matches('/'));
            match reqwest::get(&url).await {
                Ok(resp) => {
                    let body: serde_json::Value = resp.json().await.unwrap_or_default();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&body).unwrap_or_default()
                    );
                }
                Err(e) => eprintln!("Failed to query regions: {}", e),
            }
        }

        None => {
            print_usage();
            std::process::exit(1);
        }
    }
}

// ─── helpers ───────────────────────────────────────────────────────────────

/// Context for debug/direct-WS tunnel commands (tcp/udp/bare port shortcut).
struct DebugCtx {
    server: String,
    token: Option<String>,
    subdomain: Option<String>,
}

impl DebugCtx {
    fn new(
        server: Option<String>,
        token: Option<String>,
        region: Option<String>,
        subdomain: Option<String>,
        saved: &config::StarConfig,
    ) -> Self {
        let base_server = server
            .or_else(|| saved.server_url.clone())
            .unwrap_or_else(|| DEFAULT_SERVER.to_string());
        let token = token.or_else(|| saved.authtoken.clone());
        let _region = region.or_else(|| saved.region.clone());
        Self {
            server: base_server,
            token,
            subdomain,
        }
    }
}

async fn start_debug_tunnel(
    port: u16,
    protocol: star_proto::message::TunnelProtocol,
    ctx: DebugCtx,
) {
    let server = resolve_ws_server(&ctx.server, None, &config::StarConfig::load()).await;
    tunnel::run_tunnel(
        port,
        protocol,
        &server,
        ctx.token.as_deref(),
        ctx.subdomain.as_deref(),
    )
    .await;
}

/// Resolve a WS base URL for direct connections, optionally doing region lookup.
async fn resolve_ws_server(
    base_server: &str,
    region: Option<&str>,
    _saved: &config::StarConfig,
) -> String {
    let region = match region {
        Some(r) => r,
        None => return base_server.to_string(),
    };

    let http_url = ws_to_http(base_server);
    let url = format!("{}/v1/regions", http_url.trim_end_matches('/'));

    match reqwest::get(&url).await {
        Ok(resp) => {
            if let Ok(body) = resp.json::<serde_json::Value>().await
                && let Some(regions) = body["regions"].as_array()
            {
                for r in regions {
                    if r["id"].as_str() == Some(region)
                        && let Some(ws_url) = r["ws_url"].as_str()
                    {
                        tracing::info!("Selected region '{}' → {}", region, ws_url);
                        return ws_url.to_string();
                    }
                }
                tracing::warn!("Region '{}' not found, using default server", region);
            }
        }
        Err(e) => {
            tracing::warn!("Failed to query regions: {}, using default server", e);
        }
    }

    base_server.to_string()
}

/// Resolve an HTTP base URL for REST calls, preferring explicit control/server args.
fn effective_http_server(
    control: Option<String>,
    server: Option<String>,
    saved: &config::StarConfig,
) -> String {
    control
        .or_else(|| saved.control_url.clone())
        .or_else(|| {
            server
                .or_else(|| saved.server_url.clone())
                .map(|s| ws_to_http(&s))
        })
        .unwrap_or_else(|| DEFAULT_SERVER.replace("ws://", "http://"))
}

fn ws_to_http(url: &str) -> String {
    url.replace("wss://", "https://")
        .replace("ws://", "http://")
}

fn parse_proto(s: &str) -> star_proto::message::TunnelProtocol {
    match s {
        "http" => star_proto::message::TunnelProtocol::Http,
        "udp" => star_proto::message::TunnelProtocol::Udp,
        _ => star_proto::message::TunnelProtocol::Tcp,
    }
}

fn print_usage() {
    eprintln!("Star — expose local services to the internet");
    eprintln!();
    eprintln!("USAGE:");
    eprintln!("  star login                Log in with your W-ID account");
    eprintln!("  star http <PORT>          Expose local HTTP service");
    eprintln!("  star tcp  <PORT>          Expose local TCP port (direct)");
    eprintln!("  star udp  <PORT>          Expose local UDP port (direct)");
    eprintln!("  star <PORT>               Shortcut for: star tcp <PORT>");
    eprintln!();
    eprintln!("SETUP:");
    eprintln!("  star authtoken <TOKEN>    Save a debug auth token");
    eprintln!("  star config set-server <URL>");
    eprintln!("  star config set-region <REGION>");
    eprintln!("  star config show");
    eprintln!();
    eprintln!("INFO:");
    eprintln!("  star status               List active tunnels");
    eprintln!("  star regions              List available regions");
    eprintln!();
    eprintln!("EXAMPLES:");
    eprintln!("  star login");
    eprintln!("  star http 3000");
    eprintln!("  star http 8080 --subdomain myapp");
    eprintln!("  star http 3000 --temp       Temporary tunnel (no login)");
    eprintln!("  star tcp 22");
    eprintln!("  star http 3000 --server ws://debug:8443 --token sk_abc");
}

// ─── tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_connect_response_ok() {
        let raw = serde_json::json!({
            "ws_url": "wss://node-1.star.example.com",
            "tcp_url": "tcp://node-1.star.example.com:8843",
            "quic_url": "quic://node-1.star.example.com:8844",
            "kcp_url": "kcp://node-1.star.example.com:8845",
            "subdomain": "myapp",
            "public_url": "https://myapp.star.example.com",
            "protocol": "http"
        });
        let info = parse_connect_response(&raw).expect("should parse");
        assert_eq!(info.ws_url, "wss://node-1.star.example.com");
        assert_eq!(
            info.tcp_url.as_deref(),
            Some("tcp://node-1.star.example.com:8843")
        );
        assert_eq!(
            info.quic_url.as_deref(),
            Some("quic://node-1.star.example.com:8844")
        );
        assert_eq!(
            info.kcp_url.as_deref(),
            Some("kcp://node-1.star.example.com:8845")
        );
        assert_eq!(info.subdomain, "myapp");
    }

    #[test]
    fn transport_endpoint_selection_fails_closed() {
        assert_eq!(
            choose_transport_endpoint(
                "wss://node.example.com",
                Some("tcp://node.example.com:8843"),
                Some("quic://node.example.com:8844"),
                Some("kcp://node.example.com:8845"),
                "tcp",
            )
            .unwrap(),
            "tcp://node.example.com:8843"
        );
        assert!(
            choose_transport_endpoint("wss://node.example.com", None, None, None, "tcp").is_err(),
            "requesting raw TCP must not silently fall back to WebSocket"
        );
        assert!(
            choose_transport_endpoint(
                "wss://node.example.com",
                Some("tcp://node.example.com:8843"),
                None,
                None,
                "quic",
            )
            .is_err()
        );
        assert_eq!(
            choose_transport_endpoint(
                "wss://node.example.com",
                None,
                Some("quic://node.example.com:8844"),
                None,
                "quic",
            )
            .unwrap(),
            "quic://node.example.com:8844"
        );
        assert_eq!(
            choose_transport_endpoint(
                "wss://node.example.com",
                None,
                None,
                Some("kcp://node.example.com:8845"),
                "kcp",
            )
            .unwrap(),
            "kcp://node.example.com:8845"
        );
        assert!(
            choose_transport_endpoint("wss://node.example.com", None, None, None, "kcp").is_err(),
            "requesting KCP must not silently fall back to another carrier"
        );
    }

    #[test]
    fn parse_connect_response_ignores_extra_fields() {
        // Only ws_url + subdomain are required; unknown fields must not break parsing.
        let raw = serde_json::json!({
            "ws_url": "wss://n.example.com",
            "subdomain": "s",
            "unexpected": { "nested": [1, 2, 3] }
        });
        let info = parse_connect_response(&raw).expect("should parse");
        assert_eq!(info.ws_url, "wss://n.example.com");
        assert_eq!(info.subdomain, "s");
        // No `public_url` field present → captured as None.
        assert_eq!(info.public_url, None);
    }

    #[test]
    fn parse_connect_response_captures_public_url() {
        // When the control plane advertises a public_url, it is captured so the
        // `star serve` banner can show it verbatim.
        let raw = serde_json::json!({
            "ws_url": "wss://node-1.star.example.com",
            "subdomain": "myapp",
            "public_url": "https://myapp.node-1.star.example.com",
            "protocol": "http"
        });
        let info = parse_connect_response(&raw).expect("should parse");
        assert_eq!(
            info.public_url.as_deref(),
            Some("https://myapp.node-1.star.example.com")
        );
    }

    #[test]
    fn parse_connect_response_missing_ws_url() {
        let raw = serde_json::json!({ "subdomain": "myapp" });
        assert!(parse_connect_response(&raw).is_err());
    }

    #[test]
    fn parse_connect_response_missing_subdomain() {
        let raw = serde_json::json!({ "ws_url": "wss://n.example.com" });
        assert!(parse_connect_response(&raw).is_err());
    }

    #[test]
    fn parse_connect_response_rejects_empty_strings() {
        let raw = serde_json::json!({ "ws_url": "", "subdomain": "" });
        assert!(parse_connect_response(&raw).is_err());
    }

    #[test]
    fn select_http_path_direct_server_wins() {
        // --server + --token → debug direct path, even if a control URL is present.
        assert_eq!(
            select_http_path(
                /*server*/ true, /*token*/ true, /*control*/ true,
                /*temp*/ false
            ),
            HttpPath::DirectServer
        );
        assert_eq!(
            select_http_path(true, true, false, false),
            HttpPath::DirectServer
        );
        // Direct still wins over --temp.
        assert_eq!(
            select_http_path(true, true, true, true),
            HttpPath::DirectServer
        );
    }

    #[test]
    fn select_http_path_connect_token() {
        // --token + control, no --server → connect-token path (start.sh).
        assert_eq!(
            select_http_path(
                /*server*/ false, /*token*/ true, /*control*/ true,
                /*temp*/ false
            ),
            HttpPath::ConnectToken
        );
        // Connect-token also wins over --temp when a token is already supplied.
        assert_eq!(
            select_http_path(false, true, true, true),
            HttpPath::ConnectToken
        );
    }

    #[test]
    fn select_http_path_temp_mint() {
        assert_eq!(
            select_http_path(false, false, true, true),
            HttpPath::TempMint
        );
        assert_eq!(
            select_http_path(false, false, false, true),
            HttpPath::TempMint
        );
    }

    #[test]
    fn select_http_path_wid_mint_when_no_token() {
        // No token and no --temp → must log in and mint.
        assert_eq!(
            select_http_path(false, false, true, false),
            HttpPath::WidMint
        );
        assert_eq!(
            select_http_path(false, false, false, false),
            HttpPath::WidMint
        );
    }

    #[test]
    fn select_http_path_token_without_control_falls_back_to_mint() {
        // --token but no control URL and no --server → cannot connect-resolve;
        // fall through to the W-ID-mint path (which derives a default control URL).
        assert_eq!(
            select_http_path(false, true, false, false),
            HttpPath::WidMint
        );
    }

    #[test]
    fn parse_temp_tunnel_response_ok() {
        let raw = serde_json::json!({
            "authtoken": "tok_abc",
            "claim_token": "claim_xyz",
            "public_url": "https://tmp.a.example.com",
            "ws_url": "wss://node.example.com",
            "expires_at": 1_700_000_000,
            "is_temporary": true,
            "tunnel": { "subdomain": "tmp", "id": 1 }
        });
        let info = parse_temp_tunnel_response(&raw).expect("parse");
        assert_eq!(info.authtoken, "tok_abc");
        assert_eq!(info.ws_url, "wss://node.example.com");
        assert_eq!(info.claim_token.as_deref(), Some("claim_xyz"));
        assert_eq!(info.subdomain.as_deref(), Some("tmp"));
        assert_eq!(info.expires_at.as_deref(), Some("1700000000"));
    }

    #[test]
    fn parse_temp_tunnel_response_nested_auth() {
        let raw = serde_json::json!({
            "ws_url": "wss://n.example.com",
            "tunnel": { "auth_token": "nested", "subdomain": "x" }
        });
        let info = parse_temp_tunnel_response(&raw).expect("parse");
        assert_eq!(info.authtoken, "nested");
        assert_eq!(info.subdomain.as_deref(), Some("x"));
    }

    #[test]
    fn parse_temp_tunnel_response_missing_fields() {
        let raw = serde_json::json!({ "public_url": "https://x" });
        assert!(parse_temp_tunnel_response(&raw).is_err());
    }
}
