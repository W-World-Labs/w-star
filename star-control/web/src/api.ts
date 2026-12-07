export interface Me {
  id: string;
  wid_sub: string;
  is_super_admin: boolean;
  membership: {
    tier: "member";
    source: "login-promotion";
    persistent_tunnels: true;
    expires_at: null;
  };
}

export interface Tunnel {
  id: number;
  node_id: string;
  subdomain: string;
  public_url: string;
  protocol: string;
  created_at: number;
  last_seen: number | null;
  /** Per-tunnel connect token; owner-only, returned by GET /v1/tunnels. */
  auth_token?: string | null;
  /** Present when the tunnel was created as temporary (until claimed). */
  is_temporary?: boolean | null;
  expires_at?: number | string | null;
  review_status: string;
}

export interface ModerationTunnel {
  id: number;
  owner_user_id: number;
  owner_wid_sub: string | null;
  owner_email: string | null;
  node_id: string;
  subdomain: string;
  public_url: string;
  protocol: string;
  review_status: string;
  created_at: number;
  last_seen: number | null;
  report_count: number;
  latest_decision: string | null;
  latest_summary: string | null;
  latest_screenshot_id: number | null;
}

export interface TunnelReport {
  id: number;
  tunnel_id: number;
  reason: string;
  details: string;
  reporter_ip: string | null;
  status: string;
  screenshot_id: number | null;
  created_at: number;
  resolved_at: number | null;
}

export interface TunnelReview {
  id: number;
  tunnel_id: number;
  trigger: string;
  decision: string;
  reason_codes_json: string;
  summary: string;
  actor_user_id: number | null;
  screenshot_id: number | null;
  created_at: number;
}

export interface ModerationOverview {
  tunnels: ModerationTunnel[];
  reports: TunnelReport[];
  reviews: TunnelReview[];
}

export interface CreateReportBody {
  site: string;
  reason: string;
  details: string;
  screenshot_base64?: string;
  screenshot_content_type?: string;
}

export interface Health {
  status: string;
  mode: string;
  version: string;
  agents: number;
}

export interface Agent {
  id: string;
  name: string;
  region: string;
  l2_domain: string;
  status: string;
  last_seen_secs_ago: number | null;
}

export interface Machine {
  id: string;
  name: string;
  os: string | null;
  arch: string | null;
  hostname: string | null;
  hw_encoder: string | null;
  agent_id: string | null;
  status: "online" | "offline";
  last_seen: number | null;
  last_rtt_p99_ms: number | null;
  created_at: number;
}

export interface CreateMachineResponse {
  machine: Machine;
  machine_token: string;
}

export interface ConnectMachineResponse {
  session_id: string;
  session_token: string;
  expires_in_secs: number;
  machine: Machine;
  stun_servers: string[];
  relay: {
    agent_id: string;
    region: string;
    ws_url: string;
    quic_url?: string | null;
    kcp_url?: string | null;
  } | null;
}

export interface AuditEvent {
  id: number;
  ts: number;
  agent_id: string;
  subdomain: string;
  owner_user_id: number | null;
  // HMAC-SHA256 of the visitor's W-ID subject (never the raw subject).
  wid_sub_hash: string | null;
  method: string;
  host: string;
  path: string;
  status: number;
  req_bytes: number;
  resp_bytes: number;
  latency_ms: number;
  caller_ip: string | null;
}

export interface CreateTunnelBody {
  subdomain: string;
  agent_id: string;
  protocol: string;
}

export interface CreateTunnelResponse {
  subdomain: string;
  tunnel: Tunnel;
  authtoken: string;
  public_url: string;
  ws_url?: string | null;
  tcp_url?: string | null;
  quic_url?: string | null;
  kcp_url?: string | null;
}

/** Optional body for POST /v1/tunnels/temp (backend may ignore unknown fields). */
export interface CreateTempTunnelBody {
  protocol?: string;
  agent_id?: string;
  subdomain?: string;
}

/**
 * Response from POST /v1/tunnels/temp.
 * Fields are optional where older/newer backends may omit them — keep parsing resilient.
 */
export interface TempTunnelResponse {
  tunnel?: Tunnel | Record<string, unknown> | null;
  authtoken?: string | null;
  claim_token?: string | null;
  public_url?: string | null;
  ws_url?: string | null;
  expires_at?: number | string | null;
  is_temporary?: boolean | null;
  subdomain?: string | null;
  /** Some backends may nest tokens under tunnel. */
  [key: string]: unknown;
}

/** Response from POST /v1/tunnels/claim. */
export interface ClaimTunnelResponse {
  tunnel?: Tunnel | Record<string, unknown> | null;
  public_url?: string | null;
  subdomain?: string | null;
  message?: string | null;
  [key: string]: unknown;
}

/** sessionStorage key for claim_token staged before login. */
export const CLAIM_TOKEN_KEY = "star_claim_token";

/** Public control-plane origin used in one-liner connect snippets. */
export const CONTROL_URL = window.location.origin;

/** Build the curl | sh start.sh one-liner (same pattern as Tunnels QuickConnect). */
export function buildStartCommand(
  token: string,
  port: string,
  persistent = false,
  controlUrl: string = CONTROL_URL,
): string {
  const base = `curl -fsSL ${controlUrl}/start.sh | sh -s -- --token ${token} --port ${port} --control ${controlUrl}`;
  return persistent ? `${base} --service` : base;
}

/** Humanize expires_at (unix seconds, ms, or ISO string). */
export function formatExpiresAt(expiresAt: number | string | null | undefined): string {
  if (expiresAt == null || expiresAt === "") return "unknown";
  let date: Date;
  if (typeof expiresAt === "number") {
    // Heuristic: values > 1e12 are milliseconds.
    const ms = expiresAt > 1e12 ? expiresAt : expiresAt * 1000;
    date = new Date(ms);
  } else {
    const n = Number(expiresAt);
    if (!Number.isNaN(n) && expiresAt.trim() !== "" && /^-?\d+(\.\d+)?$/.test(expiresAt.trim())) {
      const ms = n > 1e12 ? n : n * 1000;
      date = new Date(ms);
    } else {
      date = new Date(expiresAt);
    }
  }
  if (Number.isNaN(date.getTime())) return String(expiresAt);
  const now = Date.now();
  const diffMs = date.getTime() - now;
  const abs = Math.abs(diffMs);
  const mins = Math.round(abs / 60_000);
  const hours = Math.round(abs / 3_600_000);
  const relative =
    diffMs < 0
      ? mins < 60
        ? `${mins}m ago`
        : `${hours}h ago`
      : mins < 60
        ? `in ${mins}m`
        : `in ${hours}h`;
  return `${date.toLocaleString()} (${relative})`;
}

async function getJson<T>(url: string): Promise<T | null> {
  const res = await fetch(url, { credentials: "include" });
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`${url} → ${res.status}`);
  return (await res.json()) as T;
}

async function postJson<T>(
  url: string,
  body?: unknown,
  opts?: { credentials?: RequestCredentials },
): Promise<T> {
  const res = await fetch(url, {
    method: "POST",
    credentials: opts?.credentials ?? "include",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  if (!res.ok) {
    let detail = "";
    try {
      const text = await res.text();
      if (text) {
        try {
          const j = JSON.parse(text) as { error?: string; message?: string };
          detail = j.error || j.message || text;
        } catch {
          detail = text;
        }
      }
    } catch {
      /* ignore */
    }
    throw new Error(detail || `${url} → ${res.status}`);
  }
  return (await res.json()) as T;
}

async function requestJson<T>(
  method: "PATCH" | "DELETE",
  url: string,
  body?: unknown,
): Promise<T> {
  const res = await fetch(url, {
    method,
    credentials: "include",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text || `${url} → ${res.status}`);
  }
  return (await res.json()) as T;
}

export type ClaimPendingResult =
  | { status: "none" }
  | { status: "success"; data: ClaimTunnelResponse }
  | { status: "error"; message: string };

/**
 * If sessionStorage has a staged claim_token, POST /v1/tunnels/claim and clear it.
 * Safe to call on Dashboard / Tunnels mount after login.
 */
export async function claimPendingFromSession(): Promise<ClaimPendingResult> {
  let token: string | null = null;
  try {
    token = sessionStorage.getItem(CLAIM_TOKEN_KEY);
  } catch {
    return { status: "none" };
  }
  if (!token || !token.trim()) return { status: "none" };

  try {
    const data = await api.claimTunnel(token.trim());
    try {
      sessionStorage.removeItem(CLAIM_TOKEN_KEY);
    } catch {
      /* ignore */
    }
    return { status: "success", data };
  } catch (e) {
    try {
      sessionStorage.removeItem(CLAIM_TOKEN_KEY);
    } catch {
      /* ignore */
    }
    return {
      status: "error",
      message: e instanceof Error ? e.message : String(e),
    };
  }
}

export const api = {
  loginUrl: "/v1/auth/login",
  me: () => getJson<Me>("/v1/auth/me"),
  health: () => getJson<Health>("/v1/health"),
  tunnels: () => getJson<{ tunnels: Tunnel[]; total: number }>("/v1/tunnels"),
  createTunnel: (body: CreateTunnelBody) =>
    postJson<CreateTunnelResponse>("/v1/tunnels", body),
  machines: () => getJson<{ machines: Machine[]; total: number }>("/v1/machines"),
  createMachine: (name: string) =>
    postJson<CreateMachineResponse>("/v1/machines", { name }),
  renameMachine: (id: string, name: string) =>
    requestJson<{ machine: Machine }>("PATCH", `/v1/machines/${id}`, { name }),
  deleteMachine: (id: string) =>
    requestJson<{ ok: boolean; deleted: string }>("DELETE", `/v1/machines/${id}`),
  connectMachine: (id: string) =>
    postJson<ConnectMachineResponse>(`/v1/machines/${id}/connect`, {}),
  audit: (limit = 100) =>
    getJson<{ events: AuditEvent[]; total: number }>(`/v1/audit?limit=${limit}`),
  agents: () => getJson<{ agents: Agent[]; total: number }>("/v1/agents"),
  moderation: () => getJson<ModerationOverview>("/v1/admin/moderation"),
  report: (body: CreateReportBody) =>
    postJson<{ report_id: number; status: string; screenshot_id: number | null }>(
      "/v1/reports",
      body,
      { credentials: "omit" },
    ),
  moderate: (
    tunnelId: number,
    action: "approve" | "restore" | "suspend" | "reject" | "manual-review",
    reason: string,
    screenshotId?: number | null,
  ) =>
    postJson<{ ok: boolean; review_status: string }>(
      `/v1/admin/moderation/tunnels/${tunnelId}/${action}`,
      { reason, screenshot_id: screenshotId ?? null },
    ),
  captureModerationScreenshot: (tunnelId: number) =>
    postJson<{ ok: boolean; screenshot_id: number; sha256: string; byte_size: number }>(
      `/v1/admin/moderation/tunnels/${tunnelId}/screenshot`,
    ),
  logout: () =>
    fetch("/v1/auth/logout", { method: "POST", credentials: "include" }),

  /**
   * POST /v1/tunnels/temp — no auth. Mint a temporary tunnel + claim_token.
   */
  createTempTunnel: (body?: CreateTempTunnelBody) =>
    postJson<TempTunnelResponse>("/v1/tunnels/temp", body ?? {}, {
      credentials: "omit",
    }),

  /**
   * POST /v1/tunnels/claim — auth required. Bind a temporary tunnel to the logged-in user.
   */
  claimTunnel: (claimToken: string) =>
    postJson<ClaimTunnelResponse>(
      "/v1/tunnels/claim",
      { claim_token: claimToken },
      { credentials: "include" },
    ),
};
