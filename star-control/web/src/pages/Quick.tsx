import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  buildStartCommand,
  CLAIM_TOKEN_KEY,
  CONTROL_URL,
  formatExpiresAt,
  type TempTunnelResponse,
} from "../api";
import PublicShell from "../components/PublicShell";
import {
  AlertBanner,
  CodeSnippet,
  CopyButton,
  StatusPill,
} from "../components/Ui";
import {
  IconArrowRight,
  IconArrowUpRight,
  IconClock,
  IconKey,
  IconRefresh,
  IconTerminal,
  IconZap,
} from "../components/Icons";

const PAGE_TITLE = "Quick temporary tunnel — Star";
const PAGE_DESC =
  "Start a temporary Star tunnel without an account. Get a public URL and connect token instantly; claim it later after logging in with W-ID.";

function pickAuthtoken(r: TempTunnelResponse): string {
  if (typeof r.authtoken === "string" && r.authtoken) return r.authtoken;
  const t = r.tunnel as Record<string, unknown> | null | undefined;
  if (t && typeof t.auth_token === "string") return t.auth_token as string;
  if (t && typeof t.authtoken === "string") return t.authtoken as string;
  return "";
}

function pickPublicUrl(r: TempTunnelResponse): string {
  if (typeof r.public_url === "string" && r.public_url) return r.public_url;
  const t = r.tunnel as Record<string, unknown> | null | undefined;
  if (t && typeof t.public_url === "string") return t.public_url as string;
  return "";
}

function CredentialRow({
  label,
  value,
  warnOnce,
}: {
  label: string;
  value: string;
  warnOnce?: boolean;
}) {
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-zinc-300 flex items-center gap-1.5">
          <IconKey className="h-3.5 w-3.5 text-zinc-500" />
          {label}
        </span>
        {warnOnce ? (
          <StatusPill tone="warning">shown once — save it</StatusPill>
        ) : null}
      </div>
      <div className="flex items-center gap-2 rounded-xl border border-white/[0.08] bg-[#0a0a0e] px-3.5 py-2.5">
        <code className="flex-1 min-w-0 overflow-x-auto font-mono text-xs text-zinc-200 whitespace-nowrap select-all">
          {value || "—"}
        </code>
        <CopyButton value={value} size="xs" />
      </div>
    </div>
  );
}

export default function Quick() {
  const [protocol, setProtocol] = useState<"http" | "tcp" | "udp">("http");
  const [subdomain, setSubdomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TempTunnelResponse | null>(null);
  const [port, setPort] = useState("3000");
  const [persistent, setPersistent] = useState(false);

  useEffect(() => {
    document.title = PAGE_TITLE;
    const meta = document.querySelector('meta[name="description"]');
    if (meta) meta.setAttribute("content", PAGE_DESC);
    let robots = document.querySelector('meta[name="robots"]');
    if (!robots) {
      robots = document.createElement("meta");
      robots.setAttribute("name", "robots");
      document.head.appendChild(robots);
    }
    robots.setAttribute("content", "index, follow");
  }, []);

  const startTemp = async (event?: React.FormEvent) => {
    event?.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const cleanedSub = subdomain.trim().toLowerCase();
      const data = await api.createTempTunnel({
        protocol,
        ...(cleanedSub ? { subdomain: cleanedSub } : {}),
      });
      setResult(data);
    } catch (e) {
      setResult(null);
      setError(
        e instanceof Error
          ? e.message
          : "Failed to create temporary tunnel. Is the control plane ready?",
      );
    } finally {
      setLoading(false);
    }
  };

  const goClaimLogin = () => {
    const claim =
      (result?.claim_token as string | undefined | null)?.trim() || "";
    if (claim) {
      try {
        sessionStorage.setItem(CLAIM_TOKEN_KEY, claim);
      } catch {
        /* private mode / blocked storage */
      }
    }
    window.location.href = "/login";
  };

  const authtoken = result ? pickAuthtoken(result) : "";
  const publicUrl = result ? pickPublicUrl(result) : "";
  const claimToken =
    typeof result?.claim_token === "string" ? result.claim_token : "";
  const cmd = authtoken
    ? buildStartCommand(authtoken, port || "3000", persistent)
    : "";

  return (
    <PublicShell>
      <div className="mx-auto max-w-3xl px-4 sm:px-6 lg:px-8 py-10 sm:py-14 space-y-8">
        {/* Heading */}
        <div className="space-y-3 text-center">
          <StatusPill tone="accent" dot>
            No account required
          </StatusPill>
          <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-zinc-50">
            Quick temporary tunnel
          </h1>
          <p className="text-sm sm:text-base text-zinc-400 max-w-xl mx-auto leading-relaxed">
            Mint a public URL and connect token immediately. Tunnels expire
            automatically after a short TTL unless claimed under your W-ID
            account.
          </p>
        </div>

        {/* Main Card */}
        <div className="star-panel-highlight rounded-2xl p-6 sm:p-8 space-y-6">
          {!result ? (
            <form onSubmit={(e) => void startTemp(e)} className="space-y-5">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <span className="block text-xs font-medium text-zinc-300">
                    Protocol
                  </span>
                  <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-white/[0.08] bg-[#0a0a0e] p-1">
                    {(["http", "tcp", "udp"] as const).map((p) => (
                      <button
                        key={p}
                        type="button"
                        onClick={() => setProtocol(p)}
                        className={`rounded-lg py-2 font-mono text-xs uppercase font-medium transition-colors cursor-pointer ${
                          protocol === p
                            ? "bg-white/[0.1] text-[#f5c542]"
                            : "text-zinc-500 hover:text-zinc-200"
                        }`}
                      >
                        {p}
                      </button>
                    ))}
                  </div>
                </div>

                <label className="space-y-2 block">
                  <span className="block text-xs font-medium text-zinc-300">
                    Preferred subdomain{" "}
                    <span className="text-zinc-500 font-normal">(optional)</span>
                  </span>
                  <input
                    type="text"
                    value={subdomain}
                    onChange={(e) => setSubdomain(e.target.value)}
                    placeholder="auto-generated"
                    className="star-input font-mono text-xs"
                    disabled={loading}
                  />
                </label>
              </div>

              {error ? (
                <AlertBanner kind="error" onDismiss={() => setError(null)}>
                  <div>{error}</div>
                  <div className="text-xs opacity-75 mt-1">
                    Ensure the control plane exposes{" "}
                    <code className="font-mono">POST /v1/tunnels/temp</code> and
                    has an online agent.
                  </div>
                </AlertBanner>
              ) : null}

              <button
                type="submit"
                disabled={loading}
                className="star-btn star-btn-primary w-full py-3 px-4 text-sm"
              >
                <IconZap className="h-4 w-4" />
                <span>
                  {loading ? "Minting temporary tunnel…" : "Start temporary tunnel"}
                </span>
              </button>

              <p className="text-center text-xs text-zinc-500">
                Already have an account?{" "}
                <Link
                  to="/login"
                  className="text-[#f5c542] hover:underline font-medium"
                >
                  Log in with W-ID
                </Link>
              </p>
            </form>
          ) : (
            <div className="space-y-6">
              {/* Top status + URL */}
              <div className="rounded-xl border border-emerald-400/20 bg-emerald-400/[0.05] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill tone="warning" dot pulse>
                      temporary
                    </StatusPill>
                    <StatusPill tone="accent" mono>
                      {protocol}
                    </StatusPill>
                  </div>
                  {result.expires_at != null ? (
                    <span className="inline-flex items-center gap-1.5 text-xs text-zinc-400">
                      <IconClock className="h-3.5 w-3.5 text-zinc-500" />
                      Expires {formatExpiresAt(result.expires_at as number | string)}
                    </span>
                  ) : null}
                </div>

                {publicUrl ? (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    <a
                      href={publicUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 font-mono text-sm sm:text-base font-medium text-[#fcd34d] hover:underline break-all"
                    >
                      <span>{publicUrl}</span>
                      <IconArrowUpRight className="h-4 w-4 shrink-0" />
                    </a>
                    <CopyButton value={publicUrl} label="Copy URL" size="xs" />
                  </div>
                ) : null}
              </div>

              {/* Connect command */}
              {authtoken ? (
                <div className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-4 sm:p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400 flex items-center gap-1.5">
                      <IconTerminal className="h-3.5 w-3.5 text-[#f5c542]" />
                      Connect your local service
                    </span>
                    <div className="flex flex-wrap items-center gap-3">
                      <label className="inline-flex items-center gap-2 text-xs text-zinc-400">
                        <span>Port</span>
                        <input
                          type="text"
                          inputMode="numeric"
                          aria-label="Local port"
                          value={port}
                          onChange={(e) =>
                            setPort(e.target.value.replace(/\D/g, ""))
                          }
                          className="star-input w-20 py-1 px-2.5 text-xs font-mono text-center"
                        />
                      </label>
                      <div className="inline-flex rounded-lg border border-white/[0.08] bg-[#0a0a0e] p-0.5 text-xs">
                        <button
                          type="button"
                          onClick={() => setPersistent(false)}
                          className={`rounded-md px-2.5 py-1 transition-colors cursor-pointer ${
                            !persistent
                              ? "bg-white/[0.1] text-zinc-100"
                              : "text-zinc-500 hover:text-zinc-300"
                          }`}
                        >
                          Foreground
                        </button>
                        <button
                          type="button"
                          onClick={() => setPersistent(true)}
                          className={`rounded-md px-2.5 py-1 transition-colors cursor-pointer ${
                            persistent
                              ? "bg-white/[0.1] text-zinc-100"
                              : "text-zinc-500 hover:text-zinc-300"
                          }`}
                        >
                          systemd
                        </button>
                      </div>
                    </div>
                  </div>

                  <CodeSnippet command={cmd} />

                  <p className="text-xs text-zinc-500">
                    Run on the machine hosting your local service. Downloads the
                    bootstrap script from{" "}
                    <code className="font-mono text-zinc-400">
                      {CONTROL_URL}/start.sh
                    </code>
                    .
                  </p>
                </div>
              ) : null}

              {/* Credentials */}
              <div className="grid gap-4">
                <CredentialRow label="Authtoken (connect)" value={authtoken} />
                <CredentialRow
                  label="Claim token"
                  value={claimToken}
                  warnOnce
                />
              </div>

              {/* Actions */}
              <div className="flex flex-col sm:flex-row gap-3 pt-1">
                <button
                  type="button"
                  onClick={goClaimLogin}
                  disabled={!claimToken}
                  className="star-btn star-btn-primary flex-1 py-2.5 px-4 text-sm"
                >
                  <span>Log in with W-ID to claim</span>
                  <IconArrowRight className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setResult(null);
                    setError(null);
                  }}
                  className="star-btn star-btn-secondary py-2.5 px-4 text-sm"
                >
                  <IconRefresh className="h-4 w-4" />
                  <span>Start another</span>
                </button>
              </div>
              <p className="text-xs text-zinc-500 text-center">
                Claiming binds this tunnel to your W-ID account so it persists
                beyond the temporary TTL.
              </p>
            </div>
          )}
        </div>

        {/* How it works steps */}
        <section className="grid gap-4 sm:grid-cols-3">
          {[
            {
              step: "01",
              title: "Mint instantly",
              body: "No login needed to issue an ephemeral subdomain and connect token.",
            },
            {
              step: "02",
              title: "Forward local traffic",
              body: "Paste the one-liner on your machine to connect localhost to the assigned URL.",
            },
            {
              step: "03",
              title: "Claim anytime",
              body: "Save the one-time claim token or click Log in to claim to keep it under your W-ID.",
            },
          ].map((item) => (
            <div
              key={item.step}
              className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-4 space-y-1.5"
            >
              <div className="font-mono text-[11px] font-semibold text-[#f5c542]">
                STEP {item.step}
              </div>
              <div className="text-sm font-medium text-zinc-100">
                {item.title}
              </div>
              <p className="text-xs text-zinc-400 leading-relaxed">
                {item.body}
              </p>
            </div>
          ))}
        </section>
      </div>
    </PublicShell>
  );
}
