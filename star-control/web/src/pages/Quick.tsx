import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Button,
  Card,
  Chip,
  Input,
  Label,
  Switch,
  TextField,
  Tooltip,
} from "@heroui/react";
import {
  api,
  buildStartCommand,
  CLAIM_TOKEN_KEY,
  CONTROL_URL,
  formatExpiresAt,
  type TempTunnelResponse,
} from "../api";

const PAGE_TITLE = "Quick temporary tunnel — Star";
const PAGE_DESC =
  "Start a temporary Star tunnel without an account. Get a public URL and connect token instantly; claim it later after logging in with W-ID.";

function CopyField({
  label,
  value,
  warnOnce,
  mono = true,
}: {
  label: string;
  value: string;
  warnOnce?: boolean;
  mono?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const handleCopy = () => {
    if (!value) return;
    navigator.clipboard.writeText(value).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
          {label}
        </span>
        {warnOnce && (
          <Chip size="sm" variant="soft" color="warning">
            shown once — save it
          </Chip>
        )}
      </div>
      <div className="flex items-start gap-2">
        <pre
          className={`flex-1 overflow-x-auto rounded-xl bg-[#0d0d1a] border border-white/10 px-3 py-2 text-xs text-green-300 whitespace-pre-wrap break-all ${
            mono ? "font-mono" : ""
          } select-all`}
        >
          {value || "—"}
        </pre>
        <Tooltip>
          <Button
            size="sm"
            variant={copied ? "primary" : "secondary"}
            onPress={handleCopy}
            isDisabled={!value}
            className="shrink-0 min-w-[72px]"
            aria-label={`Copy ${label}`}
          >
            {copied ? "Copied!" : "Copy"}
          </Button>
          <Tooltip.Content placement="top">
            {copied ? "Copied!" : "Copy"}
          </Tooltip.Content>
        </Tooltip>
      </div>
    </div>
  );
}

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

export default function Quick() {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TempTunnelResponse | null>(null);
  const [port, setPort] = useState("3000");
  const [persistent, setPersistent] = useState(false);
  const [cmdCopied, setCmdCopied] = useState(false);

  useEffect(() => {
    document.title = PAGE_TITLE;
    const meta = document.querySelector('meta[name="description"]');
    if (meta) meta.setAttribute("content", PAGE_DESC);
    // Public, indexable page — clear any noindex set by private views.
    let robots = document.querySelector('meta[name="robots"]');
    if (!robots) {
      robots = document.createElement("meta");
      robots.setAttribute("name", "robots");
      document.head.appendChild(robots);
    }
    robots.setAttribute("content", "index, follow");
  }, []);

  const startTemp = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.createTempTunnel({ protocol: "http" });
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
    <div className="min-h-screen flex flex-col items-center px-4 py-12">
      <Card className="bg-card border border-white/5 w-full max-w-xl">
        <Card.Content className="p-8 flex flex-col gap-5">
          <div className="text-center">
            <div className="text-4xl mb-2" aria-hidden>
              ⭐
            </div>
            <h1 className="text-2xl font-semibold mb-1">Temporary tunnel</h1>
            <p className="text-gray-400 text-sm">
              Start a Star tunnel <strong className="text-gray-300">without an account</strong>.
              It expires after a short TTL. Save the claim token if you want to
              attach it to your W-ID later.
            </p>
          </div>

          {!result && (
            <Button
              variant="primary"
              className="w-full bg-accent text-black font-medium"
              isDisabled={loading}
              onPress={startTemp}
            >
              {loading ? "Starting…" : "Start temporary tunnel"}
            </Button>
          )}

          {error && (
            <div
              className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200"
              role="alert"
            >
              {error}
              <p className="text-xs text-red-300/80 mt-1">
                If this is a new feature, the control plane may not expose{" "}
                <code className="font-mono">POST /v1/tunnels/temp</code> yet.
              </p>
            </div>
          )}

          {result && (
            <div className="flex flex-col gap-4">
              <div className="flex flex-wrap items-center gap-2">
                <Chip size="sm" variant="soft" color="warning">
                  temporary
                </Chip>
                {result.expires_at != null && (
                  <span className="text-xs text-gray-400">
                    Expires {formatExpiresAt(result.expires_at as number | string)}
                  </span>
                )}
              </div>

              {publicUrl && (
                <div>
                  <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
                    Public URL
                  </span>
                  <div className="mt-1">
                    <a
                      className="text-accent break-all text-sm"
                      href={publicUrl}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {publicUrl}
                    </a>
                  </div>
                </div>
              )}

              <CopyField label="Authtoken (connect)" value={authtoken} />
              <CopyField
                label="Claim token"
                value={claimToken}
                warnOnce
              />

              {/* Connect snippet — same curl | start.sh pattern as Tunnels QuickConnect */}
              {authtoken && (
                <div className="rounded-2xl border border-white/10 bg-[#13132a] p-4 flex flex-col gap-3">
                  <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
                    Connect snippet
                  </span>
                  <div className="flex flex-wrap items-center gap-4">
                    <TextField
                      className="w-32"
                      value={port}
                      onChange={(value) => setPort(value.replace(/\D/g, ""))}
                    >
                      <Label>Local port</Label>
                      <Input
                        aria-label="Local port"
                        className="bg-[#1e1e3a] border border-white/10"
                      />
                    </TextField>
                    <div className="flex items-center gap-2">
                      <Switch
                        size="sm"
                        isSelected={persistent}
                        onChange={setPersistent}
                        aria-label="Persistent systemd service"
                      />
                      <span className="text-sm text-gray-300">
                        {persistent
                          ? "systemd service"
                          : "foreground"}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-start gap-2">
                    <pre className="flex-1 overflow-x-auto rounded-xl bg-[#0d0d1a] border border-white/10 px-3 py-2 text-xs text-green-300 whitespace-pre-wrap break-all font-mono select-all">
                      {cmd}
                    </pre>
                    <Tooltip>
                      <Button
                        size="sm"
                        variant={cmdCopied ? "primary" : "secondary"}
                        className="shrink-0 min-w-[72px]"
                        onPress={() => {
                          navigator.clipboard.writeText(cmd).then(() => {
                            setCmdCopied(true);
                            setTimeout(() => setCmdCopied(false), 2000);
                          });
                        }}
                      >
                        {cmdCopied ? "Copied!" : "Copy"}
                      </Button>
                      <Tooltip.Content placement="top">
                        {cmdCopied ? "Copied!" : "Copy command"}
                      </Tooltip.Content>
                    </Tooltip>
                  </div>
                  <p className="text-xs text-gray-500">
                    Paste on the machine running your local service. Uses{" "}
                    <code className="font-mono">{CONTROL_URL}/start.sh</code>.
                  </p>
                </div>
              )}

              <div className="flex flex-col sm:flex-row gap-2">
                <Button
                  variant="primary"
                  className="bg-accent text-black font-medium flex-1"
                  onPress={goClaimLogin}
                  isDisabled={!claimToken}
                >
                  Log in to claim
                </Button>
                <Button
                  variant="secondary"
                  className="flex-1"
                  onPress={() => {
                    setResult(null);
                    setError(null);
                  }}
                >
                  Start another
                </Button>
              </div>
              <p className="text-xs text-gray-500 text-center">
                Claiming binds this tunnel to your account so it no longer expires
                with the temporary TTL (backend policy may still apply limits).
              </p>
            </div>
          )}

          <p className="text-center text-xs text-gray-500">
            Already have an account?{" "}
            <Link to="/login" className="text-accent hover:underline">
              Log in
            </Link>
          </p>
        </Card.Content>
      </Card>

      <section className="mt-10 max-w-xl text-left text-sm text-gray-400 space-y-3">
        <h2 className="text-base font-medium text-gray-200">
          How temporary tunnels work
        </h2>
        <ul className="list-disc pl-5 space-y-1">
          <li>No login required to mint a temp tunnel and connect token</li>
          <li>Public URL is live until the TTL expires or the tunnel is claimed</li>
          <li>
            Save the <strong className="text-gray-300">claim token</strong> (shown once)
            if you plan to keep the tunnel under your account
          </li>
          <li>
            After login, open Tunnels and paste the claim token, or use{" "}
            <em>Log in to claim</em> which stores it for you
          </li>
        </ul>
      </section>
    </div>
  );
}
