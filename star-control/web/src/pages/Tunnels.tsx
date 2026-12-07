import { useCallback, useEffect, useMemo, useState } from "react";
import Layout from "../components/Layout";
import {
  AlertBanner,
  CodeSnippet,
  CopyButton,
  PageHeader,
  StatusPill,
  formatRelativeTime,
  reviewTone,
} from "../components/Ui";
import {
  IconArrowUpRight,
  IconGlobe,
  IconKey,
  IconPlug,
  IconPlus,
  IconSearch,
  IconTerminal,
  IconX,
} from "../components/Icons";
import {
  api,
  buildStartCommand,
  claimPendingFromSession,
  type Agent,
  type Tunnel,
} from "../api";

interface QuickConnectPanelProps {
  tunnel: Tunnel;
  onClose: () => void;
}

function QuickConnectPanel({ tunnel, onClose }: QuickConnectPanelProps) {
  const [port, setPort] = useState("3000");
  const [persistent, setPersistent] = useState(false);

  const token = tunnel.auth_token ?? "";
  const hasToken = token.length > 0;
  const effectivePort = port || "3000";
  const cmd = hasToken
    ? buildStartCommand(token, effectivePort, persistent)
    : "";

  return (
    <div className="star-panel-highlight rounded-2xl p-5 sm:p-6 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#f5c542]">
              <IconTerminal className="h-3.5 w-3.5" />
              Quick Connect
            </span>
            <StatusPill tone="accent" mono>
              {tunnel.protocol}
            </StatusPill>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-mono font-semibold text-zinc-100">
              {tunnel.subdomain}
            </span>
            <span className="text-zinc-600">·</span>
            <a
              href={tunnel.public_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono text-xs text-zinc-400 hover:text-[#fcd34d] transition-colors break-all"
            >
              <span>{tunnel.public_url}</span>
              <IconArrowUpRight className="h-3.5 w-3.5 shrink-0" />
            </a>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="star-btn star-btn-ghost px-2.5 py-1.5 text-xs"
          aria-label="Close quick connect"
        >
          <IconX className="h-4 w-4" />
          <span>Close</span>
        </button>
      </div>

      {!hasToken ? (
        <AlertBanner kind="warning">
          Connect token is not available for this tunnel.
        </AlertBanner>
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-4">
            <label className="space-y-1.5 block">
              <span className="block text-xs font-medium text-zinc-400">
                Local port
              </span>
              <input
                type="text"
                inputMode="numeric"
                aria-label="Local port"
                value={port}
                onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
                className="star-input w-28 font-mono text-xs"
              />
            </label>

            <div className="space-y-1.5">
              <span className="block text-xs font-medium text-zinc-400">
                Execution mode
              </span>
              <div className="inline-flex rounded-xl border border-white/[0.08] bg-[#0a0a0e] p-1 text-xs">
                <button
                  type="button"
                  onClick={() => setPersistent(false)}
                  className={`rounded-lg px-3 py-1.5 font-medium transition-colors cursor-pointer ${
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
                  className={`rounded-lg px-3 py-1.5 font-medium transition-colors cursor-pointer ${
                    persistent
                      ? "bg-white/[0.1] text-zinc-100"
                      : "text-zinc-500 hover:text-zinc-300"
                  }`}
                >
                  systemd service
                </button>
              </div>
            </div>
          </div>

          <CodeSnippet command={cmd} />

          <p className="text-xs text-zinc-500 leading-relaxed">
            Paste this command on the host running your local service. The
            tunnel token is your credential — keep it private.
            {persistent
              ? " With --service, a systemd unit is installed and started automatically."
              : ""}
          </p>
        </>
      )}
    </div>
  );
}

export default function Tunnels() {
  const [tunnels, setTunnels] = useState<Tunnel[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [showClaim, setShowClaim] = useState(false);

  const [newSubdomain, setNewSubdomain] = useState("");
  const [newProto, setNewProto] = useState<"http" | "tcp" | "udp">("http");
  const [newAgent, setNewAgent] = useState("auto");
  const [createBusy, setCreateBusy] = useState(false);

  const [claimInput, setClaimInput] = useState("");
  const [claimBusy, setClaimBusy] = useState(false);

  const [query, setQuery] = useState("");
  const [protoFilter, setProtoFilter] = useState<string>("all");

  const [banner, setBanner] = useState<{
    kind: "success" | "error" | "info";
    text: string;
  } | null>(null);

  const refreshTunnels = useCallback(() => {
    return api
      .tunnels()
      .then((r) => setTunnels(r?.tunnels ?? []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    document.title = "Tunnels — Star Control Plane";
    let robots = document.querySelector('meta[name="robots"]');
    if (!robots) {
      robots = document.createElement("meta");
      robots.setAttribute("name", "robots");
      document.head.appendChild(robots);
    }
    robots.setAttribute("content", "noindex, nofollow");

    let cancelled = false;
    (async () => {
      const pending = await claimPendingFromSession();
      if (cancelled) return;
      if (pending.status === "success") {
        setBanner({
          kind: "success",
          text: "Temporary tunnel claimed and bound to your account.",
        });
      } else if (pending.status === "error") {
        setBanner({
          kind: "error",
          text: `Could not claim tunnel: ${pending.message}`,
        });
      }
      await Promise.all([
        refreshTunnels(),
        api
          .agents()
          .then((r) => setAgents(r?.agents ?? []))
          .catch(() => {}),
      ]);
    })();

    return () => {
      cancelled = true;
    };
  }, [refreshTunnels]);

  const handleCreate = async (event: React.FormEvent) => {
    event.preventDefault();
    const sub = newSubdomain.trim().toLowerCase();
    if (!sub) {
      setBanner({ kind: "error", text: "Enter a subdomain label first." });
      return;
    }
    setCreateBusy(true);
    setBanner(null);
    try {
      const res = await api.createTunnel({
        subdomain: sub,
        agent_id: newAgent || "auto",
        protocol: newProto,
      });
      setNewSubdomain("");
      setShowCreate(false);
      setBanner({
        kind: "success",
        text: `Tunnel ${res.subdomain} created (${res.public_url}).`,
      });
      await refreshTunnels();
      if (res.tunnel?.id != null) setExpandedId(res.tunnel.id);
    } catch (e) {
      setBanner({
        kind: "error",
        text: e instanceof Error ? e.message : "Could not create tunnel.",
      });
    } finally {
      setCreateBusy(false);
    }
  };

  const handleClaim = async (event: React.FormEvent) => {
    event.preventDefault();
    const token = claimInput.trim();
    if (!token) {
      setBanner({ kind: "error", text: "Paste a claim token first." });
      return;
    }
    setClaimBusy(true);
    setBanner(null);
    try {
      await api.claimTunnel(token);
      setClaimInput("");
      setShowClaim(false);
      setBanner({
        kind: "success",
        text: "Tunnel claimed successfully.",
      });
      await refreshTunnels();
    } catch (e) {
      setBanner({
        kind: "error",
        text: e instanceof Error ? e.message : "Claim failed",
      });
    } finally {
      setClaimBusy(false);
    }
  };

  const filteredTunnels = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tunnels.filter((t) => {
      if (protoFilter !== "all" && t.protocol.toLowerCase() !== protoFilter) {
        return false;
      }
      if (!q) return true;
      return (
        t.subdomain.toLowerCase().includes(q) ||
        t.public_url.toLowerCase().includes(q) ||
        t.node_id.toLowerCase().includes(q)
      );
    });
  }, [tunnels, query, protoFilter]);

  const expandedTunnel = tunnels.find((t) => t.id === expandedId) ?? null;
  const onlineAgents = agents.filter((a) => a.status === "online");

  return (
    <Layout>
      <div className="space-y-6">
        <PageHeader
          title="Tunnels"
          description="Issue persistent subdomains, claim temporary tunnels, and grab one-line connect commands."
          badge={
            <StatusPill tone="neutral" mono>
              {tunnels.length} total
            </StatusPill>
          }
          actions={
            <>
              <button
                type="button"
                onClick={() => {
                  setShowClaim((prev) => !prev);
                  setShowCreate(false);
                }}
                className="star-btn star-btn-secondary px-3.5 py-2 text-xs sm:text-sm"
              >
                <IconKey className="h-4 w-4 text-zinc-400" />
                <span>Claim temp tunnel</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowCreate((prev) => !prev);
                  setShowClaim(false);
                }}
                className="star-btn star-btn-primary px-4 py-2 text-xs sm:text-sm"
              >
                <IconPlus className="h-4 w-4" />
                <span>New tunnel</span>
              </button>
            </>
          }
        />

        {banner ? (
          <AlertBanner kind={banner.kind} onDismiss={() => setBanner(null)}>
            {banner.text}
          </AlertBanner>
        ) : null}

        {/* Create Tunnel Drawer */}
        {showCreate ? (
          <form
            onSubmit={(e) => void handleCreate(e)}
            className="star-panel-highlight rounded-2xl p-5 sm:p-6 space-y-4"
          >
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Create persistent tunnel
                </h2>
                <p className="text-xs text-zinc-400 mt-0.5">
                  Reserve a subdomain and mint a connect token bound to your
                  W-ID.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="star-btn star-btn-ghost p-1.5"
                aria-label="Close create tunnel panel"
              >
                <IconX className="h-4 w-4" />
              </button>
            </div>

            <div className="grid gap-4 sm:grid-cols-3">
              <label className="space-y-1.5 block">
                <span className="block text-xs font-medium text-zinc-300">
                  Subdomain
                </span>
                <input
                  type="text"
                  required
                  value={newSubdomain}
                  onChange={(e) => setNewSubdomain(e.target.value)}
                  placeholder="my-service"
                  className="star-input font-mono text-xs"
                  disabled={createBusy}
                />
              </label>

              <label className="space-y-1.5 block">
                <span className="block text-xs font-medium text-zinc-300">
                  Protocol
                </span>
                <select
                  value={newProto}
                  onChange={(e) =>
                    setNewProto(e.target.value as "http" | "tcp" | "udp")
                  }
                  className="star-input font-mono text-xs uppercase"
                  disabled={createBusy}
                >
                  <option value="http" className="bg-[#111115]">
                    HTTP / WebSocket
                  </option>
                  <option value="tcp" className="bg-[#111115]">
                    TCP
                  </option>
                  <option value="udp" className="bg-[#111115]">
                    UDP
                  </option>
                </select>
              </label>

              <label className="space-y-1.5 block">
                <span className="block text-xs font-medium text-zinc-300">
                  Regional agent
                </span>
                <select
                  value={newAgent}
                  onChange={(e) => setNewAgent(e.target.value)}
                  className="star-input text-xs"
                  disabled={createBusy}
                >
                  <option value="auto" className="bg-[#111115]">
                    Auto (best online agent)
                  </option>
                  {onlineAgents.map((a) => (
                    <option key={a.id} value={a.id} className="bg-[#111115]">
                      {a.name} ({a.region} · {a.l2_domain})
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="flex items-center gap-2 pt-1">
              <button
                type="submit"
                disabled={createBusy || !newSubdomain.trim()}
                className="star-btn star-btn-primary px-4 py-2 text-xs sm:text-sm"
              >
                {createBusy ? "Creating…" : "Create tunnel"}
              </button>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="star-btn star-btn-secondary px-3.5 py-2 text-xs sm:text-sm"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : null}

        {/* Claim Temp Tunnel Drawer */}
        {showClaim ? (
          <form
            onSubmit={(e) => void handleClaim(e)}
            className="star-panel rounded-2xl p-5 flex flex-col sm:flex-row gap-3 sm:items-end"
          >
            <label className="flex-1 space-y-1.5 block">
              <span className="block text-xs font-medium text-zinc-300">
                Claim temporary tunnel
              </span>
              <input
                type="text"
                aria-label="Claim token"
                value={claimInput}
                onChange={(e) => setClaimInput(e.target.value)}
                placeholder="Paste claim_token from /quick or CLI"
                className="star-input font-mono text-xs"
                disabled={claimBusy}
              />
            </label>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="submit"
                disabled={claimBusy}
                className="star-btn star-btn-primary px-4 py-2.5 text-xs sm:text-sm"
              >
                {claimBusy ? "Claiming…" : "Claim tunnel"}
              </button>
              <button
                type="button"
                onClick={() => setShowClaim(false)}
                className="star-btn star-btn-secondary px-3 py-2.5 text-xs sm:text-sm"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : null}

        {/* Search & Filter Bar */}
        {tunnels.length > 0 ? (
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-sm">
              <IconSearch className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-zinc-500" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by subdomain, URL, or node…"
                className="star-input pl-9 py-2 text-xs"
              />
            </div>

            <div className="inline-flex rounded-xl border border-white/[0.08] bg-[#0e0e13] p-1 text-xs self-start">
              {["all", "http", "tcp", "udp"].map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtoFilter(proto)}
                  className={`rounded-lg px-3 py-1 font-mono uppercase transition-colors cursor-pointer ${
                    protoFilter === proto
                      ? "bg-white/[0.1] text-[#f5c542]"
                      : "text-zinc-500 hover:text-zinc-200"
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>
          </div>
        ) : null}

        {/* Tunnels Table */}
        <div className="star-panel rounded-2xl overflow-hidden">
          {filteredTunnels.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-zinc-400">
                <IconGlobe className="h-5 w-5" />
              </div>
              <div className="text-sm font-medium text-zinc-200">
                {tunnels.length === 0
                  ? "No tunnels yet"
                  : "No matching tunnels"}
              </div>
              <p className="text-xs text-zinc-500 max-w-sm mx-auto">
                {tunnels.length === 0
                  ? "Create a new persistent tunnel above, claim a temporary tunnel, or run `star http 3000` in your terminal."
                  : "Try clearing your search filter or switching protocols."}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm" aria-label="My tunnels">
                <thead className="border-b border-white/[0.07] bg-white/[0.02] text-[11px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-5 py-3 font-medium">Subdomain</th>
                    <th className="px-4 py-3 font-medium">Public URL</th>
                    <th className="px-4 py-3 font-medium">Protocol</th>
                    <th className="px-4 py-3 font-medium">Review</th>
                    <th className="px-4 py-3 font-medium">Node</th>
                    <th className="px-4 py-3 font-medium">Created</th>
                    <th className="px-5 py-3 font-medium text-right">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {filteredTunnels.map((t) => {
                    const isOpen = expandedId === t.id;
                    return (
                      <tr
                        key={t.id}
                        className={`transition-colors ${
                          isOpen
                            ? "bg-[#f5c542]/[0.05]"
                            : "hover:bg-white/[0.02]"
                        }`}
                      >
                        <td className="px-5 py-3.5 whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs sm:text-sm font-medium text-zinc-100">
                              {t.subdomain}
                            </span>
                            {t.is_temporary ? (
                              <StatusPill tone="warning">temp</StatusPill>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 max-w-xs">
                          <div className="flex items-center gap-2 min-w-0">
                            <a
                              className="inline-flex items-center gap-1 font-mono text-xs text-[#fcd34d] hover:underline truncate"
                              href={t.public_url}
                              target="_blank"
                              rel="noreferrer"
                            >
                              <span className="truncate">{t.public_url}</span>
                              <IconArrowUpRight className="h-3.5 w-3.5 shrink-0" />
                            </a>
                            <CopyButton
                              value={t.public_url}
                              label="URL"
                              size="xs"
                              className="hidden xl:inline-flex"
                            />
                          </div>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap">
                          <StatusPill tone="accent" mono>
                            {t.protocol}
                          </StatusPill>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap">
                          <StatusPill tone={reviewTone(t.review_status)} dot>
                            {t.review_status.split("_").join(" ")}
                          </StatusPill>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-zinc-400 whitespace-nowrap">
                          {t.node_id}
                        </td>
                        <td className="px-4 py-3.5 text-xs text-zinc-500 whitespace-nowrap tabular-nums">
                          {formatRelativeTime(t.created_at)}
                        </td>
                        <td className="px-5 py-3.5 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedId((prev) =>
                                prev === t.id ? null : t.id,
                              )
                            }
                            className={`star-btn px-3 py-1.5 text-xs ${
                              isOpen
                                ? "star-btn-secondary"
                                : "star-btn-primary"
                            }`}
                            aria-label={
                              isOpen
                                ? "Close quick connect"
                                : "Open quick connect"
                            }
                          >
                            <IconPlug className="h-3.5 w-3.5" />
                            <span>{isOpen ? "Close" : "Connect"}</span>
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Quick Connect panel rendered below the table for the selected tunnel */}
        {expandedTunnel !== null ? (
          <QuickConnectPanel
            tunnel={expandedTunnel}
            onClose={() => setExpandedId(null)}
          />
        ) : null}
      </div>
    </Layout>
  );
}
