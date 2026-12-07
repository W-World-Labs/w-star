import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import Layout from "../components/Layout";
import {
  AlertBanner,
  CodeSnippet,
  PageHeader,
  StatusPill,
  formatRelativeTime,
  reviewTone,
} from "../components/Ui";
import {
  IconActivity,
  IconArrowRight,
  IconArrowUpRight,
  IconCpu,
  IconGlobe,
  IconPlus,
  IconServer,
  IconTerminal,
} from "../components/Icons";
import {
  api,
  claimPendingFromSession,
  type Agent,
  type AuditEvent,
  type Health,
  type Machine,
  type Tunnel,
} from "../api";

const DASH_TITLE = "Dashboard — Star Control Plane";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function statusTone(code: number): "success" | "warning" | "danger" | "neutral" {
  if (code >= 500) return "danger";
  if (code >= 400) return "warning";
  if (code >= 200 && code < 300) return "success";
  return "neutral";
}

function StatCard({
  label,
  value,
  sub,
  icon: Icon,
  accent = false,
}: {
  label: string;
  value: string | number;
  sub: string;
  icon: React.ComponentType<{ className?: string }>;
  accent?: boolean;
}) {
  return (
    <div className="star-panel rounded-2xl p-5 flex flex-col justify-between gap-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-zinc-400">{label}</span>
        <span
          className={`flex h-8 w-8 items-center justify-center rounded-lg border ${
            accent
              ? "border-amber-300/25 bg-amber-400/10 text-[#f5c542]"
              : "border-white/[0.08] bg-white/[0.03] text-zinc-400"
          }`}
        >
          <Icon className="h-4 w-4" />
        </span>
      </div>
      <div>
        <div
          className={`text-2xl sm:text-3xl font-semibold tracking-tight tabular-nums ${
            accent ? "text-[#fcd34d]" : "text-zinc-50"
          }`}
        >
          {value}
        </div>
        <div className="mt-1 text-xs text-zinc-500">{sub}</div>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [health, setHealth] = useState<Health | null>(null);
  const [tunnels, setTunnels] = useState<Tunnel[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [claimMsg, setClaimMsg] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  useEffect(() => {
    document.title = DASH_TITLE;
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
        setClaimMsg({
          kind: "success",
          text: "Temporary tunnel claimed and bound to your account.",
        });
      } else if (pending.status === "error") {
        setClaimMsg({
          kind: "error",
          text: `Could not claim tunnel: ${pending.message}`,
        });
      }
      api.health().then(setHealth).catch(() => {});
      api
        .tunnels()
        .then((r) => setTunnels(r?.tunnels ?? []))
        .catch(() => {});
      api
        .agents()
        .then((r) => setAgents(r?.agents ?? []))
        .catch(() => {});
      api
        .machines()
        .then((r) => setMachines(r?.machines ?? []))
        .catch(() => {});
      api
        .audit(10)
        .then((r) => setAuditEvents(r?.events ?? []))
        .catch(() => {});
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  const onlineAgents = agents.filter((a) => a.status === "online").length;
  const onlineMachines = machines.filter((m) => m.status === "online").length;
  const tempCount = tunnels.filter((t) => t.is_temporary).length;

  return (
    <Layout>
      <div className="space-y-8">
        <PageHeader
          title="Overview"
          description="Monitor your active tunnels, regional relay agents, remote machines, and recent ingress traffic."
          badge={
            health ? (
              <StatusPill tone="success" dot pulse mono>
                v{health.version}
              </StatusPill>
            ) : null
          }
          actions={
            <>
              <Link
                to="/machines"
                className="star-btn star-btn-secondary px-3.5 py-2 text-xs sm:text-sm"
              >
                <IconCpu className="h-4 w-4 text-zinc-400" />
                <span>Machines</span>
              </Link>
              <Link
                to="/tunnels"
                className="star-btn star-btn-primary px-4 py-2 text-xs sm:text-sm"
              >
                <IconPlus className="h-4 w-4" />
                <span>Manage tunnels</span>
              </Link>
            </>
          }
        />

        {claimMsg ? (
          <AlertBanner
            kind={claimMsg.kind}
            onDismiss={() => setClaimMsg(null)}
          >
            {claimMsg.text}
          </AlertBanner>
        ) : null}

        {/* KPI Grid */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <StatCard
            label="My tunnels"
            value={tunnels.length}
            sub={
              tempCount > 0
                ? `${tempCount} temporary · ${tunnels.length - tempCount} persistent`
                : "Bound to your W-ID"
            }
            icon={IconGlobe}
            accent
          />
          <StatCard
            label="Online agents"
            value={
              agents.length
                ? `${onlineAgents}/${agents.length}`
                : (health?.agents ?? "—")
            }
            sub={
              agents.length
                ? `${agents.map((a) => a.region).filter((v, i, arr) => arr.indexOf(v) === i).length} active region(s)`
                : "Registered relay cluster"
            }
            icon={IconServer}
          />
          <StatCard
            label="Remote machines"
            value={machines.length}
            sub={
              machines.length
                ? `${onlineMachines} online now`
                : "Direct UDP P2P hosts"
            }
            icon={IconCpu}
          />
          <StatCard
            label="Control plane"
            value={health?.mode ?? "—"}
            sub={health ? `Release v${health.version}` : "Checking status…"}
            icon={IconActivity}
          />
        </div>

        {/* Main 2-column Content */}
        <div className="grid gap-6 lg:grid-cols-[1.25fr_0.75fr]">
          {/* Active Tunnels Preview */}
          <section className="star-panel rounded-2xl overflow-hidden flex flex-col">
            <div className="flex items-center justify-between gap-3 border-b border-white/[0.07] px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Your tunnels
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Recently created public endpoints
                </p>
              </div>
              <Link
                to="/tunnels"
                className="inline-flex items-center gap-1 text-xs font-medium text-[#f5c542] hover:text-[#fde078] transition-colors"
              >
                <span>View all</span>
                <IconArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>

            {tunnels.length === 0 ? (
              <div className="p-8 text-center space-y-4">
                <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-zinc-400">
                  <IconGlobe className="h-5 w-5" />
                </div>
                <div className="space-y-1">
                  <div className="text-sm font-medium text-zinc-200">
                    No tunnels yet
                  </div>
                  <p className="text-xs text-zinc-500 max-w-sm mx-auto">
                    Create a tunnel from the Tunnels page or start one directly
                    from your terminal with{" "}
                    <code className="text-zinc-300">star http 3000</code>.
                  </p>
                </div>
                <Link
                  to="/tunnels"
                  className="star-btn star-btn-primary px-4 py-2 text-xs"
                >
                  <IconPlus className="h-3.5 w-3.5" />
                  <span>Create your first tunnel</span>
                </Link>
              </div>
            ) : (
              <div className="divide-y divide-white/[0.06]">
                {tunnels.slice(0, 6).map((t) => (
                  <div
                    key={t.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 hover:bg-white/[0.02] transition-colors"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-medium text-zinc-100 truncate">
                          {t.subdomain}
                        </span>
                        <StatusPill tone="accent" mono>
                          {t.protocol}
                        </StatusPill>
                        {t.is_temporary ? (
                          <StatusPill tone="warning">temp</StatusPill>
                        ) : null}
                      </div>
                      <a
                        href={t.public_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-xs text-zinc-400 hover:text-[#fcd34d] transition-colors truncate max-w-full"
                      >
                        <span className="truncate">{t.public_url}</span>
                        <IconArrowUpRight className="h-3 w-3 shrink-0" />
                      </a>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <StatusPill tone={reviewTone(t.review_status)}>
                        {t.review_status.split("_").join(" ")}
                      </StatusPill>
                      <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
                        {formatRelativeTime(t.last_seen ?? t.created_at)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Right Column: Regional Agents + CLI Quickstart */}
          <div className="space-y-6">
            <section className="star-panel rounded-2xl overflow-hidden">
              <div className="flex items-center justify-between border-b border-white/[0.07] px-5 py-4">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-100">
                    Regional agents
                  </h2>
                  <p className="text-xs text-zinc-500 mt-0.5">
                    Data-plane edge nodes
                  </p>
                </div>
                <StatusPill tone={onlineAgents > 0 ? "success" : "neutral"} dot>
                  {onlineAgents} online
                </StatusPill>
              </div>

              {agents.length === 0 ? (
                <div className="p-5 text-xs text-zinc-500">
                  No regional agent records returned.
                </div>
              ) : (
                <div className="divide-y divide-white/[0.06]">
                  {agents.map((agent) => {
                    const online = agent.status === "online";
                    return (
                      <div
                        key={agent.id}
                        className="flex items-center justify-between gap-3 px-5 py-3"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span
                              className={`h-2 w-2 rounded-full shrink-0 ${
                                online ? "bg-emerald-400" : "bg-zinc-600"
                              }`}
                            />
                            <span className="text-sm font-medium text-zinc-100 truncate">
                              {agent.name}
                            </span>
                            <span className="rounded border border-white/10 bg-white/[0.03] px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-400">
                              {agent.region}
                            </span>
                          </div>
                          <div className="mt-0.5 pl-4 font-mono text-xs text-zinc-500 truncate">
                            *.{agent.l2_domain}
                          </div>
                        </div>
                        <span className="font-mono text-[11px] text-zinc-500 shrink-0 tabular-nums">
                          {agent.last_seen_secs_ago != null
                            ? `${agent.last_seen_secs_ago}s ago`
                            : agent.status}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            <section className="star-panel rounded-2xl p-5 space-y-3.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <IconTerminal className="h-4 w-4 text-[#f5c542]" />
                <span>CLI quickstart</span>
              </div>
              <p className="text-xs text-zinc-400 leading-relaxed">
                Authenticate once on your workstation and expose any local port:
              </p>
              <div className="space-y-2">
                <CodeSnippet command="star login" />
                <CodeSnippet command="star http 3000" />
              </div>
            </section>
          </div>
        </div>

        {/* Recent Audit Events */}
        <section className="star-panel rounded-2xl overflow-hidden">
          <div className="flex items-center justify-between border-b border-white/[0.07] px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Recent traffic audit
              </h2>
              <p className="text-xs text-zinc-500 mt-0.5">
                Latest HTTP requests routed through your tunnels
              </p>
            </div>
            <span className="font-mono text-xs text-zinc-500 tabular-nums">
              {auditEvents.length} event(s)
            </span>
          </div>

          {auditEvents.length === 0 ? (
            <div className="px-5 py-6 text-xs text-zinc-500">
              No recent audit events recorded yet. Incoming requests to your
              active tunnels will appear here.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/[0.06] bg-white/[0.02] text-[11px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-5 py-2.5 font-medium">Time</th>
                    <th className="px-4 py-2.5 font-medium">Method</th>
                    <th className="px-4 py-2.5 font-medium">Host / Path</th>
                    <th className="px-4 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5 font-medium text-right">
                      Latency
                    </th>
                    <th className="px-5 py-2.5 font-medium text-right">Size</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05] font-mono">
                  {auditEvents.map((ev) => (
                    <tr
                      key={ev.id}
                      className="hover:bg-white/[0.02] transition-colors"
                    >
                      <td className="px-5 py-2.5 text-zinc-500 whitespace-nowrap tabular-nums">
                        {formatRelativeTime(ev.ts)}
                      </td>
                      <td className="px-4 py-2.5 text-zinc-200 font-semibold whitespace-nowrap">
                        {ev.method}
                      </td>
                      <td className="px-4 py-2.5 text-zinc-300 max-w-md truncate">
                        <span className="text-zinc-500">{ev.host}</span>
                        {ev.path}
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <StatusPill tone={statusTone(ev.status)} mono>
                          {ev.status}
                        </StatusPill>
                      </td>
                      <td className="px-4 py-2.5 text-right text-zinc-400 whitespace-nowrap tabular-nums">
                        {ev.latency_ms}ms
                      </td>
                      <td className="px-5 py-2.5 text-right text-zinc-500 whitespace-nowrap tabular-nums">
                        {formatBytes(ev.resp_bytes)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </Layout>
  );
}
