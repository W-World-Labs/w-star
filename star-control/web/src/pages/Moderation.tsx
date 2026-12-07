import { useCallback, useEffect, useMemo, useState } from "react";
import Layout from "../components/Layout";
import {
  AlertBanner,
  PageHeader,
  StatusPill,
  reviewTone,
} from "../components/Ui";
import {
  IconArrowUpRight,
  IconCamera,
  IconRefresh,
  IconSearch,
  IconShieldAlert,
} from "../components/Icons";
import {
  api,
  type Me,
  type ModerationOverview,
  type ModerationTunnel,
} from "../api";

type Action = "approve" | "restore" | "suspend" | "reject" | "manual-review";
type StatusFilter = "all" | "review" | "blocked" | "approved";

export default function Moderation() {
  const [me, setMe] = useState<Me | null>(null);
  const [data, setData] = useState<ModerationOverview | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [message, setMessage] = useState<{
    kind: "success" | "error" | "info";
    text: string;
  } | null>(null);
  const [filter, setFilter] = useState<StatusFilter>("all");
  const [query, setQuery] = useState("");

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      const [identity, overview] = await Promise.all([
        api.me(),
        api.moderation(),
      ]);
      setMe(identity);
      setData(overview);
      if (overview?.tunnels.length) {
        setSelected((id) => id ?? overview.tunnels[0].id);
      }
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    document.title = "Moderation — Star Control Plane";
    refresh().catch((error) =>
      setMessage({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "Could not load moderation.",
      }),
    );
  }, [refresh]);

  const filteredTunnels = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (data?.tunnels ?? []).filter((item) => {
      if (
        filter === "review" &&
        item.review_status !== "manual_review" &&
        item.review_status !== "unreviewed" &&
        item.report_count === 0
      ) {
        return false;
      }
      if (
        filter === "blocked" &&
        item.review_status !== "suspended" &&
        item.review_status !== "rejected"
      ) {
        return false;
      }
      if (filter === "approved" && item.review_status !== "approved") {
        return false;
      }
      if (!q) return true;
      return (
        item.subdomain.toLowerCase().includes(q) ||
        item.public_url.toLowerCase().includes(q) ||
        (item.owner_email ?? "").toLowerCase().includes(q)
      );
    });
  }, [data, filter, query]);

  const tunnel = data?.tunnels.find((item) => item.id === selected) ?? null;
  const reports = useMemo(
    () => data?.reports.filter((item) => item.tunnel_id === selected) ?? [],
    [data, selected],
  );
  const reviews = useMemo(
    () => data?.reviews.filter((item) => item.tunnel_id === selected) ?? [],
    [data, selected],
  );

  const act = async (action: Action) => {
    if (!tunnel) return;
    if (!reason.trim()) {
      setMessage({
        kind: "error",
        text: "Enter a review reason before applying an action.",
      });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      await api.moderate(
        tunnel.id,
        action,
        reason.trim(),
        tunnel.latest_screenshot_id,
      );
      setReason("");
      setMessage({
        kind: "success",
        text: `Action "${action}" applied to ${tunnel.public_url}.`,
      });
      await refresh();
    } catch (error) {
      setMessage({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "Moderation action failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  const capture = async () => {
    if (!tunnel) return;
    setBusy(true);
    setMessage(null);
    try {
      await api.captureModerationScreenshot(tunnel.id);
      setMessage({
        kind: "success",
        text: "Fresh screenshot evidence captured.",
      });
      await refresh();
    } catch (error) {
      setMessage({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "Screenshot capture failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  if (me && !me.is_super_admin) {
    return (
      <Layout>
        <AlertBanner kind="error">
          Super-admin permission is required to view moderation tools.
        </AlertBanner>
      </Layout>
    );
  }

  const blockedCount = (data?.tunnels ?? []).filter(
    (t) => t.review_status === "suspended" || t.review_status === "rejected",
  ).length;
  const totalReports = data?.reports.length ?? 0;

  return (
    <Layout>
      <div className="space-y-6">
        <PageHeader
          title="Tunnel moderation"
          description="Abuse reports, private screenshot evidence, and reversible enforcement."
          badge={
            <StatusPill tone="accent" mono>
              {data?.tunnels.length ?? 0} tunnels · {totalReports} reports ·{" "}
              {blockedCount} blocked
            </StatusPill>
          }
          actions={
            <button
              type="button"
              disabled={refreshing}
              onClick={() => void refresh()}
              className="star-btn star-btn-secondary px-3.5 py-2 text-xs sm:text-sm"
            >
              <IconRefresh
                className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
              />
              <span>Refresh</span>
            </button>
          }
        />

        {message ? (
          <AlertBanner kind={message.kind} onDismiss={() => setMessage(null)}>
            {message.text}
          </AlertBanner>
        ) : null}

        <div className="grid gap-6 lg:grid-cols-[330px_1fr] items-start">
          {/* Left Queue */}
          <aside className="star-panel rounded-2xl p-4 space-y-3">
            <div className="relative">
              <IconSearch className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-zinc-500" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search subdomain or owner…"
                className="star-input pl-8 py-1.5 text-xs"
              />
            </div>

            <div className="grid grid-cols-4 gap-1 rounded-xl border border-white/[0.08] bg-[#0a0a0e] p-1 text-[11px]">
              {(
                [
                  ["all", "All"],
                  ["review", "Review"],
                  ["blocked", "Blocked"],
                  ["approved", "OK"],
                ] as [StatusFilter, string][]
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilter(key)}
                  className={`rounded-lg py-1 font-medium transition-colors cursor-pointer ${
                    filter === key
                      ? "bg-white/[0.1] text-[#f5c542]"
                      : "text-zinc-500 hover:text-zinc-200"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="space-y-2 max-h-[68vh] overflow-y-auto pr-0.5">
              {filteredTunnels.map((item: ModerationTunnel) => {
                const isSelected = selected === item.id;
                return (
                  <button
                    type="button"
                    key={item.id}
                    onClick={() => setSelected(item.id)}
                    className={`w-full rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
                      isSelected
                        ? "border-[#f5c542]/45 bg-[#f5c542]/[0.08]"
                        : "border-white/[0.07] bg-white/[0.02] hover:border-white/[0.14] hover:bg-white/[0.04]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-medium text-zinc-100">
                        {item.subdomain}
                      </span>
                      <StatusPill tone={reviewTone(item.review_status)}>
                        {item.review_status.split("_").join(" ")}
                      </StatusPill>
                    </div>
                    <div className="mt-2 flex items-center justify-between text-[11px] text-zinc-500">
                      <span className="font-mono uppercase">{item.protocol}</span>
                      <span
                        className={
                          item.report_count > 0
                            ? "text-amber-300 font-medium"
                            : ""
                        }
                      >
                        {item.report_count} report(s)
                      </span>
                    </div>
                  </button>
                );
              })}

              {data && filteredTunnels.length === 0 ? (
                <div className="py-8 text-center text-xs text-zinc-500">
                  No tunnels match this filter.
                </div>
              ) : null}
            </div>
          </aside>

          {/* Right Workspace */}
          {tunnel ? (
            <section className="star-panel rounded-2xl p-5 sm:p-6 space-y-6">
              {/* Header */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.07] pb-5">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <a
                      href={tunnel.public_url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 font-mono text-base font-semibold text-[#fcd34d] hover:underline break-all"
                    >
                      <span>{tunnel.public_url}</span>
                      <IconArrowUpRight className="h-4 w-4 shrink-0" />
                    </a>
                    <StatusPill tone={reviewTone(tunnel.review_status)} dot>
                      {tunnel.review_status.split("_").join(" ")}
                    </StatusPill>
                  </div>
                  <div className="text-xs text-zinc-400">
                    Owner:{" "}
                    <span className="font-mono text-zinc-300">
                      {tunnel.owner_email ??
                        tunnel.owner_wid_sub ??
                        tunnel.owner_user_id}
                    </span>{" "}
                    · node{" "}
                    <span className="font-mono text-zinc-300">
                      {tunnel.node_id}
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void capture()}
                  className="star-btn star-btn-secondary px-3.5 py-2 text-xs"
                >
                  <IconCamera className="h-3.5 w-3.5 text-zinc-400" />
                  <span>Capture live site</span>
                </button>
              </div>

              {/* Screenshot Evidence */}
              <div className="space-y-2.5">
                <div className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Latest screenshot evidence
                </div>
                {tunnel.latest_screenshot_id ? (
                  <a
                    href={`/v1/admin/moderation/screenshots/${tunnel.latest_screenshot_id}`}
                    target="_blank"
                    rel="noreferrer"
                    className="block overflow-hidden rounded-xl border border-white/10 bg-black"
                  >
                    <img
                      src={`/v1/admin/moderation/screenshots/${tunnel.latest_screenshot_id}`}
                      alt={`Evidence for ${tunnel.public_url}`}
                      className="max-h-80 w-full object-contain"
                    />
                  </a>
                ) : (
                  <div className="rounded-xl border border-dashed border-white/10 bg-[#0b0b0f] px-4 py-6 text-center text-xs text-zinc-500">
                    No screenshot evidence captured yet.
                  </div>
                )}
              </div>

              {/* Action Composer */}
              <div className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-4 space-y-3">
                <label className="block space-y-1.5">
                  <span className="block text-xs font-medium text-zinc-300">
                    Review reason
                  </span>
                  <textarea
                    rows={3}
                    maxLength={800}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    className="star-input resize-y text-xs leading-relaxed"
                    placeholder="Document evidence and rationale for this enforcement decision…"
                  />
                </label>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void act(
                        tunnel.review_status === "suspended" ||
                          tunnel.review_status === "rejected"
                          ? "restore"
                          : "approve",
                      )
                    }
                    className="star-btn star-btn-success px-3.5 py-2 text-xs"
                  >
                    {tunnel.review_status === "suspended" ||
                    tunnel.review_status === "rejected"
                      ? "Restore"
                      : "Approve"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void act("manual-review")}
                    className="star-btn star-btn-secondary px-3.5 py-2 text-xs"
                  >
                    Keep in review
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void act("suspend")}
                    className="star-btn star-btn-danger px-3.5 py-2 text-xs"
                  >
                    Suspend
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void act("reject")}
                    className="star-btn star-btn-danger px-3.5 py-2 text-xs"
                  >
                    Reject
                  </button>
                </div>
              </div>

              {/* Reports + Decision History */}
              <div className="grid gap-5 md:grid-cols-2">
                <div className="space-y-2.5">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Reports ({reports.length})
                  </h2>
                  {reports.length === 0 ? (
                    <p className="text-xs text-zinc-500">
                      No abuse reports for this tunnel.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {reports.map((report) => (
                        <div
                          key={report.id}
                          className="rounded-xl border border-white/[0.07] bg-[#0c0c10] p-3.5 text-xs space-y-1.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-zinc-200">
                              #{report.id} ·{" "}
                              {report.reason.split("_").join(" ")}
                            </span>
                            <StatusPill tone="neutral">{report.status}</StatusPill>
                          </div>
                          <p className="whitespace-pre-wrap text-zinc-400 leading-relaxed">
                            {report.details}
                          </p>
                          {report.screenshot_id ? (
                            <a
                              className="inline-flex items-center gap-1 text-[#fcd34d] hover:underline pt-1"
                              href={`/v1/admin/moderation/screenshots/${report.screenshot_id}`}
                              target="_blank"
                              rel="noreferrer"
                            >
                              <span>Open reporter screenshot</span>
                              <IconArrowUpRight className="h-3 w-3" />
                            </a>
                          ) : null}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="space-y-2.5">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Decision history ({reviews.length})
                  </h2>
                  {reviews.length === 0 ? (
                    <p className="text-xs text-zinc-500">
                      No recorded moderation decisions.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {reviews.map((review) => (
                        <div
                          key={review.id}
                          className="rounded-xl border border-white/[0.07] bg-[#0c0c10] p-3.5 text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-zinc-200">
                              {review.decision}
                            </span>
                            <span className="text-[11px] text-zinc-500 tabular-nums">
                              {new Date(
                                review.created_at * 1000,
                              ).toLocaleString()}
                            </span>
                          </div>
                          <p className="text-zinc-400 leading-relaxed">
                            {review.summary}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </section>
          ) : (
            <section className="star-panel rounded-2xl p-10 text-center space-y-2">
              <IconShieldAlert className="mx-auto h-6 w-6 text-zinc-500" />
              <div className="text-sm font-medium text-zinc-300">
                Select a tunnel from the queue
              </div>
              <p className="text-xs text-zinc-500">
                Review reports, inspect screenshots, and apply moderation
                actions.
              </p>
            </section>
          )}
        </div>
      </div>
    </Layout>
  );
}
