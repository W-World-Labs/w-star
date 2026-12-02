import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, Chip } from "@heroui/react";
import Layout from "../components/Layout";
import { api, type Me, type ModerationOverview, type ModerationTunnel } from "../api";

type Action = "approve" | "restore" | "suspend" | "reject" | "manual-review";

function statusColor(status: string): "success" | "warning" | "danger" | "default" {
  if (status === "suspended" || status === "rejected") return "danger";
  if (status === "manual_review" || status === "unreviewed") return "warning";
  if (status === "approved") return "success";
  return "default";
}

export default function Moderation() {
  const [me, setMe] = useState<Me | null>(null);
  const [data, setData] = useState<ModerationOverview | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const refresh = useCallback(async () => {
    const [identity, overview] = await Promise.all([api.me(), api.moderation()]);
    setMe(identity);
    setData(overview);
    if (overview?.tunnels.length) setSelected((id) => id ?? overview.tunnels[0].id);
  }, []);

  useEffect(() => {
    document.title = "Moderation — Star Control Plane";
    refresh().catch((error) => setMessage(error instanceof Error ? error.message : "Could not load moderation."));
  }, [refresh]);

  const tunnel = data?.tunnels.find((item) => item.id === selected) ?? null;
  const reports = useMemo(() => data?.reports.filter((item) => item.tunnel_id === selected) ?? [], [data, selected]);
  const reviews = useMemo(() => data?.reviews.filter((item) => item.tunnel_id === selected) ?? [], [data, selected]);

  const act = async (action: Action) => {
    if (!tunnel) return;
    if (!reason.trim()) {
      setMessage("Enter a review reason before applying an action.");
      return;
    }
    setBusy(true);
    setMessage("");
    try {
      await api.moderate(tunnel.id, action, reason.trim(), tunnel.latest_screenshot_id);
      setReason("");
      setMessage(`Action ${action} applied to ${tunnel.public_url}.`);
      await refresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Moderation action failed.");
    } finally {
      setBusy(false);
    }
  };

  const capture = async () => {
    if (!tunnel) return;
    setBusy(true);
    setMessage("");
    try {
      await api.captureModerationScreenshot(tunnel.id);
      setMessage("Fresh screenshot evidence captured.");
      await refresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Screenshot capture failed.");
    } finally {
      setBusy(false);
    }
  };

  if (me && !me.is_super_admin) {
    return <Layout><div className="rounded-2xl border border-red-500/30 bg-red-500/10 p-6 text-red-200">Super-admin permission is required.</div></Layout>;
  }

  return (
    <Layout>
      <div className="mb-6">
        <h1 className="text-2xl font-semibold">Tunnel moderation</h1>
        <p className="mt-1 text-sm text-gray-400">Reports, private screenshot evidence, and reversible enforcement.</p>
      </div>
      {message ? <div role="status" className="mb-5 rounded-xl border border-white/10 bg-white/5 px-4 py-3 text-sm">{message}</div> : null}
      <div className="grid gap-6 lg:grid-cols-[320px_1fr]">
        <section className="space-y-2">
          {(data?.tunnels ?? []).map((item: ModerationTunnel) => (
            <button type="button" key={item.id} onClick={() => setSelected(item.id)}
              className={`w-full rounded-xl border p-4 text-left ${selected === item.id ? "border-accent bg-accent/10" : "border-white/10 bg-card"}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="truncate text-sm font-medium">{item.subdomain}</span>
                <Chip size="sm" variant="soft" color={statusColor(item.review_status)}>{item.review_status.split("_").join(" ")}</Chip>
              </div>
              <div className="mt-2 text-xs text-gray-400">{item.report_count} report(s) · {item.protocol}</div>
            </button>
          ))}
          {data && data.tunnels.length === 0 ? <p className="text-sm text-gray-400">No tunnels.</p> : null}
        </section>
        {tunnel ? (
          <section className="space-y-6 rounded-2xl border border-white/10 bg-card p-6">
            <div>
              <a href={tunnel.public_url} target="_blank" rel="noreferrer" className="text-lg font-medium text-accent">{tunnel.public_url}</a>
              <div className="mt-1 text-xs text-gray-400">Owner: {tunnel.owner_email ?? tunnel.owner_wid_sub ?? tunnel.owner_user_id} · node {tunnel.node_id}</div>
            </div>
            {tunnel.latest_screenshot_id ? (
              <div>
                <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-gray-400">Latest screenshot evidence</div>
                <a href={`/v1/admin/moderation/screenshots/${tunnel.latest_screenshot_id}`} target="_blank" rel="noreferrer">
                  <img src={`/v1/admin/moderation/screenshots/${tunnel.latest_screenshot_id}`} alt={`Evidence for ${tunnel.public_url}`} className="max-h-80 w-full rounded-xl border border-white/10 bg-black object-contain" />
                </a>
              </div>
            ) : <p className="text-sm text-gray-400">No screenshot evidence yet.</p>}
            <Button variant="secondary" isDisabled={busy} onPress={capture}>Capture current site</Button>
            <div>
              <label className="mb-2 block text-sm text-gray-300">Review reason</label>
              <textarea rows={3} maxLength={800} value={reason} onChange={(e) => setReason(e.target.value)}
                className="w-full rounded-xl border border-white/10 bg-[#0d0d1a] px-4 py-3 text-sm" placeholder="Evidence and rationale for this decision" />
              <div className="mt-3 flex flex-wrap gap-2">
                <Button variant="primary" className="bg-green-500 text-black" isDisabled={busy} onPress={() => act(tunnel.review_status === "suspended" || tunnel.review_status === "rejected" ? "restore" : "approve")}>{tunnel.review_status === "suspended" || tunnel.review_status === "rejected" ? "Restore" : "Approve"}</Button>
                <Button variant="secondary" isDisabled={busy} onPress={() => act("manual-review")}>Keep in review</Button>
                <Button variant="danger" isDisabled={busy} onPress={() => act("suspend")}>Suspend</Button>
                <Button variant="danger" isDisabled={busy} onPress={() => act("reject")}>Reject</Button>
              </div>
            </div>
            <div>
              <h2 className="text-sm font-semibold">Reports</h2>
              <div className="mt-2 space-y-2">{reports.map((report) => <div key={report.id} className="rounded-xl bg-black/20 p-3 text-sm"><div className="font-medium">#{report.id} · {report.reason.split("_").join(" ")} · {report.status}</div><p className="mt-1 whitespace-pre-wrap text-gray-300">{report.details}</p>{report.screenshot_id ? <a className="mt-2 inline-block text-xs text-accent" href={`/v1/admin/moderation/screenshots/${report.screenshot_id}`} target="_blank" rel="noreferrer">Open reporter screenshot</a> : null}</div>)}</div>
            </div>
            <div>
              <h2 className="text-sm font-semibold">Decision history</h2>
              <div className="mt-2 space-y-2">{reviews.map((review) => <div key={review.id} className="rounded-xl bg-black/20 p-3 text-sm"><span className="font-medium">{review.decision}</span><span className="text-gray-400"> · {new Date(review.created_at * 1000).toLocaleString()}</span><p className="mt-1 text-gray-300">{review.summary}</p></div>)}</div>
            </div>
          </section>
        ) : <section className="rounded-2xl border border-white/10 bg-card p-6 text-sm text-gray-400">Select a tunnel.</section>}
      </div>
    </Layout>
  );
}
