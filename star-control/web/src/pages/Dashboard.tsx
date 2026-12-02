import { useEffect, useState } from "react";
import { Card } from "@heroui/react";
import Layout from "../components/Layout";
import {
  api,
  claimPendingFromSession,
  type Tunnel,
  type Health,
  type Agent,
} from "../api";

const DASH_TITLE = "Dashboard — Star Control Plane";

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <Card className="bg-card border border-white/5">
      <Card.Content className="p-5">
        <div className="text-3xl font-semibold text-accent">{value}</div>
        <div className="text-sm text-gray-400 mt-1">{label}</div>
      </Card.Content>
    </Card>
  );
}

export default function Dashboard() {
  const [health, setHealth] = useState<Health | null>(null);
  const [tunnels, setTunnels] = useState<Tunnel[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [claimMsg, setClaimMsg] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  useEffect(() => {
    document.title = DASH_TITLE;
    // App shell is private; discourage indexing of authenticated views.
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
      api.tunnels().then((r) => setTunnels(r?.tunnels ?? [])).catch(() => {});
      api.agents().then((r) => setAgents(r?.agents ?? [])).catch(() => {});
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  const onlineAgents = agents.filter((a) => a.status === "online").length;
  return (
    <Layout>
      {claimMsg && (
        <div
          className={`mb-4 rounded-xl border px-4 py-3 text-sm ${
            claimMsg.kind === "success"
              ? "border-green-500/30 bg-green-500/10 text-green-200"
              : "border-red-500/30 bg-red-500/10 text-red-200"
          }`}
          role="status"
        >
          {claimMsg.text}
          <button
            type="button"
            className="ml-3 text-xs underline opacity-70 hover:opacity-100"
            onClick={() => setClaimMsg(null)}
          >
            dismiss
          </button>
        </div>
      )}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Stat label="My tunnels" value={tunnels.length} />
        <Stat label="Agents" value={agents.length ? onlineAgents : (health?.agents ?? "—")} />
        <Stat label="Mode" value={health?.mode ?? "—"} />
        <Stat label="Version" value={health?.version ?? "—"} />
      </div>
    </Layout>
  );
}
