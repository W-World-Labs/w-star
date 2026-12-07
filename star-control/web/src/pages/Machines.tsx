import { useCallback, useEffect, useRef, useState } from "react";
import Layout from "../components/Layout";
import {
  AlertBanner,
  PageHeader,
  StatusPill,
  formatRelativeTime,
} from "../components/Ui";
import {
  IconCheck,
  IconClock,
  IconCopy,
  IconCpu,
  IconPlug,
  IconPlus,
  IconX,
} from "../components/Icons";
import {
  api,
  type ConnectMachineResponse,
  type CreateMachineResponse,
  type Machine,
} from "../api";

function rttTone(ms: number): string {
  if (ms < 35) return "text-emerald-300";
  if (ms < 100) return "text-amber-300";
  return "text-rose-300";
}

export default function Machines() {
  const [machines, setMachines] = useState<Machine[]>([]);
  const [newName, setNewName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState<{
    kind: "rename" | "unbind";
    machine: Machine;
  } | null>(null);
  const [renameName, setRenameName] = useState("");
  const [created, setCreated] = useState<CreateMachineResponse | null>(null);
  const [session, setSession] = useState<
    (ConnectMachineResponse & { expiresAt: number; totalSecs: number }) | null
  >(null);
  const [now, setNow] = useState(Date.now);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const loadVersion = useRef(0);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const nameTooLong = [...newName.trim()].length > 64;
  const secondsLeft = session
    ? Math.max(0, Math.ceil((session.expiresAt - now) / 1000))
    : 0;

  const origin =
    typeof window !== "undefined" ? window.location.origin : "https://http.vg";

  const load = useCallback(async () => {
    const version = ++loadVersion.current;
    try {
      const data = await api.machines();
      if (version !== loadVersion.current) return;
      if (data) setMachines(data.machines);
      else window.location.assign("/login");
    } catch (e) {
      if (version === loadVersion.current) {
        setError(e instanceof Error ? e.message : String(e));
      }
    }
  }, []);

  useEffect(() => {
    document.title = "Machines — Star Control Plane";
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      await load();
      if (active) timer = setTimeout(() => void poll(), 10_000);
    };
    void poll();
    return () => {
      active = false;
      ++loadVersion.current;
      clearTimeout(timer);
      if (copyTimer.current) clearTimeout(copyTimer.current);
    };
  }, [load]);

  useEffect(() => {
    if (!session) return;
    setNow(Date.now());
    const timer = setInterval(() => {
      const current = Date.now();
      setNow(current);
      if (current >= session.expiresAt) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
  }, [session]);

  const copy = async (key: string, text: string) => {
    if (key === "join" && (!session || Date.now() >= session.expiresAt)) {
      setNow(Date.now());
      return;
    }
    try {
      if (!navigator.clipboard) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      if (copyTimer.current) clearTimeout(copyTimer.current);
      copyTimer.current = setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      setError(
        "Could not copy automatically. Select the command and copy it manually.",
      );
    }
  };

  const handleCreate = async (event?: React.FormEvent) => {
    event?.preventDefault();
    const trimmed = newName.trim();
    if (busy || !trimmed || nameTooLong) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.createMachine(trimmed);
      setCreated(res);
      setNewName("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleConnect = async (m: Machine) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const started = Date.now();
      const res = await api.connectMachine(m.id);
      setNow(Date.now());
      setCopiedKey(null);
      setSession({
        ...res,
        expiresAt: started + res.expires_in_secs * 1000,
        totalSecs: Math.max(1, res.expires_in_secs),
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRename = async (m: Machine) => {
    if (busy) return;
    const next = renameName.trim();
    if (!next) return;
    if ([...next].length > 64) {
      setError("Machine names can contain at most 64 characters.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.renameMachine(m.id, next);
      setCreated((current) =>
        current?.machine.id === m.id
          ? { ...current, machine: { ...current.machine, name: next } }
          : current,
      );
      setSession((current) =>
        current?.machine.id === m.id
          ? { ...current, machine: { ...current.machine, name: next } }
          : current,
      );
      setAction(null);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (m: Machine) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteMachine(m.id);
      setSession((current) => (current?.machine.id === m.id ? null : current));
      setCreated((current) => (current?.machine.id === m.id ? null : current));
      setCopiedKey(null);
      setAction(null);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const hostCmd = created
    ? `star-remote host --control ${origin} --machine-token ${created.machine_token}`
    : "";
  const joinCmd =
    session && secondsLeft > 0
      ? `star p2p join ${session.session_id} --session-token ${session.session_token} --control ${origin}`
      : "";

  const onlineCount = machines.filter((m) => m.status === "online").length;
  const pctLeft = session
    ? Math.min(100, Math.max(0, (secondsLeft / session.totalSecs) * 100))
    : 0;

  return (
    <Layout>
      <div className="space-y-6">
        <PageHeader
          title="Remote Machines"
          description="Bind your own hosts under your W-ID account and bridge directly to a local UDP service."
          badge={
            <StatusPill tone={onlineCount > 0 ? "success" : "neutral"} dot>
              {onlineCount} / {machines.length} online
            </StatusPill>
          }
          actions={
            <form
              onSubmit={(e) => void handleCreate(e)}
              className="flex flex-wrap items-start gap-2"
            >
              <div className="w-60 sm:w-64">
                <input
                  type="text"
                  aria-label="New machine name"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="e.g. Home RTX4090 / Studio Mac"
                  className="star-input py-2 text-xs"
                  disabled={busy}
                />
                {nameTooLong ? (
                  <p className="mt-1 text-xs text-rose-300" role="alert">
                    Use at most 64 characters.
                  </p>
                ) : null}
              </div>
              <button
                type="submit"
                disabled={busy || !newName.trim() || nameTooLong}
                className="star-btn star-btn-primary px-4 py-2 text-xs sm:text-sm"
              >
                <IconPlus className="h-4 w-4" />
                <span>Add machine</span>
              </button>
            </form>
          }
        />

        {error ? (
          <AlertBanner kind="error" onDismiss={() => setError(null)}>
            {error}
          </AlertBanner>
        ) : null}

        {/* Rename / Unbind Action Drawer */}
        {action ? (
          <form
            aria-label={
              action.kind === "rename" ? "Rename machine" : "Confirm unbind"
            }
            className={`rounded-2xl border p-5 space-y-4 ${
              action.kind === "unbind"
                ? "border-rose-400/25 bg-rose-500/[0.06]"
                : "star-panel-highlight"
            }`}
            onSubmit={(event) => {
              event.preventDefault();
              if (action.kind === "rename") void handleRename(action.machine);
              else void handleDelete(action.machine);
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">
                {action.kind === "rename" ? "Rename" : "Unbind"} &ldquo;
                {action.machine.name}&rdquo;
              </h2>
              <button
                type="button"
                onClick={() => setAction(null)}
                className="star-btn star-btn-ghost p-1"
                aria-label="Cancel action"
              >
                <IconX className="h-4 w-4" />
              </button>
            </div>

            {action.kind === "rename" ? (
              <label className="block space-y-1.5 max-w-md">
                <span className="block text-xs font-medium text-zinc-400">
                  Updated machine name
                </span>
                <input
                  autoFocus
                  type="text"
                  value={renameName}
                  onChange={(e) => setRenameName(e.target.value)}
                  disabled={busy}
                  className="star-input text-sm"
                />
                {[...renameName.trim()].length > 64 ? (
                  <p className="text-xs text-rose-300" role="alert">
                    Use at most 64 characters.
                  </p>
                ) : null}
              </label>
            ) : (
              <p className="text-sm text-zinc-300 leading-relaxed">
                This revokes the host token immediately. The host stops its
                active bridges on its next heartbeat.
              </p>
            )}

            <div className="flex items-center gap-2">
              <button
                type="submit"
                disabled={
                  busy ||
                  (action.kind === "rename" &&
                    (!renameName.trim() || [...renameName.trim()].length > 64))
                }
                className={`star-btn px-4 py-2 text-xs sm:text-sm ${
                  action.kind === "unbind"
                    ? "star-btn-danger"
                    : "star-btn-primary"
                }`}
              >
                {action.kind === "rename" ? "Save name" : "Confirm unbind"}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setAction(null)}
                className="star-btn star-btn-secondary px-3.5 py-2 text-xs sm:text-sm"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : null}

        {/* Newly Created Host Token Card */}
        {created ? (
          <div className="rounded-2xl border border-emerald-400/30 bg-emerald-400/[0.06] p-5 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <StatusPill tone="success" dot>
                  Bound
                </StatusPill>
                <span className="text-sm font-semibold text-emerald-100">
                  Machine &ldquo;{created.machine.name}&rdquo; — save this host
                  token once
                </span>
              </div>
              <button
                type="button"
                onClick={() => setCreated(null)}
                className="star-btn star-btn-ghost px-2.5 py-1 text-xs"
              >
                Dismiss
              </button>
            </div>

            <p className="text-xs text-zinc-300">
              Run this on the target host (the token is hashed server-side and
              never shown again):
            </p>

            <div className="flex items-center gap-2.5 rounded-xl border border-emerald-400/20 bg-[#090c0b] px-3.5 py-2.5 font-mono text-xs text-emerald-200 overflow-x-auto">
              <code className="flex-1 whitespace-nowrap select-all">
                {hostCmd}
              </code>
              <button
                type="button"
                onClick={() => void copy("host", hostCmd)}
                className={`star-btn ${
                  copiedKey === "host"
                    ? "star-btn-success"
                    : "star-btn-secondary"
                } px-3 py-1 text-xs shrink-0`}
              >
                {copiedKey === "host" ? (
                  <IconCheck className="h-3.5 w-3.5" />
                ) : (
                  <IconCopy className="h-3.5 w-3.5" />
                )}
                <span>{copiedKey === "host" ? "Copied" : "Copy"}</span>
              </button>
            </div>
          </div>
        ) : null}

        {/* Active P2P Session Invitation Card */}
        {session ? (
          <div className="rounded-2xl border border-sky-400/25 bg-sky-400/[0.06] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2.5">
                <StatusPill
                  tone={secondsLeft > 0 ? "info" : "warning"}
                  dot
                  pulse={secondsLeft > 0}
                >
                  {secondsLeft > 0 ? (
                    <span className="inline-flex items-center gap-1 tabular-nums">
                      <IconClock className="h-3 w-3" />
                      {secondsLeft}s left
                    </span>
                  ) : (
                    "Expired"
                  )}
                </StatusPill>
                <span className="text-sm font-semibold text-sky-100">
                  {secondsLeft > 0
                    ? `Connection invitation for "${session.machine.name}"`
                    : `Connection invitation for "${session.machine.name}" expired`}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setSession(null)}
                className="star-btn star-btn-ghost px-2.5 py-1 text-xs"
              >
                Close
              </button>
            </div>

            {secondsLeft > 0 ? (
              <div className="h-1 w-full overflow-hidden rounded-full bg-white/[0.07]">
                <div
                  className="h-full rounded-full bg-sky-400 transition-all duration-1000 ease-linear"
                  style={{ width: `${pctLeft}%` }}
                />
              </div>
            ) : null}

            <p className="text-xs text-zinc-300">
              {secondsLeft > 0
                ? "Invitation queued for the host. Run this on your viewer device before it expires:"
                : "Create a new invitation to connect. An already established bridge is unaffected by invitation expiry."}
            </p>

            {secondsLeft > 0 ? (
              <div className="flex items-center gap-2.5 rounded-xl border border-sky-400/20 bg-[#090b10] px-3.5 py-2.5 font-mono text-xs text-sky-200 overflow-x-auto">
                <code className="flex-1 whitespace-nowrap select-all">
                  {joinCmd}
                </code>
                <button
                  type="button"
                  onClick={() => void copy("join", joinCmd)}
                  className={`star-btn ${
                    copiedKey === "join"
                      ? "star-btn-success"
                      : "star-btn-secondary"
                  } px-3 py-1 text-xs shrink-0`}
                >
                  {copiedKey === "join" ? (
                    <IconCheck className="h-3.5 w-3.5" />
                  ) : (
                    <IconCopy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedKey === "join" ? "Copied" : "Copy"}</span>
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleConnect(session.machine)}
                className="star-btn star-btn-primary px-4 py-2 text-xs sm:text-sm"
              >
                Create new invitation
              </button>
            )}

            {secondsLeft > 0 && session.relay ? (
              <div className="font-mono text-[11px] text-zinc-400">
                Available relay (manual setup): {session.relay.agent_id} (
                {session.relay.region}) —{" "}
                {session.relay.quic_url ||
                  session.relay.kcp_url ||
                  session.relay.ws_url}
              </div>
            ) : null}
          </div>
        ) : null}

        {/* Machines Table */}
        <div className="star-panel rounded-2xl overflow-hidden">
          {machines.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-zinc-400">
                <IconCpu className="h-5 w-5" />
              </div>
              <div className="text-sm font-medium text-zinc-200">
                No machines bound yet
              </div>
              <p className="text-xs text-zinc-500 max-w-sm mx-auto">
                Add a machine above to mint a host token, then run{" "}
                <code className="text-zinc-300">star-remote host</code> on that
                device.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm" aria-label="My machines">
                <thead className="border-b border-white/[0.07] bg-white/[0.02] text-[11px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-5 py-3 font-medium">Machine</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Platform / Encoder</th>
                    <th className="px-4 py-3 font-medium">P99 RTT</th>
                    <th className="px-4 py-3 font-medium">Last seen</th>
                    <th className="px-5 py-3 font-medium text-right">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {machines.map((m) => (
                    <tr
                      key={m.id}
                      className="hover:bg-white/[0.02] transition-colors"
                    >
                      <td className="px-5 py-3.5">
                        <div className="font-medium text-zinc-100">
                          {m.name}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-zinc-500">
                          {m.id}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <StatusPill
                          tone={m.status === "online" ? "success" : "neutral"}
                          dot
                          pulse={m.status === "online"}
                        >
                          {m.status}
                        </StatusPill>
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="text-xs text-zinc-200">
                          {[m.os, m.arch].filter(Boolean).join(" / ") || "—"}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-zinc-500">
                          {m.hw_encoder || "—"}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs whitespace-nowrap tabular-nums">
                        {m.last_rtt_p99_ms != null ? (
                          <span className={rttTone(m.last_rtt_p99_ms)}>
                            {m.last_rtt_p99_ms.toFixed(1)} ms
                          </span>
                        ) : (
                          <span className="text-zinc-600">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3.5 text-xs text-zinc-400 whitespace-nowrap tabular-nums">
                        {formatRelativeTime(m.last_seen)}
                      </td>
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        <div className="flex items-center justify-end gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleConnect(m)}
                            className="star-btn star-btn-primary px-3 py-1.5 text-xs"
                          >
                            <IconPlug className="h-3.5 w-3.5" />
                            <span>Connect</span>
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              setRenameName(m.name);
                              setAction({ kind: "rename", machine: m });
                            }}
                            className="star-btn star-btn-secondary px-3 py-1.5 text-xs"
                          >
                            Rename
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              setAction({ kind: "unbind", machine: m })
                            }
                            className="star-btn star-btn-danger px-3 py-1.5 text-xs"
                          >
                            Unbind
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}
