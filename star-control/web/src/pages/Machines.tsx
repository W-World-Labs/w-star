import { useCallback, useEffect, useRef, useState } from "react";
import {
  Button,
  Chip,
  Input,
  Label,
  Table,
  TableBody,
  TableCell,
  TableColumn,
  TableHeader,
  TableRow,
  TextField,
} from "@heroui/react";
import Layout from "../components/Layout";
import {
  api,
  type ConnectMachineResponse,
  type CreateMachineResponse,
  type Machine,
} from "../api";

function ago(unixSecs: number | null): string {
  if (!unixSecs) return "never";
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSecs);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export default function Machines() {
  const [machines, setMachines] = useState<Machine[]>([]);
  const [newName, setNewName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState<{ kind: "rename" | "unbind"; machine: Machine } | null>(null);
  const [renameName, setRenameName] = useState("");
  const [created, setCreated] = useState<CreateMachineResponse | null>(null);
  const [session, setSession] = useState<(ConnectMachineResponse & { expiresAt: number }) | null>(null);
  const [now, setNow] = useState(Date.now);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const loadVersion = useRef(0);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const nameTooLong = [...newName.trim()].length > 64;
  const secondsLeft = session ? Math.max(0, Math.ceil((session.expiresAt - now) / 1000)) : 0;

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
      setError("Could not copy automatically. Select the command and copy it manually.");
    }
  };

  const handleCreate = async () => {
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
      setSession({ ...res, expiresAt: started + res.expires_in_secs * 1000 });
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
      setCreated((current) => current?.machine.id === m.id
        ? { ...current, machine: { ...current.machine, name: next } } : current);
      setSession((current) => current?.machine.id === m.id
        ? { ...current, machine: { ...current.machine, name: next } } : current);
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
      setSession((current) => current?.machine.id === m.id ? null : current);
      setCreated((current) => current?.machine.id === m.id ? null : current);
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
  const joinCmd = session && secondsLeft > 0
    ? `star p2p join ${session.session_id} --session-token ${session.session_token} --control ${origin}`
    : "";

  return (
    <Layout>
      <div className="flex flex-col gap-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold">My Machines</h1>
            <p className="text-sm text-gray-400 mt-1">
              Bind your own hosts under your W-ID account and connect to a local UDP service.
            </p>
          </div>
          <div className="flex items-end gap-2">
            <TextField className="w-64" value={newName} onChange={setNewName}>
              <Label className="text-xs text-gray-400">New machine name</Label>
              <Input placeholder="e.g. Home RTX4090 / Studio Mac" />
              {nameTooLong && <p className="text-xs text-red-300" role="alert">Use at most 64 characters.</p>}
            </TextField>
            <Button
              isDisabled={busy || !newName.trim() || nameTooLong}
              onPress={() => void handleCreate()}
            >
              Add machine
            </Button>
          </div>
        </div>

        {error && (
          <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}

        {action && (
          <form
            aria-label={action.kind === "rename" ? "Rename machine" : "Confirm unbind"}
            className="rounded-xl border border-white/10 bg-card p-5 flex flex-col gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              if (action.kind === "rename") void handleRename(action.machine);
              else void handleDelete(action.machine);
            }}
          >
            <p className="text-sm font-medium">
              {action.kind === "rename" ? "Rename" : "Unbind"} "{action.machine.name}"
            </p>
            {action.kind === "rename" ? (
              <TextField value={renameName} onChange={setRenameName} isDisabled={busy}>
                <Label>Updated machine name</Label>
                <Input autoFocus />
                {[...renameName.trim()].length > 64 && (
                  <p className="text-xs text-red-300" role="alert">Use at most 64 characters.</p>
                )}
              </TextField>
            ) : (
              <p className="text-sm text-gray-400">
                This revokes the host token. The host stops its connections at its next heartbeat.
              </p>
            )}
            <div className="flex gap-2">
              <Button
                type="submit"
                variant={action.kind === "unbind" ? "danger-soft" : "primary"}
                isDisabled={busy || (action.kind === "rename" && (!renameName.trim() || [...renameName.trim()].length > 64))}
              >
                {action.kind === "rename" ? "Save name" : "Confirm unbind"}
              </Button>
              <Button variant="secondary" isDisabled={busy} onPress={() => setAction(null)}>Cancel</Button>
            </div>
          </form>
        )}

        {created && (
          <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-5 flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="text-sm font-medium text-emerald-200">
                Machine "{created.machine.name}" bound — save this host token once
              </div>
              <Button size="sm" variant="tertiary" onPress={() => setCreated(null)}>
                Dismiss
              </Button>
            </div>
            <p className="text-xs text-gray-300">
              Run this on the target host (token is hashed on the server and never shown again):
            </p>
            <div className="flex items-center gap-2 rounded-xl bg-black/40 px-3 py-2 font-mono text-xs text-emerald-200 overflow-x-auto">
              <code className="flex-1 whitespace-nowrap">{hostCmd}</code>
              <Button size="sm" variant="secondary" onPress={() => void copy("host", hostCmd)}>
                {copiedKey === "host" ? "Copied" : "Copy"}
              </Button>
            </div>
          </div>
        )}

        {session && (
          <div className="rounded-2xl border border-indigo-500/30 bg-indigo-500/10 p-5 flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="text-sm font-medium text-indigo-200">
                {secondsLeft > 0
                  ? `Connection invitation for "${session.machine.name}" (expires in ${secondsLeft}s)`
                  : `Connection invitation for "${session.machine.name}" expired`}
              </div>
              <Button size="sm" variant="tertiary" onPress={() => setSession(null)}>
                Close
              </Button>
            </div>
            <div className="text-xs text-gray-300">
              {secondsLeft > 0
                ? "Invitation queued for the host. Run this on your viewer device before it expires:"
                : "Create a new invitation to connect. An established connection is not affected by invitation expiry."}
            </div>
            {secondsLeft > 0 ? (
              <div className="flex items-center gap-2 rounded-xl bg-black/40 px-3 py-2 font-mono text-xs text-indigo-200 overflow-x-auto">
                <code className="flex-1 whitespace-nowrap">{joinCmd}</code>
                <Button size="sm" variant="secondary" onPress={() => void copy("join", joinCmd)}>
                  {copiedKey === "join" ? "Copied" : "Copy"}
                </Button>
              </div>
            ) : (
              <Button className="self-start" isDisabled={busy} onPress={() => void handleConnect(session.machine)}>
                Create new invitation
              </Button>
            )}
            {secondsLeft > 0 && session.relay && (
              <div className="text-xs text-gray-400">
                Available relay (manual setup): {session.relay.agent_id} ({session.relay.region}) —{" "}
                {session.relay.quic_url || session.relay.kcp_url || session.relay.ws_url}
              </div>
            )}
          </div>
        )}

        <div className="rounded-2xl border border-white/10 bg-card overflow-hidden">
          {machines.length === 0 ? (
            <div className="p-8 text-center text-sm text-gray-400">
              No machines bound yet. Add one above to get started.
            </div>
          ) : (
            <Table>
              <Table.ScrollContainer>
                <Table.Content aria-label="My machines">
                  <TableHeader>
                    <TableColumn isRowHeader>NAME</TableColumn>
                    <TableColumn>STATUS</TableColumn>
                    <TableColumn>OS / ENCODER</TableColumn>
                    <TableColumn>P99 RTT</TableColumn>
                    <TableColumn>LAST SEEN</TableColumn>
                    <TableColumn>ACTIONS</TableColumn>
                  </TableHeader>
                  <TableBody>
                    {machines.map((m) => (
                      <TableRow key={m.id} id={m.id}>
                        <TableCell>
                          <div className="font-medium text-gray-100">{m.name}</div>
                          <div className="text-xs text-gray-500 font-mono">{m.id}</div>
                        </TableCell>
                        <TableCell>
                          <Chip
                            size="sm"
                            color={m.status === "online" ? "success" : "default"}
                            variant="soft"
                          >
                            {m.status}
                          </Chip>
                        </TableCell>
                        <TableCell>
                          <div className="text-xs text-gray-300">
                            {[m.os, m.arch].filter(Boolean).join("/") || "-"}
                          </div>
                          <div className="text-xs text-gray-500 font-mono">
                            {m.hw_encoder || "-"}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs font-mono text-gray-300">
                          {m.last_rtt_p99_ms != null ? `${m.last_rtt_p99_ms.toFixed(1)}ms` : "-"}
                        </TableCell>
                        <TableCell className="text-xs text-gray-400">
                          {ago(m.last_seen)}
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Button
                              size="sm"
                              isDisabled={busy}
                              onPress={() => void handleConnect(m)}
                            >
                              Connect
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              isDisabled={busy}
                              onPress={() => {
                                setRenameName(m.name);
                                setAction({ kind: "rename", machine: m });
                              }}
                            >
                              Rename
                            </Button>
                            <Button
                              size="sm"
                              variant="danger-soft"
                              isDisabled={busy}
                              onPress={() => setAction({ kind: "unbind", machine: m })}
                            >
                              Unbind
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table.Content>
              </Table.ScrollContainer>
            </Table>
          )}
        </div>
      </div>
    </Layout>
  );
}
