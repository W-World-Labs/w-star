import { useCallback, useEffect, useState } from "react";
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
  const [created, setCreated] = useState<CreateMachineResponse | null>(null);
  const [session, setSession] = useState<ConnectMachineResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const origin =
    typeof window !== "undefined" ? window.location.origin : "https://star.myfastools.com";

  const load = useCallback(async () => {
    try {
      const data = await api.machines();
      if (data) setMachines(data.machines);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 10_000);
    return () => clearInterval(timer);
  }, [load]);

  const copy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 2000);
    });
  };

  const handleCreate = async () => {
    const trimmed = newName.trim();
    if (!trimmed) return;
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
    setBusy(true);
    setError(null);
    try {
      const res = await api.connectMachine(m.id);
      setSession(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRename = async (m: Machine) => {
    const next = window.prompt("Rename machine", m.name);
    if (!next || !next.trim() || next.trim() === m.name) return;
    setError(null);
    try {
      await api.renameMachine(m.id, next.trim());
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleDelete = async (m: Machine) => {
    if (!window.confirm(`Unbind "${m.name}" and immediately revoke its host token?`)) return;
    setError(null);
    try {
      await api.deleteMachine(m.id);
      if (session?.machine.id === m.id) setSession(null);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const hostCmd = created
    ? `star-remote host --control ${origin} --machine-token ${created.machine_token}`
    : "";
  const joinCmd = session
    ? `star p2p join ${session.session_id} --session-token ${session.session_token} --control ${origin}`
    : "";

  return (
    <Layout>
      <div className="flex flex-col gap-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold">My Machines</h1>
            <p className="text-sm text-gray-400 mt-1">
              Bind your own hosts under your W-ID account for low-latency P2P / QUIC remote access.
            </p>
          </div>
          <div className="flex items-end gap-2">
            <TextField className="w-64" value={newName} onChange={setNewName}>
              <Label className="text-xs text-gray-400">New machine name</Label>
              <Input placeholder="e.g. Home RTX4090 / Studio Mac" />
            </TextField>
            <Button
              isDisabled={busy || !newName.trim()}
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
              <Button size="sm" variant="secondary" onPress={() => copy("host", hostCmd)}>
                {copiedKey === "host" ? "Copied" : "Copy"}
              </Button>
            </div>
          </div>
        )}

        {session && (
          <div className="rounded-2xl border border-indigo-500/30 bg-indigo-500/10 p-5 flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="text-sm font-medium text-indigo-200">
                Remote session ready for "{session.machine.name}" (expires in {session.expires_in_secs}s)
              </div>
              <Button size="sm" variant="tertiary" onPress={() => setSession(null)}>
                Close
              </Button>
            </div>
            <div className="text-xs text-gray-300">
              Wake signal queued for host. Run on your viewer device:
            </div>
            <div className="flex items-center gap-2 rounded-xl bg-black/40 px-3 py-2 font-mono text-xs text-indigo-200 overflow-x-auto">
              <code className="flex-1 whitespace-nowrap">{joinCmd}</code>
              <Button size="sm" variant="secondary" onPress={() => copy("join", joinCmd)}>
                {copiedKey === "join" ? "Copied" : "Copy"}
              </Button>
            </div>
            {session.relay && (
              <div className="text-xs text-gray-400">
                Fallback Relay: {session.relay.agent_id} ({session.relay.region}) —{" "}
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
            <Table aria-label="My machines">
              <TableHeader>
                <TableColumn>NAME</TableColumn>
                <TableColumn>STATUS</TableColumn>
                <TableColumn>OS / ENCODER</TableColumn>
                <TableColumn>P99 RTT</TableColumn>
                <TableColumn>LAST SEEN</TableColumn>
                <TableColumn>ACTIONS</TableColumn>
              </TableHeader>
              <TableBody>
                {machines.map((m) => (
                  <TableRow key={m.id}>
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
                          onPress={() => void handleRename(m)}
                        >
                          Rename
                        </Button>
                        <Button
                          size="sm"
                          variant="danger-soft"
                          onPress={() => void handleDelete(m)}
                        >
                          Unbind
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      </div>
    </Layout>
  );
}
