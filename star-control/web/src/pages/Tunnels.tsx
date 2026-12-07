import { useCallback, useEffect, useState } from "react";
import {
  Button,
  Chip,
  Input,
  Label,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableColumn,
  TableHeader,
  TableRow,
  TextField,
  Tooltip,
} from "@heroui/react";
import Layout from "../components/Layout";
import {
  api,
  buildStartCommand,
  claimPendingFromSession,
  type Tunnel,
} from "../api";

function ago(unixSecs: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSecs);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

interface QuickConnectPanelProps {
  tunnel: Tunnel;
  onClose: () => void;
}

function QuickConnectPanel({ tunnel, onClose }: QuickConnectPanelProps) {
  const [port, setPort] = useState("3000");
  const [persistent, setPersistent] = useState(false);
  const [copied, setCopied] = useState(false);

  const token = tunnel.auth_token ?? "";
  const hasToken = token.length > 0;
  const cmd = hasToken ? buildStartCommand(token, port || "3000", persistent) : "";

  const handleCopy = () => {
    if (!cmd) return;
    navigator.clipboard.writeText(cmd).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };

  return (
    <div className="mt-4 rounded-2xl border border-white/10 bg-[#13132a] p-5 flex flex-col gap-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
            Quick Connect
          </span>
          <span className="ml-2 text-sm text-gray-300">
            — {tunnel.subdomain} ({tunnel.public_url})
          </span>
        </div>
        <Button
          size="sm"
          variant="tertiary"
          onPress={onClose}
          aria-label="Close quick connect"
        >
          Close
        </Button>
      </div>

      {!hasToken && (
        <p className="text-xs text-yellow-400">
          Connect token not available for this tunnel.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-4">
        {/* Local port input */}
        <TextField
          className="w-32"
          value={port}
          onChange={(value) => setPort(value.replace(/\D/g, ""))}
          isDisabled={!hasToken}
        >
          <Label>Local port</Label>
          <Input
            aria-label="Local port"
            className="bg-[#1e1e3a] border border-white/10"
          />
        </TextField>

        {/* Persist toggle */}
        <div className="flex items-center gap-2">
          <Switch
            size="sm"
            isSelected={persistent}
            onChange={setPersistent}
            isDisabled={!hasToken}
            aria-label="Persistent systemd service"
          />
          <span className="text-sm text-gray-300">
            {persistent ? "持久化 service (systemd)" : "前台运行 (foreground)"}
          </span>
        </div>
      </div>

      {hasToken && (
        <div className="flex items-start gap-3">
          <pre className="flex-1 overflow-x-auto rounded-xl bg-[#0d0d1a] border border-white/10 px-4 py-3 text-xs text-green-300 whitespace-pre-wrap break-all font-mono leading-relaxed select-all">
            {cmd}
          </pre>
          <Tooltip>
            <Button
              size="sm"
              variant={copied ? "primary" : "secondary"}
              onPress={handleCopy}
              className="shrink-0 mt-0.5 min-w-[72px]"
              aria-label="Copy command to clipboard"
            >
              {copied ? "Copied!" : "Copy"}
            </Button>
            <Tooltip.Content placement="top">
              {copied ? "Copied!" : "Copy to clipboard"}
            </Tooltip.Content>
          </Tooltip>
        </div>
      )}

      <p className="text-xs text-gray-500">
        Paste this command on the machine running your local service. The tunnel token
        is your credential — keep it private.
        {persistent && " With --service, a systemd unit is installed and started automatically."}
      </p>
    </div>
  );
}

export default function Tunnels() {
  const [tunnels, setTunnels] = useState<Tunnel[]>([]);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [claimInput, setClaimInput] = useState("");
  const [claimBusy, setClaimBusy] = useState(false);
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
      await refreshTunnels();
    })();

    return () => {
      cancelled = true;
    };
  }, [refreshTunnels]);

  const handleClaim = async () => {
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

  const expandedTunnel = tunnels.find((t) => t.id === expandedId) ?? null;

  return (
    <Layout>
      {banner && (
        <div
          className={`mb-4 rounded-xl border px-4 py-3 text-sm ${
            banner.kind === "success"
              ? "border-green-500/30 bg-green-500/10 text-green-200"
              : banner.kind === "error"
                ? "border-red-500/30 bg-red-500/10 text-red-200"
                : "border-white/10 bg-white/5 text-gray-300"
          }`}
          role="status"
        >
          {banner.text}
          <button
            type="button"
            className="ml-3 text-xs underline opacity-70 hover:opacity-100"
            onClick={() => setBanner(null)}
          >
            dismiss
          </button>
        </div>
      )}

      {/* Explicit claim UI for pasting claim_token from a temp tunnel */}
      <div className="mb-6 rounded-2xl border border-white/10 bg-[#13132a] p-4 flex flex-col sm:flex-row gap-3 sm:items-end">
        <TextField className="flex-1" value={claimInput} onChange={setClaimInput}>
          <Label>Claim temporary tunnel</Label>
          <Input
            aria-label="Claim token"
            placeholder="Paste claim_token from /quick"
            className="bg-[#1e1e3a] border border-white/10"
          />
        </TextField>
        <Button
          variant="primary"
          className="bg-accent text-black font-medium shrink-0"
          isDisabled={claimBusy}
          onPress={handleClaim}
        >
          {claimBusy ? "Claiming…" : "Claim tunnel"}
        </Button>
      </div>

      <Table className="bg-card rounded-xl">
        <Table.ScrollContainer>
          <Table.Content aria-label="My tunnels">
            <TableHeader>
              <TableColumn isRowHeader>SUBDOMAIN</TableColumn>
              <TableColumn>PUBLIC URL</TableColumn>
              <TableColumn>PROTOCOL</TableColumn>
              <TableColumn>REVIEW</TableColumn>
              <TableColumn>NODE</TableColumn>
              <TableColumn>CREATED</TableColumn>
              <TableColumn>ACTIONS</TableColumn>
            </TableHeader>
            <TableBody renderEmptyState={() => "No tunnels yet."}>
              {tunnels.map((t) => (
                <TableRow key={t.id} id={t.id}>
                  <TableCell>
                    <span className="inline-flex items-center gap-2">
                      {t.subdomain}
                      {t.is_temporary ? (
                        <Chip size="sm" variant="soft" color="warning">
                          temp
                        </Chip>
                      ) : null}
                    </span>
                  </TableCell>
                  <TableCell>
                    <a
                      className="text-accent"
                      href={t.public_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {t.public_url}
                    </a>
                  </TableCell>
                  <TableCell>
                    <Chip size="sm" variant="soft" color="accent">
                      {t.protocol}
                    </Chip>
                  </TableCell>
                  <TableCell>
                    <Chip
                      size="sm"
                      variant="soft"
                      color={
                        t.review_status === "suspended" || t.review_status === "rejected"
                          ? "danger"
                          : t.review_status === "manual_review"
                            ? "warning"
                            : "success"
                      }
                    >
                      {t.review_status.split("_").join(" ")}
                    </Chip>
                  </TableCell>
                  <TableCell>{t.node_id}</TableCell>
                  <TableCell>{ago(t.created_at)}</TableCell>
                  <TableCell>
                    <Button
                      size="sm"
                      variant={expandedId === t.id ? "secondary" : "primary"}
                      onPress={() =>
                        setExpandedId((prev) => (prev === t.id ? null : t.id))
                      }
                      aria-label={
                        expandedId === t.id
                          ? "Close quick connect"
                          : "Open quick connect"
                      }
                    >
                      {expandedId === t.id ? "Close" : "Connect"}
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table.Content>
        </Table.ScrollContainer>
      </Table>

      {/* Quick Connect panel rendered below the table, for the selected tunnel */}
      {expandedTunnel !== null && (
        <QuickConnectPanel
          tunnel={expandedTunnel}
          onClose={() => setExpandedId(null)}
        />
      )}
    </Layout>
  );
}
