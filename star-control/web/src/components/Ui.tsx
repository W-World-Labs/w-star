import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { IconAlertTriangle, IconCheck, IconCopy, IconX, StarMark } from "./Icons";

export function StarLogo({
  to = "/",
  showDomain = true,
}: {
  to?: string;
  showDomain?: boolean;
}) {
  return (
    <Link
      to={to}
      className="group inline-flex items-center gap-2.5 text-zinc-100 hover:text-white transition-colors"
    >
      <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-amber-300/25 bg-amber-400/10 text-[#f5c542] shadow-[0_0_20px_-6px_rgba(245,197,66,0.55)] group-hover:border-amber-300/45 transition-colors">
        <StarMark className="h-4 w-4" />
      </span>
      <span className="flex items-baseline gap-2">
        <span className="text-[15px] font-semibold tracking-tight text-zinc-50">
          Star
        </span>
        {showDomain ? (
          <span className="hidden sm:inline-block rounded border border-white/10 bg-white/[0.03] px-1.5 py-0.5 font-mono text-[10px] font-medium text-zinc-400">
            http.vg
          </span>
        ) : null}
      </span>
    </Link>
  );
}

export type Tone = "neutral" | "success" | "warning" | "danger" | "accent" | "info";

const TONE_STYLES: Record<Tone, string> = {
  neutral: "border-white/10 bg-white/[0.04] text-zinc-300",
  success: "border-emerald-400/25 bg-emerald-400/10 text-emerald-300",
  warning: "border-amber-400/25 bg-amber-400/10 text-amber-300",
  danger: "border-rose-400/25 bg-rose-400/10 text-rose-300",
  accent: "border-[#f5c542]/30 bg-[#f5c542]/12 text-[#fcd34d]",
  info: "border-sky-400/25 bg-sky-400/10 text-sky-300",
};

const DOT_STYLES: Record<Tone, string> = {
  neutral: "bg-zinc-400",
  success: "bg-emerald-400",
  warning: "bg-amber-400",
  danger: "bg-rose-400",
  accent: "bg-[#f5c542]",
  info: "bg-sky-400",
};

export function StatusPill({
  children,
  tone = "neutral",
  dot = false,
  pulse = false,
  mono = false,
  className = "",
}: {
  children: React.ReactNode;
  tone?: Tone;
  dot?: boolean;
  pulse?: boolean;
  mono?: boolean;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium leading-4 ${
        TONE_STYLES[tone]
      } ${mono ? "font-mono" : ""} ${className}`}
    >
      {dot ? (
        <span className="relative flex h-1.5 w-1.5">
          {pulse ? (
            <span
              className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-75 ${DOT_STYLES[tone]}`}
            />
          ) : null}
          <span
            className={`relative inline-flex h-1.5 w-1.5 rounded-full ${DOT_STYLES[tone]}`}
          />
        </span>
      ) : null}
      {children}
    </span>
  );
}

export function reviewTone(status: string): Tone {
  if (status === "suspended" || status === "rejected") return "danger";
  if (status === "manual_review" || status === "unreviewed") return "warning";
  if (status === "approved") return "success";
  return "neutral";
}

export function formatRelativeTime(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "never";
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSecs);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function CopyButton({
  value,
  label = "Copy",
  copiedLabel = "Copied",
  size = "sm",
  disabled = false,
  onError,
  className = "",
}: {
  value: string;
  label?: string;
  copiedLabel?: string;
  size?: "xs" | "sm";
  disabled?: boolean;
  onError?: () => void;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    if (!value || disabled) return;
    try {
      if (!navigator.clipboard) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(value);
      setCopied(true);
      if (timerRef.current) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => setCopied(false), 1800);
    } catch {
      onError?.();
    }
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      disabled={disabled || !value}
      className={`star-btn ${
        copied ? "star-btn-success" : "star-btn-secondary"
      } ${
        size === "xs" ? "px-2.5 py-1 text-xs" : "px-3 py-1.5 text-xs"
      } shrink-0 ${className}`}
      aria-label={copied ? copiedLabel : label}
    >
      {copied ? (
        <IconCheck className="h-3.5 w-3.5" />
      ) : (
        <IconCopy className="h-3.5 w-3.5" />
      )}
      <span>{copied ? copiedLabel : label}</span>
    </button>
  );
}

export function AlertBanner({
  kind,
  children,
  onDismiss,
  className = "",
}: {
  kind: "success" | "error" | "info" | "warning";
  children: React.ReactNode;
  onDismiss?: () => void;
  className?: string;
}) {
  const styles = {
    success: "border-emerald-400/25 bg-emerald-400/[0.08] text-emerald-200",
    error: "border-rose-400/30 bg-rose-500/[0.09] text-rose-200",
    warning: "border-amber-400/30 bg-amber-400/[0.09] text-amber-200",
    info: "border-white/12 bg-white/[0.04] text-zinc-200",
  }[kind];

  return (
    <div
      role={kind === "error" ? "alert" : "status"}
      className={`flex items-start justify-between gap-3 rounded-xl border px-4 py-3 text-sm ${styles} ${className}`}
    >
      <div className="flex items-start gap-2.5 min-w-0">
        {kind === "error" || kind === "warning" ? (
          <IconAlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
        ) : kind === "success" ? (
          <IconCheck className="h-4 w-4 shrink-0 mt-0.5" />
        ) : null}
        <div className="min-w-0 leading-relaxed">{children}</div>
      </div>
      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          className="rounded-md p-1 opacity-65 hover:opacity-100 hover:bg-white/10 transition-colors shrink-0"
          aria-label="Dismiss message"
        >
          <IconX className="h-3.5 w-3.5" />
        </button>
      ) : null}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  badge,
  actions,
}: {
  title: string;
  description?: string;
  badge?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between pb-6 border-b border-white/[0.07]">
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-50">
            {title}
          </h1>
          {badge}
        </div>
        {description ? (
          <p className="text-sm text-zinc-400 max-w-2xl leading-relaxed">
            {description}
          </p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {actions}
        </div>
      ) : null}
    </div>
  );
}

export function CodeSnippet({
  command,
  prompt = "$",
  onCopyError,
  className = "",
}: {
  command: string;
  prompt?: string;
  onCopyError?: () => void;
  className?: string;
}) {
  return (
    <div
      className={`flex items-start gap-2.5 rounded-xl border border-white/[0.09] bg-[#0a0a0e] px-3.5 py-2.5 ${className}`}
    >
      <div className="flex-1 min-w-0 overflow-x-auto py-0.5 font-mono text-xs leading-relaxed">
        {prompt ? (
          <span className="mr-2 select-none text-[#f5c542]/80">{prompt}</span>
        ) : null}
        <code className="text-zinc-200 whitespace-pre-wrap break-all select-all">
          {command}
        </code>
      </div>
      <CopyButton value={command} size="xs" onError={onCopyError} />
    </div>
  );
}
