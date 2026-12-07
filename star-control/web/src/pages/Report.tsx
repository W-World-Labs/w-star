import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import PublicShell from "../components/PublicShell";
import { AlertBanner, StatusPill } from "../components/Ui";
import {
  IconFlag,
  IconShield,
  IconUpload,
  IconX,
} from "../components/Icons";

const REASONS = [
  ["phishing_or_fraud", "Phishing or fraud"],
  ["malware", "Malware"],
  ["privacy_abuse", "Privacy abuse"],
  ["harassment_or_hate", "Harassment or hate"],
  ["copyright_infringement", "Copyright infringement"],
  ["illegal_activity", "Illegal activity"],
  ["other_policy_violation", "Other policy violation"],
] as const;

async function imagePayload(file: File | null) {
  if (!file) return {};
  if (file.size > 2 * 1024 * 1024)
    throw new Error("Screenshot must be 2 MiB or smaller.");
  if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
    throw new Error("Screenshot must be PNG, JPEG, or WebP.");
  }
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("Could not read screenshot."));
    reader.readAsDataURL(file);
  });
  return {
    screenshot_base64: dataUrl.slice(dataUrl.indexOf(",") + 1),
    screenshot_content_type: file.type,
  };
}

export default function Report() {
  const [params] = useSearchParams();
  const [site, setSite] = useState(params.get("site") ?? "");
  const [reason, setReason] = useState("phishing_or_fraud");
  const [details, setDetails] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(
    null,
  );

  useEffect(() => {
    document.title = "Report abuse — Star Tunnel";
  }, []);

  useEffect(() => {
    if (!file) {
      setPreviewUrl(null);
      return;
    }
    const url = URL.createObjectURL(file);
    setPreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const screenshot = await imagePayload(file);
      const result = await api.report({ site, reason, details, ...screenshot });
      setMessage({
        ok: true,
        text: `Report #${result.report_id} was submitted for manual review.`,
      });
      setDetails("");
      setFile(null);
    } catch (error) {
      setMessage({
        ok: false,
        text: error instanceof Error ? error.message : "Report failed.",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <PublicShell>
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8 py-10 sm:py-14">
        <div className="grid gap-8 lg:grid-cols-[0.85fr_1.15fr] items-start">
          {/* Left Context */}
          <div className="space-y-5">
            <StatusPill tone="neutral">
              <IconFlag className="h-3 w-3 text-[#f5c542]" />
              Trust &amp; Safety
            </StatusPill>
            <h1 className="text-3xl font-semibold tracking-tight text-zinc-50">
              Report a tunnel
            </h1>
            <p className="text-sm text-zinc-400 leading-relaxed">
              Submit a policy or abuse report for any tunnel hosted on{" "}
              <span className="font-mono text-zinc-300">http.vg</span> or a
              connected regional domain.
            </p>

            <div className="star-panel rounded-2xl p-5 space-y-3 text-xs text-zinc-400 leading-relaxed">
              <div className="flex items-center gap-2 text-zinc-200 font-medium text-sm">
                <IconShield className="h-4 w-4 text-emerald-400" />
                <span>Private review &amp; evidence handling</span>
              </div>
              <p>
                Submitted URLs, descriptions, and optional screenshots are stored
                privately and visible only to authorized moderators.
              </p>
              <p>
                Confirmed policy violations are suspended across registered
                agents while keeping a reversible audit log.
              </p>
            </div>
          </div>

          {/* Right Form */}
          <form
            onSubmit={(e) => void submit(e)}
            className="star-panel rounded-2xl p-6 sm:p-8 space-y-5"
          >
            <label className="block space-y-2">
              <span className="block text-xs font-medium text-zinc-300">
                Tunnel URL or hostname
              </span>
              <input
                required
                maxLength={500}
                value={site}
                onChange={(e) => setSite(e.target.value)}
                placeholder="https://example.http.vg"
                className="star-input font-mono text-xs"
              />
            </label>

            <label className="block space-y-2">
              <span className="block text-xs font-medium text-zinc-300">
                Reason
              </span>
              <select
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                className="star-input"
              >
                {REASONS.map(([value, label]) => (
                  <option key={value} value={value} className="bg-[#111115]">
                    {label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-zinc-300">Details</span>
                <span className="font-mono text-zinc-500 tabular-nums">
                  {details.length} / 2000
                </span>
              </div>
              <textarea
                required
                minLength={10}
                maxLength={2000}
                rows={5}
                value={details}
                onChange={(e) => setDetails(e.target.value)}
                placeholder="Describe what you observed and where it appears."
                className="star-input resize-y leading-relaxed"
              />
            </label>

            <div className="space-y-2">
              <span className="block text-xs font-medium text-zinc-300">
                Screenshot evidence{" "}
                <span className="text-zinc-500 font-normal">
                  (optional, PNG/JPEG/WebP, max 2 MiB)
                </span>
              </span>

              {file ? (
                <div className="flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#0c0c10] p-3">
                  <div className="flex items-center gap-3 min-w-0">
                    {previewUrl ? (
                      <img
                        src={previewUrl}
                        alt="Selected screenshot preview"
                        className="h-12 w-16 rounded-lg border border-white/10 object-cover bg-black shrink-0"
                      />
                    ) : null}
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-zinc-200">
                        {file.name}
                      </div>
                      <div className="font-mono text-[11px] text-zinc-500">
                        {(file.size / 1024).toFixed(1)} KiB · {file.type}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setFile(null)}
                    className="star-btn star-btn-ghost p-1.5"
                    aria-label="Remove screenshot"
                  >
                    <IconX className="h-4 w-4" />
                  </button>
                </div>
              ) : (
                <label className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-white/15 bg-[#0c0c10] px-4 py-6 text-center cursor-pointer hover:border-[#f5c542]/40 hover:bg-white/[0.02] transition-colors">
                  <IconUpload className="h-5 w-5 text-zinc-500" />
                  <div className="text-xs text-zinc-300">
                    Click to upload a screenshot
                  </div>
                  <div className="text-[11px] text-zinc-500">
                    PNG, JPEG, or WebP up to 2 MiB
                  </div>
                  <input
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                    className="sr-only"
                  />
                </label>
              )}
            </div>

            {message ? (
              <AlertBanner
                kind={message.ok ? "success" : "error"}
                onDismiss={() => setMessage(null)}
              >
                {message.text}
              </AlertBanner>
            ) : null}

            <button
              type="submit"
              disabled={busy}
              className="star-btn star-btn-primary w-full sm:w-auto px-6 py-2.5 text-sm"
            >
              {busy ? "Submitting report…" : "Submit report"}
            </button>
          </form>
        </div>
      </div>
    </PublicShell>
  );
}
