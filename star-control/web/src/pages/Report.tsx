import { useEffect, useState } from "react";
import { Button } from "@heroui/react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";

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
  if (file.size > 2 * 1024 * 1024) throw new Error("Screenshot must be 2 MiB or smaller.");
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
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    document.title = "Report abuse — Star Tunnel";
  }, []);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const screenshot = await imagePayload(file);
      const result = await api.report({ site, reason, details, ...screenshot });
      setMessage({ ok: true, text: `Report #${result.report_id} was submitted for manual review.` });
      setDetails("");
      setFile(null);
    } catch (error) {
      setMessage({ ok: false, text: error instanceof Error ? error.message : "Report failed." });
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="mx-auto min-h-screen max-w-2xl px-6 py-12">
      <Link to="/" className="text-sm text-accent">← Star Tunnel</Link>
      <h1 className="mt-6 text-3xl font-semibold">Report a tunnel</h1>
      <p className="mt-2 text-sm text-gray-400">
        Submit a policy or abuse report. Evidence is private and visible only to authorized reviewers.
      </p>
      <form onSubmit={submit} className="mt-8 space-y-5 rounded-2xl border border-white/10 bg-card p-6">
        <label className="block text-sm">
          <span className="mb-2 block text-gray-300">Tunnel URL or hostname</span>
          <input required maxLength={500} value={site} onChange={(e) => setSite(e.target.value)}
            placeholder="https://example.http.vg" className="w-full rounded-xl border border-white/10 bg-[#0d0d1a] px-4 py-3" />
        </label>
        <label className="block text-sm">
          <span className="mb-2 block text-gray-300">Reason</span>
          <select value={reason} onChange={(e) => setReason(e.target.value)}
            className="w-full rounded-xl border border-white/10 bg-[#0d0d1a] px-4 py-3">
            {REASONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-2 block text-gray-300">Details</span>
          <textarea required minLength={10} maxLength={2000} rows={6} value={details}
            onChange={(e) => setDetails(e.target.value)} placeholder="Describe what you observed and where it appears."
            className="w-full rounded-xl border border-white/10 bg-[#0d0d1a] px-4 py-3" />
        </label>
        <label className="block text-sm">
          <span className="mb-2 block text-gray-300">Screenshot (optional, max 2 MiB)</span>
          <input type="file" accept="image/png,image/jpeg,image/webp"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="block w-full text-gray-400" />
        </label>
        {message ? <div role="status" className={`rounded-xl px-4 py-3 text-sm ${message.ok ? "bg-green-500/10 text-green-200" : "bg-red-500/10 text-red-200"}`}>{message.text}</div> : null}
        <Button type="submit" variant="primary" className="bg-accent text-black" isDisabled={busy}>
          {busy ? "Submitting…" : "Submit report"}
        </Button>
      </form>
    </main>
  );
}
