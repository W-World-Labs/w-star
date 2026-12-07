import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import PublicShell from "../components/PublicShell";
import { CopyButton, StatusPill } from "../components/Ui";
import {
  IconArrowRight,
  IconCpu,
  IconGlobe,
  IconServer,
  IconShield,
  IconTerminal,
  IconZap,
  StarMark,
} from "../components/Icons";

const PAGE_TITLE = "Log in to Star — Tunnel Control Plane";
const PAGE_DESC =
  "Sign in with W-ID to manage free-subdomain tunnels, multi-region agents, and TCP/HTTP exposure from the Star control plane.";

type CliTab = "temp" | "account" | "p2p";

const CLI_EXAMPLES: Record<
  CliTab,
  {
    label: string;
    command: string;
    lines: { prefix: string; text: string; tone?: "accent" | "success" | "muted" }[];
  }
> = {
  temp: {
    label: "Temporary",
    command: "star http 3000 --temp",
    lines: [
      { prefix: "info", text: "minting ephemeral tunnel on http.vg…", tone: "muted" },
      { prefix: "ready", text: "https://amber-lynx.http.vg  →  127.0.0.1:3000", tone: "success" },
      { prefix: "meta", text: "transport=ws-mux  streams=256  claimable=true", tone: "accent" },
    ],
  },
  account: {
    label: "Account",
    command: "star login && star http 3000 --subdomain app",
    lines: [
      { prefix: "auth", text: "signed in via W-ID device flow", tone: "muted" },
      { prefix: "ready", text: "https://app.http.vg  →  127.0.0.1:3000", tone: "success" },
      { prefix: "meta", text: "agent=edge-us-1  ws-upgrades=enabled  persistent=true", tone: "accent" },
    ],
  },
  p2p: {
    label: "Remote UDP",
    command: "star machines connect studio-mac --join --listen-port 9000",
    lines: [
      { prefix: "p2p", text: "exchanging ICE candidates via http.vg…", tone: "muted" },
      { prefix: "ready", text: "direct UDP bridge active  127.0.0.1:9000  ↔  studio-mac", tone: "success" },
      { prefix: "meta", text: "rtt_p99=11.4ms  slots=1/4  relay=standby", tone: "accent" },
    ],
  },
};

const FEATURES = [
  {
    icon: IconGlobe,
    title: "Free subdomains & TLS",
    body: "Request clean regional subdomains under agent domains with full HTTP/1.1 WebSocket upgrade support and streaming uploads.",
  },
  {
    icon: IconServer,
    title: "Control plane + regional agents",
    body: "Decoupled Rust control plane and data-plane agents — self-host the entire stack without depending on a single SaaS edge.",
  },
  {
    icon: IconShield,
    title: "W-ID identity & audit trail",
    body: "Sign in with W-ID OAuth or CLI device flow. Tunnel credentials bind to your account and agents verify tokens on connect.",
  },
  {
    icon: IconCpu,
    title: "CLI, Rust SDK & P2P hosts",
    body: "Forward HTTP, TCP, or UDP with bounded per-stream flow control, embed the Rust SDK, or bridge remote UDP hosts directly.",
  },
];

const FAQS = [
  {
    q: "What is Star?",
    a: "Star is a self-hosted tunnel platform (an ngrok-style alternative). After W-ID login, you can publish local TCP, UDP, or HTTP services through regional agents on free subdomains — multiplexed over a single connection.",
  },
  {
    q: "Is Star public SaaS?",
    a: "This console is the hosted control plane at http.vg. The stack is built in Rust to be self-hosted; agents register with the control plane and terminate tunnel traffic.",
  },
  {
    q: "Which protocols are supported?",
    a: "TCP and UDP on assigned ports, HTTP and WebSocket upgrades routed by subdomain, plus direct P2P UDP bridges for registered remote machines — supporting up to 256 concurrent streams.",
  },
  {
    q: "How do I start without an account?",
    a: "Run `star http 3000 --temp` from the CLI or open Quick tunnel in the browser to mint an ephemeral tunnel immediately, then claim it later after logging in with W-ID.",
  },
];

export default function Login() {
  const [cliTab, setCliTab] = useState<CliTab>("temp");

  useEffect(() => {
    document.title = PAGE_TITLE;
    const meta = document.querySelector('meta[name="description"]');
    if (meta) meta.setAttribute("content", PAGE_DESC);
    let robots = document.querySelector('meta[name="robots"]');
    if (!robots) {
      robots = document.createElement("meta");
      robots.setAttribute("name", "robots");
      document.head.appendChild(robots);
    }
    robots.setAttribute("content", "index, follow, max-image-preview:large");
  }, []);

  const activeCli = CLI_EXAMPLES[cliTab];

  return (
    <PublicShell>
      {/* Hero + Auth Split */}
      <section className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 pt-10 pb-16 sm:pt-14 sm:pb-20">
        <div className="grid items-start gap-10 lg:grid-cols-[1.15fr_0.85fr] lg:gap-12">
          {/* Left: Product Pitch + Interactive Terminal */}
          <div className="space-y-7">
            <div className="space-y-4">
              <StatusPill tone="accent" dot pulse>
                Self-hosted Rust tunnel mesh · http.vg
              </StatusPill>

              <h1 className="text-3xl sm:text-5xl font-semibold tracking-tight text-zinc-50 leading-[1.1]">
                Expose local services{" "}
                <span className="bg-gradient-to-r from-[#fde078] via-[#f5c542] to-amber-400 bg-clip-text text-transparent">
                  in one command.
                </span>
              </h1>

              <p className="text-base sm:text-[17px] text-zinc-400 max-w-xl leading-relaxed">
                Publish local HTTP, TCP, and UDP services through multi-region
                agents with free subdomains, multiplexed WebSocket streams, and
                direct P2P machine bridges.
              </p>
            </div>

            {/* Interactive CLI Preview */}
            <div className="star-panel rounded-2xl overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] bg-white/[0.02] px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
                  <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
                  <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
                  <span className="ml-2 font-mono text-[11px] text-zinc-500 flex items-center gap-1.5">
                    <IconTerminal className="h-3.5 w-3.5 text-zinc-500" />
                    star-cli
                  </span>
                </div>
                <div
                  className="inline-flex rounded-lg border border-white/[0.08] bg-[#0a0a0e] p-0.5"
                  role="tablist"
                  aria-label="CLI examples"
                >
                  {(["temp", "account", "p2p"] as CliTab[]).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      role="tab"
                      aria-selected={cliTab === tab}
                      onClick={() => setCliTab(tab)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                        cliTab === tab
                          ? "bg-white/[0.1] text-zinc-100"
                          : "text-zinc-500 hover:text-zinc-300"
                      }`}
                    >
                      {CLI_EXAMPLES[tab].label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="bg-[#0b0b0f] p-4 sm:p-5 space-y-3 font-mono text-xs">
                <div className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.07] bg-white/[0.025] px-3.5 py-2.5">
                  <div className="min-w-0 overflow-x-auto whitespace-nowrap">
                    <span className="mr-2.5 select-none text-[#f5c542]">$</span>
                    <code className="text-zinc-100">{activeCli.command}</code>
                  </div>
                  <CopyButton value={activeCli.command} size="xs" />
                </div>

                <div className="space-y-1.5 px-1 pt-0.5 text-[11.5px] leading-relaxed">
                  {activeCli.lines.map((line) => (
                    <div key={line.prefix} className="flex items-baseline gap-3">
                      <span
                        className={`w-12 shrink-0 uppercase tracking-wider text-[10px] font-semibold ${
                          line.tone === "success"
                            ? "text-emerald-400"
                            : line.tone === "accent"
                              ? "text-[#f5c542]"
                              : "text-zinc-500"
                        }`}
                      >
                        {line.prefix}
                      </span>
                      <span
                        className={`break-all ${
                          line.tone === "success"
                            ? "text-emerald-200"
                            : line.tone === "accent"
                              ? "text-zinc-300"
                              : "text-zinc-500"
                        }`}
                      >
                        {line.text}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Compact capability specs */}
            <div className="grid grid-cols-3 gap-3 pt-1">
              {[
                { label: "Multiplexing", value: "256 streams" },
                { label: "Protocols", value: "HTTP · TCP · UDP" },
                { label: "Runtime", value: "Rust binaries" },
              ].map((spec) => (
                <div
                  key={spec.label}
                  className="rounded-xl border border-white/[0.07] bg-white/[0.02] px-3.5 py-2.5"
                >
                  <div className="font-mono text-xs font-medium text-zinc-100">
                    {spec.value}
                  </div>
                  <div className="text-[11px] text-zinc-500 mt-0.5">
                    {spec.label}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Right: Sign-in Card */}
          <div className="order-first lg:order-none lg:pt-2">
            <div className="star-panel-highlight rounded-2xl p-6 sm:p-8 space-y-6">
              <div className="space-y-3">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-amber-300/30 bg-amber-400/12 text-[#f5c542] shadow-[0_0_28px_-6px_rgba(245,197,66,0.55)]">
                  <StarMark className="h-5 w-5" />
                </div>
                <div>
                  <h2 className="text-xl font-semibold tracking-tight text-zinc-50">
                    Sign in to Star
                  </h2>
                  <p className="mt-1 text-sm text-zinc-400 leading-relaxed">
                    Access your persistent subdomains, regional agents, audit
                    logs, and registered remote machines.
                  </p>
                </div>
              </div>

              <div className="space-y-3">
                <button
                  type="button"
                  onClick={() => {
                    window.location.href = api.loginUrl;
                  }}
                  className="star-btn star-btn-primary w-full py-3 px-4 text-sm"
                >
                  <span>Log in with W</span>
                  <IconArrowRight className="h-4 w-4" />
                </button>

                <p className="text-xs text-zinc-500 leading-relaxed">
                  Authenticated via W-ID. Tunnel tokens bind to your account and
                  agents verify credentials with the control plane.
                </p>
              </div>

              <div className="relative">
                <div
                  className="absolute inset-0 flex items-center"
                  aria-hidden="true"
                >
                  <div className="w-full border-t border-white/[0.08]" />
                </div>
                <div className="relative flex justify-center text-[11px] uppercase tracking-wider">
                  <span className="bg-[#15151c] px-3 text-zinc-500">
                    Or try without an account
                  </span>
                </div>
              </div>

              <Link
                to="/quick"
                className="group flex items-center justify-between gap-3 rounded-xl border border-white/[0.09] bg-white/[0.025] p-4 hover:border-[#f5c542]/35 hover:bg-[#f5c542]/[0.05] transition-all"
              >
                <div className="flex items-start gap-3">
                  <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-amber-300/20 bg-amber-400/10 text-[#f5c542]">
                    <IconZap className="h-4 w-4" />
                  </span>
                  <div>
                    <div className="text-sm font-medium text-zinc-100 group-hover:text-white">
                      Start a temporary tunnel
                    </div>
                    <div className="text-xs text-zinc-400 mt-0.5">
                      Mint a public URL &amp; connect token now; claim it later.
                    </div>
                  </div>
                </div>
                <IconArrowRight className="h-4 w-4 shrink-0 text-zinc-500 group-hover:text-[#f5c542] group-hover:translate-x-0.5 transition-all" />
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Architecture & Capabilities (SEO / GEO friendly structured section) */}
      <section className="border-t border-white/[0.06] bg-white/[0.012]">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-14 sm:py-16 space-y-12">
          <div className="space-y-2">
            <div className="font-mono text-xs uppercase tracking-[0.16em] text-[#f5c542]">
              Architecture
            </div>
            <h2 className="text-2xl font-semibold tracking-tight text-zinc-50">
              Built for operators who own their edge
            </h2>
            <p className="text-sm text-zinc-400 max-w-2xl">
              <strong className="text-zinc-200 font-medium">Star</strong>{" "}
              separates authentication and tunnel issuance from data-plane
              termination so you can deploy regional agents anywhere.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {FEATURES.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.title}
                  className="star-panel rounded-2xl p-5 space-y-3"
                >
                  <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-white/10 bg-white/[0.04] text-[#f5c542]">
                    <Icon className="h-4 w-4" />
                  </div>
                  <h3 className="text-sm font-semibold text-zinc-100">
                    {item.title}
                  </h3>
                  <p className="text-xs text-zinc-400 leading-relaxed">
                    {item.body}
                  </p>
                </div>
              );
            })}
          </div>

          {/* FAQ Grid */}
          <div className="pt-4 space-y-5">
            <h2 className="text-lg font-semibold tracking-tight text-zinc-100">
              Frequently asked questions
            </h2>
            <div className="grid gap-4 md:grid-cols-2">
              {FAQS.map((item) => (
                <div
                  key={item.q}
                  className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-5 space-y-2"
                >
                  <h3 className="text-sm font-medium text-zinc-100">
                    {item.q}
                  </h3>
                  <p className="text-xs sm:text-sm text-zinc-400 leading-relaxed">
                    {item.a}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>
    </PublicShell>
  );
}
