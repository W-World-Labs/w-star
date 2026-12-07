import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, type Me } from "../api";
import { useMe } from "./Protected";
import { StarLogo, StatusPill } from "./Ui";
import {
  IconCpu,
  IconFlag,
  IconGlobe,
  IconLayoutGrid,
  IconLogOut,
  IconMenu,
  IconShieldAlert,
  IconX,
  IconZap,
} from "./Icons";

function shortIdentity(me: Me | null): string {
  if (!me) return "";
  const raw = me.wid_sub || me.id;
  if (raw.length <= 16) return raw;
  return `${raw.slice(0, 8)}…${raw.slice(-4)}`;
}

export default function Layout({ children }: { children: React.ReactNode }) {
  const loc = useLocation();
  const ctxMe = useMe();
  const [fetchedMe, setFetchedMe] = useState<Me | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);

  const me = ctxMe ?? fetchedMe;

  useEffect(() => {
    if (ctxMe) return;
    api
      .me()
      .then(setFetchedMe)
      .catch(() => {});
  }, [ctxMe]);

  useEffect(() => {
    setMobileOpen(false);
  }, [loc.pathname]);

  const isAdmin = Boolean(me?.is_super_admin);

  const navItems = [
    { path: "/", label: "Overview", icon: IconLayoutGrid },
    { path: "/tunnels", label: "Tunnels", icon: IconGlobe },
    { path: "/machines", label: "Machines", icon: IconCpu },
    ...(isAdmin
      ? [{ path: "/moderation", label: "Moderation", icon: IconShieldAlert }]
      : []),
  ];

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await api.logout();
    } finally {
      window.location.href = "/login";
    }
  };

  return (
    <div className="star-canvas relative min-h-screen flex flex-col">
      <div
        className="pointer-events-none fixed inset-0 star-grid-overlay opacity-55"
        aria-hidden="true"
      />

      {/* Sticky Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-white/[0.07] bg-[#09090b]/85 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-6">
            <StarLogo to="/" />
            <nav
              aria-label="Primary"
              className="hidden md:flex items-center gap-1"
            >
              {navItems.map((item) => {
                const active = loc.pathname === item.path;
                const Icon = item.icon;
                return (
                  <Link
                    key={item.path}
                    to={item.path}
                    className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                      active
                        ? "bg-white/[0.08] text-zinc-50 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
                        : "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                    }`}
                  >
                    <Icon
                      className={`h-4 w-4 ${
                        active ? "text-[#f5c542]" : "text-zinc-500"
                      }`}
                    />
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2">
            <Link
              to="/quick"
              className="hidden lg:inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200 transition-colors"
            >
              <IconZap className="h-3.5 w-3.5 text-[#f5c542]" />
              <span>Quick tunnel</span>
            </Link>
            <Link
              to="/report"
              className="hidden lg:inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200 transition-colors"
            >
              <IconFlag className="h-3.5 w-3.5 text-zinc-500" />
              <span>Report</span>
            </Link>

            {me ? (
              <div className="hidden sm:flex items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.025] px-2.5 py-1">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                <span className="font-mono text-xs text-zinc-300">
                  {shortIdentity(me)}
                </span>
                {isAdmin ? (
                  <StatusPill tone="accent" className="py-0 px-1.5 text-[10px]">
                    admin
                  </StatusPill>
                ) : null}
              </div>
            ) : null}

            <button
              type="button"
              onClick={() => void handleLogout()}
              disabled={loggingOut}
              className="hidden md:inline-flex star-btn star-btn-secondary px-3 py-1.5 text-xs"
            >
              <IconLogOut className="h-3.5 w-3.5 text-zinc-400" />
              <span>{loggingOut ? "Signing out…" : "Log out"}</span>
            </button>

            <button
              type="button"
              onClick={() => setMobileOpen((prev) => !prev)}
              className="inline-flex md:hidden items-center justify-center rounded-lg border border-white/10 bg-white/[0.04] p-2 text-zinc-300 hover:bg-white/[0.08]"
              aria-label="Toggle navigation menu"
              aria-expanded={mobileOpen}
            >
              {mobileOpen ? (
                <IconX className="h-4 w-4" />
              ) : (
                <IconMenu className="h-4 w-4" />
              )}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {mobileOpen ? (
          <div className="md:hidden border-t border-white/[0.07] bg-[#0c0c10]/95 px-4 py-3 space-y-1">
            {navItems.map((item) => {
              const active = loc.pathname === item.path;
              const Icon = item.icon;
              return (
                <Link
                  key={item.path}
                  to={item.path}
                  className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium ${
                    active
                      ? "bg-white/[0.08] text-zinc-50"
                      : "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100"
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 ${
                      active ? "text-[#f5c542]" : "text-zinc-500"
                    }`}
                  />
                  <span>{item.label}</span>
                </Link>
              );
            })}
            <div className="my-2 border-t border-white/[0.07]" />
            <Link
              to="/quick"
              className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100"
            >
              <IconZap className="h-4 w-4 text-[#f5c542]" />
              <span>Quick tunnel</span>
            </Link>
            <Link
              to="/report"
              className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100"
            >
              <IconFlag className="h-4 w-4 text-zinc-500" />
              <span>Report abuse</span>
            </Link>
            <div className="pt-2">
              <button
                type="button"
                onClick={() => void handleLogout()}
                disabled={loggingOut}
                className="w-full star-btn star-btn-secondary py-2 text-sm"
              >
                <IconLogOut className="h-4 w-4" />
                <span>{loggingOut ? "Signing out…" : "Log out"}</span>
              </button>
            </div>
          </div>
        ) : null}
      </header>

      {/* Main Content */}
      <main className="relative z-10 flex-1 mx-auto w-full max-w-6xl px-4 sm:px-6 lg:px-8 py-8">
        {children}
      </main>

      {/* Footer */}
      <footer className="relative z-10 border-t border-white/[0.06] py-5">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 sm:px-6 lg:px-8 text-xs text-zinc-500">
          <div className="flex items-center gap-2">
            <span className="font-medium text-zinc-400">Star Control Plane</span>
            <span>·</span>
            <span className="font-mono">http.vg</span>
          </div>
          <div className="flex items-center gap-4">
            <a
              href="/openapi.json"
              target="_blank"
              rel="noreferrer"
              className="hover:text-zinc-300 transition-colors"
            >
              OpenAPI
            </a>
            <Link to="/quick" className="hover:text-zinc-300 transition-colors">
              Temporary tunnel
            </Link>
            <Link to="/report" className="hover:text-zinc-300 transition-colors">
              Report abuse
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
