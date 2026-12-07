import { Link, useLocation } from "react-router-dom";
import { StarLogo } from "./Ui";
import { IconFlag, IconZap } from "./Icons";

export default function PublicShell({
  children,
}: {
  children: React.ReactNode;
}) {
  const loc = useLocation();

  return (
    <div className="star-canvas relative min-h-screen flex flex-col overflow-x-hidden">
      <div
        className="pointer-events-none fixed inset-0 star-grid-overlay opacity-80"
        aria-hidden="true"
      />

      <header className="sticky top-0 z-30 border-b border-white/[0.07] bg-[#09090b]/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          <StarLogo to="/login" />
          <nav aria-label="Public navigation" className="flex items-center gap-1.5 sm:gap-2">
            <Link
              to="/quick"
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                loc.pathname === "/quick"
                  ? "bg-white/[0.09] text-zinc-50"
                  : "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
              }`}
            >
              <IconZap className="h-3.5 w-3.5 text-[#f5c542]" />
              <span>Quick tunnel</span>
            </Link>
            <Link
              to="/report"
              className={`hidden sm:inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                loc.pathname === "/report"
                  ? "bg-white/[0.09] text-zinc-50"
                  : "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
              }`}
            >
              <IconFlag className="h-3.5 w-3.5 text-zinc-500" />
              <span>Report abuse</span>
            </Link>
            {loc.pathname !== "/login" ? (
              <Link
                to="/login"
                className="star-btn star-btn-primary px-3.5 py-1.5 text-xs sm:text-sm"
              >
                Sign in
              </Link>
            ) : null}
          </nav>
        </div>
      </header>

      <main className="relative z-10 flex-1">{children}</main>

      <footer className="relative z-10 border-t border-white/[0.06] py-6">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 sm:px-6 lg:px-8 text-xs text-zinc-500">
          <div className="flex items-center gap-2">
            <span className="font-medium text-zinc-400">Star</span>
            <span>·</span>
            <span>Self-hosted Rust tunnel platform</span>
            <span>·</span>
            <span className="font-mono text-zinc-400">http.vg</span>
          </div>
          <div className="flex items-center gap-4">
            <Link to="/login" className="hover:text-zinc-300 transition-colors">
              Sign in
            </Link>
            <Link to="/quick" className="hover:text-zinc-300 transition-colors">
              Quick tunnel
            </Link>
            <Link to="/report" className="hover:text-zinc-300 transition-colors">
              Report abuse
            </Link>
            <a
              href="/openapi.json"
              target="_blank"
              rel="noreferrer"
              className="hover:text-zinc-300 transition-colors"
            >
              OpenAPI
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
