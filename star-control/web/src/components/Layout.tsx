import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Button } from "@heroui/react";
import { api } from "../api";

export default function Layout({ children }: { children: React.ReactNode }) {
  const loc = useLocation();
  const [isAdmin, setIsAdmin] = useState(false);
  useEffect(() => {
    api.me().then((me) => setIsAdmin(Boolean(me?.is_super_admin))).catch(() => {});
  }, []);
  const tab = (path: string, label: string) => (
    <Link
      to={path}
      className={`px-3 py-1 rounded-lg text-sm ${
        loc.pathname === path ? "bg-card text-accent" : "text-gray-400 hover:text-gray-200"
      }`}
    >
      {label}
    </Link>
  );
  return (
    <div className="max-w-5xl mx-auto px-6 py-8">
      <header className="flex items-center justify-between mb-8">
        <div className="text-xl font-semibold">
          <span className="text-accent">⭐</span> Star
        </div>
        <nav className="flex items-center gap-2">
          {tab("/", "Dashboard")}
          {tab("/tunnels", "Tunnels")}
          {tab("/machines", "Machines")}
          {isAdmin ? tab("/moderation", "Moderation") : null}
          {tab("/report", "Report abuse")}
          <Button
            size="sm"
            variant="secondary"
            onPress={async () => {
              await api.logout();
              window.location.href = "/login";
            }}
          >
            Log out
          </Button>
        </nav>
      </header>
      <main>{children}</main>
    </div>
  );
}
