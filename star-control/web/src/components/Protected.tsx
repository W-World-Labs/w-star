import { useEffect, useState } from "react";
import { Outlet, Navigate } from "react-router-dom";
import { Spinner } from "@heroui/react";
import { api, type Me } from "../api";

export default function Protected() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  useEffect(() => {
    api.me().then(setMe).catch(() => setMe(null));
  }, []);
  if (me === undefined) {
    return (
      <div className="flex h-screen items-center justify-center">
        <div className="flex items-center gap-3 text-sm text-gray-400">
          <Spinner color="accent" aria-label="Loading" />
          Loading…
        </div>
      </div>
    );
  }
  return me ? <Outlet /> : <Navigate to="/login" replace />;
}
