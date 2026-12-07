import { useEffect, useState } from "react";
import { Outlet, Navigate, useOutletContext } from "react-router-dom";
import { api, type Me } from "../api";
import { StarMark } from "./Icons";

export function useMe(): Me | null {
  return useOutletContext<Me | null>() ?? null;
}

export default function Protected() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  useEffect(() => {
    api
      .me()
      .then(setMe)
      .catch(() => setMe(null));
  }, []);

  if (me === undefined) {
    return (
      <div className="star-canvas flex min-h-screen flex-col items-center justify-center gap-4 px-4">
        <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-amber-300/25 bg-amber-400/10 text-[#f5c542] animate-pulse">
          <StarMark className="h-6 w-6" />
        </div>
        <div className="text-xs font-mono uppercase tracking-[0.18em] text-zinc-500">
          Verifying session
        </div>
      </div>
    );
  }

  return me ? <Outlet context={me} /> : <Navigate to="/login" replace />;
}
