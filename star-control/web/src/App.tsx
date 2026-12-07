import { lazy, Suspense } from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import Protected from "./components/Protected";
import { StarMark } from "./components/Icons";

const Login = lazy(() => import("./pages/Login"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const Tunnels = lazy(() => import("./pages/Tunnels"));
const Machines = lazy(() => import("./pages/Machines"));
const Quick = lazy(() => import("./pages/Quick"));
const Report = lazy(() => import("./pages/Report"));
const Moderation = lazy(() => import("./pages/Moderation"));

export default function App() {
  return (
    <BrowserRouter>
      <Suspense
        fallback={
          <div className="star-canvas flex min-h-screen flex-col items-center justify-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-amber-300/25 bg-amber-400/10 text-[#f5c542] animate-pulse">
              <StarMark className="h-5 w-5" />
            </div>
            <span className="font-mono text-xs uppercase tracking-[0.18em] text-zinc-500">
              Loading
            </span>
          </div>
        }
      >
        <Routes>
          <Route path="/login" element={<Login />} />
          {/* Public: temporary tunnel without account */}
          <Route path="/quick" element={<Quick />} />
          <Route path="/report" element={<Report />} />
          <Route path="/temp" element={<Navigate to="/quick" replace />} />
          <Route element={<Protected />}>
            <Route path="/" element={<Dashboard />} />
            <Route path="/tunnels" element={<Tunnels />} />
            <Route path="/machines" element={<Machines />} />
            <Route path="/moderation" element={<Moderation />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
