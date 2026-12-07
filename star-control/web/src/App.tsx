import { lazy, Suspense } from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import Protected from "./components/Protected";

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
          <div className="flex min-h-screen items-center justify-center text-sm text-gray-400">
            Loading…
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
