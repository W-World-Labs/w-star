import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";
import { RadarErrorBoundary } from "./RadarErrorBoundary";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <RadarErrorBoundary>
      <main className="dark min-h-screen">
        <App />
      </main>
    </RadarErrorBoundary>
  </StrictMode>
);
