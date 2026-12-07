import { Component, type ReactNode } from "react";
import { StarMark } from "./components/Icons";

declare global {
  interface Window {
    StarRadar?: {
      captureError(type: "react.render", handled: boolean): void;
    };
  }
}

export class RadarErrorBoundary extends Component<
  { children: ReactNode },
  { failed: boolean }
> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch() {
    window.StarRadar?.captureError("react.render", true);
  }

  render() {
    if (this.state.failed) {
      return (
        <main
          role="alert"
          className="star-canvas flex min-h-screen items-center justify-center px-4 text-zinc-100"
        >
          <div className="star-panel max-w-md w-full rounded-2xl p-8 text-center space-y-4">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-rose-400/25 bg-rose-500/10 text-rose-300">
              <StarMark className="h-5 w-5" />
            </div>
            <div className="space-y-1.5">
              <h1 className="text-lg font-semibold text-zinc-50">
                Star is temporarily unavailable
              </h1>
              <p className="text-sm text-zinc-400">
                An unexpected interface error occurred. Reload to reconnect to the
                control plane.
              </p>
            </div>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="star-btn star-btn-primary px-5 py-2.5 text-sm"
            >
              Reload
            </button>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}
