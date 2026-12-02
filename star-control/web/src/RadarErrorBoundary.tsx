import { Component, type ReactNode } from "react";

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
        <main role="alert" className="min-h-screen p-8 text-white">
          <h1>Star is temporarily unavailable</h1>
          <button onClick={() => window.location.reload()}>Reload</button>
        </main>
      );
    }
    return this.props.children;
  }
}
