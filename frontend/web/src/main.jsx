import { Component, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/hud.css";
import App from "./App";

class HudErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen bg-[#06070d] text-slate-200 flex items-center justify-center p-6 font-mono-hud">
          <div className="max-w-lg border border-[#ff3b5c] bg-black/85 p-6 space-y-3">
            <div className="text-xs uppercase tracking-widest text-[#ff6d85]">HUD RUNTIME RECOVERY</div>
            <h2 className="text-lg font-bold text-white">Unexpected render error</h2>
            <p className="text-xs text-slate-400 break-words">{this.state.error.message}</p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="cursor-pointer bg-[#ff6428] px-4 py-2 text-xs font-bold uppercase text-black"
            >
              Reload Console
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <HudErrorBoundary>
      <App />
    </HudErrorBoundary>
  </StrictMode>
);
