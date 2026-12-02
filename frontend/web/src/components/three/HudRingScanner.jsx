import { useEffect, useRef } from "react";

/**
 * Concentric counter-rotating Stargate/Radial Portal Ring Scanner
 * inspired by the bottom-left orbital HUD module.
 */
export default function HudRingScanner({ scanning = false, action = null, theme = "destiny" }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    let rafId = 0;
    let angle = 0;

    const render = () => {
      const size = 210;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      if (canvas.width !== size * dpr) {
        canvas.width = size * dpr;
        canvas.height = size * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, size, size);

      const cx = size / 2;
      const cy = size / 2;
      const isFlag = action === "flag";
      const baseColor = isFlag ? "#ff3b5c" : theme === "hadrian" ? "#ff5468" : "#ff6428";
      const coreGlow = isFlag ? "rgba(255, 59, 92, 0.55)" : theme === "hadrian" ? "rgba(255, 84, 104, 0.42)" : "rgba(255, 100, 40, 0.48)";

      if (!reduced) {
        angle += scanning ? 0.055 : 0.011;
      }

      // Glowing volumetric center orb
      const grad = ctx.createRadialGradient(cx, cy, 4, cx, cy, 62);
      grad.addColorStop(0, "rgba(255, 220, 175, 0.72)");
      grad.addColorStop(0.45, coreGlow);
      grad.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, 62, 0, Math.PI * 2);
      ctx.fill();

      // Outer calibrated glyph ring
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(angle);
      ctx.strokeStyle = baseColor;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.arc(0, 0, 84, 0, Math.PI * 2);
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(0, 0, 68, 0, Math.PI * 2);
      ctx.stroke();

      for (let i = 0; i < 36; i++) {
        const a = (i / 36) * Math.PI * 2;
        const r1 = i % 4 === 0 ? 68 : 73;
        const r2 = 84;
        ctx.beginPath();
        ctx.moveTo(Math.cos(a) * r1, Math.sin(a) * r1);
        ctx.lineTo(Math.cos(a) * r2, Math.sin(a) * r2);
        ctx.lineWidth = i % 4 === 0 ? 2.2 : 1;
        ctx.stroke();
      }
      ctx.restore();

      // Counter-rotating inner aperture ticks
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(-angle * 1.4);
      ctx.strokeStyle = "#ffbe3b";
      ctx.lineWidth = 1.2;
      for (let i = 0; i < 9; i++) {
        const start = (i / 9) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(0, 0, 56, start, start + 0.36);
        ctx.stroke();
      }
      ctx.restore();

      if (!reduced) rafId = requestAnimationFrame(render);
    };

    render();
    return () => cancelAnimationFrame(rafId);
  }, [scanning, action, theme]);

  const statusText = scanning
    ? "> Locking Threat Vector..."
    : action === "flag"
    ? "> Quarantine Lock Engaged"
    : action === "review"
    ? "> Escalating To Analyst"
    : action === "below_threshold"
    ? "> Channel Verified Safe"
    : "> Wormhole Telemetry Idle";

  return (
    <div className="crt-panel flex flex-col items-center justify-between p-3">
      <div className="w-full font-mono-hud text-[10px] uppercase tracking-widest text-[var(--muted)] flex justify-between">
        <span>PORTAL LOCK</span>
        <span className={action === "flag" ? "text-[#ff3b5c]" : "text-[var(--hud)]"}>
          {scanning ? "SPIN-UP" : action ? action.toUpperCase() : "READY"}
        </span>
      </div>
      <canvas ref={canvasRef} className="my-1 h-[196px] w-[196px]" aria-label="Radial Gate Scanner" />
      <div className="w-full border-t border-[var(--hud)]/30 pt-1.5 font-mono-hud text-[11px] text-[var(--hud)]">
        {statusText}
      </div>
    </div>
  );
}
