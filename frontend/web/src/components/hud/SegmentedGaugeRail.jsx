import { motion } from "motion/react";

/**
 * Destiny CRT vertical/horizontal segmented phosphor gauge rail showing live branch probabilities.
 */
function SegmentedMeter({ label, value = 0, segments = 16, dangerThreshold = 0.5 }) {
  const clamped = Math.max(0, Math.min(1, Number(value) || 0));
  const filled = Math.round(clamped * segments);
  const isHot = clamped >= dangerThreshold;

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between font-mono-hud text-[11px] uppercase tracking-wider">
        <span className="text-[var(--muted)]">&gt; {label}:</span>
        <span className={isHot ? "text-[#ff4967] font-semibold" : "text-[var(--hud)] font-semibold"}>
          {Math.round(clamped * 100)}%
        </span>
      </div>
      <div
        className="grid gap-[2px]"
        style={{ gridTemplateColumns: `repeat(${segments}, minmax(0, 1fr))` }}
      >
        {Array.from({ length: segments }).map((_, idx) => {
          const active = idx < filled;
          return (
            <motion.span
              key={idx}
              initial={false}
              animate={{
                opacity: active ? 1 : 0.16,
                scaleY: active ? 1 : 0.78,
              }}
              transition={{ duration: 0.14, delay: active ? idx * 0.012 : 0 }}
              className={`h-2.5 rounded-[1px] ${active
                ? idx >= Math.round(segments * 0.7)
                  ? "bg-[#ff3b5c] shadow-[0_0_6px_rgba(255,59,92,0.7)]"
                  : "bg-[var(--hud)] shadow-[0_0_5px_var(--hud-glow)]"
                : "bg-[var(--hud)]/40"
                }`}
            />
          );
        })}
      </div>
    </div>
  );
}

export default function SegmentedGaugeRail({ scanResult = null, scanning = false, modelInfo = null }) {
  const sc = scanResult?.scores || {};
  const adr = scanResult?.drift_telemetry || {};
  const urep = scanResult?.unicode_report || {};
  const action = scanResult?.action;

  const alertText = scanning
    ? "ACTIVE SWEEP IN PROGRESS"
    : action === "flag"
      ? "THREAT LOCK // QUARANTINE RECOMMENDED"
      : action === "review"
        ? "BRANCH DISAGREEMENT // ANALYST REVIEW"
        : adr.stuffing_suspected
          ? "ADR DRIFT ANOMALY FLAGGED"
          : "CALIBRATED DEFENSE NOMINAL";

  return (
    <div className="crt-panel flex flex-col justify-between gap-3 p-3.5">
      <div>
        <div className="flex items-center justify-between border-b border-[var(--hud)]/35 pb-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
          <span>DEFENSE DIAGNOSTIC</span>
          <span className="text-[10px] text-[var(--muted)]">
            TAU {modelInfo?.threshold ? `${(modelInfo.threshold * 100).toFixed(1)}%` : "50.0%"}
          </span>
        </div>

        <div className="mt-3 space-y-2.5">
          <SegmentedMeter label="FUSION RISK" value={sc.fusion ?? 0} dangerThreshold={modelInfo?.threshold ?? 0.52} />
          <SegmentedMeter label="TEXT WORD+CHAR" value={sc.text ?? 0} dangerThreshold={0.5} />
          <SegmentedMeter label="STRUCT + SHAP" value={sc.structure ?? 0} dangerThreshold={0.5} />
          <SegmentedMeter label="BGE SEMANTIC" value={sc.semantic_bge ?? 0} dangerThreshold={0.5} />
          <SegmentedMeter label="HF SCAM EXPERT" value={sc.scam_expert ?? 0} dangerThreshold={0.5} />
          <SegmentedMeter label="ADR DRIFT" value={adr.adr_neg ?? 0} dangerThreshold={0.45} />
          <SegmentedMeter label="SCD DIVERGENCE" value={adr.scd ?? 0} dangerThreshold={0.65} />
        </div>
      </div>

      {/* Unicode Telemetry Matrix Pill */}
      <div className="grid grid-cols-2 gap-1.5 border-t border-[var(--hud)]/25 pt-2 font-mono-hud text-[10px] uppercase">
        <div className="bg-black/40 px-2 py-1 border border-[var(--hud)]/20">
          HOMOGLYPHS: <span className="text-[var(--hud)]">{urep.homoglyph_hits ?? 0}</span>
        </div>
        <div className="bg-black/40 px-2 py-1 border border-[var(--hud)]/20">
          ZERO-WIDTH: <span className="text-[var(--hud)]">{urep.zero_width ?? 0}</span>
        </div>
        <div className="bg-black/40 px-2 py-1 border border-[var(--hud)]/20">
          U+E0000 TAGS: <span className="text-[var(--hud)]">{urep.unicode_tags ?? 0}</span>
        </div>
        <div className="bg-black/40 px-2 py-1 border border-[var(--hud)]/20">
          PROMPT INJ: <span className="text-[var(--hud)]">{urep.prompt_injection_hits ?? 0}</span>
        </div>
      </div>

      {/* Destiny-style urgent alert frame */}
      <div
        className={`border px-2.5 py-2 text-center font-mono-hud text-[11px] uppercase tracking-widest ${action === "flag"
          ? "border-[#ff3b5c] bg-[#ff3b5c]/15 text-[#ff8aa0] shadow-[0_0_16px_rgba(255,59,92,0.28)]"
          : "border-[var(--hud)]/60 bg-[var(--hud-soft)] crt-text-glow"
          }`}
      >
        {alertText}
      </div>
    </div>
  );
}
