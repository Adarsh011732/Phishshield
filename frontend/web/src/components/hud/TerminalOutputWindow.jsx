import { useEffect, useRef, useState } from "react";
import { Play, Terminal, Trash2 } from "lucide-react";
import { consumeSse } from "../../utils/apiClient";

const BOOT_SEQUENCE = [
  { level: "cmd", line: "AR-XAI CYBER DEFENSE TERMINAL // SHELL READY" },
  { level: "info", line: "> Initializing Node.js Full-Stack Orchestrator + SSE Event Bus..." },
  { level: "info", line: "> Loading 4 Separate Email Models [TF-IDF + LightGBM SHAP + BGE-Small ONNX + HF ScamExpert INT8] + Track-B URLBERT..." },
  { level: "ok", line: "> Ready for live scan streaming or type 'diagnostics', 'benchmarks', or 'clear' below." },
];

const LEVEL_STYLES = {
  cmd: "text-white font-semibold",
  info: "text-[#f2aa82]",
  ok: "text-[#2be49d]",
  warn: "text-[#ffbe3b]",
  alert: "text-[#ff4c6a] font-semibold",
};

/**
 * Interactive CRT Terminal Window with authentic character-by-character typewriter buffer,
 * real SSE diagnostic/pytest runner, CLI input, and Destiny-framed RECOMMENDED ACTION output box.
 */
export default function TerminalOutputWindow({
  externalLines = [],
  scanResult = null,
  benchmarks = null,
  token = "",
  webPytestEnabled = false,
}) {
  const [renderedLines, setRenderedLines] = useState([]);
  const [typingLine, setTypingLine] = useState(null); // { level, text, idx }
  const [cliInput, setCliInput] = useState("");
  const [runningStream, setRunningStream] = useState(false);

  const queueRef = useRef([...BOOT_SEQUENCE]);
  const lastExternalCount = useRef(0);
  const scrollRef = useRef(null);

  // Enqueue new incoming lines pushed by live SSE scans
  useEffect(() => {
    if (externalLines.length > lastExternalCount.current) {
      const fresh = externalLines.slice(lastExternalCount.current);
      lastExternalCount.current = externalLines.length;
      queueRef.current.push(...fresh);
    } else if (externalLines.length === 0) {
      lastExternalCount.current = 0;
    }
  }, [externalLines]);

  // Real-time typewriter pump
  useEffect(() => {
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const timer = setInterval(() => {
      if (reduced) {
        if (queueRef.current.length > 0) {
          const all = queueRef.current.splice(0, queueRef.current.length);
          setRenderedLines((prev) => [...prev.slice(-140), ...all]);
        }
        return;
      }

      setTypingLine((cur) => {
        if (!cur) {
          const next = queueRef.current.shift();
          if (!next) return null;
          return { level: next.level || "info", full: next.line || "", shown: next.line ? next.line.slice(0, 2) : "" };
        }
        if (cur.shown.length < cur.full.length) {
          const step = cur.full.length > 80 ? 4 : 2;
          return { ...cur, shown: cur.full.slice(0, cur.shown.length + step) };
        }
        setRenderedLines((prev) => [...prev.slice(-140), { level: cur.level, line: cur.full }]);
        const next = queueRef.current.shift();
        return next ? { level: next.level || "info", full: next.line || "", shown: "" } : null;
      });
    }, 16);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [renderedLines, typingLine]);

  const enqueueLines = (items) => {
    queueRef.current.push(...items);
  };

  const runLiveStream = async (mode) => {
    if (runningStream) return;
    setRunningStream(true);
    try {
      await consumeSse(`/api/terminal/stream?mode=${encodeURIComponent(mode)}`, {
        token,
        onEvent: (evt, payload) => {
          if (evt === "line" && payload?.line) {
            enqueueLines([{ level: payload.level || "info", line: payload.line }]);
          }
        },
      });
    } catch (err) {
      enqueueLines([{ level: "alert", line: `[STREAM ERROR] ${err.message}` }]);
    } finally {
      setRunningStream(false);
    }
  };

  const handleCliSubmit = (e) => {
    e.preventDefault();
    const cmd = cliInput.trim().toLowerCase();
    if (!cmd) return;
    setCliInput("");
    enqueueLines([{ level: "cmd", line: `$ ${cmd}` }]);

    if (cmd === "clear") {
      queueRef.current = [];
      setTypingLine(null);
      setRenderedLines([]);
      return;
    }
    if (cmd === "diagnostics" || cmd === "diag" || cmd === "test") {
      runLiveStream("diagnostics");
      return;
    }
    if (cmd === "pytest") {
      runLiveStream("pytest");
      return;
    }
    if (cmd === "benchmarks") {
      const b = benchmarks?.benchmarks;
      const zenRec = benchmarks?.external_zenodo?.overall?.metrics?.automatic_recall?.value;
      const zenFpr = benchmarks?.external_zenodo?.overall?.metrics?.false_positive_rate?.value;
      if (!b) {
        enqueueLines([{ level: "warn", line: "> Benchmarks not loaded yet." }]);
      } else {
        enqueueLines([
          { level: "ok", line: `> S2 Grouped Recall@1%FPR: ${(b.e1_split_ladder?.S2_grouped?.recall_1pct_fpr * 100 || 0).toFixed(2)}%` },
          { level: "ok", line: `> E8 ADR_neg AUROC: ${b.e8_adr_preregistered?.auroc_adr_neg} (vs B3=${b.e8_adr_preregistered?.auroc_b3_occlusion})` },
          {
            level: "ok",
            line: `> Zenodo Auto-Recall: ${zenRec != null ? `${(zenRec * 100).toFixed(1)}%` : "--"} (${zenFpr != null ? `${(zenFpr * 100).toFixed(1)}%` : "--"} FPR) | Track-B URL ROC-AUC: ${benchmarks?.track_b_url?.roc_auc != null ? benchmarks.track_b_url.roc_auc.toFixed(4) : "--"}`,
          },
        ]);
      }
      return;
    }
    enqueueLines([
      { level: "info", line: "> Commands: 'diagnostics' (live E2E probes), 'benchmarks', 'clear'" },
    ]);
  };

  // Build Destiny "RECOMMENDED ACTION:" items cleanly from real XAI outputs
  const actions = [];
  if (scanResult) {
    if (scanResult.action === "flag") {
      actions.push("Quarantine message & isolate outbound CTA domains");
    } else if (scanResult.action === "review") {
      actions.push("Route to SOC analyst queue (branch disagreement detected)");
    } else {
      actions.push("Release cleanly — signature within calibrated safe bounds");
    }
    if (scanResult.drift_telemetry?.stuffing_suspected) {
      actions.push(`Inspect trailing S_low padding (ADR=${scanResult.drift_telemetry.adr_neg})`);
    }
    if (scanResult.counterfactual?.edits?.length) {
      actions.push(`Top counterfactual lever: ${scanResult.counterfactual.edits[0].description}`);
    } else if (scanResult.structural_drivers?.[0]) {
      actions.push(`Primary driver: ${scanResult.structural_drivers[0].feature} (${scanResult.structural_drivers[0].direction})`);
    }
  } else {
    actions.push("Select preset or paste .eml to trigger live scan");
    actions.push("Run [LIVE DIAGNOSTICS] to verify Node -> Python pipeline");
    actions.push("Switch HUD tabs to test adversarial evasion resilience");
  }

  const sc = scanResult?.scores || {};

  return (
    <div className="crt-panel flex flex-col justify-between gap-2.5 p-3">
      {/* Terminal Header + Stream Runners */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--hud)]/35 pb-2">
        <div className="flex items-center gap-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
          <Terminal className="h-3.5 w-3.5" />
          <span>THREAT BATTLE REPORT &amp; LIVE SHELL</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 font-mono-hud text-[10px]">
          <button
            type="button"
            disabled={runningStream}
            onClick={() => runLiveStream("diagnostics")}
            className="cursor-pointer inline-flex items-center gap-1 border border-[var(--hud)]/60 bg-[var(--hud-soft)] px-2 py-1 uppercase text-[var(--hud)] transition hover:bg-[var(--hud)] hover:text-black disabled:opacity-50"
          >
            <Play className="h-2.5 w-2.5" />
            {runningStream ? "STREAMING..." : "RUN DIAGNOSTICS"}
          </button>
          {webPytestEnabled && (
            <button
              type="button"
              disabled={runningStream}
              onClick={() => runLiveStream("pytest")}
              className="cursor-pointer border border-white/25 bg-white/5 px-2 py-1 uppercase text-white/85 transition hover:border-[var(--hud)] hover:text-[var(--hud)] disabled:opacity-50"
            >
              RUN PYTEST
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              queueRef.current = [];
              setTypingLine(null);
              setRenderedLines([]);
            }}
            aria-label="Clear terminal log"
            className="cursor-pointer border border-white/20 p-1 text-white/60 hover:border-[var(--hud)] hover:text-[var(--hud)]"
          >
            <Trash2 className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Compact Numeric Verdict Tally (inspired by DRONES DESTROYED / CASUALTIES grid) */}
      <div className="grid grid-cols-3 gap-2 border-b border-[var(--hud)]/25 pb-2 font-mono-hud text-[11px] uppercase">
        <div>
          <span className="text-[var(--muted)]">FUSION: </span>
          <span className="crt-text-glow font-semibold">{scanResult ? `${(sc.fusion * 100).toFixed(1)}%` : "--"}</span>
        </div>
        <div>
          <span className="text-[var(--muted)]">ADR_NEG: </span>
          <span className="text-amber-300 font-semibold">{scanResult ? scanResult.drift_telemetry?.adr_neg : "--"}</span>
        </div>
        <div>
          <span className="text-[var(--muted)]">LATENCY: </span>
          <span className="text-emerald-300 font-semibold">{scanResult ? `${scanResult.latency_ms}ms` : "--"}</span>
        </div>
      </div>

      {/* Real-time Typing Terminal Viewport */}
      <div
        ref={scrollRef}
        className="h-44 overflow-y-auto bg-black/75 p-2.5 font-mono-hud text-[11px] leading-relaxed border border-[var(--hud)]/25"
      >
        {renderedLines.map((item, i) => (
          <div key={i} className={`whitespace-pre-wrap break-words ${LEVEL_STYLES[item.level] || LEVEL_STYLES.info}`}>
            {item.line}
          </div>
        ))}
        {typingLine && (
          <div className={`whitespace-pre-wrap break-words ${LEVEL_STYLES[typingLine.level] || LEVEL_STYLES.info}`}>
            {typingLine.shown}
            <span className="hud-cursor ml-0.5" />
          </div>
        )}
        {!typingLine && (
          <div className="text-[var(--hud)] mt-0.5">
            root@ar-xai-node:~$ <span className="hud-cursor" />
          </div>
        )}
      </div>

      {/* Interactive CLI Prompt */}
      <form onSubmit={handleCliSubmit} className="flex items-center gap-2 border border-[var(--hud)]/35 bg-black/70 px-2.5 py-1">
        <span className="font-mono-hud text-xs text-[var(--hud)]">$</span>
        <input
          value={cliInput}
          onChange={(e) => setCliInput(e.target.value)}
          placeholder="Type 'diagnostics', 'pytest', 'benchmarks', or 'clear'..."
          className="w-full bg-transparent font-mono-hud text-xs text-white placeholder:text-white/35 focus:outline-none"
        />
      </form>

      {/* Framed RECOMMENDED ACTION Box */}
      <div className="border border-[var(--hud)]/65 bg-[var(--hud-soft)]/50 p-2.5 font-mono-hud text-[11px]">
        <div className="mb-1 text-[10px] uppercase tracking-widest text-[var(--hud)] font-semibold">
          RECOMMENDED ACTION:
        </div>
        <ul className="space-y-0.5 text-[#ffd9be]">
          {actions.slice(0, 3).map((act, idx) => (
            <li key={idx} className="truncate" title={act}>
              &gt; {act}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
