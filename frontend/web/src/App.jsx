import { useEffect, useState } from "react";
import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { Shield, TerminalSquare, KeyRound, Layers, ArrowRight, ArrowLeft, Cpu, Lock, Activity } from "lucide-react";
import PixelDefenderGame from "./components/arcade/PixelDefenderGame";
import HudWireframeScanner from "./components/three/HudWireframeScanner";
import HudRingScanner from "./components/three/HudRingScanner";
import SegmentedGaugeRail from "./components/hud/SegmentedGaugeRail";
import TerminalOutputWindow from "./components/hud/TerminalOutputWindow";
import EmailXaiInspector from "./components/hud/EmailXaiInspector";
import AttackLabView from "./components/views/AttackLabView";
import MultiChannelView from "./components/views/MultiChannelView";
import { BenchmarksView, CaseLedgerView } from "./components/views/CasesBenchmarksViews";
import { apiJson, consumeSse } from "./utils/apiClient";

const TABS = [
  { id: "scan", label: "SCAN HUD" },
  { id: "lab", label: "ADVERSARIAL LAB" },
  { id: "multichannel", label: "URL / QR / DOM" },
  { id: "cases", label: "LEDGER" },
  { id: "benchmarks", label: "BENCHMARKS" },
];

function resolveRouteFromLocation() {
  if (typeof window === "undefined") return { page: "landing", tab: "scan" };
  const p = window.location.pathname.toLowerCase();
  const hash = window.location.hash.replace(/^#/, "").toLowerCase();
  if (p.startsWith("/console") || hash === "hud-console" || TABS.some((t) => t.id === hash)) {
    const matchedTab = TABS.find((t) => t.id === hash)?.id || "scan";
    return { page: "console", tab: matchedTab };
  }
  return { page: "landing", tab: "scan" };
}

export default function App() {
  const initial = resolveRouteFromLocation();
  const [page, setPage] = useState(initial.page); // "landing" | "console"
  const [activeTab, setActiveTab] = useState(initial.tab);
  const [hudTheme, setHudTheme] = useState("destiny"); // "destiny" | "hadrian"
  const [token, setToken] = useState("");
  const [showTokenBar, setShowTokenBar] = useState(false);

  const [health, setHealth] = useState(null);
  const [presets, setPresets] = useState([]);
  const [benchmarks, setBenchmarks] = useState(null);

  const [rawInput, setRawInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState("");
  const [termLines, setTermLines] = useState([]);

  const navigate = (nextPage, nextTab = activeTab) => {
    setPage(nextPage);
    if (nextTab) setActiveTab(nextTab);
    const url = nextPage === "console" ? `/console${nextTab && nextTab !== "scan" ? `#${nextTab}` : ""}` : "/";
    try {
      window.history.pushState({ page: nextPage, tab: nextTab }, "", url);
    } catch { }
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  useEffect(() => {
    const onPop = () => {
      const r = resolveRouteFromLocation();
      setPage(r.page);
      setActiveTab(r.tab);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-hud-theme", hudTheme);
  }, [hudTheme]);

  useEffect(() => {
    let cancelled = false;
    let pollTimer;

    const hydrate = async () => {
      const h = await apiJson("/api/health", { token }).catch(() => null);
      if (cancelled) return;
      if (h) setHealth(h);

      if (h?.mlEngine?.online) {
        const [pr, bm] = await Promise.all([
          apiJson("/api/presets", { token }).catch(() => []),
          apiJson("/api/benchmarks", { token }).catch(() => null),
        ]);
        if (cancelled) return;
        if (Array.isArray(pr) && pr.length) {
          setPresets(pr);
          setRawInput((prev) => prev || pr[0].raw);
        }
        if (bm) setBenchmarks(bm);
      } else {
        pollTimer = setTimeout(hydrate, 2500);
      }
    };

    hydrate();
    return () => {
      cancelled = true;
      clearTimeout(pollTimer);
    };
  }, [token]);

  const pushTerminalLines = (items) => {
    setTermLines((prev) => [...prev.slice(-160), ...items]);
  };

  const runStreamingScan = async (msgRaw) => {
    const payload = (msgRaw ?? rawInput).trim();
    if (!payload || payload.length < 4) {
      setScanError("Provide email headers or at least a short message body (>=4 chars) before scanning.");
      return;
    }
    navigate("console", "scan");
    setScanning(true);
    setScanProgress(6);
    setScanError("");
    pushTerminalLines([{ level: "cmd", line: `$ scan --stream --bytes=${payload.length}` }]);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 32000);
    let receivedResult = false;
    let receivedErr = "";

    try {
      await consumeSse("/api/scan-stream", {
        method: "POST",
        headers: { "Content-Type": "message/rfc822" },
        body: payload,
        token,
        signal: controller.signal,
        onEvent: (evt, data) => {
          if (evt === "stage") setScanProgress(data.progress || 0);
          else if (evt === "log") pushTerminalLines([{ level: data.level || "info", line: data.line }]);
          else if (evt === "result") {
            receivedResult = true;
            setScanProgress(100);
            setScanResult(data);
          } else if (evt === "error") {
            receivedErr = data.detail || "Inference error";
          }
        },
      });

      if (!receivedResult && !receivedErr) {
        const direct = await apiJson("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "message/rfc822" },
          body: payload,
          token,
          signal: controller.signal,
        });
        receivedResult = true;
        setScanProgress(100);
        setScanResult(direct);
        const fusionScore = direct.scores?.fusion;
        const scoreText = Number.isFinite(fusionScore) ? `${(fusionScore * 100).toFixed(2)}%` : "unavailable";
        pushTerminalLines([
          {
            level: direct.action === "flag" ? "alert" : "ok",
            line: `[VERDICT] action=${direct.action.toUpperCase()} | fusion=${scoreText} | latency=${direct.latency_ms}ms`,
          },
        ]);
      }

      if (receivedErr) {
        setScanError(receivedErr);
        pushTerminalLines([{ level: "alert", line: `[SCAN ERROR] ${receivedErr}` }]);
      }
    } catch (err) {
      const msg = err.name === "AbortError" ? "Scan timed out (ensure Node & Python ML service are running)." : err.message;
      setScanError(msg);
      pushTerminalLines([{ level: "alert", line: `[SCAN FAILED] ${msg}` }]);
    } finally {
      clearTimeout(timer);
      setScanning(false);
    }
  };

  const mlReady = health?.mlEngine?.online;
  const modelInfo = health?.mlEngine?.model;
  const bSummary = benchmarks?.benchmarks?.e2_model_ablation?.fusion;
  const e8Summary = benchmarks?.benchmarks?.e8_adr_preregistered;
  const tbSummary = benchmarks?.track_b_url;
  const unicodeBlockPct = benchmarks?.benchmarks?.adversarial_e4_e5_e13?.families?.ASCII_Smuggling_PI
    ? `${((1 - benchmarks.benchmarks.adversarial_e4_e5_e13.families.ASCII_Smuggling_PI.asr_arxai_hardened) * 100).toFixed(1)}%`
    : "--";

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen flex flex-col">
        {/* Global Top Navigation Bar (2-Page Switcher) */}
        <header className="sticky top-0 z-40 border-b border-white/10 bg-[#06070d]/90 backdrop-blur-md">
          <div className="mx-auto flex max-w-[1400px] items-center justify-between px-4 py-3 sm:px-6">
            <button
              type="button"
              onClick={() => navigate("landing")}
              className="cursor-pointer flex items-center gap-2.5 text-left text-white"
            >
              <span className="flex h-8 w-8 items-center justify-center border border-[var(--hud)] bg-[var(--hud-soft)] font-mono-hud text-sm font-bold crt-text-glow">
                AR
              </span>
              <div>
                <div className="text-sm font-bold tracking-tight">AR-XAI PHISHGUARD</div>
                <div className="font-mono-hud text-[10px] text-[var(--muted)]">
                  NODE.JS + REACT 3D HUD · PYTHON ML CORE
                </div>
              </div>
            </button>

            <nav className="flex items-center gap-1 sm:gap-2 font-mono-hud text-xs">
              <button
                type="button"
                onClick={() => navigate("landing")}
                className={`cursor-pointer px-3 py-1.5 transition ${page === "landing"
                  ? "bg-[var(--hud)] text-black font-bold"
                  : "text-slate-300 hover:bg-white/5 hover:text-[var(--hud)]"
                  }`}
              >
                01. LANDING
              </button>
              <button
                type="button"
                onClick={() => navigate("console", activeTab)}
                className={`cursor-pointer px-3 py-1.5 transition ${page === "console"
                  ? "bg-[var(--hud)] text-black font-bold shadow-[0_0_16px_var(--hud-glow)]"
                  : "border border-[var(--hud)]/45 text-[var(--hud)] hover:bg-[var(--hud-soft)]"
                  }`}
              >
                02. DEFENSE CONSOLE
              </button>
            </nav>

            <div className="flex items-center gap-2 font-mono-hud text-[11px]">
              <span
                className={`hidden md:inline-flex items-center gap-1.5 border px-2.5 py-1 ${mlReady
                  ? "border-emerald-400/45 bg-emerald-400/10 text-emerald-300"
                  : "border-amber-400/50 bg-amber-400/10 text-amber-300"
                  }`}
              >
                <span className={`h-2 w-2 rounded-full ${mlReady ? "bg-emerald-400" : "bg-amber-400"}`} />
                {mlReady ? "ML ENGINE ONLINE" : "ML ENGINE OFFLINE"}
              </span>

              <button
                type="button"
                onClick={() => setHudTheme((t) => (t === "destiny" ? "hadrian" : "destiny"))}
                className="cursor-pointer hidden sm:inline-flex items-center gap-1 border border-[var(--hud)]/50 bg-[var(--hud-soft)] px-2.5 py-1 text-[var(--hud)] hover:brightness-110"
              >
                <Layers className="h-3 w-3" />
                {hudTheme === "destiny" ? "CRT AMBER" : "CORAL NOIR"}
              </button>

              <button
                type="button"
                onClick={() => setShowTokenBar((v) => !v)}
                aria-label="Toggle Bearer Token Input"
                className="cursor-pointer border border-white/20 p-1.5 text-slate-300 hover:border-[var(--hud)] hover:text-[var(--hud)]"
              >
                <KeyRound className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {showTokenBar && (
            <div className="border-t border-white/10 bg-black/80 px-4 py-2">
              <div className="mx-auto flex max-w-[1400px] items-center gap-3 font-mono-hud text-xs">
                <span className="text-[var(--muted)]">OPTIONAL RBAC BEARER TOKEN:</span>
                <input
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Enter ARXAI_SCAN_TOKEN or ARXAI_ANALYST_TOKEN..."
                  className="max-w-md flex-1 border border-white/20 bg-black px-2.5 py-1 text-white focus:border-[var(--hud)] focus:outline-none"
                />
              </div>
            </div>
          )}
        </header>

        {/* Two Dedicated Views */}
        <AnimatePresence mode="wait">
          {page === "landing" ? (
            /* ================================================================ */
            /* PAGE 1: CLEAN EDITORIAL LANDING PAGE + PLAYABLE PIXEL GAME       */
            /* ================================================================ */
            <motion.section
              key="page-landing"
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -12 }}
              transition={{ duration: 0.32, ease: [0.16, 1, 0.3, 1] }}
              className="mx-auto flex w-full max-w-[1400px] flex-1 flex-col justify-center gap-10 px-4 py-10 sm:px-6"
            >
              <div className="grid items-center gap-10 lg:grid-cols-12">
                <div className="space-y-6 lg:col-span-6">
                  <div className="inline-flex items-center gap-2 border border-[var(--hud)]/45 bg-[var(--hud-soft)] px-3 py-1 font-mono-hud text-[11px] uppercase tracking-widest text-[var(--hud)]">
                    <Shield className="h-3.5 w-3.5" />
                    <span>Adversarial Robustness + Explainable AI Platform</span>
                  </div>

                  <h1 className="text-4xl font-bold leading-[1.05] tracking-tight text-white sm:text-5xl lg:text-6xl">
                    Defending from the{" "}
                    <span className="bracket-word text-white">outside</span> in
                  </h1>

                  <p className="max-w-xl text-sm leading-relaxed text-slate-300 sm:text-base">
                    Node.js &amp; React Cyber-Defense Suite powered by 4 clean separate email models:{" "}
                    <span className="text-white font-medium">BGE-Small Semantic ONNX</span>,{" "}
                    <span className="text-white font-medium">HF Scam-Expert DeBERTa INT8</span>,{" "}
                    <span className="text-white font-medium">Structural LightGBM SHAP</span>, and{" "}
                    <span className="text-white font-medium">TF-IDF Word+Char LR</span> plus{" "}
                    <span className="text-white font-medium">Track-B URLBERT+LightGBM</span>.
                  </p>

                  <div className="flex flex-wrap items-center gap-3">
                    <motion.button
                      type="button"
                      whileHover={{ scale: 1.02 }}
                      whileTap={{ scale: 0.97 }}
                      onClick={() => navigate("console", "scan")}
                      className="cursor-pointer inline-flex items-center gap-2 bg-[var(--hud)] px-6 py-3 font-mono-hud text-xs font-bold uppercase tracking-wider text-black shadow-[0_0_24px_var(--hud-glow)]"
                    >
                      <TerminalSquare className="h-4 w-4" />
                      Launch Defense Console
                      <ArrowRight className="h-4 w-4" />
                    </motion.button>

                    <button
                      type="button"
                      disabled={!mlReady && !rawInput}
                      onClick={() => runStreamingScan(rawInput || presets[0]?.raw)}
                      className="cursor-pointer inline-flex items-center gap-2 border border-white/25 bg-white/5 px-5 py-3 font-mono-hud text-xs uppercase text-white transition hover:border-[var(--hud)] hover:text-[var(--hud)] disabled:opacity-45"
                    >
                      Scan Sample Preset
                    </button>
                  </div>

                  {/* Verified Metric Strip */}
                  <div className="grid grid-cols-2 gap-4 pt-2 sm:grid-cols-4 font-mono-hud">
                    <div className="border-l-2 border-[var(--hud)] pl-3">
                      <div className="text-xl font-bold text-white">
                        {bSummary?.recall != null ? `${(bSummary.recall * 100).toFixed(2)}%` : "--"}
                      </div>
                      <div className="text-[10px] text-[var(--muted)]">S2 FUSION RECALL</div>
                    </div>
                    <div className="border-l-2 border-[var(--hud)] pl-3">
                      <div className="text-xl font-bold text-white">{unicodeBlockPct}</div>
                      <div className="text-[10px] text-[var(--muted)]">UNICODE EVASION BLOCKED</div>
                    </div>
                    <div className="border-l-2 border-[var(--hud)] pl-3">
                      <div className="text-xl font-bold text-white">
                        {e8Summary?.auroc_adr_neg != null ? e8Summary.auroc_adr_neg : "--"}
                      </div>
                      <div className="text-[10px] text-[var(--muted)]">E8 ADR_NEG AUROC</div>
                    </div>
                    <div className="border-l-2 border-[var(--hud)] pl-3">
                      <div className="text-xl font-bold text-white">
                        {tbSummary?.roc_auc != null ? tbSummary.roc_auc.toFixed(4) : "--"}
                      </div>
                      <div className="text-[10px] text-[var(--muted)]">TRACK-B URL ROC-AUC</div>
                    </div>
                  </div>
                </div>

                <div className="lg:col-span-6">
                  <PixelDefenderGame theme={hudTheme} threatActive={scanResult?.action === "flag"} />
                </div>
              </div>

              {/* Clean 3-Card Workspace Entry Strip */}
              <div className="grid gap-4 md:grid-cols-3">
                {[
                  {
                    num: "01",
                    tab: "scan",
                    icon: Cpu,
                    title: "3D HUD & Typing Terminal",
                    desc: "Inspect raw emails across BGE-Small, DeBERTa INT8, TreeSHAP & ADR telemetry inside the interactive CRT shell.",
                  },
                  {
                    num: "02",
                    tab: "lab",
                    icon: Lock,
                    title: "Adversarial Evasion Lab",
                    desc: "Stress-test Cyrillic homoglyphs, U+E0000 tags, BiDi overrides, good-word stuffing & counterfactuals.",
                  },
                  {
                    num: "03",
                    tab: "multichannel",
                    icon: Activity,
                    title: "Track-B URL, QR & Benchmarks",
                    desc: "Score malicious domains & Quishing QR images or inspect verified E1–E8 & Zenodo external results.",
                  },
                ].map((c) => {
                  const Icon = c.icon;
                  return (
                    <button
                      key={c.num}
                      type="button"
                      onClick={() => navigate("console", c.tab)}
                      className="cursor-pointer crt-panel group flex flex-col justify-between p-4 text-left transition hover:border-[var(--hud)]"
                    >
                      <div>
                        <div className="flex items-center justify-between font-mono-hud text-xs text-[var(--hud)]">
                          <span>MODULE // {c.num}</span>
                          <Icon className="h-4 w-4 transition group-hover:translate-x-0.5" />
                        </div>
                        <h3 className="mt-2 text-base font-bold text-white">{c.title}</h3>
                        <p className="mt-1 text-xs leading-relaxed text-slate-400">{c.desc}</p>
                      </div>
                      <div className="mt-3 font-mono-hud text-[11px] uppercase text-[var(--hud)]">
                        Open Module &rarr;
                      </div>
                    </button>
                  );
                })}
              </div>
            </motion.section>
          ) : (
            /* ================================================================ */
            /* PAGE 2: DEDICATED DEFENSE CONSOLE & ALL MAJOR COMPONENTS          */
            /* ================================================================ */
            <motion.main
              key="page-console"
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -12 }}
              transition={{ duration: 0.3, ease: [0.16, 1, 0.3, 1] }}
              className="mx-auto w-full max-w-[1400px] flex-1 px-3 py-5 sm:px-6"
            >
              <div className="crt-chassis p-2.5 sm:p-4">
                {/* Top HUD Menu Bar */}
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border border-[var(--hud)]/55 bg-black/80 px-2.5 py-1.5 font-mono-hud text-xs uppercase tracking-widest">
                  <div className="flex flex-wrap items-center gap-1 sm:gap-2">
                    <button
                      type="button"
                      onClick={() => navigate("landing")}
                      className="cursor-pointer inline-flex items-center gap-1 border border-white/20 px-2 py-1 text-[11px] text-slate-300 hover:border-[var(--hud)] hover:text-white"
                    >
                      <ArrowLeft className="h-3 w-3" /> HOME
                    </button>
                    {TABS.map((t) => {
                      const active = activeTab === t.id;
                      return (
                        <button
                          key={t.id}
                          type="button"
                          onClick={() => navigate("console", t.id)}
                          className={`cursor-pointer px-2.5 py-1 transition ${active
                            ? "bg-[var(--hud)] text-black font-bold shadow-[0_0_12px_var(--hud-glow)]"
                            : "text-[var(--hud)]/85 hover:bg-[var(--hud-soft)] hover:text-white"
                            }`}
                        >
                          {t.label}
                        </button>
                      );
                    })}
                  </div>

                  <div className="hidden items-center gap-3 text-[10px] text-[var(--muted)] lg:flex">
                    <span>NODE {health?.node?.runtime || "v24"}</span>
                    <span>ONNX: {modelInfo?.has_transformer ? "INT8" : "CLASSICAL"}</span>
                    <span>TRACK-B: {modelInfo?.has_track_b_url ? "READY" : "OFF"}</span>
                  </div>
                </div>

                {/* Console Active Module */}
                <AnimatePresence mode="wait">
                  {activeTab === "scan" && (
                    <motion.div
                      key="tab-scan"
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.2 }}
                      className="space-y-4"
                    >
                      <div className="grid gap-3 lg:grid-cols-12">
                        <div className="lg:col-span-3">
                          <SegmentedGaugeRail scanResult={scanResult} scanning={scanning} modelInfo={modelInfo} />
                        </div>

                        <div className="lg:col-span-5">
                          <HudWireframeScanner
                            scanning={scanning}
                            progress={scanProgress}
                            scanResult={scanResult}
                            theme={hudTheme}
                            modelInfo={modelInfo}
                          />
                        </div>

                        <div className="lg:col-span-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-1">
                          <TerminalOutputWindow
                            externalLines={termLines}
                            scanResult={scanResult}
                            benchmarks={benchmarks}
                            token={token}
                            webPytestEnabled={Boolean(health?.node?.webPytestEnabled)}
                          />
                        </div>
                      </div>

                      <div className="grid gap-3 lg:grid-cols-12">
                        <div className="lg:col-span-3">
                          <HudRingScanner
                            scanning={scanning}
                            action={scanResult?.action}
                            theme={hudTheme}
                          />
                        </div>

                        <div className="lg:col-span-9">
                          <EmailXaiInspector
                            presets={presets}
                            rawInput={rawInput}
                            setRawInput={setRawInput}
                            scanning={scanning}
                            onRunScan={runStreamingScan}
                            scanResult={scanResult}
                            scanError={scanError}
                          />
                        </div>
                      </div>
                    </motion.div>
                  )}

                  {activeTab === "lab" && (
                    <motion.div
                      key="tab-lab"
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.2 }}
                    >
                      <AttackLabView token={token} onLog={pushTerminalLines} />
                    </motion.div>
                  )}

                  {activeTab === "multichannel" && (
                    <motion.div
                      key="tab-multichannel"
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.2 }}
                    >
                      <MultiChannelView token={token} onLog={pushTerminalLines} benchmarks={benchmarks} />
                    </motion.div>
                  )}

                  {activeTab === "cases" && (
                    <motion.div
                      key="tab-cases"
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.2 }}
                    >
                      <CaseLedgerView token={token} onLog={pushTerminalLines} />
                    </motion.div>
                  )}

                  {activeTab === "benchmarks" && (
                    <motion.div
                      key="tab-benchmarks"
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.2 }}
                    >
                      <BenchmarksView benchmarks={benchmarks} />
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            </motion.main>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
