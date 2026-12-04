import { useEffect, useState } from "react";
import { motion } from "motion/react";
import { CheckCircle2, XCircle, RefreshCw, BarChart3, Download } from "lucide-react";
import { apiJson } from "../../utils/apiClient";
import EvidenceAvailabilityBenchmark from "./EvidenceAvailabilityBenchmark";

export function CaseLedgerView({ token, onLog }) {
  const [cases, setCases] = useState([]);
  const [stats, setStats] = useState({});
  const [pendingOnly, setPendingOnly] = useState(true);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  const loadCases = async () => {
    setLoading(true);
    setErr("");
    try {
      const data = await apiJson(`/api/cases?limit=25&pending=${pendingOnly}`, { token });
      const rows = Array.isArray(data.items)
        ? data.items
        : Array.isArray(data.scans)
          ? data.scans
          : data.scans?.items || [];
      setCases(rows);
      setStats(data.stats || {});
    } catch (ex) {
      setErr(ex.message);
      onLog?.([{ level: "alert", line: `[LEDGER ERROR] ${ex.message}` }]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCases();
  }, [pendingOnly, token]);

  const adjudicate = async (id, verdict) => {
    if (!id) return;
    setErr("");
    try {
      await apiJson(`/api/cases/${id}/review`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verdict }),
        token,
      });
      onLog?.([{ level: "ok", line: `[LEDGER] Case #${id} adjudicated as ${verdict.toUpperCase()}` }]);
      loadCases();
    } catch (ex) {
      setErr(`${ex.message} (Verify ARXAI_ANALYST_TOKEN in Key icon if RBAC is active.)`);
      onLog?.([{ level: "alert", line: `[REVIEW DENIED] ${ex.message}` }]);
    }
  };

  const downloadReport = async (id) => {
    if (!id) return;
    setErr("");
    try {
      const report = await apiJson(`/api/cases/${id}/report`, { token });
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `phishguard-case-${id}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (ex) {
      setErr(`Report export failed: ${ex.message}`);
    }
  };

  const totalScans = stats.total ?? Object.values(stats.by_action || {}).reduce((a, b) => a + (Number(b) || 0), 0);
  const flaggedCount = stats.flagged ?? stats.by_action?.flag ?? 0;
  const pendingCount = stats.pending_review ?? stats.awaiting_review ?? 0;
  const chMap = stats.channels || stats.by_channel || {};
  const trackBCount = (chMap.url || 0) + (chMap.qr || 0) + (chMap.page || 0);

  return (
    <div className="crt-panel space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hud)]/30 pb-3">
        <div>
          <div className="font-mono-hud text-[10px] uppercase tracking-widest crt-text-glow">
            PII-MINIMIZED SQLITE OPERATIONAL LEDGER
          </div>
          <h3 className="text-base font-bold text-white">Analyst Case Triage Queue</h3>
        </div>
        <div className="flex items-center gap-2 font-mono-hud text-xs">
          <select
            value={String(pendingOnly)}
            onChange={(e) => setPendingOnly(e.target.value === "true")}
            className="border border-white/20 bg-black/75 px-2.5 py-1 text-white focus:border-[var(--hud)] focus:outline-none"
          >
            <option value="true">Awaiting Review</option>
            <option value="false">All Recorded Cases</option>
          </select>
          <button
            type="button"
            onClick={loadCases}
            className="cursor-pointer inline-flex items-center gap-1 border border-[var(--hud)] px-3 py-1 text-[var(--hud)] hover:bg-[var(--hud)] hover:text-black"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {err && (
        <div className="border border-[#ff3b5c] bg-[#ff3b5c]/15 px-3 py-2 font-mono-hud text-xs text-[#ff9db0]">
          {err}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 font-mono-hud text-xs">
        <div className="border border-white/10 bg-black/50 p-2.5">TOTAL SCANS: <strong>{totalScans}</strong></div>
        <div className="border border-white/10 bg-black/50 p-2.5">FLAGGED: <strong className="text-[#ff4c6a]">{flaggedCount}</strong></div>
        <div className="border border-white/10 bg-black/50 p-2.5">PENDING REVIEW: <strong className="text-amber-300">{pendingCount}</strong></div>
        <div className="border border-white/10 bg-black/50 p-2.5">URL/QR/PAGE: <strong>{trackBCount}</strong></div>
      </div>

      <div className="space-y-2">
        {cases.length === 0 ? (
          <div className="py-8 text-center font-mono-hud text-xs text-[var(--muted)]">
            {err ? "Unable to load ledger cases." : "No cases match current filter. Run a live scan to populate cases."}
          </div>
        ) : (
          cases.map((c) => {
            const cid = c.scan_id ?? c.id;
            const ch = (c.channel || c.kind || "email").toUpperCase();
            const fusionProb = c.scores?.fusion ?? c.fusion_score;
            const mlUrlProb = c.evidence?.ml_assessment?.ml_score;
            const verdict = c.analyst_verdict ?? c.reviewer_verdict;
            const timestamp = c.created ?? c.created_at ?? "";
            return (
              <div key={cid} className="flex flex-wrap items-center justify-between gap-3 border border-white/12 bg-black/60 p-3 font-mono-hud text-xs">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-white font-bold">CASE #{cid}</span>
                    <span className="border border-[var(--hud)]/40 px-1.5 py-0.5 text-[10px] text-[var(--hud)]">{ch}</span>
                    <span className={c.action === "flag" ? "text-[#ff4c6a]" : c.action === "review" ? "text-amber-300" : "text-emerald-400"}>
                      {String(c.action || "unknown").toUpperCase()}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    {fusionProb != null
                      ? `Fusion: ${(fusionProb * 100).toFixed(1)}%`
                      : mlUrlProb != null
                        ? `Track-B ML: ${(mlUrlProb * 100).toFixed(1)}%`
                        : "Score: N/A"}{" "}
                    · Reviewer: {verdict || "unreviewed"} · {timestamp}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => adjudicate(cid, "phishing")}
                    disabled={verdict === "phishing"}
                    className="cursor-pointer inline-flex items-center gap-1 border border-[#ff3b5c]/60 px-2 py-1 text-[11px] text-[#ff8ea0] hover:bg-[#ff3b5c] hover:text-black disabled:opacity-40"
                  >
                    <XCircle className="h-3.5 w-3.5" /> Confirm Phish
                  </button>
                  <button
                    type="button"
                    onClick={() => adjudicate(cid, "benign")}
                    disabled={verdict === "benign"}
                    className="cursor-pointer inline-flex items-center gap-1 border border-emerald-400/50 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-400 hover:text-black disabled:opacity-40"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" /> Mark Benign
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadReport(cid)}
                    className="cursor-pointer inline-flex items-center gap-1 border border-white/25 px-2 py-1 text-[11px] text-slate-300 hover:border-[var(--hud)] hover:text-[var(--hud)]"
                  >
                    <Download className="h-3.5 w-3.5" /> JSON
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

export function BenchmarksView({ benchmarks }) {
  if (!benchmarks) {
    return (
      <div className="crt-panel p-8 text-center font-mono-hud text-xs text-[var(--muted)]">
        Loading verified evaluation artifacts...
      </div>
    );
  }

  const b = benchmarks.benchmarks || {};
  const abl = b.e2_model_ablation || {};
  const adv = b.adversarial_e4_e5_e13?.families || {};
  const e8 = b.e8_adr_preregistered || {};
  const zen = benchmarks.external_zenodo || {};
  const tb = benchmarks.track_b_url || {};
  const man = benchmarks.corpus_manifest || {};

  const zenRec = zen.overall?.metrics?.automatic_recall?.value;
  const zenFpr = zen.overall?.metrics?.false_positive_rate?.value;
  const tbFpr = tb.test_at_threshold?.fpr ?? tb.test_at_1pct_fpr?.fpr;

  const e8Bars = [
    { label: "ADR_neg (Proposed)", val: e8.auroc_adr_neg || 0, highlight: true },
    { label: "SCD Semantic Divergence", val: e8.auroc_scd || 0, highlight: true },
    { label: "B3 2-Pass Occlusion", val: e8.auroc_b3_occlusion || 0 },
    { label: "B1 Low-Region Frac", val: e8.auroc_b1_low_frac || 0 },
    { label: "ADR_abs (Control)", val: e8.auroc_adr_abs || 0 },
  ];

  return (
    <div className="space-y-4">
      <EvidenceAvailabilityBenchmark
        report={benchmarks.evidence_views}
        releaseModelHash={benchmarks.training_report?.model_sha256}
      />

      {/* Top KPI Grid */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 font-mono-hud">
        <div className="crt-panel p-3.5">
          <div className="text-[10px] text-[var(--muted)]">MASTER CORPUS</div>
          <div className="mt-1 text-2xl font-bold crt-text-glow">{man.total_rows?.toLocaleString() ?? "--"}</div>
          <div className="text-[11px] text-slate-400">{man.campaigns?.toLocaleString() ?? "--"} isolated campaigns</div>
        </div>
        <div className="crt-panel p-3.5">
          <div className="text-[10px] text-[var(--muted)]">
            S2 FUSION RECALL ({abl.fusion?.fpr != null ? `${(abl.fusion.fpr * 100).toFixed(2)}% FPR` : "--"})
          </div>
          <div className="mt-1 text-2xl font-bold text-emerald-400">
            {abl.fusion?.recall != null ? `${(abl.fusion.recall * 100).toFixed(2)}%` : "--"}
          </div>
          <div className="text-[11px] text-slate-400">
            Brier={abl.fusion?.brier_test != null ? abl.fusion.brier_test.toFixed(4) : "--"}
          </div>
        </div>
        <div className="crt-panel p-3.5">
          <div className="text-[10px] text-[var(--muted)]">E8 ADR DELTA AUROC</div>
          <div className="mt-1 text-2xl font-bold text-amber-300">
            {e8.delta_auroc_adr_vs_best_baseline != null ? `+${e8.delta_auroc_adr_vs_best_baseline}` : "--"}
          </div>
          <div className="text-[11px] text-slate-400">
            AUROC={e8.auroc_adr_neg ?? "--"} vs B3={e8.auroc_b3_occlusion ?? "--"}
          </div>
        </div>
        <div className="crt-panel p-3.5">
          <div className="text-[10px] text-[var(--muted)]">TRACK-B URL ROC-AUC</div>
          <div className="mt-1 text-2xl font-bold crt-text-glow">{tb.roc_auc != null ? tb.roc_auc.toFixed(4) : "--"}</div>
          <div className="text-[11px] text-slate-400">
            Test FPR={tbFpr != null ? `${(tbFpr * 100).toFixed(2)}%` : "--"} · Zenodo{" "}
            {zenRec != null ? `${(zenRec * 100).toFixed(1)}%` : "--"} Auto-Rec
          </div>
        </div>
      </div>

      {/* Separate Multi-Model S2 Ablation Breakdown */}
      {Object.keys(abl).length > 0 && (
        <div className="crt-panel p-4">
          <div className="mb-3 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            SEPARATE MODEL ABLATION // S2 CAMPAIGN-ISOLATED HOLD-OUT
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 font-mono-hud text-xs">
            {[
              ["text", "TF-IDF Word+Char LR"],
              ["structure", "Structural + BEC LightGBM"],
              ["semantic_bge", "BGE-Small ONNX (384d)"],
              ["scam_expert", "HF Scam Expert INT8"],
              ["fusion", "Convex 4-Model Fusion"],
            ]
              .filter(([k]) => abl[k])
              .map(([key, title]) => {
                const m = abl[key];
                const isFusion = key === "fusion";
                return (
                  <div
                    key={key}
                    className={`border p-2.5 ${isFusion ? "border-[var(--hud)] bg-[var(--hud-soft)]/40" : "border-white/12 bg-black/55"}`}
                  >
                    <div className="flex items-center justify-between text-[11px]">
                      <span className={isFusion ? "font-bold crt-text-glow" : "text-white font-medium"}>{title}</span>
                      <span className="text-emerald-400 font-bold">{(m.recall * 100).toFixed(2)}% Rec</span>
                    </div>
                    <div className="mt-1 text-[10px] text-slate-400">
                      FPR {(m.fpr * 100).toFixed(2)}% · ECE {(m.ece_test ?? 0).toFixed(4)} · Brier {(m.brier_test ?? 0).toFixed(4)}
                    </div>
                  </div>
                );
              })}
          </div>
        </div>
      )}

      {/* E8 ADR Comparison + Adversarial Survival */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="crt-panel p-4">
          <div className="mb-3 flex items-center gap-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            <BarChart3 className="h-4 w-4" />
            <span>E8 PRE-REGISTERED ADR VS BASELINES (AUROC)</span>
          </div>
          <div className="space-y-2.5 font-mono-hud text-xs">
            {e8Bars.map((row) => (
              <div key={row.label} className="space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-200">{row.label}</span>
                  <span className={row.highlight ? "crt-text-glow font-bold" : "text-slate-400"}>{row.val.toFixed(4)}</span>
                </div>
                <div className="h-2 w-full bg-white/10">
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${Math.round(row.val * 100)}%` }}
                    transition={{ duration: 0.65, ease: [0.16, 1, 0.3, 1] }}
                    className={`h-full ${row.highlight ? "bg-[var(--hud)]" : "bg-slate-500"}`}
                  />
                </div>
              </div>
            ))}
          </div>
          <div className="mt-3 border-t border-white/10 pt-2 font-mono-hud text-[11px] text-emerald-300">
            External Zenodo Overall Recall (after triage):{" "}
            {zenRec != null ? `${(zenRec * 100).toFixed(1)}%` : "--"} ·{" "}
            {zenFpr != null ? `${(zenFpr * 100).toFixed(1)}%` : "--"} Benign FPR · Zero Holdout Overlap
          </div>
        </div>

        <div className="crt-panel p-4">
          <div className="mb-3 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            E4/E5/E13 ADVERSARIAL ROBUST RECALL BY ATTACK SUITE
          </div>
          <div className="space-y-2 font-mono-hud text-xs">
            {Object.entries(adv).map(([name, m]) => (
              <div key={name} className="space-y-0.5">
                <div className="flex justify-between text-[11px]">
                  <span className="text-slate-200">{name}</span>
                  <span className={m.robust_recall_arxai >= 0.9 ? "text-emerald-400" : "text-amber-300"}>
                    Recall {(m.robust_recall_arxai * 100).toFixed(1)}% (ASR {(m.asr_arxai_hardened * 100).toFixed(1)}%)
                  </span>
                </div>
                <div className="h-1.5 w-full bg-white/10">
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${Math.round(m.robust_recall_arxai * 100)}%` }}
                    transition={{ duration: 0.6 }}
                    className={`h-full ${m.robust_recall_arxai >= 0.9 ? "bg-emerald-400" : "bg-amber-400"}`}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
