import { useState } from "react";
import { motion, AnimatePresence } from "motion/react";
import { FileUp, ShieldAlert, ShieldCheck, Sparkles, AlertTriangle } from "lucide-react";

/**
 * Interactive Email Composer, Presets, Token Heatmap Tooltip Inspector, TreeSHAP Drivers & Counterfactuals.
 */
export default function EmailXaiInspector({
  presets = [],
  rawInput,
  setRawInput,
  scanning,
  onRunScan,
  scanResult,
  scanError,
}) {
  const [hoveredTok, setHoveredTok] = useState(null);
  const [uploadNotice, setUploadNotice] = useState("");

  const handleFile = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadNotice("");
    if (file.size > 1_500_000) {
      setUploadNotice(`File "${file.name}" exceeds the 1.5 MB text composer limit.`);
      return;
    }
    const text = await file.text();
    setRawInput(text);
  };

  const verdict = scanResult?.action;
  const evidence = scanResult?.evidence;
  const fusionScore = scanResult?.scores?.fusion;
  const hasScore = Number.isFinite(fusionScore);

  return (
    <div className="space-y-4">
      {/* Compose + Presets Bar */}
      <div className="crt-panel p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="font-mono-hud text-[10px] uppercase tracking-widest text-[var(--hud)]">
              TRACK A // RAW RFC822 MESSAGE COMPOSER &amp; LIVE UPLOAD
            </div>
            <h3 className="text-base font-bold text-white">Submit Message or Attack Preset</h3>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {presets.map((p) => (
              <motion.button
                key={p.id}
                type="button"
                whileTap={{ scale: 0.96 }}
                onClick={() => {
                  setRawInput(p.raw);
                  onRunScan(p.raw);
                }}
                className="cursor-pointer border border-[var(--hud)]/45 bg-[var(--hud-soft)] px-2.5 py-1 font-mono-hud text-[11px] text-[#ffd7be] transition hover:border-[var(--hud)] hover:bg-[var(--hud)] hover:text-black"
                title={p.title}
              >
                {p.tag}
              </motion.button>
            ))}
          </div>
        </div>

        <textarea
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          rows={5}
          spellCheck={false}
          placeholder="Paste raw email headers + body or click a preset above..."
          className="w-full border border-[var(--hud)]/35 bg-black/75 p-3 font-mono-hud text-xs text-slate-200 placeholder:text-slate-500 focus:border-[var(--hud)] focus:outline-none"
        />

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <label className="cursor-pointer inline-flex items-center gap-2 border border-white/20 bg-white/5 px-3 py-1.5 font-mono-hud text-xs text-slate-300 transition hover:border-[var(--hud)] hover:text-white">
            <FileUp className="h-3.5 w-3.5 text-[var(--hud)]" />
            <span>Upload .eml / .txt</span>
            <input type="file" accept=".eml,.txt,.msg" onChange={handleFile} className="hidden" />
          </label>

          <motion.button
            type="button"
            disabled={scanning}
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.97 }}
            onClick={() => onRunScan(rawInput)}
            className="cursor-pointer inline-flex items-center gap-2 bg-[var(--hud)] px-5 py-2 font-mono-hud text-xs font-bold uppercase tracking-wider text-black shadow-[0_0_24px_var(--hud-glow)] transition hover:brightness-110 disabled:opacity-50"
          >
            <Sparkles className="h-4 w-4" />
            {scanning ? "EXECUTING MULTI-BRANCH SCAN..." : "INITIATE THREAT SCAN"}
          </motion.button>
        </div>

        {(scanError || uploadNotice) && (
          <div className="mt-3 border border-[#ff3b5c] bg-[#ff3b5c]/15 px-3 py-2 font-mono-hud text-xs text-[#ff9db0]">
            {uploadNotice || scanError}
          </div>
        )}
      </div>

      {/* Full XAI Output Modules */}
      <AnimatePresence mode="wait">
        {scanResult && (
          <motion.div
            key={scanResult.scan_id || scanResult.message_id}
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
            className="space-y-4"
          >
            {/* Verdict + Disagreement Callout */}
            <div
              className={`crt-panel flex flex-wrap items-center justify-between gap-4 border-l-4 p-4 ${
                verdict === "flag"
                  ? "border-l-[#ff3b5c]"
                  : verdict === "review"
                  ? "border-l-amber-400"
                  : "border-l-emerald-400"
              }`}
            >
              <div className="flex items-start gap-3">
                {verdict === "flag" ? (
                  <ShieldAlert className="h-7 w-7 text-[#ff3b5c] shrink-0" />
                ) : verdict === "review" ? (
                  <AlertTriangle className="h-7 w-7 text-amber-400 shrink-0" />
                ) : (
                  <ShieldCheck className="h-7 w-7 text-emerald-400 shrink-0" />
                )}
                <div>
                  <div className="font-mono-hud text-[11px] uppercase tracking-widest text-[var(--muted)]">
                    CASE #{scanResult.scan_id ?? "LIVE"} · {scanResult.parser_status?.toUpperCase()}
                  </div>
                  <div className="text-lg font-bold text-white">
                    {verdict === "flag"
                      ? "Flagged as possible phishing"
                      : verdict === "review"
                      ? "Needs human review"
                      : "Below the flag threshold"}
                  </div>
                  <div className="font-mono-hud text-xs text-slate-400">{scanResult.reason}</div>
                </div>
              </div>

              {hasScore && (
                <div className="text-right font-mono-hud">
                  <div className="text-3xl font-bold crt-text-glow">
                    {(fusionScore * 100).toFixed(1)}%
                  </div>
                  <div className="text-[11px] text-[var(--muted)]">
                    Combined model score · Flag threshold {(scanResult.threshold * 100).toFixed(2)}%
                  </div>
                </div>
              )}
            </div>

            {evidence && (
              <section className="crt-panel p-4" aria-labelledby="scan-evidence-title">
                <h3 id="scan-evidence-title" className="text-sm font-bold text-white">Evidence available to the scanner</h3>
                <dl className="mt-3 grid gap-3 text-xs sm:grid-cols-3">
                  <div>
                    <dt className="text-slate-400">Subject</dt>
                    <dd className="mt-1 text-slate-200">{evidence.subject_available ? "Present" : "Unavailable"}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Readable text</dt>
                    <dd className="mt-1 text-slate-200">{evidence.body_available ? "Present" : "Unavailable"}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Sender authentication results</dt>
                    <dd className="mt-1 text-slate-200">
                      {evidence.authentication_verified
                        ? "From a trusted source"
                        : evidence.authentication_header_present
                        ? "Reported in the email (unverified)"
                        : "Unavailable"}
                    </dd>
                  </div>
                </dl>
              </section>
            )}

            {/* Token Heatmap + Hover Inspector */}
            <div className="crt-panel p-4" hidden={!hasScore}>
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
                  TOKEN ATTRIBUTION HEATMAP (TF-IDF + NORMALIZER SKELETON)
                </span>
                <span className="font-mono-hud text-[11px] text-[var(--muted)]">
                  {hoveredTok
                    ? `[${hoveredTok.category}] "${hoveredTok.text}" -> norm="${hoveredTok.normalized}" | logit=${hoveredTok.raw_logit >= 0 ? "+" : ""}${hoveredTok.raw_logit}`
                    : "Hover any highlighted token to inspect logit weight"}
                </span>
              </div>

              <div className="max-h-52 overflow-y-auto border border-white/10 bg-black/65 p-3 font-mono-hud text-xs leading-7">
                {(scanResult.token_heatmap || []).slice(0, 280).map((t, idx) => {
                  if (t.is_space) return <span key={idx}>{t.text}</span>;
                  const mag = Math.min(1, Math.abs(t.score || 0));
                  const bg =
                    t.score > 0.08
                      ? `rgba(255, 59, 92, ${0.14 + mag * 0.45})`
                      : t.score < -0.08
                      ? `rgba(43, 228, 157, ${0.12 + mag * 0.35})`
                      : "transparent";
                  const border = t.changed_by_normalizer ? "1px dashed #ffbe3b" : "1px solid transparent";
                  return (
                    <span
                      key={idx}
                      onMouseEnter={() => setHoveredTok(t)}
                      style={{ backgroundColor: bg, border }}
                      className="rounded-[2px] px-0.5 transition hover:ring-1 hover:ring-[var(--hud)]"
                    >
                      {t.text}
                    </span>
                  );
                })}
              </div>
            </div>

            {/* TreeSHAP Structural Drivers + Counterfactual Minimal Edits */}
            <div className={hasScore ? "grid gap-4 md:grid-cols-2" : "hidden"}>
              <div className="crt-panel p-4">
                <div className="mb-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
                  STRUCTURAL &amp; TYPED ENTITY TREESHAP DRIVERS
                </div>
                <div className="space-y-2">
                  {(scanResult.structural_drivers || []).map((d, idx) => {
                    const phishDir = d.direction === "toward_phish";
                    const pct = Math.min(100, Math.abs(d.shap_contribution) * 32);
                    return (
                      <div key={idx} className="space-y-0.5 font-mono-hud text-xs">
                        <div className="flex justify-between">
                          <span className="text-slate-200">{d.feature} ({d.value})</span>
                          <span className={phishDir ? "text-[#ff5d78]" : "text-emerald-400"}>
                            {d.shap_contribution >= 0 ? "+" : ""}{d.shap_contribution}
                          </span>
                        </div>
                        <div className="h-1.5 w-full bg-white/10">
                          <div
                            style={{ width: `${Math.max(8, pct)}%` }}
                            className={`h-full ${phishDir ? "bg-[#ff3b5c]" : "bg-emerald-400"}`}
                          />
                        </div>
                      </div>
                    );
                  })}
                  {(!scanResult.structural_drivers || scanResult.structural_drivers.length === 0) && (
                    <p className="font-mono-hud text-xs text-slate-400">No strong structural SHAP anomaly active.</p>
                  )}
                </div>
              </div>

              <div className="crt-panel p-4">
                <div className="mb-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
                  MINIMAL COUNTERFACTUAL DIFF
                </div>
                {scanResult.counterfactual && (
                  <div className="space-y-2 font-mono-hud text-xs">
                    <div className="flex justify-between border-b border-white/10 pb-1.5 text-slate-300">
                      <span>Original: {(scanResult.counterfactual.original_score * 100).toFixed(1)}%</span>
                      <span>
                        After {(scanResult.counterfactual.edits || []).length} Edits:{" "}
                        <strong className="text-emerald-300">
                          {(scanResult.counterfactual.counterfactual_score * 100).toFixed(1)}%
                        </strong>
                      </span>
                    </div>
                    <ul className="space-y-1.5">
                      {(scanResult.counterfactual.edits || []).map((ed, i) => (
                        <li key={i} className="border border-white/10 bg-black/50 px-2.5 py-1.5 text-[11px] text-slate-200">
                          <div>{ed.description}</div>
                          <div className="text-emerald-400">Delta score: {(ed.delta * 100).toFixed(2)}%</div>
                        </li>
                      ))}
                      {(scanResult.counterfactual.edits || []).length === 0 && (
                        <li className="text-slate-400">Message sits well below/above boundary or structural risk dominates.</li>
                      )}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
