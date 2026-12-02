import { useState } from "react";
import { motion } from "motion/react";
import { Shield, Zap, RefreshCw } from "lucide-react";
import { apiJson } from "../../utils/apiClient";

const ATTACKS = [
  { id: "homoglyph", label: "Cyrillic Homoglyph", note: "Swaps ASCII glyphs with Unicode lookalikes" },
  { id: "zero_width", label: "Zero-Width Split", note: "Injects U+200B/U+200D inside lure keywords" },
  { id: "bidi", label: "BiDi RLO Override", note: "Injects right-to-left directional control chars" },
  { id: "ascii_smuggling", label: "U+E0000 Prompt Injection", note: "Hidden Unicode-Tag LLM prompt override" },
  { id: "tokenbreak", label: "TokenBreak Prefix", note: "Subword-splitting typos on lure vocabulary" },
  { id: "synonym", label: "Synonym (TextFooler)", note: "Preserves payload semantics with synonyms" },
  { id: "stuffing_append", label: "Good-Word Append (80%)", note: "Appends benign Enron/corporate footers" },
  { id: "stuffing_interleave", label: "T5 Interleaved Padding", note: "Interleaves benign sentences between CTAs" },
];

export default function AttackLabView({ token = "", onLog }) {
  const [subject, setSubject] = useState("Urgent: Verify Your PayPal Account Credentials");
  const [bodyText, setBodyText] = useState(
    "Dear Customer, we detected an unauthorized login attempt on your PayPal account. Your access will be suspended within 24 hours. Please verify your password at http://198.51.100.45/paypal/verify immediately."
  );
  const [sender, setSender] = useState("security@paypaI-support.xyz");
  const [simResult, setSimResult] = useState(null);
  const [cfText, setCfText] = useState(
    "Your Microsoft 365 password expires today. Click http://sso-verify.top/login immediately to prevent account suspension."
  );
  const [cfResult, setCfResult] = useState(null);
  const [busy, setBusy] = useState("");
  const [labError, setLabError] = useState("");

  const runAttack = async (attackId) => {
    setBusy(attackId);
    setLabError("");
    onLog?.([{ level: "cmd", line: `$ simulate-attack --type=${attackId}` }]);
    try {
      const data = await apiJson("/api/simulate-attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subject, body_text: bodyText, sender, attack_type: attackId }),
        token,
      });
      setSimResult(data);
      const baseEv = data.naive_unhardened?.evaded;
      const arxScore = data.arxai_hardened?.scores?.fusion || 0;
      onLog?.([
        {
          level: data.arxai_hardened?.action === "flag" ? "ok" : "warn",
          line: `[LAB] ${attackId}: baseline=${(data.naive_unhardened.score * 100).toFixed(1)}% (${baseEv ? "EVADED" : "caught"}) vs AR-XAI=${(arxScore * 100).toFixed(1)}% (${data.arxai_hardened.action.toUpperCase()})`,
        },
      ]);
    } catch (err) {
      setLabError(err.message);
      onLog?.([{ level: "alert", line: `[LAB ERROR] ${err.message}` }]);
    } finally {
      setBusy("");
    }
  };

  const runCf = async () => {
    setBusy("cf");
    setLabError("");
    try {
      const data = await apiJson("/api/counterfactual", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subject: "Security Alert", body_text: cfText, sender: "alert@evil.xyz" }),
        token,
      });
      setCfResult(data.counterfactual);
    } catch (err) {
      setLabError(err.message);
      onLog?.([{ level: "alert", line: `[CF ERROR] ${err.message}` }]);
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="space-y-5">
      {labError && (
        <div className="border border-[#ff3b5c] bg-[#ff3b5c]/15 px-3 py-2 font-mono-hud text-xs text-[#ff9bb0]">
          {labError}
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="crt-panel space-y-3 p-4">
          <div className="font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            E4 / E5 / E13 // PAYLOAD-PRESERVING ADVERSARIAL STRESS LAB
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <label className="block font-mono-hud text-[11px] text-[var(--muted)]">
              FROM SENDER
              <input
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                className="mt-1 w-full border border-white/15 bg-black/70 px-2.5 py-1.5 text-xs text-white focus:border-[var(--hud)] focus:outline-none"
              />
            </label>
            <label className="block font-mono-hud text-[11px] text-[var(--muted)]">
              SUBJECT
              <input
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                className="mt-1 w-full border border-white/15 bg-black/70 px-2.5 py-1.5 text-xs text-white focus:border-[var(--hud)] focus:outline-none"
              />
            </label>
          </div>

          <label className="block font-mono-hud text-[11px] text-[var(--muted)]">
            ORIGINAL PHISHING PAYLOAD (URLS &amp; CTAS PROTECTED)
            <textarea
              rows={4}
              value={bodyText}
              onChange={(e) => setBodyText(e.target.value)}
              className="mt-1 w-full border border-white/15 bg-black/70 p-2.5 text-xs text-slate-200 focus:border-[var(--hud)] focus:outline-none"
            />
          </label>

          <div className="grid gap-2 sm:grid-cols-2">
            {ATTACKS.map((a) => (
              <motion.button
                key={a.id}
                type="button"
                disabled={Boolean(busy)}
                whileTap={{ scale: 0.97 }}
                onClick={() => runAttack(a.id)}
                className="cursor-pointer border border-[var(--hud)]/40 bg-[var(--hud-soft)]/60 p-2.5 text-left transition hover:border-[var(--hud)] hover:bg-[var(--hud-soft)] disabled:opacity-50"
              >
                <div className="flex items-center justify-between font-mono-hud text-xs font-semibold text-white">
                  <span>{busy === a.id ? "RUNNING..." : a.label}</span>
                  <Zap className="h-3.5 w-3.5 text-[var(--hud)]" />
                </div>
                <div className="mt-0.5 text-[11px] text-slate-400">{a.note}</div>
              </motion.button>
            ))}
          </div>
        </div>

        {/* Side-by-side Naive vs AR-XAI Hardened Result */}
        <div className="crt-panel flex flex-col justify-between p-4">
          <div className="font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            NAIVE UNHARDENED VS AR-XAI HYBRID RESILIENCE
          </div>

          {!simResult ? (
            <div className="my-auto py-12 text-center font-mono-hud text-xs text-[var(--muted)]">
              Launch any attack vector on the left to observe live evasion vs AR-XAI survival telemetry.
            </div>
          ) : (
            <div className="mt-3 space-y-4 font-mono-hud text-xs">
              <div className="flex items-center justify-between border border-white/15 bg-black/60 px-3 py-2">
                <span>PAYLOAD VALIDITY CHECK:</span>
                <span className={simResult.payload_valid ? "text-emerald-400" : "text-[#ff3b5c]"}>
                  {simResult.payload_valid ? "VALID (URLS INTACT)" : "BROKEN"}
                </span>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="border border-white/15 bg-black/55 p-3">
                  <div className="text-[10px] text-[var(--muted)]">SINGLE TEXT BASELINE (UNHARDENED TF-IDF ONLY)</div>
                  <div className="mt-1 text-2xl font-bold text-slate-200">
                    {(simResult.naive_unhardened.score * 100).toFixed(1)}%
                  </div>
                  <div className={`mt-1 text-xs ${simResult.naive_unhardened.evaded ? "text-[#ff3b5c]" : "text-amber-300"}`}>
                    {simResult.naive_unhardened.evaded ? "BYPASSED BY ATTACK" : "Single text model triggered"}
                  </div>
                </div>

                <div className="border border-[var(--hud)] bg-[var(--hud-soft)]/70 p-3">
                  <div className="flex items-center justify-between text-[10px] text-[#ffd7be]">
                    <span>AR-XAI 4-MODEL DEFENSE (TAU {((simResult.threshold ?? 0.52) * 100).toFixed(0)}%)</span>
                    {simResult.original_arxai && (
                      <span>PRE-ATTACK: {(simResult.original_arxai.score * 100).toFixed(1)}%</span>
                    )}
                  </div>
                  <div className="mt-1 text-2xl font-bold crt-text-glow">
                    {(simResult.arxai_hardened.scores.fusion * 100).toFixed(1)}%
                  </div>
                  <div
                    className={`mt-1 flex items-center gap-1 text-xs ${
                      simResult.arxai_hardened.action === "flag"
                        ? "text-[#ff8ea0]"
                        : simResult.arxai_hardened.action === "review"
                        ? "text-amber-300"
                        : "text-emerald-300"
                    }`}
                  >
                    <Shield className="h-3.5 w-3.5" />
                    ACTION: {simResult.arxai_hardened.action.toUpperCase()}
                  </div>
                </div>
              </div>

              {/* Per-Model Branch & Drift Telemetry Breakdown */}
              <div className="border border-white/15 bg-black/55 p-2.5 text-[10px]">
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[var(--muted)]">
                  <span>PER-MODEL BRANCH SCORES &amp; XAI DRIFT TELEMETRY</span>
                  {simResult.arxai_hardened.reason && (
                    <span className="text-amber-200">{simResult.arxai_hardened.reason}</span>
                  )}
                </div>
                <div className="grid grid-cols-3 gap-1.5 sm:grid-cols-6 text-center">
                  {[
                    ["TEXT", simResult.arxai_hardened.scores?.text],
                    ["STRUCT", simResult.arxai_hardened.scores?.structure],
                    ["BGE", simResult.arxai_hardened.scores?.semantic_bge],
                    ["SCAM-EXP", simResult.arxai_hardened.scores?.scam_expert],
                    ["ADR", simResult.arxai_hardened.drift_telemetry?.adr_neg],
                    ["SCD", simResult.arxai_hardened.drift_telemetry?.scd],
                  ].map(([k, v]) => (
                    <div key={k} className="border border-white/10 bg-black/60 px-1.5 py-1">
                      <div className="text-[9px] text-[var(--muted)]">{k}</div>
                      <div className="text-white font-semibold">{v != null ? `${(v * 100).toFixed(1)}%` : "--"}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="mb-1 text-[10px] uppercase text-[var(--muted)]">MUTATED ADVERSARIAL TEXT SENT TO MODELS</div>
                <pre className="max-h-36 overflow-y-auto whitespace-pre-wrap break-all border border-white/10 bg-black/75 p-2.5 text-[11px] text-amber-200">
                  {simResult.attacked_body}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Counterfactual What-If Sandbox */}
      <div className="crt-panel p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="font-mono-hud text-[10px] uppercase tracking-widest text-[var(--hud)]">
              ARXAI-404 // INTERACTIVE COUNTERFACTUAL SANDBOX
            </div>
            <h3 className="text-base font-bold text-white">Test Minimal Token Edits Needed to Flip Risk</h3>
          </div>
          <motion.button
            type="button"
            disabled={busy === "cf"}
            whileTap={{ scale: 0.96 }}
            onClick={runCf}
            className="cursor-pointer inline-flex items-center gap-1.5 bg-[var(--hud)] px-4 py-1.5 font-mono-hud text-xs font-bold text-black hover:brightness-110"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy === "cf" ? "animate-spin" : ""}`} />
            COMPUTE COUNTERFACTUALS
          </motion.button>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <textarea
            rows={4}
            value={cfText}
            onChange={(e) => setCfText(e.target.value)}
            className="w-full border border-white/15 bg-black/70 p-3 font-mono-hud text-xs text-slate-200 focus:border-[var(--hud)] focus:outline-none"
          />
          <div className="border border-white/15 bg-black/55 p-3 font-mono-hud text-xs">
            {!cfResult ? (
              <div className="text-[var(--muted)]">Click "Compute Counterfactuals" to discover minimal causal edits.</div>
            ) : (
              <div className="space-y-2">
                <div className="flex justify-between text-slate-200">
                  <span>Original Score: {(cfResult.original_score * 100).toFixed(1)}%</span>
                  <span className="text-emerald-300">Counterfactual: {(cfResult.counterfactual_score * 100).toFixed(1)}%</span>
                </div>
                {(cfResult.edits || []).map((ed, i) => (
                  <div key={i} className="border border-white/10 bg-black/60 px-2.5 py-1.5 text-[11px]">
                    {ed.description} (<span className="text-emerald-400">{(ed.delta * 100).toFixed(2)}%</span>)
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
