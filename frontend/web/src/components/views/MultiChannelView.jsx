import { useState } from "react";
import { motion } from "motion/react";
import jsQR from "jsqr";
import { Globe, QrCode, FileCode2 } from "lucide-react";
import { apiJson } from "../../utils/apiClient";

export default function MultiChannelView({ token, onLog, benchmarks }) {
  const tb = benchmarks?.track_b_url;
  const tbTotalK = tb?.counts ? ((tb.counts.train + tb.counts.val + tb.counts.test) / 1000).toFixed(1) : "--";
  const tbAuc = tb?.roc_auc != null ? tb.roc_auc.toFixed(4) : "--";
  const tbFpr = tb?.test_at_threshold?.fpr != null ? (tb.test_at_threshold.fpr * 100).toFixed(2) : "--";
  const [urlInput, setUrlInput] = useState("http://paypal-login.verify.top/auth");
  const [urlRes, setUrlRes] = useState(null);
  const [qrRes, setQrRes] = useState(null);
  const [pageRes, setPageRes] = useState(null);
  const [err, setErr] = useState("");

  const inspectUrl = async (e) => {
    e.preventDefault();
    setErr("");
    try {
      const data = await apiJson("/api/inspect/url", {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        body: urlInput.trim(),
        token,
      });
      setUrlRes(data);
      const ml = data.evidence?.ml_assessment;
      onLog?.([
        {
          level: data.action === "flag" ? "alert" : "ok",
          line: `[TRACK-B] URL ${urlInput.trim()} -> ${data.action.toUpperCase()} (${ml ? (ml.ml_score * 100).toFixed(1) + "%" : "heuristic"})`,
        },
      ]);
    } catch (ex) {
      setErr(ex.message);
    }
  };

  const inspectQrFile = async (e) => {
    e.preventDefault();
    setErr("");
    const file = e.target.qr?.files?.[0];
    if (!file) return;
    if (file.size > 5_000_000) {
      setErr(`QR image "${file.name}" exceeds the 5 MB image upload limit.`);
      return;
    }
    let bitmap;
    try {
      bitmap = await createImageBitmap(file);
      const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      const ctx = canvas.getContext("2d");
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(img.data, img.width, img.height);
      if (!code) throw new Error("No readable QR code found inside image.");

      const data = await apiJson("/api/inspect/qr", {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        body: code.data,
        token,
      });
      setQrRes({ decoded: code.data, result: data });
      onLog?.([{ level: "warn", line: `[QUISHING] QR Decoded: "${code.data.slice(0, 64)}" -> ${data.action.toUpperCase()}` }]);
    } catch (ex) {
      setErr(ex.message);
    } finally {
      bitmap?.close();
    }
  };

  const inspectPageFile = async (e) => {
    e.preventDefault();
    setErr("");
    const file = e.target.htmlfile?.files?.[0];
    if (!file) return;
    if (file.size > 500_000) {
      setErr(`HTML file "${file.name}" exceeds the 500 KB zero-exec inspection limit.`);
      return;
    }
    try {
      const html = await file.text();
      const data = await apiJson("/api/inspect/page", {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        body: html,
        token,
      });
      setPageRes(data);
    } catch (ex) {
      setErr(ex.message);
    }
  };

  const renderMlCard = (res) => {
    if (!res) return null;
    const ml = res.evidence?.ml_assessment || res.evidence?.ml_analysis;
    return (
      <motion.div
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        className="mt-3 space-y-2 border border-[var(--hud)]/40 bg-black/60 p-3 font-mono-hud text-xs"
      >
        <div className="flex items-center justify-between">
          <span className="text-[var(--muted)]">CASE #{res.scan_id}</span>
          <span className={res.action === "flag" ? "text-[#ff3b5c] font-bold" : "text-emerald-400 font-bold"}>
            {res.action.toUpperCase()}
          </span>
        </div>
        {ml && (
          <div className="space-y-1">
            <div className="flex justify-between text-white">
              <span>Track-B ML Score:</span>
              <span className="crt-text-glow font-bold">{(ml.ml_score * 100).toFixed(1)}%</span>
            </div>
            <div className="text-[11px] text-slate-400 space-y-0.5">
              <div>
                LightGBM Lexical: {((ml.components?.lexical_gbm ?? 0) * 100).toFixed(1)}% · Char N-gram: {((ml.components?.char_ngram ?? 0) * 100).toFixed(1)}%
                {ml.components?.url_transformer != null && (
                  <> · URLBERT ONNX: {(ml.components.url_transformer * 100).toFixed(1)}%</>
                )}
              </div>
              {res.evidence?.open_redirect_target && (
                <div className="text-amber-300 break-all">
                  Open Redirect Dest: {res.evidence.open_redirect_target}
                  {res.evidence.redirect_target_ml != null ? ` (${(res.evidence.redirect_target_ml * 100).toFixed(1)}%)` : ""}
                </div>
              )}
            </div>
            {ml.ml_reasons?.length > 0 && (
              <ul className="list-disc pl-4 text-[11px] text-amber-200">
                {ml.ml_reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            )}
          </div>
        )}
        {res.evidence?.indicators?.length > 0 && (
          <div className="text-[11px] text-[#ff95a8]">Indicators: {res.evidence.indicators.join(" · ")}</div>
        )}
      </motion.div>
    );
  };

  return (
    <div className="space-y-4">
      {err && (
        <div className="border border-[#ff3b5c] bg-[#ff3b5c]/15 px-3 py-2 font-mono-hud text-xs text-[#ff9bb0]">
          {err}
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Track B URL Inspector */}
        <div className="crt-panel p-4">
          <div className="mb-2 flex items-center gap-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            <Globe className="h-4 w-4" />
            <span>TRACK B // URL ML ENGINE</span>
          </div>
          <p className="mb-3 text-xs text-slate-400">
            Lexical LightGBM + Host Char-Ngram + URLBERT-tiny-v4 ONNX trained on {tbTotalK}k URLs ({tbAuc} ROC-AUC, {tbFpr}% FPR).
          </p>
          <form onSubmit={inspectUrl} className="space-y-2.5">
            <input
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              required
              placeholder="https://..."
              className="w-full border border-white/15 bg-black/70 px-2.5 py-1.5 font-mono-hud text-xs text-white focus:border-[var(--hud)] focus:outline-none"
            />
            <button
              type="submit"
              className="cursor-pointer w-full bg-[var(--hud)] py-1.5 font-mono-hud text-xs font-bold uppercase text-black hover:brightness-110"
            >
              Inspect URL
            </button>
          </form>
          {renderMlCard(urlRes)}
        </div>

        {/* Track C QR Quishing Decoder */}
        <div className="crt-panel p-4">
          <div className="mb-2 flex items-center gap-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            <QrCode className="h-4 w-4" />
            <span>TRACK C // QUISHING QR DECODER</span>
          </div>
          <p className="mb-3 text-xs text-slate-400">
            Decodes QR pixels locally in React canvas (`jsQR`) before submitting extracted payloads to Track-B ML.
          </p>
          <form onSubmit={inspectQrFile} className="space-y-2.5">
            <input
              name="qr"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              required
              className="block w-full border border-white/15 bg-black/60 p-1.5 font-mono-hud text-xs text-slate-300"
            />
            <button
              type="submit"
              className="cursor-pointer w-full bg-[var(--hud)] py-1.5 font-mono-hud text-xs font-bold uppercase text-black hover:brightness-110"
            >
              Decode &amp; Inspect QR
            </button>
          </form>
          {qrRes && (
            <div className="mt-2 font-mono-hud text-[11px] text-amber-200 break-all">
              Decoded: {qrRes.decoded}
            </div>
          )}
          {renderMlCard(qrRes?.result)}
        </div>

        {/* Track B Sandboxed DOM Analyzer */}
        <div className="crt-panel p-4">
          <div className="mb-2 flex items-center gap-2 font-mono-hud text-xs uppercase tracking-widest crt-text-glow">
            <FileCode2 className="h-4 w-4" />
            <span>TRACK B // ZERO-EXEC DOM INSPECTOR</span>
          </div>
          <p className="mb-3 text-xs text-slate-400">
            Statically inspects saved HTML pages (&le;500 KB) for credential harvest forms &amp; brand mismatches.
          </p>
          <form onSubmit={inspectPageFile} className="space-y-2.5">
            <input
              name="htmlfile"
              type="file"
              accept=".html,.htm,text/html"
              required
              className="block w-full border border-white/15 bg-black/60 p-1.5 font-mono-hud text-xs text-slate-300"
            />
            <button
              type="submit"
              className="cursor-pointer w-full bg-[var(--hud)] py-1.5 font-mono-hud text-xs font-bold uppercase text-black hover:brightness-110"
            >
              Inspect HTML DOM
            </button>
          </form>
          {renderMlCard(pageRes)}
        </div>
      </div>
    </div>
  );
}
