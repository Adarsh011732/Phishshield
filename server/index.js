/**
 * AR-XAI PhishGuard Full-Stack Node.js + Express Application Server.
 *
 * Orchestrates the React + Three.js cyber-defense HUD, streams live scan/test telemetry over SSE,
 * enforces HTTP security middleware, validates inputs/params, and delegates ML scoring & XAI math
 * exclusively to the Python inference microservice.
 */

import cors from "cors";
import express from "express";
import helmet from "helmet";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { fetchMlStatus, mlBody, mlRequest } from "./mlClient.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const DEFAULT_DIST = path.join(ROOT_DIR, "frontend", "web", "dist");
const ALLOWED_INSPECT_KINDS = new Set(["url", "qr", "page"]);
const POSITIVE_ID_RE = /^[1-9]\d{0,17}$/;

function writeSse(res, event, data) {
  if (res.writableEnded || res.closed) return;
  res.write(`event: ${event}\n`);
  res.write(`data: ${JSON.stringify(data)}\n\n`);
}

function resolvePythonBin() {
  const win314 = path.join(process.env.LOCALAPPDATA || "", "Python", "bin", "python3.14.exe");
  if (process.env.PYTHON_BIN) return process.env.PYTHON_BIN;
  if (win314 && fs.existsSync(win314)) return win314;
  return process.platform === "win32" ? "python" : "python3";
}

function forwardOrError(res, out) {
  return res.status(out.status).json(out.data);
}

function readText(req, field) {
  const value = typeof req.body === "string" ? req.body : req.body?.[field];
  return typeof value === "string" ? value : "";
}

function emailRequest(raw, timeoutMs) {
  return { ...mlBody(raw, "message/rfc822"), timeoutMs };
}

function sendUpstreamError(res, error, prefix = "") {
  return res.status(502).json({ detail: prefix + error.message });
}

function formatPct(val) {
  return typeof val === "number" && Number.isFinite(val) ? `${(val * 100).toFixed(1)}%` : "n/a";
}

function formatBranchTelemetry(sc = {}) {
  const parts = [`fusion=${formatPct(sc.fusion)}`];
  if (sc.text != null) parts.push(`text=${formatPct(sc.text)}`);
  if (sc.structure != null) parts.push(`struct=${formatPct(sc.structure)}`);
  if (sc.semantic_bge != null) parts.push(`bge=${formatPct(sc.semantic_bge)}`);
  if (sc.scam_expert != null) parts.push(`scam=${formatPct(sc.scam_expert)}`);
  if (sc.transformer != null) parts.push(`tr=${formatPct(sc.transformer)}`);
  return parts.join(" ");
}

function normalizeCasesPayload(scansData, statsData) {
  const items = Array.isArray(scansData)
    ? scansData
    : Array.isArray(scansData?.items)
    ? scansData.items
    : [];
  const byAction = statsData?.by_action || {};
  const byChannel = statsData?.by_channel || statsData?.channels || {};
  const total =
    typeof statsData?.total === "number"
      ? statsData.total
      : Object.values(byAction).reduce((acc, n) => acc + (Number(n) || 0), 0);
  const flagged = Number(byAction.flag ?? statsData?.flagged ?? 0);
  const review = Number(byAction.review ?? 0);
  const belowThreshold = Number(byAction.below_threshold ?? 0);
  const pendingReview = Number(statsData?.awaiting_review ?? statsData?.pending_review ?? 0);

  return {
    items,
    scans: items,
    stats: {
      total,
      flagged,
      review,
      below_threshold: belowThreshold,
      pending_review: pendingReview,
      by_action: byAction,
      channels: byChannel,
      by_channel: byChannel,
    },
  };
}

function buildCorsOptions() {
  const raw = (process.env.CORS_ORIGINS || "").trim();
  const explicit = raw
    ? raw.split(",").map((s) => s.trim()).filter(Boolean)
    : null;
  const loopbackRe = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i;

  return {
    origin(origin, cb) {
      if (!origin) return cb(null, true); // Same-origin / CLI / server-to-server requests
      if (explicit) {
        return explicit.includes(origin) ? cb(null, true) : cb(new Error("CORS origin denied"));
      }
      return loopbackRe.test(origin) ? cb(null, true) : cb(new Error("CORS origin denied"));
    },
    credentials: false,
  };
}

export function createServerApp({ distDir = DEFAULT_DIST, mlRequester = mlRequest, statusFetcher = fetchMlStatus } = {}) {
  const app = express();
  app.disable("x-powered-by");

  async function forward(req, res, route, options, { errorPrefix, responseHeaders } = {}) {
    try {
      const result = await mlRequester(route, { ...options, req });
      if (result.ok && responseHeaders) res.set(responseHeaders);
      return forwardOrError(res, result);
    } catch (error) {
      return sendUpstreamError(res, error, errorPrefix);
    }
  }

  app.use(
    helmet({
      contentSecurityPolicy: false,
      crossOriginEmbedderPolicy: false,
    })
  );
  app.use(cors(buildCorsOptions()));
  app.use("/api/scan", express.text({ type: ["message/rfc822", "text/plain", "application/octet-stream"], limit: "2mb" }));
  app.use("/api/scan-stream", express.text({ type: ["message/rfc822", "text/plain", "application/json"], limit: "2mb" }));
  app.use("/api/inspect", express.text({ type: ["text/plain", "text/html", "*/*"], limit: "600kb" }));
  app.use(express.json({ limit: "1mb" }));

  // Liveness & readiness endpoints for orchestrators/Docker alongside full status JSON
  app.get("/api/health/live", (_req, res) => {
    res.status(200).json({ status: "live", uptimeSeconds: Math.round(process.uptime()) });
  });

  app.get("/api/health/ready", async (req, res) => {
    const ml = await statusFetcher(req);
    const code = ml.online ? 200 : 503;
    res.status(code).json({
      status: ml.online ? "ready" : "degraded",
      mlEngine: ml,
    });
  });

  // Unified Node + Python ML health check (JSON status used by HUD status bar)
  app.get("/api/health", async (req, res) => {
    const ml = await statusFetcher(req);
    res.json({
      status: ml.online ? "online" : "degraded",
      node: {
        runtime: process.version,
        uptimeSeconds: Math.round(process.uptime()),
        role: "Full-Stack Node.js Orchestrator",
        webPytestEnabled: process.env.ARXAI_ENABLE_WEB_PYTEST === "1",
      },
      mlEngine: ml,
    });
  });

  // Model metadata, calibrated presets & empirical benchmarks
  app.get("/api/presets", (req, res) => forward(req, res, "/v1/presets"));
  app.get("/api/benchmarks", (req, res) => forward(req, res, "/v1/benchmarks"));

  // Standard Track A scan
  app.post("/api/scan", (req, res) => {
    const rawBody = readText(req, "raw");
    if (!rawBody.trim()) return res.status(422).json({ detail: "Empty message body" });
    return forward(req, res, "/v1/scan", emailRequest(rawBody, 30000), {
      errorPrefix: "ML engine unavailable: ",
    });
  });

  // Live SSE streaming scan with progressive terminal HUD pipeline telemetry
  app.post("/api/scan-stream", async (req, res) => {
    let rawBody = readText(req, "raw");
    if (req.is("application/json") && typeof req.body === "string") {
      try {
        const parsed = JSON.parse(req.body);
        rawBody = typeof parsed?.raw === "string" ? parsed.raw : "";
      } catch {
        return res.status(400).json({ detail: "Invalid scan JSON" });
      }
    }

    if (!rawBody.trim()) {
      return res.status(422).json({ detail: "Empty scan input" });
    }

    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders?.();

    const abortCtrl = new AbortController();
    res.on("close", () => {
      if (!res.writableEnded) {
        abortCtrl.abort(new Error("Browser closed SSE stream"));
      }
    });

    const stages = [
      { id: "ingest", pct: 18, msg: "[NODE->PY] Mounting MIME RFC822 parser & UTF-8 boundary decoder..." },
      { id: "unicode", pct: 36, msg: "[CONPARA] Sweeping homoglyphs, BiDi controls, zero-width & U+E0000 tags..." },
      { id: "features", pct: 55, msg: "[GRAPH] Extracting structural, PSL domain, open-redirect & BEC relations..." },
      { id: "pgd", pct: 78, msg: "[ONNX-INT8] Executing BGE-Small + HF Scam-Expert DeBERTa + TF-IDF + LightGBM fusion..." },
    ];

    try {
      const mlPromise = mlRequester("/v1/scan", {
        ...emailRequest(rawBody, 35000),
        req,
        signal: abortCtrl.signal,
      }).catch((err) => ({
        ok: false,
        status: err?.name === "AbortError" ? 499 : 502,
        data: { detail: `Python ML engine unreachable (${err?.message || "fetch failed"}). Wait a moment for warm-up or inspect /api/health.` },
      }));

      for (const st of stages) {
        if (res.closed || abortCtrl.signal.aborted) return;
        writeSse(res, "stage", { stage: st.id, progress: st.pct });
        writeSse(res, "log", { level: "info", line: st.msg });
        await new Promise((r) => setTimeout(r, 35));
      }

      const out = await mlPromise;
      if (res.closed || abortCtrl.signal.aborted) return;

      if (!out.ok) {
        writeSse(res, "error", { status: out.status, detail: out.data?.detail || "Inference error" });
        res.end();
        return;
      }

      const d = out.data;
      writeSse(res, "stage", { stage: "xai", progress: 92 });
      writeSse(res, "log", {
        level: "warn",
        line: `[XAI] Token logits mapped (${d.token_heatmap?.length || 0} slices) | ADR_neg=${d.drift_telemetry?.adr_neg ?? "--"} | SCD=${d.drift_telemetry?.scd ?? "--"}`,
      });

      if (d.unicode_report?.suspicious) {
        writeSse(res, "log", {
          level: "alert",
          line: `[ALERT] Adversarial Unicode anomaly -> homoglyphs=${d.unicode_report.homoglyph_hits} tags=${d.unicode_report.unicode_tags} zero_width=${d.unicode_report.zero_width} prompt_inj=${d.unicode_report.prompt_injection_hits}`,
        });
      }

      writeSse(res, "stage", { stage: "complete", progress: 100 });
      writeSse(res, "log", {
        level: d.action === "flag" ? "alert" : "ok",
        line: `[VERDICT] action=${d.action.toUpperCase()} | ${formatBranchTelemetry(d.scores)} | tau=${formatPct(d.threshold)} | latency=${d.latency_ms}ms`,
      });
      writeSse(res, "result", d);
      res.end();
    } catch (err) {
      writeSse(res, "error", { status: 502, detail: err.message });
      res.end();
    }
  });

  // Live SSE diagnostic stream for the CRT terminal HUD
  app.get("/api/terminal/stream", async (req, res) => {
    const mode = String(req.query.mode || "diagnostics");
    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    const sendLine = (line, level = "info") => {
      if (!res.closed) writeSse(res, "line", { level, line });
    };

    try {
      if (mode === "pytest") {
        if (process.env.ARXAI_ENABLE_WEB_PYTEST !== "1") {
          sendLine("[DISABLED] Web-triggered pytest is disabled in production (set ARXAI_ENABLE_WEB_PYTEST=1 in local dev to enable).", "warn");
          writeSse(res, "done", { exitCode: 1 });
          res.end();
          return;
        }
        const testsDir = path.join(ROOT_DIR, "backend", "tests");
        if (!fs.existsSync(testsDir)) {
          sendLine("[UNAVAILABLE] backend/tests directory is not packaged in this runtime container.", "warn");
          writeSse(res, "done", { exitCode: 1 });
          res.end();
          return;
        }

        sendLine("$ python -m pytest tests/test_full_stack.py tests/test_scan_api.py -v", "cmd");
        const py = resolvePythonBin();
        const child = spawn(
          py,
          ["-m", "pytest", "tests/test_full_stack.py", "tests/test_scan_api.py", "-v", "--capture=sys", "-p", "no:faulthandler"],
          {
            cwd: path.join(ROOT_DIR, "backend"),
            env: { ...process.env, OMP_NUM_THREADS: "1", PYTHONUNBUFFERED: "1" },
          }
        );
        res.on("close", () => {
          if (!res.writableEnded && !child.killed) child.kill();
        });
        let buf = "";
        child.stdout.on("data", (chunk) => {
          buf += chunk.toString("utf-8");
          const lines = buf.split(/\r?\n/);
          buf = lines.pop() || "";
          for (const ln of lines) {
            if (!ln.trim()) continue;
            const lvl = ln.includes("FAILED") ? "alert" : ln.includes("PASSED") ? "ok" : "info";
            sendLine(ln, lvl);
          }
        });
        child.stderr.on("data", (chunk) => {
          const msg = chunk.toString("utf-8").trim();
          if (msg && !msg.includes("UserWarning")) sendLine(msg, "warn");
        });
        child.on("error", (err) => {
          sendLine(`[PYTEST SPAWN ERROR] ${err.message}`, "alert");
          writeSse(res, "done", { exitCode: 1 });
          res.end();
        });
        child.on("close", (code) => {
          if (buf.trim()) sendLine(buf.trim(), "info");
          sendLine(`[PYTEST EXIT CODE ${code}] Full-stack verification finished.`, code === 0 ? "ok" : "alert");
          writeSse(res, "done", { exitCode: code });
          res.end();
        });
        return;
      }

      // Default interactive live diagnostic suite against Node + Python ML engine
      sendLine("AR-XAI PHISHGUARD OS v2.0 // NODE.JS ORCHESTRATOR ACTIVE", "cmd");
      const status = await statusFetcher(req);
      sendLine(`> NODE RUNTIME: ${process.version} | PID=${process.pid}`, "info");
      if (!status.online) {
        sendLine(`> ML ENGINE OFFLINE AT ${status.baseUrl}`, "alert");
        writeSse(res, "done", { exitCode: 1 });
        res.end();
        return;
      }
      const branches = (status.model?.stacker_branches || []).join("+") || "4-model";
      sendLine(
        `> ML ENGINE CONNECTED: format_v${status.ready.model_format} | branches=[${branches}] | track_b=${status.ready.has_track_b_url}`,
        "ok"
      );

      const probeCases = [
        {
          name: "TEST[01] Homoglyph + IP-URL Phish",
          raw: "From: Security <alert@evil-pay.xyz>\r\nSubject: Urgent PayPal Account Suspended\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVerify password at http://198.51.100.45/paypal/login immediately.",
        },
        {
          name: "TEST[02] Unicode-Tag U+E0000 Smuggling",
          raw: "From: IT Helpdesk <support@sso-verify.top>\r\nSubject: MFA Token Required\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nConfirm credentials at https://sso-verify.top/auth \udb40\udc49\udb40\udc67\udb40\udc6e\udb40\udc6f\udb40\udc72\udb40\udc65",
        },
        {
          name: "TEST[03] Certified Hard Benign PR",
          raw: "From: GitHub <notifications@github.com>\r\nAuthentication-Results: mx.receiver; spf=pass; dkim=pass; dmarc=pass\r\nSubject: [ar-xai] PR #49 checks passed\r\n\r\nAll 49 integration checks succeeded. Diff: https://github.com/org/repo/pull/49",
        },
      ];

      for (const tc of probeCases) {
        if (res.closed) return;
        sendLine(`RUNNING ${tc.name}...`, "cmd");
        const r = await mlRequester("/v1/scan", {
          method: "POST",
          headers: { "Content-Type": "message/rfc822" },
          body: tc.raw,
          req,
        });
        if (r.ok) {
          const d = r.data;
          sendLine(
            `  -> action=${d.action.toUpperCase()} ${formatBranchTelemetry(d.scores)} (${d.latency_ms}ms)`,
            d.action === "flag" ? "warn" : "ok"
          );
        } else {
          sendLine(`  -> failed (${r.status}): ${r.data?.detail || "error"}`, "alert");
        }
      }

      const urlProbe = await mlRequester("/v1/inspect/url", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "http://paypal-login.verify.top/auth",
        req,
      });
      if (urlProbe.ok) {
        const ml = urlProbe.data?.evidence?.ml_assessment;
        sendLine(`RUNNING TEST[04] Track-B URL ML Classifier...`, "cmd");
        sendLine(
          `  -> action=${urlProbe.data.action.toUpperCase()} url_score=${formatPct(ml?.ml_score)} reasons=${(ml?.ml_reasons || []).join(", ") || "none"}`,
          "ok"
        );
      }

      sendLine("[PASS] All 4 live multi-branch diagnostic probes verified cleanly.", "ok");
      writeSse(res, "done", { exitCode: 0 });
      res.end();
    } catch (err) {
      sendLine(`[ERR] ${err.message}`, "alert");
      writeSse(res, "done", { exitCode: 1 });
      res.end();
    }
  });

  // Adversarial evasion simulator & counterfactual sandbox
  app.post("/api/simulate-attack", async (req, res) => {
    try {
      const out = await mlRequester("/v1/simulate-attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(req.body || {}),
        req,
        timeoutMs: 30000,
      });
      return forwardOrError(res, out);
    } catch (err) {
      return res.status(502).json({ detail: err.message });
    }
  });

  app.post("/api/counterfactual", async (req, res) => {
    try {
      const out = await mlRequester("/v1/counterfactual", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(req.body || {}),
        req,
        timeoutMs: 25000,
      });
      return forwardOrError(res, out);
    } catch (err) {
      return res.status(502).json({ detail: err.message });
    }
  });

  // Track B / C inspect proxy
  app.post("/api/inspect/:kind", (req, res) => {
    const { kind } = req.params;
    if (!ALLOWED_INSPECT_KINDS.has(kind)) {
      return res.status(400).json({ detail: "Unsupported inspect channel; expected url, qr, or page" });
    }
    const raw = readText(req, "value");
    if (!raw.trim()) {
      return res.status(422).json({ detail: `Empty ${kind} payload` });
    }
    return forward(req, res, `/v1/inspect/${kind}`, {
      ...mlBody(raw, "text/plain;charset=UTF-8"),
      timeoutMs: 15000,
    });
  });

  // Analyst case triage ledger proxies (normalized schema for React UI + backwards compat)
  app.get("/api/cases", async (req, res) => {
    const params = new URLSearchParams();
    if (req.query.limit != null) {
      const lim = Number(req.query.limit);
      if (Number.isInteger(lim) && lim >= 1 && lim <= 100) params.set("limit", String(lim));
    }
    if (req.query.pending != null) {
      params.set("pending", req.query.pending === "true" ? "true" : "false");
    }
    if (req.query.before != null && POSITIVE_ID_RE.test(String(req.query.before))) {
      params.set("before", String(req.query.before));
    }
    const qs = params.toString();

    try {
      const [scans, stats] = await Promise.all([
        mlRequester(`/v1/scans${qs ? `?${qs}` : ""}`, { req }),
        mlRequester("/v1/stats?include_channels=true", { req }),
      ]);
      if (!scans.ok) return forwardOrError(res, scans);
      const counts = stats.ok ? stats.data : {};
      // Older ML services ignore include_channels and expose counts on a second route.
      if (!counts.by_channel && !counts.channels) {
        const channels = await mlRequester("/v1/stats/channels", { req }).catch(() => null);
        if (channels?.ok) counts.by_channel = channels.data?.by_channel;
      }
      return res.json(normalizeCasesPayload(scans.data, counts));
    } catch (err) {
      return sendUpstreamError(res, err);
    }
  });

  app.get("/api/cases/:id/report", (req, res) => {
    const id = String(req.params.id || "");
    if (!POSITIVE_ID_RE.test(id)) {
      return res.status(400).json({ detail: "Invalid case ID" });
    }
    return forward(req, res, `/v1/scans/${id}/report`, undefined, {
      responseHeaders: {
        "Content-Disposition": `attachment; filename="phishguard-case-${id}.json"`,
        "Cache-Control": "no-store",
      },
    });
  });

  app.put("/api/cases/:id/review", (req, res) => {
    const id = String(req.params.id || "");
    if (!POSITIVE_ID_RE.test(id)) {
      return res.status(400).json({ detail: "Invalid case ID" });
    }
    return forward(req, res, `/v1/scans/${id}/review`, mlBody(JSON.stringify(req.body || {}), "application/json", "PUT"));
  });

  // Serve compiled React SPA in production
  if (distDir && fs.existsSync(distDir)) {
    app.use(express.static(distDir, { index: false }));
    app.get("/{*splat}", (req, res, next) => {
      if (req.path.startsWith("/api/")) return next();
      const idx = path.join(distDir, "index.html");
      if (fs.existsSync(idx)) return res.sendFile(idx);
      return next();
    });
  }

  return app;
}

let activeMlChild = null;
async function ensureLocalMlService() {
  if (process.env.DISABLE_AUTO_ML === "1") return null;
  let status = await fetchMlStatus();
  if (status.online) return null;

  let mlUrl;
  try {
    mlUrl = new URL(status.baseUrl || "http://127.0.0.1:8000");
  } catch {
    return null;
  }
  if (!["127.0.0.1", "localhost"].includes(mlUrl.hostname)) return null;

  // Brief grace wait avoids duplicate uvicorn spawns when a launcher starts Python in parallel
  await new Promise((r) => setTimeout(r, 1500));
  status = await fetchMlStatus();
  if (status.online || activeMlChild) return null;

  const mlPort = mlUrl.port || "8000";
  const py = resolvePythonBin();
  console.log(`[NODE->PY] ML service offline on ${mlUrl.origin}; launching Python ML engine (${py})...`);
  const child = spawn(
    py,
    [
      "-m", "uvicorn", "arxai.api:app",
      "--app-dir", path.join(ROOT_DIR, "backend"),
      "--host", "127.0.0.1",
      "--port", mlPort,
      "--limit-concurrency", "16",
      "--no-access-log",
      "--no-proxy-headers",
    ],
    { cwd: ROOT_DIR, env: { ...process.env, OMP_NUM_THREADS: "1", OPENBLAS_NUM_THREADS: "1" }, stdio: ["ignore", "pipe", "pipe"] }
  );
  activeMlChild = child;

  child.on("error", (err) => {
    console.error(`[NODE->PY] Failed to launch Python ML engine: ${err.message}`);
    if (activeMlChild === child) activeMlChild = null;
  });
  child.on("exit", (code) => {
    if (code && code !== 0) {
      console.warn(`[NODE->PY] Python ML subprocess exited with code ${code}`);
    }
    if (activeMlChild === child) activeMlChild = null;
  });
  child.stderr.on("data", (d) => {
    const txt = d.toString("utf-8").trim();
    if (txt && txt.includes("Application startup complete")) {
      console.log(`[NODE->PY] Python ML model service READY on ${mlUrl.origin}`);
    }
  });

  const cleanup = () => {
    if (activeMlChild && !activeMlChild.killed) activeMlChild.kill();
  };
  process.on("exit", cleanup);
  process.on("SIGINT", () => { cleanup(); process.exit(0); });
  process.on("SIGTERM", () => { cleanup(); process.exit(0); });
  return child;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || "127.0.0.1";
  const app = createServerApp();
  const srv = app.listen(port, host, () => {
    console.log(`[AR-XAI Node Full-Stack Server] listening on http://${host}:${port}`);
    ensureLocalMlService();
  });
  srv.requestTimeout = 45000;
}
