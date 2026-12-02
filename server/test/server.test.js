import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createServerApp } from "../index.js";

function listenTemp(app) {
  return new Promise((resolve) => {
    const srv = http.createServer(app);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      resolve({ server: srv, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test("Node full-stack server enforces API contracts, ledger normalization, SSE streams, and SPA routes", async () => {
  const tmpDist = fs.mkdtempSync(path.join(os.tmpdir(), "arxai-dist-"));
  fs.writeFileSync(path.join(tmpDist, "index.html"), "<!doctype html><html><body>AR-XAI HUD</body></html>");

  const upstreamCalls = [];
  let legacyStats = false;
  const fakeMl = async (reqPath, opts = {}) => {
    upstreamCalls.push(reqPath);
    if (reqPath === "/v1/presets") {
      return { ok: true, status: 200, data: [{ id: "homoglyph", title: "Test", tag: "Tag", raw: "Subject: Hi\r\n\r\nHello" }] };
    }
    if (reqPath === "/v1/scan") {
      return {
        ok: true,
        status: 200,
        data: {
          action: "flag",
          threshold: 0.56,
          latency_ms: 42.1,
          scores: { text: 0.95, structure: 0.98, semantic_bge: 0.94, scam_expert: 0.97, fusion: 0.99 },
          scam_expert_classes: { legitimate: 0.02, spam: 0.01, fraud: 0.97 },
          token_heatmap: [{ text: "Verify", score: 1.0, raw_logit: 0.35, is_space: false }],
          unicode_report: { suspicious: true, homoglyph_hits: 2, unicode_tags: 0, zero_width: 0, prompt_injection_hits: 0 },
          drift_telemetry: { adr_neg: 0.12, scd: 0.1, b3_occlusion_delta: 0.01, stuffing_suspected: false },
          structural_drivers: [{ feature: "brand_claim_mismatch", value: 1, shap_contribution: 1.4, direction: "toward_phish" }],
          counterfactual: { original_score: 0.99, counterfactual_score: 0.4, edits: [{ description: "Swap 'Verify' -> 'review'" }] },
        },
      };
    }
    if (reqPath === "/v1/inspect/url") {
      return { ok: true, status: 200, data: { scan_id: 9, action: "flag", evidence: { ml_assessment: { ml_score: 0.98 } } } };
    }
    if (reqPath.startsWith("/v1/scans")) {
      return {
        ok: true,
        status: 200,
        data: [{ scan_id: 7, action: "review", scores: { fusion: 0.61 }, analyst_verdict: null, created: "2026-11-28" }],
      };
    }
    if (reqPath === "/v1/stats?include_channels=true") {
      return {
        ok: true,
        status: 200,
        data: {
          by_action: { flag: 2, review: 1, below_threshold: 1 },
          awaiting_review: 1,
          ...(legacyStats ? {} : { by_channel: { email: 3, url: 1 } }),
        },
      };
    }
    if (reqPath === "/v1/stats/channels") {
      return {
        ok: true,
        status: 200,
        data: { by_channel: { email: 3, url: 1 } },
      };
    }
    return { ok: true, status: 200, data: { ok: true, method: opts.method || "GET" } };
  };

  const fakeStatus = async () => ({
    online: true,
    ready: { status: "ready", model_format: 2, has_transformer: true, has_semantic_bge: true, has_scam_expert: true, has_track_b_url: true },
    model: { threshold: 0.56, feature_count: 38, total_extracted_features: 46, stacker_branches: ["text", "structure", "semantic_bge", "scam_expert"] },
    baseUrl: "http://127.0.0.1:8000",
  });

  const app = createServerApp({ distDir: tmpDist, mlRequester: fakeMl, statusFetcher: fakeStatus });
  const { server, baseUrl } = await listenTemp(app);

  try {
    const live = await fetch(`${baseUrl}/api/health/live`);
    assert.equal(live.status, 200);
    const ready = await fetch(`${baseUrl}/api/health/ready`);
    assert.equal(ready.status, 200);

    const h = await fetch(`${baseUrl}/api/health`).then((r) => r.json());
    assert.equal(h.status, "online");
    assert.equal(h.mlEngine.ready.model_format, 2);

    const presets = await fetch(`${baseUrl}/api/presets`).then((r) => r.json());
    assert.equal(presets[0].id, "homoglyph");

    // Ledger payload normalization & strict param validation
    const cases = await fetch(`${baseUrl}/api/cases?limit=10&pending=true`).then((r) => r.json());
    assert.equal(cases.items[0].scan_id, 7);
    assert.equal(cases.stats.total, 4);
    assert.equal(cases.stats.flagged, 2);
    assert.equal(cases.stats.pending_review, 1);
    assert.equal(cases.stats.channels.url, 1);
    assert.ok(!upstreamCalls.includes("/v1/stats/channels"));
    legacyStats = true;
    const legacyCases = await fetch(`${baseUrl}/api/cases`).then((r) => r.json());
    assert.deepEqual(legacyCases.stats.channels, cases.stats.channels);
    assert.ok(upstreamCalls.includes("/v1/stats/channels"));

    const badCase = await fetch(`${baseUrl}/api/cases/invalid/review`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: '{"verdict":"benign"}' });
    assert.equal(badCase.status, 400);
    const badKind = await fetch(`${baseUrl}/api/inspect/shell`, { method: "POST", body: "test" });
    assert.equal(badKind.status, 400);

    const invalidPayload = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw: 42 }),
    });
    assert.equal(invalidPayload.status, 422);

    const malformedStream = await fetch(`${baseUrl}/api/scan-stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{",
    });
    assert.equal(malformedStream.status, 400);

    const sseRes = await fetch(`${baseUrl}/api/scan-stream`, {
      method: "POST",
      headers: { "Content-Type": "message/rfc822" },
      body: "Subject: Test\r\n\r\nVerify now",
    });
    assert.equal(sseRes.status, 200);
    const sseText = await sseRes.text();
    assert.match(sseText, /event: stage/);
    assert.match(sseText, /event: result/);
    assert.match(sseText, /bge=94\.0%/);
    assert.match(sseText, /scam=97\.0%/);
    assert.doesNotMatch(sseText, /NaN%/);

    const diagRes = await fetch(`${baseUrl}/api/terminal/stream?mode=diagnostics`);
    assert.equal(diagRes.status, 200);
    const diagText = await diagRes.text();
    assert.match(diagText, /ALL 4 live multi-branch/i);
    assert.doesNotMatch(diagText, /NaN%/);

    // Web pytest must be safely gated off by default in production
    const pytestRes = await fetch(`${baseUrl}/api/terminal/stream?mode=pytest`);
    assert.equal(pytestRes.status, 200);
    const pytestText = await pytestRes.text();
    assert.match(pytestText, /DISABLED/i);

    const spa = await fetch(`${baseUrl}/console`).then((r) => r.text());
    assert.match(spa, /AR-XAI HUD/);
  } finally {
    server.closeAllConnections?.();
    server.close();
    fs.rmSync(tmpDist, { recursive: true, force: true });
  }
});
