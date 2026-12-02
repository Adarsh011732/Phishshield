"use strict";

const el = id => document.getElementById(id);
const ACTION_LABELS = {
  flag: "QUARANTINE / PHISHING",
  review: "NEEDS ANALYST REVIEW",
  below_threshold: "BELOW THRESHOLD (SAFE)",
};

function node(tag, text, cls) {
  const item = document.createElement(tag);
  if (text !== undefined && text !== null) item.textContent = String(text);
  if (cls) item.className = cls;
  return item;
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers);
  const tok = el("token") ? el("token").value.trim() : "";
  if (tok) headers.set("Authorization", "Bearer " + tok);
  const res = await fetch(path, { ...options, headers, cache: "no-store" });
  const data = await res.json();
  if (!res.ok) {
    throw Error(typeof data.detail === "string" ? data.detail : `Request failed (${res.status})`);
  }
  return data;
}

function evidenceDrawer(data) {
  const details = document.createElement("details");
  details.append(node("summary", "Inspect raw structured JSON record"), node("pre", JSON.stringify(data, null, 2), "json-pre"));
  return details;
}

/* ---------------- Tab Navigation ---------------- */
document.querySelectorAll(".nav-tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-tab").forEach(b => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    const target = el("tab-" + btn.dataset.tab);
    if (target) target.classList.add("active");
    if (btn.dataset.tab === "cases") loadCases(false);
    if (btn.dataset.tab === "benchmarks") loadBenchmarks();
  });
});

/* ---------------- Health & Model Status ---------------- */
async function initStatus() {
  const hp = el("health");
  const chips = el("model-chips");
  try {
    const [ready, info] = await Promise.all([api("/health/ready"), api("/v1/model")]);
    hp.className = "health-pill online";
    hp.replaceChildren(node("span", "", "dot"), node("span", "Engine Online · Format v" + ready.model_format));
    chips.replaceChildren(
      node("span", "TF-IDF Word+Char LR", "chip ok"),
      node("span", "Structural + Typed GBM", "chip ok"),
      node("span", info.has_transformer ? "PGD Transformer Active" : "Classical Fusion", info.has_transformer ? "chip ok" : "chip warn"),
      node("span", info.has_track_b_url ? "Track-B URL ML Active" : "URL Heuristic Mode", info.has_track_b_url ? "chip ok" : "chip warn"),
      node("span", `Tau(1% FPR): ${(info.threshold * 100).toFixed(1)}%`, "chip")
    );
  } catch (err) {
    hp.className = "health-pill offline";
    hp.replaceChildren(node("span", "", "dot"), node("span", "Model Unavailable"));
  }
}

/* ---------------- Presets ---------------- */
async function loadPresets() {
  const bar = el("preset-buttons");
  if (!bar) return;
  try {
    const items = await api("/v1/presets");
    bar.replaceChildren();
    items.forEach(p => {
      const btn = node("button", p.tag, "preset-btn");
      btn.type = "button";
      btn.title = p.title;
      btn.onclick = () => {
        el("file").value = "";
        el("raw").value = p.raw;
        el("scan").requestSubmit();
      };
      bar.append(btn);
    });
  } catch (_) {}
}

/* ---------------- Render Email Forensic Output ---------------- */
function renderScanResult(data) {
  const out = el("result");
  out.className = "";
  const box = node("div", "", `verdict-box ${data.action}`);
  const titleRow = node("div", "", "verdict-title");
  titleRow.append(
    node("span", ACTION_LABELS[data.action] || data.action),
    node("span", data.scores ? `${(data.scores.fusion * 100).toFixed(1)}% Risk` : "Unscored")
  );
  box.append(titleRow);
  box.append(node("p", data.reason || `Scan #${data.scan_id || "live"} · ${data.evidence.links} links · ${data.evidence.attachments} attachments · ${data.evidence.link_target_mismatches} link mismatches`));

  if (data.scores) {
    const bars = node("div", "", "score-bars");
    const entries = [
      ["Fusion Score", data.scores.fusion],
      ["Text (Normalized)", data.scores.text],
      ["Structure & Typed", data.scores.structure],
    ];
    if (data.scores.transformer !== undefined) {
      entries.push(["PGD Transformer", data.scores.transformer]);
    }
    entries.forEach(([label, val]) => {
      const row = node("div", "", "score-row");
      const track = node("div", "", "bar-track");
      const fill = node("div", "", "bar-fill " + (val >= data.threshold ? "danger" : "safe"));
      fill.style.width = `${Math.min(100, Math.max(2, val * 100)).toFixed(1)}%`;
      track.append(fill);
      row.append(node("span", label), track, node("span", `${(val * 100).toFixed(1)}%`));
      bars.append(row);
    });
    box.append(bars);
  }

  out.replaceChildren(box);
  if (data.scan_id) {
    out.append(node("p", `Logged Case #${data.scan_id} · Message SHA256: ${data.message_id.slice(0, 16)}…`, "mono-dim"));
  }
  if (el("scan-latency") && data.latency_ms !== undefined) {
    el("scan-latency").textContent = `${data.latency_ms} ms`;
  }
  out.append(evidenceDrawer(data));

  // Render deep XAI grid if available
  const deep = el("xai-deep-grid");
  if (!data.token_heatmap || !data.drift_telemetry) {
    deep.classList.add("hidden");
    return;
  }
  deep.classList.remove("hidden");
  renderHeatmap(data.token_heatmap);
  renderDriftAndShap(data);
}

function renderHeatmap(tokens) {
  const box = el("token-heatmap");
  const tt = el("token-tooltip");
  box.replaceChildren();
  tokens.forEach(tok => {
    if (tok.is_space) {
      box.append(document.createTextNode(tok.text));
      return;
    }
    const span = node("span", tok.text, "tok" + (tok.changed_by_normalizer ? " tok-norm" : ""));
    const s = tok.score;
    if (s > 0.05) {
      const alpha = Math.min(0.75, 0.14 + Math.abs(s) * 0.65);
      span.style.backgroundColor = `rgba(255, 92, 99, ${alpha.toFixed(2)})`;
    } else if (s < -0.05) {
      const alpha = Math.min(0.65, 0.12 + Math.abs(s) * 0.55);
      span.style.backgroundColor = `rgba(56, 189, 248, ${alpha.toFixed(2)})`;
    }
    span.addEventListener("mouseenter", e => {
      tt.replaceChildren(
        node("div", `Token: ${tok.text}`),
        node("div", `Normalized: ${tok.normalized}`),
        node("div", `Attribution: ${tok.raw_logit >= 0 ? "+" : ""}${tok.raw_logit}`),
        node("div", `Category: ${tok.category}`)
      );
      tt.classList.remove("hidden");
      tt.style.left = (e.clientX + 12) + "px";
      tt.style.top = (e.clientY + 12) + "px";
    });
    span.addEventListener("mousemove", e => {
      tt.style.left = (e.clientX + 12) + "px";
      tt.style.top = (e.clientY + 12) + "px";
    });
    span.addEventListener("mouseleave", () => tt.classList.add("hidden"));
    box.append(span);
  });
}

function renderDriftAndShap(data) {
  const d = data.drift_telemetry;
  const alertEl = el("drift-alert");
  if (d.stuffing_suspected) {
    alertEl.textContent = `STUFFING / DRIFT ANOMALY DETECTED: B3 Occlusion Delta = +${(d.b3_occlusion_delta * 100).toFixed(1)}%, ADR_neg = ${d.adr_neg}, Semantic Coherence Divergence = ${d.scd}.`;
    alertEl.classList.remove("hidden");
  } else {
    alertEl.classList.add("hidden");
  }

  const mGrid = el("drift-metrics");
  mGrid.replaceChildren();
  [
    ["ADR_neg (Footer Ratio)", d.adr_neg],
    ["B3 Occlusion Delta", d.b3_occlusion_delta],
    ["Semantic Div (SCD)", d.scd],
    ["Unicode Anomalies", (data.unicode_report?.homoglyph_hits || 0) + (data.unicode_report?.invisible_total || 0)],
  ].forEach(([k, v]) => {
    const tile = node("div", "", "metric-tile");
    tile.append(node("small", k), node("strong", v));
    mGrid.append(tile);
  });

  const shapBox = el("shap-drivers");
  shapBox.replaceChildren();
  (data.structural_drivers || []).forEach(drv => {
    const row = node("div", "", "driver-item");
    row.append(
      node("span", `${drv.feature} = ${drv.value}`),
      node("span", `${drv.shap_contribution >= 0 ? "+" : ""}${drv.shap_contribution}`, drv.shap_contribution > 0 ? "leg-phish" : "leg-safe")
    );
    shapBox.append(row);
  });
  if (!shapBox.children.length) shapBox.append(node("p", "No dominant structural deviations.", "mono-dim"));

  const metaBox = el("header-links-box");
  const pe = data.parsed_evidence || {};
  const auth = pe.auth_results || {};
  metaBox.replaceChildren(
    node("div", `From: ${pe.from || "(missing)"} | Reply-To: ${pe.reply_to || "(none)"}`),
    node("div", `Auth Assertions (untrusted offline): SPF=${auth.spf} · DKIM=${auth.dkim} · DMARC=${auth.dmarc}`),
    node("div", `Hidden CSS Chars: ${data.evidence.hidden_chars} | OCR/PDF Chars: ${data.evidence.ocr_chars}`),
    node("div", `Link Target Mismatches: ${data.evidence.link_target_mismatches} | Brand Mismatch: ${data.evidence.brand_claim_mismatch}`)
  );
}

/* ---------------- Scan Form Submit ---------------- */
el("scan").onsubmit = async event => {
  event.preventDefault();
  const button = event.submitter;
  const file = el("file").files[0];
  const raw = el("raw").value;
  const output = el("result");
  if (Boolean(file) === Boolean(raw.trim())) {
    output.textContent = "Choose either one .eml file OR paste raw text.";
    return;
  }
  if (button) button.disabled = true;
  output.textContent = "Running multi-model inspection + XAI…";
  try {
    const data = await api("/v1/scan", {
      method: "POST",
      headers: { "Content-Type": "message/rfc822" },
      body: file || raw,
    });
    renderScanResult(data);
  } catch (err) {
    output.textContent = err.message;
  } finally {
    if (button) button.disabled = false;
  }
};

el("clear-scan").onclick = () => {
  el("file").value = "";
  el("raw").value = "";
  el("xai-deep-grid").classList.add("hidden");
  el("result").className = "result-empty";
  el("result").textContent = "Submit a message to inspect calibrated scores and XAI evidence.";
};

/* ---------------- Adversarial Simulator & Counterfactual Lab ---------------- */
document.querySelectorAll(".btn-attack").forEach(btn => {
  btn.addEventListener("click", async () => {
    const out = el("sim-output");
    out.className = "";
    out.textContent = `Running ${btn.dataset.atk} evasion test…`;
    try {
      const data = await api("/v1/simulate-attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: el("sim-subject").value,
          body_text: el("sim-body").value,
          attack_type: btn.dataset.atk,
        }),
      });
      const cards = node("div", "", "compare-cards");

      const baseCard = node("div", "", "compare-card " + (data.naive_unhardened.evaded ? "evaded" : "protected"));
      baseCard.append(
        node("small", "UNHARDENED BASELINE (NO NORMALIZER)"),
        node("h3", data.naive_unhardened.evaded ? "EVADED!" : "CAUGHT"),
        node("p", `Score: ${(data.naive_unhardened.score * 100).toFixed(1)}%`)
      );

      const hAction = data.arxai_hardened.action;
      const hScore = data.arxai_hardened.scores?.fusion ?? 0;
      const arCard = node("div", "", "compare-card " + (hAction === "below_threshold" ? "evaded" : "protected"));
      arCard.append(
        node("small", "AR-XAI HARDENED HYBRID"),
        node("h3", ACTION_LABELS[hAction] || hAction),
        node("p", `Score: ${(hScore * 100).toFixed(1)}% | Drift Override: ${Boolean(data.arxai_hardened.drift_telemetry?.stuffing_suspected)}`)
      );
      cards.append(baseCard, arCard);

      out.replaceChildren(
        cards,
        node("p", `Payload Validity Check: ${data.payload_valid ? "PASSED (URL & CTA preserved)" : "FAILED (" + data.validity_reasons.join(",") + ")"}`, "mono-dim"),
        node("h3", "Generated Attack Artifact", "sub-h3"),
        node("pre", data.attacked_body, "json-pre")
      );
    } catch (err) {
      out.textContent = err.message;
    }
  });
});

async function runCounterfactual() {
  const out = el("cf-output");
  out.className = "";
  out.textContent = "Computing counterfactual edits…";
  try {
    const data = await api("/v1/counterfactual", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        subject: el("sim-subject").value,
        body_text: el("cf-body").value,
      }),
    });
    const cf = data.counterfactual;
    const summary = node("div", "", `verdict-box ${data.action}`);
    summary.append(
      node("div", `Live Score: ${(cf.original_score * 100).toFixed(1)}% -> Counterfactual: ${(cf.counterfactual_score * 100).toFixed(1)}% (Threshold ${(cf.threshold * 100).toFixed(1)}%)`),
      node("div", cf.flipped_to_safe ? "Minimal Edits Flip Verdict -> SAFE" : "High-Signal Phishing Drivers Remain")
    );
    const list = node("div", "", "driver-list");
    (cf.edits || []).forEach(ed => {
      const row = node("div", "", "driver-item");
      row.append(node("span", ed.description), node("span", `${(ed.delta * 100).toFixed(1)}%`, "leg-safe"));
      list.append(row);
    });
    out.replaceChildren(summary, list);
  } catch (err) {
    out.textContent = err.message;
  }
}
el("run-cf-btn").onclick = runCounterfactual;
let cfTimer = null;
el("cf-body").addEventListener("input", () => {
  clearTimeout(cfTimer);
  cfTimer = setTimeout(runCounterfactual, 450);
});

/* ---------------- Case Triage Queue ---------------- */
let before = null;
let generation = 0;

async function loadCases(append = false) {
  const current = ++generation;
  const cases = el("cases");
  if (!append) { cases.replaceChildren(); before = null; }
  el("more").hidden = true;
  el("stats").textContent = "Loading…";
  try {
    const [rows, stats] = await Promise.all([
      api(`/v1/scans?limit=20&pending=${el("filter").value}${before ? "&before=" + before : ""}`),
      api("/v1/stats"),
    ]);
    if (current !== generation) return;
    el("stats").textContent = `${stats.awaiting_review} awaiting review`;
    if (el("nav-pending-badge")) el("nav-pending-badge").textContent = stats.awaiting_review;
    if (!rows.length && !append) cases.append(node("p", "No matching cases."));
    rows.forEach(data => {
      const card = node("article", "", "case-card");
      const head = node("div", "", "case-head");
      head.append(
        node("strong", `${(data.kind || "email").toUpperCase()} #${data.scan_id} · ${ACTION_LABELS[data.action] || data.action}`),
        node("span", `${data.created} UTC · ${data.analyst_verdict || "Unreviewed"}`, "mono-dim")
      );
      card.append(head, evidenceDrawer(data));

      const actRow = node("div", "", "case-actions");
      if (!data.analyst_verdict) {
        const select = document.createElement("select");
        select.setAttribute("aria-label", "Verdict for case " + data.scan_id);
        select.add(new Option("Choose verdict", ""));
        ["phishing", "benign", "inconclusive"].forEach(v => select.add(new Option(v, v)));
        const btn = node("button", "Save verdict", "btn-primary");
        btn.onclick = async () => {
          if (!select.value) { select.focus(); return; }
          btn.disabled = true;
          try {
            await api(`/v1/scans/${data.scan_id}/review`, {
              method: "PUT",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ verdict: select.value }),
            });
            await loadCases(false);
          } catch (err) {
            el("stats").textContent = err.message;
            btn.disabled = false;
          }
        };
        actRow.append(select, btn);
      }
      const dl = node("button", "Download JSON Report", "btn-ghost");
      dl.onclick = async () => {
        const rep = await api(`/v1/scans/${data.scan_id}/report`);
        const blob = new Blob([JSON.stringify(rep, null, 2)], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `phishguard-case-${data.scan_id}.json`;
        a.click();
      };
      actRow.append(dl);
      card.append(actRow);
      cases.append(card);
    });
    before = rows.at(-1)?.scan_id;
    el("more").hidden = rows.length < 20;
  } catch (err) {
    if (current === generation) {
      el("stats").textContent = err.message;
      el("more").hidden = !append;
    }
  }
}

el("refresh").onclick = () => loadCases(false);
el("filter").onchange = () => loadCases(false);
el("more").onclick = () => loadCases(true);

/* ---------------- Research Benchmarks Loader ---------------- */
function makeTable(headers, rows) {
  const tbl = node("table", "", "data-table");
  const thead = document.createElement("thead");
  const hr = document.createElement("tr");
  headers.forEach(h => hr.append(node("th", h)));
  thead.append(hr);
  const tbody = document.createElement("tbody");
  rows.forEach(r => {
    const tr = document.createElement("tr");
    r.forEach(c => tr.append(node("td", c)));
    tbody.append(tr);
  });
  tbl.append(thead, tbody);
  return tbl;
}

async function loadBenchmarks() {
  const root = el("benchmarks-root");
  root.textContent = "Loading verified evaluation reports…";
  try {
    const data = await api("/v1/benchmarks");
    root.replaceChildren();

    if (data.corpus_manifest) {
      root.append(node("h3", "1. Master Multi-Source Corpus Composition", "sub-h3"));
      const rows = Object.entries(data.corpus_manifest.source_by_label || {}).map(([src, cnts]) => [
        src, String(cnts.benign || 0), String(cnts.phishing || 0), String(cnts.spam || 0),
      ]);
      root.append(makeTable(["Source", "Benign", "Phishing", "Spam (Excluded from Binary)"], rows));
    }

    if (data.training_report?.results) {
      root.append(node("h3", "2. E2 Pipeline Component Ablation (Campaign-Grouped S2 Test)", "sub-h3"));
      const rows = Object.entries(data.training_report.results).map(([name, m]) => [
        name,
        `${(m.recall * 100).toFixed(2)}%`,
        `${(m.fpr * 100).toFixed(2)}%`,
        m.at_01pct_fpr ? `${(m.at_01pct_fpr.recall * 100).toFixed(2)}%` : "—",
        m.ece_test !== undefined ? m.ece_test.toFixed(4) : "—",
        m.brier_test !== undefined ? m.brier_test.toFixed(4) : "—",
      ]);
      root.append(makeTable(["Branch / Model", "Recall @ 1% FPR", "Realized FPR", "Recall @ 0.1% FPR", "ECE", "Brier"], rows));
    }

    if (data.benchmarks?.adversarial_e4_e5_e13?.families) {
      root.append(node("h3", "3. E4 / E5 / E13 Payload-Valid Adversarial Evasion Results", "sub-h3"));
      const rows = Object.entries(data.benchmarks.adversarial_e4_e5_e13.families).map(([fam, f]) => [
        fam,
        `${(f.validity_rate * 100).toFixed(1)}%`,
        `${(f.asr_baseline_unhardened * 100).toFixed(1)}%`,
        `${(f.asr_arxai_hardened * 100).toFixed(1)}%`,
        `${(f.robust_recall_arxai * 100).toFixed(1)}%`,
      ]);
      root.append(makeTable(["Attack Family", "Validity Rate", "Baseline ASR", "AR-XAI ASR", "AR-XAI Robust Recall"], rows));
    }

    if (data.benchmarks?.e8_adr_preregistered) {
      root.append(node("h3", "4. E8 Pre-Registered Attribution Drift (ADR) vs Baselines B1 / B3 / SCD", "sub-h3"));
      const e8 = data.benchmarks.e8_adr_preregistered;
      root.append(makeTable(
        ["Detector Signal", "Stuffing Separation AUROC", "Notes"],
        [
          ["ADR_neg (Integrated/Linear)", String(e8.auroc_adr_neg), `95% CI Delta vs Best Base: [${e8.delta_auroc_ci95?.join(", ")}]`],
          ["B1 (Low-Segment Token Fraction)", String(e8.auroc_b1_low_frac), "Trivial structural baseline"],
          ["B3 (2-Pass Occlusion Delta)", String(e8.auroc_b3_occlusion), "Fast-path hierarchical level 1"],
          ["SCD (Semantic Coherence Div)", String(e8.auroc_scd), "Detects T5 interleaved padding"],
        ]
      ));
      root.append(node("p", `Pre-Registered Outcome: ${e8.note}`, "mono-dim"));
    }

    if (data.external_zenodo?.overall?.metrics) {
      root.append(node("h3", "5. External Untouched Benchmark (Zenodo 23954793 v3, n=2,000)", "sub-h3"));
      const zm = data.external_zenodo.overall.metrics;
      root.append(makeTable(
        ["Metric", "Value", "95% Binomial CI"],
        [
          ["Automatic Phishing Recall", `${(zm.automatic_recall.value * 100).toFixed(2)}%`, `[${zm.automatic_recall.binomial_ci95.map(x => (x*100).toFixed(1)+"%").join(", ")}]`],
          ["Automatic False Positive Rate", `${(zm.false_positive_rate.value * 100).toFixed(2)}%`, `[${zm.false_positive_rate.binomial_ci95.map(x => (x*100).toFixed(1)+"%").join(", ")}]`],
          ["Human Referral Rate", `${(zm.referral_rate.value * 100).toFixed(2)}%`, `[${zm.referral_rate.binomial_ci95.map(x => (x*100).toFixed(1)+"%").join(", ")}]`],
        ]
      ));
    }

    if (data.track_b_url) {
      root.append(node("h3", "6. Track B Website & URL ML Classifier (PhreshPhish + URL Corpora)", "sub-h3"));
      const tb = data.track_b_url;
      root.append(makeTable(
        ["ROC-AUC", "PR-AUC", "Test Recall @ 1% FPR", "Test FPR", "Test Samples"],
        [[
          tb.roc_auc.toFixed(4), tb.pr_auc.toFixed(4),
          `${(tb.test_at_1pct_fpr.recall * 100).toFixed(2)}%`,
          `${(tb.test_at_1pct_fpr.fpr * 100).toFixed(2)}%`,
          String(tb.counts.test),
        ]]
      ));
    }
  } catch (err) {
    root.textContent = "Failed to load benchmarks: " + err.message;
  }
}

el("reload-bench").onclick = loadBenchmarks;

/* ---------------- Boot ---------------- */
initStatus();
loadPresets();
loadCases(false);
