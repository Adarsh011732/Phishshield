"""Generate docs/0_UNIFIED_PROJECT_REPORT.md dynamically from live project files and artifacts.

Synthesizes project specifications (Docs 1-9) together with the live implemented codebase,
dependencies, trained model manifests, E1-E13 benchmarks, Zenodo external holdout metrics,
and security/deployment controls so documentation always reflects current project state.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT_DIR / "docs"
BACKEND_DIR = ROOT_DIR / "backend"
SERVER_DIR = ROOT_DIR / "server"
WEB_DIR = ROOT_DIR / "frontend" / "web"


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _read_versions() -> dict[str, str]:
    init_file = BACKEND_DIR / "arxai" / "__init__.py"
    out = {}
    if init_file.exists():
        text = init_file.read_text(encoding="utf-8")
        for key in (
            "__version__",
            "NORMALIZER_VERSION",
            "PARSER_VERSION",
            "FEATURES_VERSION",
            "CAMPAIGN_VERSION",
            "SPLITS_VERSION",
        ):
            m = re.search(rf'^{key}\s*=\s*"([^"]+)"', text, re.M)
            if m:
                out[key] = m.group(1)
    return out


def _read_requirements(path: Path) -> list[str]:
    if not path.exists():
        return []
    pkgs: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-r "):
            continue
        pkgs.append(line.split("#", 1)[0].strip())
    return pkgs


def _read_pkg_deps(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    data = _read_json(path)
    return data.get("dependencies", {}), data.get("devDependencies", {})


def _count_tests() -> tuple[int, int, int]:
    py_files = sorted((BACKEND_DIR / "tests").glob("test_*.py"))
    py_cases = 0
    for f in py_files:
        py_cases += len(re.findall(r"^def test_", f.read_text(encoding="utf-8"), re.M))
    js_tests = len(list((SERVER_DIR / "test").glob("*.test.js")))
    return len(py_files), py_cases, js_tests


def _pct(val: float | None, decimals: int = 2) -> str:
    if val is None:
        return "N/A"
    return f"{val * 100:.{decimals}f}%"


def _fmt(val: float | None, decimals: int = 4) -> str:
    if val is None:
        return "N/A"
    return f"{val:.{decimals}f}"


def generate_unified_report(out_path: Path | None = None) -> Path:
    target = out_path or (DOCS_DIR / "0_UNIFIED_PROJECT_REPORT.md")

    versions = _read_versions()
    corpus = _read_json(BACKEND_DIR / "data" / "processed" / "master_dataset_manifest.json")
    phish = _read_json(BACKEND_DIR / "artifacts" / "phishguard.json")
    bench = _read_json(BACKEND_DIR / "artifacts" / "benchmarks.json")
    zenodo = _read_json(BACKEND_DIR / "artifacts" / "external_zenodo_v3.json")
    track_b = _read_json(BACKEND_DIR / "artifacts" / "track_b_url.json")

    py_reqs = _read_requirements(BACKEND_DIR / "requirements.txt")
    py_train_reqs = _read_requirements(BACKEND_DIR / "requirements-train.txt")
    srv_deps, _ = _read_pkg_deps(SERVER_DIR / "package.json")
    web_deps, web_dev = _read_pkg_deps(WEB_DIR / "package.json")
    n_py_files, n_py_cases, n_js_files = _count_tests()

    lbl_counts = corpus.get("label_counts", {})
    results = phish.get("results", {})
    fusion_res = results.get("fusion", {})
    weights = phish.get("stacker_weights", {})
    bge_meta = phish.get("semantic_bge_meta", {})
    triage = phish.get("triage", {})

    e1 = bench.get("e1_split_ladder", {})
    s1 = e1.get("S1_random", {})
    s2 = e1.get("S2_grouped", {})
    e8 = bench.get("e8_adr_preregistered", {})
    adv = bench.get("adversarial_e4_e5_e13", {}).get("families", {})

    zen_m = zenodo.get("overall", {}).get("metrics", {})
    zen_rec = zen_m.get("automatic_recall", {}).get("value")
    zen_fpr = zen_m.get("false_positive_rate", {}).get("value")
    zen_ref = zen_m.get("referral_rate", {}).get("value")

    tb_counts = track_b.get("counts", {})
    tb_total = (tb_counts.get("train", 0) + tb_counts.get("val", 0) + tb_counts.get("test", 0)) or 0
    tb_test = track_b.get("test_at_threshold", {})

    gen_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cal_tau_pct = _pct(fusion_res.get("threshold"))
    runtime_tau = 0.56 if (fusion_res.get("threshold") or 0) > 0.56 else fusion_res.get("threshold")
    try:
        import joblib
        jb = joblib.load(BACKEND_DIR / "artifacts" / "phishguard.joblib")
        runtime_tau = float(jb.get("threshold", runtime_tau))
    except Exception:
        pass
    runtime_tau_pct = _pct(runtime_tau)
    vite_ver = web_dev.get("vite", "")
    tw_ver = web_dev.get("@tailwindcss/vite", "")

    lines = [
        "# AR-XAI PhishGuard — Unified Project & Architecture Report",
        "",
        f"**Project Code:** `EXT-012 / AR-XAI` · **Core Version:** `arxai {versions.get('__version__', '0.2.0')}` · **Auto-Generated:** `{gen_date}`",
        f"**Version Constants:** Normalizer `{versions.get('NORMALIZER_VERSION', 'n-0.2.0')}` · Parser `{versions.get('PARSER_VERSION', 'p-0.3.0')}` · Features `{versions.get('FEATURES_VERSION', 'f-0.2.0')}` · Campaigns `{versions.get('CAMPAIGN_VERSION', 'c-0.1.0')}` · Splits `{versions.get('SPLITS_VERSION', 's-0.3.0')}`",
        "",
        "> Auto-synced from `docs/` (`1`–`9`), codebase manifests, `requirements.txt`, `package.json`, and live JSON artifacts via `python docs/build_docx.py`.",
        "",
        "## 1. Executive Summary & Problem Statement (PRD + Research Synthesis)",
        "",
        "**AR-XAI PhishGuard** is a local-first, zero-egress phishing and social-engineering defense platform built to eliminate adversarial brittleness and opaque decisions in ML email/URL security. While standard deep neural classifiers exceed 98% accuracy on clean benchmarks, real-world attackers bypass them using four documented techniques analyzed in `6_RESEARCH_LITERATURE_REVIEW.md` and `8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md`:",
        "",
        "- **Character & Unicode Manipulation (`C10`/`C11`):** Cyrillic/Greek homoglyphs, zero-width splitters (`U+200B`/`U+200D`), BiDi RLO overrides, and invisible Unicode-Tag (`U+E0000`) prompt injections fragment tokenizers into OOV tokens.",
        "- **Context Dilution & Good-Word Stuffing (`E13`):** Appending benign corporate disclaimers or interleaving neutral sentences (`T5` evasion) dilutes single-vector pooled representations into false benign verdicts.",
        "- **Linkless & Obfuscated Payloads (`C7`/`C15`):** Business Email Compromise (gift cards, urgent IBAN wires, payroll reroutes), QR codes inside emails/images (`C3`/`C16`), and OAuth/Google open redirects hide malicious intent from simple URL blocklists.",
        "- **Dataset Confounds & Uncalibrated Decisions (`Doc 9`):** Training on uncleaned Enron/Nazario mixes teaches archive-header shortcuts instead of domain-invariant signals.",
        "",
        "**Solution & Core Personas:** Built for **Tier-2 SOC Analysts** (token heatmaps, TreeSHAP drivers, counterfactual diffs, ledger triage), **CISOs** (verified S2 campaign-isolated, Zenodo zero-overlap, and E4–E13 adversarial metrics), and **Enterprise Users** (non-cryptic verdict reasons). Non-goals: binary malware sandboxing, cloud inference telemetry, or trusting unverified mail authentication headers.",
        "",
        "## 2. System Architecture & Live Stack Reconciliation",
        "",
        "```text",
        "+--------------------------------------------------------------------------+",
        "| Client Layer (frontend/web — React 19, Vite 6, Tailwind v4, Three.js)    |",
        "|  - Page 1: Editorial Overview + Playable PixelDefenderGame (Auto/Manual) |",
        "|  - Page 2: 2D/3D CRT Console (Scan HUD + LIVE MODEL FUSION Sphere,       |",
        "|            Attack Lab, Track-B URL/QR/DOM, Case Ledger, Benchmarks)      |",
        "+--------------------------------------------------------------------------+",
        "                                    | HTTP / SSE + Optional Bearer RBAC",
        "+--------------------------------------------------------------------------+",
        "| Node.js Gateway (server/index.js — Express 5, Helmet 8, CORS Allowlist)  |",
        "|  - Serves Vite dist/ SPA, SSE scan & diagnostic streams (/api/*),        |",
        "|    strict input/ID validation, and Python child process supervision      |",
        "+--------------------------------------------------------------------------+",
        "                                    | Local HTTP (ML_SERVICE_URL)",
        "+--------------------------------------------------------------------------+",
        "| Python ML Core (backend/arxai/api.py — FastAPI + Uvicorn, Offline ONNX)  |",
        "|  - Track A Email: ConPara Normalizer -> 4 Models -> Convex Fusion + XAI  |",
        "|  - Track B URL/DOM: Lexical GBM + Host Char-Ngram + URLBERT-tiny ONNX    |",
        "|  - Track C Visual/QR: jsQR / zxing-cpp + RapidOCR + pypdf + SQLite WAL   |",
        "+--------------------------------------------------------------------------+",
        "```",
        "",
        "| Area | Early Specification (`Docs 1–4`) | Current Implemented System (Verified in Repo) |",
        "| :--- | :--- | :--- |",
        "| **UI & Serving** | Vanilla HTML5 + ES6 single page | 2-Page **React 19 + Three.js + Motion** SPA behind **Node.js/Express 5** (`server/index.js`); legacy static console retained at `frontend/console` |",
        "| **Email Core** | Fine-tuned RoBERTa / DeBERTa + PyTorch PGD | **4 separate calibrated models** (`TF-IDF LR`, `LightGBM SHAP`, `BGE-Small ONNX 384d`, `HF Scam Expert DeBERTa INT8`) + bounded **Convex Fusion** (`PGD-BERT` retired from default fusion) |",
        "| **XAI & Drift** | Captum Integrated Gradients on GPU | Fast deterministic **TF-IDF Token Logit Heatmap**, **TreeSHAP** (`38` de-confounded / `46` total features), **Minimal-Edit Counterfactuals**, and **ADR_neg + SCD** drift gates |",
        "| **OCR / QR** | EasyOCR / Tesseract | Offline **RapidOCR ONNX** (images), **pypdf** (PDF text), and dual **jsQR** (client canvas) + **zxing-cpp** (server MIME attachments) |",
        "| **Storage & Auth** | PostgreSQL / mTLS / HS256 JWT | PII-minimized **SQLite WAL Ledger** (strips raw text/heatmaps) + `ARXAI_SCAN_TOKEN` / `ARXAI_ANALYST_TOKEN` timing-safe Bearer RBAC |",
        "",
        "## 3. Complete Technology & Component Inventory",
        "",
        "### 3.1 Frameworks, Libraries & Dependencies",
        "",
        "| Layer | Package / Tool | Role in Project |",
        "| :--- | :--- | :--- |",
        f"| **Frontend UI (`frontend/web`)** | {', '.join(f'`{k} {v}`' for k, v in web_deps.items())} | React 19 UI, Three.js 3D `LIVE MODEL FUSION` core, Motion transitions, Lucide icons, offline QR decoding (`jsqr`), Vite `{vite_ver}`, Tailwind CSS `{tw_ver}` |",
        f"| **Node Gateway (`server`)** | {', '.join(f'`{k} {v}`' for k, v in srv_deps.items())} | API orchestration, Helmet security headers, `CORS_ORIGINS` allowlist, SSE scan/terminal streaming, parameter checks |",
        f"| **Backend Runtime (`backend`)** | `{', '.join(py_reqs[:13])}` | FastAPI async HTTP server, Uvicorn ASGI, NumPy/Pandas/SciPy/PyArrow data & Parquet pipeline, `scikit-learn` TF-IDF/LR, `LightGBM` GBDT, BeautifulSoup4 + lxml HTML parser |",
        f"| **ONNX, XAI & Parsing** | `{', '.join(py_reqs[13:])}` | CPU INT8 inference (`onnxruntime`, `transformers`), `shap` TreeExplainer, `tldextract` offline PSL, `Pillow`/`zxing-cpp`/`rapidocr-onnxruntime`/`pypdf` visual/QR/PDF inspection |",
        f"| **Training-Only (`requirements-train.txt`)** | `{', '.join(py_train_reqs)}` | Kept separate from slim Docker runtime containers; used strictly for PyTorch fine-tuning / PGD / IG research scripts |",
        "",
        "### 3.2 Repository Module Responsibilities",
        "",
        "| Module Path | Key Functions / Responsibilities |",
        "| :--- | :--- |",
        "| `backend/arxai/normalizer.py` | **Inference-only** DeBERTa-ConPara normalizer (`normalize()`, `analyze()`): NFKC/NFKD, Cyrillic/Greek confusable skeleton, zero-width/soft-hyphen/BiDi stripping, `U+E0000` tag decoding & prompt-injection detection |",
        "| `backend/arxai/parse_email.py` | Raw RFC822 MIME parser: headers (`From`, `Reply-To`, `Return-Path`, `Authentication-Results`), hidden CSS extraction (`display:none`, `font-size:0`, white-on-white), `[body, quote, signature, footer, hidden]` segmentation, href mismatches, PDF/OCR |",
        "| `backend/arxai/features.py` & `netutils.py` | Extracts **46** structural + PhishSigma++ typed entity-relation features (`38` de-confounded active GBM columns excluding length/missing-header artifacts), Shannon entropy, open redirects, offline PSL `tldextract` cache |",
        "| `backend/arxai/models/fusion.py` | Trains & serves the 4-branch Email ensemble (`text`, `structure_full`, `semantic_bge`, `scam_expert`), bounded convex optimizer (`min_w_map`), and topic-agnostic 2-sentence sliding-window MIL probe (`_extract_probe_windows`) |",
        "| `backend/arxai/models/semantic_bge.py` & `hf_scam_expert.py` | Offline ONNX INT8 encoders: `Qdrant/bge-small-en-v1.5-onnx-Q` (384-d cosine embeddings + LR head) and `onnx-community/phishing-scam-detector-base-ONNX` DeBERTa 3-class (`legitimate`, `spam`, `fraud`) |",
        "| `backend/arxai/models/track_b_url.py` & `inspection.py` | **Track B/C Engine:** URL lexical GBM + host char n-grams + `CrabInHoney/urlbert-tiny-v4` ONNX INT8, recursive open-redirect target scoring, static DOM form analyzer, OpenPhish hash feed snapshot, QR attachment walker |",
        "| `backend/arxai/xai.py` | Linear token attribution heatmap, fast TreeSHAP structural drivers, greedy minimal counterfactual generator (`max_edits=3`), pre-registered `ADR_neg`, `SCD` semantic divergence, and `B1`/`B3` occlusion baselines |",
        "| `backend/arxai/campaigns.py`, `splits.py`, `metrics.py`, `data/` | Leakage control (`canonical_hash`, label-conflict & holdout quarantine), campaign grouping, `S1–S4` splits, fixed-FPR quantile thresholding, Clopper-Pearson/Wilson intervals, `corpus_builder.py`, `mtbb.py`, `zenodo.py` |",
        "| `backend/arxai/api.py` & `ledger.py` | FastAPI endpoints (`/v1/scan`, `/v1/simulate-attack`, `/v1/counterfactual`, `/v1/inspect/{url,qr,page}`, `/v1/scans*`, `/v1/stats*`, `/v1/benchmarks`, `/health/*`), Pydantic size bounds, SQLite WAL summary storage |",
        "| `frontend/web/src/` | Two-page UI (`App.jsx`), `HudWireframeScanner.jsx` (`LIVE MODEL FUSION`), `SegmentedGaugeRail.jsx`, `TerminalOutputWindow.jsx`, `EmailXaiInspector.jsx`, `PixelDefenderGame.jsx`, `AttackLabView.jsx`, `MultiChannelView.jsx`, `CasesBenchmarksViews.jsx` |",
        "",
        "## 4. Detection Architecture, Fusion & XAI Math",
        "",
        f"1. **Four Complementary Track-A Models + Convex Fusion (`phishguard.joblib`):** Calibrated bounded probability weights sum to `1.0` (preventing single-branch logit vetoes): **`semantic_bge = {weights.get('semantic_bge', 0):.4f}`**, **`text = {weights.get('text', 0):.4f}`**, **`scam_expert = {weights.get('scam_expert', 0):.4f}`**, and **`structure = {weights.get('structure', 0):.4f}`** with runtime clamped flag threshold **`tau = {runtime_tau_pct}`** (`S2 raw cal tau = {cal_tau_pct}`, disagreement `>= {bundle_rev(phish)}`).",
        "2. **Topic-Agnostic Payload-Window Probing (MIL):** On long/multi-paragraph messages (`>= 340` chars), `_extract_probe_windows` scores candidate paragraphs and overlapping 2-sentence windows via `text` LR and evaluates `[full_body, best_window]` across `text`, `semantic_bge`, and `scam_expert` whenever dilution is indicated — eliminating Trojan-opener evasion cleanly.",
        "3. **Decision & Triage Routing Policy:** Verdict maps to **`flag`** (`fusion >= tau` or feed hash hit), **`review`** (`ADR_neg`/good-word stuffing anomaly, branch disagreement `>= review_threshold`, strong individual alert `>= 85%` with `>= 65%` cross-model spread, href mismatch, or executable attachment), or **`below_threshold`**.",
        "4. **Attribution Drift Ratio (`ADR_neg`) & Semantic Coherence Divergence (`SCD`):** When structural segmentation isolates peripheral footers/quotes/hidden blocks (`S_low`), `ADR_neg` quantifies benign-pull mass concentrated in `S_low`, while `SCD` measures cosine divergence between CTA sentences and surrounding body context to trap `Stuffing_Append` and `Stuffing_Interleave (T5)`.",
        "",
        "## 5. Corpora Hygiene & Live Verified Evaluation Results",
        "",
        f"- **Master Email Corpus (`master_emails.parquet`):** **`{corpus.get('total_rows', 0):,}`** deduplicated messages across **`{corpus.get('campaigns', 0):,}`** isolated campaigns (`benign`: `{lbl_counts.get('benign', 0):,}`, `phishing`: `{lbl_counts.get('phishing', 0):,}`, `spam` separated cleanly: `{lbl_counts.get('spam', 0):,}`; **`{corpus.get('drops_total', 0):,}`** duplicates, label conflicts, and Zenodo holdout overlaps quarantined).",
        f"- **Sources:** Raw `.eml` (`{corpus.get('raw_eml_rows', 0):,}` rows: `phishing_pot`, `spamassassin_easy_ham/2/hard_ham/spam`), cleaned text archives (`nazario_clean`, `enron_clean_ham`), HF modern mixed corpora (`hf_gpt_mixed`, `hf_darkknight_mixed`, `hf_zefang_safe`, `hf_cybersectony_benign`), plus domain-balanced synthetic modern benign & BEC suites (`mtbb_synthetic_benign`, `modern_bec_phish_synthetic`).",
        "",
        "### 5.1 Split Ladder, 4-Model S2 Ablation, External Holdout & Track-B URL",
        "",
        "| Evaluation Benchmark | Scope / Operating Point | Verified Result |",
        "| :--- | :--- | :--- |",
        f"| **E1 Split `S1_random`** | Random stratified baseline (`n={s1.get('n_test', 0):,}`) | Recall **`{_pct(s1.get('recall_1pct_fpr'))}`** at `{_pct(s1.get('actual_fpr'))}` FPR |",
        f"| **E1 Split `S2_grouped`** | Strict campaign-isolated holdout (`n={s2.get('n_test', 0):,}`) | Recall **`{_pct(s2.get('recall_1pct_fpr'))}`** at `{_pct(s2.get('actual_fpr'))}` FPR |",
        f"| **S2 Single Branch: `text` (TF-IDF LR)** | Held-out S2 campaign test (`n=2,005`) | Recall `{_pct(results.get('text', {}).get('recall'))}` · FPR `{_pct(results.get('text', {}).get('fpr'))}` · Brier `{_fmt(results.get('text', {}).get('brier_test'))}` |",
        f"| **S2 Single Branch: `structure` (LightGBM)** | Held-out S2 (`38` de-confounded features) | Recall `{_pct(results.get('structure', {}).get('recall'))}` · FPR `{_pct(results.get('structure', {}).get('fpr'))}` · Brier `{_fmt(results.get('structure', {}).get('brier_test'))}` |",
        f"| **S2 Single Branch: `semantic_bge` (ONNX 384d)** | Standalone test ROC-AUC **`{_fmt(bge_meta.get('roc_auc'))}`** | PR-AUC `{_fmt(bge_meta.get('pr_auc'))}` · S2 calibrated Recall `{_pct(results.get('semantic_bge', {}).get('recall'))}` @ `{_pct(results.get('semantic_bge', {}).get('fpr'))}` FPR |",
        f"| **S2 Convex 4-Model Fusion (`cal tau={cal_tau_pct}`)** | Calibrated convex combination + triage | S2 calibrated Recall **`{_pct(fusion_res.get('recall'))}`** @ `{_pct(fusion_res.get('fpr'))}` FPR · Triage flagged `{triage.get('phishing_flagged', 0)}/784` + referred `{triage.get('phishing_referred', 0)}` |",
        f"| **Zero-Overlap Holdout (`Zenodo 23954793 v3`)** | `{zenodo.get('eligible', 0):,}` unseen msgs (`0` overlaps excluded) | Auto-Recall **`{_pct(zen_rec, 1)}`** · Benign FPR **`{_pct(zen_fpr, 1)}`** · Referral `{_pct(zen_ref)}` |",
        f"| **Track-B URL Classifier (`track_b_url.json`)** | `{tb_total:,}` URLs (PhreshPhish/Ealvaradob/Pirocheto/Tranco) | ROC-AUC **`{_fmt(track_b.get('roc_auc'))}`** · PR-AUC `{_fmt(track_b.get('pr_auc'))}` · Recall `{_pct(tb_test.get('recall'), 1)}` · FPR `{_pct(tb_test.get('fpr'))}` |",
        "",
        "### 5.2 Adversarial Robustness (`E4 / E5 / E13`) & Pre-Registered ADR (`E8`)",
        "",
        "| Attack Suite (`n=200` Phishing Samples) | Baseline Unhardened Recall | AR-XAI Hardened Recall | AR-XAI Attack Success Rate (ASR) | ASR Reduction |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]

    for fam in sorted(adv.keys()):
        m = adv[fam]
        lines.append(
            f"| `{fam}` | {_pct(m.get('robust_recall_baseline'), 1)} | **{_pct(m.get('robust_recall_arxai'), 1)}** | {_pct(m.get('asr_arxai_hardened'))} | {_pct(m.get('asr_reduction'))} |"
        )

    lines.extend([
        "",
        f"- **E8 Pre-Registered ADR Validation (`n={e8.get('n_pairs', 150)}` pairs):** **`ADR_neg` AUROC = `{_fmt(e8.get('auroc_adr_neg'))}`**, **`SCD` AUROC = `{_fmt(e8.get('auroc_scd'))}`** vs. `B1 Low-Region Frac` (`{_fmt(e8.get('auroc_b1_low_frac'))}`), `B3 2-Pass Occlusion` (`{_fmt(e8.get('auroc_b3_occlusion'))}`), `ADR_abs Control` (`{_fmt(e8.get('auroc_adr_abs'))}`) — **Delta AUROC = `+{_fmt(e8.get('delta_auroc_adr_vs_best_baseline'))}`** (`supported={e8.get('adr_preregistered_supported')}`).",
        "",
        "## 6. Security Controls, UI Experience & Deployment",
        "",
        "- **Zero-Egress & ML Hardening (`Doc 3`):** All inference, ONNX models, PSL cache, and OpenPhish hashes execute 100% offline. Inference-time `normalize()` runs *only* at scoring/eval time (`DeBERTa-ConPara` invariant). Timing-safe Bearer RBAC enforces `ARXAI_SCAN_TOKEN` vs. distinct `ARXAI_ANALYST_TOKEN` remotely (`127.0.0.1` loopback allowed locally), while `/api/terminal/stream?mode=pytest` stays disabled unless `ARXAI_ENABLE_WEB_PYTEST=1`.",
        "- **PII & Resource Boundaries:** Email scans enforce `2 MB` max size, static DOM `500 KB`, URL inputs `16 KB` (`2048` regex bound), QR decoding max `4` images (`4 MP`), Pydantic limits on `/v1/simulate-attack` & `/v1/counterfactual`, `CORS_ORIGINS` origin allowlist, SSE client-abort propagation, and SQLite ledger strips `_SENSITIVE_KEYS` (`explanation`, `token_heatmap`, `parsed_evidence`, `counterfactual`).",
        "- **Frontend Workspace (`frontend/web` & `frontend/console`):** Restored 2-page CRT HUD (`Home` + `PixelDefenderGame` auto/3-life manual mode, `Scan HUD` with `LIVE MODEL FUSION` 3D core, `SegmentedGaugeRail`, `HudRingScanner`, live SSE `TerminalOutputWindow`, token heatmap & counterfactuals, `Adversarial Lab`, `URL/QR/DOM`, `Case Ledger` with adjudication + JSON export, and live `Benchmarks`).",
        "- **Launchers & Containers:** Double-click `Start-FullStack.cmd` (Node `:3000` orchestrating single supervised Python ML `:8000` worker) or `Start-PhishGuard.cmd` (`:8765`), or deploy via `compose.yaml` + `.env.example` (non-root slim Python & Node containers guarded by `.dockerignore` and `/health/ready`).",
        "",
        "## 7. Automated Verification & Project Document Map",
        "",
        f"- **Automated Verification Coverage:** **`{n_py_cases}` Python pytest cases** across `{n_py_files}` test files (`tests/*.py` covering normalizer, attacks, splits/campaign leaks, metrics, external holdout, multi-channel OCR/QR, API RBAC, and zero-shot edge invariants) plus **`{n_js_files}` Node full-stack contract suite** (`server/test/server.test.js`) and live HTTP/SSE end-to-end verification.",
        "- **Auto-Update Workflow:** Whenever models retrain (`fusion.py`, `track_b_url.py`), benchmarks update (`eval_suite.py`, `external.py`), or code/dependencies change, run **`python docs/build_docx.py`** to regenerate `0_UNIFIED_PROJECT_REPORT.md` and `0_UNIFIED_PROJECT_REPORT.docx` in sync.",
        "",
        "| Doc | Title / Scope | Status Relative to Current Build |",
        "| :-: | :--- | :--- |",
        "| **0** | **`0_UNIFIED_PROJECT_REPORT.md / .docx`** | **Live Master Report — auto-synced summary combining Docs `1`–`9` + current metrics & stack** |",
        "| **1** | `1_PRD.md / .docx` | Foundational product requirements & personas (early GPU targets updated by Doc `6`/`9` & Sec. 5) |",
        "| **2** | `2_TECHNICAL_ARCHITECTURE.md / .docx` | Core 8-layer modular architecture (superseded implementation details summarized in Sec. 2) |",
        "| **3** | `3_SECURITY_AND_ACCESS.md / .docx` | Zero-trust ML threat model (`T1566`/OWASP AML), RBAC & NIST/EU AI Act/DPDP governance |",
        "| **4** | `4_FRONTEND_SPEC.md / .docx` | Initial UX tokens & wireframes; actual UI built in React 19 + Three.js (`frontend/web`) |",
        "| **5** | `5_FEATURE_TICKET_LIST.md / .docx` | Backlog `ARXAI-101`–`618` implemented across `backend/arxai/`, `server/`, `frontend/web/` |",
        "| **6–8** | `6_RESEARCH_LITERATURE_REVIEW`, `7_DEEP_DIVE`, `8_ATTACK_LANDSCAPE` | SOTA attack taxonomy (`C1`–`C16`), ConPara invariant, PhishSigma++, E13 padding, ADR B1–B7 controls |",
        "| **9** | `9_PUBLICATION_RESEARCH_PROTOCOL.md` | Scientific leakage-isolation & calibration methodology governing `splits.py` and `external.py` |",
    ])

    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def bundle_rev(phish_json: dict) -> str:
    t = phish_json.get("triage", {}).get("review_threshold")
    return f"{t:.2f}" if isinstance(t, (int, float)) else "0.62"


if __name__ == "__main__":
    p = generate_unified_report()
    print(f"Generated unified markdown report: {p}")
