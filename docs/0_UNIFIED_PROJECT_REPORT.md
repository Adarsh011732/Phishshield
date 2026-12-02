# AR-XAI PhishGuard — Unified Project & Architecture Report

**Project Code:** `EXT-012 / AR-XAI` · **Core Version:** `arxai 0.2.0` · **Auto-Generated:** `2026-12-02 13:00 UTC`
**Version Constants:** Normalizer `n-0.2.0` · Parser `p-0.3.0` · Features `f-0.2.0` · Campaigns `c-0.1.0` · Splits `s-0.3.0`

> Auto-synced from `docs/` (`1`–`9`), codebase manifests, `requirements.txt`, `package.json`, and live JSON artifacts via `python docs/build_docx.py`.

## 1. Executive Summary & Problem Statement (PRD + Research Synthesis)

**AR-XAI PhishGuard** is a local-first, zero-egress phishing and social-engineering defense platform built to eliminate adversarial brittleness and opaque decisions in ML email/URL security. While standard deep neural classifiers exceed 98% accuracy on clean benchmarks, real-world attackers bypass them using four documented techniques analyzed in `6_RESEARCH_LITERATURE_REVIEW.md` and `8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md`:

- **Character & Unicode Manipulation (`C10`/`C11`):** Cyrillic/Greek homoglyphs, zero-width splitters (`U+200B`/`U+200D`), BiDi RLO overrides, and invisible Unicode-Tag (`U+E0000`) prompt injections fragment tokenizers into OOV tokens.
- **Context Dilution & Good-Word Stuffing (`E13`):** Appending benign corporate disclaimers or interleaving neutral sentences (`T5` evasion) dilutes single-vector pooled representations into false benign verdicts.
- **Linkless & Obfuscated Payloads (`C7`/`C15`):** Business Email Compromise (gift cards, urgent IBAN wires, payroll reroutes), QR codes inside emails/images (`C3`/`C16`), and OAuth/Google open redirects hide malicious intent from simple URL blocklists.
- **Dataset Confounds & Uncalibrated Decisions (`Doc 9`):** Training on uncleaned Enron/Nazario mixes teaches archive-header shortcuts instead of domain-invariant signals.

**Solution & Core Personas:** Built for **Tier-2 SOC Analysts** (token heatmaps, TreeSHAP drivers, counterfactual diffs, ledger triage), **CISOs** (verified S2 campaign-isolated, Zenodo zero-overlap, and E4–E13 adversarial metrics), and **Enterprise Users** (non-cryptic verdict reasons). Non-goals: binary malware sandboxing, cloud inference telemetry, or trusting unverified mail authentication headers.

## 2. System Architecture & Live Stack Reconciliation

```text
+--------------------------------------------------------------------------+
| Client Layer (frontend/web — React 19, Vite 6, Tailwind v4, Three.js)    |
|  - Page 1: Editorial Overview + Playable PixelDefenderGame (Auto/Manual) |
|  - Page 2: 2D/3D CRT Console (Scan HUD + LIVE MODEL FUSION Sphere,       |
|            Attack Lab, Track-B URL/QR/DOM, Case Ledger, Benchmarks)      |
+--------------------------------------------------------------------------+
                                    | HTTP / SSE + Optional Bearer RBAC
+--------------------------------------------------------------------------+
| Node.js Gateway (server/index.js — Express 5, Helmet 8, CORS Allowlist)  |
|  - Serves Vite dist/ SPA, SSE scan & diagnostic streams (/api/*),        |
|    strict input/ID validation, and Python child process supervision      |
+--------------------------------------------------------------------------+
                                    | Local HTTP (ML_SERVICE_URL)
+--------------------------------------------------------------------------+
| Python ML Core (backend/arxai/api.py — FastAPI + Uvicorn, Offline ONNX)  |
|  - Track A Email: ConPara Normalizer -> 4 Models -> Convex Fusion + XAI  |
|  - Track B URL/DOM: Lexical GBM + Host Char-Ngram + URLBERT-tiny ONNX    |
|  - Track C Visual/QR: jsQR / zxing-cpp + RapidOCR + pypdf + SQLite WAL   |
+--------------------------------------------------------------------------+
```

| Area | Early Specification (`Docs 1–4`) | Current Implemented System (Verified in Repo) |
| :--- | :--- | :--- |
| **UI & Serving** | Vanilla HTML5 + ES6 single page | 2-Page **React 19 + Three.js + Motion** SPA behind **Node.js/Express 5** (`server/index.js`); legacy static console retained at `frontend/console` |
| **Email Core** | Fine-tuned RoBERTa / DeBERTa + PyTorch PGD | **4 separate calibrated models** (`TF-IDF LR`, `LightGBM SHAP`, `BGE-Small ONNX 384d`, `HF Scam Expert DeBERTa INT8`) + bounded **Convex Fusion** (`PGD-BERT` retired from default fusion) |
| **XAI & Drift** | Captum Integrated Gradients on GPU | Fast deterministic **TF-IDF Token Logit Heatmap**, **TreeSHAP** (`38` de-confounded / `46` total features), **Minimal-Edit Counterfactuals**, and **ADR_neg + SCD** drift gates |
| **OCR / QR** | EasyOCR / Tesseract | Offline **RapidOCR ONNX** (images), **pypdf** (PDF text), and dual **jsQR** (client canvas) + **zxing-cpp** (server MIME attachments) |
| **Storage & Auth** | PostgreSQL / mTLS / HS256 JWT | PII-minimized **SQLite WAL Ledger** (strips raw text/heatmaps) + `ARXAI_SCAN_TOKEN` / `ARXAI_ANALYST_TOKEN` timing-safe Bearer RBAC |

## 3. Complete Technology & Component Inventory

### 3.1 Frameworks, Libraries & Dependencies

| Layer | Package / Tool | Role in Project |
| :--- | :--- | :--- |
| **Frontend UI (`frontend/web`)** | `jsqr ^1.4.0`, `lucide-react ^0.511.0`, `motion ^12.16.0`, `react ^19.1.0`, `react-dom ^19.1.0`, `three ^0.176.0` | React 19 UI, Three.js 3D `LIVE MODEL FUSION` core, Motion transitions, Lucide icons, offline QR decoding (`jsqr`), Vite `^6.3.5`, Tailwind CSS `^4.1.8` |
| **Node Gateway (`server`)** | `express ^5.1.0`, `cors ^2.8.5`, `helmet ^8.1.0` | API orchestration, Helmet security headers, `CORS_ORIGINS` allowlist, SSE scan/terminal streaming, parameter checks |
| **Backend Runtime (`backend`)** | `numpy>=1.26, pandas>=2.1, scipy>=1.11, scikit-learn>=1.5, pyarrow>=15.0, beautifulsoup4>=4.12, lxml>=5.0, joblib>=1.3, pytest>=8.0, fastapi>=0.115, uvicorn>=0.30, threadpoolctl>=3.1, httpx>=0.27,<1` | FastAPI async HTTP server, Uvicorn ASGI, NumPy/Pandas/SciPy/PyArrow data & Parquet pipeline, `scikit-learn` TF-IDF/LR, `LightGBM` GBDT, BeautifulSoup4 + lxml HTML parser |
| **ONNX, XAI & Parsing** | `Pillow>=11, zxing-cpp>=2.2, lightgbm>=4.3, tldextract>=5.1, transformers>=4.45, onnxruntime>=1.19, shap>=0.46, pypdf>=5.0, rapidocr-onnxruntime>=1.2, python-multipart>=0.0.9` | CPU INT8 inference (`onnxruntime`, `transformers`), `shap` TreeExplainer, `tldextract` offline PSL, `Pillow`/`zxing-cpp`/`rapidocr-onnxruntime`/`pypdf` visual/QR/PDF inspection |
| **Training-Only (`requirements-train.txt`)** | `torch>=2.4, captum>=0.7` | Kept separate from slim Docker runtime containers; used strictly for PyTorch fine-tuning / PGD / IG research scripts |

### 3.2 Repository Module Responsibilities

| Module Path | Key Functions / Responsibilities |
| :--- | :--- |
| `backend/arxai/normalizer.py` | **Inference-only** DeBERTa-ConPara normalizer (`normalize()`, `analyze()`): NFKC/NFKD, Cyrillic/Greek confusable skeleton, zero-width/soft-hyphen/BiDi stripping, `U+E0000` tag decoding & prompt-injection detection |
| `backend/arxai/parse_email.py` | Raw RFC822 MIME parser: headers (`From`, `Reply-To`, `Return-Path`, `Authentication-Results`), hidden CSS extraction (`display:none`, `font-size:0`, white-on-white), `[body, quote, signature, footer, hidden]` segmentation, href mismatches, PDF/OCR |
| `backend/arxai/features.py` & `netutils.py` | Extracts **46** structural + PhishSigma++ typed entity-relation features (`38` de-confounded active GBM columns excluding length/missing-header artifacts), Shannon entropy, open redirects, offline PSL `tldextract` cache |
| `backend/arxai/models/fusion.py` | Trains & serves the 4-branch Email ensemble (`text`, `structure_full`, `semantic_bge`, `scam_expert`), bounded convex optimizer (`min_w_map`), and topic-agnostic 2-sentence sliding-window MIL probe (`_extract_probe_windows`) |
| `backend/arxai/models/semantic_bge.py` & `hf_scam_expert.py` | Offline ONNX INT8 encoders: `Qdrant/bge-small-en-v1.5-onnx-Q` (384-d cosine embeddings + LR head) and `onnx-community/phishing-scam-detector-base-ONNX` DeBERTa 3-class (`legitimate`, `spam`, `fraud`) |
| `backend/arxai/models/track_b_url.py` & `inspection.py` | **Track B/C Engine:** URL lexical GBM + host char n-grams + `CrabInHoney/urlbert-tiny-v4` ONNX INT8, recursive open-redirect target scoring, static DOM form analyzer, OpenPhish hash feed snapshot, QR attachment walker |
| `backend/arxai/xai.py` | Linear token attribution heatmap, fast TreeSHAP structural drivers, greedy minimal counterfactual generator (`max_edits=3`), pre-registered `ADR_neg`, `SCD` semantic divergence, and `B1`/`B3` occlusion baselines |
| `backend/arxai/campaigns.py`, `splits.py`, `metrics.py`, `data/` | Leakage control (`canonical_hash`, label-conflict & holdout quarantine), campaign grouping, `S1–S4` splits, fixed-FPR quantile thresholding, Clopper-Pearson/Wilson intervals, `corpus_builder.py`, `mtbb.py`, `zenodo.py` |
| `backend/arxai/api.py` & `ledger.py` | FastAPI endpoints (`/v1/scan`, `/v1/simulate-attack`, `/v1/counterfactual`, `/v1/inspect/{url,qr,page}`, `/v1/scans*`, `/v1/stats*`, `/v1/benchmarks`, `/health/*`), Pydantic size bounds, SQLite WAL summary storage |
| `frontend/web/src/` | Two-page UI (`App.jsx`), `HudWireframeScanner.jsx` (`LIVE MODEL FUSION`), `SegmentedGaugeRail.jsx`, `TerminalOutputWindow.jsx`, `EmailXaiInspector.jsx`, `PixelDefenderGame.jsx`, `AttackLabView.jsx`, `MultiChannelView.jsx`, `CasesBenchmarksViews.jsx` |

## 4. Detection Architecture, Fusion & XAI Math

1. **Four Complementary Track-A Models + Convex Fusion (`phishguard.joblib`):** Calibrated bounded probability weights sum to `1.0` (preventing single-branch logit vetoes): **`semantic_bge = 0.3652`**, **`text = 0.2402`**, **`scam_expert = 0.2203`**, and **`structure = 0.1743`** with runtime clamped flag threshold **`tau = 56.00%`** (`S2 raw cal tau = 67.95%`, disagreement `>= 0.62`).
2. **Topic-Agnostic Payload-Window Probing (MIL):** On long/multi-paragraph messages (`>= 340` chars), `_extract_probe_windows` scores candidate paragraphs and overlapping 2-sentence windows via `text` LR and evaluates `[full_body, best_window]` across `text`, `semantic_bge`, and `scam_expert` whenever dilution is indicated — eliminating Trojan-opener evasion cleanly.
3. **Decision & Triage Routing Policy:** Verdict maps to **`flag`** (`fusion >= tau` or feed hash hit), **`review`** (`ADR_neg`/good-word stuffing anomaly, branch disagreement `>= review_threshold`, strong individual alert `>= 85%` with `>= 65%` cross-model spread, href mismatch, or executable attachment), or **`below_threshold`**.
4. **Attribution Drift Ratio (`ADR_neg`) & Semantic Coherence Divergence (`SCD`):** When structural segmentation isolates peripheral footers/quotes/hidden blocks (`S_low`), `ADR_neg` quantifies benign-pull mass concentrated in `S_low`, while `SCD` measures cosine divergence between CTA sentences and surrounding body context to trap `Stuffing_Append` and `Stuffing_Interleave (T5)`.

## 5. Corpora Hygiene & Live Verified Evaluation Results

- **Master Email Corpus (`master_emails.parquet`):** **`22,445`** deduplicated messages across **`10,322`** isolated campaigns (`benign`: `16,031`, `phishing`: `5,971`, `spam` separated cleanly: `443`; **`1,957`** duplicates, label conflicts, and Zenodo holdout overlaps quarantined).
- **Sources:** Raw `.eml` (`9,089` rows: `phishing_pot`, `spamassassin_easy_ham/2/hard_ham/spam`), cleaned text archives (`nazario_clean`, `enron_clean_ham`), HF modern mixed corpora (`hf_gpt_mixed`, `hf_darkknight_mixed`, `hf_zefang_safe`, `hf_cybersectony_benign`), plus domain-balanced synthetic modern benign & BEC suites (`mtbb_synthetic_benign`, `modern_bec_phish_synthetic`).

### 5.1 Split Ladder, 4-Model S2 Ablation, External Holdout & Track-B URL

| Evaluation Benchmark | Scope / Operating Point | Verified Result |
| :--- | :--- | :--- |
| **E1 Split `S1_random`** | Random stratified baseline (`n=3,301`) | Recall **`99.33%`** at `0.91%` FPR |
| **E1 Split `S2_grouped`** | Strict campaign-isolated holdout (`n=2,005`) | Recall **`97.83%`** at `0.49%` FPR |
| **S2 Single Branch: `text` (TF-IDF LR)** | Held-out S2 campaign test (`n=2,005`) | Recall `87.88%` · FPR `1.56%` · Brier `0.0717` |
| **S2 Single Branch: `structure` (LightGBM)** | Held-out S2 (`38` de-confounded features) | Recall `82.78%` · FPR `2.54%` · Brier `0.0771` |
| **S2 Single Branch: `semantic_bge` (ONNX 384d)** | Standalone test ROC-AUC **`0.9933`** | PR-AUC `0.9912` · S2 calibrated Recall `63.01%` @ `0.49%` FPR |
| **S2 Convex 4-Model Fusion (`cal tau=67.95%`)** | Calibrated convex combination + triage | S2 calibrated Recall **`86.61%`** @ `0.57%` FPR · Triage flagged `669/784` + referred `68` |
| **Zero-Overlap Holdout (`Zenodo 23954793 v3`)** | `2,000` unseen msgs (`0` overlaps excluded) | Auto-Recall **`90.9%`** · Benign FPR **`0.6%`** · Referral `1.05%` |
| **Track-B URL Classifier (`track_b_url.json`)** | `41,854` URLs (PhreshPhish/Ealvaradob/Pirocheto/Tranco) | ROC-AUC **`0.9714`** · PR-AUC `0.9755` · Recall `80.4%` · FPR `1.83%` |

### 5.2 Adversarial Robustness (`E4 / E5 / E13`) & Pre-Registered ADR (`E8`)

| Attack Suite (`n=200` Phishing Samples) | Baseline Unhardened Recall | AR-XAI Hardened Recall | AR-XAI Attack Success Rate (ASR) | ASR Reduction |
| :--- | :---: | :---: | :---: | :---: |
| `ASCII_Smuggling_PI` | 96.0% | **92.0%** | 2.13% | -2.13% |
| `BiDi_Override` | 96.0% | **92.0%** | 2.13% | -2.13% |
| `Homoglyph_BadChars` | 42.2% | **90.8%** | 1.98% | 53.36% |
| `Stuffing_Append_080` | 14.0% | **90.5%** | 4.79% | 80.63% |
| `Stuffing_Interleave_T5` | 12.5% | **86.5%** | 9.57% | 77.40% |
| `Synonym_TextFooler` | 95.2% | **91.8%** | 3.57% | -2.86% |
| `TokenBreak_Prefix` | 95.9% | **92.8%** | 1.64% | -1.10% |
| `Typos_DeepWordBug` | 92.2% | **92.2%** | 3.87% | -0.06% |
| `ZeroWidth_BadChars` | 74.4% | **91.7%** | 1.77% | 19.97% |

- **E8 Pre-Registered ADR Validation (`n=150` pairs):** **`ADR_neg` AUROC = `0.9336`**, **`SCD` AUROC = `0.8490`** vs. `B1 Low-Region Frac` (`0.6646`), `B3 2-Pass Occlusion` (`0.6182`), `ADR_abs Control` (`0.6682`) — **Delta AUROC = `+0.2698`** (`supported=True`).

## 6. Security Controls, UI Experience & Deployment

- **Zero-Egress & ML Hardening (`Doc 3`):** All inference, ONNX models, PSL cache, and OpenPhish hashes execute 100% offline. Inference-time `normalize()` runs *only* at scoring/eval time (`DeBERTa-ConPara` invariant). Timing-safe Bearer RBAC enforces `ARXAI_SCAN_TOKEN` vs. distinct `ARXAI_ANALYST_TOKEN` remotely (`127.0.0.1` loopback allowed locally), while `/api/terminal/stream?mode=pytest` stays disabled unless `ARXAI_ENABLE_WEB_PYTEST=1`.
- **PII & Resource Boundaries:** Email scans enforce `2 MB` max size, static DOM `500 KB`, URL inputs `16 KB` (`2048` regex bound), QR decoding max `4` images (`4 MP`), Pydantic limits on `/v1/simulate-attack` & `/v1/counterfactual`, `CORS_ORIGINS` origin allowlist, SSE client-abort propagation, and SQLite ledger strips `_SENSITIVE_KEYS` (`explanation`, `token_heatmap`, `parsed_evidence`, `counterfactual`).
- **Frontend Workspace (`frontend/web` & `frontend/console`):** Restored 2-page CRT HUD (`Home` + `PixelDefenderGame` auto/3-life manual mode, `Scan HUD` with `LIVE MODEL FUSION` 3D core, `SegmentedGaugeRail`, `HudRingScanner`, live SSE `TerminalOutputWindow`, token heatmap & counterfactuals, `Adversarial Lab`, `URL/QR/DOM`, `Case Ledger` with adjudication + JSON export, and live `Benchmarks`).
- **Launchers & Containers:** Double-click `Start-FullStack.cmd` (Node `:3000` orchestrating single supervised Python ML `:8000` worker) or `Start-PhishGuard.cmd` (`:8765`), or deploy via `compose.yaml` + `.env.example` (non-root slim Python & Node containers guarded by `.dockerignore` and `/health/ready`).

## 7. Automated Verification & Project Document Map

- **Automated Verification Coverage:** **`53` Python pytest cases** across `11` test files (`tests/*.py` covering normalizer, attacks, splits/campaign leaks, metrics, external holdout, multi-channel OCR/QR, API RBAC, and zero-shot edge invariants) plus **`1` Node full-stack contract suite** (`server/test/server.test.js`) and live HTTP/SSE end-to-end verification.
- **Auto-Update Workflow:** Whenever models retrain (`fusion.py`, `track_b_url.py`), benchmarks update (`eval_suite.py`, `external.py`), or code/dependencies change, run **`python docs/build_docx.py`** to regenerate `0_UNIFIED_PROJECT_REPORT.md` and `0_UNIFIED_PROJECT_REPORT.docx` in sync.

| Doc | Title / Scope | Status Relative to Current Build |
| :-: | :--- | :--- |
| **0** | **`0_UNIFIED_PROJECT_REPORT.md / .docx`** | **Live Master Report — auto-synced summary combining Docs `1`–`9` + current metrics & stack** |
| **1** | `1_PRD.md / .docx` | Foundational product requirements & personas (early GPU targets updated by Doc `6`/`9` & Sec. 5) |
| **2** | `2_TECHNICAL_ARCHITECTURE.md / .docx` | Core 8-layer modular architecture (superseded implementation details summarized in Sec. 2) |
| **3** | `3_SECURITY_AND_ACCESS.md / .docx` | Zero-trust ML threat model (`T1566`/OWASP AML), RBAC & NIST/EU AI Act/DPDP governance |
| **4** | `4_FRONTEND_SPEC.md / .docx` | Initial UX tokens & wireframes; actual UI built in React 19 + Three.js (`frontend/web`) |
| **5** | `5_FEATURE_TICKET_LIST.md / .docx` | Backlog `ARXAI-101`–`618` implemented across `backend/arxai/`, `server/`, `frontend/web/` |
| **6–8** | `6_RESEARCH_LITERATURE_REVIEW`, `7_DEEP_DIVE`, `8_ATTACK_LANDSCAPE` | SOTA attack taxonomy (`C1`–`C16`), ConPara invariant, PhishSigma++, E13 padding, ADR B1–B7 controls |
| **9** | `9_PUBLICATION_RESEARCH_PROTOCOL.md` | Scientific leakage-isolation & calibration methodology governing `splits.py` and `external.py` |
