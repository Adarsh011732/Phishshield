# Feature Ticket List & Development Roadmap

**Delivery order update.** Follow the [current delivery sequence](README.md) and [publication protocol](9_PUBLICATION_RESEARCH_PROTOCOL.md) for active priorities. Website implementation follows backend deployment testing and the user’s visual brief.
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine  
**Project Code:** EXT-012 / AR-XAI  
**Document Version:** 1.0  
**Target Milestone:** MVP Release & Capstone Architecture  
**Status:** Approved for Implementation  

---

## Ticket Overview & Priority Matrix

| Priority Level | Description | Target Timeline |
| :---: | :--- | :---: |
| **P0 (Critical)** | Core foundational components, normalization, baseline model, and XAI engine | Weeks 1 - 4 |
| **P1 (High)** | Adversarial attack harness, PGD hardened training, and attribution drift detection | Weeks 5 - 8 |
| **P2 (Medium)** | Multi-modal OCR, interactive dashboard, counterfactual sandbox, and export reports | Weeks 9 - 12 |

---

## 1. Phase 1: Ingestion, Normalization & Benchmark Corpora

### `ARXAI-101`: Multi-Corpus Ingestion & Data Preparation Pipeline
- **Priority:** P0 (Critical)
- **Status:** `[ ] Backlog`
- **Description:** Implement automated ingestion scripts for standard phishing benchmarks (PhishTank, Nazario Phishing Corpus) and benign corpora (Enron Email Dataset, SpamAssassin).
- **Acceptance Criteria:**
  - Automated download, extraction, and deduplication of at least 25,000 emails.
  - Stratified 80/10/10 train/validation/test split persisted in Parquet/JSONL format.
  - Uniform schema: `id`, `sender`, `subject`, `body_text`, `raw_html`, `label`.
  - **(v1.1, per Research Doc §4.7):** Cross-corpus decontamination via body/URL hashing (merged Kaggle/HF bundles double-count Nazario/TREC/CEAS/Enron).
  - **(v1.1, per Research Doc §4.7):** Chronological split retained alongside stratified split (Nazario annual mboxes / TREC ordering) for the temporal-drift protocol (ARXAI-606).
  - **(v1.1, per Research Doc §4.7):** Spam vs phishing labels kept distinct (TREC/SpamAssassin/CEAS are spam corpora — never used as phishing positives).

### `ARXAI-102`: Deterministic Character & Unicode Homoglyph Normalizer
- **Priority:** P0 (Critical)
- **Status:** `[ ] Backlog`
- **Description:** Develop an $O(n)$ canonical normalization module to neutralize Unicode homoglyphs (Cyrillic, Greek, mathematical lookalikes) and strip zero-width spaces (`\u200B`, `\u200C`, `\uFEFF`).
- **Acceptance Criteria:**
  - Converts mixed-script strings (e.g., `paypaI.com`, `g\u043e\u043egle.com`) to standard ASCII.
  - Removes soft hyphens, zero-width joiners, and bidirectional override characters.
  - Comprehensive unit test suite with 100% pass rate on known evasion samples.

### `ARXAI-103`: Multi-Modal OCR Text Extraction Subsystem
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Integrate `EasyOCR` / `Tesseract` to extract textual content from embedded email images, screenshots, and HTML canvas overlays.
- **Acceptance Criteria:**
  - Extracts text from JPEG/PNG attachments with contrast enhancement.
  - Inlines extracted text into the analysis stream under `[IMAGE_EXTRACTED_CONTENT]`.
  - Graceful timeout fallback (maximum 200ms per image) to preserve pipeline throughput.

---

## 2. Phase 2: Baseline Transformer & Adversarial Attack Harness

### `ARXAI-201`: Baseline Transformer Fine-Tuning (RoBERTa / DeBERTa)
- **Priority:** P0 (Critical)
- **Status:** `[ ] Backlog`
- **Description:** Fine-tune pre-trained `roberta-base` and `deberta-v3-small` on clean phishing and legitimate corpora.
- **Acceptance Criteria:**
  - Achieves nominal clean accuracy $\ge 98.5\%$ and F1-score $\ge 0.98$ on clean test split.
  - Persists model checkpoints and hyperparameter configuration (`learning_rate=2e-5`, `batch_size=32`).

### `ARXAI-202`: Automated Adversarial Attack Generation Harness (TextAttack)
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Integrate `TextAttack` to benchmark baseline model vulnerability against black-box and white-box evasion attacks:
  - **TextFooler:** Word substitution using GloVe/BERT semantic similarity while preserving grammaticality.
  - **BAE (BERT-Attack):** Masked language model synonym replacement.
  - **Character Perturbations:** Keyboard typos, leetspeak, and homoglyph substitution.
- **Acceptance Criteria:**
  - Generates an adversarial evaluation dataset of 1,000 successfully perturbed emails.
  - Measures baseline model collapse (expected clean accuracy $98\% \to$ attacked accuracy $< 20\%$).

### `ARXAI-203`: "Good-Word Stuffing" & Payload Dilution Attack Generator
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Build an automated generator that appends benign text blocks (corporate RFC disclaimers, privacy policies, Wikipedia articles) to verified phishing emails to evaluate payload dilution evasion.
- **Acceptance Criteria:**
  - Verifies that baseline models misclassify $>80\%$ of stuffed phishing emails as "Safe".

---

## 3. Phase 3: Adversarially Hardened Deep Representation Learning

### `ARXAI-301`: FreeLB Adversarial Training (Replaces PGD)
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Implement **FreeLB (Free Large-Batch)** adversarial training — an efficient PGD variant that accumulates gradients over multiple perturbation steps on the same perturbed embedding, achieving 2-3× training speedup with superior robust accuracy.
- **Acceptance Criteria:**
  - FreeLB (K=3 steps, ε=0.03, gradient accumulation on single perturbation) integrated into PyTorch training loop.
  - Robust accuracy under TextFooler/BAE/Unicode attacks exceeds **$\ge 90\%$** (up from $<20\%$).
  - Clean nominal accuracy degradation under $1.0\%$ (nominal accuracy $\ge 98.0\%$).
  - **Config:** batch_size=8, max_length=256, epochs=4, lr=2e-5, freelb_eps=0.03, freelb_steps=3.
  - **Model:** distilbert-base-uncased (6-layer, 60% faster at ~97% quality).
  - **Memory:** batch_size=8 fits T4 16GB; 4GB GPUs: batch_size=2 + grad_accum=4.

### `ARXAI-302`: Model Optimization, ONNX Export & Low-Latency Quantization
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Export trained PyTorch weights to ONNX format with INT8 dynamic quantization for CPU acceleration.
- **Acceptance Criteria:**
  - Model file size reduced by $\ge 60\%$.
  - Single-email inference latency reduced to $\le 30\text{ms}$ on standard CPU hardware.

---

## 4. Phase 4: Explainable AI & Attribution Drift Evasion Detection

### `ARXAI-401`: Captum Integrated Gradients (IG) Token Saliency Engine
- **Priority:** P0 (Critical)
- **Status:** `[ ] Backlog`
- **Description:** Implement Integrated Gradients attribution using PyTorch `Captum` with a zero/neutral baseline embedding.
- **Acceptance Criteria:**
  - Computes signed token-level attribution scores across all input tokens.
  - Completes attribution calculation within $\le 25\text{ms}$ using 50-step Gauss-Legendre quadrature.
  - Segregates positive attribution (phishing drivers) from negative attribution (benign drivers).

### `ARXAI-402`: Attribution Drift & Payload Dilution Anomaly Detector
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Implement the mathematical Attribution Drift ratio calculation to detect when an attacker is using benign filler text to manipulate model attention away from suspicious payloads.
- **Acceptance Criteria:**
  - Correctly detects good-word stuffing evasion attempts with $\ge 90\%$ precision.
  - Automatically triggers an **Adversarial Evasion Alert** and overrides false-negative predictions.

### `ARXAI-403`: Right-for-the-Right-Reasons Attribution Regularization Loss
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Add an attribution penalty loss term during fine-tuning that penalizes the model when attention focuses on non-causal words (e.g., greetings, punctuation, generic disclaimers).
- **Acceptance Criteria:**
  - Demonstrates higher attribution concentration on causal phishing keywords (urgency, credentials, URLs).

### `ARXAI-404`: Counterfactual "What-If" Explanation Engine
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Build an algorithmic counterfactual generator that determines the minimal word edits required to flip a phishing classification to benign.
- **Acceptance Criteria:**
  - Generates actionable explanations for SOC analysts (e.g., *"Replacing domain `update-bank.xyz` with verified domain drops phishing confidence by 64%"*).

---

## 5. Phase 5: SOC Analyst Dashboard & System Integration

### `ARXAI-501`: High-Contrast Tactical Cyber-Defense Dashboard UI
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Build a responsive, tactical dark-mode dashboard (Vanilla HTML5/CSS3/ES6) with live threat table, triage status, and filtering.
- **Acceptance Criteria:**
  - Zero build bloat, instantaneous loading, and high-contrast accessibility.
  - Real-time updates via WebSocket or polling.

### `ARXAI-502`: Interactive Token Attribution Heatmap Component
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Implement an interactive token badge component displaying color-coded attribution highlights with hover tooltips and saliency threshold sliders.
- **Acceptance Criteria:**
  - Renders token badges with dynamic alpha-blended background colors matching Integrated Gradients scores.
  - Displays token details, attribution percentage, and normalization tags on hover.

### `ARXAI-503`: Interactive Counterfactual What-If Sandbox
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Create an interactive sandbox where analysts can edit email text in real time and watch the threat score and attribution heatmap re-compute dynamically.
- **Acceptance Criteria:**
  - Sub-100ms debounced re-evaluation using backend `/api/v1/counterfactual`.
  - Smooth visual dial transition from Red (Phishing) to Green (Safe).

### `ARXAI-504`: End-to-End Benchmark Suite, Verification & Final Capstone Packaging
- **Priority:** P0 (Critical)
- **Status:** `[ ] Backlog`
- **Description:** Execute comprehensive end-to-end integration tests, compile benchmark comparison reports (Standard vs Hardened vs XAI-Protected), and package production Docker containers.
- **Acceptance Criteria:**
  - Full end-to-end test passing with certified evaluation metrics table.
  - One-click launch script (`start_dashboard.bat` / Docker Compose).

---

## 6. Phase 6: Research-Driven Enhancements (Stretch Goals)

*Tickets in this phase are grounded in the Literature & Dataset Research findings (`6_RESEARCH_LITERATURE_REVIEW.md`). Priorities P1 unless noted.*

### `ARXAI-601`: Explanation-Stability Benchmark (ESI + ERASER Metrics)
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Report an Explainability Stability Index (IG attribution drift under attack, per Rajhans & Khawarey 2026) plus ERASER comprehensiveness/sufficiency deletion metrics for the IG engine. Establishes that prediction robustness and explanation stability are reported as distinct axes.
- **Acceptance Criteria:**
  - ESI computed for clean vs attacked inputs on a 1,000-sample set.
  - Comprehensiveness/sufficiency reported for every model release.

### `ARXAI-602`: Conformal Abstention & Human-Routing Gate
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Add a split-conformal prediction layer on the classification head producing prediction sets; route ambiguous sets ({phish, ham} both present) to human analysts. Calibrate on the **adversarially-trained** model (CP is uninformative otherwise — Liu et al., ICML 2024).
- **Acceptance Criteria:**
  - Coverage guarantee validated on held-out data; risk-coverage curves reported per the corrected NeurIPS-2024 protocol.
  - Domain-shift-aware recalibration hook (rolling calibration window).

### `ARXAI-603`: Ensemble Drift Alarm (Diversified Members + Disagreement Monitoring)
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Run 3–5 cheaply diversified members (seeds, architecture variants, FP32+INT8) and alarm on disagreement or entropy spikes. Codified as MITRE ATLAS mitigation AML.M0006.
- **Acceptance Criteria:**
  - Ensemble disagreement correlated with known attack suites; MC-dropout passes applied only to borderline cases to protect the latency budget.

### `ARXAI-604`: Attribution-Manipulation Tripwire (TEF-Style Red Team)
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Adversarially test the Attribution Drift Detector itself against explanation-manipulation attacks (TEF ICLR 2022; Dombrowski NeurIPS 2019) and add SmoothGrad-style noise-averaged IG to stabilize drift statistics.
- **Acceptance Criteria:**
  - Drift-detector precision under explanation-attack measured and reported; stabilized-IG variant compared.

### `ARXAI-605`: Distilled Student + INT8 + Quantization-Drift Audit
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Distill the DeBERTa/RoBERTa teacher into a 6-layer student (DistilBERT recipe: ~60% faster at ~97% quality); deploy via ONNX Runtime INT8. Before release, run a **quantization-drift audit**: compare FP32 vs INT8 predictions *and IG attributions* on a held-out adversarial set (Bondarenko et al. 2021).
- **Acceptance Criteria:**
  - INT8 attribution divergence within tolerance; p95 batch-1 CPU latency measured against the 45ms budget.

### `ARXAI-606`: Temporal-Drift Evaluation Protocol
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Evaluate on chronologically ordered corpora with rolling windows (train ≤T, test T+k), reporting accuracy, conformal coverage, abstention rate, and ensemble agreement vs time. Add LLM-rephrased variants as a generator-shift axis (Afane et al. 2024; Hao et al. IMC 2025).
- **Acceptance Criteria:**
  - Time-to-degradation metric computed on Nazario annual mboxes / PhreshPhish temporal benchmarks.

### `ARXAI-607`: LLM-Generated Phishing Evaluation Arm
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Benchmark against LLM-generated corpora (SpearMail 14,672 spear-phish; LLM-Nazario; GuardPhish) and add an LLM-rephrasing attack generator to the harness. Synthetic sets are eval-only — never mixed into training.
- **Acceptance Criteria:**
  - Detection rates on LLM-generated vs human phish reported separately; few-shot re-adaptation loop demonstrated (small fresh-generator sample restores performance).

### `ARXAI-608`: Certified-Robustness Lite Report (Randomized Smoothing)
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Produce per-example robustness certificates for a verdict subset via randomized smoothing over word substitutions (RanMASK-style), as an auditable artifact for NIST AI RMF *Measure* and EU AI Act Article 15.
- **Acceptance Criteria:**
  - Certified accuracy vs empirical robust accuracy gap quantified and documented.

### `ARXAI-609`: Prompt-Injection Hardening & No-LLM Hot Path Verification
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Formally verify the decision path is LLM-free; add ESPI-style email prompt-injection tests to the red-team suite; sanitize/detect injection payloads before any optional LLM-assisted explanation layer (73.5% ESPI success vs LLM email agents — NDSS 2027).
- **Acceptance Criteria:**
  - Injection-payload test corpus passes with zero decision-path influence; documentation updated in `3_SECURITY_AND_ACCESS.md`.

### `ARXAI-610`: Hybrid Invariant Feature Fusion
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Fuse engineered invariant features (URL structure, header RFC violations, entity-relation signals) with the transformer head — engineered invariants survived good-word stuffing (F1 0.96) where DistilBERT collapsed to 0.73 (PhishSigma++, 2026).
- **Acceptance Criteria:**
  - Fused model evaluated on the good-word stuffing corpus; robust accuracy under stuffing improved vs text-only head.

---

## 7. Phase 7: 2025–2026 Threat-Landscape Attack Families & Measurement Upgrades

*Tickets grounded in `8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md` (Nov 2026): real-world campaign analysis, technique→harness feasibility matrix, and the post-review literature scan. All generators are offline dataset transformations under the payload-validity rule (v4.0 §19).*

### `ARXAI-611`: Prompt-Injection & Unicode-Smuggling Attack Family (A-PI)
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Simulate the 2026 in-the-wild campaigns that target the detector itself (Sublime invoice-fraud injection, Microsoft ASCII smuggling): hidden Unicode-Tag characters, zero-width instructions, 0-px/white-on-white HTML text instructing an AI analyzer to ignore or forward the message.
- **Acceptance Criteria:**
  - Generator produces payload-valid attacked messages; verdict-flip rate measured on ML baselines and any LLM-assisted layer.
  - Unicode-Tag (U+E0000 block) stripping added to `ARXAI-102` normalizer with golden tests.
  - Mapped to MITRE ATLAS AML.T0051 in `3_SECURITY_AND_ACCESS.md`.

### `ARXAI-612`: Tokenizer-Level Attack Family (A-TOK, TokenBreak)
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Implement TokenBreak-style single-token prefix/suffix edits (arXiv:2506.07948) that flip text classifiers while the text stays human-readable.
- **Acceptance Criteria:**
  - ASR reported per tokenizer family (word-level TF-IDF vs subword BERT tokenizer).
  - Normalizer/tokenizer-boundary defense options documented and tested.

### `ARXAI-613`: Context-Dilution / Length-Sweep Experiment (E13, A-LEN)
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** New pre-registered experiment E13: sweep benign padding 0→10k tokens (appended AND interleaved) and report accuracy, recall at 1% FPR, and ADR vs length; compare head+tail vs chunked vs truncation policies (v4.0 §23.1 truncation attack surface). Motivated by LongPIBench (EMNLP 2026) and DiffuseDef's >300-token collapse. Hypothesis (pre-registered): recall degrades monotonically with padding length while ADR rises first — i.e., ADR is an early-warning signal. Decision rule identical to §24.4.
- **Acceptance Criteria:**
  - E13 table + curves on campaign-grouped holdouts across ≥5 seeds.
  - ADR trend reported with the §24.4 decision rule applied; negative result acceptable.

### `ARXAI-614`: Contentless-Phish Family (A-BEC / A-ZERO: BEC, device-code, ClickFix, TOAD)
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Attack families with no malicious URL or attachment: header-aware BEC lures, device-code phishing text (Storm-2372 style), ClickFix command strings, callback (TOAD) phone-only lures. Hardest honest test of content-only detection.
- **Acceptance Criteria:**
  - Family runs only on the raw-header subset (§26.3); recall reported with and without authentication/structural features.
  - Payload-validity rule extended: URL checks bypassed for no-URL families; CTA check retained.

### `ARXAI-615`: Multimodal QR/PDF Attack Family (A-QR)
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** QR rendered into PDF/image attachments, phantom-text PDFs (font-size-0 `Tj/TJ` operators), SVG smuggling, image-only bodies with hidden-text OCR poisoning (extends `ARXAI-103`).
- **Acceptance Criteria:**
  - Generator + QR decode stage + PDF text-extraction differential (visual layer vs data layer).
  - Track B/C scope only; no email-model claims without verified data.

### `ARXAI-616`: ADR Bias-Control Ablations
- **Priority:** P1 (High)
- **Status:** `[ ] Backlog`
- **Description:** Harden ADR measurement before E8: position-bias control (segment-order shuffle, per arXiv:2512.11108), UNI-style adaptive IG baseline as a 4th IG-baseline factor (ICLR 2025), model-conditioned neighborhood robustness metric (arXiv:2512.06665), and cross-method drift-direction agreement (IG vs occlusion vs Grad×Input) per "Beyond Fooling" (EMNLP 2026) to separate explanation artifacts from genuine model re-reliance.
- **Acceptance Criteria:**
  - Bias-control ablation table added to E8; §24.4 decision rule unchanged.
  - ADR confound analysis documented in `2_TECHNICAL_ARCHITECTURE.md` §4.

### `ARXAI-617`: Evasion-Economics Metrics (S(B), L0–L4 Ladder, Time-to-Degradation)
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Implement Evasion Survival Rate S(B) and minimum-evasion-cost under edit/query budgets (arXiv:2603.19204); grade attacks L0–L4 (IEEE COINS 2026); report time-to-degradation on E6 temporal windows (Hao IMC 2025; PhishTrace eCrime 2026).
- **Acceptance Criteria:**
  - ASR-vs-budget curves extended with S(B); ladder documented in v4.0 Appendix D update.

### `ARXAI-618`: Multi-LLM Corpus Adoption & Cross-Generator Protocol (E11 upgrade)
- **Priority:** P2 (Medium)
- **Status:** `[ ] Backlog`
- **Description:** Adopt the released multi-LLM phishing corpus (Frontiers Big Data 2026: 4,986 phish from GPT-4.1/DeepSeek-3.2/Llama-3.3 + 5,000 human phish) for E11; add a SpearBot-style generative-critique loop as the T2/T3 adaptive attacker; apply generator-aware threshold recalibration at fixed FPR (Frontiers 2026 protocol); position via the NDSS 2026 SoK.
- **Acceptance Criteria:**
  - E11 reports per-generator recall at fixed FPR; synthetic sets remain eval-only, never in training (doc 6 §4.7 pitfall 7).

---

## 8. Phase 8: December 2026 Implemented Improvements (Completed)

### `ARXAI-701`: FreeLB Adversarial Training Implementation (ARXAI-301 Complete)
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Replaced PGD with FreeLB adversarial training — accumulates gradients over K=3 steps on the same perturbed embedding for 2-3× speedup with superior robust accuracy.
- **Completed Implementation:**
  - `backend/arxai/models/transformer_pgd.py`: `train_freelb_transformer()` function with FreeLB algorithm
  - `backend/arxai/models/fusion.py`: `batch_size=8`, `model_name="distilbert-base-uncased"`, `max_length=256`, `epochs=4`
  - **Config:** batch_size=8, max_length=256, epochs=4, lr=2e-5, freelb_eps=0.03, freelb_steps=3
  - **Model:** distilbert-base-uncased (6-layer, 60% faster at ~97% quality)
  - **Memory:** batch_size=8 fits T4 16GB; 4GB GPUs: batch_size=2 + grad_accum=4
- **Commit:** `084f9bb` — "Fix batch_size=8 for T4/low-VRAM training; default model to distilbert-base-uncased"

### `ARXAI-702`: XGBoost Meta-Learner Stacker with Temperature Scaling
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Replaced convex fusion with trained XGBoost meta-learner using meta-features and per-branch temperature scaling.
- **Completed Implementation:**
  - `backend/arxai/models/fusion.py`: `scores_with_extras()` with XGBoost stacker (n_estimators=150, max_depth=4, lr=0.05)
  - **Meta-features:** branch probabilities (6), max_prob, disagreement (std), entropy, vote_count
  - **Temperature Scaling:** Per-branch post-hoc calibration (GPU) for all 6 branches
  - **Stacker:** XGBoost (n_estimators=150, max_depth=4, lr=0.05, subsample=0.85, colsample=0.85)
  - **Branches:** text, structure, transformer, semantic_bge, scam_expert, track_b_url
  - **Fallback:** Convex combination if XGBoost unavailable
- **Commit:** Part of `084f9bb`

### `ARXAI-703`: Track-B URL Classifier Integration
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Integrated Track-B URL classifier (LightGBM + URLBERT) as 6th branch in fusion stack.
- **Completed Implementation:**
  - `backend/arxai/models/fusion.py`: Track-B branch scoring in `scores_with_extras()`
  - **Branch:** `track_b_url` — LightGBM hostname n-grams + URLBERT (DistilBERT fine-tuned)
  - **API Endpoints:** `/v1/inspect/url`, `/v1/inspect/qr`, `/v1/inspect/page`
  - **Integration:** XGBoost stacker learns optimal weight (typically 5-10%)
- **Commit:** Part of `084f9bb`

### `ARXAI-704`: Scam Expert Calibration Head (ARXAI-703)
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Added LogisticRegression calibration head on top of frozen ONNX INT8 DeBERTa Scam Expert.
- **Completed Implementation:**
  - `backend/arxai/models/scam_expert_calibration.py`: Calibration head training
  - **Recall improvement:** 27% → **30.4%** at 1% FPR (FPR=0.33%)
  - **Model:** LogisticRegression on frozen Scam Expert fraud probability
  - **Training:** AR-XAI S2 splits (calibration set)
  - **Artifact:** `artifacts/scam_expert_calibrated.joblib`
- **Commit:** Part of `084f9bb`

### `ARXAI-705`: BGE Semantic Threshold Recalibration (ARXAI-704)
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Recalibrated BGE-Small semantic model operating thresholds for better low-FPR performance.
- **Completed Implementation:**
  - `backend/arxai/models/bge_recalibrate.py`: Threshold recalibration script
  - **Old:** τ@1%FPR=0.846, τ@0.1%FPR=0.982
  - **New:** τ@1%FPR=0.846 (unchanged), τ@0.1%FPR=**0.981**
  - **Test recall at 1% FPR:** 88.0% (maintained)
  - **Artifact:** `artifacts/semantic_bge_recalibrated.joblib`

### `ARXAI-706`: Unified Explainability API `/v1/explain`
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** New endpoint for on-demand cross-branch attribution with branch selection.
- **Completed Implementation:**
  - `backend/arxai/api.py`: `ExplainRequest` model + `/v1/explain` endpoint
  - **Features:** Branch selection, Transformer IG (20-step Gauss-Legendre), token/feature/embedding-level attributions
  - **Request:** `{subject, body_text, sender, branches?: string[]}`
  - **Response:** Per-branch attributions (token/feature/embedding level)
  - **Transformer IG:** 20-step Gauss-Legendre when PyTorch model available

### `ARXAI-707`: Transformer Integrated Gradients in `/v1/scan`
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Added Integrated Gradients attribution for transformer branch in `/v1/scan`.
- **Completed Implementation:**
  - `backend/arxai/api.py`: Transformer IG integration in `inspect_message()`
  - **Method:** 20-step Gauss-Legendre IG with neutral baseline (preserves [CLS]/[SEP])
  - **Output:** `transformer_attributions` array (token, start, end, ig_score)
  - **Graceful fallback:** Empty array for ONNX-only/CUDA-unavailable
  - **Latency:** ~200-400ms additional (only when transformer branch active)
- **Commit:** Part of `084f9bb`

### `ARXAI-708`: Batch Size & Model Default Fixes for T4/Low-VRAM
- **Priority:** P1 (High)
- **Status:** `[x] Completed (Dec 2026)`
- **Description:** Fixed batch_size=32 → 8 for T4/low-VRAM compatibility; default model to distilbert-base-uncased.
- **Changes:**
  - `backend/arxai/models/fusion.py`: `batch_size=32` → `batch_size=8` at call site (line 595)
  - `backend/arxai/models/transformer_pgd.py`: Default `batch_size=8`, default model `distilbert-base-uncased`
- **Commit:** `084f9bb` — "Fix batch_size=8 for T4/low-VRAM training; default model to distilbert-base-uncased"
