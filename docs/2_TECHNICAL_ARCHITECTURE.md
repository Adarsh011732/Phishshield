# Technical Architecture Document
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine  
**Project Code:** EXT-012 / AR-XAI  
**Document Version:** 1.0  
**Target Milestone:** MVP Release & Capstone Architecture  
**Status:** Approved for Implementation  

---

## 1. High-Level Architecture Overview

AR-XAI PhishGuard is architected as an **8-Layer Modular Threat Defense Pipeline** organized across three product tracks:
* **Track A — Research Core (Email):** Evaluated under payload-preserving adaptive attacks; raw RFC822 ingestion; hybrid structural GBM + transformer text model + late fusion.
* **Track B — Browser & Web Security:** URL normalizer, content scripts, DOM credential form analysis, local DNR enforcement, sandboxed destination fetcher.
* **Track C — Platform & Mobile Extensions:** QR payload decoding (hands off to Track B); SMS inspection adhering to Google Play default-handler and Apple IdentityLookup sandboxing rules.

```
+----------------------------------------------------------------------------------------------------+
|                                    INCOMING ARTIFACT / RAW RFC822                                   |
|             (Email .eml, Web Navigation, Decoded QR Payload, Platform-Permitted SMS)                |
+----------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+----------------------------------------------------------------------------------------------------+
| Layer 1: Signal Capture (Local)  --> Immutable raw event storage (SHA-256 content-addressed blob)   |
+----------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+----------------------------------------------------------------------------------------------------+
| Layer 2: Normalization & Evidence Extraction (Local)                                               |
|  - MIME parsing, header extraction (SPF/DKIM/DMARC trust boundaries), HTML visible/hidden split     |
|  - Unicode NFKC normalization, confusable skeleton, zero-width & bidi-control flags                 |
|  - Structural segmentation: [body, quote, signature, footer, hidden]                                |
+----------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+----------------------------------------------------------------------------------------------------+
| Layer 3: Deterministic Threat Screening (Local Bloom Filters & Allow/Block Lists)                  |
|  - Exact registrable domain, URL, and attachment hash lookups; high-precision rules                |
|  - [DECISIVE SAFE / MALICIOUS] ───────────────────────────────────────────┐                        |
+---------------------------------------------------------------------------│------------------------+
                                                  |                         │ (Short-circuit)
                                                  v (Uncertain)             │
+---------------------------------------------------------------------------│------------------------+
| Layer 4: Threat Intelligence & Risk Enrichment (Mirrored snapshots / RDAP / Sandbox fetcher)       |
+---------------------------------------------------------------------------│------------------------+
                                                  |                         │
                                                  v                         │
+---------------------------------------------------------------------------│------------------------+
| Layer 5: Channel-Specific Hybrid Detection Models                                                  |
|  - Baseline: TF-IDF Word & Character n-gram Logistic Regression                                    |
|  - Structural Model: Gradient-Boosted Decision Trees (LightGBM/XGBoost on headers, URLs, segments) |
|  - Text Model: Adversarially Hardened Transformer (DistilBERT / DeBERTa-v3)                        |
|  - Late Fusion: Calibrated Logistic Stacker on campaign-grouped out-of-fold scores                 |
+---------------------------------------------------------------------------│------------------------+
                                                  |                         │
                                                  v                         │
+---------------------------------------------------------------------------│------------------------+
| Layer 6: Explainability, Uncertainty & Fast Attribution                                            |
|  - Deterministic Rule Reasons: Field mismatches, auth failure, hidden text spans (Primary)         |
|  - Fast-Path Attribution: Level 1 Occlusion (B3) -> Level 2 Grad x Input -> Level 3 Deep IG       |
|  - Semantic Coherence Divergence (SCD) against interleaved body stuffing                           |
|  - Pre-Registered Attribution Drift Ratio (ADR) evaluation against Baselines B1-B7                 |
+---------------------------------------------------------------------------│------------------------+
                                                  |                         │
                                                  v                         │
+---------------------------------------------------------------------------│------------------------+
| Layer 7: Calibrated Decision Policy (Thresholds frozen at target 1% & 0.1% FPR; mapped to zones)   |
|   [Low Risk: Deliver]  |  [Medium Risk: Banner / Advisory]  |  [High Risk: Quarantine / Block]      |
+----------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+----------------------------------------------------------------------------------------------------+
| Layer 8: Feedback, Audit Logging & Model Lifecycle (Prometheus, Git versioning, rollback drills)   |
+----------------------------------------------------------------------------------------------------+
```

---

## 2. Component Breakdown & Data Flow

### 2.1 Tier 1: Canonical Normalization & Sanitization
Attackers deliberately manipulate character representations to shatter subword tokenizers (BPE/WordPiece) into Out-Of-Vocabulary (OOV) byte tokens. Tier 1 guarantees deterministic invariants before neural evaluation:
- **Unicode Canonical Decomposition:** Converts homoglyphs to standard ASCII equivalents using NFKD normalization and an auxiliary Cyrillic/Greek perceptual mapping table (e.g., Cyrillic `\u0430` $\to$ Latin `a`).
- **Zero-Width Character Filter:** Strips hidden spacing bytes (`\u200B`, `\u200C`, `\u200D`, `\uFEFF`) and soft hyphens used to split sensitive trigger tokens like `v-e-r-i-f-y`.
- **URL Disambiguation:** Resolves punycode domains, unshortens bit.ly/tinyurl endpoints via HTTP HEAD headers (sandbox mode), and extracts sub-domain structural entropy.

### 2.2 Tier 2: Multi-Modal OCR Extraction
Many modern phishing attacks render the lure or bank login form entirely as an embedded graphic (PNG/JPEG) or within an HTML5 canvas overlay, leaving the email text body completely empty.
- **Image Parser:** Inspects MIME attachments and inline base64 images.
- **OCR Engine:** Invokes `EasyOCR` / `Tesseract` with image contrast enhancement to extract textual strings.
- **Payload Merging:** The extracted visual text is prefixed to the body stream under an explicit structural delimiter: `[IMAGE_EXTRACTED_CONTENT: ...]`.

### 2.3 Tier 3: Hardened Transformer Classification Engine
- **Backbone Architecture:** Fine-tuned `distilbert-base-uncased` (default, 6-layer, 768-hidden, 12-heads) with optional `deberta-v3-small` for higher accuracy. DistilBERT provides 60% faster inference at ~97% quality.
- **Adversarial Representation Learning — FreeLB:** The model is trained with **FreeLB (Free Large-Batch)** adversarial training, an efficient PGD variant that accumulates gradients over multiple perturbation steps on the same perturbed embedding:
  $$\min_\theta \mathbb{E}_{(x, y)} \left[ \frac{1}{K} \sum_{k=1}^K \mathcal{L}_{\text{CE}}\left(f_\theta(e(x) + \delta_k), y\right) \right]$$
  where $K=3$ FreeLB steps, $\epsilon=0.03$, and gradients are accumulated over the same perturbed embedding (2-3× faster than standard PGD).
- **Head+Tail Tokenization:** `max_length=256` captures both email header (sender, subject) and body context while mitigating truncation attacks by preserving first and last token windows.
- **Training Config:** `batch_size=8` (default, T4 16GB compatible), `max_length=256`, `epochs=4`, `freelb_eps=0.03`, `freelb_steps=3`. For 4GB VRAM GPUs: `batch_size=2`, `gradient_accumulation_steps=4`, `max_length=192`, `freelb_steps=2`.
- **Outcome:** The model learns embedding manifolds that resist synonym swapping (TextFooler, BAE), syntactic noise, and Unicode/homoglyph attacks.

### 2.4 Tier 4: Explainability, Uncertainty & Fast Attribution
- **Deterministic Rule Explanations (Primary Core):** Direct extraction of audit-ready reasons (SPF/DKIM trust failures, domain-vs-href mismatches, hidden CSS text, executable attachments).
- **Hierarchical Fast-Path Attribution:** To preserve client latency ($\le 45\text{ms}$ p95), attribution is computed in three progressive stages:
  1. *Level 1 (Occlusion Delta, B3):* $\Delta_{\text{occ}} = \text{Score}(x) - \text{Score}(x \setminus S_{\text{low}})$. Computed in 2 forward passes.
  2. *Level 2 (First-Order Saliency):* $\nabla_{e(x)} \mathcal{L}_{\text{phish}} \odot e(x)$ (1 backward pass) for ambiguous items ($0.30 \le P \le 0.70$).
  3. *Level 3 (Deep Integrated Gradients):* Full 20-step Gauss-Legendre quadrature along the straight line from neutral baseline $x'$:
     $$\text{IG}_i(x) = (x_i - x'_i) \times \int_0^1 \frac{\partial f\left(x' + \alpha(x - x')\right)}{\partial x_i} d\alpha$$
     Reserved strictly for offline review queue triage and pre-registered experiment E8.
- **Pre-Registered Attribution Drift Ratio (ADR) Hypothesis:**
  $$\text{ADR}_{\text{neg}}(x) = \frac{\sum_{t \in S_{\text{low}}} \max(0, -A_t)}{\sum_{t} |A_t| + \epsilon}$$
  Governed by an explicit rejection rule: ADR is retained only if its 95% bootstrap interval of $\Delta \text{AUROC}$ against the best of baselines B1–B7 strictly exceeds zero on campaign-grouped holdouts.
- **Semantic Coherence Divergence (SCD) Against Interleaved Stuffing (T5):**
  $$\text{SCD}(x) = 1 - \frac{1}{|B|} \sum_{s_i \in B} \cos\left(\mathbf{e}(s_{\text{payload}}), \mathbf{e}(s_i)\right)$$
  Identifies payload-preserving evasion where benign text is dispersed across the message body rather than isolated in footers. When $\text{ADR}_{\text{neg}} > \tau$ or $\text{SCD} > 0.65$, an **Adversarial Evasion Alert** is triggered.

---

## 3. Data Storage & Schema Design

The system utilizes an embedded SQLite engine for standalone deployments or PostgreSQL for clustered enterprise installations.

### 3.1 Entity Relationship Diagram

```
+--------------------+        +-----------------------+        +----------------------+
|   analyzed_emails  | 1    N |     threat_signals    | 1    N |  attribution_tokens  |
|--------------------|--------|-----------------------|--------|----------------------|
| id (UUID) [PK]     |        | id (UUID) [PK]        |        | id (BIGINT) [PK]     |
| message_id         |        | email_id [FK]         |        | email_id [FK]        |
| sender             |        | category (enum)       |        | token_index (INT)    |
| subject            |        | weight (FLOAT)        |        | token_str (VARCHAR)  |
| clean_score        |        | description (TEXT)    |        | attribution_score    |
| robust_score       |        +-----------------------+        +----------------------+
| is_evasion_flagged |
| quarantine_status  |        +-----------------------+
| timestamp          | 1    N |   soc_feedback_logs   |
+--------------------+--------|-----------------------|
                              | id (UUID) [PK]        |
                              | email_id [FK]         |
                              | analyst_id (VARCHAR)  |
                              | final_verdict (enum)  |
                              | analyst_notes (TEXT)  |
                              | reviewed_at           |
                              +-----------------------+
```

---

## 4. API Specification & Integration Points

The core backend exposes high-performance REST and gRPC endpoints documented with OpenAPI 3.0:

### 4.1 Scan & Explain Endpoint
- **Method & Path:** `POST /api/v1/scan`
- **Request Body:**
  ```json
  {
    "raw_rfc822": "MIME-Version: 1.0...",
    "include_attribution": true,
    "include_ocr": true
  }
  ```
- **Response Payload:**
  ```json
  {
    "email_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "verdict": "QUARANTINED",
    "phishing_probability": 0.962,
    "uncertainty_score": 0.041,
    "adversarial_evasion_detected": false,
    "top_threat_signals": [
      { "category": "URGENCY_COERCION", "weight": 0.54, "phrase": "immediate termination within 24 hours" },
      { "category": "DOMAIN_DISCREPANCY", "weight": 0.32, "phrase": "update-security-login.xyz" }
    ],
    "attribution_summary": {
      "positive_saliency_tokens": [
        { "token": "urgent", "score": 0.42 },
        { "token": "suspended", "score": 0.38 },
        { "token": "credentials", "score": 0.29 }
      ]
    },
    "processing_time_ms": 38.4
  }
  ```

### 4.2 Counterfactual What-If Endpoint
- **Method & Path:** `POST /api/v1/counterfactual`
- **Purpose:** Allows SOC analysts to test modifications to the email text and receive immediate re-attribution and score changes.

---

## 5. Technology Stack Summary

| Layer | Selected Technology | Rationale |
| :--- | :--- | :--- |
| **Language** | Python 3.11+ | Native ecosystem for PyTorch, Transformers, Captum, XGBoost. |
| **Deep Learning Framework** | PyTorch 2.3+ | GPU-accelerated gradient computation for Integrated Gradients & FreeLB. |
| **Model Architectures** | Hugging Face `distilbert-base-uncased` (default) / `deberta-v3-small` | DistilBERT: 60% faster at ~97% quality; optimal latency/accuracy tradeoff. |
| **Explainable AI (XAI)** | PyTorch `Captum` & `SHAP` | High-performance Integrated Gradients + TreeSHAP for LightGBM. |
| **Gradient Boosting** | XGBoost 2.0+ | Meta-learner stacker with meta-features (max_prob, disagreement, entropy, vote_count). |
| **Temperature Scaling** | Per-branch (GPU-accelerated) | Post-hoc calibration for all 6 branches (text, structure, transformer, semantic_bge, scam_expert, track_b_url). |
| **URL Classifier** | LightGBM + DistilBERT (Track-B) | Hostname n-grams + URLBERT encoder; fused into main fusion stack. |
| **Scam Expert** | ONNX INT8 DeBERTa + Calibration Head | 3-class (legitimate/spam/fraud); calibration head: recall 27% → 30% at 1% FPR. |
| **BGE Semantic** | ONNX INT8 BGE-Small + Dual-Head (LR+MLP) | 384-dim embeddings; dual-head (LR+MLP) + LogisticRegression stacker; τ recalibrated (0.1% FPR τ=0.981). |
| **Adversarial Benchmark** | `TextAttack` / Custom PGD Engine | Industry standard for evaluating NLP adversarial robustness (TextFooler, BAE). |
| **Computer Vision / OCR** | `EasyOCR` & OpenCV | Robust text extraction from embedded phishing lure images and canvas overlays. |
| **API Web Server** | FastAPI & Uvicorn | Asynchronous, high-throughput REST API with automated Swagger documentation. |
| **Local Database** | SQLite with WAL mode enabled | Zero-configuration, ACID-compliant local storage with sub-millisecond lookups. |

---

## 6. Research-Driven Architecture Extensions (v1.2 — Dec 2026 Updates)

### 6.1 Inference-Only Normalization Invariant (ARXAI-102 update)
Published evidence (DeBERTa-ConPara, 2026) shows Unicode/homoglyph normalization is an effective defense **at inference time** (homoglyph-attack detection 11% → 97%) but **backfires when applied to the training corpus**. Tier 1 therefore executes only in the serving path; training pipelines ingest raw text.

### 6.2 Conformal Abstention Gate (ARXAI-602)
A split-conformal prediction layer wraps the Tier 3 head and emits a prediction *set*. When the set contains both labels, the email routes to human triage instead of an automated verdict. Calibration must run **on the adversarially-trained model** — conformal guarantees are uninformative otherwise (ICML 2024). Output artifacts (set size) feed the EU AI Act Art. 13 interpretability duty.

### 6.3 Ensemble Drift Alarm (ARXAI-603)
3–5 diversified members (seeds, FP32+INT8 variants) vote on every scan; disagreement or entropy spikes raise an evasion alert independent of the Attribution Drift Monitor. This is the codified MITRE ATLAS mitigation **AML.M0006 (Predictive AI Ensembles)**.

### 6.4 Attribution-Stability Monitoring (ARXAI-601/604)
The IG engine additionally emits per-scan explanation-stability features (noise-averaged SmoothGrad-style IG; ESI score). Explanation-manipulation attacks (TEF, ICLR 2022) that relocate saliency without changing predictions are detectable via joint (prediction, attribution) signatures — adversarial testing of the drift detector itself is part of the red-team suite.

### 6.5 Distilled Student & Quantization-Drift Audit (ARXAI-605)
Deployment model: 6-layer distilled student + ONNX INT8 (literature: 60% latency reduction at ~97% quality; 2–6× INT8 speedup; 10×+ combined recipes). Mandatory pre-release audit: FP32-vs-INT8 divergence in both predictions **and** IG attributions on a held-out adversarial set, since quantization measurably shifts model behavior (activation-outlier interactions) and is simultaneously a surprisingly strong robustness baseline (+18.7% adversarial accuracy on average).

### 6.6 Temporal & Generator-Shift Evaluation (ARXAI-606/607)
Evaluation runs on chronological windows (train ≤T → test T+k) across Nazario annual mboxes and PhreshPhish temporal benchmarks, plus an LLM-generated/rephrased phishing axis (SpearMail, LLM-Nazario, GuardPhish — eval-only corpora). Telemetry evidence (IMC 2025) shows attack waves are datable, so a *time-to-degradation* metric is externally verifiable.

### 6.7 FreeLB Adversarial Training (ARXAI-301 Update)
**FreeLB (Free Large-Batch)** replaces standard PGD for transformer adversarial training. FreeLB accumulates gradients over $K=3$ perturbation steps on the **same perturbed embedding**, achieving 2-3× training speedup over standard PGD with superior robust accuracy:
- FreeLB steps: 3, ε=0.03, gradient accumulation on single perturbation
- Training: batch_size=8, max_length=256, epochs=4, lr=2e-5
- Model: `distilbert-base-uncased` (6-layer, 60% faster at ~97% quality)
- Memory optimization: batch_size=8 fits T4 16GB; for 4GB GPUs use batch_size=2 + gradient_accumulation_steps=4

### 6.8 XGBoost Meta-Learner Stacker with Temperature Scaling
Replaces convex fusion with a **trained XGBoost meta-learner** that learns optimal branch weighting from meta-features:
- **Meta-features per scan:** branch probabilities (6), max_prob, disagreement (std), entropy, vote_count
- **Stacker:** XGBoost (n_estimators=150, max_depth=4, learning_rate=0.05, subsample=0.85, colsample_bytree=0.85)
- **Temperature Scaling:** Per-branch post-hoc calibration (GPU-accelerated) applied before stacking
- **Branches (6):** text (TF-IDF), structure (LightGBM), transformer (FreeLB DistilBERT), semantic_bge (BGE-Small), scam_expert (DeBERTa), track_b_url (LightGBM+URLBERT)
- **Fallback:** Convex combination (if XGBoost unavailable) with recall-aware minimum weights

### 6.9 Track-B URL Classifier Integration
Track-B URL classifier (LightGBM + URLBERT) now fused into main fusion stack as 6th branch:
- **Branch name:** `track_b_url`
- **Features:** Hostname n-grams (char 3-5), URLBERT encoder (DistilBERT fine-tuned on URL classification)
- **Integration:** Scores URLs found in email body; max score across URLs → branch probability
- **Weight in stacker:** Learned by XGBoost meta-learner (typically ~5-10% weight)
- **API:** `/v1/inspect/url`, `/v1/inspect/qr`, `/v1/inspect/page` for standalone URL/QR/DOM inspection

### 6.10 Scam Expert Calibration Head (ARXAI-703)
Separate ONNX INT8 DeBERTa model (`onnx-community/phishing-scam-detector-base-ONNX`) with 3-class output (legitimate/spam/fraud). Added lightweight **LogisticRegression calibration head** trained on AR-XAI data:
- **Base model recall:** 27% at 1% FPR
- **Calibrated head recall:** **30.4%** at 1% FPR (FPR=0.33%)
- **Improvement:** +3.4% absolute recall at same FPR
- **Integration:** `scam_expert` branch in fusion; calibration head trained on AR-XAI S2 splits

### 6.11 BGE Semantic Threshold Recalibration (ARXAI-704)
BGE-Small semantic model (`Qdrant/bge-small-en-v1.5-onnx-Q`) with dual-head (LR+MLP) + LogisticRegression stacker:
- **Old thresholds:** τ@1%FPR=0.846, τ@0.1%FPR=0.982
- **Recalibrated:** τ@1%FPR=0.846 (same), τ@0.1%FPR=**0.981**
- **Test recall at 1% FPR:** 88.0% (unchanged)
- **Recalibration method:** S2 validation set (597 benign, 776 phishing) with threshold_at_fpr
- **Impact:** Better operating point for low-FPR regimes

### 6.11 Unified Explainability API: `/v1/explain`
New endpoint for on-demand cross-branch attribution:
```
POST /v1/explain
{
  "subject": "...",
  "body_text": "...",
  "sender": "...",
  "branches": ["text", "structure", "transformer", "semantic_bge", "scam_expert"]
}
```
- **Returns:** Per-branch attributions (token-level for text/transformer, feature-level for structure, placeholders for BGE/ScamExpert)
- **Branch selection:** Client can request specific branches
- **Transformer IG:** Integrated Gradients (20 steps, Gauss-Legendre) when PyTorch model available

### 6.12 Transformer Integrated Gradients in `/v1/scan`
When `has_transformer=true` and PyTorch model available, `/v1/scan` now returns `transformer_attributions`:
- **Method:** Integrated Gradients (20-step Gauss-Legendre, neutral baseline preserving [CLS]/[SEP])
- **Output:** Token-level attributions (token, start, end, ig_score) capped at 450 tokens
- **Graceful fallback:** Empty array if ONNX-only or CUDA unavailable
- **Latency:** ~200-400ms additional (only on transformer branch scans)

Additions grounded in the Literature & Dataset Research findings (`6_RESEARCH_LITERATURE_REVIEW.md`). Each maps to a Phase 6 ticket in `5_FEATURE_TICKET_LIST.md`.

### 6.1 Inference-Only Normalization Invariant (ARXAI-102 update)
Published evidence (DeBERTa-ConPara, 2026) shows Unicode/homoglyph normalization is an effective defense **at inference time** (homoglyph-attack detection 11% → 97%) but **backfires when applied to the training corpus**. Tier 1 therefore executes only in the serving path; training pipelines ingest raw text.

### 6.2 Conformal Abstention Gate (ARXAI-602)
A split-conformal prediction layer wraps the Tier 3 head and emits a prediction *set*. When the set contains both labels, the email routes to human triage instead of an automated verdict. Calibration must run **on the adversarially-trained model** — conformal guarantees are uninformative otherwise (ICML 2024). Output artifacts (set size) feed the EU AI Act Art. 13 interpretability duty.

### 6.3 Ensemble Drift Alarm (ARXAI-603)
3–5 diversified members (seeds, FP32+INT8 variants) vote on every scan; disagreement or entropy spikes raise an evasion alert independent of the Attribution Drift Monitor. This is the codified MITRE ATLAS mitigation **AML.M0006 (Predictive AI Ensembles)**.

### 6.4 Attribution-Stability Monitoring (ARXAI-601/604)
The IG engine additionally emits per-scan explanation-stability features (noise-averaged SmoothGrad-style IG; ESI score). Explanation-manipulation attacks (TEF, ICLR 2022) that relocate saliency without changing predictions are detectable via joint (prediction, attribution) signatures — adversarial testing of the drift detector itself is part of the red-team suite.

### 6.5 Distilled Student & Quantization-Drift Audit (ARXAI-605)
Deployment model: 6-layer distilled student + ONNX INT8 (literature: 60% latency reduction at ~97% quality; 2–6× INT8 speedup; 10×+ combined recipes). Mandatory pre-release audit: FP32-vs-INT8 divergence in both predictions **and** IG attributions on a held-out adversarial set, since quantization measurably shifts model behavior (activation-outlier interactions) and is simultaneously a surprisingly strong robustness baseline (+18.7% adversarial accuracy on average).

### 6.6 Temporal & Generator-Shift Evaluation (ARXAI-606/607)
Evaluation runs on chronological windows (train ≤T → test T+k) across Nazario annual mboxes and PhreshPhish temporal benchmarks, plus an LLM-generated/rephrased phishing axis (SpearMail, LLM-Nazario, GuardPhish — eval-only corpora). Telemetry evidence (IMC 2025) shows attack waves are datable, so a *time-to-degradation* metric is externally verifiable.
