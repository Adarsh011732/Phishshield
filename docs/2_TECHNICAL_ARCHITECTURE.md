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
- **Backbone Architecture:** Fine-tuned `roberta-base` or `deberta-v3-small` (12-layer, 768-hidden, 12-heads).
- **Adversarial Representation Learning:** Rather than training exclusively on clean samples, the model is trained with an adversarial loss objective using Projected Gradient Descent (PGD) over embedding continuous relaxations:
  $$\min_\theta \mathbb{E}_{(x, y)} \left[ \max_{\|\delta\| \le \epsilon} \mathcal{L}_{\text{CE}}\left(f_\theta(e(x) + \delta), y\right) \right]$$
  where $e(x)$ represents the token embedding vectors, and $\delta$ is the bounded adversarial perturbation.
- **Outcome:** The model learns embedding manifolds that resist synonym swapping (TextFooler, BAE) and syntactic noise.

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
| **Language** | Python 3.11+ | Native ecosystem for PyTorch, Transformers, and Captum. |
| **Deep Learning Framework** | PyTorch 2.3+ | GPU-accelerated gradient computation for Integrated Gradients. |
| **Model Architectures** | Hugging Face `roberta-base` / `deberta-v3-small` | State-of-the-art token representations and robust contextual embeddings. |
| **Explainable AI (XAI)** | PyTorch `Captum` & `SHAP` | High-performance, mathematically sound Integrated Gradients implementation. |
| **Adversarial Benchmark** | `TextAttack` / Custom PGD Engine | Industry standard for evaluating NLP adversarial robustness (TextFooler, BAE). |
| **Computer Vision / OCR** | `EasyOCR` & OpenCV | Robust text extraction from embedded phishing lure images and canvas overlays. |
| **API Web Server** | FastAPI & Uvicorn | Asynchronous, high-throughput REST API with automated Swagger documentation. |
| **Local Database** | SQLite with WAL mode enabled | Zero-configuration, ACID-compliant local storage with sub-millisecond lookups. |

---

## 6. Research-Driven Architecture Extensions (v1.1)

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
