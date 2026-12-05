# Product Requirements Document (PRD)
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine  
**Project Code:** EXT-012 / AR-XAI  
**Document Version:** 1.0  
**Target Milestone:** MVP Release & Capstone Architecture  
**Status:** Approved for Implementation  

---

## 1. Executive Overview

**AR-XAI PhishGuard** is an enterprise-grade cybersecurity engine designed to eliminate the acute adversarial vulnerabilities plaguing modern machine-learning-based phishing detectors. While contemporary deep learning models (BERT, RoBERTa, DeBERTa) achieve over 98% nominal accuracy on static benchmark corpora, they are fundamentally brittle: subtle, semantics-preserving adversarial perturbations (Unicode homoglyphs, gradient-guided synonym substitutions, and good-word stuffing) cause evasion attack success rates of 70% to 90%.

AR-XAI PhishGuard bridges this critical gap through a **dual-core defense paradigm**:
1. **Adversarial Robustness Pipeline (AH-MIP):** Integrates deterministic canonical Unicode normalization, multi-modal OCR extraction, and Projected Gradient Descent (PGD) adversarial training to guarantee robust classification even under active evasion attacks.
2. **Explainable AI (XAI) as Active Defense:** Leverages token-level Integrated Gradients and SHAP attribution to deliver actionable transparency for SOC analysts, while simultaneously deploying an **Attribution Drift Anomaly Detector** to expose evasion attempts (such as benign text stuffing) designed to deceive the classifier.

---

## 2. Problem Statement & Market Pain Points

### 2.1 The Vulnerability of Black-Box Email Security
- **The Evasion Crisis:** Threat actors no longer send crude, misspelled emails. Modern spear-phishing utilizes automated attack tools (TextFooler, BAE, BERT-Attack) to substitute critical keywords with rare synonyms or inject invisible Unicode characters that fragment tokenizers into Out-Of-Vocabulary (OOV) tokens, dropping detection rates from 98% to under 20%.
- **The "Good-Word Stuffing" Blind Spot:** Attackers append legitimate RFC disclaimers, privacy policies, or Wikipedia articles to malicious emails. Standard neural attention averages across the entire input, diluting the malicious signal into a "Safe" prediction.
- **The Black-Box Dilemma in SOC Operations:** Security Operations Center (SOC) analysts are bombarded with thousands of automated alerts showing opaque confidence scores (e.g., *"Confidence: 89%"*). Without interpretable rationales, analysts cannot verify why an email was quarantined, leading to alert fatigue and prolonged Mean Time To Remediate (MTTR).

---

## 3. Goals and Non-Goals

### 3.1 Project Goals
- **Certified Evasion Resilience:** Maintain greater than 90% robust accuracy under state-of-the-art adversarial attacks (TextFooler, BAE, character perturbations) where vanilla models collapse below 25%.
- **Active XAI Evasion Defense:** Detect attribution drift and payload dilution attacks with >90% precision by monitoring token attribution distribution anomalies.
- **Sub-50ms Inference Latency:** Achieve p95 classification and attribution latency under 45ms to support real-time enterprise Email Security Gateway (SEG) deployment.
- **SOC Analyst Forensic Transparency:** Provide an interactive dashboard with token-level saliency heatmaps, primary threat drivers, and counterfactual "what-if" simulations.
- **Multi-Modal Coverage:** Extract and inspect text rendered within embedded screenshots, banners, or HTML canvas elements to prevent visual spoofing.

### 3.2 Non-Goals
- **Not a Generic Network Antivirus:** The engine specifically targets text, visual, and URL-based phishing attacks in emails and web forms; it does not replace binary malware sandboxes.
- **Not a Static Blacklist/Regex Replacement:** The system works alongside traditional SPF/DKIM/DMARC filters, focusing on semantic and contextual threats that bypass static rules.
- **No External Cloud Dependency for Inference:** All core inference, normalization, and attribution logic must execute on dedicated local/enterprise hardware without telemetry leakage.

---

## 4. User Personas

| Persona | Role & Context | Primary Pain Point | Core Need in AR-XAI PhishGuard |
| :--- | :--- | :--- | :--- |
| **Vikram (Tier-2 SOC Analyst)** | Enterprise Security Operations Center; reviews 150+ escalated email tickets daily. | High false positive rate and opaque confidence scores from existing filters force manual, tedious header decoding. | Clear token attribution heatmaps showing exactly which words/links triggered the quarantine, plus automated counterfactual suggestions. |
| **Dr. Anita (Chief Information Security Officer - CISO)** | Strategic risk & compliance leadership; responsible for preventing corporate credential theft. | Deep-learning models deployed in the organization have uncertified robustness and fail compliance audits (NIST AI RMF). | Certified robust accuracy metrics, automated evasion reporting, and verifiable defense against spear-phishing. |
| **Arjun (Enterprise Corporate Employee)** | End-user receiving hundreds of customer, partner, and vendor emails daily. | Afraid of clicking phishing lures but annoyed when legitimate vendor invoices get blocked without explanation. | Friendly, unambiguous warning tags on quarantined emails explaining the specific threat trigger (e.g., urgency trick, lookalike domain). |

---

## 5. Core Functional Requirements

### FR-1: Multi-Modal Ingestion & Normalization
- **FR-1.1:** The system shall ingest raw RFC 822 email files, MIME components, headers, body text, and HTML DOM structures.
- **FR-1.2:** The system shall execute canonical Unicode decomposition ($O(n)$ complexity) to normalize Cyrillic, Greek, and mathematical lookalike homoglyphs to standard ASCII equivalents.
- **FR-1.3:** The system shall identify and strip zero-width spaces (`\u200B`, `\u200C`), soft hyphens, and bidirectional override characters.
- **FR-1.4:** The system shall run an OCR engine (`EasyOCR` / `Tesseract`) on embedded images, banners, and screenshots to extract rendered textual payloads.

### FR-2: Adversarially Hardened Deep Learning Inference
- **FR-2.1:** The model backbone shall be initialized with a pre-trained Transformer architecture (DistilBERT / DeBERTa) fine-tuned on benchmark phishing and legitimate corpora. Default backbone: `distilbert-base-uncased` for optimal latency/accuracy tradeoff.
- **FR-2.2:** The training pipeline shall implement **FreeLB (Free Large-Batch)** adversarial training on embedding simplexes — an efficient PGD variant that accumulates gradients over multiple perturbation steps on the same perturbed embedding, achieving superior robust accuracy with 2-3× training speedup over standard PGD.
- **FR-2.3:** The system shall output a calibrated phishing probability score alongside uncertainty bounds.
- **FR-2.4:** The transformer branch shall use **head+tail tokenization** (max_length=256) to capture both email header and body context while mitigating truncation attacks.
- **FR-2.5:** Training batch size default: **8** (configurable; 4 with gradient accumulation for 4GB VRAM GPUs); FreeLB steps=3, ε=0.03, epochs=4.

### FR-3: Explainable AI (XAI) Attribution Engine
- **FR-3.1:** The system shall compute token-level attribution scores using Integrated Gradients (`Captum`) relative to a neutral baseline.
- **FR-3.2:** The attribution engine shall isolate positive attribution (words driving the "Phishing" decision) and negative attribution (words driving the "Safe" decision).
- **FR-3.3:** The system shall generate a structured diagnostic summary breaking down the top 3 threat drivers (e.g., Urgency Coercion: 52%, Domain Discrepancy: 31%, Credential Request: 14%).

### FR-4: Attribution Drift & Evasion Detection (Active XAI & Fast Path)
- **FR-4.1:** The system shall calculate the attribution concentration ratio between the core message payload and peripheral footer/disclaimer blocks (Attribution Drift Ratio, ADR), governed by a pre-registered hypothesis test against baselines B1–B7.
- **FR-4.2:** To satisfy real-time latency budgets ($\le 45\text{ms}$ p95), attribution shall execute hierarchically: Tier 1 executes 2-pass Occlusion Delta (B3); Tier 2 executes 1-pass First-Order Gradient $\times$ Input for borderline scores; Tier 3 executes 20-step Integrated Gradients (IG) for offline review queue triage.
- **FR-4.3:** The system shall compute Semantic Coherence Divergence (SCD) between the sentence containing the payload/call-to-action link and the surrounding body paragraphs to detect interstitial/interleaved benign stuffing (Level T5 evasion).
- **FR-4.4:** If an incoming message exhibits an Attribution Drift Anomaly ($\text{ADR}_{\text{neg}} > \tau$ and $\text{SCD} > 0.65$), the system shall flag an **Adversarial Evasion Alert** and route the artifact to the quarantine review queue with deterministic explanation spans.

### FR-5: Counterfactual & What-If Simulation
- **FR-5.1:** The system shall identify minimal perturbation edits (e.g., swapping a suspicious hyperlink with a verified domain) required to flip the classification outcome.
- **FR-5.2:** SOC analysts shall be able to interactively edit tokens in the dashboard and view real-time re-scoring and re-attribution.

---

## 6. Non-Functional Requirements

### NFR-1: Performance and Latency
- The full end-to-end pipeline (Normalization + Inference + XAI Attribution) must complete within **$\le$ 45ms (p95)** on GPU acceleration and **$\le$ 150ms** on standard 8-core CPU instances.

### NFR-2: Robust Accuracy Benchmark
- Under automated black-box synonym substitution attacks (TextFooler with 15% word perturbation limit), the model must retain a **Robust Accuracy $\ge$ 90%** (compared to $<25\%$ on unhardened models).

### NFR-3: Security and Privacy
- The system shall adhere to a strict **Zero-Egress Security Policy**: no email content or extracted features shall leave the enterprise deployment perimeter.
- All stored email metadata, attribution traces, and analyst notes must be encrypted at rest using AES-256-GCM.

### NFR-4: Scalability and High Availability
- The service must support stateless horizontal scaling in Docker/Kubernetes, capable of processing at least **5,000 emails per minute per cluster node**.

---

## 7. Success Metrics & Key Performance Indicators (KPIs)

| Metric | Baseline (Standard BERT/RoBERTa) | AR-XAI PhishGuard Target | Measurement Method |
| :--- | :---: | :---: | :--- |
| **Nominal Clean Accuracy** | 98.8% | **$\ge$ 99.2%** | Evaluated on unperturbed test split (PhishTank + Enron). |
| **Robust Accuracy (TextFooler)** | 18.4% | **$\ge$ 92.5%** | Evaluated on 1,000 attacked test samples. |
| **Attribution Drift Catch Rate** | 0.0% (Undetected) | **$\ge$ 91.0%** | Detection of payload dilution with benign footers. |
| **SOC Triage MTTR** | 4.2 minutes / email | **$\le$ 1.5 minutes / email** | Time required for analyst to confirm/dismiss an alert. |
| **False Positive Rate (Benign)** | 1.2% | **$\le$ 0.4%** | Benchmarked on legitimate corporate newsletter feeds. |
| **Robust Accuracy (Homoglyph/Unicode)** | 11.0% | **$\ge$ 90.0%** | Homoglyph/zero-width/bidi attacks (ARXAI-102 defense). |
| **Robust Accuracy (Good-Word Stuffing)** | 12.0% | **$\ge$ 90.0%** | Append & interleave stuffing (ARXAI-203 generator). |
| **Robust Accuracy (Prompt Injection/ASCII Smuggling)** | 0.0% | **$\ge$ 90.0%** | Unicode-Tag (U+E0000) & ASCII smuggling (A-PI family). |
| **p95 Latency (GPU)** | N/A | **$\le$ 45ms** | End-to-end: normalization + inference + XAI (batch=1). |
| **p95 Latency (CPU)** | N/A | **$\le$ 150ms** | CPU-only inference (8-core). |

> **v1.1 Research Note (see `6_RESEARCH_LITERATURE_REVIEW.md` §2.3):** Literature audit shows best published robust-training results reach 75–79% certified/empirical robust accuracy (IBP, CISS). The $\ge$ 92.5% robust-accuracy target is therefore **scoped**: it applies to synonym-substitution attacks (TextFooler/BAE) with semantic-similarity $\ge$ 0.8 and $\le$ 15% perturbation rate. Robust accuracy must be **reported per attack type**: character/Unicode/homoglyph attacks on unhardened token-level models do collapse below 25% (published: detector recall 97.4% → 0.26%), while word-substitution attacks typically leave 30–65%. Additionally, Unicode normalization is an inference-time defense only — normalizing the *training corpus* demonstrably backfires.

> **v1.2 Update (Dec 2026):** Model backbone updated to **DistilBERT** (default) with **FreeLB** adversarial training (batch_size=8, max_length=256, epochs=4). Track-B URL classifier integrated into fusion. XGBoost stacker with temperature scaling replaces convex fusion. Scam Expert calibration head deployed (recall 27% → 30%). BGE threshold recalibrated (0.1% FPR τ=0.981). Transformer IG in /v1/scan. Unified /v1/explain API with branch selection.
