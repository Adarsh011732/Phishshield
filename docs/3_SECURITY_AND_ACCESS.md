# Security & Access Specification Document
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine  
**Project Code:** EXT-012 / AR-XAI  
**Document Version:** 1.0  
**Target Milestone:** MVP Release & Capstone Architecture  
**Status:** Approved for Implementation  

---

## 1. Security Philosophy & Threat Model

In conventional machine-learning deployments, security engineering treats the ML model as an unassailable black box and focuses exclusively on network firewalls. In **AR-XAI PhishGuard**, the ML model itself is recognized as part of the **attack surface**.

### Zero-Trust ML Security Principles:
1. **Never Trust Input Encodings:** Every input is assumed to contain deliberately engineered homoglyphs, zero-width characters, or gradient-directed synonym swaps designed to evade tokenization.
2. **Never Trust High-Confidence Safe Predictions:** A low phishing probability score from the classifier is not treated as a clean bill of health until the **Attribution Drift Monitor** verifies that the score is not artificially produced by benign text padding (good-word stuffing).
3. **Defense-in-Depth Pipeline:** Protection is enforced across deterministic normalization, adversarial min-max representation learning, and post-hoc attribution anomaly gating.
4. **Zero Data Egress:** Analyzed corporate emails contain confidential communication; no raw email bodies or PII ever leave the local network boundary.

---

## 2. Adversarial Threat Modeling & Evasion Taxonomy

We model threats under the **MITRE ATT&CK Framework (T1566: Phishing)** and the **OWASP Top 10 for Large Language Models & Machine Learning (AML-01: Adversarial Evasion, AML-05: Model Inversion)**:

```
+--------------------------------------------------------------------------------------------------------+
|                                     ADVERSARIAL ATTACK MATRIX                                          |
+---------------------+-----------------------------------+----------------------------------------------+
| Attack Layer        | Threat Mechanism                  | Architectural Mitigation in AR-XAI           |
+---------------------+-----------------------------------+----------------------------------------------+
| Character Level     | Unicode Homoglyphs, Zero-Width    | Canonical NFKD Normalization, Perceptual     |
|                     | Spaces, Leetspeak, Font Mimicry   | Character Mapping, Space De-Duplication      |
+---------------------+-----------------------------------+----------------------------------------------+
| Lexical / Semantic  | Gradient-based Synonym Swapping   | Adversarial Min-Max Training (PGD Simplex),  |
|                     | (TextFooler, BAE, BERT-Attack)    | Semantic Invariance Regularization           |
+---------------------+-----------------------------------+----------------------------------------------+
| Context / Padding   | Good-Word Stuffing (Appending RFC | Integrated Gradients Attribution Drift       |
|                     | disclaimers, Wikipedia articles)  | Monitor; Saliency Concentration Scoring      |
+---------------------+-----------------------------------+----------------------------------------------+
| Visual Multi-Modal  | Text-in-Image Banners, Fake Login | EasyOCR / Tesseract Pipeline; Cross-Modal    |
|                     | Screenshots, Canvas Overlays      | Text & Image Fusion Layer                    |
+---------------------+-----------------------------------+----------------------------------------------+
| Black-Box Probing   | Repeated query attacks to learn   | Dynamic Query Rate Limiting, Attribution     |
|                     | decision boundary gradients       | Obfuscation, Differential Privacy on Scores  |
+---------------------+-----------------------------------+----------------------------------------------+
```

---

## 3. Cryptographic Controls & Access Security

### 3.1 Authentication & Authorization
- **API Token Security:** All communication between the Email Security Gateway (SEG) and the AR-XAI service requires cryptographically signed JSON Web Tokens (JWT) using HMAC-SHA256 (`HS256`) with ephemeral key rotation.
- **Role-Based Access Control (RBAC):**

| Role | Permissions | Scope of Access |
| :--- | :--- | :--- |
| **SuperAdmin** | Full system configuration, retraining pipeline triggers, cryptographic key management. | Global |
| **SOC_Analyst** | Read quarantined emails, view token heatmaps, run counterfactual simulations, submit feedback. | Operational Triage |
| **Auditor** | View audit logs, review compliance metrics (NIST AI RMF), export anonymized forensic reports. | Compliance & Audit |
| **Gateway_Service** | Ingest incoming emails via `/api/v1/scan` and receive classification verdicts. | Headless Machine-to-Machine |

### 3.2 Data-at-Rest and Data-in-Transit Encryption
- **Transit:** All internal microservice communication is strictly secured over **mTLS (Mutual TLS 1.3)** with AES-256-GCM cipher suites.
- **Rest:** Quarantined email payloads, extracted OCR strings, and token attribution vectors stored in SQLite/PostgreSQL are encrypted using **AES-256-GCM** with keys managed via environment hardware enclaves.

---

## 4. Model Security & Privacy Safeguards

### 4.1 Defending Against Model Inversion & Extraction
Adversaries with API access may attempt to reverse-engineer model weights or extract sensitive training data by sending systematically perturbed probes:
- **Calibrated Score Quantization:** The external API returns rounded probability bands (e.g., 2 decimal places) rather than raw floating-point logits, preventing precise finite-difference gradient estimation.
- **Rate-Limiting per Client ID:** Token-bucket rate limiting restricts scans to 20 requests/second per IP/Client, rendering automated black-box attack algorithms (which require thousands of queries per sample) economically infeasible.

### 4.2 PII Redaction in SOC Logs
When analysts inspect quarantined emails, all sensitive non-phishing PII (employee personal phone numbers, bank account numbers, SSN/Aadhaar) is automatically masked with high-entropy placeholder tokens (`[REDACTED_PHONE]`, `[REDACTED_ID]`) before attribution rendering.

---

## 5. Regulatory Compliance & Governance

AR-XAI PhishGuard is designed to comply with emerging global and Indian AI safety standards:
- **NIST AI Risk Management Framework (AI RMF 1.0):**
  - *Govern:* Clear documentation of AI risks, attack surface boundaries, and operational oversight.
  - *Map:* Explicit categorization of adversarial threats across character, lexical, and structural dimensions.
  - *Measure:* Continuous benchmarking of both Clean Accuracy and Robust Adversarial Accuracy.
  - *Manage:* Automated Attribution Drift fallback gates when evasion is suspected.
- **EU AI Act (High-Risk AI Systems):** Complies with Article 13 (Transparency and provision of information to deployers) and Article 14 (Human oversight through explainable SOC dashboards).
- **Digital Personal Data Protection Act (DPDP India):** Complete zero-egress architecture guarantees data sovereignty and user privacy.
