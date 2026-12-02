# AR-XAI PhishGuard: Project Documentation Hub

## Current delivery sequence

The [publication research protocol](9_PUBLICATION_RESEARCH_PROTOCOL.md) governs the email research backend. Use this sequence when older product documents assign a different priority.

| Phase | Implementation and exit criterion |
| --- | --- |
| 1. Evidence and evaluation (active) | Ingest approved mail with provenance and independently reviewed labels. Split by source and campaign, reserve calibration data, and verify operating thresholds. Strict temporal partitions, conflicting-label quarantine and retained source-by-label counts are implemented. Audit actual corpus composition before model comparison. |
| 2. Models | Run the existing TF-IDF baseline on eligible mail. Add a structural gradient-boosting model and compare on the same message IDs. Add DistilBERT and out-of-fold fusion after classical results reproduce. |
| 3. Decisions and explanations | Compare confidence-only and evidence-aware referral using frozen thresholds. Measure automatic recall, false alerts, referrals and uncertainty by source. Bind evidence explanations to the actual input fields. |
| 4. Deployable backend | Package the verified model, parser versions and threshold together. Implement offline inference behind a versioned API, input limits, redacted logs, health/readiness checks and deployment smoke tests. |
| 5. Website and release | Use the user's forthcoming visual brief for the cyber-themed interface, components, animation and 3D motion. Integrate with the tested API, check accessibility and reduced motion, then verify the full deployment. |

### Current working backend

The archived-email ingestion adapter, trained text and message-shape models, fusion and disagreement referral policy, evidence output, FastAPI service and Dockerfile are implemented. The [run instructions](../README.md) and [measured results](../backend/artifacts/phishguard.json) describe the current release. Its legacy grouped split supports development measurements. Independent mixed-label external testing, trusted-header modelling, the learned evidence-aware referral comparison and container execution remain open. Final frontend design follows the user brief.

### First implemented milestone

The S4 baseline runner holds one source out and separates the remaining campaigns into training, validation and calibration. Groups shared with the held-out source are excluded from development. Validation is reserved for model selection. The current fixed baseline uses calibration to choose its threshold. Folds must have enough eligible groups and classes for the requested metric. Raw source counts and excluded-message accounting are required before interpreting real-corpus results.

From the backend directory, run the following after producing a labelled Parquet dataset. Replace SOURCE_NAME with an actual source value.

```powershell
python -m arxai.models.tfidf_baseline --data data/processed/dataset.parquet --split s4 --holdout-source SOURCE_NAME --fpr 0.01
```

S3 now assigns whole campaigns to strictly ordered time windows. Campaigns spanning a cutoff or containing an unknown date are excluded. The windows use distinct observed timestamps; source-date trust and exclusion counts still need reviewing before a temporal claim. Ingestion records conflicting copies in drops.jsonl and retained counts in the manifest under source_by_label. Synthetic regression fixtures check software behavior. The first scientific deliverable is a baseline table from an independently labelled corpus.


Welcome to the foundational engineering, architecture, and product documentation for **AR-XAI PhishGuard** — an enterprise-grade, adversarially robust, and explainable AI phishing defense platform.

---

## Document Index (The 5 Core Project Documents)

| # | Document | Primary Scope & Engineering Deliverables | File Links |
| :-: | :--- | :--- | :--- |
| **0** | **Unified Project & Architecture Report (Auto-Synced)** | Single consolidated report (<10 pages) combining Docs `1`–`9` with live dependencies, 4-model + Track-B architecture, component inventory, E1–E13 & Zenodo results, security controls, and runbook. Regenerated dynamically via `python docs/build_docx.py`. | [0_UNIFIED_PROJECT_REPORT.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/0_UNIFIED_PROJECT_REPORT.docx) <br> [0_UNIFIED_PROJECT_REPORT.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/0_UNIFIED_PROJECT_REPORT.md) |
| **1** | **Product Requirements Document (PRD)** | Problem statement, user personas (SOC Analyst, CISO, Employee), functional requirements (FR-1 to FR-5), non-functional requirements (p95 < 45ms, >90% robust accuracy), and success KPIs. | [1_PRD.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/1_PRD.docx) <br> [1_PRD.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/1_PRD.md) |
| **2** | **Technical Architecture Document** | 4-tier pipeline design (AH-MIP), canonical Unicode normalization, multi-modal OCR extraction, PGD min-max adversarial training on embedding simplexes, Captum Integrated Gradients math, database schemas, and REST/gRPC API contracts. | [2_TECHNICAL_ARCHITECTURE.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/2_TECHNICAL_ARCHITECTURE.docx) <br> [2_TECHNICAL_ARCHITECTURE.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/2_TECHNICAL_ARCHITECTURE.md) |
| **3** | **Security & Access Specification** | Zero-trust machine learning threat modeling (MITRE ATT&CK T1566, OWASP Top 10 for LLM/ML), homoglyph/synonym/stuffing attack taxonomy, mTLS/AES-256 encryption, rate limiting, and NIST AI RMF 1.0 compliance. | [3_SECURITY_AND_ACCESS.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/3_SECURITY_AND_ACCESS.docx) <br> [3_SECURITY_AND_ACCESS.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/3_SECURITY_AND_ACCESS.md) |
| **4** | **Frontend & Dashboard Specification** | Tactical dark-mode UI design tokens, live threat stream table, interactive token saliency heatmaps with hover tooltips, attribution drift warning banners, counterfactual what-if sandbox, and radar robustness charts. | [4_FRONTEND_SPEC.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/4_FRONTEND_SPEC.docx) <br> [4_FRONTEND_SPEC.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/4_FRONTEND_SPEC.md) |
| **5** | **Feature Ticket List & Roadmap** | Granular, prioritized Agile development backlog (`ARXAI-101` through `ARXAI-506`) across 5 sequential phases: Data Ingestion, Baseline Attacks, Adversarial Hardening, XAI Attribution, and SOC Dashboard Integration. | [5_FEATURE_TICKET_LIST.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/5_FEATURE_TICKET_LIST.docx) <br> [5_FEATURE_TICKET_LIST.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/5_FEATURE_TICKET_LIST.md) |
| **6** | **Research Literature Review & Enhancement Proposal** | Deep-literature research (≈100 verified papers, 30+ datasets): adversarial attacks/defenses, certified robustness, good-word attack lineage, phishing SOTA, XAI & attribution attacks, LLM-era threats, uncertainty/conformal, efficient inference, governance. Includes novelty assessment, PRD numbers audit, dataset catalog & pitfalls, and the gap analysis mapping to new Phase 6 tickets (`ARXAI-601`–`610`). | [6_RESEARCH_LITERATURE_REVIEW.docx](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/6_RESEARCH_LITERATURE_REVIEW.docx) <br> [6_RESEARCH_LITERATURE_REVIEW.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/6_RESEARCH_LITERATURE_REVIEW.md) |
| **8** | **Attack Landscape & Improvement Plan** | Real-world 2025–2026 campaign analysis (AI-generated phishing surge, prompt-injection/ASCII-smuggling vs AI SEGs, QR-in-PDF, device-code phishing, ClickFix, AiTM kits), technique→harness feasibility matrix, scam-typology catalog, post-review literature scan (TokenBreak, evasion economics, LongPIBench, IG bias controls, multi-LLM corpus), gap assessment (G-A–G-I), and the prioritized improvement + 30-day execution plan. Feeds tickets `ARXAI-611`–`618` and the `arxai/` code scaffold. | [8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md](file:///c:/Dev_Projects/Major_project/Adversial_Robustness_XAI/docs/8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md) |

---

*Note: In accordance with standard project lifecycle guidelines, these documents serve as the single source of truth and will be updated in tandem as models, defense mechanisms, and frontend interfaces are implemented.*
