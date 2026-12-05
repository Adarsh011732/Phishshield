# Research Literature Review & Enhancement Proposal
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine  
**Project Code:** EXT-012 / AR-XAI  
**Document Version:** 1.0  
**Date Compiled:** October 22, 2026  
**Status:** Research Complete — Actions Mapped to Phase 6 Tickets  

---

## 0. Document Control & Scope

This document consolidates the deep-literature research performed for AR-XAI PhishGuard. It is the **sixth core project document** and feeds directly into the roadmap (new tickets `ARXAI-601`–`ARXAI-610`) and the architecture extensions in `2_TECHNICAL_ARCHITECTURE.md` §6.

- **Sources:** ~100 research papers, standards, and engineering references verified via arXiv, ACL Anthology, USENIX, IEEE, ACM DL, and official standards portals (October 2026).
- **Datasets:** 30+ verified corpora and feeds with live URLs, sizes, formats, and licenses.
- **Method:** Every citation below was located and URL-verified during the research session. Items that could **not** be verified are explicitly flagged in §4.6 (Do Not Cite).

---

## 1. Executive Summary

**Verdict on the core idea (Updated post-v4.0 verification):** AR-XAI PhishGuard's dual-core paradigm combines structural and NLP detection with explainability-driven robustness. Following deep source verification in the v4.0 research audit:
* **Attribution Drift Ratio (ADR)** is defined as an **unproven hypothesis under pre-registered testing** against structural and occlusion baselines (B1–B7), recognizing prior art for SHAP attribution drift on tabular security classifiers (ESI, arXiv:2607.01679).
* **The core academic contribution** is refined into a **leakage-controlled evaluation protocol, a pipeline-level layer ablation under attack, and an adaptive evaluation of hybrid detectors** under fixed low-FPR operating points (1% and 0.1%), addressing the unaddressed adaptive gap in PhishSigma++ (arXiv:2605.11619).

**Key findings:**

1. **The vulnerability thesis is validated.** Published results show catastrophic collapses under attack: homoglyph attacks drop neural text-detector recall from 97.44% to 0.26%; 1–3 invisible-character injections functionally break most commercial NLP systems; fine-tuned DistilBERT falls ~35 accuracy points under adversarial phishing despite >98% clean accuracy.
2. **Padding resistance exists in structural models.** PhishSigma++ reports that typed entity-relation graphs resist non-adaptive good-word padding ($F_1 = 0.9579$ at $\rho=0.8$); however, adaptive attacks against structural features (lookalike domains, redirect chains, href spoofing) remain completely unmeasured.
3. **The ≥90% robust-accuracy target is optimistic** relative to the best published defenses (IBP-certified: 75%; CISS semantic smoothing: 79.4%). The target is achievable only under a **scoped threat model** (specific attack family + perturbation budget + similarity constraint).
4. **Dataset realities verified:** SpearMail is closed-source and will not be disseminated (PiMRef authors); MeAJOR is pre-normalized, lacks raw headers/Unicode, and reflects spam corpora; PhreshPhish is strictly a website/URL dataset. To credibly support a 0.1% FPR claim, $N \ge 3,000$ to $15,000$ modern benign emails are required ($3/n$ Rule of Three).
5. **A major implementation insight:** homoglyph/Unicode normalization is an effective defense **at inference time but backfires when applied to training data** (DeBERTa-ConPara, 2026). Tier 1 must be inference-only.
6. **Quantization is a strong zero-cost baseline** (+18.7% adversarial accuracy on average) — but can silently shift attributions, requiring a quantization-drift audit.
7. **Platform constraints verified:** Chrome Manifest V3 `declarativeNetRequest` (DNR) cannot inspect content; Google Play restricts background SMS scanning to default messaging handlers; Apple `IdentityLookup` is restricted to unknown senders. Track A (Email) serves as the primary research core.

---

## 2. Project Idea Analysis & Novelty Assessment

### 2.1 Design Choices Validated by Literature

| # | PhishGuard Design Choice | Literature Support | Key Evidence |
| :- | :--- | :--- | :--- |
| 1 | Tier 1: Unicode NFKD + homoglyph + zero-width normalization | *Bad Characters* (IEEE S&P 2022) proves 1–3 imperceptible injections break NLP systems; *DeBERTa-ConPara* (2026) shows inference-time normalization lifts homoglyph-attack detection from 11% to 97% | Canonical justification for the sanitization tier |
| 2 | Tier 3: PGD min-max adversarial training on embeddings | Miyato et al. (ICLR 2017) originated embedding-space AT for text; FreeLB/SMART/ALUM/TAVAT are the transformer-era refinements; ASCC-defense models the discrete synonym attack space as a convex hull | Direct methodological template |
| 3 | Tier 4: Integrated Gradients token saliency | Sundararajan et al. (ICML 2017) — IG's Sensitivity axiom is precisely what makes attribution *drift* a meaningful evasion signal | Mathematical foundation |
| 4 | Attribution Drift Anomaly Detector (good-word stuffing) | Lineage: Lowd & Meek (CEAS 2005) → Karlberger et al. (WOOT'07) → Jorgensen et al. (JMLR 2008, MIL segmentation defense); detection precedent: ML-LOO (AAAI 2020) and Jha et al. (2019) detect adversarial examples via attribution anomalies; closest XAI precedent: Demetrio et al. (2019) used IG to expose byte-padding exploitation in malware | **No published work combines IG attribution-drift detection with good-word-stuffing defense for email — this is PhishGuard's claimable gap** |
| 5 | Right-for-the-Right-Reasons attribution regularization (ARXAI-403) | Ross et al. RRR (IJCAI 2017) and CDEP (ICML 2020) established explanation-penalty training; REGEX (2023) combines it with adversarial robustness for text | Direct template for the loss term |
| 6 | Counterfactual what-if sandbox (FR-5) | Wachter et al. (2017) defined minimal-edit counterfactuals; MiCE (2021) and Polyjuice (2021) provide NLP-native generators; user studies (2025) validated counterfactual explanations in phishing warnings with 150 users | UX and algorithmic grounding |
| 7 | Uncertainty head (FR-2.3) | Ensembles stay calibrated under distribution shift where single-model calibration collapses (Ovadia et al., NeurIPS 2019); MC Dropout is the zero-architecture option | Supports the dual-head design |
| 8 | Small-model + INT8 ONNX for ≤45ms p95 | DistilBERT: 60% faster at ~97% quality; FastFormers: 10–233× CPU speedup via distill+prune+INT8; ONNX INT8: 2–6× typical | Latency budget is realistic |

### 2.2 Novelty Positioning

- **Claimable novelty (verified absent from literature):** (a) IG attribution-drift ratio as an active evasion override for good-word stuffing in email security; (b) the joint pipeline combining deterministic normalization + embedding-PGD AT + attribution-anomaly gating in one phishing engine; (c) phishing-domain evaluation of explanation stability under attack.
- **Must-cite closest prior art (position against these):** *Mitigating Adversarial Gray-Box Attacks Against Phishing Detectors* (Apruzzese & Subrahmanian, 2022); *Adversarial Robustness of Phishing Email Detection* (Ahmed & Pourmoafil, 2026); *PhishSigma++* (2026, entity-relation invariants that survive good-word padding); *A Robust and Explainable Transformer-Based Framework for Phishing Email Detection* (Sajad, 2025 — DistilBERT + FGM AT + LIME/SHAP/IG, but **no** drift detection); *Explainability Stability Index* (Rajhans & Khawarey, 2026 — SHAP stability under attack on phishing URLs).
- **Terminology correction:** the attack paper referenced as "IGCS" in early drafts does not exist in the literature; the intended reference is almost certainly **A2T** (Yoo et al., 2021). "Attention interception" is also not a published paper title — the concept is covered by Jain & Wallace (2019), TEF (2022), and ADV² (2020).

### 2.3 Numbers Audit: PRD Targets vs. Published Literature

| PRD Claim | Literature Reality | Recommended Correction |
| :--- | :--- | :--- |
| Clean 98% → **<25%** under attack (vanilla) | **Attack-dependent.** Homoglyph/invisible-char/trigger attacks: collapse to <25% is plausible and published (97.44%→0.26% recall; SNLI 89.94%→0.55%). Word-substitution attacks (TextFooler/BAE): closest phishing study reports ~64% (−35 pts) | Report **per-attack-type** collapse; keep <25% only for character/Unicode/trigger attacks |
| Robust accuracy **≥90%** under TextFooler/BAE | Best published robust-training results: IBP-certified 75%, CISS 79.4%, RanMASK >50% certified at 5-word budgets; embedding-PGD methods (FreeLB/SMART/ALUM) report +1–2.6 clean points, not 90% robust accuracy; one genetic-attack study saw AT **fail entirely** | **Scope the target:** "≥85–90% robust accuracy under synonym-substitution attacks with USE semantic-similarity ≥0.8 and ≤15% perturbation rate, evaluated per TextFooler constraints"; report per-attack and add certified-accuracy as a separate metric |
| Attribution drift catch rate ≥91% | No direct published benchmark exists (the method is novel) — 91% precision is an internal target, not a literature number | Keep as internal KPI; validate on a generated stuffing corpus (ARXAI-203) and publish the measurement protocol |
| p95 ≤45ms end-to-end | Literature-derived: 6-layer + ONNX INT8 lands at single-digit-to-low-teens ms on server CPU for batch-1 | Realistic; requires the distilled student (G-6) |
| Normalization as defense | **Training-corpus normalization backfires** (DeBERTa-ConPara: normalizing training data *reduced* detection) | Enforce: Tier 1 is inference-only; train on raw text |

> **Callout:** These corrections do not weaken the project — they make it defensible to reviewers and auditors. The scoped KPIs have been updated in `1_PRD.md` §7 (v1.1 note).

---

## 3. Literature Review

### 3.1 Adversarial Attacks on Text Classifiers

| Paper | Authors | Venue/Year | Link | Relevance to PhishGuard |
| :--- | :--- | :--- | :--- | :--- |
| HotFlip: White-Box Adversarial Examples for Text Classification | Ebrahimi et al. | ACL 2018 | [arXiv:1712.06751](https://arxiv.org/abs/1712.06751) | Ancestor of embedding-space PGD attacks; first text AT |
| Generating Natural Language Adversarial Examples (Genetic Attack) | Alzantot et al. | EMNLP 2018 | [arXiv:1804.07998](https://arxiv.org/abs/1804.07998) | Cautionary: naive synonym-AT failed against this attacker |
| TextBugger | Li et al. | NDSS 2019 | [arXiv:1812.05271](https://arxiv.org/abs/1812.05271) | Realistic low-cost evasion template (100% success on AWS Comprehend) |
| **TextFooler** | Jin et al. | AAAI 2020 | [arXiv:1907.11932](https://arxiv.org/abs/1907.11932) | Primary robust-accuracy benchmark attack |
| PWWS (Probability Weighted Word Saliency) | Ren et al. | ACL 2019 | [DOI](https://doi.org/10.18653/v1/P19-1103) | Strong black-box attacker for the eval suite |
| Universal Adversarial Triggers | Wallace et al. | EMNLP 2019 | [arXiv:1908.07125](https://arxiv.org/abs/1908.07125) | Input-agnostic trigger phrases to test (SNLI 89.9%→0.55%) |
| **BAE** | Garg & Ramakrishnan | EMNLP 2020 | [arXiv:2004.01970](https://arxiv.org/abs/2004.01970) | MLM-based natural phishing rewrites for augmentation |
| **BERT-Attack** | Li et al. | EMNLP 2020 | [arXiv:2004.09984](https://arxiv.org/abs/2004.09984) | Strongest white-box word-level adversary |
| CLARE | Li et al. | NAACL 2021 | [arXiv:2009.07502](https://arxiv.org/abs/2009.07502) | High-stealth mask-then-infill attack class |
| DeepWordBug | Gao et al. | DLS 2018/DPS 2021 | [arXiv:1801.04354](https://arxiv.org/abs/1801.04354) | Char-level attack evaluated on spam (−68% Word-LSTM) — models `paypa1.com` obfuscation |
| A2T | Yoo et al. | Findings EMNLP 2021 | [arXiv:2109.00544](https://arxiv.org/abs/2109.00544) | Efficient generator designed for AT loops (the real "IGCS") |
| ANTHRO (Perturbations in the Wild) | Le et al. | Findings ACL 2022 | [arXiv:2203.10346](https://arxiv.org/abs/2203.10346) | 600K human-written perturbations; 83–91% ASR; calibrates the threat model to real attacker behavior |
| GCG (universal transferable attacks on aligned LLMs) | Zou et al. | 2023 | [arXiv:2307.15043](https://arxiv.org/abs/2307.15043) | Threat reference if any LLM component is added |

### 3.2 Adversarial Training & Robust Defenses (the PGD family)

| Paper | Authors | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- | :--- |
| Distributional Smoothing / VAT | Miyato et al. | ICLR 2016 | [arXiv:1507.00677](https://arxiv.org/abs/1507.00677) | Virtual adversarial training origin |
| Adversarial Training Methods for Semi-Supervised Text Classification | Miyato, Dai, Goodfellow | ICLR 2017 | [arXiv:1605.07725](https://arxiv.org/abs/1605.07725) | **The exact embedding-perturbation recipe PhishGuard generalizes to RoBERTa/DeBERTa** |
| FreeLB | Zhu et al. | ICLR 2020 | [arXiv:1909.11764](https://arxiv.org/abs/1909.11764) | PGD-on-embeddings across backward passes; +1–2.6 GLUE points |
| SMART | Jiang et al. | ACL 2020 | [arXiv:1911.03437](https://arxiv.org/abs/1911.03437) | Smoothness-inducing regularized optimization variant to ablate |
| ALUM | Liu et al. | EMNLP 2020 | [arXiv:2004.08994](https://arxiv.org/abs/2004.08994) | Adversarial contrastive pre-training option |
| TAVAT | Li & Qiu | NAACL 2021 | [arXiv:2004.14543](https://arxiv.org/abs/2004.14543) | Token-aware perturbation scaling (GLUE 78.3→80.9) |
| Targeted Adversarial Training (TAT) | Pereira et al. | NAACL 2021 | [arXiv:2104.05847](https://arxiv.org/abs/2104.05847) | Budget-efficient AT for large corpora |
| ASCC-defense | Dong et al. | ICLR 2021 | [arXiv:2107.13541](https://arxiv.org/abs/2107.13541) | Convex-hull bridge between discrete synonym attacks and continuous PGD — cite in the method section |
| Contrastive + Adversarial Perturbations | Meng et al. | Findings NAACL 2022 | [arXiv:2107.07610](https://arxiv.org/abs/2107.07610) | Label-free robustness when phishing labels are scarce |
| CreAT | Wu et al. | 2023 | [arXiv:2305.04557](https://arxiv.org/abs/2305.04557) | Attack the encoder representation, not just the head (AdvGLUE SOTA) — design the PGD attack against the full RoBERTa encoder |

### 3.3 Certified Robustness for Text

| Paper | Authors | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- | :--- |
| Certified Robustness to Adversarial Word Substitutions (IBP) | Jia et al. | EMNLP 2019 | [arXiv:1909.00986](https://arxiv.org/abs/1909.00986) | 75% certified adversarial accuracy vs 8% standard — canonical citation |
| SAFER | Ye et al. | ACL 2020 | [arXiv:2005.14424](https://arxiv.org/abs/2005.14424) | Deployable smoothing wrapper, black-box, BERT-scale |
| wordDP | Wang et al. | NAACL 2021 | [ACL Anthology](https://aclanthology.org/2021.naacl-main.87/) | DP-based certificate alternative |
| RanMASK | Zeng et al. | 2021/2023 | [arXiv:2105.03743](https://arxiv.org/abs/2105.03743) | Cheap masking certificate; also resists char-level attacks |
| CISS (Causal Intervention) | Zhao et al. | ICML 2022 | [arXiv:2205.12331](https://arxiv.org/abs/2205.12331) | SOTA semantic smoothing (79.4% empirical robustness) — realistic ceiling reference |
| Text-CRS | Zhang et al. | IEEE S&P 2024 | [arXiv:2307.16630](https://arxiv.org/abs/2307.16630) | Evaluation protocol covering substitution/reorder/insert/delete |
| LipsLev | Abad Rocamora et al. | ICLR 2025 | [arXiv:2501.13676](https://arxiv.org/abs/2501.13676) | Certificates vs edit distance (char-level obfuscation) |
| Semantic Smoothing vs Jailbreaks | Ji et al. | ICLR 2024 | [arXiv:2402.16192](https://arxiv.org/abs/2402.16192) | Inference-time smoothing transferable to email variants |

### 3.4 Attacks on Phishing/Spam Detectors (Good-Word Lineage) & Phishing-Specific Robustness

| Paper | Authors | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- | :--- |
| Good Word Attacks on Statistical Spam Filters | Lowd & Meek | CEAS 2005 | [PDF](https://ceas.cc/2005/papers/125.pdf) | Foundational stuffing attack (50% of blocked spam passes with a few good words) |
| Exploiting Redundancy in Natural Language to Penetrate Bayesian Spam Filters | Karlberger et al. | USENIX WOOT '07 | [PDF](https://www.usenix.org/legacy/event/woot07/tech/full_papers/karlberger/karlberger.pdf) | Synonym-substitution attack referenced in the PRD |
| Multiple Instance Learning for Combating Good Word Attacks | Jorgensen, Zhou, Inge | JMLR 9, 2008 | [JMLR](https://jmlr.org/papers/v9/jorgensen08a.html) | Classic segmentation defense — precedent for payload-peripheral partitioning |
| Directed Adversarial Sampling Attacks on Phishing Detection | Shirazi et al. | J. Computer Security 2021 | [DOI](https://doi.org/10.3233/JCS-191411) | Good-word-style sampling attacks on phishing detectors |
| Mitigating Adversarial Gray-Box Attacks Against Phishing Detectors | Apruzzese & Subrahmanian | 2022 | [arXiv:2212.05380](https://arxiv.org/abs/2212.05380) | **Closest prior art — position novelty against this** |
| Adversarial Robustness of Phishing Email Detection (TF-IDF+LR vs DistilBERT) | Gholampour & Verma | IWSPA @ CODASPY 2023 | [DOI](https://doi.org/10.1145/3579987.3586567) | Empirical phishing-evasion threat model incl. NLG masquerading |
| A Comprehensive Analysis of Adversarial Attacks against Spam Filters | Hotoğlu, Sen, Can | 2025 | [arXiv:2505.03831](https://arxiv.org/abs/2505.03831) | Word/char/sentence/AI-paragraph attacks on 6 DL spam models |
| Adversarial Robustness of Phishing Email Detection | Ahmed & Pourmoafil | 2026 | [arXiv:2607.18429](https://arxiv.org/abs/2607.18429) | **Closest headline baseline:** both models >98% clean → ~64% under attack (−35 pts) |
| Every Character Counts | Chiper & Ionescu | ICTAI 2025 | [arXiv:2509.20589](https://arxiv.org/abs/2509.20589) (+[code](https://github.com/chipermaria/every-character-counts)) | Char-model adversarial training + Grad-CAM; 227,973-email corpus |
| PhishSigma++ | Shang et al. | 2026 | [arXiv:2605.11619](https://arxiv.org/abs/2605.11619) | Entity-relation invariants hold 0.96 F1 under good-word padding while DistilBERT drops to 0.73 — argues for hybrid invariant features |
| Explainability Stability Index (ESI) | Rajhans & Khawarey | 2026 | [arXiv:2607.01679](https://arxiv.org/abs/2607.01679) | **Prediction robustness ≠ explanation stability** — PhishGuard should report both |
| Explainable but Vulnerable: Adversarial Attacks on XAI in Cybersecurity | Mia & Pritom | 2025 | [arXiv:2510.03623](https://arxiv.org/abs/2510.03623) | Attackers can corrupt security-model explanations — motivates attribution-stability monitoring |

### 3.5 Phishing Detection State of the Art (Text / URL / Visual / LLM)

| Paper | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- |
| Sahingoz et al., ML-based phishing detection from URLs | Expert Systems with Applications, 2019 | [DOI](https://doi.org/10.1016/j.eswa.2018.09.057) | Canonical ML-URL baseline + URL corpus |
| Otieno et al., BERT for phishing email classification | IEEE COMPSAC 2023 | [DOI](https://doi.org/10.1109/COMPSAC57700.2023.00198) | Early BERT-email work |
| Uddin et al., Explainable transformer phishing detection (LIME/LITA) | Computer Networks 2026 / arXiv 2024 | [arXiv:2402.13871](https://arxiv.org/abs/2402.13871) | Closest published XAI-phishing relative (RoBERTa + LIME) |
| Phishing Email Detection Using BERT and RoBERTa | Future Internet (MDPI) | [link](https://www.mdpi.com/2079-3197/14/2/46) | Direct RoBERTa vs BERT email comparison |
| Altwaijry et al., Deep learning phishing detection comparison | Sensors 2024 | [DOI](https://doi.org/10.3390/s24072077) | 1D-CNN+Bi-GRU on Nazario+SpamAssassin (99.66% F1) |
| Alhuzali et al., ML/DL across multiple datasets | Applied Sciences 2025 | [link](https://www.mdpi.com/2076-3417/15/6/3396) | Cross-corpus generalization numbers |
| Sajad, Robust & Explainable Transformer Framework | 2025 | [arXiv:2511.12085](https://arxiv.org/abs/2511.12085) | **Most PhishGuard-relevant paper:** DistilBERT + FGM AT + LIME/SHAP/IG + Flan-T5 explanations (no drift detection) |
| URLTran | IEEE MILCOM 2021 | [arXiv:2106.05256](https://arxiv.org/abs/2106.05256) | TPR 86.8% @ FPR 0.01%; report FPR@low-FPR, not plain accuracy |
| Aljofey et al., Character-level CNN URL detection | Electronics 2020 | [DOI](https://doi.org/10.3390/electronics9091514) | Char-level (no feature engineering) baseline |
| PhishGNN | SECRYPT 2022 | [PDF](https://www.scitepress.org/PublishedPapers/2022/113286/113286.pdf) / [GitHub](https://github.com/TristanBilot/phishGNN) | Hyperlink-graph GNN, 99.7% |
| Phishpedia | USENIX Security 2021 | [PDF](https://www.usenix.org/system/files/sec21-lin.pdf) / [GitHub](https://github.com/lindsey98/Phishpedia) | Logo detection + Siamese brand matching |
| Ji et al., Robustness of visual-similarity phishing detectors | 2024/2025 | [arXiv:2405.19598](https://arxiv.org/abs/2405.19598) | Adversarial robustness of Phishpedia-class detectors |
| Yoon & Kim, Multi-modal DOM+URL GCN/Transformer | Electronics 2024 | [DOI](https://doi.org/10.3390/electronics13163344) | True multi-modal fusion precedent |
| Quishing detection via QR-code ML | 2025 | [arXiv:2505.03451](https://arxiv.org/html/2505.03451v2) (+[dataset](https://github.com/fouadtrad/Detecting-Quishing-Attacks-with-Machine-Learning-Techniques-Through-QR-Code-Analysis)) | QR-code module + its dataset |
| Delayed Rendering to Defeat Visual Phishing Detectors | 2026 | [arXiv:2605.00183](https://arxiv.org/abs/2605.00183) | Attack on the OCR/screenshot arm — add to threat model |
| MeAJOR Corpus paper | 2025 | [arXiv:2507.17978](https://arxiv.org/abs/2507.17978) | Multi-source merged phishing corpus + feature engineering |
| Hazell, Spear Phishing with LLMs | 2023 | [arXiv:2305.06972](https://arxiv.org/abs/2305.06972) | Originating "LLM phishing is feasible" study (600 UK MPs) |
| Heiding et al., Devising and Detecting Phishing: LLMs vs smaller models | 2023 | [arXiv:2308.12287](https://arxiv.org/abs/2308.12287) | GPT-4 phish ≈ human-expert click rates at ~$0.03/email |
| Heiding et al., Fully automated spear phishing (human-subject validation) | 2024 | [arXiv:2412.00586](https://arxiv.org/abs/2412.00586) | 54% vs 54% click-through; guardrails failed |
| Saha Roy et al., From Chatbots to PhishBots | IEEE S&P 2024 | [arXiv:2308.04268](https://arxiv.org/abs/2308.04268) | Cross-generator threat diversity + mitigations |
| Czybik et al., Large-scale personalized phishing field experiment | USENIX Security 2026 | [PDF](https://mlsec.tu-berlin.de/docs/2026-sec.pdf) | **Personalization tripled click rates** (7,700+ recipients) |
| Weinz et al., Quishing & LLM phishing against organizations | AsiaCCS 2025 | [arXiv:2505.12104](https://arxiv.org/abs/2505.12104) | Organizational field evidence |
| Hao et al., Prevalence of LLM-generated malicious emails | IMC 2025 | [PDF](https://www.cs.columbia.edu/~junfeng/papers/ai-email-imc25.pdf) | 18M-email telemetry: datable attack waves → motivates temporal drift monitoring |
| Afane et al., LLM agents empower attackers (LLM-Nazario) | 2024 | [arXiv:2411.13874](https://arxiv.org/abs/2411.13874) | All detectors (incl. LLMs) drop sharply on LLM-rephrased phish; reusable dataset |
| Thapa et al., Quantized LLMs vs classical models | 2025 | [arXiv:2507.07406](https://arxiv.org/abs/2507.07406) | Validates small-local-model deployment thesis |
| Goldenits et al., Small language models trade-offs | 2025 | [arXiv:2511.15434](https://arxiv.org/abs/2511.15434) | Proprietary LLMs impractical for zero-egress |
| Kulal et al., Robust detection of conventional/LLM/adversarial phish | 2025 | [arXiv:2510.11915](https://arxiv.org/abs/2510.11915) | TextAttack eval + ChatGPT/Llama-generated phish |
| Warning-dialogue explanations user study | 2025 | [arXiv:2507.07916](https://arxiv.org/html/2507.07916v1) | Counterfactual explanations validated with 150 users |
| Explain, Don't Just Warn | 2025 | [arXiv:2505.06836](https://arxiv.org/abs/2505.06836) | Real-time contextual explanation cues |
| Suzuki et al., ShamFinder (IDN homographs) | ACM IMC 2019 | [arXiv:1909.07539](https://arxiv.org/abs/1909.07539) | Homoglyph database + wild measurement |
| IDN homograph detection via active DNS | IEEE EuroS&PW 2020 | [DOI](https://doi.org/10.1109/EUROSPW51379.2020.00082) | Large-scale homograph detection |
| VizCheck (OCR-based homograph detection) | Zouahi & Talhi | [Semantic Scholar](https://www.semanticscholar.org/paper/VizCheck%3A-Enhancing-Phishing-Attack-Detection-Name-Zouahi-Talhi/ec04a56b93b4668cfeffec6c45a0e9dfabc32e47) | OCR + homograph — pairs with Tier 2 |

### 3.6 XAI Foundations & Attribution-Regularized Training

| Paper | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- |
| LIME | KDD 2016 | [arXiv:1602.04938](https://arxiv.org/abs/1602.04938) | Reference token-level explainer |
| SHAP | NeurIPS 2017 | [arXiv:1705.07874](https://arxiv.org/abs/1705.07874) | Additive attribution cross-check for the drift detector |
| **Integrated Gradients** | ICML 2017 | [arXiv:1703.01365](https://arxiv.org/abs/1703.01365) | Core attribution engine; Sensitivity axiom ⇒ drift is a meaningful signal |
| SmoothGrad | 2017 | [arXiv:1706.03825](https://arxiv.org/abs/1706.03825) | Noise-averaged IG to stabilize drift statistics |
| Attention is not Explanation | NAACL 2019 | [arXiv:1902.10186](https://arxiv.org/abs/1902.10186) | Adversarial attention distributions = the stuffing phenomenon; don't trust attention maps |
| Attention is not not Explanation | EMNLP 2019 | [arXiv:1908.04626](https://arxiv.org/abs/1908.04626) | Protocol for testing attention as secondary evidence |
| Wachter et al. counterfactuals | Harvard JOLT 2018 | [arXiv:1711.00399](https://arxiv.org/abs/1711.00399) | Minimal-edit counterfactual objective (FR-5) |
| CEM (Pertinent Negatives) | NeurIPS 2018 | [arXiv:1802.07623](https://arxiv.org/abs/1802.07623) | Frames stuffing as a pertinent-negative artifact |
| MiCE | Findings ACL 2021 | [arXiv:2012.13985](https://arxiv.org/abs/2012.13985) | NLP-native counterfactual generator |
| Polyjuice | ACL 2021 | [arXiv:2101.00288](https://arxiv.org/abs/2101.00288) | Controlled counterfactuals for explanation + contrast-set training |
| **RRR (Right for the Right Reasons)** | IJCAI 2017 | [arXiv:1703.03717](https://arxiv.org/abs/1703.03717) | **Direct template for ARXAI-403** |
| **CDEP** | ICML 2020 | [arXiv:1909.13584](https://arxiv.org/abs/1909.13584) | Explanation-penalty training pillar |
| REGEX | 2023 | [arXiv:2312.17591](https://arxiv.org/abs/2312.17591) | Closest published AT+explanation-regularization combo for text |
| Anchors | AAAI 2018 | [PDF](https://homes.cs.washington.edu/~marcotcr/aaai18.pdf) | If-then alert format for analyst UI |
| Counterfactually-Augmented Data | ICLR 2020 | [arXiv:1909.12434](https://arxiv.org/abs/1909.12434) | Data-side complement to RRR/CDEP |

### 3.7 Attacks on Explainers & Explanation Faithfulness

| Paper | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- |
| **Fooling LIME and SHAP** | AIES 2020 | [arXiv:1911.02508](https://arxiv.org/abs/1911.02508) | Canonical threat model for the drift detector |
| Explanations can be Manipulated and Geometry is to Blame | NeurIPS 2019 | [arXiv:1906.07983](https://arxiv.org/abs/1906.07983) | Attacks IG itself → use on-manifold constraints + SmoothGrad averaging |
| Interpretation of Neural Networks is Fragile | AAAI 2019 | [arXiv:1710.10547](https://arxiv.org/abs/1710.10547) | Saliency-attack baseline for drift statistics |
| TEF (Fooling Explanations in Text Classifiers) | ICLR 2022 | [arXiv:2206.03178](https://arxiv.org/abs/2206.03178) | **Text-native explanation attack — benchmark adversary for the drift detector** |
| ADV² (Interpretable DL under Fire) | USENIX Security 2020 | [arXiv:1812.00891](https://arxiv.org/abs/1812.00891) | Joint (prediction, explanation) attack formalization + defense ideas |
| Demetrio et al., IG explanations of malware | ITASEC 2019 | [arXiv:1901.03583](https://arxiv.org/abs/1901.03583) | **Closest XAI precedent: IG exposing padding exploitation** |
| Saqib et al., XAI for malware survey | ACM Computing Surveys 2024 | [DOI](https://doi.org/10.1145/3677374) | Explainability↔attack-surface tension |
| Kuppa & Le-Khac, Black-box XAI attacks in cybersecurity | IJCNN 2020 | [DOI](https://doi.org/10.1109/IJCNN48605.2020.9206780) | Robustness of 6 explainers under attack |
| ERASER benchmark | ACL 2020 | [arXiv:1911.03429](https://arxiv.org/abs/1911.03429) | Comprehensiveness/sufficiency metrics for attribution quality |
| Atanasova et al., Diagnostic study of explainability | EMNLP 2020 | [arXiv:2009.13295](https://arxiv.org/abs/2009.13295) | Multi-metric faithfulness panel (no single method dominates) |
| Sanity Checks for Saliency Maps | NeurIPS 2018 | [arXiv:1810.03292](https://arxiv.org/abs/1810.03292) | Model-randomization QA gate for the IG pipeline |
| ML-LOO | AAAI 2020 | [arXiv:1906.03499](https://arxiv.org/abs/1906.03499) | **Attribution-anomaly ⇒ adversarial-example detection** |
| Jha et al., Attribution-driven causal detection | 2019 | [arXiv:1903.05821](https://arxiv.org/abs/1903.05821) | Benign vs adversarial inputs have different attribution distributions — statistical core of the drift detector |

### 3.8 LLM-Era Attack Surface (Prompt Injection & Context Dilution)

| Paper | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- |
| Your Mailbox Is Mine (ESPI attacks on LLM email agents) | NDSS 2027 / arXiv 2025 | [arXiv:2507.02699](https://arxiv.org/abs/2507.02699) | 73.5% attack success vs LLM email agents → keep the hot path LLM-free |
| Weaponizing LLMs to bypass email security | Immersive Labs 2024 | [link](https://www.immersivelabs.com/resources/c7-blog/weaponizing-llms-bypassing-email-security-products-via-indirect-prompt-injection) | In-the-wild attacks on AI scanners |
| In-the-wild prompt-injection payloads in phishing campaigns | Sublime Security 2025 | [link](https://sublime.security/blog/adversarial-prompt-injection-payload-for-evading-ai-based-detection-embedded-in-phishing-campaign) | The adversary already targets the detector |
| Attention Is All You Need to Defend (indirect prompt injection) | NDSS 2026 | [PDF](https://www.ndss-symposium.org/wp-content/uploads/2026-f394-paper.pdf) | Attention-based injection flags if an LLM layer is added |
| Lost in the Middle | TACL 2023 | [arXiv:2307.03172](https://arxiv.org/abs/2307.03172) | Positional attention dilution — motivates truncation/chunking policy for long emails |
| Jailbreaking in the Haystack | 2025 | [arXiv:2511.04707](https://arxiv.org/abs/2511.04707) | Benign-padding-as-attack-vector in long contexts |
| Mitigating Many-Shot Jailbreaking | 2025 | [arXiv:2504.09604](https://arxiv.org/abs/2504.09604) | Context-stuffing countermeasures |

### 3.9 Uncertainty, Conformal Prediction, Abstention & OOD

| Paper | Venue/Year | Link | Relevance |
| :--- | :--- | :--- | :--- |
| MC Dropout | ICML 2016 | [arXiv:1506.02142](https://arxiv.org/abs/1506.02142) | Zero-architecture uncertainty for borderline triage |
| Deep Ensembles | NeurIPS 2017 | [arXiv:1612.01474](https://arxiv.org/abs/1612.01474) | Ensemble disagreement = evasion alarm |
| Can You Trust Your Model's Uncertainty? (Ovadia) | NeurIPS 2019 | [arXiv:1906.02530](https://arxiv.org/abs/1906.02530) | Ensembles stay calibrated under shift; single-model calibration collapses |
| Label Smoothing | NeurIPS 2019 | [arXiv:1906.02629](https://arxiv.org/abs/1906.02629) | Trade-off vs OOD detection — measure interactions |
| CP for NLP survey | TACL 2024 | [arXiv:2405.01976](https://arxiv.org/abs/2405.01976) | Implementation manual for conformal phish/ham sets |
| Pitfalls of CP under Adversarial Attacks | ICML 2024 | [arXiv:2405.08886](https://arxiv.org/abs/2405.08886) | **CP is uninformative unless the model is adversarially trained — PGD-AT is the enabling prerequisite** |
| Domain-Shift-Aware CP for LLMs | ICML 2026 | [arXiv:2510.05566](https://arxiv.org/abs/2510.05566) | Recalibration under non-exchangeable attack waves |
| ConformalGuard (action gating) | COLM 2026 | [arXiv:2610.14365](https://arxiv.org/abs/2610.14365) (+[code](https://github.com/bishnubista/conformalguard-colm-2026)) | Production pattern for FP-controlled gating |
| Selective QA under Domain Shift | ACL 2020 | [arXiv:2006.09462](https://arxiv.org/abs/2006.09462) | Route-to-analyst rule design |
| Art of Abstention | ACL 2021 | [PDF](https://aclanthology.org/2021.acl-long.84.pdf) | Abstention-aware training objective |
| Selective-prediction eval pitfalls | NeurIPS 2024 | [PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/047c84ec50bd8ea29349b996fc64af4b-Paper-Conference.pdf) | Correct risk-coverage reporting protocol |
| OOD detection in NLP survey | TMLR 2023 | [arXiv:2305.03236](https://arxiv.org/abs/2305.03236) | Menu of OOD scores (MSP, energy, distance) |
| Text classification under class-distribution shift survey | EACL 2026 | [arXiv:2502.12965](https://arxiv.org/abs/2502.12965) | Temporal drift evaluation protocol |

### 3.10 Efficient Inference & Deployment

| Paper/Resource | Venue/Year | Link | Key Numbers |
| :--- | :--- | :--- | :--- |
| DistilBERT | 2019 | [arXiv:1910.01108](https://arxiv.org/abs/1910.01108) | 40% smaller, **60% faster**, ~97% quality |
| DeBERTaV3 | ICLR 2023 | [arXiv:2111.09543](https://arxiv.org/abs/2111.09543) | **XSmall (22M params) outperforms RoBERTa-base** |
| FastFormers | SustaiNLP @ EMNLP 2020 | [arXiv:2010.13382](https://arxiv.org/abs/2010.13382) | Distill+prune+INT8: **9.8×–233.9× CPU speedup** |
| Transformer quantization challenges | 2021 | [arXiv:2109.12948](https://arxiv.org/abs/2109.12948) | Why INT8 shifts predictions (activation outliers) → audit need |
| ONNX Runtime quantization docs | official | [link](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html) | Toolchain |
| HF + ONNX Runtime INT8 blog | 2021 | [link](https://medium.com/microsoft/faster-and-smaller-quantized-nlp-with-hugging-face-and-onnx-runtime-ec5525473bb7) | Up to **6×** on VNNI x86 |
| ONNX vs PyTorch community benchmark | 2020 | [link](https://github.com/deepset-ai/haystack/issues/39) | Batch-1: 4.09× |
| Knowledge Distillation survey | IJCV 2021 | [arXiv:2006.05525](https://arxiv.org/abs/2006.05525) | Teacher→student design |
| Movement Pruning | NeurIPS 2020 | [arXiv:2005.07683](https://arxiv.org/abs/2005.07683) | 90%+ sparsity retained accuracy |
| Fast post-training pruning | NeurIPS 2022 | [PDF](https://proceedings.neurips.cc/paper_files/paper/2022/file/987bed997ab668f91c822a09bce3ea12-Paper-Conference.pdf) | **Structured** pruning is what reduces wall-clock latency |
| Impact of quantization on robustness | 2024 | [arXiv:2403.05365](https://arxiv.org/abs/2403.05365) | INT8 **+18.7% adversarial accuracy on average** — zero-cost baseline to beat |

### 3.11 Governance & Standards

| Standard | Link | Relevance |
| :--- | :--- | :--- |
| NIST AI RMF 1.0 (AI 100-1) + GenAI Profile (AI 600-1) | [PDF](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) / [Playbook](https://airc.nist.gov/airmf-resources/playbook/) | Map: IG + conformal → Measure; drift gates + human review → Manage; zero-egress → Govern |
| OWASP Top 10 for LLM Apps 2025 | [link](https://genai.owasp.org/llm-top-10/) | LLM01 Prompt Injection, LLM04 Poisoning map onto the threat model |
| OWASP ML Security Top 10 | [link](https://owasp.org/www-project-machine-learning-security-top-10/) / [mltop10.info](https://mltop10.info/) | ML01 Input Manipulation = classifier evasion; ML09 Output Integrity covers explanations |
| MITRE ATLAS | [atlas.mitre.org](https://atlas.mitre.org/) / [data](https://github.com/mitre-atlas/atlas-data) | AML.T0015 Evade Model; AML.T0043 Craft Adversarial Data; mitigations **AML.M0003 Model Hardening**, **AML.M0006 Ensembles**, **AML.M0015 Adversarial Input Detection**; case studies **AML.CS0008 ProofPoint Evasion (Proof Pudding)**, AML.CS0032 phishing-detector evasion |
| EU AI Act Articles 13/14/15 | [Art.13](https://artificialintelligenceact.eu/article/13/) / [Art.14](https://artificialintelligenceact.eu/article/14/) / [Art.15](https://artificialintelligenceact.eu/article/15/) | IG attributions + conformal sets satisfy Art.13 interpretability; abstention-to-human flow operationalizes Art.14; Art.15 requires robustness against manipulation |
| CheckList behavioral testing | ACL 2020 | [arXiv:2005.04118](https://arxiv.org/abs/2005.04118) | INV tests = phishing-ness-preserving paraphrase checks |
| AdvGLUE | NeurIPS 2021 D&B | [arXiv:2111.02840](https://arxiv.org/abs/2111.02840) | ~90% of raw adversarial examples are semantically invalid — **manually validate generated adversarial phish** before claiming robustness |
| RobustBench | NeurIPS 2021 | [arXiv:2010.09670](https://arxiv.org/abs/2010.09670) | Images only — **no RobustBench for text exists**; PhishGuard's eval suite partially fills this gap for the phishing domain |
| TextAttack / OpenAttack | ACL 2020 / ACL-IJCNLP 2021 | [arXiv:2005.05909](https://arxiv.org/abs/2005.05909) / [arXiv:2009.09191](https://arxiv.org/abs/2009.09191) | Attack harnesses (ARXAI-202) |
| Defender benchmark | EMNLP 2021 | [arXiv:2108.12777](https://arxiv.org/abs/2108.12777) | Apples-to-apples defense comparison design |
| Bad Characters | IEEE S&P 2022 | [arXiv:2106.09898](https://arxiv.org/abs/2106.09898) | 1–3 injections break NLP systems → Tier 1 mandate |
| Attacking Neural Text Detectors | 2020 | [arXiv:2002.11768](https://arxiv.org/abs/2002.11768) | Homoglyph collapse 97.44%→0.26% recall |
| SilverSpeak | COLING 2025 WS | [arXiv:2406.11239](https://arxiv.org/abs/2406.11239) | Homoglyph MCC 0.64→−0.01 across 7 detectors |
| DeBERTa-ConPara | AACL-IJCNLP 2026 | [arXiv:2610.00883](https://arxiv.org/abs/2610.00883) | **Normalize at inference, not in training data** (11%→97% detection) |
| Huq & Pervin text attack survey | 2020 | [arXiv:2005.14108](https://arxiv.org/abs/2005.14108) | Background taxonomy |
| Zhang et al. LLM robustness survey | 2025 | [arXiv:2506.11111](https://arxiv.org/abs/2506.11111) | Post-2023 framing + maintained paper list |

---

## 4. Dataset Catalog

### 4.1 Recommended Core Training Stack (for ARXAI-101's 25k+ target)

| Slot | Primary | Backup/Extra |
| :--- | :--- | :--- |
| Phishing (email) | Nazario (annual mboxes, updated through 2026) + Nigerian Fraud/419 | MeAJOR Corpus (135,894 merged, feature-engineered) |
| Phishing (URL) | PhishTank (live feed) + OpenPhish community feed | PhreshPhish test benchmarks, StealthPhisher (336k URLs) |
| Legitimate (email) | Enron (CMU full corpus or Enron-Spam ham split) | TREC-07 ham (25,220), CEAS-08 ham |
| Hard negatives / FP testing | SpamAssassin "hard_ham" subset | TREC-05/06 ham |
| Adversarial eval | IWSPA-2023 Adversarial Synthetic set + TextAttack-generated | SpearMail (14,672 LLM spear-phish) |
| Quarantine-style imbalance eval | IWSPA-AP 2018 (1:9 phish:legit) | PhreshPhish base-rate benchmarks (5e-4…5e-2) |

### 4.2 Classic Email Corpora

| Dataset | Size | Access/Format | URL |
| :--- | :--- | :--- | :--- |
| Nazario Phishing Corpus | ~2.5k–11.5k phish; annual mboxes 2015–2025 (updated Feb 2026) | mbox, CC-BY-4.0 | [monkey.org/~jose/phishing](https://monkey.org/~jose/phishing/) |
| Enron (CMU full) | 517,401 messages | raw email | [cs.cmu.edu/~enron](https://www.cs.cmu.edu/~enron/) |
| Enron-Spam (Metsis et al., CEAS 2006) | 33,716 (17,171 spam / 16,545 ham) | txt/CSV | [GitHub bundle](https://github.com/MWiechmann/enron_spam_data) |
| SpamAssassin Public Corpus | 6,047 (~31% spam; includes hard_ham) | raw email | [Apache](https://spamassassin.apache.org/old/publiccorpus/readme.html) |
| TREC 2005/2006/2007 | 92,189 / 37,822 / 75,419 | raw email | [NIST](https://trec.nist.gov/data/spam.html) / [TREC-07 mirror](https://www.kaggle.com/datasets/bayes2003/emails-for-spam-or-ham-classification-trec-2007) |
| CEAS 2008 | 75,419 (50,199 spam / 25,220 ham) | raw email (original site dead — use mirrors) | [Kaggle bundle](https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset) |
| Nigerian Fraud / CLAIR Fraud Email | ~3,975 phish | text | Distributed in Kaggle/figshare bundles below |
| Ling-Spam | 2,893 (481 spam) | txt | [AUEB](http://www.aueb.gr/users/ion/data/lingspam_public.tar.gz) |
| CSDMC2010 SPAM | 4,327 labeled | .eml | [GitHub mirror](https://github.com/zrz1996/Spam-Email-Classifier-DataSet) |
| IWSPA-AP 2018 | 8,000 (deliberate 1:9 imbalance) | txt | [Task page](https://dasavisha.github.io/IWSPA-sharedtask) |

### 4.3 Threat Feeds / URL Sources

| Feed | Size | Access | URL |
| :--- | :--- | :--- | :--- |
| PhishTank | 1M+ historical; continuous verified feed | Free + API key | [phishtank.com](https://phishtank.com/) |
| OpenPhish | ~5,947 new phish URLs/day | Free community feed | [openphish.com](https://www.openphish.com/) |
| URLhaus (abuse.ch) | 100k+ malware URLs | Free with auth key | [urlhaus.abuse.ch](https://urlhaus.abuse.ch/) |
| Google Safe Browsing | Full lists via API | Non-commercial only | [developers.google.com/safe-browsing](https://developers.google.com/safe-browsing) |

### 4.4 Hugging Face / Kaggle Bundles (verified live)

| Dataset | Size | License | URL |
| :--- | :--- | :--- | :--- |
| ealvaradob/phishing-dataset | ~18k emails + 80k URLs + SMS | Apache-2.0 | [HF](https://huggingface.co/datasets/ealvaradob/phishing-dataset) |
| zefang-liu/phishing-email-dataset | 18,650 (60.7% legit) | LGPL-3.0 | [HF](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset) |
| cybersectony/PhishingEmailDetectionv2.0 | 200,000 (22,644 emails + 177,356 URLs, 4 classes) | unstated | [HF](https://huggingface.co/datasets/cybersectony/PhishingEmailDetectionv2.0) |
| mstfknn/phishing-domain-list-2m-plus | ~2.3M phish + ~2.3M clean domains | MIT | [HF](https://huggingface.co/datasets/mstfknn/phishing-domain-list-2m-plus) |
| DushyantNagal/StealthPhisher | 336,749 URLs (recent, PhishTank-sourced) | Apache-2.0 (gated) | [HF](https://huggingface.co/datasets/DushyantNagal/StealthPhisher_Phishing_Attack_Dataset) |
| pirocheto/phishing-url | 11,430 URLs, 87 features | CC-BY-4.0 | [HF](https://huggingface.co/datasets/pirocheto/phishing-url) |
| Kaggle: naserabdullahalam/phishing-email-dataset | ~82,500 (6 merged sources) | LGPL-3.0 | [Kaggle](https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset) |
| Kaggle: PhiUSIIL Phishing URL | 235,795 URLs, 54+ features | open | [Kaggle](https://www.kaggle.com/datasets/kaggleprollc/phishing-url-websites-dataset-phiusiil) (also UCI id 967) |
| Kaggle: kuladeep19 2026 synthetic | 10,000 LLM-generated | open | [Kaggle](https://www.kaggle.com/datasets/kuladeep19/phishing-and-legitimate-emails-dataset) — eval-only |

### 4.5 Fresh 2024–2026 Corpora & Adversarial Eval Sets

| Dataset | Size | URL | Use |
| :--- | :--- | :--- | :--- |
| **PhreshPhish** | Train 498,255 + Test 168,060; 975 base-rate benchmark sets; v1.0.1 (Feb 2026) +200k fresh samples | [HF](https://huggingface.co/datasets/phreshphish/phreshphish) / [paper](https://arxiv.org/abs/2507.10854) | Best current large-scale benchmark; fixes leakage & base rates |
| **SpearMail** (PiMRef) | 14,672 LLM-generated spear-phish targeting 681 real profiles | [arXiv:2507.15393](https://arxiv.org/abs/2507.15393) / [GitHub](https://github.com/code-philia/PhishEmail) | LLM-generated spear-phish eval |
| **GuardPhish** | 70,015 phishing prompts (web/email/SMS/voice) | [arXiv:2604.17313](https://arxiv.org/abs/2604.17313) | Multi-vector + generative-abuse eval |
| **MeAJOR Corpus** | 135,894 labeled emails, 26 feature columns | [arXiv:2507.17978](https://arxiv.org/abs/2507.17978) | Ready-to-use merged training set |
| 11 Curated Phishing Datasets (Champa et al.) | 11 CSVs + TF-IDF versions, stable DOI | [figshare](https://figshare.com/articles/dataset/Phishing_Email_11_Curated_Datasets/24952503) | Direct-download bundle |
| Every Character Counts corpus | 227,973 emails | [GitHub](https://github.com/chipermaria/every-character-counts) | Char-level robustness training |
| Phishing Pot (rf-peixoto) | ongoing honeypot .eml | [GitHub](https://github.com/rf-peixoto/phishing_pot) | Fresh real phish |
| IWSPA-2023 Adversarial Synthetic | attack variants (4 families) | [GitHub](https://github.com/ReDASers/IWSPA-2023-Adversarial-Synthetic-Dataset) | Adversarial eval |
| Quishing dataset | phish + benign QR images | [GitHub](https://github.com/fouadtrad/Detecting-Quishing-Attacks-with-Machine-Learning-Techniques-Through-QR-Code-Analysis) | Tier 2 QR module |
| UCI Phishing Websites | 11,055 × 30 features | [UCI](https://archive.ics.uci.edu/ml/datasets/phishing+websites) | Feature-based baseline |
| Twente Phishing Validation Emails | 2,000 (real + generated) | [Zenodo 13474745](https://zenodo.org/records/13474745) | Held-out validation |
| Zenodo obfuscated spam (LeetSpeak) | CSDMC2010 variants | [Zenodo 6373653](https://zenodo.org/records/6373653) | Obfuscation robustness |

### 4.6 Debunked / Unverifiable — Do Not Cite

- **"TrustAIRLab phishing email dataset"** — the TrustAIRLab HF org hosts 11 datasets, **none phishing** (jailbreak prompts, hate benchmarks).
- **DeOldSalamence/phishing-email** — deleted/privatized; author has zero public datasets.
- **MarioBarbeque/Phishing-Email-Detection** — does not exist.
- **SpamSpy, e0xphish, dphi phishing, PhishingCatchers (as a corpus)** — not found anywhere.
- **"Truong phishing email datasets"** — closest verified match is **CSDMC2010**.
- **cybersectony v1** — superseded; only v2.0 is live.

### 4.7 Dataset Pitfalls (Protocol Requirements)

1. **Cross-corpus contamination (critical).** Popular merged bundles *contain* Nazario/Nigerian/TREC/CEAS/Enron. Decontaminate by body/URL hash before any cross-dataset eval; never train on a merged bundle and evaluate on its sources separately.
2. **Temporal drift.** PhishTank URLs die within days; measured accuracy decay over years (Sci. Reports 2023, [s41598-023-37552-9](https://www.nature.com/articles/s41598-023-37552-9)). Use chronological splits (Nazario annual mboxes; PhreshPhish temporal benchmarks).
3. **Unrealistic base rates.** Real inboxes are ≥10:1 ham:phish; most bundles are balanced. Evaluate at 10⁻³–10⁻² base rates and report FPR@low-FPR (URLTran protocol).
4. **Spam ≠ phishing.** TREC/SpamAssassin/CEAS/Ling are *spam* corpora; using them as phishing positives inflates scores via easy lexical cues. Keep labels distinct (MeAJOR does).
5. **Aged benign data.** Enron (2001) and SpamAssassin (2002–2006) ham ≠ modern mail (domain-shift failure: 67% accuracy in SemanticPhishNet). Mix in fresh ham.
6. **Label noise.** Nazario is a hand-classified honeypot (author warns of errors); PhishTank "verified" is crowd-voted.
7. **LLM-generated contamination.** Keep synthetic sets (kuladeep19, GuardPhish, SpearMail) **out of training** if claiming real-world robustness; they are ideal for the eval arm.
8. **Licensing.** Nazario CC-BY-4.0 (attribute); SpamAssassin forbids live-system use; Safe Browsing non-commercial; Cyber Cop LGPL-3.0; Enron privacy caveats.

---

## 5. Gap Analysis: What Can Be Improved / Added

Each gap is grounded in the literature above and mapped to a concrete new ticket in `5_FEATURE_TICKET_LIST.md` Phase 6.

| # | Gap / Improvement | Rationale (Literature) | New Ticket |
| :- | :--- | :--- | :--- |
| G-1 | **Scope the robustness KPIs** and report per-attack-type robust accuracy + a scoped threat model (attack family, budget, similarity floor) | Best published defenses reach 75–79% certified/robust accuracy; unscoped ≥90% reads as overclaiming (§2.3) | Doc-only (PRD v1.1) |
| G-2 | **Explanation-stability metrics**: report an Explainability Stability Index + ERASER comprehensiveness/sufficiency for the IG engine | Prediction robustness ≠ explanation stability [Rajhans & Khawarey 2026]; TEF attacks text explainers [Ivankay 2022]; ERASER metrics [DeYoung 2020] | ARXAI-601 |
| G-3 | **Conformal abstention gate**: split-conformal prediction set on the classification head; route ambiguous/attacked emails to human analysts; calibrate **on the adversarially-trained model** (CP is uninformative otherwise) | [Liu et al. ICML 2024]; domain-shift recalibration [Lin et al. 2026]; action gating [ConformalGuard 2026] | ARXAI-602 |
| G-4 | **Ensemble drift alarm**: 3–5 cheaply diversified members (seeds/architectures/FP32+INT8); alarm on disagreement or entropy spikes; explicitly the MITRE ATLAS mitigation AML.M0006 | [Lakshminarayanan 2017]; ensembles stay calibrated under shift [Ovadia 2019] | ARXAI-603 |
| G-5 | **Attribution-manipulation tripwire**: adversarially test the drift detector itself against TEF-style explanation attacks; add SmoothGrad-style noise-averaged IG | [Ivankay 2022]; [Dombrowski 2019]; [Mia & Pritom 2025] | ARXAI-604 |
| G-6 | **Distilled 6-layer student + INT8 + quantization-drift audit**: distill DeBERTa/RoBERTa teacher → DistilBERT-class student; compare FP32 vs INT8 predictions **and IG attributions** on a held-out adversarial set before release | [Sanh 2019] 60% faster; [FastFormers] 10×+; quantization shifts behavior [Bondarenko 2021]; INT8 is also a robustness baseline [+18.7%, Neshaei 2024] | ARXAI-605 |
| G-7 | **Temporal-drift evaluation protocol**: chronological train ≤T → test T+k windows; report accuracy, conformal coverage, abstention rate, ensemble agreement vs time; include LLM-rephrased variants as a generator-shift axis | Attack waves are datable [Hao IMC 2025]; class-shift survey [Costache 2026]; small fresh-generator samples restore performance [Frontiers 2026] → few-shot re-adaptation loop, not full retraining | ARXAI-606 |
| G-8 | **LLM-generated phishing eval arm**: benchmark against SpearMail / LLM-Nazario / GuardPhish; add an LLM-rephrasing attack generator to the harness | LLM phish matches human-expert click rates [Heiding 2024]; all detector classes drop on rephrased phish [Afane 2024] | ARXAI-607 |
| G-9 | **Certified-robustness report (lite)**: randomized-smoothing certificates (RanMASK-style) on a verdict subset as an auditable artifact for NIST AI RMF Measure and EU AI Act Art. 15 | [Jia 2019]; [RanMASK]; certificates complement empirical PGD-AT | ARXAI-608 |
| G-10 | **Prompt-injection hardening & no-LLM hot path**: formally document that the decision path is LLM-free; sanitize/detect injection payloads before any LLM-assisted explanation layer; add ESPI-style tests to the red-team suite | 73.5% ESPI success vs LLM email agents [arXiv:2507.02699]; in-the-wild payloads [Immersive Labs, Sublime] | ARXAI-609 |
| G-11 | **Hybrid invariant features** (URL structure, header RFC violations, entity-relation signals) fused with the transformer head | Engineered invariants survived good-word padding where DistilBERT collapsed [PhishSigma++ 2026] | ARXAI-610 |
| G-12 | **Data-pipeline hardening**: decontamination hashing, chronological splits, base-rate-weighted evaluation, spam≠phish label discipline (§4.7) | §4.7 pitfalls 1–4 | ARXAI-101 (update acceptance criteria) |

---

## 6. Proposed Phase 6 Tickets (Summary)

Added to `5_FEATURE_TICKET_LIST.md` as **Phase 6: Research-Driven Enhancements (Stretch Goals)**:

- `ARXAI-601` Explanation-Stability Benchmark (ESI + ERASER metrics) — P1
- `ARXAI-602` Conformal Abstention & Human-Routing Gate — P1
- `ARXAI-603` Ensemble Drift Alarm (diversified members + disagreement monitoring) — P1
- `ARXAI-604` Attribution-Manipulation Tripwire (TEF-style red-team of the drift detector) — P2
- `ARXAI-605` Distilled Student + INT8 + Quantization-Drift Audit — P1
- `ARXAI-606` Temporal-Drift Evaluation Protocol — P2
- `ARXAI-607` LLM-Generated Phishing Evaluation Arm — P2
- `ARXAI-608` Certified-Robustness Lite Report (randomized smoothing) — P2
- `ARXAI-609` Prompt-Injection Hardening & No-LLM Hot Path Verification — P1
- `ARXAI-610` Hybrid Invariant Feature Fusion — P2

---

## 7. Evaluation Protocol Recommendations

1. **Attack suite (ARXAI-202 expansion):** TextFooler, BAE, BERT-Attack, PWWS, DeepWordBug, ANTHRO samples, homoglyph/zero-width injection, good-word stuffing (ARXAI-203 generator), LLM rephrasing. Report **per-attack** robust accuracy — never a single aggregate.
2. **Explanation quality:** ERASER comprehensiveness + sufficiency, AOPC deletion/insertion curves, Sanity Checks model-randomization gate, ESI under attack.
3. **Uncertainty:** risk-coverage curves with the corrected NeurIPS-2024 protocol; conformal coverage conditional on attack presence.
4. **Deployment:** FP32-vs-INT8 prediction + attribution divergence; p50/p95 latency on reference CPU; batch-1 throughput.
5. **Validation hygiene:** manually validate a sample of generated adversarial phish (AdvGLUE found ~90% of raw adversarial examples semantically invalid); decontamination hashes; chronological splits; base-rate-weighted metrics.

---

## 8. Document Updates Applied (Traceability)

| Document | Change |
| :--- | :--- |
| `1_PRD.md` | §7 KPI table annotated with scoped, literature-defensible targets (v1.1 note); v1.2 adds per-attack robust accuracy KPIs, FreeLB config, Track-B, XGBoost stacker, Scam Expert calibration, BGE recalibration, Transformer IG, unified /v1/explain |
| `2_TECHNICAL_ARCHITECTURE.md` | §6 updated to v1.2: FreeLB training config, XGBoost stacker + temperature scaling, Track-B URL integration, Scam Expert calibration head, BGE recalibration, unified /v1/explain API, Transformer IG in /v1/scan, FreeLB training config (batch_size=8, distilbert) |
| `5_FEATURE_TICKET_LIST.md` | Phase 6 tickets ARXAI-601–610; ARXAI-101 acceptance criteria updated |
| `README.md` | Document index extended with this research hub |
| `8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md` | §6.11 adds Track-B URL integration; §6.10 Scam Expert calibration; §6.11 BGE recalibration; §6.12 /v1/explain API; §6.12 Transformer IG |

---

## 9. Implementation Updates — December 2026 (v1.2)

### 9.1 FreeLB Adversarial Training (ARXAI-301)
- **Algorithm:** FreeLB (Free Large-Batch) — accumulates gradients over K=3 steps on same perturbed embedding
- **Speedup:** 2-3× faster than standard PGD with superior robust accuracy
- **Config:** batch_size=8, max_length=256, epochs=4, lr=2e-5, freelb_eps=0.03, freelb_steps=3
- **Model:** distilbert-base-uncased (6-layer, 60% faster at ~97% quality)
- **Memory:** batch_size=8 fits T4 16GB; 4GB GPUs: batch_size=2 + grad_accum=4

### 9.2 XGBoost Meta-Learner Stacker with Temperature Scaling
- Replaces convex fusion with trained XGBoost meta-learner
- **Meta-features:** branch probabilities (6), max_prob, disagreement (std), entropy, vote_count
- **Stacker:** XGBoost (n_estimators=150, max_depth=4, lr=0.05, subsample=0.85, colsample=0.85)
- **Temperature Scaling:** Per-branch post-hoc calibration (GPU) for all 6 branches
- **Branches:** text, structure, transformer, semantic_bge, scam_expert, track_b_url

### 9.3 Track-B URL Classifier Integration
- Track-B (LightGBM + URLBERT) fused as 6th branch in fusion stack
- Hostname n-grams + URLBERT (DistilBERT fine-tuned)
- API: `/v1/inspect/url`, `/v1/inspect/qr`, `/v1/inspect/page`

### 9.3 Scam Expert Calibration Head (ARXAI-703)
- ONNX INT8 DeBERTa 3-class (legitimate/spam/fraud) + LogisticRegression calibration head
- **Recall improvement:** 27% → **30.4%** at 1% FPR (FPR=0.33%)
- Trained on AR-XAI S2 splits

### 9.4 BGE Semantic Threshold Recalibration (ARXAI-704)
- τ@1%FPR=0.846 (unchanged), τ@0.1%FPR=**0.981** (was 0.982)
- Test recall at 1% FPR: 88.0% (maintained)

### 9.5 Unified Explainability API: `/v1/explain`
- On-demand cross-branch attribution with branch selection
- Transformer IG (20-step Gauss-Legendre) when PyTorch available
- Returns per-branch attributions (token/feature/embedding level)

### 9.6 Transformer Integrated Gradients in `/v1/scan`
- IG (20-step Gauss-Legendre) when PyTorch transformer available
- Returns `transformer_attributions` (token, start, end, ig_score)
- Graceful fallback for ONNX-only deployments
