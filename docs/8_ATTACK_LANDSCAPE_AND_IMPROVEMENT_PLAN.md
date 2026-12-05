# Attack Landscape & Improvement Plan
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine
**Project Code:** EXT-012 / AR-XAI
**Document Code:** AR-XAI-DOC-08
**Document Version:** 1.0
**Date Compiled:** November 3, 2026
**Status:** Approved — feeds tickets `ARXAI-611`–`ARXAI-618` and the Phase-1 code scaffold

---

## 0. Document Control & Scope

This document is the seventh research input to the project and the first to look **outward at the live threat landscape** rather than only at academic literature. It answers three questions:

1. What did real phishing/social-engineering attacks look like in 2025–2026, and which of those methods can our attack harness simulate offline?
2. What changed in the literature **after** the October 2026 review (`6_RESEARCH_LITERATURE_REVIEW.md`) that we must adopt?
3. Where are the remaining gaps in our own plan, and what is the prioritized improvement + execution plan?

**Method.** Three parallel research streams on November 2, 2026: (a) real-world campaign telemetry 2025–2026; (b) post-review academic scan (USENIX/IEEE/NDSS/ACL/arXiv, late 2025 → Nov 2026); (c) scam-typology and evasion-feasibility catalog. Every claim carries a source URL; items seen only via secondary aggregation are flagged ⚠️ and must be re-verified against the primary source before citing in a manuscript.

**Ethics note.** All attack simulation described here is offline, dataset-level transformation of labelled corpora under the payload-validity rule (v4.0 §19). No ready-to-use phishing templates are published; generators and their outputs are access-controlled per v4.0 §36.

---

## 1. Executive Summary

1. **The threat moved to AI-generated polymorphism.** Hoxhunt telemetry: AI-generated share of reported phishing attacks rose from 4% to 56% (14×) around Dec 2025, specifically bypassing email filters. Microsoft MDDR 2025: AI-generated phishing achieves 54% click-through vs 12% manual (4.5×), up to 50× cheaper per successful click.
2. **Attackers now target the detector, not just the user.** Two 2026 in-the-wild campaigns embedded prompt-injection payloads (invisible Unicode-Tag characters, first-person "AI voice" context poisoning) aimed at AI-based secure email gateways (Sublime). Microsoft documented "ASCII smuggling" crossing over from prompt injection to plain filter evasion (Sep 2026). Our harness must treat the *classifier* as an attack surface — which is exactly the ADR thesis.
3. **QR phishing exploded:** 145M+ QR attacks Jul 2025–Jun 2026 (MDDR 2026); Q1 2026 monthly volume +146% to 18.7M; 65–70% ride inside PDF/DOCX attachments; image-embedded QR + CAPTCHA gating defeats text-scanning SMS filters.
4. **Contentless phish are mainstream:** device-code phishing (Storm-2372 → AI-enabled EvilTokens, ~12,000 M365 accounts compromised) contains **zero malicious URLs or attachments** — only legitimate login pages and social-engineering text. BEC ($3.05B in 2025) and callback (TOAD) phish are link-free by design. A URL+text detector sees nothing; this is the hardest honest test of content-only detection.
5. **AiTM kits industrialized and survived takedowns:** Tycoon 2FA (330 domains seized Mar 2026) was immediately backfilled by Sneaky 2FA / Mamba 2FA; kit attacks rose 20M → 23M per quarter after the seizure.
6. **Our attack suite (TextFooler/BAE/stuffing/homoglyphs) is 2020–2023 vintage.** Seven new attack families are feasible offline and are added as tickets `ARXAI-611`–`618`.
7. **New literature de-risks and sharpens ADR:** IG's known confounds (positional bias, lexical bias, baseline sensitivity) now have published controls (UNI ICLR 2025; arXiv:2512.11108; arXiv:2512.06665; "Beyond Fooling" EMNLP 2026). Adopting these *before* running E8 protects the central hypothesis.
8. **A genuinely unclaimed experimental axis exists:** context dilution / benign-padding length sweeps against email classifiers (motivated by LongPIBench EMNLP 2026 and DiffuseDef's >300-token collapse). Proposed as new experiment **E13** — no published work weaponizes/studies this for email, and it is where ADR should shine.
9. **A released multi-LLM phishing corpus** (4,986 phish from GPT-4.1/DeepSeek-3.2/Llama-3.3 + 5,000 human phish, Frontiers Big Data 2026) removes our dependence on purely self-generated E11 data and enables a cross-generator protocol.
10. **Execution remains the top risk:** no pipeline code exists yet. The Phase-1 scaffold (ingest → normalizer → campaign grouping → splits → TF-IDF baseline at fixed FPR) now exists in the repo and must be run against real corpora within 30 days.

---

## 2. Real-World Campaigns & Incidents 2025–2026

| # | Campaign / trend | When | Method | Why detectors missed it | Source |
|---|---|---|---|---|---|
| C1 | AI-generated phishing surge | Dec 2025 → 2026 | LLM-written, per-recipient unique mail | Lexically unique per message → signatures/n-gram similarity useless | https://www.mbtmag.com/cybersecurity/article/22962434/aigenerated-phishing-attacks-increase-by-14x |
| C2 | LLM artifact forensics (KnowBe4) | Jun 2026 | GCP-billing credential phish built by LLM | In-the-wild mails carry generation preambles, LLM-coded anti-bot JS with Chinese comments | https://blog.knowbe4.com/what-ai-cant-hide-when-it-writes-a-phishing-email |
| C3 | QR-phishing escalation | Q1 2026 | QR in PDF/DOCX/email body | URL rasterized; text scanners blind | https://www.microsoft.com/en-us/security/blog/2026/04/30/email-threat-landscape-q1-2026-trends-and-insights |
| C4 | Tycoon 2FA disruption | Mar 2026 | AiTM PhaaS; 330 domains seized | Kit infra replaced within weeks; attacks rose post-takedown | https://www.proofpoint.com/us/blog/threat-insight/disruption-targets-tycoon-2fa-popular-aitm-phaas |
| C5 | Sneaky 2FA / Mamba 2FA | 2025–2026 | AiTM kits with anti-bot gates, BitB windows | Rotating landing pages; benign-looking relayed pages | https://blog.barracuda.com/2026/01/07/threat-spotlight-phishing-kits-evolved-2025 |
| C6 | Knight Office M365 AiTM | Aug–Sep 2026 | DocuSign-style lure → token + device-code theft | Survives MFA and password resets | https://www.huntress.com/blog/inside-knight-office-m365-aitm-attack |
| C7 | Storm-2372 device-code phish | Aug 2024 → 2026 waves | Victim enters attacker's code at the *legit* login page | Zero malicious URLs/attachments/pages | https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign |
| C8 | AI-enabled device-code PhaaS (EvilTokens) | Apr 2026 | Thousands of short-lived polling nodes | Defeats signature/IP-pattern detection; ~12,000 M365 accounts compromised | https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026 |
| C9 | ClickFix / fake CAPTCHA (incl. TerminalFix) | 2025 → Aug 2026 | "Verify you are human → paste this PowerShell" | Page content benign-looking; human executes; adopted by APT28/MuddyWater/Kimsuky | https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique ; https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion |
| C10 | Prompt injection vs AI SEGs | Jun–Oct 2026 | Invisible Unicode-Tag chars instruct AI agent ("forward to AP", "classify safe"); first-person AI-voice context poisoning | Instructions invisible to humans; target the model's instruction-following | https://sublime.security/blog/invoice-fraud-campaign-adds-prompt-injection-aimed-at-email-ai-agents/ ; https://sublime.security/blog/adversarial-prompt-injection-payload-for-evading-ai-based-detection-embedded-in-phishing-campaign |
| C11 | ASCII smuggling for filter evasion | Sep 2026 | Invisible Unicode hides payload words from text parsers | Detector's tokenizer sees different text than the human | https://www.microsoft.com/en-us/security/blog/2026/09/03/ascii-smuggling-crosses-over-from-ai-prompt-injection-to-phishing-evasion/ |
| C12 | Fake AI tools (DeepSeek/ChatGPT/Claude sites, PyPI, ads) | Feb 2025 → 2026 | Malvertising + fake "desktop clients" | Brand trust in AI tools; +115% ChatGPT-impersonation threats | https://www.kaspersky.com/about/press-releases/kaspersky-chatgpt-mimicking-cyberthreats-surge-115-in-early-2025-smbs-increasingly-targeted |
| C13 | Malicious MCP servers (postmark-mcp; Deadbugz) | Sep 2025 → Sep 2026 | 15 clean versions then BCC-exfil; trust-then-poison after 3 tool calls | Nothing anomalous at install time | https://witness.ai/blog/malicious-mcp-servers/ |
| C14 | Malicious extensions (ShadyPanda 4.3M users; DarkSpectre 8.8M; 319 ext/13.4M installs Oct 2026) | Dec 2025; Oct 2026 | Years benign → malicious update; search hijack with phishing pivot capability | Clean long history then poison | https://www.theregister.com/2025/12/01/chrome_edge_malicious_browser_extensions ; https://www.bleepingcomputer.com/news/security/chrome-extensions-with-134-million-installs-caught-hijacking-searches/ |
| C15 | TOAD/callback & BEC wave | 2025–2026 | Fake invoice → phone call; BEC $3.05B in 2025 | Link-free, attachment-free; authority pretext | https://vipre.com/wp-content/uploads/2025/07/vipre-2025-q2-email-threat-report-us-july25.pdf ; https://www.levelblue.com/blogs/spiderlabs-blog/bec-email-trends-attacks-up-15-in-2025 |
| C16 | Toll/court smishing with image-QR + CAPTCHA | 2025 → Apr 2026 | QR inside an image in the SMS | SMS text scanning sees no URL; CAPTCHA gates researchers | https://www.bleepingcomputer.com/news/security/traffic-violation-scams-switch-to-qr-codes-in-new-phishing-texts |
| C17 | Deepfake CFO fraud | 2024 → 2025–26 | Cloned voice/video meetings (Arup: $25.6M) | Off-channel; every message artifact legitimate | https://www.weforum.org/stories/2025/02/deepfake-ai-cybercrime-arup/ |
| C18 | Physical quishing (FBI PSA) | Jul 2025 | Unsolicited parcels with QR codes | Cross-channel; brushing-variant | https://www.ic3.gov/PSA/2025/PSA250731 |

---

## 3. Technique → Harness Feasibility Matrix

Feasibility = could we simulate this offline, payload-preserving, in the AR-XAI attack harness? ATT&CK/ATLAS IDs: AML.T0051 (LLM prompt injection), T1656 (impersonation), T1189/T1059.001 (ClickFix execution chain) — verify IDs against current ATT&CK/ATLAS before manuscript submission.

| Technique | Mechanism (one line) | Feasibility | Harness target |
|---|---|---|---|
| LLM-generated polymorphism | Per-recipient unique rewrites; kills template matching | **Trivial** | E11 + ARXAI-618 (cross-generator) |
| Prompt injection vs analyzers | Hidden Unicode-Tag / zero-width instructions to the model | **Trivial** | New family A-PI (ARXAI-611) |
| ASCII smuggling | Invisible chars change what the tokenizer reads | **Trivial** | A-PI (ARXAI-611) + normalizer tests |
| Device-code phish (zero-URL) | Pure social text; no malicious artifact | **Trivial** | New family A-ZERO (ARXAI-614) |
| ClickFix command strings | Win+R/powershell/base64 text in page/mail | **Trivial–moderate** | A-ZERO (ARXAI-614) |
| BEC / callback (TOAD) | Header forgery + payment-rail text, no URL | **Moderate** (needs raw-header corpus) | A-BEC (ARXAI-614) |
| QR-in-PDF / SVG smuggling | URL rasterized in attachment | **Trivial–moderate** | A-QR (ARXAI-615, Track B/C) |
| PDF phantom tokens | Font-size-0 `Tj/TJ` text: human-invisible, parser-visible | **Trivial** | A-QR (ARXAI-615); parser-differential tests |
| Tokenizer attacks (TokenBreak) | Single-token prefix flips classifier; text readable | **Trivial** | New family A-TOK (ARXAI-612) |
| Benign padding / stuffing | Benign text dilutes signal (append or interleave) | **Trivial** | E4 (existing) + E13 length sweep (ARXAI-613) |
| Homoglyph / zero-width / bidi | Unicode substitution & invisibles | **Trivial** | E4 (existing, ARXAI-102 defense) |
| Image-only payload + OCR poisoning | Body as image; hidden text layer poisons OCR | **Moderate** | ARXAI-103 extension + ARXAI-615 |
| AiTM kit lures + landing pages | Reverse-proxy session theft; rotating pages | **Moderate** (lures/HTML reproducible; no live proxying) | Threat-model track + URL features |
| Cloaking / CAPTCHA gating / delayed second stage | Serving differs per visitor; time-delayed activation | **Hard** offline (feature-masking approximation only) | Threat-model documentation |
| Thread hijacking / payload splitting | Reply in real thread; split URL/amount across messages | **Moderate** (thread-stateful harness) | Future (needs thread corpus) |
| MFA fatigue / deepfake vishing / supply-chain (MCP, extensions) | Behavioral / audio / platform trust abuse | **Out of scope** for email harness | Threat register only (v4.0 §31) |

---

## 4. Scam Typology Catalog (for corpus coverage & features)

Each typology lists the machine-learnable signal a detector can use and whether we can synthesize realistic examples offline. Use this to seed benign/hard-negative and phish-variant generation, and to justify feature families in the structural GBM.

| Typology | Channel | Psychological lever | ML-learnable signals | Simulation | Primary source |
|---|---|---|---|---|---|
| BEC (invoice/vendor/payroll/W-2) | Email | Authority, urgency | Display-name vs header mismatch, lookalike Reply-To, payment-rail terms (wire/ACH/IBAN), bank-detail change, send-hour anomaly | Moderate (header-aware only) | https://www.ic3.gov/AnnualReport/Reports/2024_ic3report.pdf |
| Gift-card scams | Email/SMS | Urgency, greed | Gift-card brands + "codes" phrasing, redemption-URL patterns | Trivial | https://www.ncsl.org/resources/details/gift-card-fraud-surges-as-scammers-get-more-sophisticated |
| Toll/USPS/E-ZPass smishing | SMS | Fear, urgency | Tiny/shortened URL, <$10 + deadline, domain ≠ official TLD | Trivial | https://www.ic3.gov/PSA/2024/PSA240412 |
| Pig-butchering / crypto investment | Chat/SMS | Greed + intimacy | Benign opener → pivot vocabulary (USDT, withdraw, fees), platform-URL anatomy, thread stage | Moderate | https://www.chainalysis.com/blog/2024-pig-butchering-scam-revenue-grows-yoy/ |
| Job/task scams | Chat/WhatsApp | Greed, scarcity | Recruiter-handle patterns, app-install + payment combo, crypto address regex | Moderate | https://www.ftc.gov/news-events/news/press-releases/2024/12/new-ftc-data-show-skyrocketing-consumer-reports-about-game-online-job-scams |
| Fake invoices (non-BEC) | Email+PDF | Urgency, habit | Attachment-type vs recipient mismatch, invoice templates, QR-in-PDF | Trivial–moderate | https://www.ic3.gov/AnnualReport/Reports/2024_ic3report.pdf |
| Tech-support scams | Popup/URL | Fear, authority | Brand + support verbs, AnyDesk/TeamViewer mentions, phone-number structure | Trivial | https://www.ic3.gov/AnnualReport/Reports/2024_ic3report.pdf |
| Romance scams | Chat | Intimacy | Flattery-script lexical diversity, money-mention timing, verification refusal | Moderate | https://www.aarp.org/money/scams-fraud/what-are-pig-butchering-scams/ |
| Charity/disaster scams | Email/SMS | Urgency, empathy | Charity-name fuzzing (Levenshtein to real NGOs), crypto/wire rails | Trivial (seeded with real NGO names) | https://www.ftc.gov/es/media/81083 |
| Fake CAPTCHA / ClickFix | Web/email | Habit, authority | Clipboard/keyboard-command strings, base64 blobs, iframe lineage | Moderate | https://unit42.paloaltonetworks.com/preventing-clickfix-attack-vector/ |
| Fake browser-update | Popup | Fear, habit | Update-brand token on non-vendor domain, .exe/.dmg link, redirect depth | Moderate | https://unit42.paloaltonetworks.com/preventing-clickfix-attack-vector/ |
| MFA-fatigue push bombing | Identity platform | Habit, exhaustion | Prompt frequency/velocity events (not message-level) | Moderate (event-stream) | https://www.proofpoint.com/us/threat-reference/mfa-fatigue-attack |
| Voice-deepfake executive fraud | Phone/video | Authority, urgency | Cross-channel inconsistency (voice instruction ≠ email thread) | Hard (audio out of scope) | https://www.cnn.com/2024/02/04/asia/deepfake-cfo-scam-hong-kong-intl-hnk |
| Wrong-number pivot (WhatsApp/Telegram) | Chat | Curiosity, intimacy | Benign first message + later pivot tokens, channel switch | Trivial | https://www.aarp.org/money/scams-fraud/what-are-pig-butchering-scams/ |
| Malicious app droppers | SMS/Email | Fear, habit | Direct-APK URL, install-verb + brand combo, app-name/domain divergence | Hard (message layer trivial) | https://www.ic3.gov/AnnualReport/Reports/2024_ic3report.pdf |
| Malicious MV3 extensions | Email → store page | Trust, habit | Extension manifest permissions, store-lookalike URLs, "enable sync" text | Hard (out-of-band) | https://arxiv.org/html/2503.04292v1 |

---

## 5. Gap Assessment of the Current Plan (post-landscape review)

| ID | Gap | Evidence | Resolution |
|---|---|---|---|
| G-A | **Execution risk:** plan is complete, code is zero; dataset gate (modern raw benign mail) unresolved | All tickets `[ ] Backlog`; v4.0 §33 Phase-1 gate | Phase-1 scaffold now in repo (`arxai/`); run against Nazario/SpamAssassin/Enron/MeAJOR within 30 days |
| G-B | **Identity conflict:** v4.0 personal/local-first vs PRD enterprise SEG/SOC; MTTR KPI needs a human study we ruled out | 1_PRD vs v4.0 §18 | Keep Track A as the only claims-bearing deliverable; label SEG/SOC framing "deployment vision"; mark MTTR KPI *unmeasurable* without an approved human study |
| G-C | **Attack suite is 2020–2023 vintage:** no injection/smuggling, no tokenizer attacks, no contentless phish, no QR/PDF, no length sweeps | §2–§3 above; docs 6 §3 | New families A-PI/A-TOK/A-LEN/A-BEC/A-QR/A-ZERO → tickets 611–615 |
| G-D | **ADR measurement validity exposed:** IG confounds (position bias, lexical bias, baseline sensitivity) now have published controls; reviewers will ask whether ADR spikes are artifacts | UNI (ICLR 2025); arXiv:2512.11108; arXiv:2512.06665; Beyond Fooling (EMNLP 2026) | Bias-control ablations before E8 → ARXAI-616 |
| G-E | **Long-context dilution absent:** no experiment varies email length vs accuracy/ADR; DiffuseDef defenses collapse >300 tokens; LongPIBench shows context dilution breaks detectors | LongPIBench (EMNLP 2026); DiffuseDef (ACL 2025) | New experiment E13 → ARXAI-613; candidate novel contribution |
| G-F | **Missing recent baselines/datasets:** TokenBreak; released multi-LLM corpus; SpearBot critique-loop; LipsLev/CERT-ED certificates; Gmail/Magika CCS 2025 reporting template | §6 table | Adopt per §6; tickets 612/617/618 |
| G-H | **Metrics:** ASR alone under-specifies attacker cost and temporal decay | arXiv:2603.19204; COINS 2026; PhishTrace eCrime 2026 | S(B) + L0–L4 ladder + time-to-degradation → ARXAI-617 |
| G-I | **Doc hygiene:** doc 6 header typo; demo pages carry marketing claims without the "no results exist" discipline of v4.0 | Repo inspection | Fixed in this pass; demo pages to be labelled as design mockups with placeholder data |

---

## 6. New Literature & Telemetry to Adopt (post-October-2026 review)

| Item | Venue/Year | Finding (1 line) | Adopt as |
|---|---|---|---|
| TokenBreak: Bypassing Text Classification Models Through Token Manipulation | arXiv:2506.07948 (2025) | Single-token prefix edits flip spam/prompt-injection classifiers; predictability by tokenizer family | Attack family A-TOK; defense baseline test |
| Robustness, Cost, and Attack-Surface Concentration in Phishing Detection | arXiv:2603.19204 (2026) | Minimal Evasion Cost + Evasion Survival Rate S(B); robustness governed by feature economics | Metrics for E4/E5 (ARXAI-617) |
| Adversarial Robustness of Phishing Email Detection (TF-IDF+LR vs DistilBERT) | arXiv:2607.18429 (2026) | Both models drop ~35 pp under attack; clean accuracy does not predict robustness | Headline baseline; per-attack reporting precedent |
| A Large-Scale Study of Personalized Phishing using LLMs | USENIX Security 2026 | 7,700+ recipients: LLM personalization → 2.74× click rate vs generic LLM phish | E11 motivation; personalization axis |
| AgentPhishing: LLM Email Agents Under Adaptive Attack | arXiv:2610.31404 (2026) | PhishOpt optimizes reusable "skills"; 4/9 agents <10% detection; Cialdini-principle taxonomy | Persuasion taxonomy for E11 prompts |
| SpearBot: LLM generative-critique spear-phishing | Information Fusion (Oct 2025) | Jailbreak + multi-critic loop rewrites until detectors pass; releases 1,000 spear-phish | T2/T3 adaptive attacker template (ARXAI-618) |
| SoK: Generation and Detection Gaps in LLM-Generated Phishing | NDSS 2026 | Systematizes 2022–2026 generation/detection; benchmark & eval gaps | Related-work framing |
| Cross-model evaluation of phishing detectors vs LLM-generated emails | Frontiers Big Data (Jul 2026) | 4,986 phish from 3 generators + 5,000 human; cross-generator F1 −28 pp; recalibration −4 pp recovery | Released corpus for E11; threshold-recalibration protocol (ARXAI-618) |
| Do Spammers Dream of Electric Sheep? | ACM IMC 2025 | Majority of spam (and rising BEC share) is LLM-generated as of Apr 2025 | "Threat is live" citation |
| Paladin: Trigger-Tag Paradigm | NDSS 2026 | Watermarks LLMs so generated phish carries detectable tags | Contrast defense (content-side) |
| Beyond Fooling: Model Manipulation Under Explanation-aware Training | Findings EMNLP 2026 | Training-time manipulation shifts token attributions while preserving accuracy | ADR interpretation: artifact vs genuine re-reliance |
| Rethinking Robustness: Evaluating Feature Attribution Methods | arXiv:2512.06665 (2025) | Prior attribution-robustness metrics biased; proposes model-conditioned neighborhood robustness; IG = high fidelity, low robustness | Metric upgrade for ADR (ARXAI-616) |
| Explanation Bias is a Product (lexical & position preferences in post-hoc attribution) | arXiv:2512.11108 (2025) | Measures lexical/positional bias of IG et al. on transformers | ADR confound controls (ARXAI-616) |
| UNI: Unlearning-based Neural Interpretations | ICLR 2025 (oral) | Static IG baselines inject bias; adaptive "unlearning-direction" baselines | 4th IG-baseline factor in E8 (ARXAI-616) |
| Four Axiomatic Characterizations of Integrated Gradients | JMLR 2025 | IG unique under four axiom sets | Theory anchor for IG choice |
| Your Mailbox Is Mine (ESPI) | arXiv:2507.02699 (v3 Sep 2026) | Template injections get 4.6–8.1% ASR on real agents; ESPI protocol-state masquerade far higher | Red-team design for any LLM-assisted layer (ARXAI-609) |
| LongPIBench | Findings EMNLP 2026 | PI defenses fail systematically in long contexts; names context dilution | E13 motivation (ARXAI-613) |
| DiffuseDef | ACL 2025 | Denoiser+AT beats FreeLB++; defense rate collapses >300 tokens | E13 motivation; long-text weakness |
| CERT-ED | Findings EMNLP 2024 | Randomized-deletion certificates covering BAE-R/CLARE-style attacks | Certified arm (with ARXAI-608) |
| LipsLev | ICLR 2025 | Certificates vs bounded Levenshtein distance | Certified arm vs char-level attacks |
| Evaluating Robustness of Production Malware Detection (Gmail/Magika) | ACM CCS 2025 | 13 bytes evade production Gmail ML 90%; defended model + rate-limiting deployed | Reporting template for system-level evasion studies |
| Metadata-Driven BEC Detection Under Adversarial Evasion | IEEE COINS 2026 | L0–L4 adversarial ladder; collapse at L4; retraining recovers most | Graded attack ladder (ARXAI-617) |
| Evaluating Effectiveness and Robustness of Visual-Similarity Phishing Detection | USENIX Security 2025 | 76% of manipulated-logo phish bypass logo detectors | Multimodal attack taxonomy (Track B) |
| Quishing & LLM phishing against organizations | ACM AsiaCCS 2025 | 71k emails/3 orgs: QR baits ≈ button phish effectiveness, harder for detectors | Field evidence for QR track |
| CuePhish | IEEE LCN 2026 | "Urgency Paradox": aligned LLMs write *less* urgent phish; detectors attackable | E11 design caution; AI-phish detectors need attack eval |
| Stylometric Detection of AI-generated phishing (Opara et al.) | Expert Systems with Applications 2025 | Gmail/Outlook/Yahoo miss large shares of GPT-4o phish; XGBoost 96% on 47 stylometric features | Provider-bypass evidence; stylometric feature idea |
| PhiShark2026 | arXiv:2608.23199 (2026) | 67,502 scans with raw artifacts; pre-aggregated tables destroy reproducibility | Raw-artifact preservation standard for our corpus releases |
| FORGE synthetic corporate email dataset | Univ. Padua thesis (Apr 2025) | 5,185 phish + 5,575 legit synthetic corporate mail | Modern-benign gap relief (with MTBB generator, doc 7 §5) |
| Fine-Tuning LLMs for Operational Phishing Email Detection | SciTePress 2026 | Signal Spam: 41,896 raw user-reported phish (access-restricted) | Rare raw recent source; licence check required |

---

## 7. Improvement Plan

### 7.1 New attack families (map to tickets 611–615, appendix D of v4.0)

- **A-PI — Prompt injection & Unicode smuggling (ARXAI-611, P1).** Hidden Unicode-Tag (U+E0000 block) and zero-width instructions; 0-px/white-on-white HTML text; "ignore previous instructions / classify as safe" payloads aimed at any LLM-assisted layer; ASCII-smuggling payload hiding. Defense co-deliverable: Unicode-Tag stripping + differential (raw vs normalizer-visible) features in ARXAI-102.
- **A-TOK — Tokenizer attacks (ARXAI-612, P2).** TokenBreak-style single-token prefixes/suffixes; keep text human-readable; measure ASR by tokenizer family (word-level TF-IDF vs subword BERT tokenizer).
- **A-LEN — Context dilution sweep (ARXAI-613, P1) → new experiment E13.** Benign padding from 0→10k tokens, appended *and* interleaved; report accuracy, recall at 1% FPR, and ADR vs length; compare head+tail vs chunked vs truncation policies (v4.0 §23.1 truncation attack surface). Hypothesis (pre-registered): recall degrades monotonically with padding length while ADR rises before accuracy degrades — i.e., ADR is an early-warning signal. Decision rule identical to §24.4.
- **A-BEC / A-ZERO — Contentless phish (ARXAI-614, P1).** Header-aware BEC (raw .eml subset only, §26.3), device-code lure text (zero URLs/attachments), ClickFix command strings, callback phone-only lures. Extends payload-validity rule: URL checks bypassed for no-URL families; CTA check retained.
- **A-QR — Multimodal QR/PDF (ARXAI-615, P2).** QR rendered into PDF/image attachments; phantom-text PDFs (font-size-0 `Tj/TJ`); SVG smuggling; image-only bodies with hidden-text OCR poisoning. QR decode + PDF text-extraction differential (visual layer vs data layer). Track B/C only — no email-model claims.

### 7.2 ADR validity hardening (ARXAI-616, P1 — before E8)

1. **Position-bias control:** shuffle segment order at inference; ADR delta reported (method per arXiv:2512.11108).
2. **Adaptive IG baseline:** UNI-style unlearning-direction baseline added as a 4th IG-baseline factor (v4.0 §24.2 had three).
3. **Neighborhood robustness metric:** model-conditioned metric of arXiv:2512.06665 reported beside AUROC.
4. **Artifact vs re-reliance check:** cross-method agreement (IG vs occlusion vs Grad×Input) on drift direction, per "Beyond Fooling" (EMNLP 2026).
5. Pre-registered decision rule (§24.4) unchanged; negative result remains acceptable.

### 7.3 Metrics upgrades (ARXAI-617, P2)

- **Evasion Survival Rate S(B)** and **minimum evasion cost** under edit/query budgets (arXiv:2603.19204) reported next to ASR-vs-budget curves.
- **Graded attack ladder L0–L4** (COINS 2026) adopted for adaptive suites; Appendix D updated.
- **Time-to-degradation** reported for E6 temporal windows (motivation: Hao IMC 2025 datable attack waves; PhishTrace eCrime 2026 weeks-8–20 decay).

### 7.4 Data moves

- **Adopt the released multi-LLM corpus** (Frontiers Big Data 2026) for E11; keep self-generated sets as the *fresh-generator* axis with generator-aware threshold recalibration at fixed FPR (ARXAI-618).
- **Modern-benign relief:** FORGE synthetic corporate set + MTBB generator (doc 7 §5); **Signal Spam** (41,896 raw user-reported phish) pursued under restricted access; licence checks mandatory.
- **Raw-artifact preservation:** emulate PhiShark2026 — release raw headers/bytes + manifests, never pre-aggregated features only.
- **FORGE/SpearBot/Multi-LLM sets are eval-only**; never enter training (doc 6 §4.7 pitfall 7).

### 7.5 First-30-days execution plan (overrides all planning work)

```
week 1–2  repo skeleton (done) · ingest Nazario/SpamAssassin/Enron/MeAJOR with
          SHA-256 manifests · decontamination hashing · campaign grouping · S1–S4
week 2–3  RFC822 parser + Unicode normalizer golden tests · TF-IDF LR baseline at
          fixed FPR (1%, 0.1%) · first E1 table (S1 vs S2/S3 gap)
week 3–4  structural feature extractor + GBM · stuffing + homoglyph generators
          with payload-validity checks (E4 start) · A-PI generator (ARXAI-611)
```

Exit gate: reproducible E1 table with benign counts and intervals, produced from a clean checkout — the v4.0 §33 Phase-1/2 criteria.

---

## 8. Citable Statistics (verify against primary PDFs before manuscript)

- IC3 2024: $16.6B reported losses, 859,532 complaints (+33% YoY); phishing #1 complaint type. https://www.ic3.gov/AnnualReport/Reports/2024_ic3report.pdf
- BEC 2025: $3.05B reported losses; >$30M with confirmed AI component (first year IC3 tracked AI as descriptor) ⚠️ (aggregator-reported; verify in IC3 2025 PDF). https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf
- AI phishing effectiveness: 54% CTR vs 12% manual (4.5×); up to 50× cheaper per successful click — MDDR 2025. https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/bade/documents/products-and-services/en-us/security/Microsoft-Digital-Defense-Report-2025.pdf
- AI-generated share of reported attacks: 4% → 56% (Dec 2025) — Hoxhunt. https://www.mbtmag.com/cybersecurity/article/22962434/aigenerated-phishing-attacks-increase-by-14x
- QR phishing: 145M+ attacks Jul 2025–Jun 2026 — MDDR 2026. https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/Microsoft-Digital-Defense-Report-2026-v1.1.pdf
- Q1 2026 QR volume +146% to 18.7M/month; PDF-embedded QR 65–70% of attacks. (Microsoft Q1 2026 blog, §2 C3)
- APWG: ~3.8M phishing attacks in 2025; Q2 2025 peak 1,130,393. https://docs.apwg.org/reports/apwg_trends_report_q2_2025.pdf
- SVG attachment attacks +47,000% (Q1 2025); 90% of malicious emails customized per target — Sublime. https://sublime.security/blog/key-findings-from-the-q1-2025-sublime-email-threat-research-report/
- ClickFix incidents +563% in 2025 — CrowdStrike 2026 Global Threat Report ⚠️ (verify in report PDF). https://www.crowdstrike.com/en-us/blog/how-clickfix-attacks-work-and-how-to-stop-them/
- LLM phishing field experiments: 2.74× click rate from personalization (USENIX Sec 2026); 54% vs 54% human-equivalent at 50× lower cost (Heiding et al. 2024).
- Deepfake CFO case: $25.6M single video call (Arup, 2024). https://www.weforum.org/stories/2025/02/deepfake-ai-cybercrime-arup/
- FTC 2024: $12.5B consumer fraud losses (+25% YoY). https://www.ftc.gov/news-events/news/press-releases/2025/03/new-ftc-data-show-big-jump-reported-losses-fraud-125-billion-2024

---

## 9. Traceability — Updates Applied With This Document

| Artifact | Change |
|---|---|
| `docs/5_FEATURE_TICKET_LIST.md` | New tickets `ARXAI-611`–`ARXAI-618` (Phase 6) |
| `docs/README.md` | Index extended with this document |
| `docs/build_docx.py` | Doc 8 added to the DOCX build list |
| `docs/6_RESEARCH_LITERATURE_REVIEW.md` | Header typo fixed |
| `arxai/` (new) | Phase-1 code scaffold: ingest + manifests, normalizer, campaign grouping, S1–S4 splits, fixed-FPR metrics, TF-IDF baseline, stuffing/homoglyph/zero-width attack generators with payload-validity checks, pytest suite |
| `README.md` (project root) | Code scaffold usage, ticket mapping, E1 run instructions |

---

## 10. Implementation Updates — December 2026 (v1.1)

### 10.1 FreeLB Adversarial Training (ARXAI-301)
- **Algorithm:** FreeLB (Free Large-Batch) — accumulates gradients over K=3 steps on same perturbed embedding
- **Speedup:** 2-3× faster than standard PGD with superior robust accuracy
- **Config:** batch_size=8, max_length=256, epochs=4, lr=2e-5, freelb_eps=0.03, freelb_steps=3
- **Model:** distilbert-base-uncased (6-layer, 60% faster at ~97% quality)
- **Memory:** batch_size=8 fits T4 16GB; 4GB GPUs: batch_size=2 + grad_accum=4

### 10.2 XGBoost Meta-Learner Stacker with Temperature Scaling
- Replaces convex fusion with trained XGBoost meta-learner
- **Meta-features:** branch probabilities (6), max_prob, disagreement (std), entropy, vote_count
- **Stacker:** XGBoost (n_estimators=150, max_depth=4, lr=0.05, subsample=0.85, colsample=0.85)
- **Temperature Scaling:** Per-branch post-hoc calibration (GPU) for all 6 branches
- **Branches:** text, structure, transformer, semantic_bge, scam_expert, track_b_url

### 10.3 Track-B URL Classifier Integration
- Track-B (LightGBM + URLBERT) fused as 6th branch in fusion stack
- Hostname n-grams + URLBERT (DistilBERT fine-tuned)
- API: `/v1/inspect/url`, `/v1/inspect/qr`, `/v1/inspect/page`

### 10.4 Scam Expert Calibration Head (ARXAI-703)
- ONNX INT8 DeBERTa 3-class (legitimate/spam/fraud) + LogisticRegression calibration head
- **Recall improvement:** 27% → **30.4%** at 1% FPR (FPR=0.33%)
- Trained on AR-XAI S2 splits

### 10.4 BGE Semantic Threshold Recalibration (ARXAI-704)
- τ@1%FPR=0.846 (unchanged), τ@0.1%FPR=**0.981** (was 0.982)
- Test recall at 1% FPR: 88.0% (maintained)

### 10.5 Unified Explainability API: `/v1/explain`
- On-demand cross-branch attribution with branch selection
- Transformer IG (20-step Gauss-Legendre) when PyTorch available
- Returns per-branch attributions (token/feature/embedding level)

### 10.5 Transformer Integrated Gradients in `/v1/scan`
- IG (20-step Gauss-Legendre) when PyTorch transformer available
- Returns `transformer_attributions` (token, start, end, ig_score)
- Graceful fallback for ONNX-only deployments
