# AR-XAI PhishGuard research protocol
**Evidence-aware phishing email triage across unseen sources and campaigns**  
24 November 2026 · Proposed protocol for the project team and faculty supervisor · Results pending

## 1. Problem statement and contribution

A security analyst receives an archived email with incomplete headers. Its wording looks suspicious, but the archive contains no trustworthy sender-authentication evidence. A detector trained on one collection can mistake the absence of headers, or the formatting of the collection itself, for evidence of phishing. A heatmap can then give a convincing explanation for a prediction that will fail in another mailbox. The operational choice is whether to flag the message, clear it, or spend one of a limited number of human reviews.

**Research question.** On previously unseen collections of email, can a detector that records which evidence is available and trustworthy automatically flag more independently labelled phishing, while keeping false alerts and analyst referrals within prespecified budgets?

**Proposed contribution.** Build a paired benchmark in which the same archived messages are evaluated with different *permitted evidence views*. Compare a calibrated confidence gate against an evidence-aware gate using the same classifier and the same analyst capacity. Publish the source of every label, all exclusions, the uncertainty of the difference, and the conditions in which additional evidence hurts. This isolates the value of evidence availability from the value of a larger language model. Campaign grouping, calibration, and selective prediction each have prior art. Priority for their combination in this setting remains an open literature question.

**Illustrative case.** A real invoice and a fraudulent invoice can both say “payment due.” If the archive stripped the envelope and recipient-side authentication results, a reviewer should see that the sender claim is unresolved. If the model still escalates solely because the archive omits headers, a metadata-only control and a paired body-only evaluation should expose that dependence. Neither message needs to be delivered or opened on the network.

**First-paper scope.** English-dominant archived email, offline inference, natural source shift, and missing evidence. The output is a score, an action and an evidence record. Browser protection, mobile integration, live reputation services, dashboard polish and QR classification are separately valuable engineering work. They answer different research questions. Original robustness and attribution-drift studies remain secondary; carry separate hypotheses and datasets for them.

## 2. Audit of the existing project

|Project material|What to retain|Research decision or correction|
|---|---|---|
|Foundation v4.0, 38 pages, especially sections 23–29 and 35|Grouped splits, fixed operating points, attribution falsification, explicit limitations|Use as the historical protocol. Date this proposal as an amendment before examining test outcomes. Preserve the original ADR endpoint if separately tested.|
|1 PRD|Clear analyst problem and phishing focus|Replace the opening universal accuracy and evasion percentages with model-, corpus- and protocol-specific evidence. Separate nominal targets from measurements.|
|2 Technical architecture|Raw email parser, structural features, text branch and late fusion|Freeze the smallest offline path first. Define which header evidence has trustworthy provenance.|
|3 Security and access|Local processing, restricted evidence access, role separation|A header in an archived message is an assertion. Treat authentication as verified only with trusted collection metadata or a trusted receiving boundary.|
|4 Frontend spec|Analyst-facing evidence presentation|Display evidence origin, missing fields, decision threshold and an uncertainty reason. A saliency color alone cannot establish faithfulness.|
|5 Ticket list|Dependencies for ingestion, model baselines and evaluation|Add split isolation, label lineage, calibration and matched comparator tickets before model training. Backlog status and implemented modules need reconciliation.|
|6 Literature review|Strong candidate bibliography and corpus inventory|Refresh each pivotal citation against its primary record. Separate preprints, author repositories, peer-reviewed articles and datasets. The similarly named robustness studies deserve separate records.|
|7 Deep dive|Email-first split from platform work, explicit negative-result rule|Keep its B1–B7 ADR controls. A generated benign corpus cannot support a claim about real-mail false alarms.|
|8 Landscape and first 30 days|Prioritizes E1, manifests and campaign grouping|Move data eligibility and independent calibration ahead of the headline E1 table. Incident volume and vendor telemetry do not measure model performance.|

The repository currently provides ingestion, a parser, a normalizer, structural feature extraction, grouping, split and metric utilities, and word/character TF-IDF logistic regression. Its README explicitly describes infrastructure only. I ran the campaign/split, metrics and normalizer test modules: **23 passed**. These checks establish behavior on fixtures. No empirical detector benchmark, calibrated deployment threshold or result against PhishShield-X was established in this review.

|Location inspected|Observed issue|Acceptance test before the first results table|
|---|---|---|
|arxai/splits.py, S4|Training and validation both contain all rows outside the held-out source.|Hold the outer source out, remove any train-side groups shared with it, then partition the remainder into disjoint training, tuning and calibration groups. Assert zero ID, hash and group overlaps.|
|arxai/splits.py, S3|Median campaign dates allow individual messages to cross a boundary. Some campaigns can lack usable dates.|Require max(train date) < min(validation date) and max(validation date) < min(test date). Quarantine spanning groups and unknown dates; report losses by source and label. Use this endpoint only if sufficient data survive.|
|arxai/campaigns.py and netutils.py|Connected components include shared sender or linked domains. Common providers can merge unrelated mail. Domain parsing uses a stand-in.|Pin a Public Suffix List snapshot. Compare exact-only, template-based, and corroborated domain-plus-template grouping. Report largest-group share and blind pairwise linkage audit. A group is a proxy for a campaign.|
|arxai/data/ingest.py|A SourceSpec supplies one label for a whole input. Equal hashes retain the first label. Read errors can be skipped by the iterator.|Add row-level labels and explicit conflict quarantine. Reconcile discovered, read, parsed, duplicate, conflicted and retained items. Mixed-source CSVs require a separate adapter.|
|arxai/models/tfidf_baseline.py|E1 accepts S1–S3. After spam removal, other non-phishing labels map to zero. The text input is subject plus body.|Whitelist the two primary labels, count excluded rows and reject unknown labels. Add an outer-source evaluator. Record raw versus normalized view in each run.|
|arxai/metrics.py|The threshold search considers observed benign scores and can choose a stricter boundary than necessary in a gap.|For benign scores 0.1 and 0.9, allowed FP=1, and positive score 0.5, test a boundary immediately above 0.1. Report tie policy, actual FPR and counts. Separate calibration choice from test uncertainty.|
|arxai/features.py and stored Parquet schema|The feature function expects an evidence object richer than the flat E1 table. Missing authentication is explicitly encoded.|Round-trip raw-ID to evidence to feature row. Distinguish absent, untrusted and observed. Never reconstruct missing authentication from labels, corpus name or present-day DNS.|

## 3. Competitor and literature

PhishShield-X is a serious comparator. The README describes separate URL, QR and email paths. Its manuscript contains an email research benchmark beyond the serving path, E1–E6 models, external transfer, and uncertainty evaluation. It reports **69.85%** external accuracy for its email random forest and **52.70%** for deep representations on a 2,000-message Ling-Spam/Nigerian Fraud pairing. Each class there comes from a different source; the result motivates a better experiment and does not identify the cause of failure. Its **94.41%** README figure belongs to QR fusion. Treat all three as author-reported. The manuscript file reviewed had content SHA 93ebec807492704408bd0211021437a999fc494f. Pin the full repository commit, configuration and checkpoints before reproduction. [1]

|Closest work|What it already contributes|Comparison that would advance this project|
|---|---|---|
|PhishShield-X [1]|Multimodal system, email RF and neural variants, external transfer, uncertainty with outlier exposure|Use its offline email scores on identical adjudicated messages, thresholds selected independently per model and identical evidence access. Report separately when only its serving verdict is available.|
|PhishSigma++ [2], preprint|Typed entity relations in raw email and type-level evidence|Include an available implementation, or clearly named relation-feature approximation. Ask whether evidence trust and loss predict failure beyond structural relations.|
|TF-IDF versus DistilBERT robustness study [3], preprint|Direct lexical versus transformer comparison under text variation|Use both families. Isolate natural source transfer and changes due to the evidence view on the same messages.|
|Classical-first selective cascades [4]|Selective computation for phishing email already exists|Give a confidence-only cascade the same routing budget. Distinguish escalation to another model from referral to a human.|
|BERT/RoBERTa phishing evaluation [5]|Explicit random split on phishing from Nazario and legitimate mail from Enron|Use a random split as a diagnostic. Evaluate within-source label balance and cross-source generalization separately.|
|MeAJOR [6] and cross-model evaluation [7]|Multi-source anonymized mail and research on generalization across model-generated corpora|Map upstream overlap before assigning external-test status. Use anonymized text only for comparisons its fields support.|
|ERASER and its evaluation critique [8,9]|Human rationale comparisons, sufficiency and comprehensiveness, and documented metric limitations|Combine blinded provenance annotation with matched-length controls; measure errors made with high explanation confidence.|

**Prior-art check before submission.** Search ACM DL, IEEE Xplore, ACL Anthology, USENIX, arXiv and citation chains for combinations of phishing email, selective classification, reject option, missing modality, evidence provenance, source shift and rationale faithfulness. Record query, date, inclusion reason, accessible artifact and which of the proposed controls the work actually ran. Include a paper if it covers email detection, selective routing under missing inputs, or rationale evaluation directly relevant to one endpoint. Keep an exclusion log. If a closer paper already has the same design, reproduce its strongest baseline and shift the claim to external validation or benchmark quality. The present review is targeted.

## 4. Dataset and annotation protocol

|Candidate and role|Available information and limits|Admission rule|
|---|---|---|
|Phishing Pot [10], candidate raw positives|Archived phishing examples; release contents and provenance vary|Freeze revision and hashes. Confirm parseable raw records and label a stratified sample. Record collection dates separately from sender dates.|
|Apache SpamAssassin easy/hard ham [11], benign controls|Legacy easy and difficult benign mail; multiple releases overlap|Select one version per subset, deduplicate across archives. Keep hard ham as a named slice. Spam has its own label.|
|CMU Enron [12], benign candidates|Business email with threads, personal data, missing attachments and redactions|Audit labels. Group related threads and duplicates; do not treat every message as known benign. Report the historical period.|
|MeAJOR [6], text-only replication|Publisher reports 108,685 anonymized samples. Anonymization removes some identifier-level evidence.|Audit upstream IDs, release, labels and tokens. Use its own source tags if verified. Separate text track. Do not count mirrored underlying records twice.|
|Contemporary mixed-label holdout, acquisition priority|Seek approved institutional or partner collection from one collection process covering both labels; public candidates require a provenance audit|Obtain authorization before acquisition. Use independent label review and a locked date range. Measure label prevalence only in a probability sample of the stream.|
|Optional synthetic fixtures|Precisely specified parser and UI test cases|Use for correctness or supplementary sensitivity. Keep separate from operational FPR estimates and all external-test denominators.|

**Sampling unit.** One original email; repeated views share its ID. Assign thread/template/campaign proxy and upstream lineage before sampling partitions. Cap overrepresented templates only in training. Preserve the natural mix in prospective evaluation and publish both message-weighted and group-macro estimates. If source perfectly predicts label, no model comparison can separate class learning from source learning on that collection. A one-class holdout can estimate its class-specific error only. Require a mixed-label external holdout for the joint primary claim.

**Label guide.** Positive requires evidence of a deceptive request for credentials, funds, sensitive information or another clearly defined fraudulent action. Negative requires sufficient evidence of legitimate communication. Retain ordinary unsolicited marketing, ambiguous fraud, unavailable context and non-English material as distinct audit categories. Two reviewers independently label a pilot of 200, stratified by source and apparent class, masked to model output and source label where practical. Adjudicate disagreements with a third reviewer; publish class-specific agreement, Cohen’s kappa, the confusion matrix and uncertainty reasons. Pilot counts are proposed. Freeze the guide before the final audit. Sample held-out labels independently of model confidence; if all disagreements are examined, record sampling probabilities for any population estimate.

**Minimum schema.** message_id, restricted raw hash, original corpus and upstream corpus, permitted release fields, source version, collection window, timestamp trust, label and its origin, adjudication status, language, thread and campaign proxies, split, view ID, parsing status, and per-field availability/trust. Store raw mail separately with restricted access and retention limits. Publish public record identifiers or permitted derived features, split-generation logic, aggregate statistics and checksums as licensing allows. No network retrieval from messages or external mail submission is needed.

**Feasibility arithmetic.** With zero false positives in n independent benign observations, the one-sided 95% upper bound is 1 − 0.05^(1/n). It takes 299 independent observations to put this bound below 1% and 2,995 below 0.1%. Those counts apply to *zero events*; they are not adequate precision guarantees near the boundary. Shared campaigns reduce effective information. Aim for at least 3,000 real benign and 500 phishing emails on the primary test, across many groups, subject to a blinded pilot-based precision analysis. For example, 500 independent positives at 80% recall give an approximate ±3.5 percentage-point margin before clustering. Estimate paired discordance and cluster sizes in development to size the comparison for a two-point effect. If inadequate, report uncertainty and retire the superiority claim.

## 5. Models and software

1. **Text baseline.** Keep the implemented word 1–2 and character 3–5 gram TF-IDF logistic regression. Fit vocabulary and weights on training groups only. Calibrate on a separate fold. Record the current balanced class weighting. Add length-only and missingness-only controls to expose dataset shortcuts.
2. **Structural baseline.** Use scikit-learn histogram gradient boosting over parser features with explicit trust and missingness. Compare text-only, structure-only and both. Pin the suffix list snapshot. Do not include filenames, corpus IDs, archive banners, reviewer notes or benchmark labels as predictors.
3. **Optional neural baseline.** Fine-tune an English DistilBERT encoder on training data. Compare a fixed head-plus-tail token budget against a head-only baseline. Start with learning rates 2e-5 and 5e-5, maximum three epochs, grouped validation and early stopping. Save tokenizer and model revisions. Track truncation rates by class and source. Start on CPU with the classical models; schedule one modest GPU only after the data gate passes.
4. **Fusion.** Fit a regularized logistic stacker to grouped out-of-fold text and structure scores; obtain fresh outer-test scores from models refit on development training. Compare fixed averaging to stacking. Fit probability calibration using held-apart data or nested cross-fitting. Report calibration loss by source.
5. **Proposed triage gate.** On independent out-of-fold predictions, fit a small regularized logistic model to predict classification error using calibrated margin, text/structure disagreement, parser completeness and trusted-field availability. Compare with the identical gate using margin only, then margin plus disagreement. Lock the classifier and vary only the gate for the primary matched test. Exclude source IDs. Make missingness-only predict both label and source in a separate diagnostic. Strong source prediction triggers a within-source analysis before interpretation.
6. **Explanation.** Output the observed evidence family, provenance, confidence and missing fields. LR contributions and group occlusion are inexpensive controls. Run Integrated Gradients on the neural branch only for the registered subset, using fixed baselines and step sensitivity. Retain the original ADR as an exploratory statistic unless its own v4.0 decision rule is met. Inspect genuine errors and benign hard cases as well as positives.

**Implementation stack.** Python, email parser, pandas/Parquet and SHA-256 manifests for evidence; NumPy/SciPy/scikit-learn for baselines, calibration and intervals; optional PyTorch/Transformers and Captum for neural work; pytest for invariants. Use versioned JSON or CSV experiment records, a pinned dependency lock and Git revisions. FastAPI and the existing dashboard are optional consumers after the offline results stabilize. Logs contain aggregate fields or opaque message IDs. Profile batch size one on a named CPU, record p50/p95, peak RAM, model size and transformer usage; keep offline explanation time separate.

## 6. Preregistered experiment and decision rules

**Actions.** A fixed flagging threshold yields provisional flag or clear decisions. Rank messages for review by the gate. Referred items are neither automatically flagged nor automatically cleared. Tune flag and referral thresholds on separate development data, then freeze them for external evaluation. Both policies get the same development tuning budget. Tie-breaking uses a predetermined digest independent of class. For a separately labelled capacity-controlled analysis, compare top 5% referral on each unlabeled batch for both gates; this requires batch availability and answers a different question from frozen online thresholds.

**Primary endpoint.** Automatic phishing recall = automatically flagged positives / all positives. Automatic false-positive rate = automatically flagged benign / all benign. Review rate = referred / all messages. Compare the availability-aware gate with the confidence-only gate at a development target of 1% FPR and 5% referral. Report realized constraints with intervals. Claim operational superiority only if the lower paired 95% campaign-bootstrap bound on the recall gain exceeds zero, the point gain exceeds the proposed practical margin of 2 percentage points, and both realized constraints for the winning policy satisfy the prespecified upper one-sided 95% limits (1% and 5%). Tune with slack in development. If the comparator exceeds either budget, describe feasibility separately and avoid attributing a win solely to recall. Report phishing automatically cleared and phishing referred separately, plus false alerts and referrals per 1,000. Human review has no assumed perfect recovery rate.

|Experiment|Comparison on common records|Interpretation and stop rule|
|---|---|---|
|E0 feasibility|Source-by-label, evidence availability, date trust, duplicate conflicts, overlap and largest-group fractions|Before fitting, freeze inclusion, feasible splits and independent label sources. Stop primary transfer claim if data are inseparable by source and label.|
|E1 replication|TF-IDF across random, grouped, strict temporal and outer-source settings|Report actual denominators and composition. Random-versus-grouped gaps across different test populations are descriptive.|
|E2 primary|Frozen classifier plus confidence-only, then confidence/disagreement, then full gate|Paired primary contrast is full versus confidence-only. Intermediate ablation attributes the increment. Include no-review and random-review controls.|
|E3 paired evidence|Same raw messages under body-only, body-plus-subject and permitted full evidence. Train/evaluate matched-view controls alongside full-model inference with fields unavailable.|Estimate within-message change and interaction with source. Pairing removes message-mix differences. Check naturally missing records separately because simulated withholding is a different mechanism.|
|E4 comparative benchmark|Offline PhishShield-X email RF and strongest reproducible email neural variant, typed-relation baseline and own models|Same original records, admissible inputs, positive definition, resource mode and calibration budget. Keep default frozen upstream model transfer separate from equal-data refitting.|
|E5 explanation audit|Blind two annotators to model labels on 200 sampled test items; mark decision-relevant evidence family and whether it was truly available.|Report unavailable-evidence citation rate, agreement, matched-length occlusion effects, error slices, and uncertainty. Empty explanations count as missing coverage.|
|E6 operational cost|CPU-only fast path and optional GPU path, with/without explanation, five fixed seeds for stochastic models|Report p95 and coverage by source. A simpler model within uncertainty at lower cost is a valid result.|

**Analysis discipline.** Set one primary external source and one main contrast before seeing scores. Carry the same sampled campaign IDs through both policies and all views in each of 5,000 paired bootstrap draws. Resample independently within source for pooled secondary summaries, and report source-specific results. Record empty-denominator draws and instability on small cluster counts. Report Wilson or exact binomial intervals as independence-based sensitivity alongside cluster intervals. Five training seeds estimate training variability; they are not five independent datasets. Use Holm adjustment for confirmatory secondary families or label all secondary tests exploratory. Report PR-AUC, Brier, reliability plots, coverage–risk curves, and confusion counts. Stratify by hard ham, trusted evidence, message length and language where supported. Report both raw and prevalence-standardized workload where the benchmark mix is artificial.

**Fairness to PhishShield-X.** Record upstream revision, license, compatible checkpoint, adapter mapping, default parameters and exact test IDs. Run scoring offline on static authorized records. Report unsupported inputs, abstentions and parse failures against the original denominator. Where upstream exposes only hard labels, compare at its native point; avoid inventing probabilities or tuning a hidden score. A recreated baseline carries a reimplementation label. If weights, provenance or compatible inputs cannot be recovered, publish the failure and retain a descriptive comparison. Use a paper title claiming comparative improvement only after matched evidence supports it.

## 7. Execution plan and submission package

|Time|Deliverable|Decision|
|---|---|---|
|Days 1–7|Split repairs with regression tests, label codebook, source license inventory, provenance matrix and sample audit|Supervisor signs off on labels, eligible sources and allowable release fields.|
|Days 8–14|Data manifests, overlap report, campaign audit, date audit and grouped split locks|If a current mixed-label holdout is unavailable, pivot to a historical benchmark paper with explicit limits.|
|Weeks 3–4|TF-IDF and structure baselines, fixed operating-point table, confidence-only policy and cost log|Proceed only after scores reproduce from one clean run and calibration IDs are disjoint.|
|Weeks 5–6|Optional transformer and fusion, gate ablations, upstream email adapter and linked provenance report|Freeze model selection, hypotheses, thresholds, seeds and primary analysis code.|
|Weeks 7–8|Single locked test evaluation, paired uncertainty, explanation review and failure-case analysis|Choose superiority, inconclusive, or negative-result wording from the preregistered rules.|
|Weeks 9–10|Independent rerun, dataset/model cards, reproduction instructions and first manuscript|Submit only after reviewer checks tables against stored counts and audits citations and release permissions.|

**First results table template.** One row per method × holdout × view. Columns: source and date range; evidence scope; phishing, benign and campaign counts; TP/FP/FN/TN among automatic decisions; referrals by true class; automatic recall and FPR with bounds; workload; paired recall difference; p95 latency. Flag missing folds and label ambiguity. Provide a denominator reconciliation for every row.

**Figures and artifacts.** Publish a source-by-class/evidence matrix, a coverage–risk plot, a paired recall-difference forest plot and an explanation failure taxonomy. Release split manifests, transformations and training configurations, environment lock, model revision or permissible checkpoints, score tables where licensing permits, statistical scripts and the preregistration timestamp. Record hardware, seeds, human annotation effort and training time. Provide redacted examples approved for release. Re-run plots from saved scores without training. Keep team roles explicit: data steward adjudicates access, ML lead owns frozen predictions, evaluation lead controls holdout labels, and an independent reader reproduces one headline table.

**Manuscript outline.** Introduction with the triage decision and its cost; prior work and precise overlap; threat and observation model; datasets and provenance; gate and baselines; locked experiments; explanation failure audit; limitations, ethics and reproducibility. A benchmark or measurement track is defensible even if the gate fails. A methods submission needs a repeatable gain beyond strong simple comparators. Supervisor review and venue selection follow the evidence. No publication or state-of-the-art result is assumed.

## Sources and evidence status

[1] PhishShield-X project and author manuscript. Repository-reported numbers; independent reproduction pending. https://github.com/yashsinghal1234/PhishShield-X/blob/main/research_paper/PAPER_MANUSCRIPT.md

[2] PhishSigma++: Malicious Email Detection with Typed Entity Relations. Preprint. https://arxiv.org/abs/2605.11619

[3] Adversarial Robustness of Phishing Email Detection: A Comparative Study of TF-IDF + Logistic Regression and Fine-Tuned DistilBERT. Preprint. https://arxiv.org/abs/2607.18429

[4] Classical-First Selective Cascades for Resource-Constrained Phishing Email Detection. Electronics. https://www.mdpi.com/2079-9292/15/14/3051

[5] Phishing Email Detection Using BERT and RoBERTa. Computation. https://www.mdpi.com/2079-3197/14/2/46

[6] MeAJOR: Merged email assets from joint open-source repositories. Data in Brief. https://doi.org/10.1016/j.dib.2026.112595

[7] Cross-model evaluation of phishing detectors against LLM-generated emails. Frontiers in Big Data. https://doi.org/10.3389/fdata.2026.1883452

[8] ERASER: A Benchmark to Evaluate Rationalized NLP Models. ACL. https://aclanthology.org/2020.acl-main.408/

[9] Goodhart's Law Applies to NLP's Explanation Benchmarks. Findings of EACL. https://aclanthology.org/2024.findings-eacl.88/

[10] Phishing Pot, maintainer collection. https://github.com/rf-peixoto/phishing_pot

[11] Apache SpamAssassin public corpus archive. https://spamassassin.apache.org/old/publiccorpus/

[12] CMU Enron email corpus and curation notes. https://www.cs.cmu.edu/~enron/

