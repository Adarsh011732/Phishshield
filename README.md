# AR-XAI PhishGuard

The backend serves an offline phishing email classifier. A TF-IDF logistic regression model scores email text, a gradient-boosted model scores message-shape features, and a frozen policy combines their scores or refers disagreements for review. The included model and its [training report](backend/artifacts/phishguard.json) were produced from legacy labelled email archives.

## Run the full app

Express serves the React app and its `/api/*` routes on port 3000. It starts the local Python ML service on port 8000 when needed. FastAPI loads the models, runs the scanners, and stores the case ledger. Express forwards requests and presents scan progress to the frontend.

Run these commands once from the project root to install dependencies, download the public ONNX weights excluded from Git, and build the frontend:

```powershell
npm --prefix server ci
npm --prefix frontend/web ci
python -m pip install -r backend/requirements.txt
python backend/scripts/fetch_onnx_models.py
npm run build
```

> **Note:** Large ONNX binaries (`bge_small_onnx/model_optimized.onnx`, `hf_scam_expert_onnx/model_int8.onnx`), datasets, build folders, and local runtime state are intentionally excluded in `.gitignore`. `fetch_onnx_models.py` pulls the quantized HuggingFace models directly into `backend/artifacts/`.

Double-click `Start-FullStack.cmd` on Windows or run `npm start`. Open [PhishGuard](http://127.0.0.1:3000/). To run checks locally, use `npm run test:node` for Express and `python -m pytest backend/tests -q` for Python.

## Evidence-aware email triage

Scan an email to see whether it supplied a subject, readable text, and sender authentication evidence. Messages without readable evidence can be referred for manual review even when the detector cannot return a score.

Open [Benchmarks](http://127.0.0.1:3000/console#benchmarks) to compare how three review policies respond when emails arrive with a missing subject or a partial body. The dashboard shows how many phishing messages were flagged, how many benign messages were flagged, and how many cases required human review for each evidence view.

The [paired evidence report](backend/artifacts/evidence_views.json) records an exploratory study on 732 archived messages using an earlier model. The [research protocol](docs/9_PUBLICATION_RESEARCH_PROTOCOL.md) describes the independent evaluation needed to measure the effect on emails from new sources.

## Run the Python workspace directly

On Windows, double-click `Start-PhishGuard.cmd` and keep its terminal open while using the website. The launcher works from any working directory. For manual startup in PowerShell:

```powershell
Set-Location backend
python -m pip install -r requirements.txt
python -m uvicorn arxai.api:app --host 127.0.0.1 --port 8765 --limit-concurrency 16 --no-access-log
```

Open http://127.0.0.1:8765/ for the analyst workspace or /docs for the API. Upload an original email or paste its raw text, inspect the model evidence, then open Cases to adjudicate a result. Send a raw email from a second terminal:

```powershell
curl.exe -H "Content-Type: message/rfc822" --data-binary "@message.eml" http://127.0.0.1:8765/v1/scan
```

The service returns flag, below_threshold, or review, with the model digest, evidence counts and text-model contributions when text can be scored. The score is a model output. Authentication headers are unverified. The request limit is 2 MB. Health endpoints are /health/live and /health/ready. Startup verifies the locally provisioned bundle against the training report. Only trusted administrators should supply model files.

## Reproduce the model

From backend/, place Nazario.csv from rokibulroni/Phishing-Email-Dataset in data/raw/nazario.csv and spam_ham_dataset.csv from kairess/toy-datasets in data/raw/ham.csv. The adapter records upstream blob IDs and actual input hashes. Those input files are already present in this workspace. The training input retains phishing-labelled records and ham-labelled messages, excludes ordinary spam, removes duplicate bodies and quarantines conflicting labels. For equivalent source versions, use the blob IDs in arxai/data/legacy.py.

```powershell
python -m arxai.data.legacy
python -m arxai.models.fusion
```

The trainer fits both branches on the same campaign-grouped training partition, selects thresholds on validation, reports held-out counts, and writes artifacts/phishguard.joblib and artifacts/phishguard.json. Restart the service after replacing the pair. Its S2 evaluation is historical: each class came from a different archive. An independently labelled mixed-source holdout is still required for claims about new mailboxes. Header and attachment observations are parser evidence rather than trained input features in this model.

## Container deployment

Set `ARXAI_SCAN_TOKEN` and `ARXAI_ANALYST_TOKEN` to separate private credentials in the shell. From the project root, run `docker compose up --build -d` to serve the React app and Express API on port 3000 with a separate Python service. The Compose configuration keeps analyst decisions in a named volume. Enter the appropriate token under Workspace access.

## Project structure

| Directory | Contents |
| --- | --- |
| [server](server/) | Express routes and the HTTP client for the Python service |
| [backend](backend/) | FastAPI, scan and ledger logic, trained models, research scripts, and Python tests |
| [frontend/web](frontend/web/) | React app served by Express |
| [frontend/console](frontend/console/) | Standalone analyst workspace served by FastAPI |
| [docs](docs/) | Research foundation, publication protocol and implementation roadmap |

### Backend layout

```
arxai/
  normalizer.py        Unicode normaliser, attack-class flags (ARXAI-102)
  parse_email.py       RFC822 -> evidence object (Layer 2, ARXAI-102)
  netutils.py          registrable-domain helper (tldextract stand-in)
  campaigns.py         MinHash/LSH + sender/URL campaign grouping (ARXAI-101)
  splits.py            S1 random / S2 grouped / S3 temporal / S4 LOSO
  metrics.py           fixed-FPR thresholds, Clopper-Pearson, bootstrap
  features.py          structural GBM features (missing-indicator encoded)
  data/
    ingest.py          corpus ingestion -> Parquet + SHA-256 manifest (ARXAI-101)
    manifest.py        hashing and manifest writers
  attacks/
    validity.py        payload-validity rule (v4.0 section 19)
    stuffing.py        good-word stuffing: append + interleave (ARXAI-203, E13)
    unicode_attacks.py homoglyph / zero-width / bidi generators (Bad Characters)
  models/
    tfidf_baseline.py  TF-IDF (word+char) logistic regression + E1 CLI (ARXAI-201)
tests/                 pytest suite (golden + property tests)
```

## Quickstart

```powershell
Set-Location backend
python -m pip install -r requirements.txt
python -m pytest tests -q

# 1. ingest local corpora (download sources per docs/6 section 4.2 first)
python -c "from arxai.data.ingest import SourceSpec, build_dataset; help(build_dataset)"

# 2. one E1 cell: TF-IDF baseline, campaign-grouped split, 1% FPR
python -m arxai.models.tfidf_baseline --data data/processed/dataset.parquet --split s2 --fpr 0.01
```

## Protocol discipline baked into the code

- Thresholds are selected on validation at the target FPR and frozen
  before test evaluation (`arxai.metrics.threshold_at_fpr`).
- Recall is reported with Clopper-Pearson intervals, benign counts, and
  a campaign-level bootstrap (campaigns, not messages).
- Spam rows are never used as phishing positives (label discipline).
- Attacks count toward ASR only when the payload-validity rule passes;
  URLs are protected by default in all generators.
- Normalisation is inference-time only; training ingests raw text.
- Every artifact carries a version constant (normaliser, parser,
  features, campaigns, splits) so decisions can be replayed.

## Suggested first milestone (E1)

Run `--split s1`, `--split s2`, `--split s3` on the same dataset and
report the recall-at-FPR gap between random and grouped/temporal
splits with intervals — that comparison is the v4.0 Phase-1/2 exit
gate (H1) and the first paper-ready number.

## External evaluation of the frozen release

The external challenge exposed strong archive dependence. On 2,000 previously unseen texts, the structural branch and the combined score each exceeded their flag threshold on every record. After the disagreement policy, 827 of 1,000 phishing-labelled messages and 76 of 1,000 benign messages were flagged. The policy sent all other messages to review. This exceeds both research operating budgets. Automatic enforcement on new mailboxes is unsupported.

From backend/, place the two version 3 files from [Zenodo record 23954793](https://zenodo.org/records/23954793) at data/raw/zenodo_v3.csv and data/raw/zenodo_v3_metadata.csv. Both files are present in this workspace. Reproduce the [external report](backend/artifacts/external_zenodo_v3.json) with:

```powershell
python -m arxai.data.zenodo
python -m arxai.models.external --holdout data/processed/zenodo_external.csv --out artifacts/external_zenodo_v3.json
```

The command also accepts a CSV with body_text, label (benign or phishing), source, and optional subject and source_category columns. Keep labels and source metadata out of both model inputs. The development Parquet file must match the digest recorded inside the frozen model. The evaluator reports exact normalized-body overlaps, conflicts, duplicates, retained counts, per-source results and single-branch comparisons. The benchmark contains 1,900 template-generated texts and 100 original texts drawn from email and SMS. Binomial intervals assume independent messages and can be too narrow for repeated templates. Reserve a new holdout for confirmatory testing if this result informs future model changes.

## URL, QR and saved-page inspection

The workspace sends submitted addresses, decoded QR payloads and saved HTML to the same authenticated service. Cases store a digest and evidence summary. The service never opens the submitted site. Exact URL reputation uses a dated OpenPhish community snapshot. Run `python -m arxai.data.reputation` from backend/ and restart the service to refresh it. A feed miss means unknown. HTML inspection counts forms, password inputs, scripts and frames without rendering the page. Email scans check the first four PNG, JPEG or WebP MIME parts for QR codes (four megapixels per image). A listed QR destination flags the email and its original model decision remains visible.

Analysts can download a case with `GET /v1/scans/{scan_id}/report`. Email body URLs and HTML link targets are checked against the same offline reputation snapshot as standalone URLs.
