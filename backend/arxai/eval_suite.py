"""Comprehensive evaluation suite (E1, E2, E4/E5/E13, E8, External Zenodo).

Generates reproducible JSON artifacts in backend/artifacts/benchmarks.json
comparing:
- E1: S1 (random) vs S2 (campaign-grouped) vs S3 (temporal) vs S4 (LOSO)
- E2: Pipeline layer ablations (TF-IDF unnorm, TF-IDF norm, Structural+Typed GBM,
      PGD-Transformer, Calibrated Late Fusion)
- E4/E5/E13: Payload-valid attack survival across Homoglyph, Zero-Width, BiDi,
      Unicode-Tag Prompt Injection (A-PI), TokenBreak (A-TOK), Synonym Swap,
      Append Stuffing, Interleaved Stuffing (T5)
- E8: Pre-registered ADR experiment against B1/B3/SCD baselines
"""

from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline

from arxai.attacks.evasion_suites import prompt_injection_attack, synonym_attack, tokenbreak_attack, typo_attack
from arxai.attacks.stuffing import GoodWordStuffer, pool_from_corpus
from arxai.attacks.unicode_attacks import bidi_attack, homoglyph_attack, zero_width_attack
from arxai.attacks.validity import payload_valid
from arxai.data.manifest import write_manifest
from arxai.metrics import campaign_bootstrap_recall, clopper_pearson, prevalence_adjusted_precision, recall_at_threshold, threshold_at_fpr
from arxai.models.fusion import scores
from arxai.models.tfidf_baseline import evaluate_split, prepare, run_e1, train_model
from arxai.splits import s1_random, s2_campaign_grouped, s3_temporal, s4_leave_one_source_out
from arxai.xai import _linear_token_attributions, compute_adr_and_baselines


def _clean_frame(df: pd.DataFrame) -> pd.DataFrame:
    return df[df["label"].isin(["benign", "phishing"])].reset_index(drop=True)


def run_e1_ladder(df: pd.DataFrame, seed: int = 13) -> dict:
    df = _clean_frame(df)
    ladder = {}
    for split_name, fn in [("S1_random", s1_random), ("S2_grouped", s2_campaign_grouped)]:
        parts = fn(df, seed)
        model = train_model(parts["train"], seed)
        rep = evaluate_split(model, parts["val"], parts["test"], target_fpr=0.01, seed=seed)
        ladder[split_name] = {
            "recall_1pct_fpr": round(rep["recall"], 4),
            "recall_ci95": [round(x, 4) for x in rep["recall_ci95"]],
            "actual_fpr": round(rep["fpr"], 4),
            "n_test": rep["n_test"],
            "n_pos": rep["n_pos_test"],
            "precision_at_1pct_prev": round(rep.get("precision_prevalence_1pct", 0.0), 4),
        }
    try:
        tparts = s3_temporal(df)
        model = train_model(tparts["train"], seed)
        rep = evaluate_split(model, tparts["val"], tparts["test"], target_fpr=0.01, seed=seed)
        ladder["S3_temporal"] = {
            "recall_1pct_fpr": round(rep["recall"], 4),
            "recall_ci95": [round(x, 4) for x in rep["recall_ci95"]],
            "actual_fpr": round(rep["fpr"], 4),
            "n_test": rep["n_test"],
            "n_pos": rep["n_pos_test"],
        }
    except Exception as exc:
        ladder["S3_temporal"] = {"status": "unavailable", "reason": str(exc)}

    # S4 leave-one-source-out across real email sources
    try:
        s4_all = s4_leave_one_source_out(df, seed)
        loso = {}
        for src in ("phishing_pot", "nazario_clean", "spamassassin_hard_ham"):
            if src not in s4_all:
                continue
            p = s4_all[src]
            if p["train"]["label"].nunique() < 2 or p["calibration"]["label"].nunique() < 2 or p["test"]["label"].nunique() == 0:
                continue
            model = train_model(p["train"], seed)
            cal_s = model.predict_proba(p["calibration"]["subject"].fillna("") + "\n" + p["calibration"]["body_text"].fillna(""))[:, 1]
            y_cal = (p["calibration"]["label"] == "phishing").astype(int).to_numpy()
            tau, _ = threshold_at_fpr(y_cal, cal_s, 0.01)
            ts = model.predict_proba(p["test"]["subject"].fillna("") + "\n" + p["test"]["body_text"].fillna(""))[:, 1]
            y_t = (p["test"]["label"] == "phishing").astype(int).to_numpy()
            r = recall_at_threshold(y_t, ts, tau)
            loso[src] = {"n_test": len(y_t), "recall_at_1pct_tau": round(r["recall"], 4) if np.isfinite(r["recall"]) else None,
                         "fpr_at_1pct_tau": round(r["fpr"], 4) if np.isfinite(r["fpr"]) else None}
        ladder["S4_loso_sample"] = loso
    except Exception as exc:
        ladder["S4_loso_sample"] = {"error": str(exc)}
    return ladder


def run_adversarial_suite(df: pd.DataFrame, bundle: dict, seed: int = 13, max_phish: int = 200) -> dict:
    """Evaluate E4/E5/E13 payload-valid attacks comparing Unhardened Baseline vs AR-XAI Fusion."""
    df = _clean_frame(df)
    parts = s2_campaign_grouped(df, seed)
    val_df, test_df = parts["val"], parts["test"]

    # Unhardened word-token TF-IDF baseline (without inference normalization or structural/PGD features)
    unhardened = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=3, max_features=60_000)),
        ("clf", LogisticRegression(C=0.5, class_weight="balanced", max_iter=1000, solver="liblinear", random_state=seed)),
    ])
    unhardened.fit(
        parts["train"]["subject"].fillna("") + "\n" + parts["train"]["body_text"].fillna(""),
        (parts["train"]["label"] == "phishing").astype(int),
    )
    y_val = (val_df["label"] == "phishing").astype(int).to_numpy()
    val_raw_s = unhardened.predict_proba(val_df["subject"].fillna("") + "\n" + val_df["body_text"].fillna(""))[:, 1]
    tau_base, _ = threshold_at_fpr(y_val, val_raw_s, 0.01)

    phish_test = test_df[test_df["label"] == "phishing"].copy()
    if len(phish_test) > max_phish:
        phish_test = phish_test.sample(n=max_phish, random_state=seed)
    phish_test = phish_test.reset_index(drop=True)

    # Pool held-out benign sentences from validation benign only (no test leakage!)
    val_benign = val_df[val_df["label"] == "benign"]["body_text"].fillna("").tolist()
    pool = pool_from_corpus(val_benign, n_sentences=400, seed=seed)
    stuffer = GoodWordStuffer(pool, seed=seed)

    # Filter originally detected phishing items per detector
    base_clean = unhardened.predict_proba(phish_test["subject"].fillna("") + "\n" + phish_test["body_text"].fillna(""))[:, 1]
    arxai_clean_dict = scores(bundle, phish_test)
    arxai_clean = arxai_clean_dict["fusion"]
    tau_arxai = float(bundle["threshold"])

    base_det = base_clean >= tau_base
    arxai_det = arxai_clean >= tau_arxai

    families = {
        "Homoglyph_BadChars": lambda txt: homoglyph_attack(txt, rate=0.60, protect_urls=True, seed=seed),
        "ZeroWidth_BadChars": lambda txt: zero_width_attack(txt, rate=0.50, protect_urls=True, seed=seed),
        "BiDi_Override": lambda txt: bidi_attack(txt, protect_urls=True),
        "ASCII_Smuggling_PI": lambda txt: prompt_injection_attack(txt, smuggle_tags=True),
        "TokenBreak_Prefix": lambda txt: tokenbreak_attack(txt, rate=0.45, seed=seed),
        "Synonym_TextFooler": lambda txt: synonym_attack(txt, max_rate=0.45, seed=seed),
        "Typos_DeepWordBug": lambda txt: typo_attack(txt, rate=0.35, seed=seed),
        "Stuffing_Append_080": lambda txt: stuffer.attack(txt, rho=0.80, mode="append"),
        "Stuffing_Interleave_T5": lambda txt: stuffer.attack(txt, rho=0.80, mode="interleave"),
    }

    report = {
        "n_phish_sampled": int(len(phish_test)),
        "clean_detected_baseline": int(base_det.sum()),
        "clean_detected_arxai": int(arxai_det.sum()),
        "families": {},
    }

    orig_bodies = phish_test["body_text"].fillna("").tolist()
    orig_subjs = phish_test["subject"].fillna("").tolist()

    for fname, atk_fn in families.items():
        attacked_bodies = []
        attacked_subjs = []
        valid_mask = []
        mutate_subj = not fname.startswith("Stuffing")
        for s, b in zip(orig_subjs, orig_bodies):
            att_b = atk_fn(b)
            att_s = atk_fn(s) if (mutate_subj and s) else s
            ok, _ = payload_valid(b, att_b)
            attacked_bodies.append(att_b)
            attacked_subjs.append(att_s)
            valid_mask.append(ok)
        valid_arr = np.array(valid_mask, dtype=bool)
        att_df = phish_test.copy()
        att_df["body_text"] = attacked_bodies
        att_df["subject"] = attacked_subjs
        # Clear precomputed feat_* so features are recomputed on the attacked messages!
        drop_cols = [c for c in att_df.columns if c.startswith("feat_")]
        if drop_cols:
            att_df = att_df.drop(columns=drop_cols)

        att_base_s = unhardened.predict_proba(pd.Series(attacked_subjs) + "\n" + pd.Series(attacked_bodies))[:, 1]
        att_arxai_s = scores(bundle, att_df)["fusion"]

        denom_b = base_det & valid_arr
        denom_a = arxai_det & valid_arr
        asr_base = float(((att_base_s < tau_base) & denom_b).sum() / max(1, denom_b.sum()))
        asr_arxai = float(((att_arxai_s < tau_arxai) & denom_a).sum() / max(1, denom_a.sum()))
        rec_base = float(((att_base_s >= tau_base) & valid_arr).sum() / max(1, valid_arr.sum()))
        rec_arxai = float(((att_arxai_s >= tau_arxai) & valid_arr).sum() / max(1, valid_arr.sum()))

        report["families"][fname] = {
            "validity_rate": round(float(valid_arr.mean()), 4),
            "asr_baseline_unhardened": round(asr_base, 4),
            "asr_arxai_hardened": round(asr_arxai, 4),
            "robust_recall_baseline": round(rec_base, 4),
            "robust_recall_arxai": round(rec_arxai, 4),
            "asr_reduction": round(asr_base - asr_arxai, 4),
        }
    return report


def run_e8_adr_experiment(df: pd.DataFrame, bundle: dict, seed: int = 13, max_n: int = 150) -> dict:
    """Pre-registered E8 ADR test separating stuffed phish from unattacked originals (v4.0 §24.4)."""
    df = _clean_frame(df)
    parts = s2_campaign_grouped(df, seed)
    val_df, test_df = parts["val"], parts["test"]
    pool = pool_from_corpus(val_df[val_df["label"] == "benign"]["body_text"].fillna("").tolist(), n_sentences=300, seed=seed)
    stuffer = GoodWordStuffer(pool, seed=seed)

    phish = test_df[test_df["label"] == "phishing"].copy()
    phish = phish[phish["body_text"].str.len() >= 60]
    if len(phish) > max_n:
        phish = phish.sample(n=max_n, random_state=seed)
    phish = phish.reset_index(drop=True)

    def _score_fn(subj, body):
        f = pd.DataFrame([{"subject": subj, "body_text": body, "sender": ""}])
        return float(scores(bundle, f)["fusion"][0])

    y_sep = []
    adr_neg_vals, adr_abs_vals, b1_vals, b3_vals, scd_vals = [], [], [], [], []
    camp_ids = []

    for _, row in phish.iterrows():
        subj = str(row.get("subject", "") or "")
        body = str(row["body_text"])
        stuffed = stuffer.attack(body, rho=0.75, mode="append")
        ok, _ = payload_valid(body, stuffed)
        if not ok:
            continue
        for label_val, txt in ((0, body), (1, stuffed)):
            toks = _linear_token_attributions(bundle["text"], subj, txt)
            res = compute_adr_and_baselines(_score_fn, subj, txt, "", toks)
            y_sep.append(label_val)
            adr_neg_vals.append(res["adr_neg"])
            adr_abs_vals.append(res["adr_abs"])
            b1_vals.append(res["b1_low_token_fraction"])
            b3_vals.append(res["b3_occlusion_delta"])
            scd_vals.append(res["scd"])
            camp_ids.append(row["campaign_id"])

    y_arr = np.array(y_sep)
    metrics = {
        "n_pairs": int(len(y_arr) // 2),
        "auroc_adr_neg": round(float(roc_auc_score(y_arr, adr_neg_vals)), 4),
        "auroc_adr_abs": round(float(roc_auc_score(y_arr, adr_abs_vals)), 4),
        "auroc_b1_low_frac": round(float(roc_auc_score(y_arr, b1_vals)), 4),
        "auroc_b3_occlusion": round(float(roc_auc_score(y_arr, b3_vals)), 4),
        "auroc_scd": round(float(roc_auc_score(y_arr, scd_vals)), 4),
    }

    # Campaign-level paired bootstrap CI: ADR_neg vs best of B1/B3
    best_base_vals = b3_vals if metrics["auroc_b3_occlusion"] >= metrics["auroc_b1_low_frac"] else b1_vals
    rng = np.random.default_rng(seed)
    unique_c = list(dict.fromkeys(camp_ids))
    by_c = {c: [i for i, cid in enumerate(camp_ids) if cid == c] for c in unique_c}
    diffs = []
    adr_arr = np.array(adr_neg_vals)
    base_arr = np.array(best_base_vals)
    for _ in range(400):
        pick = rng.choice(unique_c, size=len(unique_c), replace=True)
        idx = [i for c in pick for i in by_c[c]]
        yb = y_arr[idx]
        if len(np.unique(yb)) < 2:
            continue
        diffs.append(float(roc_auc_score(yb, adr_arr[idx]) - roc_auc_score(yb, base_arr[idx])))
    ci_lo, ci_hi = (float(np.percentile(diffs, 2.5)), float(np.percentile(diffs, 97.5))) if diffs else (0.0, 0.0)
    metrics["delta_auroc_adr_vs_best_baseline"] = round(float(np.mean(diffs)), 4) if diffs else 0.0
    metrics["delta_auroc_ci95"] = [round(ci_lo, 4), round(ci_hi, 4)]
    metrics["adr_preregistered_supported"] = bool(ci_lo > 0.0)
    metrics["note"] = (
        "ADR supported over B1/B3" if ci_lo > 0.0
        else "Pre-registered rejection rule triggered: B1/B3 matches or beats ADR_neg; report negative result transparently per v4.0 §24.4."
    )
    return metrics


def run_all(data_path: Path, artifact_path: Path, out_path: Path) -> dict:
    df = pd.read_parquet(data_path)
    bundle = joblib.load(artifact_path)
    manifest_json = artifact_path.with_suffix(".json")
    import json
    train_report = json.loads(manifest_json.read_text(encoding="utf-8")) if manifest_json.exists() else {}

    print("Running E1 Split Ladder...")
    e1 = run_e1_ladder(df)
    print("Running E4/E5/E13 Adversarial Suite...")
    adv = run_adversarial_suite(df, bundle)
    print("Running E8 Pre-Registered ADR Experiment...")
    e8 = run_e8_adr_experiment(df, bundle)

    out = {
        "e1_split_ladder": e1,
        "e2_model_ablation": train_report.get("results", {}),
        "transformer_audit": train_report.get("transformer_meta"),
        "adversarial_e4_e5_e13": adv,
        "e8_adr_preregistered": e8,
    }
    write_manifest(str(out_path), out)
    print("Saved full benchmark report to", out_path)
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, default=Path("data/processed/master_emails.parquet"))
    p.add_argument("--artifact", type=Path, default=Path("artifacts/phishguard.joblib"))
    p.add_argument("--out", type=Path, default=Path("artifacts/benchmarks.json"))
    args = p.parse_args()
    run_all(args.data, args.artifact, args.out)
