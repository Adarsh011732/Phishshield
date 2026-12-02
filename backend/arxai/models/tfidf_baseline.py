"""TF-IDF word+char n-gram logistic regression baseline (E1, ARXAI-201).

The baseline every other model must beat (v4.0 section 23.1). Trained on
raw text (normalisation is an inference-time defence, not a training
transform - see arxai.normalizer docstring).

Protocol discipline:
- trains on "phishing" vs "benign" rows; "spam" rows are DROPPED by
  default (spam corpora are never phishing positives - doc 6 section
  4.7);
- threshold is selected on validation at the target FPR and frozen
  before touching test (v4.0 section 25.2);
- recall at the frozen threshold is reported with Clopper-Pearson
  intervals and a campaign-level bootstrap.

CLI (E1 quickstart):
    python -m arxai.models.tfidf_baseline --data data/processed/dataset.parquet \
        --split s2 --fpr 0.01 --seed 13
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from arxai.campaigns import assign_campaign_ids
from arxai.metrics import (
    brier,
    campaign_bootstrap_recall,
    ece,
    prevalence_adjusted_precision,
    recall_at_threshold,
    threshold_at_fpr,
)
from arxai.splits import make_splits

SEED = 13


def _text(df: pd.DataFrame) -> pd.Series:
    return (df["subject"].fillna("") + "\n" + df["body_text"].fillna(""))


def build_pipeline(seed: int = SEED) -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True,
                                 min_df=2, max_features=100_000)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                 min_df=2, max_features=200_000)),
    ])
    clf = LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000,
                             solver="liblinear", random_state=seed)
    return Pipeline([("features", features), ("clf", clf)])


def prepare(df: pd.DataFrame, drop_spam: bool = True
            ) -> tuple[pd.DataFrame, np.ndarray, int]:
    """Apply label discipline; returns (frame, binary labels, dropped_spam)."""
    if not df["label"].isin(["phishing", "benign", "spam"]).all():
        raise ValueError("unrecognized or missing email label")
    work = df.copy()
    dropped = 0
    if drop_spam and (work["label"] == "spam").any():
        dropped = int((work["label"] == "spam").sum())
        work = work[work["label"] != "spam"]
    y = (work["label"] == "phishing").astype(int).to_numpy()
    return work, y, dropped


def train_model(train_df: pd.DataFrame, seed: int = SEED) -> Pipeline:
    model = build_pipeline(seed)
    model.fit(_text(train_df), (train_df["label"] == "phishing").astype(int))
    return model


def evaluate_split(model: Pipeline, val_df: pd.DataFrame, test_df: pd.DataFrame,
                   target_fpr: float = 0.01, seed: int = SEED,
                   prevalence: float = 0.01) -> dict:
    """Freeze tau on validation, report test recall at tau with intervals."""
    val_scores = model.predict_proba(_text(val_df))[:, 1]
    test_scores = model.predict_proba(_text(test_df))[:, 1]
    y_val = (val_df["label"] == "phishing").astype(int).to_numpy()
    y_test = (test_df["label"] == "phishing").astype(int).to_numpy()

    tau, tau_info = threshold_at_fpr(y_val, val_scores, target_fpr)
    report: dict = {"threshold": tau_info,
                    **recall_at_threshold(y_test, test_scores, tau)}

    if "campaign_id" in test_df.columns and test_df["campaign_id"].nunique() > 1:
        report["campaign_bootstrap"] = campaign_bootstrap_recall(
            y_test, test_scores, test_df["campaign_id"].to_numpy(), tau, seed=seed)

    # calibration (test side, reported for honesty; recalibration happens
    # on validation-time-ordered data per v4.0 section 25.1)
    report["ece_test"] = ece(test_scores, y_test)
    report["brier_test"] = brier(test_scores, y_test)
    if "fpr" in report and np.isfinite(report["fpr"]):
        report["precision_prevalence_1pct"] = prevalence_adjusted_precision(
            report["recall"], report["fpr"], prevalence)
    report["n_test"] = int(len(test_df))
    report["n_pos_test"] = int(y_test.sum())
    return report


def run_e1(data_path: str, split_name: str = "s2", target_fpr: float = 0.01,
           seed: int = SEED, save_model: str | None = None,
           holdout_source: str | None = None) -> dict:
    """One E1 cell: load data -> split -> train -> evaluate at fixed FPR."""
    df = pd.read_parquet(data_path)
    if "campaign_id" not in df.columns:
        df = assign_campaign_ids(df)

    splits = make_splits(df, which=split_name, seed=seed)
    chosen = splits.get(split_name)
    if not chosen:
        raise SystemExit(f"split '{split_name}' unavailable (temporal may be "
                         "rejected when dates are missing - use s2)")

    calibration_key = "val"
    if split_name == "s4":
        if holdout_source not in chosen:
            raise ValueError(f"choose a held-out source from {sorted(chosen)}")
        chosen = chosen[holdout_source]
        calibration_key = "calibration"
    elif holdout_source is not None:
        raise ValueError("holdout_source applies only to s4")

    train_df, _, dropped_spam = prepare(chosen["train"])
    val_df, _, _ = prepare(chosen[calibration_key])
    test_df, y_test, _ = prepare(chosen["test"])
    train_pos = int((train_df["label"] == "phishing").sum())
    train_neg = int((train_df["label"] == "benign").sum())
    if train_pos == 0 or train_neg == 0:
        raise SystemExit("training split lacks one of the classes after label "
                         "discipline; check corpus composition")

    # attach labels back for evaluate_split's own preparation
    chosen["train"] = train_df
    chosen[calibration_key] = val_df
    chosen["test"] = test_df

    model = train_model(train_df, seed)
    report = evaluate_split(model, val_df, test_df, target_fpr=target_fpr,
                            seed=seed)
    report["meta"] = {
        "split": split_name, "holdout_source": holdout_source, "target_fpr": target_fpr, "seed": seed,
        "n_train": int(len(train_df)), "n_val": int(len(chosen["val"])), "n_calibration": int(len(val_df)),
        "spam_rows_dropped_train": dropped_spam,
        "label_counts_train": {k: int(v) for k, v in
                               train_df["label"].value_counts().items()},
    }
    if save_model:
        joblib.dump(model, save_model)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="E1 TF-IDF baseline")
    parser.add_argument("--data", required=True, help="parquet dataset path")
    parser.add_argument("--split", default="s2", choices=["s1", "s2", "s3", "s4"])
    parser.add_argument("--holdout-source", help="source to evaluate with S4")
    parser.add_argument("--fpr", type=float, default=0.01)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--save-model", default=None)
    parser.add_argument("--out", default=None, help="write JSON report here")
    args = parser.parse_args()

    report = run_e1(args.data, args.split, args.fpr, args.seed, args.save_model, args.holdout_source)
    rendered = json.dumps(report, indent=2, default=str)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(rendered)
    print(rendered)


if __name__ == "__main__":
    main()
