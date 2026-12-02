"""Evaluate a frozen model on labelled email text from a separate collection."""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from arxai.data.manifest import sha256_file, write_manifest
from arxai.metrics import clopper_pearson
from arxai.models.fusion import scores


def body_key(body):
    canonical = " ".join(body.casefold().split())
    return hashlib.sha256(canonical.encode()).hexdigest()


def evaluate(holdout, reference, artifact):
    report = json.loads(artifact.with_suffix(".json").read_text(encoding="utf-8"))
    if sha256_file(artifact) != report["model_sha256"]:
        raise ValueError("model checksum mismatch")
    if sha256_file(reference) != report["dataset_sha256"]:
        raise ValueError("reference must match the dataset used to train this model")
    bundle = joblib.load(artifact)
    if bundle["dataset_sha256"] != report["dataset_sha256"]:
        raise ValueError("bundle and report disagree on the development reference")
    if bundle["sklearn"] != sklearn.__version__ or bundle["format"] not in (1, 2):
        raise ValueError("unsupported model bundle")
    training = pd.read_parquet(reference, columns=["body_text"])
    known = set(training.body_text.map(body_key))
    frame = pd.read_csv(holdout, dtype=str, keep_default_na=False)
    required = {"body_text", "label", "source"}
    if not required.issubset(frame):
        raise ValueError(f"missing columns: {sorted(required - set(frame))}")
    if not frame.label.isin(["benign", "phishing"]).all() or not frame.source.str.strip().ne("").all():
        raise ValueError("every row needs a source and an explicit benign/phishing label")
    if "subject" not in frame:
        frame["subject"] = ""
    total = len(frame)
    empty = frame.body_text.str.strip().eq("")
    frame = frame.loc[~empty].copy()
    frame["body_hash"] = frame.body_text.map(body_key)
    overlap = frame.body_hash.isin(known)
    frame = frame.loc[~overlap]
    conflict = frame.groupby("body_hash").label.transform("nunique").gt(1)
    frame = frame.loc[~conflict]
    duplicates = frame.body_hash.duplicated()
    frame = frame.loc[~duplicates].copy()
    if frame.label.nunique() != 2:
        raise ValueError("both classes must survive overlap and duplicate filtering")
    predictions = scores(bundle, frame)
    referral = abs(predictions["text"] - predictions["structure"]) >= bundle["review_threshold"]
    flag = predictions["fusion"] >= bundle["threshold"]
    frame["action"] = np.select([referral, flag], ["review", "flag"], default="below_threshold")
    def summarize(group):
        counts = pd.crosstab(group.label, group.action).reindex(
            index=["phishing", "benign"], columns=["flag", "review", "below_threshold"], fill_value=0)
        metrics = {}
        for name, count, denominator in (
            ("automatic_recall", counts.at["phishing", "flag"], counts.loc["phishing"].sum()),
            ("false_positive_rate", counts.at["benign", "flag"], counts.loc["benign"].sum()),
            ("referral_rate", counts["review"].sum(), len(group)),
        ):
            metrics[name] = None if not denominator else {
                "value": float(count / denominator),
                "binomial_ci95": clopper_pearson(int(count), int(denominator))}
        return {"counts": counts.to_dict(orient="index"), "metrics": metrics}
    branch_results = {}
    for name, branch_scores in predictions.items():
        threshold = report["results"][name]["threshold"]
        decisions = np.where(branch_scores >= threshold, "flag", "below_threshold")
        branch_results[name] = summarize(frame.assign(action=decisions))
    categories = {}
    if "source_category" in frame:
        categories = {name: summarize(part) for name, part in frame.groupby("source_category")}
    return {"by_category": categories, "branches_before_referral": branch_results, "model_sha256": report["model_sha256"], "holdout_sha256": sha256_file(holdout),
            "reference_sha256": report["dataset_sha256"], "input_rows": total,
            "excluded": {"empty": int(empty.sum()), "development_overlap": int(overlap.sum()),
                         "conflicting_labels": int(conflict.sum()), "duplicate": int(duplicates.sum())},
            "eligible": len(frame), "overall": summarize(frame),
            "by_source": {s: summarize(g) for s,g in frame.groupby("source")},
            "scope": "Text-only frozen policy; normalized exact-body overlap checked. Near-duplicate and upstream-source independence require separate audits."}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--holdout", type=Path, required=True)
    p.add_argument("--reference", type=Path, default=Path("data/processed/legacy.parquet"))
    p.add_argument("--artifact", type=Path, default=Path("artifacts/phishguard.joblib"))
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    write_manifest(str(args.out), evaluate(args.holdout, args.reference, args.artifact))
