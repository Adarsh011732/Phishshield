"""Measure evidence loss on development campaigns and compare review policies."""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import log_loss
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from arxai.data.manifest import sha256_file, write_manifest
from arxai.metrics import threshold_at_fpr
from arxai.models.fusion import scores
from arxai.splits import s2_campaign_grouped


def inputs(pred, frame, threshold):
    return np.column_stack((abs(pred["fusion"] - threshold),
                            abs(pred["text"] - pred["structure"]),
                            frame.subject.str.strip().ne("").astype(int),
                            np.log1p(frame.body_text.str.len())))


def views(frame):
    yield "full", frame
    yield "without_subject", frame.assign(subject="")
    yield "short_body", frame.assign(body_text=frame.body_text.str.slice(0, 160))
    yield "short_body_without_subject", frame.assign(subject="", body_text=frame.body_text.str.slice(0, 160))


def run(reference, artifact, out):
    bundle = joblib.load(artifact)
    if sha256_file(reference) != bundle["dataset_sha256"]:
        raise ValueError("model and reference mismatch")
    ref_df = pd.read_parquet(reference)
    if "spam" in ref_df["label"].values:
        ref_df = ref_df[ref_df["label"].isin(["benign", "phishing"])].reset_index(drop=True)
    parts = s2_campaign_grouped(ref_df, seed=13)
    # The base predictor never trained on these groups. Keep policy fit and tuning separate.
    val = parts["val"]
    ids = val.campaign_id.drop_duplicates().sample(frac=1, random_state=41).tolist()
    fit = val[val.campaign_id.isin(ids[:len(ids)//2])]
    tune = val[~val.campaign_id.isin(fit.campaign_id)]
    def collect(frame):
        x, y = [], []
        for _, view in views(frame):
            pred = scores(bundle, view)
            x.append(inputs(pred, view, bundle["threshold"]))
            y.append((pred["fusion"] >= bundle["threshold"]) != view.label.eq("phishing"))
        return np.vstack(x), np.concatenate(y)
    x, y = collect(fit)
    calibration, _ = collect(tune)
    cached_test = [(vname, view, scores(bundle, view)) for vname, view in views(parts["test"])]
    reports = {}
    for name, width in (("margin", 1), ("margin_disagreement", 2), ("evidence_aware", 4)):
        gate = make_pipeline(StandardScaler(), LogisticRegression(random_state=41))
        gate.fit(x[:, :width], y)
        p = gate.predict_proba(calibration[:, :width])[:, 1]
        tau, _ = threshold_at_fpr(np.zeros(len(p)), p, 0.05)
        rows = {}
        for vname, view, pred in cached_test:
            f = inputs(pred, view, bundle["threshold"])
            err = gate.predict_proba(f[:, :width])[:, 1]
            referred = err >= tau
            provisional = pred["fusion"] >= bundle["threshold"]
            flag = provisional & ~referred
            pos = view.label.eq("phishing").to_numpy()
            rows[vname] = {"n": len(pos), "positives": int(pos.sum()), "benign": int((~pos).sum()),
                           "true_flags": int((flag & pos).sum()), "false_flags": int((flag & ~pos).sum()),
                           "reviews": int(referred.sum()), "risk_log_loss": float(log_loss(provisional != pos, err, labels=[0,1]))}
        reports[name] = {"review_threshold": tau, "views": rows}
    write_manifest(str(out), {"models": reports, "model_sha256": sha256_file(artifact),
                   "policy_fit_groups": fit.campaign_id.nunique(), "policy_tune_groups": tune.campaign_id.nunique(),
                   "scope": "Exploratory development analysis. Paired views reuse messages; the published base flag threshold was previously calibrated on the full validation fold. No independent confirmation."})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path("data/processed/legacy.parquet"))
    parser.add_argument("--artifact", type=Path, default=Path("artifacts/phishguard.joblib"))
    parser.add_argument("--out", type=Path, default=Path("artifacts/evidence_views.json"))
    args = parser.parse_args()
    run(args.data, args.artifact, args.out)
