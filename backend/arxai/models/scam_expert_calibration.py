"""Scam Expert Calibration Head (ARXAI-703).

Adds a lightweight calibrated logistic regression head on top of the frozen
HF Scam Expert ONNX fraud probability, trained on AR-XAI data to fix
domain shift (external 94.5% recall vs internal 27% recall).
"""

from __future__ import annotations

import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, average_precision_score

from arxai.data.manifest import sha256_file, write_manifest
from arxai.metrics import brier, recall_at_threshold, threshold_at_fpr
from arxai.models.hf_scam_expert import load_scam_expert_bundle, score_scam_expert_batch
from arxai.normalizer import normalize


def _truncate_email(subject: str, body: str, max_chars: int = 1800) -> str:
    subj = (subject or "").strip()
    b = (body or "").strip()
    if len(b) > max_chars:
        head = int(max_chars * 0.72)
        tail = max_chars - head
        b = b[:head] + "\n...\n" + b[-tail:]
    joined = f"{subj}\n{b}".strip() if subj else b
    return normalize(joined)


def train_scam_expert_calibration(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    scam_expert_dir: str | Path,
    artifact_path: str | Path,
    report_path: str | Path,
    seed: int = 13,
) -> dict:
    """Train calibrated logistic regression head on Scam Expert fraud probability."""
    
    scam_bundle = load_scam_expert_bundle(scam_expert_dir)
    if scam_bundle is None:
        raise FileNotFoundError(f"Scam Expert ONNX not found in {scam_expert_dir}")

    print("[ScamExpertCal] Extracting fraud probabilities for train/val/test...")

    # Get fraud probabilities from frozen Scam Expert
    def get_fraud_probs(df):
        subjects = df["subject"].fillna("").tolist()
        bodies = df["body_text"].fillna("").tolist()
        results = score_scam_expert_batch(scam_bundle, subjects, bodies)
        return np.array([r["fraud"] for r in results], dtype=np.float32).reshape(-1, 1)

    X_tr = get_fraud_probs(train_df)
    X_val = get_fraud_probs(val_df)
    X_te = get_fraud_probs(test_df)

    y_tr = (train_df["label"] == "phishing").astype(int).to_numpy()
    y_val = (val_df["label"] == "phishing").astype(int).to_numpy()
    y_te = (test_df["label"] == "phishing").astype(int).to_numpy()

    # Train calibrated logistic regression on fraud probability
    cal_head = LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000, random_state=seed)
    cal_head.fit(X_tr, y_tr)

    # Calibrate threshold on validation at 1% FPR
    val_probs = cal_head.predict_proba(X_val)[:, 1]
    tau, cal_info = threshold_at_fpr(y_val, val_probs, 0.01)

    # Evaluate on test
    te_probs = cal_head.predict_proba(X_te)[:, 1]
    test_res = recall_at_threshold(y_te, te_probs, tau)
    roc = float(roc_auc_score(y_te, te_probs))
    pr = float(average_precision_score(y_te, te_probs))
    bri = brier(te_probs, y_te)

    # Save calibration artifact
    art = Path(artifact_path)
    art.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "format": 1,
        "base_model": "onnx-community/phishing-scam-detector-base-ONNX",
        "calibration_head": cal_head,
        "threshold": float(tau),
        "threshold_01pct": float(threshold_at_fpr(y_val, val_probs, 0.001)[0]),
    }
    joblib.dump(bundle, art, compress=3)

    report = {
        "base_model": "onnx-community/phishing-scam-detector-base-ONNX",
        "counts": {"train": int(len(y_tr)), "val": int(len(y_val)), "test": int(len(y_te))},
        "roc_auc": roc,
        "pr_auc": pr,
        "brier": bri,
        "calibration_1pct": cal_info,
        "test_at_threshold": test_res,
        "model_sha256": sha256_file(str(art)),
    }
    write_manifest(str(report_path), report)
    print(f"[ScamExpertCal] Calibrated! ROC-AUC={roc:.4f}, PR-AUC={pr:.4f}, Recall@1%FPR={test_res['recall']:.4f}, FPR={test_res['fpr']:.4f}")
    return report


def load_scam_expert_calibrated(artifact_path: str | Path, scam_expert_dir: str | Path) -> dict | None:
    """Load calibrated Scam Expert bundle + ONNX base model."""
    art = Path(artifact_path)
    if not art.exists():
        return None
    base = load_scam_expert_bundle(scam_expert_dir)
    if base is None:
        return None
    head = joblib.load(art)
    return {"base": base, "head": head}


def score_scam_expert_calibrated(
    bundle: dict | None,
    subjects: list[str],
    bodies: list[str],
) -> np.ndarray:
    """Score emails with calibrated Scam Expert (fraud probability -> calibrated phishing probability)."""
    if not bundle:
        return np.full(len(bodies), 0.5, dtype=float)
    
    base = bundle["base"]
    head = bundle["head"]
    
    # Get fraud probabilities from frozen base model
    results = score_scam_expert_batch(base, subjects, bodies)
    fraud_probs = np.array([r["fraud"] for r in results], dtype=np.float32).reshape(-1, 1)
    
    # Apply calibration head
    return head["calibration_head"].predict_proba(fraud_probs)[:, 1].astype(float)


def score_scam_expert_calibrated_single(
    bundle: dict | None,
    subject: str,
    body: str,
) -> float | None:
    if not bundle:
        return None
    return float(score_scam_expert_calibrated(bundle, [subject or ""], [body or ""])[0])


if __name__ == "__main__":
    import argparse
    from arxai.models.fusion import train
    from arxai.splits import s2_campaign_grouped
    
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=Path("data/processed/master_emails.parquet"))
    parser.add_argument("--scam-dir", type=Path, default=Path("artifacts/hf_scam_expert_onnx"))
    parser.add_argument("--artifact", type=Path, default=Path("artifacts/scam_expert_calibrated.joblib"))
    parser.add_argument("--report", type=Path, default=Path("artifacts/scam_expert_calibrated.json"))
    parser.add_argument("--seed", type=int, default=13)
    args = parser.parse_args()

    df = pd.read_parquet(args.data)
    df = df[df["label"].isin(["benign", "phishing"])].reset_index(drop=True)
    parts = s2_campaign_grouped(df, args.seed)
    
    train_scam_expert_calibration(
        parts["train"], parts["val"], parts["test"],
        args.scam_dir, args.artifact, args.report, args.seed
    )