"""BGE Semantic Model Threshold Recalibration (ARXAI-704).

Recalibrates the standalone BGE-Small model's operating threshold to
improve recall at 1% FPR. Current tau=0.982 is extreme and hurts recall.
"""

from __future__ import annotations

import argparse
import joblib
import numpy as np
import pandas as pd
from pathlib import Path

from arxai.data.manifest import sha256_file, write_manifest
from arxai.metrics import recall_at_threshold, threshold_at_fpr
from arxai.models.semantic_bge import load_semantic_bge_bundle, score_semantic_bge_batch
from arxai.splits import s2_campaign_grouped


def recalibrate_bge_threshold(
    data_path: Path,
    bge_artifact: Path,
    bge_encoder_dir: Path,
    out_artifact: Path,
    out_report: Path,
    seed: int = 13,
) -> dict:
    """Recalibrate BGE threshold on S2 validation set."""
    
    df = pd.read_parquet(data_path)
    df = df[df["label"].isin(["benign", "phishing"])].reset_index(drop=True)
    parts = s2_campaign_grouped(df, seed)
    
    bundle = load_semantic_bge_bundle(bge_artifact, bge_encoder_dir)
    if bundle is None:
        raise FileNotFoundError(f"BGE bundle not found at {bge_artifact}")

    print("[BGE Recal] Scoring val/test with existing BGE head...")
    
    val_subjs = parts["val"]["subject"].fillna("").tolist()
    val_bods = parts["val"]["body_text"].fillna("").tolist()
    val_probs = score_semantic_bge_batch(bundle, val_subjs, val_bods)
    y_val = (parts["val"]["label"] == "phishing").astype(int).to_numpy()

    te_subjs = parts["test"]["subject"].fillna("").tolist()
    te_bods = parts["test"]["body_text"].fillna("").tolist()
    te_probs = score_semantic_bge_batch(bundle, te_subjs, te_bods)
    y_te = (parts["test"]["label"] == "phishing").astype(int).to_numpy()

    # Find threshold at 1% FPR on validation
    tau_1pct, cal_info = threshold_at_fpr(y_val, val_probs, 0.01)
    tau_01pct, cal_info_01 = threshold_at_fpr(y_val, val_probs, 0.001)

    # Evaluate on test
    test_res = recall_at_threshold(y_te, te_probs, tau_1pct)
    test_res_01 = recall_at_threshold(y_te, te_probs, tau_01pct)

    print(f"[BGE Recal] Old tau: {bundle['head']['threshold']:.4f}")
    print(f"[BGE Recal] New tau@1%FPR: {tau_1pct:.4f}, tau@0.1%FPR: {tau_01pct:.4f}")
    print(f"[BGE Recal] Test recall@1%FPR: {test_res['recall']:.4f}, FPR: {test_res['fpr']:.4f}")

    # Update head with new thresholds (encoder loaded separately at inference)
    head = bundle["head"]
    head["threshold"] = float(tau_1pct)
    head["threshold_01pct"] = float(tau_01pct)
    
    out_artifact.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(head, out_artifact, compress=3)

    report = {
        "encoder_name": head.get("encoder_name", "Qdrant/bge-small-en-v1.5-onnx-Q"),
        "dim": head.get("dim", 384),
        "old_threshold": float(bundle["head"]["threshold"]),
        "new_threshold_1pct": float(tau_1pct),
        "new_threshold_01pct": float(tau_01pct),
        "calibration_1pct": cal_info,
        "calibration_01pct": cal_info_01,
        "test_at_1pct_threshold": test_res,
        "test_at_01pct_threshold": test_res_01,
        "model_sha256": sha256_file(str(out_artifact)),
    }
    write_manifest(str(out_report), report)
    print(f"[BGE Recal] Saved recalibrated model to {out_artifact}")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=Path("data/processed/master_emails.parquet"))
    parser.add_argument("--bge-artifact", type=Path, default=Path("artifacts/semantic_bge.joblib"))
    parser.add_argument("--bge-encoder", type=Path, default=Path("artifacts/bge_small_onnx"))
    parser.add_argument("--out-artifact", type=Path, default=Path("artifacts/semantic_bge_recalibrated.joblib"))
    parser.add_argument("--out-report", type=Path, default=Path("artifacts/semantic_bge_recalibrated.json"))
    parser.add_argument("--seed", type=int, default=13)
    args = parser.parse_args()

    recalibrate_bge_threshold(
        args.data, args.bge_artifact, args.bge_encoder,
        args.out_artifact, args.out_report, args.seed
    )