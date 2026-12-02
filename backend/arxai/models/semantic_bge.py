"""Separate BGE-Small Dense Semantic Embedding Model (ONNX INT8, ARXAI-701).

Uses `Qdrant/bge-small-en-v1.5-onnx-Q` offline to extract 384-d normalized semantic
vectors for every normalized email, then fits a dedicated calibrated dual-head
(`LogisticRegression` + regularized `MLPClassifier`) saved separately to
`artifacts/semantic_bge.joblib`. Kept independent from TF-IDF, LightGBM, PGD-BERT,
and HF Scam Expert so multi-architecture performance can be inspected per model.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import onnxruntime as ort
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neural_network import MLPClassifier
from transformers import AutoTokenizer

from arxai.data.manifest import sha256_file, write_manifest
from arxai.metrics import brier, recall_at_threshold, threshold_at_fpr
from arxai.normalizer import normalize

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")


def _format_text(subject: str, body: str, max_chars: int = 2000) -> str:
    subj = (subject or "").strip()
    b = (body or "").strip()
    if len(b) > max_chars:
        head = int(max_chars * 0.72)
        tail = max_chars - head
        b = b[:head] + "\n...\n" + b[-tail:]
    joined = f"{subj}\n{b}".strip() if subj else b
    return normalize(joined)


def load_bge_encoder(encoder_dir: str | Path) -> dict[str, Any] | None:
    """Load local offline BGE-small quantized ONNX encoder + tokenizer."""
    d = Path(encoder_dir)
    onnx_path = d / "model_optimized.onnx"
    if not onnx_path.exists():
        return None
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.intra_op_num_threads = min(6, os.cpu_count() or 4)
    opts.inter_op_num_threads = 1
    session = ort.InferenceSession(str(onnx_path), opts, providers=["CPUExecutionProvider"])
    tokenizer = AutoTokenizer.from_pretrained(str(d), local_files_only=True)
    return {
        "encoder_dir": str(d),
        "session": session,
        "tokenizer": tokenizer,
        "input_names": {i.name for i in session.get_inputs()},
    }


def embed_bge_texts(
    encoder: dict[str, Any],
    subjects: list[str],
    bodies: list[str],
    max_length: int = 160,
    batch_size: int = 24,
    show_progress: bool = False,
) -> np.ndarray:
    """Compute L2-normalized 384-d CLS semantic embeddings offline (length-sorted batches)."""
    texts = [_format_text(s, b) for s, b in zip(subjects, bodies)]
    n = len(texts)
    if n == 0:
        return np.zeros((0, 384), dtype=np.float32)

    tok = encoder["tokenizer"]
    sess = encoder["session"]
    in_names = encoder["input_names"]

    # Single-sample fast path
    if n == 1:
        enc = tok(texts, padding=True, truncation=True, max_length=max_length, return_tensors="np")
        feed = {k: v.astype(np.int64) for k, v in enc.items() if k in in_names}
        cls_vec = sess.run(None, feed)[0][:, 0, :].astype(np.float32)
        norms = np.linalg.norm(cls_vec, axis=1, keepdims=True)
        return (cls_vec / np.maximum(norms, 1e-12)).astype(np.float32)

    # Sort by length to minimize attention padding overhead on CPU, then restore order
    order = sorted(range(n), key=lambda idx: len(texts[idx]))
    out = np.empty((n, 384), dtype=np.float32)
    done = 0
    for i in range(0, n, batch_size):
        chunk_idx = order[i : i + batch_size]
        batch = [texts[idx] for idx in chunk_idx]
        enc = tok(batch, padding=True, truncation=True, max_length=max_length, return_tensors="np")
        feed = {k: v.astype(np.int64) for k, v in enc.items() if k in in_names}
        hidden = sess.run(None, feed)[0]
        cls_vec = hidden[:, 0, :].astype(np.float32)
        norms = np.linalg.norm(cls_vec, axis=1, keepdims=True)
        normed = cls_vec / np.maximum(norms, 1e-12)
        for j, orig_idx in enumerate(chunk_idx):
            out[orig_idx] = normed[j]
        done += len(chunk_idx)
        if show_progress and (i == 0 or (i // batch_size) % 80 == 0 or done >= n):
            print(f"  [BGE] Embedded {done}/{n}", flush=True)
    return out


def train_semantic_bge(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    encoder_dir: str | Path,
    artifact_path: str | Path,
    report_path: str | Path,
    seed: int = 13,
) -> dict[str, Any]:
    """Train separate BGE-small semantic phishing head over normalized email embeddings."""
    encoder = load_bge_encoder(encoder_dir)
    if encoder is None:
        raise FileNotFoundError(f"BGE encoder not found in {encoder_dir}")

    y_tr = (train_df["label"] == "phishing").astype(int).to_numpy()
    y_val = (val_df["label"] == "phishing").astype(int).to_numpy()
    y_te = (test_df["label"] == "phishing").astype(int).to_numpy()

    print("[BGE] Encoding train/val/test semantic embeddings...", flush=True)
    cache_path = Path(artifact_path).parent / ".bge_emb_cache.npz"
    import hashlib
    sig = hashlib.sha256(
        f"{len(train_df)}:{len(val_df)}:{len(test_df)}:"
        f"{train_df['id'].iloc[0] if 'id' in train_df and len(train_df) else ''}:"
        f"{train_df['id'].iloc[-1] if 'id' in train_df and len(train_df) else ''}".encode("utf-8")
    ).hexdigest()[:16]
    if cache_path.exists():
        try:
            z = np.load(cache_path, allow_pickle=False)
            if str(z.get("sig", "")) == sig:
                X_tr, X_val, X_te = z["X_tr"], z["X_val"], z["X_te"]
                print(f"[BGE] Reused cached 384-d embeddings ({sig})!", flush=True)
            else:
                raise ValueError("sig mismatch")
        except Exception:
            X_tr = embed_bge_texts(encoder, train_df["subject"].fillna("").tolist(), train_df["body_text"].fillna("").tolist(), show_progress=True)
            X_val = embed_bge_texts(encoder, val_df["subject"].fillna("").tolist(), val_df["body_text"].fillna("").tolist())
            X_te = embed_bge_texts(encoder, test_df["subject"].fillna("").tolist(), test_df["body_text"].fillna("").tolist())
            np.savez_compressed(cache_path, sig=sig, X_tr=X_tr, X_val=X_val, X_te=X_te)
    else:
        X_tr = embed_bge_texts(encoder, train_df["subject"].fillna("").tolist(), train_df["body_text"].fillna("").tolist(), show_progress=True)
        X_val = embed_bge_texts(encoder, val_df["subject"].fillna("").tolist(), val_df["body_text"].fillna("").tolist())
        X_te = embed_bge_texts(encoder, test_df["subject"].fillna("").tolist(), test_df["body_text"].fillna("").tolist())
        np.savez_compressed(cache_path, sig=sig, X_tr=X_tr, X_val=X_val, X_te=X_te)

    lr_head = LogisticRegression(C=1.5, max_iter=1500, class_weight="balanced", random_state=seed)
    lr_head.fit(X_tr, y_tr)

    mlp_head = MLPClassifier(
        hidden_layer_sizes=(128, 32),
        alpha=0.08,
        learning_rate_init=1.5e-3,
        batch_size=128,
        max_iter=45,
        early_stopping=True,
        validation_fraction=0.1,
        n_iter_no_change=6,
        random_state=seed,
    )
    mlp_head.fit(X_tr, y_tr)

    def _pair(emb: np.ndarray) -> np.ndarray:
        return np.column_stack([
            lr_head.predict_proba(emb)[:, 1],
            mlp_head.predict_proba(emb)[:, 1],
        ])

    stacker = LogisticRegression(C=0.5, random_state=seed)
    stacker.fit(_pair(X_val), y_val)

    val_p = stacker.predict_proba(_pair(X_val))[:, 1]
    te_p = stacker.predict_proba(_pair(X_te))[:, 1]

    tau, cal_info = threshold_at_fpr(y_val, val_p, 0.01)
    test_res = recall_at_threshold(y_te, te_p, tau)
    roc = float(roc_auc_score(y_te, te_p))
    pr = float(average_precision_score(y_te, te_p))
    bri = brier(te_p, y_te)

    art = Path(artifact_path)
    art.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "format": 1,
        "encoder_name": "Qdrant/bge-small-en-v1.5-onnx-Q",
        "lr_head": lr_head,
        "mlp_head": mlp_head,
        "stacker": stacker,
        "threshold": float(tau),
    }
    joblib.dump(bundle, art, compress=3)

    report = {
        "encoder_name": "Qdrant/bge-small-en-v1.5-onnx-Q",
        "dim": 384,
        "counts": {"train": int(len(y_tr)), "val": int(len(y_val)), "test": int(len(y_te))},
        "roc_auc": roc,
        "pr_auc": pr,
        "brier": bri,
        "calibration_1pct": cal_info,
        "test_at_threshold": test_res,
        "model_sha256": sha256_file(str(art)),
    }
    write_manifest(str(report_path), report)
    print(f"[BGE] Separate semantic_bge trained! ROC-AUC={roc:.4f}, PR-AUC={pr:.4f}, Recall={test_res['recall']:.4f}, FPR={test_res['fpr']:.4f}")
    return report


def load_semantic_bge_bundle(artifact_path: str | Path, encoder_dir: str | Path) -> dict[str, Any] | None:
    """Load trained BGE semantic classifier + ONNX encoder."""
    art = Path(artifact_path)
    if not art.exists():
        return None
    enc = load_bge_encoder(encoder_dir)
    if enc is None:
        return None
    head = joblib.load(art)
    return {"head": head, "encoder": enc}


def score_semantic_bge_batch(
    bundle: dict[str, Any] | None,
    subjects: list[str],
    bodies: list[str],
) -> np.ndarray:
    """Score normalized emails with the standalone BGE semantic model."""
    if not bundle:
        return np.full(len(bodies), 0.5, dtype=float)
    emb = embed_bge_texts(bundle["encoder"], subjects, bodies)
    head = bundle["head"]
    pair = np.column_stack([
        head["lr_head"].predict_proba(emb)[:, 1],
        head["mlp_head"].predict_proba(emb)[:, 1],
    ])
    return head["stacker"].predict_proba(pair)[:, 1].astype(float)


def score_semantic_bge(bundle: dict[str, Any] | None, subject: str, body: str) -> float | None:
    if not bundle:
        return None
    return float(score_semantic_bge_batch(bundle, [subject or ""], [body or ""])[0])
