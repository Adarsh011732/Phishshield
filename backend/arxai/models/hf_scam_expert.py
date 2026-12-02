"""Separate Pretrained Phishing/Scam Expert Model (ONNX INT8, ARXAI-702).

Wraps `onnx-community/phishing-scam-detector-base-ONNX` (`model_int8.onnx`),
which predicts 3 classes offline: legitimate (0), spam (1), fraud (2).
Kept completely separate from TF-IDF, LightGBM, PGD-BERT, and BGE-Semantic so
operators can inspect every specialized detector independently in the HUD & API.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from transformers import AutoTokenizer

from arxai.normalizer import normalize

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")


def _truncate_email(subject: str, body: str, max_chars: int = 1800) -> str:
    subj = (subject or "").strip()
    b = (body or "").strip()
    if len(b) > max_chars:
        head = int(max_chars * 0.72)
        tail = max_chars - head
        b = b[:head] + "\n...\n" + b[-tail:]
    joined = f"{subj}\n{b}".strip() if subj else b
    return normalize(joined)


def load_scam_expert_bundle(model_dir: str | Path) -> dict[str, Any] | None:
    """Load local offline ONNX INT8 phishing/scam expert model + tokenizer."""
    d = Path(model_dir)
    onnx_path = d / "model_int8.onnx"
    if not onnx_path.exists():
        return None
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.intra_op_num_threads = min(6, os.cpu_count() or 4)
    opts.inter_op_num_threads = 1
    session = ort.InferenceSession(str(onnx_path), opts, providers=["CPUExecutionProvider"])
    tokenizer = AutoTokenizer.from_pretrained(str(d), local_files_only=True)
    cfg_path = d / "config.json"
    id2label = {"0": "legitimate", "1": "spam", "2": "fraud"}
    if cfg_path.exists():
        id2label = json.loads(cfg_path.read_text(encoding="utf-8")).get("id2label", id2label)
    return {
        "name": "scam_expert",
        "model_dir": str(d),
        "session": session,
        "tokenizer": tokenizer,
        "input_names": {i.name for i in session.get_inputs()},
        "id2label": id2label,
    }


def score_scam_expert_batch(
    bundle: dict[str, Any] | None,
    subjects: list[str],
    bodies: list[str],
    max_length: int = 160,
    batch_size: int = 24,
) -> list[dict[str, float | bool]]:
    """Run offline 3-class ONNX INT8 inference over normalized emails (length-sorted batches)."""
    if not bundle:
        return [{"fraud": 0.5, "legitimate": 0.5, "spam": 0.0, "score": 0.5, "available": False} for _ in bodies]

    texts = [_truncate_email(s, b, max_chars=1100) for s, b in zip(subjects, bodies)]
    n = len(texts)
    if n == 0:
        return []
    tok = bundle["tokenizer"]
    sess = bundle["session"]
    in_names = bundle["input_names"]

    def _run_chunk(batch: list[str]) -> list[dict[str, float | bool]]:
        enc = tok(batch, padding=True, truncation=True, max_length=max_length, return_tensors="np")
        feed = {k: v.astype(np.int64) for k, v in enc.items() if k in in_names}
        logits = sess.run(None, feed)[0]
        shifted = logits - logits.max(axis=1, keepdims=True)
        probs = np.exp(shifted)
        probs /= np.maximum(probs.sum(axis=1, keepdims=True), 1e-12)
        res = []
        for row in probs:
            p_legit = float(row[0]) if len(row) > 0 else 0.0
            p_spam = float(row[1]) if len(row) > 1 else 0.0
            p_fraud = float(row[2]) if len(row) > 2 else 0.0
            res.append({
                "score": round(p_fraud, 4),
                "fraud": round(p_fraud, 4),
                "legitimate": round(p_legit, 4),
                "spam": round(p_spam, 4),
                "available": True,
            })
        return res

    if n == 1:
        return _run_chunk(texts)

    order = sorted(range(n), key=lambda idx: len(texts[idx]))
    out: list[dict[str, float | bool] | None] = [None] * n
    for i in range(0, n, batch_size):
        chunk_idx = order[i : i + batch_size]
        res = _run_chunk([texts[idx] for idx in chunk_idx])
        for orig_idx, val in zip(chunk_idx, res):
            out[orig_idx] = val
    return [x for x in out if x is not None]


def score_scam_expert(bundle: dict[str, Any] | None, subject: str, body: str) -> dict[str, float | bool]:
    """Score a single message with the standalone HF Scam Expert ONNX model."""
    return score_scam_expert_batch(bundle, [subject or ""], [body or ""])[0]
