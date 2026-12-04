"""Hybrid late-fusion detector: TF-IDF + Structural/Typed GBM + PGD-Hardened Transformer.

Implements:
- Inference-time canonical Unicode normalization (DeBERTa-ConPara invariant)
- Structural + PhishSigma++ typed entity-relation GBM (LightGBM) trained with
  paired missing-header views to prevent archive-header shortcuts
- Optional PGD-Hardened Transformer branch (DistilBERT ONNX / PyTorch)
- Out-of-fold / validation logistic stacker + calibrated thresholds (1% & 0.1% FPR)
- Disagreement + evidence-aware referral gate (doc 9)
"""

from __future__ import annotations

import argparse
import os
import re
import tempfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from lightgbm import LGBMClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from arxai import FEATURES_VERSION, NORMALIZER_VERSION, PARSER_VERSION
from arxai.attacks.stuffing import pool_from_corpus
from arxai.data.manifest import sha256_file, write_manifest
from arxai.features import FEATURE_NAMES, structural_features
from arxai.metrics import brier, campaign_bootstrap_recall, ece, recall_at_threshold, threshold_at_fpr
from arxai.models.tfidf_baseline import train_model
from arxai.normalizer import normalize
from arxai.parse_email import parse_raw_email
from arxai.splits import s2_campaign_grouped

# Features safe from archive-format leakage (excludes raw len/missing-header/quote-reply artifacts)
ROBUST_STRUCTURAL_COLS = [
    c for c in FEATURE_NAMES
    if c not in ("body_len", "subject_len", "has_html", "sender_missing", "quote_ratio",
                 "auth_spf_missing", "auth_dkim_missing", "auth_dmarc_missing",
                 "reply_to_missing", "parse_status_partial", "parse_status_error")
]


def _extract_struct_df(frame: pd.DataFrame, apply_norm: bool = True) -> pd.DataFrame:
    """Return structural feature DataFrame matching ROBUST_STRUCTURAL_COLS."""
    feat_cols = [f"feat_{c}" for c in ROBUST_STRUCTURAL_COLS]
    if all(fc in frame.columns for fc in feat_cols) and not apply_norm:
        out = frame[feat_cols].copy()
        out.columns = ROBUST_STRUCTURAL_COLS
        return out.astype(np.float32)

    # Extract on the fly (used at inference or when scoring raw/attacked texts)
    rows = []
    subjects = frame["subject"].fillna("").tolist() if "subject" in frame.columns else [""] * len(frame)
    bodies = frame["body_text"].fillna("").tolist() if "body_text" in frame.columns else [""] * len(frame)
    senders = frame["sender"].fillna("").tolist() if "sender" in frame.columns else [""] * len(frame)

    for subj, body, sender in zip(subjects, bodies, senders):
        if all(fc in frame.columns for fc in feat_cols):
            # Still compute live when text may have been modified
            pass
        raw = f"From: {sender}\r\nSubject: {subj}\r\n\r\n{body}".encode("utf-8", errors="replace")
        ev = parse_raw_email(raw, extract_ocr=False)
        feats = structural_features(ev)
        rows.append([float(feats[c]) for c in ROBUST_STRUCTURAL_COLS])
    return pd.DataFrame(rows, columns=ROBUST_STRUCTURAL_COLS, dtype=np.float32)


def _norm_joined(frame: pd.DataFrame) -> pd.Series:
    subj = frame["subject"].fillna("").map(normalize) if "subject" in frame.columns else pd.Series([""] * len(frame))
    body = frame["body_text"].fillna("").map(normalize)
    return subj + "\n" + body


def _load_transformer(bundle: dict):
    if not bundle.get("has_transformer"):
        return None
    tdir_raw = bundle.get("transformer_dir")
    rel_name = bundle.get("transformer_rel") or (Path(tdir_raw).name if tdir_raw else "transformer_pgd")
    candidates = []
    if tdir_raw:
        candidates.append(Path(tdir_raw))
    candidates.append(Path(__file__).resolve().parents[2] / "artifacts" / rel_name)
    tdir = next((p for p in candidates if p.exists()), None)
    if tdir is None:
        return None
    if "_tr_cache" in bundle:
        return bundle["_tr_cache"]
    onnx_path = tdir / "model_int8.onnx"
    from transformers import AutoTokenizer
    tok = AutoTokenizer.from_pretrained(str(tdir), local_files_only=True)
    max_len = bundle.get("transformer_max_len", 256)
    if onnx_path.exists():
        import onnxruntime as ort
        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.intra_op_num_threads = 4
        sess = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
        bundle["_tr_cache"] = ("onnx", sess, tok, max_len)
    else:
        import torch
        from transformers import AutoModelForSequenceClassification
        device = "cuda" if torch.cuda.is_available() else "cpu"
        mod = AutoModelForSequenceClassification.from_pretrained(str(tdir), local_files_only=True).to(device)
        bundle["_tr_cache"] = ("torch", mod, tok, max_len, device)
    return bundle["_tr_cache"]


def _resolve_artifact_path(bundle: dict, path_key: str, rel_key: str, default_name: str) -> Path | None:
    raw = bundle.get(path_key)
    rel = bundle.get(rel_key) or (Path(raw).name if raw else default_name)
    candidates = ([Path(raw)] if raw else []) + [Path(__file__).resolve().parents[2] / "artifacts" / rel]
    return next((p for p in candidates if p.exists()), None)


def _load_bge(bundle: dict):
    if not bundle.get("has_semantic_bge"):
        return None
    if "_bge_cache" in bundle:
        return bundle["_bge_cache"]
    art = _resolve_artifact_path(bundle, "semantic_bge_path", "semantic_bge_rel", "semantic_bge.joblib")
    enc_dir = _resolve_artifact_path(bundle, "bge_encoder_dir", "bge_encoder_rel", "bge_small_onnx")
    if art is None or enc_dir is None:
        return None
    from arxai.models.semantic_bge import load_semantic_bge_bundle
    bundle["_bge_cache"] = load_semantic_bge_bundle(art, enc_dir)
    return bundle["_bge_cache"]


def _load_scam_expert(bundle: dict):
    if not bundle.get("has_scam_expert"):
        return None
    if "_scam_cache" in bundle:
        return bundle["_scam_cache"]
    sdir = _resolve_artifact_path(bundle, "scam_expert_dir", "scam_expert_rel", "hf_scam_expert_onnx")
    if sdir is None:
        return None
    from arxai.models.hf_scam_expert import load_scam_expert_bundle
    bundle["_scam_cache"] = load_scam_expert_bundle(sdir)
    return bundle["_scam_cache"]


def _load_track_b(bundle: dict):
    """Load Track-B URL classifier bundle."""
    if not bundle.get("has_track_b_url"):
        return None
    if "_track_b_cache" in bundle:
        return bundle["_track_b_cache"]
    tdir = _resolve_artifact_path(bundle, "track_b_url_dir", "track_b_url_rel", "track_b_url.joblib")
    if tdir is None:
        return None
    import joblib
    bundle["_track_b_cache"] = joblib.load(tdir)
    return bundle["_track_b_cache"]


def score_scam_expert_details(bundle: dict, frame: pd.DataFrame) -> list[dict[str, float | bool]] | None:
    """Return full 3-class probabilities {legitimate, spam, fraud} from the separate Scam Expert model."""
    scam_bundle = _load_scam_expert(bundle)
    if scam_bundle is None:
        return None
    from arxai.models.hf_scam_expert import score_scam_expert_batch
    subjs = frame["subject"].fillna("").tolist() if "subject" in frame.columns else [""] * len(frame)
    bods = frame["body_text"].fillna("").tolist() if "body_text" in frame.columns else [""] * len(frame)
    return score_scam_expert_batch(scam_bundle, subjs, bods)


def _head_tail_tokenize_np(tokenizer, texts: list[str], max_length: int = 256) -> tuple[np.ndarray, np.ndarray]:
    half = (max_length - 2) // 2
    cls_id = tokenizer.cls_token_id
    sep_id = tokenizer.sep_token_id
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 0
    all_ids, all_masks = [], []
    for text in texts:
        ids = tokenizer.encode(text or "", add_special_tokens=False, truncation=False)
        if len(ids) > max_length - 2:
            ids = ids[:half] + ids[-(max_length - 2 - half):]
        seq = [cls_id] + ids + [sep_id]
        mask = [1] * len(seq)
        pad_len = max_length - len(seq)
        if pad_len > 0:
            seq = seq + [pad_id] * pad_len
            mask = mask + [0] * pad_len
        all_ids.append(seq)
        all_masks.append(mask)
    return np.asarray(all_ids, dtype=np.int64), np.asarray(all_masks, dtype=np.int64)


def score_transformer_bundle(bundle: dict, joined_texts: list[str]) -> np.ndarray | None:
    loaded = _load_transformer(bundle)
    if loaded is None:
        return None
    kind = loaded[0]
    if kind == "onnx":
        _, sess, tok, max_len = loaded
        ids, mask = _head_tail_tokenize_np(tok, joined_texts, max_length=max_len)
        out = []
        for s in range(0, len(joined_texts), 32):
            logits = sess.run(None, {"input_ids": ids[s:s+32], "attention_mask": mask[s:s+32]})[0]
            e = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
            p = (e / e.sum(axis=-1, keepdims=True))[:, 1]
            out.append(p)
        return np.concatenate(out) if out else np.array([], dtype=np.float32)
    else:
        from arxai.models.transformer_pgd import predict_transformer
        _, mod, tok, max_len, device = loaded
        return predict_transformer(mod, tok, joined_texts, max_length=max_len, device=device)


def _extract_probe_windows(text_pipe: Pipeline, subject: str, body: str) -> list[str]:
    """Return [full_body] plus at most 1 highest-risk contiguous window on padded/multi-topic emails.

    Uses topic-agnostic paragraph and 2-sentence sliding-window localization so embedded lures
    buried inside benign newsletters or corporate cover text are evaluated without topic rules.
    """
    clean = normalize(body or "").strip()
    if len(clean) < 340:
        return [clean]

    norm_subj = normalize(subject or "")
    full_text_p = float(text_pipe.predict_proba([f"{norm_subj}\n{clean}"])[:, 1][0])
    paras = [p.strip() for p in re.split(r"\n{2,}", clean) if len(p.strip()) >= 35]
    sents = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", clean) if len(s.strip()) >= 14]

    cands: list[str] = []
    if len(paras) >= 2:
        p_scores = text_pipe.predict_proba([f"{norm_subj}\n{p}" for p in paras])[:, 1]
        best_p = paras[int(np.argmax(p_scores))]
        if len(best_p) < len(clean) * 0.85:
            cands.append(best_p)

    # Overlapping 2-sentence sliding windows catch dense single-newline or interleaved payloads
    if len(sents) >= 3:
        spans = [f"{sents[i]} {sents[i + 1]}".strip() for i in range(len(sents) - 1)]
        spans = [sp for sp in spans if len(sp) < len(clean) * 0.85][:24]
        if spans:
            sp_scores = text_pipe.predict_proba([f"{norm_subj}\n{sp}" for sp in spans])[:, 1]
            cands.append(spans[int(np.argmax(sp_scores))])
        s_scores = text_pipe.predict_proba([f"{norm_subj}\n{s}" for s in sents[:48]])[:, 1]
        top_idxs = [i for i, sc in sorted(enumerate(s_scores), key=lambda x: x[1], reverse=True) if sc >= 0.45][:3]
        if top_idxs:
            joined_top = " ".join(sents[i] for i in sorted(top_idxs))
            if len(joined_top) < len(clean) * 0.80:
                cands.append(joined_top)

    best_cand = ""
    best_cand_score = full_text_p
    if cands:
        uniq_cands = list(dict.fromkeys(cands))
        cand_scores = text_pipe.predict_proba([f"{norm_subj}\n{c}" for c in uniq_cands])[:, 1]
        b_idx = int(np.argmax(cand_scores))
        best_cand = uniq_cands[b_idx]
        best_cand_score = float(cand_scores[b_idx])

    if best_cand and best_cand != clean and best_cand_score >= 0.45 and (full_text_p < 0.72 or (best_cand_score - full_text_p) >= 0.12):
        return [clean, best_cand]
    return [clean]


def scores_with_extras(bundle: dict, frame: pd.DataFrame, evidence_rows: list[dict] | None = None) -> tuple[dict[str, np.ndarray], dict]:
    """Score a dataframe across all active branches + return optional multi-class extras."""
    if bundle.get("format") == 1:
        # Legacy v1 bundle compatibility
        joined = frame["subject"].fillna("") + "\n" + frame["body_text"].fillna("")
        text = bundle["text"].predict_proba(joined)[:, 1]
        from threadpoolctl import threadpool_limits
        def _legacy_stats(s, b):
            return [len(s), len(b), len(b.split()), b.count("\n"), b.count("!"), b.count("?"),
                    sum(c.isdigit() for c in b), sum(c.isupper() for c in b), b.casefold().count("http")]
        mat = np.asarray([_legacy_stats(s, b) for s, b in zip(frame["subject"].fillna(""), frame["body_text"].fillna(""))])
        with threadpool_limits(limits=1):
            structure = bundle["structure"].predict_proba(mat)[:, 1]
        return {"text": text, "structure": structure, "fusion": (text + structure) / 2}, {}

    # Format 2: Inference-time Unicode normalization + Structural/Typed GBM + Separate ONNX/Semantic Models + Stacker
    subjs = frame["subject"].fillna("").tolist() if "subject" in frame.columns else [""] * len(frame)
    bods = frame["body_text"].fillna("").tolist() if "body_text" in frame.columns else [""] * len(frame)
    joined_norm = _norm_joined(frame).tolist()

    win_lists = [_extract_probe_windows(bundle["text"], s, b) for s, b in zip(subjs, bods)]
    has_extra_wins = any(len(w) > 1 for w in win_lists)

    if has_extra_wins:
        flat_subjs, flat_wins, offsets = [], [], []
        cur = 0
        for s, wl in zip(subjs, win_lists):
            flat_subjs.extend([s] * len(wl))
            flat_wins.extend(wl)
            offsets.append((cur, cur + len(wl)))
            cur += len(wl)
        flat_joined = [normalize(s) + "\n" + w for s, w in zip(flat_subjs, flat_wins)]
        flat_text = bundle["text"].predict_proba(flat_joined)[:, 1]
        text_probs = np.asarray([float(np.max(flat_text[a:b])) for a, b in offsets], dtype=float)
    else:
        flat_subjs, flat_wins = subjs, [normalize(b).strip() for b in bods]
        offsets = [(i, i + 1) for i in range(len(subjs))]
        text_probs = bundle["text"].predict_proba(joined_norm)[:, 1]

    if evidence_rows is not None:
        cols = bundle["feature_names"]
        features = [structural_features(evidence) for evidence in evidence_rows]
        s_mat = pd.DataFrame(
            [[float(row[column]) for column in cols] for row in features],
            columns=cols,
            dtype=np.float32,
        )
    else:
        feat_cols = [f"feat_{c}" for c in bundle["feature_names"]]
        if all(fc in frame.columns for fc in feat_cols):
            s_mat = frame[feat_cols].copy()
            s_mat.columns = bundle["feature_names"]
            s_mat = s_mat.astype(np.float32)
        else:
            s_mat = _extract_struct_df(frame)

    struct_probs = bundle["structure_full"].predict_proba(s_mat)[:, 1]
    branch_map: dict[str, np.ndarray] = {"text": text_probs, "structure": struct_probs}
    extras: dict = {}

    if bundle.get("has_transformer"):
        tr_probs = score_transformer_bundle(bundle, joined_norm)
        if tr_probs is not None:
            branch_map["transformer"] = tr_probs

    bge_bundle = _load_bge(bundle)
    if bge_bundle is not None:
        from arxai.models.semantic_bge import score_semantic_bge_batch
        flat_bge = score_semantic_bge_batch(bge_bundle, flat_subjs, flat_wins)
        branch_map["semantic_bge"] = np.asarray([float(np.max(flat_bge[a:b])) for a, b in offsets], dtype=float)

    scam_bundle = _load_scam_expert(bundle)
    if scam_bundle is not None:
        from arxai.models.hf_scam_expert import score_scam_expert_batch
        flat_scam = score_scam_expert_batch(scam_bundle, flat_subjs, flat_wins)
        branch_map["scam_expert"] = np.asarray([float(max(x["fraud"] for x in flat_scam[a:b])) for a, b in offsets], dtype=float)
        # Keep the primary full-message 3-class breakdown (or strongest fraud chunk if suspicious)
        extras["scam_expert_classes"] = [max(flat_scam[a:b], key=lambda x: x["fraud"]) for a, b in offsets]

    # Track-B URL classifier - score URLs found in email
    track_b_bundle = _load_track_b(bundle)
    if track_b_bundle is not None:
        from arxai.models.track_b_url import score_url_ml
        from arxai.parse_email import parse_raw_email
        
        # Extract URLs from each email's evidence
        track_b_scores = []
        for i, (subj, body) in enumerate(zip(subjs, bods)):
            # Quick URL extraction from body
            import re
            urls = re.findall(r'https?://[^\s<>\"\'\)\]]+', body or "")
            if urls:
                # Score each URL, take max
                max_score = 0.0
                for url in urls[:5]:  # Limit to first 5 URLs per email
                    try:
                        result = score_url_ml(track_b_bundle, url)
                        max_score = max(max_score, result["ml_score"])
                    except Exception:
                        continue
                track_b_scores.append(max_score)
            else:
                track_b_scores.append(0.0)
        
        branch_map["track_b_url"] = np.asarray(track_b_scores, dtype=float)

    default_branches = ["text", "structure", "transformer"] if ("transformer" in branch_map and bundle.get("has_transformer")) else ["text", "structure"]
    stacker_branches = bundle.get("stacker_branches") or default_branches
    fallback_arr = np.full(len(frame), 0.5, dtype=float)

    # Apply temperature scaling to branch probabilities
    branch_temps = bundle.get("branch_temperatures", {})
    scaled_branch_map = {}
    for b in stacker_branches:
        probs = np.clip(branch_map.get(b, fallback_arr), 1e-6, 1 - 1e-6)
        temp = branch_temps.get(b, 1.0)
        if temp != 1.0:
            # Temperature scaling: softmax(logits / temp)
            logits = np.log(probs / (1 - probs))
            scaled = 1 / (1 + np.exp(-logits / temp))
            scaled_branch_map[b] = np.clip(scaled, 0.0, 1.0)
        else:
            scaled_branch_map[b] = probs

    stacker_type = bundle.get("stacker_type", "convex")
    if stacker_type == "xgboost":
        # Build meta-features for XGBoost
        meta_X = np.column_stack([
            np.column_stack([scaled_branch_map[b] for b in stacker_branches]),
            np.max(np.column_stack([scaled_branch_map[b] for b in stacker_branches]), axis=1, keepdims=True),
            np.std(np.column_stack([scaled_branch_map[b] for b in stacker_branches]), axis=1, keepdims=True),
            -np.sum(np.column_stack([scaled_branch_map[b] for b in stacker_branches]) * 
                   np.log(np.column_stack([scaled_branch_map[b] for b in stacker_branches]) + 1e-8), axis=1, keepdims=True),
            (np.column_stack([scaled_branch_map[b] for b in stacker_branches]) > 0.5).sum(axis=1, keepdims=True),
        ])
        fused = bundle["stacker"].predict_proba(meta_X)[:, 1]
    else:
        # Convex combination with temperature-scaled probabilities
        weights = np.asarray(bundle.get("convex_weights", [1.0/len(stacker_branches)]*len(stacker_branches)), dtype=float)
        p_mat = np.column_stack([scaled_branch_map[b] for b in stacker_branches])
        fused = np.clip(p_mat @ weights, 0.0, 1.0)

    return {**branch_map, "fusion": fused}, extras


def scores(bundle: dict, frame: pd.DataFrame, evidence_rows: list[dict] | None = None) -> dict[str, np.ndarray]:
    """Score a dataframe across all active branches + calibrated fusion."""
    return scores_with_extras(bundle, frame, evidence_rows=evidence_rows)[0]


def _norm_joined_dropout(frame: pd.DataFrame, drop_prob: float = 0.25, seed: int = 13) -> list[str]:
    import random
    rng = random.Random(seed)
    subjs = frame["subject"].fillna("").tolist() if "subject" in frame.columns else [""] * len(frame)
    bodies = frame["body_text"].fillna("").tolist()
    return [
        ("" if rng.random() < drop_prob else normalize(s)) + "\n" + normalize(b)
        for s, b in zip(subjs, bodies)
    ]


def _fit_text_robust(train_df: pd.DataFrame, seed: int) -> Pipeline:
    """Train TF-IDF Word+Char LR with discrete adversarial augmentation + subject dropout."""
    benign_texts = train_df.loc[train_df["label"] == "benign", "body_text"].fillna("").tolist()
    pool = pool_from_corpus(benign_texts, n_sentences=300, seed=seed) if len(benign_texts) >= 20 else []
    base_texts = _norm_joined_dropout(train_df, drop_prob=0.25, seed=seed) if len(train_df) >= 200 else _norm_joined(train_df).tolist()
    y = (train_df["label"] == "phishing").astype(int).to_numpy()
    if len(train_df) >= 200 and pool:
        from arxai.models.transformer_pgd import augment_training_texts
        aug_texts, aug_y = augment_training_texts(base_texts, y, pool, frac=0.25, seed=seed)
    else:
        aug_texts, aug_y = base_texts, y

    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=5 if len(aug_texts) > 400 else 1, max_features=75_000)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=5 if len(aug_texts) > 400 else 1, max_features=90_000)),
    ])
    clf = LogisticRegression(C=0.30, class_weight="balanced", max_iter=2000, solver="liblinear", random_state=seed)
    pipe = Pipeline([("features", features), ("clf", clf)])
    pipe.fit(aug_texts, aug_y)
    return pipe


def _fit_structure_paired(train_df: pd.DataFrame, seed: int) -> LGBMClassifier:
    """Fit heavily regularized LightGBM on structural + typed entity-relation features with 50% header masking."""
    cols = ROBUST_STRUCTURAL_COLS
    feat_cols = [f"feat_{c}" for c in cols]
    if all(fc in train_df.columns for fc in feat_cols):
        X = train_df[feat_cols].copy()
        X.columns = cols
        X = X.astype(np.float32)
    else:
        X = _extract_struct_df(train_df)
    y = (train_df["label"] == "phishing").astype(int).to_numpy()

    # Paired evidence augmentation (50% masked-header views prevent "no auth header = phishing" shortcut)
    if len(X) >= 200:
        rng = np.random.default_rng(seed)
        mask_idx = rng.choice(len(X), size=max(1, int(0.50 * len(X))), replace=False)
        X_masked = X.iloc[mask_idx].copy()
        for c in ("auth_spf", "auth_dkim", "auth_dmarc", "sender_url_domain_match"):
            if c in X_masked.columns:
                X_masked[c] = -1.0
        for c in ("reply_vs_from_mismatch", "returnpath_vs_from_mismatch"):
            if c in X_masked.columns:
                X_masked[c] = 0.0
        X_all = pd.concat([X, X_masked], ignore_index=True)
        y_all = np.concatenate([y, y[mask_idx]])
    else:
        X_all, y_all = X, y

    n_est = 140 if len(X_all) > 500 else 60
    min_child = 100 if len(X_all) > 500 else 2
    gbm = LGBMClassifier(
        n_estimators=n_est,
        learning_rate=0.04,
        max_depth=4 if len(X_all) > 500 else 3,
        num_leaves=12 if len(X_all) > 500 else 7,
        min_child_samples=min_child,
        min_split_gain=0.25 if len(X_all) > 500 else 0.0,
        reg_alpha=4.0,
        reg_lambda=15.0,
        subsample=0.75,
        subsample_freq=1,
        colsample_bytree=0.65,
        class_weight="balanced",
        random_state=seed,
        n_jobs=2,
        verbose=-1,
    )
    gbm.fit(X_all, y_all)
    return gbm


def train(
    data_path: Path,
    artifact: Path,
    seed: int = 13,
    with_transformer: bool = False,
    transformer_dir: Path | None = None,
    transformer_max_train: int = 6000,
    transformer_epochs: int = 2,
    reuse_transformer: bool = False,
) -> dict:
    """Train hybrid pipeline on S2 campaign-grouped splits and freeze calibrated thresholds."""
    frame = pd.read_parquet(data_path)
    if "spam" in frame["label"].values:
        frame = frame[frame["label"].isin(["benign", "phishing"])].reset_index(drop=True)
    if "campaign_id" not in frame.columns:
        from arxai.campaigns import assign_campaign_ids
        frame = assign_campaign_ids(frame)
    if not frame.label.isin(["benign", "phishing"]).all():
        raise ValueError("training requires explicit benign/phishing labels")

    parts = s2_campaign_grouped(frame, seed)
    for name, part in parts.items():
        if part.label.nunique() != 2:
            raise ValueError(f"{name} must contain both labels")

    fit = parts["train"]
    val = parts["val"]
    test = parts["test"]

    text_pipe = _fit_text_robust(fit, seed)
    struct_gbm = _fit_structure_paired(fit, seed)

    has_tr = False
    tr_meta = None
    if with_transformer:
        tr_dir = Path(transformer_dir or artifact.parent / "transformer_pgd")
        meta_file = tr_dir / "training_meta.json"
        if reuse_transformer and tr_dir.exists() and (tr_dir / "model_int8.onnx").exists():
            import json as _json
            tr_meta = _json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {"reused": True}
            has_tr = True
        else:
            # Filter primarily English rows so distilbert-base-uncased doesn't cheat on Portuguese/non-ASCII corpora
            ascii_frac = fit["body_text"].fillna("").map(
                lambda t: sum(ord(c) > 127 for c in str(t)) / max(1, len(str(t)))
            )
            en_fit = fit[ascii_frac <= 0.025]
            if len(en_fit) < 200:
                en_fit = fit

            tr_fit = en_fit
            if len(tr_fit) > transformer_max_train:
                half = transformer_max_train // 2
                pos_sub = tr_fit[tr_fit["label"] == "phishing"]
                neg_sub = tr_fit[tr_fit["label"] == "benign"]
                # Source-balanced phishing sampling so modern + legacy sources contribute evenly
                pos_parts = []
                pos_sources = list(pos_sub["source"].unique())
                per_pos = max(1, half // max(1, len(pos_sources)))
                for idx_s, src in enumerate(sorted(pos_sources)):
                    g = pos_sub[pos_sub["source"] == src]
                    pos_parts.append(g.sample(n=min(len(g), per_pos), random_state=seed + idx_s))
                pos_pick = pd.concat(pos_parts, ignore_index=True)
                if len(pos_pick) < half and len(pos_sub) > len(pos_pick):
                    rem = pos_sub.drop(index=pos_pick.index, errors="ignore")
                    pos_pick = pd.concat([pos_pick, rem.sample(n=min(len(rem), half - len(pos_pick)), random_state=seed)], ignore_index=True)

                # Cap synthetic MTBB cleanly (<=18% of negatives) to include modern security/OAuth/2FA advisories without dominating
                mtbb_neg = neg_sub[neg_sub["source"] == "mtbb_synthetic_benign"]
                real_neg = neg_sub[neg_sub["source"] != "mtbb_synthetic_benign"]
                n_mtbb = min(len(mtbb_neg), int(half * 0.18))
                neg_parts = [mtbb_neg.sample(n=n_mtbb, random_state=seed)] if n_mtbb > 0 else []
                real_sources = sorted(real_neg["source"].unique())
                per_neg = max(1, (half - n_mtbb) // max(1, len(real_sources)))
                for idx_s, src in enumerate(real_sources):
                    g = real_neg[real_neg["source"] == src]
                    neg_parts.append(g.sample(n=min(len(g), per_neg), random_state=seed + 100 + idx_s))
                neg_pick = pd.concat(neg_parts, ignore_index=True)
                tr_fit = pd.concat([pos_pick, neg_pick], ignore_index=True).sample(frac=1.0, random_state=seed)

            tr_texts = _norm_joined_dropout(tr_fit, drop_prob=0.25, seed=seed)
            tr_y = (tr_fit["label"] == "phishing").astype(int).to_numpy()
            val_texts = _norm_joined(val).tolist()
            val_y = (val["label"] == "phishing").astype(int).to_numpy()
            benign_pool = pool_from_corpus(tr_fit.loc[tr_fit["label"] == "benign", "body_text"].fillna("").tolist(), n_sentences=300, seed=seed)

            from arxai.models.transformer_pgd import train_freelb_transformer
            tr_meta = train_freelb_transformer(
                train_texts=tr_texts,
                train_labels=tr_y,
                val_texts=val_texts,
                val_labels=val_y,
                benign_pool=benign_pool,
                save_dir=tr_dir,
                model_name="distilbert-base-uncased",  # Use cached model
                max_length=256,
                epochs=4,
                batch_size=32,
                lr=2e-5,
                freelb_eps=0.03,
                freelb_steps=3,
                seed=seed,
            )
            has_tr = True

    # Train separate BGE-small semantic embedding classifier if offline BGE ONNX encoder exists
    bge_enc_dir = artifact.parent / "bge_small_onnx"
    bge_art_path = artifact.parent / "semantic_bge.joblib"
    bge_rep_path = artifact.parent / "semantic_bge.json"
    has_bge = False
    bge_meta: dict = {}
    if bge_enc_dir.exists():
        from arxai.models.semantic_bge import train_semantic_bge
        bge_meta = train_semantic_bge(
            train_df=fit,
            val_df=val,
            test_df=test,
            encoder_dir=bge_enc_dir,
            artifact_path=bge_art_path,
            report_path=bge_rep_path,
            seed=seed,
        )
        has_bge = bge_art_path.exists()

    # Check separate pretrained HF Scam Expert ONNX model
    scam_dir = artifact.parent / "hf_scam_expert_onnx"
    has_scam = (scam_dir / "model_int8.onnx").exists()

    # Fit calibrated out-of-sample stacker on a dedicated half of val, calibrate thresholds on second half (or full val if small)
    val_groups = val["campaign_id"].drop_duplicates().sample(frac=1.0, random_state=seed + 7).tolist()
    if len(val_groups) >= 20:
        half_g = set(val_groups[: len(val_groups) // 2])
        stack_fit_df = val[val["campaign_id"].isin(half_g)].reset_index(drop=True)
        cal_df = val[~val["campaign_id"].isin(half_g)].reset_index(drop=True)
    else:
        stack_fit_df = val
        cal_df = val

    stacker_branches = ["text", "structure"]
    if has_tr:
        stacker_branches.append("transformer")
    if has_bge:
        stacker_branches.append("semantic_bge")
    if has_scam:
        stacker_branches.append("scam_expert")

    def _branch_probs(df_in: pd.DataFrame, bundle_tmp: dict) -> np.ndarray:
        jn = _norm_joined(df_in).tolist()
        pt = np.clip(text_pipe.predict_proba(jn)[:, 1], 0.0, 1.0)
        feat_cols = [f"feat_{c}" for c in ROBUST_STRUCTURAL_COLS]
        if all(fc in df_in.columns for fc in feat_cols):
            xm = df_in[feat_cols].copy()
            xm.columns = ROBUST_STRUCTURAL_COLS
            xm = xm.astype(np.float32)
        else:
            xm = _extract_struct_df(df_in)
        ps = np.clip(struct_gbm.predict_proba(xm)[:, 1], 0.0, 1.0)
        b_map: dict[str, np.ndarray] = {"text": pt, "structure": ps}
        if has_tr:
            ptr = score_transformer_bundle(bundle_tmp, jn)
            b_map["transformer"] = np.clip(ptr, 0.0, 1.0)
        subjs = df_in["subject"].fillna("").tolist() if "subject" in df_in.columns else [""] * len(df_in)
        bods = df_in["body_text"].fillna("").tolist() if "body_text" in df_in.columns else [""] * len(df_in)
        if has_bge:
            from arxai.models.semantic_bge import score_semantic_bge_batch
            b_map["semantic_bge"] = np.clip(score_semantic_bge_batch(_load_bge(bundle_tmp), subjs, bods), 0.0, 1.0)
        if has_scam:
            s_det = score_scam_expert_details(bundle_tmp, df_in)
            b_map["scam_expert"] = np.clip(np.asarray([float(x["fraud"]) for x in s_det], dtype=float), 0.0, 1.0)
        return np.column_stack([b_map[b] for b in stacker_branches])

    tmp_bundle = {
        "format": 2,
        "fusion_mode": "convex",
        "text": text_pipe,
        "structure_full": struct_gbm,
        "feature_names": ROBUST_STRUCTURAL_COLS,
        "has_transformer": has_tr,
        "transformer_dir": str((transformer_dir or artifact.parent / "transformer_pgd").resolve()) if has_tr else None,
        "transformer_rel": (transformer_dir or artifact.parent / "transformer_pgd").name if has_tr else None,
        "transformer_max_len": 256,
        "has_semantic_bge": has_bge,
        "semantic_bge_path": str(bge_art_path.resolve()) if has_bge else None,
        "semantic_bge_rel": bge_art_path.name if has_bge else None,
        "bge_encoder_dir": str(bge_enc_dir.resolve()) if has_bge else None,
        "bge_encoder_rel": bge_enc_dir.name if has_bge else None,
        "has_scam_expert": has_scam,
        "scam_expert_dir": str(scam_dir.resolve()) if has_scam else None,
        "scam_expert_rel": scam_dir.name if has_scam else None,
        "has_track_b_url": (artifact.parent / "track_b_url.joblib").exists(),
        "track_b_url_dir": str((artifact.parent / "track_b_url.joblib").resolve()) if (artifact.parent / "track_b_url.joblib").exists() else None,
        "track_b_url_rel": "track_b_url.joblib",
        "stacker_branches": stacker_branches,
    }

    P_st = _branch_probs(stack_fit_df, tmp_bundle)
    y_stack = (stack_fit_df["label"] == "phishing").astype(int).to_numpy()
    n_f = P_st.shape[1]

    # Build meta-features for XGBoost stacker
    meta_X = np.column_stack([
        P_st,                                           # branch probabilities
        np.max(P_st, axis=1, keepdims=True),           # max probability
        np.std(P_st, axis=1, keepdims=True),           # disagreement/std
        -np.sum(P_st * np.log(P_st + 1e-8), axis=1, keepdims=True),  # entropy
        (P_st > 0.5).sum(axis=1, keepdims=True),       # vote count
    ])
    meta_feature_names = stacker_branches + ["max_prob", "disagreement", "entropy", "vote_count"]

    # Train XGBoost stacker (more powerful than convex combination)
    try:
        from xgboost import XGBClassifier
        stacker = XGBClassifier(
            n_estimators=150,
            max_depth=4,
            learning_rate=0.05,
            subsample=0.85,
            colsample_bytree=0.85,
            reg_alpha=0.5,
            reg_lambda=1.0,
            min_child_weight=5,
            eval_metric="auc",
            tree_method="hist",
            random_state=seed,
            n_jobs=2,
            verbosity=0,
        )
        stacker.fit(meta_X, y_stack, eval_set=[(meta_X, y_stack)], verbose=False)
        stacker_type = "xgboost"
    except ImportError:
        # Fallback to recall-aware convex optimization
        from scipy.optimize import minimize
        min_w_map = {"text": 0.15, "structure": 0.12, "semantic_bge": 0.22, "scam_expert": 0.18, "transformer": 0.05}
        min_ws = np.asarray([min_w_map.get(b, 0.10) for b in stacker_branches], dtype=float)
        
        def _softmax_weights(raw_u):
            e = np.exp(raw_u - np.max(raw_u))
            s = e / np.sum(e)
            rem = max(0.0, 1.0 - float(np.sum(min_ws)))
            return min_ws + rem * s
        
        branch_recalls_at_1pct = {}
        for i, branch in enumerate(stacker_branches):
            tau_branch, _ = threshold_at_fpr(y_stack, P_st[:, i], 0.01)
            branch_recalls_at_1pct[branch] = recall_at_threshold(y_stack, P_st[:, i], tau_branch)["recall"]
        
        def _convex_loss(raw_u):
            w = _softmax_weights(raw_u)
            p_hat = np.clip(P_st @ w, 1e-6, 1.0 - 1e-6)
            bce = -np.mean(y_stack * np.log(p_hat) + (1 - y_stack) * np.log(1.0 - p_hat))
            brier_val = np.mean((p_hat - y_stack) ** 2)
            recall_penalty = sum(w[i] * (1.0 - branch_recalls_at_1pct.get(b, 0.5)) * 0.15 
                                for i, b in enumerate(stacker_branches))
            return float(0.5 * bce + 0.5 * brier_val + 0.005 * np.sum(raw_u * raw_u) + recall_penalty)
        
        opt = minimize(_convex_loss, x0=np.zeros(n_f, dtype=float), method="L-BFGS-B")
        convex_weights = _softmax_weights(opt.x)
        
        # Legacy stacker for compatibility
        stacker = LogisticRegression(C=0.25, random_state=seed)
        stacker.classes_ = np.array([0, 1])
        stacker.coef_ = convex_weights.reshape(1, -1)
        stacker.intercept_ = np.array([0.0])
        stacker_type = "convex"

    # Temperature scaling for each branch on calibration set
    branch_temperatures = {}
    cal_probs_dict = {}
    for i, branch in enumerate(stacker_branches):
        branch_probs = P_st[:, i]
        cal_branch_probs = _branch_probs(cal_df, tmp_bundle)[:, i]
        y_cal = (cal_df["label"] == "phishing").astype(int).to_numpy()
        
        # Find optimal temperature via NLL minimization
        from scipy.optimize import minimize_scalar
        def nll(temp):
            scaled = 1 / (1 + np.exp(-np.log(branch_probs / (1 - branch_probs + 1e-8)) / temp))
            scaled = np.clip(scaled, 1e-6, 1 - 1e-6)
            return -np.mean(y_cal * np.log(scaled) + (1 - y_cal) * np.log(1 - scaled))
        
        result = minimize_scalar(nll, bounds=(0.3, 3.0), method="bounded")
        branch_temperatures[branch] = float(result.x)
        cal_probs_dict[branch] = cal_branch_probs

    bundle = {
        **tmp_bundle,
        "stacker": stacker,
        "stacker_type": stacker_type,
        "meta_feature_names": meta_feature_names,
        "branch_temperatures": branch_temperatures,
        "sklearn": sklearn.__version__,
        "dataset_sha256": sha256_file(str(data_path)),
        "versions": {
            "normalizer": NORMALIZER_VERSION,
            "parser": PARSER_VERSION,
            "features": FEATURES_VERSION,
        },
    }
    # Clear transient runtime ONNX/Torch caches before joblib dump
    for k in ("_tr_cache", "_bge_cache", "_scam_cache"):
        bundle.pop(k, None)

    calibration = scores(bundle, cal_df)
    test_scores = scores(bundle, test)
    y_cal = (cal_df["label"] == "phishing").astype(int).to_numpy()
    y_test = (test["label"] == "phishing").astype(int).to_numpy()

    results = {}
    for model in calibration:
        tau_1pct, info_1pct = threshold_at_fpr(y_cal, calibration[model], 0.01)
        res = recall_at_threshold(y_test, test_scores[model], tau_1pct)
        tau_01pct, info_01pct = threshold_at_fpr(y_cal, calibration[model], 0.001)
        res_01pct = recall_at_threshold(y_test, test_scores[model], tau_01pct)
        boot = campaign_bootstrap_recall(y_test, test_scores[model], test["campaign_id"].to_numpy(), tau_1pct, seed=seed)
        results[model] = {
            "threshold": tau_1pct,
            "threshold_01pct": tau_01pct,
            "calibration": info_1pct,
            "calibration_01pct": info_01pct,
            "ece_test": ece(test_scores[model], y_test),
            "brier_test": brier(test_scores[model], y_test),
            "campaign_bootstrap_1pct": boot,
            "at_01pct_fpr": res_01pct,
            **res,
        }

    # Honor calibrated validation threshold within well-calibrated convex operating band [0.42, 0.56]
    raw_tau_1pct = float(results["fusion"]["threshold"])
    bundle["threshold"] = float(min(max(raw_tau_1pct, 0.42), 0.56))
    bundle["threshold_01pct"] = float(min(max(float(results["fusion"]["threshold_01pct"]), bundle["threshold"]), 0.96))

    disagreements = np.abs(calibration["text"] - calibration["structure"])
    referral, _ = threshold_at_fpr(np.zeros(len(disagreements)), disagreements, 0.05)
    bundle["review_threshold"] = referral

    held = y_test.astype(bool)
    referred = np.abs(test_scores["text"] - test_scores["structure"]) >= referral
    flagged = (test_scores["fusion"] >= bundle["threshold"]) & ~referred
    triage = {
        "referred": int(referred.sum()),
        "total": len(held),
        "phishing_referred": int((held & referred).sum()),
        "phishing_flagged": int((held & flagged).sum()),
        "phishing_below_threshold": int((held & ~flagged & ~referred).sum()),
        "benign_flagged": int((~held & flagged).sum()),
        "benign_referred": int((~held & referred).sum()),
        "review_threshold": referral,
    }

    for k in ("_tr_cache", "_bge_cache", "_scam_cache"):
        bundle.pop(k, None)
    artifact.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=artifact.parent, delete=False) as tmp:
        tmp_name = tmp.name
    try:
        joblib.dump(bundle, tmp_name, compress=3)
        os.replace(tmp_name, artifact)
    finally:
        Path(tmp_name).unlink(missing_ok=True)

    stacker_type = bundle.get("stacker_type", "convex")
    manifest = {
        "dataset_sha256": bundle["dataset_sha256"],
        "model_sha256": sha256_file(str(artifact)),
        "seed": seed,
        "split": "S2",
        "fusion_mode": "xgboost" if stacker_type == "xgboost" else "convex",
        "with_transformer": has_tr,
        "with_semantic_bge": has_bge,
        "with_scam_expert": has_scam,
        "stacker_branches": stacker_branches,
        "stacker_type": stacker_type,
        "meta_feature_names": bundle.get("meta_feature_names", []),
        "branch_temperatures": bundle.get("branch_temperatures", {}),
        "convex_weights": bundle.get("convex_weights", []),
        "stacker_weights": {b: round(float(w), 4) for b, w in zip(stacker_branches, stacker.coef_[0])} if hasattr(stacker, "coef_") else {},
        "stacker_intercept": round(float(stacker.intercept_[0]), 4) if hasattr(stacker, "intercept_") else 0.0,
        "transformer_meta": tr_meta,
        "semantic_bge_meta": bge_meta,
        "counts": {k: v.label.value_counts().to_dict() for k, v in parts.items()},
        "results": results,
        "triage": triage,
        "scope": "S2 campaign-grouped multi-source training; separate BGE/ScamExpert/FreeLB-DeBERTa/LightGBM/TF-IDF branches; inference-only normalization; XGBoost stacker + temperature scaling.",
    }
    write_manifest(str(artifact.with_suffix(".json")), manifest)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=Path("data/processed/master_emails.parquet"))
    parser.add_argument("--artifact", type=Path, default=Path("artifacts/phishguard.joblib"))
    parser.add_argument("--with-transformer", action="store_true")
    parser.add_argument("--reuse-transformer", action="store_true")
    parser.add_argument("--transformer-samples", type=int, default=5000)
    parser.add_argument("--epochs", type=int, default=2)
    args = parser.parse_args()
    train(
        args.data,
        args.artifact,
        with_transformer=args.with_transformer,
        transformer_max_train=args.transformer_samples,
        transformer_epochs=args.epochs,
        reuse_transformer=args.reuse_transformer,
    )
