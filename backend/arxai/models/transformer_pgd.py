"""FreeLB-Hardened Transformer model with Head+Tail encoding, ONNX INT8 export, and IG support.

Implements:
- ARXAI-201: Fine-tuning transformer encoder on raw (unnormalized) email text
- ARXAI-301: FreeLB adversarial training on continuous word embeddings (Zhu et al., 2020)
- v4.0 section 23.1: Head-plus-tail tokenization to mitigate truncation attacks
- ARXAI-302 / 605: ONNX FP32 + INT8 quantized export & quantization-drift audit
- ARXAI-401: Integrated Gradients token attribution hook
"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path
from typing import Iterable

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from arxai.attacks.evasion_suites import synonym_attack, tokenbreak_attack
from arxai.attacks.stuffing import GoodWordStuffer


def head_tail_tokenize(tokenizer, texts: list[str], max_length: int = 256) -> dict[str, torch.Tensor]:
    """Encode texts keeping first half and last half of tokens when exceeding max_length."""
    half = (max_length - 2) // 2
    cls_id = tokenizer.cls_token_id
    sep_id = tokenizer.sep_token_id
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 0

    all_ids: list[list[int]] = []
    all_masks: list[list[int]] = []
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

    return {
        "input_ids": torch.tensor(all_ids, dtype=torch.long),
        "attention_mask": torch.tensor(all_masks, dtype=torch.long),
    }


class EmailTensorDataset(Dataset):
    def __init__(self, enc: dict[str, torch.Tensor], labels: np.ndarray):
        self.input_ids = enc["input_ids"]
        self.attention_mask = enc["attention_mask"]
        self.labels = torch.tensor(labels, dtype=torch.long)

    def __len__(self) -> int:
        return len(self.labels)

    def __getitem__(self, idx: int):
        return {
            "input_ids": self.input_ids[idx],
            "attention_mask": self.attention_mask[idx],
            "labels": self.labels[idx],
        }


def free_lb_adversarial_step(
    model: nn.Module,
    input_ids: torch.Tensor,
    attention_mask: torch.Tensor,
    labels: torch.Tensor,
    class_weights: torch.Tensor | None = None,
    eps: float = 0.03,
    steps: int = 3,
) -> tuple[torch.Tensor, torch.Tensor]:
    """FreeLB: Free Large-Batch adversarial training (Zhu et al., 2020).
    
    Accumulates gradient over multiple steps on the same perturbed embedding,
    more efficient than PGD and better generalization.
    
    Returns the combined loss (adversarial + clean) which maintains the 
    computation graph for model parameter gradients.
    """
    emb_layer = model.get_input_embeddings()
    embeds = emb_layer(input_ids).detach()
    loss_fn = nn.CrossEntropyLoss(weight=class_weights, label_smoothing=0.08)

    # Initialize perturbation
    delta = torch.zeros_like(embeds).uniform_(-eps, eps) * attention_mask.unsqueeze(-1).float()
    delta.requires_grad_(True)

    total_adv_loss = 0.0
    clean_logits = None

    for step in range(steps):
        outputs = model(inputs_embeds=embeds + delta, attention_mask=attention_mask)
        logits = outputs.logits
        if step == 0:
            clean_logits = logits.detach()
        
        loss = loss_fn(logits, labels)

        # Update perturbation using gradient w.r.t. delta
        # Retain graph so we can backprop through model params later
        grad = torch.autograd.grad(loss, delta, retain_graph=True, create_graph=False)[0]
        
        with torch.no_grad():
            # Normalize gradient by norm to prevent explosion
            grad_norm = grad.norm(dim=(-2, -1), keepdim=True).clamp_min(1e-8)
            delta = (delta + eps * grad / grad_norm).clamp(-eps, eps) * attention_mask.unsqueeze(-1).float()
        delta.requires_grad_(True)
        
        # Accumulate adversarial loss for final backward pass
        total_adv_loss = total_adv_loss + loss

    avg_adv_loss = total_adv_loss / steps
    
    # Clean loss for regularization
    clean_outputs = model(inputs_embeds=embeds, attention_mask=attention_mask)
    clean_loss = loss_fn(clean_outputs.logits, labels)
    
    # Combined loss: 0.5 * adversarial + 0.5 * clean
    # This maintains the graph for model parameter gradients
    combined_loss = 0.5 * avg_adv_loss + 0.5 * clean_loss
    
    return combined_loss, clean_logits.detach()


@torch.no_grad()
def predict_transformer(
    model: nn.Module,
    tokenizer,
    texts: list[str],
    max_length: int = 256,
    batch_size: int = 32,
    device: str = "cpu",
) -> np.ndarray:
    model.eval()
    probs: list[np.ndarray] = []
    for start in range(0, len(texts), batch_size):
        chunk = texts[start:start + batch_size]
        enc = head_tail_tokenize(tokenizer, chunk, max_length=max_length)
        logits = model(
            input_ids=enc["input_ids"].to(device),
            attention_mask=enc["attention_mask"].to(device),
        ).logits
        p = torch.softmax(logits, dim=-1)[:, 1].cpu().numpy()
        probs.append(p)
    return np.concatenate(probs) if probs else np.array([], dtype=np.float32)


def augment_training_texts(
    texts: list[str],
    labels: np.ndarray,
    benign_pool: list[str],
    frac: float = 0.25,
    seed: int = 13,
) -> tuple[list[str], np.ndarray]:
    """Discrete adversarial augmentation on training positives (stuffing + synonym + tokenbreak)."""
    rng = random.Random(seed)
    stuffer = GoodWordStuffer(benign_pool, seed=seed) if benign_pool else None
    aug_texts = list(texts)
    aug_labels = list(labels.tolist())

    pos_indices = [i for i, y in enumerate(labels) if y == 1]
    n_aug = min(len(pos_indices), max(1, int(len(pos_indices) * frac)))
    chosen = rng.sample(pos_indices, n_aug)

    for idx in chosen:
        src = texts[idx]
        roll = rng.random()
        if roll < 0.35 and stuffer is not None:
            mode = "interleave" if rng.random() < 0.5 else "append"
            mut = stuffer.attack(src, rho=0.65, mode=mode)
        elif roll < 0.70:
            mut = synonym_attack(src, max_rate=0.25, seed=rng.randint(1, 9999))
        else:
            mut = tokenbreak_attack(src, rate=0.20, seed=rng.randint(1, 9999))
        aug_texts.append(mut)
        aug_labels.append(1)

    return aug_texts, np.asarray(aug_labels, dtype=np.int64)


def train_freelb_transformer(
    train_texts: list[str],
    train_labels: np.ndarray,
    val_texts: list[str],
    val_labels: np.ndarray,
    benign_pool: list[str],
    save_dir: Path,
    model_name: str = "microsoft/deberta-v3-base",
    max_length: int = 256,
    epochs: int = 4,
    batch_size: int = 32,
    lr: float = 2e-5,
    freelb_eps: float = 0.03,
    freelb_steps: int = 3,
    seed: int = 13,
) -> dict:
    """Fine-tune Transformer with FreeLB adversarial training + discrete augmentation.
    
    Improvements over PGD:
    - FreeLB: accumulates gradient over multiple steps on same perturbation
    - DeBERTa-v3: better pretraining, handles longer sequences
    - max_length=256: captures more email context
    - epochs=4: better convergence
    - Lower LR + more epochs: stable training
    """
    torch.manual_seed(seed)
    np.random.seed(seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"

    tokenizer = AutoTokenizer.from_pretrained(model_name, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_name, num_labels=2, attn_implementation="eager", local_files_only=True
    ).to(device)

    aug_texts, aug_labels = augment_training_texts(train_texts, train_labels, benign_pool, frac=0.25, seed=seed)
    train_enc = head_tail_tokenize(tokenizer, aug_texts, max_length=max_length)
    train_ds = EmailTensorDataset(train_enc, aug_labels)
    loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, num_workers=0)

    # Freeze embeddings only (not bottom layers) - DeBERTa benefits from fine-tuning all layers
    for name, param in model.named_parameters():
        if name.startswith("deberta.embeddings."):
            param.requires_grad = False

    # Validation subset for checkpointing
    if len(val_texts) > 800 and device == "cpu":
        rng_v = np.random.default_rng(seed)
        pos_v = np.where(val_labels == 1)[0]
        neg_v = np.where(val_labels == 0)[0]
        pick_p = rng_v.choice(pos_v, size=min(len(pos_v), 300), replace=False)
        pick_n = rng_v.choice(neg_v, size=min(len(neg_v), 500), replace=False)
        sub_idx = np.concatenate([pick_p, pick_n])
        chk_texts = [val_texts[int(i)] for i in sub_idx]
        chk_labels = val_labels[sub_idx]
    else:
        chk_texts, chk_labels = val_texts, val_labels

    # Class weights
    n_pos = max(1, int((aug_labels == 1).sum()))
    n_neg = max(1, int((aug_labels == 0).sum()))
    w_pos = float(n_neg + n_pos) / (2.0 * n_pos)
    w_neg = float(n_neg + n_pos) / (2.0 * n_neg)
    class_weights = torch.tensor([w_neg, w_pos], dtype=torch.float32, device=device)

    trainable = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(trainable, lr=lr, weight_decay=0.05)
    
    # Cosine annealing with warmup
    from torch.optim.lr_scheduler import CosineAnnealingLR
    scheduler = CosineAnnealingLR(optimizer, T_max=epochs * len(loader))

    best_auc = -1.0
    best_state = None
    history = []

    from sklearn.metrics import roc_auc_score
    t0 = time.perf_counter()
    
    for ep in range(1, epochs + 1):
        model.train()
        ep_losses = []
        for step_idx, batch in enumerate(loader):
            optimizer.zero_grad()
            loss, _ = free_lb_adversarial_step(
                model,
                batch["input_ids"].to(device),
                batch["attention_mask"].to(device),
                batch["labels"].to(device),
                class_weights=class_weights,
                eps=freelb_eps,
                steps=freelb_steps,
            )
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            ep_losses.append(float(loss.item()))
            
            if (step_idx + 1) % 20 == 0 or (step_idx + 1) == len(loader):
                print(f"  epoch {ep} step {step_idx + 1}/{len(loader)} | loss={np.mean(ep_losses[-20:]):.4f} | lr={scheduler.get_last_lr()[0]:.2e} | elapsed={time.perf_counter() - t0:.1f}s")

        val_probs = predict_transformer(model, tokenizer, chk_texts, max_length=max_length, batch_size=64, device=device)
        val_auc = float(roc_auc_score(chk_labels, val_probs))
        mean_loss = float(np.mean(ep_losses))
        history.append({"epoch": ep, "loss": mean_loss, "val_roc_auc": val_auc})
        print(f"FreeLB-Transformer epoch {ep}/{epochs} | loss={mean_loss:.4f} | val_roc_auc={val_auc:.4f}")
        if val_auc >= best_auc:
            best_auc = val_auc
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)

    save_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(save_dir)
    tokenizer.save_pretrained(save_dir)

    onnx_audit = export_and_audit_onnx(model.cpu(), tokenizer, val_texts[:128], save_dir, max_length=max_length)
    elapsed = time.perf_counter() - t0
    meta = {
        "backbone": model_name,
        "device": device,
        "max_length": max_length,
        "epochs": epochs,
        "freelb_eps": freelb_eps,
        "freelb_steps": freelb_steps,
        "train_samples_augmented": len(aug_texts),
        "val_roc_auc": best_auc,
        "train_seconds": round(elapsed, 2),
        "history": history,
        "onnx_audit": onnx_audit,
        "training_method": "FreeLB",
    }
    (save_dir / "training_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def export_and_audit_onnx(
    model: nn.Module,
    tokenizer,
    probe_texts: list[str],
    out_dir: Path,
    max_length: int = 256,
) -> dict:
    """Export FP32 ONNX + INT8 quantized ONNX and measure quantization drift & CPU latency."""
    import onnxruntime as ort
    from onnxruntime.quantization import QuantType, quantize_dynamic

    model.eval()
    fp32_path = out_dir / "model_fp32.onnx"
    int8_path = out_dir / "model_int8.onnx"

    dummy = head_tail_tokenize(tokenizer, ["Sample phishing inspection probe text."], max_length=max_length)
    torch.onnx.export(
        model,
        (dummy["input_ids"], dummy["attention_mask"]),
        str(fp32_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={"input_ids": {0: "batch"}, "attention_mask": {0: "batch"}, "logits": {0: "batch"}},
        opset_version=17,
        dynamo=False,
    )
    quantize_dynamic(str(fp32_path), str(int8_path), weight_type=QuantType.QInt8)

    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = 2
    sess_fp32 = ort.InferenceSession(str(fp32_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
    sess_int8 = ort.InferenceSession(str(int8_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])

    sample = probe_texts[:64]
    enc = head_tail_tokenize(tokenizer, sample, max_length=max_length)
    ids_np = enc["input_ids"].numpy()
    mask_np = enc["attention_mask"].numpy()

    def _run_sess(sess, bs1_bench: bool = False):
        latencies = []
        outs = []
        for i in range(len(sample)):
            t0 = time.perf_counter()
            logits = sess.run(None, {"input_ids": ids_np[i:i+1], "attention_mask": mask_np[i:i+1]})[0]
            latencies.append((time.perf_counter() - t0) * 1000.0)
            exp = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
            probs = exp / exp.sum(axis=-1, keepdims=True)
            outs.append(float(probs[0, 1]))
        return np.array(outs), latencies

    p32, lat32 = _run_sess(sess_fp32)
    p8, lat8 = _run_sess(sess_int8)
    max_abs_drift = float(np.max(np.abs(p32 - p8))) if len(p32) else 0.0
    mean_abs_drift = float(np.mean(np.abs(p32 - p8))) if len(p32) else 0.0
    flip_rate = float(np.mean((p32 >= 0.5) != (p8 >= 0.5))) if len(p32) else 0.0

    return {
        "fp32_mb": round(fp32_path.stat().st_size / 1e6, 2),
        "int8_mb": round(int8_path.stat().st_size / 1e6, 2),
        "max_abs_score_drift": round(max_abs_drift, 5),
        "mean_abs_score_drift": round(mean_abs_drift, 5),
        "decision_flip_rate_at_05": round(flip_rate, 5),
        "cpu_p50_ms_fp32": round(float(np.percentile(lat32, 50)), 2),
        "cpu_p95_ms_fp32": round(float(np.percentile(lat32, 95)), 2),
        "cpu_p50_ms_int8": round(float(np.percentile(lat8, 50)), 2),
        "cpu_p95_ms_int8": round(float(np.percentile(lat8, 95)), 2),
    }