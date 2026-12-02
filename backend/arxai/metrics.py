"""Fixed-FPR evaluation metrics (v4.0 sections 25.2, 28).

The operating point of a detector is recall at a stated, very low FPR.
This module implements:

- threshold_at_fpr: lowest validation threshold whose empirical FPR meets
  the target (thresholds are frozen before touching test data);
- Clopper-Pearson exact intervals and Wilson intervals for proportions;
- rule-of-three arithmetic for zero-event FPR bounds;
- campaign-level bootstrap for recall/ASR/AUROC intervals (resample
  campaigns, not messages - messages within a campaign are dependent);
- prevalence-adjusted precision;
- ECE and Brier score for calibration reporting.
"""

from __future__ import annotations

import numpy as np
from scipy import stats


# ---------------------------------------------------------------------------
# Threshold selection
# ---------------------------------------------------------------------------

def threshold_at_fpr(y_val: np.ndarray, scores_val: np.ndarray,
                     target_fpr: float) -> tuple[float, dict]:
    """Lowest threshold tau with FPR_val(tau) <= target_fpr.

    Returns (tau, info). info contains achieved FPR, benign count n0 and
    the number of allowed false positives. Ties are broken conservatively
    (a benign score equal to tau counts as a false positive).
    """
    y_val = np.asarray(y_val)
    scores_val = np.asarray(scores_val, dtype=float)
    if not 0 <= target_fpr <= 1:
        raise ValueError("target_fpr must be between zero and one")
    benign = scores_val[y_val == 0]
    n0 = benign.size
    if n0 == 0:
        raise ValueError("no benign validation examples; FPR target not "
                         "supportable (v4.0 section 28.3)")
    allowed = int(np.floor(target_fpr * n0 + 1e-9))

    if not np.isfinite(benign).all():
        raise ValueError("benign calibration scores must be finite")
    if allowed == n0:
        tau = float("-inf")
    else:
        # Exclude the largest benign score that must stay below threshold.
        boundary = np.partition(benign, n0 - allowed - 1)[n0 - allowed - 1]
        tau = float(np.nextafter(boundary, np.inf))
    achieved = float((benign >= tau).mean())
    info = {"n_benign": int(n0), "allowed_fp": allowed,
            "achieved_fpr": achieved, "target_fpr": target_fpr}
    return tau, info


# ---------------------------------------------------------------------------
# Intervals
# ---------------------------------------------------------------------------

def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided interval for a binomial proportion."""
    if n == 0:
        return (0.0, 1.0)
    lo = stats.beta.ppf(alpha / 2, k, n - k + 1) if k > 0 else 0.0
    hi = stats.beta.ppf(1 - alpha / 2, k + 1, n - k) if k < n else 1.0
    return (float(lo), float(hi))


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (float(max(0.0, centre - half)), float(min(1.0, centre + half)))


def rule_of_three(n: int) -> float:
    """One-sided 95% upper bound on FPR given zero false positives in n
    benign trials: ~3/n (v4.0 section 28.3)."""
    return 3.0 / n


# ---------------------------------------------------------------------------
# Recall at frozen threshold
# ---------------------------------------------------------------------------

def recall_at_threshold(y_test: np.ndarray, scores_test: np.ndarray,
                        tau: float) -> dict:
    y_test = np.asarray(y_test)
    scores_test = np.asarray(scores_test, dtype=float)
    pos = y_test == 1
    tp = int(((scores_test >= tau) & pos).sum())
    n_pos = int(pos.sum())
    fp = int(((scores_test >= tau) & ~pos).sum())
    n_neg = int((~pos).sum())
    recall = tp / n_pos if n_pos else float("nan")
    fpr = fp / n_neg if n_neg else float("nan")
    lo, hi = clopper_pearson(tp, n_pos)
    return {
        "tau": tau, "tp": tp, "n_pos": n_pos, "fp": fp, "n_neg": n_neg,
        "recall": recall, "recall_ci95": (lo, hi),
        "fpr": fpr, "fpr_ci95": clopper_pearson(fp, n_neg),
        "n_benign_support": n_neg,
    }


def campaign_bootstrap_recall(y: np.ndarray, scores: np.ndarray,
                              campaigns: np.ndarray, tau: float,
                              n_boot: int = 1000,
                              seed: int = 13) -> dict:
    """Bootstrap resample CAMPAIGNS (not messages) and recompute recall at
    the frozen tau. Returns mean and 95% percentile interval."""
    y = np.asarray(y)
    scores = np.asarray(scores, dtype=float)
    campaigns = np.asarray(campaigns)
    pos_idx = np.where(y == 1)[0]
    if pos_idx.size == 0:
        return {"mean": float("nan"), "ci95": (float("nan"), float("nan")),
                "n_campaigns": int(np.unique(campaigns).size)}

    by_campaign: dict[object, np.ndarray] = {}
    for idx in pos_idx:
        by_campaign.setdefault(campaigns[idx], np.array([], dtype=int))
        by_campaign[campaigns[idx]] = np.append(by_campaign[campaigns[idx]], idx)
    group_list = list(by_campaign.values())
    if not group_list:
        return {"mean": float("nan"), "ci95": (float("nan"), float("nan")),
                "n_campaigns": 0}

    rng = np.random.default_rng(seed)
    vals = []
    n_groups = len(group_list)
    for _ in range(n_boot):
        pick = rng.integers(0, n_groups, size=n_groups)
        idx = np.concatenate([group_list[i] for i in pick])
        detected = float((scores[idx] >= tau).mean())
        vals.append(detected)
    vals = np.array(vals)
    return {
        "mean": float(vals.mean()),
        "ci95": (float(np.percentile(vals, 2.5)),
                 float(np.percentile(vals, 97.5))),
        "n_campaigns": n_groups,
    }


# ---------------------------------------------------------------------------
# Calibration and prevalence
# ---------------------------------------------------------------------------

def prevalence_adjusted_precision(recall: float, fpr: float,
                                  prevalence: float) -> float:
    """Precision at a stated base rate r (v4.0 section 28.4)."""
    if recall + fpr == 0:
        return float("nan")
    num = recall * prevalence
    return float(num / (num + fpr * (1 - prevalence)))


def ece(confidences: np.ndarray, y_true: np.ndarray, n_bins: int = 10) -> float:
    """Expected calibration error with equal-width bins."""
    confidences = np.asarray(confidences, dtype=float)
    y_true = np.asarray(y_true)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    total = len(confidences)
    if total == 0:
        return float("nan")
    err = 0.0
    for i in range(n_bins):
        mask = (confidences > edges[i]) & (confidences <= edges[i + 1])
        if mask.sum() == 0:
            continue
        conf = confidences[mask].mean()
        acc = y_true[mask].mean()
        err += (mask.sum() / total) * abs(acc - conf)
    return float(err)


def brier(probabilities: np.ndarray, y_true: np.ndarray) -> float:
    probabilities = np.asarray(probabilities, dtype=float)
    y_true = np.asarray(y_true, dtype=float)
    return float(np.mean((probabilities - y_true) ** 2))
