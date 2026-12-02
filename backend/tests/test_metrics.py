"""Fixed-FPR metric tests (v4.0 sections 25.2 and 28)."""

import numpy as np

from arxai.metrics import (
    brier,
    campaign_bootstrap_recall,
    clopper_pearson,
    ece,
    prevalence_adjusted_precision,
    recall_at_threshold,
    rule_of_three,
    threshold_at_fpr,
    wilson,
)


def _toy_scores(n0=1000, n1=500, seed=0):
    rng = np.random.default_rng(seed)
    benign = rng.uniform(0.0, 0.4, n0)
    phish = rng.uniform(0.6, 1.0, n1)
    scores = np.concatenate([benign, phish])
    y = np.concatenate([np.zeros(n0, dtype=int), np.ones(n1, dtype=int)])
    return y, scores


def test_threshold_meets_target_fpr():
    y, scores = _toy_scores()
    tau, info = threshold_at_fpr(y, scores, 0.01)
    assert info["achieved_fpr"] <= 0.01
    assert info["n_benign"] == 1000
    report = recall_at_threshold(y, scores, tau)
    assert report["recall"] >= 0.99
    assert report["fpr"] <= 0.01


def test_threshold_lowest_qualifying_at_loose_target():
    y, scores = _toy_scores()
    tau, info = threshold_at_fpr(y, scores, 0.5)
    assert info["achieved_fpr"] <= 0.5
    # loose target should not push tau above the benign score mass
    assert tau <= 0.5


def test_clopper_pearson_zero_events():
    lo, hi = clopper_pearson(0, 3000)
    assert lo == 0.0
    assert 0.0011 < hi < 0.0013   # ~3/n with two-sided 95%


def test_rule_of_three():
    assert abs(rule_of_three(3000) - 0.001) < 1e-12


def test_prevalence_adjusted_precision_known_value():
    # R=0.90, f=0.1%, r=0.1% -> ~0.474 (v4.0 section 28.4 illustration)
    value = prevalence_adjusted_precision(0.90, 0.001, 0.001)
    assert abs(value - 0.47393) < 0.001


def test_campaign_bootstrap_resamples_campaigns():
    y = np.ones(100, dtype=int)
    scores = np.full(100, 0.9)
    campaigns = np.repeat(np.arange(10), 10)
    result = campaign_bootstrap_recall(y, scores, campaigns, tau=0.5, n_boot=200)
    assert result["mean"] == 1.0
    assert result["ci95"] == (1.0, 1.0)
    assert result["n_campaigns"] == 10


def test_wilson_bounds_valid():
    lo, hi = wilson(1, 2)
    assert 0.0 <= lo <= hi <= 1.0


def test_ece_and_brier():
    conf = np.array([0.9, 0.1])
    y = np.array([1, 0])
    assert 0.0 <= ece(conf, y, n_bins=10) < 0.2
    assert abs(brier(conf, y) - 0.01) < 1e-9


def test_threshold_retains_positives_in_benign_score_gap():
    tau, info = threshold_at_fpr([0, 0, 1], [0.1, 0.9, 0.5], 0.5)
    assert 0.1 < tau <= 0.5
    assert info["achieved_fpr"] == 0.5


def test_threshold_excludes_entire_tied_boundary():
    tau, info = threshold_at_fpr([0, 0, 0], [0.3, 0.8, 0.8], 1 / 3)
    assert tau > 0.8
    assert info["achieved_fpr"] == 0
