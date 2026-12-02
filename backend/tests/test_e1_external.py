"""Regression checks for the public baseline evaluation path."""
import pandas as pd
import pytest

from arxai.models.tfidf_baseline import prepare, run_e1


def test_external_baseline_uses_independent_calibration(tmp_path):
    rows = [
        {"source": source, "campaign_id": f"{source}-{group}", "label": label,
         "subject": label, "body_text": "fixture training text"}
        for source in ("first", "external") for group in range(12)
        for label in ("benign", "phishing")
    ]
    path = tmp_path / "fixture.parquet"
    pd.DataFrame(rows).to_parquet(path)
    result = run_e1(str(path), "s4", holdout_source="external")
    assert result["n_test"] == 24
    assert result["threshold"]["n_benign"] == 2
    assert result["meta"]["n_train"] == 16


def test_unknown_label_cannot_become_benign():
    with pytest.raises(ValueError, match="label"):
        prepare(pd.DataFrame({"label": ["unknown"]}))
