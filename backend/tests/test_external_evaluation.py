import pandas as pd
import pytest

from arxai.models.external import evaluate


def test_holdout_reconciles_exclusions_and_policy_outputs(tmp_path):
    from arxai.models.fusion import train

    development = pd.DataFrame([
        {"body_text": f"training message {i} {label}", "subject": label,
         "label": label, "campaign_id": i}
        for i in range(24) for label in ("benign", "phishing")
    ])
    development.loc[0, "body_text"] = "overlap"
    reference = tmp_path / "development.parquet"
    development.to_parquet(reference)
    model = tmp_path / "model.joblib"
    train(reference, model)
    frame = pd.DataFrame({
        "body_text": [" Overlap ", "", "conflict", "CONFLICT", "one", "two", "Two"],
        "label": ["benign", "benign", "benign", "phishing", "benign", "phishing", "phishing"],
        "source": "fixture",
    })
    holdout = tmp_path / "external.csv"
    frame.to_csv(holdout, index=False)
    result = evaluate(holdout, reference, model)
    assert result["excluded"] == {"development_overlap": 1, "empty": 1, "conflicting_labels": 2, "duplicate": 1}
    assert result["eligible"] == 2
    assert sum(sum(v.values()) for v in result["overall"]["counts"].values()) == 2
    with pytest.raises(ValueError, match="reference"):
        evaluate(holdout, holdout, model)
