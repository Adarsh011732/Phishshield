import json

import pandas as pd

from arxai.data.ingest import SourceSpec, build_dataset
from arxai.splits import s3_temporal


def test_temporal_quarantine_preserves_strict_chronology():
    rows = [(f"g{i}", f"2025-01-{i:02d}") for i in range(1, 21)]
    rows.extend([("cross", rows[1][1]), ("cross", rows[-1][1]),
                 ("unknown", rows[0][1]), ("unknown", None)])
    frame = pd.DataFrame(rows, columns=["campaign_id", "date"])
    parts = s3_temporal(frame)
    assert parts["train"].date.max() < parts["val"].date.min()
    assert parts["val"].date.max() < parts["test"].date.min()
    assert sum(map(len, parts.values())) == 20
    for part in parts.values():
        assert not {"unknown", "cross"}.intersection(part.campaign_id)


def test_conflicts_quarantine_every_copy(tmp_path):
    specs = []
    for label in ("benign", "phishing"):
        folder = tmp_path / label
        folder.mkdir()
        (folder / "shared.eml").write_bytes(b"Subject: shared\n\nshared fixture")
        (folder / "unique.eml").write_bytes(f"Subject: {label}\n\nunique".encode())
        specs.append(SourceSpec(label, str(folder), label, "eml_dir"))
    for ordered in (specs, specs[::-1]):
        frame = build_dataset(ordered, str(tmp_path / "data.parquet"), str(tmp_path))
        assert set(frame.subject) == {"benign", "phishing"}
        manifest = json.loads((tmp_path / "dataset_manifest.json").read_text())
        assert manifest["conflict_rows"] == 2
        assert manifest["source_by_label"]["benign"] == {"benign": 1, "phishing": 0, "spam": 0}
        assert len((tmp_path / "drops.jsonl").read_text().splitlines()) == 2
