"""Prepare versioned legacy text corpora for offline development training."""
import argparse
import hashlib
from pathlib import Path

import pandas as pd

from arxai.campaigns import assign_campaign_ids
from arxai.data.manifest import sha256_file, write_manifest


def prepare_archives(raw: Path, output: Path):
    phish = pd.read_csv(raw / "nazario.csv").fillna("")
    ham = pd.read_csv(raw / "ham.csv").fillna("")
    # Mailbox administrative records are present even in the phishing archive.
    phish = phish[(phish.label == 1) & ~phish.sender.str.contains("MAILER-DAEMON", case=False)]
    positives = pd.DataFrame({"subject": phish.subject, "body_text": phish.body,
                              "source": "nazario", "label": "phishing"})
    text = ham.loc[ham.label == "ham", "text"].str.replace(r"(?i)^subject:\s*", "", regex=True)
    split = text.str.partition("\n")
    negatives = pd.DataFrame({"subject": split[0], "body_text": split[2],
                              "source": "archived_ham", "label": "benign"})
    data = pd.concat([positives, negatives], ignore_index=True)
    canon = data.body_text.str.casefold().str.split().str.join(" ")
    data["id"] = canon.map(lambda value: hashlib.sha256(value.encode()).hexdigest())
    conflicts = data.groupby("id").label.transform("nunique") > 1
    data = data.loc[~conflicts & canon.ne("")].drop_duplicates("id").copy()
    data["sender"] = ""  # Both exports support text; match the available fields.
    data = assign_campaign_ids(data.reset_index(drop=True))
    output.parent.mkdir(parents=True, exist_ok=True)
    data.to_parquet(output, index=False)
    write_manifest(str(output.with_suffix(".json")), {
        "input_sha256": {name: sha256_file(raw / name) for name in ("ham.csv", "nazario.csv")},
        "conflicting_rows": int(conflicts.sum()), "counts": data.label.value_counts().to_dict(),
        "dataset_sha256": sha256_file(output), "campaigns": data.campaign_id.nunique(),
        "sources": {"ham.csv": "kairess/toy-datasets:spam_ham_dataset.csv@blob-6f47db3e84f40c44915207bfac23c3e22afe7c49",
                    "nazario.csv": "rokibulroni/Phishing-Email-Dataset:Nazario.csv@blob-0a991afe97a6851b213094ebbc6936b9751cc4c7"}})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", type=Path, default=Path("data/raw"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/legacy.parquet"))
    args = parser.parse_args()
    prepare_archives(args.raw, args.output)
