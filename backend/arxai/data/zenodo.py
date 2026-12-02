"""Prepare the checksum-verified v3 Zenodo challenge for frozen-model scoring."""
import argparse
import hashlib
from pathlib import Path

import pandas as pd


def prepare(source, metadata, destination):
    # The publisher distributed the CSV with CRLF line endings.
    data = source.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    if hashlib.md5(data).hexdigest() != "7047687b5a0040907f40b8728cfd3d68":
        raise ValueError("input does not match Zenodo record 23954793 version 3")
    frame = pd.read_csv(source).rename(columns={"Email Text": "body_text", "Email Type": "label"})
    meta_bytes = metadata.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    if hashlib.md5(meta_bytes).hexdigest() != "3b79f7817d7f9f631032689c506b3414":
        raise ValueError("metadata checksum mismatch")
    meta = pd.read_csv(metadata)
    if meta.record_id.tolist() != list(range(1, len(frame) + 1)) or not frame.label.equals(meta.email_type):
        raise ValueError("metadata and message rows disagree")
    frame["source_category"] = meta.source_category
    frame["label"] = frame.label.map({"Safe Email": "benign", "Phishing Email": "phishing"})
    frame["source"] = "Zenodo 23954793 v3"
    destination.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(destination, index=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("data/raw/zenodo_v3.csv"))
    parser.add_argument("--out", type=Path, default=Path("data/processed/zenodo_external.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("data/raw/zenodo_v3_metadata.csv"))
    args = parser.parse_args()
    prepare(args.source, args.metadata, args.out)
