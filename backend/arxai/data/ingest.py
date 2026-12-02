"""Multi-corpus ingestion with deduplication and manifests (ARXAI-101).

Corpus sources and their licences are catalogued in
docs/6_RESEARCH_LITERATURE_REVIEW.md section 4. This module does NOT
download anything; it ingests corpora already on disk and produces:

- a Parquet dataset with the uniform schema below;
- a JSON manifest (per-source counts, output hash, created_at);
- a JSONL drops log (every dedup drop with reason).

Schema (v1): id, source, label, sender, subject, body_text, has_html,
n_urls, date, raw_path, sha256.

Label discipline (doc 6 section 4.7): "spam" is distinct from
"phishing". TREC/SpamAssassin/CEAS are spam corpora and must never be
used as phishing positives; the baseline trainer drops "spam" rows by
default.
"""

from __future__ import annotations

import mailbox
import os
from collections import defaultdict
from dataclasses import dataclass

import pandas as pd

from arxai import CAMPAIGN_VERSION
from arxai.data.manifest import sha256_file, write_jsonl, write_manifest
from arxai.parse_email import parse_raw_email

DATASET_SCHEMA_VERSION = "d-0.2.0"

VALID_LABELS = ("phishing", "spam", "benign")
VALID_FORMATS = ("mbox", "maildir", "eml_dir")


@dataclass
class SourceSpec:
    name: str
    path: str
    label: str
    fmt: str            # mbox | maildir | eml_dir
    source_url: str = ""
    accessed: str = ""

    def __post_init__(self):
        if self.label not in VALID_LABELS:
            raise ValueError(f"label must be one of {VALID_LABELS}, got {self.label}")
        if self.fmt not in VALID_FORMATS:
            raise ValueError(f"fmt must be one of {VALID_FORMATS}, got {self.fmt}")
        if not os.path.exists(self.path):
            raise FileNotFoundError(self.path)


def _row_from_raw(raw: bytes, spec: SourceSpec, raw_path: str) -> dict | None:
    if not raw:
        return None
    ev = parse_raw_email(raw)
    headers = ev["headers"]
    text = ev["text"]
    return {
        "id": ev["meta"]["raw_sha256"],
        "source": spec.name,
        "label": spec.label,
        "sender": headers["from"],
        "subject": headers["subject"],
        "body_text": text["visible"] or text["plain"],
        "has_html": text["html_present"],
        "n_urls": len(ev["urls"]),
        "date": headers["date"],
        "raw_path": os.path.abspath(raw_path),
        "sha256": ev["meta"]["raw_sha256"],
    }


def _iter_mbox(spec: SourceSpec):
    box = mailbox.mbox(spec.path)
    for i, msg in enumerate(box):
        try:
            raw = msg.as_bytes()
        except Exception:
            continue
        yield raw, f"{spec.path}#{i}"


def _iter_maildir(spec: SourceSpec):
    for root, _dirs, files in os.walk(spec.path):
        for name in sorted(files):
            path = os.path.join(root, name)
            try:
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            yield raw, path


def build_dataset(specs: list[SourceSpec], out_path: str,
                  manifest_dir: str) -> pd.DataFrame:
    """Ingest all sources, dedupe by content hash, write Parquet + manifest.

    Dedup is exact-hash only here; MinHash near-duplicate grouping happens
    downstream in arxai.campaigns (v4.0 section 26.2 two-stage procedure).
    """
    rows: list[dict] = []
    occurrences = defaultdict(list)
    first_rows = {}
    drops = []
    per_source = []

    for index, spec in enumerate(specs):
        stats = {
            "name": spec.name, "path": spec.path, "label": spec.label,
            "fmt": spec.fmt, "source_url": spec.source_url, "accessed": spec.accessed,
            "kept": 0, "duplicates": 0, "errors": 0, "conflicts": 0,
        }
        per_source.append(stats)
        iterator = _iter_mbox(spec) if spec.fmt == "mbox" else _iter_maildir(spec)
        for raw, raw_path in iterator:
            row = _row_from_raw(raw, spec, raw_path)
            if row is None:
                stats["errors"] += 1
                continue
            digest = row["sha256"]
            first_rows.setdefault(digest, row)
            occurrences[digest].append((index, raw_path))

    for digest, copies in occurrences.items():
        conflict = len({specs[index].label for index, _ in copies}) > 1
        for position, (index, path) in enumerate(copies):
            if not conflict and position == 0:
                rows.append(first_rows[digest])
                per_source[index]["kept"] += 1
                continue
            per_source[index]["conflicts" if conflict else "duplicates"] += 1
            drops.append({
                "sha256": digest, "reason": "label_conflict" if conflict else "exact_duplicate",
                "dropped_from": specs[index].name, "label": specs[index].label,
                "raw_path": path, "kept_in": None if conflict else first_rows[digest]["source"],
            })

    inventory = {spec.name: dict.fromkeys(VALID_LABELS, 0) for spec in specs}
    for stats in per_source:
        inventory[stats["name"]][stats["label"]] += stats["kept"]

    df = pd.DataFrame(rows, columns=[
        "id", "source", "label", "sender", "subject", "body_text",
        "has_html", "n_urls", "date", "raw_path", "sha256",
    ])

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    df.to_parquet(out_path, index=False)

    write_jsonl(os.path.join(manifest_dir, "drops.jsonl"), drops)
    write_manifest(os.path.join(manifest_dir, "dataset_manifest.json"), {
        "schema_version": DATASET_SCHEMA_VERSION,
        "campaign_grouping_version": CAMPAIGN_VERSION,
        "sources": per_source,
        "total_rows": int(len(df)),
        "label_counts": {k: int(v) for k, v in df["label"].value_counts().items()},
        "source_by_label": inventory,
        "dedup_dropped": sum(item["duplicates"] for item in per_source),
        "conflict_rows": sum(item["conflicts"] for item in per_source),
        "output_path": os.path.abspath(out_path),
        "output_sha256": sha256_file(out_path) if len(df) else "",
    })
    return df

if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Ingest labelled local email collections from a JSON source list.")
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--manifests", type=Path, required=True)
    args = parser.parse_args()
    definitions = json.loads(args.sources.read_text(encoding="utf-8-sig"))
    specs = []
    for entry in definitions:
        entry["path"] = str((args.sources.parent / entry["path"]).resolve())
        specs.append(SourceSpec(**entry))
    build_dataset(specs, str(args.out), str(args.manifests))
