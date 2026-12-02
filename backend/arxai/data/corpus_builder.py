"""Unified multi-source corpus builder with leakage control and structural evidence extraction.

Combines recommended datasets from docs/6, 7, 8, 9:
- Phishing Pot (raw .eml phishing)
- Apache SpamAssassin Public Corpus (raw .eml easy_ham, easy_ham_2, hard_ham, spam)
- CSDMC2010 (raw .eml if available)
- Cleaned Nazario & Enron corpora (fixing mbox blobs & Enron punctuation artifacts)
- HuggingFace mixed-source email datasets (zefang-liu, ealvaradob, cybersectony)
- MTBB Modern Transactional Benign .eml generator (strictly source-tagged)

Strict invariants:
1. Spam is labeled 'spam', never 'phishing' (and dropped by default in binary trainers).
2. All exact-body duplicates & conflicting-label copies are quarantined with drops.jsonl.
3. External benchmark zenodo_external.csv normalized hashes are strictly excluded.
4. Structural + typed entity-relation features (arxai.features f-0.2.0) are computed
   for every message so the GBM branch trains on real features, not length artifacts.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from pathlib import Path

import pandas as pd

from arxai.campaigns import assign_campaign_ids
from arxai.data.manifest import sha256_file, write_jsonl, write_manifest
from arxai.data.mtbb import generate_modern_bec_messages, generate_mtbb_messages
from arxai.features import FEATURE_NAMES, structural_features
from arxai.parse_email import parse_raw_email

_ENRON_PUNCT_RE = re.compile(r"\s+([,.;:!?])")
_ENRON_SLASH_RE = re.compile(r"\s+/\s+")


def clean_enron_spacing(text: str) -> str:
    """Undo legacy Enron tokenizer spacing ('monday , 4 / 3 / 00 .') to remove corpus shortcut."""
    out = _ENRON_PUNCT_RE.sub(r"\1", text or "")
    out = _ENRON_SLASH_RE.sub("/", out)
    return re.sub(r"[ \t]+", " ", out).strip()


def _split_embedded_headers(raw_txt: str) -> tuple[str, str, str]:
    """Extract embedded 'Subject:' and 'From:' header lines if present at start of CSV text."""
    subj = ""
    sender = ""
    body_lines = []
    in_header = True
    for line in (raw_txt or "").splitlines():
        st = line.strip()
        if in_header and re.match(r"(?i)^subject\s*:", st):
            subj = re.sub(r"(?i)^subject\s*:\s*", "", st).strip()
            continue
        if in_header and re.match(r"(?i)^from\s*:", st):
            sender = re.sub(r"(?i)^from\s*:\s*", "", st).strip()
            continue
        if in_header and not st:
            in_header = False
            continue
        in_header = False
        body_lines.append(line)
    body = "\n".join(body_lines).strip() or (raw_txt or "").strip()
    return subj, sender, body


def canonical_hash(subject: str, body: str) -> str:
    canon = " ".join((body or "").casefold().split())
    if not canon:
        canon = " ".join((subject or "").casefold().split())
    return hashlib.sha256(canon.encode("utf-8", errors="replace")).hexdigest()


def _extract_row_from_raw(raw: bytes, source: str, label: str, raw_path: str = "") -> dict | None:
    if not raw or len(raw) > 150_000:
        return None
    ev = parse_raw_email(raw, extract_ocr=False)
    subj = ev["headers"]["subject"] or ""
    body = (ev["text"]["visible"] or ev["text"]["plain"] or "").strip()
    if len(body) < 15 and len(subj) < 5:
        return None
    feats = structural_features(ev)
    row = {
        "id": ev["meta"]["raw_sha256"],
        "source": source,
        "label": label,
        "sender": ev["headers"]["from"],
        "subject": subj[:500],
        "body_text": body[:30_000],
        "date": ev["headers"]["date"],
        "has_raw_eml": True,
        "raw_path": raw_path,
        "sha256": ev["meta"]["raw_sha256"],
    }
    for name in FEATURE_NAMES:
        row[f"feat_{name}"] = float(feats[name])
    return row


def _extract_row_from_text(subject: str, body: str, source: str, label: str, sender: str = "", date: str | None = None) -> dict | None:
    subj = (subject or "").strip()[:500]
    body_clean = (body or "").strip()[:30_000]
    if len(body_clean) < 15 and len(subj) < 5:
        return None
    synthetic_raw = f"From: {sender}\r\nSubject: {subj}\r\n\r\n{body_clean}".encode("utf-8", errors="replace")
    ev = parse_raw_email(synthetic_raw, extract_ocr=False)
    feats = structural_features(ev)
    row_id = canonical_hash(subj, body_clean)
    row = {
        "id": row_id,
        "source": source,
        "label": label,
        "sender": sender,
        "subject": subj,
        "body_text": body_clean,
        "date": date,
        "has_raw_eml": False,
        "raw_path": "",
        "sha256": row_id,
    }
    for name in FEATURE_NAMES:
        row[f"feat_{name}"] = float(feats[name])
    return row


def build_master_corpus(raw_dir: Path, out_path: Path, manifest_dir: Path, external_csv: Path | None = None) -> pd.DataFrame:
    candidates: list[dict] = []

    # Load external holdout hashes so we strictly prevent ANY overlap
    forbidden_hashes: set[str] = set()
    if external_csv and external_csv.exists():
        ext_df = pd.read_csv(external_csv, dtype=str, keep_default_na=False)
        for b in ext_df.get("body_text", []):
            forbidden_hashes.add(canonical_hash("", b))
        print(f"Loaded {len(forbidden_hashes)} forbidden external holdout hashes for strict isolation.")

    # 1. Phishing Pot (real raw .eml phishing)
    pot_dir = raw_dir / "phishing_pot"
    if pot_dir.exists():
        pot_files = sorted(pot_dir.rglob("*.eml"))[:4500]
        added = 0
        for p in pot_files:
            try:
                if p.stat().st_size > 150_000:
                    continue
                row = _extract_row_from_raw(p.read_bytes(), "phishing_pot", "phishing", str(p))
                if row:
                    candidates.append(row)
                    added += 1
            except Exception:
                continue
        print(f"Ingested phishing_pot: {added} raw .eml phishing messages", flush=True)

    # 2. Apache SpamAssassin Public Corpus (easy_ham, easy_ham_2, hard_ham -> benign; spam -> spam)
    sa_dir = raw_dir / "spamassassin"
    if sa_dir.exists():
        for sub, lbl in [("easy_ham", "benign"), ("easy_ham_2", "benign"), ("hard_ham", "benign"), ("spam", "spam")]:
            d = sa_dir / sub
            if not d.exists():
                continue
            added = 0
            for p in sorted(d.iterdir()):
                if not p.is_file():
                    continue
                try:
                    row = _extract_row_from_raw(p.read_bytes(), f"spamassassin_{sub}", lbl, str(p))
                    if row:
                        candidates.append(row)
                        added += 1
                except Exception:
                    continue
            print(f"Ingested spamassassin/{sub} ({lbl}): {added}")

    # 3. CSDMC2010 raw .eml if present
    csdmc_dir = raw_dir / "csdmc2010"
    if csdmc_dir.exists():
        for sub, lbl in [("ham", "benign"), ("spam", "spam")]:
            d = csdmc_dir / sub
            if not d.exists():
                continue
            added = 0
            for p in sorted(d.rglob("*.eml"))[:2000]:
                try:
                    row = _extract_row_from_raw(p.read_bytes(), f"csdmc_{sub}", lbl, str(p))
                    if row:
                        candidates.append(row)
                        added += 1
                except Exception:
                    continue
            print(f"Ingested csdmc2010/{sub} ({lbl}): {added}")

    # 4. Cleaned Nazario CSV (exclude corrupted mbox concatenation rows > 40k chars & MAILER-DAEMON)
    naz_path = raw_dir / "nazario.csv"
    if naz_path.exists():
        ndf = pd.read_csv(naz_path).fillna("")
        ndf = ndf[(ndf["label"] == 1) & ~ndf["sender"].str.contains("MAILER-DAEMON", case=False)]
        added = 0
        for _, r in ndf.iterrows():
            body = str(r.get("body", ""))
            if len(body) > 40_000:
                continue  # skip concatenated mbox blobs
            row = _extract_row_from_text(str(r.get("subject", "")), body, "nazario_clean", "phishing", str(r.get("sender", "")), str(r.get("date", "")))
            if row:
                candidates.append(row)
                added += 1
        print(f"Ingested nazario_clean: {added} (filtered mbox blobs)")

    # 5. Cleaned Enron Spam Data / Ham CSV (clean spacing artifacts so no Enron shortcut)
    enron_path = raw_dir / "enron_spam_data.csv"
    if enron_path.exists():
        edf = pd.read_csv(enron_path).fillna("")
        ham_e = edf[edf["Spam/Ham"].str.lower() == "ham"].sample(n=min(3000, int((edf["Spam/Ham"].str.lower() == "ham").sum())), random_state=13)
        added = 0
        for _, r in ham_e.iterrows():
            subj = clean_enron_spacing(str(r.get("Subject", "")))
            body = clean_enron_spacing(str(r.get("Message", "")))
            row = _extract_row_from_text(subj, body, "enron_clean_ham", "benign", date=str(r.get("Date", "")))
            if row:
                candidates.append(row)
                added += 1
        print(f"Ingested enron_clean_ham: {added}")
    elif (raw_dir / "ham.csv").exists():
        hdf = pd.read_csv(raw_dir / "ham.csv").fillna("")
        ham_rows = hdf[hdf["label"] == "ham"].sample(n=min(2500, int((hdf["label"] == "ham").sum())), random_state=13)
        added = 0
        for _, r in ham_rows.iterrows():
            txt = re.sub(r"(?i)^subject:\s*", "", str(r["text"]))
            s, _, b = txt.partition("\n")
            row = _extract_row_from_text(clean_enron_spacing(s), clean_enron_spacing(b), "enron_clean_ham", "benign")
            if row:
                candidates.append(row)
                added += 1
        print(f"Ingested legacy ham_clean: {added}")

    # 6. HuggingFace mixed-source benign email (strictly clean Safe Email; avoid spam-as-phishing!)
    zef_path = raw_dir / "hf_zefang_phishing.parquet"
    if zef_path.exists():
        try:
            zdf = pd.read_parquet(zef_path).dropna(subset=["Email Text", "Email Type"])
            safe_sub = zdf[zdf["Email Type"] == "Safe Email"]
            if len(safe_sub) > 3500:
                safe_sub = safe_sub.sample(n=3500, random_state=13)
            z_added = 0
            for _, r in safe_sub.iterrows():
                raw_txt = clean_enron_spacing(str(r["Email Text"]))
                if len(raw_txt) > 35_000 or raw_txt.lower() == "empty":
                    continue
                subj_e, snd_e, b_e = _split_embedded_headers(raw_txt)
                row = _extract_row_from_text(subj_e, b_e, "hf_zefang_safe", "benign", sender=snd_e)
                if row:
                    candidates.append(row)
                    z_added += 1
            print(f"Ingested hf_zefang_safe (benign only, spam-free): {z_added}")
        except Exception as exc:
            print(f"Error reading hf_zefang_safe: {exc}")

    cyb_path = raw_dir / "hf_cybersectony_v2.parquet"
    if cyb_path.exists():
        try:
            cdf = pd.read_parquet(cyb_path)
            # Label 0 is legitimate email; exclude short/empty rows & clean Enron punctuation
            cdf_ben = cdf[cdf["label"] == 0]
            if len(cdf_ben) > 3000:
                cdf_ben = cdf_ben.sample(n=3000, random_state=13)
            c_added = 0
            for _, r in cdf_ben.iterrows():
                raw_txt = clean_enron_spacing(str(r["content"]))
                if len(raw_txt) < 30 or len(raw_txt) > 35_000 or raw_txt.lower() == "empty":
                    continue
                subj_e, snd_e, b_e = _split_embedded_headers(raw_txt)
                row = _extract_row_from_text(subj_e, b_e, "hf_cybersectony_benign", "benign", sender=snd_e)
                if row:
                    candidates.append(row)
                    c_added += 1
            print(f"Ingested hf_cybersectony_benign (label 0): {c_added}")
        except Exception as exc:
            print(f"Error reading hf_cybersectony_v2: {exc}")

    # 6b. HuggingFace modern mixed-class English phishing & benign corpora (prevents source=label shortcuts)
    gpt_path = raw_dir / "hf_gpt_phishing.parquet"
    if gpt_path.exists():
        try:
            gdf = pd.read_parquet(gpt_path).dropna(subset=["content", "label"])
            g_ben = gdf[gdf["label"] == 0]
            g_pos = gdf[gdf["label"] == 1]
            if len(g_pos) > 2000:
                g_pos = g_pos.sample(n=2000, random_state=13)
            g_sub = pd.concat([g_ben, g_pos], ignore_index=True)
            g_added = 0
            for _, r in g_sub.iterrows():
                lbl = "phishing" if int(r["label"]) == 1 else "benign"
                subj_e, snd_e, b_e = _split_embedded_headers(str(r["content"]))
                row = _extract_row_from_text(subj_e, b_e, "hf_gpt_mixed", lbl, sender=snd_e)
                if row:
                    candidates.append(row)
                    g_added += 1
            print(f"Ingested hf_gpt_mixed (modern phishing + benign): {g_added}")
        except Exception as exc:
            print(f"Error reading hf_gpt_phishing: {exc}")

    dk_path = raw_dir / "hf_darkknight_phishing.parquet"
    if dk_path.exists():
        try:
            ddf = pd.read_parquet(dk_path)
            d_added = 0
            for _, r in ddf.iterrows():
                lbl = "phishing" if str(r.get("label", "")).lower() == "phishing" else "benign"
                row = _extract_row_from_text(
                    str(r.get("subject", "")), str(r.get("body", "")),
                    "hf_darkknight_mixed", lbl, sender=str(r.get("spoofed_sender", "")),
                )
                if row:
                    candidates.append(row)
                    d_added += 1
            print(f"Ingested hf_darkknight_mixed (balanced scenarios): {d_added}")
        except Exception as exc:
            print(f"Error reading hf_darkknight_phishing: {exc}")

    # 7. MTBB Modern Transactional Benign Benchmark & Modern BEC / URL-free Threat Scenarios
    mtbb_msgs = generate_mtbb_messages(n=2200, seed=13)
    mtbb_added = 0
    for item in mtbb_msgs:
        row = _extract_row_from_raw(item["raw_bytes"], item["source"], item["label"])
        if row:
            candidates.append(row)
            mtbb_added += 1
    print(f"Ingested MTBB modern benign: {mtbb_added}")

    bec_msgs = generate_modern_bec_messages(n=680, seed=42)
    bec_added = 0
    for item in bec_msgs:
        row = _extract_row_from_raw(item["raw_bytes"], item["source"], item["label"])
        if row:
            candidates.append(row)
            bec_added += 1
    print(f"Ingested modern BEC / social-engineering phishing: {bec_added}")

    # Deduplicate by canonical body hash, quarantine label conflicts & external holdout overlaps
    by_hash: dict[str, list[dict]] = defaultdict(list)
    for row in candidates:
        chash = canonical_hash(row["subject"], row["body_text"])
        row["_chash"] = chash
        by_hash[chash].append(row)

    kept: list[dict] = []
    drops: list[dict] = []
    for chash, group in by_hash.items():
        if chash in forbidden_hashes:
            for g in group:
                drops.append({"sha256": g["sha256"], "source": g["source"], "reason": "external_holdout_overlap"})
            continue
        labels = {g["label"] for g in group}
        if len(labels) > 1:
            for g in group:
                drops.append({"sha256": g["sha256"], "source": g["source"], "reason": "label_conflict"})
            continue
        # Prefer raw .eml version over CSV text version when duplicates exist
        group.sort(key=lambda r: (not r["has_raw_eml"], r["source"]))
        kept.append(group[0])
        for dup in group[1:]:
            drops.append({"sha256": dup["sha256"], "source": dup["source"], "reason": "exact_duplicate", "kept_in": group[0]["source"]})

    df = pd.DataFrame(kept).drop(columns=["_chash"])
    df = assign_campaign_ids(df.reset_index(drop=True))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out_path, index=False)

    write_jsonl(str(manifest_dir / "master_drops.jsonl"), drops)
    summary = {
        "total_rows": int(len(df)),
        "label_counts": {k: int(v) for k, v in df["label"].value_counts().items()},
        "source_by_label": df.groupby(["source", "label"]).size().unstack(fill_value=0).to_dict(orient="index"),
        "campaigns": int(df["campaign_id"].nunique()),
        "raw_eml_rows": int(df["has_raw_eml"].sum()),
        "drops_total": len(drops),
        "output_path": str(out_path.resolve()),
        "output_sha256": sha256_file(str(out_path)),
    }
    write_manifest(str(manifest_dir / "master_dataset_manifest.json"), summary)
    print("Built master corpus:", summary["total_rows"], summary["label_counts"], "campaigns:", summary["campaigns"])
    return df


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    build_master_corpus(
        raw_dir=root / "data/raw",
        out_path=root / "data/processed/master_emails.parquet",
        manifest_dir=root / "data/processed",
        external_csv=root / "data/processed/zenodo_external.csv",
    )
