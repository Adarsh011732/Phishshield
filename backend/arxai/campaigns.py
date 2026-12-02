"""Campaign grouping via near-duplicates, sender and URL domains (ARXAI-101).

A campaign is a set of messages sharing a template, sender infrastructure
or lure (v4.0 glossary). Grouping is required for leakage-free splits
(S2/S3) and for campaign-level bootstrap intervals (v4.0 section 28.2).

Procedure (v4.0 section 26.2):
1. MinHash/LSH over word shingles -> near-duplicate links;
2. union by sender registrable domain;
3. union by shared URL registrable domain found in the body;
4. connected components via union-find; component id = campaign_id.

Determinism: fixed LSH parameters and a seeded hash family; the same
input frame always yields the same campaign ids.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

import numpy as np
import pandas as pd

from arxai import CAMPAIGN_VERSION
from arxai.netutils import host_of, registrable_domain

NUM_PERM = 64
BANDS = 8
ROWS = 8                       # BANDS * ROWS == NUM_PERM
SHINGLE_K = 5
MAX_BUCKET = 50                # skip degenerate buckets (common boilerplate)
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


class _UnionFind:
    def __init__(self):
        self.parent: dict[int, int] = {}

    def find(self, x: int) -> int:
        self.parent.setdefault(x, x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:          # path compression
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _word_shingles(text: str, k: int = SHINGLE_K) -> set[str]:
    words = re.sub(r"\s+", " ", (text or "").lower()).split()
    if len(words) < k:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + k]) for i in range(len(words) - k + 1)}


def _shingle_hash(shingle: str) -> int:
    # 63-bit value so the int64 pipeline below can never overflow
    return int.from_bytes(
        hashlib.blake2b(shingle.encode("utf-8"), digest_size=8).digest(), "big"
    ) & ((1 << 63) - 1)


class _MinHasher:
    """Seeded universal-hash MinHash (fixed a, b for determinism).

    Uses the Mersenne prime 2^31 - 1 with int64 arithmetic so products
    cannot overflow: a, b < 2^31 and (h mod p) < 2^31 keeps a*h < 2^62.
    """

    def __init__(self, num_perm: int = NUM_PERM, seed: int = 13):
        rng = np.random.default_rng(seed)
        self.num_perm = num_perm
        self.prime = np.int64((1 << 31) - 1)
        self.a = rng.integers(1, int(self.prime), size=num_perm, dtype=np.int64)
        self.b = rng.integers(0, int(self.prime), size=num_perm, dtype=np.int64)

    def signature(self, text: str) -> np.ndarray:
        hashes = np.fromiter(
            (_shingle_hash(s) for s in _word_shingles(text)),
            dtype=np.int64,
        )
        if hashes.size == 0:
            return np.full(self.num_perm, np.iinfo(np.int64).max, dtype=np.int64)
        vals = (self.a[np.newaxis, :] * (hashes[:, np.newaxis] % self.prime)
                + self.b[np.newaxis, :]) % self.prime
        return vals.min(axis=0)


def _url_domains(text: str) -> set[str]:
    domains = set()
    for url in URL_RE.findall(text or ""):
        d = registrable_domain(host_of(url))
        if d:
            domains.add(d)
    return domains


def _sender_domain(sender: str) -> str:
    # "Name <user@host>" -> registrable domain of host
    addr = sender or ""
    if "<" in addr and ">" in addr:
        addr = addr.split("<", 1)[1].split(">", 1)[0]
    host = addr.split("@")[-1] if "@" in addr else ""
    return registrable_domain(host)


def assign_campaign_ids(df: pd.DataFrame,
                        text_col: str = "body_text",
                        sender_col: str = "sender") -> pd.DataFrame:
    """Return a copy of df with a campaign_id column added.

    Near-duplicate links use LSH banding on MinHash signatures; sender and
    URL registrable domains are exact-union keys. Deterministic.
    """
    out = df.reset_index(drop=True).copy()
    n = len(out)
    uf = _UnionFind()
    for i in range(n):
        uf.find(i)

    # 1. MinHash + LSH banding
    hasher = _MinHasher()
    sigs = np.stack([hasher.signature(t) for t in out[text_col].fillna("")])
    for band in range(BANDS):
        lo, hi = band * ROWS, (band + 1) * ROWS
        buckets: dict[bytes, list[int]] = {}
        for i in range(n):
            key = sigs[i, lo:hi].tobytes()
            bucket = buckets.setdefault(key, [])
            if len(bucket) < MAX_BUCKET:
                bucket.append(i)
        for members in buckets.values():
            if len(members) > 1:
                for j in members[1:]:
                    uf.union(members[0], j)

    # 2. sender domain
    by_sender: dict[str, int] = {}
    for i, sender in enumerate(out[sender_col].fillna("")):
        d = _sender_domain(sender)
        if d:
            if d in by_sender:
                uf.union(by_sender[d], i)
            else:
                by_sender[d] = i

    # 3. shared URL registrable domain
    by_url: dict[str, int] = {}
    for i, text in enumerate(out[text_col].fillna("")):
        for d in _url_domains(text):
            if d in by_url:
                uf.union(by_url[d], i)
            else:
                by_url[d] = i

    roots: dict[int, int] = {}
    campaign_ids: list[str] = []
    for i in range(n):
        root = uf.find(i)
        if root not in roots:
            roots[root] = len(roots)
        campaign_ids.append(f"cmp-{roots[root]:06d}")
    out["campaign_id"] = campaign_ids
    out.attrs["campaign_version"] = CAMPAIGN_VERSION
    return out


def campaign_stats(df: pd.DataFrame) -> dict:
    sizes = df.groupby("campaign_id").size()
    return {
        "n_messages": int(len(df)),
        "n_campaigns": int(sizes.size),
        "mean_size": float(sizes.mean()) if sizes.size else 0.0,
        "singletons": int((sizes == 1).sum()),
        "version": CAMPAIGN_VERSION,
    }
