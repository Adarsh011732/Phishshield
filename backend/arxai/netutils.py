"""Registrable-domain helper backed by tldextract (PSL snapshot, ARXAI-102).

Uses a pinned offline Public Suffix List cache in backend/artifacts/tld_cache
when present, with deterministic fallback to MULTI_PART_SUFFIXES so offline
execution never performs live network requests.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "nhs.uk", "police.uk",
    "co.jp", "or.jp", "ne.jp", "ac.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz",
    "com.br", "com.mx", "com.ar", "com.tr", "com.cn", "com.tw",
    "co.in", "net.in", "org.in", "edu.in", "gov.in", "ac.in",
    "co.kr", "co.id", "com.my", "com.sg", "com.ph", "com.vn",
    "co.th", "com.sa", "com.eg", "com.ng", "com.pk", "co.il",
    "co.za", "com.ua", "com.pl", "com.es", "com.pt", "co.ke",
}

_CACHE_DIR = Path(__file__).resolve().parents[1] / "artifacts" / "tld_cache"


@lru_cache(maxsize=1)
def _extractor():
    try:
        import tldextract
        # suffix_list_urls=() guarantees zero outbound network calls at runtime
        return tldextract.TLDExtract(cache_dir=str(_CACHE_DIR), suffix_list_urls=())
    except Exception:
        return None


def host_of(url_or_host: str) -> str:
    """Extract a lowercase hostname from a URL or bare host."""
    host = (url_or_host or "").strip().lower()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0]
    host = host.split("?", 1)[0]
    host = host.split("#", 1)[0]
    host = host.split("@")[-1]            # strip userinfo before port / IPv6 colons
    if host.startswith("[") and "]" in host:   # IPv6 literal
        return host[1:host.index("]")]
    host = host.split(":", 1)[0]          # strip port
    return host


def registrable_domain(url_or_host: str) -> str:
    """Resolve registrable domain using tldextract PSL snapshot or fallback."""
    host = host_of(url_or_host)
    if not host or "." not in host:
        return host
    labels = host.split(".")
    if labels[-1].isdigit():              # IP address
        return host
    ext = _extractor()
    if ext is not None:
        parsed = ext(host)
        if parsed.domain and parsed.suffix:
            return f"{parsed.domain}.{parsed.suffix}"
    tail = ".".join(labels[-2:])
    if tail in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail


def same_site(a: str, b: str) -> bool:
    """True when both inputs resolve to the same registrable domain."""
    ra, rb = registrable_domain(a), registrable_domain(b)
    return bool(ra) and bool(rb) and ra == rb
