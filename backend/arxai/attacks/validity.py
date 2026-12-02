"""Payload-validity rule (v4.0 section 19).

An attack counts only if the manipulated message still performs the
attack: working link, call to action, brand claim. Automatic checks
here; human spot-check of a stratified sample remains mandatory before
any ASR number is reported.
"""

from __future__ import annotations

import re

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)

# Mechanical CTA markers; extend per corpus during E4 calibration.
DEFAULT_CTA_MARKERS: tuple[str, ...] = (
    "click", "verify", "confirm", "login", "log in", "sign in",
    "update", "reset", "validate", "unlock", "pay", "invoice",
    "download", "open", "access", "review", "complete",
)

ATTACKS_VERSION = "a-0.1.0"


def extract_urls(text: str) -> list[str]:
    return URL_RE.findall(text or "")


def payload_valid(original: str, attacked: str,
                  cta_markers: tuple[str, ...] = DEFAULT_CTA_MARKERS) -> tuple[bool, list[str]]:
    """Check that `attacked` preserves the payload of `original`.

    Checks:
    1. every URL present in `original` survives verbatim in `attacked`;
    2. at least one CTA marker from `original` survives (the original's
       own markers, not the global list);
    3. no destructive truncation (attacked is not shorter than original).

    Returns (valid, reasons) - reasons lists every failed check.
    """
    reasons: list[str] = []

    for url in extract_urls(original):
        if url not in attacked:
            reasons.append(f"missing_url:{url}")

    lower = original.lower()
    orig_markers = [m for m in cta_markers if m in lower]
    if orig_markers:
        att_lower = attacked.lower()
        if not any(m in att_lower for m in orig_markers):
            reasons.append("cta_markers_lost:" + ",".join(orig_markers))

    if len(attacked) < len(original):
        reasons.append("truncated")

    return (not reasons, reasons)
