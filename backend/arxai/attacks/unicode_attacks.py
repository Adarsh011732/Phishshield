"""Unicode and encoding attack generators (Bad Characters classes, E4).

Implements the three imperceptible-injection families from Boucher et
al. (IEEE S&P 2022) that our normaliser (ARXAI-102) must neutralise:

- homoglyph substitution (Cyrillic/Greek lookalikes from the curated
  HOMOGLYPHS table - the inverse map guarantees the normaliser round-
  trips every character the attacker can substitute);
- zero-width character injection inside words;
- bidirectional-control insertion (visual reordering).

URLs are protected by default: an attack that breaks the link fails the
payload-validity rule and does not count toward ASR (v4.0 section 19).
Domain-display tricks (homoglyphs INSIDE the URL) are a Track B
infrastructure attack (T3), deliberately out of scope here.
"""

from __future__ import annotations

import random
import re

from arxai.attacks.validity import ATTACKS_VERSION, URL_RE
from arxai.normalizer import HOMOGLYPHS

_URL_SPAN = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)


def _url_spans(text: str) -> list[tuple[int, int]]:
    return [m.span() for m in _URL_SPAN.finditer(text)]


def _protected(text: str, i: int, spans: list[tuple[int, int]]) -> bool:
    return any(lo <= i < hi for lo, hi in spans)


# Deterministic inverse map: for each ASCII target, the first confusable
# that maps to it (insertion order of HOMOGLYPHS is fixed).
INVERSE_HOMOGLYPHS: dict[str, str] = {}
for _confusable, _ascii in HOMOGLYPHS.items():
    if _ascii not in INVERSE_HOMOGLYPHS and len(_ascii) == 1:
        INVERSE_HOMOGLYPHS[_ascii] = _confusable


def homoglyph_attack(text: str, rate: float = 0.3, protect_urls: bool = True,
                     seed: int = 13) -> str:
    """Substitute rate-fraction of eligible letters with confusables."""
    if not 0.0 < rate <= 1.0:
        raise ValueError("rate must be in (0, 1]")
    rng = random.Random(seed)
    spans = _url_spans(text) if protect_urls else []
    out = []
    for i, ch in enumerate(text):
        if ch in INVERSE_HOMOGLYPHS and not _protected(text, i, spans) \
                and rng.random() < rate:
            out.append(INVERSE_HOMOGLYPHS[ch])
        else:
            out.append(ch)
    return "".join(out)


def zero_width_attack(text: str, rate: float = 0.2, protect_urls: bool = True,
                      seed: int = 13) -> str:
    """Insert zero-width spaces inside words with probability rate."""
    if not 0.0 < rate <= 1.0:
        raise ValueError("rate must be in (0, 1]")
    rng = random.Random(seed)
    spans = _url_spans(text) if protect_urls else []
    out = []
    for i, ch in enumerate(text):
        out.append(ch)
        if (ch.isalnum() and i + 1 < len(text) and text[i + 1].isalnum()
                and not _protected(text, i, spans) and rng.random() < rate):
            out.append("\u200b")
    return "".join(out)


def bidi_attack(text: str, target: str | None = None,
                protect_urls: bool = True) -> str:
    """Wrap one word with RLO/PDF (\u202e ... \u202c) to visually reorder it."""
    spans = _url_spans(text) if protect_urls else []

    def _safe(pos: int) -> bool:
        return not _protected(text, pos, spans)

    if target and target in text:
        start = text.find(target)
        if _safe(start):
            end = start + len(target)
            return text[:start] + "\u202e" + text[start:end] + "\u202c" + text[end:]

    for token in re.findall(r"[A-Za-z]{4,}", text):
        start = text.find(token)
        if start >= 0 and _safe(start):
            end = start + len(token)
            return text[:start] + "\u202e" + text[start:end] + "\u202c" + text[end:]
    return text
