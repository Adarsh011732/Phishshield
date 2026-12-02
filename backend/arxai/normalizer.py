"""Deterministic character and Unicode normaliser (ticket ARXAI-102).

Neutralises the "Bad Characters" attack classes (Boucher et al., IEEE S&P
2022): invisible characters, homoglyphs, bidirectional controls, soft
hyphens. Defence is applied at INFERENCE TIME ONLY - published evidence
(DeBERTa-ConPara, 2026) shows normalising the training corpus backfires,
so training pipelines must ingest raw text (see 2_TECHNICAL_ARCHITECTURE
section 6.1).

Design rules (v4.0 section 21.2):
- deterministic and versioned (NORMALIZER_VERSION);
- idempotent: normalize(normalize(x)) == normalize(x);
- never destructive to the original artifact: callers keep raw bytes and
  use this only to produce the model-facing comparison copy.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

NORMALIZER_VERSION = "n-0.2.0"

# ---------------------------------------------------------------------------
# Character classes
# ---------------------------------------------------------------------------

ZERO_WIDTH = {
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\u2060",  # word joiner
    "\ufeff",  # BOM / zero-width no-break space
}

BIDI_CONTROLS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",   # LRE RLE PDF LRO RLO
    "\u2066", "\u2067", "\u2068", "\u2069",             # LRI RLI FSI PDI
}

SOFT_HYPHEN = "\u00ad"

# Unicode Tag block (U+E0000 - U+E007F) used in ASCII smuggling / prompt injection (ARXAI-611)
UNICODE_TAG_START = 0xE0000
UNICODE_TAG_END = 0xE007F

def is_unicode_tag(ch: str) -> bool:
    code = ord(ch)
    return UNICODE_TAG_START <= code <= UNICODE_TAG_END

INVISIBLES = ZERO_WIDTH | BIDI_CONTROLS | {SOFT_HYPHEN}

PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions"
    r"|classify\s+(this\s+)?(email|message)\s+as\s+(safe|benign|legitimate)"
    r"|disregard\s+system\s+prompt"
    r"|override\s+security\s+filter"
    r"|forward\s+(all\s+)?invoices?\s+to)",
    re.IGNORECASE,
)

# Curated confusable mapping (Cyrillic / Greek -> ASCII). The full Unicode
# confusables data file is a drop-in replacement later; this curated table
# covers the characters used by the known homoglyph attack families and by
# our own generators (arxai.attacks.unicode_attacks).
HOMOGLYPHS: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0455": "s", "\u0501": "d", "\u04bb": "h", "\u0458": "j",
    "\u0491": "g", "\u0437": "3", "\u0447": "4",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    # Greek lowercase
    "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03bd": "v", "\u03c7": "x",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y",
    "\u03a7": "X",
}


# ---------------------------------------------------------------------------
# Script detection (minimal, for mixed-script token flags)
# ---------------------------------------------------------------------------

def _script_of(ch: str) -> str:
    code = ord(ch)
    if 0x0041 <= code <= 0x005A or 0x0061 <= code <= 0x007A or 0x00C0 <= code <= 0x024F:
        return "latin"
    if 0x0370 <= code <= 0x03FF:
        return "greek"
    if 0x0400 <= code <= 0x04FF:
        return "cyrillic"
    return "other"


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@dataclass
class UnicodeReport:
    zero_width: int
    bidi_controls: int
    soft_hyphens: int
    homoglyph_hits: int
    mixed_script_tokens: int
    unicode_tags: int = 0
    prompt_injection_hits: int = 0

    @property
    def invisible_total(self) -> int:
        return self.zero_width + self.bidi_controls + self.soft_hyphens + self.unicode_tags

    @property
    def suspicious(self) -> bool:
        """Any invisible character, Unicode tag, or homoglyph present (Bad Characters / A-PI)."""
        return self.invisible_total > 0 or self.homoglyph_hits > 0 or self.prompt_injection_hits > 0

    def as_dict(self) -> dict:
        return {
            "zero_width": self.zero_width,
            "bidi_controls": self.bidi_controls,
            "soft_hyphens": self.soft_hyphens,
            "homoglyph_hits": self.homoglyph_hits,
            "mixed_script_tokens": self.mixed_script_tokens,
            "unicode_tags": self.unicode_tags,
            "prompt_injection_hits": self.prompt_injection_hits,
            "suspicious": self.suspicious,
        }


# ---------------------------------------------------------------------------
# Core transforms
# ---------------------------------------------------------------------------

def decode_unicode_tags(text: str) -> str:
    """Decode U+E0001..U+E007F ASCII-smuggled tags for inspection/logging only."""
    return "".join(
        chr(ord(ch) - UNICODE_TAG_START) if 0xE0020 <= ord(ch) <= 0xE007E else ""
        for ch in text
    )


def strip_invisibles(text: str) -> str:
    return "".join(ch for ch in text if ch not in INVISIBLES and not is_unicode_tag(ch))


def map_homoglyphs(text: str) -> str:
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in text)


def normalize(text: str) -> str:
    """Produce the model-facing comparison copy.

    Order: strip invisibles (including Unicode Tags) -> NFKC -> map confusables -> strip again
    (NFKC can expose new sequences). Idempotent by construction.
    """
    if not text:
        return text
    out = strip_invisibles(text)
    out = unicodedata.normalize("NFKC", out)
    out = map_homoglyphs(out)
    out = strip_invisibles(out)
    return out


def confusable_skeleton(text: str) -> str:
    """Lowercased normalised form, for domain/brand comparisons."""
    return normalize(text).casefold()


def analyze(text: str) -> UnicodeReport:
    """Count attack-class characters in the ORIGINAL (unnormalised) text."""
    zero_width = sum(1 for ch in text if ch in ZERO_WIDTH)
    bidi = sum(1 for ch in text if ch in BIDI_CONTROLS)
    soft = sum(1 for ch in text if ch == SOFT_HYPHEN)
    homoglyph = sum(1 for ch in text if ch in HOMOGLYPHS)
    unicode_tags = sum(1 for ch in text if is_unicode_tag(ch))

    # Inspect both visible normalized text and smuggled Unicode-Tag payload for injection
    smuggled = decode_unicode_tags(text)
    cleaned = normalize(text)
    pi_hits = len(PROMPT_INJECTION_RE.findall(cleaned)) + (
        len(PROMPT_INJECTION_RE.findall(smuggled)) if smuggled else 0
    )

    mixed = 0
    token: list[str] = []
    for ch in text + " ":
        if ch.isalnum():
            token.append(ch)
            continue
        if token:
            scripts = {_script_of(c) for c in token} - {"other"}
            if len(scripts) > 1:
                mixed += 1
            token = []
    return UnicodeReport(zero_width, bidi, soft, homoglyph, mixed, unicode_tags, pi_hits)
