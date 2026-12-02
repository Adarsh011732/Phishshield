"""Payload-preserving attack generators for E4/E5 (v4.0 sections 19, 27.2).

Every generator in this package is an OFFLINE dataset transformation for
evaluating detectors. Rules:
- payload validity is checked for every attacked message; attacks that
  break the payload do not count toward ASR (v4.0 section 19);
- no ready-to-use phishing templates are published (v4.0 section 36);
- generators are versioned; outputs record which generator version made
  them.
"""

from arxai.attacks.stuffing import GoodWordStuffer
from arxai.attacks.unicode_attacks import (
    bidi_attack,
    homoglyph_attack,
    zero_width_attack,
)
from arxai.attacks.validity import extract_urls, payload_valid

__all__ = [
    "GoodWordStuffer",
    "bidi_attack",
    "extract_urls",
    "homoglyph_attack",
    "payload_valid",
    "zero_width_attack",
]
