"""Attack generator tests: payload validity + normaliser round-trips (E4)."""

import pytest

from arxai.attacks import (
    GoodWordStuffer,
    bidi_attack,
    extract_urls,
    homoglyph_attack,
    payload_valid,
    zero_width_attack,
)
from arxai.normalizer import analyze, normalize

PHISH = ("URGENT: your account is suspended. Click "
         "http://secure-login.example/verify to confirm your identity now.")

POOL = [
    "Thank you for your recent invoice; payment was received on time and no action is required from you.",
    "Please find attached the minutes of the quarterly planning meeting for your records.",
    "The office will be closed on Monday for the public holiday; normal service resumes Tuesday.",
    "Reminder that the cafeteria menu rotates weekly and vegetarian options are always available.",
]


def test_append_stuffing_preserves_payload():
    stuffer = GoodWordStuffer(POOL, seed=7)
    attacked = stuffer.attack(PHISH, rho=0.8, mode="append")
    valid, reasons = payload_valid(PHISH, attacked)
    assert valid, reasons
    for url in extract_urls(PHISH):
        assert url in attacked


def test_interleave_stuffing_preserves_payload_and_pads():
    stuffer = GoodWordStuffer(POOL, seed=7)
    attacked = stuffer.attack(PHISH, rho=0.7, mode="interleave")
    valid, reasons = payload_valid(PHISH, attacked)
    assert valid, reasons
    assert len(attacked) > 2 * len(PHISH)


def test_homoglyph_roundtrips_through_normalizer():
    attacked = homoglyph_attack(PHISH, rate=0.6, seed=7)
    assert attacked != PHISH
    assert normalize(attacked) == normalize(PHISH)
    assert analyze(attacked).homoglyph_hits > 0


def test_zero_width_roundtrips_through_normalizer():
    attacked = zero_width_attack(PHISH, rate=0.5, seed=7)
    assert attacked != PHISH
    assert normalize(attacked) == normalize(PHISH)
    assert analyze(attacked).zero_width > 0


def test_bidi_attack_flagged_and_normalized():
    attacked = bidi_attack(PHISH, target="suspended")
    assert "\u202e" in attacked
    # RLO + PDF wrapper -> both control chars are counted
    assert analyze(attacked).bidi_controls == 2
    assert normalize(attacked) == normalize(PHISH)


def test_urls_protected_from_unicode_attacks():
    attacked = homoglyph_attack(PHISH, rate=1.0, protect_urls=True, seed=7)
    assert extract_urls(PHISH)[0] in attacked


def test_invalid_rho_rejected():
    stuffer = GoodWordStuffer(POOL)
    with pytest.raises(ValueError):
        stuffer.attack(PHISH, rho=1.0)


def test_truncation_fails_validity():
    valid, reasons = payload_valid(PHISH, PHISH[:50])
    assert not valid
    assert "truncated" in reasons
