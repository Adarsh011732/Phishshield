"""Golden tests for the Unicode normaliser (ARXAI-102 acceptance)."""

from arxai.normalizer import analyze, confusable_skeleton, normalize

NASTY_STRINGS = [
    "g\u043e\u043egle.com",
    "v\u200be\u200cr\u2060y",
    "per\u00adformance",
    "pay\u202epal\u202c",
    "\uff50\uff41\uff59",
    "urgent \u0441onfirm",
    "Account Update Required http://paypa1.com",
    "plain ascii text",
    "",
]


def test_homoglyphs_to_ascii():
    assert normalize("g\u043e\u043egle.com") == "google.com"


def test_zero_width_and_soft_hyphen_stripped():
    assert normalize("v\u200be\u200cr\u2060y\u00ad") == "very"


def test_bidi_controls_stripped():
    assert normalize("pay\u202epal") == "paypal"


def test_fullwidth_via_nfkc():
    assert normalize("\uff50\uff41\uff59") == "pay"


def test_idempotent_over_nasty_corpus():
    for text in NASTY_STRINGS:
        once = normalize(text)
        assert normalize(once) == once, text


def test_skeleton_casefolds():
    assert confusable_skeleton("PayPal-Login") == "paypal-login"


def test_analyze_counts():
    report = analyze("g\u043e\u043egle \u202eX")
    assert report.homoglyph_hits == 2
    assert report.bidi_controls == 1
    assert report.suspicious


def test_mixed_script_token_detection():
    report = analyze("g\u043e\u043egle")
    assert report.mixed_script_tokens == 1
    assert analyze("clean text").mixed_script_tokens == 0
