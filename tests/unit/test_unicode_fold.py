"""Unicode folding: ``fold_text``, ``skeleton`` and ``latin_skeleton``.

The fold strips invisible characters and maps confusable letters to Latin
before hosts and scam phrases are matched. These cases drive it through the
text path (``lookalike_targets``) and ``find_phishing_signals``, which is
where a gap in the fold shows up as a missed lure or a spurious signal.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals
from tests.unit.ocr_unicode_helpers import HOMOGLYPHS, lookalike_targets

# --- Homoglyph hosts fold to the brand they imitate ------------------------


@pytest.mark.parametrize(("host", "target"), list(HOMOGLYPHS.values()), ids=list(HOMOGLYPHS))
def test_homoglyph_variants_are_flagged(host: str, target: str) -> None:
    assert target in lookalike_targets(f"visit {host} now")


# --- Default-ignorable characters are removed ------------------------------

INVISIBLE_SPLITS = {
    # Variation selectors supplement (VS17-VS256) are default-ignorable but
    # category Mn, not Cf; the fold must still drop them so the host stays whole.
    "variation selector 17": "perplexity\U000e0100-claim.com",
    "variation selector 256": "perplexity\U000e01ef-claim.com",
}


@pytest.mark.parametrize("host", list(INVISIBLE_SPLITS.values()), ids=list(INVISIBLE_SPLITS))
def test_default_ignorable_marks_do_not_split_host(host: str) -> None:
    assert "perplexity.ai" in lookalike_targets(host)


# --- latin_skeleton in scam-phrase matching --------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "\u0441laim your free tokens",  # Cyrillic es
        "cl\u0430im your free tokens",  # Cyrillic a
        "cl\u00e1im your free tokens",  # a-acute
    ],
    ids=["cyrillic-es", "cyrillic-a", "a-acute"],
)
def test_homoglyph_scam_phrase_still_scores_as_claim(text: str) -> None:
    signals, _score, _level = find_phishing_signals(text)
    assert "claim" in signals


@pytest.mark.parametrize(
    "text",
    [
        "\u041f\u0440\u0438\u0432\u0435\u0442! \u0421\u0435\u0433\u043e\u0434\u043d\u044f "
        "\u043c\u044b \u043e\u0431\u0441\u0443\u0436\u0434\u0430\u0435\u043c "
        "\u043d\u043e\u0432\u043e\u0441\u0442\u0438.",  # ordinary Russian prose
        "\u039f\u03c5\u03b4\u03ad\u03bd \u03c3\u03c7\u03cc\u03bb\u03b9\u03bf",  # Greek prose
        "caf\u00e9 cr\u00e8me br\u00fbl\u00e9e",
    ],
)
def test_non_latin_prose_gains_no_signals_from_skeleton(text: str) -> None:
    # Prose that is not a homoglyph attack must not read as Latin scam words.
    assert find_phishing_signals(text)[0] == []
