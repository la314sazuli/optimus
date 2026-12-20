"""A spelled-out chain of rule words may end in a plural, as plain text does."""

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals

_URL = ["https://x.io"]


@pytest.mark.parametrize(
    ("spelled", "plain"),
    [
        ("c l a i m y o u r g i f t s", "claim your gifts"),
        ("f r e e r e w a r d s", "free rewards"),
        ("f r e e g i f t s", "free gifts"),
        ("c l a i m y o u r f r e e n i t r o s", "claim your free nitros"),
    ],
)
def test_plural_chain_scores_like_plain_text(spelled: str, plain: str) -> None:
    assert find_phishing_signals(spelled, urls=_URL) == find_phishing_signals(plain, urls=_URL)
    assert find_phishing_signals(spelled, urls=_URL)[1] > 0


@pytest.mark.parametrize(
    "heading",
    ["P A S S W O R D S", "C O L L E C T S", "R E W A R D S", "B O N U S E S", "G I F T S"],
)
def test_one_plural_rule_word_stays_whole(heading: str) -> None:
    plain = heading.replace(" ", "")
    assert find_phishing_signals(heading) == find_phishing_signals(plain)
