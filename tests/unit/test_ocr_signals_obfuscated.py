"""Scam wording spelled out letter by letter or in leetspeak still scores.

``C l a i m your f r e e Nitro``, ``F.R.E.E`` and ``Cla1m y0ur fr33 N1tro``
scored nothing: every rule matches whole words. The text is now also read
with single letters joined back together and with digits and symbols that
stand in for letters mapped back. These are extra readings: a rule that
matched the text as written still does, so no score goes down.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals

URL = ["https://evil.example"]

OBFUSCATED = [
    "C l a i m your f r e e Nitro",
    "C-l-a-i-m your F.R.E.E Nitro",
    "C_l_a_i_m y o u r free nitro",
    "Cla1m y0ur fr33 N1tro",
    "C1aim your free nitro",
    "Cl@im your fr\u20ac\u20ac nitro",
    "CL4IM Y0UR FR33 N1TR0",
    "c.l.a.i.m y.o.u.r f.r.e.e n.i.t.r.o",
]


@pytest.mark.parametrize("text", OBFUSCATED)
def test_obfuscated_scam_phrase_scores_like_plain(text: str) -> None:
    plain = find_phishing_signals("Claim your free Nitro", urls=URL)
    assert find_phishing_signals(text, urls=URL) == plain


@pytest.mark.parametrize(
    ("text", "category"),
    [
        ("g i v e a w a y today", "free_offer"),
        ("4irdr0p is live", "free_offer"),
        ("H U R R Y", "urgency"),
        ("r3d33m now", "claim"),
        ("s u p p o r t", "impersonation"),
    ],
)
def test_obfuscated_single_word_signal(text: str, category: str) -> None:
    assert category in find_phishing_signals(text)[0]


@pytest.mark.parametrize(
    "text",
    [
        "Patch 1.2.3 is out for gpt4 users",
        "Meet at 5 pm, room 3B",
        "I am a b c learner",
        "Version v2 build 404",
        "the U.S. office",
        "x y z",
        "Ship 10 boxes, 3 left",
        "user@example.com wrote",
        "Price: $5, 20% off",
    ],
)
def test_ordinary_text_gains_no_signal(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")


def test_signals_on_plain_text_are_unchanged() -> None:
    text = "Official support team: claim your free airdrop, limited time offer"
    matched, score, level = find_phishing_signals(text, urls=URL)
    assert set(matched) >= {"free_offer", "claim", "impersonation", "urgency", "scam_phrase"}
    assert level == "critical"
    assert score >= 9


def test_readings_stay_linear(
    assert_linear_time: Callable[[Callable[[int], object], int], None],
) -> None:
    assert_linear_time(lambda n: find_phishing_signals("a " * n + "1" * n + " c.l" * n), 40_000)


@pytest.mark.parametrize(
    ("spaced", "plain"),
    [
        ("S E A S O N  C O L L E C T I O N", "SEASON COLLECTION"),
        ("G E T  Y O U R S", "GET YOURS"),
        ("R E D E E M E R church", "REDEEMER church"),
        ("P A S S W O R D S", "PASSWORDS"),
        ("F R E E D O M", "FREEDOM"),
        ("G I F T E D", "GIFTED"),
        ("B O N U S", "BONUS"),
        ("D E A D L I N E S", "DEADLINES"),
        ("A D M I N I S T R A T I O N", "ADMINISTRATION"),
        ("f o r g e t", "forget"),
    ],
)
def test_letter_spaced_heading_scores_like_the_word(spaced: str, plain: str) -> None:
    # Review of #100: a rule word inside a longer spelled-out word
    # ("collect" in COLLECTION, "password" in PASSWORDS) is no rule word.
    assert find_phishing_signals(spaced, urls=URL) == find_phishing_signals(plain, urls=URL)


@pytest.mark.parametrize(
    "text",
    [
        "p l e a s e c l a i m y o u r f r e e nitro",
        "C l a i m y o u r f r e e Nitro",
    ],
)
def test_run_ending_in_a_chain_of_rule_words_is_split(text: str) -> None:
    assert "scam_phrase" in find_phishing_signals(text, urls=URL)[0]
