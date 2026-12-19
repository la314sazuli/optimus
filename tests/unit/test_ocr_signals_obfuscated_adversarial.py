"""Adversarial cases for scam wording spelled out or written in leetspeak.

Spelling out with one space throughout (``C l a i m y o u r f r e e``) ran
every word together, a separator other than space, ``.``, ``-``, ``_`` or
``\u00b7`` was never joined, and a stand-in digit inside a spelled-out run
(``f r 3 3``) was left as a digit.
"""

from __future__ import annotations

import re

import pytest

from optimus.hashing import obfuscated_words
from optimus.hashing.ocr_extract import _PHRASE_RULES, _SIGNAL_RULES, find_phishing_signals

URL = ["https://evil.example"]
PLAIN = "Claim your free Nitro"


@pytest.mark.parametrize(
    "text",
    [
        "C l a i m y o u r f r e e N i t r o",
        "c l a i m y o u r f r e e n i t r o",
        "C,l,a,i,m your F,R,E,E Nitro",
        "C, l, a, i, m your f, r, e, e Nitro",
        "C/l/a/i/m your f/r/e/e Nitro",
        "C\u2022l\u2022a\u2022i\u2022m your f\u2022r\u2022e\u2022e Nitro",
        "C\tl\ta\ti\tm your f\tr\te\te Nitro",
        "C - l - a - i - m your f - r - e - e Nitro",
        "C~l~a~i~m your f~r~e~e Nitro",
        "Claim your f r 3 3 Nitro",
        "C l 4 i m your fr33 Nitro",
        "C l @ i m your free Nitro",
        "Claim your F R E E ! Nitro",
        "C l a i m y 0 u r f r 3 3 N 1 t r 0",
    ],
)
def test_spelled_out_variants_score_like_plain(text: str) -> None:
    assert find_phishing_signals(text, urls=URL) == find_phishing_signals(PLAIN, urls=URL)


@pytest.mark.parametrize(
    ("text", "category"),
    [
        ("s e e d p h r a s e", "wallet"),
        ("e n t e r  y o u r  s e e d p h r a s e", "wallet"),
        ("s i g n i n now", "credentials"),
        ("c o n n e c t y o u r w a l l e t", "scam_phrase"),
        ("o f f i c i a l s u p p o r t t e a m", "scam_phrase"),
        ("y o u h a v e b e e n s e l e c t e d", "scam_phrase"),
        ("a c t n o w", "urgency"),
    ],
)
def test_words_run_together_are_split_back(text: str, category: str) -> None:
    assert category in find_phishing_signals(text)[0]


@pytest.mark.parametrize(
    "text",
    [
        "Options: a, b, c, d",
        "A B C D E F G H I J K L M N O P Q R S T U V W X Y Z",
        "Key: X7K2-9QPL-3RTZ",
        "Grades A / B / C",
        "Use i, j, k as loop vars",
        "M T W T F S S",
        "H E L L O world",
        "T O D A Y only",
        "ISBN 9 7 8 0 1 3 4",
        "e.g. a.k.a. i.e.",
        "U.S.A. and U.K.",
        "forget your keys at home",
    ],
)
def test_ordinary_text_gains_no_signal(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")


def test_every_rule_word_is_known_to_the_splitter() -> None:
    # A word added to a rule but not to _RULE_WORDS would stay glued in a
    # spelled-out run, so the two lists must not drift apart.
    words: set[str] = set()
    for _, _, pattern in _SIGNAL_RULES + _PHRASE_RULES:
        source = re.sub(r"\\[sbd]|\{\d+\}|\[[^\]]*\]", " ", pattern.pattern)
        words.update(w.lower() for w in re.findall(r"[A-Za-z]{2,}", source))
    assert words <= set(obfuscated_words._RULE_WORDS)
