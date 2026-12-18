"""Markdown marks inside a word must not hide scam wording.

Discord renders "cl**aim**", "fr||ee||" and "cl__aim__" as one word, so a
mark between two letters is read both deleted and as a space. An underscore
inside an identifier ("api__key") is never read as a space, and a lone
underscore in code ("self._oauth") is not a mark at all.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals
from tests.unit.ocr_unicode_helpers import LinearTime

PLAIN = "Claim your free Pro at perplexity-claim.com"
URLS = ["perplexity-claim.com"]


@pytest.mark.parametrize(
    "text",
    [
        "cl**aim** your fr**ee** Pro at perplexity-claim.com",
        "C**laim** your **f**ree Pro at perplexity-claim.com",
        "Cl*ai*m your fr*e*e Pro at perplexity-claim.com",
        "cl__aim__ your fr__ee__ Pro at perplexity-claim.com",
        "cl||aim|| your fr||ee|| Pro at perplexity-claim.com",
        "cl~~~~aim your fr~~~~ee Pro at perplexity-claim.com",
        "cl``aim your fr``ee Pro at perplexity-claim.com",
        "**Claim**your**free**Pro at perplexity-claim.com",
    ],
)
def test_mark_inside_a_word_scores_like_the_plain_sentence(text: str) -> None:
    assert find_phishing_signals(text, urls=URLS) == find_phishing_signals(PLAIN, urls=URLS)


def test_mark_inside_a_wallet_phrase_is_read() -> None:
    assert "scam_phrase" in find_phishing_signals("conn**ect** your wal**let** now")[0]


@pytest.mark.parametrize(
    "text", ["api__key", "my__api__key = load()", "seed__phrase_len", "verify__account()"]
)
def test_double_underscore_inside_an_identifier_is_not_a_space(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")


def test_readings_do_not_join_across_each_other() -> None:
    # The end of one reading followed by the start of the other must not
    # form a phrase ("... claim" + "your free ...").
    signals = find_phishing_signals("your free gift, cl**aim**")[0]
    assert "scam_phrase" not in signals


@pytest.mark.parametrize(
    "text",
    [
        "await self._oauth.close()",
        "user = await self._oauth.fetch_user(token)",
        "def _expire(self, now: float) -> None:",
        "self.__verify_account()",
        "x = _claim if ok else None",
        "resp = await _login(c)",
    ],
)
def test_lone_leading_underscore_in_code_is_not_a_mark(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")


@pytest.mark.parametrize("unit", ["_", "_a", "a__"])
def test_long_underscore_run_is_scanned_once(unit: str, assert_linear_time: LinearTime) -> None:
    # Each "_" run is taken once, from its start: retrying every suffix of a
    # long run would grow with the square of its length.
    assert_linear_time(lambda n: find_phishing_signals(unit * n), 40000)
