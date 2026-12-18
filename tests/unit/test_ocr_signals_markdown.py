"""Discord / Markdown formatting does not hide scam wording.

"__Claim__ your __free__ Pro" renders as underlined words, but "_" is a word
character, so the lexicons' word boundaries failed on the delimiters; and
"***Claim*** your ~~free~~ Pro" split the "claim your free" phrase.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals

PLAIN = "Claim your free Pro at perplexity-claim.com"


@pytest.mark.parametrize(
    "text",
    [
        "__Claim__ your __free__ Pro at perplexity-claim.com",
        "_Claim_ your _free_ Pro at perplexity-claim.com",
        "__Claim your free Pro__ at perplexity-claim.com",
        "***__Claim__*** your ~~__free__~~ Pro at perplexity-claim.com",
        "||Claim|| your **free** `Pro` at perplexity-claim.com",
    ],
)
def test_underlined_scam_text_scores_like_plain_text(text: str) -> None:
    urls = ["perplexity-claim.com"]
    assert find_phishing_signals(text, urls=urls) == find_phishing_signals(PLAIN, urls=urls)


@pytest.mark.parametrize(
    "text",
    [
        "set API_KEY in your env",
        "the free_offer flag",
        "call claim_reward() to test",
    ],
)
def test_underscore_inside_an_identifier_still_joins_words(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")
