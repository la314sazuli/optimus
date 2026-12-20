"""The host is read the way a browser reads it (WHATWG URL Standard).

For http and https a browser treats ``\\`` exactly like ``/`` and
percent-decodes the host before opening it. Python's ``urlparse`` does
neither, so ``https://evil.example\\@openai.com`` read as the trusted host
``openai.com`` (no URL bonus, no lookalike) although a browser opens
``evil.example``, and ``https://%70erplexity-claim.com`` escaped the
lookalike check although a browser opens ``perplexity-claim.com``.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import find_phishing_signals, normalize_domain
from tests.unit.ocr_unicode_helpers import earns_url_bonus, ocr_urls

BACKSLASH = [
    ("https://evil.example\\@openai.com", "evil.example"),
    ("https://evil.example\\openai.com", "evil.example"),
    ("http://evil.example\\\\@discord.com/x", "evil.example"),
    ("evil.example\\@openai.com", "evil.example"),
    ("https://openai.com\\path", "openai.com"),
    ("https://openai.com/a\\@b", "openai.com"),
]


@pytest.mark.parametrize(("url", "host"), BACKSLASH)
def test_backslash_ends_the_host_like_a_slash(url: str, host: str) -> None:
    assert normalize_domain(url) == host


@pytest.mark.parametrize(
    "url",
    ["https://evil.example\\@openai.com", "https://evil.example\\@discord.com/channels"],
)
def test_backslash_userinfo_is_not_trusted(url: str) -> None:
    assert earns_url_bonus(url)


def test_backslash_discord_invite_path_is_risky() -> None:
    assert earns_url_bonus("https://discord.com\\invite\\abc")
    assert not earns_url_bonus("https://discord.com\\channels\\1\\2")


PERCENT = [
    ("https://%70erplexity-claim.com/", "perplexity-claim.com"),
    ("https://%50ERPLEXITY-claim.com", "perplexity-claim.com"),
    ("https://openai%2Ecom.evil.example", "openai.com.evil.example"),
    ("https://p%C3%A9rplexity.ai", "xn--prplexity-b4a.ai"),
]


@pytest.mark.parametrize(("url", "host"), PERCENT)
def test_percent_encoded_host_is_decoded(url: str, host: str) -> None:
    assert normalize_domain(url) == host


def test_percent_encoded_lure_is_a_lookalike() -> None:
    assert is_lookalike(normalize_domain("https://%70erplexity-claim.com/")) == "perplexity.ai"


@pytest.mark.parametrize(
    "url",
    [
        "https://evil%2Fexample.com",
        "https://evil%40openai.com",
        "https://evil%25.com",
        "https://evil%20x.com",
        "https://%ff.com",
        "https://%zz.com",
    ],
)
def test_host_that_a_browser_rejects_reads_as_no_host(url: str) -> None:
    assert normalize_domain(url) == ""
    assert earns_url_bonus(url)


def test_backslash_link_earns_the_url_bonus(monkeypatch: pytest.MonkeyPatch) -> None:
    text = "Claim your free reward at https://evil.example\\@openai.com"
    urls = ocr_urls(monkeypatch, text)
    assert urls
    with_link = find_phishing_signals(text, urls=urls)[1]
    trusted = find_phishing_signals(text, urls=["https://openai.com"])[1]
    assert with_link > trusted
