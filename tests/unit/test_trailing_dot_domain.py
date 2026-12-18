"""A fully qualified host ("openai.com.") is the same host without its dot.

DNS treats the trailing root dot as optional and browsers open
"https://openai.com./login" as openai.com. normalize_domain kept the dot, so
the official host was no longer recognised as official and the first-label
rules reported it as impersonating itself (or x.com as x.ai).
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import is_lookalike, normalize_domain
from tests.unit.ocr_unicode_helpers import scan_qr


@pytest.mark.parametrize(
    ("url", "domain"),
    [
        ("https://openai.com./login", "openai.com"),
        ("https://x.com./home", "x.com"),
        ("http://www.google.de./", "google.de"),
        ("https://perplexity-claim.com./free", "perplexity-claim.com"),
        ("https://perplexity-claim.com../free", "perplexity-claim.com"),
        ("api.openai.com.", "api.openai.com"),
    ],
)
def test_trailing_dot_is_dropped(url: str, domain: str) -> None:
    assert normalize_domain(url) == domain


@pytest.mark.parametrize(
    "url", ["https://openai.com./login", "https://x.com./home", "https://google.de./maps"]
)
def test_official_host_with_trailing_dot_is_not_a_lookalike(url: str) -> None:
    assert is_lookalike(normalize_domain(url)) is None


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("https://perplexity-claim.com./free", "perplexity.ai"),
        ("https://perplexity-claim.com../free", "perplexity.ai"),
        ("https://openai.org./login", "openai.com"),
    ],
)
def test_lure_with_trailing_dot_is_still_flagged(url: str, target: str) -> None:
    assert is_lookalike(normalize_domain(url)) == target


def test_qr_to_official_host_with_trailing_dot_is_not_flagged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    findings = scan_qr(monkeypatch, "https://x.com./home")
    assert findings is None or not findings.lookalike_domains
