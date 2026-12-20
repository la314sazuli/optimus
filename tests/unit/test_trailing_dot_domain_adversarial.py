"""Trailing root dots IDNA maps to "." must be dropped too.

A QR payload is read verbatim, so "https://openai.com\u3002/login" reaches
normalize_domain unrepaired; IDNA turns the ideographic stop into ".", and the
official host came back as "openai.com." and was flagged as impersonating
itself.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals, is_lookalike, normalize_domain
from tests.unit.ocr_unicode_helpers import scan_qr

DOTS = ["\u3002", "\uff0e", "\uff61", ".\u3002", "\u3002."]


@pytest.mark.parametrize("dot", DOTS)
@pytest.mark.parametrize(
    ("host", "domain"),
    [("openai.com", "openai.com"), ("x.com", "x.com"), ("www.google.de", "google.de")],
)
def test_unicode_root_dot_is_dropped(dot: str, host: str, domain: str) -> None:
    url = f"https://{host}{dot}/login"
    assert normalize_domain(url) == domain
    assert is_lookalike(normalize_domain(url)) is None


@pytest.mark.parametrize("dot", DOTS)
def test_lure_with_unicode_root_dot_is_still_flagged(dot: str) -> None:
    assert (
        is_lookalike(normalize_domain(f"https://perplexity-claim.com{dot}/free")) == "perplexity.ai"
    )


@pytest.mark.parametrize("dot", ["\u3002", "\uff0e", "\uff61"])
def test_official_host_with_unicode_root_dot_is_trusted(dot: str) -> None:
    # Trusted: a link to it adds no URL bonus to scam text.
    text = "Claim your free reward"
    with_link = find_phishing_signals(text, urls=[f"https://openai.com{dot}/"])
    assert with_link == find_phishing_signals(text)
    # The same text beside an untrusted link does earn it.
    assert find_phishing_signals(text, urls=["https://evil.example/"])[1] > with_link[1]


@pytest.mark.parametrize("dot", ["\u3002", "\uff61"])
def test_qr_to_official_host_with_unicode_root_dot_is_not_flagged(
    dot: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = scan_qr(monkeypatch, f"https://x.com{dot}/home")
    assert findings is None or not findings.lookalike_domains


@pytest.mark.parametrize("url", ["https://www./", "https://www../x", "https://www\u3002/"])
def test_bare_www_is_not_a_host(url: str) -> None:
    assert normalize_domain(url) == ""
