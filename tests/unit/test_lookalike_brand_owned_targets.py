"""A homoglyph of a brand-owned domain names the official domain it passes for.

A homoglyph of a brand-owned domain must still name the *official* AI domain
it impersonates, as before the exemption: moderators read "impersonating"
in the review queue, and ``is_lookalike`` promises an official domain.
Reporting the owned domain instead names a non-AI company (``gemini.com`` is
a crypto exchange) or hides the brand in the subdomain (``perplexity.\u0445.com``).
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import OFFICIAL_AI_DOMAINS, is_lookalike
from optimus.hashing.ocr_extract import normalize_domain

HOMOGLYPHS = [
    ("\u0445.com", "x.ai"),
    ("perplexity.\u0445.com", "perplexity.ai"),
    ("\u0441laude.com", "claude.ai"),
    ("gemini.\u0441\u043em", "gemini.google.com"),
    ("m\u0435ta.com", "meta.ai"),
    ("g\u043e\u043egle.de", "google.com"),
    ("googl\u0435apis.com", "google.com"),
    ("perplexity.storage.googl\u0435apis.com", "perplexity.ai"),
]


@pytest.mark.parametrize(("written", "target"), HOMOGLYPHS)
def test_homoglyph_of_owned_domain_names_the_official_brand(written: str, target: str) -> None:
    domain = normalize_domain(written)
    assert domain
    assert is_lookalike(domain) == target


@pytest.mark.parametrize(
    "written",
    ["storage.googl\u0435apis.com", "c\u043ehere.ai", "t\u043egether.xyz", "deepm\u0456nd.com"],
)
def test_homoglyph_of_owned_domain_reports_an_official_domain(written: str) -> None:
    domain = normalize_domain(written)
    assert domain
    assert is_lookalike(domain) in OFFICIAL_AI_DOMAINS
