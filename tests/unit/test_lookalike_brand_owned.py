"""Domains the brands (or another legitimate owner) really hold are not lures.

The first-label rules in ``is_lookalike`` read "google" in
``google-analytics.com`` and the bare brand in ``x.com`` / ``google.de`` as
impersonation, so a screenshot of an ordinary X post or a Google Analytics
link was floored at "high" risk. Those registrable domains cannot be bought by
a scammer; real lures that merely carry the brand still have to be caught.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

# Registrable domains held by the brand, or by an unrelated, established owner
# (gemini.com is the Gemini exchange, not Google), and a subdomain of each.
OWNED = [
    "x.com",
    "meta.com",
    "claude.com",
    "deepmind.com",
    "gemini.com",
    "cohere.ai",
    "together.xyz",
    "openai.azure.com",
    "googleapis.com",
    "googleusercontent.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "googleadservices.com",
    "googlevideo.com",
    "google.de",
    "google.fr",
    "google.co.uk",
    "google.com.br",
    "google.co.jp",
    "google.rs",
    "google.cat",
]


@pytest.mark.parametrize("domain", OWNED)
def test_brand_owned_domain_is_not_a_lookalike(domain: str) -> None:
    assert is_lookalike(domain) is None


@pytest.mark.parametrize("domain", OWNED)
def test_subdomain_of_brand_owned_domain_is_not_a_lookalike(domain: str) -> None:
    assert is_lookalike("static." + domain) is None


@pytest.mark.parametrize(
    ("domain", "target"),
    [
        # TLD swaps the brand does not own stay flagged.
        ("openai.org", "openai.com"),
        ("perplexity.net", "perplexity.ai"),
        ("anthropic.ai", "anthropic.com"),
        ("x.ai.claim-now.com", "x.ai"),
        ("x.co", "x.ai"),
        ("meta.org", "meta.ai"),
        ("claude.net", "claude.ai"),
        ("google.xyz", "google.com"),
        ("google.co", "google.com"),
        ("google.com.xyz", "google.com"),
        # The brand in a longer first label stays flagged.
        ("google-giveaway.com", "google.com"),
        ("googleapis-login.com", "google.com"),
        ("google-analytics.com.verify.io", "google.com"),
        ("perplexity-claim.com", "perplexity.ai"),
        ("claude-pro.ai", "claude.ai"),
        ("openai-gift.xyz", "openai.com"),
        # A brand in the labels a tenant names on an owned host stays flagged.
        ("perplexity-claim.com.storage.googleapis.com", "perplexity.ai"),
        ("openai-gift.myres.openai.azure.com", "openai.com"),
        ("claude-pro.ai.lh3.googleusercontent.com", "claude.ai"),
        ("x.ai-ssl.storage.googleapis.com", "x.ai"),
        ("c\u043ehere-airdrop.storage.googleapis.com".encode("idna").decode("ascii"), "cohere.com"),
        # A near miss of an owned domain is not owned.
        ("g00gle.com", "google.com"),
        ("googleapis.co", "google.com"),
    ],
)
def test_unowned_brand_lookalikes_still_flagged(domain: str, target: str | None) -> None:
    assert is_lookalike(domain) == target


@pytest.mark.parametrize(
    "domain",
    [
        "\u0445.com",  # Cyrillic ha for "x"
        "m\u0435ta.com",  # Cyrillic ie for "e"
        "googl\u0435apis.com",
        "google.d\u0435",
    ],
)
def test_homoglyph_of_brand_owned_domain_is_flagged(domain: str) -> None:
    assert is_lookalike(domain.encode("idna").decode("ascii")) is not None
