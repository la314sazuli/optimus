"""Real companies one edit from a brand are not lures behind a subdomain.

Review of #97: the registrable near-miss in ``_inner_label_match`` reached
the routine subdomains of established third-party domains, so a Groq console
link read as grok.com and a data.ai help page as meta.ai. Those owners are
documented, so their domains are brand-owned, together with every host under
them; a near miss of the brand itself stays flagged behind a subdomain.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

THIRD_PARTY = [
    "groq.com",
    "api.groq.com",
    "console.groq.com",
    "data.ai",
    "app.data.ai",
    "help.data.ai",
    "replicated.com",
    "docs.replicated.com",
    "coherent.com",
    "docs.coherent.com",
]


@pytest.mark.parametrize("host", THIRD_PARTY)
def test_established_third_party_domains_are_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("api.gr0q.com", "grok.com"),
        ("login.perplexiti.ai", "perplexity.ai"),
        ("help.metta.ai", "meta.ai"),
        ("docs.replicate-gift.com", "replicate.com"),
        ("login.cohere-claim.com", "cohere.com"),
    ],
)
def test_near_misses_of_the_brands_stay_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand
