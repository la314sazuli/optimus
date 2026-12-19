"""The labels in front of a brand-owned host get the full label rules.

``<bucket>.storage.googleapis.com`` and ``<resource>.openai.azure.com`` let
anyone pick the leading labels, but only the first-label rule judged them:
a throwaway label in front (``visit.``) or a stand-in digit hid the brand.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

LURES = [
    ("perplexity-claim.com.storage.googleapis.com", "perplexity.ai"),
    ("visit.perplexity-claim.com.storage.googleapis.com", "perplexity.ai"),
    ("0pena1-gift.storage.googleapis.com", "openai.com"),
    ("login.0pena1-gift.storage.googleapis.com", "openai.com"),
    ("login.claude-pro.openai.azure.com", "claude.ai"),
    ("help.openai.com.verify.storage.googleapis.com", "openai.com"),
]


@pytest.mark.parametrize(("host", "brand"), LURES)
def test_lure_in_front_of_an_owned_host_is_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand


CLEAN = [
    "storage.googleapis.com",
    "fonts.googleapis.com",
    "generativelanguage.googleapis.com",
    "us-central1-aiplatform.googleapis.com",
    "lh3.googleusercontent.com",
    "myres.openai.azure.com",
    "status.claude.com",
    "docs.claude.com",
    "api.x.com",
    "about.meta.com",
    "registry.ollama.ai",
    "www.google.de",
    "translate.google.co.uk",
    "my-bucket.storage.googleapis.com",
    "data-2024.storage.googleapis.com",
]


@pytest.mark.parametrize("host", CLEAN)
def test_owned_hosts_stay_clean(host: str) -> None:
    assert is_lookalike(host) is None
