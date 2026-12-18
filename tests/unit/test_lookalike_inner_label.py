"""A brand hidden behind a throwaway subdomain is still a lookalike.

``login.perplexity-claim.com`` carries the brand in its registrable label,
the part an attacker buys; only the first label used to be judged, so a
one-word subdomain in front (``login.``, ``www.``, ``secure.``) hid it.
The brand must be a whole hyphen- or digit-delimited token of a label that
holds more than the brand, so ``registry.ollama.ai`` ("llama" inside
"ollama"), ``storage.googleapis.com`` and ``cdn.midjourney.app`` stay clean.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import normalize_domain

LURES = [
    ("login.perplexity-claim.com", "perplexity.ai"),
    ("www.openai-billing.net", "openai.com"),
    ("secure.claim-chatgpt.org", "chatgpt.com"),
    ("app.anthropic-pro.co.uk", "anthropic.com"),
    ("my.claude2-free.io", "claude.ai"),
    ("a.b.midjourney-gift.xyz", "midjourney.com"),
    ("verify.huggingface-login.com.br", "huggingface.co"),
    ("id.perplexity-claim.evil.com", "perplexity.ai"),
    ("login.p\u0435rplexity-claim.com", "perplexity.ai"),
]


@pytest.mark.parametrize(("written", "target"), LURES)
def test_brand_token_behind_a_subdomain_is_flagged(written: str, target: str) -> None:
    domain = normalize_domain(written)
    assert domain
    assert is_lookalike(domain) == target


CLEAN = [
    "registry.ollama.ai",
    "cdn.midjourney.app",
    "storage.googleapis.com",
    "lh3.googleusercontent.com",
    "docs.metalab.io",
    "www.groking.dev",
    "api.togetherness.org",
    "www.meta-data.example",
    "shop.x-files.tv",
    "www.example.co.uk",
    "co.uk",
    "a.com",
]


@pytest.mark.parametrize("written", CLEAN)
def test_clean_hosts_with_brand_substrings_are_not_flagged(written: str) -> None:
    assert is_lookalike(normalize_domain(written)) is None


def test_target_is_deterministic_when_two_brands_appear() -> None:
    domain = "login.openai-perplexity.com"
    assert {is_lookalike(domain) for _ in range(5)} == {"openai.com"}
