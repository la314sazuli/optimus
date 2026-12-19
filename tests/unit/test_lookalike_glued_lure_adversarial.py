"""Adversarial cases for a brand glued to lure words behind a subdomain.

One lure word on one side was bypassed by gluing on a second word or a word
on each side, and the list missed the most common glue (``ai``, ``app``,
``api``, ``my``, ``hq``). Up to two words per side now count.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

LURES = [
    ("login.perplexityfreeclaim.com", "perplexity.ai"),
    ("login.freeperplexityclaim.com", "perplexity.ai"),
    ("login.claimfreeperplexity.com", "perplexity.ai"),
    ("login.myfreeopenaigift.net", "openai.com"),
    ("login.perplexityai.com", "perplexity.ai"),
    ("login.chatgptapp.com", "chatgpt.com"),
    ("secure.openaiapi.net", "openai.com"),
    ("login.myperplexity.com", "perplexity.ai"),
    ("auth.anthropichq.io", "anthropic.com"),
    ("id.claudesso.com", "claude.ai"),
    ("a.b.midjourneyweb.co.uk", "midjourney.com"),
    ("pay.huggingfacepay.xyz", "huggingface.co"),
]


@pytest.mark.parametrize(("host", "target"), LURES)
def test_glued_lure_words_behind_a_subdomain(host: str, target: str) -> None:
    assert is_lookalike(host) == target


CLEAN = [
    "explore.openaire.eu",
    "blog.gettogether.org",
    "docs.coherently.io",
    "docs.replicatedhq.com",
    "api.togetherness.org",
    "registry.ollama.ai",
    "www.claimsperplexed.com",
    "a.freebies.com",
    "shop.mypro.com",
    "cdn.midjourney.app",
    "exchange.gemini.com",
]


@pytest.mark.parametrize("host", CLEAN)
def test_words_that_only_contain_a_brand_stay_clean(host: str) -> None:
    assert is_lookalike(host) is None
