"""A brand glued to a lure word behind a subdomain is still a lookalike.

``perplexityclaim.com`` is flagged by the first-label substring rule, but
``login.perplexityclaim.com`` was not: behind the first label a brand only
counted as a whole ``-``/``_``/digit-delimited token, and a substring match
there flags ``coherently``, ``replicatedhq`` and ``togetherness``. A
brand glued to a known lure word (``claim``, ``gift``, ``airdrop``, ...) on
either side is matched instead. The list only adds lures; a word missing
from it leaves a host as it was before.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import normalize_domain

LURES = [
    ("login.perplexityclaim.com", "perplexity.ai"),
    ("login.claimperplexity.com", "perplexity.ai"),
    ("secure.openaigift.xyz", "openai.com"),
    ("my.freechatgpt.net", "chatgpt.com"),
    ("app.anthropicairdrop.io", "anthropic.com"),
    ("go.midjourneyrewards.co.uk", "midjourney.com"),
    ("id.verify-claudelogin.com", "claude.ai"),
    ("hf.huggingfacesupport.com", "huggingface.co"),
    ("login.p\u0435rplexityclaim.com", "perplexity.ai"),
    ("login.PerplexityClaim.com", "perplexity.ai"),
]


@pytest.mark.parametrize(("written", "target"), LURES)
def test_brand_glued_to_lure_word_is_flagged(written: str, target: str) -> None:
    domain = normalize_domain(written)
    assert domain
    assert is_lookalike(domain) == target


CLEAN = [
    "docs.coherently.io",
    "docs.replicatedhq.com",
    "api.togetherness.org",
    "registry.ollama.ai",
    "cdn.midjourney.app",
    "storage.googleapis.com",
    "blog.perplexityfan.example",
    "www.claimsperplexed.com",
    "login.perplexityclaimed.com",
    "a.freebies.com",
]


@pytest.mark.parametrize("written", CLEAN)
def test_brand_without_lure_word_is_not_flagged(written: str) -> None:
    assert is_lookalike(normalize_domain(written)) is None
