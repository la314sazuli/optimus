"""A brand misspelled with OCR or leetspeak stand-ins is still a brand.

``0penai.com`` and ``c1aude.ai`` were flagged only through the whole-domain
near-miss rule, which a lure word pushes out of range: ``c1aude-pro.ai``,
``0pena1-gift.com``, ``g00gle-claim.com`` and ``login.rnidjourney-gift.com``
were all clean. Labels are now also compared with the stand-ins OCR and
leetspeak use folded away (0/o, 1/l/i, 3/e, 5/s, rn/m, vv/w) on both sides.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import normalize_domain

LURES = [
    ("c1aude-pro.ai", "claude.ai"),
    ("login.c1aude-pro.ai", "claude.ai"),
    ("0pena1-gift.com", "openai.com"),
    ("login.0pena1-gift.com", "openai.com"),
    ("g00gle-claim.com", "google.com"),
    ("login.perp1exity-claim.com", "perplexity.ai"),
    ("login.rnidjourney-gift.com", "midjourney.com"),
    ("login.anthroplc-claim.com", "anthropic.com"),
    ("secure.hugg1ngface-login.co", "huggingface.co"),
    ("my.perp1exityclaim.com", "perplexity.ai"),
    ("c1aude.ai", "claude.ai"),
]


@pytest.mark.parametrize(("written", "target"), LURES)
def test_folded_brand_with_lure_is_flagged(written: str, target: str) -> None:
    domain = normalize_domain(written)
    assert domain
    assert is_lookalike(domain) == target


CLEAN = [
    "claude.ai",
    "vvv.openai.com",
    "registry.ollama.ai",
    "storage.googleapis.com",
    "cdn.midjourney.app",
    "docs.modern.io",
    "api.togetherness.org",
    "www.example.com",
    "blog.l1nux.org",
    "a1.b2.example.net",
]


@pytest.mark.parametrize("written", CLEAN)
def test_clean_hosts_stay_clean(written: str) -> None:
    assert is_lookalike(normalize_domain(written)) is None
