"""Meta's own Llama site is not a lookalike of llama.com.

``llama.meta.com`` sits under the brand-owned ``meta.com``, and the rule for
the labels in front of an owned domain read its ``llama`` label as a lure.
Meta holds both, so the host and its subdomains are clean; a lure in front
of it, or any other label of meta.com that carries a brand, is still caught.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize("host", ["llama.meta.com", "www.llama.meta.com", "about.meta.com"])
def test_meta_llama_site_is_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("llama-gift.meta.com", "llama.com"),
        ("openai.meta.com", "openai.com"),
        ("perplexity-claim.llama.meta.com", "perplexity.ai"),
        ("llama.meta.com.verify.xyz", "llama.com"),
        ("llama-meta.com", "llama.com"),
    ],
)
def test_lures_around_it_are_still_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand
