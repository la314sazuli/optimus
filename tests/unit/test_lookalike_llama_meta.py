"""Meta's own Llama site is not a lookalike of llama.com.

``llama.meta.com`` sits under ``meta.com``, and the rule for the labels in
front of an owned domain read its ``llama`` label as a lure. meta.com is
owner-controlled (only Meta names hosts under it), so every host there is
clean, ``llama.developer.meta.com`` included; lookalikes of meta.com and
lures that only mention it are still caught.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize(
    "host",
    [
        "llama.meta.com",
        "www.llama.meta.com",
        "llama.developer.meta.com",
        "about.meta.com",
    ],
)
def test_meta_llama_site_is_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("llama.met\u0430.com", "llama.com"),
        ("llama.developer.meta.com.verify.xyz", "llama.com"),
        ("llama.meta.com.verify.xyz", "llama.com"),
        ("llama-meta.com", "llama.com"),
    ],
)
def test_lures_around_it_are_still_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand
