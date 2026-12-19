"""Ollama's own domains are not lookalikes of llama.com.

``ollama`` carries ``llama`` as a substring, so the first-label rule reported
``ollama.com`` and ``ollama.ai`` (and every link to a model page on them) as
impersonating ``llama.com``. Lookalikes of Ollama that pass for Llama are
still caught.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize(
    "host",
    ["ollama.com", "www.ollama.com", "registry.ollama.com", "ollama.ai", "registry.ollama.ai"],
)
def test_ollama_is_not_a_lookalike(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    "host", ["ollama-gift.com", "o11ama.com", "llama-claim.ollama.com", "ollama.com.verify.xyz"]
)
def test_lures_around_ollama_are_still_flagged(host: str) -> None:
    assert is_lookalike(host) == "llama.com"
