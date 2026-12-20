"""The stand-in fold does not stack a near miss on top of itself.

Review of #101: folding already pulls a host toward a brand, and the folded
readings also went through the Levenshtein <= 2 near-miss rules, so ordinary
domains read as brands (``iana.com`` and ``miami.com`` as llama.com,
``cookie.com`` as google.com). The i/l reading also turned OpenAL into
OpenAI. Folded readings now match a brand exactly or as a token only, and
the i/l reading, which needs no digit at all, counts only beside a lure word.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

CLEAN = [
    "iana.com",
    "miami.com",
    "lime.com",
    "learn.com",
    "sigma.com",
    "libra.com",
    "linea.com",
    "cookie.com",
    "doggie.com",
    "corner.com",
    "openal-soft.info",
    "openal-soft.org",
    "openal.github.io",
    "ilama.org",
    "juliamanifest.com",
    # The lure word must share the folded brand's label, and the TLD is no
    # lure word: ``ai`` and ``api`` are in the list.
    "openal-soft.ai",
    "ilama.ai",
    "api.openal-soft.org",
    "openal.claim-help.org",
]


@pytest.mark.parametrize("host", CLEAN)
def test_real_domains_are_not_folded_into_a_brand(host: str) -> None:
    assert is_lookalike(host) is None


LURES = [
    ("go0gle.io", "google.com"),
    ("g3mini.ai", "gemini.google.com"),
    ("m1stral.dev", "mistral.ai"),
    ("gr0k.ai", "grok.com"),
    ("11ama.dev", "llama.com"),
    ("o11ama.com", "llama.com"),
    ("0penai.com", "openai.com"),
    ("c1aude.ai", "claude.ai"),
    ("0pena1-gift.com", "openai.com"),
    ("login.anthroplc-claim.com", "anthropic.com"),
    ("login.anthroplc-c1aim.com", "anthropic.com"),
    ("anthroplc-claim.ai", "anthropic.com"),
    ("anthroplc.com", "anthropic.com"),
]


@pytest.mark.parametrize(("host", "brand"), LURES)
def test_stand_in_lures_stay_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand
