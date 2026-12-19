"""Adversarial cases for the OCR/leetspeak fold in the lookalike rules."""

import pytest

from optimus.hashing import lookalike
from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("login.9emini-pro.com", "gemini.google.com"),
        ("9oogle-claim.com", "google.com"),
        ("huggin9face-login.com", "huggingface.co"),
        ("secure.g0og1e-login.com", "google.com"),
        ("login.perp1exityc1aim.com", "perplexity.ai"),
        ("c1aude-pro.ai", "claude.ai"),
        ("login.cl4ude-gift.com", "claude.ai"),
        ("login.rnistral-ai.com", "mistral.ai"),
        ("verify.anthr0p1c-help.net", "anthropic.com"),
    ],
)
def test_stand_in_lures_are_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand


@pytest.mark.parametrize(
    "host",
    [
        "openal-soft.org",
        "docs.openal-soft.org",
        "1password.com",
        "office365.com",
        "w3schools.com",
        "99designs.com",
        "9gag.com",
        "7-zip.org",
        "4chan.org",
        "t3.chat",
        "mid1and.com",
        "learn.microsoft.com",
        "kernel.org",
        "intern.ai",
        "savvy-travel.com",
        "modern-art.org",
        "gemini.google.com",
        "docs.anthropic.com",
    ],
)
def test_clean_hosts_with_stand_in_characters_are_not_flagged(host: str) -> None:
    assert is_lookalike(host) is None


def test_long_digit_host_skips_the_quadratic_distance(monkeypatch: pytest.MonkeyPatch) -> None:
    # Every fold reading reran the whole-domain edit distance against every
    # brand: a 247-character digit host cost four times as much as before.
    calls: list[tuple[str, str]] = []
    real = lookalike._levenshtein

    def counting(a: str, b: str) -> int:
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(lookalike, "_levenshtein", counting)
    host = ".".join(["1" * 30 + "0" * 30] * 4) + ".com"
    assert is_lookalike(host) is None
    assert calls == []
