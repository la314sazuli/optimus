"""Round-4 adversarial tests for the OCR/QR URL scan.

Against v4 (13351c2). Each case below is handled correctly on origin/main
and broken by v3/v4: the typographic-dash rewrite glues prose onto a host,
a host followed by a dash or "-word" is dropped entirely, and a dotted word
that is not a host swallows the real host after it as its "path".
"""

from __future__ import annotations

import pytest

from optimus.hashing import ocr_extract
from optimus.hashing.ocr_extract import _repair_urls, extract_urls, is_lookalike, normalize_domain


def _domains(text: str) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for url in extract_urls(_repair_urls(text)):
        domain = normalize_domain(url)
        if domain:
            found[domain] = is_lookalike(domain)
    return found


def _analyze_ocr(monkeypatch: pytest.MonkeyPatch, text: str) -> dict[str, object]:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: text)
    return ocr_extract.analyze_image(b"img")


# --- A lure followed by a dash or "-word" is lost (false negative) ----------

LURE_THEN_DASH = {
    "em dash": "claim at perplexity-claim.com\u2014now",
    "en dash": "claim at perplexity-claim.com\u2013it is free",
    "horizontal bar": "claim at perplexity-claim.com\u2015today",
    "ascii -word": "a perplexity-claim.com-hosted page",
}


@pytest.mark.parametrize("text", list(LURE_THEN_DASH.values()), ids=list(LURE_THEN_DASH))
def test_lure_followed_by_dash_is_still_flagged(text: str) -> None:
    assert _domains(text).get("perplexity-claim.com") == "perplexity.ai"


@pytest.mark.parametrize(
    "text",
    [
        "log in at openai.com\u2013it is free",
        "try openai.com\u2015today",
        "see openai.com-based tools",
    ],
)
def test_official_host_followed_by_dash_is_still_extracted(text: str) -> None:
    assert _domains(text) == {"openai.com": None}


def test_subdomain_followed_by_hyphen_word_is_extracted() -> None:
    assert _domains("sub.perplexity.ai-well-known") == {"sub.perplexity.ai": None}


# --- Prose glued onto an official host (false positive) ---------------------


def test_em_dash_before_official_host_is_not_a_lookalike(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # "Visit\u2014openai.com" became "Visit-openai.com" -> impersonating openai.com.
    result = _analyze_ocr(monkeypatch, "Visit\u2014openai.com for help")
    assert result["lookalikes"] == []


def test_em_dash_between_two_official_hosts_keeps_both() -> None:
    # "claude.ai\u2014x.ai" became "claude.ai-x.ai" -> impersonating claude.ai.
    assert _domains("use claude.ai\u2014x.ai") == {"claude.ai": None, "x.ai": None}


# --- A dotted non-host swallows the host after it ---------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Visit.Now/perplexity-claim.com",
        "Step.1/perplexity-claim.com",
        "your.visit/perplexity-claim.com",
    ],
)
def test_host_after_failed_dotted_word_is_found(text: str) -> None:
    assert _domains(text).get("perplexity-claim.com") == "perplexity.ai"


# --- Round-3 behaviour that must survive the fix ----------------------------


@pytest.mark.parametrize("dash", ["\u2010", "\u2011", "\u2012", "\u2212", "\u30fc"])
def test_hyphen_lookalike_inside_host_still_joins(dash: str) -> None:
    assert _domains(f"visit perplexity{dash}claim.com now").get("perplexity-claim.com") == (
        "perplexity.ai"
    )
