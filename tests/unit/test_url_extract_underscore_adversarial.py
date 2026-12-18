"""Underscore-wrapped hosts behind a defanged dot or a combining mark.

The underline must not hide the lure when the dot is a defang the OCR repair
rejoins (a domain-ending lookahead of \\b fails before "_"), or when a
combining mark sits on the closing underscore.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import _repair_urls, analyze_image, extract_urls, normalize_domain


def _domains(text: str) -> list[str]:
    return [d for d in (normalize_domain(u) for u in extract_urls(_repair_urls(text))) if d]


@pytest.mark.parametrize(
    "text",
    [
        "__perplexity-claim\u3002com__",
        "_perplexity-claim\u3002com_",
        "**__perplexity-claim\uff61com__**",
        "_perplexity-claim\u3002com_/login",
        "__perplexity-claim dot com__",
        "__perplexity-claim . com__",
        "perplexity-claim\u3002com_ is the link",
    ],
)
def test_underscore_wrapped_defanged_lure_is_read(text: str) -> None:
    assert "perplexity-claim.com" in _domains(text)


@pytest.mark.parametrize(
    "text",
    [
        "perplexity-claim.com_\u0301",
        "__perplexity-claim.com_\u0301_",
        "~~__perplexity-claim.com_\u0301__~~",
        "perplexity-claim.com_\u0301x",
    ],
)
def test_mark_on_closing_underscore_does_not_hide_the_lure(text: str) -> None:
    assert "perplexity-claim.com" in _domains(text)


@pytest.mark.parametrize(
    ("text", "unexpected"),
    [
        ("perplexity-claim\u3002com_backup", "perplexity-claim.com"),
        ("perplexity-claim\u3002community", "perplexity-claim.com"),
        ("the field google\u3002com_2 is set", "google.com"),
        ("openai.com_\u00e9t\u00e9", "openai.com"),
    ],
)
def test_word_continuing_underscore_still_ends_the_run(text: str, unexpected: str) -> None:
    assert unexpected not in _domains(text)


def test_underscore_wrapped_ideographic_lure_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "optimus.hashing.ocr_extract.extract_text",
        lambda *_args, **_kwargs: "Free Pro at __perplexity-claim\u3002com__",
    )
    analysis = analyze_image(b"")
    assert [entry["domain"] for entry in analysis["lookalikes"]] == ["perplexity-claim.com"]


@pytest.mark.parametrize(
    "text", ["__openai.com__", "_x.ai_", "**__claude.ai__**", "__perplexity.ai\u3002__"]
)
def test_underscore_wrapped_official_domain_is_not_flagged(
    text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("optimus.hashing.ocr_extract.extract_text", lambda *_a, **_k: text)
    assert analyze_image(b"")["lookalikes"] == []
