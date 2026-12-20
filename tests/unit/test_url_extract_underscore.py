"""Hosts wrapped in "_" (Discord / Markdown underline and italics) are read.

"__perplexity-claim.com__" renders as an underlined link in Discord, but the
trailing "_" made the run look cut off mid-word, so its last label was dropped
and no host came out at all (main misses it too).
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import analyze_image
from optimus.hashing.url_extract import extract_urls


@pytest.mark.parametrize(
    "text",
    [
        "__perplexity-claim.com__",
        "_perplexity-claim.com_",
        "claim at __perplexity-claim.com__ now",
        "claim at __perplexity-claim.com__.",
        "(__perplexity-claim.com__)",
        "***__perplexity-claim.com__***",
    ],
)
def test_underscore_wrapped_host_is_extracted(text: str) -> None:
    assert "perplexity-claim.com" in extract_urls(text)


def test_underscore_wrapped_host_keeps_its_path() -> None:
    assert "perplexity-claim.com/free" in extract_urls("__perplexity-claim.com/free__")


@pytest.mark.parametrize(
    ("text", "unexpected"),
    [
        # "_" followed by a letter or digit still continues a word.
        ("see openai.com_backup", "openai.com"),
        ("the field google.com_2 is set", "google.com"),
    ],
)
def test_underscore_inside_a_word_still_ends_the_run_early(text: str, unexpected: str) -> None:
    assert unexpected not in extract_urls(text)


def test_underscore_wrapped_lure_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "optimus.hashing.ocr_extract.extract_text",
        lambda *_args, **_kwargs: "Free Pro at __perplexity-claim.com__",
    )
    analysis = analyze_image(b"")
    assert [entry["domain"] for entry in analysis["lookalikes"]] == ["perplexity-claim.com"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("__my-pro.com__", ["my-pro.com"]),
        ("_my-pro.com_", ["my-pro.com"]),
        ("__my-pro.com/x__", ["my-pro.com/x"]),
    ],
)
def test_wrapped_host_gets_no_second_reading(text: str, expected: list[str]) -> None:
    # Review of #94: a run closed by "_" is markup around a whole host, so
    # no "pro.com" (a grok.com near miss) is cut out of "__my-pro.com__".
    assert extract_urls(text) == expected


def test_run_only_opened_by_underscore_keeps_mains_reading() -> None:
    assert extract_urls("snake_my-pro.com") == ["my-pro.com", "pro.com"]


def test_wrapped_host_still_gets_its_parent_reading() -> None:
    # A closing "_" must not hide the lure main read at the first ".".
    assert extract_urls("Dr._github.com-claude-pro.ai_") == [
        "github.com-claude-pro.ai",
        "com-claude-pro.ai",
    ]
