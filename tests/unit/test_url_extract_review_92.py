"""Follow-ups from the review of #92.

* The combining-mark table is committed as a literal (building it scanned
  U+0300-U+1FFFF at every import, ~47 ms per image in the risk scan's child
  process); a rebuild from ``unicodedata`` keeps it honest.
* An ideographic stop between two host characters is read as a dot in an
  extra reading, as a browser does: ``perplexity\u3002claim.com``.
"""

from __future__ import annotations

import unicodedata

import pytest

from optimus.hashing.combining_marks import COMBINING_MARK_RANGES, UNIDATA_VERSION
from optimus.hashing.ocr_extract import analyze_image
from optimus.hashing.url_extract import NO_SPACE_RANGES


def _rebuild() -> tuple[tuple[int, int], ...]:
    ranges: list[tuple[int, int]] = []
    for code in range(0x0300, 0x20000):
        if unicodedata.category(chr(code))[0] != "M":
            continue
        if any(lo <= code <= hi for lo, hi in NO_SPACE_RANGES):
            continue
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1] = (ranges[-1][0], code)
        else:
            ranges.append((code, code))
    return tuple(ranges)


def test_combining_mark_table_matches_unicodedata() -> None:
    assert unicodedata.unidata_version == UNIDATA_VERSION, (
        "Python's Unicode data changed: regenerate COMBINING_MARK_RANGES "
        "from _rebuild() in this file and update UNIDATA_VERSION"
    )
    assert _rebuild() == COMBINING_MARK_RANGES


def _ocr(monkeypatch: pytest.MonkeyPatch, text: str) -> dict[str, object]:
    monkeypatch.setattr("optimus.hashing.ocr_extract.extract_text", lambda *_a, **_k: text)
    return analyze_image(b"")


@pytest.mark.parametrize(
    "text",
    ["perplexity\u3002claim.com \u4e86", "Go to perplexity\uff61claim.com now"],
)
def test_ideographic_stop_between_host_characters_is_a_dot(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    result = _ocr(monkeypatch, text)
    assert "perplexity.claim.com" in result["urls"]  # type: ignore[operator]


@pytest.mark.parametrize(
    "text",
    [
        "\u6211\u559c\u6b22\u3002\u4f60\u597d",
        "\u8bf7\u8bbf\u95eeopenai\u3002com",
        "\u7248\u672cv2\u3002\u5b8c\u6210",
    ],
)
def test_cjk_prose_gains_no_url(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    result = _ocr(monkeypatch, text)
    assert result["lookalikes"] == []
    assert all("\u3002" not in url for url in result["urls"])  # type: ignore[union-attr]
