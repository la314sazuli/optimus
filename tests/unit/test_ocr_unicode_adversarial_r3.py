"""Round-3 adversarial tests for the Unicode fold in the OCR/QR URL scan.

Against v3 (a73c86e): a bare host is still cut to its tail by a combining
mark outside U+0300-U+036F, or by a dash that is not U+002D. With a scheme
the same hosts are flagged, so only the bare-host path (OCR text, bare QR
payloads) is affected.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from optimus.hashing import ocr_extract
from optimus.hashing.ocr_extract import _repair_urls, extract_urls, is_lookalike, normalize_domain
from optimus.services.detection import riskscan

LinearTime = Callable[[Callable[[int], object], int], None]


def _lookalike_targets(text: str) -> set[str]:
    targets: set[str] = set()
    for url in extract_urls(_repair_urls(text)):
        domain = normalize_domain(url)
        target = is_lookalike(domain) if domain else None
        if target:
            targets.add(target)
    return targets


def _scan_qr(monkeypatch: pytest.MonkeyPatch, payload: str) -> riskscan.OcrFindings | None:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: "")
    monkeypatch.setattr(riskscan, "extract_qr_urls", lambda _b: [payload])
    return riskscan.scan(b"img")


# --- Combining marks outside U+0300-U+036F ---------------------------------

MARKS = {
    "combining cyrillic titlo U+0483": "\u0483",
    "combining diacritical ext U+1AB0": "\u1ab0",
    "combining diacritical supplement U+1DC4": "\u1dc4",
    "combining marks for symbols U+20D0": "\u20d0",
    "combining marks for symbols U+20E1": "\u20e1",
    "combining half marks U+FE20": "\ufe20",
    "hebrew point hiriq U+05B4": "\u05b4",
    "devanagari virama U+094D": "\u094d",
}


@pytest.mark.parametrize("mark", list(MARKS.values()), ids=list(MARKS))
def test_combining_mark_does_not_split_bare_host(mark: str) -> None:
    assert "perplexity.ai" in _lookalike_targets(f"visit perplexi{mark}ty-claim.com now")


@pytest.mark.parametrize("mark", list(MARKS.values()), ids=list(MARKS))
def test_combining_mark_does_not_split_bare_qr_payload(
    monkeypatch: pytest.MonkeyPatch, mark: str
) -> None:
    findings = _scan_qr(monkeypatch, f"perplexi{mark}ty-claim.com")
    assert findings is not None
    assert any(entry.endswith("\u2192 perplexity.ai") for entry in findings.lookalike_domains)


def test_long_run_of_marks_stays_fast(assert_linear_time: LinearTime) -> None:
    assert_linear_time(lambda n: extract_urls(_repair_urls("\u20d0" * n)), 40000)


# --- Dash lookalikes -------------------------------------------------------
# OCR engines routinely emit typographic dashes for "-", and a QR payload can
# carry them verbatim. NFKC leaves all of these alone (U+2011 only becomes
# U+2010), so the host is cut at the dash.

DASHES = {
    "hyphen U+2010": "\u2010",
    "non-breaking hyphen U+2011": "\u2011",
    "figure dash U+2012": "\u2012",
    "en dash U+2013": "\u2013",
    "minus sign U+2212": "\u2212",
    "katakana prolonged sound mark U+30FC": "\u30fc",
}


@pytest.mark.parametrize("dash", list(DASHES.values()), ids=list(DASHES))
def test_dash_lookalike_does_not_split_bare_host(dash: str) -> None:
    assert "perplexity.ai" in _lookalike_targets(f"visit perplexity{dash}claim.com now")


def test_en_dash_in_prose_is_not_glued_into_a_host() -> None:
    # Folding dashes must not create hosts out of ordinary prose.
    assert extract_urls(_repair_urls("pages 10\u201312 \u2013 see the notes")) == []
