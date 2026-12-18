"""Adversarial tests for the Unicode folding in the OCR/QR URL scan.

Written against the fix for the zero-width/homoglyph bypass. Each case is a
way the folded pipeline can still be beaten (a lure that is not flagged), a
clean domain that is now flagged (false positive), or input that makes URL
extraction disproportionately slow.

``riskscan.scan`` is the production entry point; OCR and QR decoding are
patched so no Tesseract binary is needed, and everything after runs for real.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from optimus.hashing import ocr_extract
from optimus.hashing.ocr_extract import (
    _repair_urls,
    extract_urls,
    find_phishing_signals,
    is_lookalike,
    normalize_domain,
)
from optimus.services.detection import riskscan

LinearTime = Callable[[Callable[[int], object], int], None]


def _analyze_ocr(monkeypatch: pytest.MonkeyPatch, text: str) -> dict[str, object]:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: text)
    return ocr_extract.analyze_image(b"img")


def _scan_qr(monkeypatch: pytest.MonkeyPatch, payload: str) -> riskscan.OcrFindings | None:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: "")
    monkeypatch.setattr(riskscan, "extract_qr_urls", lambda _b: [payload])
    return riskscan.scan(b"img")


def _lookalike_targets(text: str) -> set[str]:
    targets: set[str] = set()
    for url in extract_urls(_repair_urls(text)):
        domain = normalize_domain(url)
        target = is_lookalike(domain) if domain else None
        if target:
            targets.add(target)
    return targets


# --- Homoglyphs that still slip through ------------------------------------

STILL_BYPASSED = {
    # Precomposed Latin letters with a diacritic: the skeleton keeps them, so
    # the result is not ASCII and the whole skeleton is discarded.
    "latin a-grave": ("cl\u00e0ude.ai", "claude.ai"),
    "latin i-acute": ("opena\u00ed.com", "openai.com"),
    "combining acute after i": ("opena\u0069\u0301.com", "openai.com"),
    "combining dot below": ("claude\u0323.ai", "claude.ai"),
    "cyrillic a plus i-acute": ("open\u0430\u00ed.com", "openai.com"),
    # Confusables missing from the table.
    "armenian oh": ("\u0585penai.com", "openai.com"),
    "latin small capital c": ("\u1d04laude.ai", "claude.ai"),
    # One unmapped character discards every mapped one: a Russian-language
    # "login" suffix after a homoglyph brand.
    "homoglyph brand + cyrillic word": ("\u0441laude-\u0432\u0445\u043e\u0434.ai", "claude.ai"),
    "homoglyph brand + cyrillic word 2": (
        "\u043epenai-\u043b\u043e\u0433\u0438\u043d.com",
        "openai.com",
    ),
}


@pytest.mark.parametrize(
    ("host", "target"), list(STILL_BYPASSED.values()), ids=list(STILL_BYPASSED)
)
def test_homoglyph_variants_are_flagged(host: str, target: str) -> None:
    assert target in _lookalike_targets(f"visit {host} now")


@pytest.mark.parametrize(
    ("host", "target"), list(STILL_BYPASSED.values()), ids=list(STILL_BYPASSED)
)
def test_homoglyph_variants_are_flagged_from_qr(
    monkeypatch: pytest.MonkeyPatch, host: str, target: str
) -> None:
    findings = _scan_qr(monkeypatch, f"https://{host}/login")
    assert findings is not None
    assert any(entry.endswith(f"\u2192 {target}") for entry in findings.lookalike_domains)


# --- Invisible characters that still split a host --------------------------

INVISIBLE_SPLITS = {
    # Variation selectors supplement (VS17-VS256) are default-ignorable, but
    # category Mn, so neither the Cf rule nor _INVISIBLE_NON_CF removes them.
    "variation selector 17": "perplexity\U000e0100-claim.com",
    "variation selector 256": "perplexity\U000e01ef-claim.com",
}


@pytest.mark.parametrize("host", list(INVISIBLE_SPLITS.values()), ids=list(INVISIBLE_SPLITS))
def test_default_ignorable_marks_do_not_split_host(host: str) -> None:
    assert "perplexity.ai" in _lookalike_targets(host)


# --- Homoglyphs in scam phrases --------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "\u0441laim your free tokens",  # Cyrillic es
        "cl\u0430im your free tokens",  # Cyrillic a
        "cl\u00e1im your free tokens",  # a-acute
    ],
    ids=["cyrillic-es", "cyrillic-a", "a-acute"],
)
def test_homoglyph_scam_phrase_still_scores_as_claim(text: str) -> None:
    signals, _score, _level = find_phishing_signals(text)
    assert "claim" in signals


# --- False positives on clean domains --------------------------------------

CLEAN_IN_CJK = {
    # No spaces in CJK prose: the widened label class glues the preceding
    # words onto the host, and the SLD-substring rule then flags it.
    "chinese before google.com": "\u6211\u559c\u6b22google.com",
    "chinese before openai.com (ideographic dot)": "\u8bf7\u8bbf\u95eeopenai\u3002com",
    "chinese before claude.ai": "\u8bf7\u4f7f\u7528claude.ai",
    "korean before perplexity.ai": "\uacf5\uc2dd\uc0ac\uc774\ud2b8perplexity.ai",
}


@pytest.mark.parametrize("text", list(CLEAN_IN_CJK.values()), ids=list(CLEAN_IN_CJK))
def test_official_domain_in_cjk_prose_is_not_a_lookalike(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    result = _analyze_ocr(monkeypatch, text)
    assert result["lookalikes"] == []


def test_lookalike_in_cjk_prose_is_still_flagged() -> None:
    # The fix for the false positive must not lose this (the patch catches it).
    assert "perplexity.ai" in _lookalike_targets("\u8bf7\u8bbf\u95eeperplexity-claim.com")


@pytest.mark.parametrize(
    "text",
    [
        "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444",  # пример.рф
        "\u4f8b\u5b50.\u4e2d\u56fd",  # 例子.中国
        "caf\u00e9.fr",
        "m\u00fcnchen.de",
        "\u0441\u0430\u0439\u0442 openai.com",  # сайт openai.com
    ],
)
def test_genuine_idn_and_clean_text_not_flagged(text: str) -> None:
    assert _lookalike_targets(text) == set()


# --- Performance -----------------------------------------------------------


def test_long_cjk_run_extracts_in_linear_time(assert_linear_time: LinearTime) -> None:
    # Before the patch CJK never entered the label class, so this took ~15ms.
    # With [^\W_] labels and no length bound it is quadratic: ~3s at 8000.
    # A DNS label is at most 63 characters; bounding the label repetition to
    # that keeps extraction linear for any script.
    assert_linear_time(lambda n: extract_urls(_repair_urls("\u5b57-" * n)), 8000)


def test_long_hyphenated_ascii_run_extracts_in_linear_time(assert_linear_time: LinearTime) -> None:
    assert_linear_time(lambda n: extract_urls(_repair_urls("a-" * n)), 8000)
