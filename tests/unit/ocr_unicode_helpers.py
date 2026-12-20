"""Shared drivers for the OCR/QR Unicode tests.

``scan_qr`` and ``analyze_ocr`` run the production entry points with OCR and
QR decoding patched, so no Tesseract binary is needed and everything after
the decode runs for real. ``lookalike_targets`` and ``domains`` run the text
path on its own: URL repair, extraction, normalisation and the lookalike check.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from optimus.hashing import ocr_extract
from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import _repair_urls, normalize_domain
from optimus.hashing.url_extract import extract_urls
from optimus.services.detection import riskscan

# Signature of the ``assert_linear_time`` fixture in tests/conftest.py.
LinearTime = Callable[[Callable[[int], object], int], None]


def scan_qr(monkeypatch: pytest.MonkeyPatch, payload: str) -> riskscan.OcrFindings | None:
    """Run ``riskscan.scan`` on an image whose only content is a QR ``payload``."""
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: "")
    monkeypatch.setattr(riskscan, "extract_qr_urls", lambda _b: [payload])
    return riskscan.scan(b"img")


def analyze_ocr(monkeypatch: pytest.MonkeyPatch, text: str) -> dict[str, object]:
    """Run ``analyze_image`` on an image whose OCR output is ``text``."""
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: text)
    return ocr_extract.analyze_image(b"img")


def ocr_urls(monkeypatch: pytest.MonkeyPatch, text: str) -> list[str]:
    """The URLs ``analyze_image`` extracts from an image whose OCR output is ``text``."""
    urls = analyze_ocr(monkeypatch, text)["urls"]
    assert isinstance(urls, list)
    return urls


# Strong scam text: a link beside it earns the URL bonus unless it is trusted.
_BONUS_TEXT = "Claim your free reward"


def earns_url_bonus(*urls: str) -> bool:
    """Whether a link to any of ``urls`` raises the score of scam text.

    The public face of the trust check: a trusted official page (an exact
    official host, not a Discord invite path) earns no bonus; anything else
    does.
    """
    alone = ocr_extract.find_phishing_signals(_BONUS_TEXT)[1]
    return ocr_extract.find_phishing_signals(_BONUS_TEXT, urls=list(urls))[1] > alone


def lookalike_targets(text: str) -> set[str]:
    """Official domains impersonated by any host extracted from ``text``."""
    targets: set[str] = set()
    for url in extract_urls(_repair_urls(text)):
        domain = normalize_domain(url)
        target = is_lookalike(domain) if domain else None
        if target:
            targets.add(target)
    return targets


def domains(text: str) -> dict[str, str | None]:
    """Each host extracted from ``text``, mapped to the domain it impersonates."""
    found: dict[str, str | None] = {}
    for url in extract_urls(_repair_urls(text)):
        domain = normalize_domain(url)
        if domain:
            found[domain] = is_lookalike(domain)
    return found


# --- Case tables shared by a module test and its QR end-to-end twin ---------

# Homoglyph hosts and the official domain each one imitates.
HOMOGLYPHS = {
    # A precomposed letter with a diacritic folds to its base letter; one
    # left over would make the skeleton non-ASCII and it would be discarded.
    "latin a-grave": ("cl\u00e0ude.ai", "claude.ai"),
    "latin i-acute": ("opena\u00ed.com", "openai.com"),
    "combining acute after i": ("opena\u0069\u0301.com", "openai.com"),
    "combining dot below": ("claude\u0323.ai", "claude.ai"),
    "cyrillic a plus i-acute": ("open\u0430\u00ed.com", "openai.com"),
    # Confusables from less common scripts are in the table too.
    "armenian oh": ("\u0585penai.com", "openai.com"),
    "latin small capital c": ("\u1d04laude.ai", "claude.ai"),
    # An unmapped word in another script (a Russian "login" suffix) does not
    # discard the mapped homoglyphs in the brand label.
    "homoglyph brand + cyrillic word": ("\u0441laude-\u0432\u0445\u043e\u0434.ai", "claude.ai"),
    "homoglyph brand + cyrillic word 2": (
        "\u043epenai-\u043b\u043e\u0433\u0438\u043d.com",
        "openai.com",
    ),
}


# Letters from scripts no allow-list would name, inside a lure.
SCRIPT_SPLITS = {
    "cherokee letter v (i)": ("perplex\u13a5ty-claim.com", "perplexity.ai"),
    "cherokee small letter v (i)": ("perplex\uab75ty-claim.com", "perplexity.ai"),
    "cyrillic iota (i)": ("perplex\ua647ty-claim.com", "perplexity.ai"),
    "coptic small o": ("\u2c9fpenai-gift.xyz", "openai.com"),
    "lisu letter o": ("\ua4f3penai-gift.xyz", "openai.com"),
    "latin small capital s": ("perplexity-\ua731upport.com", "perplexity.ai"),
    "canadian syllabics final middle dot": ("perplexity\u1427claim.com", "perplexity.ai"),
}


# Combining marks from every block; each sits inside a lure.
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


# A lure with eleven labels after its brand-bearing first one.
ELEVEN_LABELS = "perplexity-claim." + ".".join("abcdefghij") + ".com"
