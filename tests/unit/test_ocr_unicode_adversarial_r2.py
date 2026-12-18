"""Round-2 adversarial tests for the Unicode fold in the OCR/QR URL scan.

Against v2 (9a1f9cb): the label cap and the script allow-list for host
labels each cut a lure down to a harmless tail again, which is the same
truncation the original zero-width bypass relied on.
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


# --- Label cap drops the brand (regression vs origin/main) -----------------

_ELEVEN_LABELS = "perplexity-claim." + ".".join("abcdefghij") + ".com"


def test_brand_in_first_of_many_labels_is_flagged() -> None:
    # origin/main flags this; with {1,10} labels the match restarts at "a."
    # and the brand label is lost.
    assert "perplexity.ai" in _lookalike_targets(f"visit {_ELEVEN_LABELS} now")


def test_brand_in_first_of_many_labels_is_flagged_from_qr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    findings = _scan_qr(monkeypatch, _ELEVEN_LABELS)
    assert findings is not None
    assert any(entry.endswith("\u2192 perplexity.ai") for entry in findings.lookalike_domains)


def test_many_labels_extracts_whole_host() -> None:
    urls = extract_urls(_repair_urls(_ELEVEN_LABELS))
    assert _ELEVEN_LABELS in urls


def test_many_short_labels_still_linear(assert_linear_time: LinearTime) -> None:
    # The fix for the cap must keep the dotted-run case fast.
    assert_linear_time(lambda n: extract_urls(_repair_urls("a." * n)), 20000)


# --- Letters outside the allow-list split the host -------------------------

SCRIPT_SPLITS = {
    "cherokee letter v (i)": ("perplex\u13a5ty-claim.com", "perplexity.ai"),
    "cherokee small letter v (i)": ("perplex\uab75ty-claim.com", "perplexity.ai"),
    "cyrillic iota (i)": ("perplex\ua647ty-claim.com", "perplexity.ai"),
    "coptic small o": ("\u2c9fpenai-gift.xyz", "openai.com"),
    "lisu letter o": ("\ua4f3penai-gift.xyz", "openai.com"),
    "latin small capital s": ("perplexity-\ua731upport.com", "perplexity.ai"),
    "canadian syllabics final middle dot": ("perplexity\u1427claim.com", "perplexity.ai"),
}


@pytest.mark.parametrize(("host", "target"), list(SCRIPT_SPLITS.values()), ids=list(SCRIPT_SPLITS))
def test_lookalike_letters_outside_allow_list_do_not_split_host(host: str, target: str) -> None:
    assert target in _lookalike_targets(f"visit {host} now")


@pytest.mark.parametrize(("host", "target"), list(SCRIPT_SPLITS.values()), ids=list(SCRIPT_SPLITS))
def test_lookalike_letters_outside_allow_list_from_qr(
    monkeypatch: pytest.MonkeyPatch, host: str, target: str
) -> None:
    findings = _scan_qr(monkeypatch, f"https://{host}/login")
    assert findings is not None
    assert any(entry.endswith(f"\u2192 {target}") for entry in findings.lookalike_domains)


# --- Must stay clean -------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "\u0433\u0430\u0437\u0435\u0442\u0430.ru",  # газета.ru
        "\u044f\u043d\u0434\u0435\u043a\u0441.ru",  # яндекс.ru
        "\u043c\u0435\u0442\u0430.ru",  # мета.ru
        "\u03b3\u03b5\u03b9\u03b1.gr",  # γεια.gr
        "cr\u00e8me.fr",
        "h\u00e9llo.com",
        "\u6211\u559c\u6b22google.com",
        "\u0e44\u0e1b\u0e17\u0e35\u0e48openai.com",  # Thai prose before openai.com
    ],
)
def test_clean_hosts_not_flagged(text: str) -> None:
    assert _lookalike_targets(text) == set()
