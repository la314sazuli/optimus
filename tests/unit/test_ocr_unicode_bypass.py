"""Unicode tricks must not hide a lookalike domain from the OCR/QR risk scan.

A QR payload is arbitrary text, and OCR output can carry the same characters.
Invisible format characters (zero-width space/joiner, word joiner, soft
hyphen, BOM), fullwidth or ideographic dots, fullwidth letters and
mixed-script homoglyphs (Cyrillic ``\\u0441`` for Latin ``c``) each split or
disguise a scam domain so the URL regex either cut it to a harmless tail
(``perplexity\\u200b-claim.com`` -> ``claim.com``) or missed it entirely.

These cases run the production entry points end to end: ``riskscan.scan``
for QR payloads and ``analyze_image`` for OCR text, with only the decoders
patched (see ``tests.unit.ocr_unicode_helpers``). The per-module behaviour
behind them is pinned in ``test_unicode_fold``, ``test_url_extract`` and
``test_lookalike``.
"""

from __future__ import annotations

import pytest

from tests.unit.ocr_unicode_helpers import (
    ELEVEN_LABELS,
    HOMOGLYPHS,
    MARKS,
    SCRIPT_SPLITS,
    analyze_ocr,
    scan_qr,
)

BYPASSES = {
    "zero-width space in label": ("perplexity\u200b-claim.com", "perplexity.ai"),
    "zero-width space before dot": ("perplexity-claim\u200b.com", "perplexity.ai"),
    "zero-width joiner": ("per\u200dplexity-pro.com", "perplexity.ai"),
    "zero-width non-joiner": ("open\u200cai-gift.xyz", "openai.com"),
    "word joiner": ("openai\u2060-gift.xyz", "openai.com"),
    "soft hyphen": ("perple\u00adxity-pro.com", "perplexity.ai"),
    "byte order mark": ("anthropic\ufeff-airdrop.com", "anthropic.com"),
    "stacked zero-width": ("perp\u200b\u200c\u200d\u2060lexity-claim.com", "perplexity.ai"),
    "zero-width inside defang": ("perplexity-claim\u200b[.]\u200bcom", "perplexity.ai"),
    "fullwidth dot": ("perplexity-pro\uff0ecom", "perplexity.ai"),
    "ideographic dot": ("perplexity-pro\u3002com", "perplexity.ai"),
    "halfwidth ideographic dot": ("perplexity-pro\uff61com", "perplexity.ai"),
    "fullwidth letters": (
        "\uff50\uff45\uff52\uff50\uff4c\uff45\uff58\uff49\uff54\uff59-pro.com",
        "perplexity.ai",
    ),
    "cyrillic c homoglyph": ("\u0441laude.ai", "claude.ai"),
    "cyrillic o homoglyph with scheme": ("https://\u043epenai.com/login", "openai.com"),
    "greek omicron homoglyph": ("https://\u03bfpenai.com/login", "openai.com"),
}


@pytest.mark.parametrize(("payload", "target"), BYPASSES.values(), ids=BYPASSES.keys())
def test_qr_payload_unicode_bypass_is_flagged(
    monkeypatch: pytest.MonkeyPatch, payload: str, target: str
) -> None:
    findings = scan_qr(monkeypatch, payload)
    assert findings is not None
    assert findings.risk_level == "high"
    assert "lookalike_domain" in findings.signals
    assert any(entry.endswith(f"\u2192 {target}") for entry in findings.lookalike_domains)


@pytest.mark.parametrize(("payload", "target"), BYPASSES.values(), ids=BYPASSES.keys())
def test_ocr_text_unicode_bypass_is_flagged(
    monkeypatch: pytest.MonkeyPatch, payload: str, target: str
) -> None:
    result = analyze_ocr(monkeypatch, f"Scan to claim your free credits: {payload}")
    lookalikes = result["lookalikes"]
    assert isinstance(lookalikes, list)
    assert [entry["impersonating"] for entry in lookalikes] == [target]


def test_zero_width_does_not_hide_scam_phrase(monkeypatch: pytest.MonkeyPatch) -> None:
    result = analyze_ocr(monkeypatch, "cl\u200baim your fr\u200bee credits at evil-site.xyz")
    assert "scam_phrase" in result["signals"]  # type: ignore[operator]


def test_returned_text_is_not_rewritten_by_the_skeleton(monkeypatch: pytest.MonkeyPatch) -> None:
    # The skeleton is used for matching only; callers get the OCR text as read.
    text = "\u0441laim at \u0441laude.ai"
    assert analyze_ocr(monkeypatch, text)["text"] == text


# --- QR payloads: the same lures as a bare host or a full URL ---------------


@pytest.mark.parametrize(("host", "target"), list(HOMOGLYPHS.values()), ids=list(HOMOGLYPHS))
def test_homoglyph_variants_are_flagged_from_qr(
    monkeypatch: pytest.MonkeyPatch, host: str, target: str
) -> None:
    findings = scan_qr(monkeypatch, f"https://{host}/login")
    assert findings is not None
    assert any(entry.endswith(f"\u2192 {target}") for entry in findings.lookalike_domains)


@pytest.mark.parametrize(("host", "target"), list(SCRIPT_SPLITS.values()), ids=list(SCRIPT_SPLITS))
def test_lookalike_letters_outside_allow_list_from_qr(
    monkeypatch: pytest.MonkeyPatch, host: str, target: str
) -> None:
    findings = scan_qr(monkeypatch, f"https://{host}/login")
    assert findings is not None
    assert any(entry.endswith(f"\u2192 {target}") for entry in findings.lookalike_domains)


@pytest.mark.parametrize("mark", list(MARKS.values()), ids=list(MARKS))
def test_combining_mark_does_not_split_bare_qr_payload(
    monkeypatch: pytest.MonkeyPatch, mark: str
) -> None:
    findings = scan_qr(monkeypatch, f"perplexi{mark}ty-claim.com")
    assert findings is not None
    assert any(entry.endswith("\u2192 perplexity.ai") for entry in findings.lookalike_domains)


def test_brand_in_first_of_many_labels_is_flagged_from_qr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    findings = scan_qr(monkeypatch, ELEVEN_LABELS)
    assert findings is not None
    assert any(entry.endswith("\u2192 perplexity.ai") for entry in findings.lookalike_domains)


# --- No false positives on clean domains ------------------------------------

CLEAN = [
    "perplexity.ai",
    "https://www.perplexity.ai/",
    "openai.com",
    "https://claude.ai/new",
    "api.openai.com",
    "discord.com",
    "example.com",
    "github.com",
]


@pytest.mark.parametrize("payload", CLEAN)
def test_clean_official_domains_are_not_lookalikes(
    monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    result = analyze_ocr(monkeypatch, f"Visit {payload} for details")
    assert result["lookalikes"] == []


@pytest.mark.parametrize("payload", CLEAN)
def test_zero_width_around_clean_domain_is_not_a_lookalike(
    monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    padded = "\u200b".join(payload)
    result = analyze_ocr(monkeypatch, f"Visit {padded} for details")
    assert result["lookalikes"] == []


CLEAN_IN_CJK = {
    # CJK prose has no spaces, so the words before a host touch it; they must
    # not be read as part of the host and turn it into a lookalike.
    "chinese before google.com": "\u6211\u559c\u6b22google.com",
    "chinese before openai.com (ideographic dot)": "\u8bf7\u8bbf\u95eeopenai\u3002com",
    "chinese before claude.ai": "\u8bf7\u4f7f\u7528claude.ai",
    "korean before perplexity.ai": "\uacf5\uc2dd\uc0ac\uc774\ud2b8perplexity.ai",
}


@pytest.mark.parametrize("text", list(CLEAN_IN_CJK.values()), ids=list(CLEAN_IN_CJK))
def test_official_domain_in_cjk_prose_is_not_a_lookalike(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    result = analyze_ocr(monkeypatch, text)
    assert result["lookalikes"] == []


def test_em_dash_before_official_host_is_not_a_lookalike(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An em dash is punctuation: "Visit\u2014openai.com" must not become the
    # host "Visit-openai.com", an openai.com lookalike.
    result = analyze_ocr(monkeypatch, "Visit\u2014openai.com for help")
    assert result["lookalikes"] == []
