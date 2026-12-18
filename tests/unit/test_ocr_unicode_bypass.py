"""Unicode tricks must not hide a lookalike domain from the OCR/QR risk scan.

A QR payload is arbitrary text, and OCR output can carry the same characters.
Invisible format characters (zero-width space/joiner, word joiner, soft
hyphen, BOM), fullwidth or ideographic dots, fullwidth letters and
mixed-script homoglyphs (Cyrillic ``\\u0441`` for Latin ``c``) each split or
disguise a scam domain so the URL regex either cut it to a harmless tail
(``perplexity\\u200b-claim.com`` -> ``claim.com``) or missed it entirely.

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


def _scan_qr(monkeypatch: pytest.MonkeyPatch, payload: str) -> riskscan.OcrFindings | None:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: "")
    monkeypatch.setattr(riskscan, "extract_qr_urls", lambda _b: [payload])
    return riskscan.scan(b"img")


def _analyze_ocr(monkeypatch: pytest.MonkeyPatch, text: str) -> dict[str, object]:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda _b, **_kw: text)
    return ocr_extract.analyze_image(b"img")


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
    findings = _scan_qr(monkeypatch, payload)
    assert findings is not None
    assert findings.risk_level == "high"
    assert "lookalike_domain" in findings.signals
    assert any(entry.endswith(f"\u2192 {target}") for entry in findings.lookalike_domains)


@pytest.mark.parametrize(("payload", "target"), BYPASSES.values(), ids=BYPASSES.keys())
def test_ocr_text_unicode_bypass_is_flagged(
    monkeypatch: pytest.MonkeyPatch, payload: str, target: str
) -> None:
    result = _analyze_ocr(monkeypatch, f"Scan to claim your free credits: {payload}")
    lookalikes = result["lookalikes"]
    assert isinstance(lookalikes, list)
    assert [entry["impersonating"] for entry in lookalikes] == [target]


def test_zero_width_does_not_hide_scam_phrase(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _analyze_ocr(monkeypatch, "cl\u200baim your fr\u200bee credits at evil-site.xyz")
    assert "scam_phrase" in result["signals"]  # type: ignore[operator]


def test_repair_rejoins_zero_width_split_domain() -> None:
    assert extract_urls(_repair_urls("go to perplexity\u200b-claim.com now")) == [
        "perplexity-claim.com"
    ]


# --- no false positives on clean domains ------------------------------------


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
    result = _analyze_ocr(monkeypatch, f"Visit {payload} for details")
    assert result["lookalikes"] == []


@pytest.mark.parametrize("payload", CLEAN)
def test_zero_width_around_clean_domain_is_not_a_lookalike(
    monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    padded = "\u200b".join(payload)
    result = _analyze_ocr(monkeypatch, f"Visit {padded} for details")
    assert result["lookalikes"] == []


@pytest.mark.parametrize(
    "domain",
    [
        "xn--80ak6aa92e.com",  # Cyrillic "apple" spelling, not an AI brand
        "xn--e1afmkfd.xn--p1ai",  # "пример.рф"
        "xn--mller-kva.de",  # "müller.de"
    ],
)
def test_unrelated_idn_domains_are_not_lookalikes(domain: str) -> None:
    assert is_lookalike(domain) is None


def test_ordinary_non_latin_prose_yields_no_urls() -> None:
    assert extract_urls(_repair_urls("Привет. Как дела? Всё хорошо.")) == []
    assert extract_urls(_repair_urls("こんにちは。元気ですか。")) == []


# --- v2: review follow-ups ---------------------------------------------------


@pytest.mark.parametrize(
    ("unit", "tail"),
    [("a.", ""), ("\u0430.", ""), ("a.", "1"), ("a-", "")],
    ids=["ascii dots", "cyrillic dots", "dots then digit", "ascii hyphens"],
)
def test_dotted_run_without_ending_extracts_in_linear_time(
    unit: str, tail: str, assert_linear_time: LinearTime
) -> None:
    # Quadratic on origin/main too (~14s for "a." * 8000): every start position
    # rescanned the rest of the run looking for an ending.
    assert_linear_time(lambda n: extract_urls(_repair_urls(unit * n + tail)), 8000)


def test_host_with_many_labels_is_extracted_whole() -> None:
    host = ".".join(["x"] * 14) + ".perplexity-claim.com"
    assert extract_urls(host) == [host]


def test_bare_host_followed_by_unknown_label_still_matches() -> None:
    assert extract_urls("see openai.com.example now") == ["openai.com"]


@pytest.mark.parametrize(
    "text",
    [
        "\u041f\u0440\u0438\u0432\u0435\u0442! \u0421\u0435\u0433\u043e\u0434\u043d\u044f "
        "\u043c\u044b \u043e\u0431\u0441\u0443\u0436\u0434\u0430\u0435\u043c "
        "\u043d\u043e\u0432\u043e\u0441\u0442\u0438.",  # ordinary Russian prose
        "\u039f\u03c5\u03b4\u03ad\u03bd \u03c3\u03c7\u03cc\u03bb\u03b9\u03bf",  # Greek prose
        "caf\u00e9 cr\u00e8me br\u00fbl\u00e9e",
    ],
)
def test_non_latin_prose_gains_no_signals_from_skeleton(text: str) -> None:
    assert find_phishing_signals(text)[0] == []


def test_returned_text_is_not_rewritten_by_the_skeleton(monkeypatch: pytest.MonkeyPatch) -> None:
    text = "\u0441laim at \u0441laude.ai"
    assert _analyze_ocr(monkeypatch, text)["text"] == text


def test_overlong_trailing_label_does_not_hide_host() -> None:
    # The host run stops inside a label over 63 characters; the partial label
    # is dropped and the real host before it is still returned.
    assert extract_urls("perplexity-claim.com." + "a" * 70) == ["perplexity-claim.com"]


def test_host_followed_by_hyphen_keeps_its_ending() -> None:
    assert extract_urls("see openai-claim.com- now") == ["openai-claim.com"]


def test_leading_hyphens_do_not_hide_host() -> None:
    assert extract_urls("--perplexity-claim.com") == ["perplexity-claim.com"]


def test_typographic_dash_between_words_only() -> None:
    # Read both as a hyphen (the lure) and as a break (what main saw).
    assert extract_urls(_repair_urls("perplexity\u2013claim.com"))[0] == "perplexity-claim.com"
    assert _repair_urls("well \u2013 see") == "well \u2013 see"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("perplexity-claim.com-hosted", "perplexity-claim.com"),
        ("openai.com-based tools", "openai.com"),
        ("sub.perplexity.ai-well-known", "sub.perplexity.ai"),
        ("Visit.Now/perplexity-claim.com", "perplexity-claim.com"),
        ("Our_it-perplexity-claim.com", "it-perplexity-claim.com"),
        ("(see huggingface.co/spaces/x)perplexity-claim.com", "perplexity-claim.com"),
    ],
)
def test_host_boundaries_found_by_differential_check(text: str, expected: str) -> None:
    assert expected in extract_urls(_repair_urls(text))


def test_hyphen_lookalike_join_keeps_the_split_reading() -> None:
    urls = extract_urls(_repair_urls("grok-free.app\u2010perplexity-claim.com/login"))
    assert "perplexity-claim.com/login" in urls


@pytest.mark.parametrize("text", ["Visit\u2014openai.com today", "openai.com\u2015today"])
def test_em_dash_and_bar_stay_punctuation(text: str) -> None:
    assert extract_urls(_repair_urls(text)) == ["openai.com"]


def test_host_after_underscore_keeps_mains_reading() -> None:
    urls = extract_urls(_repair_urls("Dr._github.com-claude-pro.ai"))
    assert is_lookalike(normalize_domain(urls[-1])) == "claude.ai"


@pytest.mark.parametrize(
    "text", ["x_known-api.cohere.ai", "_it-myres.openai.azure.com", "x-.storage.googleapis.com"]
)
def test_second_readings_add_no_clean_flags(text: str) -> None:
    urls = extract_urls(_repair_urls(text))
    assert [is_lookalike(normalize_domain(url)) for url in urls] == [None] * len(urls)


def test_hosts_after_hyphen_ended_labels() -> None:
    urls = extract_urls(_repair_urls("x-.y-.perplexity-pro.com and a.b-.claude-pro.ai"))
    assert urls == ["perplexity-pro.com", "claude-pro.ai"]
