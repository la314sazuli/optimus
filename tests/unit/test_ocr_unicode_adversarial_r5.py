"""Round-5 adversarial tests for the OCR/QR URL scan.

Against v5 (8aead64). The new registrable-label fallback in ``is_lookalike``
flags real, very common infrastructure hosts that origin/main leaves clean.
In ``riskscan.scan`` any lookalike floors the risk at "high", so each of these
would send an ordinary screenshot (a Google Fonts link, a Cloud Storage URL,
an API endpoint) to the mod queue.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import _repair_urls, extract_urls, is_lookalike, normalize_domain


def _domains(text: str) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for url in extract_urls(_repair_urls(text)):
        domain = normalize_domain(url)
        if domain:
            found[domain] = is_lookalike(domain)
    return found


# --- New false positives on legitimate hosts (clean on origin/main) ---------

LEGIT_HOSTS = [
    "storage.googleapis.com",
    "fonts.googleapis.com",
    "lh3.googleusercontent.com",
    "maps.google.de",
    "news.google.fr",
    "api.together.xyz",
    "api.cohere.ai",
    "registry.ollama.ai",
    "cdn.midjourney.app",
]


@pytest.mark.parametrize("host", LEGIT_HOSTS)
def test_legitimate_infrastructure_host_is_not_a_lookalike(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize("host", LEGIT_HOSTS)
def test_legitimate_infrastructure_host_in_text_is_not_flagged(host: str) -> None:
    assert _domains(f"see {host}/path now") == {host: None}


# --- A label ending in "-" hides a lure as an official subdomain ------------


def test_lure_followed_by_hyphen_dot_is_not_hidden_under_official_parent() -> None:
    # "com-" is not a valid DNS label (RFC 1123: no trailing hyphen), so the
    # host ends there. v5 reads one host,
    # "perplexity-claim.com-.here-api.openai.com", which _official_parent
    # treats as a subdomain of openai.com. origin/main flags the lure.
    found = _domains("visit perplexity-claim.com-.here-api.openai.com/v1")
    assert found.get("perplexity-claim.com") == "perplexity.ai"
