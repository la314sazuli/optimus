"""``is_lookalike``: which hosts impersonate an official AI domain.

The lure cases live with the code that has to surface the host
(``test_url_extract``, ``test_unicode_fold``); this file pins the hosts that
must stay clean. In ``riskscan.scan`` any lookalike floors the risk at
"high", so a false positive here sends an ordinary screenshot (a Google Fonts
link, a Cloud Storage URL, an API endpoint) to the mod queue.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from tests.unit.ocr_unicode_helpers import domains, lookalike_targets

# --- Internationalised domains -----------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        "xn--80ak6aa92e.com",  # Cyrillic "apple" spelling, not an AI brand
        "xn--e1afmkfd.xn--p1ai",  # "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444"
        "xn--mller-kva.de",  # "m\u00fcller.de"
    ],
)
def test_unrelated_idn_domains_are_not_lookalikes(domain: str) -> None:
    assert is_lookalike(domain) is None


@pytest.mark.parametrize(
    "text",
    [
        "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444",  # primer.rf in Cyrillic
        "\u4f8b\u5b50.\u4e2d\u56fd",  # example.china in Chinese
        "caf\u00e9.fr",
        "m\u00fcnchen.de",
        "\u0441\u0430\u0439\u0442 openai.com",  # "site openai.com" in Russian
    ],
)
def test_genuine_idn_and_clean_text_not_flagged(text: str) -> None:
    assert lookalike_targets(text) == set()


@pytest.mark.parametrize(
    "text",
    [
        "\u0433\u0430\u0437\u0435\u0442\u0430.ru",  # gazeta.ru in Cyrillic
        "\u044f\u043d\u0434\u0435\u043a\u0441.ru",  # yandex.ru in Cyrillic
        "\u043c\u0435\u0442\u0430.ru",  # meta.ru in Cyrillic
        "\u03b3\u03b5\u03b9\u03b1.gr",  # geia.gr in Greek
        "cr\u00e8me.fr",
        "h\u00e9llo.com",
        "\u6211\u559c\u6b22google.com",
        "\u0e44\u0e1b\u0e17\u0e35\u0e48openai.com",  # Thai prose before openai.com
    ],
)
def test_clean_hosts_not_flagged(text: str) -> None:
    # Ordinary words in another script fold to Latin letters, and CJK or Thai
    # prose runs straight into the host; neither may turn into a lookalike.
    assert lookalike_targets(text) == set()


# --- Subdomains of common infrastructure ----------------------------------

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
    # Only the first label is matched against a brand: a brand-like label
    # further right ("googleapis", "cohere", "together") is an ordinary
    # infrastructure host, not a lookalike.
    assert is_lookalike(host) is None


@pytest.mark.parametrize("host", LEGIT_HOSTS)
def test_legitimate_infrastructure_host_in_text_is_not_flagged(host: str) -> None:
    assert domains(f"see {host}/path now") == {host: None}
