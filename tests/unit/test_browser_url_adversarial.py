"""Adversarial cases for reading a URL the way a browser does.

A browser matches the scheme in any case and skips any run of ``/`` and
``\\`` after it, and it resolves ``.`` and ``..`` path segments (``%2e``
included) before the request leaves. Each of these used to hide the host or
the Discord invite path that the trust check reads.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import normalize_domain
from optimus.hashing.url_path import as_http_url, routed_path
from tests.unit.ocr_unicode_helpers import earns_url_bonus, ocr_urls


@pytest.mark.parametrize(
    ("written", "host"),
    [
        ("HTTPS://perplexity-claim.com/x", "perplexity-claim.com"),
        ("Https://openai.com.evil.xyz", "openai.com.evil.xyz"),
        ("hTtP://claude-pro.ai", "claude-pro.ai"),
        ("https:\\\\evil.example\\@openai.com", "evil.example"),
        ("https:/evil.example\\@openai.com", "evil.example"),
        ("https:///\\\\perplexity-claim.com", "perplexity-claim.com"),
        # Userinfo ends at the first "@" before any slash: browsers agree.
        ("https:/\\evil.example@openai.com", "openai.com"),
    ],
)
def test_scheme_case_and_slash_runs_reach_the_real_host(written: str, host: str) -> None:
    assert normalize_domain(written) == host


@pytest.mark.parametrize(
    "text",
    [
        "Claim at HTTPS://perplexity-claim.com/gift now",
        "Claim at https:\\\\perplexity-claim.com\\gift now",
    ],
)
def test_lure_with_odd_scheme_is_flagged_end_to_end(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    domains = [normalize_domain(u) for u in ocr_urls(monkeypatch, text)]
    assert "perplexity-claim.com" in domains
    assert is_lookalike("perplexity-claim.com") == "perplexity.ai"


@pytest.mark.parametrize(
    "text",
    [
        "go https:\\\\evil.example\\@openai.com now",
        "go https:/evil.example\\@openai.com now",
        "go https:\\\\discord.com\\invite\\abc now",
    ],
)
def test_backslash_scheme_does_not_earn_a_trusted_host(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    assert earns_url_bonus(*ocr_urls(monkeypatch, text))


@pytest.mark.parametrize(
    "url",
    [
        "https://discord.com/./invite/abc",
        "https://discord.com/x/../invite/abc",
        "https://discord.com/%2e/invite/abc",
        "https://discord.com/x/%2E%2E/invite/abc",
        "https://discord.com/x/.%2e/oauth2/authorize",
        "https://discord.com\\.\\invite\\abc",
        "https://discord.com//invite/abc",
        "https://discord.com/%69nvite/abc",
        "https://discord.com/api/v9/../oauth2/authorize",
        "https:\\\\discord.com\\invite\\abc",
        "HTTPS://discord.com/invite/abc",
    ],
)
def test_discord_risky_path_survives_browser_normalisation(url: str) -> None:
    assert normalize_domain(url) == "discord.com"
    assert earns_url_bonus(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://discord.com/channels/1/2",
        "https://discord.com/x/../channels/1",
        "https://discord.com/invites-help",
        "https://discord.com/%2Finvite/abc",
        "https://openai.com/x",
        "openai.com",
    ],
)
def test_ordinary_trusted_urls_stay_trusted(url: str) -> None:
    assert not earns_url_bonus(url)


def test_prose_with_a_bare_scheme_is_not_a_url(monkeypatch: pytest.MonkeyPatch) -> None:
    assert ocr_urls(monkeypatch, "Error HTTP: 404, retry") == []


@pytest.mark.parametrize(
    ("path", "routed"),
    [
        ("", "/"),
        ("/../../invite", "/invite"),
        ("/a/./b/../c", "/a/c"),
        ("\\a\\b", "/a/b"),
        ("/%7Euser/%41", "/~user/A"),
        ("/%2F/%40", "/%2F/%40"),
    ],
)
def test_routed_path(path: str, routed: str) -> None:
    assert routed_path(path) == routed


def test_as_http_url_keeps_a_schemeless_host() -> None:
    assert as_http_url("openai.com\\x") == "http://openai.com/x"
