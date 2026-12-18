"""Adversarial cases for a lure hidden behind a throwaway subdomain.

A host the first-label rule flags must stay flagged when a subdomain is put in
front of it, for each way that rule recognises a lure: the brand token, the
brand as a whole label, an official domain spelled out as labels, and a near
miss of an official domain. The brand as the *registrable* label of another
domain (``exchange.gemini.com``) belongs to someone else and stays clean.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import normalize_domain

HIDDEN = [
    # An official domain written out as labels, more labels after it.
    ("login.openai.com.verify-account.xyz", "openai.com"),
    ("login.perplexity.ai.evil.com", "perplexity.ai"),
    ("secure.x.ai.verify.io", "x.ai"),
    ("a.b.claude.ai.session.co.uk", "claude.ai"),
    ("id.chatgpt.com.br-login.net", "chatgpt.com"),
    # The brand as a whole label that is not the registrable one.
    ("login.perplexity.evil.com", "perplexity.ai"),
    ("verify.anthropic.billing-team.co.uk", "anthropic.com"),
    # A near miss of an official domain as the registrable domain.
    ("login.perplexiti.ai", "perplexity.ai"),
    ("login.antrhopic.com", "anthropic.com"),
    ("a.b.c.openal.com", "openai.com"),
    ("my.perplexity.co", "perplexity.ai"),
    # An underscore separates tokens as a hyphen does.
    ("login.perplexity_claim.com", "perplexity.ai"),
    ("login.claim_openai.evil.net", "openai.com"),
    # Case, a homoglyph and a trailing root dot change nothing.
    ("LOGIN.PERPLEXITY.AI.EVIL.COM", "perplexity.ai"),
    ("login.\u0440erplexity.ai.evil.com", "perplexity.ai"),
    ("login.perplexity.ai.evil.com.", "perplexity.ai"),
]


@pytest.mark.parametrize(("written", "target"), HIDDEN)
def test_subdomain_does_not_hide_a_lure(written: str, target: str) -> None:
    domain = normalize_domain(written)
    assert domain
    assert is_lookalike(domain) == target


@pytest.mark.parametrize(
    "bare",
    [
        "openai.com.verify-account.xyz",
        "perplexity.ai.evil.com",
        "perplexity.evil.com",
        "perplexiti.ai",
        "antrhopic.com",
        "perplexity_claim.com",
    ],
)
@pytest.mark.parametrize("prefix", ["login.", "a.b.c.", "www2."])
def test_prefixing_a_flagged_host_keeps_it_flagged(prefix: str, bare: str) -> None:
    target = is_lookalike(bare)
    assert target
    assert is_lookalike(prefix + bare) == target


CLEAN = [
    # The brand as the registrable label of a domain someone else holds.
    "exchange.gemini.com",
    "api.gemini.com",
    "cdn.midjourney.app",
    "api.together.xyz",
    # Official and brand-owned hosts, including country Google domains.
    "docs.anthropic.com",
    "x-1.openai.com",
    "foo.openai-test.openai.com",
    "translate.google.com.vn",
    "mail.google.co.jp",
    "maps.google.com.mx",
    "xyz.openai.azure.com",
    "storage.googleapis.com",
    "api.x.com",
    # A label that only contains a brand, or a short brand.
    "registry.ollama.ai",
    "api.togetherness.org",
    "docs.metalab.io",
    "www.claudius.it",
    "login.grok-free.com",
    "www.example.co.uk",
    "a.b.c.d.e.f.g.h.i.j.k.example.com",
]


@pytest.mark.parametrize("written", CLEAN)
def test_clean_hosts_stay_clean(written: str) -> None:
    assert is_lookalike(normalize_domain(written)) is None


def test_official_domain_as_the_last_labels_is_not_embedded() -> None:
    # ``openai.com`` at the very end is the official domain, not an embedding.
    assert is_lookalike("chat.openai.com") is None
    assert is_lookalike("a.b.openai.com") is None


def test_target_is_stable_with_several_brands() -> None:
    host = "api.openai.com.perplexity-claim.com"
    assert {is_lookalike(host) for _ in range(5)} == {"openai.com"}
