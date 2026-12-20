"""Owner-controlled domains are trusted whole; only tenant hosts are judged.

Review of #93 and #103: every brand-owned domain had its leading labels
judged, but only a tenant host lets a third party pick them (a bucket in
``<bucket>.storage.googleapis.com``, a resource in
``<resource>.openai.azure.com``). Under an owner-controlled domain (meta.com,
claude.com, gemini.com, google.<cc>, googlevideo.com, ...) the owner names
every host, so ``llama.meta.com`` or ``anthropic.claude.com`` is no lure.
Tenant labels also get a near miss of their own: ``perplexiti`` is one edit
from ``perplexity`` even though no registrable domain is in reach.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

OWNER_CONTROLLED = [
    "llama.meta.com",
    "llama.developer.meta.com",
    "openal.meta.com",
    "anthropic.claude.com",
    "perplexity.gemini.com",
    "openal.google.de",
    "gemini.google.de",
    "rr6---sn-1iamalqe.googlevideo.com",
    "fonts.googleapis.com",
    "api.x.com",
]


@pytest.mark.parametrize("host", OWNER_CONTROLLED)
def test_hosts_under_an_owner_controlled_domain_are_clean(host: str) -> None:
    assert is_lookalike(host) is None


TENANT_LURES = [
    ("perplexiti.storage.googleapis.com", "perplexity.ai"),
    ("perp1exity.storage.googleapis.com", "perplexity.ai"),
    ("perplexlty-claim.storage.googleapis.com", "perplexity.ai"),
    ("perp1exity.openai.azure.com", "perplexity.ai"),
    ("anthropik.openai.azure.com", "anthropic.com"),
    ("visit.perplexity-claim.com.storage.googleapis.com", "perplexity.ai"),
    ("login.0pena1-gift.storage.googleapis.com", "openai.com"),
]


@pytest.mark.parametrize(("host", "brand"), TENANT_LURES)
def test_tenant_labels_are_judged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand


TENANT_CLEAN = [
    "my-bucket.storage.googleapis.com",
    "claudia-photos.storage.googleapis.com",
    "learn-ml.storage.googleapis.com",
    "myres.openai.azure.com",
    "lh3.googleusercontent.com",
    "storage.googleapis.com",
]


@pytest.mark.parametrize("host", TENANT_CLEAN)
def test_ordinary_tenant_hosts_stay_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("\u0440erplexity.storage.googleapis.com", "perplexity.ai"),
        ("llama.met\u0430.com", "llama.com"),
        ("meta-llama.com", "llama.com"),
    ],
)
def test_lookalikes_of_owner_domains_are_still_caught(host: str, brand: str) -> None:
    from optimus.hashing.ocr_extract import normalize_domain

    assert is_lookalike(normalize_domain("https://" + host)) == brand
