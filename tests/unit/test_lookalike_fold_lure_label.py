"""The i/l reading needs a lure word in the same label as the folded brand."""

import pytest

from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize(
    "host",
    [
        "api-mirror.openal-soft.org",
        "openal-soft.login-portal.org",
        "ilama.my-site.com",
        "ilama.secure-link.net",
        "openal.web-mail.io",
    ],
)
def test_lure_label_elsewhere_does_not_vouch(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("login.ciaude-help.com", "claude.ai"),
        ("anthroplc-login.openal-soft.org", "anthropic.com"),
        ("login.anthroplc-c1aim.com", "anthropic.com"),
        ("perplexlty-claim.com", "perplexity.ai"),
    ],
)
def test_lure_beside_the_folded_brand_still_flags(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand
