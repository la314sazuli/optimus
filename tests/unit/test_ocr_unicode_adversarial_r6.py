"""Round-6 adversarial tests for the OCR/QR URL scan.

Against v6 (be818ca). The new "a label ending in '-' ends the host" rule in
``_bare_host`` drops the whole host when the *first* label ends in a hyphen,
and the rest of the run is never rescanned. Prefixing any lure with a junk
label such as ``login-.`` therefore hides it completely. Browsers and
wildcard DNS accept such hosts, and origin/main flags every case below.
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


HIDDEN_LURES = [
    ("login-.perplexity-pro.com", "perplexity.ai"),
    ("Claim—login-.perplexity-pro.com", "perplexity.ai"),
    ("Pay at verify-.openai-billing.com now", "openai.com"),
    ("a.b-.perplexity-pro.com", "perplexity.ai"),
    ("_x-.perplexity-pro.com", "perplexity.ai"),
    ("go to x-.claude-pro.ai/now", "claude.ai"),
    ("secure-.anthropic-billing.com", "anthropic.com"),
    ("x-.y-.perplexity-pro.com", "perplexity.ai"),
    ("Visit login-.perplexity-pro.com today", "perplexity.ai"),
]


@pytest.mark.parametrize(("text", "target"), HIDDEN_LURES)
def test_hyphen_ended_leading_label_does_not_hide_lure(text: str, target: str) -> None:
    assert target in _domains(text).values()
