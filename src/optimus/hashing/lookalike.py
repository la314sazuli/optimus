"""Lookalike detection: is a domain impersonating an official AI domain?"""

from __future__ import annotations

from optimus.hashing.unicode_fold import skeleton

# Official domains of major AI companies — used for lookalike detection.
OFFICIAL_AI_DOMAINS: frozenset[str] = frozenset(
    {
        "perplexity.ai",
        "perplexity.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "google.com",
        "deepmind.google",
        "gemini.google.com",
        "midjourney.com",
        "stability.ai",
        "huggingface.co",
        "mistral.ai",
        "x.ai",
        "grok.com",
        "cohere.com",
        "meta.ai",
        "llama.com",
        "replicate.com",
        "together.ai",
    }
)


def is_lookalike(domain: str, official: frozenset[str] = OFFICIAL_AI_DOMAINS) -> str | None:
    """Return the official domain this domain is impersonating, or None.

    Detects: exact match (safe), cross-script homoglyphs, lookalike
    characters, suspicious prefixes/suffixes, and TLD swaps.
    """
    domain = domain.lower().strip()
    if not domain:
        return None

    # An official domain or one of its subdomains is safe. Settled for every
    # official domain before any lookalike rule runs, so that for example
    # ``chatgpt.openai.com`` is not reported as impersonating ``chatgpt.com``.
    if _official_parent(domain, official):
        return None

    # A homoglyph (Cyrillic "\u0441" in "\u0441laude.ai", or "cl\u00e0ude.ai")
    # reaches here as punycode, which no rule below recognises. Compare its
    # Latin skeleton instead: a skeleton that *is* an official domain is a
    # pure homoglyph. The skeleton may stay partly non-Latin
    # ("claude-\u0432xo\u0434.ai"); the rules below then run on it, so the
    # mapped brand still matches.
    folded = skeleton(domain)
    if folded != domain:
        parent = _official_parent(folded, official)
        if parent:
            return parent
        domain = folded

    return _first_label_match(domain, official) or _registrable_match(domain, official)


def _first_label_match(domain: str, official: frozenset[str]) -> str | None:
    """An official domain whose brand the first label carries, or a near miss.

    Sorted: a set's order changes from one process to the next, and so did
    the domain named as impersonated when more than one qualifies.
    """
    first = domain.split(".")[0]
    for real in sorted(official):
        real_sld = real.split(".")[0]
        if len(real_sld) >= 5 and real_sld in first:
            return real
        if first == real_sld:
            return real
        if _levenshtein(domain, real) <= 2 and len(real) >= 6:
            return real
    return None


def _registrable_match(domain: str, official: frozenset[str]) -> str | None:
    """An official brand in the registrable label, checked after the first.

    "login.perplexity-claim.com", or a host glued to the word before it
    ("github.com-claude-pro.ai"), carries the lure there.
    """
    labels = domain.split(".")
    if len(labels) < 2:
        return None
    for real in sorted(official):
        real_sld = real.split(".")[0]
        if len(real_sld) >= 5 and real_sld in labels[-2]:
            return real
    return None


def _official_parent(domain: str, official: frozenset[str]) -> str | None:
    """The official domain ``domain`` is, or is a subdomain of, if any."""
    for real in sorted(official):
        if domain == real or domain.endswith("." + real):
            return real
    return None


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]
