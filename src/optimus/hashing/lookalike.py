"""Lookalike detection: is a domain impersonating an official AI domain?"""

from __future__ import annotations

import functools
import re

from optimus.hashing.brand_owned import BRAND_OWNED_DOMAINS, TENANT_HOSTS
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


def is_lookalike(
    domain: str,
    official: frozenset[str] = OFFICIAL_AI_DOMAINS,
    owned: frozenset[str] = BRAND_OWNED_DOMAINS,
    tenants: frozenset[str] = TENANT_HOSTS,
) -> str | None:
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
    # So is a domain the brand (or another established owner) holds, such as
    # ``googleapis.com``, ``google.de`` or ``x.com``, with every host under it,
    # except where a third party picks the leading labels (a tenant host such
    # as ``storage.googleapis.com``): those are judged. Checked on the domain
    # as written only: a homoglyph of one is a lure, caught below.
    owner = _official_parent(domain, owned)
    if owner:
        if owner not in tenants:
            return None
        return _owned_subdomain_match(domain, owner, official)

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
        # A homoglyph of a brand-owned domain: name the official brand it
        # passes for (the one in its leading labels, else the owner's).
        owner = _official_parent(folded, owned)
        if owner:
            root = _official_parent(owner.split(".", 1)[1], owned) or owner
            return (
                _owned_subdomain_match(folded, owner, official)
                or _first_label_match(root, official)
                or root
            )
        domain = folded

    return _any_label_match(domain, official)


def _label_match(domain: str, official: frozenset[str], *, near_miss: bool = True) -> str | None:
    return _first_label_match(domain, official, near_miss=near_miss) or _inner_label_match(
        domain, official, near_miss=near_miss
    )


# Stand-ins OCR and leetspeak use for the letters of a brand: "0pena1",
# "c1aude", "g00gle", "rnidjourney", "anthroplc". Each reading folds them on
# both sides of a comparison. "1" is read once as "i" and once as "l"; the
# last reading also merges "i" and "l", which OCR confuses with no digit.
_STAND_INS = "0|34579"
_READINGS = (
    str.maketrans("1" + _STAND_INS, "i" + "oleastg"),
    str.maketrans("1" + _STAND_INS, "l" + "oleastg"),
    str.maketrans("1i" + _STAND_INS, "ll" + "oleastg"),
)
_FOLD_PAIRS = (("rn", "m"), ("vv", "w"))


def _ocr_fold(text: str, reading: dict[int, int]) -> str:
    text = text.translate(reading)
    for pair, letter in _FOLD_PAIRS:
        text = text.replace(pair, letter)
    return text


def _folded_match(domain: str, official: frozenset[str]) -> str | None:
    """The label rules again, with stand-ins folded in host and brands alike.

    The whole-domain near-miss rule catches ``0penai.com``, but a lure word
    pushes ``0pena1-gift.com`` out of its range; folded, the brand is whole.
    A folded reading must carry the brand itself: folding already pulls a
    host toward a brand, and a near miss on top of it read ``iana.com`` as
    llama.com. The i/l reading needs no stand-in at all, so it counts only
    beside a lure word (``anthroplc-claim``, not ``openal-soft``).
    """
    for index, reading in enumerate(_READINGS):
        folded = _ocr_fold(domain, reading)
        if folded == domain:
            continue
        by_fold = _folded_brands(index, official)
        if index == len(_READINGS) - 1 and not _lure_beside_fold(domain, by_fold):
            continue
        hit = _label_match(folded, frozenset(by_fold), near_miss=False)
        if hit:
            return by_fold[hit]
    return None


@functools.lru_cache(maxsize=16)
def _folded_brands(index: int, official: frozenset[str]) -> dict[str, str]:
    """Folded brand -> brand, built once per reading and brand set."""
    reading = _READINGS[index]
    return {_ocr_fold(real, reading): real for real in sorted(official, reverse=True)}


def _lure_beside_fold(domain: str, brands: dict[str, str]) -> bool:
    """Whether one label carries a lure word beside the folded brand itself.

    The TLD is left out (``ai`` is a lure word), and the lure word must share
    a label with the token that folds to the brand: neither an ``api.``
    subdomain nor ``api-mirror.`` says anything about ``openal-soft``. A
    stand-in in the lure word is read too (``c1aim``).
    """
    slds = [folded.split(".")[0] for folded in brands]
    for label in domain.split(".")[:-1]:
        tokens = re.split(r"[-_]+", _ocr_fold(label, _READINGS[1]))
        lures = {token for token in tokens if token in _LURE_WORDS}
        if lures and any(
            _carries_folded_brand(_ocr_fold(token, _READINGS[2]), slds)
            for token in tokens
            if token not in lures
        ):
            return True
    return False


def _carries_folded_brand(token: str, slds: list[str]) -> bool:
    return any(sld in token if len(sld) >= 5 else sld == token for sld in slds)


# Second-level labels under a two-letter country code that are a public
# suffix themselves (``co.uk``, ``com.br``): the label before them is the one
# a registrant picks. A short list, not the Public Suffix List: a miss only
# means one more label is judged, and that label is a generic word.
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "ltd", "ne", "net", "or", "org"})
_TOKEN_SPLIT_RE = re.compile(r"[-_0-9]+")
# Words a lure glues to a brand with no separator (``perplexityclaim``,
# ``freechatgpt``). A fixed list: a substring match flags ``togetherness``,
# and a word missing here only leaves a host as it was before.
_LURE_WORDS = frozenset(
    {
        "access", "account", "ai", "airdrop", "api", "app", "auth", "beta",
        "bonus", "chat", "claim", "claims", "credit", "credits", "drop", "event",
        "free", "gift", "gifts", "giveaway", "gpt", "help", "hq", "login", "my",
        "nitro", "official", "online", "pay", "plus", "premium", "pro", "promo",
        "reward", "rewards", "secure", "signin", "sso", "support", "token",
        "tokens", "verify", "wallet", "web",
    }
)  # fmt: skip


def _inner_label_match(
    domain: str, official: frozenset[str], *, near_miss: bool = True
) -> str | None:
    """An official domain a host still passes for behind its first label.

    ``login.perplexity-claim.com`` hides the brand from the first-label rule
    behind a throwaway subdomain. Behind that first label, a host is judged:

    * by an official domain written out as labels with more after it
      (``login.openai.com.verify-account.xyz``);
    * by its registrable domain alone, for a near miss (``login.perplexiti.ai``);
    * by a brand that is a whole hyphen-, underscore- or digit-delimited token
      of a label, or the whole of a label other than the registrable one
      (``login.perplexity.evil.com``). A registrable label that *is* the brand
      belongs to someone else (``exchange.gemini.com``), and ``ollama``
      (``llama``), ``googleapis`` and ``cdn.midjourney.app`` are not lures.

    Sorted, as in ``_first_label_match``, so the domain named is stable.
    """
    labels = domain.split(".")
    keep = len(labels) - 1
    if keep >= 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        keep -= 1
    if keep < 2:
        return None
    registrable = ".".join(labels[keep - 1 :])
    tokenised = [
        (i, label, _TOKEN_SPLIT_RE.split(label)) for i, label in enumerate(labels[1:keep], 1)
    ]
    for real in sorted(official):
        parts = real.split(".")
        if any(labels[i : i + len(parts)] == parts for i in range(1, len(labels) - len(parts))):
            return real
        # A length gap of three or more already rules a near miss out.
        if (
            near_miss
            and len(real) >= 6
            and abs(len(registrable) - len(real)) <= 2
            and _levenshtein(registrable, real) <= 2
        ):
            return real
        brand = parts[0]
        if len(brand) < 5:
            continue
        for i, label, tokens in tokenised:
            if label == brand and i == keep - 1:
                continue
            if _carries_brand(tokens, brand):
                return real
    return None


def _carries_brand(tokens: list[str], brand: str) -> bool:
    """Whether a token is ``brand``, alone or glued to lure words.

    Up to two lure words on each side (``freeperplexityclaim``,
    ``perplexityfreeclaim``): one word per side was bypassed by gluing on a
    second.
    """
    for token in tokens:
        start = token.find(brand)
        while start != -1:
            left, right = token[:start], token[start + len(brand) :]
            if _lure_words(left) and _lure_words(right):
                return True
            start = token.find(brand, start + 1)
    return False


def _lure_words(text: str) -> bool:
    """Whether ``text`` is empty, or one or two lure words run together."""
    if not text or text in _LURE_WORDS:
        return True
    return any(text[:i] in _LURE_WORDS and text[i:] in _LURE_WORDS for i in range(1, len(text)))


def _first_label_match(
    domain: str, official: frozenset[str], *, near_miss: bool = True
) -> str | None:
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
        # Distance is at least the length gap; skip the quadratic table.
        if (
            near_miss
            and len(real) >= 6
            and abs(len(domain) - len(real)) <= 2
            and _levenshtein(domain, real) <= 2
        ):
            return real
    return None


def _owned_subdomain_match(domain: str, owner: str, official: frozenset[str]) -> str | None:
    """The brand carried by the labels in front of a brand-owned domain, if any.

    Some of these hosts let anyone pick a subdomain (a bucket in
    ``<bucket>.storage.googleapis.com``, a resource in
    ``<resource>.openai.azure.com``), so ``perplexity-claim.com.storage.
    googleapis.com`` is still a lure. Only those leading labels are judged;
    the owned suffix is what would otherwise trip the rules. They get every
    label rule and the stand-in fold, as a host of their own and again in
    front of a placeholder registrable domain, so that a throwaway label in
    front (``visit.perplexity-claim.com.storage``) is still behind one.
    """
    if domain == owner:
        return None
    leading = skeleton(domain[: -len(owner) - 1])
    return (
        _any_label_match(leading, official)
        or _any_label_match(leading + _PLACEHOLDER, official)
        or _tenant_near_miss(leading, official)
    )


_TENANT_TOKEN_SPLIT_RE = re.compile(r"[-_.]+")


def _tenant_near_miss(leading: str, official: frozenset[str]) -> str | None:
    """A long brand one edit away from a tenant-chosen token.

    ``perplexiti.storage.googleapis.com`` has no registrable domain of its
    own for the near-miss rule to compare, so each token is compared with
    each brand label instead. One edit, and brands of seven letters or more
    only: shorter brands sit one edit from words (``clause``, ``goggle``),
    and two edits reach ``duplicate`` from ``replicate``.
    """
    tokens = set(_TENANT_TOKEN_SPLIT_RE.split(leading))
    for real in sorted(official):
        brand = real.split(".")[0]
        if len(brand) < 7:
            continue
        for token in tokens:
            if (
                token != brand
                and abs(len(token) - len(brand)) <= 1
                and _levenshtein(token, brand) <= 1
            ):
                return real
    return None


# Stands in for the owned suffix: a reserved name (RFC 2606) no brand is near.
_PLACEHOLDER = ".invalid"


def _any_label_match(domain: str, official: frozenset[str]) -> str | None:
    return _label_match(domain, official) or _folded_match(domain, official)


def _official_parent(domain: str, official: frozenset[str]) -> str | None:
    """The longest official domain ``domain`` is, or is a subdomain of, if any.

    Longest, so ``storage.googleapis.com`` wins over ``googleapis.com`` by
    design rather than by sort order.
    """
    found = [real for real in official if domain == real or domain.endswith("." + real)]
    return max(found, key=lambda real: (len(real), real)) if found else None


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
