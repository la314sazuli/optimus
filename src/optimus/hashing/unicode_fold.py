"""Unicode folding for OCR/QR text before URL extraction and lookalike checks.

A QR payload is arbitrary text and OCR output can carry the same characters,
so a scam domain can be disguised without changing how it renders or where a
browser takes you:

- invisible format characters (zero-width space/joiner/non-joiner, word
  joiner, soft hyphen, BOM) split ``perplexity\\u200b-claim.com`` so the URL
  regex keeps only the harmless ``claim.com`` tail;
- compatibility forms (fullwidth letters such as ``\\uff50``, the fullwidth
  dot) are not ASCII, so the regex skips them, while a browser's IDNA mapping
  folds them;
- mixed-script homoglyphs (Cyrillic ``\\u0441`` for Latin ``c``) punycode to an
  ``xn--`` name that no lookalike rule recognises.

:func:`fold_text` handles the first two on the whole text. :func:`skeleton`
handles the third on a single domain, and is only used to *compare* a domain
against the official list -- never to rewrite text, because folding
``\\u0441laude.ai`` into ``claude.ai`` would make the lure look official.
"""

from __future__ import annotations

import re
import unicodedata

# Default-ignorable characters that are not format (Cf) characters but render
# as nothing: combining grapheme joiner, Hangul fillers, variation selectors.
_INVISIBLE_NON_CF = re.compile("[\u034f\u115f\u1160\u3164\uffa0\ufe00-\ufe0f]")

# Latin lookalikes from other scripts, lowercase only (callers lowercase
# first). Kept to the letters that render indistinguishably from Latin in
# common fonts; a partial table only misses a homoglyph, it never adds one.
_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "\u0430": "a",  # cyrillic small letter a
        "\u0441": "c",  # cyrillic small letter es
        "\u0501": "d",  # cyrillic small letter komi de
        "\u0435": "e",  # cyrillic small letter ie
        "\u04bb": "h",  # cyrillic small letter shha
        "\u0456": "i",  # cyrillic small letter byelorussian-ukrainian i
        "\u0458": "j",  # cyrillic small letter je
        "\u043a": "k",  # cyrillic small letter ka
        "\u04cf": "l",  # cyrillic small letter palochka
        "\u043e": "o",  # cyrillic small letter o
        "\u0440": "p",  # cyrillic small letter er
        "\u051b": "q",  # cyrillic small letter qa
        "\u0455": "s",  # cyrillic small letter dze
        "\u0442": "t",  # cyrillic small letter te
        "\u0443": "y",  # cyrillic small letter u
        "\u0445": "x",  # cyrillic small letter ha
        "\u051d": "w",  # cyrillic small letter we
        "\u04af": "y",  # cyrillic small letter straight u
        # Greek
        "\u03b1": "a",  # greek small letter alpha
        "\u03b5": "e",  # greek small letter epsilon
        "\u03b9": "i",  # greek small letter iota
        "\u03ba": "k",  # greek small letter kappa
        "\u03bd": "v",  # greek small letter nu
        "\u03bf": "o",  # greek small letter omicron
        "\u03c1": "p",  # greek small letter rho
        "\u03c4": "t",  # greek small letter tau
        "\u03c5": "u",  # greek small letter upsilon
        "\u03c7": "x",  # greek small letter chi
        # Latin extensions that read as plain ASCII letters
        "\u0131": "i",  # latin small letter dotless i
        "\u0237": "j",  # latin small letter dotless j
        "\u0251": "a",  # latin small letter alpha
        "\u0261": "g",  # latin small letter script g
        "\u029f": "l",  # latin letter small capital l
    }
)


def _is_invisible(char: str) -> bool:
    return unicodedata.category(char) == "Cf" or bool(_INVISIBLE_NON_CF.match(char))


def fold_text(text: str) -> str:
    """NFKC-normalise ``text`` and drop characters that render as nothing.

    NFKC turns fullwidth letters and the fullwidth full stop into ASCII. The
    ideographic full stops (``。``, ``｡``) are left to the URL repair step,
    which only rejoins them in front of a real domain ending: they are also
    ordinary CJK sentence punctuation.
    """
    if text.isascii():
        return text
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(char for char in normalized if not _is_invisible(char))


def skeleton(domain: str) -> str:
    """Map a domain's cross-script homoglyphs to the Latin letters they mimic.

    ``domain`` may be punycode (``xn--laude-0ye.ai``) or Unicode. Returns the
    ASCII skeleton (``claude.ai``) only when every character folds to ASCII;
    otherwise returns ``domain`` unchanged, so a genuinely non-Latin name is
    never compared as if it were a Latin one.
    """
    try:
        unicode_domain = domain.encode("ascii").decode("idna") if domain.isascii() else domain
    except UnicodeError:
        return domain
    folded = fold_text(unicode_domain).lower().translate(_CONFUSABLES)
    return folded if folded.isascii() else domain
