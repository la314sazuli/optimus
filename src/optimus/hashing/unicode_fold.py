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

- Latin letters with diacritics (``cl\\u00e0ude.ai``) do the same.

:func:`fold_text` handles the first two on the whole text. :func:`skeleton`
(for a domain) and :func:`latin_skeleton` (for scam-phrase matching) handle
the last two. Skeletons are only ever *compared* -- never written back into
the text, because folding ``\\u0441laude.ai`` into ``claude.ai`` would make
the lure look official.
"""

from __future__ import annotations

import re
import unicodedata

# Latin lookalikes from other scripts, and Latin letters that read as plain
# ASCII ones, lowercase only (callers lowercase first). A curated subset of
# Unicode TR39 confusables: the letters that render indistinguishably from
# Latin in common fonts. A missing entry only misses a homoglyph; it never
# adds a false match. (The full confusables.txt is a data dependency this
# repo does not carry, and most of it maps symbols no domain can contain.)
_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "\u0430": "a",  # cyrillic small letter a
        "\u0435": "e",  # cyrillic small letter ie
        "\u043a": "k",  # cyrillic small letter ka
        "\u043e": "o",  # cyrillic small letter o
        "\u0440": "p",  # cyrillic small letter er
        "\u0441": "c",  # cyrillic small letter es
        "\u0442": "t",  # cyrillic small letter te
        "\u0443": "y",  # cyrillic small letter u
        "\u0445": "x",  # cyrillic small letter ha
        "\u0455": "s",  # cyrillic small letter dze
        "\u0456": "i",  # cyrillic small letter byelorussian-ukrainian i
        "\u0458": "j",  # cyrillic small letter je
        "\u0461": "w",  # cyrillic small letter omega
        "\u04af": "y",  # cyrillic small letter straight u
        "\u04bb": "h",  # cyrillic small letter shha
        "\u04cf": "l",  # cyrillic small letter palochka
        "\u0501": "d",  # cyrillic small letter komi de
        "\u051b": "q",  # cyrillic small letter qa
        "\u051d": "w",  # cyrillic small letter we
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
        "\u03f2": "c",  # greek lunate sigma symbol
        "\u03f3": "j",  # greek letter yot
        # Armenian
        "\u0566": "q",  # armenian small letter za
        "\u0570": "h",  # armenian small letter ho
        "\u0578": "n",  # armenian small letter vo
        "\u057d": "u",  # armenian small letter seh
        "\u0581": "g",  # armenian small letter co
        "\u0585": "o",  # armenian small letter oh
        # Latin small capitals and IPA letters
        "\u0131": "i",  # latin small letter dotless i
        "\u0237": "j",  # latin small letter dotless j
        "\u0251": "a",  # latin small letter alpha
        "\u0261": "g",  # latin small letter script g
        "\u0269": "i",  # latin small letter iota
        "\u026a": "i",  # latin letter small capital i
        "\u029f": "l",  # latin letter small capital l
        "\u1d00": "a",  # latin letter small capital a
        "\u1d04": "c",  # latin letter small capital c
        "\u1d05": "d",  # latin letter small capital d
        "\u1d07": "e",  # latin letter small capital e
        "\u1d0a": "j",  # latin letter small capital j
        "\u1d0b": "k",  # latin letter small capital k
        "\u1d0d": "m",  # latin letter small capital m
        "\u1d0f": "o",  # latin letter small capital o
        "\u1d18": "p",  # latin letter small capital p
        "\u1d1b": "t",  # latin letter small capital t
        "\u1d1c": "u",  # latin letter small capital u
        "\u1d20": "v",  # latin letter small capital v
        "\u1d21": "w",  # latin letter small capital w
        "\u1d22": "z",  # latin letter small capital z
        # Other scripts with Latin-looking letters
        "\u13a5": "i",  # cherokee letter v
        "\uab75": "i",  # cherokee small letter v
        "\ua647": "i",  # cyrillic small letter iota
        "\u2c9f": "o",  # coptic small letter o
        "\u2ca3": "p",  # coptic small letter ro
        "\u2cad": "x",  # coptic small letter khi
        "\ua4f3": "o",  # lisu letter o
        "\ua731": "s",  # latin letter small capital s
    }
)


# Default_Ignorable_Code_Point (Unicode DerivedCoreProperties): characters a
# renderer shows as nothing. Most are format (Cf) characters, also removed by
# category, but some are not -- the combining grapheme joiner and the
# variation selectors (including the supplement, U+E0100-U+E01EF) are Mn, the
# Hangul fillers are Lo -- and each of those split a host as well as a
# zero-width space does.
_DEFAULT_IGNORABLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


def _is_invisible(char: str) -> bool:
    return unicodedata.category(char) == "Cf" or bool(_DEFAULT_IGNORABLE.match(char))


def fold_text(text: str) -> str:
    """NFKC-normalise ``text`` and drop characters that render as nothing.

    NFKC turns fullwidth letters and the fullwidth full stop into ASCII. The
    ideographic full stops are left to the URL repair step, which only
    rejoins them in front of a real domain ending: they are also ordinary CJK
    sentence punctuation.
    """
    if text.isascii():
        return text
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(char for char in normalized if not _is_invisible(char))


def latin_skeleton(text: str) -> str:
    """Lowercase ``text`` and fold what reads as Latin onto ASCII letters.

    Diacritics are stripped (NFKD, then combining marks dropped: ``cl\\u00e0ude``
    and ``opena\\u0069\\u0301`` read as ``claude`` and ``openai``) and
    cross-script homoglyphs are mapped. Characters with no Latin reading are
    kept, so the result can be partly non-ASCII. For comparison and matching
    only: never shown or stored in place of the original text.
    """
    folded = fold_text(text)
    if folded.isascii():
        return folded.lower()
    decomposed = unicodedata.normalize("NFKD", folded)
    stripped = "".join(char for char in decomposed if unicodedata.category(char) != "Mn")
    return stripped.lower().translate(_CONFUSABLES)


def skeleton(domain: str) -> str:
    """The :func:`latin_skeleton` of a domain given as punycode or Unicode.

    ``xn--laude-0ye.ai`` (Cyrillic first letter) becomes ``claude.ai``. Labels
    that are not valid punycode are kept as they are.
    """
    labels = []
    for label in domain.split("."):
        try:
            labels.append(label.encode("ascii").decode("idna") if label.isascii() else label)
        except UnicodeError:
            labels.append(label)
    return latin_skeleton(".".join(labels))
