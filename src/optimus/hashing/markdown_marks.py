"""Discord / Markdown marks read out of OCR text before scam wording is scored."""

from __future__ import annotations

import re

# Discord / Markdown formatting, removed before scoring: "_" is a word
# character, so \b failed on "__Claim__", and marks split "claim your free".
# "*", "~", "|" and "`" are always marks. Underscores are marks only as a
# pair around text ("_Claim_", "__free__", "cl__aim__"); a lone one is part
# of a name ("self._oauth", "api__key", "_expire()") and is kept.
#
# Between two letters a mark is read both ways: deleted, as Discord renders
# "cl**aim**" and "fr||ee||" as one word, and as a space, as a reader splits
# "**Claim**your**free**Pro". Elsewhere it is a space, except a lone mark
# between spaces: that is a table or menu separator ("Free | Pro | Team",
# "Sign | In"), kept as written so no phrase rule reads across it.
_EMPHASIS_MARKS = re.compile(r"[*~|`]+")
# Each run of "_" is taken whole, once, from its start (a bare "(_+)" retried
# every suffix of a long run: quadratic), and the text between the pair stops
# at the next "_" or line, so the pass stays linear.
_UNDERSCORE_PAIR = re.compile(r"(?<!_)(_++)([^_\s](?:[^_\n]*?[^_\s])?)\1(?!\w)")
_LETTER_OR_DIGIT = re.compile(r"[^\W_]")
# Joins the two readings; \s+ in a phrase rule cannot cross it.
_READING_BREAK = "\n\x00\n"


def _inside_word(text: str, start: int, end: int) -> bool:
    return (
        start > 0
        and end < len(text)
        and bool(_LETTER_OR_DIGIT.match(text, start - 1))
        and bool(_LETTER_OR_DIGIT.match(text, end))
    )


def _lone_separator(text: str, start: int, end: int) -> bool:
    return (
        end - start == 1
        and start > 0
        and end < len(text)
        and text[start - 1].isspace()
        and text[end].isspace()
    )


def strip_markdown_marks(text: str) -> str:
    """Both readings of ``text`` without its Markdown marks (see above)."""

    def reading(join: bool) -> str:
        def mark(source: str, start: int, end: int) -> str:
            if not _inside_word(source, start, end):
                return " "
            if join:
                return ""
            return source[start:end] if source[start] == "_" else " "

        def pair(match: re.Match[str]) -> str:
            opener = mark(text, match.start(1), match.end(1))
            closer = mark(text, match.end(2), match.end())
            return opener + match[2] + closer

        unpaired = _UNDERSCORE_PAIR.sub(pair, text)
        return _EMPHASIS_MARKS.sub(
            lambda m: (
                m[0]
                if _lone_separator(unpaired, m.start(), m.end())
                else mark(unpaired, m.start(), m.end())
            ),
            unpaired,
        )

    return reading(join=True) + _READING_BREAK + reading(join=False)
