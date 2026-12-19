"""Readings of OCR text with spelled-out and leetspeak words put back together."""

from __future__ import annotations

import re

from optimus.hashing.markdown_marks import READING_BREAK

# Words joined by single separators ("C l a i m", "F.R.E.E", "c-l-a-i-m",
# "your free"), taken whole and possessively so each character is visited
# once; runs of three or more single letters inside one are joined below.
_SEPARATED_RUN = re.compile(r"[A-Za-z]++(?:[ .\-_\u00b7][A-Za-z]++)*+")
_SEPARATOR = re.compile(r"([ .\-_\u00b7])")
# A run of letters, digits and stand-in symbols holding at least one letter
# and at least one stand-in: "fr33", "Cl@im", "N1tro". A number alone
# ("404", "1.2.3") or a word alone is left as written.
_MIXED_WORD = re.compile(r"[A-Za-z0-9@$\u20ac!|]++")
_LETTER = re.compile(r"[A-Za-z]")
_STAND_INS = "0134578@$\u20ac!|"
# "1" and "|" stand for "i" ("Cla1m") as often as for "l" ("C1aim"), so the
# text is read once each way.
_AS_I = str.maketrans(_STAND_INS, "oieastbaseii")
_AS_L = str.maketrans(_STAND_INS, "oleastbaseil")


def _unleet(text: str, table: dict[int, int]) -> str:
    def word(match: re.Match[str]) -> str:
        token = match[0]
        if token.isalpha() or not _LETTER.search(token):
            return token
        return token.translate(table)

    return _MIXED_WORD.sub(word, text)


def _join_letters(match: re.Match[str]) -> str:
    # Alternating word, separator, word, ... from the capturing split.
    parts = _SEPARATOR.split(match[0])
    out: list[str] = []
    i = 0
    while i < len(parts):
        j = i
        # One separator throughout: "c.l.a.i.m y.o.u.r" is two words.
        while (
            j + 2 < len(parts)
            and len(parts[j]) == len(parts[j + 2]) == 1
            and parts[j + 1] == parts[i + 1]
        ):
            j += 2
        if j - i >= 4:  # three or more single letters
            out.append("".join(parts[i : j + 1 : 2]))
        else:
            out.append("".join(parts[i : j + 1]))
        if j + 1 < len(parts):
            out.append(parts[j + 1])
        i = j + 2
    return "".join(out)


def _join_spelled_out(text: str) -> str:
    return _SEPARATED_RUN.sub(_join_letters, text)


def deobfuscated_readings(text: str) -> str:
    """``text`` with spelled-out words joined and stand-ins mapped back.

    Two readings, one per meaning of "1" and "|", joined by the break a
    phrase rule cannot cross. Meant to be scored *in addition to* the text
    as written, so a rule that matched it still does.
    """
    return READING_BREAK.join(_join_spelled_out(_unleet(text, table)) for table in (_AS_I, _AS_L))
