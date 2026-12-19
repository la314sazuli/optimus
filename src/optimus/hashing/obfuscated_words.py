"""Readings of OCR text with spelled-out and leetspeak words put back together."""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import pairwise

from optimus.hashing.markdown_marks import READING_BREAK

# A letter, digit or symbol that may stand for a letter in a spelled-out run
# ("f r 3 3", "C l @ i m").
_PART = r"[A-Za-z0-9@$\u20ac]"
# One separator between the parts of a run: a space or tab, or one symbol
# with an optional space on each side ("C,l", "C/l", "C\u2022l", "C - l").
_SEP = r"(?: ?[^\w\s] ?|[ \t]|_)"
# Parts joined by single separators, taken whole and possessively so each
# character is visited once; runs of three or more single characters with one
# separator throughout are joined below.
_SEPARATED_RUN = re.compile(rf"{_PART}++(?:{_SEP}{_PART}++)*+")
_PART_RE = re.compile(rf"{_PART}+")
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
# Every word the signal and phrase rules match, so a run spelled out with one
# space throughout ("C l a i m y o u r f r e e") is split back into words.
# Longest first: at each position the longest word wins ("your" over "you").
_RULE_WORDS = (
    "access", "account", "act", "address", "admin", "airdrop", "api", "app", "authorize",
    "beta", "been", "bonus", "boost", "boosts", "chance", "claim", "claude", "click",
    "collect", "connect", "credit", "deadline", "early", "exclusive", "expire", "expires",
    "free", "get", "gift", "giveaway", "gpt", "have", "helper", "here", "hurry", "in",
    "key", "last",
    "limited", "login", "midjourney", "moderator", "nitro", "now", "oauth", "offer",
    "official", "openai", "password", "perplexity", "phrase", "private", "pro", "qr",
    "receive", "recovery", "redeem", "reward", "scan", "seed", "selected", "send", "sign",
    "sora", "staff", "steam", "support", "team", "the", "this", "time", "to", "verify",
    "wallet", "you", "your",
)  # fmt: skip
_RULE_WORD_RE = re.compile("|".join(sorted(_RULE_WORDS, key=len, reverse=True)), re.I)


def _unleet(text: str, table: dict[int, int]) -> str:
    def word(match: re.Match[str]) -> str:
        token = match[0]
        if token.isalpha() or not _LETTER.search(token):
            return token
        return token.translate(table)

    return _MIXED_WORD.sub(word, text)


def _joiner(table: dict[int, int]) -> Callable[[re.Match[str]], str]:
    def join(match: re.Match[str]) -> str:
        run = match[0]
        spans = [(m.start(), m.end()) for m in _PART_RE.finditer(run)]
        parts = [run[a:b] for a, b in spans]
        seps = [run[b:a] for (_, b), (a, _) in pairwise(spans)]
        out: list[str] = []
        i = 0
        while i < len(parts):
            j = i
            # One separator throughout: "c.l.a.i.m y.o.u.r" is two words.
            while (
                j + 1 < len(parts)
                and len(parts[j]) == len(parts[j + 1]) == 1
                and seps[j] == seps[i]
            ):
                j += 1
            if j - i >= 2:  # three or more single characters
                word = _unleet("".join(parts[i : j + 1]), table)
                out.append(" " + _RULE_WORD_RE.sub(r" \g<0> ", word) + " ")
            else:
                out.append(
                    "".join(p + s for p, s in zip(parts[i : j + 1], seps[i:j], strict=False))
                    + parts[j]
                )
            if j < len(seps):
                out.append(seps[j])
            i = j + 1
        return "".join(out)

    return join


def deobfuscated_readings(text: str) -> str:
    """``text`` with spelled-out words joined and stand-ins mapped back.

    Two readings, one per meaning of "1" and "|", joined by the break a
    phrase rule cannot cross. Meant to be scored *in addition to* the text
    as written, so a rule that matched it still does.
    """
    return READING_BREAK.join(
        _unleet(_SEPARATED_RUN.sub(_joiner(table), text), table) for table in (_AS_I, _AS_L)
    )
