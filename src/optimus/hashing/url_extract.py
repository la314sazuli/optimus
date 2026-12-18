"""Find URLs and bare hosts in OCR'd or QR-decoded text.

Input is already Unicode-folded and defang-repaired (see ``ocr_extract``).
"""

from __future__ import annotations

import re
import unicodedata

# Domain endings a scheme-less address must end in to count as a URL. OCR'd
# prose is full of "word.word" (a missed space after a full stop, "e.g",
# file names); requiring a real ending keeps those from scoring as links.
# Covers the common generic endings, the country codes scam links lean on, and
# the cheap endings phishing kits favour. Addresses with http(s):// or www.
# match whatever their ending.
_URL_TLDS = (
    "com|net|org|edu|gov|info|biz|io|ai|co|me|gg|app|dev|xyz|top|site|online|"
    "shop|store|live|link|click|lol|fun|vip|pro|club|tech|space|website|icu|"
    "buzz|rest|cfd|sbs|monster|cyou|bond|life|world|today|news|support|help|"
    "gift|gifts|money|finance|digital|network|cloud|tk|ml|ga|cf|gq|cc|ws|to|"
    "ly|sh|so|tv|us|uk|ru|cn|in|de|fr|br|ua|pl|nl|eu|ca|au|jp|kr|ir|tr|vn|id"
)

# What a scheme-less address may end in: any two letters (every country code,
# which covers shorteners like goo.gl, is.gd, rb.gy and phishing on .lt, .es
# ...), or one of the longer endings above, plus forms.gle. Kept separate from
# _URL_TLDS so the defang rejoins below stay on the curated list.
_URL_ENDINGS = r"[a-z]{2}|" + "|".join(t for t in _URL_TLDS.split("|") if len(t) > 2) + "|gle"

_ENDING_RE = re.compile(f"(?:{_URL_ENDINGS})", re.IGNORECASE)

# Scripts written without spaces between words: Han, Kana, Bopomofo, Hangul,
# Thai, Lao, Khmer, Myanmar. Prose in them runs straight into an ASCII host
# ("\u6211\u559c\u6b22google.com"), so their letters end a host instead of
# being part of it, and the host after them is still found. Every other
# letter, in any script, is a host character: a single lookalike letter from
# a script nobody listed (Cherokee, Coptic, Lisu ...) must not cut
# "perplex?ty-claim.com" down to its "ty-claim.com" tail.
_NO_SPACE_RANGES: tuple[tuple[int, int], ...] = (
    (0x0E00, 0x0EFF),  # Thai, Lao
    (0x1000, 0x109F),  # Myanmar
    (0x1100, 0x11FF),  # Hangul Jamo
    (0x1780, 0x17FF),  # Khmer
    (0x19E0, 0x19FF),  # Khmer symbols
    (0x2E80, 0x2FDF),  # CJK radicals
    (0x3005, 0x3007),
    (0x3021, 0x3029),
    (0x3038, 0x303C),
    (0x3040, 0x30FF),  # Hiragana, Katakana
    (0x3100, 0x31FF),  # Bopomofo, Hangul compatibility Jamo, Katakana ext
    (0x3400, 0x4DBF),  # CJK extension A
    (0x4E00, 0x9FFF),  # CJK unified ideographs
    (0xA960, 0xA97F),  # Hangul Jamo extended-A
    (0xA9E0, 0xA9FF),  # Myanmar extended-B
    (0xAA60, 0xAA7F),  # Myanmar extended-A
    (0xAC00, 0xD7FF),  # Hangul syllables, Jamo extended-B
    (0xF900, 0xFAFF),  # CJK compatibility ideographs
    (0xFF66, 0xFFDC),  # halfwidth Katakana, Hangul
    (0x20000, 0x3134F),  # CJK extensions B-G
)


def _char_class(ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...]) -> str:
    return "".join(f"{chr(lo)}-{chr(hi)}" if hi > lo else chr(lo) for lo, hi in ranges)


def _combining_mark_ranges() -> list[tuple[int, int]]:
    """Every combining mark (Mn, Mc, Me) outside the no-space scripts.

    Built once at import (~25 ms): ``re`` has no ``\\p{M}``, and a mark from
    any block (U+20D0, U+1AB0, a Hebrew point ...) splits a host just as an
    unlisted letter would. No marks exist above U+1FFFF except the variation
    selectors, which unicode_fold already removed.
    """
    ranges: list[tuple[int, int]] = []
    for code in range(0x0300, 0x20000):
        if unicodedata.category(chr(code))[0] != "M":
            continue
        if any(lo <= code <= hi for lo, hi in _NO_SPACE_RANGES):
            continue
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1] = (ranges[-1][0], code)
        else:
            ranges.append((code, code))
    return ranges


_NO_SPACE_SCRIPTS = _char_class(_NO_SPACE_RANGES)
_MARKS = _char_class(_combining_mark_ranges())
# A letter or digit outside those scripts, or a combining mark.
_HOST_CHAR = f"(?:(?![{_NO_SPACE_SCRIPTS}])[^\\W_]|[{_MARKS}])"
# A DNS label is at most 63 characters. Taken possessively, like the run
# below: a label never gives characters back, so a long "a-a-a-..." costs one
# bounded attempt instead of a backtracking search.
_LABEL = f"{_HOST_CHAR}(?:{_HOST_CHAR}|-){{0,62}}+"

_URL_RE = re.compile(
    r"https?://[^\s<>'\"]+"
    r"|www\.[^\s<>'\"]+"
    # A bare host: the whole dotted run, taken possessively and trimmed back
    # to a real ending in _bare_host. Matching "labels + ending" directly made
    # every start position inside "a.a.a...." rescan the rest of the run
    # (quadratic), and capping the label count instead let a long host hide
    # its first, brand-bearing label. It starts only at a word start (leading
    # hyphens are skipped), so no position inside a run is tried again.
    rf"|(?:(?<![\w{_MARKS}-])|(?<=[{_NO_SPACE_SCRIPTS}]))-*+(?P<host>{_LABEL}(?:\.{_LABEL})++)"
    r"(?P<path>/[^\s<>'\"]*)?",
    re.IGNORECASE,
)
_HOST_CHAR_RE = re.compile(_HOST_CHAR)


def _bare_host(match: re.Match[str], text: str) -> str | None:
    """The host (plus path) a bare dotted run stands for, or None.

    Trailing labels are dropped until the last one is a real domain ending,
    so "openai.com.example" yields "openai.com". A run that stopped inside a
    word (a label over 63 characters) loses that partial label first.
    """
    labels = match["host"].split(".")
    end = match.end("host")
    if end < len(text) and (_HOST_CHAR_RE.match(text, end) or text[end] == "_"):
        labels.pop()
    trimmed = len(labels) < match["host"].count(".") + 1
    if labels and labels[-1].endswith("-"):  # "openai.com- now"
        labels[-1] = labels[-1].rstrip("-")
        trimmed = True
    while len(labels) > 1 and not _ENDING_RE.fullmatch(labels[-1]):
        labels.pop()
        trimmed = True
    if len(labels) < 2:  # a host is at least "name.ending"
        return None
    host = ".".join(labels)
    return host if trimmed or not match["path"] else host + match["path"]


def extract_urls(text: str) -> list[str]:
    """Extract URLs from text. Returns deduplicated, ordered list."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_RE.finditer(text):
        found = _bare_host(match, text) if match["host"] else match.group()
        if not found:
            continue
        url = found.rstrip(".,;:!?)")
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls
