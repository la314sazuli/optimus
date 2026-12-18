"""Find URLs and bare hosts in OCR'd or QR-decoded text.

Input is already Unicode-folded and defang-repaired (see ``ocr_extract``).
"""

from __future__ import annotations

import re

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
_NO_SPACE_SCRIPTS = (
    "\u0e00-\u0eff\u1000-\u109f\u1100-\u11ff\u1780-\u17ff\u19e0-\u19ff"
    "\u2e80-\u2fdf\u3005-\u3007\u3021-\u3029\u3038-\u303c\u3040-\u30ff"
    "\u3100-\u31ff\u3400-\u4dbf\u4e00-\u9fff\ua960-\ua97f\ua9e0-\ua9ff"
    "\uaa60-\uaa7f\uac00-\ud7ff\uf900-\ufaff\uff66-\uffdc"
    "\U00020000-\U0003134f"
)
# A letter or digit outside those scripts, or a combining mark left
# uncomposed by NFKC.
_HOST_CHAR = f"(?:(?![{_NO_SPACE_SCRIPTS}])[^\\W_]|[\u0300-\u036f])"
# A DNS label is at most 63 characters; the bound keeps a long "a-a-a-..."
# run from being rescanned at every start position.
_LABEL = f"{_HOST_CHAR}(?:(?:{_HOST_CHAR}|-){{0,61}}{_HOST_CHAR})?"

_URL_RE = re.compile(
    r"https?://[^\s<>'\"]+"
    r"|www\.[^\s<>'\"]+"
    # A bare host: the whole dotted run, taken possessively and trimmed back
    # to a real ending in _bare_host. Matching "labels + ending" directly made
    # every start position inside "a.a.a...." rescan the rest of the run
    # (quadratic), and capping the label count instead let a long host hide
    # its first, brand-bearing label.
    rf"|(?:(?<!\w)|(?<=[{_NO_SPACE_SCRIPTS}]))(?P<host>{_LABEL}(?:\.{_LABEL})++)"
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
