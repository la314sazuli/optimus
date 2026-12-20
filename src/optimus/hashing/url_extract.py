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
URL_TLDS = (
    "com|net|org|edu|gov|info|biz|io|ai|co|me|gg|app|dev|xyz|top|site|online|"
    "shop|store|live|link|click|lol|fun|vip|pro|club|tech|space|website|icu|"
    "buzz|rest|cfd|sbs|monster|cyou|bond|life|world|today|news|support|help|"
    "gift|gifts|money|finance|digital|network|cloud|tk|ml|ga|cf|gq|cc|ws|to|"
    "ly|sh|so|tv|us|uk|ru|cn|in|de|fr|br|ua|pl|nl|eu|ca|au|jp|kr|ir|tr|vn|id"
)

# What a scheme-less address may end in: any two letters (every country code,
# which covers shorteners like goo.gl, is.gd, rb.gy and phishing on .lt, .es
# ...), or one of the longer endings above, plus forms.gle. Kept separate from
# URL_TLDS so the defang rejoins below stay on the curated list.
_URL_ENDINGS = r"[a-z]{2}|" + "|".join(t for t in URL_TLDS.split("|") if len(t) > 2) + "|gle"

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
HOST_CHAR = f"(?:(?![{_NO_SPACE_SCRIPTS}])[^\\W_]|[{_MARKS}])"
# A DNS label is at most 63 characters. Taken possessively, like the run
# below: a label never gives characters back, so a long "a-a-a-..." costs one
# bounded attempt instead of a backtracking search.
_LABEL = f"{HOST_CHAR}(?:{HOST_CHAR}|-){{0,62}}+"

_URL_RE = re.compile(
    r"https?://[^\s<>'\"]+"
    r"|www\.[^\s<>'\"]+"
    # A bare host: the whole dotted run, taken possessively and trimmed back
    # to a real ending in _bare_host. Matching "labels + ending" directly made
    # every start position inside "a.a.a...." rescan the rest of the run
    # (quadratic), and capping the label count instead let a long host hide
    # its first, brand-bearing label. It starts only at a word start (leading
    # hyphens are skipped), so no position inside a run is tried again.
    rf"|(?:(?<![^\W_]|[{_MARKS}-])|(?<=[{_NO_SPACE_SCRIPTS}]))-*+(?P<host>{_LABEL}(?:\.{_LABEL})++)",
    re.IGNORECASE,
)
_HOST_CHAR_RE = re.compile(HOST_CHAR)
# "_" that continues a word ("openai.com_backup"), as opposed to closing
# Discord / Markdown underline or italics ("__perplexity-claim.com__"). A
# combining mark right after "_" sits on the underscore, not on a word
# ("perplexity-claim.com_\u0301"), so it does not continue one.
_WORD_UNDERSCORE_RE = re.compile(f"_+(?![{_MARKS}])(?:{HOST_CHAR})")
# A bare host's path, attached in _bare_host only when the host is kept
# whole: in the pattern it let a rejected run ("Visit.Now") swallow the real
# host after it ("/perplexity-claim.com").
_PATH_RE = re.compile(r"/[^\s<>'\"]*")


def _cut_at_hyphen(label: str) -> str | None:
    """``label`` up to its first hyphen when that prefix is a domain ending.

    "com-based", "ai-well-known", "com-now" (an en dash rejoined by the
    repair step): the host ended at the ending and the hyphenated word after
    it is prose.
    """
    prefix = label.split("-", 1)[0]
    return prefix if prefix != label and _ENDING_RE.fullmatch(prefix) else None


def _trim_to_ending(labels: list[str]) -> str | None:
    """``labels`` cut back until the last one is a real domain ending.

    "openai.com.example" yields "openai.com"; a label that only starts with
    an ending is cut there ("openai.com-based" yields "openai.com").
    """
    labels = labels.copy()
    labels[-1] = labels[-1].rstrip("-")
    while len(labels) > 1 and not _ENDING_RE.fullmatch(labels[-1]):
        cut = _cut_at_hyphen(labels[-1])
        if cut:
            labels[-1] = cut
        else:
            labels.pop()
    if len(labels) < 2 or not labels[0]:  # a host is at least "name.ending"
        return None
    return ".".join(labels)


def _segments(labels: list[str]) -> list[list[str]]:
    """``labels`` split after every label that ends in "-".

    No DNS label ends in "-" (RFC 1123), so a host ends there and another
    may start after it: "perplexity-claim.com-.here-api.openai.com" is not a
    subdomain of openai.com, and "login-.perplexity-pro.com" still holds
    "perplexity-pro.com".
    """
    segments: list[list[str]] = [[]]
    for label in labels:
        segments[-1].append(label)
        if label.endswith("-"):
            segments.append([])
    return [segment for segment in segments if segment]


def _bare_host(match: re.Match[str], text: str) -> tuple[list[tuple[str, bool]], int]:
    """The hosts (plus path) a bare dotted run stands for, and where it ends.

    Each host comes with whether it starts the run. A run that stopped inside
    a word (a label over 63 characters) loses that partial label, or the
    part of it after the first hyphen. A path is attached only to a run kept
    whole.
    """
    labels = match["host"].split(".")
    end = match.end("host")
    partial = end < len(text) and bool(
        _HOST_CHAR_RE.match(text, end) or _WORD_UNDERSCORE_RE.match(text, end)
    )
    if partial:
        cut = labels[-1].split("-", 1)[0]
        if cut != labels[-1]:
            labels[-1] = cut
        else:
            labels.pop()
    hosts: list[tuple[str, bool]] = []
    for index, segment in enumerate(_segments(labels)):
        host = _trim_to_ending(segment)
        if host:
            hosts.append((host, index == 0))
    whole = not partial and len(hosts) == 1 and hosts[0][0] == match["host"]
    path = _PATH_RE.match(text, end) if whole else None
    if not path:
        return hosts, end
    opened = match.start() > 0 and text[match.start() - 1] == "_"
    tail = _trim_path(path.group(), opened)
    return [(hosts[0][0] + tail, True)], end + len(tail)


def _trim_path(tail: str, opened: bool) -> str:
    """A bare host's path without the prose markup that closes around it.

    An unbalanced ")" closes the prose around the link, as in Markdown and
    autolinkers: "(see huggingface.co/x)perplexity-claim.com" holds two. A
    host opened with "_" closes with it: "__perplexity-claim.com/free__".
    """
    close = tail.find(")")
    if close != -1 and "(" not in tail[:close]:
        tail = tail[:close]
    return tail.rstrip("_") if opened else tail


def _with_mains_reading(host: str, closed: bool) -> list[str]:
    """``host``, plus what main read when the run started right after "_".

    "_" is a word character, so main's word boundary could not start a host
    there and it started after the first "-" or "." instead:
    "Dr._github.com-claude-pro.ai" was "com-claude-pro.ai", and
    "x_known-api.cohere.ai" was "api.cohere.ai" (not "cohere.ai", which the
    TLD-swap rule flags). That reading is kept beside the whole run.

    A run "_" also ``closed`` is markup around a whole host
    ("__my-pro.com__"), so a cut at "-" there would invent a domain
    ("pro.com"); only a cut at ".", which reads the parent domain, is kept.
    """
    name = host.split("/", 1)[0]
    cut = re.search(r"\." if closed else r"[-.]", name)
    rest = host[cut.end() :] if cut else ""
    return [host, rest] if "." in rest.split("/", 1)[0] else [host]


def extract_urls(text: str) -> list[str]:
    """Extract URLs from text. Returns deduplicated, ordered list."""
    seen: set[str] = set()
    urls: list[str] = []
    consumed = 0  # end of the last kept bare host's path: not rescanned
    for match in _URL_RE.finditer(text):
        if match.start() < consumed:
            continue
        if match["host"]:
            hosts, consumed = _bare_host(match, text)
            if not hosts:
                consumed = 0
            candidates = []
            after_underscore = match.start() > 0 and text[match.start() - 1] == "_"
            for host, first in hosts:
                second = after_underscore and first
                closed = text.startswith("_", consumed)
                candidates += _with_mains_reading(host, closed) if second else [host]
        else:
            candidates = [match.group()]
        for candidate in candidates:
            url = candidate.rstrip(".,;:!?)")
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls
