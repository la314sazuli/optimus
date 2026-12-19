"""Read an http(s) URL the way a browser does, before it reaches a server."""

from __future__ import annotations

import re
import string

# A browser reads ``https:`` followed by any run of ``/`` and ``\\`` (none
# included) as the start of the host, whatever the scheme's case.
_SCHEME_RE = re.compile(r"https?:[/\\]*", re.IGNORECASE)
_ESCAPE_RE = re.compile(r"%([0-9A-Fa-f]{2})")
# RFC 3986 section 2.3: an escaped unreserved character is the same URI as the
# character itself, so a server may route ``/%69nvite`` as ``/invite``.
_UNRESERVED = frozenset(string.ascii_letters + string.digits + "-._~")


def as_http_url(url: str) -> str:
    """``url`` as ``http://`` + host and path, with ``\\`` read as ``/``.

    For http and https the WHATWG URL Standard treats a backslash exactly like
    a slash, so ``https://evil.example\\@openai.com`` opens ``evil.example``;
    ``urlparse`` would instead read ``openai.com`` as its host. The scheme is
    matched in any case and with any slashes: ``HTTPS://x`` and ``https:\\\\x``
    open ``x``, where ``urlparse`` of ``"http://" + url`` found the host
    ``https``.
    """
    scheme = _SCHEME_RE.match(url)
    if scheme:
        url = url[scheme.end() :]
    return "http://" + url.replace("\\", "/")


def _unescape_unreserved(match: re.Match[str]) -> str:
    char = chr(int(match.group(1), 16))
    return char if char in _UNRESERVED else match.group(0)


def routed_path(path: str) -> str:
    """``path`` with what a browser or server folds away folded away.

    A browser reads ``\\`` as ``/`` in an http(s) URL and resolves ``.`` and
    ``..`` segments, ``%2e`` included, before the request is sent, so
    ``discord.com/x/../invite/abc`` asks for ``/invite/abc``. Escaped
    unreserved characters are decoded and empty segments dropped, since a
    server may treat ``/%69nvite`` or ``//invite`` as ``/invite``.
    """
    path = _ESCAPE_RE.sub(_unescape_unreserved, path.replace("\\", "/"))
    segments: list[str] = []
    for segment in path.split("/"):
        if segment == "..":
            if segments:
                segments.pop()
        elif segment not in ("", "."):
            segments.append(segment)
    return "/" + "/".join(segments)
