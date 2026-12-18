"""OCR text extraction and URL/domain intelligence for scam images."""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import urlparse

import cv2
import numpy as np

# Lookalike detection lives in its own module; re-exported for callers here.
from optimus.hashing.lookalike import OFFICIAL_AI_DOMAINS as OFFICIAL_AI_DOMAINS
from optimus.hashing.lookalike import is_lookalike as is_lookalike
from optimus.hashing.ocr_metrics import record_ocr_run
from optimus.hashing.unicode_fold import fold_text, latin_skeleton

# Phishing signal engine — weighted rules with risk scoring.
# Each rule: (category, weight, regex). Higher weight = stronger signal.
# Weight reflects how indicative the signal is of a scam.
_SIGNAL_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    # Weak signals (1 pt) — common in marketing, low alone
    ("free_offer", 1, re.compile(r"\b(free|airdrop|giveaway|reward|bonus|gift)\b", re.I)),
    (
        "urgency",
        1,
        re.compile(r"\b(limited|expires?|act\s+now|last\s+chance|hurry|deadline)\b", re.I),
    ),
    (
        "impersonation",
        1,
        re.compile(r"\b(official|support|admin|staff|team|moderator|helper)\b", re.I),
    ),
    # Medium signals (2 pts) — intent to collect/claim
    ("claim", 2, re.compile(r"\b(claim|redeem|collect|get\s+your|receive\s+your)\b", re.I)),
    (
        "ai_community",
        2,
        re.compile(
            r"\b(sora|gpt-?5|claude\s+beta|free\s+pro|perplexity\s+pro|midjourney\s+free|openai\s+credit)\b",
            re.I,
        ),
    ),
    # Strong signals (3 pts) — credential/wallet exfiltration
    (
        "credentials",
        3,
        re.compile(
            r"\b(login|sign\s+in|password|api\s+key|connect\s+wallet|verify\s+account|authorize\s+app|oauth)\b",
            re.I,
        ),
    ),
    (
        "wallet",
        3,
        re.compile(
            r"\b(seed\s+phrase|private\s+key|recovery\s+phrase|wallet\s+address|send\s+to\s+this\s+address)\b",
            re.I,
        ),
    ),
    # Critical signals (4 pts) — direct crypto exfiltration
    ("crypto_address", 4, re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
)

# Multi-word scam phrases — strong co-occurrence patterns.
# Each: (category, weight, regex). Matched in addition to keyword rules.
_PHRASE_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("scam_phrase", 3, re.compile(r"claim\s+your\s+free", re.I)),
    ("scam_phrase", 3, re.compile(r"you\s+have\s+been\s+selected", re.I)),
    ("scam_phrase", 3, re.compile(r"click\s+here\s+to\s+(verify|claim|connect)", re.I)),
    ("scam_phrase", 3, re.compile(r"limited\s+time\s+offer", re.I)),
    ("scam_phrase", 3, re.compile(r"exclusive\s+(beta|early)\s+access", re.I)),
    ("scam_phrase", 3, re.compile(r"scan\s+(the\s+)?qr\s+to\s+claim", re.I)),
    ("scam_phrase", 3, re.compile(r"official\s+support\s+team", re.I)),
    ("scam_phrase", 3, re.compile(r"free\s+(nitro|boosts?)", re.I)),
    ("scam_phrase", 3, re.compile(r"steam\s+giveaway", re.I)),
    ("scam_phrase", 3, re.compile(r"connect\s+your\s+wallet", re.I)),
)

# Risk level thresholds based on total score.
_RISK_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (7, "critical"),
    (4, "high"),
    (2, "medium"),
    (1, "low"),
)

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

# Characters a host label may hold: ASCII, plus the scripts whose letters
# read as Latin (Latin with diacritics, IPA and small capitals, Greek,
# Cyrillic, Armenian), so a homoglyph host ("\u0441laude.ai" with a Cyrillic
# first letter) is kept whole for the lookalike check instead of being cut to
# its ASCII tail. Han, Kana, Hangul, Thai ... are deliberately left out: that
# prose has no spaces, and "\u6211\u559c\u6b22google.com" must not become one
# host. They count as a boundary instead, so the ASCII host after them is
# still found.
_HOST_CHARS = (
    "a-z0-9\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u02af\u0300-\u036f\u0370-\u03ff"
    "\u0400-\u052f\u0531-\u0587\u1d00-\u1dbf\u1e00-\u1eff"
)
# A DNS label is at most 63 characters, and a host is held to 10 labels before
# its ending (a longer one still matches from a later label). Both bounds keep
# the scan linear: unbounded, a long run of "a-a-a-..." or "a.a.a...." with no
# ending made every start position rescan the rest of the text (quadratic).
_LABEL = f"[{_HOST_CHARS}](?:[{_HOST_CHARS}-]{{0,61}}[{_HOST_CHARS}])?"

_URL_RE = re.compile(
    r"https?://[^\s<>'\"]+"
    r"|www\.[^\s<>'\"]+"
    rf"|(?<![{_HOST_CHARS}_])(?:{_LABEL}\.){{1,10}}(?:{_URL_ENDINGS})(?![{_HOST_CHARS}_])"
    r"(?:/[^\s<>'\"]*)?",
    re.IGNORECASE,
)

# OCR defang patterns — scammers break URLs to evade detection. Only explicit
# tricks are rejoined. A spaced-out dot is closed only when a real domain
# ending follows ("openai . com"); text is never otherwise collapsed --
# deleting every space turned "Thanks for the help. Our team is on it" into a
# "URL" and sent ordinary screenshots to the mod queue.
_DEFANG_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"hxxps?://", re.I), "https://"),
    # Ideographic full stops are IDNA label separators, but also CJK sentence
    # punctuation: rejoined only in front of a real domain ending.
    (re.compile(r"[\u3002\uff61](?=(?:" + _URL_TLDS + r")\b)", re.I), "."),
    (re.compile(r"\s*\[\.\]\s*"), "."),
    (re.compile(r"\s*\(\.\)\s*"), "."),
    (re.compile(r"\s*[\[(]dot[\])]\s*", re.I), "."),
    (re.compile(r"\s+dot\s+(?=(?:" + _URL_TLDS + r")\b)", re.I), "."),
    # Space *before* the dot is an OCR split ("openai . com"); a dot followed
    # only by a space is a sentence end ("Thanks. Support is ...") and is kept.
    (re.compile(r"\s+\.\s*(?=(?:" + _URL_TLDS + r")\b)", re.I), "."),
    # "openai.com / login" -> "openai.com/login", only right after an ending.
    (re.compile(r"\b(" + _URL_TLDS + r")\s+/\s*", re.I), r"\1/"),
)

# Sites whose appearance in a screenshot is not, by itself, a reason for
# suspicion: the official AI sites (which the lookalike check protects) and
# Discord's own web address, which appears in nearly every screenshot of a
# server. A link to one of these earns no co-occurrence bonus.
#
# Exact hosts only. A subdomain is not trusted, and neither is any host where
# anyone can publish a page: Google (Forms, Sites, Docs), Hugging Face Spaces
# and Replicate all host phishing pages. Lookalikes of the AI domains are still
# scored, through the separate lookalike bonus.
_USER_CONTENT_HOSTS: frozenset[str] = frozenset({"google.com", "huggingface.co", "replicate.com"})
_DISCORD_HOSTS: frozenset[str] = frozenset({"discord.com", "discordapp.com"})
_NO_BONUS_HOSTS: frozenset[str] = (OFFICIAL_AI_DOMAINS - _USER_CONTENT_HOSTS) | _DISCORD_HOSTS

# Discord paths that are a lure in themselves: server invites (same as
# discord.gg, which is never trusted) and bot authorization, the "verify by
# authorizing this app" scam.
_DISCORD_RISKY_PATH = re.compile(r"^/(?:api/(?:v\d+/)?)?(?:oauth2|invite)\b", re.I)

# Signals strong enough that a link beside them is a real scam pattern. Weak
# marketing words (free, team, support, limited) next to a link are how
# ordinary screenshots look, so on their own they earn only a small bonus.
_STRONG_FOR_URL: frozenset[str] = frozenset(
    {"claim", "credentials", "wallet", "scam_phrase", "crypto_address"}
)
_URL_BONUS_STRONG = 3
_URL_BONUS_WEAK = 1


# ---------------------------------------------------------------------------
# Image preprocessing
# ---------------------------------------------------------------------------

# The dimension every image is normalised to before OCR: large images are
# shrunk to it (bounding the work passed to each Tesseract invocation even for
# a valid but hostile image), and smaller ones are enlarged to it.  Enlarging
# matters as much as shrinking: scam posts are routinely collages of several
# UI screenshots tiled into one attachment, so the glyphs that carry the
# payload (the promo domain, the promo code) are only a handful of pixels tall
# in an image whose overall dimensions look perfectly adequate.  Tesseract
# reads those as noise at native scale and resolves them once upscaled.
_MAX_OCR_DIM = 1600

# Tolerance around _MAX_OCR_DIM within which normalisation is skipped entirely.
# Resizing an image whose longest edge is already 1590px to exactly 1600px is a
# full INTER_CUBIC pass over every pixel to buy a 0.6% scale change -- far too
# small to resolve a glyph that was unreadable before, so it is pure cost.
# Screenshots cluster on stock display widths, which puts a real share of real
# traffic just inside this band.
_OCR_DIM_DEADBAND = 32


def _preprocess_variants(img: np.ndarray) -> list[np.ndarray]:
    """Build 2-3 deterministic preprocessing variants for multi-pass OCR.

    Tesseract accuracy varies with image quality; running multiple
    variants and deduplicating the text catches more real content.
    """
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img

    # Normalise toward _MAX_OCR_DIM in both directions. Shrinking uses INTER_AREA
    # (correct for decimation); enlarging uses INTER_CUBIC (smoother glyph edges,
    # which is what Tesseract keys on). Done on the grayscale image so the
    # interpolation cost is paid on one channel rather than three.
    h, w = gray.shape[:2]
    longest = max(h, w)
    if longest > 0 and abs(longest - _MAX_OCR_DIM) >= _OCR_DIM_DEADBAND:
        scale = _MAX_OCR_DIM / longest
        gray = cv2.resize(
            gray,
            (max(1, round(w * scale)), max(1, round(h * scale))),
            interpolation=cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC,
        )

    variants: list[np.ndarray] = [gray]

    # CLAHE contrast enhancement — helps with low-contrast screenshots.
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    variants.append(clahe.apply(gray))

    # Otsu binary — helps with text on noisy/photo backgrounds.
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    variants.append(otsu)

    return variants


# ---------------------------------------------------------------------------
# OCR with confidence filtering
# ---------------------------------------------------------------------------

_MIN_CONFIDENCE = 50  # drop tokens below this confidence

# Wall-clock budget shared by *all* preprocessing variants of one image. It has
# to accommodate the whole set: a single variant of a 1600px image costs ~2.5s,
# so a budget that only covers one pass silently truncates the multi-pass
# design -- the first variant consumes it and the CLAHE/Otsu passes, which are
# the ones that rescue low-contrast dark-mode screenshots, never run at all.
_OCR_TOTAL_TIMEOUT_SECONDS = 8.0


def _ocr_confident_text(img: np.ndarray, *, timeout: float) -> str:
    """Run OCR with per-word confidence filtering via image_to_data."""
    import pytesseract

    data = pytesseract.image_to_data(
        img,
        output_type=pytesseract.Output.DICT,
        config="--oem 3 --psm 6",
        timeout=timeout,
    )
    lines: dict[int, list[str]] = {}
    for i, conf in enumerate(data["conf"]):
        if int(conf) >= _MIN_CONFIDENCE and data["text"][i].strip():
            line_num = data["line_num"][i]
            lines.setdefault(line_num, []).append(data["text"][i])
    return "\n".join(" ".join(words) for words in lines.values()).strip()


def _ocr_simple(img: np.ndarray, *, timeout: float) -> str:
    """Fallback: plain image_to_string without confidence data."""
    import pytesseract

    return str(pytesseract.image_to_string(img, config="--oem 3 --psm 11", timeout=timeout)).strip()


def extract_text(image_bytes: bytes, *, timeout: float | None = None) -> str:
    """Extract text from an image via multi-pass Tesseract OCR.

    Runs 2-3 preprocessing variants, deduplicates results, and filters
    low-confidence tokens. Returns empty on any failure.

    ``timeout`` is the total budget across every variant, defaulting to
    :data:`_OCR_TOTAL_TIMEOUT_SECONDS`.
    """
    budget = _OCR_TOTAL_TIMEOUT_SECONDS if timeout is None else timeout
    started = time.monotonic()
    completed = 0
    outcome = "error"
    try:
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            outcome = "decode_failed"
            return ""
        variants = _preprocess_variants(img)
        seen: set[str] = set()
        combined: list[str] = []
        outcome = "complete"
        for v in variants:
            remaining = budget - (time.monotonic() - started)
            if remaining <= 0:
                outcome = "budget_exhausted"
                break
            try:
                text = _ocr_confident_text(v, timeout=remaining)
            except Exception:
                remaining = budget - (time.monotonic() - started)
                if remaining <= 0:
                    outcome = "budget_exhausted"
                    break
                text = _ocr_simple(v, timeout=remaining)
            completed += 1
            if text and text not in seen:
                seen.add(text)
                combined.append(text)
        return "\n".join(combined).strip()
    except Exception:
        # Kept broad deliberately: this lane must never fail a detection. The
        # counter is what makes that silence observable.
        return ""
    finally:
        # In a finally so the swallowed-exception and decode-failure paths are
        # counted too -- those are exactly the failures that were invisible.
        record_ocr_run(seconds=time.monotonic() - started, variants=completed, outcome=outcome)


# ---------------------------------------------------------------------------
# URL repair — fix OCR-broken defanged URLs
# ---------------------------------------------------------------------------


def _repair_urls(text: str) -> str:
    """Repair common OCR artifacts in URLs that scammers use to evade detection.

    Folds Unicode first (zero-width characters, fullwidth forms; see
    unicode_fold). Handles: hxxps://, [.], (.), [dot], " dot ", and an
    ideographic full stop or spaces around a dot when a real domain ending
    follows ("openai . com"). Everything else is left as-is: ordinary
    sentences must not be glued into URL-shaped strings.
    """
    result = fold_text(text)
    for pattern, replacement in _DEFANG_REPLACEMENTS:
        result = pattern.sub(replacement, result)
    return result


# ---------------------------------------------------------------------------
# Phishing signal detection
# ---------------------------------------------------------------------------


def find_phishing_signals(
    text: str, *, urls: list[str] | None = None, lookalikes: list[dict[str, str]] | None = None
) -> tuple[list[str], int, str]:
    """Scan text for scam patterns. Returns (matched_categories, score, risk_level).

    Risk scoring:
    - 1 pt per weak signal (free_offer, urgency, impersonation)
    - 2 pts per medium signal (claim, ai_community)
    - 3 pts per strong signal (credentials, wallet, scam_phrase)
    - 4 pts for crypto addresses
    - +3 if a strong signal (claim, credentials, wallet, scam_phrase,
      crypto_address) co-occurs with a URL: scam text + link = high risk
    - +1 if only weak/medium signals co-occur with a URL, so "team" or
      "free" beside a link cannot reach "high" on its own
    - URLs on exact official hosts (perplexity.ai, discord.com, ...) earn no
      URL bonus; subdomains, user-content hosts (Google, Hugging Face) and
      Discord invite/authorization links do. Lookalikes are scored next
    - +3 if signals co-occur with a lookalike domain
    """
    if not text:
        return [], 0, "none"
    # Match on the Latin skeleton: "cl\u200baim", "\u0441laim" (Cyrillic) and
    # "cl\u00e1im" must all still read as "claim".
    text = latin_skeleton(text)

    matched: list[str] = []
    seen: set[str] = set()
    score = 0

    for category, weight, pattern in _SIGNAL_RULES:
        if pattern.search(text) and category not in seen:
            seen.add(category)
            matched.append(category)
            score += weight

    for category, weight, pattern in _PHRASE_RULES:
        if pattern.search(text) and category not in seen:
            seen.add(category)
            matched.append(category)
            score += weight

    # URL-signal correlation: scam text + an unfamiliar link = higher risk,
    # by how strong the text is.
    if matched and _has_untrusted_url(urls):
        score += _URL_BONUS_STRONG if seen & _STRONG_FOR_URL else _URL_BONUS_WEAK
    if matched and lookalikes:
        score += 3

    risk_level = "none"
    for threshold, level in _RISK_THRESHOLDS:
        if score >= threshold:
            risk_level = level
            break

    return matched, score, risk_level


# ---------------------------------------------------------------------------
# URL extraction and domain analysis
# ---------------------------------------------------------------------------


def _is_trusted_url(url: str) -> bool:
    """Whether ``url`` is on an exact official host and not a risky path there.

    Unparseable URLs, subdomains, user-content hosts and Discord invite or
    authorization links are all untrusted (fail toward scoring them).
    """
    domain = normalize_domain(url)
    if not domain or domain not in _NO_BONUS_HOSTS:
        return False
    if domain in _DISCORD_HOSTS:
        path = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url).path
        if _DISCORD_RISKY_PATH.match(path):
            return False
    return True


def _has_untrusted_url(urls: list[str] | None) -> bool:
    """Whether any URL points somewhere other than a trusted official page."""
    return any(not _is_trusted_url(url) for url in urls or ())


def extract_urls(text: str) -> list[str]:
    """Extract URLs from text. Returns deduplicated, ordered list."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_RE.finditer(text):
        url = match.group().rstrip(".,;:!?)")
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def normalize_domain(url: str) -> str:
    """Extract the bare domain from a URL: lowercase, strip www., punycode."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        domain = urlparse(url).hostname
        if domain is None:
            return ""
        domain = domain.lower()
        if domain.startswith("www."):
            domain = domain[4:]
        return domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""


def analyze_image(image_bytes: bytes, *, timeout: float | None = None) -> dict[str, Any]:
    """Full analysis: OCR text, URLs, lookalike domains, and phishing signals.

    ``timeout`` is the total OCR budget across all preprocessing variants.

    Returns:
        {"text": str, "urls": list[str], "lookalikes": list[dict[str, str]],
         "signals": list[str], "risk_score": int, "risk_level": str}
    """
    text = extract_text(image_bytes, timeout=timeout)
    repaired = _repair_urls(text)
    urls = extract_urls(repaired)
    lookalikes: list[dict[str, str]] = []
    for url in urls:
        domain = normalize_domain(url)
        if not domain:
            continue
        target = is_lookalike(domain)
        if target:
            lookalikes.append({"domain": domain, "impersonating": target, "url": url})
    signals, score, risk_level = find_phishing_signals(text, urls=urls, lookalikes=lookalikes)
    return {
        "text": text,
        "urls": urls,
        "lookalikes": lookalikes,
        "signals": signals,
        "risk_score": score,
        "risk_level": risk_level,
    }
