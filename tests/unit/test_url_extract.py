"""``extract_urls``: hosts found in folded, defang-repaired OCR or QR text.

Most cases run ``_repair_urls`` first, as production does, so dash and
defang repair is pinned here too wherever it decides what gets extracted.
The recurring risk is truncation: anything that cuts a host short turns
``perplexity-claim.com`` into a harmless ``claim.com``, and anything that
glues prose onto a host turns ``openai.com`` into a lookalike.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import _repair_urls, normalize_domain
from optimus.hashing.url_extract import extract_urls
from tests.unit.ocr_unicode_helpers import (
    ELEVEN_LABELS,
    MARKS,
    SCRIPT_SPLITS,
    LinearTime,
    domains,
    lookalike_targets,
)

# --- Repair: invisible characters and non-Latin prose -----------------------


def test_repair_rejoins_zero_width_split_domain() -> None:
    assert extract_urls(_repair_urls("go to perplexity\u200b-claim.com now")) == [
        "perplexity-claim.com"
    ]


def test_ordinary_non_latin_prose_yields_no_urls() -> None:
    # Russian and Japanese sentences: full stops (including the ideographic
    # one) between words are not domain dots.
    russian = (
        "\u041f\u0440\u0438\u0432\u0435\u0442. \u041a\u0430\u043a \u0434\u0435\u043b\u0430? "
        "\u0412\u0441\u0451 \u0445\u043e\u0440\u043e\u0448\u043e."
    )
    japanese = "\u3053\u3093\u306b\u3061\u306f\u3002\u5143\u6c17\u3067\u3059\u304b\u3002"
    assert extract_urls(_repair_urls(russian)) == []
    assert extract_urls(_repair_urls(japanese)) == []


# --- Repair: typographic dashes -------------------------------------------
# OCR engines emit typographic dashes for "-", and a QR payload can carry
# them verbatim; NFKC leaves them alone (U+2011 only becomes U+2010). A dash
# between two word characters is read both as a hyphen and as a break, so
# neither the joined lure nor a split-off host is lost. Em dash and
# horizontal bar are always punctuation.

DASHES = {
    "hyphen U+2010": "\u2010",
    "non-breaking hyphen U+2011": "\u2011",
    "figure dash U+2012": "\u2012",
    "en dash U+2013": "\u2013",
    "minus sign U+2212": "\u2212",
    "katakana prolonged sound mark U+30FC": "\u30fc",
}


@pytest.mark.parametrize("dash", list(DASHES.values()), ids=list(DASHES))
def test_dash_lookalike_does_not_split_bare_host(dash: str) -> None:
    assert "perplexity.ai" in lookalike_targets(f"visit perplexity{dash}claim.com now")


@pytest.mark.parametrize("dash", ["\u2010", "\u2011", "\u2012", "\u2212", "\u30fc"])
def test_hyphen_lookalike_inside_host_still_joins(dash: str) -> None:
    assert domains(f"visit perplexity{dash}claim.com now").get("perplexity-claim.com") == (
        "perplexity.ai"
    )


def test_typographic_dash_between_words_only() -> None:
    # Inside a word the dash joins; with spaces around it, it stays prose.
    assert extract_urls(_repair_urls("perplexity\u2013claim.com"))[0] == "perplexity-claim.com"
    assert _repair_urls("well \u2013 see") == "well \u2013 see"


def test_hyphen_lookalike_join_keeps_the_split_reading() -> None:
    # Joined, the run is one host ending in ".app-perplexity-claim.com"; the
    # split reading still yields the lure on its own.
    urls = extract_urls(_repair_urls("grok-free.app\u2010perplexity-claim.com/login"))
    assert "perplexity-claim.com/login" in urls


def test_en_dash_in_prose_is_not_glued_into_a_host() -> None:
    # Folding dashes must not create hosts out of ordinary prose.
    assert extract_urls(_repair_urls("pages 10\u201312 \u2013 see the notes")) == []


@pytest.mark.parametrize("text", ["Visit\u2014openai.com today", "openai.com\u2015today"])
def test_em_dash_and_bar_stay_punctuation(text: str) -> None:
    assert extract_urls(_repair_urls(text)) == ["openai.com"]


def test_em_dash_between_two_official_hosts_keeps_both() -> None:
    # Joined, "claude.ai\u2014x.ai" would read as "claude.ai-x.ai", a claude.ai lookalike.
    assert domains("use claude.ai\u2014x.ai") == {"claude.ai": None, "x.ai": None}


# --- A host followed by a dash or a "-word" ----------------------------------
# The host ends at its domain ending; a dash or hyphenated word after it is
# prose and must neither drop the host nor become part of it.

LURE_THEN_DASH = {
    "em dash": "claim at perplexity-claim.com\u2014now",
    "en dash": "claim at perplexity-claim.com\u2013it is free",
    "horizontal bar": "claim at perplexity-claim.com\u2015today",
    "ascii -word": "a perplexity-claim.com-hosted page",
}


@pytest.mark.parametrize("text", list(LURE_THEN_DASH.values()), ids=list(LURE_THEN_DASH))
def test_lure_followed_by_dash_is_still_flagged(text: str) -> None:
    assert domains(text).get("perplexity-claim.com") == "perplexity.ai"


@pytest.mark.parametrize(
    "text",
    [
        "log in at openai.com\u2013it is free",
        "try openai.com\u2015today",
        "see openai.com-based tools",
    ],
)
def test_official_host_followed_by_dash_is_still_extracted(text: str) -> None:
    assert domains(text) == {"openai.com": None}


def test_subdomain_followed_by_hyphen_word_is_extracted() -> None:
    assert domains("sub.perplexity.ai-well-known") == {"sub.perplexity.ai": None}


def test_host_followed_by_hyphen_keeps_its_ending() -> None:
    assert extract_urls("see openai-claim.com- now") == ["openai-claim.com"]


# --- Which characters belong to a host -------------------------------------
# Every letter and combining mark is a host character, whatever its script,
# so one lookalike letter or stray mark cannot cut a host down to its tail.
# Letters of scripts written without spaces (CJK, Thai ...) end a host
# instead, so prose before a host is not glued onto it.


@pytest.mark.parametrize(("host", "target"), list(SCRIPT_SPLITS.values()), ids=list(SCRIPT_SPLITS))
def test_lookalike_letters_outside_allow_list_do_not_split_host(host: str, target: str) -> None:
    assert target in lookalike_targets(f"visit {host} now")


@pytest.mark.parametrize("mark", list(MARKS.values()), ids=list(MARKS))
def test_combining_mark_does_not_split_bare_host(mark: str) -> None:
    assert "perplexity.ai" in lookalike_targets(f"visit perplexi{mark}ty-claim.com now")


def test_lookalike_in_cjk_prose_is_still_flagged() -> None:
    # CJK letters end the prose, not the lure after them.
    assert "perplexity.ai" in lookalike_targets("\u8bf7\u8bbf\u95eeperplexity-claim.com")


# --- Where a bare host starts and ends -------------------------------------


def test_brand_in_first_of_many_labels_is_flagged() -> None:
    # The label count is not capped, so the brand label is not dropped.
    assert "perplexity.ai" in lookalike_targets(f"visit {ELEVEN_LABELS} now")


def test_many_labels_extracts_whole_host() -> None:
    urls = extract_urls(_repair_urls(ELEVEN_LABELS))
    assert ELEVEN_LABELS in urls


def test_host_with_many_labels_is_extracted_whole() -> None:
    host = ".".join(["x"] * 14) + ".perplexity-claim.com"
    assert extract_urls(host) == [host]


def test_bare_host_followed_by_unknown_label_still_matches() -> None:
    # The run is cut back to its last real domain ending.
    assert extract_urls("see openai.com.example now") == ["openai.com"]


def test_overlong_trailing_label_does_not_hide_host() -> None:
    # The host run stops inside a label over 63 characters; the partial label
    # is dropped and the real host before it is still returned.
    assert extract_urls("perplexity-claim.com." + "a" * 70) == ["perplexity-claim.com"]


def test_leading_hyphens_do_not_hide_host() -> None:
    assert extract_urls("--perplexity-claim.com") == ["perplexity-claim.com"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("perplexity-claim.com-hosted", "perplexity-claim.com"),
        ("openai.com-based tools", "openai.com"),
        ("sub.perplexity.ai-well-known", "sub.perplexity.ai"),
        ("Visit.Now/perplexity-claim.com", "perplexity-claim.com"),
        ("Our_it-perplexity-claim.com", "it-perplexity-claim.com"),
        ("(see huggingface.co/spaces/x)perplexity-claim.com", "perplexity-claim.com"),
    ],
)
def test_host_boundaries_in_prose(text: str, expected: str) -> None:
    # A trailing "-word", a dotted word that is not a host, an underscore
    # before the run, and an unbalanced ")" closing a link all leave the
    # host itself intact.
    assert expected in extract_urls(_repair_urls(text))


@pytest.mark.parametrize(
    "text",
    [
        "Visit.Now/perplexity-claim.com",
        "Step.1/perplexity-claim.com",
        "your.visit/perplexity-claim.com",
    ],
)
def test_host_after_failed_dotted_word_is_found(text: str) -> None:
    # A path is attached only to a host that was kept, so a rejected dotted
    # word cannot swallow the real host after it as its "path".
    assert domains(text).get("perplexity-claim.com") == "perplexity.ai"


def test_host_after_underscore_is_also_read_from_first_separator() -> None:
    # A run right after "_" is also read from its first "-" or "." on, which
    # here is the claude.ai lure "com-claude-pro.ai".
    urls = extract_urls(_repair_urls("Dr._github.com-claude-pro.ai"))
    assert is_lookalike(normalize_domain(urls[-1])) == "claude.ai"


@pytest.mark.parametrize(
    "text", ["x_known-api.cohere.ai", "_it-myres.openai.azure.com", "x-.storage.googleapis.com"]
)
def test_second_readings_add_no_clean_flags(text: str) -> None:
    urls = extract_urls(_repair_urls(text))
    assert [is_lookalike(normalize_domain(url)) for url in urls] == [None] * len(urls)


# --- A label ending in "-" splits the host ---------------------------------
# No DNS label ends in "-" (RFC 1123), so the host ends there and another
# one may start right after it. Browsers and wildcard DNS still accept such
# hosts, so the part after the split is scanned like any other host.


def test_lure_followed_by_hyphen_dot_is_not_hidden_under_official_parent() -> None:
    # Read as one host, "perplexity-claim.com-.here-api.openai.com" would be a
    # subdomain of openai.com and the lure before "-." would go unflagged.
    found = domains("visit perplexity-claim.com-.here-api.openai.com/v1")
    assert found.get("perplexity-claim.com") == "perplexity.ai"


HIDDEN_LURES = [
    ("login-.perplexity-pro.com", "perplexity.ai"),
    ("Claim\u2014login-.perplexity-pro.com", "perplexity.ai"),
    ("Pay at verify-.openai-billing.com now", "openai.com"),
    ("a.b-.perplexity-pro.com", "perplexity.ai"),
    ("_x-.perplexity-pro.com", "perplexity.ai"),
    ("go to x-.claude-pro.ai/now", "claude.ai"),
    ("secure-.anthropic-billing.com", "anthropic.com"),
    ("x-.y-.perplexity-pro.com", "perplexity.ai"),
    ("Visit login-.perplexity-pro.com today", "perplexity.ai"),
]


@pytest.mark.parametrize(("text", "target"), HIDDEN_LURES)
def test_hyphen_ended_leading_label_does_not_hide_lure(text: str, target: str) -> None:
    # A junk first label such as "login-." must not hide the lure after it.
    assert target in domains(text).values()


def test_hosts_after_hyphen_ended_labels() -> None:
    urls = extract_urls(_repair_urls("x-.y-.perplexity-pro.com and a.b-.claude-pro.ai"))
    assert urls == ["perplexity-pro.com", "claude-pro.ai"]


# --- Extraction stays linear ------------------------------------------------
# A bare host is matched as one possessive dotted run with labels capped at
# 63 characters, then trimmed; no start position inside a run is retried.
# Each case below is quadratic if that breaks.


@pytest.mark.parametrize(
    ("unit", "tail"),
    [("a.", ""), ("\u0430.", ""), ("a.", "1"), ("a-", "")],
    ids=["ascii dots", "cyrillic dots", "dots then digit", "ascii hyphens"],
)
def test_dotted_run_without_ending_extracts_in_linear_time(
    unit: str, tail: str, assert_linear_time: LinearTime
) -> None:
    assert_linear_time(lambda n: extract_urls(_repair_urls(unit * n + tail)), 8000)


def test_many_short_labels_still_linear(assert_linear_time: LinearTime) -> None:
    assert_linear_time(lambda n: extract_urls(_repair_urls("a." * n)), 20000)


def test_long_cjk_run_extracts_in_linear_time(assert_linear_time: LinearTime) -> None:
    # Any-script label characters without a length bound make this quadratic.
    assert_linear_time(lambda n: extract_urls(_repair_urls("\u5b57-" * n)), 8000)


def test_long_hyphenated_ascii_run_extracts_in_linear_time(assert_linear_time: LinearTime) -> None:
    assert_linear_time(lambda n: extract_urls(_repair_urls("a-" * n)), 8000)


def test_long_run_of_marks_stays_fast(assert_linear_time: LinearTime) -> None:
    assert_linear_time(lambda n: extract_urls(_repair_urls("\u20d0" * n)), 40000)
