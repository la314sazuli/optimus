"""A "maybe" (AMBIGUOUS) match against the server's own list reaches a moderator.

Reported case: one account posted the same scam image three times in a few
seconds. Each copy matched this server's list only as AMBIGUOUS, at
confidence 0.118 (about 15% of the fingerprint off, past the 12% match limit
and inside the 17% band edge). AMBIGUOUS confidence never passes ~0.33, so
all three were dropped under the 0.5 queue bar with no card. The OCR/QR risk
scan was skipped too: it only ran on images with no match at all. A moderator
banned the account by hand.

Now an AMBIGUOUS own-list match always gets a card and counts for the spread
rule (default lowered to 2 channels), and the risk scan runs on every image
whose hash result alone would not reach a moderator.
"""

from __future__ import annotations

from typing import Any

from optimus.contracts.events import Action, OcrFindings, Verdict
from optimus.core.config import Settings
from optimus.services.detection.matcher import MatchOutcome
from optimus.services.detection.worker import DetectionWorker, merge_risk
from optimus.services.moderation.settlement import flagged
from tests.unit.coordinator_fakes import BanHarness, departed, verdict_event
from tests.unit.test_riskscan import _event as _image
from tests.unit.test_riskscan import _findings, _Scanner, _worker

MAYBE = 0.11764705882352933  # the confidence the incident logged


def _h(**kw: Any) -> BanHarness:
    kw.setdefault("target", departed())
    return BanHarness(**kw)


def _maybe(message_id: int, channel_id: int = 2, **kw: Any) -> Any:
    kw.setdefault("confidence", MAYBE)
    return verdict_event(
        message_id=message_id, channel_id=channel_id, verdict=Verdict.AMBIGUOUS, **kw
    )


# --- moderation: card and spread ---------------------------------------------


async def test_a_maybe_own_list_match_gets_a_card() -> None:
    h = _h(spread_channels=0)
    result = await h.coord.handle_verdict(_maybe(10))
    assert result.action is Action.REPORT_ONLY
    (card,) = h.reports
    assert not card.auto_handled  # a moderator decides
    assert card.confidence == MAYBE  # the score is reported as it was
    assert "ban_member" not in h.rest.calls


async def test_the_incident_in_one_channel_only_asks_a_moderator() -> None:
    h = _h(spread_channels=2)
    for message_id in (10, 11, 12):
        await h.coord.handle_verdict(_maybe(message_id))
    assert h.reports  # surfaced
    assert "ban_member" not in h.rest.calls


async def test_the_same_maybe_copy_in_two_channels_is_banned() -> None:
    h = _h(spread_channels=2)
    for message_id, channel_id in ((10, 201), (11, 202), (12, 203)):
        await h.coord.handle_verdict(_maybe(message_id, channel_id))
    assert h.rest.calls.count("ban_member") == 1


async def test_a_maybe_global_match_keeps_the_queue_bar() -> None:
    h = _h(spread_channels=2)
    for message_id, channel_id in ((10, 201), (11, 202)):
        result = await h.coord.handle_verdict(
            _maybe(message_id, channel_id, matched_source="global")
        )
        assert result.action is Action.NONE
    assert h.reports == []
    assert "ban_member" not in h.rest.calls


def test_spread_default_is_two_channels() -> None:
    assert Settings.model_fields["mod_spread_channels"].default == 2


def test_a_maybe_own_list_match_counts_as_flagged() -> None:
    assert flagged(_maybe(10), queue_threshold=0.5)
    assert not flagged(_maybe(10, matched_source="global"), queue_threshold=0.5)


# --- detection: when the risk scan runs --------------------------------------


def _with_outcome(worker: DetectionWorker, outcome: MatchOutcome) -> DetectionWorker:
    def best(frames: list[dict[str, int]], *_a: Any) -> tuple[MatchOutcome, dict[str, int]]:
        return outcome, frames[0]

    worker._best_frame_outcome = best  # type: ignore[method-assign]
    return worker


def _own(verdict: Verdict, confidence: float) -> MatchOutcome:
    return MatchOutcome(
        verdict=verdict, confidence=confidence, matched_hash_id="abcd", matched_source="guild"
    )


async def test_a_maybe_match_is_risk_scanned_and_keeps_its_entry() -> None:
    scanner = _Scanner(_findings("high", score=5))
    worker = _with_outcome(_worker(scanner), _own(Verdict.AMBIGUOUS, MAYBE))
    result = await worker.handle(_image())
    assert result is not None and scanner.calls == 1
    assert result.verdict.verdict is Verdict.AMBIGUOUS
    assert result.verdict.confidence == 0.75
    assert result.verdict.matched_hash_id == "abcd"  # still counts for spread
    assert result.verdict.ocr is not None


async def test_a_weak_scam_match_is_scanned_but_never_lifted() -> None:
    scanner = _Scanner(_findings("critical", score=9))
    worker = _with_outcome(_worker(scanner), _own(Verdict.SCAM, 0.33))
    result = await worker.handle(_image())
    assert result is not None and scanner.calls == 1
    assert result.verdict.verdict is Verdict.SCAM
    assert result.verdict.confidence == 0.33  # OCR adds to the card only
    assert result.verdict.ocr is not None


async def test_a_match_at_the_queue_bar_skips_the_scan() -> None:
    scanner = _Scanner(_findings("critical", score=9))
    worker = _with_outcome(_worker(scanner), _own(Verdict.SCAM, 0.5))
    result = await worker.handle(_image())
    assert result is not None and scanner.calls == 0
    assert result.verdict.ocr is None


async def test_the_scan_follows_the_servers_queue_bar() -> None:
    async def bar(_gid: int) -> float:
        return 0.7

    scanner = _Scanner(None)
    worker = _worker(scanner)
    worker._queue_threshold = bar
    _with_outcome(worker, _own(Verdict.SCAM, 0.6))
    await worker.handle(_image())
    assert scanner.calls == 1  # 0.6 is below this server's 0.7 bar


async def test_a_whitelisted_image_skips_the_scan() -> None:
    scanner = _Scanner(_findings("critical", score=9))
    outcome = MatchOutcome(verdict=Verdict.CLEAN, confidence=1.0, whitelisted=True)
    result = await _with_outcome(_worker(scanner), outcome).handle(_image())
    assert result is not None and scanner.calls == 0


def test_merge_risk_never_carries_a_clean_certainty() -> None:
    findings = OcrFindings(risk_level="high", risk_score=5, signals=["claim"])
    clean = MatchOutcome(verdict=Verdict.CLEAN, confidence=1.0)
    assert merge_risk(clean, findings).confidence == 0.75
    strong_maybe = _own(Verdict.AMBIGUOUS, 0.8)
    assert merge_risk(strong_maybe, findings).confidence == 0.8


# --- match + critical risk finding: act like a strong match -------------------


def _critical() -> OcrFindings:
    return OcrFindings(risk_level="critical", risk_score=9, signals=["claim"])


async def test_a_weak_scam_match_with_critical_text_is_banned() -> None:
    h = _h(spread_channels=0)
    result = await h.coord.handle_verdict(
        verdict_event(message_id=10, confidence=0.33, ocr=_critical())
    )
    assert h.rest.calls.count("ban_member") == 1
    assert result.success
    (card,) = h.reports
    assert card.auto_handled
    assert card.confidence == 0.33  # the real hash score stays on the card
    assert "blocklist match + scam text" in card.action_taken


async def test_a_maybe_match_with_critical_text_is_banned() -> None:
    h = _h(spread_channels=0)
    await h.coord.handle_verdict(_maybe(10, confidence=0.9, ocr=_critical()))
    assert h.rest.calls.count("ban_member") == 1


async def test_high_text_on_a_match_only_asks_a_moderator() -> None:
    h = _h(spread_channels=0)
    high = OcrFindings(risk_level="high", risk_score=5, signals=["claim"])
    result = await h.coord.handle_verdict(verdict_event(message_id=10, confidence=0.33, ocr=high))
    assert result.action is Action.REPORT_ONLY
    assert "ban_member" not in h.rest.calls


async def test_critical_text_without_an_own_list_match_never_bans() -> None:
    h = _h(spread_channels=0)
    for event in (
        verdict_event(message_id=10, confidence=0.9, ocr=_critical(), matched_source="global"),
        verdict_event(
            message_id=11,
            verdict=Verdict.AMBIGUOUS,
            confidence=0.9,
            ocr=_critical(),
            matched_source=None,
            matched_hash_id=None,
        ),
    ):
        await h.coord.handle_verdict(event)
    assert "ban_member" not in h.rest.calls


async def test_match_and_critical_text_respects_report_only_and_safe_mode() -> None:
    for kw in ({"action": Action.REPORT_ONLY}, {"safe_mode": True}):
        h = _h(spread_channels=0, **kw)
        result = await h.coord.handle_verdict(
            verdict_event(message_id=10, confidence=0.33, ocr=_critical())
        )
        assert result.action is Action.REPORT_ONLY
        assert "ban_member" not in h.rest.calls
