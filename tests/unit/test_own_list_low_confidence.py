"""A match against the server's own blocklist always reaches a moderator.

Reported case: one account posted the same edited copy of a listed scam image
three times in a few seconds. Each matched this server's list (verdict
``scam``) but at confidence 0.33: confidence falls from 1.0 at distance 0 to 0
at the edge of the ambiguous band, so a hash just inside the match threshold
scores ~0.25-0.33. That is under the default 0.5 queue bar, so all three were
dropped with no card, no delete and no ban. ``/scamhash add`` then refused
the copy as "already caught", so moderators could not fix it either.

Now a SCAM match on the server's own list is never dropped: it gets a card,
and the spread rule acts on it like any other near match. A global match and
a risk-scan finding keep the queue bar. (An AMBIGUOUS own-list match gets a
card too since the follow-up: ``test_own_list_maybe_match.py``.)
"""

from __future__ import annotations

from typing import Any

from optimus.contracts.events import Action, Verdict
from tests.unit.coordinator_fakes import BanHarness, departed, verdict_event

LOW = 0.32904411764705865  # the confidence the incident logged


def _h(**kw: Any) -> BanHarness:
    kw.setdefault("target", departed())
    return BanHarness(**kw)


async def test_a_low_confidence_own_list_match_gets_a_card() -> None:
    h = _h(spread_channels=0)
    result = await h.coord.handle_verdict(verdict_event(message_id=10, confidence=LOW))
    assert result.action is Action.REPORT_ONLY
    (card,) = h.reports
    assert not card.auto_handled  # a moderator decides
    assert card.confidence == LOW  # the score is reported as it was
    assert "ban_member" not in h.rest.calls


async def test_the_same_copy_in_three_channels_is_banned() -> None:
    h = _h(spread_channels=3)
    for message_id, channel_id in ((10, 201), (11, 202), (12, 203)):
        await h.coord.handle_verdict(
            verdict_event(message_id=message_id, channel_id=channel_id, confidence=LOW)
        )
    assert h.rest.calls.count("ban_member") == 1


async def test_weak_global_and_risk_scan_findings_keep_the_queue_bar() -> None:
    h = _h(spread_channels=0)
    for event in (
        verdict_event(
            message_id=10, confidence=0.2, verdict=Verdict.AMBIGUOUS, matched_source="global"
        ),
        verdict_event(message_id=11, confidence=LOW, matched_source="global"),
        verdict_event(message_id=12, confidence=LOW, matched_source=None, matched_hash_id=None),
    ):
        result = await h.coord.handle_verdict(event)
        assert result.action is Action.NONE
    assert h.reports == []
