"""After a ban, delete the messages Discord's asynchronous ban purge missed.

The reported case: an image in one channel got the uploader auto-banned, and a
text-only "." the same account posted in another channel two seconds later
stayed up. The campaign sweep only knows detected images, so it could never
remove it. All IDs here are fake.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import hikari
import pytest

from optimus.core.config import Settings
from optimus.i18n import translate
from optimus.services.gateway.extract import IncomingMessage
from optimus.services.gateway.message_trail import MessageTrail
from optimus.services.interactions.ban_cleanup import BanCleanup, schedule_ban_cleanup
from optimus.services.interactions.handlers import InteractionContext
from optimus.services.interactions.review_buttons import handle_review_button
from optimus.services.interactions.service import DbDeps
from optimus.services.moderation.rest_adapter import HikariRestActions
from optimus.shared.leftovers import LeftoverCleanup, LeftoverOutcome, created_at, with_delete
from optimus.shared.review import ParsedCustomId, ReviewAction
from tests.unit.coordinator_fakes import BanHarness, DiscordError, departed, verdict_event
from tests.unit.interaction_fakes import ADMIN, FakeDeps

NOW = 1_800_000_000.0  # wall clock of the ban
GUILD, UPLOADER = 1, 42  # the coordinator fakes' guild and uploader
IMAGE_CHANNEL, OTHER_CHANNEL = 2, 9
_GONE = hikari.NotFoundError(url="u", headers={}, raw_body=b"")  # 404 / Unknown Message


def snowflake(at: float) -> int:
    """A Discord message id created at unix time ``at``."""
    return (int(at * 1000) - 1_420_070_400_000) << 22


IMAGE = snowflake(NOW - 2.5)
DOT = snowflake(NOW - 0.5)  # the "." two seconds after the image, in another channel


class _Sleeps:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


def _trail(*rows: tuple[int, int]) -> MessageTrail:
    trail = MessageTrail()
    for channel_id, message_id in rows:
        trail.record(IncomingMessage(GUILD, channel_id, message_id, UPLOADER))
    return trail


def _cleanup(trail: MessageTrail, delete: Any, **kw: Any) -> tuple[LeftoverCleanup, _Sleeps]:
    sleeps = _Sleeps()
    return LeftoverCleanup(trail, delete, sleep=sleeps, clock=lambda: NOW, **kw), sleeps


class _Deletes:
    def __init__(self, gone: set[int] | None = None) -> None:
        self.calls: list[tuple[int, int, int]] = []
        self.gone = gone or set()

    async def __call__(self, guild_id: int, channel_id: int, message_id: int) -> LeftoverOutcome:
        self.calls.append((guild_id, channel_id, message_id))
        return LeftoverOutcome.GONE if message_id in self.gone else LeftoverOutcome.DELETED


def test_snowflake_round_trip() -> None:
    assert abs(created_at(DOT) - (NOW - 0.5)) < 0.001


async def test_two_passes_delete_a_cross_channel_leftover_once() -> None:
    trail = _trail((IMAGE_CHANNEL, IMAGE), (OTHER_CHANNEL, DOT))
    deletes = _Deletes()
    cleanup, sleeps = _cleanup(trail, deletes)
    cleared: list[int] = []

    async def on_cleared(count: int) -> None:
        cleared.append(count)

    task = cleanup.schedule(
        GUILD, UPLOADER, purge_seconds=86_400, skip=(IMAGE,), on_cleared=on_cleared
    )
    assert task is not None
    assert await task == 1
    assert sleeps.delays == [5.0, 30.0]
    assert deletes.calls == [(GUILD, OTHER_CHANNEL, DOT)]  # the image was skipped
    assert cleared == [1]


async def test_a_message_arriving_between_the_passes_is_caught_by_the_second() -> None:
    trail = _trail((OTHER_CHANNEL, DOT))
    deletes = _Deletes()
    late = snowflake(NOW - 0.1)

    async def sleep(delay: float) -> None:
        if delay == 30.0:  # still in flight at the first pass
            trail.record(IncomingMessage(GUILD, 11, late, UPLOADER))

    cleanup = LeftoverCleanup(trail, deletes, sleep=sleep, clock=lambda: NOW)
    assert await cleanup.run(GUILD, UPLOADER, 86_400, frozenset(), None) == 2
    assert [c[2] for c in deletes.calls] == [DOT, late]


async def test_already_gone_is_not_counted_and_reports_nothing() -> None:
    deletes = _Deletes(gone={DOT})
    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, DOT)), deletes)
    on_cleared = AsyncMock()
    task = cleanup.schedule(GUILD, UPLOADER, purge_seconds=3600, on_cleared=on_cleared)
    assert task is not None and await task == 0
    on_cleared.assert_not_awaited()


async def test_purge_hours_zero_schedules_nothing() -> None:
    deletes = _Deletes()
    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, DOT)), deletes)
    assert cleanup.schedule(GUILD, UPLOADER, purge_seconds=0) is None
    assert deletes.calls == []


async def test_messages_older_than_the_purge_window_stay() -> None:
    old = snowflake(NOW - 7200)
    deletes = _Deletes()
    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, old), (OTHER_CHANNEL, DOT)), deletes)
    assert await cleanup.run(GUILD, UPLOADER, 3600, frozenset(), None) == 1
    assert [c[2] for c in deletes.calls] == [DOT]


async def test_deletes_per_ban_are_capped() -> None:
    rows = [(OTHER_CHANNEL, snowflake(NOW - i)) for i in range(1, 11)]
    deletes = _Deletes()
    cleanup, _ = _cleanup(_trail(*rows), deletes, max_deletes=4)
    assert await cleanup.run(GUILD, UPLOADER, 86_400, frozenset(), None) == 4
    assert len(deletes.calls) == 4


async def test_one_cleanup_per_user_at_a_time_and_a_failing_delete_is_contained() -> None:
    async def boom(*_a: int) -> LeftoverOutcome:
        raise RuntimeError("rest down")

    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, DOT)), boom)
    first = cleanup.schedule(GUILD, UPLOADER, purge_seconds=60)
    assert cleanup.schedule(GUILD, UPLOADER, purge_seconds=60) is None
    assert first is not None and await first == 0
    await asyncio.sleep(0)  # done callbacks run
    assert cleanup.schedule(GUILD, UPLOADER, purge_seconds=60) is not None


async def test_a_failed_delete_is_retried_on_the_next_pass_and_not_capped() -> None:
    outcomes = [LeftoverOutcome.FAILED, LeftoverOutcome.DELETED]
    calls: list[int] = []

    async def flaky(_g: int, _c: int, message_id: int) -> LeftoverOutcome:
        calls.append(message_id)
        return outcomes.pop(0)

    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, DOT)), flaky, max_deletes=1)
    assert await cleanup.run(GUILD, UPLOADER, 3600, frozenset(), None) == 1
    assert calls == [DOT, DOT]  # the failure used no part of the cap of 1


async def test_aclose_cancels_waiting_cleanups() -> None:
    async def forever(_delay: float) -> None:
        await asyncio.Event().wait()

    cleanup = LeftoverCleanup(_trail((OTHER_CHANNEL, DOT)), _Deletes(), sleep=forever)
    task = cleanup.schedule(GUILD, UPLOADER, purge_seconds=60)
    await asyncio.sleep(0)  # let it reach the wait
    await cleanup.aclose()
    assert task is not None and task.cancelled()
    assert not cleanup._tasks


async def test_without_a_delete_nothing_is_scheduled() -> None:
    cleanup = LeftoverCleanup(_trail((OTHER_CHANNEL, DOT)))
    assert cleanup.schedule(GUILD, UPLOADER, purge_seconds=60) is None
    assert with_delete(None, _Deletes()) is None
    assert with_delete(cleanup, _Deletes()) is cleanup


# --- The automatic ban (moderation coordinator) -------------------------------


class _LeftoverRest:
    """The coordinator fakes' REST, plus the strict delete the cleanup uses."""

    def __init__(self, gone: set[int] | None = None) -> None:
        self.strict: list[tuple[int, int]] = []
        self.gone = gone or set()

    async def __call__(self, channel_id: int, message_id: int) -> None:
        self.strict.append((channel_id, message_id))
        if message_id in self.gone:
            raise DiscordError(10008, status=404)  # Unknown Message


def _auto_ban(trail: MessageTrail, strict: _LeftoverRest, **cfg: Any) -> tuple[BanHarness, Any]:
    h = BanHarness(target=departed(), **{"ban_purge_seconds": 86_400, **cfg})
    h.rest.delete_message_strict = strict  # type: ignore[attr-defined]
    cleanup, _ = _cleanup(trail, h.coord._executor.delete_leftover)
    h.coord._leftovers = cleanup
    return h, cleanup


async def test_auto_ban_deletes_the_dot_in_another_channel_and_says_so_on_the_card() -> None:
    strict = _LeftoverRest()
    h, cleanup = _auto_ban(_trail((IMAGE_CHANNEL, IMAGE), (OTHER_CHANNEL, DOT)), strict)
    await h.coord.handle_verdict(verdict_event(message_id=IMAGE))
    (task,) = cleanup._tasks
    assert await task == 1
    assert strict.strict == [(OTHER_CHANNEL, DOT)]
    note = translate("report.leftovers_cleared", "en", count=1)
    assert note in h.updates[-1][1][0].action_taken
    assert h.reports[0].action_taken in h.updates[-1][1][0].action_taken  # nothing lost


async def test_auto_ban_treats_unknown_message_as_already_gone() -> None:
    strict = _LeftoverRest(gone={DOT})
    h, cleanup = _auto_ban(_trail((OTHER_CHANNEL, DOT)), strict)
    await h.coord.handle_verdict(verdict_event(message_id=IMAGE))
    (task,) = cleanup._tasks
    assert await task == 0
    assert strict.strict == [(OTHER_CHANNEL, DOT)]
    assert h.updates == []  # nothing to add to the card


async def test_no_cleanup_when_purge_hours_is_zero_or_the_ban_failed() -> None:
    strict = _LeftoverRest()
    h, cleanup = _auto_ban(_trail((OTHER_CHANNEL, DOT)), strict, ban_purge_seconds=0)
    await h.coord.handle_verdict(verdict_event(message_id=IMAGE))
    assert cleanup._tasks == set()

    h, cleanup = _auto_ban(_trail((OTHER_CHANNEL, DOT)), strict)

    async def refused(*_a: Any, **_k: Any) -> None:
        raise DiscordError(50013, status=403)

    h.rest.ban_member = refused  # type: ignore[method-assign]
    await h.coord.handle_verdict(verdict_event(message_id=IMAGE))
    assert cleanup._tasks == set()
    assert strict.strict == []


async def test_hikari_adapter_strict_delete_lets_a_404_through() -> None:
    raw = MagicMock()
    raw.delete_message = AsyncMock(side_effect=_GONE)
    adapter = HikariRestActions(raw)
    await adapter.delete_message(OTHER_CHANNEL, DOT)  # the plain delete swallows it
    with pytest.raises(hikari.NotFoundError):
        await adapter.delete_message_strict(OTHER_CHANNEL, DOT)


# --- The review card's Ban uploader button ------------------------------------


async def test_ban_button_asks_for_a_cleanup_reported_on_its_card() -> None:
    deps = FakeDeps(config={"ban_purge_hours": 2, "review_channel": 555, "locale": "sr"})
    ctx = InteractionContext(
        guild_id=GUILD, user_id=99, member_permissions=ADMIN, command="", card_message_id=777
    )
    resp = await handle_review_button(ctx, ParsedCustomId(ReviewAction.BAN_UPLOADER, 1), deps)
    assert resp.i18n_key == "button.uploader_banned"
    (ban,) = deps.leftover_cleanups
    assert ban.purge_seconds == 7200
    assert (ban.card_channel_id, ban.card_message_id, ban.locale) == (555, 777, "sr")


async def test_ban_button_cleanup_appends_the_count_to_the_folded_card() -> None:
    deletes = _Deletes()
    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, DOT)), deletes)
    folded = MagicMock()
    folded.embeds = [hikari.Embed(description="**Scam detection #1**\nBanned by <@99>")]
    rest = MagicMock()
    rest.fetch_message = AsyncMock(return_value=folded)
    rest.edit_message = AsyncMock()
    schedule_ban_cleanup(cleanup, rest, BanCleanup(GUILD, UPLOADER, 3600, 555, 777, "en"))
    (task,) = cleanup._tasks
    assert await task == 1
    rest.fetch_message.assert_awaited_once_with(555, 777)
    embed = rest.edit_message.await_args.kwargs["embeds"][0]
    assert embed.description.endswith(translate("report.leftovers_cleared", "en", count=1))
    assert "Banned by <@99>" in embed.description


async def test_db_deps_schedules_only_when_a_cleanup_is_wired() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    ban = BanCleanup(GUILD, UPLOADER, 3600)
    DbDeps(MagicMock(), MagicMock(), settings).clear_leftovers(ban)  # no trail: a no-op
    deletes = _Deletes()
    cleanup, _ = _cleanup(_trail((OTHER_CHANNEL, DOT)), deletes)
    DbDeps(MagicMock(), MagicMock(), settings, leftovers=cleanup).clear_leftovers(ban)
    (task,) = cleanup._tasks
    assert await task == 1  # no card to report on: counted in the log only


async def test_gone_leftovers_never_open_the_shared_circuit_breaker() -> None:
    import fakeredis

    from optimus.core.circuit import CircuitBreaker, CircuitState
    from tests.unit.test_moderation_actions import _executor, _FakeRest, _req

    rest = _FakeRest()
    rest.delete_message_strict = AsyncMock(side_effect=_GONE)  # type: ignore[attr-defined]
    breaker = CircuitBreaker(failure_threshold=5, recovery_time=999.0)
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    ex = _executor(rest, redis=redis, capacity=50.0, breaker=breaker)
    before = _leftover_metric("gone")
    for message in range(1, 9):  # more 404s than the breaker's threshold
        assert await ex.delete_leftover(GUILD, OTHER_CHANNEL, message) is LeftoverOutcome.GONE
    assert breaker.state is CircuitState.CLOSED
    assert _leftover_metric("gone") == before + 8
    rest.delete_message_strict.side_effect = DiscordError(10003, status=404)  # type: ignore[attr-defined]
    assert await ex.delete_leftover(GUILD, OTHER_CHANNEL, 9) is LeftoverOutcome.GONE  # channel gone
    assert (await ex.execute(_req(key="after"))).success  # the next ban still runs


def _leftover_metric(outcome: str) -> float:
    from prometheus_client import REGISTRY

    value = REGISTRY.get_sample_value("optimus_ban_leftovers_total", {"outcome": outcome})
    return value or 0.0


async def test_without_a_token_a_leftover_fails_at_once_and_never_waits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fakeredis

    from optimus.services.moderation import actions
    from tests.unit.test_moderation_actions import _executor, _FakeRest

    async def no_waiting(_delay: float) -> None:
        raise AssertionError("a leftover delete must never wait for a token")

    rest = _FakeRest()
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    ex = _executor(rest, redis=redis, capacity=1.0)
    ex._rate_wait = 30.0  # enforcement would wait this long; the cleanup must not
    assert await ex.delete_leftover(GUILD, OTHER_CHANNEL, 1) is LeftoverOutcome.DELETED
    monkeypatch.setattr(actions.asyncio, "sleep", no_waiting)
    before = _leftover_metric("failed")
    assert await ex.delete_leftover(GUILD, OTHER_CHANNEL, 2) is LeftoverOutcome.FAILED
    assert [c[0] for c in rest.calls] == ["delete_message"]  # only the first reached Discord
    assert _leftover_metric("failed") == before + 1
