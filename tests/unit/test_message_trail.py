"""The gateway's IDs-only trail of recent messages, used by the post-ban cleanup."""

from __future__ import annotations

import dataclasses
from typing import Any
from unittest.mock import MagicMock

import pytest

from optimus.core.config import Settings
from optimus.services.gateway import bot as gateway_bot
from optimus.services.gateway.bot import GatewayService
from optimus.services.gateway.extract import IncomingMessage
from optimus.services.gateway.message_trail import MessageTrail, build_trail
from optimus.shared.leftovers import LeftoverCleanup, TrailEntry

# Fake IDs only.
GUILD, USER, OTHER = 1001, 2002, 3003


def _msg(message_id: int, *, author: int = USER, channel: int = 10, **kw: Any) -> IncomingMessage:
    return IncomingMessage(
        guild_id=GUILD, channel_id=channel, message_id=message_id, author_id=author, **kw
    )


def _trail(**kw: Any) -> tuple[MessageTrail, dict[str, float]]:
    clock = {"t": 1000.0}
    return MessageTrail(clock=lambda: clock["t"], **kw), clock


def test_records_ids_across_channels_oldest_first() -> None:
    trail, _ = _trail()
    trail.record(_msg(1, channel=10, content="scam text"))
    trail.record(_msg(2, channel=20, content="."))
    assert trail.recent(GUILD, USER) == [TrailEntry(10, 1), TrailEntry(20, 2)]
    assert trail.recent(GUILD, OTHER) == []
    assert trail.recent(9999, USER) == []


def test_keeps_ids_only_never_content() -> None:
    trail, _ = _trail()
    trail.record(_msg(1, content="do not keep me"))
    assert [f.name for f in dataclasses.fields(TrailEntry)] == ["channel_id", "message_id"]
    assert "do not keep me" not in repr(trail._rows)


def test_bots_and_webhooks_are_ignored() -> None:
    trail, _ = _trail()
    trail.record(_msg(1, is_bot=True))
    trail.record(_msg(2, is_webhook=True))
    assert trail.recent(GUILD, USER) == []
    assert len(trail) == 0


def test_entries_expire_after_the_ttl() -> None:
    trail, clock = _trail(ttl_seconds=300)
    trail.record(_msg(1))
    clock["t"] += 200
    trail.record(_msg(2))
    clock["t"] += 150  # message 1 is 350 s old, message 2 is 150 s old
    assert trail.recent(GUILD, USER) == [TrailEntry(10, 2)]


def test_expired_authors_are_dropped_on_the_next_record() -> None:
    trail, clock = _trail(ttl_seconds=300)
    trail.record(_msg(1, author=OTHER))
    clock["t"] += 301
    trail.record(_msg(2))
    assert len(trail) == 1
    assert (GUILD, OTHER) not in trail._rows


def test_per_author_cap_drops_the_oldest() -> None:
    trail, _ = _trail(per_author=3)
    for message_id in range(1, 6):
        trail.record(_msg(message_id))
    assert [e.message_id for e in trail.recent(GUILD, USER)] == [3, 4, 5]
    assert len(trail) == 3


def test_total_cap_evicts_the_least_recently_active_author_first() -> None:
    trail, _ = _trail(max_entries=3)
    trail.record(_msg(1, author=OTHER))
    trail.record(_msg(2))
    trail.record(_msg(3, author=OTHER))
    trail.record(_msg(4))  # USER is now the most recent author: OTHER loses message 1
    assert len(trail) == 3
    assert [e.message_id for e in trail.recent(GUILD, OTHER)] == [3]
    trail.record(_msg(5, author=4004))  # OTHER is least recently active: it goes
    assert len(trail) == 3
    assert trail.recent(GUILD, OTHER) == []
    assert [e.message_id for e in trail.recent(GUILD, USER)] == [2, 4]
    assert [e.message_id for e in trail.recent(GUILD, 4004)] == [5]


def test_kill_switch_builds_no_trail_and_no_cleanup() -> None:
    assert Settings(_env_file=None).mod_leftover_cleanup is True  # type: ignore[call-arg]
    off = Settings(_env_file=None, mod_leftover_cleanup=False)  # type: ignore[call-arg]
    assert build_trail(off.mod_leftover_cleanup) == (None, None)
    trail, cleanup = build_trail(True)
    assert isinstance(trail, MessageTrail)
    assert isinstance(cleanup, LeftoverCleanup)


async def test_gateway_records_every_human_message_before_scanning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trail, _ = _trail()
    gateway = GatewayService(
        Settings(_env_file=None),  # type: ignore[call-arg]
        MagicMock(),
        MagicMock(),
        MagicMock(),
        trail=trail,
    )
    scanned: list[IncomingMessage] = []

    async def _scan(msg: IncomingMessage, *, trigger: str) -> None:
        scanned.append(msg)

    gateway._scan = _scan  # type: ignore[method-assign]
    text_only = _msg(7, channel=20, content=".")
    monkeypatch.setattr(gateway_bot, "to_incoming", lambda _event: text_only)
    await gateway.on_message(MagicMock())
    assert trail.recent(GUILD, USER) == [TrailEntry(20, 7)]
    assert scanned == [text_only]
