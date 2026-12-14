"""Delete the messages a banned user posted that Discord's ban purge missed.

A ban carries ``delete_message_seconds`` (``ban_purge_hours``), but Discord runs
that purge asynchronously: a message the user sent a second or two before the
ban, often a short text in another channel, can be stored after the purge has
already passed. The campaign sweep cannot help, because it only knows image
posts recorded as detections.

The gateway therefore keeps a short, IDs-only trail of recent messages per
author (:mod:`optimus.services.gateway.message_trail`). After a ban lands,
:class:`LeftoverCleanup` reads that trail twice, shortly after the ban and again
a little later to catch messages still in flight, and deletes what is left
inside the purge window. It is bounded per ban, and it only runs in the process
that holds the trail (simple mode). Moderation and interactions both trigger it,
which is why it lives here rather than in either service.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from optimus.core.logging import get_logger

_log = get_logger(__name__)

#: Discord snowflakes count milliseconds from 2015-01-01T00:00:00Z.
_DISCORD_EPOCH_MS = 1_420_070_400_000
#: Seconds after the ban for each pass: one soon, one for messages in flight.
CLEANUP_DELAYS: tuple[float, ...] = (5.0, 30.0)
#: Most deletes one ban may cause (deleted or gone; a failed one is retried).
MAX_DELETES_PER_BAN = 25


class LeftoverOutcome(StrEnum):
    """What one leftover delete did."""

    DELETED = "deleted"  #: it was still up and is gone now; counted on the card
    GONE = "gone"  #: already deleted (Discord's purge got there first)
    FAILED = "failed"  #: not done (no rate token, REST error); a later pass retries


#: ``(guild_id, channel_id, message_id) -> outcome``.
DeleteLeftover = Callable[[int, int, int], Awaitable[LeftoverOutcome]]
#: Called once with the number of messages deleted, when it is above zero.
OnCleared = Callable[[int], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class TrailEntry:
    """One recent message of an author: where it is, nothing about what it says."""

    channel_id: int
    message_id: int


class TrailReader(Protocol):
    """Read side of the gateway's recent-message trail."""

    def recent(self, guild_id: int, author_id: int) -> list[TrailEntry]: ...


def created_at(message_id: int) -> float:
    """Unix time a Discord message was created, read from its snowflake."""
    return ((message_id >> 22) + _DISCORD_EPOCH_MS) / 1000


class LeftoverCleanup:
    """Schedule the delayed post-ban deletes of one process."""

    def __init__(
        self,
        trail: TrailReader,
        delete: DeleteLeftover | None = None,
        *,
        delays: tuple[float, ...] = CLEANUP_DELAYS,
        max_deletes: int = MAX_DELETES_PER_BAN,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._trail = trail
        self._delete = delete
        self._delays = delays
        self._max = max_deletes
        self._sleep = sleep
        self._clock = clock
        self._tasks: set[asyncio.Task[int]] = set()
        #: ``(guild, user)`` pairs with a cleanup under way, so the automatic
        #: ban and a moderator's Ban button never clean up the same user twice.
        self._active: set[tuple[int, int]] = set()

    def use_delete(self, delete: DeleteLeftover) -> None:
        """Set the delete once it exists: the moderation executor is built after the trail."""
        self._delete = delete

    def schedule(
        self,
        guild_id: int,
        user_id: int,
        *,
        purge_seconds: int,
        skip: Iterable[int] = (),
        on_cleared: OnCleared | None = None,
    ) -> asyncio.Task[int] | None:
        """Start the cleanup for one landed ban; ``None`` when the purge is off.

        ``skip`` holds message ids already handled (the detected post).
        """
        key = (guild_id, user_id)
        if purge_seconds <= 0 or key in self._active or self._delete is None:
            return None
        self._active.add(key)
        task = asyncio.create_task(
            self.run(guild_id, user_id, purge_seconds, frozenset(skip), on_cleared)
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        task.add_done_callback(lambda _: self._active.discard(key))
        return task

    async def run(
        self,
        guild_id: int,
        user_id: int,
        purge_seconds: int,
        skip: frozenset[int],
        on_cleared: OnCleared | None,
    ) -> int:
        """Every pass, then report; returns how many messages were deleted."""
        seen: set[int] = set(skip)
        attempts = deleted = 0
        for delay in self._delays:
            await self._sleep(delay)
            oldest = self._clock() - purge_seconds
            for entry in self._trail.recent(guild_id, user_id):
                if entry.message_id in seen or created_at(entry.message_id) < oldest:
                    continue
                if attempts >= self._max:
                    break
                outcome = await self._delete_one(guild_id, entry)
                if outcome is LeftoverOutcome.FAILED:
                    continue  # not seen, not counted: a later pass, if any, retries it
                seen.add(entry.message_id)
                attempts += 1
                deleted += outcome is LeftoverOutcome.DELETED
        _log.info(
            "ban_leftovers_cleared",
            guild_id=guild_id,
            user_id=user_id,
            deleted=deleted,
            attempted=attempts,
        )
        if deleted and on_cleared is not None:
            try:
                await on_cleared(deleted)
            except Exception as exc:  # a card edit must never fail the cleanup
                _log.warning("ban_leftovers_report_failed", guild_id=guild_id, error=repr(exc))
        return deleted

    async def _delete_one(self, guild_id: int, entry: TrailEntry) -> LeftoverOutcome:
        if self._delete is None:
            return LeftoverOutcome.FAILED
        try:
            return await self._delete(guild_id, entry.channel_id, entry.message_id)
        except Exception as exc:  # the executor reports, never raises; belt and braces
            _log.warning("ban_leftover_delete_failed", guild_id=guild_id, error=type(exc).__name__)
            return LeftoverOutcome.FAILED

    async def aclose(self) -> None:
        """Cancel the cleanups still waiting, so shutdown leaves no task behind."""
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def with_delete(cleanup: LeftoverCleanup | None, delete: DeleteLeftover) -> LeftoverCleanup | None:
    """``cleanup`` with ``delete`` installed; ``None`` (no trail, or switched off) stays."""
    if cleanup is not None:
        cleanup.use_delete(delete)
    return cleanup
