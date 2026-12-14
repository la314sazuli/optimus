"""A short, IDs-only memory of who posted what where, for the post-ban cleanup.

The gateway sees every guild message. For each one from a human it records
``(guild, author, channel, message id)`` and a monotonic timestamp -- never the
content -- so that after a ban :class:`~optimus.shared.leftovers.LeftoverCleanup`
can delete the messages Discord's asynchronous ban purge missed, including
text-only posts in channels with no detection at all.

The trail is bounded three ways: entries expire after ``ttl_seconds`` (five
minutes), each author keeps at most ``per_author`` recent messages, and the
whole trail at most ``max_entries``; past that the least recently active
authors lose their oldest entries first. It lives in memory only (no database,
no migration) and is lost on restart, which is fine for a five-minute window.
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from collections.abc import Callable

from optimus.services.gateway.extract import IncomingMessage
from optimus.shared.leftovers import LeftoverCleanup, TrailEntry

TTL_SECONDS = 300.0
PER_AUTHOR = 20
MAX_ENTRIES = 50_000

#: ``(channel_id, message_id, monotonic time recorded)``.
_Row = tuple[int, int, float]


class MessageTrail:
    """Bounded in-memory trail of recent message ids per ``(guild, author)``."""

    def __init__(
        self,
        *,
        ttl_seconds: float = TTL_SECONDS,
        per_author: int = PER_AUTHOR,
        max_entries: int = MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._per_author = per_author
        self._max = max_entries
        self._clock = clock
        #: Least recently active author first, so eviction and expiry pop the front.
        self._rows: OrderedDict[tuple[int, int], deque[_Row]] = OrderedDict()
        self._size = 0

    def __len__(self) -> int:
        return self._size

    def record(self, msg: IncomingMessage) -> None:
        """Remember one message; bot and webhook posts are ignored."""
        if msg.is_bot or msg.is_webhook:
            return
        now = self._clock()
        key = (msg.guild_id, msg.author_id)
        rows = self._rows.get(key)
        if rows is None:
            rows = self._rows[key] = deque()
        else:
            self._rows.move_to_end(key)
        if len(rows) >= self._per_author:
            rows.popleft()
            self._size -= 1
        rows.append((msg.channel_id, msg.message_id, now))
        self._size += 1
        self._expire(now)
        self._evict()

    def recent(self, guild_id: int, author_id: int) -> list[TrailEntry]:
        """The author's unexpired messages in ``guild_id``, oldest first."""
        rows = self._rows.get((guild_id, author_id))
        if not rows:
            return []
        cutoff = self._clock() - self._ttl
        return [TrailEntry(c, m) for c, m, at in rows if at >= cutoff]

    def _expire(self, now: float) -> None:
        # Authors are ordered by last activity, so stale rows sit at the front:
        # trim them and stop at the first author who still has a live row.
        cutoff = now - self._ttl
        while self._rows:
            key, rows = next(iter(self._rows.items()))
            while rows and rows[0][2] < cutoff:
                rows.popleft()
                self._size -= 1
            if rows:
                return
            del self._rows[key]

    def _evict(self) -> None:
        while self._size > self._max:
            key, rows = next(iter(self._rows.items()))
            rows.popleft()
            self._size -= 1
            if not rows:
                del self._rows[key]


def build_trail(enabled: bool) -> tuple[MessageTrail | None, LeftoverCleanup | None]:
    """The trail and its cleanup for the process that runs the gateway.

    Both ``None`` when ``OPTIMUS_MOD_LEFTOVER_CLEANUP`` is off: nothing is
    recorded and no ban schedules a cleanup.
    """
    if not enabled:
        return None, None
    trail = MessageTrail()
    return trail, LeftoverCleanup(trail)
