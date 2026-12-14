"""Per-key async locks that drop their entry once nobody holds or waits on them."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field


@dataclass(slots=True)
class KeyedLock:
    """A per-key lock plus how many callers hold or await it."""

    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


@contextlib.asynccontextmanager
async def keyed_lock(
    locks: dict[tuple[int, int], KeyedLock], key: tuple[int, int]
) -> AsyncIterator[None]:
    """Serialise work per key: card posting per message, verdicts per uploader.

    Without the card lock, two images of one post finishing together
    would both see "no card yet" and post two. Keyed rather than global
    so one busy campaign does not queue every other server behind it. The
    lock entry is dropped once nobody holds or waits on it.
    """
    entry = locks.setdefault(key, KeyedLock())
    entry.users += 1
    try:
        async with entry.lock:
            yield
    finally:
        # Counted rather than ``lock.locked()``: right after a release the
        # lock reads unlocked while a waiter is still about to take it, and
        # dropping the entry then would hand a newcomer a second lock.
        entry.users -= 1
        if entry.users == 0:
            del locks[key]
