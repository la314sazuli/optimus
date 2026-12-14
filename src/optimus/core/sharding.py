"""Discord gateway sharding: parse the shard-id spec and build hikari's start kwargs.

Validation of how ``shard_count`` and ``shard_ids`` relate lives in
:class:`~optimus.core.config.Settings`; this module has no other dependencies so
the settings module can import it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from optimus.core.config import Settings


def parse_shard_ids(raw: str) -> tuple[int, ...]:
    """Parse a shard-id spec into a sorted, de-duplicated tuple.

    Accepts comma-separated ids and inclusive ranges, e.g. ``"0,1,2"`` or
    ``"0-3"`` or ``"0-1,4,6-7"``. Whitespace is ignored. Ids are non-negative
    (a leading ``-`` is read as a range separator); an inverted range
    (``"3-1"``) raises :class:`ValueError`.
    """
    ids: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            lo_str, _, hi_str = token.partition("-")
            lo, hi = int(lo_str.strip()), int(hi_str.strip())
            if lo > hi:
                raise ValueError(f"inverted shard-id range: {token!r}")
            ids.update(range(lo, hi + 1))
        else:
            ids.add(int(token))
    return tuple(sorted(ids))


def shard_start_kwargs(settings: Settings) -> dict[str, object]:
    """Build the sharding kwargs for :meth:`hikari.GatewayBot.start`.

    Returns an empty dict when neither setting is configured so hikari keeps its
    automatic single-process behavior (zero change for small deployments). When
    ``shard_count`` is set the whole fleet agrees on the total; when
    ``shard_ids`` is also set this replica runs only that subset, enabling one
    process per shard subset. Validation of the relationship between the two
    lives in :class:`~optimus.core.config.Settings`.
    """
    kwargs: dict[str, object] = {}
    if settings.shard_count is not None:
        kwargs["shard_count"] = settings.shard_count
    if settings.shard_ids is not None:
        kwargs["shard_ids"] = list(settings.shard_ids)
    return kwargs
