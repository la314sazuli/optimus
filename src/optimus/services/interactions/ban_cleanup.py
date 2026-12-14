"""The review card's Ban button: clean up what Discord's ban purge missed.

The automatic ban path schedules this from the moderation coordinator; a
moderator's Ban uploader press schedules it from here, on the same
:class:`~optimus.shared.leftovers.LeftoverCleanup` (so one rate budget and one
cleanup per user). When something was deleted, the card gets a line saying so.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from optimus.i18n import translate
from optimus.services.interactions.card_fold import note_on_card
from optimus.shared.leftovers import LeftoverCleanup


@dataclass(frozen=True, slots=True)
class BanCleanup:
    """One landed ban from the review card, and where that card is."""

    guild_id: int
    user_id: int
    purge_seconds: int
    #: The card to report on; ``None`` when unknown (the count is then only logged).
    card_channel_id: int | None = None
    card_message_id: int | None = None
    locale: str = "en"


@runtime_checkable
class LeftoverSink(Protocol):
    """Deps that can clean up after a ban; ones without a trail simply lack it."""

    def clear_leftovers(self, ban: BanCleanup) -> None: ...


def ban_on_card(
    guild_id: int,
    user_id: int,
    purge_seconds: int,
    config: Mapping[str, Any],
    card_message_id: int | None,
) -> BanCleanup:
    """The cleanup for a Ban uploader press, reported on the card in the review channel."""
    return BanCleanup(
        guild_id,
        user_id,
        purge_seconds,
        card_channel_id=config.get("review_channel"),
        card_message_id=card_message_id,
        locale=str(config.get("locale") or "en"),
    )


def schedule_ban_cleanup(leftovers: LeftoverCleanup, rest: Any, ban: BanCleanup) -> None:
    """Start the delayed cleanup for ``ban``; a no-op when the purge is off."""
    channel_id, message_id = ban.card_channel_id, ban.card_message_id

    async def noted(count: int) -> None:
        if rest is None or channel_id is None or message_id is None:
            return
        note = translate("report.leftovers_cleared", ban.locale, count=count)
        await note_on_card(rest, channel_id, message_id, note)

    leftovers.schedule(ban.guild_id, ban.user_id, purge_seconds=ban.purge_seconds, on_cleared=noted)
