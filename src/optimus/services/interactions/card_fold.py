"""Folding a review card once it is decided, and adding later lines to a folded card.

A decided card keeps its title and link and loses its buttons (see
:func:`fold_card`). Work that finishes after the decision, such as the post-ban
cleanup, appends its line the same way through :func:`note_on_card`.
"""

from __future__ import annotations

from typing import Any

from optimus.core.logging import get_logger
from optimus.shared.review import build_folded_embed

_log = get_logger(__name__)


async def fold_card(interaction: Any, card_note: str, log_context: dict[str, Any]) -> None:
    """Collapse the review card to its title plus who decided what, without buttons.

    The card lives in the shared review channel, so the folded line is what
    tells the *other* moderators the report is dealt with, and removing the
    buttons keeps a settled card from being acted on twice. A misclick is
    corrected by reopening the card with ``/queue detection:<number>``.
    Best-effort: any REST failure (card deleted, missing permission) is
    logged without failing the interaction -- the decision is already saved.
    """
    card = getattr(interaction, "message", None)
    if card is None:  # pragma: no cover - slash commands have no source message
        return
    try:
        await card.edit(content=None, embeds=[folded_card_embed(card, card_note)], components=[])
    except Exception:
        _log.warning("card_fold_failed", **log_context)


def folded_card_embed(card: Any, card_note: str) -> Any:
    """The folded embed for ``card`` after a decision described by ``card_note``.

    Keeps the card's title (number, verdict, image count) and its link to the
    scanned message. A card that is already folded -- two moderators pressing
    at once -- keeps its text and gains the second line, so neither decision
    disappears from the channel.
    """
    embeds = list(getattr(card, "embeds", None) or [])
    first = embeds[0] if embeds else None
    title = getattr(first, "title", None)
    url = getattr(first, "url", None)
    if title is None and first is not None and getattr(first, "description", None):
        body = str(first.description)
        if card_note not in body:
            body = f"{body}\n{card_note}"
        return build_folded_embed(None, body, url)
    return build_folded_embed(title, card_note, url)


async def note_on_card(rest: Any, channel_id: int, message_id: int, note: str) -> None:
    """Append ``note`` to the card ``message_id`` in ``channel_id``, keeping what it says.

    Raises on a REST failure; the caller decides whether that matters.
    """
    card = await rest.fetch_message(channel_id, message_id)
    await rest.edit_message(channel_id, message_id, embeds=[folded_card_embed(card, note)])
