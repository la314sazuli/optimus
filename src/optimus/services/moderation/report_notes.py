"""The ``Action:`` line of a review card: what enforcement did, and why.

The report doubles as the guild's status feed, so this spells out the actual
outcome rather than the intended action: a failed step, a punishment the
privilege check changed, the spread rule that fired, and the cleanup that ran
alongside.
"""

from __future__ import annotations

from enum import StrEnum

from optimus.contracts.events import Action, OcrFindings, VerdictEvent
from optimus.core.logging import get_logger
from optimus.i18n import translate
from optimus.services.moderation.settlement import banned
from optimus.services.moderation.sweep import SweepOutcome
from optimus.shared.outcomes import ActionResult
from optimus.shared.review import ReportData

_log = get_logger(__name__)

#: Discord embed field values cap at 1024 chars; leave headroom for the
#: ellipsis marker when a hostile image OCRs into a wall of text.
OCR_SUMMARY_MAX = 1000


def ocr_summary(ocr: OcrFindings | None) -> str | None:
    """Render OCR/QR risk findings into one review-card field value."""
    if ocr is None:
        return None
    parts = [f"{ocr.risk_level} (score {ocr.risk_score})"]
    if ocr.signals:
        parts.append("signals: " + ", ".join(ocr.signals))
    if ocr.lookalike_domains:
        parts.append("lookalike: " + ", ".join(ocr.lookalike_domains))
    if ocr.qr_urls:
        # Wrap in backticks so Discord never auto-links a scam URL on the card.
        parts.append("QR: " + ", ".join(f"`{url}`" for url in ocr.qr_urls))
    summary = " | ".join(parts)
    if len(summary) > OCR_SUMMARY_MAX:
        summary = summary[:OCR_SUMMARY_MAX] + "…"
    return summary


class Boundary(StrEnum):
    """What the privilege check did to a punitive action, shown on the card."""

    #: The uploader had already left; banned by user id anyway.
    DEPARTED_BANNED = "departed_banned"
    #: The uploader is not a member because they are banned already.
    ALREADY_BANNED = "already_banned"
    #: The uploader had already left; timeout/kick cannot apply to a non-member.
    DEPARTED = "departed"
    #: The uploader's roles could not be read, so nothing punitive ran.
    UNVERIFIED = "unverified"
    #: Refused outright: the uploader owns the server.
    REFUSED_GUILD_OWNER = "refused_guild_owner"
    #: Refused outright: the uploader has Administrator.
    REFUSED_ADMINISTRATOR = "refused_administrator"
    #: Refused outright: the uploader's top role is at or above the bot's
    #: (moderators, and most bots and apps, which get their own role).
    REFUSED_ROLE_HIERARCHY = "refused_role_hierarchy"
    #: Refused outright: the message is the bot's own.
    REFUSED_SELF = "refused_self"


def refused(event: VerdictEvent, reason: str, action: Action) -> Boundary | None:
    """Log a punishment the privilege check refused; the card says why too.

    Before this, a refusal only bumped a metric and the card read a bare
    ``report_only``, which looked like the configured policy was ignored.
    """
    _log.info(
        "moderation_punitive_refused",
        guild_id=event.guild_id,
        message_id=event.message_id,
        uploader_id=event.uploader_id,
        action=action.value,
        reason=reason,
        confirmed=event.confirmed_by is not None,
    )
    try:
        return Boundary(f"refused_{reason}")
    except ValueError:
        return None


def action_note(
    action: Action,
    result: ActionResult,
    locale: str,
    *,
    boundary: Boundary | None = None,
    intended: Action | None = None,
    spread: int = 0,
    spread_minutes: int = 1,
    corroborated: bool = False,
    swept: SweepOutcome | None = None,
    cleared: int = 0,
) -> str:
    """Build the card's ``Action:`` text for one enforcement result."""
    note = action.value if result.success else f"{action.value} (failed: {result.detail})"
    if boundary is Boundary.DEPARTED_BANNED and not banned(result):
        # "banned by user ID" next to a failed ban told moderators the
        # opposite of what happened; the failure text says it alone.
        boundary = None
    if boundary is not None:
        # Say why the configured punishment did or did not happen, instead
        # of a bare "delete" that reads like the policy was ignored.
        why = translate(
            f"report.boundary_{boundary.value}", locale, action=(intended or action).value
        )
        note = f"{note} — {why}"
    if spread:
        # Say why a near match was acted on: the confidence on the card
        # is unchanged, so without this it reads like the bar was ignored.
        why = translate("report.spread_channels", locale, channels=spread, minutes=spread_minutes)
        note = f"{note} — {why}"
    if corroborated:
        # Same reason as the spread note: the hash score shown is below the
        # auto-act bar, so say it was the match and the scan together.
        note = f"{note} — {translate('report.match_and_risk', locale)}"
    if swept is not None and swept.touched:
        # Make the cross-channel cleanup visible to moderators: without it
        # the card reports one deletion while the sweep quietly removed a
        # campaign spanning a dozen channels.
        extra = f"purged {swept.deleted} more in {swept.channels} channels"
        if swept.failed:
            extra += f", {swept.failed} unreachable"
        if swept.harvested:
            extra += f", +{len(swept.harvested)} hashes blocklisted"
        note = f"{note} — {extra}"
    if cleared:
        note = f"{note} — cleared {cleared} other report(s) from this uploader"
    return note


def leftovers_note(data: ReportData, count: int, locale: str) -> str:
    """``data``'s ``Action:`` text plus "cleared N leftover messages" after a ban.

    The ban cleanup (:mod:`optimus.shared.leftovers`) finishes about half a
    minute after the card is posted, so its count is appended to the card then,
    the same way the sweep's "purged N more" note is shown.
    """
    note = translate("report.leftovers_cleared", locale, count=count)
    return f"{data.action_taken} — {note}" if data.action_taken else note
