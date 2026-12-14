"""hikari runtime for slash commands and component interactions.

This is the thin, side-effecting shell around the pure handlers in
:mod:`.handlers`. It:

* turns a hikari interaction into a gateway-agnostic
  :class:`~optimus.services.interactions.handlers.InteractionContext` (resolving
  the invoker's *effective* permissions server-side);
* implements :class:`~optimus.services.interactions.handlers.InteractionDeps`
  against per-request database sessions, Redis, and the global hash service;
* renders every handler result as an **ephemeral** response, mapping the
  machine-readable rejection reason to a localized i18n string.

All database work runs inside a fresh :func:`session_scope` per interaction so a
handler failure rolls back cleanly and never leaks a half-applied state change.
"""

from __future__ import annotations

import contextlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import TYPE_CHECKING, Any, ClassVar

import hikari
from sqlalchemy.exc import OperationalError

from optimus.contracts.events import Action, Verdict, VerdictEvent
from optimus.core.backoff import BackoffPolicy, retry_async
from optimus.core.config import Sensitivity, Settings
from optimus.core.guild_config import GuildConfigCache, load_from_db
from optimus.core.loadstats import load_snapshot
from optimus.core.logging import correlation_context, get_correlation_id, get_logger
from optimus.core.ratelimit import RateLimit, RateLimiter
from optimus.db.engine import SessionScope
from optimus.db.models import Detection, Guild, GuildHash, GuildWhitelist
from optimus.db.repositories import (
    AppealRepository,
    DeploymentBootRepository,
    DetectionRepository,
    GlobalHashRepository,
    GlobalSubmitterRepository,
    GlobalTrustedGuildRepository,
    GuildHashRepository,
    GuildLinkRepository,
    GuildPurgeRepository,
    GuildRepository,
    ModActionRepository,
    WhitelistRepository,
    copy_hash_to_peers,
    remove_hash_from_peers,
    sync_group,
)
from optimus.globaldb.service import GlobalHashService, SubmissionDenied
from optimus.i18n import translate
from optimus.ingest.fetcher import FetchedImage, FetchError, SSRFError, fetch_image, fetch_text
from optimus.services.interactions.attachment_hash import (
    AttachmentHashes,
    FetchFn,
    hash_attachment,
)
from optimus.services.interactions.ban_cleanup import BanCleanup, schedule_ban_cleanup
from optimus.services.interactions.card_fold import fold_card
from optimus.services.interactions.commands import is_enabled
from optimus.services.interactions.handlers import (
    ChannelCreation,
    DetectionFacts,
    InteractionContext,
    InteractionResponse,
    KnownImage,
    LinkResult,
    ModerationRest,
    SetupFailure,
    handle_command,
    handle_component,
)
from optimus.services.interactions.logic import (
    MAX_IMPORT_BYTES,
    MAX_IMPORT_HASHES,
    CommandError,
    InteractionRejected,
    decode_component_id,
)
from optimus.services.interactions.review_buttons import handle_review_button
from optimus.services.interactions.review_target import review_options
from optimus.shared.explain import explain_preflight
from optimus.shared.leftovers import LeftoverCleanup
from optimus.shared.permissions import (
    AccessReport,
    ChannelInventory,
    PermissionProbe,
    build_access_report,
    preflight_delete,
    preflight_punitive,
    punitive_requirement,
)
from optimus.shared.review import (
    ReportData,
    decode_custom_id,
    stored_action_label,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from optimus.services.detection.service import DetectionService

_log = get_logger(__name__)

#: Called after ``/setup`` links a review channel for the first time in this
#: transaction, once the commit has landed. The Discord glue in
#: ``app/discord`` uses it to replay backlogged detections and to run the
#: deferred join backfill. ``None`` in unit-test paths where neither runs.
type ReviewChannelLinkedHook = Callable[[int], Awaitable[None]]

#: Discord JSON error codes that decide what ``/setup`` tells the moderator.
#: Documented at
#: https://discord.com/developers/docs/topics/opcodes-and-status-codes
_CHANNEL_ERROR_CODES: dict[int, SetupFailure] = {
    30013: SetupFailure.CHANNEL_LIMIT,  # Maximum number of guild channels (500)
    30060: SetupFailure.OVERWRITE_LIMIT,  # Maximum channel permission overwrites (1000)
    50001: SetupFailure.NO_PERMISSION,  # Missing access
    50013: SetupFailure.NO_PERMISSION,  # Missing permissions
}


def _classify_channel_error(exc: Any) -> SetupFailure:
    """Map a Discord HTTP failure onto the advice a moderator needs.

    The JSON error code is checked first because it is the only signal that
    separates "you are at the 500-channel cap" (30013) from "your mod_role
    blew the overwrite cap" (30060) -- both arrive as a plain 400. Status is
    the fallback for responses that carry no code, and a bare 400 deliberately
    does *not* become a permission complaint: telling moderators to grant
    Manage Channels when the request was malformed is what this replaces.
    """
    mapped = _CHANNEL_ERROR_CODES.get(exc.code)
    if mapped is not None:
        return mapped
    if isinstance(exc, hikari.ForbiddenError | hikari.UnauthorizedError):
        return SetupFailure.NO_PERMISSION
    if isinstance(exc, hikari.InternalServerError):
        return SetupFailure.DISCORD_DOWN
    return SetupFailure.UNKNOWN


def _default_fetch(settings: Settings) -> FetchFn:
    """Build the same bounded fetch used by the passive ingest pipeline.

    Reusing ``ingest_max_bytes``/``ingest_max_redirects`` keeps a
    command-driven hash (``/scamhash add image:``, message review) under the
    same SSRF/size guarantees as an attachment the bot observes live.
    """
    fetch = partial(
        fetch_image,
        max_bytes=settings.ingest_max_bytes,
        max_redirects=settings.ingest_max_redirects,
    )

    async def _fetch(url: str) -> FetchedImage:
        return await fetch(url)

    return _fetch


#: Per-user budgets for the rate-limited commands.
HASH_RATE = RateLimit(capacity=10.0, refill_rate=1.0 / 6.0)
#: Member scam reports: small burst, slow refill -- a member has no reason to
#: file reports faster than mods could ever look at them, and the report path
#: is open to *everyone* in the guild, so it gets a much tighter budget than
#: the moderator-only hash commands.
REPORT_RATE = RateLimit(capacity=3.0, refill_rate=1.0 / 60.0)

#: Maps a rejection reason to the i18n key for its ephemeral message. Reasons
#: whose enum value differs from the catalog suffix are remapped explicitly.
_ERROR_KEYS: dict[CommandError, str] = {
    CommandError.NO_PERMISSION: "command.no_permission",
    CommandError.COMMAND_DISABLED: "command.command_disabled",
    CommandError.GUILD_ONLY: "command.guild_only",
    CommandError.RATE_LIMITED: "command.rate_limited",
    CommandError.INVALID_HEX: "command.hash_invalid_hex",
    CommandError.IMPORT_INVALID: "command.import_invalid",
    CommandError.IMPORT_NOT_JSON: "command.import_not_json",
    CommandError.IMPORT_EMPTY: "command.import_empty",
    CommandError.IMPORT_BAD_ENTRY: "command.import_bad_entry",
    CommandError.IMPORT_TOO_LARGE: "command.import_too_large",
    CommandError.IMPORT_FILE_TOO_BIG: "command.import_file_too_big",
    CommandError.IMPORT_DOWNLOAD_FAILED: "command.import_download_failed",
    CommandError.UNKNOWN_FIELD: "command.config_unknown_field",
    CommandError.INVALID_VALUE: "command.config_invalid_value",
    CommandError.MESSAGE_NOT_FOUND: "command.reviewmsg_not_found",
    CommandError.FETCH_FAILED: "command.reviewmsg_fetch_failed",
}


def error_message(
    reason: CommandError, locale: str, params: Mapping[str, Any] | None = None
) -> str:
    """Localize a rejection reason for display to the invoker.

    ``params`` are the details the rejection carried (``InteractionRejected.params``,
    e.g. which import entry was malformed); they override the fallbacks below.
    """
    key = _ERROR_KEYS[reason]
    defaults: dict[str, Any] = {}
    if reason is CommandError.INVALID_VALUE:
        defaults["reason"] = reason.value
    if reason is CommandError.UNKNOWN_FIELD:
        defaults["field"] = "?"
    if reason is CommandError.IMPORT_TOO_LARGE:
        defaults["limit"] = MAX_IMPORT_HASHES
    if reason is CommandError.IMPORT_FILE_TOO_BIG:
        defaults["limit_kb"] = MAX_IMPORT_BYTES // 1024
    if reason is CommandError.IMPORT_BAD_ENTRY:
        defaults["entry"] = "?"
    return translate(key, locale, **{**defaults, **(params or {})})


def _detection_facts(row: Detection) -> DetectionFacts:
    return DetectionFacts(
        detection_id=row.id,
        channel_id=row.channel_id,
        message_id=row.message_id,
        attachment_id=row.attachment_id,
        uploader_id=row.uploader_id,
        hashes=row.hashes,
    )


class DbDeps:
    """:class:`InteractionDeps` over a single session, Redis, and the global service."""

    def __init__(
        self,
        session: AsyncSession,
        rate_limiter: RateLimiter,
        settings: Settings,
        *,
        appeal_cooldown_seconds: int = 3600,
        fetch: FetchFn | None = None,
        detection: DetectionService | None = None,
        rest: ModerationRest | None = None,
        probe: PermissionProbe | None = None,
        inventory: ChannelInventory | None = None,
        leftovers: LeftoverCleanup | None = None,
    ) -> None:
        self._session = session
        self._leftovers = leftovers
        self._rl = rate_limiter
        self._settings = settings
        self._appeal_cooldown = appeal_cooldown_seconds
        self._fetch = fetch or _default_fetch(settings)
        self._detection = detection
        self._rest = rest
        self._probe = probe
        self._inventory = inventory
        #: Confirmed-scam verdicts persisted in this request's transaction but
        #: not yet published to the moderation bus. :meth:`InteractionService._run`
        #: publishes these only after the transaction commits -- publishing
        #: earlier would let the moderation consumer (which opens its own DB
        #: session) act on -- and write audit rows for -- a verdict whose row
        #: can still roll back, and its writes would block on this
        #: transaction's SQLite write lock exactly like the self-deadlock this
        #: design removes.
        self.pending_verdicts: list[VerdictEvent] = []
        #: Guilds whose hash set changed in this request's transaction. The
        #: detection worker caches each guild's hash index in memory and only
        #: rebuilds it when told to, so a hash added here stays invisible to
        #: live detection until the index is invalidated -- the bug that let a
        #: scammer keep posting an image a moderator had already blocklisted.
        #: Drained by :meth:`InteractionService._run` after commit, for the
        #: same reason as ``pending_verdicts``: the rebuild reads the rows this
        #: transaction is still holding a write lock on.
        self.pending_index_invalidations: set[int] = set()
        #: Linked servers per guild, looked up once per interaction: a large
        #: /scamhash import copies every entry and would otherwise query the
        #: link for each one.
        self._link_peers: dict[int, list[int]] = {}
        #: Guilds whose scan-policy config changed in this request's
        #: transaction. :class:`optimus.core.guild_config.GuildConfigCache`
        #: keeps a 300s Redis-backed snapshot of ``sensitivity``, ``safe_mode``,
        #: ``optin_scan_bots``, and the ignored-channel/role/trusted-user sets;
        #: without an invalidation on write, ``/config set safe_mode true``
        #: takes up to 5 minutes to actually take effect for the gateway's
        #: ``should_scan`` check -- "turn on policies first" not doing anything
        #: for five minutes is the same class of bug as the review channel
        #: cache. Drained by :meth:`InteractionService._run` after commit for
        #: the same reason as the hash index above.
        self.pending_scan_policy_invalidations: set[int] = set()
        #: Guilds that just had a review channel linked for the first time in
        #: this request's transaction. Drained after commit into the setup
        #: hook so backlog replay and any deferred join backfill run without
        #: contending on the write lock -- both are network-heavy paths that
        #: also want to *read* the row this transaction is still holding open.
        self.pending_review_channel_linked: set[int] = set()

    async def add_guild_hash(self, guild_id: int, gh: GuildHash) -> GuildHash:
        # Idempotent per server: the id is derived from the image, so adding an
        # image this server already lists (/scamhash add twice, Confirm scam on
        # a known image, a re-import) returns the existing row -- keeping its
        # original attribution -- instead of failing the insert.
        repo = GuildHashRepository(self._session, guild_id)
        existing = await repo.get(gh.hash_id)
        if existing is not None:
            return existing
        stored = await repo.add(gh)
        self.pending_index_invalidations.add(guild_id)
        await self._copy_to_linked(guild_id, stored)
        return stored

    async def _peers(self, guild_id: int) -> list[int]:
        if guild_id not in self._link_peers:
            self._link_peers[guild_id] = await GuildLinkRepository(self._session).peers(guild_id)
        return self._link_peers[guild_id]

    async def _copy_to_linked(self, guild_id: int, gh: GuildHash) -> None:
        """Mirror a new entry to linked servers; their indexes reload after commit."""
        peers = await self._peers(guild_id)
        if peers:
            self.pending_index_invalidations.update(
                await copy_hash_to_peers(self._session, guild_id, gh, peers=peers)
            )

    async def known_image(self, guild_id: int, hashes: AttachmentHashes) -> KnownImage:
        # The scanner's own test on this server's blocklist: the same image, or
        # a copy it acts on by itself (SCAM at or above the auto-action bar). A
        # weaker match only gets a card, so the copy is stored and the next
        # upload is exact. /scamhash add lifts the whitelist before asking.
        from optimus.contracts.events import Verdict
        from optimus.services.detection.index import HashIndex, KnownHash, _mirror_dict
        from optimus.services.detection.matcher import match

        rows = {
            r.hash_id: r for r in await GuildHashRepository(self._session, guild_id).list_active()
        }
        exact = rows.get(f"{hashes.phash:016x}")
        if exact is not None:
            return KnownImage(entry=exact, exact=True)
        if not rows:
            return KnownImage()
        guild = await GuildRepository(self._session).get(guild_id)
        sensitivity = (
            Sensitivity(guild.sensitivity)
            if guild is not None
            else self._settings.sensitivity_default
        )
        index = HashIndex(
            [
                KnownHash(
                    hash_id=r.hash_id,
                    phash=r.phash,
                    dhash=r.dhash,
                    whash=r.whash,
                    ahash=r.ahash,
                    source="guild",
                    mirror=_mirror_dict(r.mphash, r.mdhash, r.mwhash, r.mahash),
                )
                for r in rows.values()
            ]
        )
        outcome = match(
            {
                "phash": hashes.phash,
                "dhash": hashes.dhash,
                "whash": hashes.whash,
                "ahash": hashes.ahash,
            },
            guild_index=index,
            global_index=HashIndex([]),
            whitelist=[],
            sensitivity=sensitivity,
        )
        acts = outcome.confidence >= self._settings.mod_auto_act_threshold
        if outcome.verdict is Verdict.SCAM and acts and outcome.matched_hash_id in rows:
            return KnownImage(entry=rows[outcome.matched_hash_id])
        return KnownImage()

    async def remove_guild_hash(self, guild_id: int, hash_id: str) -> int:
        removed = await GuildHashRepository(self._session, guild_id).remove(hash_id)
        if removed:
            self.pending_index_invalidations.add(guild_id)
        # Linked servers keep one list: the entry goes from all of them, even
        # if this server had already lost its own copy.
        self.pending_index_invalidations.update(
            await remove_hash_from_peers(
                self._session, guild_id, hash_id, peers=await self._peers(guild_id)
            )
        )
        return removed

    async def list_guild_hashes(self, guild_id: int) -> list[GuildHash]:
        return list(await GuildHashRepository(self._session, guild_id).list_active())

    async def add_whitelist(self, guild_id: int, entry: GuildWhitelist) -> GuildWhitelist:
        return await WhitelistRepository(self._session, guild_id).add(entry)

    async def list_whitelist(self, guild_id: int) -> list[GuildWhitelist]:
        return list(await WhitelistRepository(self._session, guild_id).list())

    async def remove_whitelist(self, guild_id: int, entry_ids: Sequence[int]) -> int:
        # The scanner reads the whitelist from the database for every image,
        # so a removal takes effect on the next upload; no cache to drop.
        return await WhitelistRepository(self._session, guild_id).remove(entry_ids)

    def auto_act_threshold(self) -> float:
        return self._settings.mod_auto_act_threshold

    async def get_config(self, guild_id: int) -> dict[str, Any]:
        guild = await GuildRepository(self._session).get(guild_id)
        if guild is None:
            return {}
        return {
            "sensitivity": guild.sensitivity,
            "action_policy": guild.action_policy,
            "mod_queue_threshold": guild.mod_queue_threshold,
            "retention_days": guild.retention_days,
            "locale": guild.locale,
            "safe_mode": guild.safe_mode,
            # Keyed as "review_channel" (not the DB column's "review_channel_id")
            # so this dict's keys always match the field names /config set
            # accepts -- the DB column name is an internal storage detail and
            # must not leak into the user-facing config surface.
            "review_channel": guild.review_channel_id,
            "ban_purge_hours": guild.ban_purge_hours,
            "optin_global_db": guild.optin_global_db,
            "optin_scan_bots": guild.optin_scan_bots,
        }

    #: Maps a /config set field name to the Guild ORM attribute it actually
    #: writes, for the one field where they differ. "review_channel" is the
    #: command-facing name (matches validate_config_set and get_config's dict
    #: key); Guild's mapped column is "review_channel_id". Every other field
    #: name is identical to its column name and needs no entry here.
    _FIELD_TO_COLUMN: ClassVar[dict[str, str]] = {"review_channel": "review_channel_id"}

    #: The subset of ``_FIELD_TO_COLUMN`` inputs (plus every field that maps
    #: 1:1 with a column) whose value is baked into the scan-policy snapshot
    #: cached by :class:`optimus.core.guild_config.GuildConfigCache`. A write
    #: to any of these has to invalidate the cache post-commit or
    #: ``should_scan`` keeps returning the pre-write answer for up to five
    #: minutes. Kept in one place next to the mapping so a future config
    #: field that lands in the snapshot has an obvious home to be added to.
    _SCAN_POLICY_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"sensitivity", "safe_mode", "optin_scan_bots"}
    )

    async def set_config_field(self, guild_id: int, field: str, value: Any) -> None:
        repo = GuildRepository(self._session)
        guild = await repo.get_or_create(guild_id)
        column = self._FIELD_TO_COLUMN.get(field, field)
        # setattr on a mismatched/unmapped name fails silently (it just sets a
        # plain Python attribute with no ORM tracking, discarded on flush) --
        # exactly how "review_channel" broke before _FIELD_TO_COLUMN existed.
        # Guard against that class of bug recurring for any future field.
        if column not in Guild.__table__.columns:
            raise AttributeError(
                f"set_config_field: {field!r} (column {column!r}) is not a mapped "
                "Guild column -- add an entry to _FIELD_TO_COLUMN if the command "
                "field name intentionally differs from the column name."
            )
        # Queue a scan-policy cache invalidation only when the field is one
        # the snapshot actually holds. ``review_channel`` and
        # ``mod_queue_threshold``, for instance, do not live in that snapshot
        # -- the moderation coordinator reads them straight from the DB per
        # verdict -- so invalidating on those would just churn Redis.
        first_review_channel_link = (
            field == "review_channel" and value is not None and guild.review_channel_id is None
        )
        setattr(guild, column, value)
        await self._session.flush()
        if field in self._SCAN_POLICY_FIELDS:
            self.pending_scan_policy_invalidations.add(guild_id)
        if first_review_channel_link:
            # First transition from "no review channel" to "linked": drive the
            # /setup hook (backlog replay + deferred join backfill) after the
            # transaction commits.
            self.pending_review_channel_linked.add(guild_id)

    async def has_pending_scan(self, guild_id: int) -> bool:
        """Are there unreported detections queued from before ``/setup`` linked a channel?

        Bounded to the same 3-day window as the ``/setup`` replay so
        ``/config view`` and the replay agree on what "pending" means: an
        older detection that the replay would not post is not called
        "pending" here either. Cheap COUNT with the composite index.
        """
        since = datetime.now(UTC) - timedelta(days=3)
        return (
            await DetectionRepository(self._session, guild_id).count_unreported_since(since)
        ) > 0

    async def open_queue(self, guild_id: int, *, limit: int) -> dict[str, Any]:
        """The open review backlog for ``/queue``: capped page plus a true total.

        Returns the raw facts and lets the handler render them, so the age
        arithmetic and locale formatting stay out of the data layer.
        """
        repo = DetectionRepository(self._session, guild_id)
        rows, total = await repo.list_open(limit=limit)
        now = datetime.now(UTC)
        return {
            "total": total,
            "rows": [
                {
                    "detection_id": int(row["detection_id"]),
                    "channel_id": int(row["channel_id"]),
                    "message_id": int(row["message_id"]),
                    "uploader_id": int(row["uploader_id"]),
                    "verdict": row["verdict"],
                    "images": int(row["images"]),
                    # aiosqlite strips tzinfo on round-trip, so re-attach UTC
                    # before subtracting rather than trusting what came back.
                    "age_seconds": max(
                        0.0,
                        (now - row["created_at"].replace(tzinfo=UTC)).total_seconds(),
                    ),
                }
                for row in rows
            ],
        }

    async def stats_summary(self, guild_id: int) -> dict[str, Any]:
        now = datetime.now(UTC)
        detections = await DetectionRepository(self._session, guild_id).count_in_window(
            now - timedelta(hours=24), now
        )
        boot = await DeploymentBootRepository(self._session).summary()
        first_boot = (
            boot.first_boot_at.date().isoformat() if boot.first_boot_at is not None else "unknown"
        )
        # Pipeline load rides along in the same call so /stats stays one
        # round-trip. It is process-wide rather than guild-scoped (see
        # optimus.core.loadstats) and involves no I/O -- just a read of the
        # in-process Prometheus registry -- so it cannot slow the command
        # down or hold the session's transaction open.
        load = load_snapshot()
        return {
            "detections": detections,
            "hours": 24,
            "boots": boot.boots,
            "first_boot": first_boot,
            "scanned": load.scanned,
            "queued": load.queued,
            "skipped": load.skipped,
            "rejected": load.rejected,
            "rate_limited": load.rate_limited,
            "dropped": load.dropped,
            "duplicates": load.duplicates,
        }

    async def purge_guild(self, guild_id: int) -> int:
        return await GuildPurgeRepository(self._session, guild_id).purge()

    async def detection_belongs_to(self, guild_id: int, detection_id: int, user_id: int) -> bool:
        return await DetectionRepository(self._session, guild_id).belongs_to(detection_id, user_id)

    async def open_appeal(self, guild_id: int, detection_id: int, user_id: int) -> int:
        appeal = await AppealRepository(self._session, guild_id).open(
            detection_id=detection_id, user_id=user_id
        )
        return appeal.id

    async def get_appeal(self, guild_id: int, appeal_id: int) -> dict[str, Any] | None:
        from sqlalchemy import select

        from optimus.db.models import Appeal

        stmt = select(Appeal).where(Appeal.guild_id == guild_id, Appeal.id == appeal_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return {"detection_id": row.detection_id, "user_id": row.user_id, "status": row.status}

    async def resolve_appeal(self, guild_id: int, appeal_id: int, *, approved: bool) -> None:
        from sqlalchemy import select

        from optimus.db.models import Appeal

        stmt = select(Appeal).where(Appeal.guild_id == guild_id, Appeal.id == appeal_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise KeyError(appeal_id)
        row.status = "approved" if approved else "denied"
        await self._session.flush()

    async def reverse_detection_action(self, guild_id: int, detection_id: int) -> None:
        repo = DetectionRepository(self._session, guild_id)
        await repo.set_action_taken(detection_id, "reversed")

    async def get_detection(self, guild_id: int, detection_id: int) -> DetectionFacts | None:
        row = await DetectionRepository(self._session, guild_id).get(detection_id)
        return None if row is None else _detection_facts(row)

    async def get_card_detections(
        self, guild_id: int, card_message_id: int
    ) -> list[DetectionFacts]:
        rows = await DetectionRepository(self._session, guild_id).list_on_card(card_message_id)
        return [_detection_facts(row) for row in rows]

    async def get_message_detections(self, guild_id: int, message_id: int) -> list[DetectionFacts]:
        rows = await DetectionRepository(self._session, guild_id).list_for_message(message_id)
        return [_detection_facts(row) for row in rows]

    async def repost_review_card(
        self, guild_id: int, detections: list[DetectionFacts]
    ) -> int | None:
        """Post a fresh, full review card for ``detections`` and link them to it.

        Used by ``/queue detection:`` to reopen a folded card after a misclick.
        ``None`` when there is no review channel, no REST client, or Discord
        refused the post.
        """
        if self._rest is None or not detections:
            return None
        guild = await GuildRepository(self._session).get(guild_id)
        if guild is None or guild.review_channel_id is None:
            return None
        repo = DetectionRepository(self._session, guild_id)
        items: list[ReportData] = []
        linked: list[int] = []
        shown: set[tuple[int, int]] = set()
        for det in sorted(detections, key=lambda d: d.detection_id):
            row = await repo.get(det.detection_id)
            if row is None:
                continue
            # Every row is linked so the buttons cover it, but each image is
            # shown once: a confirmed verdict records a second row for it.
            linked.append(row.id)
            if (row.message_id, row.attachment_id) in shown:
                continue
            shown.add((row.message_id, row.attachment_id))
            items.append(
                ReportData(
                    detection_id=row.id,
                    guild_id=guild_id,
                    channel_id=row.channel_id,
                    message_id=row.message_id,
                    uploader_id=row.uploader_id,
                    verdict=row.verdict,
                    # Not persisted on the row, as on /setup replay cards.
                    confidence=None,
                    action_taken=stored_action_label(row.action_taken),
                    locale=guild.locale,
                )
            )
        if not items:
            return None
        try:
            card_id = await self._rest.post_review_card(guild.review_channel_id, items)
        except Exception:
            _log.warning("review_card_repost_failed", guild_id=guild_id, exc_info=True)
            return None
        await repo.link_to_card(linked, card_id)
        return card_id

    async def set_detection_action(self, guild_id: int, detection_id: int, action: str) -> None:
        await DetectionRepository(self._session, guild_id).set_action_taken(detection_id, action)

    async def set_detection_hashes(
        self, guild_id: int, detection_id: int, hashes: dict[str, int]
    ) -> None:
        await DetectionRepository(self._session, guild_id).set_hashes(detection_id, hashes)

    # -- Discord REST enforcement, all best-effort ------------------------------
    #
    # A review click must never explode because Discord refused one call (the
    # message is already gone, role hierarchy blocks the ban, ...). Handlers
    # get a plain bool/None and turn failures into ephemeral i18n replies.

    async def rest_delete_message(self, channel_id: int, message_id: int) -> bool:
        if self._rest is None:
            return False
        try:
            await self._rest.delete_message(channel_id, message_id)
        except Exception:
            _log.warning("rest_delete_failed", channel_id=channel_id, message_id=message_id)
            return False
        return True

    async def rest_ban(
        self, guild_id: int, user_id: int, *, reason: str, purge_seconds: int
    ) -> bool:
        if self._rest is None:
            return False
        try:
            await self._rest.ban_member(guild_id, user_id, reason, purge_seconds=purge_seconds)
        except Exception:
            _log.warning("rest_ban_failed", guild_id=guild_id, user_id=user_id)
            return False
        return True

    def clear_leftovers(self, ban: BanCleanup) -> None:
        # Not transactional: the ban already landed, so this runs at once.
        if self._leftovers is not None:
            schedule_ban_cleanup(self._leftovers, self._rest, ban)

    async def rest_unban(self, guild_id: int, user_id: int, *, reason: str) -> bool:
        if self._rest is None:
            return False
        try:
            await self._rest.unban_member(guild_id, user_id, reason)
        except Exception:
            # Includes the "was never banned" 404 -- callers treat unban as
            # idempotent cleanup, so this is log-only by design.
            _log.warning("rest_unban_failed", guild_id=guild_id, user_id=user_id)
            return False
        return True

    async def rest_attachment_url(
        self, channel_id: int, message_id: int, attachment_id: int
    ) -> str | None:
        if self._rest is None:
            return None
        try:
            return await self._rest.fetch_attachment_url(channel_id, message_id, attachment_id)
        except Exception:
            _log.warning("rest_attachment_url_failed", channel_id=channel_id, message_id=message_id)
            return None

    async def rest_create_review_channel(
        self, guild_id: int, *, name: str, mod_role_ids: list[int]
    ) -> ChannelCreation:
        """Create the private review channel, or classify why Discord refused.

        Every refusal used to collapse into "grant Manage Channels", which is
        the wrong instruction for most of them: a guild at Discord's channel
        cap, an overwrite cap tripped by the ``mod_role``, a rate limit, and a
        Discord outage all need different -- sometimes opposite -- responses.
        The JSON error code on the response is the reliable discriminator;
        the HTTP status alone is not, since 403 covers both 50013 and 50001.
        """
        if self._rest is None:
            return ChannelCreation.failed(SetupFailure.UNAVAILABLE)
        try:
            channel_id = await self._rest.create_review_channel(
                guild_id, name=name, mod_role_ids=mod_role_ids
            )
        except hikari.RateLimitTooLongError as exc:
            # The only rate-limit exception that can reach us. hikari sleeps
            # through and retries any 429 whose wait fits inside its
            # ``max_rate_limit`` (300s by default) and only raises when the
            # wait exceeds it (impl/rest.py), so there is no short-retry
            # variant to catch -- ``hikari.errors.RateLimitedError`` appears in
            # hikari's own docstrings but does not exist in 2.5.0, and naming
            # it here would raise AttributeError on the failure path.
            #
            # ``retry_after``, not ``remaining`` -- the latter is the number of
            # requests left in the window and is hardcoded to 0, so using it
            # would render "try again in 1 minute" for every rate limit.
            _log.warning(
                "rest_create_review_channel_failed",
                guild_id=guild_id,
                failure=SetupFailure.RATE_LIMITED.value,
                error_type=type(exc).__name__,
                retry_after=exc.retry_after,
            )
            return ChannelCreation.failed(
                SetupFailure.RATE_LIMITED, retry_seconds=int(exc.retry_after)
            )
        except hikari.HTTPResponseError as exc:
            failure = _classify_channel_error(exc)
            _log.warning(
                "rest_create_review_channel_failed",
                guild_id=guild_id,
                failure=failure.value,
                # The class name keeps the UNKNOWN bucket readable: an unmapped
                # code is only actionable if the log says what actually arrived.
                error_type=type(exc).__name__,
                status=int(exc.status),
                code=exc.code,
                exc_info=True,
            )
            return ChannelCreation.failed(failure)
        except Exception as exc:
            _log.warning(
                "rest_create_review_channel_failed",
                guild_id=guild_id,
                failure=SetupFailure.UNKNOWN.value,
                error_type=type(exc).__name__,
                exc_info=True,
            )
            return ChannelCreation.failed(SetupFailure.UNKNOWN)
        return ChannelCreation.created(channel_id)

    async def disable_safe_mode(self, guild_id: int) -> None:
        await GuildRepository(self._session).set_safe_mode(guild_id, False)

    async def local_hash(self, guild_id: int, hash_id: str) -> GuildHash | None:
        return await GuildHashRepository(self._session, guild_id).get(hash_id)

    async def enforcement_blocked(
        self, guild_id: int, channel_id: int, *, action: str, locale: str
    ) -> str | None:
        """Why the configured action would be refused here, or ``None``.

        Checks the delete step in ``channel_id`` and the punitive step at guild
        level, reporting the first blocker found. Without a probe (or with an
        unresolvable one) this returns ``None`` and the reply is unchanged from
        before: silence is reserved for "unknown", never used for "blocked".
        """
        if self._probe is None:
            return None
        try:
            policy = Action(action)
        except ValueError:
            return None
        delete = await preflight_delete(self._probe, guild_id, channel_id)
        reason = explain_preflight(delete, locale, channel_id=channel_id)
        if reason is not None:
            return reason
        punitive = await preflight_punitive(self._probe, guild_id, policy)
        return explain_preflight(punitive, locale)

    async def access_report(self, guild_id: int) -> AccessReport | None:
        """Audit every channel's enforcement access, or ``None`` when unknown.

        Answered entirely from the gateway cache -- no request per channel --
        and unlike a record of past failures it also names channels no scam has
        landed in yet. ``None`` (cache not warm, or no probe wired) is reported
        as "cannot check" rather than as "nothing is wrong".
        """
        if self._inventory is None:
            return None
        access = await self._inventory.channel_access(guild_id)
        if access is None:
            return None
        guild = await GuildRepository(self._session).get(guild_id)
        try:
            policy = Action(guild.action_policy) if guild is not None else Action.REPORT_ONLY
        except ValueError:
            policy = Action.REPORT_ONLY
        config = await load_from_db(self._session, guild_id)
        guild_permissions = (
            await self._probe.guild_permissions(guild_id) if self._probe is not None else None
        )
        return build_access_report(
            access,
            ignored_channels=config.ignored_channels,
            guild_permissions=guild_permissions,
            punitive=punitive_requirement(policy),
            deletes=policy.value.startswith("delete"),
            review_channel_id=guild.review_channel_id if guild is not None else None,
        )

    async def hash_rate_ok(self, user_id: int) -> bool:
        return await self._rl.acquire(f"scamhash:{user_id}", HASH_RATE)

    async def report_rate_ok(self, user_id: int) -> bool:
        return await self._rl.acquire(f"report:{user_id}", REPORT_RATE)

    async def appeal_cooldown_ok(self, user_id: int) -> bool:
        return await self._rl.acquire(
            f"appeal:{user_id}", RateLimit(capacity=1.0, refill_rate=1.0 / self._appeal_cooldown)
        )

    async def audit(
        self, guild_id: int, actor_id: int, action: str, *, target: str | None = None
    ) -> None:
        await ModActionRepository(self._session, guild_id).record(
            actor_id=actor_id, action=action, target=target
        )

    def global_service(self) -> GlobalHashService:
        return GlobalHashService(
            GlobalHashRepository(self._session),
            GlobalSubmitterRepository(self._session),
            self._rl,
            signing_private_key_b64=self._settings.global_signing_private_key,
            signing_public_key_b64=self._settings.global_signing_public_key,
        )

    async def is_trusted_guild(self, guild_id: int) -> bool:
        return await GlobalTrustedGuildRepository(self._session).contains(guild_id)

    async def trust_guild(self, guild_id: int, *, added_by: int) -> bool:
        return await GlobalTrustedGuildRepository(self._session).add(guild_id, added_by=added_by)

    async def untrust_guild(self, guild_id: int) -> bool:
        return await GlobalTrustedGuildRepository(self._session).remove(guild_id)

    async def list_trusted_guilds(self) -> list[int]:
        rows = await GlobalTrustedGuildRepository(self._session).list_all()
        return [row.guild_id for row in rows]

    async def rest_bot_in_guild(self, guild_id: int) -> bool | None:
        if self._rest is None:
            return None
        try:
            return await self._rest.is_member_of(guild_id)
        except Exception:
            _log.warning("rest_bot_in_guild_failed", guild_id=guild_id)
            return None

    async def link_guilds(self, guild_id: int, other_id: int, *, added_by: int) -> LinkResult:
        self._link_peers.clear()
        repo = GuildLinkRepository(self._session)
        group = await repo.link(guild_id, other_id, added_by=added_by)
        gained = await sync_group(self._session, group)
        self.pending_index_invalidations.update(g for g, n in gained.items() if n)
        return LinkResult(members=tuple(await repo.members(group)), gained=gained)

    async def unlink_guild(self, guild_id: int) -> bool:
        self._link_peers.clear()
        return await GuildLinkRepository(self._session).unlink(guild_id)

    async def list_links(self) -> list[list[int]]:
        return list((await GuildLinkRepository(self._session).groups()).values())

    async def global_vote(
        self,
        *,
        hash_id: str,
        phash: int,
        dhash: int,
        whash: int,
        voter_user_id: int,
        voter_guild_id: int,
    ) -> str | None:
        service = self.global_service()
        row = await GlobalHashRepository(self._session).get(hash_id)
        if row is None:
            # First vote anywhere: create the candidate, then approve it.
            try:
                await service.submit(
                    hash_id=hash_id,
                    phash=phash,
                    dhash=dhash,
                    whash=whash,
                    submitter_user_id=voter_user_id,
                    submitter_guild_id=voter_guild_id,
                )
            except SubmissionDenied as denied:
                # Rate limit / reputation gate. The local confirm already
                # happened; the global vote just doesn't count this time.
                _log.info("global_vote_denied", hash_id=hash_id, reason=denied.reason)
                return None
        elif row.status == "revoked":
            # A disputed hash stays dead — votes must not silently resurrect
            # something a community already proved was a false positive.
            return None
        result = await service.approve(
            hash_id=hash_id, approver_user_id=voter_user_id, approver_guild_id=voter_guild_id
        )
        return "promoted" if result.promoted else "candidate"

    async def global_dispute(self, hash_id: str) -> bool:
        row = await GlobalHashRepository(self._session).get(hash_id)
        if row is None or row.status == "revoked":
            return False
        await self.global_service().revoke(hash_id)
        return True

    async def rest_owner_ids(self) -> set[int]:
        if self._rest is None:
            return set()
        try:
            return await self._rest.fetch_owner_ids()
        except Exception:
            # Fail closed: no owner ids means owner-only commands refuse.
            _log.warning("rest_owner_ids_failed")
            return set()

    async def compute_attachment_hashes(self, *, attachment_id: int, url: str) -> AttachmentHashes:
        # No DB access here on purpose -- see the docstring on the protocol
        # method in handlers.InteractionDeps for why this must stay decoupled
        # from any open transaction.
        return await hash_attachment(self._fetch, attachment_id=attachment_id, url=url)

    async def store_attachment_hash(
        self, guild_id: int, *, hashes: AttachmentHashes, added_by: int
    ) -> GuildHash:
        hash_id = f"{hashes.phash:016x}"
        repo = GuildHashRepository(self._session, guild_id)
        existing = await repo.get(hash_id)
        if existing is not None:
            return existing
        self.pending_index_invalidations.add(guild_id)
        stored = await repo.add(
            GuildHash(
                hash_id=hash_id,
                phash=hashes.phash,
                dhash=hashes.dhash,
                whash=hashes.whash,
                ahash=hashes.ahash,
                mphash=hashes.mphash,
                mdhash=hashes.mdhash,
                mwhash=hashes.mwhash,
                mahash=hashes.mahash,
                source="reviewmsg",
                added_by=added_by,
            )
        )
        await self._copy_to_linked(guild_id, stored)
        return stored

    async def submit_confirmed_scam(
        self,
        guild_id: int,
        *,
        channel_id: int,
        message_id: int,
        attachment_id: int,
        uploader_id: int,
        matched_hash_id: str,
        confirmed_by: int | None = None,
        review_card_id: int | None = None,
        whitelist_removed: int = 0,
    ) -> None:
        if self._detection is None:  # pragma: no cover - always wired at app startup
            _log.warning("reviewmsg_no_detection_service", guild_id=guild_id)
            return
        idempotency_key = f"reviewmsg:{guild_id}:{message_id}:{attachment_id}"
        verdict = VerdictEvent(
            correlation_id=get_correlation_id() or idempotency_key,
            occurred_at=datetime.now(UTC),
            guild_id=guild_id,
            channel_id=channel_id,
            message_id=message_id,
            attachment_id=attachment_id,
            uploader_id=uploader_id,
            idempotency_key=idempotency_key,
            verdict=Verdict.SCAM,
            confidence=1.0,
            matched_hash_id=matched_hash_id,
            matched_source="guild",
            confirmed_by=confirmed_by,
            review_card_id=review_card_id,
            whitelist_removed=whitelist_removed,
        )
        # Persist through THIS request's session -- the transaction already
        # holds SQLite's write lock (store_attachment_hash flushed an INSERT
        # moments ago), so `submit_confirmed_match`, which opens a second
        # session, would block on our own lock until busy_timeout and raise
        # "database is locked": a self-deadlock every retry reproduces
        # identically. The bus publish is deferred until after commit.
        await self._detection.persist_confirmed_match(self._session, verdict)
        self.pending_verdicts.append(verdict)

    async def submit_user_report(
        self,
        guild_id: int,
        *,
        channel_id: int,
        message_id: int,
        attachment_id: int,
        attachment_url: str,
        uploader_id: int,
        reporter_id: int,
    ) -> None:
        """File a member's scam report into the mod-review queue.

        Unlike :meth:`submit_confirmed_scam` this is deliberately *not* a
        confirmed verdict: it carries ``Verdict.AMBIGUOUS`` with no matched
        hash, which the moderation policy always routes to the mod queue and
        never auto-acts on (auto-action additionally requires a SCAM verdict),
        regardless of the guild's ``action_policy``. No hash is stored either
        -- a member report must never be able to poison the guild's blocklist;
        only a moderator pressing *Confirm scam* on the queued card does that.
        Idempotency is keyed on the reported message, so twenty members
        reporting the same scam produce one review card, not twenty.
        """
        if self._detection is None:  # pragma: no cover - always wired at app startup
            _log.warning("report_no_detection_service", guild_id=guild_id)
            return
        idempotency_key = f"userreport:{guild_id}:{message_id}:{attachment_id}"
        verdict = VerdictEvent(
            correlation_id=get_correlation_id() or idempotency_key,
            occurred_at=datetime.now(UTC),
            guild_id=guild_id,
            channel_id=channel_id,
            message_id=message_id,
            attachment_id=attachment_id,
            uploader_id=uploader_id,
            idempotency_key=idempotency_key,
            verdict=Verdict.AMBIGUOUS,
            confidence=1.0,
            matched_hash_id=None,
            reported_by=reporter_id,
            source_url=attachment_url,
        )
        await self._detection.persist_confirmed_match(self._session, verdict)
        self.pending_verdicts.append(verdict)


class InteractionService:
    """Routes hikari interactions through the pure handlers within a DB scope."""

    def __init__(
        self,
        scope: SessionScope,
        rate_limiter: RateLimiter,
        settings: Settings,
        *,
        fetch: FetchFn | None = None,
        detection: DetectionService | None = None,
        rest: ModerationRest | None = None,
        probe: PermissionProbe | None = None,
        inventory: ChannelInventory | None = None,
        config_cache: GuildConfigCache | None = None,
        on_review_channel_linked: ReviewChannelLinkedHook | None = None,
        fetch_import: ImportFetchFn | None = None,
        leftovers: LeftoverCleanup | None = None,
    ) -> None:
        self._scope = scope
        self._leftovers = leftovers
        self._rl = rate_limiter
        self._settings = settings
        self._fetch = fetch
        self._fetch_import = fetch_import
        self._detection = detection
        self._rest = rest
        self._probe = probe
        self._inventory = inventory
        #: Optional so unit tests that build the service with a bare scope keep
        #: working. When wired (simple mode), a ``/config set`` on a scan-policy
        #: field drops the affected guild's cached snapshot after commit.
        self._config_cache = config_cache
        #: Optional for the same reason. When wired, a ``/setup`` that links
        #: the first review channel for a guild triggers the backlog replay
        #: and the deferred join backfill via this callback after commit.
        self._on_review_channel_linked = on_review_channel_linked

    def import_fetcher(self) -> ImportFetchFn:
        """The downloader for ``/scamhash import`` uploads (injectable for tests)."""
        if self._fetch_import is not None:
            return self._fetch_import
        return partial(
            fetch_text,
            max_bytes=MAX_IMPORT_BYTES,
            max_redirects=self._settings.ingest_max_redirects,
        )

    async def dispatch_command(self, ctx: InteractionContext) -> InteractionResponse:
        """Run a slash command within a fresh transactional session scope.

        A command excluded by ``member_commands`` is refused here rather than
        only being left out of registration: an unregistered command is absent
        from the picker, but a client that cached the old command list can
        still send the interaction, so the setting needs a server-side half to
        actually mean anything.
        """
        if not is_enabled(ctx.command, self._settings.member_commands):
            raise InteractionRejected(CommandError.COMMAND_DISABLED)
        return await self._run(lambda deps: handle_command(ctx, deps))

    async def dispatch_button(self, ctx: InteractionContext, custom_id: str) -> InteractionResponse:
        """Route a component press to the correct handler (report vs. other)."""
        review = decode_custom_id(custom_id)
        if review is not None:
            return await self._run(lambda deps: handle_review_button(ctx, review, deps))
        component = decode_component_id(custom_id)
        if component is not None:
            return await self._run(
                lambda deps: handle_component(ctx, component.action, component.ref_id, deps)
            )
        return InteractionResponse("button.expired")

    #: Bounded retry budget for interactions that hit a transient SQLite
    #: "database is locked" error. Each interaction gets a *fresh* session on
    #: retry (a failed session's transaction is already rolled back by
    #: :func:`session_scope`'s exception handler on the way out), so retrying
    #: the whole call is safe as long as the handler itself is idempotent --
    #: which every write path here already has to be for message-bus
    #: redelivery (see :meth:`DetectionService._persist`'s idempotency-key
    #: savepoint). This does not attempt to diagnose *why* SQLite reports the
    #: database as locked (WAL requires brief exclusive access to its shared
    #: -shm/-wal files even for readers, and a busy Railway volume can stall
    #: that past the point a single attempt tolerates); it only keeps a rare,
    #: transient lock from surfacing as a failed Discord interaction.
    #:
    #: Production evidence (2026-08-10): three attempts each burned the full
    #: 30s ``sqlite_busy_timeout_ms`` before raising, all with
    #: ``checkedout: 0`` on this process's own pool -- proving the lock
    #: holder is external to this connection pool (not a leaked/stuck
    #: transaction in this process). A single busy_timeout window that long
    #: gives very few *independent* chances for an external, presumably
    #: transient holder to release the lock between attempts: 3 attempts at
    #: 30s each is ~90s of wall time but only 3 windows. Spreading the same
    #: order-of-magnitude wall-clock budget across more, shorter windows
    #: (see ``sqlite_busy_timeout_ms``, lowered accordingly) gives more
    #: opportunities to catch the lock released, and Discord tolerates up to
    #: 15 minutes between deferring and editing the initial response, so
    #: there is ample budget for this without risking "interaction expired".
    _LOCK_RETRY_BACKOFF: ClassVar[BackoffPolicy] = BackoffPolicy(
        base=0.5, multiplier=2.0, max_delay=8.0, max_attempts=6
    )

    async def _run(self, call: Any) -> InteractionResponse:
        attempt = 0
        retry_history: list[dict[str, int | str]] = []

        async def attempt_once() -> InteractionResponse:
            nonlocal attempt
            attempt += 1
            try:
                async with self._scope() as session:
                    deps = DbDeps(
                        session,
                        self._rl,
                        self._settings,
                        fetch=self._fetch,
                        detection=self._detection,
                        rest=self._rest,
                        probe=self._probe,
                        inventory=self._inventory,
                        leftovers=self._leftovers,
                    )
                    response: InteractionResponse = await call(deps)
            except OperationalError as exc:
                if not _is_sqlite_lock_error(exc):
                    raise _NonRetryableDbError from exc
                diagnostics = _pool_diagnostics(session)
                retry_history.append({"attempt": attempt, **diagnostics})
                _log.warning(
                    "interaction_db_locked_retry",
                    attempt=attempt,
                    max_attempts=self._LOCK_RETRY_BACKOFF.max_attempts,
                    **diagnostics,
                )
                raise
            # The scope has exited: the transaction is committed and its write
            # lock released. Only now is it safe to hand confirmed-scam
            # verdicts to the moderation consumer -- it opens its own DB
            # sessions, whose writes would have contended with (and under
            # SQLite's single-writer lock, deadlocked against) the transaction
            # above. A failed attempt never reaches this line, so a rolled
            # -back attempt's verdicts are discarded with its deps; the
            # retry's fresh attempt re-persists them idempotently.
            if self._detection is not None:
                # Refresh the hash index BEFORE handing over the verdict: the
                # moderation lane may sweep the rest of the campaign, and the
                # sweep is only as good as the index it matches against.
                for guild_id in deps.pending_index_invalidations:
                    await self._detection.invalidate_guild_index(guild_id)
                for verdict in deps.pending_verdicts:
                    await self._detection.publish_confirmed_match(verdict)
            # Scan-policy cache invalidation is a Redis DELETE that must run
            # AFTER the transaction commits: the config write we're
            # invalidating for is only visible to another connection once the
            # commit lands. Doing it before commit would race a concurrent
            # ``should_scan`` into repopulating the cache from the pre-write
            # row, and the invalidation would then delete the fresh entry --
            # putting the cache back in the exact stale state we're fixing.
            if self._config_cache is not None:
                for guild_id in deps.pending_scan_policy_invalidations:
                    with contextlib.suppress(Exception):
                        await self._config_cache.invalidate(guild_id)
            # And finally the setup hook: backlog replay + deferred join
            # backfill for guilds that just linked their first review channel.
            # Isolated from the rest via a per-guild try/except so a failure
            # replaying one guild cannot swallow another's, and can never
            # bubble out to fail the ``/setup`` command itself -- the setup
            # write has already committed and the confirmation is on its way
            # to Discord.
            if self._on_review_channel_linked is not None:
                for guild_id in deps.pending_review_channel_linked:
                    try:
                        await self._on_review_channel_linked(guild_id)
                    except Exception:
                        _log.error(
                            "post_setup_hook_failed",
                            guild_id=guild_id,
                            exc_info=True,
                        )
            return response

        try:
            return await retry_async(
                attempt_once, self._LOCK_RETRY_BACKOFF, retry_on=(OperationalError,)
            )
        except _NonRetryableDbError as exc:
            assert exc.__cause__ is not None
            raise exc.__cause__ from None
        except OperationalError as exc:
            # All retries exhausted on a genuine (external) lock. Stamp the
            # full attempt history onto the exception so the caller's
            # top-level `_log.exception("interaction_failed")` -- an
            # error-severity log most log viewers surface by default,
            # unlike the warning-level `interaction_db_locked_retry` lines
            # above -- carries enough context to diagnose the incident
            # without having to separately dig up the warning logs.
            exc.add_note(f"lock_retry_history={retry_history!r}")
            raise


class _NonRetryableDbError(Exception):
    """Internal sentinel: an ``OperationalError`` that is not a lock error.

    :func:`InteractionService._run` retries on ``OperationalError`` broadly
    (via :func:`optimus.core.backoff.retry_async`'s type-based filter), but
    only a SQLite "database is locked" message is actually transient. Raising
    this distinct type from inside the retried closure stops the retry loop
    immediately for anything else (e.g. a genuinely broken migration), while
    still letting the original exception surface unchanged to the caller.
    """


def render(response: InteractionResponse, locale: str) -> str:
    """Localize a successful handler response for ephemeral display."""
    return translate(response.i18n_key, locale, **response.params)


def _is_sqlite_lock_error(exc: OperationalError) -> bool:
    """Whether ``exc`` is SQLite's transient ``database is locked`` error.

    ``OperationalError`` covers many unrelated conditions (e.g. a genuinely
    missing table on a broken migration); only the specific SQLite lock
    message is worth a retry, so this checks the wrapped driver message
    rather than treating every ``OperationalError`` as transient.
    """
    return "database is locked" in str(exc.orig).lower()


def _pool_diagnostics(session: Any) -> dict[str, int | str]:
    """Best-effort snapshot of the session's connection pool state.

    A "database is locked" error that survives every retry attempt is not
    supposed to happen under a healthy pool -- either every connection is
    genuinely busy (checkedout == pool size, pointing at a leak or a stuck
    long-lived transaction elsewhere) or something odd is going on with the
    pool configuration itself. This is deliberately defensive: pool types
    that don't track checkout counts (e.g. ``StaticPool`` for ``:memory:``
    databases in tests) shouldn't turn a diagnostic log call into a second
    exception on top of the one being reported.
    """
    try:
        pool = session.get_bind().pool
        return {
            "pool_class": type(pool).__name__,
            "checkedout": pool.checkedout(),
            "checkedin": pool.checkedin(),
        }
    except Exception as exc:
        return {"pool_diagnostics_error": str(exc)}


def _context_menu_context(interaction: Any) -> InteractionContext:
    """Adapt a MESSAGE context-menu interaction (review or member report).

    The target message and its author are already resolved by Discord onto
    the interaction itself (``interaction.resolved``), so this needs no REST
    round-trip, unlike the slash-command path in :func:`resolve_review_options`.
    Discord sends the menu *label* as ``command_name``; dispatch runs on the
    stable internal name via :data:`MESSAGE_COMMAND_DISPATCH`.
    """
    from optimus.services.interactions.commands import (
        MESSAGE_COMMAND_DISPATCH,
        REVIEW_MESSAGE_COMMAND,
    )

    command = MESSAGE_COMMAND_DISPATCH.get(
        str(getattr(interaction, "command_name", "")), REVIEW_MESSAGE_COMMAND
    )
    message = interaction.resolved.messages[interaction.target_id]
    member = interaction.member
    perms = int(member.permissions) if member is not None and member.permissions else 0
    return InteractionContext(
        guild_id=int(interaction.guild_id) if interaction.guild_id is not None else None,
        user_id=int(interaction.user.id),
        member_permissions=perms,
        command=command,
        options=review_options(message),
        locale=str(getattr(interaction, "locale", "en") or "en"),
    )


#: Most images one ``/scamhash add`` stores (a message link can carry ten).
MAX_ADD_IMAGES = 10


def parse_cdn_image_url(raw: str) -> tuple[int, str] | None:
    """Accept a Discord image link and return ``(attachment_id, url)``.

    Only Discord's own image hosts are accepted (the fetcher's SSRF guard
    enforces the same list at connect time; checking here gives a clear
    answer instead of a fetch error). The attachment id comes from the
    ``/attachments/<channel>/<attachment>/<file>`` path every Discord image
    link carries; it keys the hash cache like an uploaded attachment's id.
    """
    from urllib.parse import urlsplit

    from optimus.ingest.ssrf import is_discord_host

    try:
        parts = urlsplit(raw.strip())
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or not is_discord_host(parts.hostname):
        return None
    segments = [p for p in parts.path.split("/") if p]
    if len(segments) != 4 or segments[0] not in ("attachments", "ephemeral-attachments"):
        return None
    if not segments[2].isdigit():
        return None
    return int(segments[2]), parts.geturl()


async def _resolve_add_options(
    ctx: InteractionContext, interaction: Any, *, rest: Any = None
) -> InteractionContext:
    """Resolve ``/scamhash add`` into the images to block and per-input problems.

    Three optional sources, combinable, at least one needed:

    * ``image`` -- an uploaded attachment. Discord sends an ATTACHMENT
      option's *value* as a bare snowflake id; the attachment object (with
      its CDN url) rides on ``interaction.resolved.attachments``.
    * ``message`` -- a message link or id on this server: every image on that
      message (the bot must be able to read it, as for ``/scamhash review``).
      Unlike review, nobody is acted on; the images are only blocklisted.
    * ``url`` -- one Discord image link (right-click an image > Copy Link),
      for blocking one specific image of a multi-image post.

    Nothing here raises for a bad input. A non-image upload, an unreadable or
    foreign message and a non-Discord link each become one
    :class:`AddProblem`, so a bad ``url:`` cannot throw away a good upload.
    """
    from optimus.services.interactions.logic import AddProblem, message_link_guild

    images: list[tuple[int, str]] = []
    problems: list[AddProblem] = []
    resolved_attachments = getattr(getattr(interaction, "resolved", None), "attachments", None)
    raw = ctx.options.get("image")
    if raw is not None:
        found = False
        for snowflake, attachment in (resolved_attachments or {}).items():
            if int(snowflake) != int(raw):
                continue
            if (attachment.media_type or "").startswith("image/"):
                images.append((int(attachment.id), attachment.url))
                found = True
            break
        if not found:
            problems.append(AddProblem.NOT_IMAGE)
    message = ctx.options.get("message")
    if message:
        link_guild = message_link_guild(str(message))
        if link_guild is not None and link_guild != ctx.guild_id:
            problems.append(AddProblem.MESSAGE_OTHER_SERVER)
        elif rest is None:
            problems.append(AddProblem.MESSAGE_UNREADABLE)
        else:
            try:
                target = await _resolve_message_target_options(ctx, interaction, rest=rest)
            except InteractionRejected as rejected:
                problems.append(
                    AddProblem.MESSAGE_NOT_FOUND
                    if rejected.reason is CommandError.MESSAGE_NOT_FOUND
                    else AddProblem.MESSAGE_UNREADABLE
                )
            else:
                on_message = list(target.options["attachments"])
                if not on_message:
                    problems.append(AddProblem.MESSAGE_NO_IMAGES)
                images.extend(on_message)
    if ctx.options.get("url"):
        parsed = parse_cdn_image_url(str(ctx.options["url"]))
        if parsed is None:
            problems.append(AddProblem.BAD_URL)
        else:
            images.append(parsed)
    seen: set[int] = set()
    unique: list[tuple[int, str]] = []
    for attachment_id, url in images:
        if attachment_id not in seen:
            seen.add(attachment_id)
            unique.append((attachment_id, url))
    return InteractionContext(
        guild_id=ctx.guild_id,
        user_id=ctx.user_id,
        member_permissions=ctx.member_permissions,
        command=ctx.command,
        subcommand=ctx.subcommand,
        options={"images": unique[:MAX_ADD_IMAGES], "problems": [p.value for p in problems]},
        locale=ctx.locale,
    )


#: Downloads an uploaded import file's bytes; see :func:`_resolve_import_options`.
ImportFetchFn = Callable[[str], Awaitable[bytes]]


async def _resolve_import_options(
    ctx: InteractionContext, interaction: Any, *, fetch: ImportFetchFn
) -> InteractionContext:
    """Resolve ``/scamhash import file:<attachment>`` into the file's bytes.

    Like ``/scamhash add``, Discord sends the ATTACHMENT option's value as a
    bare snowflake id, with the attachment object (size, CDN url) on
    ``interaction.resolved.attachments``. Without this step the handler was
    handed that id: ``json.loads`` reads a bare number as valid JSON, so every
    upload, however correct, was rejected as an invalid import.

    The declared size is checked before anything is downloaded, and the
    download itself goes through the same SSRF guard and byte cap as image
    fetches. The returned context carries ``file`` as raw bytes.
    """
    resolved_attachments = getattr(getattr(interaction, "resolved", None), "attachments", None)
    raw = ctx.options.get("file")
    attachment = None
    if raw is not None and resolved_attachments:
        for snowflake, candidate in resolved_attachments.items():
            if int(snowflake) == int(raw):
                attachment = candidate
                break
    if attachment is None:
        raise InteractionRejected(CommandError.IMPORT_DOWNLOAD_FAILED)
    size = getattr(attachment, "size", None)
    if isinstance(size, int) and size > MAX_IMPORT_BYTES:
        raise InteractionRejected(
            CommandError.IMPORT_FILE_TOO_BIG, limit_kb=MAX_IMPORT_BYTES // 1024
        )
    try:
        data = await fetch(str(attachment.url))
    except (FetchError, SSRFError) as exc:
        _log.warning(
            "scamhash_import_download_failed",
            guild_id=ctx.guild_id,
            error_type=type(exc).__name__,
            error=str(exc),
        )
        raise InteractionRejected(CommandError.IMPORT_DOWNLOAD_FAILED) from exc
    return InteractionContext(
        guild_id=ctx.guild_id,
        user_id=ctx.user_id,
        member_permissions=ctx.member_permissions,
        command=ctx.command,
        subcommand=ctx.subcommand,
        options={"file": data},
        locale=ctx.locale,
    )


async def _resolve_message_target_options(
    ctx: InteractionContext, interaction: Any, *, rest: Any
) -> InteractionContext:
    """Resolve a ``message:<link-or-id>`` option into a target message via REST.

    Shared by ``/scamhash review`` (moderators) and ``/report`` (any member).
    Unlike the context-menu entry points, a slash command only carries the
    typed string -- the target message must be fetched explicitly. A bare id
    relies on the invoking channel; a full link carries its own channel id.
    Raises :class:`InteractionRejected` (``MESSAGE_NOT_FOUND`` /
    ``FETCH_FAILED``) rather than letting a hikari REST error escape, so the
    normal rejection-to-ephemeral-message path in :func:`run_interaction`
    handles it.

    The fetch is what stops ``/report`` being a blind write primitive: a
    member can only file a report for a message the bot itself can still see
    in a channel it can read, and the uploader/attachments come from that
    fetched message rather than anything the reporter typed.
    """
    from optimus.services.interactions.logic import parse_message_reference

    channel_id, message_id = parse_message_reference(str(ctx.options["message"]))
    if channel_id is None:
        channel_id = int(interaction.channel_id)
    try:
        message = await rest.fetch_message(channel_id, message_id)
    except Exception as exc:
        if isinstance(exc, hikari.NotFoundError):
            raise InteractionRejected(CommandError.MESSAGE_NOT_FOUND) from exc
        raise InteractionRejected(CommandError.FETCH_FAILED) from exc
    return InteractionContext(
        guild_id=ctx.guild_id,
        user_id=ctx.user_id,
        member_permissions=ctx.member_permissions,
        command=ctx.command,
        subcommand=ctx.subcommand,
        options=review_options(message),
        locale=ctx.locale,
    )


def to_context(interaction: Any) -> InteractionContext:
    """Adapt a hikari command interaction into an :class:`InteractionContext`.

    The member's *effective* permissions come from ``interaction.member`` as
    resolved by Discord (role permissions OR'd, owner short-circuited) — never
    from the command's ``default_member_permissions`` hint. MESSAGE-type
    (context-menu) interactions are delegated to :func:`_context_menu_context`,
    which has an entirely different resolved-data shape from a SLASH command.
    """
    if getattr(interaction, "command_type", hikari.CommandType.SLASH) == hikari.CommandType.MESSAGE:
        return _context_menu_context(interaction)

    interaction_options = interaction.options or []
    options = {option.name: option.value for option in interaction_options}
    subcommand: str | None = None
    # A SUB_COMMAND/SUB_COMMAND_GROUP option carries its selected branch in
    # ``options`` instead of ``value`` — but a parameterless leaf subcommand
    # (e.g. ``/config view``, ``/scamhash list``) also has ``options=None``,
    # identical in shape to a leaf parameter. Discriminate on ``type`` instead
    # of ``options is not None`` so a parameterless subcommand still descends
    # correctly rather than being mistaken for "no more nesting to do".
    while len(interaction_options) == 1 and interaction_options[0].type in (
        hikari.OptionType.SUB_COMMAND,
        hikari.OptionType.SUB_COMMAND_GROUP,
    ):
        selected = interaction_options[0]
        subcommand = selected.name
        interaction_options = selected.options or []
        options = {option.name: option.value for option in interaction_options}
    member = interaction.member
    perms = int(member.permissions) if member is not None and member.permissions else 0
    return InteractionContext(
        guild_id=int(interaction.guild_id) if interaction.guild_id is not None else None,
        user_id=int(interaction.user.id),
        member_permissions=perms,
        command=interaction.command_name,
        subcommand=subcommand,
        options=options,
        locale=str(getattr(interaction, "locale", "en") or "en"),
    )


async def run_interaction(  # pragma: no cover - hikari glue
    service: InteractionService, interaction: Any
) -> tuple[str, str | None, str | None]:
    """Handle one interaction end-to-end.

    Returns ``(message, attachment_body, card_note)`` -- the rendered
    ephemeral text, an optional file body (e.g. a ``/scamhash export`` JSON
    document) that :func:`respond_to_interaction` uploads alongside the
    message, and an optional localized status line to append to the review
    card itself so every moderator in the shared review channel sees who
    handled the report (the ephemeral reply is visible only to the clicker).
    """
    with correlation_context():
        try:
            if isinstance(interaction, hikari.CommandInteraction):
                ctx = to_context(interaction)
                locale = ctx.locale
                if (ctx.command == "scamhash" and ctx.subcommand == "review") or (
                    ctx.command == "report"
                ):
                    ctx = await _resolve_message_target_options(
                        ctx, interaction, rest=interaction.app.rest
                    )
                elif ctx.command == "scamhash" and ctx.subcommand == "add":
                    ctx = await _resolve_add_options(ctx, interaction, rest=interaction.app.rest)
                elif ctx.command == "scamhash" and ctx.subcommand == "import":
                    ctx = await _resolve_import_options(
                        ctx, interaction, fetch=service.import_fetcher()
                    )
                response = await service.dispatch_command(ctx)
            elif isinstance(interaction, hikari.ComponentInteraction):
                ctx = _component_context(interaction)
                locale = ctx.locale
                response = await service.dispatch_button(ctx, interaction.custom_id)
            else:
                return "", None, None
        except InteractionRejected as rejected:
            return error_message(rejected.reason, locale, rejected.params), None, None
        except Exception:
            _log.exception("interaction_failed")
            return translate("button.expired", locale), None, None
        card_note = (
            translate(response.card_note_key, locale, **response.card_note_params)
            if response.card_note_key is not None
            else None
        )
        return render(response, locale), response.attachment, card_note


async def respond_to_interaction(service: InteractionService, interaction: Any) -> None:
    """Defer an interaction before dispatch, then deliver the rendered result.

    Review-card buttons are acknowledged as an update of the card itself, not
    with a new message: a decision folds the card in place (see
    :func:`fold_card`), and that folded card *is* the confirmation -- every
    moderator in the review channel sees it, and nobody collects one private
    "done" message per press. Only a refusal or failure still answers the
    clicker privately. Everything else (slash commands, appeal and other
    buttons) keeps its private deferred reply.
    """
    log_context = {
        "interaction_id": str(interaction.id),
        "command_name": getattr(interaction, "command_name", None),
    }
    on_card = isinstance(interaction, hikari.ComponentInteraction) and (
        decode_custom_id(interaction.custom_id) is not None
    )
    try:
        if on_card:
            await interaction.create_initial_response(hikari.ResponseType.DEFERRED_MESSAGE_UPDATE)
        else:
            await interaction.create_initial_response(
                hikari.ResponseType.DEFERRED_MESSAGE_CREATE,
                flags=hikari.MessageFlag.EPHEMERAL,
            )
    except Exception:
        _log.exception("interaction_defer_failed", **log_context)
        return

    message, attachment_body, card_note = await run_interaction(service, interaction)
    if card_note:
        await fold_card(interaction, card_note, log_context)
        if on_card:
            return
    if not message:
        return
    try:
        if on_card:
            # The deferred update produced no message of its own, so the
            # refusal goes out as a private follow-up.
            await interaction.execute(message, flags=hikari.MessageFlag.EPHEMERAL)
        elif attachment_body is not None:
            # Ephemeral responses support attachments; exports ride along as a
            # real downloadable file instead of being silently dropped.
            await interaction.edit_initial_response(
                message,
                attachment=hikari.Bytes(
                    attachment_body.encode("utf-8"),
                    "scamhash-export.json",
                    mimetype="application/json",
                ),
            )
        else:
            await interaction.edit_initial_response(message)
    except Exception:
        _log.exception("interaction_edit_failed", **log_context)


def _component_context(interaction: Any) -> InteractionContext:  # pragma: no cover - hikari glue
    member = interaction.member
    perms = int(member.permissions) if member is not None and member.permissions else 0
    return InteractionContext(
        guild_id=int(interaction.guild_id) if interaction.guild_id is not None else None,
        user_id=int(interaction.user.id),
        member_permissions=perms,
        command="",
        locale=str(getattr(interaction, "locale", "en") or "en"),
        card_message_id=(
            int(interaction.message.id) if getattr(interaction, "message", None) else None
        ),
    )


def build_rate_limiter(settings: Settings, redis: object | None) -> RateLimiter:
    """Construct the interactions limiter per ``settings.ratelimit_backend``.

    The Redis backend carries an in-memory fallback that opportunistically
    sweeps idle per-user buckets, so a runtime Redis outage degrades to
    per-process limiting (never crashing the request path) without the
    process-local map growing without bound.
    """
    from optimus.core.ratelimit import build_rate_limiter as _build

    return _build(
        settings,
        redis,
        sweep_interval=settings.interactions_inmemory_sweep_seconds,
    )


def _open_redis(settings: Settings) -> object | None:  # pragma: no cover - boot glue
    try:
        import redis.asyncio as aioredis

        return aioredis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_timeout=settings.redis_socket_timeout,
            socket_connect_timeout=settings.redis_socket_timeout,
        )
    except Exception:
        _log.warning("redis_unavailable_interactions")
        return None


async def _amain() -> None:  # pragma: no cover - runtime entrypoint
    from optimus.core.config import get_settings
    from optimus.core.health import HealthServer
    from optimus.core.logging import configure_logging
    from optimus.core.readiness import db_check, redis_check
    from optimus.db.engine import create_engine, create_session_factory, session_scope

    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="optimus-interactions")

    engine = create_engine()
    factory = create_session_factory(engine)

    def scope() -> Any:
        return session_scope(factory)

    redis = _open_redis(settings)
    rate_limiter = build_rate_limiter(settings, redis)

    health = HealthServer(host=settings.health_host, port=settings.health_port)
    # Interactions serve appeals/commands straight from Postgres, so DB
    # readiness is the dependency that matters most here.
    health.add_readiness_check(db_check(scope), name="postgres")
    if redis is not None:
        health.add_readiness_check(redis_check(redis), name="redis")
    await health.start()

    bot = hikari.GatewayBot(
        token=settings.discord_token, banner=None, intents=hikari.Intents.GUILDS
    )
    # The review buttons enforce through Discord REST (delete/ban/unban and
    # re-fetching attachment URLs), so the standalone service wires the bot's
    # REST client in just like the combined app in optimus.app.discord does.
    from optimus.services.moderation.rest_adapter import HikariRestActions

    service = InteractionService(scope, rate_limiter, settings, rest=HikariRestActions(bot.rest))

    @bot.listen(hikari.InteractionCreateEvent)
    async def _on_interaction(event: hikari.InteractionCreateEvent) -> None:
        interaction = event.interaction
        if not isinstance(interaction, hikari.CommandInteraction | hikari.ComponentInteraction):
            return
        await respond_to_interaction(service, interaction)

    try:
        await bot.start()
        await bot.join()
    finally:
        health.set_live(False)
        with contextlib.suppress(Exception):
            await bot.close()
        await health.stop()
        await engine.dispose()


def main() -> None:  # pragma: no cover - console entrypoint
    """Console entrypoint: ``python -m optimus.services.interactions``."""
    import asyncio

    asyncio.run(_amain())
