"""hikari gateway wiring: least-privilege intents, publish-only, (nearly) stateless.

The gateway subscribes to guild message **creation and updates**, applies
per-guild scan filters (ignored channels/roles, trusted users, bot/webhook
opt-in) using a Redis-cached guild config, and publishes one
``message_image.v1`` event per inspectable image. Updates matter for two
reasons: an attacker can post innocent text and *edit* the scam image in, and
Discord delivers link-unfurl embeds as a message update after the create. The
only state held beyond in-flight publishes is a small bounded cache of
already-published image URLs so repeated edits of one message do not re-fetch
the same image.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Protocol

import hikari

from optimus.bus import Bus
from optimus.bus.nats import EventBus
from optimus.contracts.events import (
    SUBJECT_GUILD_JOINED,
    SUBJECT_MESSAGE_IMAGE,
    GuildJoinedEvent,
)
from optimus.core.config import Settings, get_settings
from optimus.core.guild_config import GuildConfig, GuildConfigCache
from optimus.core.health import HealthServer
from optimus.core.logging import configure_logging, correlation_context, get_logger
from optimus.core.readiness import nats_check, redis_check, shards_check
from optimus.core.sharding import shard_start_kwargs
from optimus.services.gateway.extract import (
    Attachment,
    IncomingMessage,
    build_events,
    extract_image_urls_from_content,
)
from optimus.services.gateway.message_trail import MessageTrail

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    #: REST fallback for partial updates: ``(channel_id, message_id) -> Message``.
    FetchMessage = Callable[[int, int], Awaitable[hikari.Message]]


class HistoryReader(Protocol):
    """The REST surface a join-time history backfill needs.

    Kept behind a protocol so the backfill logic is unit-testable without a
    live hikari REST client (mirroring ``FetchMessage`` above).
    """

    async def list_text_channel_ids(self, guild_id: int) -> list[int]:
        """Ids of the guild's textable channels, in Discord's order."""
        ...

    async def fetch_recent_messages(
        self, channel_id: int, *, after: datetime, limit: int
    ) -> list[hikari.Message]:
        """Up to ``limit`` of the channel's *newest* messages created after ``after``."""
        ...


_log = get_logger(__name__)

# Least-privilege: read guild structure, message events, and message content.
GATEWAY_INTENTS = (
    hikari.Intents.GUILDS | hikari.Intents.GUILD_MESSAGES | hikari.Intents.MESSAGE_CONTENT
)


def _embed_image_urls(embeds: Iterable[hikari.Embed]) -> tuple[str, ...]:
    urls: list[str] = []
    for embed in embeds:
        if embed.image is not None and embed.image.url:
            urls.append(embed.image.url)
        if embed.thumbnail is not None and embed.thumbnail.url:
            urls.append(embed.thumbnail.url)
    return tuple(urls)


def _update_may_have_images(msg: hikari.PartialMessage) -> bool:
    """Cheap gate for partial updates: does this delta possibly carry an image?

    Fields Discord omitted from the update arrive as ``UNDEFINED`` and cannot
    contain new images. This runs on every edit in every guild, so it must not
    touch the network.
    """
    if msg.attachments is not hikari.UNDEFINED and len(msg.attachments) > 0:
        return True
    if msg.embeds is not hikari.UNDEFINED and len(_embed_image_urls(msg.embeds)) > 0:
        return True
    content = msg.content
    return isinstance(content, str) and bool(extract_image_urls_from_content(content))


def to_incoming_update(event: hikari.GuildMessageUpdateEvent) -> IncomingMessage | None:
    """Adapt a partial message-update event; ``None`` when the author is unknown.

    Update payloads only carry changed fields — anything else is ``UNDEFINED``
    and treated as empty. Link-unfurl updates typically omit the author
    entirely; those return ``None`` and the caller falls back to a REST fetch
    of the full message (enforcement needs a real uploader id to act on).
    """
    msg = event.message
    author = msg.author
    if author is hikari.UNDEFINED:
        return None
    attachments = (
        ()
        if msg.attachments is hikari.UNDEFINED
        else tuple(
            Attachment(
                id=int(a.id),
                url=str(a.url),
                filename=a.filename,
                content_type=a.media_type,
            )
            for a in msg.attachments
        )
    )
    embed_urls = () if msg.embeds is hikari.UNDEFINED else _embed_image_urls(msg.embeds)
    content = msg.content if isinstance(msg.content, str) else ""
    member = msg.member
    role_ids = (
        frozenset(int(r) for r in member.role_ids)
        if member is not hikari.UNDEFINED and member is not None
        else frozenset()
    )
    webhook_id = msg.webhook_id
    return IncomingMessage(
        guild_id=int(event.guild_id),
        channel_id=int(event.channel_id),
        message_id=int(msg.id),
        author_id=int(author.id),
        content=content,
        attachments=attachments,
        embed_image_urls=embed_urls,
        is_bot=bool(author.is_bot),
        is_webhook=webhook_id is not hikari.UNDEFINED and webhook_id is not None,
        author_role_ids=role_ids,
    )


def message_to_incoming(message: hikari.Message, *, guild_id: int) -> IncomingMessage:
    """Adapt a REST-fetched full message.

    REST messages carry no member object, so role-based ignore rules cannot be
    applied on this path; channel/user/bot/webhook filters still are.
    """
    attachments = tuple(
        Attachment(
            id=int(a.id),
            url=str(a.url),
            filename=a.filename,
            content_type=a.media_type,
        )
        for a in message.attachments
    )
    return IncomingMessage(
        guild_id=guild_id,
        channel_id=int(message.channel_id),
        message_id=int(message.id),
        author_id=int(message.author.id),
        content=message.content or "",
        attachments=attachments,
        embed_image_urls=_embed_image_urls(message.embeds),
        is_bot=bool(message.author.is_bot),
        is_webhook=message.webhook_id is not None,
        author_role_ids=frozenset(),
    )


def to_incoming(event: hikari.GuildMessageCreateEvent) -> IncomingMessage:
    """Adapt a hikari message-create event into a plain :class:`IncomingMessage`."""
    msg = event.message
    author = event.author
    attachments = tuple(
        Attachment(
            id=int(a.id),
            url=str(a.url),
            filename=a.filename,
            content_type=a.media_type,
        )
        for a in msg.attachments
    )
    member = msg.member
    role_ids = frozenset(int(r) for r in member.role_ids) if member is not None else frozenset()
    return IncomingMessage(
        guild_id=int(event.guild_id),
        channel_id=int(event.channel_id),
        message_id=int(msg.id),
        author_id=int(author.id),
        content=msg.content or "",
        attachments=attachments,
        embed_image_urls=_embed_image_urls(msg.embeds),
        is_bot=bool(author.is_bot),
        is_webhook=msg.webhook_id is not None,
        author_role_ids=role_ids,
    )


#: Bounded size of the (message_id, url) already-published cache. At ~120 bytes
#: an entry this is under 1 MiB, and old entries only matter while a message is
#: still plausibly being edited.
_SEEN_CACHE_MAX = 8192


#: Async predicate the gateway uses to decide whether the join backfill can
#: post cards for a guild yet. Returns ``True`` when a review channel is
#: already linked -- see ``on_guild_join`` for the rationale.
type HasReviewChannel = Callable[[int], Awaitable[bool]]


class GatewayService:
    """Owns the hikari bot, the event bus, and the health server."""

    def __init__(
        self,
        settings: Settings,
        bus: Bus,
        config_cache: GuildConfigCache,
        health: HealthServer,
        *,
        fetch_message: FetchMessage | None = None,
        history: HistoryReader | None = None,
        has_review_channel: HasReviewChannel | None = None,
        trail: MessageTrail | None = None,
    ) -> None:
        self._settings = settings
        self._trail = trail
        self._bus = bus
        self._config = config_cache
        self._health = health
        self._fetch_message = fetch_message
        self._history = history
        #: Async predicate: does this guild already have a review channel?
        #: When wired, ``on_guild_join`` skips the join backfill for guilds
        #: whose ``review_channel_id`` is ``None`` -- there is no point
        #: scanning three days of history when every card produced would be
        #: silently dropped at the report boundary. The deferred scan then
        #: runs from :meth:`run_deferred_join_backfill` after ``/setup``
        #: links a channel. ``None`` preserves the old always-scan behavior
        #: for callers that never had a setup gap (distributed mode).
        self._has_review_channel = has_review_channel
        self._inflight: set[asyncio.Task[None]] = set()
        # LRU of already-published (message_id, image_url) pairs, so an edited
        # message only re-enters the pipeline for images we have not seen.
        self._seen: OrderedDict[tuple[int, str], None] = OrderedDict()

    async def on_message(self, event: hikari.GuildMessageCreateEvent) -> None:
        """Filter and publish image events for one message."""
        msg = to_incoming(event)
        if self._trail is not None:  # IDs only, for the post-ban cleanup
            self._trail.record(msg)
        await self._scan(msg, trigger="create")

    async def on_message_update(self, event: hikari.GuildMessageUpdateEvent) -> None:
        """Scan edited messages: only images not already published for this message.

        Covers the post-innocent-then-edit-scam-in bypass and late link-unfurl
        embeds. Partial updates that omit the author (typical for unfurls) are
        resolved with one REST fetch, and only when the delta actually carries
        image material.
        """
        msg = to_incoming_update(event)
        if msg is None:
            if self._fetch_message is None or not _update_may_have_images(event.message):
                return
            try:
                full = await self._fetch_message(int(event.channel_id), int(event.message.id))
            except Exception as exc:
                _log.warning(
                    "gateway_update_fetch_failed",
                    guild_id=int(event.guild_id),
                    message_id=int(event.message.id),
                    error=str(exc),
                )
                return
            msg = message_to_incoming(full, guild_id=int(event.guild_id))
        await self._scan(msg, trigger="update", only_unseen=True)

    async def _scan(self, msg: IncomingMessage, *, trigger: str, only_unseen: bool = False) -> None:
        config = await self._config.get(msg.guild_id)
        if not self._should_scan(config, msg):
            return
        with correlation_context() as cid:
            events = build_events(
                msg, correlation_id=cid, max_images=self._settings.gateway_max_attachments
            )
            if only_unseen:
                events = [e for e in events if (msg.message_id, e.url) not in self._seen]
            for image_event in events:
                self._mark_seen(msg.message_id, image_event.url)
                await self._bus.publish(SUBJECT_MESSAGE_IMAGE, image_event)
            if events:
                _log.info(
                    "gateway_published",
                    guild_id=msg.guild_id,
                    message_id=msg.message_id,
                    images=len(events),
                    trigger=trigger,
                )

    def _mark_seen(self, message_id: int, url: str) -> None:
        key = (message_id, url)
        self._seen[key] = None
        self._seen.move_to_end(key)
        while len(self._seen) > _SEEN_CACHE_MAX:
            self._seen.popitem(last=False)

    async def on_guild_join(self, event: hikari.GuildJoinEvent) -> None:
        """Publish a ``guild_joined.v1`` event so moderation can provision setup."""
        guild = event.guild
        with correlation_context() as cid:
            await self._bus.publish(
                SUBJECT_GUILD_JOINED,
                GuildJoinedEvent(
                    correlation_id=cid,
                    occurred_at=datetime.now(UTC),
                    guild_id=int(event.guild_id),
                    guild_name=guild.name if guild is not None else None,
                    owner_id=int(guild.owner_id) if guild is not None else None,
                ),
            )
        _log.info("gateway_guild_joined", guild_id=int(event.guild_id))
        if self._history is not None and self._settings.gateway_join_scan_days > 0:
            # Backfill in the background: joining a big guild must not block
            # the event listener. The task is tracked so drain() awaits it.
            # ``_maybe_join_backfill`` is what actually gates on the guild
            # having a review channel linked -- see its docstring.
            self.track(asyncio.create_task(self._maybe_join_backfill(int(event.guild_id))))

    async def _maybe_join_backfill(self, guild_id: int) -> None:
        """Run the join backfill only when there is somewhere to report.

        The old always-scan path spent three days of history on a guild whose
        ``review_channel_id`` was still ``None``, and every card produced was
        silently dropped at ``coordinator._post_report``'s
        ``review_channel_id is None`` guard -- "what's the point if nothing
        will fire". This gate skips the scan when the predicate says no channel
        is linked; :meth:`run_deferred_join_backfill` runs it once ``/setup``
        links one.

        When no predicate is wired (distributed mode's own setup) the old
        behavior is preserved: always scan on join.
        """
        if self._has_review_channel is not None:
            try:
                linked = await self._has_review_channel(guild_id)
            except Exception:
                # Fail-closed to "defer": a lookup failure that led to a
                # discarded scan is a worse regression than a slightly late
                # scan that runs on the next ``/setup`` (or never, if the
                # admin never runs setup -- in which case the scan would
                # have been discarded anyway).
                _log.warning(
                    "join_backfill_review_channel_check_failed",
                    guild_id=guild_id,
                    exc_info=True,
                )
                return
            if not linked:
                _log.info(
                    "join_backfill_deferred_no_review_channel",
                    guild_id=guild_id,
                    days=self._settings.gateway_join_scan_days,
                )
                return
        await self._join_backfill(guild_id)

    async def run_deferred_join_backfill(self, guild_id: int) -> None:
        """Run a previously-deferred join backfill after ``/setup`` links a channel.

        Called from :class:`InteractionService`'s post-commit
        ``on_review_channel_linked`` hook. Idempotency is by design a soft
        property: the ``/setup`` hook only fires on the first-link transition,
        and any detection persisted before this scan (that still has
        ``reported_at IS NULL``) is picked up by the sibling backlog replay
        rather than by re-running the scan. Wraps the internal implementation
        so the caller does not have to reason about the always-scan predicate.
        """
        if self._history is None or self._settings.gateway_join_scan_days <= 0:
            return
        await self._join_backfill(guild_id)

    async def _join_backfill(self, guild_id: int) -> None:
        """Scan the last ``gateway_join_scan_days`` of history in a new guild.

        Mods usually install the bot *because* a scam wave is already underway,
        so the messages that motivated the install are in recent history, not
        the future. Bounded by channel and per-channel message caps; a channel
        the bot cannot read (missing permission) is skipped rather than failing
        the whole backfill.
        """
        assert self._history is not None  # guarded by the caller
        try:
            channel_ids = await self._history.list_text_channel_ids(guild_id)
        except Exception as exc:
            _log.warning("join_backfill_channels_failed", guild_id=guild_id, error=str(exc))
            return
        channels_read, messages_scanned = await self.rescan_channels(
            guild_id,
            channel_ids[: self._settings.gateway_join_scan_max_channels],
            trigger="join_backfill",
        )
        _log.info(
            "join_backfill_done",
            guild_id=guild_id,
            channels=channels_read,
            messages=messages_scanned,
            days=self._settings.gateway_join_scan_days,
        )

    async def rescan_channels(
        self, guild_id: int, channel_ids: Sequence[int], *, trigger: str
    ) -> tuple[int, int]:
        """Rescan recent history in each channel; returns (channels, messages).

        Shared by the join backfill and by the access-regained rescan, so both
        paths go through the identical live-scan filters. A channel that cannot
        be read is skipped without failing the others.
        """
        if self._history is None or self._settings.gateway_join_scan_days <= 0:
            return (0, 0)
        after = datetime.now(UTC) - timedelta(days=self._settings.gateway_join_scan_days)
        channels_read = 0
        messages_scanned = 0
        for channel_id in channel_ids:
            scanned = await self.rescan_channel(guild_id, channel_id, after=after, trigger=trigger)
            if scanned is None:
                continue
            channels_read += 1
            messages_scanned += scanned
        return (channels_read, messages_scanned)

    async def rescan_channel(
        self, guild_id: int, channel_id: int, *, after: datetime, trigger: str
    ) -> int | None:
        """Rescan one channel's recent history; ``None`` when it cannot be read.

        Reuses the exact live-scan path (per-guild filters, image extraction,
        publish) with ``only_unseen=True`` so a message that also arrives live
        is not published twice -- which is what makes it safe to rescan a
        channel the bot has just regained access to.
        """
        if self._history is None:
            return None
        try:
            messages = await self._history.fetch_recent_messages(
                channel_id,
                after=after,
                limit=self._settings.gateway_join_scan_messages_per_channel,
            )
        except Exception as exc:
            # Typical: no READ_MESSAGE_HISTORY / VIEW_CHANNEL in this channel.
            _log.info(
                "rescan_channel_skipped",
                guild_id=guild_id,
                channel_id=channel_id,
                trigger=trigger,
                error=str(exc),
            )
            return None
        for message in messages:
            await self._scan(
                message_to_incoming(message, guild_id=guild_id),
                trigger=trigger,
                only_unseen=True,
            )
        return len(messages)

    @staticmethod
    def _should_scan(config: GuildConfig, msg: IncomingMessage) -> bool:
        return config.should_scan(
            channel_id=msg.channel_id,
            uploader_id=msg.author_id,
            author_role_ids=msg.author_role_ids,
            is_bot=msg.is_bot,
            is_webhook=msg.is_webhook,
        )

    def track(self, task: asyncio.Task[None]) -> None:
        """Track an in-flight publish task so shutdown can drain it."""
        self._inflight.add(task)
        task.add_done_callback(self._inflight.discard)

    async def drain(self) -> None:
        """Await all in-flight publish tasks during graceful shutdown."""
        if self._inflight:
            await asyncio.gather(*self._inflight, return_exceptions=True)


async def _amain() -> None:
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="optimus-gateway")

    bus, nc = await EventBus.connect(settings.nats_url)
    await bus.ensure_stream()

    redis = _open_redis(settings)
    from optimus.db.engine import create_engine, create_session_factory, session_scope

    engine = create_engine()
    factory = create_session_factory(engine)

    def loader() -> object:
        return session_scope(factory)

    config_cache = GuildConfigCache(redis, loader)

    health = HealthServer(host=settings.health_host, port=settings.health_port)
    health.add_readiness_check(nats_check(nc), name="nats")
    if redis is not None:
        health.add_readiness_check(redis_check(redis), name="redis")
    await health.start()

    bot = hikari.GatewayBot(token=settings.discord_token, banner=None, intents=GATEWAY_INTENTS)
    health.add_readiness_check(shards_check(bot), name="shards")

    async def _fetch(channel_id: int, message_id: int) -> hikari.Message:
        return await bot.rest.fetch_message(channel_id, message_id)

    service = GatewayService(settings, bus, config_cache, health, fetch_message=_fetch)

    @bot.listen(hikari.GuildMessageCreateEvent)
    async def _on_message(event: hikari.GuildMessageCreateEvent) -> None:
        await service.on_message(event)

    @bot.listen(hikari.GuildMessageUpdateEvent)
    async def _on_message_update(event: hikari.GuildMessageUpdateEvent) -> None:
        await service.on_message_update(event)

    @bot.listen(hikari.GuildJoinEvent)
    async def _on_guild_join(event: hikari.GuildJoinEvent) -> None:
        await service.on_guild_join(event)

    try:
        await bot.start(**shard_start_kwargs(settings))  # type: ignore[arg-type]
        await bot.join()
    finally:
        health.set_live(False)
        await service.drain()
        with contextlib.suppress(Exception):
            await bot.close()
        with contextlib.suppress(Exception):
            await nc.drain()
        await health.stop()
        await engine.dispose()


def _open_redis(settings: Settings) -> object | None:
    try:
        import redis.asyncio as aioredis

        return aioredis.from_url(settings.redis_url, decode_responses=True)
    except Exception:  # pragma: no cover - redis optional at boot
        _log.warning("redis_unavailable_gateway")
        return None


def main() -> None:
    """Console entrypoint: ``python -m optimus.services.gateway``."""
    asyncio.run(_amain())


if __name__ == "__main__":
    main()
