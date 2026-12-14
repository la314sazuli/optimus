"""Moderation service runtime: bus + Discord REST + persistence wiring.

Consumes ``verdict.v1`` (and ``swarm_alert.v1`` for safe-mode signals and
report enrichment), runs the :class:`ModerationCoordinator`, applies actions via
the hikari REST client, posts reports to the auto-provisioned review channel,
and emits ``action_result.v1``. ``guild_joined.v1`` triggers review-channel
provisioning.

Almost everything here is side-effecting glue; the testable logic lives in
:mod:`policy`, :mod:`boundaries`, :mod:`safemode`, :mod:`actions`,
:mod:`coordinator`, and :mod:`review`.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from optimus.bus import Bus
from optimus.bus.nats import EventBus
from optimus.contracts.events import (
    SUBJECT_ACTION_RESULT,
    SUBJECT_GUILD_JOINED,
    SUBJECT_INDEX_INVALIDATE,
    SUBJECT_SWARM_ALERT,
    SUBJECT_VERDICT,
    Action,
    ActionResultEvent,
    GuildJoinedEvent,
    IndexInvalidateEvent,
    SwarmAlertEvent,
    VerdictEvent,
)
from optimus.core.circuit import CircuitBreaker
from optimus.core.config import Settings, get_settings
from optimus.core.health import HealthServer
from optimus.core.logging import configure_logging, get_logger
from optimus.core.ratelimit import InMemoryRateLimiter, RateLimit, RateLimiter, RedisRateLimiter
from optimus.core.readiness import db_check, nats_check, redis_check
from optimus.db.engine import (
    SessionScope,
    create_engine,
    create_session_factory,
    session_scope,
)
from optimus.db.models import Detection, Guild
from optimus.db.repositories import (
    DetectionRepository,
    GuildRepository,
    ModActionRepository,
)
from optimus.services.moderation.actions import ActionExecutor, ActionIdempotency
from optimus.services.moderation.boundaries import TargetContext
from optimus.services.moderation.clears import cleared_channels_query, settlement_cleared_query
from optimus.services.moderation.cooldown import Cooldown
from optimus.services.moderation.coordinator import (
    CardCleanup,
    GuildModConfig,
    ModerationCoordinator,
)
from optimus.services.moderation.priority import PriorityDispatcher
from optimus.services.moderation.sweep import CampaignSweeper, SweepOutcome
from optimus.services.moderation.targets import resolve_target
from optimus.shared.actors import SYSTEM_ACTOR
from optimus.shared.leftovers import LeftoverCleanup, with_delete
from optimus.shared.outcomes import ActionResult
from optimus.shared.permissions import PermissionProbe
from optimus.shared.review import AUTO_ACTION_PREFIX, ReportData
from optimus.shared.thresholds import queue_threshold

_log = get_logger(__name__)

#: Moderator decisions that close a report; anything else is still open.
DECIDED_ACTIONS = frozenset({"confirmed", "dismissed", "banned", "reversed"})


class ModerationService:
    """Owns the coordinator, persistence, and bus emission for moderation."""

    def __init__(
        self,
        settings: Settings,
        bus: Bus,
        coordinator: ModerationCoordinator,
        session_scope_factory: SessionScope,
    ) -> None:
        self._settings = settings
        self._bus = bus
        self._coordinator = coordinator
        self._scope = session_scope_factory

    def attach_permission_probe(self, probe: PermissionProbe) -> None:
        """Forward a permission probe to the coordinator's action executor."""
        self._coordinator.attach_permission_probe(probe)

    async def on_verdict(self, event: VerdictEvent) -> None:
        """Decide + apply moderation for one verdict and emit the result."""
        result = await self._coordinator.handle_verdict(event)
        await self._emit_result(event, result)

    async def on_swarm_alert(self, event: SwarmAlertEvent) -> None:
        """Record a swarm alert (safe-mode signals are evaluated upstream)."""
        _log.info(
            "swarm_alert_received",
            distinct_guilds=event.distinct_guilds,
            window_seconds=event.window_seconds,
        )

    async def on_guild_joined(self, event: GuildJoinedEvent) -> None:
        """Ensure the guild row exists so config + review channel can be set up."""
        async with self._scope() as session:
            repo = GuildRepository(session)
            if await repo.get(event.guild_id) is None:
                await repo.upsert(Guild(guild_id=event.guild_id))
        _log.info("guild_joined", guild_id=event.guild_id)

    async def _emit_result(self, event: VerdictEvent, result: ActionResult) -> None:
        await self._bus.publish(
            SUBJECT_ACTION_RESULT,
            ActionResultEvent(
                correlation_id=event.correlation_id,
                occurred_at=datetime.now(UTC),
                guild_id=event.guild_id,
                channel_id=event.channel_id,
                message_id=event.message_id,
                attachment_id=event.attachment_id,
                uploader_id=event.uploader_id,
                idempotency_key=event.idempotency_key,
                action=result.action,
                success=result.success,
                detail=result.detail,
            ),
            msg_id=f"{event.idempotency_key}:{result.action.value}",
        )


def build_coordinator(
    settings: Settings,
    scope: SessionScope,
    *,
    rest: object,
    redis: object,
    bot_user_id: int,
    rate_limiter: RateLimiter | None = None,
    bus: Bus | None = None,
    leftovers: LeftoverCleanup | None = None,
) -> tuple[ModerationCoordinator, PriorityDispatcher[ActionResult]]:
    """Wire a :class:`ModerationCoordinator` from settings and shared clients.

    Returns the coordinator and its :class:`PriorityDispatcher`; the caller owns
    the dispatcher lifecycle (``start``/``stop``).

    ``rate_limiter`` is injectable so simple mode can supply the process-local
    :class:`InMemoryRateLimiter` (no Redis Lua ``EVAL``); when omitted the
    distributed default is the shared :class:`RedisRateLimiter`, unchanged.
    """
    # A runtime Redis outage degrades to a per-process per-guild bucket rather
    # than crashing the action path; the bucket count is bounded by guild count.
    if rate_limiter is None:
        rate_limiter = RedisRateLimiter(
            redis,
            prefix=settings.ratelimit_redis_prefix,
            fallback=InMemoryRateLimiter(),
        )
    cooldown = Cooldown(redis, window_seconds=settings.mod_dm_cooldown_seconds)
    guard = ActionIdempotency(redis)

    breaker = CircuitBreaker(
        failure_threshold=settings.mod_circuit_failure_threshold,
        recovery_time=settings.mod_circuit_recovery_seconds,
    )
    executor = ActionExecutor(
        rest,  # type: ignore[arg-type]
        rate_limiter,
        bot_user_id=bot_user_id,
        rate=RateLimit(
            capacity=settings.mod_action_rate_capacity,
            refill_rate=settings.mod_action_rate_refill,
        ),
        idempotency_acquire=guard.acquire,
        dm_cooldown=cooldown,
        breaker=breaker,
        rate_wait_seconds=settings.mod_action_rate_wait_seconds,
    )

    dispatcher: PriorityDispatcher[ActionResult] = PriorityDispatcher(
        concurrency=settings.mod_dispatch_concurrency,
        max_queue=settings.mod_dispatch_max_queue,
        aging_seconds=settings.mod_dispatch_aging_seconds,
    )

    async def config(guild_id: int) -> GuildModConfig:
        async with scope() as session:
            guild = await GuildRepository(session).get(guild_id)
            action = Action(guild.action_policy) if guild is not None else Action.REPORT_ONLY
            return GuildModConfig(
                guild_id=guild_id,
                configured_action=action,
                mod_queue_threshold=queue_threshold(guild, settings),
                auto_act_threshold=settings.mod_auto_act_threshold,
                safe_mode=guild.safe_mode if guild is not None else False,
                locale=guild.locale if guild is not None else "en",
                review_channel_id=guild.review_channel_id if guild is not None else None,
                timeout_seconds=settings.mod_timeout_seconds,
                ban_purge_seconds=(guild.ban_purge_hours if guild is not None else 24) * 3600,
                spread_channels=settings.mod_spread_channels,
                spread_window_seconds=settings.mod_spread_window_seconds,
            )

    async def target(guild_id: int, user_id: int) -> TargetContext | None:  # pragma: no cover
        return await resolve_target(rest, guild_id, user_id, bot_user_id)

    async def report(channel_id: int, data: ReportData) -> int | None:  # pragma: no cover
        return await _post_report(rest, channel_id, data)

    async def update_report(  # pragma: no cover
        channel_id: int, card_message_id: int, items: Sequence[ReportData]
    ) -> None:
        await _edit_report(rest, channel_id, card_message_id, items)

    async def audit(event: VerdictEvent, action: str, result: ActionResult) -> int | None:
        async with scope() as session:
            det_repo = DetectionRepository(session, event.guild_id)
            detection = await det_repo.get_by_idempotency_key(event.idempotency_key)
            if detection is None:
                detection = await det_repo.record(
                    Detection(
                        guild_id=event.guild_id,
                        message_id=event.message_id,
                        channel_id=event.channel_id,
                        attachment_id=event.attachment_id,
                        uploader_id=event.uploader_id,
                        distances=dict(event.distances),
                        verdict=event.verdict.value,
                        idempotency_key=event.idempotency_key,
                    )
                )
            await det_repo.set_action_taken(detection.id, action)
            await ModActionRepository(session, event.guild_id).record(
                actor_id=SYSTEM_ACTOR,
                # The audit trail keeps the plain action; only the detection
                # row carries the settled marker.
                action=action.removeprefix(AUTO_ACTION_PREFIX),
                target=str(event.uploader_id),
                payload={"success": result.success, "detail": result.detail},
            )
            return detection.id

    async def _sweep_delete(channel_id: int, message_id: int) -> None:
        # Resolved per call rather than bound at construction: the REST client
        # is only duck-typed here, and a deployment (or test) supplying a
        # narrower object must not break coordinator construction. A missing
        # method degrades to "sweep deletes nothing", never a startup crash.
        await rest.delete_message(channel_id, message_id)  # type: ignore[attr-defined]

    sweeper = CampaignSweeper(
        scope,
        delete_message=_sweep_delete,
        window_hours=settings.mod_sweep_window_hours,
        max_messages=settings.mod_sweep_max_messages,
    )

    async def sweep(event: VerdictEvent) -> SweepOutcome:
        outcome = await sweeper.sweep(
            event.guild_id,
            uploader_id=event.uploader_id,
            skip_message_id=event.message_id,
            added_by=SYSTEM_ACTOR,
        )
        if outcome.harvested and bus is not None:
            # The harvest is worthless until the detection worker reloads its
            # index -- otherwise the variants just blocklisted stay invisible
            # to the matcher and the next post sails through again. Linked
            # servers got copies, so their indexes reload too.
            for guild_id in (event.guild_id, *outcome.linked):
                with contextlib.suppress(Exception):
                    await bus.publish(
                        SUBJECT_INDEX_INVALIDATE,
                        IndexInvalidateEvent(
                            correlation_id=event.correlation_id,
                            occurred_at=datetime.now(UTC),
                            guild_id=guild_id,
                        ),
                    )
        return outcome

    async def mark_reported(
        guild_id: int, detection_id: int, card_message_id: int | None = None
    ) -> None:
        """Stamp ``detections.reported_at`` for the row a card was just posted for.

        Runs in its own scope: the coordinator's other closures already do
        the same, and the write is small enough that a fresh transaction is
        the safest thing to do under SQLite's single-writer lock (no risk of
        piggybacking on a transaction that is holding the write lock for
        something else).
        """
        async with scope() as session:
            await DetectionRepository(session, guild_id).set_reported_at(
                detection_id, datetime.now(UTC), review_message_id=card_message_id
            )

    async def close_cards(
        guild_id: int,
        uploader_id: int,
        keep_message_id: int,
        actor_id: int,
        review_channel_id: int | None,
    ) -> CardCleanup:
        """Close a confirmed uploader's other open cards and delete them.

        Same scope as the campaign sweep (that uploader, the sweep window), so
        a confirmation settles every card the campaign produced. Reads and
        writes in one short session; the Discord deletions run after it
        closes, so no transaction is held across REST calls.
        """
        since = datetime.now(UTC) - timedelta(hours=settings.mod_sweep_window_hours)
        async with scope() as session:
            repo = DetectionRepository(session, guild_id)
            rows = await repo.list_by_uploader_since(
                uploader_id, since, limit=settings.mod_sweep_max_messages
            )
            open_rows = [
                r
                for r in rows
                if int(r.message_id) != keep_message_id
                and r.reported_at is not None
                and r.action_taken not in DECIDED_ACTIONS
                # A card the bot settled itself is a record, not a question:
                # removing it left the review channel with nothing at all.
                and not r.action_taken.startswith(AUTO_ACTION_PREFIX)
            ]
            for row in open_rows:
                await repo.set_action_taken(row.id, "confirmed")
            if open_rows:
                await ModActionRepository(session, guild_id).record(
                    actor_id=actor_id,
                    action="review.campaign_close",
                    target=str(uploader_id),
                    payload={"detections": [r.id for r in open_rows]},
                )
            card_ids = sorted({int(r.review_message_id) for r in open_rows if r.review_message_id})
            message_ids = tuple(sorted({int(r.message_id) for r in open_rows}))
            closed = len(open_rows)
        deleted = 0
        if review_channel_id is not None:
            for card_id in card_ids:
                try:
                    await rest.delete_message(review_channel_id, card_id)  # type: ignore[attr-defined]
                except Exception:
                    _log.warning("campaign_card_delete_failed", guild_id=guild_id, card_id=card_id)
                    continue
                deleted += 1
        return CardCleanup(closed=closed, cards_deleted=deleted, message_ids=message_ids)

    async def settle_detections(guild_id: int, detection_ids: Sequence[int], action: str) -> None:
        """Record ``action`` on a post's earlier images once the post was handled."""
        async with scope() as session:
            repo = DetectionRepository(session, guild_id)
            for detection_id in detection_ids:
                await repo.set_action_taken(detection_id, action)

    spread_cleared = cleared_channels_query(scope, settings.mod_sweep_max_messages)
    settlement_cleared = settlement_cleared_query(scope, settings.mod_sweep_max_messages)

    coordinator = ModerationCoordinator(
        config=config,
        target=target,
        executor=executor,
        report=report,
        update_report=update_report,
        audit=audit,
        dispatcher=dispatcher,
        sweep=sweep,
        mark_reported=mark_reported,
        close_cards=close_cards,
        settle_detections=settle_detections,
        spread_cleared=spread_cleared,
        settlement_cleared=settlement_cleared,
        campaign_window_seconds=settings.mod_sweep_window_hours * 3600,
        requeue_attempts=settings.mod_action_requeue_attempts,
        requeue_delay_seconds=settings.mod_action_requeue_delay_seconds,
        leftovers=with_delete(leftovers, executor.delete_leftover),
    )
    return coordinator, dispatcher


async def _post_report(  # pragma: no cover
    rest: object, channel_id: int, data: ReportData | Sequence[ReportData]
) -> int | None:
    """Post one review card -- for one image, or merged for every image of a message."""
    from optimus.shared.review import build_card

    embeds, components = build_card([data] if isinstance(data, ReportData) else list(data))
    message = await rest.create_message(  # type: ignore[attr-defined]
        channel_id, embeds=embeds, components=components
    )
    return int(message.id)


async def _edit_report(  # pragma: no cover
    rest: object, channel_id: int, card_message_id: int, items: Sequence[ReportData]
) -> None:
    """Re-render a card in place: another image joined it, or it was confirmed."""
    from optimus.shared.review import build_card

    embeds, components = build_card(list(items))
    await rest.edit_message(  # type: ignore[attr-defined]
        channel_id, card_message_id, content=None, embeds=embeds, components=components
    )


async def _amain() -> None:  # pragma: no cover - runtime entrypoint
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="optimus-moderation")

    bus, nc = await EventBus.connect(settings.nats_url)
    await bus.ensure_stream(duplicate_window=settings.bus_duplicate_window_seconds)

    import redis.asyncio as aioredis

    redis = aioredis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_timeout=settings.redis_socket_timeout,
        socket_connect_timeout=settings.redis_socket_timeout,
    )

    import hikari

    rest_app = hikari.RESTApp()
    await rest_app.start()
    rest = rest_app.acquire(settings.discord_token, token_type=hikari.TokenType.BOT)
    rest.start()
    me = await rest.fetch_my_user()
    bot_user_id = int(me.id)

    engine = create_engine()
    factory = create_session_factory(engine)

    def scope() -> AbstractAsyncContextManager[AsyncSession]:
        return session_scope(factory)

    from optimus.services.moderation.rest_adapter import HikariRestActions

    coordinator, dispatcher = build_coordinator(
        settings,
        scope,
        rest=HikariRestActions(rest),
        redis=redis,
        bot_user_id=bot_user_id,
        bus=bus,
    )
    await dispatcher.start()
    service = ModerationService(settings, bus, coordinator, scope)

    health = HealthServer(host=settings.health_host, port=settings.health_port)
    health.add_readiness_check(nats_check(nc), name="nats")
    # Moderation persists case/action rows; with Postgres down it can only
    # nak-and-redeliver. Gate readiness on the DB so the probe is honest during a
    # DB outage, consistent with detection and interactions.
    health.add_readiness_check(db_check(scope), name="postgres")
    health.add_readiness_check(redis_check(redis), name="redis")
    await health.start()

    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(
            bus.consume(
                SUBJECT_VERDICT,
                durable="moderation",
                model=VerdictEvent,
                handler=service.on_verdict,
                batch=settings.detection_fetch_batch,
                max_deliver=settings.detection_max_deliver,
                max_inflight=settings.detection_max_inflight,
                ack_wait=settings.detection_ack_wait_seconds,
                stop_event=stop,
            )
        ),
        asyncio.create_task(
            bus.consume(
                SUBJECT_SWARM_ALERT,
                durable="moderation-swarm",
                model=SwarmAlertEvent,
                handler=service.on_swarm_alert,
                stop_event=stop,
            )
        ),
        asyncio.create_task(
            bus.consume(
                SUBJECT_GUILD_JOINED,
                durable="moderation-join",
                model=GuildJoinedEvent,
                handler=service.on_guild_joined,
                stop_event=stop,
            )
        ),
    ]
    try:
        await asyncio.gather(*tasks)
    finally:
        health.set_live(False)
        stop.set()
        with contextlib.suppress(Exception):
            await dispatcher.stop()
        with contextlib.suppress(Exception):
            await rest.close()
        with contextlib.suppress(Exception):
            await rest_app.close()
        with contextlib.suppress(Exception):
            await nc.drain()
        await health.stop()
        await engine.dispose()


def main() -> None:  # pragma: no cover
    """Console entrypoint: ``python -m optimus.services.moderation``."""
    asyncio.run(_amain())


if __name__ == "__main__":  # pragma: no cover
    main()
