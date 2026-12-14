"""Shared coordinator builders: a fake REST client, events, configs and targets."""

from __future__ import annotations

from datetime import UTC, datetime

from optimus.contracts.events import Action, Verdict, VerdictEvent
from optimus.core.backoff import BackoffPolicy
from optimus.core.circuit import CircuitBreaker
from optimus.core.ratelimit import InMemoryRateLimiter, RateLimit
from optimus.services.moderation.actions import ActionExecutor
from optimus.services.moderation.boundaries import TargetContext
from optimus.services.moderation.cooldown import Cooldown
from optimus.services.moderation.coordinator import GuildModConfig, ModerationCoordinator
from optimus.services.moderation.priority import PriorityDispatcher
from optimus.shared.review import ReportData


class FakeRest:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.dms: list[int] = []
        self.ban_purges: list[int] = []
        self.reasons: list[str] = []

    async def delete_message(self, channel_id: int, message_id: int) -> None:
        self.calls.append("delete_message")

    async def timeout_member(
        self, guild_id: int, user_id: int, seconds: int, reason: str = ""
    ) -> None:
        self.calls.append("timeout_member")
        self.reasons.append(reason)

    async def kick_member(self, guild_id: int, user_id: int, reason: str) -> None:
        self.calls.append("kick_member")
        self.reasons.append(reason)

    async def ban_member(
        self, guild_id: int, user_id: int, reason: str, purge_seconds: int = 0
    ) -> None:
        self.calls.append("ban_member")
        self.reasons.append(reason)
        self.ban_purges.append(purge_seconds)

    async def unban_member(self, guild_id: int, user_id: int, reason: str) -> None:
        self.calls.append("unban_member")

    async def send_dm(self, user_id: int, content: str) -> None:
        self.dms.append(user_id)


def make_event(
    *,
    verdict: Verdict = Verdict.SCAM,
    confidence: float = 0.95,
    source_url: str | None = None,
) -> VerdictEvent:
    return VerdictEvent(
        correlation_id="c",
        occurred_at=datetime.now(UTC),
        guild_id=1,
        channel_id=2,
        message_id=3,
        attachment_id=4,
        uploader_id=42,
        idempotency_key="idem-1",
        verdict=verdict,
        confidence=confidence,
        source_url=source_url,
    )


def make_coordinator(
    *,
    rest: FakeRest,
    redis: object,
    cfg: GuildModConfig,
    target: TargetContext | None,
    reports: list[ReportData],
    audits: list[tuple[str, bool]],
    dispatcher: PriorityDispatcher | None = None,
    sweep: object | None = None,
) -> ModerationCoordinator:
    from optimus.services.moderation.actions import ActionIdempotency

    executor = ActionExecutor(
        rest,
        InMemoryRateLimiter(),
        bot_user_id=999,
        rate=RateLimit(capacity=10.0, refill_rate=0.001),
        idempotency_acquire=ActionIdempotency(redis).acquire,
        dm_cooldown=Cooldown(redis, window_seconds=3600),
        breaker=CircuitBreaker(),
        backoff=BackoffPolicy(base=0.001, max_delay=0.002, max_attempts=2),
    )

    async def config(_gid: int) -> GuildModConfig:
        return cfg

    async def resolve_target(_gid: int, _uid: int) -> TargetContext | None:
        return target

    async def post(_chan: int, data: ReportData) -> int | None:
        reports.append(data)
        return 7

    async def audit(event: VerdictEvent, action: str, result: object) -> int | None:
        audits.append((action, result.success))  # type: ignore[attr-defined]
        return 7

    return ModerationCoordinator(
        config=config,
        target=resolve_target,
        executor=executor,
        report=post,
        audit=audit,
        dispatcher=dispatcher,
        sweep=sweep,  # type: ignore[arg-type]
    )


def make_cfg(**kw: object) -> GuildModConfig:
    base: dict[str, object] = {
        "guild_id": 1,
        "configured_action": Action.DELETE_BAN,
        "mod_queue_threshold": 0.5,
        "auto_act_threshold": 0.85,
        "safe_mode": False,
        "review_channel_id": 100,
    }
    base.update(kw)
    return GuildModConfig(**base)  # type: ignore[arg-type]


def make_target(**kw: object) -> TargetContext:
    base: dict[str, object] = {
        "user_id": 42,
        "guild_owner_id": 1,
        "bot_user_id": 999,
        "is_administrator": False,
        "top_role_position": 1,
        "bot_top_role_position": 5,
    }
    base.update(kw)
    return TargetContext(**base)  # type: ignore[arg-type]
