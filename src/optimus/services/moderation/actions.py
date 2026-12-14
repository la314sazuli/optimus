"""Execution of moderation actions against Discord, guarded for safety.

Every punitive action flows through :class:`ActionExecutor`, which layers four
protections over the raw Discord REST calls:

* a **per-guild token bucket** so a noisy guild cannot exhaust the global rate;
* a **circuit breaker** that fails fast when Discord is unhealthy;
* **exponential backoff with jitter** on transient REST failures;
* an **idempotency key** recorded per ``(guild, message, action)`` so a
  redelivered verdict never double-bans.

Actions are applied as **independent steps**. Deletion and punishment used to
run as one retried unit, so a refused delete (no ``Manage Messages`` in that
channel) aborted the method before the ban was ever attempted -- a scammer kept
posting because the bot could not clean up one channel. Each step now succeeds
or fails on its own, and every outcome is reported, so enforcement degrades
gracefully instead of collapsing.

The Discord surface is abstracted behind :class:`RestActions` so the executor is
testable without a live gateway. DM warnings are rate-limited per user via a
:class:`~optimus.services.moderation.cooldown.Cooldown`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol

from prometheus_client import Counter, Gauge

from optimus.contracts.events import Action
from optimus.core.backoff import BackoffPolicy
from optimus.core.circuit import CircuitBreaker, CircuitState
from optimus.core.logging import get_logger
from optimus.core.ratelimit import RateLimit, RateLimiter
from optimus.i18n import translate
from optimus.services.moderation.cooldown import Cooldown
from optimus.shared import permissions as perms
from optimus.shared.failures import Failure, FailureKind, classify
from optimus.shared.leftovers import LeftoverOutcome
from optimus.shared.outcomes import ActionResult, Step, StepOutcome
from optimus.shared.permissions import PermissionProbe

_log = get_logger(__name__)

#: Failure kinds where waiting and retrying can plausibly change the answer.
#: Permission refusals are excluded on purpose: they cannot resolve inside a
#: backoff window, so retrying them only burns rate limit and delays the report.
_RETRYABLE = frozenset(
    {
        FailureKind.RATE_LIMITED,
        FailureKind.TRANSIENT,
        FailureKind.UNKNOWN,
    }
)


# 0/1/2 encode closed/half_open/open so a dashboard can alert on "> 0".
_CIRCUIT_STATE_CODE = {
    CircuitState.CLOSED: 0,
    CircuitState.HALF_OPEN: 1,
    CircuitState.OPEN: 2,
}

CIRCUIT_STATE = Gauge(
    "optimus_moderation_circuit_state",
    "Discord REST circuit breaker state (0=closed, 1=half_open, 2=open).",
)
CIRCUIT_TRANSITIONS = Counter(
    "optimus_moderation_circuit_transitions_total",
    "Discord REST circuit breaker state transitions.",
    ["from_state", "to_state"],
)
BAN_LEFTOVERS = Counter(
    "optimus_ban_leftovers_total",
    "Post-ban cleanup deletes of messages Discord's ban purge missed, by outcome.",
    ["outcome"],
)


def _observe_circuit_transition(previous: CircuitState, current: CircuitState) -> None:
    """Record a breaker state change as a metric and a structured log line."""
    CIRCUIT_STATE.set(_CIRCUIT_STATE_CODE[current])
    CIRCUIT_TRANSITIONS.labels(from_state=previous.value, to_state=current.value).inc()
    _log.warning(
        "moderation_circuit_state_changed",
        from_state=previous.value,
        to_state=current.value,
    )


def render_dm(locale: str, *, guild: str) -> str:
    """Render the localized DM warning from the i18n catalog (English fallback)."""
    return translate("dm.warning", locale, guild=guild)


class RestActions(Protocol):
    """The minimal Discord REST surface the executor depends on."""

    async def delete_message(self, channel_id: int, message_id: int) -> None: ...

    async def timeout_member(
        self, guild_id: int, user_id: int, seconds: int, reason: str = ""
    ) -> None: ...

    async def kick_member(self, guild_id: int, user_id: int, reason: str) -> None: ...

    async def ban_member(
        self, guild_id: int, user_id: int, reason: str, purge_seconds: int = 0
    ) -> None: ...

    async def unban_member(self, guild_id: int, user_id: int, reason: str) -> None: ...

    async def send_dm(self, user_id: int, content: str) -> None: ...


@dataclass(frozen=True, slots=True)
class ActionRequest:
    """A fully-resolved request to apply one action to one detection."""

    guild_id: int
    channel_id: int
    message_id: int
    uploader_id: int
    action: Action
    idempotency_key: str
    guild_name: str = ""
    locale: str = "en"
    timeout_seconds: int = 3600
    #: Audit-log reason, sent as ``X-Audit-Log-Reason`` on the punitive call.
    #: This is the ONLY place a moderator can later read why the member was
    #: removed, so callers are expected to build it with
    #: :mod:`optimus.shared.reasons` rather than leave the
    #: default. The default is kept deliberately vague-but-honest for the
    #: handful of tests and tools that construct a request directly.
    reason: str = "Scam image \u2014 optimus enforcement"
    #: Discord-native "delete message history" window applied with a ban: the
    #: banned user's messages from the last N seconds are purged in ALL
    #: channels (like the manual ban dialog). 0 disables the purge.
    ban_purge_seconds: int = 0


#: The punitive step each action carries, if any.
_PUNITIVE_STEP: dict[Action, Step] = {
    Action.DELETE_TIMEOUT: Step.TIMEOUT,
    Action.DELETE_KICK: Step.KICK,
    Action.DELETE_BAN: Step.BAN,
}


#: Longest Discord ``retry_after`` the executor sleeps through inline.
MAX_RETRY_AFTER_SECONDS = 10.0


class ActionExecutor:
    """Applies moderation actions with rate-limiting, breaker, backoff, idempotency."""

    def __init__(
        self,
        rest: RestActions,
        rate_limiter: RateLimiter,
        *,
        bot_user_id: int,
        rate: RateLimit,
        idempotency_acquire: object,
        dm_cooldown: Cooldown,
        breaker: CircuitBreaker | None = None,
        backoff: BackoffPolicy | None = None,
        probe: PermissionProbe | None = None,
        rate_wait_seconds: float = 0.0,
    ) -> None:
        self._rest = rest
        self._probe = probe
        self._rl = rate_limiter
        self._bot_user_id = bot_user_id
        self._rate = rate
        #: How long to wait for a token before giving up as ``rate_limited``.
        #: 0 keeps the old fail-fast behaviour for direct test construction.
        self._rate_wait = max(0.0, rate_wait_seconds)
        self._acquire = idempotency_acquire
        self._dm_cooldown = dm_cooldown
        self._breaker = breaker or CircuitBreaker()
        # Attach metrics/logging to whichever breaker is used, including a
        # caller-injected one; add_state_listener is idempotent so this never
        # double-fires if the breaker was already wired with the observer.
        self._breaker.add_state_listener(_observe_circuit_transition)
        self._backoff = backoff or BackoffPolicy(max_attempts=3)
        # CIRCUIT_STATE is a process-global gauge; this assumes one executor per
        # process (the standard single-service-per-process deployment).
        CIRCUIT_STATE.set(_CIRCUIT_STATE_CODE[self._breaker.state])

    def attach_probe(self, probe: PermissionProbe) -> None:
        """Install the permission probe after construction.

        The gateway cache the probe reads only exists once the gateway client is
        created, which happens after the executor is wired. Late attachment is
        therefore the honest option; until it happens the executor simply has no
        probe and attempts every action, which is the previous behaviour.
        """
        self._probe = probe

    async def execute(self, req: ActionRequest) -> ActionResult:
        """Apply ``req`` exactly once, returning the outcome of every step.

        Returns a ``success=False`` result (rather than raising) on rate-limit
        exhaustion, idempotency replay, or REST failure so the caller can record
        an audit row in every case. Steps are independent: a refused delete no
        longer prevents the ban, and the result carries both outcomes.
        """
        if req.action in (Action.NONE, Action.REPORT_ONLY):
            return ActionResult(req.action, success=True, detail="no_enforcement")

        # The token comes first: claiming the idempotency key and then finding
        # the bucket empty burned the key, so a retry or redelivery of the
        # same action was rejected as a "duplicate" and nothing ever ran.
        if not await self._take_token(req.guild_id):
            return ActionResult(req.action, success=False, detail="rate_limited")

        if not await self._acquire(req.idempotency_key):  # type: ignore[operator]
            return ActionResult(req.action, success=False, detail="duplicate")

        steps = await self._apply(req)
        failed = tuple(s for s in steps if not s.success and s.step is not Step.DM)
        detail = failed[0].failure.detail if failed and failed[0].failure else None
        if failed:
            # An enforcement failure must be loud, and it must name a cause an
            # admin can act on rather than just an exception class.
            _log.warning(
                "moderation_action_failed",
                action=req.action.value,
                guild_id=req.guild_id,
                channel_id=req.channel_id,
                message_id=req.message_id,
                uploader_id=req.uploader_id,
                failed_steps=[s.step.value for s in failed],
                causes=[s.failure.detail for s in failed if s.failure],
                missing=[name for s in failed for name in s.missing],
            )
        return ActionResult(req.action, success=not failed, detail=detail, steps=steps)

    async def _take_token(self, guild_id: int) -> bool:
        """Take one action token for ``guild_id``, waiting up to the deadline.

        Every action here is protective (delete, timeout, kick, ban), so an
        empty bucket means "a moment later", not "never": failing fast left
        the scam up and the card waiting on a moderator. The wait is bounded
        so a sustained raid still ends in ``rate_limited`` instead of piling
        up callers.
        """
        key = f"modact:{guild_id}"
        if await self._rl.acquire(key, self._rate):
            return True
        if self._rate_wait <= 0:
            return False
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._rate_wait
        step = 1.0 / self._rate.refill_rate
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return False
            await asyncio.sleep(min(step, remaining))
            if await self._rl.acquire(key, self._rate):
                return True

    async def delete_leftover(
        self, guild_id: int, channel_id: int, message_id: int
    ) -> LeftoverOutcome:
        """Delete one leftover message of a banned user (:mod:`optimus.shared.leftovers`).

        It never waits for a token: the cleanup must not queue bans and deletes
        behind it, so an empty bucket is ``FAILED`` and a later pass, if any, retries.
        Otherwise it uses the same preflight, breaker and backoff as any delete.
        A message that is already gone (404 / Unknown Message, e.g. Discord's
        purge got there first) is ``GONE``.
        """
        outcome = await self._delete_leftover(guild_id, channel_id, message_id)
        BAN_LEFTOVERS.labels(outcome=outcome.value).inc()
        return outcome

    async def _delete_leftover(
        self, guild_id: int, channel_id: int, message_id: int
    ) -> LeftoverOutcome:
        if not await self._rl.acquire(f"modact:{guild_id}", self._rate):
            return LeftoverOutcome.FAILED
        req = ActionRequest(
            guild_id, channel_id, message_id, 0, Action.REPORT_ONLY, f"leftover:{message_id}"
        )
        # The adapter's plain delete swallows a 404; the strict one raises it so
        # "already gone" stays distinguishable from "deleted now". It is caught
        # here, inside the breaker's call, so gone leftovers (the common case
        # when Discord's purge got there first) never count as REST failures.
        delete = getattr(self._rest, "delete_message_strict", self._rest.delete_message)
        gone = False

        async def call() -> None:
            nonlocal gone
            try:
                await delete(channel_id, message_id)
            except Exception as exc:
                # Any 404 (Unknown Message or Unknown Channel), like the plain delete.
                if getattr(exc, "status", None) != 404 and not classify(exc).satisfied:
                    raise
                gone = True

        step = await self._delete(req, call)
        if not step.success:
            return LeftoverOutcome.FAILED
        return LeftoverOutcome.GONE if gone or step.failure else LeftoverOutcome.DELETED

    async def _apply(self, req: ActionRequest) -> tuple[StepOutcome, ...]:
        """Run every step of ``req`` independently, collecting outcomes.

        The delete runs first (it is the visible harm) but its result never
        gates the punitive step: when the bot cannot clean a channel, the
        offender is still removed, which is what stops the campaign.
        """
        outcomes: list[StepOutcome] = [await self._delete(req)]
        punitive = _PUNITIVE_STEP.get(req.action)
        if punitive is not None:
            outcomes.append(await self._punish(req, punitive))
        # Only warn the user if something actually happened to them. Telling
        # someone their message was removed when nothing was enforced is both
        # false and a wasted request during an outage or permission gap.
        if any(o.success for o in outcomes):
            dm = await self._maybe_dm(req)
            if dm is not None:
                outcomes.append(dm)
        return tuple(outcomes)

    async def _delete(
        self, req: ActionRequest, call: Callable[[], Awaitable[None]] | None = None
    ) -> StepOutcome:
        preflight = (
            await perms.preflight_delete(self._probe, req.guild_id, req.channel_id)
            if self._probe is not None
            else perms.PreflightResult(ok=True)
        )
        if not preflight.ok:
            # Skipping is not giving up: the outcome records a recoverable
            # permission gap, so the report names the fix and a later
            # permission grant can complete the cleanup.
            _log.info(
                "moderation_delete_skipped",
                guild_id=req.guild_id,
                channel_id=req.channel_id,
                missing=list(preflight.missing),
            )
            return StepOutcome(
                Step.DELETE,
                success=False,
                failure=preflight.failure,
                skipped=True,
                missing=preflight.missing,
            )
        return await self._attempt(
            Step.DELETE,
            req,
            call or (lambda: self._rest.delete_message(req.channel_id, req.message_id)),
        )

    async def _punish(self, req: ActionRequest, step: Step) -> StepOutcome:
        preflight = (
            await perms.preflight_punitive(self._probe, req.guild_id, req.action)
            if self._probe is not None
            else perms.PreflightResult(ok=True)
        )
        if not preflight.ok:
            _log.info(
                "moderation_punitive_skipped",
                guild_id=req.guild_id,
                action=req.action.value,
                missing=list(preflight.missing),
            )
            return StepOutcome(
                step,
                success=False,
                failure=preflight.failure,
                skipped=True,
                missing=preflight.missing,
            )
        return await self._attempt(step, req, lambda: self._punitive_call(req, step))

    def _punitive_call(self, req: ActionRequest, step: Step) -> Awaitable[None]:
        if step is Step.TIMEOUT:
            return self._rest.timeout_member(
                req.guild_id, req.uploader_id, req.timeout_seconds, req.reason
            )
        if step is Step.KICK:
            return self._rest.kick_member(req.guild_id, req.uploader_id, req.reason)
        return self._rest.ban_member(
            req.guild_id, req.uploader_id, req.reason, purge_seconds=req.ban_purge_seconds
        )

    async def _attempt(
        self,
        step: Step,
        req: ActionRequest,
        call: Callable[[], Awaitable[None]],
    ) -> StepOutcome:
        """Run one REST call, retrying only what a retry could actually fix.

        Retrying a permission refusal is pure waste -- the answer cannot change
        within a backoff window -- so only rate limits and Discord-side faults
        are retried. Everything else returns its classified cause immediately.
        """
        root: Failure | None = None
        last: Failure | None = None
        for attempt in range(self._backoff.max_attempts):
            try:
                await self._breaker.call(call)
            except Exception as exc:
                last = classify(exc)
                if root is None and last.kind is not FailureKind.CIRCUIT_OPEN:
                    # Keep the first real cause: once a retry trips the breaker,
                    # "circuit_open" would otherwise bury the actual reason the
                    # call failed, which is what an admin needs to see.
                    root = last
                if last.satisfied:
                    # The goal already holds (message gone, user already
                    # banned): success, not failure.
                    _log.debug(
                        "moderation_step_already_satisfied",
                        step=step.value,
                        guild_id=req.guild_id,
                        cause=last.detail,
                    )
                    return StepOutcome(step, success=True, failure=last)
                if last.kind not in _RETRYABLE:
                    return StepOutcome(step, success=False, failure=root or last)
                if attempt + 1 >= self._backoff.max_attempts:
                    break
                delay = self._backoff.delay(attempt)
                if last.retry_after > 0:
                    if last.retry_after > MAX_RETRY_AFTER_SECONDS:
                        # Discord wants a long pause: retrying sooner is a
                        # guaranteed repeat 429, so hand back the failure.
                        break
                    # Honour Discord's own pause instead of a 0.1 s jitter
                    # that only produced more 429s.
                    delay = max(delay, last.retry_after)
                await asyncio.sleep(delay)
                continue
            return StepOutcome(step, success=True)
        return StepOutcome(step, success=False, failure=root or last)

    async def _maybe_dm(self, req: ActionRequest) -> StepOutcome | None:
        """Best-effort warning DM. Never affects whether enforcement succeeded."""
        if req.uploader_id == self._bot_user_id:
            return None
        if not await self._dm_cooldown.acquire(str(req.uploader_id)):
            return None
        content = render_dm(req.locale, guild=req.guild_name or str(req.guild_id))
        try:
            await self._rest.send_dm(req.uploader_id, content)
        except Exception as exc:
            # Closed DMs are routine; log without a stack trace at debug level so
            # a systematic delivery failure is still observable per guild.
            failure = classify(exc)
            _log.debug(
                "moderation_dm_failed",
                guild_id=req.guild_id,
                error=type(exc).__name__,
                cause=failure.detail,
            )
            return StepOutcome(Step.DM, success=False, failure=failure)
        return StepOutcome(Step.DM, success=True)


class ActionIdempotency:
    """SET NX guard for action execution (separate keyspace from detection)."""

    def __init__(self, redis: object, *, ttl_seconds: int = 86_400) -> None:
        self._redis = redis
        self._ttl = ttl_seconds

    async def acquire(self, key: str) -> bool:
        result = await self._redis.set(key, "1", nx=True, ex=self._ttl)  # type: ignore[attr-defined]
        return result is True or result == "OK"
