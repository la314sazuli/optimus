"""Application configuration loaded from the environment (prefix ``OPTIMUS_``)."""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Self

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from optimus.core.sharding import parse_shard_ids


class Mode(StrEnum):
    """Process-composition mode.

    ``SIMPLE`` (the default) runs every service in one asyncio process over an
    in-process bus with SQLite and in-memory backends — zero external services,
    ideal for getting started. ``DISTRIBUTED`` is the six-service deployment wired
    over NATS/Redis/Postgres, run via the per-service entrypoints.
    """

    SIMPLE = "simple"
    DISTRIBUTED = "distributed"


class Tenancy(StrEnum):
    """Deployment tenancy mode."""

    SINGLE = "single"
    MULTI = "multi"


class Sensitivity(StrEnum):
    """Per-guild detection sensitivity preset."""

    STRICT = "strict"
    BALANCED = "balanced"
    PERMISSIVE = "permissive"


class RateLimitBackend(StrEnum):
    """Rate-limiter backend selection.

    ``MEMORY`` keeps the legacy per-process token bucket (correct for a single
    replica). ``REDIS`` shares one bucket across replicas via Redis so effective
    limits do not multiply with replica count.
    """

    MEMORY = "memory"
    REDIS = "redis"


class Settings(BaseSettings):
    """Runtime settings.

    Every field maps to an ``OPTIMUS_``-prefixed environment variable.
    """

    model_config = SettingsConfigDict(
        env_prefix="OPTIMUS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    #: Process-composition mode. ``simple`` (default) runs everything in one
    #: process with zero external services; ``distributed`` is the six-service
    #: NATS/Redis/Postgres deployment. See :class:`Mode`.
    mode: Mode = Mode.SIMPLE

    tenancy: Tenancy = Tenancy.SINGLE

    # Discord
    discord_token: str = ""
    discord_client_id: str = ""
    discord_client_secret: str = ""

    # Gateway sharding
    #: Total number of gateway shards across the whole deployment. Unset (None)
    #: defers to hikari's automatic sharding (recommended for small fleets);
    #: Discord mandates sharding past ~2,500 guilds. When set, every replica
    #: must agree on the same value.
    shard_count: int | None = Field(default=None, ge=1)
    #: Which shard ids THIS replica should run, as a spec string parsed into a
    #: sorted tuple of ids (e.g. ``"0,1"`` or ``"0-3"``). Unset (None) means
    #: this replica runs all shards (the single-process default). When set,
    #: ``shard_count`` must also be set and every id must be ``< shard_count``.
    shard_ids: tuple[int, ...] | None = None

    # Datastores
    database_url: str = "postgresql+asyncpg://optimus:optimus@localhost:5432/optimus"
    redis_url: str = "redis://localhost:6379/0"
    #: Per-operation socket timeout (seconds) for the async Redis client. Bounds
    #: how long a single command blocks when Redis is unreachable so a dead Redis
    #: surfaces as a fast error the caller can degrade on (rate-limit/idempotency
    #: fallbacks) instead of stalling the event loop on the default unbounded
    #: wait. Also used as the connect timeout.
    redis_socket_timeout: float = Field(default=2.0, gt=0.0)
    nats_url: str = "nats://localhost:4222"
    #: SQLite file used in ``simple`` mode (zero external services). The async
    #: driver (aiosqlite) is already a dependency; nothing else is required.
    #: Override with ``OPTIMUS_SIMPLE_DATABASE_URL`` to point at a different path.
    simple_database_url: str = "sqlite+aiosqlite:///optimus.db"
    #: How long a SQLite writer waits for a competing lock before raising
    #: ``database is locked``. Simple mode runs the whole pipeline (ingest,
    #: detection, moderation) plus interaction handlers as concurrent writers
    #: against one file; SQLite serialises writers, so without a generous busy
    #: timeout a writer that collides with another in-flight write fails
    #: immediately. WAL (set alongside this) lets readers proceed during a write.
    #:
    #: Deliberately shorter than earlier (was 30s): production evidence
    #: (2026-08-10) showed an external, non-pool lock holder occasionally
    #: stalling a single attempt for the *entire* busy_timeout window, with
    #: this process's own pool idle (checkedout: 0) throughout. One 30s
    #: window per attempt gave very few independent chances for a transient
    #: external holder to release the lock. A shorter per-attempt timeout
    #: paired with more retries at the call site
    #: (``InteractionService._LOCK_RETRY_BACKOFF``) spreads the same
    #: order-of-magnitude total wait across more, shorter windows -- more
    #: opportunities to observe the lock released -- while still comfortably
    #: covering any normal writer-vs-writer overlap under this app's own load.
    sqlite_busy_timeout_ms: int = Field(default=5_000, ge=0)

    # Database connection pool (SQLAlchemy async engine, QueuePool).
    #: Persistent connections kept open per engine (i.e. per process/replica).
    #: At large fleets the real cap is ``replicas * (pool_size + max_overflow)``
    #: against one Postgres ``max_connections``; size accordingly or front the
    #: DB with an external pooler (see docs/operations.md).
    db_pool_size: int = Field(default=5, ge=1)
    #: Extra connections opened past ``pool_size`` under burst, closed when idle.
    db_max_overflow: int = Field(default=10, ge=0)
    #: Recycle (reconnect) a pooled connection after this many seconds. Guards
    #: against server-side/idle-proxy timeouts severing long-lived connections.
    db_pool_recycle: int = Field(default=1800, ge=1)
    #: Check a connection's liveness with a lightweight ping before handing it
    #: out, transparently replacing one the server has dropped.
    db_pool_pre_ping: bool = True

    # Logging / observability
    log_level: str = "INFO"
    service_name: str = "optimus"
    otel_enabled: bool = False
    otel_endpoint: str = ""

    # Health server
    health_host: str = "0.0.0.0"  # noqa: S104 - intended bind for containerized service
    health_port: int = 8080

    # Web dashboard (read-only, served on the health port under /dash)
    #: Master switch. Off by default: enabling also requires
    #: ``dashboard_base_url``, ``dashboard_session_secret``, and
    #: ``discord_client_secret`` (checked at startup in simple mode).
    dashboard_enabled: bool = False
    #: Public origin the dashboard is reached at, e.g.
    #: ``https://mybot.up.railway.app``. Used to build the OAuth redirect URI
    #: (``<base>/dash/callback``) — register that exact URI in the Discord
    #: developer portal under OAuth2 → Redirects.
    dashboard_base_url: str = ""
    #: Secret keying the HMAC that signs dashboard session cookies. Generate
    #: with ``python -c "import secrets; print(secrets.token_urlsafe(48))"``;
    #: rotating it logs every dashboard user out.
    dashboard_session_secret: str = ""
    #: How long a dashboard login lasts before Discord re-auth is required.
    dashboard_session_ttl_seconds: float = Field(default=86_400.0, gt=60.0)

    # Gateway liveness watchdog (simple mode)
    #: How often the watchdog samples shard connectivity, in seconds.
    gateway_watchdog_interval_seconds: float = Field(default=30.0, gt=0)
    #: How long every shard may stay disconnected before the watchdog declares
    #: the gateway session dead: it fails ``/healthz`` and triggers a graceful
    #: process shutdown so the platform's restart policy brings up a fresh
    #: gateway session. hikari normally reconnects on its own; this is the
    #: backstop for the observed failure mode where its reconnect loop wedges
    #: ("Socket has closed" retrying for days) while the process, health
    #: server, and schedulers all stay "healthy" -- and every slash command
    #: times out because interactions never arrive. Generous by default (10
    #: minutes) so an ordinary Discord blip or resume storm never kills the
    #: process; ``0`` disables the watchdog entirely.
    gateway_stale_exit_seconds: float = Field(default=600.0, ge=0)

    # Ingest
    ingest_max_bytes: int = 10 * 1024 * 1024
    #: Hard cap on the raw image size shipped inline (base64) through NATS in an
    #: ``image_fetched`` payload. A fetch may stream up to ``ingest_max_bytes``,
    #: but anything larger than this is resolved (dropped + metric) rather than
    #: ballooning the JetStream stream and detection-replica memory under a raid.
    #: Defaults below ``ingest_max_bytes`` so the inline path stays bounded even
    #: if the download cap is later raised; must not exceed ``ingest_max_bytes``.
    ingest_max_inline_bytes: int = 8 * 1024 * 1024
    ingest_max_redirects: int = 3
    #: Max inspectable images processed per Discord message. Beyond this the
    #: extras are dropped (counted) so one message with a flood of attachments
    #: cannot fan out an unbounded number of fetch/decode jobs.
    gateway_max_attachments: int = Field(default=10, ge=1)
    #: On joining a guild, backfill-scan this many days of recent message
    #: history for scam images (0 disables the join scan entirely). Scam
    #: campaigns often predate the bot's invitation -- mods typically install
    #: it *because* of an ongoing wave -- so a bounded look-back catches the
    #: messages that motivated the install.
    gateway_join_scan_days: int = Field(default=3, ge=0)
    #: Upper bound on how many text channels one join backfill will read.
    gateway_join_scan_max_channels: int = Field(default=50, ge=1)
    #: Upper bound on messages read per channel during a join backfill (the
    #: *newest* messages within the look-back window are kept). Caps both
    #: Discord REST traffic and how much work one huge guild can enqueue.
    gateway_join_scan_messages_per_channel: int = Field(default=200, ge=1)
    ingest_fetch_rate_capacity: float = 20.0
    ingest_fetch_rate_refill: float = 10.0
    #: Opportunistic idle-bucket sweep cadence for the in-memory rate-limiter
    #: fallback (seconds), used only when Redis is unavailable.
    ingest_inmemory_sweep_seconds: float = Field(default=300.0, gt=0.0)

    # Swarm correlation
    swarm_min_guilds: int = 3
    swarm_window_seconds: int = 300
    swarm_match_radius: int = 6

    # Detection
    decode_timeout_seconds: float = 5.0
    decode_cpu_seconds: int = 5
    decode_mem_bytes: int = 512 * 1024 * 1024
    max_image_pixels: int = 24_000_000
    max_frames: int = 8
    sensitivity_default: Sensitivity = Sensitivity.BALANCED
    embedding_enabled: bool = False
    embedding_model_path: str = ""
    #: Max per-guild hash indexes held resident (LRU); least-recently-used are
    #: evicted and rebuilt on demand. Sized for very large fleets.
    detection_guild_index_cap: int = Field(default=1024, ge=1)
    # OCR/QR risk scan of images the hash index has never seen. Advisory only:
    # high/critical findings become AMBIGUOUS verdicts (mod queue, no action).
    # Costs up to detection_ocr_timeout_seconds of CPU per unmatched image, so
    # very large deployments can turn it off and rely on hashes alone.
    detection_ocr_risk_scan: bool = True
    #: Total wall-clock budget for the OCR stage of one image, shared across all
    #: of its preprocessing variants. The scan runs off the event loop in a
    #: child process, so this bounds CPU per unmatched image rather than
    #: blocking ingestion. Lower it to cap CPU at the cost of recall on dense or
    #: low-contrast screenshots, which need the later variants to be readable.
    detection_ocr_timeout_seconds: float = Field(default=8.0, gt=0)

    # Bus back-pressure / redelivery
    #: Max messages a single detection replica processes concurrently. Also set
    #: as the JetStream consumer's ``max_ack_pending`` so the server stops
    #: handing out more until acks catch up; under an image flood the surplus
    #: buffers in JetStream rather than ballooning replica memory. Default 10 is
    #: informed by the load harness: a 2 vCPU replica saturates near ~10 img/s,
    #: so deeper in-flight only adds latency and redelivery risk, not throughput.
    detection_max_inflight: int = Field(default=10, ge=1)
    #: Pull-fetch batch size for the detection consumer (clamped to the spare
    #: in-flight budget each loop).
    detection_fetch_batch: int = Field(default=16, ge=1)
    #: Seconds JetStream waits for an ack before redelivering. Must exceed the
    #: slowest expected handler (decode + hash of ``max_frames``, then the risk
    #: scan) so slow processing buffers instead of causing a redelivery storm.
    detection_ack_wait_seconds: float = Field(default=60.0, gt=0.0)
    #: Max delivery attempts before JetStream gives up on a message.
    detection_max_deliver: int = Field(default=5, ge=1)
    #: JetStream publish-dedup window (seconds) applied to the events stream.
    bus_duplicate_window_seconds: float = Field(default=2 * 60 * 60, gt=0.0)

    # Rate limiting
    #: Limiter backend. ``memory`` (default) is per-process and correct for a
    #: single replica; ``redis`` shares one bucket across replicas so effective
    #: limits do not multiply with replica count. Defaulting to ``memory`` means
    #: single-node self-hosters see zero behavioural change.
    ratelimit_backend: RateLimitBackend = RateLimitBackend.MEMORY
    ratelimit_redis_prefix: str = "optimus:rl"
    #: Opportunistic idle-bucket sweep cadence for the interactions in-memory
    #: rate-limiter fallback (seconds), used only when Redis is unavailable.
    interactions_inmemory_sweep_seconds: float = Field(default=300.0, gt=0.0)

    # Member-facing command surface
    #: Which of the member-facing slash commands to expose, as a
    #: comma-separated list. ``None`` (the default) exposes all of them, so
    #: leaving this unset changes nothing.
    #:
    #: Only commands that require *no* permission can be named here -- see
    #: :data:`optimus.services.interactions.commands.MEMBER_COMMANDS`. Moderator
    #: and admin commands are deliberately outside this setting's reach so a
    #: typo here can never disable ``/scamhash`` or ``/config``, and the
    #: right-click "Report scam to mods" entry is always available because it is
    #: the primary way a member flags something.
    #:
    #: Operators running a closed deployment (a couple of their own servers,
    #: policy set to ban) typically want ``report`` alone, since a self-serve
    #: erasure command lets an offender delete their own detection history.
    member_commands: tuple[str, ...] | None = None

    # Moderation
    #: Confidence at or above which a verdict is queued for moderator review.
    mod_queue_threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    #: Confidence at or above which the configured action is auto-applied.
    mod_auto_act_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    #: Per-guild Discord REST action budget (token bucket). The burst covers
    #: a multi-image scam post plus its follow-ups without running dry.
    mod_action_rate_capacity: float = 10.0
    mod_action_rate_refill: float = 1.0
    #: How long an enforcement action waits for a token before it gives up
    #: with ``rate_limited`` (seconds). Waiting, not failing fast, is what
    #: keeps a burst from leaving a scam up for a moderator to finish.
    mod_action_rate_wait_seconds: float = Field(default=5.0, ge=0.0)
    #: Extra tries for an enforcement that still ended ``rate_limited``, and
    #: the pause before each one.
    mod_action_requeue_attempts: int = Field(default=2, ge=0)
    mod_action_requeue_delay_seconds: float = Field(default=5.0, ge=0.0)
    #: Cooldown between DM warnings to the same user (seconds).
    mod_dm_cooldown_seconds: int = Field(default=3600, ge=1)
    #: Default timeout applied by DELETE_TIMEOUT (seconds).
    mod_timeout_seconds: int = Field(default=3600, ge=1)
    mod_circuit_failure_threshold: int = Field(default=5, ge=1)
    mod_circuit_recovery_seconds: float = 30.0

    # Cross-channel campaign sweep. When a scam is confirmed, the uploader's
    # other image posts inside this window are deleted from every channel and
    # their hashes harvested into the guild blocklist. This does not depend on
    # the ban succeeding, so a permission problem no longer leaves the rest of
    # a multi-channel spam run standing.
    #: How far back to look for the same uploader's other posts (hours).
    mod_sweep_window_hours: int = Field(default=24, ge=1, le=168)
    #: Hard cap on messages examined per sweep, bounding the REST burst.
    mod_sweep_max_messages: int = Field(default=500, ge=1, le=5000)
    #: After a ban, delete the uploader's text and image messages that slipped
    #: past Discord's purge (see ``services/gateway/message_trail.py``). Needs
    #: the gateway in the same process; ``ban_purge_hours = 0`` turns it off.
    mod_leftover_cleanup: bool = True

    # Spread across channels. A near or AMBIGUOUS match on this server's own
    # list only asks a moderator. When the same uploader posts such matches in
    # this many different channels inside the window, the spread itself is the scam
    # pattern: the bot applies the server's action_policy as if the match
    # were strong. The match confidence on the card is left as it was.
    #: Distinct channels that trigger the action (0 turns this off).
    mod_spread_channels: int = Field(default=2, ge=0, le=50)
    #: How long the channels are counted for (seconds).
    mod_spread_window_seconds: int = Field(default=600, ge=1, le=86400)

    # Priority-aware action dispatch (single-replica scheduler in front of the
    # action executor). Protective work (delete scam / timeout / ban) is
    # dispatched ahead of courtesy work (appeal DMs, notifications) under load.
    #: Concurrent in-flight dispatch slots per replica. The Redis token bucket
    #: still bounds the actual REST call rate; this caps local concurrency.
    mod_dispatch_concurrency: int = Field(default=4, ge=1)
    #: Pending-queue cap per replica. COURTESY/NOTIFY submissions are rejected
    #: (reason-labeled metric) once full; PROTECT is always admitted.
    mod_dispatch_max_queue: int = Field(default=1000, ge=1)
    #: Wait time (seconds) that ages a queued item up one priority class — the
    #: starvation guard so low-priority work always drains under sustained load.
    mod_dispatch_aging_seconds: float = Field(default=5.0, gt=0.0)

    # Safe mode (anomaly-driven auto report-only)
    #: Multiplier of standard deviations above baseline that trips safe mode.
    safemode_sigma: float = Field(default=4.0, gt=0.0)
    #: EWMA smoothing factor for the rolling baseline (0..1).
    safemode_alpha: float = Field(default=0.3, gt=0.0, le=1.0)
    #: Minimum baseline mean before safe mode can trip (avoids small-sample noise).
    safemode_min_floor: float = Field(default=5.0, ge=0.0)
    #: Lifetime of the baseline state in Redis (seconds).
    safemode_ttl_seconds: int = Field(default=7 * 24 * 3600, ge=1)

    # Evidence storage
    evidence_enabled: bool = False
    evidence_ttl_seconds: int = Field(default=3600, ge=1, le=86_400)
    evidence_max_ttl_seconds: int = Field(default=86_400, ge=1, le=86_400)
    evidence_bucket: str = "optimus-evidence"
    evidence_endpoint_url: str = ""
    evidence_region: str = "us-east-1"
    evidence_sse: str = "AES256"
    evidence_presign_seconds: int = Field(default=300, ge=1, le=3600)

    # Data retention (deployment-wide cleanup job).
    #: Age in days past which detection/appeal rows are purged by the scheduler's
    #: ``retention_purge`` job. ``None`` (the default) disables the job entirely
    #: so self-hosters keep everything; set a positive value to enable bounded
    #: cleanup. This is the operator-level floor and is independent of the
    #: per-guild ``retention_days`` config consumed by the legacy
    #: :func:`enforce_retention` job.
    detection_retention_days: int | None = Field(default=None, ge=1)
    #: Rows deleted per DELETE statement, looping until a batch comes back
    #: short. Bounded batches keep locks/transactions short on huge tables.
    retention_batch_size: int = Field(default=1000, ge=1)
    #: Seconds to sleep between batches, yielding to foreground traffic and
    #: giving autovacuum room. Zero disables the pause (useful in tests).
    retention_batch_pause_seconds: float = Field(default=0.5, ge=0.0)

    # Scheduler intervals (seconds)
    scheduler_retention_interval: int = Field(default=3600, ge=1)
    scheduler_evidence_interval: int = Field(default=600, ge=1)
    scheduler_rollup_interval: int = Field(default=900, ge=1)
    scheduler_index_rebuild_interval: int = Field(default=1800, ge=1)
    scheduler_health_interval: int = Field(default=300, ge=1)
    #: Cadence of the deployment-wide batched retention purge (seconds).
    scheduler_retention_purge_interval: int = Field(default=86400, ge=1)
    scheduler_jitter_fraction: float = Field(default=0.1, ge=0.0, le=1.0)

    # Global hash DB signing (Ed25519, base64-encoded)
    global_signing_public_key: str = ""
    global_signing_private_key: str = ""

    @field_validator("shard_count", mode="before")
    @classmethod
    def _empty_shard_count_is_none(cls, value: object) -> object:
        """Treat a blank ``OPTIMUS_SHARD_COUNT`` env var as unset.

        ``.env.example`` ships the key present-but-empty; without this an empty
        string would fail int coercion instead of meaning "use hikari defaults".
        """
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("detection_retention_days", mode="before")
    @classmethod
    def _empty_retention_days_is_none(cls, value: object) -> object:
        """Treat a blank ``OPTIMUS_DETECTION_RETENTION_DAYS`` env var as unset.

        ``.env.example`` ships the key present-but-empty; without this an empty
        string would fail int coercion at startup instead of meaning "retain
        everything" (the ``None`` default).
        """
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("member_commands", mode="before")
    @classmethod
    def _coerce_member_commands(cls, value: object) -> object:
        """Parse the comma-separated list, rejecting names this cannot control.

        An unrecognised name is a hard error rather than a silent no-op: the
        whole point of the setting is to shrink what members can reach, and a
        typo that quietly left a command exposed would be the one failure mode
        an operator would never notice. Naming a moderator command is refused
        outright -- this setting must not be able to disable ``/scamhash``.
        """
        if not isinstance(value, str):
            return value
        if not value.strip():
            return None
        from optimus.services.interactions.commands import (
            COMMAND_PERMISSIONS,
            MEMBER_COMMANDS,
        )

        names = tuple(dict.fromkeys(p.strip().lstrip("/") for p in value.split(",") if p.strip()))
        rejected = [n for n in names if n not in MEMBER_COMMANDS]
        if rejected:
            allowed = ", ".join(sorted(MEMBER_COMMANDS))
            # A real command that simply is not member-facing gets a different
            # explanation from a typo: the operator asked for something this
            # setting structurally cannot do, so say which side of the split the
            # command sits on instead of only listing the valid choices.
            privileged = {
                n: perm for n in rejected if (perm := COMMAND_PERMISSIONS.get(n)) is not None
            }
            if privileged:
                gated_by = ", ".join(
                    f"/{name} ({perm.name})" for name, perm in sorted(privileged.items())
                )
                raise ValueError(
                    f"member_commands: {sorted(privileged)} names a moderator command, which "
                    "this setting cannot disable -- it narrows the member-facing surface only. "
                    f"Moderator commands stay registered and are gated by permission instead "
                    f"({gated_by}). Member-facing commands are: {allowed}"
                )
            raise ValueError(
                f"member_commands: {rejected} is not a member-facing command; "
                f"choose from: {allowed}"
            )
        return names

    @field_validator("shard_ids", mode="before")
    @classmethod
    def _coerce_shard_ids(cls, value: object) -> object:
        """Parse the ``OPTIMUS_SHARD_IDS`` spec string into a tuple of ids.

        Non-string values (e.g. a tuple supplied directly in tests, or ``None``)
        pass through unchanged for the normal field machinery to validate.
        """
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            parsed = parse_shard_ids(stripped)
            if not parsed:
                raise ValueError("shard_ids resolved to an empty set")
            return parsed
        return value

    @model_validator(mode="after")
    def _validate_inline_cap(self) -> Self:
        """Keep the inline-payload cap at or below the download cap.

        The inline base64 payload is what actually rides through NATS; allowing
        it to exceed the streamed download cap would defeat the bound.
        """
        if self.ingest_max_inline_bytes > self.ingest_max_bytes:
            raise ValueError(
                "ingest_max_inline_bytes must be <= ingest_max_bytes "
                f"({self.ingest_max_inline_bytes} > {self.ingest_max_bytes})"
            )
        return self

    @model_validator(mode="after")
    def _validate_sharding(self) -> Self:
        """Enforce that the per-replica shard subset is consistent with the fleet."""
        if self.shard_ids is None:
            return self
        if not self.shard_ids:
            raise ValueError("shard_ids must be non-empty when set")
        if self.shard_count is None:
            raise ValueError("shard_count is required when shard_ids is set")
        if any(i >= self.shard_count for i in self.shard_ids):
            raise ValueError(
                f"every shard id must be < shard_count ({self.shard_count}); "
                f"got {list(self.shard_ids)}"
            )
        return self

    @property
    def is_multi_tenant(self) -> bool:
        """Whether multi-tenant (SaaS) mode is active."""
        return self.tenancy is Tenancy.MULTI

    @property
    def is_simple_mode(self) -> bool:
        """Whether single-process ``simple`` mode is active."""
        return self.mode is Mode.SIMPLE

    @property
    def effective_database_url(self) -> str:
        """The DB URL for the active mode: SQLite in simple, configured otherwise."""
        return self.simple_database_url if self.is_simple_mode else self.database_url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached :class:`Settings` instance."""
    return Settings()
