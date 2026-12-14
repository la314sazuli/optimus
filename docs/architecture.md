# Architecture

This document describes how optimus is put together: the six services, how a
message becomes a moderation action, where state lives, and where the
resilience controls (circuit breaker, rate limiting, safe mode) sit. It is a
deeper companion to the "How it works" section of the [README](../README.md).
Every claim here is grounded in the source under
[`src/optimus`](../src/optimus); file references point at the authoritative code.

## Design shape

optimus is a set of small, single-purpose **services** that communicate only
over a versioned [NATS](https://nats.io) **event bus** — they share no in-process
state. Each service is an independent process (`python -m optimus.services.<name>`)
and can be scaled or restarted on its own. Persistent state lives in **PostgreSQL**
(durable records) and **Redis** (fast, TTL'd, mostly ephemeral state); the bus
carries the rest.

Three properties hold throughout:

- **Versioned contracts.** Every event is a Pydantic model on a versioned subject
  (`events.<name>.v1`) defined in
  [`contracts/events.py`](../src/optimus/contracts/events.py); the bus validates
  on the way in and on the way out, so a malformed message is a dropped "poison"
  message, never a crash.
- **Fail-closed safety.** Anything the pipeline cannot do safely becomes a
  non-decision: an image that won't decode under sandbox limits yields no verdict;
  a forged interaction is rejected; an unverifiable signed hash is discarded.
- **At-least-once + idempotency.** JetStream redelivers on handler failure, and
  per-attachment idempotency keys (in Redis) make re-processing and re-acting safe.

## Services and the event bus

### The bus

[`bus/nats.py`](../src/optimus/bus/nats.py) wraps a NATS **JetStream** context as
`EventBus`. `publish()` serializes a Pydantic event to JSON and publishes it;
`consume()` runs a durable **pull consumer** with explicit ack semantics:

- handler succeeds → `ack`
- handler raises → `nak` (redelivered, up to `max_deliver=5`)
- payload fails Pydantic validation → `term` (dropped as poison, counted)

All `events.*` subjects are bound to a single bounded stream, `OPTIMUS_EVENTS`
(`RetentionPolicy.LIMITS`, `DiscardPolicy.OLD`, capped at 1,000,000 messages /
1 GiB), so back-pressure discards oldest rather than growing without bound, and
the discard is observable via the `optimus_bus_messages_dropped_total` metric.

One control-plane subject, `control.index_invalidate.v1`, is deliberately **not**
part of the stream: the scheduler publishes it and detection workers receive it
over **core NATS** (`nc.subscribe`) as a fire-and-forget fan-out signal to reload
hash indexes — it is a cache-invalidation hint, not a durable event.

### The six services

```mermaid
flowchart LR
    Discord([Discord])

    subgraph Bus["NATS JetStream — OPTIMUS_EVENTS"]
      direction LR
      MI[[message_image.v1]]
      IF[[image_fetched.v1]]
      VD[[verdict.v1]]
      SW[[swarm_alert.v1]]
      AR[[action_result.v1]]
      GJ[[guild_joined.v1]]
    end

    GW[gateway]
    IN[ingest]
    DET[detection]
    MOD[moderation]
    INT[interactions]
    SCH[scheduler]

    Discord -->|gateway events| GW
    GW -->|publish| MI
    GW -->|publish| GJ
    MI -->|consume| IN
    IN -->|publish| IF
    IF -->|consume| DET
    DET -->|publish| VD
    DET -->|publish| SW
    VD -->|consume| MOD
    SW -->|consume| MOD
    GJ -->|consume| MOD
    MOD -->|publish| AR
    MOD -->|REST: delete / timeout / ban / report| Discord
    INT -->|slash commands & buttons| Discord
    SCH -. "control.index_invalidate.v1" .-> DET

    Postgres[(PostgreSQL)]
    Redis[(Redis)]
    DET --- Postgres
    DET --- Redis
    MOD --- Postgres
    MOD --- Redis
    INT --- Postgres
    SCH --- Postgres
    IN --- Redis
```

| Service | Entrypoint | Consumes | Publishes | Stores / deps |
| --- | --- | --- | --- | --- |
| **gateway** | `optimus.services.gateway` | Discord gateway | `message_image.v1`, `guild_joined.v1` | Discord, NATS |
| **ingest** | `optimus.services.ingest` | `message_image.v1` (durable `ingest`) | `image_fetched.v1` | Redis (fetch rate limit; in-memory fallback), NATS |
| **detection** | `optimus.services.detection` | `image_fetched.v1` (durable `detection`) + `control.index_invalidate.v1` (core NATS) | `verdict.v1`, `swarm_alert.v1` | Postgres (hash indexes, detections), Redis (idempotency, swarm window), NATS |
| **moderation** | `optimus.services.moderation` | `verdict.v1` (durable `moderation`), `swarm_alert.v1` (`moderation-swarm`), `guild_joined.v1` (`moderation-join`) | `action_result.v1` | Postgres (config, audit), Redis (rate limit, cooldown, idempotency, safe-mode), Discord REST, NATS |
| **interactions** | `optimus.services.interactions` | Discord interactions (slash/buttons) | — | Postgres, Discord |
| **scheduler** | `optimus.services.scheduler` | timers | `control.index_invalidate.v1` | Postgres, Redis, NATS |

- **gateway** ([`services/gateway/`](../src/optimus/services/gateway/)) connects
  to Discord, and via [`extract.py`](../src/optimus/services/gateway/extract.py)
  pulls image attachments and `http(s)` URLs / embed images out of each message,
  emitting one `message_image.v1` per candidate. It also emits `guild_joined.v1`
  for one-time provisioning. It is the only Discord gateway connection and the
  one component whose load tracks guild count; it supports
  [gateway sharding](sharding.md) (one process per shard subset) for fleets past
  Discord's single-connection guild ceiling.
- **ingest** ([`services/ingest/`](../src/optimus/services/ingest/)) fetches each
  candidate through the SSRF-hardened fetcher (below), enforces a per-guild fetch
  rate limit, and emits `image_fetched.v1` with the validated bytes inline as
  base64 (streams are size-bounded, so the inline payload is safe and keeps
  workers off disk).
- **detection** ([`services/detection/`](../src/optimus/services/detection/)) runs
  the detection pipeline and emits a `verdict.v1` (and, on cross-guild
  correlation, a `swarm_alert.v1`).
- **moderation** ([`services/moderation/`](../src/optimus/services/moderation/))
  turns a verdict + guild policy into an action, enforcing all the
  Discord-facing resilience controls.
- **interactions** ([`services/interactions/`](../src/optimus/services/interactions/))
  serves slash commands and review buttons with server-side permission re-checks;
  it does not consume bus events.
- **scheduler** ([`services/scheduler/`](../src/optimus/services/scheduler/)) runs
  periodic jobs on jittered intervals — retention enforcement, evidence GC, stats
  rollups, a DB health sweep, and index-rebuild signals.

Each service runs an aiohttp [`HealthServer`](../src/optimus/core/health.py) on
`OPTIMUS_HEALTH_PORT` exposing `/healthz` (liveness), `/readyz` (readiness — runs
registered async checks against the service's NATS, Redis, and (for the
DB-centric interactions service) Postgres dependencies and returns 503 while any
is unreachable; each check is bounded by a per-check timeout so a black-holed
dependency fails closed rather than hanging the probe, see
[`core/readiness.py`](../src/optimus/core/readiness.py)), and `/metrics`
(Prometheus).

## The detection pipeline

A single image flows fetch → decode (sandboxed) → perceptual hashing → match
(MIH + ensemble) → swarm correlation → verdict → policy → action.

```mermaid
flowchart TD
    A[image_fetched.v1] --> B{idempotency_acquire?}
    B -- duplicate --> Z0[skip]
    B -- first --> C["decode + hash off-loop<br/>(asyncio.to_thread)"]
    C -- decode failed --> Z1["NON_DECISION<br/>no action"]
    C -- frames + HashSet --> D["match each frame<br/>guild + global index"]
    D --> E{whitelist hit?}
    E -- yes --> W[CLEAN — whitelist wins]
    E -- no --> F["MIH query phash<br/>then ensemble.compare"]
    F --> G["best outcome:<br/>SCAM &gt; AMBIGUOUS &gt; CLEAN"]
    G -->|SCAM or AMBIGUOUS| H[swarm.observe phash, guild]
    H -->|is_swarming| I["escalate verdict one band<br/>+ swarm_alert.v1"]
    H -->|not swarming| J[verdict.v1]
    I --> J
    W --> J
    J --> K[persist Detection row]
    J --> L[moderation: policy -> boundaries -> action]
```

### Decode sandbox

[`hashing/decoder.py`](../src/optimus/hashing/decoder.py) decodes untrusted bytes
in a **subprocess** (`[sys.executable, "-c", <inline source>]`, no shell) under
`RLIMIT_CPU`, `RLIMIT_AS` (memory), `RLIMIT_FSIZE=0`, a Pillow pixel cap, a frame
cap, and a parent-enforced wall timeout (defaults from `Settings`:
`decode_cpu_seconds=5`, `decode_mem_bytes=512 MiB`, `max_image_pixels=24M`,
`max_frames=8`, `decode_timeout_seconds=5`). The child returns grayscale frames;
**any** failure returns `None`, which the worker turns into a `NON_DECISION` —
the pipeline never acts on an image it could not safely decode.

In [`DetectionWorker`](../src/optimus/services/detection/worker.py) the
decode-plus-hash block is offloaded with `asyncio.to_thread` (`_decode_and_hash`)
so a slow or large image never stalls the detection consumer's event loop, its
NATS heartbeats, or its health responses.

### Risk-scan sandbox

The OCR/QR risk scan needs the image at full resolution, so it cannot reuse the
decoder's thumbnail. It runs in a child process of its own, one per image:
[`detection/riskscan_sandbox.py`](../src/optimus/services/detection/riskscan_sandbox.py)
starts `python -m optimus.services.detection.riskscan_child`, writes the image to
its stdin and reads one JSON result back. The child applies `RLIMIT_CPU`,
`RLIMIT_AS` (2 GiB of address space), `RLIMIT_FSIZE` (64 MiB, not zero:
pytesseract passes each variant to Tesseract through a temporary file) and
`RLIMIT_CORE=0` to itself after it imports OpenCV and before it reads a byte of the image
(native libraries exit or hang instead of raising when their own imports hit
the cap; a limit below what the loaded scanner already uses fails at once,
with a reason).
The parent enforces a wall timeout of the OCR budget plus 30 seconds and, on
expiry, kills the child's whole process group, Tesseract included. The child's
output and pytesseract's temporary files live in a private directory that the
parent removes afterwards, also when the child was killed mid-scan.

Two reasons it is a process and not a thread:

- **Memory.** Scanned on threads, the freed image buffers stay in the
  allocator's per-thread arenas. The resident size of the process climbed to
  about 1.2 GiB under a mixed workload of 0.5 to 24 MP images and stayed there
  until the next restart. A child gives everything back when it exits, and the
  long-lived process never imports OpenCV at all.
- **Bounds.** The scan used to parse untrusted bytes with OpenCV inside the
  service process with no memory, CPU or time limit, so one hostile image could
  take the service down. The child gets the limits above, and its environment
  is built from a short allowlist (`PATH`, the locale, `TESSDATA_PREFIX` and
  the like), so nothing outside that list reaches it: not the `OPTIMUS_*`
  settings (the bot token among them), not any other variable set on the
  service, tuning variables such as `OPENCV_*` or `LD_PRELOAD` included.

This bounds resources; it is not an isolation boundary. The child runs as the
same user as the service, so code execution inside it could still read that
user's files, use the network, or inspect the parent through `/proc`.
`RLIMIT_FSIZE` caps each file, not the total written.

At most `RISK_SCAN_MAX_CONCURRENT` (2) scans run at once per worker; further
ones wait, so a burst of large images cannot stack ten children or push each
other past the wall timeout on a small host. **Any** child failure (could not
start, timeout, non-zero exit, unexpected output) is the same "nothing
noteworthy" the scan has always returned when a stage failed, and is counted on
`optimus_risk_scan_child_total{outcome}`. The child reports its OCR duration,
variant count and outcome, and the parent replays them on the `optimus_ocr_*`
series after checking them, so those series keep their meaning for every scan
that finishes. A child that timed out or crashed records no OCR sample; it
shows up on `optimus_risk_scan_child_total` instead. Warnings the child logs
(for example `qr_extract_failed`) reach the service log by event name only, as
`risk_scan_degraded`, without the traceback.

### Perceptual hashing

[`hashing/perceptual.py`](../src/optimus/hashing/perceptual.py) computes a
four-hash ensemble per frame, each reduced to a 64-bit unsigned int:

- **aHash** — 8×8 mean threshold.
- **dHash** — 8×9 horizontal-gradient threshold.
- **pHash** — 32×32 DCT, low-frequency coefficients vs. median.
- **wHash** — 32×32 Haar wavelet approximation vs. median.

The four hashes are robust to *different* transforms (crop, recolor, recompress,
resize, watermark), which is why the ensemble combines them rather than relying on
any single hash.

### Matching: multi-index hashing + ensemble

Candidate lookup uses **multi-index hashing** (MIH) keyed on pHash
([`hashing/mih.py`](../src/optimus/hashing/mih.py)): each 64-bit pHash is split
into four disjoint 16-bit substrings with one exact-match table per substring, so
a radius-18 query probes a small per-substring Hamming ball and verifies the true
distance — exact results, sub-linear at large corpus sizes where a metric tree
degrades toward a linear scan (see [capacity.md](capacity.md) § Experiment 1). The
[`IndexManager`](../src/optimus/services/detection/index.py) lazily builds and
caches one `HashIndex` per guild plus the global promoted-hash index, each rebuilt
from Postgres and invalidated on the `index_invalidate` signal. The per-guild
cache is an LRU bounded by `detection_guild_index_cap` (default 1024): the
least-recently-used guild index is evicted and rebuilt on demand, so a bot in a
very large fleet cannot hold every index resident at once.

For each pHash candidate, [`ensemble.compare`](../src/optimus/hashing/ensemble.py)
computes a **weighted-average normalized Hamming distance** across all four hashes
(weights pHash 0.40 / dHash 0.30 / wHash 0.20 / aHash 0.10) and classifies it by
the guild's sensitivity preset:

| Preset | `match_threshold` (≤ ⇒ SCAM) | ambiguous band | ambiguous ceiling (≤ ⇒ AMBIGUOUS) |
| --- | --- | --- | --- |
| `strict` | 0.18 | 0.06 | 0.24 |
| `balanced` (default) | 0.12 | 0.05 | 0.17 |
| `permissive` | 0.08 | 0.04 | 0.12 |

Above the ceiling is `CLEAN`. Confidence decays linearly from 1.0 at distance 0 to
0 at the ceiling. A **whitelist** match short-circuits to `CLEAN` regardless — the
zero-false-positive bias that keeps auto-moderation from punishing legitimate
users. Since [#69](https://github.com/rafs2006/optimus/pull/69), a moderator's
scam call removes whitelist entries that cover the image, so a misclicked
exemption no longer persists invisibly. An optional ONNX **embedding** confirmation
([`hashing/embedding.py`](../src/optimus/hashing/embedding.py)) exists for
ambiguous matches but is off by default.

### Cross-guild swarms

When a frame is `SCAM`/`AMBIGUOUS`, the
[`SwarmCorrelator`](../src/optimus/services/detection/swarm.py) records the pHash
against the guild in a Redis sorted-set window (atomic Lua: trim by timestamp, add
guild, count distinct guilds; window `swarm_window_seconds=300`,
`swarm_min_guilds=3`). If the same image is hitting enough distinct guilds at
once, the verdict is **escalated one band** and a `swarm_alert.v1` is emitted —
this is how a coordinated campaign across many servers gets caught faster than any
single guild would.

## From verdict to action (moderation)

[`ModerationCoordinator.handle_verdict`](../src/optimus/services/moderation/coordinator.py)
runs a fixed sequence: **config → policy → boundaries → execute → audit → report.**

1. **Policy** ([`policy.py`](../src/optimus/services/moderation/policy.py)) is a
   pure function of (verdict, confidence, guild config). Two thresholds gate it:
   below `mod_queue_threshold` → `NONE`, except a `SCAM` or (since #87)
   `AMBIGUOUS` match on the guild's own list (confidence falls to ~0.25–0.33
   at the match threshold and an `AMBIGUOUS` one never passes ~0.33, so the
   bar would drop real matches), which is queued; at/above it but not clearing
   `auto_act_threshold` (or merely `AMBIGUOUS`) → `MOD_QUEUE` (report only);
   `SCAM` clearing `auto_act_threshold` → `AUTO_ACT` with the guild's configured
   action. Since #87 an own-list `SCAM` or `AMBIGUOUS` match whose OCR/QR risk
   finding clears `auto_act_threshold` (critical) is also `AUTO_ACT`, reason
   `match_and_risk`; a high finding, a risk finding without an own-list match,
   a global match and a member report still only queue. The detection worker
   risk-scans every image whose hash result stays below the guild's
   `mod_queue_threshold` (`shared/thresholds.queue_threshold`), not only
   unmatched ones, and `merge_risk()` keeps the matched blocklist entry. If
   **safe mode** is on, an otherwise-auto action is downgraded to
   report-only. One coordinator rule sits on top: a `SCAM` or `AMBIGUOUS` near
   match on the guild's own list (`queued_for_review`) whose matched hash the same uploader
   posted in `mod_spread_channels` distinct channels within
   `mod_spread_window_seconds` becomes `AUTO_ACT` with reason
   `spread_channels` (logged as `spread_escalated`). Not for global matches,
   member reports, safe mode, a report-only policy or an uploader already
   settled; the boundaries below still apply. Channels are tracked in memory;
   before acting, the database is read to drop channels where a moderator
   cleared that uploader's card (False positive, Whitelist image, Dismiss),
   and a failed read leaves the post to a moderator.
   Once an uploader is settled (one post handled in full, or confirmed), for
   `SETTLED_WINDOW_SECONDS` their near and global matches skip the policy,
   and so do a risk-scan finding without a hash match and a member report
   when the settlement included a successful ban. Each is only deleted,
   counted on the settled card, and logged as `followup_removed`
   ([`settlement.py`](../src/optimus/services/moderation/settlement.py)).
   Images below `mod_queue_threshold`, a refused delete and safe mode keep
   the normal path. Before each such deletion the coordinator asks the
   database whether a moderator pressed False positive, Whitelist image or
   Dismiss on that uploader's cards since the settlement. The buttons are
   handled by the interactions service, so this process's memory cannot see
   them. If one was pressed, the settlement, the ban flag and the campaign
   are forgotten (logged as `settlement_reversed`). A failed read sends that
   image to a moderator.
   For a target who is not a member, [`targets.py`](../src/optimus/services/moderation/targets.py)
   also asks Discord for an existing ban, so the card says "already banned"
   rather than "had already left" when this bot (or a moderator) banned them.
2. **Boundaries** ([`boundaries.py`](../src/optimus/services/moderation/boundaries.py))
   apply only to punitive auto-actions (timeout/kick/ban): if the target is the
   owner, has `ADMINISTRATOR`, or sits above the bot in the role hierarchy, the
   action is downgraded to report-only, logged as `moderation_punitive_refused`
   with the reason, and the card says which rule refused it. A target who
   already left holds no roles, so a ban still runs by user id; timeout and
   kick fall back to delete-only. When the target's roles cannot be read at
   all, the action falls back to delete-only rather than punishing blind.
3. **Execution** ([`actions.py`](../src/optimus/services/moderation/actions.py))
   applies the action through layered controls (next section).
4. **Audit** persists the detection + action row; **report** posts an embed with
   action buttons to the guild's review channel (if configured). A match against
   the guild's own blocklist whose configured action ran in full is posted
   folded and without buttons, with the removed post's ID and a `/queue
   detection:` mention that posts it again as a full card, and settles the uploader's other open cards like a moderator's Confirm.

`ActionExecutor.execute` never raises — rate-limit exhaustion, an open circuit, an
idempotency replay, or a REST error all return `success=False` so an audit row is
always recorded.

### Leftover messages after a ban

Discord's ban purge (`delete_message_seconds`) is asynchronous and misses
messages that were in flight when the ban landed. The gateway keeps a
[`MessageTrail`](../src/optimus/services/gateway/message_trail.py): IDs only
(guild, author, channel, message, monotonic time) for every non-bot guild
message, 5-minute TTL, 20 per author, 50,000 overall with least-recently-active
eviction. No content, no database. After a successful ban, the coordinator (the
automatic path) and the **Ban uploader** button schedule a
[`LeftoverCleanup`](../src/optimus/shared/leftovers.py) pass at about 5 and 30
seconds. It deletes that user's trail messages created inside the purge window
(at most 25 per ban, skipping the message the ban was for) through
`ActionExecutor.delete_leftover`: the same token bucket, circuit breaker and
backoff, except that it never waits for a token, so bans and deletes never queue
behind it. Each delete is `deleted`, `gone` (a 404, which never trips the
breaker) or `failed` (no token or a REST error; a later pass, if any, retries
it, and it does not count toward the 25), counted on
`optimus_ban_leftovers_total{outcome}`. The count is added to the card as
"cleared N leftover message(s)" ([`report_notes.py`](../src/optimus/services/moderation/report_notes.py)).
`ban_purge_hours = 0` or `OPTIMUS_MOD_LEFTOVER_CLEANUP=false` turns it off.

The cleanup is limited to the process holding the trail: simple mode wires one
trail into the gateway, coordinator and interactions service. In distributed
mode the services are separate processes that may not import each other, and no bus contract carries
the trail, so no trail is built and only Discord's purge runs.

## Resilience controls and where they sit

These controls protect Discord's REST API and the bot's standing in a guild.
They are layered in `ActionExecutor.execute` in this order. The token is taken
before the idempotency key, so an action that runs out of tokens has not claimed
its key and can still run when it is tried again:

```mermaid
flowchart LR
    V[verdict.v1] --> P[policy decision]
    P --> RL{"token-bucket rate limit<br/>modact:guild<br/>(waits up to 5 s)"}
    RL -- still empty --> Lim["success=false: rate_limited<br/>(coordinator retries)"]
    RL -- token --> Idem{"idempotency<br/>SET NX EX"}
    Idem -- replay --> Dup["success=false: duplicate"]
    Idem -- first --> CB{circuit breaker}
    CB -- open --> Open["success=false: circuit_open"]
    CB -- closed / half-open --> BO["backoff retry<br/>(max_attempts=3)"]
    BO --> REST["Discord REST:<br/>delete / timeout / kick / ban / DM"]
```

- **Idempotency** ([`core/idempotency.py`](../src/optimus/core/idempotency.py)) —
  a Redis `SET NX EX` on `modact:<idempotency_key>:<action>` makes redelivery
  safe: a replayed verdict cannot double-act.
- **Rate limiting** ([`core/ratelimit.py`](../src/optimus/core/ratelimit.py)) — a
  per-guild **token bucket** (`modact:<guild_id>`, capacity 10 / refill 1/s by
  default) bounds the Discord action rate. An empty bucket makes the action wait
  up to `mod_action_rate_wait_seconds` (5 s). If it still ends `rate_limited`,
  the coordinator tries again `mod_action_requeue_attempts` times (2), after
  `mod_action_requeue_delay_seconds` (5 s) each, with a fresh idempotency key. The Redis implementation is a single
  atomic Lua script; an `InMemoryRateLimiter` fallback (with `evict_idle` to bound
  its map, driven by a time-gated opportunistic sweep in the ingest fallback) is
  used when Redis is unavailable. Ingest applies the same primitive to per-guild
  fetches.
- **Circuit breaker** ([`core/circuit.py`](../src/optimus/core/circuit.py)) — trips
  open after `mod_circuit_failure_threshold=5` consecutive REST failures, fails
  fast for `mod_circuit_recovery_seconds=30`, then allows a bounded number of
  half-open trial calls (`success_threshold`, reserved synchronously before the
  await so concurrent trials stay capped); successes close it, any failure
  re-opens. State transitions feed a Prometheus gauge for observability.
- **Backoff** ([`core/backoff.py`](../src/optimus/core/backoff.py)) — the guarded
  REST call is wrapped in a jittered exponential retry (`max_attempts=3`) *inside*
  the breaker. On a Discord 429 the pause is at least Discord's `retry_after`;
  a `retry_after` over 10 s is not slept through inline and comes back as
  `rate_limited` for the coordinator's retry.

**Safe mode** ([`safemode.py`](../src/optimus/services/moderation/safemode.py))
sits one level up, in policy. A `SafeModeTracker` keeps an EWMA baseline of
per-guild detection volume in Redis (`safemode_alpha=0.3`, `safemode_sigma=4.0`,
`safemode_min_floor=5.0`, TTL 7 days). When a guild's rate spikes past
`baseline + sigma·stdev` (and clears the min floor), the guild flips into safe
mode and the policy engine downgrades every auto-action to report-only — so an
anomalous flood (false-positive storm or a novel attack) degrades to human review
rather than mass automated punishment.

## Data stores: what lives where

### PostgreSQL (durable)

Schema in [`db/models.py`](../src/optimus/db/models.py); access via guild-scoped
repositories in [`db/repositories.py`](../src/optimus/db/repositories.py) (every
query filters by `guild_id`; no raw SQL/`text()` interpolation). Key tables:

- **guilds** — per-guild config: sensitivity, action policy, thresholds, review
  channel, retention, locale, opt-ins, `safe_mode`.
- **guild_hashes** / **guild_whitelist** — per-guild known-scam hashes and
  whitelisted images. `guild_hashes` is keyed by `(guild_id, hash_id)` since
  migration `0011` ([#62](https://github.com/rafs2006/optimus/pull/62)), so the
  same image can be listed on more than one server.
- **guild_links** (migration `0013`) — owner-managed groups of linked servers
  that keep one blocklist (`/global link_server`). This is the one place a
  write crosses servers: an entry added on one member is copied into the
  others' `guild_hashes` (`source="linked"`, original `added_by`), and
  removing it removes only those copies, never an entry a peer added itself.
  **Trust note:** a copy is a local entry, so a linked peer's moderators can
  trigger *this* server's `action_policy` (auto-delete or ban). Link only
  servers run by the same people. Linking requires the bot to be in both
  servers, and `/delete_server_data` leaves the group before erasing, so
  copies can't refill a wiped server.
- **global_hashes** / **global_hash_approvals** / **global_submitters** —
  the signed cross-guild promoted-hash database and its approval/reputation
  bookkeeping.
- **detections** — one row per *flagged* image (verdict, distances, action taken,
  unique `idempotency_key`, and since migration `0012` the nullable
  `review_message_id` of the per-message review card); the audit backbone. An image that matches nothing
  writes no row at all: the coordinator returns on a `Decision.NONE` outcome
  before the audit step, so a clean scan leaves no trace.
- **appeals**, **mod_actions**, **stats_rollups**, **evidence**, **users_optout** —
  appeals workflow, moderation audit, periodic rollups, and optional evidence
  pointers. `users_optout` is a dormant table: it is no longer read on the scan
  path, because there is deliberately no member-facing opt-out from scanning.

Migrations live in [`migrations/`](../migrations): `0001` initial schema, `0002`
PostgreSQL **row-level security** for multi-tenant (`multi`) deployments (policies
keyed on `current_setting('optimus.guild_id')`), `0003` global-submitter
reputation + submitter provenance on global hashes.

### Redis (fast, TTL'd)

Every key is prefixed and built from numeric ids, and **every writer sets a TTL**,
so the keyspace cannot grow without bound:

- token-bucket **rate-limit** state (`optimus:rl:*`),
- **idempotency** keys for detection and moderation actions,
- **swarm** windows (sorted sets, trimmed by timestamp),
- DM/appeal **cooldowns**,
- **safe-mode** EWMA baselines,
- the **guild-config cache** ([`core/guild_config.py`](../src/optimus/core/guild_config.py),
  Redis-cached with DB fallback).

## Trust boundaries

The two places untrusted input enters the system are hardened in depth; the
[security audit](security-audit.md) verifies each against the code.

- **Image fetch (SSRF).** [`ingest/ssrf.py`](../src/optimus/ingest/ssrf.py) resolves
  DNS once and **pins** the IP for the connection (closing DNS-rebinding),
  validates *every* resolved address against private/loopback/link-local/CGNAT/
  reserved/metadata ranges (IPv4 and IPv6, unwrapping IPv4-mapped addresses), and
  requires HTTPS for non-Discord hosts. [`ingest/fetcher.py`](../src/optimus/ingest/fetcher.py)
  connects to the pinned IP, re-validates every redirect hop, streams with a hard
  size cap (never buffering an oversize body), and checks both the `Content-Type`
  allowlist and magic bytes.
- **Interactions.** A component's `default_member_permissions` is treated as a
  client hint only; every state-changing slash command and button re-checks the
  invoker's effective permissions **server-side**, and forgeable `custom_id`
  references are ownership-checked
  ([`services/interactions/`](../src/optimus/services/interactions/)).
- **Signed global DB.** Promoted global hashes are Ed25519-signed over a canonical
  encoding ([`globaldb/signing.py`](../src/optimus/globaldb/signing.py)); promotion
  requires approvals from multiple distinct guilds
  ([`globaldb/promotion.py`](../src/optimus/globaldb/promotion.py)), and
  verification is fail-closed.

## Code boundaries and size

CI enforces the shape described above. Both gates run in `.github/workflows/ci.yml`.

### Who may import what

`uv run lint-imports` checks the contracts in `pyproject.toml`
(`[tool.importlinter]`):

- **Services do not import each other.** `detection`, `gateway`, `ingest`,
  `interactions`, `moderation` and `scheduler` talk through events on the bus.
  Code more than one service needs lives in
  [`shared/`](../src/optimus/shared/): the review-card format (`review`),
  permission maths (`permissions`), failure classification (`failures`),
  action outcomes (`outcomes`), audit reasons (`reasons`), their
  plain-language explanations (`explain`), `SYSTEM_ACTOR` and
  `DEFAULT_WHITELIST_RADIUS`.
- **`shared`, `contracts`, `core` and `db` import no service.**
- The few places that still break a rule are listed in `ignore_imports`, each
  with the reason. That list is debt to pay down. Don't add to it without
  review.

### Keeping files small

`uv run python scripts/check_structure.py` checks against
[`structure-baseline.json`](../structure-baseline.json):

- A Python file may not grow past its ceiling. A file without one, which means
  every new file, stays at or under 500 lines. This covers application code,
  tests, scripts and benchmarks: every `*.py` file git knows about. Alembic
  revisions (`migrations/versions/`) are left out, because an applied
  migration is never edited.
- A function ruff flags as too complex (C901, over 10) or too long (PLR0915,
  over 50 statements) must already be in the baseline and may not get worse.
- Ceilings only go down. When code shrinks, `--update` locks the gain in. It
  never raises or adds a ceiling.
- Function ceilings are keyed by `path::qualified_name`. Moving or renaming a
  function that already has one, which is what a split does, makes it a new
  offender. If it still exceeds the limits after the move, the PR needs
  `--update --allow-raise` and the label. Better: split it as you move it.

When something outgrows its limit, split it by domain: one concern per module,
next to the code it belongs with, not one module per layer. The review buttons
are the model: `interactions/review_buttons.py` holds one function per button
behind a dispatch table, out of `handlers.py`. The next splits are scam-image
list (`/scamhash`), setup and queue modules out of `handlers.py`, and
`ModerationCoordinator._post_report`. A test file is split the same way and
follows the module it tests.

Getting under the number without separating a concern is not a split. Don't
pack statements onto fewer lines, strip comments or blank lines, or cut a file
at an arbitrary point into `part2` or a catch-all `utils`.

**Urgent fix in a big file.** A fix shouldn't wait for a refactor. Run
`scripts/check_structure.py --update --allow-raise`, commit the baseline and
put the `structure-exception` label on the PR. Without the label, CI fails any
PR that raises a ceiling. With it, the raise is reported as a warning and
stays visible in the diff.

## Where to look next

- Event contracts and subjects: [`contracts/events.py`](../src/optimus/contracts/events.py)
- Runtime configuration and bounds: [`core/config.py`](../src/optimus/core/config.py) / [`.env.example`](../.env.example)
- Detection-quality baseline: [`docs/eval/baseline.md`](eval/baseline.md)
- Detection-quality eval harness: [`docs/detection-eval.md`](detection-eval.md)
- Security model verification: [`docs/security-audit.md`](security-audit.md)
- Performance / async-correctness notes: [`docs/performance-notes.md`](performance-notes.md)
- Contributor workflow: [`CONTRIBUTING.md`](../CONTRIBUTING.md)
