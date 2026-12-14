# Architecture & improvement plan

> A one-page map to the running system, plus the near-term plan. For depth on
> the six-service topology, the event bus, the decode sandbox, and every
> resilience control, see [`docs/architecture.md`](docs/architecture.md);
> everything here links out to it and never re-states it.

## What Optimus is (one paragraph)

Optimus is a Discord moderation bot that removes scam/phishing images. Every
image goes through a four-hash **perceptual ensemble** (aHash, dHash, pHash,
wHash), matched against per-guild + optional global hash indexes via
**multi-index hashing (MIH)**, with an **OCR + QR risk-scan** lane as a
never-seen-before fallback and a **swarm-correlation** lane that escalates a
verdict when the same phash re-appears across guilds. The pipeline is
**fail-closed** — anything the decoder can't safely process is a non-decision,
never an action.

## Two modes, same service code

| Aspect                     | `simple` (default)                                          | `distributed`                                                                 |
| -------------------------- | ----------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Processes                  | one                                                         | six (`gateway`, `ingest`, `detection`, `moderation`, `interactions`, `scheduler`) |
| Bus                        | in-process asyncio-queue bus (`bus/inprocess.py`)           | NATS JetStream (`bus/nats.py`, stream `OPTIMUS_EVENTS`)                        |
| Durable state              | SQLite file (alembic `upgrade head` on start)               | PostgreSQL                                                                     |
| Ephemeral state / limits   | in-memory token bucket + kv                                 | Redis                                                                          |
| Health / metrics           | one shared `/readyz` + `/metrics`                           | one per service                                                                |
| When to pick it            | self-host, dev, demo — nothing but a bot token              | fleets past the single-gateway guild ceiling; horizontal scale                 |

Everything else — the detection code, the SSRF-hardened fetcher, the decode
sandbox, the versioned event contracts (`events.<name>.v1`), the at-least-once +
idempotency guarantees — is unchanged between modes.
[`docs/simple-mode.md`](docs/simple-mode.md) has the full delta.

## The six services in one diagram

```
Discord ──► gateway ──► message_image.v1 ──► ingest ──► image_fetched.v1 ──► detection
                                                                                │
                                     control.index_invalidate.v1 ◄── scheduler │
                                                                                ▼
                                                                        verdict.v1 / swarm_alert.v1
                                                                                │
                                                                                ▼
                                                       moderation ──► Discord REST (delete/timeout/ban)
                                                                                │
                                                                                ▼
                                                                        action_result.v1

interactions ◄──► Discord (slash commands, review buttons; no bus consumption)
```

Authoritative version with tables, subjects, and stream config lives at
[`docs/architecture.md`](docs/architecture.md).

## Resilience posture (unchanged; recorded here so it isn't lost)

- **Versioned contracts** on a bounded JetStream stream (`RetentionPolicy.LIMITS`,
  `DiscardPolicy.OLD`, 1 M msg / 1 GiB cap); malformed payloads are dropped as
  poison and counted, not retried.
- **Fail-closed safety**: any image the sandboxed decoder can't handle within
  its CPU / memory / pixel / frame / wall-time limits yields a `NON_DECISION`.
- **Bounded risk scan**: since #84 the OCR/QR scan of an image runs
  in a short-lived child process per image under CPU, address-space, file-size
  and core limits, a wall timeout of the OCR budget plus 30 s, and an
  allowlisted environment with no `OPTIMUS_*` settings; at most two run at once
  per detection worker, and any child failure is "nothing noteworthy". The
  service process never imports OpenCV, so its memory no longer grows with the
  images it has seen. This limits resources; it is not an isolation boundary
  (same user). See [`docs/architecture.md`](docs/architecture.md#risk-scan-sandbox)
  and the throughput and `ack_wait` notes in [`docs/capacity.md`](docs/capacity.md#known-limits).
- **At-least-once + idempotency**: Redis-backed per-attachment idempotency keys
  make redelivery safe.
- **Discord-side controls** live in `moderation`: circuit breaker, per-guild
  rate limiter, cooldown, safe mode. Since #76 the rate-limit token is taken
  before the idempotency key, an empty bucket waits (bounded) rather than failing
  fast, and a `rate_limited` enforcement is retried with a fresh key before it
  falls to a moderator; see [`docs/architecture.md`](docs/architecture.md#resilience-controls-and-where-they-sit).

## Moderation audit contract

All enforcement and reversal reasons share the `Scam image` prefix and are built
in `shared/reasons.py` (moved from `services/moderation/` in #80). Reasons are bounded to 512 characters after
URL encoding; the timeout adapter carries the same reason contract as bans and
kicks. Automated actions identify available confidence, fingerprint, source, and
message evidence, not an invented detection ID: that row is created later.
Moderator actions can reference an existing detection. See
[PR #48](https://github.com/rafs2006/optimus/pull/48) and the
[moderator guide](docs/moderator-guide.md). Removed appeal commands are historical,
not a current member surface.

## Review cards, blocklist, and whitelist

Per-server blocklist entries are keyed by `(guild_id, hash_id)` since
[#62](https://github.com/rafs2006/optimus/pull/62) (migration `0011`). The
`hash_id` is derived from the image, so the same scam image can be listed on
several servers; adding an image a server already lists returns that server's
existing row and keeps its original attribution. Every read stays guild-scoped.

Since [#79](https://github.com/rafs2006/optimus/pull/79), the bot owner can link
servers run by the same people so they keep one blocklist (`/global
link_server`, `/global unlink_server`, `/global links`). Migration `0013` adds
`guild_links` (`guild_id` primary key, `group_id`), so a server is in at most
one group; linking servers from two groups merges them and a group left with
one server dissolves. This is the one place a write crosses servers: linking
copies the union of the group's entries to every member, and afterwards
`/scamhash add`, `/scamhash import`, Confirm scam and the campaign-sweep harvest
copy each new entry into the peers' `guild_hashes` as a local entry
(`source="linked"`, original `added_by`), never overwriting an entry a peer
already has. `/scamhash remove` also removes the peers' `linked` copies, never
an entry a peer added itself. Affected servers' indexes reload after commit (the
sweep publishes an index-invalidate event per linked server). Unlinking keeps
copied entries; the whitelist, settings and review cards stay per server.
Because a copy is a local entry, a linked peer's moderators can trigger this
server's `action_policy`, including bans, unlike the review-only global list;
linking therefore requires the bot to be in both servers, and
`/delete_server_data` leaves the group before erasing so copies cannot refill a
wiped server. Details: [`docs/architecture.md`](docs/architecture.md) and the
[moderator guide](docs/moderator-guide.md#linked-servers).

Since [#64](https://github.com/rafs2006/optimus/pull/64), a message gets one
review card, not one card per flagged image. Later images of the same message
update the open card, and the review buttons act on every image on it. A
successful decision folds the card to one handled line with no buttons; refusals
and failures leave it open. `/queue` counts cards, and
`/queue detection:<number>` reopens a card with fresh buttons. Migration `0012`
adds nullable `detections.review_message_id`, and `VerdictEvent` carries
optional `confirmed_by` and `review_card_id`. Grouping is held in memory per
process: exact in `simple` mode, but two images finishing at the same instant in
`distributed` mode can still produce two cards.

Since [#65](https://github.com/rafs2006/optimus/pull/65), a moderator's
**Confirm scam** or **Review as scam** settles the uploader's campaign whatever
the `action_policy`: it runs the existing campaign sweep once, closes that
uploader's other open cards in the sweep window (one `review.campaign_close`
audit row), and for the window afterwards deletes their reposts that match this
server's blocklist without posting new cards. Automatic `report_only` verdicts
still never sweep. The repost memory is in-process and resets on restart.

Since [#71](https://github.com/rafs2006/optimus/pull/71), the target resolver
tells an uploader who left the server (a 404 on the member lookup) apart from
one it cannot verify (403, 5xx, or any other failure). Under `delete_ban`, a
departed uploader is banned by user ID, on automatic verdicts and on Confirm;
a non-member holds no roles, so no hierarchy check is skipped. `delete_timeout`
and `delete_kick` fall back to delete-only for a departed uploader, and an
unverifiable one still gets delete-only. An already-banned result (40007)
counts as success; a ban limit (30035) or unknown user (10013) keeps the card
open with the reason. A card is posted already folded when the match came
from this server's own list with a hash, the decision was automatic, the
configured action ran without a downgrade, and every step succeeded; that
automatic action also settles the uploader's campaign the way Confirm does.
Global-only and near matches (except a near match spread across channels,
since #78, below), safe mode, member reports, hashless matches,
hierarchy refusals, and downgraded or failed steps keep a full, open card.
`/queue detection:<number>` posts a folded card again for review or undo.

Since [#72](https://github.com/rafs2006/optimus/pull/72), the coordinator marks
an uploader settled as soon as enforcement runs (a fully auto-handled verdict or
a successful moderator confirm), before the card is posted. For
`SETTLED_WINDOW_SECONDS` (10 minutes) afterwards, any other hash match of that
uploader, including near matches and global-list matches that would otherwise
only ask a moderator, is deleted without a new card and counted on the settled
card. An open card that lands after the settlement (two posts checked at the
same moment) is re-checked once stamped: the post is deleted and the uploader's
open cards are closed under the system actor; a refused delete leaves the card
open. The ban still rests only on this server's own list, and member reports,
safe mode, hashless risk-scan matches, and other uploaders are unchanged. The
settled memory is in-process, bounded, and resets on restart. Each image logs a
`verdict_decided` line with its decision and reason.

Since [#82](https://github.com/rafs2006/optimus/pull/82), a moderator can end a
settlement. Before each quiet removal (settled, banned, campaign and late-card
paths) the coordinator asks the database whether a moderator pressed False
positive, Whitelist image or Dismiss on any of that uploader's cards since the
settlement (a `review.false_positive`, `review.whitelist_image` or
`review.dismiss` audit row after it, on detections recorded from an hour before
it, via `moderation/clears.py`); the bot's own `review.campaign_close` and the
Confirm itself do not count. The buttons run in the interactions service, which
may be another process, so the database is read rather than memory, the same
approach as the spread rule below. If one was pressed, the settlement, the ban
flag and the campaign are forgotten (`settlement_reversed`) and the image gets a
normal card; a failed read keeps the settlement but sends that one image to a
moderator (`settlement_check_failed`).

Verdicts are serialised per uploader (`_uploader_locks`), so a burst across
channels settles once: the first image bans and posts the card, later images of
that post join it as items, and other posts take the follow-up path (delete
only, counted once per post). A detection the bot settled itself is stored as
`auto:<action>` (the mod-action audit keeps the plain action), and the campaign
closer skips those rows, so it never removes the bot's own cards. A card posted
again from the database reads `<action> (handled automatically)`, and so do
`/setup` replay cards and the dashboard. `detections.action_taken` can
therefore hold `auto:`-prefixed values (`String(32)`; the longest is
`auto:delete_timeout`, 19 characters): queries or exports that match exact
action strings should strip the prefix. Images that join the card store their
own plain `delete`, never the first image's cleanup notes, and a card line
drops `delete` when `delete_ban`/`delete_kick`/`delete_timeout` already says it.

Since [#77](https://github.com/rafs2006/optimus/pull/77), the order of a post's
images no longer matters. When near matches of a post go first and open a card
with buttons, and a later image of the same post is auto-handled, that image
adopts the open card instead of posting a second one: the earlier items are
re-labelled `delete` (gone with the post), the card re-renders folded, and their
detection rows are stored as `auto:delete` through the coordinator's optional
`settle_detections` hook, so `/queue`, the campaign closer, and the `/setup`
replay no longer treat them as open. If that hook fails, the card still folds
and the rows stay visible to `/queue`. A refused or partial enforcement leaves
the card open, as before.

Since [#78](https://github.com/rafs2006/optimus/pull/78), a near match is
acted on when its spread across channels shows a scam run. After the policy, the
coordinator counts, per uploader and matched blocklist entry, the distinct
channels where a `SCAM` near match on the server's own list was queued for
review (`queued_for_review`); since
[#87](https://github.com/rafs2006/optimus/pull/87), an `AMBIGUOUS` own-list
match counts too. When that entry reaches `mod_spread_channels`
(`OPTIMUS_MOD_SPREAD_CHANNELS`, default 2, was 3; 0 turns it off) within
`mod_spread_window_seconds` (`OPTIMUS_MOD_SPREAD_WINDOW_SECONDS`, default 600),
the decision becomes `AUTO_ACT` with the configured `action_policy` (reason
`spread_channels`, log `spread_escalated`) and follows the normal strong-match
path: privilege boundaries, one ban, campaign sweep, earlier cards closed, later
posts deleted quietly. The match confidence is unchanged; the card adds
`near match posted in N channels within M min`. Moderator calls win: before
acting, the database is read and any channel where a moderator pressed False
positive, Whitelist image or Dismiss on that uploader's card in the window is
dropped for good (row `reversed`/`dismissed`, or a `review.false_positive`,
`review.whitelist_image` or `review.dismiss` audit row via
`ModActionRepository.targets_since`). It is read rather than kept in memory
because the interactions service may be another process; a failed read leaves
the post to a moderator. Global matches, member reports, risk scans, safe mode,
`report_only`/`none`, and an already-settled uploader never count. Channel
tracking is in memory (resets on restart), bounded by `SPREAD_TRACK_LIMIT`
(4096). The rule is on by default for every server and set per deployment; there
is no per-server `/config` switch.

Since [#85](https://github.com/rafs2006/optimus/pull/85), a `SCAM` match on the
server's own list always reaches a moderator. The verdict and the confidence use
different scales over the same distance score: a hash at the sensitivity's match
threshold scores only about 0.25–0.33 (`1 - score / ambiguous_ceiling`), so the
outer part of the scam range fell under the default 0.5 `mod_queue_threshold`
and was dropped as `below_queue_threshold` with no card, delete or ban. The
policy (`decide_event()` and `own_list_match()` now live in `policy.py`, which
owns how far each match source is trusted) queues such a match as
`queued_for_review` whatever its confidence, so it gets a card and the spread
rule can act on it; settlement's `flagged` counts it the same way. Global
matches, member reports and risk-scan findings keep the queue bar, so zero
trust on the shared list is unchanged. `/scamhash add` reports an image as
"already caught" only when the scanner would act on the copy by itself (`SCAM`
at or above the auto-action threshold); a weaker copy is stored so the next
upload is an exact match. The confidence scale itself is unchanged, so no
server's thresholds change meaning.

Since [#87](https://github.com/rafs2006/optimus/pull/87) this extends to
`AMBIGUOUS` ("maybe") matches. An `AMBIGUOUS`
confidence never passes about 0.33, so such a match on the server's own list
was always dropped, and the OCR/QR risk scan skipped it because it only ran on
images with no match at all. Now `own_list_match()` queues an `AMBIGUOUS`
own-list match whatever its confidence (it still never auto-acts on its own),
the spread rule counts it, and the detection worker risk-scans every image
whose hash result alone would not reach a moderator: no match, or a match below
the server's `mod_queue_threshold` (read per server through
`shared/thresholds.queue_threshold`, the same clamp the moderation service
uses). A match at or above that bar, or a whitelisted image, skips the scan. A
high or critical finding (`merge_risk()` in `worker.py`) leaves a `SCAM` match's
verdict and confidence as they are and adds the evidence to the card; anything
else becomes `AMBIGUOUS` at 0.75 or 0.9 (`shared/matching.RISK_CONFIDENCE`, or
an `AMBIGUOUS` match's own higher confidence) and keeps the matched blocklist
entry, so it still counts for the spread rule. The policy then treats the two
signals together: an own-list match (`SCAM` or `AMBIGUOUS`) whose risk finding
is at or above the auto-action threshold (critical, 0.9 against the default
0.85) is `AUTO_ACT` with the configured `action_policy`, reason
`match_and_risk`. The card keeps the real hash score and adds `blocklist match
+ scam text (OCR critical)`. A high finding, a risk finding without an own-list
match, a global match and a member report still only ask a moderator; safe
mode, `report_only`/`none` and the privilege boundaries apply as for any
strong match.

Since [#89](https://github.com/rafs2006/optimus/pull/89), a ban also clears what
Discord's own purge missed. Discord runs `delete_message_seconds` in the
background, so a message posted in the same second or two as the ban (often a
short text such as "." in another channel) can survive it, and the campaign
sweep cannot see it because it only knows image detections. In `simple` mode the
gateway records a short-lived `MessageTrail`
(`services/gateway/message_trail.py`): IDs only (guild, author, channel,
message, monotonic time) for every non-bot, non-webhook guild message, held in
memory for 5 minutes, 20 per author and 50,000 overall with least-recently-active
eviction; no content, no database, no migration. After a successful ban (the
automatic coordinator path or **Ban uploader**), `LeftoverCleanup`
(`shared/leftovers.py`) runs a pass at about 5 and about 30 seconds that deletes
that user's trail messages inside the purge window, skipping the banned message,
at most 25 per ban and one cleanup per (guild, user) at a time. Deletes go
through `ActionExecutor.delete_leftover` (same token bucket, preflight, circuit
breaker and backoff, but never waiting for a token, so bans and deletes do not
queue behind it); a 404 is `gone` and never trips the breaker, and a `failed`
delete is retried on the next pass without using the cap
(`optimus_ban_leftovers_total{outcome}`). The card adds `cleared N leftover
message(s) Discord's ban purge missed`. `OPTIMUS_MOD_LEFTOVER_CLEANUP=false` or
`ban_purge_hours = 0` turns it off. The trail is lost on restart, and in
`distributed` mode no trail is built, because the gateway, moderation and
interactions services are separate processes that may not import each other and
no bus contract carries trail IDs, so only Discord's purge runs there. The 5 s /
30 s timing has not been measured against live Discord.

Since [#69](https://github.com/rafs2006/optimus/pull/69), the whitelist is
visible and correctable through `/scamhash whitelist` and
`/scamhash unwhitelist`, and a scam call (Confirm scam, Review as scam,
`/scamhash add`) removes whitelist entries that cover the image, with a
`scamhash.unwhitelist` audit row per removal. `VerdictEvent.whitelist_removed`
carries the count onto the folded card. A whitelist match still wins over the
blocklist at scan time. Exports include a whitelist section for review only;
imports ignore it, so a shared file cannot exempt images on another server.

## Improvement plan — near term

### Current member-command boundary

`OPTIMUS_MEMBER_COMMANDS` narrows only permissionless commands, currently
`report` and `help`. Unset exposes both; unknown or moderator-command names
fail startup. Hidden commands are omitted from registration and rejected at
dispatch before entering a database scope, including interactions from cached
client command lists. The report context menu and moderator commands are not
controlled by this setting. See [#49](https://github.com/rafs2006/optimus/pull/49)
and the [operator guide](docs/running-optimus.md#narrowing-what-members-can-run).

The opt-out and appeal surfaces discussed in #49 are historical: #50 removed
appeals and #51 removed self-service scanning opt-out. This gate does not
restore either feature.

### Moderator review permissions

Since [#57](https://github.com/rafs2006/optimus/pull/57), each review action is
authorized by the Discord permission that matches its effect rather than by
Manage Server: **Ban uploader** and **Unban** require Ban Members; **Confirm
scam**, **False positive**, **Dismiss**, **Whitelist image**, and `/queue`
require Manage Messages. Administrator implies all of them; Manage Server
implies none of them. Confirm stays on Manage Messages because it applies the
server's standing `action_policy`, the same decision the automatic pipeline
enforces. Setup and settings commands remain on Manage Server and
`/delete_server_data` on Administrator. `mod_role` grants visibility of cards,
not permission to act. The permission mask is derived from the enum, and an
action missing from the permission map falls back to Manage Server, never to no
check. Since [#73](https://github.com/rafs2006/optimus/pull/73), every
`/scamhash` subcommand and the right-click **Review as scam** also require
Manage Messages, the same bar as Confirm scam, because moderators keep the
blocklist. As the one exception to "Manage Server implies none of them", those
two commands still accept Manage Server through `ALSO_ACCEPTED`; that fallback
is checked server-side only, since Discord's `default_member_permissions` hint
holds one permission set. `/config`, `/setup`, `/stats`, the per-button
permissions, and `/delete_server_data` are unchanged. See the
[moderator guide](docs/moderator-guide.md) and
[security audit](docs/security-audit.md).

### Proposed improvements

The seven items below are the plan against the head of `main` as of
`2026-08-27`. They are recorded here (rather than only in a review issue) so
the plan is versioned with the code.

1. **Measure the OCR/QR lane.** Mirror `benchmarks/` for the risk-scan lane
   (defanged URLs, lookalike AI-company domains, credential-harvest wording,
   wallet-connect prompts, QR-payload phishing). Commit a
   `docs/eval/ocr-risk-report.{md,json}` and gate CI on a precision floor.

   Now more urgent, and better specified, after the upscale/budget fix.
   `benchmarks/` is today entirely a hash-lane harness, and the OCR budget
   default (8s) was set from *one* measured worst case — a 1148px multi-panel
   collage at 6.4s — not from a distribution. The lane emits
   `optimus_ocr_duration_seconds`, `optimus_ocr_variants_completed`, and
   `optimus_ocr_outcome_total`, which covers production; this item is the
   offline half, so a preprocessing change can be judged before it ships.
   Concretely: a multi-panel corpus generator beside `corpus.py` that tiles
   3-6 synthetic UI panels at geometries spanning the range where the upscale
   gate matters (including 1148px), scored through `riskscan.scan` for
   payload-domain recovery and risk-level distribution, with per-case timing so
   the budget can be re-derived from a distribution.

   Two constraints worth settling first. The corpus should be **generated, not
   a real screenshot** — every fixture in the repo is synthetic, and a real
   sample means committing third-party content with real handles to a public
   repo; a generated collage at the same geometry is the same forcing function.
   And unlike the current benchmarks this one needs the Tesseract binary, so it
   stays out of CI, as `benchmarks/` already does. When it lands, replace the
   OCR entry in Known Limits in [docs/capacity.md](docs/capacity.md) with the
   measured result.
2. **Publish `uvx optimus` for real.** Add a tag-triggered release job
   (`.github/workflows/release.yml`) that runs `uv build` + trusted-publisher
   OIDC to PyPI, and pushes a GHCR image from the existing `Dockerfile`. The
   README already advertises `uvx optimus`; today it depends on a checkout.
3. **Re-enable Issues, add issue templates, add a `ROADMAP.md`.** Issues are
   currently disabled on the repo, which blocks bug reports from the mod-team
   audience the recent docs work is aimed at. Ship
   `.github/ISSUE_TEMPLATE/{bug_report,feature_request}.yml` (mode, version,
   preset, minimal repro) at the same time.
4. **Add `SECURITY.md` at the root** and enable GitHub Security Advisories.
   `docs/security-audit.md` exists but is not discoverable from GitHub's
   security tab. For a bot that holds `Ban Members` / `Moderate Members`, this
   is table stakes.
5. **Detection telemetry**: export a Prometheus histogram of the *actual*
   per-verdict ensemble score, labelled by preset, from
   `src/optimus/services/detection/worker.py`. The synthetic eval proves the
   preset is zero-FP on the corpus; the histogram proves it on real traffic.
6. **`/scamhash cluster` view**: group blocked hashes by ensemble distance so
   mods can see and prune redundant entries. Purely additive; no policy change.
7. **Pick a hosted-tier stance and put it in the README.** Simple mode +
   Docker is a great self-host story; the dashboard (#36) and global trust lane
   (#34) point at a hosted control plane. Either commit to it (and prioritise
   #5–#6 as its telemetry / mod tooling) or say "community-first, no hosted"
   so contributors don't have to guess.

## Open questions

- Global trust lane (#34) is review-only + confirm-as-vote today, except that
  since #72 a global match from an uploader settled on this server in the last
  10 minutes is deleted (never banned) without a card. Does it
  eventually auto-block after N confirmations from N distinct guilds? If yes,
  it changes the fail-closed posture in `docs/architecture.md` and needs its
  own section here.
  Since #79, promotion also needs `OPTIMUS_GLOBAL_SIGNING_PRIVATE_KEY` on the
  deployment; without it votes are kept, nothing is promoted, and
  `global_promotion_unsigned` is logged. Linked servers (#79) are the separate,
  owner-managed way to share a full list that does auto-act.
- The spread-across-channels rule (#78) is on for every server by default
  (2 channels since #87, which also counts own-list `AMBIGUOUS` matches; the
  bar may need tuning once the extra card volume is known) and
  set only per deployment (`OPTIMUS_MOD_SPREAD_CHANNELS`,
  `OPTIMUS_MOD_SPREAD_WINDOW_SECONDS`). Should servers get a `/config` switch
  or their own threshold?
- Default preset on join is `strict`. Balanced gives 0.979 recall at zero FP on
  the eval corpus (see `docs/eval/detection-eval-report.md`); worth revisiting
  once the OCR/QR lane is measured (item 1).
- The risk-scan concurrency limit (2 per worker) and child memory limit
  (2 GiB) are constants since #84, not settings, because `core/config.py` is at
  its size ceiling. In distributed mode, time a message waits for a scan slot
  counts against `ack_wait`; #84 documents the tuning rule in
  `docs/capacity.md` and leaves extending the ack deadline while a handler is
  still working as a follow-up to the bus. Should both limits become settings
  when `core/config.py` is split, and should the bus extend in-progress acks?
- The post-ban leftover cleanup (#89) only runs in `simple` mode. Should
  `distributed` mode get it, either through a request/reply bus contract that
  ships trail IDs to moderation or a gateway-side delete outside moderation's
  rate budget? And do the 5 s / 30 s passes catch Discord's in-flight purge
  misses in practice (`optimus_ban_leftovers_total` on live traffic)?
- Is `simple` mode a permanent supported path or a demo? If permanent, it
  deserves its own capacity note in `docs/capacity.md` (currently focused on
  distributed).

## Where to look in the code

- Event contracts: [`src/optimus/contracts/events.py`](src/optimus/contracts/events.py)
- Bus (JetStream / in-process): [`src/optimus/bus/`](src/optimus/bus/)
- Hashing (ensemble, MIH, decoder sandbox, OCR/QR): [`src/optimus/hashing/`](src/optimus/hashing/); the risk-scan child and its parent-side sandbox live in [`src/optimus/services/detection/`](src/optimus/services/detection/) (`riskscan_child.py`, `riskscan_sandbox.py`, since #84)
- Services: [`src/optimus/services/`](src/optimus/services/)
- Code more than one service needs (review cards, permissions, failures, outcomes, audit reasons): [`src/optimus/shared/`](src/optimus/shared/). Services never import each other; CI enforces that with `lint-imports` and caps file and function size with `scripts/check_structure.py` (since #80). Since #83 the file-size ceilings cover every `*.py` file git knows about (application code, tests, scripts and benchmarks; applied Alembic revisions in `migrations/versions/` are exempt), while function size and complexity stay scoped to `src/optimus`; an oversized file is split by domain, one concern per module. Agent rules are in [`AGENTS.md`](AGENTS.md); see [`docs/architecture.md`](docs/architecture.md#code-boundaries-and-size)
- Core resilience (circuit, ratelimit, idempotency, readiness): [`src/optimus/core/`](src/optimus/core/)
- Detection quality harness: [`benchmarks/`](benchmarks/) → [`docs/detection-eval.md`](docs/detection-eval.md)
<!-- decision:rafs2006/optimus#55 --> Applied: review lifecycle grows a `dismissed` no-op terminal state alongside confirm/false-positive (no hash/whitelist/ban side-effects; audits `review.dismiss`), and a new MANAGE_GUILD-gated `/queue` command surface lists open cards via `DetectionRepository.list_open` (excludes unposted and already-actioned rows, oldest-first, capped at 25) so a neglected server can drain the backlog — from #55 _(Since #57, `/queue` requires MANAGE_MESSAGES, the same bar as the review buttons.)_

<!-- decision:rafs2006/optimus#48 --> Applied: centralize evidence-bearing, encoded-length-bounded audit reasons across moderation actions - from #48.

<!-- decision:rafs2006/optimus#49 --> Applied: gate permissionless command registration and dispatch while retaining subsequent removal of appeals and self-service opt-out - from #49.

<!-- decision:rafs2006/optimus#57 --> Applied: review actions are authorized per action by Ban Members or Manage Messages instead of Manage Server, with fail-closed handling for unmapped actions - from #57.

<!-- decision:rafs2006/optimus#62 --> Applied: per-server blocklist rows are keyed by `(guild_id, hash_id)` so one image can be listed on several servers - from #62.

<!-- decision:rafs2006/optimus#64 --> Applied: review cards are per message, decided cards fold in place, and card identity is stored on detections and carried on verdict events - from #64.

<!-- decision:rafs2006/optimus#65 --> Applied: a moderator scam confirmation runs the campaign sweep and closes the uploader's other open cards regardless of action policy, while automatic report-only verdicts never sweep - from #65.

<!-- decision:rafs2006/optimus#69 --> Applied: whitelist entries are listable and removable, a moderator scam call lifts covering entries, and exported whitelists are never imported - from #69.

<!-- decision:rafs2006/optimus#71 --> Applied: an uploader who already left is banned by user ID under `delete_ban`, and a match the bot fully handled from this server's own list is posted as a folded card and settles the uploader's campaign like Confirm - from #71.

<!-- decision:rafs2006/optimus#72 --> Applied: an uploader settled by auto-handling or a confirm has their other hash matches, including near and global-list matches, deleted without a moderator for 10 minutes, with late open cards closed, while bans still rest only on this server's list - from #72.

<!-- decision:rafs2006/optimus#73 --> Applied: `/scamhash` and Review as scam are gated on Manage Messages like the review buttons, with Manage Server kept as a server-side fallback for those two commands - from #73.

<!-- decision:rafs2006/optimus#75 --> Applied: verdicts are serialised per uploader so a burst settles to one card and one ban, and detections the bot settled itself are stored as `auto:<action>` so the campaign closer never removes the bot's own cards - from #75.

<!-- decision:rafs2006/optimus#76 --> Applied: enforcement takes the per-server rate token before the idempotency key, waits a bounded time for it, honours Discord's `retry_after`, and retries a `rate_limited` enforcement with a fresh key before leaving it for a moderator - from #76.

<!-- decision:rafs2006/optimus#77 --> Applied: an auto-handled image adopts and folds its post's already-open card, and the post's earlier queued detections are stored as `auto:delete` - from #77.

<!-- decision:rafs2006/optimus#78 --> Applied: a `SCAM` near match on the server's own list is auto-acted under the configured action once one uploader spreads the same blocklist entry across 3 channels in 10 minutes (deployment-configurable), excluding channels a moderator cleared - from #78.

<!-- decision:rafs2006/optimus#79 --> Applied: owner-linked servers keep one blocklist through `guild_links`, the only cross-server write, with copies acted on under each server's own `action_policy` and removal limited to linked copies; a missing signing key keeps global votes unpromoted instead of failing Confirm - from #79.

<!-- decision:rafs2006/optimus#80 --> Applied: cross-service code lives in `optimus/shared/`, services import no other service and `shared`/`contracts`/`core`/`db` import no service (enforced by import-linter in CI), and file and function sizes are ratcheted by a CI structure gate that only an explicit `structure-exception` label can raise - from #80.

<!-- decision:rafs2006/optimus#82 --> Applied: a moderator's False positive, Whitelist image or Dismiss on any of a settled uploader's cards after the settlement ends it, read from the database before each quiet removal, and a failed read sends the image to a moderator - from #82.

<!-- decision:rafs2006/optimus#83 --> Applied: the structure gate's file-size ceilings extend from `src/optimus` to every hand-written `*.py` file git knows about (tests, scripts, benchmarks; applied migrations exempt), and oversized files are split by domain rather than by packing lines or arbitrary cuts - from #83.

<!-- decision:rafs2006/optimus#84 --> Applied: the OCR/QR risk scan runs in a short-lived, resource-limited child process per unmatched image with an allowlisted environment and at most two concurrent scans per worker, so the service process never parses untrusted images with OpenCV itself; this bounds resources and is not an isolation boundary - from #84.

<!-- decision:rafs2006/optimus#85 --> Applied: a `SCAM` match on the server's own blocklist is never dropped below `mod_queue_threshold` but always queued for review (other match sources keep the bar), and `/scamhash add` treats a copy as already caught only when the scanner would auto-act on it - from #85.

<!-- decision:rafs2006/optimus#87 --> Applied: an own-list `AMBIGUOUS` match is queued for review like a `SCAM` one and counts for the spread rule (default now 2 channels), the OCR/QR risk scan runs on every image whose hash result alone stays below the server's queue bar, and an own-list match plus a critical risk finding auto-acts as `match_and_risk` - from #87.

<!-- decision:rafs2006/optimus#89 --> Applied: after a ban, a 5-minute in-memory trail of message IDs (no content) lets the bot delete the uploader's messages Discord's ban purge missed, at most 25 per ban through the moderation executor's rate budget, in `simple` mode only - from #89.
