"""Shared interaction builders: an in-memory InteractionDeps and contexts."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from optimus.db.models import GuildHash, GuildWhitelist
from optimus.services.interactions.attachment_hash import AttachmentHashes
from optimus.services.interactions.ban_cleanup import BanCleanup
from optimus.services.interactions.handlers import (
    ChannelCreation,
    DetectionFacts,
    InteractionContext,
    KnownImage,
    SetupFailure,
)
from optimus.services.interactions.logic import Permission

ADMIN = int(Permission.ADMINISTRATOR)
MANAGE = int(Permission.MANAGE_GUILD)
#: A typical Discord moderator: can delete and ban, but is not a server manager.
MOD = int(Permission.MANAGE_MESSAGES | Permission.BAN_MEMBERS)
NONE = 0


class FakeDeps:
    """An in-memory :class:`InteractionDeps` that records side effects."""

    def __init__(self, **flags: Any) -> None:
        self.audits: list[tuple[int, int, str, str | None]] = []
        self._auto_act_threshold = flags.get("auto_act_threshold", 0.85)
        self.hashes: dict[str, GuildHash] = {}
        #: hash id of a re-saved copy -> the listed entry the scanner matches it to.
        self.near_copies: dict[str, str] = flags.get("near_copies", {})
        self.appeals: dict[int, dict[str, Any]] = {}
        self.reversed: list[int] = []
        self.purged: list[int] = []
        self.safe_mode_disabled: list[int] = []
        self.config_set: list[tuple[str, Any]] = []
        self.resolved: list[tuple[int, bool]] = []
        self._hash_rate_ok = flags.get("hash_rate_ok", True)
        self._report_rate_ok = flags.get("report_rate_ok", True)
        self.user_reports: list[dict[str, Any]] = []
        self._appeal_ok = flags.get("appeal_ok", True)
        self._owned_detections: set[int] = set(flags.get("owned_detections", {77}))
        self._next_appeal_id = 1
        # -- global trust lane -------------------------------------------------
        #: guild ids approved (allowlisted) for global contribution.
        self.trusted_guilds: set[int] = set(flags.get("trusted_guilds", set()))
        #: application owner ids returned by rest_owner_ids.
        self.owner_ids: set[int] = set(flags.get("owner_ids", {1000}))
        #: what global_vote returns: "candidate", "promoted", or None (refused).
        self._vote_result = flags.get("vote_result", "candidate")
        #: hash_ids with a live global entry — global_dispute returns True.
        self._global_hashes: set[str] = set(flags.get("global_hashes", set()))
        self.global_votes: list[dict[str, Any]] = []
        self.links: list[set[int]] = []
        #: what rest_bot_in_guild answers: True, False (not in it) or None.
        self.bot_in_guild: bool | None = flags.get("bot_in_guild", True)
        self.global_disputes: list[str] = []
        #: attachment_id -> exception to raise, or a hash_id string to return.
        self._attachment_outcomes: dict[int, Any] = flags.get("attachment_outcomes", {})
        self.confirmed_scams: list[dict[str, Any]] = []
        #: Reason enforcement_blocked returns; None means "nothing in the way".
        self._enforcement_blocked: str | None = flags.get("enforcement_blocked")
        self.blocked_checks: list[tuple[int, int, str]] = []
        #: What /config permissions sees; ``None`` models "cannot check".
        self._access_report = flags.get("access_report")
        #: Extra get_config fields (e.g. action_policy/safe_mode) so reviewmsg
        #: outcome-reporting tests can drive each policy branch.
        self.config: dict[str, Any] = {"locale": "en", **flags.get("config", {})}
        # -- review-button surface -------------------------------------------
        #: Explicit rows; when absent, get_detection fabricates one per id
        #: (with stored hashes) unless ``detection_missing`` is set.
        self.detections: dict[int, DetectionFacts] = dict(flags.get("detections", {}))
        #: review card message id -> detection ids shown on it
        self.cards: dict[int, list[int]] = dict(flags.get("cards", {}))
        self.confirm_meta: list[dict[str, Any]] = []
        #: whitelist_removed passed with each confirmed scam.
        self.whitelist_removed_sent: list[int] = []
        self.reposted: list[list[int]] = []
        self._repost_fails: bool = bool(flags.get("repost_fails", False))
        self._detection_missing = flags.get("detection_missing", False)
        #: hashes for fabricated detections; pass ``stored_hashes=None`` to
        #: model a member report filed without hashes.
        self._stored_hashes = flags.get(
            "stored_hashes", {"phash": 0xABC, "dhash": 2, "whash": 3, "ahash": 4}
        )
        self._attachment_url = flags.get("attachment_url", "https://cdn/att.png")
        self._rest_ban_ok = flags.get("rest_ban_ok", True)
        self._rest_unban_ok = flags.get("rest_unban_ok", True)
        #: id the fake provisioner returns; ``None`` models a REST refusal,
        #: whose reason is then taken from ``setup_failure``.
        self._created_channel_id = flags.get("created_channel_id", 555)
        self._setup_failure: SetupFailure = flags.get("setup_failure", SetupFailure.UNKNOWN)
        self._setup_retry_seconds: int | None = flags.get("setup_retry_seconds")
        self.created_channels: list[dict[str, Any]] = []
        self.deleted_messages: list[tuple[int, int]] = []
        self.bans: list[dict[str, Any]] = []
        self.unbans: list[tuple[int, int]] = []
        #: Post-ban cleanups the Ban uploader button asked for.
        self.leftover_cleanups: list[BanCleanup] = []
        self.detection_actions: list[tuple[int, str]] = []
        self.backfilled_hashes: list[tuple[int, dict[str, int]]] = []
        self.whitelisted: list[GuildWhitelist] = []
        #: What open_queue returns, before the handler's page-size cap.
        self._queue = flags.get("queue", {"total": 0, "rows": []})

    async def add_guild_hash(self, guild_id: int, gh: GuildHash) -> GuildHash:
        # Mirrors DbDeps: an id this server already lists keeps its row.
        return self.hashes.setdefault(gh.hash_id, gh)

    async def known_image(self, guild_id: int, hashes: AttachmentHashes) -> KnownImage:
        # Mirrors DbDeps: the same image is "already listed"; a configured
        # near-copy is "already caught".
        hash_id = f"{hashes.phash:016x}"
        if hash_id in self.hashes:
            return KnownImage(entry=self.hashes[hash_id], exact=True)
        near = self.near_copies.get(hash_id)
        if near is not None and near in self.hashes:
            return KnownImage(entry=self.hashes[near])
        return KnownImage()

    async def remove_guild_hash(self, guild_id: int, hash_id: str) -> int:
        return 1 if self.hashes.pop(hash_id, None) is not None else 0

    async def list_guild_hashes(self, guild_id: int) -> list[GuildHash]:
        return list(self.hashes.values())

    async def add_whitelist(self, guild_id: int, entry: GuildWhitelist) -> GuildWhitelist:
        # Mirrors the database: each entry gets the next number.
        if entry.id is None:
            entry.id = max((w.id or 0 for w in self.whitelisted), default=0) + 1
        self.whitelisted.append(entry)
        return entry

    async def list_whitelist(self, guild_id: int) -> list[GuildWhitelist]:
        return list(self.whitelisted)

    async def remove_whitelist(self, guild_id: int, entry_ids: Sequence[int]) -> int:
        before = len(self.whitelisted)
        self.whitelisted = [w for w in self.whitelisted if w.id not in set(entry_ids)]
        return before - len(self.whitelisted)

    def auto_act_threshold(self) -> float:
        return float(self._auto_act_threshold)

    async def get_config(self, guild_id: int) -> dict[str, Any]:
        return dict(self.config)

    async def set_config_field(self, guild_id: int, field: str, value: Any) -> None:
        self.config_set.append((field, value))

    async def stats_summary(self, guild_id: int) -> dict[str, Any]:
        return {"detections": 3, "hours": 24, "boots": 5, "first_boot": "2026-08-01"}

    async def purge_guild(self, guild_id: int) -> int:
        self.purged.append(guild_id)
        return 7

    async def detection_belongs_to(self, guild_id: int, detection_id: int, user_id: int) -> bool:
        return detection_id in self._owned_detections

    async def open_appeal(self, guild_id: int, detection_id: int, user_id: int) -> int:
        appeal_id = self._next_appeal_id
        self._next_appeal_id += 1
        self.appeals[appeal_id] = {"detection_id": detection_id, "user_id": user_id}
        return appeal_id

    async def get_appeal(self, guild_id: int, appeal_id: int) -> dict[str, Any] | None:
        return self.appeals.get(appeal_id)

    async def resolve_appeal(self, guild_id: int, appeal_id: int, *, approved: bool) -> None:
        self.resolved.append((appeal_id, approved))

    async def reverse_detection_action(self, guild_id: int, detection_id: int) -> None:
        self.reversed.append(detection_id)

    async def disable_safe_mode(self, guild_id: int) -> None:
        self.safe_mode_disabled.append(guild_id)

    async def local_hash(self, guild_id: int, hash_id: str) -> GuildHash | None:
        return self.hashes.get(hash_id)

    async def enforcement_blocked(
        self, guild_id: int, channel_id: int, *, action: str, locale: str
    ) -> str | None:
        self.blocked_checks.append((guild_id, channel_id, action))
        return self._enforcement_blocked

    async def has_pending_scan(self, guild_id: int) -> bool:
        return bool(getattr(self, "pending_scan", False))

    async def access_report(self, guild_id: int) -> Any:
        return self._access_report

    async def hash_rate_ok(self, user_id: int) -> bool:
        return self._hash_rate_ok

    async def report_rate_ok(self, user_id: int) -> bool:
        return self._report_rate_ok

    async def appeal_cooldown_ok(self, user_id: int) -> bool:
        return self._appeal_ok

    async def audit(
        self, guild_id: int, actor_id: int, action: str, *, target: str | None = None
    ) -> None:
        self.audits.append((guild_id, actor_id, action, target))

    async def is_trusted_guild(self, guild_id: int) -> bool:
        return guild_id in self.trusted_guilds

    async def trust_guild(self, guild_id: int, *, added_by: int) -> bool:
        if guild_id in self.trusted_guilds:
            return False
        self.trusted_guilds.add(guild_id)
        return True

    async def untrust_guild(self, guild_id: int) -> bool:
        if guild_id not in self.trusted_guilds:
            return False
        self.trusted_guilds.discard(guild_id)
        return True

    async def list_trusted_guilds(self) -> list[int]:
        return sorted(self.trusted_guilds)

    async def rest_bot_in_guild(self, guild_id: int) -> bool | None:
        return self.bot_in_guild

    async def link_guilds(self, guild_id: int, other_id: int, *, added_by: int) -> Any:
        from optimus.services.interactions.handlers import LinkResult

        self.links.append({guild_id, other_id})
        return LinkResult(members=tuple(sorted({guild_id, other_id})), gained={other_id: 3})

    async def unlink_guild(self, guild_id: int) -> bool:
        before = len(self.links)
        self.links = [g for g in self.links if guild_id not in g]
        return len(self.links) != before

    async def list_links(self) -> list[list[int]]:
        return [sorted(g) for g in self.links]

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
        self.global_votes.append(
            {
                "hash_id": hash_id,
                "phash": phash,
                "dhash": dhash,
                "whash": whash,
                "voter_user_id": voter_user_id,
                "voter_guild_id": voter_guild_id,
            }
        )
        return self._vote_result

    async def global_dispute(self, hash_id: str) -> bool:
        self.global_disputes.append(hash_id)
        return hash_id in self._global_hashes

    async def rest_owner_ids(self) -> set[int]:
        return set(self.owner_ids)

    async def compute_attachment_hashes(self, *, attachment_id: int, url: str) -> AttachmentHashes:
        outcome = self._attachment_outcomes.get(attachment_id, f"{attachment_id:016x}")
        if isinstance(outcome, Exception):
            raise outcome
        # phash is the only field _review_message's downstream store call
        # derives an id from (`f"{hashes.phash:016x}"`); stash the intended
        # hash_id string in phash's hex digits so store_attachment_hash below
        # reproduces it exactly, matching the pre-split fake's behavior.
        return AttachmentHashes(
            attachment_id=attachment_id,
            url=url,
            phash=int(outcome, 16),
            dhash=attachment_id,
            whash=attachment_id,
            ahash=0,
            mphash=0,
            mdhash=0,
            mwhash=0,
            mahash=0,
        )

    async def store_attachment_hash(
        self, guild_id: int, *, hashes: AttachmentHashes, added_by: int
    ) -> GuildHash:
        hash_id = f"{hashes.phash:016x}"
        existing = self.hashes.get(hash_id)
        if existing is not None:
            return existing
        gh = GuildHash(
            hash_id=hash_id,
            phash=hashes.phash,
            dhash=hashes.dhash,
            whash=hashes.whash,
            ahash=hashes.ahash,
            source="reviewmsg",
            added_by=added_by,
        )
        self.hashes[hash_id] = gh
        return gh

    async def get_card_detections(
        self, guild_id: int, card_message_id: int
    ) -> list[DetectionFacts]:
        out = []
        for det_id in self.cards.get(card_message_id, []):
            det = await self.get_detection(guild_id, det_id)
            if det is not None:
                out.append(det)
        return out

    async def get_message_detections(self, guild_id: int, message_id: int) -> list[DetectionFacts]:
        return sorted(
            (d for d in self.detections.values() if d.message_id == message_id),
            key=lambda d: d.detection_id,
        )

    async def repost_review_card(
        self, guild_id: int, detections: list[DetectionFacts]
    ) -> int | None:
        if self._repost_fails:
            return None
        self.reposted.append([d.detection_id for d in detections])
        return 900 + len(self.reposted)

    async def get_detection(self, guild_id: int, detection_id: int) -> DetectionFacts | None:
        if self._detection_missing:
            return None
        if detection_id in self.detections:
            return self.detections[detection_id]
        return DetectionFacts(
            detection_id=detection_id,
            channel_id=111,
            message_id=222,
            attachment_id=1,
            uploader_id=333,
            hashes=self._stored_hashes,
        )

    async def set_detection_action(self, guild_id: int, detection_id: int, action: str) -> None:
        self.detection_actions.append((detection_id, action))

    async def open_queue(self, guild_id: int, *, limit: int) -> dict[str, Any]:
        rows = list(self._queue["rows"])[:limit]
        return {"total": self._queue["total"], "rows": rows}

    async def set_detection_hashes(
        self, guild_id: int, detection_id: int, hashes: dict[str, int]
    ) -> None:
        self.backfilled_hashes.append((detection_id, hashes))

    async def rest_delete_message(self, channel_id: int, message_id: int) -> bool:
        self.deleted_messages.append((channel_id, message_id))
        return True

    async def rest_ban(
        self, guild_id: int, user_id: int, *, reason: str, purge_seconds: int
    ) -> bool:
        if not self._rest_ban_ok:
            return False
        self.bans.append(
            {"guild_id": guild_id, "user_id": user_id, "reason": reason, "purge": purge_seconds}
        )
        return True

    def clear_leftovers(self, ban: BanCleanup) -> None:
        self.leftover_cleanups.append(ban)

    async def rest_unban(self, guild_id: int, user_id: int, *, reason: str) -> bool:
        if not self._rest_unban_ok:
            return False
        self.unbans.append((guild_id, user_id))
        return True

    async def rest_attachment_url(
        self, channel_id: int, message_id: int, attachment_id: int
    ) -> str | None:
        return self._attachment_url

    async def rest_create_review_channel(
        self, guild_id: int, *, name: str, mod_role_ids: list[int]
    ) -> ChannelCreation:
        if self._created_channel_id is None:
            return ChannelCreation.failed(
                self._setup_failure, retry_seconds=self._setup_retry_seconds
            )
        self.created_channels.append(
            {"guild_id": guild_id, "name": name, "mod_role_ids": mod_role_ids}
        )
        return ChannelCreation.created(self._created_channel_id)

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
        self.confirm_meta.append({"confirmed_by": confirmed_by, "review_card_id": review_card_id})
        self.whitelist_removed_sent.append(whitelist_removed)
        self.confirmed_scams.append(
            {
                "guild_id": guild_id,
                "channel_id": channel_id,
                "message_id": message_id,
                "attachment_id": attachment_id,
                "uploader_id": uploader_id,
                "matched_hash_id": matched_hash_id,
            }
        )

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
        self.user_reports.append(
            {
                "guild_id": guild_id,
                "channel_id": channel_id,
                "message_id": message_id,
                "attachment_id": attachment_id,
                "attachment_url": attachment_url,
                "uploader_id": uploader_id,
                "reporter_id": reporter_id,
            }
        )


def make_ctx(command: str, *, perms: int = MANAGE, guild_id: int | None = 1, **opts: Any) -> Any:
    sub = opts.pop("subcommand", None)
    return InteractionContext(
        guild_id=guild_id,
        user_id=99,
        member_permissions=perms,
        command=command,
        subcommand=sub,
        options=opts,
    )


def review_ctx(
    *,
    command: str = "scamhash",
    subcommand: str | None = "review",
    attachments: list[tuple[int, str]] | None = None,
    channel_id: int = 111,
    message_id: int = 222,
    author_id: int = 333,
    perms: int = MANAGE,
) -> InteractionContext:
    return InteractionContext(
        guild_id=1,
        user_id=99,
        member_permissions=perms,
        command=command,
        subcommand=subcommand,
        options={
            "channel_id": channel_id,
            "message_id": message_id,
            "author_id": author_id,
            "attachments": attachments if attachments is not None else [(1, "https://x/1.png")],
        },
    )
