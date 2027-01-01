"""Target scheduler, atomic claims, global desk lease cap, compute routing, and artifact gates.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..config import is_link_or_junction, redact_text_secrets
from .contracts import (
    ERR_INVALID_RESCUE_BUNDLE,
    ERR_INVALID_RESCUE_PATH,
    ERR_NODE_REVOKED,
    ERR_RESCUE_BUNDLE_EXISTS,
    ERR_RESCUE_BUNDLE_TOO_LARGE,
    ERR_RESCUE_QUOTA_EXCEEDED,
    ERR_RESCUE_SHA256_MISMATCH,
    SERVER_DESK_LEASE_CAP,
    ArmadaError,
    ClaimConflictError,
    CoordinatorUnavailableError,
    NodeDrainingError,
    NotFoundError,
    ScheduleRequest,
    ScheduleResponse,
    ScopeDeniedError,
    StaleStartIdError,
    UnverifiedArtifactError,
    candidate_tiers_for_pool_tier,
    expand_pool_tiers,
    parse_utc_iso,
    resolve_op_capability,
    utc_now_iso,
    validate_account_group,
    validate_node_id,
    validate_sha256,
)
from .store import ArmadaStore
from .waves import ACTIVE_WAVE_STAGES

PRIORITY_ORDER: tuple[str, ...] = (
    "P0_own_partial",
    "P0a_known_closers",
    "P1_curated_catalog",
    "P2_fresh_sweep",
    "P3_untouched_gems",
)
_PRIORITY_RANK: dict[str, int] = {tier: idx for idx, tier in enumerate(PRIORITY_ORDER)}

_BLOCKING_FINDING_KINDS: frozenset[str] = frozenset({"misstated", "dead_branch"})
_VALID_RELEASE_OUTCOMES: frozenset[str] = frozenset({"released", "handoff", "raced"})
_MAX_RESCUE_BUNDLE_BYTES: int = 32 * 1024 * 1024
_DEFAULT_MAX_BUNDLES_PER_CLAIM: int = 1
_DEFAULT_MAX_BUNDLES_PER_NODE: int = 32
_DEFAULT_MAX_TOTAL_RESCUE_BYTES: int = 1024 * 1024 * 1024  # 1 GiB
_DEFAULT_MAX_HEARTBEAT_AGE_SEC: float = 60.0
_MIN_LEASE_SEC: int = 10
_MAX_LEASE_SEC: int = 86400
_B64_DECODE_CHUNK: int = 64 * 1024  # multiple of 4


def _reduction_branch_id(problem_id: str, root_id: str) -> str:
    """Return the reduction branch segment `R<id>` for `<root_id>.R<id>...`, else ''."""
    if not root_id or not problem_id.startswith(root_id + "."):
        return ""
    rest = problem_id[len(root_id) + 1 :]
    m = re.match(r"^(R[A-Za-z0-9_-]+)(?:\.|$)", rest)
    return m.group(1) if m else ""


def _iso_from_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_to_claim(row: Any) -> dict[str, Any]:
    return {
        "problem_id": str(row["problem_id"]),
        "node_id": str(row["node_id"]),
        "worker_id": str(row["worker_id"]),
        "harness": str(row["harness"]),
        "account_group": str(row["account_group"]),
        "pool_name": str(row["pool_name"]),
        "start_id": int(row["start_id"]),
        "status": str(row["status"]),
        "root_id": str(row["root_id"]),
        "depth": int(row["depth"]),
        "lease_expires_at": str(row["lease_expires_at"]),
        "acquired_at": str(row["acquired_at"]),
        "heartbeat_at": str(row["heartbeat_at"]),
    }


def _row_to_desk_lease(row: Any) -> dict[str, Any]:
    return {
        "problem_id": str(row["problem_id"]),
        "claim_problem_id": str(row["claim_problem_id"]),
        "server_lease_id": str(row["server_lease_id"]),
        "owner_node_id": str(row["owner_node_id"]),
        "acquired_at": str(row["acquired_at"]),
        "renewed_at": str(row["renewed_at"]),
        "expires_at": str(row["expires_at"]),
        "state": str(row["state"]),
    }


def _candidate_tier(cand: dict[str, Any]) -> str:
    for key in ("tier", "pool_tier", "priority_tier"):
        val = cand.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "P2_fresh_sweep"


def _tier_rank(tier: str) -> int:
    return _PRIORITY_RANK.get(tier, len(PRIORITY_ORDER))


def _validate_lease_sec(lease_sec: int) -> int:
    if isinstance(lease_sec, bool):
        raise ValueError("lease_sec must be an integer, not bool.")
    val = int(lease_sec)
    if val < _MIN_LEASE_SEC or val > _MAX_LEASE_SEC:
        raise ValueError(
            f"lease_sec must be between {_MIN_LEASE_SEC} and {_MAX_LEASE_SEC}, got {val}."
        )
    return val


def _write_temp_b64_verified(target_dir: Path, b64_raw: str, expected_sha: str) -> tuple[Path, int]:
    """Stream-decode base64 into an fsynced temp file while verifying size and SHA-256."""
    if is_link_or_junction(target_dir):
        raise ArmadaError(
            400, ERR_INVALID_RESCUE_PATH, f"Refusing symlink/junction rescue_dir: {target_dir}."
        )
    target_dir.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(target_dir):
        raise ArmadaError(
            400, ERR_INVALID_RESCUE_PATH, f"Refusing symlink/junction rescue_dir: {target_dir}."
        )
    max_b64_len = (_MAX_RESCUE_BUNDLE_BYTES * 4 // 3) + 64
    if len(b64_raw) > max_b64_len:
        raise ArmadaError(413, ERR_RESCUE_BUNDLE_TOO_LARGE, "Rescue bundle exceeds 32 MiB limit.")
    compact = b64_raw
    if any(ch in b64_raw for ch in (" ", "\t", "\r", "\n")):
        raise ArmadaError(400, ERR_INVALID_RESCUE_BUNDLE, "Invalid base64 rescue bundle payload.")
    if len(compact) % 4 != 0:
        raise ArmadaError(400, ERR_INVALID_RESCUE_BUNDLE, "Invalid base64 rescue bundle payload.")

    tmp_path: Path | None = None
    hasher = hashlib.sha256()
    total_len = 0
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=str(target_dir), prefix=".rescue_", delete=False
        ) as fh:
            tmp_path = Path(fh.name)
            for offset in range(0, len(compact), _B64_DECODE_CHUNK):
                chunk_str = compact[offset : offset + _B64_DECODE_CHUNK]
                try:
                    decoded = base64.b64decode(chunk_str.encode("ascii"), validate=True)
                except (ValueError, binascii.Error) as exc:
                    raise ArmadaError(
                        400, ERR_INVALID_RESCUE_BUNDLE, "Invalid base64 rescue bundle payload."
                    ) from exc
                if offset + _B64_DECODE_CHUNK < len(compact) and "=" in chunk_str:
                    raise ArmadaError(
                        400, ERR_INVALID_RESCUE_BUNDLE, "Invalid base64 rescue bundle payload."
                    )
                total_len += len(decoded)
                if total_len > _MAX_RESCUE_BUNDLE_BYTES:
                    raise ArmadaError(
                        413, ERR_RESCUE_BUNDLE_TOO_LARGE, "Rescue bundle exceeds 32 MiB limit."
                    )
                hasher.update(decoded)
                fh.write(decoded)
            fh.flush()
            os.fsync(fh.fileno())
        actual_sha = hasher.hexdigest()
        if actual_sha != expected_sha:
            raise ArmadaError(
                400,
                ERR_RESCUE_SHA256_MISMATCH,
                f"Rescue bundle SHA-256 mismatch: expected {expected_sha}, got {actual_sha}.",
            )
        return tmp_path, total_len
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _resolve_rescue_target(rescue_dir: Path, bundle_id: str) -> tuple[Path, str]:
    raw_dir = Path(rescue_dir)
    if is_link_or_junction(raw_dir):
        raise ArmadaError(
            400, ERR_INVALID_RESCUE_PATH, "Refusing symlink/junction rescue_dir."
        )
    base_dir = raw_dir.resolve()
    if is_link_or_junction(base_dir):
        raise ArmadaError(
            400, ERR_INVALID_RESCUE_PATH, "Refusing symlink/junction rescue_dir."
        )
    rel = f"{bundle_id}.bundle"
    target = base_dir / rel
    if is_link_or_junction(target) or target.exists():
        raise ArmadaError(
            409, ERR_RESCUE_BUNDLE_EXISTS, f"Rescue bundle target already exists: {rel}."
        )
    try:
        target.resolve().relative_to(base_dir)
    except ValueError as exc:
        raise ArmadaError(
            400, ERR_INVALID_RESCUE_PATH, f"Rescue path escapes rescue_dir: {rel!r}."
        ) from exc
    return target, rel


class ArmadaScheduler:
    """Coordinates target scheduling, atomic claims, desk leases, compute routing, and gates."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def _assert_node_schedulable(self, conn: Any, node_id: str) -> None:
        try:
            nid = validate_node_id(node_id)
        except ValueError:
            return
        row = conn.execute(
            "SELECT state FROM nodes WHERE node_id = ?", (nid,)
        ).fetchone()
        if row is None:
            return
        state = str(row["state"])
        if state == "draining":
            raise NodeDrainingError(f"Node {nid!r} is draining and cannot accept work.")
        if state == "revoked":
            raise ArmadaError(
                409,
                ERR_NODE_REVOKED,
                f"Node {nid!r} is revoked and cannot accept work.",
            )

    def schedule_targets(
        self,
        req: ScheduleRequest,
        candidates: list[dict[str, Any]],
        quota_groups: list[dict[str, Any]] | None = None,
    ) -> ScheduleResponse:
        """Rank and filter candidate targets according to tier priority, cooldowns, and conflicts."""
        req_group = validate_account_group(req.account_group, req.harness)
        req_harness = str(req.harness or "").strip().lower()
        now_dt = datetime.now(timezone.utc)

        cand_pids = sorted({str(c.get("problem_id") or "").strip() for c in candidates if str(c.get("problem_id") or "").strip()})
        cand_rids = sorted({str(c.get("root_id") or "").strip() for c in candidates if str(c.get("root_id") or "").strip()})

        with self.store.transaction(immediate=False) as conn:
            self._assert_node_schedulable(conn, req.node_id)

            active_claimed_pids: set[str] = set()
            for row in conn.execute(
                "SELECT problem_id, lease_expires_at FROM claims WHERE status = 'active'"
            ).fetchall():
                exp_dt = parse_utc_iso(str(row["lease_expires_at"]))
                if exp_dt is None or exp_dt > now_dt:
                    active_claimed_pids.add(str(row["problem_id"]))

            placeholders = ",".join("?" for _ in ACTIVE_WAVE_STAGES)
            active_roots = {
                str(r["root_id"])
                for r in conn.execute(
                    f"SELECT DISTINCT root_id FROM wave_batches WHERE stage IN ({placeholders})",
                    ACTIVE_WAVE_STAGES,
                ).fetchall()
            }

            blocked_problems: set[str] = set()
            blocked_roots: set[str] = set()
            kind_ph = ",".join("?" for _ in _BLOCKING_FINDING_KINDS)
            kind_args = tuple(sorted(_BLOCKING_FINDING_KINDS))
            # Filter to candidate problem_ids / root_ids in bounded chunks.
            chunk_size = 300
            for idx in range(0, len(cand_pids), chunk_size):
                chunk = cand_pids[idx : idx + chunk_size]
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT root_id, problem_id FROM findings "
                    f"WHERE state = 'active' AND kind IN ({kind_ph}) AND problem_id IN ({ph})",
                    (*kind_args, *chunk),
                ).fetchall():
                    pid_s = str(row["problem_id"] or "")
                    rid_s = str(row["root_id"] or "")
                    if pid_s:
                        blocked_problems.add(pid_s)
                    if rid_s and (not pid_s or pid_s == rid_s):
                        blocked_roots.add(rid_s)
            for idx in range(0, len(cand_rids), chunk_size):
                chunk = cand_rids[idx : idx + chunk_size]
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT root_id, problem_id FROM findings "
                    f"WHERE state = 'active' AND kind IN ({kind_ph}) AND root_id IN ({ph}) "
                    f"AND (problem_id = '' OR problem_id = root_id)",
                    (*kind_args, *chunk),
                ).fetchall():
                    rid_s = str(row["root_id"] or "")
                    if rid_s:
                        blocked_roots.add(rid_s)

            if quota_groups is None:
                db_qgs = conn.execute(
                    "SELECT account_group, harness, state, cooldown_until FROM quota_groups"
                ).fetchall()
                effective_qgs = [
                    {
                        "account_group": str(r["account_group"]),
                        "harness": str(r["harness"]),
                        "state": str(r["state"]),
                        "cooldown_until": str(r["cooldown_until"]),
                    }
                    for r in db_qgs
                ]
            else:
                effective_qgs = list(quota_groups)

        cooled_siblings: set[str] = set()
        for qg in effective_qgs:
            qg_state = str(qg.get("state") or "").strip().lower()
            if qg_state != "cooldown":
                continue
            qg_name = str(qg.get("account_group") or "").strip().lower()
            if not qg_name:
                continue
            cd_until = str(qg.get("cooldown_until") or "").strip()
            if cd_until:
                cd_dt = parse_utc_iso(cd_until)
                if cd_dt is not None and cd_dt <= now_dt:
                    continue
            if qg_name == req_group:
                return ScheduleResponse(
                    targets=[],
                    shifted_tiers=[],
                    packet_prefix_sha256="",
                    reason="account_group_cooling_down",
                )
            qg_harness = str(qg.get("harness") or "").strip().lower()
            if req_harness and qg_harness and qg_harness != req_harness:
                continue
            cooled_siblings.add(qg_name)

        has_sibling_cooldown = bool(cooled_siblings)

        eligible: list[dict[str, Any]] = []
        present_tiers: set[str] = set()
        cooled_cand_tiers: set[str] = set()
        for cand in candidates:
            pid = str(cand.get("problem_id") or "").strip()
            if not pid:
                continue
            rid = str(cand.get("root_id") or "").strip()
            if pid in active_claimed_pids:
                continue
            if rid and rid in active_roots:
                continue
            if pid in blocked_problems:
                continue
            if rid and rid in blocked_roots:
                continue
            tier = _candidate_tier(cand)
            present_tiers.add(tier)
            cand_group = str(cand.get("account_group") or "").strip().lower()
            if cand_group and cand_group in cooled_siblings:
                cooled_cand_tiers.add(tier)
            eligible.append(cand)

        shifted_tiers: list[str] = []
        if has_sibling_cooldown:
            req_tier = str(req.pool_tier or "any").strip()
            req_rank = _PRIORITY_RANK.get(req_tier)
            pool_mapped: set[str] = set()
            for pt in expand_pool_tiers({"tier": req_tier}):
                pool_mapped.update(candidate_tiers_for_pool_tier(pt))
            for tier in PRIORITY_ORDER:
                if tier not in present_tiers:
                    continue
                if (
                    tier in ("P0_own_partial", "P0a_known_closers")
                    or tier in cooled_cand_tiers
                    or (req_rank is not None and _tier_rank(tier) < req_rank)
                    or (tier in pool_mapped and tier in cooled_cand_tiers)
                ):
                    shifted_tiers.append(tier)
            for tier in sorted(cooled_cand_tiers):
                if tier not in shifted_tiers and tier in present_tiers:
                    shifted_tiers.append(tier)

        shifted_set = set(shifted_tiers)

        def _sort_key(cand: dict[str, Any]) -> tuple[int, int, float, str]:
            tier = _candidate_tier(cand)
            try:
                score = float(cand.get("score") or 0.0)
            except (TypeError, ValueError):
                score = 0.0
            pid = str(cand.get("problem_id") or "").strip()
            return (0 if tier in shifted_set else 1, _tier_rank(tier), -score, pid)

        eligible.sort(key=_sort_key)
        limit = max(0, int(req.limit))
        return ScheduleResponse(
            targets=eligible[:limit],
            shifted_tiers=shifted_tiers,
            packet_prefix_sha256="",
        )

    def acquire_claim(
        self,
        problem_id: str,
        *,
        node_id: str,
        worker_id: str,
        harness: str,
        account_group: str,
        pool_name: str = "",
        start_id: int,
        root_id: str = "",
        depth: int = 0,
        lease_sec: int = 120,
        request_desk_lease: bool = True,
    ) -> dict[str, Any]:
        """Atomically acquire or renew a problem claim and enforce invariants and desk lease cap."""
        pid = str(problem_id or "").strip()
        if not pid:
            raise ValueError("problem_id must be non-empty.")
        nid = validate_node_id(node_id)
        wid = str(worker_id or "").strip()
        if not wid:
            raise ValueError("worker_id must be non-empty.")
        norm_harness = str(harness or "").strip().lower()
        norm_group = validate_account_group(account_group, norm_harness)
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        sid = int(start_id)
        if sid < 1:
            raise ValueError("start_id must be >= 1.")
        safe_lease_sec = _validate_lease_sec(lease_sec)
        rid = str(root_id or "").strip()

        now_dt = datetime.now(timezone.utc)
        now_iso = _iso_from_dt(now_dt)
        expires_iso = _iso_from_dt(now_dt + timedelta(seconds=safe_lease_sec))

        with self.store.transaction(immediate=True) as conn:
            self._assert_node_schedulable(conn, nid)
            self._reap_expired_in_tx(conn, now_dt, now_iso)

            # Enforce self-cooldown atomically.
            qg_row = conn.execute(
                "SELECT state, cooldown_until FROM quota_groups WHERE account_group = ?",
                (norm_group,),
            ).fetchone()
            if qg_row is not None and str(qg_row["state"]) == "cooldown":
                cd_raw = str(qg_row["cooldown_until"] or "")
                cd_dt = parse_utc_iso(cd_raw) if cd_raw else None
                if not cd_raw or cd_dt is None or cd_dt > now_dt:
                    raise ClaimConflictError(
                        f"Account group {norm_group!r} is cooling down.",
                        detail={"reason": "account_group_cooldown", "account_group": norm_group, "cooldown_until": cd_raw},
                    )

            # Enforce active wave exclusion atomically.
            if rid:
                wave_ph = ",".join("?" for _ in ACTIVE_WAVE_STAGES)
                wave_row = conn.execute(
                    f"SELECT wave_id, stage FROM wave_batches WHERE root_id = ? AND stage IN ({wave_ph}) LIMIT 1",
                    (rid, *ACTIVE_WAVE_STAGES),
                ).fetchone()
                if wave_row is not None:
                    raise ClaimConflictError(
                        f"Root {rid!r} is held by active wave {wave_row['wave_id']!r} ({wave_row['stage']}).",
                        detail={"reason": "active_wave", "root_id": rid, "wave_id": str(wave_row["wave_id"])},
                    )

            # Enforce active blocking findings atomically (respecting leaf vs root scope).
            kind_ph = ",".join("?" for _ in _BLOCKING_FINDING_KINDS)
            kind_args = tuple(sorted(_BLOCKING_FINDING_KINDS))
            if rid:
                blk_row = conn.execute(
                    f"SELECT finding_id, kind, problem_id FROM findings "
                    f"WHERE state = 'active' AND kind IN ({kind_ph}) AND "
                    f"(problem_id = ? OR (root_id = ? AND (problem_id = '' OR problem_id = root_id))) LIMIT 1",
                    (*kind_args, pid, rid),
                ).fetchone()
            else:
                blk_row = conn.execute(
                    f"SELECT finding_id, kind, problem_id FROM findings "
                    f"WHERE state = 'active' AND kind IN ({kind_ph}) AND problem_id = ? LIMIT 1",
                    (*kind_args, pid),
                ).fetchone()
            if blk_row is not None:
                raise ClaimConflictError(
                    f"Problem {pid!r} is blocked by active {blk_row['kind']} finding {blk_row['finding_id']!r}.",
                    detail={"reason": "blocking_finding", "finding_id": str(blk_row["finding_id"]), "kind": str(blk_row["kind"])},
                )

            # Enforce no competing parallel reduction branch under the same root_id.
            my_branch = _reduction_branch_id(pid, rid)
            if rid and my_branch:
                sibling_rows = conn.execute(
                    "SELECT problem_id, node_id, worker_id, lease_expires_at FROM claims "
                    "WHERE root_id = ? AND status = 'active' AND problem_id != ?",
                    (rid, pid),
                ).fetchall()
                for srow in sibling_rows:
                    sexp = parse_utc_iso(str(srow["lease_expires_at"]))
                    if sexp is not None and sexp <= now_dt:
                        continue
                    other_branch = _reduction_branch_id(str(srow["problem_id"]), rid)
                    if other_branch and other_branch != my_branch:
                        raise ClaimConflictError(
                            f"Root {rid!r} already has an active claim on competing reduction branch "
                            f"{other_branch!r} ({srow['problem_id']!r}).",
                            detail={
                                "reason": "parallel_reduction_branch",
                                "root_id": rid,
                                "active_problem_id": str(srow["problem_id"]),
                                "active_branch": other_branch,
                                "requested_branch": my_branch,
                            },
                        )

            existing = conn.execute(
                "SELECT * FROM claims WHERE problem_id = ?", (pid,)
            ).fetchone()
            existing_has_own_active_lease = False
            if existing is not None:
                ex_status = str(existing["status"])
                ex_node_id = str(existing["node_id"])
                ex_worker = str(existing["worker_id"])
                ex_start_id = int(existing["start_id"])
                ex_exp = parse_utc_iso(str(existing["lease_expires_at"]))
                is_unexpired = ex_exp is not None and ex_exp > now_dt
                same_owner = ex_node_id == nid and ex_worker == wid

                if same_owner and ex_status == "active" and is_unexpired and sid <= ex_start_id:
                    raise StaleStartIdError(
                        f"start_id {sid} <= existing {ex_start_id} for ({nid}, {wid}, {pid}).",
                        detail={"existing_start_id": ex_start_id, "start_id": sid},
                    )
                if ex_status == "active" and is_unexpired and not same_owner:
                    raise ClaimConflictError(
                        f"Problem {pid!r} is actively claimed by {ex_worker!r} on {ex_node_id!r}.",
                        detail={
                            "problem_id": pid,
                            "owner_worker_id": ex_worker,
                            "owner_node_id": ex_node_id,
                            "lease_expires_at": str(existing["lease_expires_at"]),
                        },
                    )
                if ex_status == "active" and is_unexpired and same_owner:
                    own_dl = conn.execute(
                        "SELECT expires_at FROM desk_leases WHERE problem_id = ? AND state = 'active'",
                        (pid,),
                    ).fetchone()
                    if own_dl is not None:
                        own_dl_exp = parse_utc_iso(str(own_dl["expires_at"]))
                        if own_dl_exp is None or own_dl_exp > now_dt:
                            existing_has_own_active_lease = True
                elif ex_status == "active" and not is_unexpired:
                    conn.execute(
                        "UPDATE desk_leases SET state = 'expired', expires_at = ? "
                        "WHERE (problem_id = ? OR claim_problem_id = ?) AND state = 'active'",
                        (now_iso, pid, pid),
                    )
                else:
                    conn.execute(
                        "UPDATE desk_leases SET state = 'released', expires_at = ? "
                        "WHERE (problem_id = ? OR claim_problem_id = ?) AND state = 'active'",
                        (now_iso, pid, pid),
                    )

            conn.execute(
                """
                INSERT INTO claims (
                    problem_id, node_id, worker_id, harness, account_group, pool_name,
                    start_id, status, root_id, depth, lease_expires_at, acquired_at, heartbeat_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
                ON CONFLICT(problem_id) DO UPDATE SET
                    node_id = excluded.node_id,
                    worker_id = excluded.worker_id,
                    harness = excluded.harness,
                    account_group = excluded.account_group,
                    pool_name = excluded.pool_name,
                    start_id = excluded.start_id,
                    status = 'active',
                    root_id = excluded.root_id,
                    depth = excluded.depth,
                    lease_expires_at = excluded.lease_expires_at,
                    acquired_at = excluded.acquired_at,
                    heartbeat_at = excluded.heartbeat_at
                """,
                (
                    pid,
                    nid,
                    wid,
                    norm_harness,
                    norm_group,
                    str(pool_name or ""),
                    sid,
                    rid,
                    int(depth),
                    expires_iso,
                    now_iso,
                    now_iso,
                ),
            )

            other_dl_rows = conn.execute(
                "SELECT expires_at FROM desk_leases "
                "WHERE state = 'active' AND problem_id != ? AND claim_problem_id != ?",
                (pid, pid),
            ).fetchall()
            other_active_leases = sum(
                1
                for r in other_dl_rows
                if (parse_utc_iso(str(r["expires_at"])) is None or parse_utc_iso(str(r["expires_at"])) > now_dt)
            )

            desk_lease: dict[str, Any] | None = None
            lease_free = True
            if request_desk_lease and (existing_has_own_active_lease or other_active_leases < SERVER_DESK_LEASE_CAP):
                if existing_has_own_active_lease:
                    conn.execute(
                        "UPDATE desk_leases SET renewed_at = ?, expires_at = ? "
                        "WHERE problem_id = ? AND state = 'active'",
                        (now_iso, expires_iso, pid),
                    )
                else:
                    server_lease_id = f"dl-{uuid.uuid4().hex[:16]}"
                    conn.execute(
                        """
                        INSERT INTO desk_leases (
                            problem_id, claim_problem_id, server_lease_id, owner_node_id,
                            acquired_at, renewed_at, expires_at, state
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active')
                        ON CONFLICT(problem_id) DO UPDATE SET
                            claim_problem_id = excluded.claim_problem_id,
                            server_lease_id = excluded.server_lease_id,
                            owner_node_id = excluded.owner_node_id,
                            acquired_at = excluded.acquired_at,
                            renewed_at = excluded.renewed_at,
                            expires_at = excluded.expires_at,
                            state = 'active'
                        """,
                        (pid, pid, server_lease_id, nid, now_iso, now_iso, expires_iso),
                    )
                dl_row = conn.execute(
                    "SELECT * FROM desk_leases WHERE problem_id = ?", (pid,)
                ).fetchone()
                if dl_row is not None:
                    desk_lease = _row_to_desk_lease(dl_row)
                    lease_free = False

            claim_row = conn.execute(
                "SELECT * FROM claims WHERE problem_id = ?", (pid,)
            ).fetchone()
            assert claim_row is not None
            claim_dict = _row_to_claim(claim_row)

        return {
            "claim": claim_dict,
            "desk_lease": desk_lease,
            "lease_free": lease_free,
        }

    def heartbeat_claim(
        self,
        problem_id: str,
        worker_id: str,
        start_id: int,
        lease_sec: int = 120,
        *,
        caller_node_id: str = "",
        expected_node_id: str = "",
        since_seq: int | None = None,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        """Renew claim and active desk lease expirations, returning race status and advisories."""
        pid = str(problem_id or "").strip()
        wid = str(worker_id or "").strip()
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        sid = int(start_id)
        safe_lease_sec = _validate_lease_sec(lease_sec)
        cnid = validate_node_id(caller_node_id) if (not is_admin and str(caller_node_id or "").strip()) else ""
        exp_nid = validate_node_id(expected_node_id) if str(expected_node_id or "").strip() else ""
        adv_since: int | None = None
        if since_seq is not None:
            if isinstance(since_seq, bool):
                raise ValueError("since_seq must be an integer, not bool.")
            adv_since = max(0, int(since_seq))

        now_dt = datetime.now(timezone.utc)
        now_iso = _iso_from_dt(now_dt)
        expires_iso = _iso_from_dt(now_dt + timedelta(seconds=safe_lease_sec))

        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM claims WHERE problem_id = ?", (pid,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"No claim found for problem {pid!r}.")
            owner_nid = str(row["node_id"])
            if not is_admin and cnid and owner_nid != cnid:
                raise ScopeDeniedError(
                    f"Node {cnid!r} cannot heartbeat claim {pid!r} owned by {owner_nid!r}."
                )
            if exp_nid and owner_nid != exp_nid:
                raise ClaimConflictError(
                    f"Claim {pid!r} is owned by node {owner_nid!r}, not {exp_nid!r}.",
                    detail={"expected_node_id": exp_nid, "owner_node_id": owner_nid},
                )
            if str(row["worker_id"]) != wid or int(row["start_id"]) != sid:
                raise StaleStartIdError(
                    f"Mismatched owner or start_id for claim {pid!r}.",
                    detail={
                        "expected_worker_id": str(row["worker_id"]),
                        "expected_start_id": int(row["start_id"]),
                    },
                )

            status = str(row["status"])
            raced = status == "raced"
            effective_expiry = str(row["lease_expires_at"])
            if status == "active":
                conn.execute(
                    "UPDATE claims SET heartbeat_at = ?, lease_expires_at = ? WHERE problem_id = ?",
                    (now_iso, expires_iso, pid),
                )
                conn.execute(
                    "UPDATE desk_leases SET renewed_at = ?, expires_at = ? "
                    "WHERE problem_id = ? AND state = 'active'",
                    (now_iso, expires_iso, pid),
                )
                effective_expiry = expires_iso

            if adv_since is not None:
                adv_rows = conn.execute(
                    "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                    "FROM bus_events WHERE problem_id = ? AND seq > ? ORDER BY seq DESC LIMIT 20",
                    (pid, adv_since),
                ).fetchall()
            else:
                adv_rows = conn.execute(
                    "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                    "FROM bus_events WHERE problem_id = ? ORDER BY seq DESC LIMIT 20",
                    (pid,),
                ).fetchall()

        advisories: list[dict[str, Any]] = []
        for ar in reversed(adv_rows):
            try:
                payload = json.loads(ar["payload_json"]) if ar["payload_json"] else {}
            except (ValueError, TypeError):
                payload = {}
            advisories.append(
                {
                    "seq": int(ar["seq"]),
                    "event_id": str(ar["event_id"]),
                    "kind": str(ar["kind"]),
                    "harness": str(ar["harness"]),
                    "problem_id": str(ar["problem_id"]),
                    "payload": payload if isinstance(payload, dict) else {},
                    "created_at": str(ar["created_at"]),
                }
            )

        return {
            "ok": True,
            "lease_expires_at": effective_expiry,
            "raced": raced,
            "advisories": advisories,
        }

    def release_claim(
        self,
        problem_id: str,
        worker_id: str,
        start_id: int,
        outcome: str = "released",
        rescue_bundle: dict[str, Any] | None = None,
        rescue_dir: Path | None = None,
        *,
        event_id: str = "",
        caller_node_id: str = "",
        expected_node_id: str = "",
        is_admin: bool = False,
        max_bundles_per_claim: int = _DEFAULT_MAX_BUNDLES_PER_CLAIM,
        max_bundles_per_node: int = _DEFAULT_MAX_BUNDLES_PER_NODE,
        max_total_rescue_bytes: int = _DEFAULT_MAX_TOTAL_RESCUE_BYTES,
    ) -> dict[str, Any]:
        """Release a claim/desk lease idempotently and optionally store a verified rescue bundle."""
        pid = str(problem_id or "").strip()
        wid = str(worker_id or "").strip()
        if isinstance(start_id, bool):
            raise ValueError("start_id must be an integer, not bool.")
        sid = int(start_id)
        cnid = validate_node_id(caller_node_id) if (not is_admin and str(caller_node_id or "").strip()) else ""
        exp_nid = validate_node_id(expected_node_id) if str(expected_node_id or "").strip() else ""
        norm_outcome = str(outcome or "released").strip().lower()
        if norm_outcome not in _VALID_RELEASE_OUTCOMES:
            raise ValueError(
                f"Invalid release outcome {outcome!r}; expected one of {sorted(_VALID_RELEASE_OUTCOMES)}."
            )
        clean_event_id = str(event_id or "").strip()

        # Phase 1: validate claim ownership, start_id, and active status BEFORE decoding base64.
        with self.store.transaction(immediate=False) as conn:
            pre_row = conn.execute(
                "SELECT * FROM claims WHERE problem_id = ?", (pid,)
            ).fetchone()
            if pre_row is None:
                raise NotFoundError(f"No claim found for problem {pid!r}.")
            pre_owner_nid = str(pre_row["node_id"])
            if not is_admin and cnid and pre_owner_nid != cnid:
                raise ScopeDeniedError(
                    f"Node {cnid!r} cannot release claim {pid!r} owned by {pre_owner_nid!r}."
                )
            if exp_nid and pre_owner_nid != exp_nid:
                raise ClaimConflictError(
                    f"Claim {pid!r} is owned by node {pre_owner_nid!r}, not {exp_nid!r}.",
                    detail={"expected_node_id": exp_nid, "owner_node_id": pre_owner_nid},
                )
            if str(pre_row["worker_id"]) != wid or int(pre_row["start_id"]) != sid:
                raise StaleStartIdError(
                    f"Mismatched owner or start_id for claim {pid!r}.",
                    detail={
                        "expected_worker_id": str(pre_row["worker_id"]),
                        "expected_start_id": int(pre_row["start_id"]),
                    },
                )
            if str(pre_row["status"]) != "active":
                return {
                    "ok": True,
                    "problem_id": pid,
                    "outcome": str(pre_row["status"]),
                    "rescue_bundle": None,
                    "already_released": True,
                }
            pre_root_id = str(pre_row["root_id"] or "")
            pre_origin_node_id = pre_owner_nid
            pre_harness = str(pre_row["harness"] or "")
            if rescue_bundle is not None:
                claim_cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM rescue_bundles WHERE problem_id = ? AND origin_node_id = ?",
                    (pid, pre_origin_node_id),
                ).fetchone()
                node_cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM rescue_bundles WHERE origin_node_id = ?",
                    (pre_origin_node_id,),
                ).fetchone()
                total_row = conn.execute(
                    "SELECT COALESCE(SUM(bytes), 0) AS total FROM rescue_bundles"
                ).fetchone()
                if claim_cnt is not None and int(claim_cnt["cnt"]) >= max(1, int(max_bundles_per_claim)):
                    raise ArmadaError(
                        429,
                        ERR_RESCUE_QUOTA_EXCEEDED,
                        f"Rescue bundle limit reached for claim {pid!r}.",
                    )
                if node_cnt is not None and int(node_cnt["cnt"]) >= max(1, int(max_bundles_per_node)):
                    raise ArmadaError(
                        429,
                        ERR_RESCUE_QUOTA_EXCEEDED,
                        f"Rescue bundle limit reached for node {pre_origin_node_id!r}.",
                    )
                if total_row is not None and int(total_row["total"]) >= max(0, int(max_total_rescue_bytes)):
                    raise ArmadaError(
                        507,
                        ERR_RESCUE_QUOTA_EXCEEDED,
                        "Coordinator rescue bundle storage quota exceeded.",
                    )

        now_iso = utc_now_iso()
        bundle_record: dict[str, Any] | None = None
        bundle_id = ""
        expected_sha = ""
        raw_bytes_len = 0
        summary = ""
        target_path: Path | None = None
        storage_relpath = ""
        tmp_path: Path | None = None
        written_path: Path | None = None
        raw_rescue_dir = Path(rescue_dir) if rescue_dir is not None else None

        try:
            # Phase 2: stream-decode base64, verify SHA-256, and fsync temp file OUTSIDE BEGIN IMMEDIATE.
            if rescue_bundle is not None:
                if raw_rescue_dir is None:
                    raise ValueError(
                        "rescue_dir must be provided when storing a rescue_bundle."
                    )
                expected_sha = validate_sha256(rescue_bundle.get("sha256", ""))
                b64_raw = rescue_bundle.get("content_b64")
                if not isinstance(b64_raw, str):
                    raise ArmadaError(
                        400, ERR_INVALID_RESCUE_BUNDLE, "rescue_bundle.content_b64 must be a string."
                    )
                bundle_id = f"rb-{uuid.uuid4().hex[:16]}"
                target_path, storage_relpath = _resolve_rescue_target(raw_rescue_dir, bundle_id)
                summary = redact_text_secrets(str(rescue_bundle.get("summary") or "").strip())
                tmp_path, raw_bytes_len = _write_temp_b64_verified(
                    target_path.parent, b64_raw, expected_sha
                )

            # Phase 3: short immediate transaction re-verifies ownership, status, and quotas.
            with self.store.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM claims WHERE problem_id = ?", (pid,)
                ).fetchone()
                if row is None:
                    raise NotFoundError(f"No claim found for problem {pid!r}.")
                owner_nid = str(row["node_id"])
                if not is_admin and cnid and owner_nid != cnid:
                    raise ScopeDeniedError(
                        f"Node {cnid!r} cannot release claim {pid!r} owned by {owner_nid!r}."
                    )
                if exp_nid and owner_nid != exp_nid:
                    raise ClaimConflictError(
                        f"Claim {pid!r} is owned by node {owner_nid!r}, not {exp_nid!r}.",
                        detail={"expected_node_id": exp_nid, "owner_node_id": owner_nid},
                    )
                if str(row["worker_id"]) != wid or int(row["start_id"]) != sid:
                    raise StaleStartIdError(
                        f"Mismatched owner or start_id for claim {pid!r}.",
                        detail={
                            "expected_worker_id": str(row["worker_id"]),
                            "expected_start_id": int(row["start_id"]),
                        },
                    )
                if str(row["status"]) != "active":
                    return {
                        "ok": True,
                        "problem_id": pid,
                        "outcome": str(row["status"]),
                        "rescue_bundle": None,
                        "already_released": True,
                    }

                if rescue_bundle is not None:
                    assert target_path is not None and tmp_path is not None and raw_rescue_dir is not None
                    root_id = str(row["root_id"] or pre_root_id)
                    origin_node_id = str(row["node_id"] or pre_origin_node_id)
                    harness = str(row["harness"] or pre_harness)

                    total_row = conn.execute(
                        "SELECT COALESCE(SUM(bytes), 0) AS total FROM rescue_bundles"
                    ).fetchone()
                    if total_row is not None and (int(total_row["total"]) + raw_bytes_len) > max(
                        0, int(max_total_rescue_bytes)
                    ):
                        raise ArmadaError(
                            507,
                            ERR_RESCUE_QUOTA_EXCEEDED,
                            "Coordinator rescue bundle storage quota exceeded.",
                        )

                    conn.execute(
                        """
                        INSERT INTO rescue_bundles (
                            bundle_id, problem_id, root_id, origin_node_id, sha256,
                            bytes, storage_relpath, summary, created_at, claimed_by_node_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '')
                        """,
                        (
                            bundle_id,
                            pid,
                            root_id,
                            origin_node_id,
                            expected_sha,
                            raw_bytes_len,
                            storage_relpath,
                            summary,
                            now_iso,
                        ),
                    )
                    ev_id = f"rescue:{bundle_id}" if not clean_event_id else f"rescue:{bundle_id}"
                    self.store.insert_bus_event(
                        conn,
                        event_id=ev_id,
                        kind="rescue",
                        harness=harness,
                        problem_id=pid,
                        payload={
                            "bundle_id": bundle_id,
                            "root_id": root_id,
                            "origin_node_id": origin_node_id,
                            "sha256": expected_sha,
                            "bytes": raw_bytes_len,
                            "storage_relpath": storage_relpath,
                            "summary": summary,
                            "release_event_id": clean_event_id,
                        },
                    )
                    bundle_record = {
                        "bundle_id": bundle_id,
                        "problem_id": pid,
                        "root_id": root_id,
                        "origin_node_id": origin_node_id,
                        "sha256": expected_sha,
                        "bytes": raw_bytes_len,
                        "storage_relpath": storage_relpath,
                        "summary": summary,
                        "created_at": now_iso,
                        "claimed_by_node_id": "",
                    }

                conn.execute(
                    "UPDATE desk_leases SET state = 'released', expires_at = ? "
                    "WHERE (problem_id = ? OR claim_problem_id = ?) AND state = 'active'",
                    (now_iso, pid, pid),
                )
                conn.execute(
                    "UPDATE claims SET status = ?, lease_expires_at = ?, heartbeat_at = ? "
                    "WHERE problem_id = ?",
                    (norm_outcome, now_iso, now_iso, pid),
                )

                if rescue_bundle is not None:
                    assert target_path is not None and tmp_path is not None and raw_rescue_dir is not None
                    if is_link_or_junction(raw_rescue_dir) or is_link_or_junction(target_path.parent):
                        raise ArmadaError(
                            400, ERR_INVALID_RESCUE_PATH, "Refusing symlink/junction rescue_dir."
                        )
                    if is_link_or_junction(target_path) or target_path.exists():
                        raise ArmadaError(
                            409,
                            ERR_RESCUE_BUNDLE_EXISTS,
                            f"Rescue bundle target already exists: {storage_relpath}.",
                        )
                    os.replace(str(tmp_path), str(target_path))
                    tmp_path = None
                    written_path = target_path
        except Exception:
            if written_path is not None:
                try:
                    written_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        return {
            "ok": True,
            "problem_id": pid,
            "outcome": norm_outcome,
            "rescue_bundle": bundle_record,
        }

    def _reap_expired_in_tx(self, conn: Any, now_dt: datetime, now_iso: str) -> int:
        expired_pids: list[str] = []
        for row in conn.execute(
            "SELECT problem_id, lease_expires_at FROM claims WHERE status = 'active'"
        ).fetchall():
            exp_dt = parse_utc_iso(str(row["lease_expires_at"]))
            if exp_dt is None or exp_dt <= now_dt:
                expired_pids.append(str(row["problem_id"]))

        for pid in expired_pids:
            conn.execute(
                "UPDATE claims SET status = 'expired' WHERE problem_id = ? AND status = 'active'",
                (pid,),
            )
            conn.execute(
                "UPDATE desk_leases SET state = 'expired', expires_at = ? "
                "WHERE (problem_id = ? OR claim_problem_id = ?) AND state = 'active'",
                (now_iso, pid, pid),
            )

        for row in conn.execute(
            "SELECT problem_id, expires_at FROM desk_leases WHERE state = 'active'"
        ).fetchall():
            exp_dt = parse_utc_iso(str(row["expires_at"]))
            if exp_dt is None or exp_dt <= now_dt:
                conn.execute(
                    "UPDATE desk_leases SET state = 'expired' "
                    "WHERE problem_id = ? AND state = 'active'",
                    (str(row["problem_id"]),),
                )

        return len(expired_pids)

    def reap_expired_claims(self) -> int:
        """Expire stale active claims and desk leases inside a single immediate transaction."""
        now_dt = datetime.now(timezone.utc)
        now_iso = _iso_from_dt(now_dt)

        with self.store.transaction(immediate=True) as conn:
            return self._reap_expired_in_tx(conn, now_dt, now_iso)

    def select_compute_node(
        self,
        op: str,
        *,
        root_id: str = "",
        toolchain_sha256: str = "",
        preferred_node_id: str = "",
        max_heartbeat_age_sec: float = _DEFAULT_MAX_HEARTBEAT_AGE_SEC,
    ) -> dict[str, Any]:
        """Select the highest-scoring healthy, fresh online compute node capable of `op`."""
        op_key = str(op or "").strip()
        required_cap = resolve_op_capability(op_key)
        tc = str(toolchain_sha256 or "").strip()
        pref = str(preferred_node_id or "").strip().lower()
        now_dt = datetime.now(timezone.utc)
        stale_cutoff_sec = max(1.0, float(max_heartbeat_age_sec))

        nodes = self.store.list_nodes(include_revoked=False)
        warm_nodes = self.store.warm_nodes_for_root(root_id, tc) if root_id else set()

        eligible: list[tuple[tuple[int, int, int, int, float, int, float, float, str], dict[str, Any], bool]] = []
        for node in nodes:
            if str(node.get("state")) != "online":
                continue
            hb_dt = parse_utc_iso(str(node.get("last_heartbeat_at") or ""))
            if hb_dt is None or (now_dt - hb_dt).total_seconds() > stale_cutoff_sec:
                continue
            caps = set(str(c) for c in node.get("capabilities", []))
            if required_cap not in caps:
                continue
            nid = str(node["node_id"])
            toolchain_match = 1 if (tc and str(node.get("toolchain_sha256") or "") == tc) else 0
            warm_hit = nid in warm_nodes
            warm_score = 1 if warm_hit else 0
            total_slots_raw = max(0, int(node.get("slots_total") or 0))
            active_slots_raw = max(0, int(node.get("slots_active") or 0))
            free_slots = max(0, total_slots_raw - active_slots_raw)
            has_free_slot = 1 if (free_slots > 0 or total_slots_raw == 0) else 0
            free_ratio = max(0.0, min(1.0, free_slots / max(1, total_slots_raw)))
            ram_free_gb = max(0.0, float(node.get("ram_free_gb") or 0.0))
            preferred_bonus = 1 if (pref and nid == pref) else 0
            latency_ms = max(0.0, float(node.get("latency_ms") or 0.0))
            sort_key = (
                -has_free_slot,
                -toolchain_match,
                -preferred_bonus,
                -warm_score,
                -ram_free_gb,
                -free_slots,
                -free_ratio,
                latency_ms,
                nid,
            )
            eligible.append((sort_key, node, warm_hit))

        if not eligible:
            raise CoordinatorUnavailableError(
                f"No healthy compute node available for op {op_key!r} (capability {required_cap!r}).",
                detail={"op": op_key, "required_capability": required_cap},
            )

        eligible.sort(key=lambda item: item[0])
        _, chosen, warm_hit = eligible[0]
        result = dict(chosen)
        result.pop("token_hash", None)
        result["warm_hit"] = warm_hit
        result["required_capability"] = required_cap
        return result

    def assert_verified_artifacts(self, files: list[tuple[str, str]]) -> list[dict[str, Any]]:
        """Assert every `(problem_id, sha256)` has a full-verified, axiom-clean AcceptanceStore record."""
        if not files:
            raise UnverifiedArtifactError(
                "At least one artifact is required for verification.",
                detail={"failures": [{"problem_id": "", "sha256": "", "reason": "empty_files"}]},
            )
        records: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []

        for problem_id, sha256 in files:
            pid = str(problem_id or "").strip()
            if not pid:
                failures.append({"problem_id": "", "sha256": str(sha256 or ""), "reason": "empty_problem_id"})
                continue
            try:
                digest = validate_sha256(sha256)
            except ValueError:
                failures.append({"problem_id": pid, "sha256": str(sha256 or ""), "reason": "invalid_sha256"})
                continue

            rec = self.store.get_acceptance(pid, digest)
            if rec is None:
                failures.append({"problem_id": pid, "sha256": digest, "reason": "missing"})
                continue
            if (
                str(rec.get("verdict")) != "verified"
                or int(rec.get("axioms_clean") or 0) != 1
                or str(rec.get("check_mode") or "") != "full"
            ):
                failures.append(
                    {
                        "problem_id": pid,
                        "sha256": digest,
                        "reason": (
                            f"verdict={rec.get('verdict')},"
                            f"axioms_clean={rec.get('axioms_clean')},"
                            f"check_mode={rec.get('check_mode')}"
                        ),
                    }
                )
                continue
            records.append(rec)

        if failures:
            raise UnverifiedArtifactError(
                f"{len(failures)} artifact(s) lack a verified clean AcceptanceStore record.",
                detail={"failures": failures},
            )
        return records
