"""Wave batch lifecycle, dependency unblocking, and upstream commit sync for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

from .contracts import (
    VALID_WAVE_STAGES,
    ArmadaError,
    NotFoundError,
    utc_now_iso,
)
from .store import ArmadaStore

ACTIVE_WAVE_STAGES: tuple[str, ...] = ("staging", "verifying", "submitted", "blocked")


def _row_to_wave(row: Any) -> dict[str, Any]:
    try:
        loaded = json.loads(row["members_json"]) if row["members_json"] else []
        members = list(loaded) if isinstance(loaded, list) else []
    except (ValueError, TypeError):
        members = []
    return {
        "wave_id": str(row["wave_id"]),
        "root_id": str(row["root_id"]),
        "parent_wave_id": str(row["parent_wave_id"]),
        "stage": str(row["stage"]),
        "members": members,
        "pr_or_batch_ref": str(row["pr_or_batch_ref"]),
        "upstream_sha": str(row["upstream_sha"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


def _member_problem_id(member: Any) -> str:
    if isinstance(member, dict):
        return str(member.get("problem_id") or member.get("id") or "").strip()
    if isinstance(member, str):
        return member.strip()
    return ""


class WaveMergeWatcher:
    """Tracks staged wave batches, parent->child blocking, and upstream merge synchronization."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def register_wave(
        self,
        wave_id: str,
        root_id: str,
        members: list[Any],
        *,
        parent_wave_id: str = "",
        pr_or_batch_ref: str = "",
    ) -> dict[str, Any]:
        """Register a new wave batch, starting `blocked` if its parent wave is not yet merged."""
        wid = str(wave_id or "").strip()
        rid = str(root_id or "").strip()
        if not wid:
            raise ValueError("wave_id must be non-empty.")
        if not rid:
            raise ValueError("root_id must be non-empty.")
        pwid = str(parent_wave_id or "").strip()
        ref = str(pr_or_batch_ref or "").strip()
        members_list = list(members)
        members_json = json.dumps(members_list, separators=(",", ":"), sort_keys=True)
        now_iso = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            existing = conn.execute(
                "SELECT wave_id FROM wave_batches WHERE wave_id = ?", (wid,)
            ).fetchone()
            if existing is not None:
                raise ArmadaError(409, "wave_conflict", f"Wave {wid!r} already exists.")

            initial_stage = "staging"
            if pwid:
                parent_row = conn.execute(
                    "SELECT stage FROM wave_batches WHERE wave_id = ?", (pwid,)
                ).fetchone()
                if parent_row is None:
                    raise NotFoundError(f"Unknown parent wave {pwid!r}.")
                if str(parent_row["stage"]) != "merged":
                    initial_stage = "blocked"

            conn.execute(
                """
                INSERT INTO wave_batches (
                    wave_id, root_id, parent_wave_id, stage, members_json,
                    pr_or_batch_ref, upstream_sha, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)
                """,
                (wid, rid, pwid, initial_stage, members_json, ref, now_iso, now_iso),
            )
            self.store.insert_bus_event(
                conn,
                event_id=f"wave:{wid}:registered",
                kind="wave",
                harness="",
                problem_id="",
                payload={
                    "action": "registered",
                    "wave_id": wid,
                    "root_id": rid,
                    "parent_wave_id": pwid,
                    "stage": initial_stage,
                    "pr_or_batch_ref": ref,
                },
            )
            row = conn.execute(
                "SELECT * FROM wave_batches WHERE wave_id = ?", (wid,)
            ).fetchone()
            assert row is not None
            return _row_to_wave(row)

    def advance_wave(
        self,
        wave_id: str,
        stage: str,
        *,
        upstream_sha: str = "",
        pr_or_batch_ref: str = "",
    ) -> dict[str, Any]:
        """Advance a wave's stage; merging unblocks any `blocked` child waves back to `staging`."""
        wid = str(wave_id or "").strip()
        norm_stage = str(stage or "").strip().lower()
        if norm_stage not in VALID_WAVE_STAGES:
            raise ValueError(
                f"Invalid wave stage {stage!r}; expected one of {VALID_WAVE_STAGES}."
            )
        new_sha = str(upstream_sha or "").strip()
        new_ref = str(pr_or_batch_ref or "").strip()
        now_iso = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM wave_batches WHERE wave_id = ?", (wid,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Unknown wave {wid!r}.")

            eff_sha = new_sha or str(row["upstream_sha"])
            eff_ref = new_ref or str(row["pr_or_batch_ref"])
            conn.execute(
                "UPDATE wave_batches SET stage = ?, upstream_sha = ?, pr_or_batch_ref = ?, "
                "updated_at = ? WHERE wave_id = ?",
                (norm_stage, eff_sha, eff_ref, now_iso, wid),
            )

            unblocked_children: list[str] = []
            if norm_stage == "merged":
                child_rows = conn.execute(
                    "SELECT wave_id, root_id FROM wave_batches "
                    "WHERE parent_wave_id = ? AND stage = 'blocked' ORDER BY wave_id",
                    (wid,),
                ).fetchall()
                for child in child_rows:
                    child_wid = str(child["wave_id"])
                    conn.execute(
                        "UPDATE wave_batches SET stage = 'staging', updated_at = ? "
                        "WHERE wave_id = ? AND stage = 'blocked'",
                        (now_iso, child_wid),
                    )
                    unblocked_children.append(child_wid)
                    self.store.insert_bus_event(
                        conn,
                        event_id=f"wave:{child_wid}:unblocked:{uuid.uuid4().hex[:8]}",
                        kind="wave",
                        harness="",
                        problem_id="",
                        payload={
                            "action": "unblocked",
                            "wave_id": child_wid,
                            "root_id": str(child["root_id"]),
                            "parent_wave_id": wid,
                            "stage": "staging",
                        },
                    )

            self.store.insert_bus_event(
                conn,
                event_id=f"wave:{wid}:{norm_stage}:{uuid.uuid4().hex[:8]}",
                kind="wave",
                harness="",
                problem_id="",
                payload={
                    "action": "advanced",
                    "wave_id": wid,
                    "root_id": str(row["root_id"]),
                    "stage": norm_stage,
                    "upstream_sha": eff_sha,
                    "pr_or_batch_ref": eff_ref,
                    "unblocked_children": unblocked_children,
                },
            )
            updated = conn.execute(
                "SELECT * FROM wave_batches WHERE wave_id = ?", (wid,)
            ).fetchone()
            assert updated is not None
            result = _row_to_wave(updated)
            result["unblocked_children"] = unblocked_children
            return result

    def active_staged_roots(self) -> set[str]:
        """Return all `root_id` values currently held by active wave stages."""
        placeholders = ",".join("?" for _ in ACTIVE_WAVE_STAGES)
        with self.store.transaction(immediate=False) as conn:
            rows = conn.execute(
                f"SELECT DISTINCT root_id FROM wave_batches WHERE stage IN ({placeholders})",
                ACTIVE_WAVE_STAGES,
            ).fetchall()
            return {str(r["root_id"]) for r in rows}

    def list_waves(self, root_id: str = "", stage: str = "") -> list[dict[str, Any]]:
        """List waves filtered optionally by `root_id` and `stage`."""
        rid = str(root_id or "").strip()
        st = str(stage or "").strip().lower()
        if st and st not in VALID_WAVE_STAGES:
            raise ValueError(
                f"Invalid wave stage {stage!r}; expected one of {VALID_WAVE_STAGES}."
            )

        clauses: list[str] = []
        params: list[Any] = []
        if rid:
            clauses.append("root_id = ?")
            params.append(rid)
        if st:
            clauses.append("stage = ?")
            params.append(st)

        sql = "SELECT * FROM wave_batches"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at ASC, rowid ASC"

        with self.store.transaction(immediate=False) as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [_row_to_wave(r) for r in rows]

    def sync_with_upstream_commits(
        self,
        merged_problem_ids: set[str],
        upstream_sha: str = "",
    ) -> list[str]:
        """Advance every non-merged wave whose members are all in `merged_problem_ids` to `merged`."""
        merged_set = {str(pid).strip() for pid in merged_problem_ids if str(pid).strip()}
        if not merged_set:
            return []

        updated_ids: list[str] = []
        with self.store.transaction(immediate=True) as conn:
            rows = conn.execute(
                "SELECT * FROM wave_batches "
                "WHERE stage NOT IN ('merged', 'failed') ORDER BY created_at ASC, rowid ASC"
            ).fetchall()
            for row in rows:
                wave = _row_to_wave(row)
                member_pids = [_member_problem_id(m) for m in wave["members"]]
                if not member_pids or any(not pid for pid in member_pids):
                    continue
                if all(pid in merged_set for pid in member_pids):
                    self.advance_wave(
                        wave["wave_id"],
                        "merged",
                        upstream_sha=upstream_sha,
                    )
                    updated_ids.append(wave["wave_id"])
        return updated_ids
