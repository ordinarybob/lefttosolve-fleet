"""Structured findings ledger with dependency-graph invalidation cascades for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import uuid
from collections import deque
from collections.abc import Sequence
from typing import Any

from ..config import redact_text_secrets, validate_problem_id
from .contracts import (
    VALID_FINDING_KINDS,
    VALID_FINDING_STATES,
    NotFoundError,
    ScopeDeniedError,
    utc_now_iso,
    validate_node_id,
    validate_sha256,
)
from .store import ArmadaStore

MAX_FINDING_SUMMARY_CHARS: int = 4096
MAX_FINDING_REASON_CHARS: int = 1024
MAX_FINDING_HARNESS_CHARS: int = 64


def _row_to_finding(row: Any) -> dict[str, Any]:
    keys = set(row.keys()) if hasattr(row, "keys") else set()
    return {
        "finding_id": str(row["finding_id"]),
        "root_id": str(row["root_id"]),
        "problem_id": str(row["problem_id"]),
        "kind": str(row["kind"]),
        "summary": str(row["summary"]),
        "evidence_sha256": str(row["evidence_sha256"]),
        "author_node_id": str(row["author_node_id"]),
        "author_harness": str(row["author_harness"]),
        "state": str(row["state"]),
        "created_at": str(row["created_at"]),
        "invalidated_at": str(row["invalidated_at"]),
        "invalidate_reason": str(row["invalidate_reason"]),
        "invalidated_by_node_id": str(row["invalidated_by_node_id"]) if "invalidated_by_node_id" in keys else "",
    }


class FindingsLedger:
    """Stores findings, tracks directed parent->child dependencies, and cascades invalidations."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def add_finding(
        self,
        root_id: str,
        problem_id: str,
        kind: str,
        summary: str,
        *,
        evidence_sha256: str = "",
        author_node_id: str,
        author_harness: str = "",
        depends_on: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Record a new active finding with optional dependency links and emit a bus event."""
        rid = validate_problem_id(root_id)
        raw_pid = str(problem_id or "").strip()
        pid = validate_problem_id(raw_pid) if raw_pid else ""
        norm_kind = str(kind or "").strip().lower()
        if norm_kind not in VALID_FINDING_KINDS:
            raise ValueError(
                f"Invalid finding kind {kind!r}; expected one of {VALID_FINDING_KINDS}."
            )
        raw_summary = str(summary or "").strip()
        if not raw_summary:
            raise ValueError("summary must be non-empty.")
        if len(raw_summary) > MAX_FINDING_SUMMARY_CHARS:
            raise ValueError(
                f"summary exceeds maximum length of {MAX_FINDING_SUMMARY_CHARS} characters."
            )
        clean_summary = redact_text_secrets(raw_summary)
        ev_sha = validate_sha256(evidence_sha256) if str(evidence_sha256 or "").strip() else ""
        author_nid = validate_node_id(author_node_id)
        harness = redact_text_secrets(str(author_harness or "").strip().lower())
        if len(harness) > MAX_FINDING_HARNESS_CHARS:
            raise ValueError(
                f"author_harness exceeds maximum length of {MAX_FINDING_HARNESS_CHARS} characters."
            )

        if len(depends_on) > 256:
            raise ValueError("depends_on must contain at most 256 entries.")
        unique_deps: list[str] = []
        seen_deps: set[str] = set()
        for raw_dep in depends_on:
            dep_id = str(raw_dep or "").strip()
            if dep_id and dep_id not in seen_deps:
                seen_deps.add(dep_id)
                unique_deps.append(dep_id)

        finding_id = f"f-{uuid.uuid4().hex[:16]}"
        now_iso = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            for dep_id in unique_deps:
                exists = conn.execute(
                    "SELECT finding_id FROM findings WHERE finding_id = ?", (dep_id,)
                ).fetchone()
                if exists is None:
                    raise NotFoundError(f"Unknown dependency finding {dep_id!r}.")

            conn.execute(
                """
                INSERT INTO findings (
                    finding_id, root_id, problem_id, kind, summary, evidence_sha256,
                    author_node_id, author_harness, state, created_at,
                    invalidated_at, invalidate_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, '', '')
                """,
                (
                    finding_id,
                    rid,
                    pid,
                    norm_kind,
                    clean_summary,
                    ev_sha,
                    author_nid,
                    harness,
                    now_iso,
                ),
            )
            for dep_id in unique_deps:
                conn.execute(
                    "INSERT INTO finding_deps (parent_finding_id, child_finding_id) "
                    "VALUES (?, ?)",
                    (dep_id, finding_id),
                )
            self.store.insert_bus_event(
                conn,
                event_id=f"finding:{finding_id}:created",
                kind="finding",
                harness=harness,
                problem_id=pid,
                payload={
                    "action": "added",
                    "finding_id": finding_id,
                    "root_id": rid,
                    "kind": norm_kind,
                    "state": "active",
                    "summary": clean_summary,
                    "depends_on": unique_deps,
                },
            )
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            assert row is not None
            result = _row_to_finding(row)
            result["depends_on"] = unique_deps
            return result

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        """Fetch a single finding by id, or None if missing."""
        fid = str(finding_id or "").strip()
        if not fid:
            return None
        with self.store.transaction(immediate=False) as conn:
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (fid,)).fetchone()
            return _row_to_finding(row) if row is not None else None

    def invalidate_finding(
        self,
        finding_id: str,
        reason: str = "",
        *,
        invalidated_by_node_id: str = "",
        caller_node_id: str = "",
        is_privileged: bool = True,
    ) -> dict[str, Any]:
        """Invalidate a finding and BFS-reopen all reachable downstream dependent findings."""
        fid = str(finding_id or "").strip()
        if not fid:
            raise ValueError("finding_id must be non-empty.")
        raw_reason = str(reason or "").strip()
        if len(raw_reason) > MAX_FINDING_REASON_CHARS:
            raise ValueError(
                f"reason exceeds maximum length of {MAX_FINDING_REASON_CHARS} characters."
            )
        clean_reason = redact_text_secrets(raw_reason)
        actor = str(invalidated_by_node_id or caller_node_id or "").strip()
        actor_nid = ""
        if actor:
            if actor.lower() in ("admin", "coordinator"):
                actor_nid = actor.lower()
            else:
                actor_nid = validate_node_id(actor)
        cnid = validate_node_id(caller_node_id) if (not is_privileged and str(caller_node_id or "").strip()) else ""
        now_iso = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (fid,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Unknown finding {fid!r}.")
            if not is_privileged:
                if not cnid or str(row["author_node_id"]) != cnid:
                    raise ScopeDeniedError(
                        f"Node {cnid or 'unknown'!r} cannot invalidate finding {fid!r} "
                        f"authored by {row['author_node_id']!r}."
                    )

            conn.execute(
                "UPDATE findings SET state = 'invalidated', invalidated_at = ?, "
                "invalidate_reason = ?, invalidated_by_node_id = ? WHERE finding_id = ?",
                (now_iso, clean_reason, actor_nid, fid),
            )

            visited: set[str] = {fid}
            queue: deque[str] = deque([fid])
            reopened_ids: list[str] = []
            while queue:
                current = queue.popleft()
                children = conn.execute(
                    "SELECT child_finding_id FROM finding_deps "
                    "WHERE parent_finding_id = ? ORDER BY child_finding_id",
                    (current,),
                ).fetchall()
                for child_row in children:
                    child_id = str(child_row["child_finding_id"])
                    if child_id in visited:
                        continue
                    visited.add(child_id)
                    queue.append(child_id)
                    cur = conn.execute(
                        "UPDATE findings SET state = 'reopened' "
                        "WHERE finding_id = ? AND state != 'invalidated'",
                        (child_id,),
                    )
                    if cur.rowcount > 0:
                        reopened_ids.append(child_id)

            self.store.insert_bus_event(
                conn,
                event_id=f"finding:{fid}:invalidated:{uuid.uuid4().hex[:8]}",
                kind="finding",
                harness=str(row["author_harness"] or ""),
                problem_id=str(row["problem_id"] or ""),
                payload={
                    "action": "invalidated",
                    "finding_id": fid,
                    "root_id": str(row["root_id"]),
                    "reason": clean_reason,
                    "invalidated_at": now_iso,
                    "invalidated_by_node_id": actor_nid,
                    "reopened_ids": reopened_ids,
                },
            )

        return {
            "finding_id": fid,
            "invalidated_by_node_id": actor_nid,
            "reopened_ids": reopened_ids,
        }

    def list_findings(
        self,
        root_id: str = "",
        state: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """List findings filtered optionally by `root_id` and `state`."""
        rid = str(root_id or "").strip()
        st = str(state or "").strip().lower()
        if st and st not in VALID_FINDING_STATES:
            raise ValueError(
                f"Invalid finding state {state!r}; expected one of {VALID_FINDING_STATES}."
            )
        safe_limit = max(1, min(1000, int(limit)))

        clauses: list[str] = []
        params: list[Any] = []
        if rid:
            clauses.append("root_id = ?")
            params.append(rid)
        if st:
            clauses.append("state = ?")
            params.append(st)

        sql = "SELECT * FROM findings"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(safe_limit)

        with self.store.transaction(immediate=False) as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [_row_to_finding(r) for r in rows]
