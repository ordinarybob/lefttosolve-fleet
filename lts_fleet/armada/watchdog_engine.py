"""Durable SQLite stall-decision core enforcing strict same-harness Overseer isolation.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from ..config import redact_mapping
from .contracts import (
    ERR_WATCHDOG_CONFLICT,
    ArmadaError,
    CrossHarnessForbiddenError,
    parse_utc_iso,
    validate_node_id,
)
from .store import ArmadaStore

_INCREMENT_ACTIONS: frozenset[str] = frozenset({"nudge", "warn", "recycle", "pause"})
_RESET_ACTIONS: frozenset[str] = frozenset({"healthy", "reset", "resolved"})


def _format_utc_iso(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc)
    if utc.microsecond:
        return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_to_watchdog_dict(row: Any) -> dict[str, Any]:
    raw_decision = row["last_decision_json"]
    try:
        parsed = json.loads(raw_decision) if raw_decision else {}
    except (ValueError, TypeError):
        parsed = {}
    return {
        "node_id": str(row["node_id"]),
        "worker_id": str(row["worker_id"]),
        "harness": str(row["harness"]),
        "last_action": str(row["last_action"]),
        "last_decision": parsed if isinstance(parsed, dict) else {},
        "stall_score": float(row["stall_score"]),
        "consecutive_nudges": int(row["consecutive_nudges"]),
        "backoff_until": str(row["backoff_until"]),
        "updated_at": str(row["updated_at"]),
    }


class WatchdogEngine:
    """Persistent `watchdog_state` controller enforcing same-harness Overseer boundaries."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def record_decision(
        self,
        caller_harness: str,
        *,
        target_node_id: str,
        target_worker_id: str,
        target_harness: str,
        action: str,
        stall_score: float = 0.0,
        decision: dict[str, Any] | None = None,
        backoff_sec: float = 0,
        clear_backoff: bool = False,
        expected_updated_at: str = "",
        allow_harness_reset: bool = False,
    ) -> dict[str, Any]:
        """Persist a watchdog stall decision while strictly forbidding cross-harness actions."""
        caller = str(caller_harness or "").strip().lower()
        target = str(target_harness or "").strip().lower()
        if not caller or not target or caller != target:
            raise CrossHarnessForbiddenError(
                f"Cross-harness Overseer action forbidden (caller={caller!r}, target={target!r}).",
                detail={
                    "caller_harness": caller,
                    "target_harness": target,
                    "target_node_id": str(target_node_id or ""),
                    "target_worker_id": str(target_worker_id or ""),
                },
            )

        nid = validate_node_id(target_node_id)
        wid = str(target_worker_id or "").strip()
        if not wid or any(ord(ch) < 32 or ord(ch) == 127 for ch in wid):
            raise ValueError(f"Invalid target_worker_id {target_worker_id!r}.")

        act = str(action or "").strip().lower()
        if not act:
            raise ValueError("action must be non-empty.")

        if isinstance(stall_score, bool):
            raise ValueError("stall_score must be a finite number, not bool.")
        score = float(stall_score)
        if not math.isfinite(score):
            raise ValueError(f"stall_score must be finite, got {stall_score!r}.")

        if isinstance(backoff_sec, bool):
            raise ValueError("backoff_sec must be a finite non-negative number, not bool.")
        bo_val = float(backoff_sec)
        if not math.isfinite(bo_val) or bo_val < 0.0 or bo_val > 86400.0:
            raise ValueError(
                f"backoff_sec must be finite and between 0 and 86400, got {backoff_sec!r}."
            )

        if decision is None:
            decision_obj: dict[str, Any] = {}
        elif isinstance(decision, dict):
            decision_obj = redact_mapping(decision)
        else:
            raise ValueError("decision must be a dict or None.")
        decision_json = json.dumps(decision_obj, separators=(",", ":"), sort_keys=True, allow_nan=False)

        now_dt = datetime.now(timezone.utc)
        now_iso = _format_utc_iso(now_dt)
        exp_updated = str(expected_updated_at or "").strip()

        with self.store.transaction(immediate=True) as conn:
            existing = conn.execute(
                "SELECT * FROM watchdog_state WHERE node_id = ? AND worker_id = ?",
                (nid, wid),
            ).fetchone()
            if existing is not None:
                if exp_updated and str(existing["updated_at"]) != exp_updated:
                    raise ArmadaError(
                        409,
                        ERR_WATCHDOG_CONFLICT,
                        f"Watchdog state for ({nid}, {wid}) was modified concurrently.",
                        detail={"expected_updated_at": exp_updated, "actual_updated_at": str(existing["updated_at"])},
                    )
                stored_harness = str(existing["harness"] or "").strip().lower()
                if stored_harness != caller and not allow_harness_reset:
                    raise CrossHarnessForbiddenError(
                        f"Cross-harness Overseer action forbidden for ({nid}, {wid}): "
                        f"caller={caller!r}, stored={stored_harness!r}.",
                        detail={
                            "caller_harness": caller,
                            "stored_harness": stored_harness,
                            "target_node_id": nid,
                            "target_worker_id": wid,
                        },
                    )
                prev_nudges = 0 if (stored_harness != caller and allow_harness_reset) else int(existing["consecutive_nudges"])
                prev_backoff = "" if (stored_harness != caller and allow_harness_reset) else str(existing["backoff_until"] or "")
            else:
                if exp_updated:
                    raise ArmadaError(
                        409,
                        ERR_WATCHDOG_CONFLICT,
                        f"Watchdog state for ({nid}, {wid}) does not exist.",
                        detail={"expected_updated_at": exp_updated, "actual_updated_at": ""},
                    )
                prev_nudges = 0
                prev_backoff = ""

            if bo_val > 0.0:
                until_dt = now_dt + timedelta(seconds=bo_val)
                backoff_until = _format_utc_iso(until_dt) if (bo_val % 1.0) else until_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            elif clear_backoff or act in _RESET_ACTIONS:
                backoff_until = ""
            elif prev_backoff:
                prev_dt = parse_utc_iso(prev_backoff)
                backoff_until = prev_backoff if (prev_dt is not None and prev_dt > now_dt) else ""
            else:
                backoff_until = ""

            if act in _INCREMENT_ACTIONS:
                next_nudges = prev_nudges + 1
            elif act in _RESET_ACTIONS:
                next_nudges = 0
            else:
                next_nudges = prev_nudges

            conn.execute(
                """
                INSERT INTO watchdog_state (
                    node_id, worker_id, harness, last_action, last_decision_json,
                    stall_score, consecutive_nudges, backoff_until, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id, worker_id) DO UPDATE SET
                    harness = excluded.harness,
                    last_action = excluded.last_action,
                    last_decision_json = excluded.last_decision_json,
                    stall_score = excluded.stall_score,
                    consecutive_nudges = excluded.consecutive_nudges,
                    backoff_until = excluded.backoff_until,
                    updated_at = excluded.updated_at
                """,
                (nid, wid, caller, act, decision_json, score, next_nudges, backoff_until, now_iso),
            )
            row = conn.execute(
                "SELECT * FROM watchdog_state WHERE node_id = ? AND worker_id = ?",
                (nid, wid),
            ).fetchone()
            assert row is not None
            return _row_to_watchdog_dict(row)

    def reset_state(self, node_id: str, worker_id: str) -> bool:
        """Delete a `(node_id, worker_id)` watchdog entry so the slot can be reassigned to a new harness."""
        nid = validate_node_id(node_id)
        wid = str(worker_id or "").strip()
        if not wid:
            return False
        with self.store.transaction(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM watchdog_state WHERE node_id = ? AND worker_id = ?",
                (nid, wid),
            )
            return cur.rowcount > 0

    def get_state(self, node_id: str, worker_id: str) -> dict[str, Any] | None:
        """Return the persisted watchdog state for `(node_id, worker_id)`, or None."""
        nid = validate_node_id(node_id)
        wid = str(worker_id or "").strip()
        if not wid:
            return None
        with self.store.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM watchdog_state WHERE node_id = ? AND worker_id = ?",
                (nid, wid),
            ).fetchone()
            return _row_to_watchdog_dict(row) if row is not None else None

    def list_states(self, harness: str = "") -> list[dict[str, Any]]:
        """List persisted watchdog states, optionally filtered by `harness`."""
        h = str(harness or "").strip().lower()
        with self.store.transaction(immediate=False) as conn:
            if h:
                rows = conn.execute(
                    "SELECT * FROM watchdog_state WHERE harness = ? ORDER BY node_id, worker_id",
                    (h,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM watchdog_state ORDER BY node_id, worker_id"
                ).fetchall()
            return [_row_to_watchdog_dict(r) for r in rows]
