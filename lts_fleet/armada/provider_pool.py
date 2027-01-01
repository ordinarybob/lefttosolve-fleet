"""Provider quota cooldown tracking and tier-shifting planner for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import math
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..config import effective_pool_account_group, sanitize_error_for_client
from .contracts import (
    CANONICAL_SHIFT_ORDER,
    CrossHarnessForbiddenError,
    expand_pool_tiers,
    parse_utc_iso,
    validate_account_group,
    validate_node_id,
)
from .store import ArmadaStore


def _format_utc_iso(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc)
    if utc.microsecond:
        return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_to_quota_dict(row: Any) -> dict[str, Any]:
    return {
        "account_group": str(row["account_group"]),
        "harness": str(row["harness"]),
        "state": str(row["state"]),
        "cooldown_until": str(row["cooldown_until"]),
        "reason": str(row["reason"]),
        "reported_by_node_id": str(row["reported_by_node_id"]),
        "updated_at": str(row["updated_at"]),
    }


def _expanded_pool_tiers(pool: dict[str, Any]) -> list[str]:
    return expand_pool_tiers(pool)


class ProviderPoolManager:
    """SQLite-backed quota cooldown manager keyed strictly by `account_group`."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def report_quota_cooldown(
        self,
        account_group: str,
        harness: str,
        cooldown_sec: float,
        reason: str = "",
        reported_by_node_id: str = "",
    ) -> dict[str, Any]:
        """Mark an `account_group` as cooling down and emit a `quota` bus event."""
        if isinstance(cooldown_sec, bool):
            raise ValueError("cooldown_sec must be a finite non-negative number, not bool.")
        try:
            cd_val = float(cooldown_sec)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("cooldown_sec must be a finite non-negative number.") from exc
        if not math.isfinite(cd_val) or cd_val < 1.0 or cd_val > 7.0 * 86400.0:
            raise ValueError(
                f"cooldown_sec must be finite and between 1 and {7 * 86400}, got {cooldown_sec!r}."
            )

        h = str(harness or "").strip().lower()
        acct = validate_account_group(account_group, h)
        if not h:
            if ":" in acct:
                h = acct.split(":", 1)[0]
            else:
                raise ValueError("harness must be non-empty.")
        if ":" in acct:
            acct_prefix = acct.split(":", 1)[0]
            if acct_prefix and acct_prefix != h:
                raise CrossHarnessForbiddenError(
                    f"account_group {acct!r} prefix does not match harness {h!r}.",
                    detail={"account_group": acct, "harness": h},
                )

        rep_node = validate_node_id(reported_by_node_id) if str(reported_by_node_id or "").strip() else ""
        clean_reason = sanitize_error_for_client(reason, max_len=500)

        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        until_dt = now_dt + timedelta(seconds=cd_val)
        until_iso = _format_utc_iso(until_dt) if (cd_val % 1.0) else until_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO quota_groups (
                    account_group, harness, state, cooldown_until, reason, reported_by_node_id, updated_at
                ) VALUES (?, ?, 'cooldown', ?, ?, ?, ?)
                ON CONFLICT(account_group) DO UPDATE SET
                    harness = excluded.harness,
                    state = 'cooldown',
                    cooldown_until = excluded.cooldown_until,
                    reason = excluded.reason,
                    reported_by_node_id = excluded.reported_by_node_id,
                    updated_at = excluded.updated_at
                """,
                (acct, h, until_iso, clean_reason, rep_node, now_iso),
            )
            self.store.insert_bus_event(
                conn,
                event_id=f"quota-{uuid.uuid4().hex}",
                kind="quota",
                harness=h,
                problem_id="",
                payload={
                    "action": "cooldown",
                    "account_group": acct,
                    "harness": h,
                    "state": "cooldown",
                    "cooldown_until": until_iso,
                    "cooldown_sec": cd_val,
                    "reason": clean_reason,
                    "reported_by_node_id": rep_node,
                },
            )
            row = conn.execute(
                "SELECT * FROM quota_groups WHERE account_group = ?",
                (acct,),
            ).fetchone()
            assert row is not None
            return _row_to_quota_dict(row)

    def clear_quota_cooldown(self, account_group: str) -> dict[str, Any]:
        """Clear cooldown state for an `account_group` and emit a `quota` bus event."""
        if not isinstance(account_group, str) or not account_group.strip():
            raise ValueError("account_group must be non-empty.")
        acct = validate_account_group(account_group)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        with self.store.transaction(immediate=True) as conn:
            existing = conn.execute(
                "SELECT * FROM quota_groups WHERE account_group = ?",
                (acct,),
            ).fetchone()
            if existing is not None:
                h = str(existing["harness"] or "").strip().lower() or "antigravity"
                conn.execute(
                    """
                    UPDATE quota_groups
                    SET state = 'active', cooldown_until = '', reason = '', updated_at = ?
                    WHERE account_group = ?
                    """,
                    (now_iso, acct),
                )
            else:
                h = acct.split(":", 1)[0] if ":" in acct else "antigravity"
                conn.execute(
                    """
                    INSERT INTO quota_groups (
                        account_group, harness, state, cooldown_until, reason, reported_by_node_id, updated_at
                    ) VALUES (?, ?, 'active', '', '', '', ?)
                    """,
                    (acct, h, now_iso),
                )
            self.store.insert_bus_event(
                conn,
                event_id=f"quota-{uuid.uuid4().hex}",
                kind="quota",
                harness=h,
                problem_id="",
                payload={
                    "action": "clear",
                    "account_group": acct,
                    "harness": h,
                    "state": "active",
                },
            )
            row = conn.execute(
                "SELECT * FROM quota_groups WHERE account_group = ?",
                (acct,),
            ).fetchone()
            assert row is not None
            return _row_to_quota_dict(row)

    def list_quota_groups(self, *, expire_elapsed: bool = True) -> list[dict[str, Any]]:
        """Return all `quota_groups` rows, upgrading to a write tx only if a cooldown elapsed."""
        now_dt = datetime.now(timezone.utc)
        with self.store.transaction(immediate=False) as conn:
            rows = conn.execute(
                "SELECT * FROM quota_groups ORDER BY account_group ASC"
            ).fetchall()

        if not expire_elapsed:
            return [_row_to_quota_dict(r) for r in rows]

        has_elapsed = False
        for row in rows:
            if str(row["state"]) != "cooldown":
                continue
            cd_dt = parse_utc_iso(str(row["cooldown_until"] or ""))
            if cd_dt is not None and cd_dt <= now_dt:
                has_elapsed = True
                break
        if not has_elapsed:
            return [_row_to_quota_dict(r) for r in rows]

        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.transaction(immediate=True) as conn:
            rows = conn.execute(
                "SELECT * FROM quota_groups ORDER BY account_group ASC"
            ).fetchall()
            expired_any = False
            for row in rows:
                if str(row["state"]) != "cooldown":
                    continue
                cd_dt = parse_utc_iso(str(row["cooldown_until"] or ""))
                if cd_dt is None or cd_dt > now_dt:
                    continue
                acct = str(row["account_group"])
                h = str(row["harness"])
                conn.execute(
                    """
                    UPDATE quota_groups
                    SET state = 'active', cooldown_until = '', reason = '', updated_at = ?
                    WHERE account_group = ?
                    """,
                    (now_iso, acct),
                )
                self.store.insert_bus_event(
                    conn,
                    event_id=f"quota-{uuid.uuid4().hex}",
                    kind="quota",
                    harness=h,
                    problem_id="",
                    payload={
                        "action": "expired",
                        "account_group": acct,
                        "harness": h,
                        "state": "active",
                    },
                )
                expired_any = True
            if expired_any:
                rows = conn.execute(
                    "SELECT * FROM quota_groups ORDER BY account_group ASC"
                ).fetchall()
            return [_row_to_quota_dict(r) for r in rows]

    def is_group_cooling_down(self, account_group: str) -> bool:
        """Return True iff `account_group` is currently in an unexpired cooldown."""
        acct = validate_account_group(account_group)
        now_dt = datetime.now(timezone.utc)
        with self.store.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT harness, state, cooldown_until FROM quota_groups WHERE account_group = ?",
                (acct,),
            ).fetchone()
        if row is None or str(row["state"]) != "cooldown":
            return False
        cd_raw = str(row["cooldown_until"] or "")
        if not cd_raw:
            return True
        cd_dt = parse_utc_iso(cd_raw)
        if cd_dt is None or cd_dt > now_dt:
            return True

        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT harness, state, cooldown_until FROM quota_groups WHERE account_group = ?",
                (acct,),
            ).fetchone()
            if row is None or str(row["state"]) != "cooldown":
                return False
            cd_raw = str(row["cooldown_until"] or "")
            if not cd_raw:
                return True
            cd_dt = parse_utc_iso(cd_raw)
            if cd_dt is not None and cd_dt <= now_dt:
                h = str(row["harness"])
                conn.execute(
                    """
                    UPDATE quota_groups
                    SET state = 'active', cooldown_until = '', reason = '', updated_at = ?
                    WHERE account_group = ?
                    """,
                    (now_iso, acct),
                )
                self.store.insert_bus_event(
                    conn,
                    event_id=f"quota-{uuid.uuid4().hex}",
                    kind="quota",
                    harness=h,
                    problem_id="",
                    payload={
                        "action": "expired",
                        "account_group": acct,
                        "harness": h,
                        "state": "active",
                    },
                )
                return False
            return True

    def compute_shifted_tiers(self, pools: list[dict[str, Any]]) -> dict[str, list[str]]:
        """Map each active `pool['name']` to priority tiers absorbed from cooled sibling groups.

        Isolation invariant: cooldowns are evaluated strictly per `account_group`, so
        separate non-cooled `account_group`s of the same harness remain active and can
        absorb priority tiers from a cooled sibling `account_group`.
        """
        cooled_groups = {
            g["account_group"]
            for g in self.list_quota_groups(expire_elapsed=True)
            if g["state"] == "cooldown"
        }

        entries: list[tuple[str, str, dict[str, Any], bool]] = []
        absorbed_set: set[str] = set()
        for pool in pools:
            if not isinstance(pool, dict):
                continue
            name = str(pool.get("name") or "").strip()
            if not name:
                continue
            acct = effective_pool_account_group(pool)
            is_cooled = acct in cooled_groups
            entries.append((name, acct, pool, is_cooled))
            if is_cooled:
                absorbed_set.add("P0_own_partial")
                for tier_name in _expanded_pool_tiers(pool):
                    absorbed_set.add(tier_name)

        if not absorbed_set:
            return {name: [] for name, _acct, _pool, _cooled in entries}

        ordered_tiers = [t for t in CANONICAL_SHIFT_ORDER if t in absorbed_set]
        extras = sorted(t for t in absorbed_set if t not in CANONICAL_SHIFT_ORDER)
        ordered_tiers.extend(extras)

        shifted: dict[str, list[str]] = {}
        for name, _acct, _pool, is_cooled in entries:
            shifted[name] = [] if is_cooled else list(ordered_tiers)
        return shifted
