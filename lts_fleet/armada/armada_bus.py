"""Neutral cross-harness Armada event bus backed by SQLite `bus_events`.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any

from ..config import (
    file_lock,
    is_link_or_junction,
    is_unc_or_network_path,
    open_atomic_append_log,
    redact_mapping,
    redact_text_secrets,
)
from .contracts import VALID_BUS_KINDS, parse_utc_iso
from .provider_pool import ProviderPoolManager
from .store import ArmadaStore

_MIRROR_BATCH_LIMIT: int = 500
_MIRROR_ROTATE_BYTES: int = 512 * 1024  # 512 KiB


def _redact_event(ev: dict[str, Any]) -> dict[str, Any]:
    out = dict(ev)
    out["harness"] = redact_text_secrets(str(ev.get("harness") or ""))
    out["problem_id"] = redact_text_secrets(str(ev.get("problem_id") or ""))
    raw_pl = ev.get("payload")
    out["payload"] = redact_mapping(raw_pl) if isinstance(raw_pl, dict) else {}
    return out


def _to_mirror_envelope(ev: dict[str, Any]) -> dict[str, Any]:
    clean = _redact_event(ev)
    created_at = str(clean.get("created_at") or "")
    dt = parse_utc_iso(created_at)
    ts_epoch = round(dt.timestamp(), 6) if dt is not None else 0.0
    pl = clean.get("payload") or {}
    raw_summary = ""
    if isinstance(pl, dict):
        raw_summary = str(pl.get("summary") or pl.get("reason") or pl.get("action") or pl.get("event") or "")
    summary = redact_text_secrets(raw_summary or f"{clean.get('kind', '')} {clean.get('problem_id', '')}".strip())
    if len(summary) > 1024:
        summary = summary[:1021] + "..."
    return {
        # Compatible with local events.read_bus_events() envelope
        "id": str(clean.get("event_id") or ""),
        "ts": created_at,
        "ts_epoch": ts_epoch,
        "source_harness": str(clean.get("harness") or "fleet"),
        "event_type": str(clean.get("kind") or "advisory").upper(),
        "summary": summary,
        # Preserve native SQLite bus_events fields for coordinator mirror consumers
        "seq": int(clean.get("seq") or 0),
        "event_id": str(clean.get("event_id") or ""),
        "kind": str(clean.get("kind") or ""),
        "harness": str(clean.get("harness") or ""),
        "problem_id": str(clean.get("problem_id") or ""),
        "payload": pl,
        "created_at": created_at,
    }


def _rotate_mirror_if_needed(target: Path) -> None:
    try:
        if not target.exists() or target.stat().st_size < _MIRROR_ROTATE_BYTES:
            return
    except OSError:
        return
    backup = target.with_name(target.name + ".1")
    if is_link_or_junction(backup):
        return
    try:
        backup.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        target.replace(backup)
    except OSError:
        pass


class ArmadaBus:
    """Idempotent append-only event bus supporting cursor sync and local JSONL mirroring."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def publish(
        self,
        kind: str,
        *,
        event_id: str = "",
        harness: str = "",
        problem_id: str = "",
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and idempotently insert a neutral bus event, returning its stored record."""
        k = str(kind or "").strip().lower()
        if k not in VALID_BUS_KINDS:
            raise ValueError(
                f"Invalid bus event kind {kind!r}; expected one of {VALID_BUS_KINDS}."
            )
        eid = str(event_id or "").strip() or uuid.uuid4().hex
        h = redact_text_secrets(str(harness or "").strip().lower())
        pid = redact_text_secrets(str(problem_id or "").strip())
        if payload is None:
            pl: dict[str, Any] = {}
        elif isinstance(payload, dict):
            pl = redact_mapping(payload)
        else:
            raise ValueError("payload must be a dict or None.")

        with self.store.transaction(immediate=True) as conn:
            seq = self.store.insert_bus_event(
                conn,
                event_id=eid,
                kind=k,
                harness=h,
                problem_id=pid,
                payload=pl,
            )
            row = conn.execute(
                "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                "FROM bus_events WHERE seq = ?",
                (seq,),
            ).fetchone()
            assert row is not None
            try:
                stored_payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
            except (ValueError, TypeError):
                stored_payload = {}
            return _redact_event(
                {
                    "seq": int(row["seq"]),
                    "event_id": str(row["event_id"]),
                    "kind": str(row["kind"]),
                    "harness": str(row["harness"]),
                    "problem_id": str(row["problem_id"]),
                    "payload": stored_payload if isinstance(stored_payload, dict) else {},
                    "created_at": str(row["created_at"]),
                }
            )

    def sync_since(
        self,
        since_seq: int = 0,
        limit: int = 200,
        *,
        allowed_kinds: Collection[str] | None = None,
        event_filter: Callable[[dict[str, Any]], bool] | None = None,
    ) -> dict[str, Any]:
        """Fetch redacted events strictly after `since_seq`, quota groups, and global `latest_seq`."""
        if isinstance(since_seq, bool):
            raise ValueError("since_seq must be an integer, not bool.")
        since = max(0, int(since_seq))
        safe_limit = max(1, min(1000, int(limit)))
        allowed_set = {str(k).strip().lower() for k in allowed_kinds} if allowed_kinds is not None else None

        with self.store.transaction(immediate=False) as conn:
            ev_rows = conn.execute(
                "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                "FROM bus_events WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (since, safe_limit),
            ).fetchall()
            max_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
            max_seq = int(max_row["max_seq"]) if max_row is not None else 0

        events: list[dict[str, Any]] = []
        for r in ev_rows:
            try:
                raw_pl = json.loads(r["payload_json"]) if r["payload_json"] else {}
            except (ValueError, TypeError):
                raw_pl = {}
            ev = _redact_event(
                {
                    "seq": int(r["seq"]),
                    "event_id": str(r["event_id"]),
                    "kind": str(r["kind"]),
                    "harness": str(r["harness"]),
                    "problem_id": str(r["problem_id"]),
                    "payload": raw_pl if isinstance(raw_pl, dict) else {},
                    "created_at": str(r["created_at"]),
                }
            )
            if allowed_set is not None and ev["kind"] not in allowed_set:
                if event_filter is None or not event_filter(ev):
                    continue
            elif event_filter is not None and not event_filter(ev):
                continue
            events.append(ev)

        quota_groups = ProviderPoolManager(self.store).list_quota_groups(expire_elapsed=True)
        latest_seq = max(max_seq, since)
        return {
            "events": events,
            "quota_groups": quota_groups,
            "latest_seq": latest_seq,
        }

    def mirror_to_jsonl(
        self,
        jsonl_path: Path | str,
        since_seq: int = 0,
        *,
        return_cursor: bool = False,
    ) -> int | tuple[int, int]:
        """Append redacted events with `seq > since_seq` under a file lock with rotation."""
        if isinstance(since_seq, bool):
            raise ValueError("since_seq must be an integer, not bool.")
        target = Path(jsonl_path)
        if is_unc_or_network_path(target) or is_link_or_junction(target):
            raise OSError(f"Refusing to mirror Armada bus through unsafe path: {target}")
        if is_unc_or_network_path(target.parent) or is_link_or_junction(target.parent):
            raise OSError(f"Refusing to mirror Armada bus through unsafe parent path: {target.parent}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(target.parent) or is_link_or_junction(target):
            raise OSError(f"Refusing to mirror Armada bus through symlink/junction: {target}")

        cursor = max(0, int(since_seq))
        appended = 0
        lock_path = target.with_name(target.name + ".lock")
        with file_lock(lock_path):
            _rotate_mirror_if_needed(target)
            fh = open_atomic_append_log(target)
            try:
                while True:
                    batch = self.store.query_bus_events(since_seq=cursor, limit=_MIRROR_BATCH_LIMIT)
                    if not batch:
                        break
                    lines = [
                        json.dumps(_to_mirror_envelope(ev), separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n"
                        for ev in batch
                    ]
                    fh.write("".join(lines).encode("utf-8"))
                    appended += len(batch)
                    cursor = int(batch[-1]["seq"])
                    if len(batch) < _MIRROR_BATCH_LIMIT:
                        break
                fh.flush()
            finally:
                fh.close()
        if return_cursor:
            return appended, cursor
        return appended
