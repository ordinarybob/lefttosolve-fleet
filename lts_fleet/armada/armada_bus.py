"""Neutral cross-harness Armada event bus backed by SQLite `bus_events`.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from ..config import is_link_or_junction, open_atomic_append_log
from .contracts import VALID_BUS_KINDS
from .provider_pool import ProviderPoolManager
from .store import ArmadaStore

_MIRROR_BATCH_LIMIT: int = 500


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
        h = str(harness or "").strip().lower()
        pid = str(problem_id or "").strip()
        if payload is None:
            pl: dict[str, Any] = {}
        elif isinstance(payload, dict):
            pl = dict(payload)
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
            return {
                "seq": int(row["seq"]),
                "event_id": str(row["event_id"]),
                "kind": str(row["kind"]),
                "harness": str(row["harness"]),
                "problem_id": str(row["problem_id"]),
                "payload": stored_payload if isinstance(stored_payload, dict) else {},
                "created_at": str(row["created_at"]),
            }

    def sync_since(self, since_seq: int = 0, limit: int = 200) -> dict[str, Any]:
        """Fetch events strictly after `since_seq`, active quota groups, and `latest_seq`."""
        if isinstance(since_seq, bool):
            raise ValueError("since_seq must be an integer, not bool.")
        since = max(0, int(since_seq))
        events = self.store.query_bus_events(since_seq=since, limit=limit)
        quota_groups = ProviderPoolManager(self.store).list_quota_groups(expire_elapsed=True)
        with self.store.transaction(immediate=False) as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
            max_seq = int(row["max_seq"]) if row is not None else 0
        latest_seq = max(max_seq, since)
        return {
            "events": events,
            "quota_groups": quota_groups,
            "latest_seq": latest_seq,
        }

    def mirror_to_jsonl(self, jsonl_path: Path | str, since_seq: int = 0) -> int:
        """Append all events with `seq > since_seq` as compact JSON lines to `jsonl_path`."""
        if isinstance(since_seq, bool):
            raise ValueError("since_seq must be an integer, not bool.")
        target = Path(jsonl_path)
        if is_link_or_junction(target):
            raise OSError(f"Refusing to mirror Armada bus through symlink/junction: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(target.parent) or is_link_or_junction(target):
            raise OSError(f"Refusing to mirror Armada bus through symlink/junction: {target}")

        cursor = max(0, int(since_seq))
        appended = 0
        while True:
            batch = self.store.query_bus_events(since_seq=cursor, limit=_MIRROR_BATCH_LIMIT)
            if not batch:
                break
            lines = [
                json.dumps(ev, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n"
                for ev in batch
            ]
            chunk = "".join(lines).encode("utf-8")
            with open_atomic_append_log(target) as fh:
                fh.write(chunk)
                fh.flush()
            appended += len(batch)
            cursor = int(batch[-1]["seq"])
            if len(batch) < _MIRROR_BATCH_LIMIT:
                break
        return appended
