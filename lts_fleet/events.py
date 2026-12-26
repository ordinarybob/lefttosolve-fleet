"""Harness-agnostic event ledger, worker heartbeats, and file-inbox messaging."""
from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import FleetConfig, normalize_worker_id


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_event(cfg: FleetConfig, worker: str, kind: str, **fields: Any) -> None:
    """Append a structured telemetry event and refresh the worker's heartbeat."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker) if worker else "fleet"
    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "worker": w,
        "kind": kind,
    }
    rec.update(fields)
    line = json.dumps(rec, separators=(",", ":")) + "\n"
    try:
        with cfg.paths.events_file.open("a", encoding="utf-8", newline="\n") as f:
            f.write(line)
    except OSError:
        pass

    if w and w not in ("fleet", "overseer"):
        touch_heartbeat(cfg, w, kind=kind, **fields)


def touch_heartbeat(cfg: FleetConfig, worker: str, **meta: Any) -> None:
    cfg.paths.heartbeats_dir.mkdir(parents=True, exist_ok=True)
    w = normalize_worker_id(worker)
    hb = cfg.paths.heartbeats_dir / f"{w}.json"
    payload = {"worker": w, "ts": utc_now_iso(), "ts_epoch": round(time.time(), 2)}
    payload.update({k: v for k, v in meta.items() if k not in ("worker", "ts", "ts_epoch")})
    tmp = cfg.paths.heartbeats_dir / f".{w}.{os.getpid()}.tmp"
    try:
        tmp.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(hb)
    except OSError:
        tmp.unlink(missing_ok=True)


def read_events(cfg: FleetConfig, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    p = cfg.paths.events_file
    if not p.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        for raw in lines[-max_lines:]:
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
                if float(obj.get("ts_epoch", 0)) >= since_epoch:
                    out.append(obj)
            except Exception:
                continue
    except OSError:
        return []
    return out


def post_inbox_message(
    cfg: FleetConfig,
    worker: str,
    message: str,
    sender: str = "overseer",
    severity: str = "info",
) -> dict[str, Any]:
    """Deliver a harness-agnostic nudge to a worker's file inbox (and optional command hook)."""
    cfg.paths.inbox_dir.mkdir(parents=True, exist_ok=True)
    w = normalize_worker_id(worker)
    msg_id = f"{int(time.time() * 1000)}_{os.getpid()}"
    rec = {
        "id": msg_id,
        "ts": utc_now_iso(),
        "sender": sender,
        "worker": w,
        "severity": severity,
        "message": message.strip(),
        "acked": False,
    }
    inbox_path = cfg.paths.inbox_dir / f"{w}.jsonl"
    with inbox_path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    log_event(cfg, "overseer", "nudge_sent", target_worker=w, severity=severity, msg_id=msg_id)

    # Optional external messaging adapter hook (e.g., tmux send-keys, webhook, custom CLI)
    tmpl = str(cfg.data.get("overseer", {}).get("nudge_command_template") or "").strip()
    if tmpl:
        env = os.environ.copy()
        env["LTS_WORKER"] = w
        env["LTS_SEVERITY"] = severity
        env["LTS_MESSAGE"] = message.strip()
        cmd = tmpl.format(worker=w, severity=severity, message=message.strip())
        try:
            subprocess.run(cmd, shell=True, timeout=15, env=env, check=False)
        except Exception:
            pass
    return rec


def read_inbox(cfg: FleetConfig, worker: str, unread_only: bool = True) -> list[dict[str, Any]]:
    w = normalize_worker_id(worker)
    inbox_path = cfg.paths.inbox_dir / f"{w}.jsonl"
    if not inbox_path.is_file():
        return []
    items: list[dict[str, Any]] = []
    for line in inbox_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if unread_only and obj.get("acked"):
            continue
        items.append(obj)
    return items


def ack_inbox(cfg: FleetConfig, worker: str, msg_ids: list[str] | None = None) -> int:
    w = normalize_worker_id(worker)
    inbox_path = cfg.paths.inbox_dir / f"{w}.jsonl"
    if not inbox_path.is_file():
        return 0
    rows: list[dict[str, Any]] = []
    acked = 0
    id_set = set(msg_ids or [])
    for line in inbox_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if not obj.get("acked") and (not id_set or obj.get("id") in id_set):
            obj["acked"] = True
            obj["acked_ts"] = utc_now_iso()
            acked += 1
        rows.append(obj)
    tmp = cfg.paths.inbox_dir / f".{w}.{os.getpid()}.tmp"
    tmp.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows),
        encoding="utf-8",
        newline="\n",
    )
    tmp.replace(inbox_path)
    return acked


def surface_unread_notices(cfg: FleetConfig, worker: str) -> None:
    """Print any unread Overseer inbox notices so any agent harness sees them on its next CLI call."""
    msgs = read_inbox(cfg, worker, unread_only=True)
    if not msgs:
        return
    print("=" * 72)
    print(f"[OVERSEER INBOX for worker '{normalize_worker_id(worker)}' — {len(msgs)} unread message(s)]")
    for m in msgs:
        sev = str(m.get("severity", "info")).upper()
        print(f"  [{sev} @ {m.get('ts', '')}] {m.get('message', '')}")
    print("  Acknowledge with: lts-fleet inbox ack --worker " + normalize_worker_id(worker))
    print("=" * 72)
