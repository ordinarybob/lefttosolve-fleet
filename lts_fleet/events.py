"""Harness-agnostic event ledger (rotated & tail-read), heartbeats, and Maildir-atomic file inbox."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import FleetConfig, atomic_write_text, normalize_worker_id

_EVENTS_ROTATE_BYTES = 10 * 1024 * 1024  # 10 MiB
_EVENTS_KEEP_ARCHIVES = 3
_INBOX_ACKED_RETENTION_SEC = 7 * 86400
_NON_WORKER_HEARTBEAT_IDS = frozenset({"fleet", "overseer", "daemon_ctl", "refresher", "hygiene"})

FEED_EVENT_KINDS: frozenset[str] = frozenset(
    {
        "nudge_sent",
        "nudge_hook_fail",
        "race_check",
        "race_check_ownerless_lock",
        "hygiene_reap",
        "hygiene_soundness_alert",
        "block_external",
        "unblock_external",
        "sys_nudge",
        "sys_fix",
        "sys_harvest",
        "throughput_asymmetry",
        "backlog_pressure",
        "queue_exhaustion_approaching",
        "rescue_created",
        "rescue_claimed",
        "pool_cooldown",
        "pool_cooldown_expired",
        "bus_advisory",
        "inline_proof",
        "handoff",
        "atomic_submit_ok",
        "atomic_handoff",
        "raced_mid_flight",
        "submit_ok",
        "submit_fail",
        "submit_infra_requeue",
        "compile_lint_fail",
        "daemon_start",
        "daemon_stop",
        "daemon_start_failed",
        "pause",
        "resume",
        "prune_scratch",
        "prune_artifacts",
    }
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_jsonl(path: Path, obj: dict[str, Any]) -> None:
    """Append one UTF-8 JSON line safely, repairing any torn trailing line lacking `\\n`."""
    payload = (json.dumps(obj, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        prefix = b""
        if size > 0:
            f.seek(size - 1, os.SEEK_SET)
            if f.read(1) != b"\n":
                prefix = b"\n"
            f.seek(0, os.SEEK_END)
        f.write(prefix + payload)
        f.flush()


def _maybe_rotate_events(path: Path) -> None:
    try:
        if not path.is_file() or path.stat().st_size < _EVENTS_ROTATE_BYTES:
            return
        for idx in range(_EVENTS_KEEP_ARCHIVES, 0, -1):
            src = path.with_name(f"{path.name}.{idx}")
            if idx == _EVENTS_KEEP_ARCHIVES:
                src.unlink(missing_ok=True)
            elif src.is_file():
                src.replace(path.with_name(f"{path.name}.{idx + 1}"))
        path.replace(path.with_name(f"{path.name}.1"))
    except OSError:
        pass


def log_event(
    cfg: FleetConfig,
    worker: str,
    kind: str,
    *,
    touch_hb: bool = True,
    **fields: Any,
) -> None:
    """Append a structured telemetry event and optionally refresh the worker's heartbeat."""
    cfg.paths.ensure_runtime_dirs()
    w = normalize_worker_id(worker) if worker else "fleet"
    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 6),
        "worker": w,
        "kind": kind,
    }
    rec.update(fields)
    try:
        _maybe_rotate_events(cfg.paths.events_file)
        append_jsonl(cfg.paths.events_file, rec)
    except OSError:
        pass

    if touch_hb and w and w not in _NON_WORKER_HEARTBEAT_IDS:
        touch_heartbeat(cfg, w, kind=kind, **fields)


def touch_heartbeat(cfg: FleetConfig, worker: str, **meta: Any) -> None:
    cfg.paths.heartbeats_dir.mkdir(parents=True, exist_ok=True)
    w = normalize_worker_id(worker, allow_empty=False)
    hb = cfg.paths.heartbeats_dir / f"{w}.json"
    payload = {"worker": w, "ts": utc_now_iso(), "ts_epoch": round(time.time(), 2)}
    payload.update({k: v for k, v in meta.items() if k not in ("worker", "ts", "ts_epoch")})
    try:
        atomic_write_text(hb, json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n")
    except OSError:
        pass


def _tail_lines_from_eof(path: Path, *, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    """Read JSONL entries backward from EOF in 64 KiB chunks to bound RAM on multi-week logs."""
    if not path.is_file():
        return []
    chunk_size = 65536
    collected: list[dict[str, Any]] = []
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            carry = b""
            stop = False
            while pos > 0 and not stop and len(collected) < max_lines:
                read_sz = min(chunk_size, pos)
                pos -= read_sz
                f.seek(pos, os.SEEK_SET)
                buf = f.read(read_sz) + carry
                lines = buf.split(b"\n")
                carry = lines[0]
                tail_lines = lines[1:]
                for raw_b in reversed(tail_lines):
                    raw = raw_b.decode("utf-8", errors="replace").strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except Exception:
                        continue
                    ts_e = float(obj.get("ts_epoch", 0))
                    if since_epoch > 0 and ts_e < since_epoch:
                        stop = True
                        break
                    collected.append(obj)
                    if len(collected) >= max_lines:
                        stop = True
                        break
            if not stop and carry.strip() and len(collected) < max_lines:
                try:
                    obj = json.loads(carry.decode("utf-8", errors="replace").strip())
                    if float(obj.get("ts_epoch", 0)) >= since_epoch:
                        collected.append(obj)
                except Exception:
                    pass
    except OSError:
        return []
    collected.reverse()
    return collected


def read_events(cfg: FleetConfig, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    """Read recent telemetry events bounded in memory via backward EOF chunk scanning."""
    return _tail_lines_from_eof(cfg.paths.events_file, since_epoch=since_epoch, max_lines=max_lines)


def _worker_inbox_dirs(cfg: FleetConfig, w: str) -> tuple[Path, Path]:
    base = cfg.paths.inbox_dir / w
    return base / "new", base / "acked"


def _is_paused_flag_active(cfg: FleetConfig) -> bool:
    return cfg.paths.project_paused_flag.is_file() or cfg.paths.paused_flag.is_file()


def post_inbox_message(
    cfg: FleetConfig,
    worker: str,
    message: str,
    sender: str = "overseer",
    severity: str = "info",
) -> dict[str, Any]:
    """Deliver a harness-agnostic nudge atomically to a worker's Maildir inbox (and optional safe argv hook)."""
    w = normalize_worker_id(worker, allow_empty=False)
    new_dir, _ = _worker_inbox_dirs(cfg, w)
    new_dir.mkdir(parents=True, exist_ok=True)
    msg_id = f"{int(time.time() * 1000)}_{os.getpid()}_{uuid.uuid4().hex[:6]}"
    rec = {
        "id": msg_id,
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "sender": sender,
        "worker": w,
        "severity": severity,
        "message": message.strip(),
        "acked": False,
    }
    atomic_write_text(new_dir / f"{msg_id}.json", json.dumps(rec, separators=(",", ":"), allow_nan=False) + "\n")
    log_event(cfg, "overseer", "nudge_sent", touch_hb=False, target_worker=w, severity=severity, msg_id=msg_id)

    # Optional external wake hook — strictly argv list, shell=False, env vars only (never shell interpolation)
    ov = cfg.data.get("overseer", {}) or {}
    legacy_tmpl = str(ov.get("nudge_command_template") or "").strip()
    argv_raw = ov.get("nudge_command_argv")
    if legacy_tmpl and not argv_raw:
        print(
            "[warn] overseer.nudge_command_template is disabled for security (shell=True removed). "
            "Migrate to overseer.nudge_command_argv (JSON string list reading LTS_WORKER/LTS_SEVERITY/LTS_MESSAGE).",
            file=sys.stderr,
        )
        log_event(cfg, "overseer", "nudge_hook_fail", touch_hb=False, reason="deprecated_nudge_command_template")
        return rec

    if isinstance(argv_raw, list) and argv_raw:
        if _is_paused_flag_active(cfg):
            return rec
        argv = [str(a) for a in argv_raw]
        env = os.environ.copy()
        env["LTS_WORKER"] = w
        env["LTS_SEVERITY"] = severity
        env["LTS_MESSAGE"] = message.strip()
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cfg.paths.root) if cfg.paths.root.is_dir() else None,
                shell=False,
                timeout=15,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc.returncode != 0:
                err_tail = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()[:200]
                print(f"[warn] overseer.nudge_command_argv exited {proc.returncode}: {err_tail}", file=sys.stderr)
                log_event(
                    cfg,
                    "overseer",
                    "nudge_hook_fail",
                    touch_hb=False,
                    rc=proc.returncode,
                    target_worker=w,
                    error=err_tail,
                )
        except Exception as exc:
            print(f"[warn] overseer.nudge_command_argv failed: {exc}", file=sys.stderr)
            log_event(cfg, "overseer", "nudge_hook_fail", touch_hb=False, target_worker=w, error=str(exc)[:200])
    return rec


def _read_legacy_jsonl_inbox(cfg: FleetConfig, w: str, unread_only: bool) -> list[dict[str, Any]]:
    legacy = cfg.paths.inbox_dir / f"{w}.jsonl"
    if not legacy.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in legacy.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if unread_only and obj.get("acked"):
                continue
            out.append(obj)
    except OSError:
        return []
    return out


def read_inbox(cfg: FleetConfig, worker: str, unread_only: bool = True) -> list[dict[str, Any]]:
    w = normalize_worker_id(worker, allow_empty=False)
    new_dir, acked_dir = _worker_inbox_dirs(cfg, w)
    items: list[dict[str, Any]] = []
    dirs = [new_dir] if unread_only else [new_dir, acked_dir]
    for d in dirs:
        if not d.is_dir():
            continue
        for fp in sorted(d.glob("*.json")):
            try:
                obj = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                if unread_only and obj.get("acked"):
                    continue
                items.append(obj)
            except Exception:
                continue
    # Seamless backward-compatible read for any legacy `<w>.jsonl` messages
    items.extend(_read_legacy_jsonl_inbox(cfg, w, unread_only=unread_only))
    items.sort(key=lambda m: (str(m.get("ts", "")), str(m.get("id", ""))))
    return items


def ack_inbox(cfg: FleetConfig, worker: str, msg_ids: list[str] | None = None) -> int:
    """Atomically acknowledge unread Maildir messages (optionally filtered by msg_ids) without lost updates."""
    w = normalize_worker_id(worker, allow_empty=False)
    new_dir, acked_dir = _worker_inbox_dirs(cfg, w)
    id_set = set(msg_ids or [])
    acked = 0

    if new_dir.is_dir():
        acked_dir.mkdir(parents=True, exist_ok=True)
        for fp in sorted(new_dir.glob("*.json")):
            try:
                obj = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            mid = str(obj.get("id") or fp.stem)
            if id_set and mid not in id_set:
                continue
            obj["acked"] = True
            obj["acked_ts"] = utc_now_iso()
            dst = acked_dir / fp.name
            try:
                atomic_write_text(dst, json.dumps(obj, separators=(",", ":")) + "\n")
                fp.unlink(missing_ok=True)
                acked += 1
            except OSError:
                continue

        # Prune acked messages older than retention window to bound directory size
        cutoff = time.time() - _INBOX_ACKED_RETENTION_SEC
        for old_fp in acked_dir.glob("*.json"):
            try:
                if old_fp.stat().st_mtime < cutoff:
                    old_fp.unlink(missing_ok=True)
            except OSError:
                pass

    # Migrate any legacy `<w>.jsonl` rows cleanly if present
    legacy = cfg.paths.inbox_dir / f"{w}.jsonl"
    if legacy.is_file():
        rows: list[dict[str, Any]] = []
        changed = False
        try:
            for line in legacy.read_text(encoding="utf-8", errors="replace").splitlines():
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
                    changed = True
                rows.append(obj)
            if changed:
                atomic_write_text(legacy, "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
        except OSError:
            pass

    return acked


def surface_unread_notices(cfg: FleetConfig, worker: str) -> int:
    """Print unread Overseer inbox notices to stderr (preserving clean stdout for --json)."""
    if not (worker or "").strip():
        return 0
    try:
        w = normalize_worker_id(worker, allow_empty=False)
    except ValueError:
        return 0
    msgs = read_inbox(cfg, w, unread_only=True)
    if not msgs:
        return 0
    print("=" * 72, file=sys.stderr)
    print(f"[OVERSEER INBOX for worker '{w}' — {len(msgs)} unread message(s)]", file=sys.stderr)
    for m in msgs:
        sev = str(m.get("severity", "info")).upper()
        mid = m.get("id", "")
        print(f"  [{sev} @ {m.get('ts', '')}] ({mid}) {m.get('message', '')}", file=sys.stderr)
    print(f"  Acknowledge with: lts-fleet inbox ack --worker {w} [--id <MSG_ID>]", file=sys.stderr)
    print("=" * 72, file=sys.stderr)
    return len(msgs)


def publish_bus_event(
    cfg: FleetConfig,
    source_harness: str,
    event_type: str,
    *,
    summary: str = "",
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Publish a neutral cross-harness coordination advisory to claims/armada_bus.jsonl."""
    cfg.paths.ensure_runtime_dirs()
    rec: dict[str, Any] = {
        "id": uuid.uuid4().hex[:12],
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "source_harness": str(source_harness or "fleet").strip().lower(),
        "event_type": str(event_type or "advisory").strip().upper(),
        "summary": str(summary or "").strip(),
        "payload": payload if isinstance(payload, dict) else {},
    }
    append_jsonl(cfg.paths.armada_bus_file, rec)
    log_event(
        cfg,
        "fleet",
        "bus_advisory",
        touch_hb=False,
        source_harness=rec["source_harness"],
        event_type=rec["event_type"],
        summary=rec["summary"][:160],
    )
    return rec


def read_bus_events(
    cfg: FleetConfig,
    *,
    since_epoch: float = 0.0,
    event_types: set[str] | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Read recent neutral cross-harness bus events."""
    path = cfg.paths.armada_bus_file
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for ln in lines:
        if not ln.strip():
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        ts_ep = float(obj.get("ts_epoch") or 0.0)
        if since_epoch > 0 and ts_ep <= since_epoch:
            continue
        if event_types and str(obj.get("event_type") or "").upper() not in event_types:
            continue
        out.append(obj)
    if limit > 0 and len(out) > limit:
        out = out[-limit:]
    return out
