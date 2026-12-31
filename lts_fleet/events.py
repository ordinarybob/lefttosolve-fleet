"""Harness-agnostic event ledger (locked, rotated & tail-read), heartbeats, and Maildir-atomic file inbox."""
from __future__ import annotations

import json
import math
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import (
    FleetConfig,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    is_workspace_trusted_for_plugins,
    normalize_worker_id,
    redact_mapping,
    redact_text_secrets,
    replace_with_retry,
)
from .resources import run_managed_subprocess

_EVENTS_ROTATE_BYTES = 4 * 1024 * 1024  # 4 MiB
_EVENTS_KEEP_ARCHIVES = 3
_BUS_ROTATE_BYTES = 512 * 1024  # 512 KiB
_BUS_KEEP_ARCHIVES = 1
_BUS_MAX_SUMMARY_BYTES = 1024
_BUS_MAX_PAYLOAD_BYTES = 12 * 1024  # Keep serialized bus rows comfortably under 16 KiB
_BUS_MAX_META_BYTES = 64
_JSONL_LOCK_TIMEOUT_SEC = 5.0
_MAX_ROTATED_ARCHIVES_SCAN = 10
_TAIL_SKEW_TOLERANCE_SEC = 60.0
_TAIL_OUT_OF_ORDER_STREAK = 8
_INBOX_ACKED_RETENTION_SEC = 7 * 86400
_NON_WORKER_HEARTBEAT_IDS = frozenset({"fleet", "overseer", "daemon_ctl", "refresher", "hygiene"})

FEED_EVENT_KINDS: frozenset[str] = frozenset(
    {
        "nudge_sent",
        "nudge_hook_fail",
        "nudge_hook_skipped_untrusted",
        "probe_cmd_skipped_untrusted",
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
        "rescue_resolved",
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


def _sanitize_json_value(val: Any, _seen: set[int] | None = None) -> Any:
    """Recursively convert non-finite floats (NaN/Inf) to None for strict RFC-8259 JSON encoding."""
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        seen = _seen if _seen is not None else set()
        oid = id(val)
        if oid in seen:
            return None
        seen.add(oid)
        try:
            out: dict[Any, Any] = {}
            for k, v in val.items():
                if isinstance(k, float) and not math.isfinite(k):
                    ck: Any = str(k)
                else:
                    ck = k
                out[ck] = _sanitize_json_value(v, seen)
            return out
        finally:
            seen.discard(oid)
    if isinstance(val, list):
        seen = _seen if _seen is not None else set()
        oid = id(val)
        if oid in seen:
            return None
        seen.add(oid)
        try:
            return [_sanitize_json_value(item, seen) for item in val]
        finally:
            seen.discard(oid)
    if isinstance(val, tuple):
        seen = _seen if _seen is not None else set()
        oid = id(val)
        if oid in seen:
            return None
        seen.add(oid)
        try:
            return [_sanitize_json_value(item, seen) for item in val]
        finally:
            seen.discard(oid)
    return val


def _truncate_utf8_text(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def _parse_ts_epoch(obj: dict[str, Any]) -> float | None:
    """Extract a finite numeric ts_epoch from a JSONL dict, or None if absent/invalid."""
    raw = obj.get("ts_epoch")
    if raw is None or isinstance(raw, bool):
        return None
    if not isinstance(raw, (int, float, str)):
        return None
    try:
        fv = float(raw)
    except (ValueError, TypeError, OverflowError):
        return None
    if not math.isfinite(fv):
        return None
    return fv


def _write_ephemeral_text(path: Path, text: str) -> None:
    """Atomically replace an ephemeral file (such as heartbeats) without calling os.fsync()."""
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise ValueError(f"Refusing to write ephemeral file through symlink/junction: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise ValueError(f"Refusing to write ephemeral file through symlink/junction: {path}")
    data = text.replace("\r\n", "\n").encode("utf-8")
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:12]}.tmp"
    try:
        with tmp.open("wb") as f:
            f.write(data)
        replace_with_retry(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _rotate_jsonl_locked(path: Path, *, max_bytes: int, backups: int) -> None:
    """Rotate `path` -> `.1` -> ... -> `.{backups}` while the caller holds the sidecar lock."""
    if max_bytes <= 0 or backups <= 0:
        return
    if is_link_or_junction(path):
        raise ValueError(f"Refusing to rotate symlink/junction: {path}")
    if not path.is_file():
        return
    for idx in range(backups, 0, -1):
        src = path.with_name(f"{path.name}.{idx}")
        if is_link_or_junction(src):
            raise ValueError(f"Refusing to rotate through symlink/junction: {src}")
        if idx == backups:
            src.unlink(missing_ok=True)
        elif src.is_file():
            dst = path.with_name(f"{path.name}.{idx + 1}")
            if is_link_or_junction(dst):
                raise ValueError(f"Refusing to rotate through symlink/junction: {dst}")
            replace_with_retry(src, dst)
    dst_first = path.with_name(f"{path.name}.1")
    if is_link_or_junction(dst_first):
        raise ValueError(f"Refusing to rotate through symlink/junction: {dst_first}")
    replace_with_retry(path, dst_first)


def append_jsonl_locked(
    path: Path,
    record: dict[str, Any],
    *,
    max_bytes: int = 0,
    backups: int = 1,
) -> None:
    """Append one strict UTF-8 JSON line under a sidecar OS lock, with optional atomic rotation."""
    p = Path(path)
    if is_link_or_junction(p):
        raise ValueError(f"Refusing to append to symlink/junction: {p}")
    sanitized = _sanitize_json_value(record)
    payload = (json.dumps(sanitized, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    p.parent.mkdir(parents=True, exist_ok=True)
    lock_path = p.with_name(p.name + ".lock")
    with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring JSONL lock: {lock_path}")
        if is_link_or_junction(p):
            raise ValueError(f"Refusing to append to symlink/junction: {p}")
        if max_bytes > 0 and backups > 0 and p.is_file():
            cur_size = p.stat().st_size
            if cur_size > 0 and (cur_size >= max_bytes or cur_size + len(payload) > max_bytes):
                try:
                    _rotate_jsonl_locked(p, max_bytes=max_bytes, backups=backups)
                except OSError:
                    # Windows readers can briefly hold FILE_SHARE_READ-only handles; skip rotation rather than dropping the event.
                    pass
        with p.open("a+b") as f:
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


def append_jsonl(path: Path, obj: dict[str, Any]) -> None:
    """Append one UTF-8 JSON line safely under a sidecar lock, repairing torn trailing lines."""
    append_jsonl_locked(path, obj)


def _maybe_rotate_events(path: Path) -> None:
    p = Path(path)
    if is_link_or_junction(p) or not p.is_file():
        return
    try:
        if p.stat().st_size < _EVENTS_ROTATE_BYTES:
            return
        lock_path = p.with_name(p.name + ".lock")
        with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return
            if p.stat().st_size >= _EVENTS_ROTATE_BYTES:
                _rotate_jsonl_locked(p, max_bytes=_EVENTS_ROTATE_BYTES, backups=_EVENTS_KEEP_ARCHIVES)
    except (OSError, ValueError):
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
    w = normalize_worker_id(worker) if worker else "fleet"
    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 6),
        "worker": w,
        "kind": kind,
    }
    rec.update(fields)
    try:
        append_jsonl_locked(
            cfg.paths.events_file,
            rec,
            max_bytes=_EVENTS_ROTATE_BYTES,
            backups=_EVENTS_KEEP_ARCHIVES,
        )
    except (OSError, ValueError, TypeError):
        pass

    if touch_hb and w and w not in _NON_WORKER_HEARTBEAT_IDS:
        touch_heartbeat(cfg, w, kind=kind, **fields)


def touch_heartbeat(cfg: FleetConfig, worker: str, **meta: Any) -> None:
    w = normalize_worker_id(worker, allow_empty=False)
    hb = cfg.paths.heartbeats_dir / f"{w}.json"
    payload = {"worker": w, "ts": utc_now_iso(), "ts_epoch": round(time.time(), 3)}
    payload.update({k: v for k, v in meta.items() if k not in ("worker", "ts", "ts_epoch")})
    try:
        sanitized = _sanitize_json_value(payload)
        _write_ephemeral_text(hb, json.dumps(sanitized, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        pass


def _tail_jsonl_file(
    path: Path,
    *,
    since_epoch: float = 0.0,
    max_lines: int = 5000,
    strict_gt: bool = False,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Read JSONL dict entries backward from EOF in 64 KiB chunks.

    Returns `(records_oldest_first, hit_boundary)` where `hit_boundary` is True when
    `max_lines` was filled or consecutive timestamps fell strictly below the skew window.
    """
    p = Path(path)
    if max_lines <= 0 or is_link_or_junction(p) or not p.is_file():
        return [], False
    chunk_size = 65536
    collected: list[dict[str, Any]] = []
    below_skew_streak = 0
    hit_boundary = False

    def _consume_line(raw_b: bytes) -> bool:
        nonlocal below_skew_streak, hit_boundary
        raw = raw_b.decode("utf-8", errors="replace").strip()
        if not raw:
            return False
        try:
            obj = json.loads(raw)
        except Exception:
            return False
        if not isinstance(obj, dict):
            return False
        if since_epoch > 0.0:
            ts_e = _parse_ts_epoch(obj)
            if ts_e is None:
                return False
            out_of_window = (ts_e <= since_epoch) if strict_gt else (ts_e < since_epoch)
            if out_of_window:
                if ts_e < since_epoch - _TAIL_SKEW_TOLERANCE_SEC:
                    below_skew_streak += 1
                    if below_skew_streak >= _TAIL_OUT_OF_ORDER_STREAK:
                        hit_boundary = True
                        return True
                return False
            below_skew_streak = 0
        if predicate is not None and not predicate(obj):
            return False
        collected.append(obj)
        if len(collected) >= max_lines:
            hit_boundary = True
            return True
        return False

    try:
        with p.open("rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            carry = b""
            stop = False
            while pos > 0 and not stop:
                read_sz = min(chunk_size, pos)
                pos -= read_sz
                f.seek(pos, os.SEEK_SET)
                buf = f.read(read_sz) + carry
                lines = buf.split(b"\n")
                carry = lines[0]
                for raw_b in reversed(lines[1:]):
                    if _consume_line(raw_b):
                        stop = True
                        break
            if not stop and carry.strip():
                _consume_line(carry)
    except OSError:
        return [], False
    collected.reverse()
    return collected, hit_boundary


def _read_jsonl_rotated_impl(
    path: Path,
    *,
    max_lines: int = 2000,
    since_epoch: float = 0.0,
    strict_gt: bool = False,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    max_archives: int = _MAX_ROTATED_ARCHIVES_SCAN,
) -> list[dict[str, Any]]:
    p = Path(path)
    if max_lines <= 0 or is_link_or_junction(p):
        return []
    candidates: list[Path] = [p]
    for idx in range(1, max(0, max_archives) + 1):
        arch = p.with_name(f"{p.name}.{idx}")
        if is_link_or_junction(arch):
            continue
        if not arch.is_file():
            break
        candidates.append(arch)

    chunks_newest_first: list[list[dict[str, Any]]] = []
    remaining = max_lines
    for cand in candidates:
        if remaining <= 0:
            break
        part, hit_boundary = _tail_jsonl_file(
            cand,
            since_epoch=since_epoch,
            max_lines=remaining,
            strict_gt=strict_gt,
            predicate=predicate,
        )
        if part:
            chunks_newest_first.append(part)
            remaining -= len(part)
        if hit_boundary or remaining <= 0:
            break

    out: list[dict[str, Any]] = []
    for part in reversed(chunks_newest_first):
        out.extend(part)
    return out


def read_jsonl_rotated(
    path: Path,
    *,
    max_lines: int = 2000,
    since_epoch: float = 0.0,
) -> list[dict[str, Any]]:
    """Read recent dict records across rotated JSONL generations (`.1` .. `.N` then `path`)."""
    return _read_jsonl_rotated_impl(
        path,
        max_lines=max_lines,
        since_epoch=since_epoch,
    )


def _tail_lines_from_eof(path: Path, *, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    """Read JSONL entries backward from EOF in 64 KiB chunks to bound RAM on multi-week logs."""
    records, _ = _tail_jsonl_file(path, since_epoch=since_epoch, max_lines=max_lines)
    return records


def read_events(cfg: FleetConfig, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    """Read recent telemetry events across current and rotated archive logs."""
    return _read_jsonl_rotated_impl(
        cfg.paths.events_file,
        since_epoch=since_epoch,
        max_lines=max_lines,
        max_archives=_EVENTS_KEEP_ARCHIVES,
    )


def _worker_inbox_dirs(cfg: FleetConfig, w: str) -> tuple[Path, Path]:
    base = cfg.paths.inbox_dir / w
    return base / "new", base / "acked"


def _maildir_has_link(cfg: FleetConfig, w: str) -> bool:
    base = cfg.paths.inbox_dir / w
    for d in (cfg.paths.inbox_dir, base, base / "new", base / "acked", base / "quarantine", base / "tmp"):
        if is_link_or_junction(d):
            return True
    return False


def _quarantine_maildir_file(fp: Path, quarantine_dir: Path) -> bool:
    """Move a corrupt or unparseable Maildir message out of `new/` into `quarantine/*.corrupt`."""
    if is_link_or_junction(fp) or is_link_or_junction(quarantine_dir):
        return False
    try:
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(quarantine_dir):
            return False
        dst = quarantine_dir / f"{fp.name}.corrupt"
        if dst.exists() or is_link_or_junction(dst):
            dst = quarantine_dir / f"{fp.name}.{uuid.uuid4().hex[:6]}.corrupt"
        replace_with_retry(fp, dst)
        print(f"[warn] Quarantined corrupt inbox message: {fp.name}", file=sys.stderr)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def _is_paused_flag_active(cfg: FleetConfig) -> bool:
    for flag in (
        cfg.paths.project_paused_flag,
        cfg.paths.paused_flag,
        cfg.paths.blocked_external_flag,
    ):
        try:
            if flag.is_file():
                return True
        except OSError:
            continue
    return False


def post_inbox_message(
    cfg: FleetConfig,
    worker: str,
    message: str,
    sender: str = "overseer",
    severity: str = "info",
) -> dict[str, Any]:
    """Deliver a harness-agnostic nudge atomically to a worker's Maildir inbox (and optional safe argv hook)."""
    w = normalize_worker_id(worker, allow_empty=False)
    if _maildir_has_link(cfg, w):
        raise ValueError(f"Refusing to write Maildir inbox through symlink/junction for worker {w!r}")
    new_dir, _ = _worker_inbox_dirs(cfg, w)
    new_dir.mkdir(parents=True, exist_ok=True)
    if _maildir_has_link(cfg, w):
        raise ValueError(f"Refusing to write Maildir inbox through symlink/junction for worker {w!r}")
    msg_id = f"{int(time.time() * 1000)}_{os.getpid()}_{uuid.uuid4().hex[:6]}"
    msg_path = new_dir / f"{msg_id}.json"
    if is_link_or_junction(msg_path):
        raise ValueError(f"Refusing to write Maildir message through symlink/junction: {msg_path}")
    rec = {
        "id": msg_id,
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 3),
        "sender": sender,
        "worker": w,
        "severity": severity,
        "message": message.strip(),
        "acked": False,
    }
    atomic_write_text(msg_path, json.dumps(_sanitize_json_value(rec), separators=(",", ":"), allow_nan=False) + "\n")
    try:
        event_actor = normalize_worker_id(sender) if (sender or "").strip() else "overseer"
    except ValueError:
        event_actor = "overseer"
    log_event(cfg, event_actor, "nudge_sent", touch_hb=False, target_worker=w, severity=severity, msg_id=msg_id)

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
        log_event(cfg, event_actor, "nudge_hook_fail", touch_hb=False, reason="deprecated_nudge_command_template")
        return rec

    if isinstance(argv_raw, list) and argv_raw:
        if _is_paused_flag_active(cfg):
            return rec
        if not is_workspace_trusted_for_plugins(cfg.paths.root):
            print(
                f"[warn] Skipping overseer.nudge_command_argv in untrusted workspace "
                f"({cfg.paths.root}); trust workspace plugins to enable workspace hooks.",
                file=sys.stderr,
            )
            log_event(
                cfg,
                event_actor,
                "nudge_hook_skipped_untrusted",
                touch_hb=False,
                target_worker=w,
                reason="untrusted_workspace",
            )
            rec["nudge_hook_skipped"] = "untrusted_workspace"
            return rec
        argv = [str(a) for a in argv_raw]
        env = os.environ.copy()
        env["LTS_WORKER"] = w
        env["LTS_SEVERITY"] = severity
        env["LTS_MESSAGE"] = message.strip()
        try:
            proc = run_managed_subprocess(
                argv,
                cwd=str(cfg.paths.root) if cfg.paths.root.is_dir() else None,
                env=env,
                timeout=15.0,
            )
            if proc.timed_out:
                err_tail = "timeout after 15s"
                print(f"[warn] overseer.nudge_command_argv {err_tail}", file=sys.stderr)
                log_event(
                    cfg,
                    event_actor,
                    "nudge_hook_fail",
                    touch_hb=False,
                    target_worker=w,
                    error=err_tail,
                )
            elif proc.returncode != 0:
                err_tail = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()[:200]
                print(f"[warn] overseer.nudge_command_argv exited {proc.returncode}: {err_tail}", file=sys.stderr)
                log_event(
                    cfg,
                    event_actor,
                    "nudge_hook_fail",
                    touch_hb=False,
                    rc=proc.returncode,
                    target_worker=w,
                    error=err_tail,
                )
        except Exception as exc:
            print(f"[warn] overseer.nudge_command_argv failed: {exc}", file=sys.stderr)
            log_event(cfg, event_actor, "nudge_hook_fail", touch_hb=False, target_worker=w, error=str(exc)[:200])
    return rec


def _read_legacy_jsonl_inbox(cfg: FleetConfig, w: str, unread_only: bool) -> list[dict[str, Any]]:
    legacy = cfg.paths.inbox_dir / f"{w}.jsonl"
    if is_link_or_junction(cfg.paths.inbox_dir) or is_link_or_junction(legacy) or not legacy.is_file():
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
            if not isinstance(obj, dict):
                continue
            if unread_only and obj.get("acked"):
                continue
            out.append(obj)
    except OSError:
        return []
    return out


def read_inbox(cfg: FleetConfig, worker: str, unread_only: bool = True) -> list[dict[str, Any]]:
    w = normalize_worker_id(worker, allow_empty=False)
    if _maildir_has_link(cfg, w):
        return []
    new_dir, acked_dir = _worker_inbox_dirs(cfg, w)
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    acked_stems: set[str] = set()
    if acked_dir.is_dir():
        for afp in acked_dir.glob("*.json"):
            if not is_link_or_junction(afp):
                acked_stems.add(afp.stem)

    # Scan acked/ before new/ when reading all messages so acked state wins on crash duplicates
    dirs = [new_dir] if unread_only else [acked_dir, new_dir]
    for d in dirs:
        if not d.is_dir() or is_link_or_junction(d):
            continue
        is_acked_dir = d == acked_dir
        for fp in sorted(d.glob("*.json")):
            if is_link_or_junction(fp):
                continue
            if unread_only and fp.stem in acked_stems:
                continue
            try:
                obj = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            if is_acked_dir:
                obj["acked"] = True
            if unread_only and obj.get("acked"):
                continue
            raw_id = obj.get("id")
            mid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else fp.stem
            if mid in seen_ids:
                continue
            seen_ids.add(mid)
            items.append(obj)
    # Seamless backward-compatible read for any legacy `<w>.jsonl` messages
    for obj in _read_legacy_jsonl_inbox(cfg, w, unread_only=unread_only):
        raw_id = obj.get("id")
        mid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else ""
        if mid and mid in seen_ids:
            continue
        if mid:
            seen_ids.add(mid)
        items.append(obj)
    items.sort(
        key=lambda m: (
            m.get("ts") if isinstance(m.get("ts"), str) else "",
            m.get("id") if isinstance(m.get("id"), str) else "",
        )
    )
    return items


def ack_inbox(cfg: FleetConfig, worker: str, msg_ids: list[str] | None = None) -> int:
    """Atomically acknowledge unread Maildir messages (quarantining corrupt entries) without duplicates."""
    w = normalize_worker_id(worker, allow_empty=False)
    if _maildir_has_link(cfg, w):
        return 0
    base = cfg.paths.inbox_dir / w
    new_dir, acked_dir = _worker_inbox_dirs(cfg, w)
    quarantine_dir = base / "quarantine"
    has_id_filter = bool(msg_ids)
    id_set = {m.strip() for m in (msg_ids or []) if isinstance(m, str) and m.strip()}
    acked = 0

    if new_dir.is_dir():
        lock_path = base / ".inbox.lock"
        if is_link_or_junction(lock_path):
            return 0
        try:
            with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
                if not have_lock or _maildir_has_link(cfg, w):
                    return 0
                acked_dir.mkdir(parents=True, exist_ok=True)
                if is_link_or_junction(acked_dir):
                    return 0
                for fp in sorted(new_dir.glob("*.json")):
                    if is_link_or_junction(fp):
                        continue
                    try:
                        raw_text = fp.read_text(encoding="utf-8")
                        obj = json.loads(raw_text)
                    except FileNotFoundError:
                        continue
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                        _quarantine_maildir_file(fp, quarantine_dir)
                        continue
                    except OSError:
                        continue
                    if not isinstance(obj, dict):
                        _quarantine_maildir_file(fp, quarantine_dir)
                        continue
                    raw_id = obj.get("id")
                    mid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else fp.stem
                    if has_id_filter and mid not in id_set:
                        continue
                    dst = acked_dir / fp.name
                    if is_link_or_junction(dst):
                        continue
                    if dst.exists():
                        # Clean up any leftover duplicate from a prior interrupted move without double-counting
                        try:
                            fp.unlink(missing_ok=True)
                        except OSError:
                            pass
                        continue
                    try:
                        replace_with_retry(fp, dst)
                    except FileNotFoundError:
                        continue
                    except OSError:
                        continue
                    acked += 1
                    obj["acked"] = True
                    obj["acked_ts"] = utc_now_iso()
                    try:
                        atomic_write_text(
                            dst,
                            json.dumps(_sanitize_json_value(obj), separators=(",", ":"), allow_nan=False) + "\n",
                        )
                    except OSError:
                        pass

                # Prune acked messages older than retention window to bound directory size
                cutoff = time.time() - _INBOX_ACKED_RETENTION_SEC
                for old_fp in acked_dir.glob("*.json"):
                    if is_link_or_junction(old_fp):
                        continue
                    try:
                        if old_fp.stat().st_mtime < cutoff:
                            old_fp.unlink(missing_ok=True)
                    except OSError:
                        pass
        except (OSError, ValueError):
            return acked

    # Migrate any legacy `<w>.jsonl` rows under a sidecar lock while preserving unparseable lines verbatim
    legacy = cfg.paths.inbox_dir / f"{w}.jsonl"
    if not is_link_or_junction(cfg.paths.inbox_dir) and not is_link_or_junction(legacy) and legacy.is_file():
        legacy_lock = legacy.with_name(legacy.name + ".lock")
        if not is_link_or_junction(legacy_lock):
            try:
                with file_lock(legacy_lock, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
                    if have_lock and not is_link_or_junction(legacy) and legacy.is_file():
                        out_lines: list[str] = []
                        changed = False
                        for line in legacy.read_text(encoding="utf-8", errors="replace").splitlines():
                            if not line.strip():
                                continue
                            try:
                                obj = json.loads(line)
                            except Exception:
                                out_lines.append(line + "\n")
                                continue
                            if not isinstance(obj, dict):
                                out_lines.append(line + "\n")
                                continue
                            raw_id = obj.get("id")
                            mid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else ""
                            if not obj.get("acked") and (not has_id_filter or (mid and mid in id_set)):
                                obj["acked"] = True
                                obj["acked_ts"] = utc_now_iso()
                                acked += 1
                                changed = True
                                out_lines.append(
                                    json.dumps(_sanitize_json_value(obj), separators=(",", ":"), allow_nan=False) + "\n"
                                )
                            else:
                                out_lines.append(line + "\n")
                        if changed:
                            atomic_write_text(legacy, "".join(out_lines))
            except (OSError, ValueError):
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
    """Publish a bounded, redacted cross-harness advisory to rotated claims/armada_bus.jsonl."""
    clean_source = _truncate_utf8_text(
        redact_text_secrets(str(source_harness or "fleet").strip().lower()),
        _BUS_MAX_META_BYTES,
    )
    clean_event_type = _truncate_utf8_text(
        redact_text_secrets(str(event_type or "advisory").strip().upper()),
        _BUS_MAX_META_BYTES,
    )
    clean_summary = _truncate_utf8_text(
        redact_text_secrets(str(summary or "").strip()),
        _BUS_MAX_SUMMARY_BYTES,
    )
    raw_payload = payload if isinstance(payload, dict) else {}
    clean_payload = redact_mapping(_sanitize_json_value(raw_payload))
    encoded_payload = json.dumps(clean_payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded_payload) > _BUS_MAX_PAYLOAD_BYTES:
        clean_payload = {
            "_truncated": True,
            "_original_bytes": len(encoded_payload),
            "preview": _truncate_utf8_text(
                encoded_payload.decode("utf-8", errors="replace"),
                min(1024, _BUS_MAX_PAYLOAD_BYTES // 4),
            ),
        }

    rec: dict[str, Any] = {
        "id": uuid.uuid4().hex[:12],
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 6),
        "source_harness": clean_source,
        "event_type": clean_event_type,
        "summary": clean_summary,
        "payload": clean_payload,
    }
    append_jsonl_locked(
        cfg.paths.armada_bus_file,
        rec,
        max_bytes=_BUS_ROTATE_BYTES,
        backups=_BUS_KEEP_ARCHIVES,
    )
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
    """Read recent cross-harness bus events via bounded EOF tail reading across rotated logs."""
    allowed = {str(t).upper() for t in event_types} if event_types else None

    def _matches(obj: dict[str, Any]) -> bool:
        if allowed is not None:
            et = obj.get("event_type")
            if not isinstance(et, str) or et.upper() not in allowed:
                return False
        return True

    max_lines = limit if limit > 0 else 10000
    return _read_jsonl_rotated_impl(
        cfg.paths.armada_bus_file,
        max_lines=max_lines,
        since_epoch=since_epoch,
        strict_gt=True,
        predicate=_matches if allowed is not None else None,
        max_archives=_BUS_KEEP_ARCHIVES,
    )


def rotate_events_if_needed(cfg: FleetConfig) -> bool:
    """Rotate claims/events.jsonl under its sidecar lock if at/above `_EVENTS_ROTATE_BYTES`."""
    p = cfg.paths.events_file
    if is_link_or_junction(p) or not p.is_file():
        return False
    try:
        if p.stat().st_size < _EVENTS_ROTATE_BYTES:
            return False
        lock_path = p.with_name(p.name + ".lock")
        if is_link_or_junction(lock_path):
            return False
        with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return False
            if p.stat().st_size >= _EVENTS_ROTATE_BYTES:
                _rotate_jsonl_locked(p, max_bytes=_EVENTS_ROTATE_BYTES, backups=_EVENTS_KEEP_ARCHIVES)
                return True
    except (OSError, ValueError):
        pass
    return False


def compact_armada_bus(
    cfg: FleetConfig,
    *,
    max_age_hours: float = 12.0,
    dry_ttl_hours: float = 2.0,
    max_lines: int = 300,
    now: float | None = None,
) -> dict[str, int]:
    """Age out stale POOL_DRY/QUEUE_EXHAUSTED advisories (2h TTL) and old bus rows atomically."""
    p = cfg.paths.armada_bus_file
    empty = {"before": 0, "after": 0, "dropped": 0}
    if is_link_or_junction(p) or not p.is_file():
        return empty
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return empty
    cur_now = time.time() if now is None else float(now)
    dry_cutoff = cur_now - max(0.0, float(dry_ttl_hours)) * 3600.0
    max_cutoff = cur_now - max(0.0, float(max_age_hours)) * 3600.0
    try:
        with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock or is_link_or_junction(p) or not p.is_file():
                return empty
            raw_lines = [ln for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            n_before = len(raw_lines)
            kept: list[str] = []
            for ln in raw_lines:
                try:
                    obj = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                et = str(obj.get("event_type") or "").upper()
                ep = obj.get("ts_epoch")
                if not (isinstance(ep, (int, float)) and not isinstance(ep, bool) and math.isfinite(ep)):
                    ts_s = str(obj.get("ts") or "").strip()
                    try:
                        ep = datetime.fromisoformat(ts_s.replace("Z", "+00:00")).timestamp() if ts_s else cur_now
                    except ValueError:
                        ep = cur_now
                ep_f = float(ep)
                if et in ("POOL_DRY", "QUEUE_EXHAUSTED"):
                    if ep_f < dry_cutoff:
                        continue
                elif ep_f < max_cutoff:
                    continue
                kept.append(ln)
            if max_lines > 0 and len(kept) > max_lines:
                kept = kept[-max_lines:]
            n_after = len(kept)
            if n_after < n_before:
                atomic_write_text(p, ("\n".join(kept) + "\n") if kept else "")
            return {"before": n_before, "after": n_after, "dropped": n_before - n_after}
    except (OSError, ValueError):
        return empty
