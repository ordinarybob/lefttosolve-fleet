"""Harness-agnostic event ledger (locked, rotated & tail-read), heartbeats, and Maildir-atomic file inbox."""
from __future__ import annotations

import json
import math
import os
import re
import stat
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable

from .config import (
    FleetConfig,
    atomic_write_bytes,
    atomic_write_text,
    build_clean_subprocess_env,
    file_lock,
    is_link_or_junction,
    normalize_worker_id,
    redact_mapping,
    redact_text_secrets,
    replace_with_retry,
)
from .resources import pid_is_alive, run_managed_subprocess

_EVENTS_ROTATE_BYTES = 4 * 1024 * 1024  # 4 MiB
_EVENTS_KEEP_ARCHIVES = 3
_EVENTS_MAX_PAYLOAD_BYTES = 64 * 1024
_HEARTBEAT_MAX_PAYLOAD_BYTES = 64 * 1024
_MAX_ENV_MESSAGE_BYTES = 16 * 1024
_MAX_INBOX_SENDER_CHARS = 120
_BUS_ROTATE_BYTES = 512 * 1024  # 512 KiB
_BUS_KEEP_ARCHIVES = 1
_BUS_MAX_SUMMARY_BYTES = 1024
_BUS_MAX_PAYLOAD_BYTES = 12 * 1024  # Keep serialized bus rows comfortably under 16 KiB
_BUS_MAX_META_BYTES = 64
_JSONL_LOCK_TIMEOUT_SEC = 5.0
_ROTATE_REPLACE_ATTEMPTS = 3
_ROTATE_REPLACE_BASE_SLEEP_SEC = 0.01
_ROTATE_MAX_RETRY_BUDGET_SEC = 0.5
_ORPHAN_ROT_TMP_STALE_SEC = 300.0
_ROT_TMP_PID_RE = re.compile(r"^(.+)\.(\d+)\.([0-9A-Za-z_-]+)$")
_ROT_TMP_JSONL_RE = re.compile(r"^(.+\.jsonl)(?:\..+)?$")
_ROT_TMP_UNPARSED_RE = re.compile(r"^(.+)\.([^.]+)\.([0-9A-Za-z_-]+)$")
_MAX_ROTATED_ARCHIVES_SCAN = 10
_TAIL_SKEW_TOLERANCE_SEC = 60.0
# Allow moderate out-of-order bursts (e.g. NTP adjustments or cross-host clock drift) before halting backward tail scan.
_TAIL_OUT_OF_ORDER_STREAK = 64
_INBOX_ACKED_RETENTION_SEC = 7 * 86400
_INBOX_CACHE_LOCK = threading.Lock()
_INBOX_FILE_CACHE_MAX = 2048
_INBOX_FILE_CACHE: dict[str, tuple[int, int, dict[str, Any] | None]] = {}
_UNIX_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_REPARSE_POINT_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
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


def _epoch_to_utc_iso(ts_epoch: float) -> str:
    return datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc_epoch(raw_ts: Any) -> float | None:
    """Parse an ISO-8601 timestamp into UTC epoch seconds (Python 3.10+ safe, naive treated as UTC)."""
    if not isinstance(raw_ts, str):
        return None
    s = raw_ts.strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    if "." in s:
        # Normalize arbitrary fractional-second widths so Python 3.10 fromisoformat accepts them.
        head, tail = s.split(".", 1)
        frac_end = 0
        while frac_end < len(tail) and tail[frac_end].isdigit():
            frac_end += 1
        frac = tail[:frac_end]
        rest = tail[frac_end:]
        if frac:
            frac = (frac + "000000")[:6]
            s = f"{head}.{frac}{rest}"
        else:
            s = f"{head}{rest}"
    try:
        dt = datetime.fromisoformat(s)
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        # Subtracting epoch avoids platform-specific datetime.timestamp() errors on pre-1970 dates.
        return float((dt - _UNIX_EPOCH_UTC).total_seconds())
    except (OverflowError, OSError, ValueError):
        return None


def _open_reg_nofollow_nonblock(path: Path) -> BinaryIO:
    """Open an existing regular file without following symlinks/junctions or blocking on FIFOs."""
    p = Path(path)
    if is_link_or_junction(p.parent) or is_link_or_junction(p):
        raise OSError(f"Refusing to open symlink/junction path: {p}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing to open non-regular file: {p}")
        return os.fdopen(fd, "rb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _open_jsonl_append_nofollow(path: Path) -> BinaryIO:
    """Open or create a regular JSONL file for binary append without following symlinks or blocking on FIFOs."""
    p = Path(path)
    if is_link_or_junction(p.parent) or is_link_or_junction(p):
        raise OSError(f"Refusing to open symlink/junction path: {p}")
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | os.O_APPEND
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(str(p), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing to open non-regular file: {p}")
        return os.fdopen(fd, "a+b")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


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
    """Rotate `path` -> `.1` -> ... -> `.{backups}` archive-first while the caller holds the sidecar lock."""
    p = Path(path)
    if max_bytes <= 0 or backups <= 0:
        return
    if is_link_or_junction(p.parent) or is_link_or_junction(p):
        raise ValueError(f"Refusing to rotate symlink/junction: {p}")
    if not p.is_file():
        return
    for idx in range(1, backups + 1):
        arch = p.with_name(f"{p.name}.{idx}")
        if is_link_or_junction(arch):
            raise ValueError(f"Refusing to rotate through symlink/junction: {arch}")

    deadline = time.monotonic() + _ROTATE_MAX_RETRY_BUDGET_SEC

    def _bounded_replace(src: Path, dst: Path) -> None:
        if time.monotonic() >= deadline:
            replace_with_retry(src, dst, attempts=1, base_sleep_sec=0.0)
        else:
            replace_with_retry(
                src,
                dst,
                attempts=_ROTATE_REPLACE_ATTEMPTS,
                base_sleep_sec=_ROTATE_REPLACE_BASE_SLEEP_SEC,
            )

    dst_first = p.with_name(f"{p.name}.1")
    if backups <= 1:
        _bounded_replace(p, dst_first)
        return

    # Shift existing archives oldest-to-newest up to the lowest vacant slot (or `.{backups}`)
    # BEFORE renaming the live file to `.1` last. Any crash or Windows sharing violation
    # mid-shift leaves the live JSONL file untouched at its real path with no hidden temp files.
    first_free = backups
    for idx in range(1, backups + 1):
        arch = p.with_name(f"{p.name}.{idx}")
        if not arch.exists():
            first_free = idx
            break

    for idx in range(first_free - 1, 0, -1):
        src = p.with_name(f"{p.name}.{idx}")
        if src.is_file():
            dst = p.with_name(f"{p.name}.{idx + 1}")
            _bounded_replace(src, dst)

    _bounded_replace(p, dst_first)


def _parse_orphaned_rotation_temp_name(name: str) -> tuple[str, str, int | None] | None:
    """Parse legacy `.name.<pid>.<nonce>.(rot|old).tmp` filenames into `(kind, target_name, pid)`."""
    if not name.startswith("."):
        return None
    if name.endswith(".rot.tmp"):
        kind = "rot"
        stem = name[1 : -len(".rot.tmp")]
    elif name.endswith(".old.tmp"):
        kind = "old"
        stem = name[1 : -len(".old.tmp")]
    else:
        return None

    pid: int | None = None
    m = _ROT_TMP_PID_RE.match(stem)
    if m is not None:
        target_name = m.group(1)
        try:
            parsed_pid = int(m.group(2))
            pid = parsed_pid if parsed_pid > 0 else None
        except ValueError:
            pid = None
    else:
        m_jsonl = _ROT_TMP_JSONL_RE.match(stem)
        if m_jsonl is not None:
            target_name = m_jsonl.group(1)
        else:
            m_unparsed = _ROT_TMP_UNPARSED_RE.match(stem)
            target_name = m_unparsed.group(1) if m_unparsed is not None else stem

    return kind, target_name, pid


def _is_safe_rotation_target_name(target_name: str) -> bool:
    if not target_name or target_name in (".", "..") or target_name.startswith("."):
        return False
    if "/" in target_name or "\\" in target_name or "\x00" in target_name:
        return False
    if os.sep in target_name or (os.altsep and os.altsep in target_name):
        return False
    return Path(target_name).name == target_name


def _read_non_empty_lines_nofollow(path: Path) -> list[bytes]:
    """Read non-empty newline-terminated byte lines from a regular file without following symlinks."""
    lines: list[bytes] = []
    with _open_reg_nofollow_nonblock(path) as rf:
        for raw_line in rf:
            cleaned = raw_line.rstrip(b"\r\n")
            if cleaned.strip():
                lines.append(cleaned + b"\n")
    return lines


def recover_orphaned_jsonl_rotation_temps(
    directory: Path,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Recover dead-PID `.rot.tmp` files and clean dead-PID `.old.tmp` files in `directory`."""
    result: dict[str, Any] = {
        "recovered": [],
        "removed_old": [],
        "skipped_live": [],
        "warnings": [],
    }
    base_dir = Path(directory)
    if is_link_or_junction(base_dir):
        result["warnings"].append(f"Refusing to scan symlink/junction directory: {base_dir}")
        return result
    if not base_dir.is_dir():
        return result

    now = time.time()
    rot_groups: dict[str, list[tuple[int, int, str, Path]]] = {}
    old_candidates: list[tuple[str, Path]] = []

    try:
        with os.scandir(base_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as exc:
        result["warnings"].append(f"Could not scan directory {base_dir}: {exc}")
        return result

    for entry in entries:
        parsed = _parse_orphaned_rotation_temp_name(entry.name)
        if parsed is None:
            continue
        kind, target_name, pid = parsed
        tmp_path = base_dir / entry.name
        if is_link_or_junction(tmp_path):
            result["warnings"].append(f"Skipped symlink/junction rotation temp: {entry.name}")
            continue
        try:
            st = os.lstat(str(tmp_path))
        except FileNotFoundError:
            continue
        except OSError as exc:
            result["warnings"].append(f"Could not inspect {entry.name}: {exc}")
            continue
        if not stat.S_ISREG(st.st_mode):
            result["warnings"].append(f"Skipped non-regular rotation temp: {entry.name}")
            continue

        if pid is not None:
            if pid_is_alive(pid):
                result["skipped_live"].append(f"{entry.name} (pid={pid})")
                continue
        else:
            age_sec = now - float(st.st_mtime)
            if age_sec <= _ORPHAN_ROT_TMP_STALE_SEC:
                result["skipped_live"].append(f"{entry.name} (age={max(0, int(age_sec))}s)")
                continue

        if kind == "old":
            old_candidates.append((entry.name, tmp_path))
            continue

        if not _is_safe_rotation_target_name(target_name):
            result["warnings"].append(f"Skipped rotation temp with unsafe target name: {entry.name}")
            continue
        rot_groups.setdefault(target_name, []).append((st.st_mtime_ns, st.st_size, entry.name, tmp_path))

    for name, tmp_path in old_candidates:
        if dry_run:
            result["removed_old"].append(f"Would remove orphaned {name}")
            continue
        if is_link_or_junction(base_dir) or is_link_or_junction(tmp_path):
            result["warnings"].append(f"Skipped symlink/junction rotation temp: {name}")
            continue
        try:
            st = os.lstat(str(tmp_path))
            if not stat.S_ISREG(st.st_mode):
                result["warnings"].append(f"Skipped non-regular rotation temp: {name}")
                continue
            tmp_path.unlink()
            result["removed_old"].append(f"Removed orphaned {name}")
        except FileNotFoundError:
            continue
        except OSError as exc:
            result["warnings"].append(f"Could not remove orphaned {name}: {exc}")

    for target_name, items in sorted(rot_groups.items()):
        items.sort(key=lambda item: (item[0], item[2]))
        target_path = base_dir / target_name
        arch1_path = base_dir / f"{target_name}.1"
        lock_path = base_dir / f"{target_name}.lock"

        if is_link_or_junction(target_path) or is_link_or_junction(lock_path):
            for _mt, _sz, name, _tp in items:
                result["warnings"].append(
                    f"Refusing to recover {name}: symlink/junction at {target_name} or {lock_path.name}"
                )
            continue

        if dry_run:
            target_exists = target_path.exists()
            if target_exists and not target_path.is_file():
                for _mt, _sz, name, _tp in items:
                    result["warnings"].append(
                        f"Refusing to recover {name}: target {target_name} is not a regular file"
                    )
                continue
            arch1_exists = is_link_or_junction(arch1_path) or arch1_path.exists()
            pending = list(items)
            if not target_exists and pending:
                _mt, _sz, newest_name, _newest_path = pending.pop()
                result["recovered"].append(f"Would restore {newest_name} -> {target_name}")
                target_exists = True
            for _mt, sz, name, tmp_path in pending:
                if sz == 0:
                    result["recovered"].append(f"Would remove empty {name} ({target_name} intact)")
                elif not arch1_exists:
                    result["recovered"].append(f"Would move {name} -> {arch1_path.name}")
                    arch1_exists = True
                else:
                    try:
                        lines = _read_non_empty_lines_nofollow(tmp_path)
                    except OSError as exc:
                        result["warnings"].append(f"Could not read {name}: {exc}")
                        continue
                    if not lines:
                        result["recovered"].append(f"Would remove empty {name} ({target_name} intact)")
                    else:
                        result["recovered"].append(
                            f"Would append {len(lines)} line(s) from {name} -> {target_name}"
                        )
            continue

        try:
            with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
                if not have_lock:
                    for _mt, _sz, name, _tp in items:
                        result["warnings"].append(
                            f"Timed out acquiring lock {lock_path.name} to recover {name}"
                        )
                    continue
                if is_link_or_junction(base_dir) or is_link_or_junction(target_path):
                    for _mt, _sz, name, _tp in items:
                        result["warnings"].append(
                            f"Refusing to recover {name}: symlink/junction at {target_name}"
                        )
                    continue
                if target_path.exists() and not target_path.is_file():
                    for _mt, _sz, name, _tp in items:
                        result["warnings"].append(
                            f"Refusing to recover {name}: target {target_name} is not a regular file"
                        )
                    continue

                live_items: list[tuple[int, int, str, Path]] = []
                for mt, _sz, name, tmp_path in items:
                    if is_link_or_junction(tmp_path):
                        result["warnings"].append(f"Skipped symlink/junction rotation temp: {name}")
                        continue
                    try:
                        st = os.lstat(str(tmp_path))
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        result["warnings"].append(f"Could not inspect {name}: {exc}")
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        result["warnings"].append(f"Skipped non-regular rotation temp: {name}")
                        continue
                    live_items.append((mt, st.st_size, name, tmp_path))

                if not live_items:
                    continue

                if not target_path.exists():
                    _mt, _sz, newest_name, newest_path = live_items.pop()
                    try:
                        replace_with_retry(
                            newest_path,
                            target_path,
                            attempts=_ROTATE_REPLACE_ATTEMPTS,
                            base_sleep_sec=_ROTATE_REPLACE_BASE_SLEEP_SEC,
                        )
                        result["recovered"].append(f"Restored {newest_name} -> {target_name}")
                    except OSError as exc:
                        result["warnings"].append(
                            f"Could not restore {newest_name} -> {target_name}: {exc}"
                        )
                        continue

                for _mt, sz, name, tmp_path in live_items:
                    if sz == 0:
                        try:
                            tmp_path.unlink(missing_ok=True)
                            result["recovered"].append(f"Removed empty {name} ({target_name} intact)")
                        except OSError as exc:
                            result["warnings"].append(f"Could not remove empty {name}: {exc}")
                        continue

                    if not is_link_or_junction(arch1_path) and not arch1_path.exists():
                        try:
                            replace_with_retry(
                                tmp_path,
                                arch1_path,
                                attempts=_ROTATE_REPLACE_ATTEMPTS,
                                base_sleep_sec=_ROTATE_REPLACE_BASE_SLEEP_SEC,
                            )
                            result["recovered"].append(f"Moved {name} -> {arch1_path.name}")
                            continue
                        except OSError as exc:
                            result["warnings"].append(
                                f"Could not move {name} -> {arch1_path.name} ({exc}); falling back to append"
                            )

                    try:
                        lines = _read_non_empty_lines_nofollow(tmp_path)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        result["warnings"].append(f"Could not read {name}: {exc}")
                        continue

                    if not lines:
                        try:
                            tmp_path.unlink(missing_ok=True)
                            result["recovered"].append(f"Removed empty {name} ({target_name} intact)")
                        except OSError as exc:
                            result["warnings"].append(f"Could not remove empty {name}: {exc}")
                        continue

                    try:
                        with _open_jsonl_append_nofollow(target_path) as wf:
                            wf.seek(0, os.SEEK_END)
                            size = wf.tell()
                            if size > 0:
                                wf.seek(size - 1, os.SEEK_SET)
                                if wf.read(1) != b"\n":
                                    wf.write(b"\n")
                                wf.seek(0, os.SEEK_END)
                            wf.writelines(lines)
                            wf.flush()
                    except OSError as exc:
                        result["warnings"].append(
                            f"Could not append {name} -> {target_name}: {exc}"
                        )
                        continue

                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError as exc:
                        result["warnings"].append(
                            f"Appended {name} -> {target_name} but could not unlink {name}: {exc}"
                        )
                    result["recovered"].append(
                        f"Appended {len(lines)} line(s) from {name} -> {target_name}"
                    )
        except (OSError, ValueError) as exc:
            for _mt, _sz, name, _tp in items:
                result["warnings"].append(f"Failed recovering {name}: {exc}")

    return result


def append_jsonl_locked(
    path: Path,
    record: dict[str, Any],
    *,
    max_bytes: int = 0,
    backups: int = 1,
) -> None:
    """Append one strict UTF-8 JSON line under a sidecar OS lock, with optional atomic rotation."""
    p = Path(path)
    if is_link_or_junction(p.parent) or is_link_or_junction(p):
        raise ValueError(f"Refusing to append to symlink/junction: {p}")
    sanitized = _sanitize_json_value(record)
    payload = (json.dumps(sanitized, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    p.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(p.parent) or is_link_or_junction(p):
        raise ValueError(f"Refusing to append to symlink/junction: {p}")
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        raise ValueError(f"Refusing to lock symlink/junction: {lock_path}")
    with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring JSONL lock: {lock_path}")
        if is_link_or_junction(p.parent) or is_link_or_junction(p):
            raise ValueError(f"Refusing to append to symlink/junction: {p}")
        if max_bytes > 0 and backups > 0 and p.is_file():
            cur_size = p.stat().st_size
            if cur_size > 0 and (cur_size >= max_bytes or cur_size + len(payload) > max_bytes):
                try:
                    _rotate_jsonl_locked(p, max_bytes=max_bytes, backups=backups)
                except OSError:
                    # Windows readers can briefly hold FILE_SHARE_READ-only handles; skip rotation rather than dropping the event.
                    pass
        with _open_jsonl_append_nofollow(p) as f:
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


def _cap_redacted_mapping(
    raw_map: dict[str, Any],
    max_bytes: int,
) -> tuple[dict[str, Any], bool, int]:
    """Sanitize, redact, and bound a mapping so its serialized JSON stays within `max_bytes`."""
    cleaned = redact_mapping(_sanitize_json_value(raw_map))
    if not isinstance(cleaned, dict):
        cleaned = {}
    encoded = json.dumps(cleaned, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) <= max_bytes:
        return cleaned, False, len(encoded)
    preview = _truncate_utf8_text(
        redact_text_secrets(encoded.decode("utf-8", errors="replace")),
        min(512, max(64, max_bytes // 8)),
    )
    return {"preview": preview}, True, len(encoded)


def log_event(
    cfg: FleetConfig,
    worker: str,
    kind: str,
    *,
    touch_hb: bool = True,
    **fields: Any,
) -> None:
    """Append a bounded, redacted telemetry event and optionally refresh the worker's heartbeat."""
    w = normalize_worker_id(worker) if worker else "fleet"
    now_ep = round(time.time(), 6)
    now_iso = _epoch_to_utc_iso(now_ep)
    safe_kind = redact_text_secrets(str(kind or ""))
    safe_fields, truncated, orig_bytes = _cap_redacted_mapping(fields, _EVENTS_MAX_PAYLOAD_BYTES)
    rec: dict[str, Any] = {
        "ts": now_iso,
        "ts_epoch": now_ep,
        "worker": w,
        "kind": safe_kind,
    }
    for k, v in safe_fields.items():
        if k not in ("ts", "ts_epoch", "worker", "kind"):
            rec[k] = v
    if truncated:
        rec["_truncated"] = True
        rec["_original_bytes"] = orig_bytes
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
        hb_fields = {k: v for k, v in safe_fields.items() if k not in ("ts", "ts_epoch", "worker", "kind")}
        touch_heartbeat(cfg, w, _ts_epoch=now_ep, _ts_iso=now_iso, kind=safe_kind, **hb_fields)


def touch_heartbeat(
    cfg: FleetConfig,
    worker: str,
    *,
    _ts_epoch: float | None = None,
    _ts_iso: str | None = None,
    **meta: Any,
) -> None:
    w = normalize_worker_id(worker, allow_empty=False)
    hb = cfg.paths.heartbeats_dir / f"{w}.json"
    now_ep = round(time.time(), 6) if _ts_epoch is None else round(float(_ts_epoch), 6)
    now_iso = _epoch_to_utc_iso(now_ep) if not _ts_iso else str(_ts_iso)
    safe_meta, truncated, orig_bytes = _cap_redacted_mapping(meta, _HEARTBEAT_MAX_PAYLOAD_BYTES)
    payload: dict[str, Any] = {"worker": w, "ts": now_iso, "ts_epoch": now_ep}
    payload.update({k: v for k, v in safe_meta.items() if k not in ("worker", "ts", "ts_epoch")})
    if truncated:
        payload["_truncated"] = True
        payload["_original_bytes"] = orig_bytes
    try:
        sanitized = _sanitize_json_value(payload)
        _write_ephemeral_text(hb, json.dumps(sanitized, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        pass


def _record_epoch(obj: dict[str, Any]) -> float | None:
    ep = _parse_ts_epoch(obj)
    if ep is not None:
        return ep
    return parse_iso_utc_epoch(obj.get("ts"))


def _tail_jsonl_file(
    path: Path,
    *,
    since_epoch: float = 0.0,
    max_lines: int = 5000,
    strict_gt: bool = False,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    seen_inodes: set[tuple[int, int]] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Read JSONL dict entries backward from EOF in 64 KiB chunks.

    Returns `(records_oldest_first, hit_boundary)` where `hit_boundary` is True when
    `max_lines` was filled or consecutive timestamps fell strictly below the skew window.
    """
    p = Path(path)
    if max_lines <= 0 or is_link_or_junction(p.parent) or is_link_or_junction(p) or not p.is_file():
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
            ts_e = _record_epoch(obj)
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
        with _open_reg_nofollow_nonblock(p) as f:
            if seen_inodes is not None:
                st = os.fstat(f.fileno())
                ino_key = (st.st_dev, st.st_ino)
                if ino_key != (0, 0):
                    if ino_key in seen_inodes:
                        return [], False
                    seen_inodes.add(ino_key)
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
    if max_lines <= 0 or is_link_or_junction(p.parent) or is_link_or_junction(p):
        return []
    candidates: list[Path] = [p]
    for idx in range(1, max(0, max_archives) + 1):
        arch = p.with_name(f"{p.name}.{idx}")
        if is_link_or_junction(arch) or not arch.is_file():
            # Keep scanning past a missing index so an interrupted shift never hides older archives.
            continue
        candidates.append(arch)

    chunks_newest_first: list[list[dict[str, Any]]] = []
    seen_inodes: set[tuple[int, int]] = set()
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
            seen_inodes=seen_inodes,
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
    max_archives: int = _MAX_ROTATED_ARCHIVES_SCAN,
) -> list[dict[str, Any]]:
    """Read recent dict records across rotated JSONL generations (`.1` .. `.N` then `path`)."""
    return _read_jsonl_rotated_impl(
        path,
        max_lines=max_lines,
        since_epoch=since_epoch,
        max_archives=max_archives,
    )


def _tail_lines_from_eof(path: Path, *, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    """Read JSONL entries backward from EOF in 64 KiB chunks to bound RAM on multi-week logs."""
    records, _ = _tail_jsonl_file(path, since_epoch=since_epoch, max_lines=max_lines)
    return records


def read_events(cfg: FleetConfig, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict[str, Any]]:
    """Read recent telemetry events across current and rotated archive logs."""
    if is_link_or_junction(cfg.paths.claims_dir):
        return []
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
    for d in (
        cfg.paths.claims_dir,
        cfg.paths.inbox_dir,
        base,
        base / "new",
        base / "acked",
        base / "quarantine",
        base / "tmp",
    ):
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
    now_ep = round(time.time(), 6)
    clean_sender = redact_text_secrets(str(sender or "").strip())[:_MAX_INBOX_SENDER_CHARS].strip() or "overseer"
    clean_severity = redact_text_secrets(str(severity or "info").strip())[:32].strip() or "info"
    clean_message = redact_text_secrets(str(message or "").strip())
    rec = {
        "id": msg_id,
        "ts": _epoch_to_utc_iso(now_ep),
        "ts_epoch": now_ep,
        "sender": clean_sender,
        "worker": w,
        "severity": clean_severity,
        "message": clean_message,
        "acked": False,
    }
    atomic_write_text(msg_path, json.dumps(_sanitize_json_value(rec), separators=(",", ":"), allow_nan=False) + "\n")
    try:
        event_actor = normalize_worker_id(clean_sender) if clean_sender else "overseer"
    except ValueError:
        event_actor = "overseer"
    log_event(cfg, event_actor, "nudge_sent", touch_hb=False, target_worker=w, severity=clean_severity, msg_id=msg_id)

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
        if not cfg.is_trusted_for_plugins():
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
        if not all(isinstance(a, str) and a and "\x00" not in a for a in argv_raw):
            err_msg = "invalid nudge_command_argv: entries must be non-empty NUL-free strings"
            print(f"[warn] overseer.nudge_command_argv skipped: {err_msg}", file=sys.stderr)
            log_event(cfg, event_actor, "nudge_hook_fail", touch_hb=False, target_worker=w, error=err_msg)
            return rec
        argv = list(argv_raw)
        env = build_clean_subprocess_env(os.environ)
        env["LTS_WORKER"] = w
        env["LTS_SEVERITY"] = clean_severity
        env["LTS_MESSAGE"] = _truncate_utf8_text(clean_message, _MAX_ENV_MESSAGE_BYTES)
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
                raw_tail = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()
                err_tail = redact_text_secrets(raw_tail)[:200]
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
            err_exc = redact_text_secrets(str(exc))[:200]
            print(f"[warn] overseer.nudge_command_argv failed: {err_exc}", file=sys.stderr)
            log_event(cfg, event_actor, "nudge_hook_fail", touch_hb=False, target_worker=w, error=err_exc)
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


def _scan_maildir_json(directory: Path) -> list[tuple[int, str, Path, int]]:
    """Return `(mtime_ns, name, path, size)` for regular non-link `.json` entries in `directory`."""
    if is_link_or_junction(directory) or not directory.is_dir():
        return []
    out: list[tuple[int, str, Path, int]] = []
    try:
        with os.scandir(directory) as it:
            for entry in it:
                name = entry.name
                if not name.endswith(".json"):
                    continue
                try:
                    if entry.is_symlink():
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if getattr(st, "st_file_attributes", 0) & _REPARSE_POINT_ATTR:
                    continue
                out.append((st.st_mtime_ns, name, Path(entry.path), st.st_size))
    except OSError:
        return []
    return out


def _read_inbox_file_cached(fp: Path, mtime_ns: int, size: int) -> dict[str, Any] | None:
    key = os.path.normcase(str(fp))
    with _INBOX_CACHE_LOCK:
        cached = _INBOX_FILE_CACHE.get(key)
        if cached is not None and cached[0] == mtime_ns and cached[1] == size:
            return dict(cached[2]) if cached[2] is not None else None
    if is_link_or_junction(fp):
        return None
    obj: dict[str, Any] | None = None
    try:
        with _open_reg_nofollow_nonblock(fp) as fh:
            parsed = json.loads(fh.read().decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            obj = parsed
    except (OSError, ValueError, TypeError, RecursionError):
        obj = None
    with _INBOX_CACHE_LOCK:
        if len(_INBOX_FILE_CACHE) >= _INBOX_FILE_CACHE_MAX and key not in _INBOX_FILE_CACHE:
            _INBOX_FILE_CACHE.pop(next(iter(_INBOX_FILE_CACHE)))
        _INBOX_FILE_CACHE[key] = (mtime_ns, size, obj)
    return dict(obj) if obj is not None else None


def _inbox_sort_key(m: dict[str, Any]) -> tuple[float, str, str]:
    ep = _record_epoch(m)
    ts_s = m.get("ts") if isinstance(m.get("ts"), str) else ""
    mid = m.get("id") if isinstance(m.get("id"), str) else ""
    return (ep if ep is not None else 0.0, ts_s, mid)


def read_inbox(
    cfg: FleetConfig,
    worker: str,
    unread_only: bool = True,
    *,
    limit: int = 0,
) -> list[dict[str, Any]]:
    w = normalize_worker_id(worker, allow_empty=False)
    if _maildir_has_link(cfg, w):
        return []
    new_dir, acked_dir = _worker_inbox_dirs(cfg, w)
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    max_items = int(limit) if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else 0

    acked_entries = _scan_maildir_json(acked_dir)
    new_entries = _scan_maildir_json(new_dir)
    if unread_only:
        acked_stems = {name[:-5] for _, name, _, _ in acked_entries}
        candidates = [(mt, name, fp, sz, False) for mt, name, fp, sz in new_entries if name[:-5] not in acked_stems]
        candidates.sort(key=lambda row: row[1])
        for mt, name, fp, sz, _ in candidates:
            obj = _read_inbox_file_cached(fp, mt, sz)
            if obj is None or obj.get("acked"):
                continue
            raw_id = obj.get("id")
            mid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else fp.stem
            if mid in seen_ids:
                continue
            seen_ids.add(mid)
            items.append(obj)
    elif max_items > 0:
        # Read newest files first and prefer acked/ over new/ on crash duplicates.
        combined = [(mt, 1, name, fp, sz, True) for mt, name, fp, sz in acked_entries]
        combined.extend((mt, 0, name, fp, sz, False) for mt, name, fp, sz in new_entries)
        combined.sort(key=lambda row: (row[0], row[1], row[2]), reverse=True)
        for mt, _, _, fp, sz, is_acked_dir in combined:
            obj = _read_inbox_file_cached(fp, mt, sz)
            if obj is None:
                continue
            if is_acked_dir:
                obj["acked"] = True
            raw_id = obj.get("id")
            mid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else fp.stem
            if mid in seen_ids:
                continue
            seen_ids.add(mid)
            items.append(obj)
            if len(items) >= max_items:
                break
    else:
        for entries, is_acked_dir in ((acked_entries, True), (new_entries, False)):
            entries_sorted = sorted(entries, key=lambda row: row[1])
            for mt, _, fp, sz in entries_sorted:
                obj = _read_inbox_file_cached(fp, mt, sz)
                if obj is None:
                    continue
                if is_acked_dir:
                    obj["acked"] = True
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
    items.sort(key=_inbox_sort_key)
    if max_items > 0 and len(items) > max_items:
        items = items[-max_items:]
    return items


def prune_acked_inbox(cfg: FleetConfig, *, max_age_sec: float = _INBOX_ACKED_RETENTION_SEC) -> int:
    """Prune aged `claims/inbox/*/acked/*.json` files independently of `ack_inbox()`."""
    inbox_dir = cfg.paths.inbox_dir
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(inbox_dir) or not inbox_dir.is_dir():
        return 0
    cutoff = time.time() - max(60.0, float(max_age_sec))
    removed = 0
    try:
        worker_dirs = sorted(inbox_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return 0
    for wdir in worker_dirs:
        if is_link_or_junction(wdir) or not wdir.is_dir():
            continue
        acked_dir = wdir / "acked"
        if is_link_or_junction(acked_dir) or not acked_dir.is_dir():
            continue
        for _, _, fp, _ in _scan_maildir_json(acked_dir):
            if is_link_or_junction(fp):
                continue
            try:
                st = fp.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                    fp.unlink(missing_ok=True)
                    with _INBOX_CACHE_LOCK:
                        _INBOX_FILE_CACHE.pop(os.path.normcase(str(fp)), None)
                    removed += 1
            except OSError:
                continue
    return removed


def ack_inbox(cfg: FleetConfig, worker: str, msg_ids: list[str] | None = None) -> int:
    """Atomically acknowledge unread Maildir messages (quarantining corrupt entries) without duplicates."""
    w = normalize_worker_id(worker, allow_empty=False)
    if _maildir_has_link(cfg, w):
        return 0
    base = cfg.paths.inbox_dir / w
    new_dir, acked_dir = _worker_inbox_dirs(cfg, w)
    quarantine_dir = base / "quarantine"
    has_id_filter = msg_ids is not None
    id_set = {m.strip() for m in (msg_ids or []) if isinstance(m, str) and m.strip()}
    if has_id_filter and not id_set:
        return 0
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
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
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
                    with _INBOX_CACHE_LOCK:
                        _INBOX_FILE_CACHE.pop(os.path.normcase(str(fp)), None)
                        _INBOX_FILE_CACHE.pop(os.path.normcase(str(dst)), None)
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
                        st = old_fp.lstat()
                        if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                            old_fp.unlink(missing_ok=True)
                            with _INBOX_CACHE_LOCK:
                                _INBOX_FILE_CACHE.pop(os.path.normcase(str(old_fp)), None)
                    except OSError:
                        pass
        except (OSError, ValueError):
            return acked

    # Migrate any legacy `<w>.jsonl` rows under a sidecar lock while preserving unparseable lines verbatim
    legacy = cfg.paths.inbox_dir / f"{w}.jsonl"
    if (
        not is_link_or_junction(cfg.paths.claims_dir)
        and not is_link_or_junction(cfg.paths.inbox_dir)
        and not is_link_or_junction(legacy)
        and legacy.is_file()
    ):
        legacy_lock = legacy.with_name(legacy.name + ".lock")
        if not is_link_or_junction(legacy_lock):
            try:
                with file_lock(legacy_lock, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
                    if have_lock and not is_link_or_junction(legacy) and legacy.is_file():
                        out_lines: list[str] = []
                        legacy_acked = 0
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
                                legacy_acked += 1
                                out_lines.append(
                                    json.dumps(_sanitize_json_value(obj), separators=(",", ":"), allow_nan=False) + "\n"
                                )
                            else:
                                out_lines.append(line + "\n")
                        if legacy_acked > 0:
                            atomic_write_text(legacy, "".join(out_lines))
                            acked += legacy_acked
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


_DRY_BUS_EVENT_TYPES: frozenset[str] = frozenset({"POOL_DRY", "SUPPLY_EXHAUSTED", "QUEUE_EXHAUSTED"})


def _queues_have_open_targets(cfg: FleetConfig) -> bool:
    """Return True when tree_queue or root_queue contains at least one item."""
    for qp in (cfg.paths.tree_queue, cfg.paths.root_queue):
        if is_link_or_junction(qp) or not qp.is_file():
            continue
        try:
            data = json.loads(qp.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError, TypeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("items"), list) and len(data["items"]) > 0:
            return True
    return False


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
    if clean_event_type in _DRY_BUS_EVENT_TYPES and _queues_have_open_targets(cfg):
        raise ValueError(f"Refusing to publish {clean_event_type} while open targets remain in the queue.")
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

    if is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError(f"Refusing to publish bus event through symlink/junction claims dir: {cfg.paths.claims_dir}")
    now_ep = round(time.time(), 6)
    rec: dict[str, Any] = {
        "id": uuid.uuid4().hex[:12],
        "ts": _epoch_to_utc_iso(now_ep),
        "ts_epoch": now_ep,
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
    after_id: str | None = None,
    strict_gt: bool = True,
    event_types: set[str] | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Read recent cross-harness bus events via bounded EOF tail reading across rotated logs."""
    if is_link_or_junction(cfg.paths.claims_dir):
        return []
    allowed = {str(t).upper() for t in event_types} if event_types else None
    cursor_id = after_id.strip() if isinstance(after_id, str) and after_id.strip() else ""
    hide_dry = bool(
        _queues_have_open_targets(cfg)
        and (allowed is None or not allowed.issubset(_DRY_BUS_EVENT_TYPES))
    )

    def _matches(obj: dict[str, Any]) -> bool:
        et = obj.get("event_type")
        et_up = et.upper() if isinstance(et, str) else ""
        if hide_dry and et_up in _DRY_BUS_EVENT_TYPES:
            return False
        if allowed is not None and et_up not in allowed:
            return False
        return True

    max_lines = limit if limit > 0 else 10000
    eff_strict = False if cursor_id else bool(strict_gt)
    rows = _read_jsonl_rotated_impl(
        cfg.paths.armada_bus_file,
        max_lines=max_lines + (1 if cursor_id else 0),
        since_epoch=since_epoch,
        strict_gt=eff_strict,
        predicate=_matches if (allowed is not None or hide_dry) else None,
        max_archives=_BUS_KEEP_ARCHIVES,
    )
    if cursor_id:
        for idx in range(len(rows) - 1, -1, -1):
            if str(rows[idx].get("id") or "").strip() == cursor_id:
                rows = rows[idx + 1 :]
                break
        else:
            if since_epoch > 0.0:
                rows = [r for r in rows if (_record_epoch(r) or 0.0) > since_epoch]
        if len(rows) > max_lines:
            rows = rows[-max_lines:]
    return rows


def rotate_events_if_needed(cfg: FleetConfig) -> bool:
    """Rotate claims/events.jsonl under its sidecar lock if at/above `_EVENTS_ROTATE_BYTES`."""
    p = cfg.paths.events_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(p.parent) or is_link_or_junction(p) or not p.is_file():
        return False
    try:
        if p.stat().st_size < _EVENTS_ROTATE_BYTES:
            return False
        lock_path = p.with_name(p.name + ".lock")
        if is_link_or_junction(lock_path):
            return False
        with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock or is_link_or_junction(p.parent) or is_link_or_junction(p) or not p.is_file():
                return False
            if p.stat().st_size >= _EVENTS_ROTATE_BYTES:
                _rotate_jsonl_locked(p, max_bytes=_EVENTS_ROTATE_BYTES, backups=_EVENTS_KEEP_ARCHIVES)
                return True
    except (OSError, ValueError):
        pass
    return False


def _filter_bus_lines(
    raw_lines: list[bytes],
    *,
    dry_cutoff: float,
    max_cutoff: float,
    drop_dry_events: bool = False,
) -> list[bytes]:
    kept: list[bytes] = []
    for raw_ln in raw_lines:
        stripped = raw_ln.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8", errors="replace"))
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        ep_f = _record_epoch(obj)
        if ep_f is None:
            continue
        et = str(obj.get("event_type") or "").upper()
        if et in _DRY_BUS_EVENT_TYPES:
            if drop_dry_events or ep_f < dry_cutoff:
                continue
        elif ep_f < max_cutoff:
            continue
        kept.append(raw_ln)
    return kept


def compact_armada_bus(
    cfg: FleetConfig,
    *,
    max_age_hours: float = 12.0,
    dry_ttl_hours: float = 2.0,
    max_lines: int = 300,
    now: float | None = None,
) -> dict[str, int]:
    """Age out stale POOL_DRY/QUEUE_EXHAUSTED advisories (2h TTL) and old bus rows atomically across active and `.1`."""
    p = cfg.paths.armada_bus_file
    backup = p.with_name(f"{p.name}.1")
    empty = {"before": 0, "after": 0, "dropped": 0}
    if (
        is_link_or_junction(cfg.paths.claims_dir)
        or is_link_or_junction(p.parent)
        or is_link_or_junction(p)
        or is_link_or_junction(backup)
    ):
        return empty
    if not p.is_file() and not backup.is_file():
        return empty
    lock_path = p.with_name(p.name + ".lock")
    if is_link_or_junction(lock_path):
        return empty
    cur_now = time.time() if now is None else float(now)
    max_cutoff = cur_now - max(0.0, float(max_age_hours)) * 3600.0
    dry_cutoff = max(cur_now - max(0.0, float(dry_ttl_hours)) * 3600.0, max_cutoff)
    try:
        with file_lock(lock_path, timeout_sec=_JSONL_LOCK_TIMEOUT_SEC) as have_lock:
            if (
                not have_lock
                or is_link_or_junction(p.parent)
                or is_link_or_junction(p)
                or is_link_or_junction(backup)
            ):
                return empty
            active_exists = p.is_file()
            backup_exists = backup.is_file()
            if not active_exists and not backup_exists:
                return empty

            active_raw = [ln for ln in p.read_bytes().splitlines() if ln.strip()] if active_exists else []
            backup_raw = [ln for ln in backup.read_bytes().splitlines() if ln.strip()] if backup_exists else []
            n_before_active = len(active_raw)
            n_before_backup = len(backup_raw)

            drop_dry = _queues_have_open_targets(cfg)
            kept_active = _filter_bus_lines(
                active_raw,
                dry_cutoff=dry_cutoff,
                max_cutoff=max_cutoff,
                drop_dry_events=drop_dry,
            )
            kept_backup = _filter_bus_lines(
                backup_raw,
                dry_cutoff=dry_cutoff,
                max_cutoff=max_cutoff,
                drop_dry_events=drop_dry,
            )
            if max_lines > 0:
                if len(kept_active) > max_lines:
                    kept_active = kept_active[-max_lines:]
                rem_backup = max(0, max_lines - len(kept_active))
                if len(kept_backup) > rem_backup:
                    kept_backup = kept_backup[-rem_backup:] if rem_backup > 0 else []

            if active_exists and len(kept_active) < n_before_active:
                atomic_write_bytes(p, (b"\n".join(kept_active) + b"\n") if kept_active else b"")
            if backup_exists and len(kept_backup) < n_before_backup:
                if kept_backup:
                    atomic_write_bytes(backup, b"\n".join(kept_backup) + b"\n")
                else:
                    backup.unlink(missing_ok=True)
            n_before = n_before_active + n_before_backup
            n_after = len(kept_active) + len(kept_backup)
            return {"before": n_before, "after": n_after, "dropped": n_before - n_after}
    except (OSError, ValueError):
        return empty
