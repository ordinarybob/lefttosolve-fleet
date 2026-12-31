"""Cross-platform detached daemon lifecycle manager (`lts-fleet up` / `lts-fleet down`).

Manages the workspace background daemons (`refresher`, `hygiene`, and configured `submitter` instance(s))
using atomic PID-identity records (`{pid, boot_id, proc_start}`) under `claims/daemons/`,
bounded log rotation under `logs/daemons/`, strict process-identity verification prior to
termination (defeating PID reuse across reboots), and serialized control locking so
concurrent `up`/`down` calls remain idempotent and never spawn duplicate daemons.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import errno
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import (
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_text,
    is_link_or_junction,
    open_atomic_append_log,
    release_reapable_lock,
    resolve_console_python,
    sanitize_error_for_client,
)
from .events import log_event, utc_now_iso
from .resources import (
    boot_id_matches,
    host_boot_id,
    is_protected_pid,
    lock_owner_is_alive,
    process_start_id,
    terminate_process_tree,
)

_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB per daemon log before single-generation rotation
_MAX_TAIL_BYTES = 8192
_MAX_RECORD_BYTES = 1024 * 1024
_CTL_LOCK_NAME = ".ctl.lock"
_VALID_ONLY = ("all", "refresher", "submitter", "hygiene")
_DETACHED_PROCS: dict[int, subprocess.Popen[bytes]] = {}
_DETACHED_PROCS_LOCK = threading.Lock()


def _validate_timeout_sec(
    timeout_sec: Any,
    *,
    allow_zero: bool = False,
    name: str = "timeout_sec",
) -> float:
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
        kind = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a finite {kind} number.")
    val = float(timeout_sec)
    if not math.isfinite(val) or (val < 0.0 if allow_zero else val <= 0.0):
        kind = "non-negative" if allow_zero else "positive"
        raise ValueError(f"{name} must be a finite {kind} number.")
    return val


def _is_link_or_parent_link(path: Path, *, root: Path | None = None) -> bool:
    """Return True if `path` or any parent dir under `root` (or `path.parent`) is a symlink/junction."""
    if is_link_or_junction(path):
        return True
    p = Path(os.path.abspath(str(path)))
    if is_link_or_junction(p):
        return True
    if root is not None:
        r = Path(os.path.abspath(str(root)))
        cur = p.parent
        while cur != cur.parent:
            if cur == r:
                break
            if is_link_or_junction(cur):
                return True
            if not cur.is_relative_to(r):
                return is_link_or_junction(p.parent)
            cur = cur.parent
        return False
    return is_link_or_junction(p.parent)


def _stop_sentinel_path(cfg: FleetConfig, name: str) -> Path:
    return cfg.paths.daemons_dir / f"{name}.stop"


def should_stop_daemon(cfg: FleetConfig, daemon_name: str) -> bool:
    """Return True iff `claims/daemons/<daemon_name>.stop` safely targets this process."""
    name = str(daemon_name or "").strip()
    if (
        not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or (os.altsep and os.altsep in name)
        or "\x00" in name
    ):
        return False
    sp = _stop_sentinel_path(cfg, name)
    meta = _read_record(sp, root=cfg.paths.root)
    if meta is None:
        return False
    my_pid = os.getpid()
    if _safe_positive_pid(meta.get("pid")) != my_pid:
        return False
    raw_boot = meta.get("boot_id")
    if raw_boot is not None and raw_boot != "":
        if not isinstance(raw_boot, str):
            return False
        rec_boot = raw_boot.strip()
        if rec_boot:
            cur_boot = host_boot_id()
            if not cur_boot or not boot_id_matches(rec_boot, cur_boot):
                return False
    raw_start = meta.get("proc_start")
    if raw_start is not None and raw_start != "":
        if not isinstance(raw_start, str):
            return False
        rec_start = raw_start.strip()
        if rec_start:
            cur_start = process_start_id(my_pid)
            if not cur_start or cur_start != rec_start:
                return False
    return True


def _unlink_stop_sentinel(cfg: FleetConfig, name: str) -> None:
    sp = _stop_sentinel_path(cfg, name)
    if _is_link_or_parent_link(sp, root=cfg.paths.root):
        return
    try:
        sp.unlink(missing_ok=True)
    except OSError:
        pass


def _open_nofollow_fd(path: Path, flags: int, mode: int = 0o600) -> int:
    open_flags = flags | getattr(os, "O_BINARY", 0)
    if sys.platform != "win32":
        open_flags |= getattr(os, "O_NOFOLLOW", 0)
    return os.open(str(path), open_flags, mode)


def _prune_detached_procs() -> None:
    with _DETACHED_PROCS_LOCK:
        for pid in list(_DETACHED_PROCS):
            proc = _DETACHED_PROCS.get(pid)
            if proc is None or proc.poll() is not None:
                _DETACHED_PROCS.pop(pid, None)


@dataclass(frozen=True)
class DaemonSpec:
    name: str
    kind: str  # "refresher" | "submitter" | "hygiene"
    cmd: list[str]
    record_path: Path
    log_path: Path


def _safe_positive_pid(raw: Any) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    return raw if raw > 0 else None


def _summarize_daemon_errors(
    results: list[dict[str, Any]],
    *,
    fallback: str = "",
) -> str:
    """Build a concise, redacted single-line summary from failed daemon result entries."""
    parts: list[str] = []
    for entry in results:
        if not isinstance(entry, dict) or entry.get("ok", True):
            continue
        name = sanitize_error_for_client(entry.get("name") or "daemon", max_len=48) or "daemon"
        raw_err = entry.get("error") or entry.get("status") or "failed"
        msg = sanitize_error_for_client(raw_err, max_len=140) or "failed"
        parts.append(f"{name}: {msg}")
    if not parts:
        return sanitize_error_for_client(fallback, max_len=240)
    shown = parts[:3]
    summary = "; ".join(shown)
    if len(parts) > 3:
        summary += f" (+{len(parts) - 3} more)"
    return sanitize_error_for_client(summary, max_len=240)


def classify_daemon_record_name(
    name: str,
    meta: dict[str, Any] | None = None,
) -> tuple[str, str] | None:
    """Classify a `claims/daemons/<name>.json` stem into `(category, kind)` or None."""
    stem = str(name or "").strip()
    if not stem:
        return None
    if stem == "refresher":
        return ("core", "refresher")
    if stem == "hygiene":
        return ("core", "hygiene")
    if stem == "submitter" or stem.startswith("submitter-"):
        return ("core", "submitter")
    if stem.startswith("pool_"):
        return ("pool", "pool")
    if stem.startswith("overseer_"):
        return ("overseer", "overseer")
    if isinstance(meta, dict):
        mk = str(meta.get("kind") or "").strip().lower()
        if mk == "submitter":
            return ("core", "submitter")
        if mk == "pool":
            return ("pool", "pool")
        if mk == "overseer":
            return ("overseer", "overseer")
    return None


def _daemon_kind(name: str, meta: dict[str, Any] | None = None) -> str | None:
    classified = classify_daemon_record_name(name, meta)
    if classified is None or classified[0] != "core":
        return None
    return classified[1]


def list_managed_daemon_records(
    cfg: FleetConfig,
    *,
    include_core: bool = True,
    include_pools: bool = True,
    include_overseers: bool = True,
) -> list[dict[str, Any]]:
    """Read-only unified listing of core, pool, and overseer records under `claims/daemons/`."""
    ddir = cfg.paths.daemons_dir
    if _is_link_or_parent_link(ddir, root=cfg.paths.root) or not ddir.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for rec_p in sorted(ddir.glob("*.json")):
        if _is_link_or_parent_link(rec_p, root=cfg.paths.root):
            continue
        stem = rec_p.stem
        meta = _read_record(rec_p, root=cfg.paths.root)
        classified = classify_daemon_record_name(stem, meta)
        if classified is None:
            continue
        category, kind = classified
        if category == "core" and not include_core:
            continue
        if category == "pool" and not include_pools:
            continue
        if category == "overseer" and not include_overseers:
            continue
        is_alive = meta is not None and lock_owner_is_alive(meta)
        pid_val = _safe_positive_pid((meta or {}).get("pid"))
        records.append(
            {
                "name": stem,
                "category": category,
                "kind": kind,
                "record_path": str(rec_p),
                "running": bool(is_alive),
                "stale": bool(not is_alive),
                "corrupt": bool(meta is None),
                "pid": pid_val if (is_alive or meta is not None) else None,
                "started_at": str((meta or {}).get("started_at") or ""),
                "log_path": str((meta or {}).get("log_path") or ""),
                "pool": str((meta or {}).get("pool") or "") or None,
                "worker": str((meta or {}).get("worker") or "") or None,
                "harness": str((meta or {}).get("harness") or "") or None,
            }
        )
    return records


def cleanup_stale_daemon_records(
    cfg: FleetConfig,
    *,
    include_core: bool = True,
    include_pools: bool = True,
    include_overseers: bool = True,
    corrupt_min_age_sec: float = 15.0,
) -> list[str]:
    """Safely remove dead, previous-boot, or aged corrupt daemon records under `claims/daemons/`."""
    ddir = cfg.paths.daemons_dir
    if _is_link_or_parent_link(ddir, root=cfg.paths.root) or not ddir.is_dir():
        return []
    min_age = _validate_timeout_sec(corrupt_min_age_sec, allow_zero=True, name="corrupt_min_age_sec")
    now = time.time()
    cur_boot = host_boot_id()
    removed: list[str] = []
    for rec_p in sorted(ddir.glob("*.json")):
        if _is_link_or_parent_link(rec_p, root=cfg.paths.root):
            continue
        stem = rec_p.stem
        try:
            st_pre = os.lstat(rec_p)
        except OSError:
            continue
        meta = _read_record(rec_p, root=cfg.paths.root)
        classified = classify_daemon_record_name(stem, meta)
        if classified is None:
            continue
        category, _kind = classified
        if category == "core" and not include_core:
            continue
        if category == "pool" and not include_pools:
            continue
        if category == "overseer" and not include_overseers:
            continue

        stale = False
        if meta is None:
            stale = (now - st_pre.st_mtime) > min_age
        else:
            raw_pid = meta.get("pid")
            pid = _safe_positive_pid(raw_pid)
            rec_boot = str(meta.get("boot_id") or "").strip()
            wrong_boot = bool(rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot))
            if wrong_boot or pid is None:
                stale = True
            elif is_protected_pid(raw_pid):
                rec_start = str(meta.get("proc_start") or "").strip()
                if raw_pid > 1 and rec_start:
                    cur_start = process_start_id(raw_pid)
                    stale = bool(cur_start and cur_start != rec_start)
            else:
                stale = not lock_owner_is_alive(meta)

        if not stale or _is_link_or_parent_link(rec_p, root=cfg.paths.root):
            continue
        try:
            st_post = os.lstat(rec_p)
        except OSError:
            continue
        if (st_post.st_ino, st_post.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
            continue
        try:
            rec_p.unlink(missing_ok=True)
            _unlink_stop_sentinel(cfg, stem)
            removed.append(rec_p.name)
        except OSError:
            continue
    return removed


def _python_daemon_prefix() -> list[str]:
    """Build Python invocation prefix forwarding parent isolation flags and UTF-8 mode."""
    cmd = [resolve_console_python()]
    if getattr(sys.flags, "isolated", 0):
        cmd.append("-I")
    else:
        if getattr(sys.flags, "no_user_site", 0):
            cmd.append("-s")
        if getattr(sys.flags, "safe_path", 0):
            cmd.append("-P")
    cmd.extend(["-X", "utf8", "-m", "lts_fleet"])
    return cmd


def expected_daemons(cfg: FleetConfig, *, only: str = "all") -> list[DaemonSpec]:
    """Return the configured background daemon specs filtered by `only`."""
    scope = (only or "all").strip().lower()
    if scope not in _VALID_ONLY:
        raise ValueError(f"Invalid --only value {only!r}: expected one of {', '.join(_VALID_ONLY)}")

    specs: list[DaemonSpec] = []
    cfg_arg = str(cfg.config_path)
    py_prefix = _python_daemon_prefix()

    if scope in ("all", "refresher"):
        specs.append(
            DaemonSpec(
                name="refresher",
                kind="refresher",
                cmd=[*py_prefix, "--config", cfg_arg, "refresher"],
                record_path=cfg.paths.daemons_dir / "refresher.json",
                log_path=cfg.paths.daemon_logs_dir / "refresher.log",
            )
        )

    if scope in ("all", "submitter"):
        for sname in cfg.submitter_names:
            specs.append(
                DaemonSpec(
                    name=sname,
                    kind="submitter",
                    cmd=[
                        *py_prefix,
                        "--config",
                        cfg_arg,
                        "submitter",
                        "--name",
                        sname,
                    ],
                    record_path=cfg.paths.daemons_dir / f"{sname}.json",
                    log_path=cfg.paths.daemon_logs_dir / f"{sname}.log",
                )
            )

    hyg_cfg = cfg.data.get("hygiene")
    hygiene_enabled = bool(hyg_cfg.get("enabled", True)) if isinstance(hyg_cfg, dict) else True
    if scope in ("all", "hygiene") and hygiene_enabled:
        specs.append(
            DaemonSpec(
                name="hygiene",
                kind="hygiene",
                cmd=[*py_prefix, "--config", cfg_arg, "hygiene"],
                record_path=cfg.paths.daemons_dir / "hygiene.json",
                log_path=cfg.paths.daemon_logs_dir / "hygiene.log",
            )
        )

    return specs


def _read_record(path: Path, *, root: Path | None = None) -> dict[str, Any] | None:
    if _is_link_or_parent_link(path, root=root):
        return None
    try:
        if not path.is_file():
            return None
        fd = _open_nofollow_fd(path, os.O_RDONLY)
        try:
            fh = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            raw = fh.read(_MAX_RECORD_BYTES + 1)
        if len(raw) > _MAX_RECORD_BYTES:
            return None
        data = json.loads(raw.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _read_external_daemon_lock(cfg: FleetConfig, name: str, kind: str) -> dict[str, Any] | None:
    """Inspect a foreground CLI daemon singleton lock and return its metadata only if alive."""
    if kind == "refresher":
        lock_path = cfg.paths.heartbeats_dir / "refresher.lock"
    elif kind == "hygiene":
        lock_path = cfg.paths.heartbeats_dir / "hygiene.lock"
    else:
        lock_path = cfg.paths.handoff_dir / f"daemon_{name}.lock"
    meta = _read_record(lock_path, root=cfg.paths.root)
    if meta is None:
        return None
    pid = _safe_positive_pid(meta.get("pid"))
    if pid is None or not lock_owner_is_alive(meta):
        return None
    return meta


def _collect_external_only_daemons(
    cfg: FleetConfig,
    scope: str,
    seen_names: set[str],
) -> list[tuple[str, str]]:
    """Discover live foreground CLI daemons that have no entry in `seen_names`."""
    found: list[tuple[str, str]] = []
    if (
        scope in ("all", "submitter")
        and cfg.paths.handoff_dir.is_dir()
        and not _is_link_or_parent_link(cfg.paths.handoff_dir, root=cfg.paths.root)
    ):
        for lock_p in sorted(cfg.paths.handoff_dir.glob("daemon_*.lock")):
            if _is_link_or_parent_link(lock_p, root=cfg.paths.root):
                continue
            rname = lock_p.stem[len("daemon_") :]
            if not rname or rname in seen_names:
                continue
            if _read_external_daemon_lock(cfg, rname, "submitter") is not None:
                found.append((rname, "submitter"))
                seen_names.add(rname)

    if scope in ("all", "hygiene") and "hygiene" not in seen_names:
        if _read_external_daemon_lock(cfg, "hygiene", "hygiene") is not None:
            found.append(("hygiene", "hygiene"))
            seen_names.add("hygiene")
    return found


def _rotate_log_if_needed(
    log_path: Path,
    max_bytes: int = _MAX_LOG_BYTES,
    *,
    backup_count: int = 1,
    root: Path | None = None,
) -> bool:
    if max_bytes <= 0 or backup_count < 1:
        return False
    if _is_link_or_parent_link(log_path, root=root):
        return False
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if _is_link_or_parent_link(log_path, root=root) or not log_path.is_file():
            return False
        if log_path.stat().st_size <= max_bytes:
            return False
        for idx in range(backup_count, 1, -1):
            src = log_path.with_name(f"{log_path.name}.{idx - 1}")
            dst = log_path.with_name(f"{log_path.name}.{idx}")
            if _is_link_or_parent_link(src, root=root) or _is_link_or_parent_link(dst, root=root):
                return False
            if src.is_file():
                os.replace(src, dst)
        backup = log_path.with_name(f"{log_path.name}.1")
        if _is_link_or_parent_link(backup, root=root):
            return False
        os.replace(log_path, backup)
        return True
    except OSError:
        return False


def _tail_log_lines(
    log_path: Path,
    max_lines: int = 10,
    max_bytes: int = _MAX_TAIL_BYTES,
    *,
    root: Path | None = None,
) -> list[str]:
    if max_lines <= 0 or max_bytes <= 0:
        return []
    if _is_link_or_parent_link(log_path, root=root):
        return []
    try:
        if not log_path.is_file():
            return []
        fd = _open_nofollow_fd(log_path, os.O_RDONLY)
        try:
            fh = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            start = max(0, size - max_bytes)
            fh.seek(start, os.SEEK_SET)
            raw = fh.read(max_bytes)
        snippet = raw.decode("utf-8", errors="replace")
        lines = [ln.rstrip() for ln in snippet.splitlines() if ln.strip()]
        return lines[-max_lines:]
    except OSError:
        return []


@contextlib.contextmanager
def _daemon_ctl_lock(cfg: FleetConfig, timeout_sec: float = 30.0) -> Iterator[None]:
    """Serialize `up`/`down`/`restart` operations with a guarded reapable lock."""
    tsec = _validate_timeout_sec(timeout_sec)
    lock_path = cfg.paths.daemons_dir / _CTL_LOCK_NAME
    if _is_link_or_parent_link(lock_path, root=cfg.paths.root):
        raise OSError(f"Refusing to use symlink or junction for daemon control lock: {lock_path}")
    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    if _is_link_or_parent_link(lock_path, root=cfg.paths.root):
        raise OSError(f"Refusing to use symlink or junction for daemon control lock: {lock_path}")
    token = f"{os.getpid()}:{time.time_ns()}"
    meta = json.dumps(
        {
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "token": token,
            "ts": utc_now_iso(),
        }
    )

    def _is_stale(lp: Path) -> bool:
        try:
            if _is_link_or_parent_link(lp, root=cfg.paths.root):
                return False
            st = lp.stat()
            holder = _read_record(lp, root=cfg.paths.root)
            if holder is None:
                return (time.time() - st.st_mtime) > 15.0
            return not lock_owner_is_alive(holder)
        except OSError:
            return False

    fd = acquire_reapable_lock(
        lock_path,
        payload=meta,
        is_stale_fn=_is_stale,
        timeout_sec=max(0.5, tsec),
        poll_sec=0.05,
    )
    if fd is None:
        raise TimeoutError(f"Timed out waiting for daemon control lock {lock_path}")
    try:
        holder_ino: int | None = os.fstat(fd).st_ino
    except OSError:
        holder_ino = None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    try:
        yield
    finally:
        release_reapable_lock(
            lock_path,
            expected_token=token,
            expected_ino=holder_ino,
            owner_pid=os.getpid(),
        )


def _spawn_detached(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    root: Path | None = None,
) -> subprocess.Popen[bytes]:
    """Spawn a detached background process surviving terminal exit across Windows, Linux, and macOS."""
    if _is_link_or_parent_link(log_path, root=root):
        raise OSError(f"Refusing to write daemon log through symlink or junction: {log_path}")
    _rotate_log_if_needed(log_path, root=root)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if _is_link_or_parent_link(log_path, root=root):
        raise OSError(f"Refusing to write daemon log through symlink or junction: {log_path}")

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8:replace"
    # Ensure detached daemons can import `lts_fleet` when running from a source checkout against an external workspace.
    if not getattr(sys.flags, "isolated", 0):
        pkg_root = str(Path(__file__).resolve().parent.parent)
        norm_root = os.path.normcase(os.path.abspath(pkg_root))
        existing_pp = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p]
        if not any(os.path.normcase(os.path.abspath(p)) == norm_root for p in existing_pp):
            env["PYTHONPATH"] = os.pathsep.join([pkg_root, *existing_pp])
    # Managed background daemons follow fleet.config.json rather than inherited shell overrides
    env.pop("LTS_AGGRESSIVENESS", None)
    env.pop("OMA_GITHUB_HANDLE", None)

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }
    cflags = 0
    breakaway_flag = 0
    if sys.platform == "win32":
        # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW detaches Ctrl-C without spawning a console window.
        # (Never combine DETACHED_PROCESS with CREATE_NO_WINDOW; Win32 treats them as mutually exclusive.)
        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        kwargs["creationflags"] = cflags | breakaway_flag
    else:
        kwargs["start_new_session"] = True

    with open_atomic_append_log(log_path) as log_fh:
        banner = f"\n=== lts-fleet up @ {utc_now_iso()} | cmd={' '.join(cmd)} ===\n".encode("utf-8")
        log_fh.write(banner)
        log_fh.flush()
        kwargs["stdout"] = log_fh
        kwargs["stderr"] = subprocess.STDOUT
        try:
            proc = subprocess.Popen(cmd, **kwargs)
        except OSError as exc:
            if (
                sys.platform == "win32"
                and breakaway_flag
                and (kwargs.get("creationflags", 0) & breakaway_flag)
                and (
                    getattr(exc, "winerror", None) == 5
                    or exc.errno == errno.EACCES
                    or isinstance(exc, PermissionError)
                )
            ):
                kwargs["creationflags"] = cflags
                proc = subprocess.Popen(cmd, **kwargs)
            else:
                raise
    return proc


def daemon_status(cfg: FleetConfig, *, only: str = "all") -> dict[str, Any]:
    """Read-only status snapshot for configured, stray recorded, and foreground CLI daemons."""
    _prune_detached_procs()
    specs = expected_daemons(cfg, only=only)
    spec_by_name = {s.name: s for s in specs}

    # Include any stray recorded daemons (e.g., submitter-2 after submitter_count decreased to 1)
    names: list[str] = [s.name for s in specs]
    seen_names: set[str] = set(names)
    kind_by_name: dict[str, str] = {s.name: s.kind for s in specs}
    scope = (only or "all").strip().lower()
    if cfg.paths.daemons_dir.is_dir() and not _is_link_or_parent_link(cfg.paths.daemons_dir, root=cfg.paths.root):
        for rec_p in sorted(cfg.paths.daemons_dir.glob("*.json")):
            if _is_link_or_parent_link(rec_p, root=cfg.paths.root):
                continue
            rname = rec_p.stem
            if rname.startswith(("pool_", "overseer_")) or rname in seen_names:
                continue
            rmeta = _read_record(rec_p, root=cfg.paths.root)
            rkind = _daemon_kind(rname, rmeta)
            if rkind is None:
                continue
            if scope != "all" and rkind != scope:
                continue
            names.append(rname)
            seen_names.add(rname)
            kind_by_name[rname] = rkind

    for rname, rkind in _collect_external_only_daemons(cfg, scope, seen_names):
        names.append(rname)
        kind_by_name[rname] = rkind

    entries: list[dict[str, Any]] = []
    running_configured = 0
    running_total = 0
    for name in names:
        spec = spec_by_name.get(name)
        rec_path = spec.record_path if spec else (cfg.paths.daemons_dir / f"{name}.json")
        default_log = spec.log_path if spec else (cfg.paths.daemon_logs_dir / f"{name}.log")
        meta = _read_record(rec_path, root=cfg.paths.root)
        kind = spec.kind if spec else (kind_by_name.get(name) or _daemon_kind(name, meta) or "submitter")

        if meta is not None and lock_owner_is_alive(meta):
            running_total += 1
            if spec is not None:
                running_configured += 1
            entries.append(
                {
                    "name": name,
                    "kind": str(meta.get("kind") or kind),
                    "configured": spec is not None,
                    "running": True,
                    "external": False,
                    "stale": False,
                    "pid": _safe_positive_pid(meta.get("pid")),
                    "started_at": str(meta.get("started_at") or ""),
                    "log_path": str(meta.get("log_path") or default_log),
                }
            )
            continue

        ext_meta = _read_external_daemon_lock(cfg, name, kind)
        if ext_meta is not None:
            running_total += 1
            if spec is not None:
                running_configured += 1
            entries.append(
                {
                    "name": name,
                    "kind": kind,
                    "configured": spec is not None,
                    "running": True,
                    "external": True,
                    "stale": False,
                    "pid": _safe_positive_pid(ext_meta.get("pid")),
                    "started_at": str(ext_meta.get("started_at") or ""),
                    "log_path": "",
                }
            )
            continue

        if meta is None:
            has_corrupt = (
                not _is_link_or_parent_link(rec_path, root=cfg.paths.root)
                and rec_path.is_file()
            )
            entries.append(
                {
                    "name": name,
                    "kind": kind,
                    "configured": spec is not None,
                    "running": False,
                    "external": False,
                    "stale": has_corrupt,
                    "pid": None,
                    "started_at": "",
                    "log_path": str(default_log),
                }
            )
            continue

        entries.append(
            {
                "name": name,
                "kind": str(meta.get("kind") or kind),
                "configured": spec is not None,
                "running": False,
                "external": False,
                "stale": True,
                "pid": _safe_positive_pid(meta.get("pid")),
                "started_at": str(meta.get("started_at") or ""),
                "log_path": str(meta.get("log_path") or default_log),
            }
        )

    return {
        "ts": utc_now_iso(),
        "expected_count": len(specs),
        "running_count": running_configured,
        "running_total": running_total,
        "all_running": running_configured == len(specs) and len(specs) > 0,
        "daemons": entries,
    }


def extended_daemon_status(cfg: FleetConfig, *, only: str = "all") -> dict[str, Any]:
    """Unified read-only status snapshot covering core daemons plus pool and overseer records."""
    base = daemon_status(cfg, only=only)
    core_recs = list_managed_daemon_records(
        cfg,
        include_core=True,
        include_pools=False,
        include_overseers=False,
    )
    pools = list_managed_daemon_records(
        cfg,
        include_core=False,
        include_pools=True,
        include_overseers=False,
    )
    overseers = list_managed_daemon_records(
        cfg,
        include_core=False,
        include_pools=False,
        include_overseers=True,
    )
    pool_running = sum(1 for r in pools if r["running"])
    overseer_running = sum(1 for r in overseers if r["running"])
    corrupt_recs = [
        {"name": r["name"], "ok": False, "error": "Corrupt or unreadable daemon record"}
        for r in (*core_recs, *pools, *overseers)
        if r.get("corrupt")
    ]
    return {
        **base,
        "core": list(base["daemons"]),
        "pools": pools,
        "overseers": overseers,
        "pool_running_count": pool_running,
        "overseer_running_count": overseer_running,
        "total_running_including_aux": int(base["running_total"]) + pool_running + overseer_running,
        "error_summary": _summarize_daemon_errors(corrupt_recs),
    }


def _terminate_unrecorded_proc(proc: subprocess.Popen[bytes]) -> None:
    with _DETACHED_PROCS_LOCK:
        if _DETACHED_PROCS.get(proc.pid) is proc:
            _DETACHED_PROCS.pop(proc.pid, None)
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
    except OSError:
        pass


def _up_fleet_unlocked(
    cfg: FleetConfig,
    *,
    only: str = "all",
    startup_wait_sec: float = 0.3,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None = None,
) -> dict[str, Any]:
    """Internal implementation of `up_fleet`; caller must hold `_daemon_ctl_lock`."""
    wait_sec = _validate_timeout_sec(startup_wait_sec, allow_zero=True, name="startup_wait_sec")
    _prune_detached_procs()
    cfg.paths.ensure_runtime_dirs()
    specs = expected_daemons(cfg, only=only)
    results: list[dict[str, Any]] = []
    all_ok = True

    for spec in specs:
        if _is_link_or_parent_link(spec.record_path, root=cfg.paths.root):
            all_ok = False
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "failed",
                    "action": "failed",
                    "external": False,
                    "ok": False,
                    "pid": None,
                    "log_path": str(spec.log_path),
                    "error": f"Refusing to access symlink or junction: {spec.record_path}",
                }
            )
            continue
        if _is_link_or_parent_link(spec.log_path, root=cfg.paths.root):
            all_ok = False
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "failed",
                    "action": "failed",
                    "external": False,
                    "ok": False,
                    "pid": None,
                    "log_path": str(spec.log_path),
                    "error": f"Refusing to write daemon log through symlink or junction: {spec.log_path}",
                }
            )
            continue

        existing = _read_record(spec.record_path, root=cfg.paths.root)
        if existing is not None and lock_owner_is_alive(existing):
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "already_running",
                    "action": "already_running",
                    "external": False,
                    "ok": True,
                    "pid": _safe_positive_pid(existing.get("pid")) or 0,
                    "log_path": str(existing.get("log_path") or spec.log_path),
                }
            )
            continue

        ext_meta = _read_external_daemon_lock(cfg, spec.name, spec.kind)
        if ext_meta is not None:
            # Clean any dead/stale managed record without disturbing the live foreground daemon
            if spec.record_path.exists() and not _is_link_or_parent_link(spec.record_path, root=cfg.paths.root):
                spec.record_path.unlink(missing_ok=True)
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "already_running",
                    "action": "already_running_external",
                    "external": True,
                    "ok": True,
                    "pid": _safe_positive_pid(ext_meta.get("pid")) or 0,
                    "log_path": str(spec.log_path),
                }
            )
            continue

        # Reap dead/previous-boot/corrupt PID record and stale stop sentinel before spawning
        reaped_stale = False
        if spec.record_path.exists() and not _is_link_or_parent_link(spec.record_path, root=cfg.paths.root):
            spec.record_path.unlink(missing_ok=True)
            reaped_stale = True
        _unlink_stop_sentinel(cfg, spec.name)

        cmd = cmd_builder(spec) if cmd_builder is not None else list(spec.cmd)
        try:
            proc = _spawn_detached(cmd, cwd=cfg.paths.root, log_path=spec.log_path, root=cfg.paths.root)
        except OSError as exc:
            all_ok = False
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "failed",
                    "action": "failed",
                    "external": False,
                    "ok": False,
                    "pid": None,
                    "log_path": str(spec.log_path),
                    "error": sanitize_error_for_client(exc),
                }
            )
            continue

        with _DETACHED_PROCS_LOCK:
            _DETACHED_PROCS[proc.pid] = proc

        token = f"{os.getpid()}:{proc.pid}:{time.time_ns()}"
        started_at = utc_now_iso()
        started_epoch = time.time()
        boot_id = host_boot_id()
        proc_start = process_start_id(proc.pid)
        record: dict[str, Any] = {
            "name": spec.name,
            "kind": spec.kind,
            "pid": proc.pid,
            "boot_id": boot_id,
            "proc_start": proc_start,
            "started_at": started_at,
            "started_epoch": started_epoch,
            "state": "starting",
            "token": token,
            "log_path": str(spec.log_path),
            "log_append_safe": True,
            "cmd": cmd,
        }
        try:
            atomic_write_text(spec.record_path, json.dumps(record, indent=2) + "\n")
        except OSError as exc:
            _terminate_unrecorded_proc(proc)
            all_ok = False
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "failed",
                    "action": "failed",
                    "external": False,
                    "ok": False,
                    "pid": proc.pid,
                    "log_path": str(spec.log_path),
                    "error": sanitize_error_for_client(f"Failed to persist daemon PID record: {exc}"),
                }
            )
            continue
        except BaseException:
            _terminate_unrecorded_proc(proc)
            raise

        def _remove_own_record() -> None:
            if _is_link_or_parent_link(spec.record_path, root=cfg.paths.root):
                return
            cur_rec = _read_record(spec.record_path, root=cfg.paths.root)
            if (
                cur_rec is not None
                and _safe_positive_pid(cur_rec.get("pid")) == proc.pid
                and str(cur_rec.get("token") or "") == token
            ):
                try:
                    spec.record_path.unlink(missing_ok=True)
                except OSError:
                    pass

        # Brief startup stability check so immediate launch crashes surface clearly
        deadline = time.monotonic() + wait_sec
        exited_rc: int | None = None
        while True:
            rc = proc.poll()
            if rc is not None:
                exited_rc = rc
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.05, max(0.01, deadline - time.monotonic())))

        if exited_rc is None:
            if not proc_start:
                for _ in range(5):
                    proc_start = process_start_id(proc.pid)
                    if proc_start or proc.poll() is not None:
                        break
                    time.sleep(0.02)
            if not boot_id:
                for _ in range(3):
                    boot_id = host_boot_id()
                    if boot_id or proc.poll() is not None:
                        break
                    time.sleep(0.02)
            # Re-verify liveness after identity capture so post-poll exits are not recorded as running
            rc_now = proc.poll()
            if rc_now is not None:
                exited_rc = rc_now

        if exited_rc is None:
            record["boot_id"] = boot_id
            record["proc_start"] = proc_start
            record["state"] = "running"
            try:
                atomic_write_text(spec.record_path, json.dumps(record, indent=2) + "\n")
            except OSError as exc:
                all_ok = False
                results.append(
                    {
                        "name": spec.name,
                        "kind": spec.kind,
                        "status": "failed",
                        "action": "failed",
                        "external": False,
                        "ok": False,
                        "pid": proc.pid,
                        "log_path": str(spec.log_path),
                        "error": sanitize_error_for_client(f"Failed to update daemon PID record: {exc}"),
                    }
                )
                continue
            rc_after = proc.poll()
            if rc_after is not None:
                exited_rc = rc_after

        if exited_rc is not None:
            with _DETACHED_PROCS_LOCK:
                if _DETACHED_PROCS.get(proc.pid) is proc:
                    _DETACHED_PROCS.pop(proc.pid, None)
            _remove_own_record()
            all_ok = False
            tail = _tail_log_lines(spec.log_path, max_lines=10, root=cfg.paths.root)
            log_event(
                cfg,
                "daemon_ctl",
                "daemon_start_failed",
                touch_hb=False,
                daemon=spec.name,
                returncode=exited_rc,
            )
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "failed",
                    "action": "failed",
                    "external": False,
                    "ok": False,
                    "pid": proc.pid,
                    "returncode": exited_rc,
                    "log_path": str(spec.log_path),
                    "error": f"Exited immediately with code {exited_rc}",
                    "log_tail": tail,
                }
            )
            continue

        log_event(
            cfg,
            "daemon_ctl",
            "daemon_start",
            touch_hb=False,
            daemon=spec.name,
            pid=proc.pid,
            reaped_stale=reaped_stale,
        )
        results.append(
            {
                "name": spec.name,
                "kind": spec.kind,
                "status": "started",
                "action": "started",
                "external": False,
                "ok": True,
                "pid": proc.pid,
                "reaped_stale": reaped_stale,
                "log_path": str(spec.log_path),
            }
        )

    warnings: list[str] = []
    expected_names = {s.name for s in specs}
    for rec in list_managed_daemon_records(
        cfg,
        include_core=True,
        include_pools=False,
        include_overseers=False,
    ):
        rname = str(rec.get("name") or "")
        if rname in expected_names:
            continue
        if rec.get("running"):
            warnings.append(
                f"Unconfigured daemon {rname!r} is still running (PID {rec.get('pid')}); "
                "run `lts-fleet down` or adjust configuration if unintended."
            )

    err_summary = "" if all_ok else _summarize_daemon_errors(results, fallback="One or more daemons failed to start.")
    out: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ok": all_ok,
        "only": only,
        "daemons": results,
        "error_summary": err_summary,
        "warnings": warnings,
    }
    if not all_ok:
        out["error"] = err_summary
    return out


def up_fleet(
    cfg: FleetConfig,
    *,
    only: str = "all",
    startup_wait_sec: float = 0.3,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None = None,
) -> dict[str, Any]:
    """Start configured fleet background daemons idempotently in detached mode."""
    wait_sec = _validate_timeout_sec(startup_wait_sec, allow_zero=True, name="startup_wait_sec")
    expected_daemons(cfg, only=only)
    cfg.paths.ensure_runtime_dirs()
    if (
        only in ("all", "submitter")
        and cmd_builder is None
        and (cfg.paths.oma_root / ".git").exists()
        and (cfg.paths.fc_root / ".git").exists()
        and any(not (cfg.paths.submitter_oma(s) / ".git").exists() for s in cfg.submitter_names)
    ):
        try:
            from .setup_init import sync_missing_worktrees

            sync_missing_worktrees(cfg)
        except Exception:
            pass
    with _daemon_ctl_lock(cfg):
        return _up_fleet_unlocked(
            cfg,
            only=only,
            startup_wait_sec=wait_sec,
            cmd_builder=cmd_builder,
        )


def _pid_identity_verified(pid: int, meta: dict[str, Any] | None) -> bool:
    """Return True if `pid` strictly matches `meta`'s boot_id and proc_start (even if zombie)."""
    if not isinstance(meta, dict) or is_protected_pid(pid):
        return False
    if _safe_positive_pid(meta.get("pid")) != pid:
        return False
    rec_boot = str(meta.get("boot_id") or "").strip()
    cur_boot = host_boot_id()
    if cur_boot and (not rec_boot or not boot_id_matches(rec_boot, cur_boot)):
        return False
    rec_start = str(meta.get("proc_start") or "").strip()
    if not rec_start:
        return False
    cur_start = process_start_id(pid)
    return bool(cur_start and cur_start == rec_start)


def _reap_if_direct_child(pid: int, meta: dict[str, Any] | None = None) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return
    with _DETACHED_PROCS_LOCK:
        tracked = _DETACHED_PROCS.get(pid)
        if tracked is not None:
            if tracked.poll() is not None:
                _DETACHED_PROCS.pop(pid, None)
            return
    if sys.platform == "win32":
        return
    if not _pid_identity_verified(pid, meta):
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass


def _stop_verified_daemon(
    meta: dict[str, Any],
    *,
    timeout_sec: float = 5.0,
    stop_file: Path | None = None,
) -> dict[str, Any]:
    """Terminate a verified daemon process tree safely; returns a structured outcome dict."""
    grace = _validate_timeout_sec(timeout_sec)
    if not isinstance(meta, dict):
        return {
            "status": "refused_protected_pid",
            "ok": False,
            "pid": None,
            "error": "Daemon record metadata must be a mapping.",
        }

    raw_pid = meta.get("pid")
    if isinstance(raw_pid, bool) or not isinstance(raw_pid, int) or is_protected_pid(raw_pid):
        return {
            "status": "refused_protected_pid",
            "ok": False,
            "pid": _safe_positive_pid(raw_pid),
            "error": f"Refused to signal protected or invalid PID {raw_pid!r}.",
        }
    pid = raw_pid

    _reap_if_direct_child(pid, meta)
    if not lock_owner_is_alive(meta, require_verified_identity=False):
        return {
            "status": "already_stopped",
            "ok": True,
            "pid": pid,
            "reaped_stale": True,
        }

    if not lock_owner_is_alive(meta, require_verified_identity=True):
        return {
            "status": "refused_unverified_identity",
            "ok": False,
            "pid": pid,
            "error": (
                f"Refused to kill PID {pid}: live process identity could not be verified "
                "(missing/empty boot_id or proc_start, or unreadable process start time)."
            ),
        }

    rec_start = str(meta.get("proc_start") or "").strip()

    if sys.platform == "win32":
        wrote_stop_file = False
        safe_stop_file = (
            stop_file
            if stop_file is not None and not _is_link_or_parent_link(stop_file)
            else None
        )
        try:
            if safe_stop_file is not None:
                try:
                    safe_stop_file.parent.mkdir(parents=True, exist_ok=True)
                    if not _is_link_or_parent_link(safe_stop_file):
                        stop_payload = {
                            "pid": pid,
                            "boot_id": str(meta.get("boot_id") or "").strip(),
                            "proc_start": rec_start,
                            "ts": utc_now_iso(),
                        }
                        atomic_write_text(safe_stop_file, json.dumps(stop_payload) + "\n")
                        wrote_stop_file = True
                except OSError:
                    wrote_stop_file = False

            if wrote_stop_file:
                grace_deadline = time.monotonic() + grace
                while time.monotonic() < grace_deadline:
                    _reap_if_direct_child(pid, meta)
                    if not lock_owner_is_alive(meta, require_verified_identity=False):
                        return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
                    time.sleep(0.05)

            # Re-verify strict identity immediately before escalating to tree termination
            if not lock_owner_is_alive(meta, require_verified_identity=True):
                _reap_if_direct_child(pid, meta)
                if not lock_owner_is_alive(meta, require_verified_identity=False):
                    return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
                return {
                    "status": "refused_unverified_identity",
                    "ok": False,
                    "pid": pid,
                    "error": f"Refused to kill PID {pid}: identity could not be re-verified before termination.",
                }
            signaled = terminate_process_tree(pid, expected_start_id=rec_start, grace_sec=grace)
            if not signaled:
                _reap_if_direct_child(pid, meta)
                if not lock_owner_is_alive(meta, require_verified_identity=False):
                    return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
                return {
                    "status": "refused_unverified_identity",
                    "ok": False,
                    "pid": pid,
                    "error": f"Refused to kill PID {pid}: identity verification failed in terminate_process_tree.",
                }
            settle_deadline = time.monotonic() + max(0.5, min(grace, 2.0))
            while time.monotonic() < settle_deadline:
                _reap_if_direct_child(pid, meta)
                if not lock_owner_is_alive(meta, require_verified_identity=False):
                    _reap_if_direct_child(pid, meta)
                    return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
                time.sleep(0.05)
            _reap_if_direct_child(pid, meta)
            if not lock_owner_is_alive(meta, require_verified_identity=False):
                return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
            return {
                "status": "stop_failed",
                "ok": False,
                "pid": pid,
                "error": f"Process {pid} did not terminate within {grace}s",
            }
        finally:
            if wrote_stop_file and safe_stop_file is not None and not _is_link_or_parent_link(safe_stop_file):
                try:
                    safe_stop_file.unlink(missing_ok=True)
                except OSError:
                    pass

    # POSIX: single verified terminate_process_tree() call performs SIGTERM -> grace_sec -> re-verified SIGKILL.
    signaled = terminate_process_tree(pid, expected_start_id=rec_start, grace_sec=grace)
    _reap_if_direct_child(pid, meta)
    if not signaled:
        if not lock_owner_is_alive(meta, require_verified_identity=False):
            return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
        return {
            "status": "refused_unverified_identity",
            "ok": False,
            "pid": pid,
            "error": f"Refused to kill PID {pid}: identity verification failed in terminate_process_tree.",
        }

    # Short post-SIGKILL reap settle window for direct children (no stacked 2s wait loops)
    reap_deadline = time.monotonic() + 0.5
    while time.monotonic() < reap_deadline:
        _reap_if_direct_child(pid, meta)
        if not lock_owner_is_alive(meta, require_verified_identity=False):
            return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
        time.sleep(0.02)

    _reap_if_direct_child(pid, meta)
    if not lock_owner_is_alive(meta, require_verified_identity=False):
        return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
    return {
        "status": "stop_failed",
        "ok": False,
        "pid": pid,
        "error": f"Process {pid} did not terminate within {grace}s",
    }


def _external_running_entry(name: str, kind: str, ext_meta: dict[str, Any], *, reaped_stale: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    ext_pid = _safe_positive_pid(ext_meta.get("pid"))
    entry = {
        "name": name,
        "kind": kind,
        "status": "external_running",
        "external": True,
        "ok": False,
        "pid": ext_pid,
        "reaped_stale": reaped_stale,
        "error": (
            f"Daemon {name!r} is running as an unowned foreground CLI process (PID {ext_pid}); "
            "stop it from its terminal."
        ),
    }
    summary = {"name": name, "pid": ext_pid}
    return entry, summary


def _down_fleet_unlocked(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Internal implementation of `down_fleet`; caller must hold `_daemon_ctl_lock`."""
    tsec = _validate_timeout_sec(timeout_sec)
    _prune_detached_procs()
    specs = expected_daemons(cfg, only=only)
    scope = (only or "all").strip().lower()
    targets: list[tuple[str, str, Path]] = [(s.name, s.kind, s.record_path) for s in specs]
    seen = {s.name for s in specs}

    if cfg.paths.daemons_dir.is_dir() and not _is_link_or_parent_link(cfg.paths.daemons_dir, root=cfg.paths.root):
        for rec_p in sorted(cfg.paths.daemons_dir.glob("*.json")):
            if _is_link_or_parent_link(rec_p, root=cfg.paths.root):
                continue
            rname = rec_p.stem
            if rname.startswith(("pool_", "overseer_")) or rname in seen:
                continue
            rmeta = _read_record(rec_p, root=cfg.paths.root)
            rkind = _daemon_kind(rname, rmeta)
            if rkind is None:
                continue
            if scope != "all" and rkind != scope:
                continue
            targets.append((rname, rkind, rec_p))
            seen.add(rname)

    for rname, rkind in _collect_external_only_daemons(cfg, scope, seen):
        targets.append((rname, rkind, cfg.paths.daemons_dir / f"{rname}.json"))

    results: list[dict[str, Any] | None] = [None] * len(targets)
    external_running: list[dict[str, Any]] = []
    live_targets: list[tuple[int, str, str, Path, dict[str, Any], int | None]] = []
    all_ok = True
    cur_boot = host_boot_id()

    for idx, (name, kind, rec_path) in enumerate(targets):
        if _is_link_or_parent_link(rec_path, root=cfg.paths.root):
            ext_meta = _read_external_daemon_lock(cfg, name, kind)
            if ext_meta is not None:
                entry, summary = _external_running_entry(name, kind, ext_meta)
                results[idx] = entry
                external_running.append(summary)
                all_ok = False
                continue
            all_ok = False
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "refused_link",
                "ok": False,
                "pid": None,
                "reaped_stale": False,
                "error": f"Refusing to access symlink or junction: {rec_path}",
            }
            continue

        if not rec_path.exists():
            ext_meta = _read_external_daemon_lock(cfg, name, kind)
            if ext_meta is not None:
                entry, summary = _external_running_entry(name, kind, ext_meta)
                results[idx] = entry
                external_running.append(summary)
                all_ok = False
                continue
            _unlink_stop_sentinel(cfg, name)
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": False,
            }
            continue

        meta = _read_record(rec_path, root=cfg.paths.root)
        if meta is None:
            rec_path.unlink(missing_ok=True)
            _unlink_stop_sentinel(cfg, name)
            ext_meta = _read_external_daemon_lock(cfg, name, kind)
            if ext_meta is not None:
                entry, summary = _external_running_entry(name, kind, ext_meta, reaped_stale=True)
                results[idx] = entry
                external_running.append(summary)
                all_ok = False
                continue
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": True,
            }
            continue

        raw_pid = meta.get("pid")
        pid = _safe_positive_pid(raw_pid)
        rec_boot = str(meta.get("boot_id") or "").strip()
        wrong_boot = bool(rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot))
        if wrong_boot or pid is None:
            rec_path.unlink(missing_ok=True)
            _unlink_stop_sentinel(cfg, name)
            ext_meta = _read_external_daemon_lock(cfg, name, kind)
            if ext_meta is not None:
                entry, summary = _external_running_entry(name, kind, ext_meta, reaped_stale=True)
                results[idx] = entry
                external_running.append(summary)
                all_ok = False
                continue
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": pid,
                "reaped_stale": True,
            }
            continue

        if is_protected_pid(raw_pid):
            # If this record points to self/parent with a non-empty proc_start that demonstrably mismatches,
            # it is a stale recycled-PID record and can be cleaned up safely without signaling.
            rec_start = str(meta.get("proc_start") or "").strip()
            if raw_pid > 1 and rec_start:
                cur_start = process_start_id(raw_pid)
                if cur_start and cur_start != rec_start:
                    rec_path.unlink(missing_ok=True)
                    _unlink_stop_sentinel(cfg, name)
                    ext_meta = _read_external_daemon_lock(cfg, name, kind)
                    if ext_meta is not None:
                        entry, summary = _external_running_entry(name, kind, ext_meta, reaped_stale=True)
                        results[idx] = entry
                        external_running.append(summary)
                        all_ok = False
                        continue
                    results[idx] = {
                        "name": name,
                        "kind": kind,
                        "status": "already_stopped",
                        "ok": True,
                        "pid": pid,
                        "reaped_stale": True,
                    }
                    continue
            live_targets.append((idx, name, kind, rec_path, meta, pid))
            continue

        _reap_if_direct_child(raw_pid, meta)
        if not lock_owner_is_alive(meta):
            rec_path.unlink(missing_ok=True)
            _unlink_stop_sentinel(cfg, name)
            ext_meta = _read_external_daemon_lock(cfg, name, kind)
            if ext_meta is not None:
                entry, summary = _external_running_entry(name, kind, ext_meta, reaped_stale=True)
                results[idx] = entry
                external_running.append(summary)
                all_ok = False
                continue
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": pid,
                "reaped_stale": True,
            }
            continue

        live_targets.append((idx, name, kind, rec_path, meta, pid))

    def _safe_stop_file(name: str) -> Path | None:
        sp = _stop_sentinel_path(cfg, name)
        return None if _is_link_or_parent_link(sp, root=cfg.paths.root) else sp

    stop_results_by_idx: dict[int, Any] = {}
    if len(live_targets) == 1:
        idx, name, _kind, _rec_path, meta, _pid = live_targets[0]
        stop_results_by_idx[idx] = _stop_verified_daemon(
            meta,
            timeout_sec=tsec,
            stop_file=_safe_stop_file(name),
        )
    elif len(live_targets) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(live_targets), 8)) as pool:
            fut_map = {
                pool.submit(
                    _stop_verified_daemon,
                    meta,
                    timeout_sec=tsec,
                    stop_file=_safe_stop_file(name),
                ): idx
                for idx, name, _kind, _rec_path, meta, _pid in live_targets
            }
            for fut, idx in fut_map.items():
                stop_results_by_idx[idx] = fut.result()

    for idx, name, kind, rec_path, _meta, pid in live_targets:
        stop_res = stop_results_by_idx.get(idx)
        if isinstance(stop_res, dict):
            ok_flag = bool(stop_res.get("ok", False))
            status_val = str(stop_res.get("status") or ("stopped" if ok_flag else "stop_failed"))
            if ok_flag:
                if not _is_link_or_parent_link(rec_path, root=cfg.paths.root):
                    rec_path.unlink(missing_ok=True)
                _unlink_stop_sentinel(cfg, name)
                _rotate_log_if_needed(cfg.paths.daemon_logs_dir / f"{name}.log", root=cfg.paths.root)
                if status_val == "stopped":
                    log_event(cfg, "daemon_ctl", "daemon_stop", touch_hb=False, daemon=name, pid=pid)
                ext_meta = _read_external_daemon_lock(cfg, name, kind)
                if ext_meta is not None:
                    entry, summary = _external_running_entry(
                        name,
                        kind,
                        ext_meta,
                        reaped_stale=bool(stop_res.get("reaped_stale", False)),
                    )
                    results[idx] = entry
                    external_running.append(summary)
                    all_ok = False
                    continue
                results[idx] = {
                    "name": name,
                    "kind": kind,
                    "status": status_val,
                    "ok": True,
                    "pid": pid,
                    "reaped_stale": bool(stop_res.get("reaped_stale", False)),
                }
            else:
                all_ok = False
                results[idx] = {
                    "name": name,
                    "kind": kind,
                    "status": status_val,
                    "ok": False,
                    "pid": pid,
                    "error": sanitize_error_for_client(
                        stop_res.get("error") or f"Process {pid} did not terminate within {tsec}s"
                    ),
                }
        elif bool(stop_res):
            if not _is_link_or_parent_link(rec_path, root=cfg.paths.root):
                rec_path.unlink(missing_ok=True)
            _unlink_stop_sentinel(cfg, name)
            _rotate_log_if_needed(cfg.paths.daemon_logs_dir / f"{name}.log", root=cfg.paths.root)
            log_event(cfg, "daemon_ctl", "daemon_stop", touch_hb=False, daemon=name, pid=pid)
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "stopped",
                "ok": True,
                "pid": pid,
                "reaped_stale": False,
            }
        else:
            all_ok = False
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "stop_failed",
                "ok": False,
                "pid": pid,
                "error": f"Process {pid} did not terminate within {tsec}s",
            }

    _prune_detached_procs()
    final_results = [r for r in results if r is not None]
    err_summary = (
        "" if all_ok else _summarize_daemon_errors(final_results, fallback="One or more daemons failed to stop.")
    )
    out: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ok": all_ok,
        "only": only,
        "external_running": external_running,
        "daemons": final_results,
        "error_summary": err_summary,
    }
    if not all_ok:
        out["error"] = err_summary
    return out


def down_fleet(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Stop managed background daemons safely using strict PID+boot_id+proc_start verification."""
    tsec = _validate_timeout_sec(timeout_sec)
    expected_daemons(cfg, only=only)
    pad = tsec + 15.0
    lock_timeout = max(30.0, pad if math.isfinite(pad) else 3600.0)
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        return _down_fleet_unlocked(cfg, only=only, timeout_sec=tsec)


def stop_named_daemon(
    cfg: FleetConfig,
    name: str,
    *,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Stop a single verified managed daemon by record name without killing unrelated processes."""
    safe_name = str(name or "").strip()
    if not safe_name or not re.fullmatch(r"[A-Za-z0-9._-]+", safe_name):
        return {"ok": False, "name": safe_name, "status": "invalid_name", "error": "Invalid daemon name."}
    tsec = _validate_timeout_sec(timeout_sec)
    pad = tsec + 15.0
    lock_timeout = max(30.0, pad if math.isfinite(pad) else 3600.0)
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        rec_path = cfg.paths.daemons_dir / f"{safe_name}.json"
        meta = _read_record(rec_path, root=cfg.paths.root)
        if not isinstance(meta, dict):
            return {"ok": True, "name": safe_name, "status": "not_running", "reaped_stale": False}
        pid = _safe_positive_pid(meta.get("pid"))
        stop_res = _stop_verified_daemon(
            meta,
            timeout_sec=tsec,
            stop_file=_stop_sentinel_path(cfg, safe_name),
        )
        if isinstance(stop_res, dict) and stop_res.get("ok"):
            if not _is_link_or_parent_link(rec_path, root=cfg.paths.root):
                rec_path.unlink(missing_ok=True)
            _unlink_stop_sentinel(cfg, safe_name)
            _rotate_log_if_needed(cfg.paths.daemon_logs_dir / f"{safe_name}.log", root=cfg.paths.root)
            if not stop_res.get("reaped_stale"):
                log_event(cfg, "daemon_ctl", "daemon_stop", touch_hb=False, daemon=safe_name, pid=pid)
            return {
                "ok": True,
                "name": safe_name,
                "status": str(stop_res.get("status") or "stopped"),
                "pid": pid,
                "reaped_stale": bool(stop_res.get("reaped_stale", False)),
            }
        err_msg = (
            stop_res.get("error")
            if isinstance(stop_res, dict)
            else f"Process {pid} did not terminate within {tsec}s"
        )
        return {
            "ok": False,
            "name": safe_name,
            "status": str((stop_res or {}).get("status") or "stop_failed") if isinstance(stop_res, dict) else "stop_failed",
            "pid": pid,
            "error": sanitize_error_for_client(err_msg),
        }


def restart_fleet(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
    startup_wait_sec: float = 0.3,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None = None,
) -> dict[str, Any]:
    """Atomically stop and restart managed background daemons under a single control lock."""
    tsec = _validate_timeout_sec(timeout_sec)
    wait_sec = _validate_timeout_sec(startup_wait_sec, allow_zero=True, name="startup_wait_sec")
    expected_daemons(cfg, only=only)
    pad = tsec + 15.0
    lock_timeout = max(30.0, pad if math.isfinite(pad) else 3600.0)
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        stopped = _down_fleet_unlocked(cfg, only=only, timeout_sec=tsec)
        if not stopped["ok"]:
            ext_running = list(stopped.get("external_running") or [])
            if ext_running:
                ext_desc = ", ".join(f"{e['name']} (PID {e['pid']})" for e in ext_running)
                err_msg = sanitize_error_for_client(
                    f"Foreground daemon(s) still running ({ext_desc}); "
                    "stop them from their terminal before restarting; aborting restart."
                )
            else:
                base_err = str(
                    stopped.get("error_summary")
                    or stopped.get("error")
                    or "Failed to stop one or more daemons cleanly"
                ).strip()
                if "aborting restart" not in base_err.lower():
                    base_err = f"{base_err}; aborting restart."
                err_msg = sanitize_error_for_client(base_err)
            return {
                "ts": utc_now_iso(),
                "ok": False,
                "only": only,
                "external_running": ext_running,
                "down": stopped,
                "up": None,
                "error": err_msg,
                "error_summary": err_msg,
            }
        started = _up_fleet_unlocked(
            cfg,
            only=only,
            startup_wait_sec=wait_sec,
            cmd_builder=cmd_builder,
        )
        ok_all = bool(stopped["ok"] and started["ok"])
        err_summary = (
            ""
            if ok_all
            else sanitize_error_for_client(
                started.get("error_summary") or started.get("error") or "One or more daemons failed to restart."
            )
        )
        out: dict[str, Any] = {
            "ts": utc_now_iso(),
            "ok": ok_all,
            "only": only,
            "external_running": [],
            "down": stopped,
            "up": started,
            "error_summary": err_summary,
        }
        if not ok_all:
            out["error"] = err_summary
        return out
