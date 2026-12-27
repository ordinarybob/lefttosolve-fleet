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
import json
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import FleetConfig, atomic_write_text
from .events import log_event, utc_now_iso
from .resources import (
    host_boot_id,
    lock_owner_is_alive,
    process_start_id,
    terminate_process_tree,
)

_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB per daemon log before single-generation rotation
_CTL_LOCK_NAME = ".ctl.lock"
_VALID_ONLY = ("all", "refresher", "submitter", "hygiene")
_DETACHED_PROCS: dict[int, subprocess.Popen[bytes]] = {}
_DETACHED_PROCS_LOCK = threading.Lock()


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


def _daemon_kind(name: str) -> str:
    if name == "refresher":
        return "refresher"
    if name == "hygiene":
        return "hygiene"
    return "submitter"


def _python_daemon_prefix() -> list[str]:
    """Build Python invocation prefix forwarding parent isolation flags and UTF-8 mode."""
    cmd = [sys.executable]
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


def _read_record(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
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
    meta = _read_record(lock_path)
    if meta is None:
        return None
    try:
        pid = int(meta.get("pid") or 0)
    except (TypeError, ValueError):
        return None
    if pid <= 0 or not lock_owner_is_alive(meta):
        return None
    return meta


def _rotate_log_if_needed(log_path: Path, max_bytes: int = _MAX_LOG_BYTES) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        if log_path.is_symlink() or not log_path.is_file():
            return
        if log_path.stat().st_size > max_bytes:
            backup = log_path.with_name(log_path.name + ".1")
            if not backup.is_symlink():
                os.replace(log_path, backup)
    except OSError:
        pass


def _tail_log_lines(log_path: Path, max_lines: int = 10) -> list[str]:
    if not log_path.is_file() or log_path.is_symlink():
        return []
    try:
        raw = log_path.read_bytes()
        # Read at most the last 8 KiB to stay fast even on large logs
        snippet = raw[-8192:].decode("utf-8", errors="replace")
        lines = [ln.rstrip() for ln in snippet.splitlines() if ln.strip()]
        return lines[-max_lines:]
    except OSError:
        return []


@contextlib.contextmanager
def _daemon_ctl_lock(cfg: FleetConfig, timeout_sec: float = 30.0) -> Iterator[None]:
    """Serialize `up`/`down`/`restart` operations with an atomic `O_CREAT|O_EXCL` lock and stale reaping."""
    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.paths.daemons_dir / _CTL_LOCK_NAME
    deadline = time.monotonic() + max(0.5, timeout_sec)
    acquired = False
    token = f"{os.getpid()}:{time.time_ns()}"

    meta = json.dumps(
        {
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "token": token,
            "ts": utc_now_iso(),
        }
    ).encode("utf-8")

    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, meta)
                try:
                    os.fsync(fd)
                except OSError:
                    pass
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            # Reap only if holder is demonstrably dead/previous-boot and file is settled
            try:
                st = lock_path.stat()
                age = time.time() - st.st_mtime
                holder = _read_record(lock_path)
                if age > 1.0 and (holder is None or not lock_owner_is_alive(holder)):
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for daemon control lock {lock_path}")
            time.sleep(0.05)

    try:
        yield
    finally:
        if acquired:
            try:
                cur = _read_record(lock_path)
                if cur is None or cur.get("token") == token:
                    lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def _spawn_detached(cmd: list[str], *, cwd: Path, log_path: Path) -> subprocess.Popen[bytes]:
    """Spawn a detached background process surviving terminal exit across Windows, Linux, and macOS."""
    _rotate_log_if_needed(log_path)
    if log_path.is_symlink():
        raise OSError(f"Refusing to write daemon log through symlink: {log_path}")
    log_path.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8:replace"
    # Managed background daemons follow fleet.config.json rather than inherited shell overrides
    env.pop("LTS_AGGRESSIVENESS", None)
    env.pop("OMA_GITHUB_HANDLE", None)

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW detaches Ctrl-C without spawning a console window.
        # (Never combine DETACHED_PROCESS with CREATE_NO_WINDOW; Win32 treats them as mutually exclusive.)
        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )
        kwargs["creationflags"] = cflags
    else:
        kwargs["start_new_session"] = True

    with log_path.open("ab") as log_fh:
        banner = f"\n=== lts-fleet up @ {utc_now_iso()} | cmd={' '.join(cmd)} ===\n".encode("utf-8")
        log_fh.write(banner)
        log_fh.flush()
        kwargs["stdout"] = log_fh
        kwargs["stderr"] = subprocess.STDOUT
        proc = subprocess.Popen(cmd, **kwargs)
    return proc


def daemon_status(cfg: FleetConfig, *, only: str = "all") -> dict[str, Any]:
    """Read-only status snapshot for configured, stray recorded, and foreground CLI daemons."""
    _prune_detached_procs()
    specs = expected_daemons(cfg, only=only)
    spec_by_name = {s.name: s for s in specs}

    # Include any stray recorded daemons (e.g., submitter-2 after submitter_count decreased to 1)
    names: list[str] = [s.name for s in specs]
    seen_names: set[str] = set(names)
    scope = (only or "all").strip().lower()
    if cfg.paths.daemons_dir.is_dir():
        for rec_p in sorted(cfg.paths.daemons_dir.glob("*.json")):
            if rec_p.is_symlink():
                continue
            rname = rec_p.stem
            if rname.startswith("pool_") or rname in seen_names:
                continue
            rkind = _daemon_kind(rname)
            if scope != "all" and rkind != scope:
                continue
            names.append(rname)
            seen_names.add(rname)

    # Also surface any live unconfigured foreground submitters (e.g., manual `submitter --name submitter-2`)
    if scope in ("all", "submitter") and cfg.paths.handoff_dir.is_dir():
        for lock_p in sorted(cfg.paths.handoff_dir.glob("daemon_*.lock")):
            if lock_p.is_symlink():
                continue
            rname = lock_p.stem[len("daemon_") :]
            if not rname or rname in seen_names:
                continue
            if _read_external_daemon_lock(cfg, rname, "submitter") is not None:
                names.append(rname)
                seen_names.add(rname)

    # Surface a live foreground hygiene daemon even when hygiene.enabled is False in config
    if scope in ("all", "hygiene") and "hygiene" not in seen_names:
        if _read_external_daemon_lock(cfg, "hygiene", "hygiene") is not None:
            names.append("hygiene")
            seen_names.add("hygiene")

    entries: list[dict[str, Any]] = []
    running_configured = 0
    running_total = 0
    for name in names:
        spec = spec_by_name.get(name)
        kind = spec.kind if spec else _daemon_kind(name)
        rec_path = spec.record_path if spec else (cfg.paths.daemons_dir / f"{name}.json")
        default_log = spec.log_path if spec else (cfg.paths.daemon_logs_dir / f"{name}.log")
        meta = _read_record(rec_path)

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
                    "pid": int(meta.get("pid") or 0) or None,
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
                    "pid": int(ext_meta["pid"]),
                    "started_at": str(ext_meta.get("started_at") or ""),
                    "log_path": str(default_log),
                }
            )
            continue

        if meta is None:
            has_corrupt = rec_path.is_file() and not rec_path.is_symlink()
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
                "pid": int(meta.get("pid") or 0) or None,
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


def _up_fleet_unlocked(
    cfg: FleetConfig,
    *,
    only: str = "all",
    startup_wait_sec: float = 0.3,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None = None,
) -> dict[str, Any]:
    """Internal implementation of `up_fleet`; caller must hold `_daemon_ctl_lock`."""
    _prune_detached_procs()
    cfg.paths.ensure_runtime_dirs()
    specs = expected_daemons(cfg, only=only)
    results: list[dict[str, Any]] = []
    all_ok = True

    for spec in specs:
        existing = _read_record(spec.record_path)
        if existing is not None and lock_owner_is_alive(existing):
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "already_running",
                    "action": "already_running",
                    "external": False,
                    "ok": True,
                    "pid": int(existing.get("pid") or 0),
                    "log_path": str(existing.get("log_path") or spec.log_path),
                }
            )
            continue

        ext_meta = _read_external_daemon_lock(cfg, spec.name, spec.kind)
        if ext_meta is not None:
            # Clean any dead/stale managed record without disturbing the live foreground daemon
            if spec.record_path.exists() and not spec.record_path.is_symlink():
                spec.record_path.unlink(missing_ok=True)
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "already_running",
                    "action": "already_running_external",
                    "external": True,
                    "ok": True,
                    "pid": int(ext_meta["pid"]),
                    "log_path": str(spec.log_path),
                }
            )
            continue

        # Reap dead/previous-boot/corrupt PID record cleanly before spawning
        reaped_stale = False
        if spec.record_path.exists() and not spec.record_path.is_symlink():
            spec.record_path.unlink(missing_ok=True)
            reaped_stale = True

        cmd = cmd_builder(spec) if cmd_builder is not None else list(spec.cmd)
        try:
            proc = _spawn_detached(cmd, cwd=cfg.paths.root, log_path=spec.log_path)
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
                    "error": str(exc),
                }
            )
            continue

        # Brief startup stability check so immediate launch crashes surface clearly
        deadline = time.monotonic() + max(0.0, startup_wait_sec)
        exited_rc: int | None = None
        while True:
            rc = proc.poll()
            if rc is not None:
                exited_rc = rc
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.05, max(0.01, deadline - time.monotonic())))

        if exited_rc is not None:
            all_ok = False
            tail = _tail_log_lines(spec.log_path, max_lines=10)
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

        with _DETACHED_PROCS_LOCK:
            _DETACHED_PROCS[proc.pid] = proc
        record = {
            "name": spec.name,
            "kind": spec.kind,
            "pid": proc.pid,
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(proc.pid),
            "started_at": utc_now_iso(),
            "log_path": str(spec.log_path),
            "cmd": cmd,
        }
        atomic_write_text(spec.record_path, json.dumps(record, indent=2) + "\n")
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

    return {
        "ts": utc_now_iso(),
        "ok": all_ok,
        "only": only,
        "daemons": results,
    }


def up_fleet(
    cfg: FleetConfig,
    *,
    only: str = "all",
    startup_wait_sec: float = 0.3,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None = None,
) -> dict[str, Any]:
    """Start configured fleet background daemons idempotently in detached mode."""
    expected_daemons(cfg, only=only)
    cfg.paths.ensure_runtime_dirs()
    with _daemon_ctl_lock(cfg):
        return _up_fleet_unlocked(
            cfg,
            only=only,
            startup_wait_sec=startup_wait_sec,
            cmd_builder=cmd_builder,
        )


def _reap_if_direct_child(pid: int) -> None:
    if pid <= 0:
        return
    with _DETACHED_PROCS_LOCK:
        tracked = _DETACHED_PROCS.get(pid)
        if tracked is not None:
            if tracked.poll() is not None:
                _DETACHED_PROCS.pop(pid, None)
            return
    if sys.platform == "win32":
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass


def _stop_verified_daemon(meta: dict[str, Any], *, timeout_sec: float = 5.0) -> bool:
    """Terminate a verified daemon process tree safely; returns True when confirmed dead."""
    pid = int(meta.get("pid") or 0)
    if pid <= 0 or pid == os.getpid():
        return False
    _reap_if_direct_child(pid)
    if not lock_owner_is_alive(meta):
        return True

    if sys.platform == "win32":
        # Re-verify identity immediately before tree termination
        if not lock_owner_is_alive(meta):
            _reap_if_direct_child(pid)
            return True
        terminate_process_tree(pid)
        deadline = time.monotonic() + max(0.5, timeout_sec)
        while time.monotonic() < deadline:
            _reap_if_direct_child(pid)
            if not lock_owner_is_alive(meta):
                _reap_if_direct_child(pid)
                return True
            time.sleep(0.05)
        _reap_if_direct_child(pid)
        return not lock_owner_is_alive(meta)

    # POSIX: graceful SIGTERM to process group first, then escalate to SIGKILL only if still same owner
    try:
        os.killpg(pid, signal.SIGTERM)
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    deadline = time.monotonic() + max(0.2, timeout_sec)
    while time.monotonic() < deadline:
        _reap_if_direct_child(pid)
        if not lock_owner_is_alive(meta):
            return True
        time.sleep(0.05)

    _reap_if_direct_child(pid)
    if lock_owner_is_alive(meta):
        terminate_process_tree(pid)
        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            _reap_if_direct_child(pid)
            if not lock_owner_is_alive(meta):
                return True
            time.sleep(0.05)

    _reap_if_direct_child(pid)
    return not lock_owner_is_alive(meta)


def _down_fleet_unlocked(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Internal implementation of `down_fleet`; caller must hold `_daemon_ctl_lock`."""
    _prune_detached_procs()
    specs = expected_daemons(cfg, only=only)
    scope = (only or "all").strip().lower()
    targets: list[tuple[str, str, Path]] = [(s.name, s.kind, s.record_path) for s in specs]
    seen = {s.name for s in specs}

    if cfg.paths.daemons_dir.is_dir():
        for rec_p in sorted(cfg.paths.daemons_dir.glob("*.json")):
            if rec_p.is_symlink():
                continue
            rname = rec_p.stem
            if rname.startswith("pool_") or rname in seen:
                continue
            rkind = _daemon_kind(rname)
            if scope != "all" and rkind != scope:
                continue
            targets.append((rname, rkind, rec_p))

    results: list[dict[str, Any] | None] = [None] * len(targets)
    live_targets: list[tuple[int, str, str, Path, dict[str, Any], int | None]] = []
    all_ok = True

    for idx, (name, kind, rec_path) in enumerate(targets):
        if not rec_path.exists() or rec_path.is_symlink():
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": False,
            }
            continue

        meta = _read_record(rec_path)
        if meta is None:
            rec_path.unlink(missing_ok=True)
            results[idx] = {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": True,
            }
            continue

        pid = int(meta.get("pid") or 0) or None
        if pid is not None:
            _reap_if_direct_child(pid)
        if not lock_owner_is_alive(meta):
            rec_path.unlink(missing_ok=True)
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

    stopped_by_idx: dict[int, bool] = {}
    if len(live_targets) == 1:
        idx, _name, _kind, _rec_path, meta, _pid = live_targets[0]
        stopped_by_idx[idx] = _stop_verified_daemon(meta, timeout_sec=timeout_sec)
    elif len(live_targets) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(live_targets), 8)) as pool:
            fut_map = {
                pool.submit(_stop_verified_daemon, meta, timeout_sec=timeout_sec): idx
                for idx, _name, _kind, _rec_path, meta, _pid in live_targets
            }
            for fut, idx in fut_map.items():
                stopped_by_idx[idx] = bool(fut.result())

    for idx, name, kind, rec_path, _meta, pid in live_targets:
        if stopped_by_idx.get(idx, False):
            rec_path.unlink(missing_ok=True)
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
                "error": f"Process {pid} did not terminate within {timeout_sec}s",
            }

    _prune_detached_procs()
    return {
        "ts": utc_now_iso(),
        "ok": all_ok,
        "only": only,
        "daemons": [r for r in results if r is not None],
    }


def down_fleet(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Stop managed background daemons safely using strict PID+boot_id+proc_start verification."""
    expected_daemons(cfg, only=only)
    lock_timeout = max(30.0, float(timeout_sec) + 15.0)
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        return _down_fleet_unlocked(cfg, only=only, timeout_sec=timeout_sec)


def restart_fleet(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
    startup_wait_sec: float = 0.3,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None = None,
) -> dict[str, Any]:
    """Atomically stop and restart managed background daemons under a single control lock."""
    expected_daemons(cfg, only=only)
    lock_timeout = max(30.0, float(timeout_sec) + 15.0)
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        stopped = _down_fleet_unlocked(cfg, only=only, timeout_sec=timeout_sec)
        if not stopped["ok"]:
            return {
                "ts": utc_now_iso(),
                "ok": False,
                "only": only,
                "down": stopped,
                "up": None,
                "error": "Failed to stop one or more daemons cleanly; aborting restart.",
            }
        started = _up_fleet_unlocked(
            cfg,
            only=only,
            startup_wait_sec=startup_wait_sec,
            cmd_builder=cmd_builder,
        )
        return {
            "ts": utc_now_iso(),
            "ok": bool(stopped["ok"] and started["ok"]),
            "only": only,
            "down": stopped,
            "up": started,
        }
