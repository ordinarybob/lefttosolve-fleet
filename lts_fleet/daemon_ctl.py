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
import http.client
import inspect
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
from urllib.parse import urlparse

from .config import (
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    is_loopback_host,
    open_atomic_append_log,
    redact_text_secrets,
    reject_json_constant,
    release_reapable_lock,
    resolve_console_python,
    sanitize_error_for_client,
)
from .events import log_event, utc_now_iso
from .resources import (
    _batch_proc_status,
    boot_id_or_win_start_matches,
    hidden_subprocess_kwargs,
    host_boot_id,
    is_protected_pid,
    lock_owner_is_alive,
    lock_owner_status,
    process_start_id,
    terminate_process_tree,
)

_ORIG_LOCK_OWNER_IS_ALIVE = lock_owner_is_alive

_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB per daemon log before single-generation rotation
_MAX_TAIL_BYTES = 8192
_MAX_RECORD_BYTES = 1024 * 1024
_CTL_LOCK_NAME = ".ctl.lock"
_DISPATCH_LOCK_NAME = ".dispatch.lock"
_UNVERIFIABLE_LOCK_STALE_SEC = 300.0
_UNVERIFIABLE_CORE_RECORD_STALE_SEC = 60.0
_VALID_ONLY = ("all", "refresher", "submitter", "hygiene", "mcp")
_DETACHED_PROCS: dict[int, subprocess.Popen[bytes]] = {}
_DETACHED_PROCS_LOCK = threading.Lock()


def _owner_status(
    meta: dict[str, Any],
    *,
    _proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
) -> str:
    """Return `'alive'`, `'dead'`, or `'unverifiable'`, honoring patched `lock_owner_is_alive`."""
    if lock_owner_is_alive is not _ORIG_LOCK_OWNER_IS_ALIVE:
        return "alive" if lock_owner_is_alive(meta) else "dead"
    return lock_owner_status(meta, _proc_cache=_proc_cache)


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
    cur_boot = host_boot_id()
    raw_boot = meta.get("boot_id")
    rec_boot = raw_boot.strip() if isinstance(raw_boot, str) else ""
    if raw_boot is not None and raw_boot != "" and not isinstance(raw_boot, str):
        return False
    cur_start = process_start_id(my_pid)
    raw_start = meta.get("proc_start")
    rec_start = raw_start.strip() if isinstance(raw_start, str) else ""
    if raw_start is not None and raw_start != "" and not isinstance(raw_start, str):
        return False
    if cur_boot:
        if not rec_boot or not boot_id_or_win_start_matches(rec_boot, cur_boot, my_pid, rec_start):
            return False
    elif rec_boot:
        return False
    if cur_start:
        if not rec_start or cur_start != rec_start:
            return False
    elif rec_start:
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
    kind: str  # "refresher" | "submitter" | "hygiene" | "mcp"
    cmd: list[str]
    record_path: Path
    log_path: Path


def mcp_endpoint_path(cfg: FleetConfig) -> Path:
    """Return the path to the private loopback shared HTTP MCP endpoint metadata file."""
    return cfg.paths.daemons_dir / "mcp_endpoint.json"


def mcp_endpoint_preserve_path(cfg: FleetConfig) -> Path:
    """Return the short-lived sentinel path that preserves `mcp_endpoint.json` across restarts."""
    ep_path = mcp_endpoint_path(cfg)
    return ep_path.with_name(f"{ep_path.name}.preserve")


def _write_mcp_preserve_sentinel(cfg: FleetConfig) -> bool:
    preserve_path = mcp_endpoint_preserve_path(cfg)
    if _is_link_or_parent_link(preserve_path, root=cfg.paths.root):
        return False
    try:
        preserve_path.parent.mkdir(parents=True, exist_ok=True)
        if _is_link_or_parent_link(preserve_path, root=cfg.paths.root):
            return False
        payload = {
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "ts": utc_now_iso(),
            "preserve": True,
        }
        atomic_write_text(preserve_path, json.dumps(payload) + "\n")
        return True
    except OSError:
        return False


def _unlink_mcp_preserve_sentinel(cfg: FleetConfig) -> None:
    preserve_path = mcp_endpoint_preserve_path(cfg)
    if _is_link_or_parent_link(preserve_path, root=cfg.paths.root):
        return
    try:
        preserve_path.unlink(missing_ok=True)
    except OSError:
        pass


def _is_mcp_running(cfg: FleetConfig) -> bool:
    """Return True if the shared HTTP MCP daemon is currently running."""
    mcp_rec = _read_record(cfg.paths.daemons_dir / "mcp.json", root=cfg.paths.root)
    if mcp_rec is not None and _safe_positive_pid(mcp_rec.get("pid")) is not None and lock_owner_is_alive(mcp_rec):
        return True
    return read_live_shared_mcp_endpoint(cfg, probe_health=False) is not None


def _is_valid_loopback_mcp_url(raw_url: Any, expected_path: str) -> bool:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    try:
        parsed = urlparse(raw_url.strip())
    except ValueError:
        return False
    if parsed.scheme != "http" or parsed.path != expected_path:
        return False
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host or not is_loopback_host(host):
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    return port is not None and 1 <= port <= 65535


def read_live_shared_mcp_endpoint(
    cfg: FleetConfig,
    *,
    probe_health: bool = False,
) -> dict[str, Any] | None:
    """Return validated live dual-role shared HTTP MCP endpoint metadata, or None."""
    ep_path = mcp_endpoint_path(cfg)
    meta = _read_record(ep_path, root=cfg.paths.root)
    if meta is None:
        return None
    pid = _safe_positive_pid(meta.get("pid"))
    if pid is None:
        return None
    owner_state = _owner_status(meta)
    if owner_state == "dead":
        return None
    if owner_state == "unverifiable" and not probe_health and sys.platform != "win32":
        return None
    host = str(meta.get("host") or "").strip().lower().strip("[]")
    if not host or not is_loopback_host(host):
        return None
    raw_port = meta.get("port")
    if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
        return None
    solver_url = meta.get("solver_url")
    overseer_url = meta.get("overseer_url")
    if not _is_valid_loopback_mcp_url(solver_url, "/mcp/solver"):
        return None
    if not _is_valid_loopback_mcp_url(overseer_url, "/mcp/overseer"):
        return None
    solver_tok = meta.get("solver_token")
    overseer_tok = meta.get("overseer_token")
    if (
        not isinstance(solver_tok, str)
        or not solver_tok.strip()
        or not isinstance(overseer_tok, str)
        or not overseer_tok.strip()
        or solver_tok.strip() == overseer_tok.strip()
    ):
        return None
    if probe_health:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(host, raw_port, timeout=0.5)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            body = resp.read(8192)
            if resp.status != 200:
                return None
            health = json.loads(body.decode("utf-8", errors="replace"), parse_constant=reject_json_constant)
            if not isinstance(health, dict):
                return None
            if health.get("ok") is not True or health.get("shared_roles") is not True:
                return None
            if health.get("pid") != pid:
                return None
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
    return {
        **meta,
        "pid": pid,
        "host": host,
        "port": raw_port,
        "solver_url": str(solver_url).strip(),
        "overseer_url": str(overseer_url).strip(),
        "solver_token": solver_tok.strip(),
        "overseer_token": overseer_tok.strip(),
    }


def ensure_shared_mcp_daemon(
    cfg: FleetConfig,
    *,
    startup_wait_sec: float = 5.0,
) -> dict[str, Any] | None:
    """Ensure the shared loopback dual-role HTTP MCP daemon is running and healthy."""
    wait_sec = _validate_timeout_sec(startup_wait_sec, allow_zero=True, name="startup_wait_sec")
    ep = read_live_shared_mcp_endpoint(cfg, probe_health=True)
    if ep is not None:
        return ep
    cfg.paths.ensure_runtime_dirs()
    with _daemon_ctl_lock(cfg):
        ep = read_live_shared_mcp_endpoint(cfg, probe_health=True)
        if ep is not None:
            return ep
        up_res = _up_fleet_unlocked(cfg, only="mcp", startup_wait_sec=0.3)
        if not up_res.get("ok"):
            return None
        rec_path = cfg.paths.daemons_dir / "mcp.json"
        deadline = time.monotonic() + max(0.2, wait_sec)
        while time.monotonic() < deadline:
            ep = read_live_shared_mcp_endpoint(cfg, probe_health=True)
            if ep is not None:
                return ep
            rec = _read_record(rec_path, root=cfg.paths.root)
            if rec is None or not lock_owner_is_alive(rec):
                return None
            time.sleep(0.05)
        return read_live_shared_mcp_endpoint(cfg, probe_health=True)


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
    if stem == "mcp":
        return ("core", "mcp")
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
        if mk == "mcp":
            return ("core", "mcp")
        if mk == "pool":
            return ("pool", "pool")
        if mk in ("overseer", "harness_overseer"):
            return ("overseer", "overseer")
    return None


def _daemon_kind(name: str, meta: dict[str, Any] | None = None) -> str | None:
    classified = classify_daemon_record_name(name, meta)
    if classified is None or classified[0] != "core":
        return None
    return classified[1]


def _build_proc_cache(metas: list[dict[str, Any] | None]) -> dict[int, tuple[bool, bool, str]] | None:
    pids: set[int] = set()
    for meta in metas:
        if isinstance(meta, dict):
            pid = _safe_positive_pid(meta.get("pid"))
            if pid is not None:
                pids.add(pid)
    if not pids:
        return None
    try:
        return _batch_proc_status(pids)
    except Exception:
        return None


def list_managed_daemon_records(
    cfg: FleetConfig,
    *,
    include_core: bool = True,
    include_pools: bool = True,
    include_overseers: bool = True,
    _proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
) -> list[dict[str, Any]]:
    """Read-only unified listing of core, pool, and overseer records under `claims/daemons/`."""
    ddir = cfg.paths.daemons_dir
    if _is_link_or_parent_link(ddir, root=cfg.paths.root) or not ddir.is_dir():
        return []
    parsed: list[tuple[Path, str, str, str, dict[str, Any] | None]] = []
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
        parsed.append((rec_p, stem, category, kind, meta))
    proc_cache = _proc_cache if _proc_cache is not None else _build_proc_cache([p[4] for p in parsed])
    records: list[dict[str, Any]] = []
    for rec_p, stem, category, kind, meta in parsed:
        owner_state = _owner_status(meta, _proc_cache=proc_cache) if meta is not None else "dead"
        is_alive = owner_state == "alive" or (owner_state == "unverifiable" and sys.platform == "win32")
        pid_val = _safe_positive_pid((meta or {}).get("pid"))
        state_val = (
            "unverifiable"
            if owner_state == "unverifiable"
            else ("running" if is_alive else ("corrupt" if meta is None else "stale"))
        )
        entry: dict[str, Any] = {
            "name": stem,
            "category": category,
            "kind": kind,
            "record_path": str(rec_p),
            "running": bool(is_alive),
            "stale": bool(owner_state == "dead"),
            "corrupt": bool(meta is None),
            "state": state_val,
            "pid": pid_val if (is_alive or meta is not None) else None,
            "started_at": str((meta or {}).get("started_at") or ""),
            "log_path": str((meta or {}).get("log_path") or ""),
            "pool": str((meta or {}).get("pool") or "") or None,
            "worker": str((meta or {}).get("worker") or "") or None,
            "harness": str((meta or {}).get("harness") or "") or None,
        }
        if owner_state == "unverifiable":
            entry["unverifiable"] = True
        records.append(entry)
    return records


def _stop_sentinel_is_stale(cfg: FleetConfig, name: str, cur_boot: str, *, min_age_sec: float = 15.0) -> bool:
    sp = _stop_sentinel_path(cfg, name)
    if _is_link_or_parent_link(sp, root=cfg.paths.root) or not sp.exists():
        return False
    try:
        st = os.lstat(sp)
    except OSError:
        return False
    meta = _read_record(sp, root=cfg.paths.root)
    if meta is None:
        return (time.time() - st.st_mtime) > min_age_sec
    pid = _safe_positive_pid(meta.get("pid"))
    rec_boot = str(meta.get("boot_id") or "").strip()
    rec_start = str(meta.get("proc_start") or "").strip()
    if pid is None or (
        rec_boot
        and cur_boot
        and not boot_id_or_win_start_matches(rec_boot, cur_boot, pid, rec_start)
    ):
        return True
    return _owner_status(meta) == "dead"


def stop_overseer_child_if_live(
    meta: dict[str, Any] | None,
    *,
    timeout_sec: float = 5.0,
    cur_boot: str | None = None,
) -> dict[str, Any]:
    """Stop any live verified child CLI process recorded on an overseer record.

    Returns a structured outcome dict with `ok=True` only when no live child remains
    (absent, already exited, or terminated after strict identity verification).
    """
    if not isinstance(meta, dict):
        return {"ok": True, "status": "no_child", "child_pid": None, "stopped_child": False}
    cpid = _safe_positive_pid(meta.get("child_pid"))
    if cpid is None:
        return {"ok": True, "status": "no_child", "child_pid": None, "stopped_child": False}

    child_boot = str(meta.get("child_boot_id") or "").strip()
    child_start = str(meta.get("child_proc_start") or "").strip()
    boot_now = host_boot_id() if cur_boot is None else cur_boot
    if child_boot and boot_now and not boot_id_or_win_start_matches(child_boot, boot_now, cpid, child_start):
        return {"ok": True, "status": "already_stopped", "child_pid": cpid, "stopped_child": False}

    if is_protected_pid(cpid):
        if cpid > 1 and child_start:
            cur_start = process_start_id(cpid)
            if cur_start and cur_start != child_start:
                return {"ok": True, "status": "already_stopped", "child_pid": cpid, "stopped_child": False}
        return {
            "ok": False,
            "status": "refused_protected_pid",
            "child_pid": cpid,
            "stopped_child": False,
            "error": f"Refused to signal protected overseer child PID {cpid}.",
        }

    child_meta: dict[str, Any] = {
        "pid": cpid,
        "boot_id": child_boot,
        "proc_start": child_start,
    }
    child_state = _owner_status(child_meta)
    if child_state == "dead":
        return {"ok": True, "status": "already_stopped", "child_pid": cpid, "stopped_child": False}
    if child_state == "unverifiable":
        return {
            "ok": False,
            "status": "refused_unverified_identity",
            "child_pid": cpid,
            "stopped_child": False,
            "error": f"Refused to kill overseer child PID {cpid}: process identity is unverifiable.",
        }

    stop_res = _stop_verified_daemon(child_meta, timeout_sec=timeout_sec)
    if isinstance(stop_res, dict) and stop_res.get("ok"):
        st = str(stop_res.get("status") or "stopped")
        return {
            "ok": True,
            "status": st,
            "child_pid": cpid,
            "stopped_child": (st == "stopped"),
        }
    st = str(stop_res.get("status") or "stop_failed") if isinstance(stop_res, dict) else "stop_failed"
    err = (
        str(stop_res.get("error") or "")
        if isinstance(stop_res, dict)
        else ""
    ) or f"Failed to stop overseer child PID {cpid}."
    return {
        "ok": False,
        "status": st,
        "child_pid": cpid,
        "stopped_child": False,
        "error": sanitize_error_for_client(err),
    }


def _cleanup_stale_records_for_scope(
    cfg: FleetConfig,
    ddir: Path,
    *,
    allowed_categories: set[str],
    min_age: float,
    now: float,
    cur_boot: str,
    force_unverifiable: bool = False,
    skipped_unverifiable: list[str] | None = None,
) -> list[str]:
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
        if classified is None or classified[0] not in allowed_categories:
            continue

        stale = False
        if meta is None:
            stale = (now - st_pre.st_mtime) > min_age
        else:
            raw_pid = meta.get("pid")
            pid = _safe_positive_pid(raw_pid)
            rec_boot = str(meta.get("boot_id") or "").strip()
            rec_start = str(meta.get("proc_start") or "").strip()
            wrong_boot = bool(
                pid is not None
                and rec_boot
                and cur_boot
                and not boot_id_or_win_start_matches(rec_boot, cur_boot, pid, rec_start)
            )
            if wrong_boot or pid is None:
                stale = True
            elif is_protected_pid(raw_pid):
                if raw_pid > 1 and rec_start:
                    cur_start = process_start_id(raw_pid)
                    stale = bool(cur_start and cur_start != rec_start)
            else:
                owner_state = _owner_status(meta)
                if owner_state == "dead":
                    stale = True
                elif owner_state == "unverifiable":
                    if classified[0] in ("pool", "overseer"):
                        # Pool workers and overseers have no secondary singleton lock and their
                        # record mtime reflects start time, so never auto-reap on age alone.
                        if force_unverifiable:
                            stale = True
                        elif skipped_unverifiable is not None:
                            skipped_unverifiable.append(rec_p.name)
                    else:
                        if _read_external_daemon_lock(cfg, stem, classified[1]) is not None:
                            stale = False
                        elif force_unverifiable or (now - st_pre.st_mtime) > _UNVERIFIABLE_CORE_RECORD_STALE_SEC:
                            stale = True
                        elif skipped_unverifiable is not None:
                            skipped_unverifiable.append(rec_p.name)

        if not stale or _is_link_or_parent_link(rec_p, root=cfg.paths.root):
            continue
        try:
            st_post = os.lstat(rec_p)
        except OSError:
            continue
        if (st_post.st_ino, st_post.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
            continue
        if classified[1] == "overseer" and meta is not None:
            child_res = stop_overseer_child_if_live(meta, cur_boot=cur_boot)
            if not child_res.get("ok"):
                if skipped_unverifiable is not None and child_res.get("status") == "refused_unverified_identity":
                    skipped_unverifiable.append(rec_p.name)
                continue
            if _is_link_or_parent_link(rec_p, root=cfg.paths.root):
                continue
            try:
                st_post2 = os.lstat(rec_p)
            except OSError:
                continue
            if (st_post2.st_ino, st_post2.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
                continue
        try:
            rec_p.unlink(missing_ok=True)
            if _stop_sentinel_is_stale(cfg, stem, cur_boot, min_age_sec=min_age):
                _unlink_stop_sentinel(cfg, stem)
            removed.append(rec_p.name)
        except OSError:
            continue
    return removed


def cleanup_stale_daemon_records(
    cfg: FleetConfig,
    *,
    include_core: bool = True,
    include_pools: bool = True,
    include_overseers: bool = True,
    corrupt_min_age_sec: float = 15.0,
    force_unverifiable: bool = False,
    skipped_unverifiable: list[str] | None = None,
) -> list[str]:
    """Safely remove dead, previous-boot, or aged corrupt daemon records under `claims/daemons/`."""
    ddir = cfg.paths.daemons_dir
    if _is_link_or_parent_link(ddir, root=cfg.paths.root) or not ddir.is_dir():
        return []
    min_age = _validate_timeout_sec(corrupt_min_age_sec, allow_zero=True, name="corrupt_min_age_sec")
    now = time.time()
    cur_boot = host_boot_id()
    removed: list[str] = []

    if include_core:
        try:
            with _daemon_ctl_lock(cfg, timeout_sec=0.5):
                removed.extend(
                    _cleanup_stale_records_for_scope(
                        cfg,
                        ddir,
                        allowed_categories={"core"},
                        min_age=min_age,
                        now=now,
                        cur_boot=cur_boot,
                        force_unverifiable=force_unverifiable,
                        skipped_unverifiable=skipped_unverifiable,
                    )
                )
        except (TimeoutError, OSError):
            pass

    aux_categories: set[str] = set()
    if include_pools:
        aux_categories.add("pool")
    if include_overseers:
        aux_categories.add("overseer")
    if aux_categories:
        dispatch_lock = ddir / _DISPATCH_LOCK_NAME
        if not _is_link_or_parent_link(dispatch_lock, root=cfg.paths.root):
            try:
                with file_lock(dispatch_lock, timeout_sec=0.5) as locked:
                    if locked:
                        removed.extend(
                            _cleanup_stale_records_for_scope(
                                cfg,
                                ddir,
                                allowed_categories=aux_categories,
                                min_age=min_age,
                                now=now,
                                cur_boot=cur_boot,
                                force_unverifiable=force_unverifiable,
                                skipped_unverifiable=skipped_unverifiable,
                            )
                        )
            except (TimeoutError, OSError):
                pass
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

    if scope == "mcp":
        ep_file = str(mcp_endpoint_path(cfg))
        specs.append(
            DaemonSpec(
                name="mcp",
                kind="mcp",
                cmd=[
                    *py_prefix,
                    "--config",
                    cfg_arg,
                    "mcp",
                    "--transport",
                    "http",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--shared-roles",
                    "--endpoint-file",
                    ep_file,
                    "--resume-endpoint-file",
                    ep_file,
                    "--daemon-name",
                    "mcp",
                ],
                record_path=cfg.paths.daemons_dir / "mcp.json",
                log_path=cfg.paths.daemon_logs_dir / "mcp.log",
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
        data = json.loads(raw.decode("utf-8", errors="replace"), parse_constant=reject_json_constant)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _read_external_daemon_lock(cfg: FleetConfig, name: str, kind: str) -> dict[str, Any] | None:
    """Inspect a foreground CLI daemon singleton lock or live shared MCP endpoint."""
    if kind == "refresher":
        lock_path = cfg.paths.heartbeats_dir / "refresher.lock"
    elif kind == "hygiene":
        lock_path = cfg.paths.heartbeats_dir / "hygiene.lock"
    elif kind == "submitter":
        lock_path = cfg.paths.handoff_dir / f"daemon_{name}.lock"
    elif kind == "mcp":
        return read_live_shared_mcp_endpoint(cfg, probe_health=True)
    else:
        return None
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
            status = lock_owner_status(holder)
            if status == "dead":
                return True
            if status == "unverifiable":
                return (time.time() - st.st_mtime) > _UNVERIFIABLE_LOCK_STALE_SEC
            return False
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


def _spawn_detached_with_meta(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    root: Path | None = None,
    managed_token: str | None = None,
    below_normal: bool = False,
) -> tuple[subprocess.Popen[bytes], bool]:
    """Spawn a detached background process surviving terminal exit across Windows, Linux, and macOS.

    Returns `(proc, job_breakaway_ok)`.
    """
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
    if managed_token:
        env["LTS_MANAGED_DAEMON_TOKEN"] = str(managed_token)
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
    spawn_cmd = list(cmd)
    if sys.platform == "win32" and spawn_cmd and Path(spawn_cmd[0]).name.lower() == "pythonw.exe":
        # Console python.exe + CREATE_NO_WINDOW + SW_HIDE provides an invisible conhost inherited by
        # descendant git/bash/powershell children so Windows 11 never delegates popups to WindowsTerminal.
        spawn_cmd[0] = resolve_console_python(spawn_cmd[0])

    cflags = 0
    breakaway_flag = 0
    job_breakaway_ok = True
    if sys.platform == "win32":
        # Always pair CREATE_NO_WINDOW with hidden STARTUPINFO (never combine with DETACHED_PROCESS).
        cflags = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        if below_normal:
            cflags |= 0x00004000  # BELOW_NORMAL_PRIORITY_CLASS
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        hidden_kw = hidden_subprocess_kwargs()
        if "startupinfo" in hidden_kw:
            kwargs["startupinfo"] = hidden_kw["startupinfo"]
        kwargs["creationflags"] = cflags | breakaway_flag
    else:
        kwargs["start_new_session"] = True

    safe_cmd_str = redact_text_secrets(" ".join(cmd))
    with open_atomic_append_log(log_path) as log_fh:
        banner = f"\n=== lts-fleet up @ {utc_now_iso()} | cmd={safe_cmd_str} ===\n".encode("utf-8")
        log_fh.write(banner)
        log_fh.flush()
        kwargs["stdout"] = log_fh
        kwargs["stderr"] = subprocess.STDOUT
        try:
            proc = subprocess.Popen(spawn_cmd, **kwargs)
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
                proc = subprocess.Popen(spawn_cmd, **kwargs)
                job_breakaway_ok = False
            else:
                raise
    return proc, job_breakaway_ok


def _spawn_detached(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    root: Path | None = None,
    managed_token: str | None = None,
) -> subprocess.Popen[bytes]:
    """Spawn a detached background process and return the `Popen` handle directly."""
    proc, _job_breakaway_ok = _spawn_detached_with_meta(
        cmd,
        cwd=cwd,
        log_path=log_path,
        root=root,
        managed_token=managed_token,
    )
    return proc


def daemon_status(
    cfg: FleetConfig,
    *,
    only: str = "all",
    _preloaded_meta: dict[str, dict[str, Any] | None] | None = None,
    _proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
) -> dict[str, Any]:
    """Read-only status snapshot for configured, stray recorded, and foreground CLI daemons."""
    _prune_detached_procs()
    specs = expected_daemons(cfg, only=only)
    spec_by_name = {s.name: s for s in specs}

    # Include any stray recorded daemons (e.g., submitter-2 after submitter_count decreased to 1)
    names: list[str] = [s.name for s in specs]
    seen_names: set[str] = set(names)
    kind_by_name: dict[str, str] = {s.name: s.kind for s in specs}
    meta_by_name: dict[str, dict[str, Any] | None] = {}
    scope = (only or "all").strip().lower()
    if _preloaded_meta is not None:
        for rname, rmeta in _preloaded_meta.items():
            if rname.startswith(("pool_", "overseer_")) or rname in seen_names:
                meta_by_name[rname] = rmeta
                continue
            rkind = _daemon_kind(rname, rmeta)
            if rkind is None or (scope != "all" and rkind != scope):
                continue
            names.append(rname)
            seen_names.add(rname)
            kind_by_name[rname] = rkind
            meta_by_name[rname] = rmeta
    elif cfg.paths.daemons_dir.is_dir() and not _is_link_or_parent_link(cfg.paths.daemons_dir, root=cfg.paths.root):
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
            meta_by_name[rname] = rmeta

    for rname, rkind in _collect_external_only_daemons(cfg, scope, seen_names):
        names.append(rname)
        kind_by_name[rname] = rkind

    for name in names:
        if name not in meta_by_name:
            spec = spec_by_name.get(name)
            rec_path = spec.record_path if spec else (cfg.paths.daemons_dir / f"{name}.json")
            meta_by_name[name] = _read_record(rec_path, root=cfg.paths.root)
    proc_cache = _proc_cache if _proc_cache is not None else _build_proc_cache(list(meta_by_name.values()))

    entries: list[dict[str, Any]] = []
    running_configured = 0
    running_total = 0
    unverifiable_count = 0
    unverifiable_configured = 0
    for name in names:
        spec = spec_by_name.get(name)
        rec_path = spec.record_path if spec else (cfg.paths.daemons_dir / f"{name}.json")
        default_log = spec.log_path if spec else (cfg.paths.daemon_logs_dir / f"{name}.log")
        meta = meta_by_name.get(name)
        kind = spec.kind if spec else (kind_by_name.get(name) or _daemon_kind(name, meta) or "submitter")
        is_on_demand_mcp = spec is None and kind == "mcp"
        is_configured = (spec is not None) or is_on_demand_mcp
        is_draining_auto_sub = bool(spec is None and kind == "submitter" and cfg.is_submitters_auto)

        owner_state = _owner_status(meta, _proc_cache=proc_cache) if meta is not None else "dead"
        if meta is not None and owner_state in ("alive", "unverifiable"):
            is_unverifiable = owner_state == "unverifiable"
            is_running = (owner_state == "alive") or (is_unverifiable and sys.platform == "win32")
            if is_running:
                running_total += 1
                if spec is not None:
                    running_configured += 1
            if is_unverifiable:
                unverifiable_count += 1
                if spec is not None:
                    unverifiable_configured += 1
            row_entry: dict[str, Any] = {
                "name": name,
                "kind": str(meta.get("kind") or kind),
                "configured": is_configured,
                "running": is_running,
                "external": False,
                "stale": False,
                "state": "unverifiable" if is_unverifiable else "running",
                "pid": _safe_positive_pid(meta.get("pid")),
                "started_at": str(meta.get("started_at") or ""),
                "log_path": str(meta.get("log_path") or default_log),
            }
            if is_on_demand_mcp:
                row_entry["on_demand"] = True
            if is_draining_auto_sub:
                row_entry["draining"] = True
            if is_unverifiable:
                row_entry["unverifiable"] = True
            entries.append(row_entry)
            continue

        ext_meta = _read_external_daemon_lock(cfg, name, kind)
        if ext_meta is not None:
            running_total += 1
            if spec is not None:
                running_configured += 1
            ext_entry: dict[str, Any] = {
                "name": name,
                "kind": kind,
                "configured": is_configured,
                "running": True,
                "external": True,
                "stale": False,
                "state": "running",
                "pid": _safe_positive_pid(ext_meta.get("pid")),
                "started_at": str(ext_meta.get("started_at") or ""),
                "log_path": "",
            }
            if is_on_demand_mcp:
                ext_entry["on_demand"] = True
            if is_draining_auto_sub:
                ext_entry["draining"] = True
            entries.append(ext_entry)
            continue

        if meta is None:
            has_corrupt = (
                not _is_link_or_parent_link(rec_path, root=cfg.paths.root)
                and rec_path.is_file()
            )
            missing_entry: dict[str, Any] = {
                "name": name,
                "kind": kind,
                "configured": is_configured,
                "running": False,
                "external": False,
                "stale": has_corrupt,
                "state": "corrupt" if has_corrupt else "stopped",
                "pid": None,
                "started_at": "",
                "log_path": str(default_log),
            }
            if is_on_demand_mcp:
                missing_entry["on_demand"] = True
            entries.append(missing_entry)
            continue

        stale_entry: dict[str, Any] = {
            "name": name,
            "kind": str(meta.get("kind") or kind),
            "configured": is_configured,
            "running": False,
            "external": False,
            "stale": True,
            "state": "stale",
            "pid": _safe_positive_pid(meta.get("pid")),
            "started_at": str(meta.get("started_at") or ""),
            "log_path": str(meta.get("log_path") or default_log),
        }
        if is_on_demand_mcp:
            stale_entry["on_demand"] = True
        entries.append(stale_entry)

    return {
        "ts": utc_now_iso(),
        "expected_count": len(specs),
        "running_count": running_configured,
        "running_total": running_total,
        "unverifiable_count": unverifiable_count,
        "all_running": (
            running_configured == len(specs)
            and len(specs) > 0
            and unverifiable_configured == 0
        ),
        "daemons": entries,
    }


def extended_daemon_status(cfg: FleetConfig, *, only: str = "all") -> dict[str, Any]:
    """Unified read-only status snapshot covering core daemons plus pool and overseer records."""
    ddir = cfg.paths.daemons_dir
    raw_meta: dict[str, dict[str, Any] | None] = {}
    parsed_items: list[tuple[Path, str, str, str, dict[str, Any] | None]] = []
    if ddir.is_dir() and not _is_link_or_parent_link(ddir, root=cfg.paths.root):
        for rec_p in sorted(ddir.glob("*.json")):
            if _is_link_or_parent_link(rec_p, root=cfg.paths.root):
                continue
            stem = rec_p.stem
            meta = _read_record(rec_p, root=cfg.paths.root)
            raw_meta[stem] = meta
            classified = classify_daemon_record_name(stem, meta)
            if classified is not None:
                parsed_items.append((rec_p, stem, classified[0], classified[1], meta))

    proc_cache = _build_proc_cache(list(raw_meta.values()))
    base = daemon_status(cfg, only=only, _preloaded_meta=raw_meta, _proc_cache=proc_cache)

    core_recs: list[dict[str, Any]] = []
    pools: list[dict[str, Any]] = []
    overseers: list[dict[str, Any]] = []
    for rec_p, stem, category, kind, meta in parsed_items:
        owner_state = _owner_status(meta, _proc_cache=proc_cache) if meta is not None else "dead"
        is_alive = owner_state == "alive" or (owner_state == "unverifiable" and sys.platform == "win32")
        pid_val = _safe_positive_pid((meta or {}).get("pid"))
        state_val = (
            "unverifiable"
            if owner_state == "unverifiable"
            else ("running" if is_alive else ("corrupt" if meta is None else "stale"))
        )
        item: dict[str, Any] = {
            "name": stem,
            "category": category,
            "kind": kind,
            "record_path": str(rec_p),
            "running": bool(is_alive),
            "stale": bool(owner_state == "dead"),
            "corrupt": bool(meta is None),
            "state": state_val,
            "pid": pid_val if (is_alive or meta is not None) else None,
            "started_at": str((meta or {}).get("started_at") or ""),
            "log_path": str((meta or {}).get("log_path") or ""),
            "pool": str((meta or {}).get("pool") or "") or None,
            "worker": str((meta or {}).get("worker") or "") or None,
            "harness": str((meta or {}).get("harness") or "") or None,
        }
        if owner_state == "unverifiable":
            item["unverifiable"] = True
        if category == "core":
            core_recs.append(item)
        elif category == "pool":
            pools.append(item)
        else:
            overseers.append(item)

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
    warnings: list[str] = []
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
        if existing is not None:
            owner_state = _owner_status(existing)
            if owner_state == "alive":
                results.append(
                    {
                        "name": spec.name,
                        "kind": spec.kind,
                        "status": "already_running",
                        "action": "already_running",
                        "external": False,
                        "ok": True,
                        "pid": _safe_positive_pid(existing.get("pid")),
                        "log_path": str(existing.get("log_path") or spec.log_path),
                    }
                )
                continue
            if owner_state == "unverifiable":
                existing_pid = _safe_positive_pid(existing.get("pid"))
                all_ok = False
                warnings.append(
                    f"Daemon {spec.name!r} (PID {existing_pid}) record is unverifiable "
                    "(access denied probing process identity); inspect or run `lts-fleet repair` "
                    "if the process is no longer running."
                )
                results.append(
                    {
                        "name": spec.name,
                        "kind": spec.kind,
                        "status": "unverifiable",
                        "action": "unverifiable",
                        "state": "unverifiable",
                        "unverifiable": True,
                        "external": False,
                        "ok": False,
                        "pid": existing_pid,
                        "log_path": str(existing.get("log_path") or spec.log_path),
                        "error": (
                            f"PID {existing_pid} identity is unverifiable (access denied); "
                            "cannot confirm daemon is healthy or safely replace record."
                        ),
                    }
                )
                continue

        ext_meta = _read_external_daemon_lock(cfg, spec.name, spec.kind)
        if ext_meta is not None:
            # Clean any dead/stale managed record without disturbing the live foreground daemon
            if spec.record_path.exists() and not _is_link_or_parent_link(spec.record_path, root=cfg.paths.root):
                spec.record_path.unlink(missing_ok=True)
            ext_unverifiable = spec.kind != "mcp" and _owner_status(ext_meta) == "unverifiable"
            ext_pid = _safe_positive_pid(ext_meta.get("pid"))
            if ext_unverifiable:
                all_ok = False
                warnings.append(
                    f"External daemon lock for {spec.name!r} (PID {ext_pid}) is unverifiable "
                    "(access denied probing process identity)."
                )
                results.append(
                    {
                        "name": spec.name,
                        "kind": spec.kind,
                        "status": "unverifiable",
                        "action": "unverifiable_external",
                        "state": "unverifiable",
                        "unverifiable": True,
                        "external": True,
                        "ok": False,
                        "pid": ext_pid,
                        "log_path": str(spec.log_path),
                        "error": (
                            f"External daemon PID {ext_pid} identity is unverifiable (access denied)."
                        ),
                    }
                )
                continue
            results.append(
                {
                    "name": spec.name,
                    "kind": spec.kind,
                    "status": "already_running",
                    "action": "already_running_external",
                    "external": True,
                    "ok": True,
                    "pid": ext_pid,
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
        redacted_cmd = [redact_text_secrets(part) for part in cmd]
        spawn_token = f"{os.getpid()}:pre:{time.time_ns()}"
        # Write a pre-spawn intent record so abrupt launcher loss never looks unowned.
        try:
            atomic_write_text(
                spec.record_path,
                json.dumps(
                    {
                        "name": spec.name,
                        "kind": spec.kind,
                        "pid": None,
                        "state": "spawning",
                        "token": spawn_token,
                        "started_at": utc_now_iso(),
                        "log_path": str(spec.log_path),
                        "cmd": redacted_cmd,
                    },
                    indent=2,
                )
                + "\n",
            )
        except OSError:
            pass
        try:
            proc, job_breakaway_ok = _spawn_detached_with_meta(
                cmd,
                cwd=cfg.paths.root,
                log_path=spec.log_path,
                root=cfg.paths.root,
                managed_token=spawn_token,
                below_normal=(spec.kind in ("refresher", "submitter")),
            )
        except OSError as exc:
            try:
                cur_pre = _read_record(spec.record_path, root=cfg.paths.root)
                if cur_pre is not None and str(cur_pre.get("token") or "") == spawn_token:
                    spec.record_path.unlink(missing_ok=True)
            except OSError:
                pass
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
            "managed_token": spawn_token,
            "job_breakaway": job_breakaway_ok,
            "log_path": str(spec.log_path),
            "log_append_safe": True,
            "cmd": redacted_cmd,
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
            if not boot_id or not proc_start:
                record["identity_incomplete"] = True
                warnings.append(
                    f"Daemon {spec.name!r} (PID {proc.pid}) started without complete "
                    "boot_id/proc_start identity; safe stop may require manual verification."
                )
            if not job_breakaway_ok:
                warnings.append(
                    f"Daemon {spec.name!r} (PID {proc.pid}) could not break away from the parent "
                    "Windows Job Object; closing this terminal/host may terminate it."
                )
            try:
                atomic_write_text(spec.record_path, json.dumps(record, indent=2) + "\n")
            except OSError as exc:
                _terminate_unrecorded_proc(proc)
                _remove_own_record()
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
            job_breakaway=job_breakaway_ok,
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
                "job_breakaway": job_breakaway_ok,
                "log_path": str(spec.log_path),
            }
        )

    configured_names = {s.name for s in expected_daemons(cfg, only="all")} | {s.name for s in specs}
    for rec in list_managed_daemon_records(
        cfg,
        include_core=True,
        include_pools=False,
        include_overseers=False,
    ):
        rname = str(rec.get("name") or "")
        if rname in configured_names or rname == "mcp":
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


def _maybe_sync_missing_worktrees(
    cfg: FleetConfig,
    *,
    only: str,
    cmd_builder: Callable[[DaemonSpec], list[str]] | None,
) -> str | None:
    if (
        only not in ("all", "submitter")
        or cmd_builder is not None
        or not (cfg.paths.oma_root / ".git").exists()
        or not (cfg.paths.fc_root / ".git").exists()
        or not any(not (cfg.paths.submitter_oma(s) / ".git").exists() for s in cfg.submitter_names)
    ):
        return None
    try:
        from .setup_init import sync_missing_worktrees

        sig = inspect.signature(sync_missing_worktrees)
        if "include_workers" in sig.parameters:
            sync_missing_worktrees(cfg, include_workers=(only != "submitter"))
        else:
            sync_missing_worktrees(cfg)
        return None
    except Exception as exc:
        return sanitize_error_for_client(f"sync_missing_worktrees failed: {exc}")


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
    sync_warn = _maybe_sync_missing_worktrees(cfg, only=only, cmd_builder=cmd_builder)
    with _daemon_ctl_lock(cfg):
        res = _up_fleet_unlocked(
            cfg,
            only=only,
            startup_wait_sec=wait_sec,
            cmd_builder=cmd_builder,
        )
    if sync_warn:
        res.setdefault("warnings", []).append(sync_warn)
    return res


def _pid_identity_verified(pid: int, meta: dict[str, Any] | None) -> bool:
    """Return True if `pid` strictly matches `meta`'s boot_id and proc_start (even if zombie)."""
    if not isinstance(meta, dict) or is_protected_pid(pid):
        return False
    if _safe_positive_pid(meta.get("pid")) != pid:
        return False
    rec_boot = str(meta.get("boot_id") or "").strip()
    cur_boot = host_boot_id()
    rec_start = str(meta.get("proc_start") or "").strip()
    if not rec_start:
        return False
    if cur_boot and (not rec_boot or not boot_id_or_win_start_matches(rec_boot, cur_boot, pid, rec_start)):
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
    root: Path | None = None,
) -> dict[str, Any]:
    """Terminate a verified daemon process tree safely; returns a structured outcome dict."""
    grace = _validate_timeout_sec(timeout_sec)
    total_deadline = time.monotonic() + grace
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
    if _owner_status(meta) == "dead":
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
        stop_note = ""
        safe_stop_file = (
            stop_file
            if stop_file is not None and not _is_link_or_parent_link(stop_file, root=root)
            else None
        )
        try:
            if safe_stop_file is not None:
                try:
                    safe_stop_file.parent.mkdir(parents=True, exist_ok=True)
                    if not _is_link_or_parent_link(safe_stop_file, root=root):
                        stop_payload = {
                            "pid": pid,
                            "boot_id": str(meta.get("boot_id") or "").strip(),
                            "proc_start": rec_start,
                            "ts": utc_now_iso(),
                        }
                        atomic_write_text(safe_stop_file, json.dumps(stop_payload) + "\n")
                        wrote_stop_file = True
                except OSError as exc:
                    wrote_stop_file = False
                    stop_note = f" (.stop sentinel write failed: {exc})"
            elif stop_file is not None:
                stop_note = " (.stop sentinel path rejected as symlink/junction)"

            # Preserve at least half the budget for graceful exit before escalating to taskkill.
            grace_end = min(total_deadline, time.monotonic() + (grace * 0.6)) if wrote_stop_file else time.monotonic()
            while wrote_stop_file and time.monotonic() < grace_end:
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
                    "error": f"Refused to kill PID {pid}: identity could not be re-verified before termination.{stop_note}",
                }
            rem_kill = max(0.25, total_deadline - time.monotonic())
            signaled = terminate_process_tree(pid, expected_start_id=rec_start, grace_sec=rem_kill)
            if not signaled:
                _reap_if_direct_child(pid, meta)
                if not lock_owner_is_alive(meta, require_verified_identity=False):
                    return {"status": "stopped", "ok": True, "pid": pid, "reaped_stale": False}
                return {
                    "status": "refused_unverified_identity",
                    "ok": False,
                    "pid": pid,
                    "error": f"Refused to kill PID {pid}: identity verification failed in terminate_process_tree.{stop_note}",
                }
            settle_deadline = max(time.monotonic() + 0.25, min(total_deadline, time.monotonic() + 1.0))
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
                "error": f"Process {pid} did not terminate within {grace}s{stop_note}",
            }
        finally:
            if wrote_stop_file and safe_stop_file is not None and not _is_link_or_parent_link(safe_stop_file, root=root):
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


def _prepare_stop_record(
    cfg: FleetConfig,
    name: str,
    kind: str,
    rec_path: Path,
    cur_boot: str,
    *,
    timeout_sec: float = 5.0,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    """Classify and reap stale/corrupt daemon records before stopping.

    Returns `(done_entry, external_summary, live_meta)`.
    """
    if _is_link_or_parent_link(rec_path, root=cfg.paths.root):
        ext_meta = _read_external_daemon_lock(cfg, name, kind)
        if ext_meta is not None:
            entry, summary = _external_running_entry(name, kind, ext_meta)
            return entry, summary, None
        return (
            {
                "name": name,
                "kind": kind,
                "status": "refused_link",
                "ok": False,
                "pid": None,
                "reaped_stale": False,
                "error": f"Refusing to access symlink or junction: {rec_path}",
            },
            None,
            None,
        )

    if not rec_path.exists():
        ext_meta = _read_external_daemon_lock(cfg, name, kind)
        if ext_meta is not None:
            entry, summary = _external_running_entry(name, kind, ext_meta)
            return entry, summary, None
        _unlink_stop_sentinel(cfg, name)
        return (
            {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": False,
            },
            None,
            None,
        )

    meta = _read_record(rec_path, root=cfg.paths.root)
    if meta is None:
        rec_path.unlink(missing_ok=True)
        _unlink_stop_sentinel(cfg, name)
        ext_meta = _read_external_daemon_lock(cfg, name, kind)
        if ext_meta is not None:
            entry, summary = _external_running_entry(name, kind, ext_meta, reaped_stale=True)
            return entry, summary, None
        return (
            {
                "name": name,
                "kind": kind,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": True,
            },
            None,
            None,
        )

    raw_pid = meta.get("pid")
    pid = _safe_positive_pid(raw_pid)
    rec_boot = str(meta.get("boot_id") or "").strip()
    rec_start = str(meta.get("proc_start") or "").strip()

    def _reap_dead_record() -> tuple[dict[str, Any], dict[str, Any] | None, None]:
        stopped_child = False
        child_pid: int | None = None
        if kind == "overseer":
            child_res = stop_overseer_child_if_live(meta, timeout_sec=timeout_sec, cur_boot=cur_boot)
            child_pid = child_res.get("child_pid")
            stopped_child = bool(child_res.get("stopped_child"))
            if not child_res.get("ok"):
                return (
                    {
                        "name": name,
                        "kind": kind,
                        "status": str(child_res.get("status") or "stop_failed"),
                        "ok": False,
                        "pid": pid,
                        "child_pid": child_pid,
                        "reaped_stale": False,
                        "error": sanitize_error_for_client(
                            child_res.get("error") or f"Failed to stop overseer child PID {child_pid}."
                        ),
                    },
                    None,
                    None,
                )
        rec_path.unlink(missing_ok=True)
        _unlink_stop_sentinel(cfg, name)
        ext_meta = _read_external_daemon_lock(cfg, name, kind)
        if ext_meta is not None:
            entry, summary = _external_running_entry(name, kind, ext_meta, reaped_stale=True)
            return entry, summary, None
        entry_out: dict[str, Any] = {
            "name": name,
            "kind": kind,
            "status": "stopped" if stopped_child else "already_stopped",
            "ok": True,
            "pid": pid,
            "reaped_stale": not stopped_child,
        }
        if stopped_child and child_pid is not None:
            entry_out["child_pid"] = child_pid
            entry_out["stopped_child"] = True
            log_event(cfg, "daemon_ctl", "daemon_stop", touch_hb=False, daemon=name, pid=child_pid)
        return entry_out, None, None

    wrong_boot = bool(
        pid is not None
        and rec_boot
        and cur_boot
        and not boot_id_or_win_start_matches(rec_boot, cur_boot, pid, rec_start)
    )
    if wrong_boot or pid is None:
        return _reap_dead_record()

    if is_protected_pid(raw_pid):
        if raw_pid > 1 and rec_start:
            cur_start = process_start_id(raw_pid)
            if cur_start and cur_start != rec_start:
                return _reap_dead_record()
        return None, None, meta

    _reap_if_direct_child(raw_pid, meta)
    if _owner_status(meta) == "dead":
        return _reap_dead_record()
    return None, None, meta


def _down_fleet_unlocked(
    cfg: FleetConfig,
    *,
    only: str = "all",
    timeout_sec: float = 5.0,
    preserve_mcp_endpoint: bool = False,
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
        done_entry, ext_summary, live_meta = _prepare_stop_record(
            cfg,
            name,
            kind,
            rec_path,
            cur_boot,
            timeout_sec=tsec,
        )
        if done_entry is not None:
            results[idx] = done_entry
            if not done_entry.get("ok", False):
                all_ok = False
            if ext_summary is not None:
                external_running.append(ext_summary)
            continue
        assert live_meta is not None
        live_targets.append((idx, name, kind, rec_path, live_meta, _safe_positive_pid(live_meta.get("pid"))))

    def _safe_stop_file(name: str) -> Path | None:
        sp = _stop_sentinel_path(cfg, name)
        return None if _is_link_or_parent_link(sp, root=cfg.paths.root) else sp

    mcp_in_scope = scope in ("all", "mcp")
    created_preserve_here = False
    if mcp_in_scope:
        if preserve_mcp_endpoint:
            has_live_mcp = any(kind == "mcp" for _idx, _name, kind, _rp, _meta, _pid in live_targets)
            preserve_path = mcp_endpoint_preserve_path(cfg)
            if has_live_mcp and not (
                not _is_link_or_parent_link(preserve_path, root=cfg.paths.root)
                and preserve_path.is_file()
            ):
                created_preserve_here = _write_mcp_preserve_sentinel(cfg)
        else:
            _unlink_mcp_preserve_sentinel(cfg)

    stop_results_by_idx: dict[int, Any] = {}
    try:
        if len(live_targets) == 1:
            idx, name, _kind, _rec_path, meta, _pid = live_targets[0]
            try:
                stop_results_by_idx[idx] = _stop_verified_daemon(
                    meta,
                    timeout_sec=tsec,
                    stop_file=_safe_stop_file(name),
                    root=cfg.paths.root,
                )
            except Exception as exc:
                stop_results_by_idx[idx] = {
                    "status": "stop_failed",
                    "ok": False,
                    "pid": _safe_positive_pid(meta.get("pid")),
                    "error": sanitize_error_for_client(exc),
                }
        elif len(live_targets) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(live_targets), 8)) as pool:
                fut_map = {
                    pool.submit(
                        _stop_verified_daemon,
                        meta,
                        timeout_sec=tsec,
                        stop_file=_safe_stop_file(name),
                        root=cfg.paths.root,
                    ): idx
                    for idx, name, _kind, _rec_path, meta, _pid in live_targets
                }
                for fut, idx in fut_map.items():
                    try:
                        stop_results_by_idx[idx] = fut.result()
                    except Exception as exc:
                        stop_results_by_idx[idx] = {
                            "status": "stop_failed",
                            "ok": False,
                            "pid": None,
                            "error": sanitize_error_for_client(exc),
                        }
    finally:
        if created_preserve_here:
            _unlink_mcp_preserve_sentinel(cfg)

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
    if mcp_in_scope and not preserve_mcp_endpoint:
        _unlink_mcp_preserve_sentinel(cfg)
        ep_path = mcp_endpoint_path(cfg)
        if not _is_link_or_parent_link(ep_path, root=cfg.paths.root):
            mcp_rec = _read_record(cfg.paths.daemons_dir / "mcp.json", root=cfg.paths.root)
            if mcp_rec is None or not lock_owner_is_alive(mcp_rec):
                try:
                    ep_path.unlink(missing_ok=True)
                except OSError:
                    pass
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
    pad = tsec * 2.0 + 20.0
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
    if (
        not safe_name
        or safe_name.startswith(".")
        or safe_name.endswith(".")
        or ".." in safe_name
        or not re.fullmatch(r"[A-Za-z0-9._-]+", safe_name)
    ):
        return {"ok": False, "name": safe_name, "status": "invalid_name", "error": "Invalid daemon name."}
    tsec = _validate_timeout_sec(timeout_sec)
    pad = tsec * 2.0 + 20.0
    lock_timeout = max(30.0, pad if math.isfinite(pad) else 3600.0)
    is_dispatch_managed = safe_name.startswith(("pool_", "overseer_"))
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        dispatch_ctx: Any = (
            file_lock(cfg.paths.daemons_dir / _DISPATCH_LOCK_NAME, timeout_sec=min(10.0, lock_timeout))
            if is_dispatch_managed
            else contextlib.nullcontext(True)
        )
        with dispatch_ctx as have_dispatch_lock:
            if not have_dispatch_lock:
                return {
                    "ok": False,
                    "name": safe_name,
                    "status": "lock_timeout",
                    "error": "Timed out acquiring .dispatch.lock for pool/overseer daemon.",
                }
            rec_path = cfg.paths.daemons_dir / f"{safe_name}.json"
            raw_meta = _read_record(rec_path, root=cfg.paths.root)
            classified = classify_daemon_record_name(safe_name, raw_meta)
            kind = classified[1] if classified is not None else "submitter"
            cur_boot = host_boot_id()
            done_entry, _ext_summary, live_meta = _prepare_stop_record(
                cfg,
                safe_name,
                kind,
                rec_path,
                cur_boot,
                timeout_sec=tsec,
            )
            if done_entry is not None:
                if safe_name == "mcp" and done_entry.get("ok"):
                    _unlink_mcp_preserve_sentinel(cfg)
                    ep_path = mcp_endpoint_path(cfg)
                    if not _is_link_or_parent_link(ep_path, root=cfg.paths.root):
                        mcp_rec = _read_record(rec_path, root=cfg.paths.root)
                        if mcp_rec is None or not lock_owner_is_alive(mcp_rec):
                            try:
                                ep_path.unlink(missing_ok=True)
                            except OSError:
                                pass
                return done_entry
            assert live_meta is not None
            pid = _safe_positive_pid(live_meta.get("pid"))
            sp = _stop_sentinel_path(cfg, safe_name)
            safe_sp = None if _is_link_or_parent_link(sp, root=cfg.paths.root) else sp
            if safe_name == "mcp":
                _unlink_mcp_preserve_sentinel(cfg)
            stop_res = _stop_verified_daemon(
                live_meta,
                timeout_sec=tsec,
                stop_file=safe_sp,
                root=cfg.paths.root,
            )
            if isinstance(stop_res, dict) and stop_res.get("ok"):
                if kind == "overseer":
                    latest_meta = _read_record(rec_path, root=cfg.paths.root) or live_meta
                    child_res = stop_overseer_child_if_live(latest_meta, timeout_sec=tsec, cur_boot=cur_boot)
                    if not child_res.get("ok"):
                        return {
                            "ok": False,
                            "name": safe_name,
                            "kind": kind,
                            "status": str(child_res.get("status") or "stop_failed"),
                            "pid": pid,
                            "child_pid": child_res.get("child_pid"),
                            "error": sanitize_error_for_client(
                                child_res.get("error") or "Failed to stop overseer child process."
                            ),
                        }
                if not _is_link_or_parent_link(rec_path, root=cfg.paths.root):
                    rec_path.unlink(missing_ok=True)
                _unlink_stop_sentinel(cfg, safe_name)
                if safe_name == "mcp":
                    _unlink_mcp_preserve_sentinel(cfg)
                    ep_path = mcp_endpoint_path(cfg)
                    if not _is_link_or_parent_link(ep_path, root=cfg.paths.root):
                        try:
                            ep_path.unlink(missing_ok=True)
                        except OSError:
                            pass
                _rotate_log_if_needed(cfg.paths.daemon_logs_dir / f"{safe_name}.log", root=cfg.paths.root)
                if not stop_res.get("reaped_stale"):
                    log_event(cfg, "daemon_ctl", "daemon_stop", touch_hb=False, daemon=safe_name, pid=pid)
                return {
                    "ok": True,
                    "name": safe_name,
                    "kind": kind,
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
                "kind": kind,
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
    scope = (only or "all").strip().lower()
    sync_warn = _maybe_sync_missing_worktrees(cfg, only=only, cmd_builder=cmd_builder)
    pad = tsec * 2.0 + 20.0
    lock_timeout = max(30.0, pad if math.isfinite(pad) else 3600.0)
    with _daemon_ctl_lock(cfg, timeout_sec=lock_timeout):
        mcp_in_scope = scope in ("all", "mcp")
        mcp_was_running = _is_mcp_running(cfg) if mcp_in_scope else False
        should_write_preserve = mcp_in_scope and (
            mcp_was_running or scope == "mcp" or mcp_endpoint_path(cfg).exists()
        )
        if should_write_preserve:
            _write_mcp_preserve_sentinel(cfg)
        try:
            stopped = _down_fleet_unlocked(
                cfg,
                only=only,
                timeout_sec=tsec,
                preserve_mcp_endpoint=mcp_in_scope,
            )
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
            if scope == "all" and mcp_was_running:
                mcp_started = _up_fleet_unlocked(
                    cfg,
                    only="mcp",
                    startup_wait_sec=wait_sec,
                    cmd_builder=cmd_builder,
                )
                merged_daemons = list(started.get("daemons") or [])
                merged_daemons.extend(mcp_started.get("daemons") or [])
                merged_warnings = list(started.get("warnings") or [])
                for warn in mcp_started.get("warnings") or []:
                    if warn not in merged_warnings:
                        merged_warnings.append(warn)
                merged_ok = bool(started.get("ok", False) and mcp_started.get("ok", False))
                merged_err = (
                    ""
                    if merged_ok
                    else _summarize_daemon_errors(
                        merged_daemons,
                        fallback=(
                            str(started.get("error_summary") or started.get("error") or "").strip()
                            or str(mcp_started.get("error_summary") or mcp_started.get("error") or "").strip()
                            or "One or more daemons failed to start."
                        ),
                    )
                )
                started = {
                    **started,
                    "ok": merged_ok,
                    "daemons": merged_daemons,
                    "warnings": merged_warnings,
                    "error_summary": merged_err,
                }
                if not merged_ok:
                    started["error"] = merged_err
                else:
                    started.pop("error", None)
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
            if sync_warn:
                out.setdefault("warnings", []).append(sync_warn)
            return out
        finally:
            if mcp_in_scope:
                _unlink_mcp_preserve_sentinel(cfg)
