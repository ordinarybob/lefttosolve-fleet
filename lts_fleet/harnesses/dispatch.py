"""Worker launch bundles and sanctioned CLI pool runner for lts-fleet.

Respects strict provider boundaries:
  - IDE/MCP-attached harnesses (e.g. `antigravity`, `generic-mcp`) are never UI-automated;
    they return structured MCP launch bundles for attaching via the registered MCP server.
  - Sanctioned CLI harnesses (`claude-code`, `codex`, `gemini-cli`, `grok-build`) run as
    isolated per-worker background sessions inside their own `workers/solver-<id>` directories
    with bounded logs and atomic `{pid, boot_id, proc_start}` records.
  - Stopping pool workers strictly verifies `{pid, boot_id, proc_start}` identity before
    signaling and never kills processes by generic executable name.
"""
from __future__ import annotations

import concurrent.futures
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import (
    FleetConfig,
    atomic_write_text,
    is_link_or_junction,
    normalize_worker_id,
)
from ..events import log_event, utc_now_iso
from ..resources import (
    host_boot_id,
    pid_is_alive,
    process_start_id,
    terminate_process_tree,
)
from .registry import MCP_SERVER_NAME

CLI_DISPATCH_HARNESSES: frozenset[str] = frozenset(
    {
        "claude-code",
        "codex",
        "gemini-cli",
        "grok-build",
    }
)

_CLI_BINARY_CANDIDATES: dict[str, tuple[str, ...]] = {
    "claude-code": ("claude",),
    "codex": ("codex",),
    "gemini-cli": ("gemini",),
    "grok-build": ("grok-build", "grok"),
}

_VALID_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB per worker log before single-generation rotation
_SPAWNED_PROCS: dict[int, subprocess.Popen[bytes]] = {}
_SPAWNED_PROCS_LOCK = threading.Lock()


def _prune_spawned_procs() -> None:
    with _SPAWNED_PROCS_LOCK:
        for pid in list(_SPAWNED_PROCS):
            proc = _SPAWNED_PROCS.get(pid)
            if proc is None or proc.poll() is not None:
                _SPAWNED_PROCS.pop(pid, None)


def _reap_if_direct_child(pid: int) -> None:
    if pid <= 0:
        return
    with _SPAWNED_PROCS_LOCK:
        tracked = _SPAWNED_PROCS.get(pid)
        if tracked is not None:
            if tracked.poll() is not None:
                _SPAWNED_PROCS.pop(pid, None)
            return
    if sys.platform == "win32":
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass


def _normalize_pool_name(pool_name: str, *, allow_empty: bool = False) -> str:
    p = (pool_name or "").strip().lower()
    if not p:
        if allow_empty:
            return ""
        raise ValueError("Pool name cannot be empty.")
    if ".." in p or "/" in p or "\\" in p or not _VALID_POOL_NAME_RE.fullmatch(p):
        raise ValueError(f"Invalid pool name {pool_name!r}: must match ^[a-z0-9][a-z0-9_-]{{0,63}}$.")
    return p


def _find_pool(cfg: FleetConfig, pool_name: str) -> dict[str, Any]:
    target = _normalize_pool_name(pool_name, allow_empty=False)
    for pool in cfg.pools:
        if str(pool.get("name") or "").strip().lower() == target:
            return pool
    configured = ", ".join(str(p.get("name") or "") for p in cfg.pools)
    raise ValueError(f"Unknown pool {pool_name!r}; configured pools: {configured}.")


def _resolve_cli_binary(harness: str) -> str | None:
    for cand in _CLI_BINARY_CANDIDATES.get(harness, ()):
        found = shutil.which(cand)
        if found:
            return found
    return None


def _pool_record_path(cfg: FleetConfig, pool_name: str, worker: str) -> Path:
    return cfg.paths.daemons_dir / f"pool_{pool_name}_{worker}.json"


def _pool_log_path(cfg: FleetConfig, pool_name: str, worker: str) -> Path:
    return cfg.paths.daemon_logs_dir / f"pool_{pool_name}_{worker}.log"


def _read_json_record(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or is_link_or_junction(path):
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _parse_iso_epoch(raw: str) -> float | None:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _read_active_cooldown(path: Path, now: float) -> dict[str, Any] | None:
    """Strictly read-only check of a cooldown record under `claims/cooldowns/`."""
    rec = _read_json_record(path)
    if rec is None:
        return None
    until_raw = rec.get("until_epoch")
    until_epoch: float | None = None
    if isinstance(until_raw, (int, float)) and not isinstance(until_raw, bool) and math.isfinite(float(until_raw)):
        until_epoch = float(until_raw)
    if until_epoch is None:
        until_epoch = _parse_iso_epoch(str(rec.get("until_utc") or ""))
    if until_epoch is None or not math.isfinite(until_epoch) or until_epoch <= now:
        return None
    out = dict(rec)
    out["until_epoch"] = until_epoch
    out["remaining_sec"] = round(max(0.0, until_epoch - now), 1)
    return out


def _is_protected_pid(pid: int) -> bool:
    """Return True if `pid` is a non-targetable system, self, or parent PID."""
    if pid <= 1:
        return True
    if pid == os.getpid():
        return True
    ppid = os.getppid() if hasattr(os, "getppid") else 0
    if ppid > 0 and pid == ppid:
        return True
    return False


def _inspect_record_liveness(meta: dict[str, Any]) -> tuple[bool, bool, str]:
    """Verify PID liveness + boot_id + proc_start identity.

    Returns `(is_alive, identity_verified, reason)`.
    """
    raw_pid = meta.get("pid")
    if raw_pid is None or isinstance(raw_pid, bool):
        return False, False, "invalid_pid"
    try:
        pid = int(raw_pid)
    except (TypeError, ValueError):
        return False, False, "invalid_pid"
    if _is_protected_pid(pid):
        return False, False, "protected_pid"

    rec_boot = str(meta.get("boot_id") or "").strip()
    cur_boot = host_boot_id()
    if rec_boot and cur_boot and rec_boot != cur_boot:
        return False, False, "boot_mismatch"

    allow_perm = sys.platform == "win32"
    if not pid_is_alive(pid, treat_permission_error_alive=allow_perm):
        return False, False, "process_dead"

    rec_start = str(meta.get("proc_start") or "").strip()
    cur_start = process_start_id(pid)
    if rec_start and cur_start and cur_start != rec_start:
        return False, False, "pid_reused"

    boot_ok = (not cur_boot) or (bool(rec_boot) and rec_boot == cur_boot)
    start_ok = bool(rec_start) and bool(cur_start) and rec_start == cur_start
    verified = boot_ok and start_ok
    return True, verified, "alive" if verified else "unverified_identity"


def _rotate_log_if_needed(log_path: Path, max_bytes: int = _MAX_LOG_BYTES) -> None:
    if is_link_or_junction(log_path):
        raise OSError(f"Refusing to write worker log through symlink/junction: {log_path}")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        if not log_path.is_file():
            return
        if log_path.stat().st_size > max_bytes:
            backup = log_path.with_name(log_path.name + ".1")
            if not is_link_or_junction(backup):
                os.replace(log_path, backup)
    except OSError:
        pass


def _tail_log_lines(log_path: Path, max_lines: int = 10) -> list[str]:
    if not log_path.is_file() or is_link_or_junction(log_path):
        return []
    try:
        raw = log_path.read_bytes()
        snippet = raw[-8192:].decode("utf-8", errors="replace")
        lines = [ln.rstrip() for ln in snippet.splitlines() if ln.strip()]
        return lines[-max_lines:]
    except OSError:
        return []


def _build_cli_command(
    cfg: FleetConfig,
    *,
    harness: str,
    model: str,
    workdir: Path,
    bootstrap_instruction: str,
    resolved_bin: str | None,
) -> list[str]:
    """Build sanctioned non-interactive CLI argv for a Tier-1 CLI harness."""
    if harness not in CLI_DISPATCH_HARNESSES:
        return []
    fallback_name = _CLI_BINARY_CANDIDATES[harness][0]
    binary = resolved_bin or fallback_name
    use_model = bool(model) and model.lower() != "default"

    if harness == "claude-code":
        cmd = [binary, "-p", bootstrap_instruction]
        if use_model:
            cmd.extend(["--model", model])
        ws_mcp = cfg.paths.root / ".mcp.json"
        if ws_mcp.is_file() and not is_link_or_junction(ws_mcp):
            cmd.extend(["--mcp-config", str(ws_mcp)])
        return cmd

    if harness == "codex":
        cmd = [binary, "exec"]
        if use_model:
            cmd.extend(["-m", model])
        cmd.extend(["-C", str(workdir), bootstrap_instruction])
        return cmd

    if harness == "gemini-cli":
        cmd = [binary, "-p", bootstrap_instruction]
        if use_model:
            cmd.extend(["-m", model])
        return cmd

    if harness == "grok-build":
        cmd = [binary, "-p", bootstrap_instruction]
        if use_model:
            cmd.extend(["--model", model])
        return cmd

    return []


def build_worker_launch_bundle(cfg: FleetConfig, worker: str) -> dict[str, Any]:
    """Build a self-contained launch bundle for configured worker `worker`."""
    w = normalize_worker_id(worker, allow_empty=False)
    pool = cfg.worker_pool(w)
    if pool is None:
        raise ValueError(f"Worker {w!r} is not configured in any pool.")

    pool_name = str(pool.get("name") or "default").strip().lower()
    harness = str(pool.get("harness") or "generic-mcp").strip().lower()
    model = str(pool.get("model") or "default").strip() or "default"
    tier = str(pool.get("tier") or "any").strip().lower()
    max_attempt_minutes = pool.get("max_attempt_minutes", 20)
    daily_budget_usd = pool.get("daily_budget_usd", 0.0)
    workdir = cfg.paths.worker_base(w)
    mcp_prompt_name = f"solver-{w}"

    bootstrap_instruction = (
        f"Fetch MCP prompt `{mcp_prompt_name}` from the `{MCP_SERVER_NAME}` MCP server "
        f"and run as solver worker `{w}` (pool `{pool_name}`, tier `{tier}`) using `lts-fleet` MCP tools."
    )

    env: dict[str, str] = {
        "LTS_FLEET_CONFIG": str(cfg.config_path),
        "LTS_WORKER_ID": w,
        "LTS_POOL_NAME": pool_name,
        "PYTHONUTF8": "1",
    }

    if harness in CLI_DISPATCH_HARNESSES:
        resolved_bin = _resolve_cli_binary(harness)
        mode = "cli_dispatch"
        command = _build_cli_command(
            cfg,
            harness=harness,
            model=model,
            workdir=workdir,
            bootstrap_instruction=bootstrap_instruction,
            resolved_bin=resolved_bin,
        )
    else:
        resolved_bin = None
        mode = "mcp_attached"
        command = []

    return {
        "worker_id": w,
        "pool_name": pool_name,
        "harness": harness,
        "model": model,
        "tier": tier,
        "max_attempt_minutes": max_attempt_minutes,
        "daily_budget_usd": daily_budget_usd,
        "workdir": str(workdir),
        "config_path": str(cfg.config_path),
        "mcp_prompt_name": mcp_prompt_name,
        "bootstrap_instruction": bootstrap_instruction,
        "env": env,
        "mode": mode,
        "command": command,
        "binary": resolved_bin,
        "binary_available": bool(resolved_bin) if mode == "cli_dispatch" else False,
    }


def pool_runtime_status(cfg: FleetConfig, *, pool_name: str = "") -> dict[str, Any]:
    """Strictly read-only runtime status snapshot for configured pools and cooldowns."""
    _prune_spawned_procs()
    pool_filter = _normalize_pool_name(pool_name, allow_empty=True)
    if pool_filter:
        selected_pools = [_find_pool(cfg, pool_filter)]
    else:
        selected_pools = list(cfg.pools)

    now = time.time()
    cd_dir = cfg.paths.cooldowns_dir
    expected_record_names: set[str] = set()
    pool_entries: list[dict[str, Any]] = []
    total_workers = 0
    running_workers = 0

    for pool in selected_pools:
        p_name = str(pool.get("name") or "default").strip().lower()
        harness = str(pool.get("harness") or "generic-mcp").strip().lower()
        model = str(pool.get("model") or "default").strip() or "default"
        tier = str(pool.get("tier") or "any").strip().lower()
        mode = "cli_dispatch" if harness in CLI_DISPATCH_HARNESSES else "mcp_attached"
        pool_cd = _read_active_cooldown(cd_dir / f"pool_{p_name}.json", now) if cd_dir.is_dir() else None

        worker_entries: list[dict[str, Any]] = []
        pool_running = 0
        for raw_w in pool.get("worker_names", []):
            w = normalize_worker_id(str(raw_w), allow_empty=False)
            total_workers += 1
            rec_path = _pool_record_path(cfg, p_name, w)
            log_path = _pool_log_path(cfg, p_name, w)
            expected_record_names.add(rec_path.name)

            meta = _read_json_record(rec_path)
            is_alive = False
            is_stale = False
            pid_val: int | None = None
            started_at = ""
            if meta is not None:
                is_alive, _, _ = _inspect_record_liveness(meta)
                try:
                    pid_val = int(meta.get("pid") or 0) or None
                except (TypeError, ValueError):
                    pid_val = None
                started_at = str(meta.get("started_at") or "")
                is_stale = not is_alive
            elif rec_path.is_file() and not is_link_or_junction(rec_path):
                is_stale = True

            if is_alive:
                pool_running += 1
                running_workers += 1

            w_cd = _read_active_cooldown(cd_dir / f"worker_{w}.json", now) if cd_dir.is_dir() else None
            eff_cd = w_cd
            if pool_cd is not None and (
                eff_cd is None or float(pool_cd["until_epoch"]) > float(eff_cd["until_epoch"])
            ):
                eff_cd = pool_cd

            worker_entries.append(
                {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "mode": mode,
                    "running": is_alive,
                    "stale": is_stale,
                    "pid": pid_val if (is_alive or is_stale) else None,
                    "started_at": started_at,
                    "workdir": str(cfg.paths.worker_base(w)),
                    "log_path": str(meta.get("log_path") or log_path) if meta else str(log_path),
                    "record_path": str(rec_path),
                    "cooling_down": eff_cd is not None,
                    "cooldown": eff_cd,
                }
            )

        pool_entries.append(
            {
                "name": p_name,
                "harness": harness,
                "model": model,
                "tier": tier,
                "mode": mode,
                "configured_workers": len(worker_entries),
                "running_count": pool_running,
                "cooling_down": pool_cd is not None,
                "cooldown": pool_cd,
                "workers": worker_entries,
            }
        )

    # Surface any stray recorded pool worker daemons not matched by configured pools (read-only).
    stray_records: list[dict[str, Any]] = []
    if cfg.paths.daemons_dir.is_dir():
        for rec_p in sorted(cfg.paths.daemons_dir.glob("pool_*.json")):
            if is_link_or_junction(rec_p) or rec_p.name in expected_record_names:
                continue
            meta = _read_json_record(rec_p)
            rec_pool = str((meta or {}).get("pool") or "").strip().lower()
            if pool_filter:
                if rec_pool:
                    if rec_pool != pool_filter:
                        continue
                elif not rec_p.name.startswith(f"pool_{pool_filter}_"):
                    continue
            is_alive = False
            pid_val = None
            if meta is not None:
                is_alive, _, _ = _inspect_record_liveness(meta)
                try:
                    pid_val = int(meta.get("pid") or 0) or None
                except (TypeError, ValueError):
                    pid_val = None
            stray_records.append(
                {
                    "record_path": str(rec_p),
                    "pool": rec_pool or None,
                    "worker": str((meta or {}).get("worker") or "") or None,
                    "running": is_alive,
                    "stale": not is_alive,
                    "pid": pid_val,
                }
            )

    return {
        "ts": utc_now_iso(),
        "pool_filter": pool_filter or None,
        "total_pools": len(pool_entries),
        "total_workers": total_workers,
        "running_workers": running_workers,
        "cooling_pools": [p["name"] for p in pool_entries if p["cooling_down"]],
        "pools": pool_entries,
        "stray_records": stray_records,
    }


def _spawn_pool_worker(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    bundle_env: dict[str, str],
) -> subprocess.Popen[bytes]:
    """Spawn an isolated background CLI worker session without leaking fleet shell overrides."""
    _rotate_log_if_needed(log_path)
    cwd.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.pop("LTS_AGGRESSIVENESS", None)
    env.pop("OMA_GITHUB_HANDLE", None)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8:replace"
    env.update(bundle_env)

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )
        kwargs["creationflags"] = cflags
    else:
        kwargs["start_new_session"] = True

    with log_path.open("ab") as log_fh:
        banner = f"\n=== lts-fleet pool start @ {utc_now_iso()} | cwd={cwd} ===\n".encode("utf-8")
        log_fh.write(banner)
        log_fh.flush()
        kwargs["stdout"] = log_fh
        kwargs["stderr"] = subprocess.STDOUT
        proc = subprocess.Popen(cmd, **kwargs)
    return proc


def start_pool_workers(
    cfg: FleetConfig,
    pool_name: str,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Start worker sessions for a configured pool (or return launch bundles for IDE/MCP pools)."""
    _prune_spawned_procs()
    pool = _find_pool(cfg, pool_name)
    p_name = str(pool.get("name") or "default").strip().lower()
    harness = str(pool.get("harness") or "generic-mcp").strip().lower()
    worker_ids = [normalize_worker_id(str(w), allow_empty=False) for w in pool.get("worker_names", [])]
    bundles = [build_worker_launch_bundle(cfg, w) for w in worker_ids]

    if harness not in CLI_DISPATCH_HARNESSES:
        return {
            "ok": True,
            "mode": "mcp_attached",
            "pool": p_name,
            "harness": harness,
            "dry_run": bool(dry_run),
            "bundles": bundles,
            "workers": [
                {
                    "worker": b["worker_id"],
                    "pool": p_name,
                    "harness": harness,
                    "status": "mcp_attached",
                    "ok": True,
                    "pid": None,
                    "mcp_prompt_name": b["mcp_prompt_name"],
                }
                for b in bundles
            ],
            "message": "IDE/MCP-attached pool — connect via registered MCP server and invoke prompt `solver-<id>`.",
        }

    resolved_bin = _resolve_cli_binary(harness)
    if dry_run:
        return {
            "ok": True,
            "mode": "cli_dispatch",
            "pool": p_name,
            "harness": harness,
            "dry_run": True,
            "binary": resolved_bin,
            "binary_available": bool(resolved_bin),
            "bundles": bundles,
            "workers": [
                {
                    "worker": b["worker_id"],
                    "pool": p_name,
                    "harness": harness,
                    "status": "planned",
                    "ok": True,
                    "pid": None,
                    "workdir": b["workdir"],
                    "command": list(b["command"]),
                    "log_path": str(_pool_log_path(cfg, p_name, b["worker_id"])),
                    "record_path": str(_pool_record_path(cfg, p_name, b["worker_id"])),
                }
                for b in bundles
            ],
        }

    if cfg.paths.project_paused_flag.is_file() or cfg.paths.paused_flag.is_file():
        return {
            "ok": False,
            "mode": "cli_dispatch",
            "pool": p_name,
            "harness": harness,
            "dry_run": False,
            "binary": resolved_bin,
            "binary_available": bool(resolved_bin),
            "error": "Fleet is paused (PAUSED.flag or PROJECT_PAUSED.flag is active).",
            "bundles": bundles,
            "workers": [],
        }

    if not resolved_bin:
        return {
            "ok": False,
            "mode": "cli_dispatch",
            "pool": p_name,
            "harness": harness,
            "dry_run": False,
            "binary": None,
            "binary_available": False,
            "error": f"Sanctioned CLI binary for harness {harness!r} was not found on PATH.",
            "bundles": bundles,
            "workers": [],
        }

    now = time.time()
    if cfg.paths.cooldowns_dir.is_dir():
        pool_cd = _read_active_cooldown(cfg.paths.cooldowns_dir / f"pool_{p_name}.json", now)
        if pool_cd is not None:
            return {
                "ok": False,
                "mode": "cli_dispatch",
                "pool": p_name,
                "harness": harness,
                "dry_run": False,
                "binary": resolved_bin,
                "binary_available": True,
                "cooling_down": True,
                "cooldown": pool_cd,
                "error": f"Pool {p_name!r} is in cooldown until {pool_cd.get('until_utc', '')}.",
                "bundles": bundles,
                "workers": [],
            }

    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)

    worker_results: list[dict[str, Any]] = []
    all_ok = True

    for bundle in bundles:
        w = bundle["worker_id"]
        workdir = Path(bundle["workdir"])
        rec_path = _pool_record_path(cfg, p_name, w)
        log_path = _pool_log_path(cfg, p_name, w)

        if cfg.paths.cooldowns_dir.is_dir():
            w_cd = _read_active_cooldown(cfg.paths.cooldowns_dir / f"worker_{w}.json", time.time())
            if w_cd is not None:
                worker_results.append(
                    {
                        "worker": w,
                        "pool": p_name,
                        "harness": harness,
                        "status": "cooling_down",
                        "ok": True,
                        "pid": None,
                        "cooldown": w_cd,
                        "log_path": str(log_path),
                    }
                )
                continue

        if is_link_or_junction(rec_path):
            all_ok = False
            worker_results.append(
                {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "status": "failed",
                    "ok": False,
                    "pid": None,
                    "error": f"Refusing to use symlink/junction PID record: {rec_path}",
                    "log_path": str(log_path),
                }
            )
            continue

        existing = _read_json_record(rec_path)
        if existing is not None:
            is_alive, _, _ = _inspect_record_liveness(existing)
            if is_alive:
                worker_results.append(
                    {
                        "worker": w,
                        "pool": p_name,
                        "harness": harness,
                        "status": "already_running",
                        "ok": True,
                        "pid": int(existing.get("pid") or 0),
                        "log_path": str(existing.get("log_path") or log_path),
                        "record_path": str(rec_path),
                    }
                )
                continue

        reaped_stale = False
        if rec_path.exists():
            rec_path.unlink(missing_ok=True)
            reaped_stale = True

        cmd = list(bundle["command"])
        try:
            proc = _spawn_pool_worker(cmd, cwd=workdir, log_path=log_path, bundle_env=bundle["env"])
        except OSError as exc:
            all_ok = False
            worker_results.append(
                {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "status": "failed",
                    "ok": False,
                    "pid": None,
                    "error": str(exc),
                    "log_path": str(log_path),
                }
            )
            continue

        # Brief stability window to catch immediate CLI startup errors.
        deadline = time.monotonic() + 0.25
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
            if exited_rc == 0:
                worker_results.append(
                    {
                        "worker": w,
                        "pool": p_name,
                        "harness": harness,
                        "status": "completed",
                        "ok": True,
                        "pid": proc.pid,
                        "returncode": 0,
                        "log_path": str(log_path),
                    }
                )
                continue
            all_ok = False
            tail = _tail_log_lines(log_path, max_lines=10)
            log_event(
                cfg,
                "daemon_ctl",
                "daemon_start_failed",
                touch_hb=False,
                daemon=f"pool_{p_name}_{w}",
                pool=p_name,
                target_worker=w,
                harness=harness,
                returncode=exited_rc,
            )
            worker_results.append(
                {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "status": "failed",
                    "ok": False,
                    "pid": proc.pid,
                    "returncode": exited_rc,
                    "error": f"Worker exited immediately with code {exited_rc}",
                    "log_path": str(log_path),
                    "log_tail": tail,
                }
            )
            continue

        with _SPAWNED_PROCS_LOCK:
            _SPAWNED_PROCS[proc.pid] = proc

        record = {
            "kind": "pool_worker",
            "pool": p_name,
            "worker": w,
            "harness": harness,
            "model": bundle["model"],
            "pid": proc.pid,
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(proc.pid),
            "started_at": utc_now_iso(),
            "workdir": str(workdir),
            "log_path": str(log_path),
            "cmd": cmd,
        }
        atomic_write_text(rec_path, json.dumps(record, indent=2, allow_nan=False) + "\n")
        log_event(
            cfg,
            "daemon_ctl",
            "daemon_start",
            touch_hb=False,
            daemon=f"pool_{p_name}_{w}",
            pool=p_name,
            target_worker=w,
            harness=harness,
            pid=proc.pid,
            reaped_stale=reaped_stale,
        )
        worker_results.append(
            {
                "worker": w,
                "pool": p_name,
                "harness": harness,
                "status": "started",
                "ok": True,
                "pid": proc.pid,
                "reaped_stale": reaped_stale,
                "workdir": str(workdir),
                "log_path": str(log_path),
                "record_path": str(rec_path),
            }
        )

    return {
        "ok": all_ok,
        "mode": "cli_dispatch",
        "pool": p_name,
        "harness": harness,
        "dry_run": False,
        "binary": resolved_bin,
        "binary_available": True,
        "bundles": bundles,
        "workers": worker_results,
    }


def _stop_verified_worker(meta: dict[str, Any], *, timeout_sec: float = 10.0) -> tuple[bool, str]:
    """Terminate a verified pool worker process tree safely; never signals unverified PIDs."""
    raw_pid = meta.get("pid")
    if raw_pid is None or isinstance(raw_pid, bool):
        return True, "already_stopped"
    try:
        pid = int(raw_pid)
    except (TypeError, ValueError):
        return True, "already_stopped"
    if _is_protected_pid(pid):
        return False, "protected_pid"

    _reap_if_direct_child(pid)
    is_alive, verified, reason = _inspect_record_liveness(meta)
    if not is_alive:
        return True, "already_stopped"
    if not verified:
        return False, reason

    if sys.platform == "win32":
        # Re-verify identity immediately prior to tree termination.
        is_alive, verified, reason = _inspect_record_liveness(meta)
        if not is_alive:
            _reap_if_direct_child(pid)
            return True, "stopped"
        if not verified:
            return False, reason
        terminate_process_tree(pid)
        deadline = time.monotonic() + max(0.5, timeout_sec)
        while time.monotonic() < deadline:
            _reap_if_direct_child(pid)
            alive_now, _, _ = _inspect_record_liveness(meta)
            if not alive_now:
                return True, "stopped"
            time.sleep(0.05)
        _reap_if_direct_child(pid)
        alive_now, _, _ = _inspect_record_liveness(meta)
        return (not alive_now), ("stopped" if not alive_now else "stop_timeout")

    # POSIX: graceful SIGTERM to process group, escalating to SIGKILL only if identity still matches.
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
        alive_now, _, _ = _inspect_record_liveness(meta)
        if not alive_now:
            return True, "stopped"
        time.sleep(0.05)

    _reap_if_direct_child(pid)
    alive_now, verified_now, _ = _inspect_record_liveness(meta)
    if alive_now and verified_now:
        terminate_process_tree(pid)
        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            _reap_if_direct_child(pid)
            still_alive, _, _ = _inspect_record_liveness(meta)
            if not still_alive:
                return True, "stopped"
            time.sleep(0.05)

    _reap_if_direct_child(pid)
    still_alive, _, _ = _inspect_record_liveness(meta)
    return (not still_alive), ("stopped" if not still_alive else "stop_timeout")


def stop_pool_workers(
    cfg: FleetConfig,
    pool_name: str = "",
    *,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Stop verified live CLI pool worker processes recorded in `claims/daemons/pool_*.json`."""
    _prune_spawned_procs()
    pool_filter = _normalize_pool_name(pool_name, allow_empty=True)
    daemons_dir = cfg.paths.daemons_dir

    matched: list[tuple[Path, dict[str, Any] | None, str, str]] = []
    if daemons_dir.is_dir():
        for rec_p in sorted(daemons_dir.glob("pool_*.json")):
            if is_link_or_junction(rec_p) or not rec_p.is_file():
                continue
            meta = _read_json_record(rec_p)
            rec_pool = str((meta or {}).get("pool") or "").strip().lower()
            rec_worker = str((meta or {}).get("worker") or "").strip().lower()
            if pool_filter:
                if rec_pool:
                    if rec_pool != pool_filter:
                        continue
                elif not rec_p.name.startswith(f"pool_{pool_filter}_"):
                    continue
            if not rec_pool:
                stem = rec_p.stem[len("pool_") :]
                if "_" in stem:
                    rec_pool, rec_worker = stem.rsplit("_", 1)
                else:
                    rec_pool = stem
            matched.append((rec_p, meta, rec_pool, rec_worker))

    results: list[dict[str, Any] | None] = [None] * len(matched)
    live_targets: list[tuple[int, Path, dict[str, Any], str, str, int | None]] = []
    all_ok = True

    for idx, (rec_p, meta, rec_pool, rec_worker) in enumerate(matched):
        if meta is None:
            rec_p.unlink(missing_ok=True)
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "already_stopped",
                "ok": True,
                "pid": None,
                "reaped_stale": True,
                "record_path": str(rec_p),
            }
            continue

        raw_pid = meta.get("pid")
        pid_val: int | None
        if raw_pid is None or isinstance(raw_pid, bool):
            pid_val = None
        else:
            try:
                pid_val = int(raw_pid)
            except (TypeError, ValueError):
                pid_val = None

        if pid_val is not None and not _is_protected_pid(pid_val):
            _reap_if_direct_child(pid_val)

        is_alive, verified, reason = _inspect_record_liveness(meta)
        if reason == "protected_pid":
            all_ok = False
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "refused_unverified_identity",
                "ok": False,
                "pid": pid_val,
                "reaped_stale": False,
                "reason": reason,
                "error": (
                    f"Record {rec_p.name} targets protected PID {pid_val}; "
                    "refusing to terminate."
                ),
                "record_path": str(rec_p),
            }
            continue

        if not is_alive:
            rec_p.unlink(missing_ok=True)
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "already_stopped",
                "ok": True,
                "pid": pid_val,
                "reaped_stale": True,
                "reason": reason,
                "record_path": str(rec_p),
            }
            continue

        if not verified:
            all_ok = False
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "refused_unverified_identity",
                "ok": False,
                "pid": pid_val,
                "reaped_stale": False,
                "error": (
                    f"Record {rec_p.name} lacks verified boot_id/proc_start for live PID {pid_val}; "
                    "refusing to terminate."
                ),
                "record_path": str(rec_p),
            }
            continue

        live_targets.append((idx, rec_p, meta, rec_pool, rec_worker, pid_val))

    outcomes: dict[int, tuple[bool, str]] = {}
    if len(live_targets) == 1:
        idx, _rec_p, meta, _rp, _rw, _pid = live_targets[0]
        outcomes[idx] = _stop_verified_worker(meta, timeout_sec=timeout_sec)
    elif len(live_targets) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(live_targets), 8)) as ex:
            futs = {
                ex.submit(_stop_verified_worker, meta, timeout_sec=timeout_sec): idx
                for idx, _rec_p, meta, _rp, _rw, _pid in live_targets
            }
            for fut, idx in futs.items():
                outcomes[idx] = fut.result()

    for idx, rec_p, _meta, rec_pool, rec_worker, pid_val in live_targets:
        stopped_ok, outcome_reason = outcomes.get(idx, (False, "stop_timeout"))
        if stopped_ok:
            rec_p.unlink(missing_ok=True)
            log_event(
                cfg,
                "daemon_ctl",
                "daemon_stop",
                touch_hb=False,
                daemon=rec_p.stem,
                pool=rec_pool,
                target_worker=rec_worker,
                pid=pid_val,
            )
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "stopped",
                "ok": True,
                "pid": pid_val,
                "reaped_stale": False,
                "record_path": str(rec_p),
            }
        else:
            all_ok = False
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "stop_failed",
                "ok": False,
                "pid": pid_val,
                "reaped_stale": False,
                "error": f"Process {pid_val} could not be stopped cleanly ({outcome_reason}).",
                "record_path": str(rec_p),
            }

    final_workers = [r for r in results if r is not None]
    _prune_spawned_procs()
    return {
        "ts": utc_now_iso(),
        "ok": all_ok,
        "pool": pool_filter or None,
        "stopped_count": sum(1 for r in final_workers if r["status"] == "stopped"),
        "already_stopped_count": sum(1 for r in final_workers if r["status"] == "already_stopped"),
        "failed_count": sum(1 for r in final_workers if not r["ok"]),
        "workers": final_workers,
    }
