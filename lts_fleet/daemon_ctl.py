"""Single-command background daemon supervisor (`lts-fleet up` / `lts-fleet down`).

Starts and stops the workspace's queue refresher and configured submitter daemon(s)
with strict PID + boot-id + process-start-time verification so unrelated processes
are never touched.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .config import FleetConfig, atomic_write_text
from .events import utc_now_iso
from .resources import host_boot_id, lock_owner_is_alive, pid_is_alive, process_start_id


def managed_roles(cfg: FleetConfig) -> list[tuple[str, list[str]]]:
    """Return ordered `(role_name, argv)` pairs for the workspace's background helpers."""
    base = [sys.executable, "-m", "lts_fleet", "--config", str(cfg.config_path)]
    roles: list[tuple[str, list[str]]] = [("refresher", [*base, "refresher"])]
    for sub_name in cfg.submitter_names:
        roles.append((sub_name, [*base, "submitter", "--name", sub_name]))
    return roles


def _pid_file(cfg: FleetConfig, role: str) -> Path:
    return cfg.paths.daemons_dir / f"{role}.json"


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except Exception:
        return None


def _heartbeat_running_pid(cfg: FleetConfig, role: str, max_age_sec: float = 90.0) -> int | None:
    """Check if an externally started refresher/submitter already has a live fresh heartbeat."""
    if role == "refresher":
        hb_path = cfg.paths.heartbeats_dir / "refresher.json"
    else:
        hb_path = cfg.paths.handoff_dir / f"daemon_{role}.heartbeat"
    hb = _read_json(hb_path)
    if not hb:
        return None
    try:
        pid = int(hb.get("pid", 0) or 0)
        ts_epoch = float(hb.get("ts_epoch", 0) or 0)
    except (TypeError, ValueError):
        return None
    if pid <= 0 or (time.time() - ts_epoch) > max_age_sec:
        return None
    if pid_is_alive(pid, treat_permission_error_alive=(sys.platform == "win32")):
        return pid
    return None


def _existing_running_pid(cfg: FleetConfig, role: str) -> tuple[int | None, str]:
    """Return `(pid, source)` if `role` is already running, else `(None, '')`."""
    pf = _pid_file(cfg, role)
    meta = _read_json(pf)
    if meta:
        if lock_owner_is_alive(meta):
            return int(meta["pid"]), "managed"
        pf.unlink(missing_ok=True)
    hb_pid = _heartbeat_running_pid(cfg, role)
    if hb_pid is not None:
        return hb_pid, "heartbeat"
    return None, ""


def _write_pid_record(cfg: FleetConfig, role: str, pid: int, log_path: Path) -> dict[str, Any]:
    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    rec: dict[str, Any] = {
        "role": role,
        "pid": int(pid),
        "boot_id": host_boot_id(),
        "proc_start": process_start_id(int(pid)),
        "started_utc": utc_now_iso(),
        "log_file": str(log_path),
    }
    atomic_write_text(_pid_file(cfg, role), json.dumps(rec, indent=2) + "\n")
    return rec


def _terminate_verified_meta(meta: dict[str, Any], timeout_sec: float = 5.0) -> bool:
    """Terminate ONLY the exact verified process described in `meta`."""
    if not lock_owner_is_alive(meta):
        return True
    pid = int(meta["pid"])
    if sys.platform == "win32":
        # Scoped strictly to this single verified PID (and its child tree).
        try:
            subprocess.run(
                ["taskkill.exe", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except Exception:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return True
        except OSError:
            pass

    deadline = time.monotonic() + max(0.2, timeout_sec)
    while time.monotonic() < deadline:
        if not lock_owner_is_alive(meta):
            return True
        time.sleep(0.1)

    if sys.platform != "win32" and lock_owner_is_alive(meta):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        time.sleep(0.2)
    return not lock_owner_is_alive(meta)


def _spawn_role(cfg: FleetConfig, role: str, argv: list[str], *, detach: bool) -> tuple[subprocess.Popen[Any], Path]:
    cfg.paths.logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = cfg.paths.logs_dir / f"{role}.log"
    kwargs: dict[str, Any] = {
        "cwd": str(cfg.paths.root),
        "stdin": subprocess.DEVNULL,
    }
    if detach:
        if sys.platform == "win32":
            kwargs["creationflags"] = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
        else:
            kwargs["start_new_session"] = True
    elif sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    log_fh = log_path.open("a", encoding="utf-8", errors="replace")
    try:
        log_fh.write(f"\n--- [{utc_now_iso()}] starting {role} ---\n")
        log_fh.flush()
        proc = subprocess.Popen(argv, stdout=log_fh, stderr=subprocess.STDOUT, **kwargs)
    finally:
        log_fh.close()
    return proc, log_path


def up_daemons(cfg: FleetConfig, *, detach: bool = False, json_out: bool = False) -> int:
    """Start the refresher and all configured submitter daemons in one command."""
    cfg.paths.ensure_runtime_dirs()
    roles = managed_roles(cfg)
    results: list[dict[str, Any]] = []
    spawned: list[tuple[str, subprocess.Popen[Any], dict[str, Any]]] = []
    any_failed = False

    for role, argv in roles:
        existing_pid, source = _existing_running_pid(cfg, role)
        if existing_pid is not None:
            results.append(
                {
                    "role": role,
                    "status": "already_running",
                    "pid": existing_pid,
                    "source": source,
                    "log_file": str(cfg.paths.logs_dir / f"{role}.log"),
                }
            )
            continue

        proc, log_path = _spawn_role(cfg, role, argv, detach=detach)
        rec = _write_pid_record(cfg, role, proc.pid, log_path)
        spawned.append((role, proc, rec))

    # Brief startup sanity check so immediate crashes surface right away.
    if spawned:
        time.sleep(0.25)
        for role, proc, rec in list(spawned):
            rc = proc.poll()
            if rc is not None:
                any_failed = True
                _pid_file(cfg, role).unlink(missing_ok=True)
                results.append(
                    {
                        "role": role,
                        "status": "exited_early",
                        "pid": proc.pid,
                        "exit_code": rc,
                        "log_file": rec["log_file"],
                    }
                )
            else:
                results.append(
                    {
                        "role": role,
                        "status": "started",
                        "pid": proc.pid,
                        "log_file": rec["log_file"],
                    }
                )

    if detach or not spawned:
        if json_out:
            print(json.dumps({"detach": detach, "daemons": results}, indent=2))
        else:
            for item in results:
                st = item["status"]
                if st == "started":
                    print(f"  [started] {item['role']} (pid={item['pid']}) -> {item['log_file']}")
                elif st == "already_running":
                    print(f"  [running] {item['role']} already active (pid={item['pid']})")
                else:
                    print(
                        f"  [error]   {item['role']} exited immediately (rc={item.get('exit_code')}) — check {item['log_file']}",
                        file=sys.stderr,
                    )
            if not any_failed:
                print("\nBackground helpers are running. Check status with `lts-fleet status` or stop with `lts-fleet down`.")
        return 1 if any_failed else 0

    # Foreground supervisor mode: keep alive until Ctrl+C / SIGTERM, then stop only our exact children.
    if not json_out:
        for item in results:
            if item["status"] == "started":
                print(f"  [started] {item['role']} (pid={item['pid']}) -> {item['log_file']}", flush=True)
            elif item["status"] == "already_running":
                print(f"  [running] {item['role']} already active (pid={item['pid']})", flush=True)
        print(
            "\nFleet helpers are running in the foreground. Press Ctrl+C to stop (or run `lts-fleet up --detach` to run in the background).",
            flush=True,
        )

    stop_requested = False

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    old_term = None
    if hasattr(signal, "SIGTERM"):
        try:
            old_term = signal.signal(signal.SIGTERM, _handle_sig)
        except Exception:
            old_term = None

    try:
        while not stop_requested:
            alive_any = False
            for role, proc, rec in spawned:
                if proc.poll() is None:
                    alive_any = True
            if not alive_any:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if old_term is not None and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, old_term)
            except Exception:
                pass
        for role, proc, rec in spawned:
            if proc.poll() is None:
                _terminate_verified_meta(rec)
            _pid_file(cfg, role).unlink(missing_ok=True)
        if not json_out:
            print("Stopped foreground fleet helpers.", flush=True)
    return 1 if any_failed else 0


def down_daemons(cfg: FleetConfig) -> dict[str, Any]:
    """Stop all managed background helpers recorded under `claims/daemons/` safely."""
    stopped: list[dict[str, Any]] = []
    already_stopped: list[str] = []
    failed: list[dict[str, Any]] = []

    if cfg.paths.daemons_dir.is_dir():
        for pf in sorted(cfg.paths.daemons_dir.glob("*.json")):
            meta = _read_json(pf)
            role = str((meta or {}).get("role") or pf.stem)
            if not meta or not lock_owner_is_alive(meta):
                pf.unlink(missing_ok=True)
                already_stopped.append(role)
                continue
            pid = int(meta["pid"])
            ok = _terminate_verified_meta(meta)
            if ok:
                pf.unlink(missing_ok=True)
                stopped.append({"role": role, "pid": pid})
            else:
                failed.append({"role": role, "pid": pid})

    return {"stopped": stopped, "already_stopped": already_stopped, "failed": failed}
