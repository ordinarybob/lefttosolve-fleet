"""Zero-token deterministic background hygiene daemon for LeftToSolve Fleet.

Performs periodic mechanical maintenance without consuming LLM tokens:
  - Reaps stale claim locks, expired desk leases, expired quota cooldowns, and stranded batch locks
  - Monitors external blocker recovery probes, watched file changes, and recheck deadlines
  - Runs live race checks with optional automatic worker nudges
  - Runs incremental mtime-cached primary-artifact soundness checks with deduplicated URGENT alerts
  - Runs workspace-scoped orphan & runaway-RSS process guard (report-only by default)
  - Performs periodic scratch, merged-artifact, raced-cache, and stale-rescue pruning
  - Publishes an atomic `claims/hygiene_snapshot.json` snapshot for fast read-only consumers.
"""
from __future__ import annotations

import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import claims, rescue
from .config import FleetConfig, atomic_write_text, is_link_or_junction
from .events import log_event, post_inbox_message, publish_bus_event, read_inbox, utc_now_iso
from .resources import host_boot_id, lock_owner_is_alive, pid_is_alive, process_start_id

_HARD_SOUNDNESS_PREFIXES: tuple[str, ...] = (
    "OVER_MAX_BYTES",
    "CUSTOM_AXIOM",
    "NATIVE_DECIDE",
    "FORBIDDEN_ADMIT",
    "FORBIDDEN_SORRYAX",
    "ILLEGAL_SET_OPTION",
    "PROOF_HAS_SORRY",
)

_SOUNDNESS_ALERT_COOLDOWN_SEC = 900.0
_ORPHAN_GUARD_INTERVAL_SEC = 180.0
_MAINTENANCE_INTERVAL_SEC = 1800.0
_DEFAULT_MAX_WORKER_RSS_MB = 14336.0
_WIN_DRIVE_BACKSLASH_RE = re.compile(r"[A-Za-z]:\\")


def _finite_float(val: Any, default: float, *, min_value: float | None = None) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        fv = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(fv):
        return default
    if min_value is not None and fv < min_value:
        return default
    return fv


def _hygiene_cfg(cfg: FleetConfig) -> dict[str, Any]:
    raw = cfg.data.get("hygiene")
    return raw if isinstance(raw, dict) else {}


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if is_link_or_junction(path) or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def read_hygiene_snapshot(cfg: FleetConfig, *, max_age_sec: float = 120.0) -> dict[str, Any] | None:
    """Strictly read-only loader for `claims/hygiene_snapshot.json`; returns None if missing, corrupt, or stale."""
    if isinstance(max_age_sec, bool) or not isinstance(max_age_sec, (int, float)):
        return None
    limit = float(max_age_sec)
    if not math.isfinite(limit) or limit < 0.0:
        return None

    snap_path = cfg.paths.hygiene_snapshot_file
    data = _read_json_dict(snap_path)
    if data is None:
        return None

    raw_ts = data.get("ts_epoch")
    if raw_ts is None and isinstance(data.get("hygiene"), dict):
        raw_ts = data["hygiene"].get("ts_epoch")
    ts_epoch = _finite_float(raw_ts, float("nan"))
    if not math.isfinite(ts_epoch) or ts_epoch <= 0.0:
        return None

    age = time.time() - ts_epoch
    if age > limit:
        return None
    return data


def _normalize_boundary_path(path: Path) -> str:
    text = str(path).replace("\\", "/")
    if sys.platform == "win32":
        if text.startswith("//?/"):
            text = text[4:]
        text = text.lower()
    text = text.rstrip("/")
    return f"{text}/" if text else ""


def _worker_boundary_prefixes(cfg: FleetConfig) -> tuple[Path, tuple[str, ...]]:
    """Compute symlink-safe resolved `<workspace>/workers/` boundary prefixes."""
    workers_dir = cfg.paths.workers_dir
    try:
        resolved = workers_dir.resolve()
    except OSError:
        resolved = workers_dir

    # Guard against degenerate root paths (e.g. "/" or "C:\\")
    if len(resolved.parts) < 2:
        return resolved, ()

    prefixes: list[str] = []
    for cand in (resolved, workers_dir):
        norm = _normalize_boundary_path(cand)
        if norm and norm not in prefixes:
            prefixes.append(norm)
    return resolved, tuple(prefixes)


def _cmdline_in_workers_boundary(cmdline: str, prefixes: tuple[str, ...]) -> bool:
    """Return True iff `cmdline` references a token starting at the resolved `<workspace>/workers/` boundary."""
    if not cmdline or not prefixes:
        return False
    norm_cmd = cmdline.replace("\\", "/")
    flags = re.IGNORECASE if sys.platform == "win32" else 0
    for pref in prefixes:
        if re.search(rf"""(?:^|[\s"'=]){re.escape(pref)}""", norm_cmd, flags):
            return True
    return False


def _known_live_compile_slot_pids(cfg: FleetConfig) -> set[int]:
    """Collect PIDs of all currently live compile-slot holders in `claims/compile_slots/slot_*.lock`."""
    pids: set[int] = set()
    slots_dir = cfg.paths.slots_dir
    if not slots_dir.is_dir() or is_link_or_junction(slots_dir):
        return pids
    for path in sorted(slots_dir.glob("slot_*.lock")):
        meta = _read_json_dict(path)
        if meta is None:
            continue
        try:
            pid = int(meta.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and lock_owner_is_alive(meta):
            pids.add(pid)
    return pids


def _known_live_daemon_pids(cfg: FleetConfig) -> set[int]:
    """Collect PIDs of all currently live managed and foreground fleet daemons."""
    pids: set[int] = set()
    candidates: list[Path] = []

    if cfg.paths.daemons_dir.is_dir() and not is_link_or_junction(cfg.paths.daemons_dir):
        candidates.extend(sorted(cfg.paths.daemons_dir.glob("*.json")))

    if cfg.paths.heartbeats_dir.is_dir() and not is_link_or_junction(cfg.paths.heartbeats_dir):
        candidates.append(cfg.paths.heartbeats_dir / "refresher.lock")
        candidates.append(cfg.paths.heartbeats_dir / "hygiene.lock")

    if cfg.paths.handoff_dir.is_dir() and not is_link_or_junction(cfg.paths.handoff_dir):
        candidates.extend(sorted(cfg.paths.handoff_dir.glob("daemon_*.lock")))

    for path in candidates:
        meta = _read_json_dict(path)
        if meta is None:
            continue
        try:
            pid = int(meta.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and lock_owner_is_alive(meta):
            pids.add(pid)

    return pids


def _enumerate_processes_linux() -> tuple[list[dict[str, Any]], str]:
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return [], "linux_proc_unavailable"
    try:
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
    except (AttributeError, ValueError, OSError):
        page_size = 4096

    procs: list[dict[str, Any]] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError as exc:
        return [], f"proc_list_failed: {exc}"

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen <= 0:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) < 22:
                continue
            state_ch = fields[0]
            if state_ch == "Z":
                continue
            ppid = int(fields[1])
            rss_pages = int(fields[21])
            rss_mb = round((max(0, rss_pages) * page_size) / (1024.0 * 1024.0), 2)
        except (OSError, ValueError):
            continue

        cmdline = ""
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            if raw_cmd:
                cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            cmdline = ""

        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "rss_mb": rss_mb,
                "cmdline": cmdline,
                "proc_start": process_start_id(pid),
            }
        )
    return procs, ""


def _enumerate_processes_macos() -> tuple[list[dict[str, Any]], str]:
    try:
        res = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,rss=,command="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except Exception as exc:
        return [], f"macos_ps_failed: {exc}"
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()[:160]
        return [], f"macos_ps_rc_{res.returncode}: {err}"

    procs: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            rss_kb = int(parts[2])
        except ValueError:
            continue
        cmdline = parts[3].strip() if len(parts) >= 4 else ""
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "rss_mb": round(max(0, rss_kb) / 1024.0, 2),
                "cmdline": cmdline,
                "proc_start": process_start_id(pid),
            }
        )
    return procs, ""


def _enumerate_processes_windows() -> tuple[list[dict[str, Any]], str]:
    ps_bin = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
    ps_cmd = (
        "$ErrorActionPreference='Stop'; "
        "@(Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,ParentProcessId,WorkingSetSize,CommandLine) | "
        "ConvertTo-Json -Compress"
    )
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 15,
        "check": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    try:
        res = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            **kwargs,
        )
    except Exception as exc:
        return [], f"win32_cim_failed: {exc}"

    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()[:180]
        return [], f"win32_cim_denied_or_failed (rc={res.returncode}): {err}"

    raw_out = (res.stdout or "").strip()
    if not raw_out:
        return [], ""

    try:
        parsed = json.loads(raw_out)
    except (json.JSONDecodeError, ValueError) as exc:
        return [], f"win32_cim_json_error: {exc}"

    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
    procs: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("ProcessId"))
            ppid = int(item.get("ParentProcessId") or 0)
        except (TypeError, ValueError):
            continue
        ws_raw = item.get("WorkingSetSize") or 0
        try:
            rss_mb = round(max(0.0, float(ws_raw)) / (1024.0 * 1024.0), 2)
        except (TypeError, ValueError):
            rss_mb = 0.0
        cmdline = str(item.get("CommandLine") or "").strip()
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "rss_mb": rss_mb,
                "cmdline": cmdline,
                "proc_start": process_start_id(pid),
            }
        )
    return procs, ""


def _enumerate_processes() -> tuple[list[dict[str, Any]], str]:
    """Enumerate OS processes cleanly across Linux, macOS, and Windows."""
    if sys.platform.startswith("linux"):
        return _enumerate_processes_linux()
    if sys.platform == "darwin":
        return _enumerate_processes_macos()
    if sys.platform == "win32":
        return _enumerate_processes_windows()
    return [], f"unsupported_platform: {sys.platform}"


def _terminate_verified_pid(pid: int, *, expected_start: str = "") -> bool:
    """Terminate one strictly verified PID (never by generic process name)."""
    if pid <= 1 or pid == os.getpid():
        return False
    own_ppid = os.getppid() if hasattr(os, "getppid") else 0
    if own_ppid > 0 and pid == own_ppid:
        return False
    if not expected_start:
        return False
    cur_start = process_start_id(pid)
    if not cur_start or cur_start != expected_start:
        return False

    if sys.platform == "win32":
        try:
            res = subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            return res.returncode == 0 or not pid_is_alive(pid, treat_permission_error_alive=False)
        except Exception:
            return False

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except OSError:
        return False

    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        if not pid_is_alive(pid, treat_permission_error_alive=False):
            return True
        time.sleep(0.05)

    cur_start = process_start_id(pid)
    if not cur_start or cur_start != expected_start:
        return True

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return True


def sweep_worker_orphans(cfg: FleetConfig, *, enforce: bool = False) -> dict[str, Any]:
    """Scan for dead-parent orphan or runaway-RSS worker processes strictly inside `<workspace>/workers/`.

    Safety invariants:
      - NEVER matches any process unless its command line references a token starting at the
        resolved `<workspace>/workers/` path boundary (case-insensitive on Windows).
      - NEVER matches `pid <= 1`, `os.getpid()`, `os.getppid()`, live managed/foreground daemon
        PIDs, or live compile-slot holder PIDs from `slot_*.lock`.
      - NEVER kills by generic process name.
      - Report-only when `enforce=False`; re-verifies captured `proc_start` immediately before
        terminating strictly verified PIDs and logs `hygiene_reap` (`touch_hb=False`) when
        `enforce=True`.
    """
    hyg = _hygiene_cfg(cfg)
    max_rss_mb = _finite_float(hyg.get("max_worker_rss_mb"), _DEFAULT_MAX_WORKER_RSS_MB, min_value=256.0)
    resolved_workers, prefixes = _worker_boundary_prefixes(cfg)
    procs, enum_err = _enumerate_processes()

    if enum_err or not prefixes:
        return {
            "ts": utc_now_iso(),
            "ran": True,
            "enforce": bool(enforce),
            "workspace_boundary": str(resolved_workers),
            "max_worker_rss_mb": max_rss_mb,
            "scanned": len(procs),
            "matched_boundary": 0,
            "flagged": [],
            "reaped": [],
            "error": enum_err or "invalid_workers_boundary",
        }

    own_pid = os.getpid()
    own_ppid = os.getppid() if hasattr(os, "getppid") else 0
    protected_pids = _known_live_daemon_pids(cfg) | _known_live_compile_slot_pids(cfg)
    protected_pids.add(own_pid)
    if own_ppid > 1:
        protected_pids.add(own_ppid)

    live_pids = {int(p["pid"]) for p in procs if int(p.get("pid") or 0) > 0}
    matched_count = 0
    flagged: list[dict[str, Any]] = []
    reaped: list[dict[str, Any]] = []

    for proc in procs:
        try:
            pid = int(proc.get("pid") or 0)
            ppid = int(proc.get("ppid") or 0)
            rss_mb = float(proc.get("rss_mb") or 0.0)
            cmdline = str(proc.get("cmdline") or "")
        except (TypeError, ValueError):
            continue

        if pid <= 1 or pid in protected_pids:
            continue
        if not _cmdline_in_workers_boundary(cmdline, prefixes):
            continue

        if "proc_start" in proc:
            captured_start = str(proc.get("proc_start") or "").strip()
        else:
            captured_start = process_start_id(pid).strip()

        matched_count += 1
        reasons: list[str] = []

        if sys.platform == "win32":
            is_orphan = ppid <= 0 or (
                ppid not in live_pids and not pid_is_alive(ppid, treat_permission_error_alive=True)
            )
        else:
            is_orphan = ppid <= 1 or (
                ppid not in live_pids and not pid_is_alive(ppid, treat_permission_error_alive=True)
            )

        if is_orphan:
            reasons.append(f"dead_parent_orphan (ppid={ppid})")
        if rss_mb > max_rss_mb:
            reasons.append(f"excessive_rss ({rss_mb:.1f} MiB > {max_rss_mb:.0f} MiB)")

        if not reasons:
            continue

        reason_str = "; ".join(reasons)
        entry = {
            "pid": pid,
            "ppid": ppid,
            "rss_mb": round(rss_mb, 2),
            "reason": reason_str,
            "reasons": reasons,
            "cmdline": cmdline[:240],
        }
        flagged.append(entry)

        if enforce:
            # Re-verify PID is not protected and proc_start matches captured snapshot immediately before kill
            if pid <= 1 or pid == os.getpid() or pid in protected_pids:
                continue
            if not captured_start:
                continue
            cur_start = process_start_id(pid).strip()
            if not cur_start or cur_start != captured_start:
                continue
            if _terminate_verified_pid(pid, expected_start=captured_start):
                reaped.append(entry)
                log_event(
                    cfg,
                    "hygiene",
                    "hygiene_reap",
                    touch_hb=False,
                    pid=pid,
                    ppid=ppid,
                    rss_mb=round(rss_mb, 2),
                    reason=reason_str,
                    cmdline=cmdline[:200],
                )

    return {
        "ts": utc_now_iso(),
        "ran": True,
        "enforce": bool(enforce),
        "workspace_boundary": str(resolved_workers),
        "max_worker_rss_mb": max_rss_mb,
        "scanned": len(procs),
        "matched_boundary": matched_count,
        "flagged": flagged,
        "reaped": reaped,
        "error": "",
    }


def _split_probe_argv(probe_cmd: Any) -> list[str]:
    if isinstance(probe_cmd, list):
        return [str(tok) for tok in probe_cmd if str(tok).strip()]
    text = str(probe_cmd or "").strip()
    if not text:
        return []
    if sys.platform == "win32" and _WIN_DRIVE_BACKSLASH_RE.search(text):
        raw_tokens = shlex.split(text, posix=False)
        cleaned: list[str] = []
        for tok in raw_tokens:
            if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
                cleaned.append(tok[1:-1])
            else:
                cleaned.append(tok)
        return cleaned
    return shlex.split(text)


def check_external_blocker_recovery(cfg: FleetConfig, *, state: dict[str, Any]) -> dict[str, Any]:
    """Inspect active `BLOCKED_EXTERNAL.flag` recovery probes, watched files, and recheck deadlines.

    Publishes deduplicated neutral advisories via `publish_bus_event(cfg, "hygiene", event_type, ...)`.
    """
    flag = cfg.paths.blocked_external_flag
    if is_link_or_junction(flag) or not flag.is_file():
        state.pop("blocker_flag_mtime_ns", None)
        state.pop("blocker_notified", None)
        return {"active": False, "signals": [], "published": []}

    try:
        flag_st = flag.stat()
    except OSError:
        return {"active": False, "signals": [], "published": []}

    blocker_reason = claims.read_external_blocker(cfg) or flag.name
    flag_mtime = flag_st.st_mtime
    flag_mtime_ns = flag_st.st_mtime_ns

    if state.get("blocker_flag_mtime_ns") != flag_mtime_ns:
        state["blocker_flag_mtime_ns"] = flag_mtime_ns
        state["blocker_notified"] = {}
    notified: dict[str, float] = state.setdefault("blocker_notified", {})

    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    ext_cfg = ov_cfg.get("external_blocker") if isinstance(ov_cfg.get("external_blocker"), dict) else {}
    probe_cmd_raw = ext_cfg.get("probe_cmd", "")
    watch_files_raw = ext_cfg.get("watch_files", [])
    max_hours = _finite_float(ext_cfg.get("max_blocked_hours_before_recheck"), 4.0, min_value=0.001)

    signals_to_emit: list[tuple[str, str, str, dict[str, Any]]] = []
    probe_rc: int | None = None
    probe_error = ""

    # 1. Optional recovery probe command (shell=False, 15s timeout)
    try:
        probe_argv = _split_probe_argv(probe_cmd_raw)
    except ValueError as exc:
        probe_argv = []
        probe_error = f"invalid_probe_cmd: {exc}"

    if probe_argv:
        run_kwargs: dict[str, Any] = {
            "cwd": str(cfg.paths.root) if cfg.paths.root.is_dir() else None,
            "shell": False,
            "timeout": 15,
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "check": False,
        }
        if sys.platform == "win32":
            run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            proc = subprocess.run(probe_argv, **run_kwargs)
            probe_rc = int(proc.returncode)
            if probe_rc == 0:
                signals_to_emit.append(
                    (
                        "EXTERNAL_BLOCKER_RECOVERED",
                        "EXTERNAL_BLOCKER_RECOVERED",
                        f"External blocker recovery probe succeeded (rc=0) for: {blocker_reason}",
                        {
                            "reason": blocker_reason,
                            "probe_rc": 0,
                            "probe_stdout": (proc.stdout or "").strip()[:200],
                        },
                    )
                )
        except Exception as exc:
            probe_error = str(exc)[:200]

    # 2. Watched dependency file mtime changes since blocker creation
    if isinstance(watch_files_raw, list):
        for wf in watch_files_raw:
            wf_str = str(wf or "").strip()
            if not wf_str:
                continue
            cand = Path(wf_str).expanduser()
            if not cand.is_absolute():
                cand = cfg.paths.root / cand
            try:
                if not cand.exists():
                    continue
                wf_st = cand.stat()
            except OSError:
                continue
            if wf_st.st_mtime_ns > flag_mtime_ns:
                dedup_key = f"EXTERNAL_DEPENDENCY_CHANGED:{cand}:{wf_st.st_mtime_ns}"
                signals_to_emit.append(
                    (
                        "EXTERNAL_DEPENDENCY_CHANGED",
                        dedup_key,
                        f"Watched dependency changed since external blocker was set: {wf_str}",
                        {
                            "reason": blocker_reason,
                            "watch_file": wf_str,
                            "mtime_ns": wf_st.st_mtime_ns,
                            "blocker_mtime_ns": flag_mtime_ns,
                        },
                    )
                )

    # 3. Blocker age >= max_blocked_hours_before_recheck
    now = time.time()
    blocked_hours = max(0.0, (now - flag_mtime) / 3600.0)
    if blocked_hours >= max_hours:
        bucket = max(1, int(blocked_hours // max_hours))
        dedup_key = f"BLOCKER_RECHECK_DUE:{bucket}"
        signals_to_emit.append(
            (
                "BLOCKER_RECHECK_DUE",
                dedup_key,
                f"External blocker active for {blocked_hours:.2f}h (>= {max_hours:.2f}h): recheck due ({blocker_reason})",
                {
                    "reason": blocker_reason,
                    "blocked_hours": round(blocked_hours, 2),
                    "threshold_hours": round(max_hours, 2),
                },
            )
        )

    published: list[str] = []
    fired_types: list[str] = []
    for event_type, dedup_key, summary, payload in signals_to_emit:
        fired_types.append(event_type)
        if dedup_key in notified:
            continue
        try:
            publish_bus_event(cfg, "hygiene", event_type, summary=summary, payload=payload)
            notified[dedup_key] = now
            published.append(event_type)
        except Exception:
            continue

    result: dict[str, Any] = {
        "active": True,
        "reason": blocker_reason,
        "blocked_hours": round(blocked_hours, 2),
        "probe_rc": probe_rc,
        "signals": fired_types,
        "published": published,
    }
    if probe_error:
        result["probe_error"] = probe_error
    return result


def _clean_stranded_submitter_batch_locks(cfg: FleetConfig) -> list[str]:
    """Remove dead-PID stranded `.oma/batch/{lock,send.lock}` directories in submitter checkouts."""
    from .submitter import _oma_batch_lock_is_live

    repos: list[Path] = []
    seen_resolved: set[Path] = set()

    def _add_repo(cand: Path) -> None:
        if is_link_or_junction(cand) or not cand.is_dir():
            return
        try:
            res = cand.resolve()
        except OSError:
            res = cand
        if res not in seen_resolved:
            seen_resolved.add(res)
            repos.append(cand)

    for sname in cfg.submitter_names:
        _add_repo(cfg.paths.submitter_oma(sname))

    if cfg.paths.workers_dir.is_dir() and not is_link_or_junction(cfg.paths.workers_dir):
        for child in sorted(cfg.paths.workers_dir.glob("submitter*")):
            if not is_link_or_junction(child) and child.is_dir():
                _add_repo(child / "open-math-agents")

    cleaned: list[str] = []
    now = time.time()
    for sub_oma in repos:
        bdir = sub_oma / ".oma" / "batch"
        if is_link_or_junction(bdir) or not bdir.is_dir():
            continue
        for lname in ("lock", "send.lock"):
            ldir = bdir / lname
            if is_link_or_junction(ldir) or not ldir.is_dir():
                continue
            if _oma_batch_lock_is_live(ldir):
                continue
            try:
                has_pid_file = (ldir / "pid").is_file()
                age = now - ldir.stat().st_mtime
            except OSError:
                continue
            if not has_pid_file and age <= 30.0:
                continue
            shutil.rmtree(ldir, ignore_errors=True)
            if not ldir.exists():
                cleaned.append(f"{sub_oma.parent.name}/.oma/batch/{lname}")

    if cleaned:
        log_event(
            cfg,
            "hygiene",
            "hygiene_reap",
            touch_hb=False,
            target="stranded_batch_lock",
            cleaned=cleaned,
        )
    return cleaned


def _has_unread_soundness_alert(cfg: FleetConfig, worker: str, rel_file: str) -> bool:
    try:
        for msg in read_inbox(cfg, worker, unread_only=True):
            text = str(msg.get("message") or "")
            if rel_file in text and "Soundness" in text:
                return True
    except Exception:
        pass
    return False


def _run_incremental_soundness_check(
    cfg: FleetConfig,
    *,
    state: dict[str, Any],
    auto_nudge: bool,
    force_all: bool,
    now: float,
) -> dict[str, Any]:
    """Incremental mtime-cached soundness check across worker `proofs/` and `reductions/`."""
    from . import overseer

    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    max_bytes = int(_finite_float(ov_cfg.get("max_proof_bytes"), 524288.0, min_value=1024.0))

    spot_cache: dict[str, int] = state.setdefault("spot_mtime_cache", {})
    last_alert: dict[str, float] = state.setdefault("last_soundness_alert", {})

    seen_keys: set[str] = set()
    checked = 0
    cached_skips = 0
    alerts: list[dict[str, Any]] = []

    for w in cfg.worker_names:
        w_oma = cfg.paths.worker_oma(w)
        if is_link_or_junction(w_oma) or not w_oma.is_dir():
            continue
        for area in ("proofs", "reductions"):
            adir = w_oma / area
            if is_link_or_junction(adir) or not adir.is_dir():
                continue
            for fp in sorted(adir.glob("*.lean")):
                if is_link_or_junction(fp) or not fp.is_file():
                    continue
                try:
                    mtime_ns = fp.stat().st_mtime_ns
                except OSError:
                    continue

                cache_key = str(fp)
                seen_keys.add(cache_key)
                if not force_all and spot_cache.get(cache_key) == mtime_ns:
                    cached_skips += 1
                    continue

                try:
                    info = overseer.inspect_lean_artifact(
                        fp,
                        max_bytes=max_bytes,
                        oma_dir=w_oma,
                        cfg=cfg,
                        is_scratch=False,
                    )
                except OSError:
                    continue

                checked += 1
                spot_cache[cache_key] = mtime_ns

                issues = list(info.get("issues") or [])
                sorry_n = int(info.get("sorry") or 0)
                if sorry_n > 0 and not any(iss.startswith("PROOF_HAS_SORRY") for iss in issues):
                    issues.append(f"PROOF_HAS_SORRY ({sorry_n})")

                hard_issues = [
                    iss for iss in issues if any(iss.startswith(pref) for pref in _HARD_SOUNDNESS_PREFIXES)
                ]
                rel_file = f"{area}/{fp.name}"
                alert_key = f"{w}:{rel_file}"

                if not hard_issues:
                    last_alert.pop(alert_key, None)
                    continue

                nudged = False
                if auto_nudge:
                    prev_ts = float(last_alert.get(alert_key, 0.0))
                    if (now - prev_ts) >= _SOUNDNESS_ALERT_COOLDOWN_SEC and not _has_unread_soundness_alert(
                        cfg, w, rel_file
                    ):
                        msg = (
                            f"URGENT (Soundness Violation): {rel_file} has {', '.join(hard_issues)}. "
                            "Fix immediately before compiling or handing off."
                        )
                        try:
                            post_inbox_message(cfg, w, msg, sender="hygiene", severity="urgent")
                            log_event(
                                cfg,
                                "hygiene",
                                "hygiene_soundness_alert",
                                touch_hb=False,
                                target_worker=w,
                                file=rel_file,
                                issues=hard_issues,
                            )
                            last_alert[alert_key] = now
                            nudged = True
                        except Exception:
                            pass

                alerts.append(
                    {
                        "worker": w,
                        "file": rel_file,
                        "issues": hard_issues,
                        "nudged": nudged,
                    }
                )

    for stale_key in [k for k in spot_cache if k not in seen_keys]:
        spot_cache.pop(stale_key, None)

    return {
        "ran": True,
        "checked": checked,
        "cached_skips": cached_skips,
        "alerts": alerts,
    }


def run_hygiene_tick(
    cfg: FleetConfig,
    *,
    state: dict[str, Any] | None = None,
    force_all: bool = False,
) -> dict[str, Any]:
    """Execute one deterministic hygiene daemon tick and atomically publish `claims/hygiene_snapshot.json`."""
    from . import overseer

    cfg.paths.ensure_runtime_dirs()
    st: dict[str, Any] = state if state is not None else {}
    now = time.time()

    # Step 1: Hot-reload config and inspect halt state
    try:
        cfg.reload_if_changed()
    except Exception:
        pass
    halt = claims.halt_state(cfg)
    hyg = _hygiene_cfg(cfg)

    # Step 2: Reap stale claim locks, expired cooldowns, and dead-PID stranded batch locks
    reaped_locks = 0
    reaped_leases = 0
    try:
        reaped_locks, reaped_leases = claims.prune_stale(cfg)
    except Exception:
        pass

    expired_cooldowns = 0
    try:
        cd_info = claims.get_active_cooldowns(cfg, prune_expired=True)
        expired_cooldowns = int(cd_info.get("expired_cleared", 0))
    except Exception:
        pass

    cleaned_batch_locks: list[str] = []
    try:
        cleaned_batch_locks = _clean_stranded_submitter_batch_locks(cfg)
    except Exception:
        pass

    # Step 3: External blocker recovery monitoring
    if halt.get("blocked_external"):
        try:
            blocker_recovery = check_external_blocker_recovery(cfg, state=st)
        except Exception as exc:
            blocker_recovery = {"active": True, "signals": [], "published": [], "error": str(exc)[:200]}
    else:
        st.pop("blocker_flag_mtime_ns", None)
        st.pop("blocker_notified", None)
        blocker_recovery = {"active": False, "signals": [], "published": []}

    # Step 4: Live race check (skipped while paused or externally blocked)
    race_interval = _finite_float(hyg.get("race_check_interval_sec"), 90.0, min_value=5.0)
    last_race = _finite_float(st.get("last_race_check_epoch"), 0.0, min_value=0.0)
    race_summary: dict[str, Any] = {"ran": False}
    if not halt.get("paused") and not halt.get("blocked_external") and (force_all or (now - last_race) >= race_interval):
        try:
            rc_rep = overseer.run_race_check(cfg, auto_nudge=bool(hyg.get("auto_nudge_races", True)))
            race_summary = {
                "ran": True,
                "active_locks": int(rc_rep.get("active_locks", 0)),
                "raced": len(rc_rep.get("raced", [])),
                "unverified": len(rc_rep.get("unverified", [])),
                "api_ok": bool(rc_rep.get("api_ok", True)),
            }
        except Exception as exc:
            race_summary = {"ran": True, "error": str(exc)[:200]}
        st["last_race_check_epoch"] = now

    # Step 5: Incremental mtime-cached soundness check across worker proofs/ & reductions/
    spot_interval = _finite_float(hyg.get("spot_check_interval_sec"), 120.0, min_value=5.0)
    last_spot = _finite_float(st.get("last_spot_check_epoch"), 0.0, min_value=0.0)
    soundness_alerts: list[dict[str, Any]] = []
    soundness_checked = 0
    if force_all or (now - last_spot) >= spot_interval:
        try:
            spot_res = _run_incremental_soundness_check(
                cfg,
                state=st,
                auto_nudge=bool(hyg.get("auto_nudge_soundness", True)),
                force_all=force_all,
                now=now,
            )
            soundness_alerts = list(spot_res.get("alerts", []))
            soundness_checked = int(spot_res.get("checked", 0))
        except Exception:
            pass
        st["last_spot_check_epoch"] = now

    # Step 6: Scoped worker orphan & runaway-RSS guard
    orphan_enabled = bool(hyg.get("orphan_guard_enabled", True))
    orphan_enforce = bool(hyg.get("orphan_guard_enforce", False))
    last_orphan = _finite_float(st.get("last_orphan_guard_epoch"), 0.0, min_value=0.0)
    orphan_guard: dict[str, Any] = {
        "ran": False,
        "enabled": orphan_enabled,
        "enforce": orphan_enforce,
        "flagged": [],
        "reaped": [],
    }
    if orphan_enabled and (force_all or (now - last_orphan) >= _ORPHAN_GUARD_INTERVAL_SEC):
        try:
            orphan_guard = sweep_worker_orphans(cfg, enforce=orphan_enforce)
            orphan_guard["enabled"] = True
        except Exception as exc:
            orphan_guard = {
                "ran": True,
                "enabled": True,
                "enforce": orphan_enforce,
                "flagged": [],
                "reaped": [],
                "error": str(exc)[:200],
            }
        st["last_orphan_guard_epoch"] = now

    # Step 7: Periodic maintenance (every 1800s or force_all)
    last_prune = _finite_float(st.get("last_prune_epoch"), 0.0, min_value=0.0)
    maintenance: dict[str, Any] = {"ran": False}
    if force_all or (now - last_prune) >= _MAINTENANCE_INTERVAL_SEC:
        scratch_hours = _finite_float(hyg.get("scratch_prune_hours"), 24.0, min_value=0.1)
        artifact_hours = _finite_float(hyg.get("artifact_prune_hours"), 48.0, min_value=0.1)
        maint_out: dict[str, Any] = {"ran": True}
        try:
            maint_out["scratch"] = overseer.prune_scratch(cfg, older_than_hours=scratch_hours)
        except Exception as exc:
            maint_out["scratch_error"] = str(exc)[:200]
        try:
            maint_out["artifacts"] = overseer.prune_merged_artifacts(cfg, older_than_hours=artifact_hours)
        except Exception as exc:
            maint_out["artifacts_error"] = str(exc)[:200]
        try:
            maint_out["raced_cache_dropped"] = claims.compact_raced_cache(cfg)
        except Exception as exc:
            maint_out["raced_cache_error"] = str(exc)[:200]
        try:
            maint_out["stale_rescues_pruned"] = rescue.prune_stale_rescues(cfg, max_age_hours=72.0)
        except Exception as exc:
            maint_out["stale_rescues_error"] = str(exc)[:200]
        maintenance = maint_out
        st["last_prune_epoch"] = now

    # Step 8: Run full audit (updates overseer_state.json) and atomically write hygiene_snapshot.json
    audit_report = overseer.run_audit(cfg, read_only=False)
    tick_epoch = round(time.time(), 2)
    tick_ts = utc_now_iso()

    snapshot = dict(audit_report)
    snapshot["ts_epoch"] = tick_epoch
    snapshot["hygiene"] = {
        "tick_ts": tick_ts,
        "ts_epoch": tick_epoch,
        "pid": os.getpid(),
        "halt": halt,
        "reaped_locks": reaped_locks,
        "reaped_leases": reaped_leases,
        "cleaned_batch_locks": cleaned_batch_locks,
        "expired_cooldowns": expired_cooldowns,
        "race_check": race_summary,
        "soundness_checked": soundness_checked,
        "soundness_alerts": soundness_alerts,
        "orphan_guard": orphan_guard,
        "blocker_recovery": blocker_recovery,
        "maintenance": maintenance,
    }

    snap_path = cfg.paths.hygiene_snapshot_file
    if is_link_or_junction(snap_path):
        raise OSError(f"Refusing to write hygiene snapshot through symlink/junction: {snap_path}")
    atomic_write_text(snap_path, json.dumps(snapshot, indent=2, allow_nan=False) + "\n")
    return snapshot


def _acquire_hygiene_singleton_lock(cfg: FleetConfig) -> tuple[Path | None, str]:
    """Acquire atomic PID-verified singleton lock `claims/heartbeats/hygiene.lock`."""
    lock_p = cfg.paths.heartbeats_dir / "hygiene.lock"
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(lock_p):
        return None, f"Refusing to use symlink/junction lock file: {lock_p}"

    if lock_p.is_file():
        meta = _read_json_dict(lock_p)
        if meta is not None and lock_owner_is_alive(meta):
            return None, f"Hygiene daemon is already running (pid={meta.get('pid')})."
        try:
            if meta is not None or (time.time() - lock_p.stat().st_mtime) > 15.0:
                lock_p.unlink(missing_ok=True)
        except OSError:
            pass

    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "started_at": utc_now_iso(),
                "token": token,
                "ts": time.time(),
            },
            separators=(",", ":"),
        )
        + "\n"
    )
    try:
        fd = os.open(str(lock_p), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(fd, payload.encode("utf-8"))
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)
        return lock_p, token
    except FileExistsError:
        return None, "Hygiene daemon lock held concurrently."


def _release_hygiene_singleton_lock(lock_p: Path | None, token: str) -> None:
    if lock_p is None or is_link_or_junction(lock_p) or not lock_p.is_file():
        return
    meta = _read_json_dict(lock_p)
    if meta is None or meta.get("token") == token:
        try:
            lock_p.unlink(missing_ok=True)
        except OSError:
            pass


def run_hygiene_loop(
    cfg: FleetConfig,
    *,
    once: bool = False,
    interval_sec: float | None = None,
) -> int:
    """Single-instance deterministic hygiene daemon loop with clean SIGTERM/SIGINT shutdown."""
    if interval_sec is not None:
        if isinstance(interval_sec, bool) or not isinstance(interval_sec, (int, float)):
            print(f"ERROR: interval_sec must be a finite positive number (got {interval_sec!r}).", file=sys.stderr)
            return 2
        iv_val = float(interval_sec)
        if not math.isfinite(iv_val) or iv_val <= 0.0:
            print(f"ERROR: interval_sec must be strictly greater than 0 (got {interval_sec!r}).", file=sys.stderr)
            return 2
        fixed_interval: float | None = iv_val
    else:
        fixed_interval = None

    lock_path, lock_token = _acquire_hygiene_singleton_lock(cfg)
    if lock_path is None:
        print(f"[{utc_now_iso()}] [hygiene] {lock_token} Exiting cleanly.", flush=True)
        return 0

    stop_event = threading.Event()
    prev_handlers: dict[int, Any] = {}
    is_main = threading.current_thread() is threading.main_thread()

    if is_main:
        def _handle_stop(_signum: int, _frame: Any) -> None:
            stop_event.set()

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                prev_handlers[sig] = signal.signal(sig, _handle_stop)
            except (OSError, ValueError):
                pass

    state: dict[str, Any] = {}
    try:
        while not stop_event.is_set():
            had_error = False
            try:
                snap = run_hygiene_tick(cfg, state=state, force_all=bool(once))
                hyg_meta = snap.get("hygiene", {}) if isinstance(snap, dict) else {}
                print(
                    f"[hygiene] {hyg_meta.get('tick_ts', utc_now_iso())} | "
                    f"reaped_locks={hyg_meta.get('reaped_locks', 0)} "
                    f"expired_cd={hyg_meta.get('expired_cooldowns', 0)} "
                    f"soundness_alerts={len(hyg_meta.get('soundness_alerts', []))} "
                    f"orphans_flagged={len((hyg_meta.get('orphan_guard') or {}).get('flagged', []))}",
                    flush=True,
                )
            except KeyboardInterrupt:
                return 0
            except Exception as exc:
                had_error = True
                print(f"[hygiene] ERROR: {exc}", file=sys.stderr, flush=True)

            if once:
                return 1 if had_error else 0

            cur_interval = (
                fixed_interval
                if fixed_interval is not None
                else _finite_float(_hygiene_cfg(cfg).get("interval_sec"), 60.0, min_value=1.0)
            )
            deadline = time.monotonic() + cur_interval
            while not stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                try:
                    stop_event.wait(timeout=min(1.0, remaining))
                except KeyboardInterrupt:
                    stop_event.set()
                    return 0
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        _release_hygiene_singleton_lock(lock_path, lock_token)
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
