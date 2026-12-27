"""Cross-platform host telemetry, empirical aggressiveness sizing, managed subprocesses, and RAM/slot gate.

Sizing constants are calibrated from 637 verified Lean 4 Mathlib proof runs and 12h of
multi-agent fleet telemetry:
  - Typical Mathlib proof compile RSS: ~3.5 - 5.5 GiB (+ ~0.8 GiB lake wrapper)
  - Heavy kernel-computation spike RSS: up to 9.2 - 10.0 GiB
  - Multi-agent compile duty cycle: ~20-35% (agents spend ~65-80% wall time on LLM I/O),
    allowing N_solvers ~= 2x compile slots without CPU/RAM thrashing.
"""
from __future__ import annotations

import ctypes
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from .config import FleetConfig, MAX_WORKERS, SERVER_LEASE_CAP, atomic_write_text

# Aggressiveness presets; thread rules are declarative `(min_cpus, threads)` pairs checked highest-first.
AGGRESSIVENESS_PROFILES: dict[str, dict[str, Any]] = {
    "quiet": {
        "ram_reserve_frac": 0.35,
        "min_reserve_gb": 6.0,
        "gb_per_slot": 5.8,
        "admit_floor_gb": 4.2,
        "cpu_frac": 0.35,
        "max_slots_cap": 2,
        "lean_threads_rules": [(1, 1)],
        "lean_memory_mb": 6144,
        "nice_delta": 10,
        "win_priority": 0x00004000,  # BELOW_NORMAL_PRIORITY_CLASS
        "solvers_per_slot": 1.5,
        "description": "Passive background mode: keeps >=35% RAM & >=65% CPU free for interactive desktop use.",
    },
    "balanced": {
        "ram_reserve_frac": 0.20,
        "min_reserve_gb": 4.0,
        "gb_per_slot": 5.0,
        "admit_floor_gb": 3.5,
        "cpu_frac": 0.70,
        "max_slots_cap": 6,
        "lean_threads_rules": [(8, 2), (1, 1)],
        "lean_memory_mb": 8192,
        "nice_delta": 5,
        "win_priority": 0x00004000,  # BELOW_NORMAL_PRIORITY_CLASS
        "solvers_per_slot": 2.0,
        "description": "Daily-driver mode: high throughput with smooth responsiveness and zero swap thrashing.",
    },
    "max": {
        "ram_reserve_frac": 0.10,
        "min_reserve_gb": 2.5,
        "gb_per_slot": 4.5,
        "admit_floor_gb": 2.8,
        "cpu_frac": 1.00,
        "max_slots_cap": 16,
        "lean_threads_rules": [(16, 3), (6, 2), (1, 1)],
        "lean_memory_mb": 10240,
        "nice_delta": 0,
        "win_priority": 0,  # Inherit parent priority (preserves Task Scheduler / start /low)
        "solvers_per_slot": 2.5,
        "description": "Dedicated box mode: saturates host cores and RAM while still preventing OOM-killer spirals.",
    },
}

_COLD_START_RAMP_SEC = 20.0


@dataclass
class HostSnapshot:
    platform: str
    logical_cpus: int
    total_ram_gb: float
    avail_ram_gb: float
    used_ram_gb: float
    ram_used_pct: float
    load_1m: float | None = None


@dataclass
class ResourceBudget:
    aggressiveness: str
    host: HostSnapshot
    max_concurrent_compiles: int
    lean_threads: int
    lean_memory_mb: int
    ram_reserve_gb: float
    admit_floor_gb: float
    recommended_workers: int
    recommended_submitters: int
    nice_delta: int
    win_priority: int
    gb_per_slot: float = 5.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _probe_memory_windows() -> tuple[float, float]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        gib = 1024.0 ** 3
        # Guard against tight commit limits (disabled/small pagefile causing std::bad_alloc)
        avail_bytes = min(stat.ullAvailPhys, stat.ullAvailPageFile) if stat.ullAvailPageFile > 0 else stat.ullAvailPhys
        return stat.ullTotalPhys / gib, avail_bytes / gib
    return 16.0, 8.0


def _cgroup_v2_dirs() -> list[Path]:
    """Return cgroup v2 directory chain from self up to /sys/fs/cgroup."""
    root = Path("/sys/fs/cgroup")
    if not root.is_dir():
        return []
    rel = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[0] == "0":
                rel = parts[2].strip().lstrip("/")
                break
    except OSError:
        pass
    cur = (root / rel) if rel else root
    dirs: list[Path] = []
    if cur.is_dir():
        d = cur
        while True:
            dirs.append(d)
            if d == root or d.parent == d:
                break
            d = d.parent
    if root not in dirs:
        dirs.append(root)
    return dirs


def _probe_cgroup_memory_kb(host_total_kb: int, host_avail_kb: int) -> tuple[int, int]:
    """Return `(effective_total_kb, effective_avail_kb)` honoring cgroup v2 (nested) and v1 limits."""
    total_kb = host_total_kb
    avail_kb = host_avail_kb

    # 1. cgroup v2 (walk self -> root for tightest memory.max)
    best_v2_max: int | None = None
    best_v2_dir: Path | None = None
    for d in _cgroup_v2_dirs():
        mfile = d / "memory.max"
        if not mfile.is_file():
            continue
        try:
            raw = mfile.read_text(encoding="utf-8").strip()
            if raw.isdigit():
                lim_kb = int(raw) // 1024
                if 0 < lim_kb < host_total_kb and (best_v2_max is None or lim_kb < best_v2_max):
                    best_v2_max = lim_kb
                    best_v2_dir = d
        except OSError:
            continue

    if best_v2_max is not None and best_v2_dir is not None:
        try:
            cur_kb = int((best_v2_dir / "memory.current").read_text(encoding="utf-8").strip()) // 1024
            inactive_file_kb = 0
            stat_p = best_v2_dir / "memory.stat"
            if stat_p.is_file():
                for line in stat_p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("inactive_file "):
                        inactive_file_kb = int(line.split()[1]) // 1024
                        break
            working_kb = max(0, cur_kb - inactive_file_kb)
            cg_avail_kb = max(0, best_v2_max - working_kb)
            total_kb = min(total_kb, best_v2_max)
            avail_kb = min(avail_kb, cg_avail_kb)
            return total_kb, avail_kb
        except (OSError, ValueError):
            pass

    # 2. cgroup v1 fallback
    v1_root = Path("/sys/fs/cgroup/memory")
    if v1_root.is_dir():
        v1_rel = ""
        try:
            for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.split(":", 2)
                if len(parts) == 3 and "memory" in parts[1].split(","):
                    v1_rel = parts[2].strip().lstrip("/")
                    break
        except OSError:
            pass
        for cand in ([v1_root / v1_rel, v1_root] if v1_rel else [v1_root]):
            lim_p = cand / "memory.limit_in_bytes"
            use_p = cand / "memory.usage_in_bytes"
            if lim_p.is_file() and use_p.is_file():
                try:
                    lim_kb = int(lim_p.read_text(encoding="utf-8").strip()) // 1024
                    use_kb = int(use_p.read_text(encoding="utf-8").strip()) // 1024
                    if 0 < lim_kb < host_total_kb:
                        inact_kb = 0
                        st_p = cand / "memory.stat"
                        if st_p.is_file():
                            for line in st_p.read_text(encoding="utf-8", errors="replace").splitlines():
                                if line.startswith("total_inactive_file "):
                                    inact_kb = int(line.split()[1]) // 1024
                                    break
                        working_kb = max(0, use_kb - inact_kb)
                        total_kb = min(total_kb, lim_kb)
                        avail_kb = min(avail_kb, max(0, lim_kb - working_kb))
                        break
                except (OSError, ValueError):
                    continue

    return total_kb, avail_kb


def _probe_memory_linux() -> tuple[float, float]:
    mem_total_kb = 0
    mem_avail_kb = 0
    mem_avail_seen = False
    mem_free_kb = 0
    cached_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail_kb = int(line.split()[1])
                mem_avail_seen = True
            elif line.startswith("MemFree:"):
                mem_free_kb = int(line.split()[1])
            elif line.startswith("Cached:"):
                cached_kb = int(line.split()[1])
    except OSError:
        return 16.0, 8.0
    if not mem_avail_seen:
        mem_avail_kb = mem_free_kb + cached_kb
    mem_total_kb, mem_avail_kb = _probe_cgroup_memory_kb(mem_total_kb, mem_avail_kb)
    kib_per_gib = 1024.0 * 1024.0
    return mem_total_kb / kib_per_gib, mem_avail_kb / kib_per_gib


def _probe_cpus_linux(host_cpus: int) -> int:
    cpus = host_cpus
    if hasattr(os, "sched_getaffinity"):
        try:
            aff = len(os.sched_getaffinity(0))
            if aff > 0:
                cpus = min(cpus, aff)
        except OSError:
            pass
    # cgroup v2 cpu.max
    for d in _cgroup_v2_dirs():
        cf = d / "cpu.max"
        if cf.is_file():
            try:
                parts = cf.read_text(encoding="utf-8").strip().split()
                if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                    quota, period = int(parts[0]), int(parts[1])
                    if quota > 0 and period > 0:
                        cpus = min(cpus, max(1, int(math.floor(quota / period))))
            except (OSError, ValueError):
                pass
    # cgroup v1 fallback
    q_p = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
    p_p = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    if q_p.is_file() and p_p.is_file():
        try:
            q = int(q_p.read_text(encoding="utf-8").strip())
            per = int(p_p.read_text(encoding="utf-8").strip())
            if q > 0 and per > 0:
                cpus = min(cpus, max(1, int(math.floor(q / per))))
        except (OSError, ValueError):
            pass
    return max(1, cpus)


def _probe_memory_macos() -> tuple[float, float]:
    gib = 1024.0 ** 3
    total_gb = 16.0
    avail_gb = 8.0
    try:
        out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
        total_gb = int(out) / gib
    except Exception:
        pass
    try:
        vm = subprocess.check_output(["vm_stat"], text=True, timeout=3)
        try:
            page_sz = int(os.sysconf("SC_PAGE_SIZE"))
        except Exception:
            page_sz = 4096
        m_pg = re.search(r"page size of (\d+) bytes", vm)
        if m_pg:
            page_sz = int(m_pg.group(1))
        pages: dict[str, int] = {}
        for line in vm.splitlines():
            m = re.match(r"^([^:]+):\s+(\d+)\.", line)
            if m:
                pages[m.group(1).strip().lower()] = int(m.group(2))
        # Do NOT add "pages purgeable" on top of "pages inactive" (XNU overlaps them).
        avail_pages = (
            pages.get("pages free", 0)
            + pages.get("pages inactive", 0)
            + pages.get("pages speculative", 0)
        )
        avail_gb = (avail_pages * page_sz) / gib
    except Exception:
        avail_gb = total_gb * 0.5
    return total_gb, avail_gb


def probe_host() -> HostSnapshot:
    cpus = max(1, os.cpu_count() or 4)
    if sys.platform == "win32":
        total_gb, avail_gb = _probe_memory_windows()
    elif sys.platform == "darwin":
        total_gb, avail_gb = _probe_memory_macos()
    else:
        cpus = _probe_cpus_linux(cpus)
        total_gb, avail_gb = _probe_memory_linux()

    total_gb = max(1.0, round(total_gb, 2))
    avail_gb = max(0.0, min(total_gb, round(avail_gb, 2)))
    used_gb = round(max(0.0, total_gb - avail_gb), 2)
    used_pct = round(100.0 * used_gb / total_gb, 1)

    load_1m: float | None = None
    if hasattr(os, "getloadavg"):
        try:
            load_1m = round(os.getloadavg()[0], 2)
        except OSError:
            load_1m = None

    return HostSnapshot(
        platform=sys.platform,
        logical_cpus=cpus,
        total_ram_gb=total_gb,
        avail_ram_gb=avail_gb,
        used_ram_gb=used_gb,
        ram_used_pct=used_pct,
        load_1m=load_1m,
    )


def _threads_from_profile(prof: dict[str, Any], logical_cpus: int) -> int:
    for min_cpus, threads in prof.get("lean_threads_rules", [(1, 1)]):
        if logical_cpus >= int(min_cpus):
            return int(threads)
    return 1


def _finite_float(val: Any, default: float) -> float:
    """Return `val` as a finite float, or `default` on missing/non-numeric/non-finite input."""
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, (int, float)):
        try:
            fv = float(val)
        except (OverflowError, ValueError):
            return default
    elif isinstance(val, str):
        s = val.strip()
        if not s:
            return default
        try:
            fv = float(s)
        except (OverflowError, ValueError):
            return default
    else:
        return default
    return fv if math.isfinite(fv) else default


def _finite_positive_float(val: Any, default: float, *, allow_zero: bool = False) -> float:
    """Return `val` as a finite float (> 0, or >= 0 when `allow_zero`), else `default`."""
    fv = _finite_float(val, float("nan"))
    if not math.isfinite(fv):
        return default
    if allow_zero:
        return fv if fv >= 0.0 else default
    return fv if fv > 0.0 else default


def _finite_int_override(val: Any, *, min_value: int) -> int | None:
    """Return `val` if it is a finite int >= `min_value` (excluding bools), else None."""
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    try:
        if not math.isfinite(val):
            return None
    except OverflowError:
        return None
    return val if val >= min_value else None


def compute_budget(
    aggressiveness: str = "balanced",
    host: HostSnapshot | None = None,
    overrides: dict[str, Any] | None = None,
) -> ResourceBudget:
    """Compute empirically right-sized compile slots, Lean memory/threads, and worker counts."""
    mode = (aggressiveness or "balanced").strip().lower()
    if mode not in AGGRESSIVENESS_PROFILES:
        mode = "balanced"
    prof = AGGRESSIVENESS_PROFILES[mode]
    snap = host or probe_host()
    ov = overrides if isinstance(overrides, dict) else {}

    reserve_gb = max(prof["min_reserve_gb"], round(snap.total_ram_gb * prof["ram_reserve_frac"], 2))
    raw_reserve = ov.get("ram_reserve_gb")
    if isinstance(raw_reserve, (int, float)) and not isinstance(raw_reserve, bool):
        try:
            fv_reserve = float(raw_reserve)
            if math.isfinite(fv_reserve):
                reserve_gb = max(1.0, fv_reserve)
        except (OverflowError, ValueError):
            pass

    usable_ram = max(0.0, snap.total_ram_gb - reserve_gb)
    ram_slots = max(1, int(math.floor(usable_ram / prof["gb_per_slot"])))

    ov_threads = _finite_int_override(ov.get("lean_threads"), min_value=1)
    if ov_threads is not None:
        lean_j = ov_threads
    else:
        lean_j = _threads_from_profile(prof, snap.logical_cpus)

    target_threads = max(1, int(math.floor(snap.logical_cpus * prof["cpu_frac"])))
    cpu_slots = max(1, int(math.floor(target_threads / max(1, lean_j))))

    auto_slots = max(1, min(prof["max_slots_cap"], ram_slots, cpu_slots))
    ov_slots = _finite_int_override(ov.get("max_concurrent_compiles"), min_value=1)
    if ov_slots is not None:
        max_slots = ov_slots
    else:
        max_slots = auto_slots

    ov_mem = _finite_int_override(ov.get("lean_memory_mb"), min_value=2048)
    if ov_mem is not None:
        lean_mem = ov_mem
    else:
        safe_single_mb = int(max(4096, min(prof["lean_memory_mb"], (snap.total_ram_gb - min(reserve_gb, 3.0)) * 1024 * 0.70)))
        lean_mem = (safe_single_mb // 512) * 512

    # Hosts <= 64 GiB default to LeftToSolve's 10-lease cap; larger workstations scale cleanly past 10 lease-free.
    auto_worker_cap = SERVER_LEASE_CAP if snap.total_ram_gb <= 64.0 else MAX_WORKERS
    rec_workers = max(1, min(auto_worker_cap, int(round(max_slots * prof["solvers_per_slot"]))))
    if snap.total_ram_gb < 14:
        rec_workers = min(rec_workers, 2)
    if max_slots >= 10 and rec_workers >= 16:
        rec_submitters = 3
    elif max_slots >= 4 and rec_workers >= 6:
        rec_submitters = 2
    else:
        rec_submitters = 1

    return ResourceBudget(
        aggressiveness=mode,
        host=snap,
        max_concurrent_compiles=max_slots,
        lean_threads=lean_j,
        lean_memory_mb=lean_mem,
        ram_reserve_gb=round(reserve_gb, 2),
        admit_floor_gb=prof["admit_floor_gb"],
        recommended_workers=rec_workers,
        recommended_submitters=rec_submitters,
        nice_delta=prof["nice_delta"],
        win_priority=prof["win_priority"],
        gb_per_slot=float(prof["gb_per_slot"]),
    )


_BOOT_ID_CACHE: str | None = None


def host_boot_id() -> str:
    """Return a stable per-boot identifier to detect stale lockfiles across OS reboots."""
    global _BOOT_ID_CACHE
    if _BOOT_ID_CACHE is not None:
        return _BOOT_ID_CACHE
    val = ""
    if sys.platform == "win32":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetTickCount64.restype = ctypes.c_ulonglong
            uptime_sec = k32.GetTickCount64() / 1000.0
            boot_bucket = int((time.time() - uptime_sec) // 60)
            val = f"win-{boot_bucket}"
        except Exception:
            val = ""
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "kern.boottime"], text=True, timeout=2).strip()
            m = re.search(r"sec\s*=\s*(\d+)", out)
            val = f"mac-{m.group(1)}" if m else out[:32]
        except Exception:
            val = ""
    else:
        try:
            val = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        except OSError:
            val = ""
    _BOOT_ID_CACHE = val
    return val


def process_start_id(pid: int) -> str:
    """Return a best-effort process creation identifier for `pid` to defeat PID reuse."""
    if pid <= 0:
        return ""
    if sys.platform == "win32":
        try:
            from ctypes import wintypes

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
            ]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                return ""
            try:
                ct, et, kt, ut = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
                if k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    ticks = (ct.dwHighDateTime << 32) | ct.dwLowDateTime
                    return str(ticks)
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return ""
    elif sys.platform.startswith("linux"):
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen > 0:
                fields = stat_txt[rparen + 2 :].split()
                if len(fields) > 19:
                    return fields[19]  # starttime in clock ticks
        except OSError:
            return ""
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["ps", "-o", "lstart=", "-p", str(int(pid))],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).strip()
            if out:
                return " ".join(out.split())
        except Exception:
            return ""
    return ""


def pid_is_alive(pid: int, *, treat_permission_error_alive: bool = True) -> bool:
    """Return True if process `pid` is alive (treating Linux zombies as dead and handling Win32 ACCESS_DENIED)."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            err = ctypes.get_last_error()
            return bool(treat_permission_error_alive and err == ERROR_ACCESS_DENIED)
        try:
            code = wintypes.DWORD()
            if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return False
        finally:
            k32.CloseHandle(handle)

    # POSIX: reject Linux & macOS zombies (state 'Z') as dead
    if sys.platform.startswith("linux"):
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen > 0:
                state = stat_txt[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        except FileNotFoundError:
            return False
        except OSError:
            pass
    elif sys.platform == "darwin":
        try:
            st_out = subprocess.check_output(
                ["ps", "-o", "stat=", "-p", str(int(pid))],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).strip()
            if not st_out or st_out.startswith("Z"):
                return False
        except subprocess.CalledProcessError:
            return False
        except Exception:
            pass

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return treat_permission_error_alive
    except OSError:
        return False


def lock_owner_is_alive(meta: dict[str, Any]) -> bool:
    """Verify a lock/ticket owner is still the same live process on the same host boot."""
    pid = int(meta.get("pid", 0) or 0)
    if pid <= 0:
        return False
    rec_boot = str(meta.get("boot_id") or "")
    cur_boot = host_boot_id()
    if rec_boot and cur_boot and rec_boot != cur_boot:
        return False
    # On POSIX, PermissionError means a different UID owns this PID (recycled system PID, not our fleet)
    allow_perm = sys.platform == "win32"
    if not pid_is_alive(pid, treat_permission_error_alive=allow_perm):
        return False
    rec_start = str(meta.get("proc_start") or "")
    if rec_start:
        cur_start = process_start_id(pid)
        if cur_start and cur_start != rec_start:
            return False
    return True


def _decode_stream(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _create_win_kill_on_close_job() -> Any:
    """Create a Win32 Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE."""
    if sys.platform != "win32":
        return None
    try:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k32.SetInformationJobObject.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(f"f{i}", ctypes.c_ulonglong) for i in range(6)]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        JobObjectExtendedLimitInformation = 9
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = k32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
        )
        if not ok:
            k32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def _assign_win_job(job: Any, pid: int) -> None:
    if sys.platform != "win32" or not job:
        return
    try:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        hproc = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
        if hproc:
            try:
                k32.AssignProcessToJobObject(job, hproc)
            finally:
                k32.CloseHandle(hproc)
    except Exception:
        pass


def _close_win_handle(handle: Any) -> None:
    if sys.platform != "win32" or not handle:
        return
    try:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle(handle)
    except Exception:
        pass


def terminate_process_tree(pid: int) -> None:
    """Forcefully terminate a process and all its descendants across POSIX and Windows."""
    if pid <= 0:
        return
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
                check=False,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and pid_is_alive(pid):
            time.sleep(0.05)
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def subprocess_priority_kwargs(budget: ResourceBudget) -> dict[str, Any]:
    """Return fork-safe platform-appropriate subprocess kwargs for OS priority (never preexec_fn)."""
    if sys.platform == "win32":
        return {"creationflags": budget.win_priority} if budget.win_priority else {}
    return {}


def apply_nice_prefix(cmd: list[str], budget: ResourceBudget) -> list[str]:
    """Apply POSIX nice priority cleanly without fork-unsafe preexec_fn."""
    if sys.platform != "win32" and budget.nice_delta > 0:
        nice_bin = shutil.which("nice")
        if nice_bin:
            return [nice_bin, "-n", str(budget.nice_delta), *cmd]
    return cmd


@dataclass
class ManagedProcResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_managed_subprocess(
    cmd: list[str],
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    budget: ResourceBudget | None = None,
) -> ManagedProcResult:
    """Run a subprocess in an isolated process group / Win32 Job Object and kill the full tree on timeout or interrupt."""
    final_cmd = apply_nice_prefix(cmd, budget) if budget is not None else list(cmd)
    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    job: Any = None
    if sys.platform == "win32":
        cflags = subprocess.CREATE_NEW_PROCESS_GROUP
        if budget is not None and budget.win_priority:
            cflags |= budget.win_priority
        kwargs["creationflags"] = cflags
        job = _create_win_kill_on_close_job()
    else:
        kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(final_cmd, **kwargs)
        if job:
            _assign_win_job(job, proc.pid)

        out_b, err_b = proc.communicate(timeout=timeout)
        return ManagedProcResult(
            returncode=int(proc.returncode or 0),
            stdout=_decode_stream(out_b),
            stderr=_decode_stream(err_b),
            timed_out=False,
        )
    except subprocess.TimeoutExpired:
        # Kill entire child tree FIRST so orphaned grandchildren cannot hold pipes open!
        if job:
            _close_win_handle(job)
            job = None
        if proc is not None:
            terminate_process_tree(proc.pid)
            try:
                proc.kill()
            except OSError:
                pass
            try:
                out_b, err_b = proc.communicate(timeout=5)
            except Exception:
                out_b, err_b = b"", b""
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
        else:
            out_b, err_b = b"", b""
        return ManagedProcResult(
            returncode=124,
            stdout=_decode_stream(out_b),
            stderr=_decode_stream(err_b),
            timed_out=True,
        )
    except BaseException:
        # Always tear down isolated child tree on SIGTERM / KeyboardInterrupt / SystemExit / errors.
        if job:
            _close_win_handle(job)
            job = None
        if proc is not None:
            try:
                if proc.returncode is None:
                    try:
                        terminate_process_tree(proc.pid)
                    except Exception:
                        pass
            finally:
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
        raise
    finally:
        if job:
            _close_win_handle(job)


class CompileSlotGate:
    """Closed-loop cross-platform FIFO compile semaphore with live RAM admission control.

    Guarantees:
      1. Never exceeds `budget.max_concurrent_compiles` simultaneous Lean processes.
      2. Before granting slots 2..K, checks live OS available RAM minus cold-start ramp-up of
         recently admitted compiles (`effective_avail >= reserve + floor`).
      3. Always admits slot 0 when 0 compiles are active (serialized strictly on slot_00.lock).
      4. Auto-reaps dead, zombie, boot-mismatched, or heartbeat-stale slot locks and wait tickets.
      5. Verifies unique token ownership on release().
    """

    def __init__(
        self,
        cfg: FleetConfig,
        budget: ResourceBudget | None = None,
        label: str = "worker",
        *,
        probe_fn: Callable[[], HostSnapshot] | None = None,
        priority: str = "interactive",
        worker: str = "",
    ):
        self.cfg = cfg
        self.probe_fn = probe_fn or probe_host
        self.budget = budget or compute_budget(
            cfg.aggressiveness, host=self.probe_fn(), overrides=cfg.data.get("resources")
        )
        self.slots_dir = cfg.paths.slots_dir
        self.label = label
        self.priority = "shipping" if str(priority).strip().lower() == "shipping" else "interactive"
        self.worker = re.sub(r"[^a-zA-Z0-9_-]", "", str(worker or "").strip().lower())[:48]
        self._slot_path: Path | None = None
        self._worker_lock_path: Path | None = None
        self._ticket_path: Path | None = None
        self._token: str = uuid.uuid4().hex

    def _default_reap_ttls(self) -> tuple[float, float, float]:
        """Return `(slot_max_age_sec, ticket_stale_sec, ticket_max_age_sec)` derived from config resources."""
        res = self.cfg.data.get("resources") if isinstance(self.cfg.data, dict) else {}
        if not isinstance(res, dict):
            res = {}
        compile_t = _finite_positive_float(res.get("compile_timeout_sec"), 600.0)
        poll_s = _finite_positive_float(res.get("poll_interval_sec"), 2.0)
        wait_t = _finite_positive_float(res.get("slot_wait_timeout_sec"), 900.0)
        slot_max_age_sec = max(3600.0, compile_t + 300.0)
        ticket_stale_sec = max(60.0, 5.0 * poll_s)
        ticket_max_age_sec = max(960.0, wait_t + 60.0)
        return slot_max_age_sec, ticket_stale_sec, ticket_max_age_sec

    def _scan_slot_locks(
        self,
        *,
        reap: bool,
        slot_max_age_sec: float,
        now: float,
    ) -> list[tuple[Path, dict[str, Any]]]:
        if not self.slots_dir.is_dir():
            return []
        alive: list[tuple[Path, dict[str, Any]]] = []
        for p in sorted(self.slots_dir.glob("slot_*.lock")):
            try:
                meta = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                if not isinstance(meta, dict):
                    raise ValueError("slot lock metadata must be a JSON object")
                started = _finite_float(meta.get("ts"), 0.0)
                if lock_owner_is_alive(meta) and (now - started) < slot_max_age_sec:
                    alive.append((p, meta))
                elif reap:
                    p.unlink(missing_ok=True)
            except Exception:
                try:
                    age = now - p.stat().st_mtime
                    if age > 30:
                        if reap:
                            p.unlink(missing_ok=True)
                    else:
                        # Count young in-progress O_EXCL slot lock as alive so RAM admission never undercounts
                        alive.append((p, {"ts": now}))
                except OSError:
                    pass
        return alive

    def _scan_wait_tickets(
        self,
        *,
        reap: bool,
        ticket_stale_sec: float,
        ticket_max_age_sec: float,
        now: float,
    ) -> list[tuple[Path, dict[str, Any], float]]:
        if not self.slots_dir.is_dir():
            return []
        alive: list[tuple[Path, dict[str, Any], float]] = []
        for p in sorted(self.slots_dir.glob("wait_*.ticket")):
            try:
                st = p.stat()
                mtime_age = now - st.st_mtime
                meta = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                if not isinstance(meta, dict):
                    raise ValueError("wait ticket metadata must be a JSON object")
                started = _finite_float(meta.get("ts"), st.st_mtime)
                if (
                    not lock_owner_is_alive(meta)
                    or mtime_age > ticket_stale_sec
                    or (now - started) > ticket_max_age_sec
                ):
                    if reap:
                        p.unlink(missing_ok=True)
                else:
                    alive.append((p, meta, started))
            except Exception:
                if reap:
                    try:
                        if (now - p.stat().st_mtime) > 30:
                            p.unlink(missing_ok=True)
                    except OSError:
                        pass
        return alive

    def _reap_dead_slots(
        self,
        *,
        ticket_stale_sec: float | None = None,
        ticket_max_age_sec: float | None = None,
        slot_max_age_sec: float | None = None,
    ) -> list[tuple[Path, dict[str, Any]]]:
        if not self.slots_dir.is_dir():
            return []
        default_slot_max_age, default_ticket_stale, default_ticket_max_age = self._default_reap_ttls()
        eff_slot_max_age = (
            _finite_positive_float(slot_max_age_sec, default_slot_max_age)
            if slot_max_age_sec is not None
            else default_slot_max_age
        )
        eff_ticket_stale = (
            _finite_positive_float(ticket_stale_sec, default_ticket_stale)
            if ticket_stale_sec is not None
            else default_ticket_stale
        )
        eff_ticket_max_age = (
            _finite_positive_float(ticket_max_age_sec, default_ticket_max_age)
            if ticket_max_age_sec is not None
            else default_ticket_max_age
        )
        now = time.time()
        alive = self._scan_slot_locks(reap=True, slot_max_age_sec=eff_slot_max_age, now=now)
        self._scan_wait_tickets(
            reap=True,
            ticket_stale_sec=eff_ticket_stale,
            ticket_max_age_sec=eff_ticket_max_age,
            now=now,
        )
        return alive

    def _try_acquire_worker_lock(self, slot_max_age_sec: float) -> Path | None:
        """Per-worker serialization lock for interactive compiles so one worker cannot flood global slots."""
        if not self.worker or self.priority != "interactive":
            return None
        p = self.slots_dir / f"worker_interactive_{self.worker}.lock"
        if p.is_file():
            try:
                meta = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                started = _finite_float(meta.get("ts"), 0.0) if isinstance(meta, dict) else 0.0
                if not isinstance(meta, dict) or not lock_owner_is_alive(meta) or (time.time() - started) >= slot_max_age_sec:
                    p.unlink(missing_ok=True)
            except Exception:
                try:
                    if (time.time() - p.stat().st_mtime) > 30:
                        p.unlink(missing_ok=True)
                except OSError:
                    pass
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(str(p), flags)
        except FileExistsError:
            return None
        try:
            payload = (
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "boot_id": host_boot_id(),
                        "proc_start": process_start_id(os.getpid()),
                        "token": self._token,
                        "worker": self.worker,
                        "label": self.label,
                        "ts": time.time(),
                    }
                )
                + "\n"
            )
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        return p

    def _try_acquire_slot(self, idx: int) -> Path | None:
        p = self.slots_dir / f"slot_{idx:02d}.lock"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(str(p), flags)
        except FileExistsError:
            return None
        try:
            payload = (
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "boot_id": host_boot_id(),
                        "proc_start": process_start_id(os.getpid()),
                        "token": self._token,
                        "label": self.label,
                        "priority": self.priority,
                        "worker": self.worker,
                        "ts": time.time(),
                    }
                )
                + "\n"
            )
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        return p

    def _interactive_slot_cap(
        self,
        alive: list[tuple[Path, dict[str, Any]]],
        tickets: list[Path],
    ) -> int:
        """Reserve shipping slots when any shipping/verify compile is active or queued."""
        max_slots = int(self.budget.max_concurrent_compiles)
        if self.priority == "shipping" or max_slots < 2:
            return max_slots
        shipping_active = any(
            str(meta.get("priority", "")).lower() == "shipping" for _, meta in alive
        )
        if not shipping_active:
            for tp in tickets:
                if self._ticket_path is not None and tp.name == self._ticket_path.name:
                    continue
                try:
                    meta = json.loads(tp.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(meta, dict) and str(meta.get("priority", "")).lower() == "shipping":
                        shipping_active = True
                        break
                except Exception:
                    continue
        if not shipping_active:
            return max_slots
        return 1 if max_slots <= 3 else max_slots - 1

    def _effective_avail_ram_gb(self, snap: HostSnapshot, alive: list[tuple[Path, dict[str, Any]]]) -> float:
        """Subtract decaying cold-start RAM reservation for Lean processes admitted <20s ago."""
        now = time.time()
        reserved_ramp = 0.0
        for _, meta in alive:
            ts = _finite_float(meta.get("ts"), 0.0)
            age = max(0.0, now - ts)
            if age < _COLD_START_RAMP_SEC:
                reserved_ramp += self.budget.gb_per_slot * (1.0 - age / _COLD_START_RAMP_SEC)
        return max(0.0, snap.avail_ram_gb - reserved_ramp)

    def _is_my_turn(self, tickets: list[Path], active_count: int, eff_avail: float) -> bool:
        if not tickets or self._ticket_path is None:
            return True
        my_name = self._ticket_path.name
        for tp in tickets:
            if tp.name == my_name:
                return True
            # Only let a waiter ahead block us if it is eligible to run right now (prevents quiet HOL blocking)
            try:
                meta = json.loads(tp.read_text(encoding="utf-8"))
                t_prio = str(meta.get("priority", "interactive")).lower()
                # Verified-proof shipping lanes never block behind lower-priority interactive compiles
                if self.priority == "shipping" and t_prio != "shipping":
                    continue
                t_max = int(meta.get("max_slots", self.budget.max_concurrent_compiles))
                t_need = float(meta.get("ram_needed", self.budget.ram_reserve_gb + self.budget.admit_floor_gb))
                if active_count == 0 or (active_count < t_max and eff_avail >= t_need):
                    return False
            except Exception:
                return False
        return True

    def acquire(self, timeout_sec: float | None = None, poll_sec: float | None = None, quiet: bool = False) -> float:
        self.slots_dir.mkdir(parents=True, exist_ok=True)
        res_cfg = self.cfg.data.get("resources") if isinstance(self.cfg.data, dict) else {}
        if not isinstance(res_cfg, dict):
            res_cfg = {}
        if timeout_sec is not None:
            timeout = _finite_positive_float(timeout_sec, 900.0, allow_zero=True)
        else:
            timeout = _finite_positive_float(res_cfg.get("slot_wait_timeout_sec"), 900.0)
        if poll_sec is not None:
            poll = _finite_positive_float(poll_sec, 2.0)
        else:
            poll = _finite_positive_float(res_cfg.get("poll_interval_sec"), 2.0)
        default_slot_max_age, default_ticket_stale, default_ticket_max_age = self._default_reap_ttls()
        ticket_stale_sec = max(default_ticket_stale, 5.0 * poll)
        ticket_max_age_sec = max(default_ticket_max_age, timeout + 60.0)
        t0 = time.monotonic()

        # Per-worker serialization for interactive compiles (prevents 1 worker flooding global slots)
        if self.worker and self.priority == "interactive":
            logged_w = False
            while True:
                wlock = self._try_acquire_worker_lock(default_slot_max_age)
                if wlock is not None:
                    self._worker_lock_path = wlock
                    break
                if not logged_w and not quiet:
                    print(
                        f"[resource-gate] Serializing interactive compile for worker '{self.worker}'...",
                        file=sys.stderr,
                        flush=True,
                    )
                    logged_w = True
                if (time.monotonic() - t0) >= timeout:
                    raise TimeoutError(
                        f"Timed out after {timeout:.0f}s waiting for per-worker interactive lock (worker={self.worker})"
                    )
                time.sleep(min(poll, 0.5))

        ram_needed = self.budget.ram_reserve_gb + self.budget.admit_floor_gb
        ticket_name = f"wait_{int(time.time() * 1000)}_{os.getpid()}_{self._token[:6]}.ticket"
        ticket_path = self.slots_dir / ticket_name
        ticket_payload = (
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "token": self._token,
                    "label": self.label,
                    "priority": self.priority,
                    "worker": self.worker,
                    "ts": time.time(),
                    "max_slots": self.budget.max_concurrent_compiles,
                    "ram_needed": round(ram_needed, 2),
                }
            )
            + "\n"
        )
        atomic_write_text(ticket_path, ticket_payload)
        self._ticket_path = ticket_path

        logged_wait = False
        acquired_ok = False
        try:
            while True:
                # Refresh ticket heartbeat on every poll so live waiters are never reaped
                try:
                    os.utime(self._ticket_path, None)
                except OSError:
                    atomic_write_text(self._ticket_path, ticket_payload)

                alive = self._reap_dead_slots(
                    ticket_stale_sec=ticket_stale_sec,
                    ticket_max_age_sec=ticket_max_age_sec,
                    slot_max_age_sec=default_slot_max_age,
                )
                tickets = sorted(self.slots_dir.glob("wait_*.ticket"))
                snap = self.probe_fn()
                eff_avail = self._effective_avail_ram_gb(snap, alive)
                my_turn = self._is_my_turn(tickets, len(alive), eff_avail)
                allowed_cap = self._interactive_slot_cap(alive, tickets)
                interactive_active = sum(
                    1 for _, m in alive if str(m.get("priority", "interactive")).lower() != "shipping"
                )
                cap_ok = (
                    len(alive) < self.budget.max_concurrent_compiles
                    if self.priority == "shipping"
                    else (len(alive) < self.budget.max_concurrent_compiles and interactive_active < allowed_cap)
                )

                if my_turn and cap_ok:
                    has_ram = eff_avail >= ram_needed
                    bypass_slot0 = len(alive) == 0 and not has_ram
                    if has_ram or bypass_slot0:
                        # Pin deadlock-free RAM-floor bypass strictly to slot_00.lock so only 1 process bypasses;
                        # shipping callers scan high-to-low so interactive slot_00 stays open when possible.
                        if bypass_slot0:
                            slot_indices = [0]
                        elif self.priority == "shipping":
                            slot_indices = list(reversed(range(self.budget.max_concurrent_compiles)))
                        else:
                            slot_indices = list(range(self.budget.max_concurrent_compiles))
                        for idx in slot_indices:
                            acquired = self._try_acquire_slot(idx)
                            if acquired is not None:
                                self._slot_path = acquired
                                acquired_ok = True
                                return round(time.monotonic() - t0, 2)
                    elif not logged_wait and not quiet:
                        print(
                            f"[resource-gate] Waiting for RAM headroom "
                            f"(avail={snap.avail_ram_gb:.1f}GB, eff={eff_avail:.1f}GB < need={ram_needed:.1f}GB, "
                            f"active_compiles={len(alive)}/{self.budget.max_concurrent_compiles}, "
                            f"mode={self.budget.aggressiveness})...",
                            file=sys.stderr,
                            flush=True,
                        )
                        logged_wait = True
                elif not logged_wait and not quiet:
                    print(
                        f"[resource-gate] Waiting for compile slot "
                        f"(active={len(alive)}/{self.budget.max_concurrent_compiles}, "
                        f"queue={len(tickets)}, priority={self.priority}, mode={self.budget.aggressiveness})...",
                        file=sys.stderr,
                        flush=True,
                    )
                    logged_wait = True

                if (time.monotonic() - t0) >= timeout:
                    raise TimeoutError(
                        f"Timed out after {timeout:.0f}s waiting for local compile slot "
                        f"(mode={self.budget.aggressiveness}, slots={self.budget.max_concurrent_compiles})"
                    )
                time.sleep(poll)
        finally:
            if self._ticket_path is not None:
                self._ticket_path.unlink(missing_ok=True)
                self._ticket_path = None
            if not acquired_ok:
                self._release_worker_lock()

    def _release_worker_lock(self) -> None:
        if self._worker_lock_path is not None:
            try:
                if self._worker_lock_path.is_file():
                    meta = json.loads(self._worker_lock_path.read_text(encoding="utf-8"))
                    if meta.get("token") == self._token:
                        self._worker_lock_path.unlink(missing_ok=True)
            except Exception:
                pass
            self._worker_lock_path = None

    def release(self) -> None:
        if self._slot_path is not None:
            try:
                if self._slot_path.is_file():
                    meta = json.loads(self._slot_path.read_text(encoding="utf-8"))
                    if meta.get("token") == self._token:
                        self._slot_path.unlink(missing_ok=True)
            except Exception:
                pass
            self._slot_path = None
        self._release_worker_lock()

    def __enter__(self) -> float:
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()

    def snapshot(self, *, reap: bool = False) -> dict[str, Any]:
        """Return active compile slots and waiting FIFO tickets without creating directories or unlinking when reap=False."""
        max_slots = int(self.budget.max_concurrent_compiles)
        if not self.slots_dir.is_dir():
            return {
                "active_slots": [],
                "waiting_tickets": [],
                "active_count": 0,
                "waiting_count": 0,
                "max_slots": max_slots,
            }

        slot_max_age_sec, ticket_stale_sec, ticket_max_age_sec = self._default_reap_ttls()
        now = time.time()
        if reap:
            alive_slots = self._reap_dead_slots(
                ticket_stale_sec=ticket_stale_sec,
                ticket_max_age_sec=ticket_max_age_sec,
                slot_max_age_sec=slot_max_age_sec,
            )
            alive_tickets = self._scan_wait_tickets(
                reap=False,
                ticket_stale_sec=ticket_stale_sec,
                ticket_max_age_sec=ticket_max_age_sec,
                now=now,
            )
        else:
            alive_slots = self._scan_slot_locks(
                reap=False,
                slot_max_age_sec=slot_max_age_sec,
                now=now,
            )
            alive_tickets = self._scan_wait_tickets(
                reap=False,
                ticket_stale_sec=ticket_stale_sec,
                ticket_max_age_sec=ticket_max_age_sec,
                now=now,
            )

        active_slots: list[dict[str, Any]] = []
        for idx, (p, meta) in enumerate(alive_slots):
            m_slot = re.match(r"^slot_(\d+)\.lock$", p.name)
            slot_num = int(m_slot.group(1)) if m_slot else idx
            started = _finite_float(meta.get("ts"), now)
            try:
                pid_val = int(meta.get("pid") or 0)
            except (TypeError, ValueError):
                pid_val = 0
            active_slots.append(
                {
                    "slot": slot_num,
                    "label": str(meta.get("label") or "compile"),
                    "pid": pid_val,
                    "age_sec": int(max(0.0, now - started)),
                }
            )

        waiting_tickets: list[dict[str, Any]] = []
        for _, meta, started in alive_tickets:
            try:
                pid_val = int(meta.get("pid") or 0)
            except (TypeError, ValueError):
                pid_val = 0
            waiting_tickets.append(
                {
                    "label": str(meta.get("label") or "waiting"),
                    "pid": pid_val,
                    "wait_sec": int(max(0.0, now - started)),
                }
            )

        return {
            "active_slots": active_slots,
            "waiting_tickets": waiting_tickets,
            "active_count": len(active_slots),
            "waiting_count": len(waiting_tickets),
            "max_slots": max_slots,
        }

    def active_slots(self, *, reap: bool = True) -> list[dict[str, Any]]:
        if not self.slots_dir.is_dir():
            return []
        if reap:
            alive = self._reap_dead_slots()
        else:
            slot_max_age_sec, _, _ = self._default_reap_ttls()
            alive = self._scan_slot_locks(reap=False, slot_max_age_sec=slot_max_age_sec, now=time.time())
        out: list[dict[str, Any]] = []
        for p, meta in alive:
            rec = dict(meta)
            rec["slot"] = p.name
            out.append(rec)
        return out
