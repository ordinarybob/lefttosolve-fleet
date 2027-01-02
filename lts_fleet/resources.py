"""Cross-platform host telemetry, empirical aggressiveness sizing, managed subprocesses, and RAM/slot gate.

Sizing constants are calibrated from 637 verified Lean 4 Mathlib proof runs and 12h of
multi-agent fleet telemetry:
  - Typical Mathlib proof compile RSS: ~3.5 - 5.5 GiB (+ ~0.8 GiB lake wrapper)
  - Heavy kernel-computation spike RSS: up to 9.2 - 10.0 GiB
  - Multi-agent compile duty cycle: ~20-35% (agents spend ~65-80% wall time on LLM I/O),
    allowing N_solvers ~= 2x compile slots without CPU/RAM thrashing.
"""
from __future__ import annotations

import contextlib
import ctypes
import json
import math
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_CONFIG,
    FleetConfig,
    MAX_WORKERS,
    SERVER_LEASE_CAP,
    acquire_reapable_lock,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    is_real_int,
    is_unc_or_network_path,
    normalize_worker_id,
    reject_json_constant,
    release_reapable_lock,
    safe_finite_float,
    which_no_cwd,
)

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
_MAX_OWNER_TTL_SEC = 7800.0
_INTERACTIVE_STARVATION_ESCAPE_SEC = 180.0
_DEFAULT_RSS_CAPPED_OUTPUT_BYTES = 32 * 1024 * 1024
_CGROUP_DIR_CACHE_TTL_SEC = 30.0
_CGROUP_DIR_CACHE_LOCK = threading.Lock()
_CGROUP_V2_CACHE: tuple[float, list[Path]] | None = None
_HOST_CACHE_LOCK = threading.Lock()
_HOST_CACHE_SNAPSHOT: HostSnapshot | None = None
_HOST_CACHE_AT: float = 0.0
_MAC_HW_MEMSIZE_CACHE: float | None = None
_SELF_PROC_START_CACHE: tuple[int, str] | None = None
_RSS_UNSUPPORTED_WARNED: bool = False


@dataclass
class HostSnapshot:
    platform: str
    logical_cpus: int
    total_ram_gb: float
    avail_ram_gb: float
    used_ram_gb: float
    ram_used_pct: float
    load_1m: float | None = None
    commit_used_pct: float | None = None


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


def _probe_memory_windows() -> tuple[float, float, float | None]:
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
        # Guard against tight or exhausted commit limits (disabled/small pagefile causing std::bad_alloc)
        if stat.ullTotalPageFile > 0:
            avail_bytes = min(stat.ullAvailPhys, stat.ullAvailPageFile)
            commit_used = max(0, int(stat.ullTotalPageFile) - int(stat.ullAvailPageFile))
            commit_pct: float | None = round(100.0 * commit_used / float(stat.ullTotalPageFile), 1)
        else:
            avail_bytes = stat.ullAvailPhys
            commit_pct = None
        return stat.ullTotalPhys / gib, avail_bytes / gib, commit_pct
    return 16.0, 8.0, None


def _cgroup_v2_dirs() -> list[Path]:
    """Return cgroup v2 directory chain from self up to /sys/fs/cgroup (briefly cached)."""
    global _CGROUP_V2_CACHE
    now_m = time.monotonic()
    with _CGROUP_DIR_CACHE_LOCK:
        if _CGROUP_V2_CACHE is not None and (now_m - _CGROUP_V2_CACHE[0]) < _CGROUP_DIR_CACHE_TTL_SEC:
            return list(_CGROUP_V2_CACHE[1])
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
    with _CGROUP_DIR_CACHE_LOCK:
        _CGROUP_V2_CACHE = (now_m, list(dirs))
    return dirs


def _cgroup_v1_dirs(controller: str) -> list[Path]:
    """Return cgroup v1 directory chain(s) from self up to the mount root for `controller`."""
    if controller == "cpu":
        roots = [Path("/sys/fs/cgroup/cpu"), Path("/sys/fs/cgroup/cpu,cpuacct")]
    elif controller == "memory":
        roots = [Path("/sys/fs/cgroup/memory")]
    else:
        roots = [Path("/sys/fs/cgroup") / controller]

    rel = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and controller in parts[1].split(","):
                rel = parts[2].strip().lstrip("/")
                break
    except OSError:
        pass

    dirs: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        if not root.is_dir():
            continue
        cur = (root / rel) if rel else root
        chain: list[Path] = []
        if cur.is_dir():
            d = cur
            while True:
                chain.append(d)
                if d == root or d.parent == d:
                    break
                d = d.parent
        if root not in chain:
            chain.append(root)
        for d in chain:
            key = os.path.realpath(str(d))
            if key not in seen:
                seen.add(key)
                dirs.append(d)
    return dirs


def _read_cgroup_stat_kb(stat_path: Path, key: str) -> int:
    if not stat_path.is_file():
        return 0
    prefix = f"{key} "
    try:
        for line in stat_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith(prefix):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return 0
    return 0


def _probe_cgroup_memory_kb(host_total_kb: int, host_avail_kb: int) -> tuple[int, int]:
    """Return `(effective_total_kb, effective_avail_kb)` honoring all cgroup v2/v1 ancestor limits."""
    total_kb = host_total_kb
    avail_kb = host_avail_kb
    found_v2 = False

    # 1. cgroup v2: walk every ancestor for memory.max and memory.high headroom
    for d in _cgroup_v2_dirs():
        max_kb: int | None = None
        high_kb: int | None = None
        mfile = d / "memory.max"
        if mfile.is_file():
            try:
                raw = mfile.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    val = int(raw) // 1024
                    if 0 < val < host_total_kb:
                        max_kb = val
            except OSError:
                pass
        hfile = d / "memory.high"
        if hfile.is_file():
            try:
                raw = hfile.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    val = int(raw) // 1024
                    if 0 < val < host_total_kb:
                        high_kb = val
            except OSError:
                pass
        if max_kb is None and high_kb is None:
            continue
        try:
            cur_kb = int((d / "memory.current").read_text(encoding="utf-8").strip()) // 1024
        except (OSError, ValueError):
            continue
        inactive_file_kb = _read_cgroup_stat_kb(d / "memory.stat", "inactive_file")
        working_kb = max(0, cur_kb - inactive_file_kb)
        if max_kb is not None:
            found_v2 = True
            total_kb = min(total_kb, max_kb)
            avail_kb = min(avail_kb, max(0, max_kb - working_kb))
        if high_kb is not None:
            found_v2 = True
            total_kb = min(total_kb, high_kb)
            avail_kb = min(avail_kb, max(0, high_kb - working_kb))

    if found_v2:
        return total_kb, avail_kb

    # 2. cgroup v1 fallback: walk every ancestor (do not stop at the first constrained dir)
    for cand in _cgroup_v1_dirs("memory"):
        lim_p = cand / "memory.limit_in_bytes"
        use_p = cand / "memory.usage_in_bytes"
        if lim_p.is_file() and use_p.is_file():
            try:
                lim_kb = int(lim_p.read_text(encoding="utf-8").strip()) // 1024
                use_kb = int(use_p.read_text(encoding="utf-8").strip()) // 1024
                if 0 < lim_kb < host_total_kb:
                    inact_kb = _read_cgroup_stat_kb(cand / "memory.stat", "total_inactive_file")
                    working_kb = max(0, use_kb - inact_kb)
                    total_kb = min(total_kb, lim_kb)
                    avail_kb = min(avail_kb, max(0, lim_kb - working_kb))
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
    # cgroup v1 fallback: inspect leaf/ancestor cpu and combined cpu,cpuacct hierarchies
    for d in _cgroup_v1_dirs("cpu"):
        q_p = d / "cpu.cfs_quota_us"
        p_p = d / "cpu.cfs_period_us"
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
    global _MAC_HW_MEMSIZE_CACHE
    gib = 1024.0 ** 3
    total_gb = _MAC_HW_MEMSIZE_CACHE if _MAC_HW_MEMSIZE_CACHE is not None else 16.0
    avail_gb = total_gb * 0.5
    if _MAC_HW_MEMSIZE_CACHE is None:
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
            total_gb = int(out) / gib
            if total_gb > 0.0 and math.isfinite(total_gb):
                _MAC_HW_MEMSIZE_CACHE = total_gb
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
    commit_used_pct: float | None = None
    if sys.platform == "win32":
        total_gb, avail_gb, commit_used_pct = _probe_memory_windows()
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
        commit_used_pct=commit_used_pct,
    )


def probe_host_cached(max_age_sec: float = 2.0) -> HostSnapshot:
    """Return a cached `HostSnapshot` if newer than `max_age_sec` (monotonic TTL; `<= 0` forces refresh)."""
    global _HOST_CACHE_SNAPSHOT, _HOST_CACHE_AT
    ttl = _finite_positive_float(max_age_sec, 0.0, allow_zero=True)
    with _HOST_CACHE_LOCK:
        now_m = time.monotonic()
        if ttl > 0.0 and _HOST_CACHE_SNAPSHOT is not None and (now_m - _HOST_CACHE_AT) < ttl:
            return _HOST_CACHE_SNAPSHOT
        snap = probe_host()
        _HOST_CACHE_SNAPSHOT = snap
        _HOST_CACHE_AT = time.monotonic()
        return snap


def _threads_from_profile(prof: dict[str, Any], logical_cpus: int) -> int:
    for min_cpus, threads in prof.get("lean_threads_rules", [(1, 1)]):
        if logical_cpus >= int(min_cpus):
            return int(threads)
    return 1


def _finite_float(val: Any, default: float) -> float:
    """Return `val` as a finite float, or `default` on missing/non-numeric/non-finite input."""
    fv = safe_finite_float(val)
    if fv is not None:
        return fv
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return default
        try:
            parsed = float(s)
        except (OverflowError, ValueError):
            return default
        return parsed if math.isfinite(parsed) else default
    return default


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
    if not is_real_int(val):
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

    target_threads = max(1, int(math.floor(snap.logical_cpus * prof["cpu_frac"])))
    prof_threads = _threads_from_profile(prof, snap.logical_cpus)
    ov_threads = _finite_int_override(ov.get("lean_threads"), min_value=1)
    ov_slots = _finite_int_override(ov.get("max_concurrent_compiles"), min_value=1)

    if ov_threads is not None:
        lean_j = ov_threads
        cpu_slots = max(1, int(math.floor(target_threads / max(1, lean_j))))
        auto_slots = max(1, min(prof["max_slots_cap"], ram_slots, cpu_slots))
        max_slots = ov_slots if ov_slots is not None else auto_slots
    else:
        # Prefer independent -j 1 slots until RAM or profile slot cap saturates,
        # scaling Lean threads up only with surplus cores so slot counts never regress on stronger CPUs.
        auto_slots = max(1, min(prof["max_slots_cap"], ram_slots, target_threads))
        max_slots = ov_slots if ov_slots is not None else auto_slots
        lean_j = max(1, min(prof_threads, target_threads // max(1, max_slots)))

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


def is_protected_pid(pid: Any) -> bool:
    """Return True if `pid` is non-integer, boolean, invalid/init (<= 1), self, or parent."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        return True
    if pid <= 1:
        return True
    if pid == os.getpid() or pid == os.getppid():
        return True
    return False


_BOOT_ID_CACHE: str | None = None


def host_boot_id() -> str:
    """Return a stable per-boot identifier to detect stale lockfiles across OS reboots."""
    global _BOOT_ID_CACHE
    if _BOOT_ID_CACHE:
        return _BOOT_ID_CACHE
    val = ""
    if sys.platform == "win32":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetTickCount64.restype = ctypes.c_ulonglong
            uptime_sec = k32.GetTickCount64() / 1000.0
            val = f"win-{max(0, int(round(time.time() - uptime_sec)))}"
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
    if val:
        _BOOT_ID_CACHE = val
    return val


def boot_id_matches(rec_boot: str, cur_boot: str, *, win_tolerance_sec: int = 120) -> bool:
    """Compare two boot IDs, allowing clock/bucket drift for Windows `win-*` IDs."""
    a = str(rec_boot or "").strip()
    b = str(cur_boot or "").strip()
    if not a or not b:
        return False
    if a == b:
        return True
    if a.startswith("win-") and b.startswith("win-"):
        a_raw = a[4:]
        b_raw = b[4:]
        if not (a_raw.isascii() and a_raw.isdigit() and b_raw.isascii() and b_raw.isdigit()):
            return False
        try:
            a_val = int(a_raw)
            b_val = int(b_raw)
        except ValueError:
            return False
        a_sec = a_val * 60 if a_val < 100_000_000 else a_val
        b_sec = b_val * 60 if b_val < 100_000_000 else b_val
        return abs(a_sec - b_sec) <= win_tolerance_sec
    return False


def _is_win_boot_pair(rec_boot: str, cur_boot: str) -> bool:
    return rec_boot.startswith("win-") and cur_boot.startswith("win-")


def boot_id_or_win_start_matches(
    rec_boot: str,
    cur_boot: str,
    pid: int,
    proc_start: str = "",
) -> bool:
    """Compare boot IDs with a Windows `proc_start` fallback after wall-clock jumps >120s.

    Returns True when `boot_id_matches(rec_boot, cur_boot)` holds. Otherwise, when both boot
    IDs are `win-*` strings, `pid` is a positive integer, and non-empty `proc_start` equals
    `process_start_id(pid)`, returns True.
    """
    if boot_id_matches(rec_boot, cur_boot):
        return True
    a = str(rec_boot or "").strip()
    b = str(cur_boot or "").strip()
    exp_start = str(proc_start or "").strip()
    if (
        _is_win_boot_pair(a, b)
        and exp_start
        and not isinstance(pid, bool)
        and isinstance(pid, int)
        and pid > 0
    ):
        cur_start = process_start_id(pid)
        return bool(cur_start) and cur_start == exp_start
    return False


def _linux_read_pid_stat(pid: int) -> tuple[str, str] | None:
    """Read `(state, starttime)` for `pid` from `/proc/<pid>/stat` in a single open."""
    try:
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = stat_txt.rfind(")")
        if rparen <= 0:
            return None
        fields = stat_txt[rparen + 2 :].split()
        if not fields:
            return None
        state = fields[0]
        starttime = fields[19] if len(fields) > 19 else ""
        return state, starttime
    except FileNotFoundError:
        return ("", "")
    except OSError:
        return None


def _batch_proc_status(pids: set[int]) -> dict[int, tuple[bool, bool, str]] | None:
    """Batch-query `(alive, perm_denied, start_id)` for PIDs to avoid per-lock subprocess storms.

    Returns None when batching is unsupported or unavailable (callers fall back to per-PID checks).
    """
    clean_pids = sorted({p for p in pids if not isinstance(p, bool) and isinstance(p, int) and p > 0})
    if not clean_pids:
        return {}
    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        out: dict[int, tuple[bool, bool, str]] = {}
        for p in clean_pids:
            st = _linux_read_pid_stat(p)
            if st is None:
                continue
            state, start_id = st
            if not state or state == "Z":
                out[p] = (False, False, "")
                continue
            perm_denied = False
            if hasattr(signal, "CTRL_C_EVENT"):
                out[p] = (p == os.getpid(), False, start_id)
                continue
            try:
                os.kill(p, 0)
            except ProcessLookupError:
                out[p] = (False, False, "")
                continue
            except PermissionError:
                perm_denied = True
            except OSError:
                continue
            out[p] = (True, perm_denied, start_id)
        return out
    if sys.platform == "darwin":
        try:
            res = subprocess.run(
                ["ps", "-o", "pid=,stat=,lstart=", "-p", ",".join(str(p) for p in clean_pids)],
                capture_output=True,
                text=True,
                env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
                timeout=2,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode not in (0, 1):
                return None
            out = {p: (False, False, "") for p in clean_pids}
            for line in (res.stdout or "").splitlines():
                parts = line.split(None, 2)
                if len(parts) < 2 or not parts[0].isdigit():
                    continue
                pid_i = int(parts[0])
                stat_s = parts[1]
                start_s = " ".join(parts[2].split()) if len(parts) >= 3 else ""
                alive = bool(stat_s) and not stat_s.startswith("Z")
                out[pid_i] = (alive, False, start_s if alive else "")
            return out
        except Exception:
            return None
    return None


def _parse_meta_pid(meta: dict[str, Any]) -> int:
    raw_pid = meta.get("pid")
    if isinstance(raw_pid, bool):
        return 0
    if isinstance(raw_pid, int):
        return raw_pid if raw_pid > 0 else 0
    if isinstance(raw_pid, str):
        s_pid = raw_pid.strip()
        if s_pid.isascii() and s_pid.isdigit():
            val = int(s_pid)
            return val if val > 0 else 0
    return 0


def process_start_id(pid: int) -> str:
    """Return a best-effort process creation identifier for `pid` to defeat PID reuse."""
    global _SELF_PROC_START_CACHE
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return ""
    is_self = pid == os.getpid()
    if is_self and _SELF_PROC_START_CACHE is not None and _SELF_PROC_START_CACHE[0] == pid:
        return _SELF_PROC_START_CACHE[1]
    val = ""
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
                    val = str(ticks)
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return ""
    elif sys.platform.startswith("linux"):
        st = _linux_read_pid_stat(pid)
        if st is not None:
            val = st[1]
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["ps", "-o", "lstart=", "-p", str(int(pid))],
                text=True,
                stderr=subprocess.DEVNULL,
                env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
                timeout=2,
            ).strip()
            if out:
                val = " ".join(out.split())
        except Exception:
            return ""
    if is_self and val:
        _SELF_PROC_START_CACHE = (pid, val)
    return val


def pid_probe_state(pid: int) -> str:
    """Probe `pid` and return `'alive'`, `'dead'`, or `'access_denied'`."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return "dead"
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

        ctypes.set_last_error(0)
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            err = ctypes.get_last_error()
            return "access_denied" if err == ERROR_ACCESS_DENIED else "dead"
        try:
            code = wintypes.DWORD()
            if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return "alive" if code.value == STILL_ACTIVE else "dead"
            return "dead"
        finally:
            k32.CloseHandle(handle)

    if sys.platform.startswith("linux"):
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen > 0:
                state = stat_txt[rparen + 2 : rparen + 3]
                if state == "Z":
                    return "dead"
        except FileNotFoundError:
            return "dead"
        except OSError:
            pass
    elif sys.platform == "darwin":
        try:
            st_out = subprocess.check_output(
                ["ps", "-o", "stat=", "-p", str(int(pid))],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
                **hidden_subprocess_kwargs(),
            ).strip()
            if not st_out or st_out.startswith("Z"):
                return "dead"
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return "dead"
        except Exception:
            pass

    if hasattr(signal, "CTRL_C_EVENT"):
        return "alive" if pid == os.getpid() else "dead"
    try:
        os.kill(pid, 0)
        return "alive"
    except ProcessLookupError:
        return "dead"
    except PermissionError:
        return "access_denied"
    except OSError:
        return "dead"


def pid_is_alive(pid: int, *, treat_permission_error_alive: bool = True) -> bool:
    """Return True if process `pid` is alive (treating Linux/macOS zombies as dead and handling Win32 ACCESS_DENIED)."""
    state = pid_probe_state(pid)
    if state == "alive":
        return True
    if state == "access_denied":
        return bool(treat_permission_error_alive)
    return False


_ORIG_PID_IS_ALIVE = pid_is_alive


def lock_owner_status(
    meta: dict[str, Any],
    *,
    require_verified_identity: bool = False,
    _proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
) -> str:
    """Return `'alive'`, `'dead'`, or `'unverifiable'` for a lock/ticket owner metadata dict."""
    if not isinstance(meta, dict):
        return "dead"
    pid = _parse_meta_pid(meta)
    if pid <= 0:
        return "dead"
    if require_verified_identity and pid <= 1:
        return "dead"

    rec_boot = str(meta.get("boot_id") or "").strip()
    cur_boot = host_boot_id()
    rec_start = str(meta.get("proc_start") or "").strip()
    win_boot_mismatch = False
    if rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot):
        # On Windows, wall-clock jumps >120s shift GetTickCount64-derived boot_id;
        # still allow exact proc_start verification before declaring the owner dead.
        if _is_win_boot_pair(rec_boot, cur_boot) and rec_start:
            win_boot_mismatch = True
        else:
            return "dead"
    if require_verified_identity and cur_boot and not rec_boot:
        return "dead"

    if _proc_cache is not None and pid in _proc_cache:
        alive, perm_denied, cur_start = _proc_cache[pid]
        if not alive:
            return "dead"
        if perm_denied:
            return "dead" if require_verified_identity else "unverifiable"
        if require_verified_identity or win_boot_mismatch:
            return "alive" if (rec_start and cur_start and cur_start == rec_start) else "dead"
        if rec_start and cur_start and cur_start != rec_start:
            return "dead"
        return "alive"

    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        st = _linux_read_pid_stat(pid)
        if st is not None:
            state, cur_start = st
            if not state or state == "Z":
                return "dead"
            if hasattr(signal, "CTRL_C_EVENT"):
                if pid != os.getpid():
                    return "dead"
            else:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return "dead"
                except PermissionError:
                    return "dead" if require_verified_identity else "unverifiable"
                except OSError:
                    return "dead"
            if require_verified_identity or win_boot_mismatch:
                return "alive" if (rec_start and cur_start and cur_start == rec_start) else "dead"
            if rec_start and cur_start and cur_start != rec_start:
                return "dead"
            return "alive"

    if pid_is_alive is not _ORIG_PID_IS_ALIVE:
        if not pid_is_alive(pid, treat_permission_error_alive=not require_verified_identity):
            return "dead"
    else:
        probe = pid_probe_state(pid)
        if probe == "dead":
            return "dead"
        if probe == "access_denied":
            if require_verified_identity or win_boot_mismatch:
                return "dead"
            return "unverifiable"

    if require_verified_identity:
        if not rec_start:
            return "dead"
        cur_start = process_start_id(pid)
        return "alive" if (cur_start and cur_start == rec_start) else "dead"
    if win_boot_mismatch:
        return "alive" if boot_id_or_win_start_matches(rec_boot, cur_boot, pid, rec_start) else "dead"
    if rec_start:
        cur_start = process_start_id(pid)
        if cur_start and cur_start != rec_start:
            return "dead"
    return "alive"


def lock_owner_is_alive(
    meta: dict[str, Any],
    *,
    require_verified_identity: bool = False,
    _proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
    treat_access_denied_alive: bool | None = None,
) -> bool:
    """Verify a lock/ticket owner is still the same live process on the same host boot."""
    status = lock_owner_status(
        meta,
        require_verified_identity=require_verified_identity,
        _proc_cache=_proc_cache,
    )
    if status == "alive":
        return True
    if status == "dead":
        return False
    if treat_access_denied_alive is not None:
        return bool(treat_access_denied_alive)
    if require_verified_identity:
        return False
    # On Windows, ERROR_ACCESS_DENIED prevents OpenProcess from reading proc_start,
    # so "unverifiable" defaults to alive here unless the caller opts out. Callers
    # managing compile slots or daemon records should call lock_owner_status() directly.
    return sys.platform == "win32"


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


def _assign_win_job(job: Any, pid: int, handle: Any = None) -> bool:
    """Assign `pid` (or an existing process `handle`) to a Win32 Job Object, returning success."""
    if sys.platform != "win32" or not job:
        return False
    try:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        owns_handle = False
        if handle is not None:
            hproc = wintypes.HANDLE(int(handle))
        else:
            PROCESS_SET_QUOTA = 0x0100
            PROCESS_TERMINATE = 0x0001
            hproc = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
            owns_handle = True
        if not hproc:
            err = ctypes.get_last_error()
            print(
                f"[resources] Warning: failed to open pid={pid} for Job Object assignment (winerror={err}); "
                "relying on explicit process-tree termination.",
                file=sys.stderr,
                flush=True,
            )
            return False
        try:
            ok = bool(k32.AssignProcessToJobObject(job, hproc))
            if not ok:
                err = ctypes.get_last_error()
                print(
                    f"[resources] Warning: AssignProcessToJobObject failed for pid={pid} (winerror={err}); "
                    "relying on explicit process-tree termination.",
                    file=sys.stderr,
                    flush=True,
                )
            return ok
        finally:
            if owns_handle:
                k32.CloseHandle(hproc)
    except Exception as exc:
        print(
            f"[resources] Warning: Job Object assignment error for pid={pid}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return False


def _resolve_win_taskkill() -> str | None:
    """Resolve `taskkill.exe` from System32 without relying on bare PATH lookup."""
    if sys.platform != "win32":
        return None
    sys_root = (os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows").strip() or r"C:\Windows"
    cand = Path(sys_root) / "System32" / "taskkill.exe"
    if cand.is_file():
        return str(cand)
    return which_no_cwd("taskkill")


def _win_terminate_process(pid: int, *, expected_start_id: str = "") -> bool:
    """Direct Win32 TerminateProcess with optional in-handle creation-time verification."""
    if sys.platform != "win32" or is_protected_pid(pid):
        return False
    exp_start = str(expected_start_id or "").strip()
    try:
        from ctypes import wintypes

        PROCESS_TERMINATE = 0x0001
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        access = PROCESS_TERMINATE | (PROCESS_QUERY_LIMITED_INFORMATION if exp_start else 0)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        if exp_start:
            k32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
            ]
            k32.GetProcessTimes.restype = wintypes.BOOL

        hproc = k32.OpenProcess(access, False, int(pid))
        if not hproc:
            return False
        try:
            if exp_start:
                ct, et, kt, ut = (
                    wintypes.FILETIME(),
                    wintypes.FILETIME(),
                    wintypes.FILETIME(),
                    wintypes.FILETIME(),
                )
                if not k32.GetProcessTimes(
                    hproc, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)
                ):
                    return False
                ticks = str((ct.dwHighDateTime << 32) | ct.dwLowDateTime)
                if ticks != exp_start:
                    return False
            return bool(k32.TerminateProcess(hproc, 1))
        finally:
            k32.CloseHandle(hproc)
    except Exception:
        return False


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


def hidden_subprocess_kwargs(*, extra_flags: int = 0) -> dict[str, Any]:
    """Return Windows creationflags + hidden STARTUPINFO so console children never flash terminal windows."""
    if sys.platform != "win32":
        return {}
    flags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)) | int(extra_flags)
    out: dict[str, Any] = {}
    if flags:
        out["creationflags"] = flags
    si_cls = getattr(subprocess, "STARTUPINFO", None)
    startf = int(getattr(subprocess, "STARTF_USESHOWWINDOW", 0) or 0)
    if si_cls is not None and startf:
        si = si_cls()
        si.dwFlags |= startf
        si.wShowWindow = int(getattr(subprocess, "SW_HIDE", 0) or 0)
        out["startupinfo"] = si
    return out


def _linux_scan_proc() -> dict[int, tuple[int, int, int]]:
    """Scan `/proc/<pid>/stat` in a single pass, returning `{pid: (ppid, pgrp, rss_pages)}`."""
    table: dict[int, tuple[int, int, int]] = {}
    if not Path("/proc").is_dir():
        return table
    try:
        with os.scandir("/proc") as it:
            for entry in it:
                name = entry.name
                if not name.isdigit():
                    continue
                try:
                    with open(f"/proc/{name}/stat", encoding="utf-8", errors="replace") as f:
                        stat_txt = f.read()
                    rparen = stat_txt.rfind(")")
                    if rparen <= 0:
                        continue
                    fields = stat_txt[rparen + 2 :].split()
                    if len(fields) > 21:
                        table[int(name)] = (int(fields[1]), int(fields[2]), max(0, int(fields[21])))
                    elif len(fields) > 2:
                        table[int(name)] = (int(fields[1]), int(fields[2]), 0)
                except (OSError, ValueError, IndexError):
                    continue
    except OSError:
        return table
    return table


def _collect_descendants_from_table(root_pid: int, table: dict[int, tuple[int, int, int]]) -> list[int]:
    children: dict[int, list[int]] = {}
    for pid_i, (ppid_i, _, _) in table.items():
        children.setdefault(ppid_i, []).append(pid_i)
    seen: list[int] = []
    seen_set: set[int] = set()
    stack = [int(root_pid)]
    while stack:
        cur = stack.pop()
        if cur in seen_set:
            continue
        seen_set.add(cur)
        seen.append(cur)
        stack.extend(children.get(cur, ()))
    return seen


def _current_process_pgid() -> int | None:
    getpgrp_fn = getattr(os, "getpgrp", None)
    if getpgrp_fn is not None:
        try:
            return int(getpgrp_fn())
        except OSError:
            pass
    getpgid_fn = getattr(os, "getpgid", None)
    if getpgid_fn is not None:
        try:
            return int(getpgid_fn(os.getpid()))
        except OSError:
            pass
    return None


def _expand_owned_pgids(
    root_pid: int,
    pids: list[int],
    table: dict[int, tuple[int, int, int]],
) -> list[int]:
    """Expand only PGIDs whose group leader is in `pids`, excluding caller's PGID unless owned by `root_pid`."""
    pid_set = set(pids)
    my_pgid = _current_process_pgid()
    my_pid = os.getpid()
    owned_pgids: set[int] = set()
    for p in pids:
        info = table.get(p)
        if info is None:
            continue
        g = info[1]
        if g <= 1 or g not in pid_set:
            continue
        leader_info = table.get(g)
        if leader_info is None or leader_info[1] != g:
            continue
        if my_pgid is not None and g == my_pgid and not (root_pid == g and root_pid == my_pid):
            continue
        owned_pgids.add(g)
    if owned_pgids:
        for pid_i, (_, pgrp_i, _) in table.items():
            if pgrp_i in owned_pgids and pid_i not in pid_set:
                pid_set.add(pid_i)
                pids.append(pid_i)
    return pids


def _linux_tree_info(root_pid: int) -> tuple[list[int], dict[int, int], float]:
    """Return `(pids, pgid_leaders, total_rss_mb)` for `root_pid`, descendants, and owned PGIDs on Linux."""
    if root_pid <= 0 or not Path("/proc").is_dir():
        return ([root_pid] if root_pid > 0 else []), {}, 0.0
    table = _linux_scan_proc()
    if not table:
        return [root_pid], {}, 0.0
    pids = _expand_owned_pgids(root_pid, _collect_descendants_from_table(root_pid, table), table)
    try:
        page_sz = int(os.sysconf("SC_PAGE_SIZE"))
    except Exception:
        page_sz = 4096
    page_kb = page_sz / 1024.0
    my_pgid = _current_process_pgid()
    my_pid = os.getpid()
    pgid_leaders: dict[int, int] = {}
    total_kb = 0.0
    for p in pids:
        info = table.get(p)
        if info is None:
            continue
        _, pgrp_i, rss_pages = info
        total_kb += rss_pages * page_kb
        if pgrp_i == p and pgrp_i > 1:
            if my_pgid is None or pgrp_i != my_pgid or (root_pid == pgrp_i and root_pid == my_pid):
                pgid_leaders[p] = pgrp_i
    return pids, pgid_leaders, total_kb / 1024.0


def _linux_descendant_pids(root_pid: int) -> list[int]:
    """Return `[root_pid, descendants...]` from a single-pass `/proc/<pid>/stat` scan."""
    if root_pid <= 0 or not Path("/proc").is_dir():
        return [root_pid] if root_pid > 0 else []
    table = _linux_scan_proc()
    if not table:
        return [root_pid]
    return _collect_descendants_from_table(root_pid, table)


_ORIG_LINUX_DESCENDANT_PIDS = _linux_descendant_pids


def _linux_pids_rss_mb(pids: list[int] | set[int], *, use_pss_if_above_mb: float = 0.0) -> float:
    """Read memory (MiB) strictly for a cached set of Linux PIDs without scanning `/proc`."""
    if not pids or not Path("/proc").is_dir():
        return 0.0
    try:
        page_sz = int(os.sysconf("SC_PAGE_SIZE"))
    except Exception:
        page_sz = 4096
    page_kb = page_sz / 1024.0
    rss_kb_map: dict[int, float] = {}
    for p in pids:
        try:
            with open(f"/proc/{p}/stat", encoding="utf-8", errors="replace") as f:
                stat_txt = f.read()
            rparen = stat_txt.rfind(")")
            if rparen <= 0:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) > 21:
                rss_kb_map[p] = max(0, int(fields[21])) * page_kb
        except (OSError, ValueError, IndexError):
            continue
    total_rss_mb = sum(rss_kb_map.values()) / 1024.0
    if use_pss_if_above_mb > 0.0 and total_rss_mb < use_pss_if_above_mb:
        return total_rss_mb
    total_kb = 0.0
    for p, rss_kb in rss_kb_map.items():
        pss_kb: float | None = None
        try:
            with open(f"/proc/{p}/smaps_rollup", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    if ln.startswith("Pss:"):
                        pss_kb = float(ln.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pss_kb = None
        total_kb += pss_kb if pss_kb is not None else rss_kb
    return total_kb / 1024.0


def _linux_tree_rss_mb(root_pid: int, *, use_pss_if_above_mb: float = 0.0) -> float:
    """Estimate memory (MiB) across `root_pid`, descendants, and owned PGIDs in one `/proc` pass.

    Prefers `Pss:` from `/proc/<pid>/smaps_rollup` (avoiding double-counted shared pages) when
    RSS meets `use_pss_if_above_mb`, falling back to RSS from `/proc/<pid>/stat` per PID.
    """
    if root_pid <= 0 or not Path("/proc").is_dir():
        return 0.0
    table = _linux_scan_proc()
    if not table:
        return 0.0
    pids = set(_expand_owned_pgids(root_pid, _collect_descendants_from_table(root_pid, table), table))
    try:
        page_sz = int(os.sysconf("SC_PAGE_SIZE"))
    except Exception:
        page_sz = 4096
    page_kb = page_sz / 1024.0
    rss_kb_map = {p: table[p][2] * page_kb for p in pids if p in table}
    total_rss_mb = sum(rss_kb_map.values()) / 1024.0
    if use_pss_if_above_mb > 0.0 and total_rss_mb < use_pss_if_above_mb:
        return total_rss_mb
    total_kb = 0.0
    for p in pids:
        pss_kb: float | None = None
        try:
            with open(f"/proc/{p}/smaps_rollup", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    if ln.startswith("Pss:"):
                        pss_kb = float(ln.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pss_kb = None
        total_kb += pss_kb if pss_kb is not None else rss_kb_map.get(p, 0.0)
    return total_kb / 1024.0


def _macos_scan_ps() -> dict[int, tuple[int, int, int]]:
    """Scan macOS process table via `ps`, returning `{pid: (ppid, pgid, rss_kb)}`."""
    table: dict[int, tuple[int, int, int]] = {}
    try:
        res = subprocess.run(
            ["ps", "-Ao", "pid=,ppid=,pgid=,rss="],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode != 0:
            return table
        for line in (res.stdout or "").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                table[int(parts[0])] = (int(parts[1]), int(parts[2]), max(0, int(parts[3])))
            except ValueError:
                continue
    except Exception:
        return table
    return table


def _macos_tree_info(root_pid: int) -> tuple[list[int], dict[int, int], float]:
    """Return `(pids, pgid_leaders, total_rss_mb)` for `root_pid`, descendants, and owned PGIDs on macOS."""
    if root_pid <= 0:
        return [], {}, 0.0
    table = _macos_scan_ps()
    if not table:
        return [root_pid], {}, 0.0
    pids = _expand_owned_pgids(root_pid, _collect_descendants_from_table(root_pid, table), table)
    my_pgid = _current_process_pgid()
    my_pid = os.getpid()
    pgid_leaders: dict[int, int] = {}
    total_kb = 0.0
    for p in pids:
        info = table.get(p)
        if info is None:
            continue
        _, pgid_i, rss_kb = info
        total_kb += float(rss_kb)
        if pgid_i == p and pgid_i > 1:
            if my_pgid is None or pgid_i != my_pgid or (root_pid == pgid_i and root_pid == my_pid):
                pgid_leaders[p] = pgid_i
    return pids, pgid_leaders, total_kb / 1024.0


def _macos_pids_rss_mb(pids: list[int] | set[int]) -> float:
    """Sum RSS (MiB) strictly for a cached set of macOS PIDs without full-table `ps -Ao`."""
    clean = sorted({p for p in pids if not isinstance(p, bool) and isinstance(p, int) and p > 0})
    if not clean:
        return 0.0
    try:
        res = subprocess.run(
            ["ps", "-o", "rss=", "-p", ",".join(str(p) for p in clean)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if res.returncode not in (0, 1):
            return 0.0
        total_kb = 0.0
        for line in (res.stdout or "").splitlines():
            s = line.strip()
            if s.isdigit():
                total_kb += float(s)
        return total_kb / 1024.0
    except Exception:
        return 0.0


def _macos_tree_rss_mb(root_pid: int) -> float:
    """Sum RSS (MiB) across `root_pid` and descendants on macOS."""
    _, _, rss_mb = _macos_tree_info(root_pid)
    return rss_mb


def _win_job_pids(job_handle: Any) -> list[int] | None:
    """Query active process IDs inside a Win32 Job Object (includes reparented grandchildren)."""
    if sys.platform != "win32" or not job_handle:
        return None
    try:
        from ctypes import wintypes

        JobObjectBasicProcessIdList = 3
        ERROR_MORE_DATA = 234
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.QueryInformationJobObject.restype = wintypes.BOOL

        cap = 64
        for _ in range(5):
            class _JOB_PID_LIST(ctypes.Structure):
                _fields_ = [
                    ("NumberOfAssignedProcesses", wintypes.DWORD),
                    ("NumberOfProcessesInList", wintypes.DWORD),
                    ("ProcessIdList", ctypes.c_size_t * cap),
                ]

            buf = _JOB_PID_LIST()
            ret_len = wintypes.DWORD(0)
            ctypes.set_last_error(0)
            ok = k32.QueryInformationJobObject(
                job_handle,
                JobObjectBasicProcessIdList,
                ctypes.byref(buf),
                ctypes.sizeof(buf),
                ctypes.byref(ret_len),
            )
            if ok:
                cnt = min(cap, int(buf.NumberOfProcessesInList))
                return [int(buf.ProcessIdList[i]) for i in range(cnt) if int(buf.ProcessIdList[i]) > 0]
            if ctypes.get_last_error() == ERROR_MORE_DATA:
                needed = max(cap * 2, int(buf.NumberOfAssignedProcesses) + 16)
                cap = min(needed, 4096)
                continue
            return None
        return None
    except Exception:
        return None


def _win_creation_time_100ns(pid: int) -> int:
    """Return Windows process creation FILETIME ticks (100ns), or 0 if unavailable."""
    raw = process_start_id(pid)
    return int(raw) if raw and raw.isascii() and raw.isdigit() else 0


def _win_descendant_pids(root_pid: int) -> list[int]:
    """Snapshot `root_pid` and creation-time-verified descendants via `CreateToolhelp32Snapshot`.

    On Windows, dead parent PIDs are aggressively reused. Checking `child_ctime >= parent_ctime`
    prevents walking into an older unrelated process (such as the GUI server) whose dead parent
    PID happened to be reused by `root_pid`.
    """
    if sys.platform != "win32" or root_pid <= 0:
        return []
    try:
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return [root_pid]
        children_by_ppid: dict[int, list[int]] = {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = k32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                pid_i = int(pe.th32ProcessID)
                ppid_i = int(pe.th32ParentProcessID)
                if pid_i > 0 and ppid_i > 0 and pid_i != ppid_i:
                    children_by_ppid.setdefault(ppid_i, []).append(pid_i)
                ok = k32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            k32.CloseHandle(snap)

        out: list[int] = [root_pid]
        visited: set[int] = {root_pid}
        ctimes: dict[int, int] = {root_pid: _win_creation_time_100ns(root_pid)}
        queue: list[int] = [root_pid]
        while queue:
            parent = queue.pop(0)
            p_ctime = ctimes.get(parent, 0)
            for child in children_by_ppid.get(parent, ()):
                if child in visited or is_protected_pid(child):
                    continue
                c_ctime = _win_creation_time_100ns(child)
                if p_ctime > 0 and c_ctime > 0 and c_ctime < p_ctime:
                    continue
                visited.add(child)
                ctimes[child] = c_ctime
                out.append(child)
                queue.append(child)
        return out
    except Exception:
        return [root_pid]


def _win_tree_rss_mb(root_pid: int, *, job_handle: Any = None) -> float:
    """Sum `max(WorkingSetSize, PrivateUsage)` (MiB) across Job Object PIDs or descendants on Windows."""
    if sys.platform != "win32" or (root_pid <= 0 and not job_handle):
        return 0.0
    try:
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

        class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
            wintypes.DWORD,
        ]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        pids = _win_job_pids(job_handle) if job_handle else None
        if pids is None:
            pids = _win_descendant_pids(root_pid)
        total_bytes = 0
        for p in pids:
            hproc = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(p))
            if not hproc:
                continue
            try:
                pmc = PROCESS_MEMORY_COUNTERS_EX()
                pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
                if k32.K32GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
                    total_bytes += max(int(pmc.WorkingSetSize), int(pmc.PrivateUsage))
            finally:
                k32.CloseHandle(hproc)
        return total_bytes / (1024.0 * 1024.0)
    except Exception:
        return 0.0


def terminate_process_tree(
    pid: int,
    *,
    expected_start_id: str = "",
    grace_sec: float = 2.0,
    fallback_pids: list[tuple[int, str]] | None = None,
) -> bool:
    """Forcefully terminate a process and its descendants across POSIX and Windows.

    Refuses protected PIDs (`bool`, non-int, `<= 1`, self, parent) and verifies
    `process_start_id()` before EVERY signal (`SIGTERM`, `killpg`, `SIGKILL`, `taskkill`,
    and in-handle Win32 `TerminateProcess`) to defeat PID reuse.
    Returns True if signaling proceeded, False if refused or already gone before signaling.
    """
    if is_protected_pid(pid):
        return False

    exp_start = str(expected_start_id or "").strip()
    if exp_start:
        cur_start = process_start_id(pid)
        if not cur_start or cur_start != exp_start:
            if fallback_pids:
                any_fb = False
                for fb_pid, fb_start in reversed(fallback_pids):
                    if fb_start and not is_protected_pid(fb_pid):
                        if sys.platform == "win32":
                            any_fb = _win_terminate_process(fb_pid, expected_start_id=fb_start) or any_fb
                        elif process_start_id(fb_pid) == fb_start:
                            try:
                                os.kill(fb_pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                                any_fb = True
                            except OSError:
                                pass
                return any_fb
            return False

    try:
        grace = max(0.0, float(grace_sec))
        if not math.isfinite(grace):
            grace = 2.0
    except (TypeError, ValueError):
        grace = 2.0

    if sys.platform == "win32":
        # Never call `taskkill /F /T /PID`: Windows taskkill ignores creation times and walks
        # PID-reuse parent pointers into older unrelated processes (e.g. the GUI server).
        if exp_start:
            cur_now = process_start_id(pid)
            root_verified_alive = bool(cur_now) and cur_now == exp_start
        else:
            root_verified_alive = pid_is_alive(pid)
        live_descendants: list[tuple[int, str]] = []
        seen_desc: set[tuple[int, str]] = set()
        for fb_pid, fb_start in (fallback_pids or ()):
            if fb_pid != pid and fb_start and not is_protected_pid(fb_pid):
                item = (fb_pid, fb_start)
                if item not in seen_desc:
                    seen_desc.add(item)
                    live_descendants.append(item)
        if root_verified_alive:
            for dpid in _win_descendant_pids(pid):
                if dpid != pid and not is_protected_pid(dpid):
                    ds = process_start_id(dpid)
                    if ds:
                        item = (dpid, ds)
                        if item not in seen_desc:
                            seen_desc.add(item)
                            live_descendants.append(item)
        killed_any = False
        for dpid, dstart in reversed(live_descendants):
            if dstart and not is_protected_pid(dpid):
                killed_any = _win_terminate_process(dpid, expected_start_id=dstart) or killed_any
        if exp_start:
            cur_now = process_start_id(pid)
            if cur_now and cur_now == exp_start:
                killed_any = _win_terminate_process(pid, expected_start_id=exp_start) or killed_any
        elif root_verified_alive and pid_is_alive(pid):
            killed_any = _win_terminate_process(pid, expected_start_id="") or killed_any
        return bool(killed_any)

    # POSIX: capture start IDs and verify immediately before every SIGTERM, killpg, and SIGKILL.
    is_linux_proc = sys.platform.startswith("linux") and Path("/proc").is_dir()
    pgid_leaders: dict[int, int] = {}
    if is_linux_proc:
        if _linux_descendant_pids is not _ORIG_LINUX_DESCENDANT_PIDS:
            raw_pids = _linux_descendant_pids(pid)
        else:
            raw_pids, pgid_leaders, _ = _linux_tree_info(pid)
    elif sys.platform == "darwin":
        raw_pids, pgid_leaders, _ = _macos_tree_info(pid)
    else:
        raw_pids = [pid]
    pids = [p for p in raw_pids if not is_protected_pid(p)]
    if not pids:
        return False

    getpgid_fn = getattr(os, "getpgid", None)
    killpg_fn = getattr(os, "killpg", None)
    sigterm = signal.SIGTERM
    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)

    my_pgid: int | None = None
    if getpgid_fn is not None:
        try:
            my_pgid = getpgid_fn(os.getpid())
        except OSError:
            my_pgid = None
    if my_pgid is None:
        my_pgid = _current_process_pgid()

    captured: dict[int, str] = {}
    for p in pids:
        if p == pid and exp_start:
            captured[p] = exp_start
        else:
            captured[p] = process_start_id(p)

    has_verified_starts = bool(exp_start) or any(bool(v) for v in captured.values())

    def _matches_now(target_pid: int) -> bool:
        cap = captured.get(target_pid, "")
        if not cap:
            return False
        cur_s = process_start_id(target_pid)
        return bool(cur_s) and cur_s == cap

    def _still_alive_same_proc(target_pid: int) -> bool:
        if not pid_is_alive(target_pid):
            return False
        cap = captured.get(target_pid, "")
        if cap:
            cur_s = process_start_id(target_pid)
            return bool(cur_s) and cur_s == cap
        return not has_verified_starts

    target_pgid_leaders: dict[int, int] = {}
    if killpg_fn is not None:
        for leader_pid, pg in pgid_leaders.items():
            if not is_protected_pid(leader_pid) and pg > 1 and (my_pgid is None or pg != my_pgid):
                target_pgid_leaders[leader_pid] = pg
        if getpgid_fn is not None and pid not in target_pgid_leaders and _matches_now(pid):
            try:
                pg = getpgid_fn(pid)
                if pg > 1 and pg == pid and (my_pgid is None or pg != my_pgid):
                    target_pgid_leaders[pid] = pg
            except OSError:
                pass

    signaled = False
    if killpg_fn is not None:
        for leader_pid, pg in reversed(list(target_pgid_leaders.items())):
            if not _matches_now(leader_pid):
                continue
            try:
                killpg_fn(pg, sigterm)
                signaled = True
            except OSError:
                pass
    for p in reversed(pids):
        if has_verified_starts and not _matches_now(p):
            continue
        try:
            os.kill(p, sigterm)
            signaled = True
        except OSError:
            pass
    if not signaled:
        return False

    if grace > 0.0:
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline and any(_still_alive_same_proc(p) for p in pids):
            time.sleep(0.05)

    if killpg_fn is not None:
        for leader_pid, pg in reversed(list(target_pgid_leaders.items())):
            if _matches_now(leader_pid):
                try:
                    killpg_fn(pg, sigkill)
                except OSError:
                    pass
    for p in reversed(pids):
        if not _matches_now(p):
            continue
        try:
            os.kill(p, sigkill)
        except OSError:
            pass
    return True


def subprocess_priority_kwargs(budget: ResourceBudget) -> dict[str, Any]:
    """Return fork-safe platform-appropriate subprocess kwargs for OS priority (never preexec_fn)."""
    if sys.platform == "win32":
        return hidden_subprocess_kwargs(extra_flags=budget.win_priority)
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
    rss_exceeded: bool = False


def _extract_git_repo_path(cmd: list[str], cwd: str | Path | None) -> Path | None:
    i = 1
    repo_raw: str | None = None
    while i < len(cmd):
        tok = str(cmd[i])
        if tok == "--":
            break
        if tok == "-C" and i + 1 < len(cmd):
            repo_raw = str(cmd[i + 1])
            i += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            repo_raw = tok[2:]
            i += 1
            continue
        break
    cand_raw = repo_raw if repo_raw is not None else (os.fspath(cwd) if cwd is not None else "")
    if not cand_raw or "\x00" in cand_raw or is_unc_or_network_path(cand_raw):
        return None
    try:
        p = Path(cand_raw)
        if not p.is_absolute() and cwd is not None and repo_raw is not None:
            p = Path(cwd) / p
        resolved = p.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    s = resolved.as_posix()
    if "'" in s or "\n" in s or "\r" in s or "\x00" in s:
        return None
    return resolved


def _env_with_git_safe_directory(
    cmd: list[str],
    env: dict[str, str] | None,
    *,
    cwd: str | Path | None = None,
) -> dict[str, str] | None:
    """Scope `safe.directory` to resolved repo path; allow `*` only with explicit env opt-in."""
    if not cmd:
        return env
    exe = os.path.basename(str(cmd[0])).lower()
    if exe.endswith(".exe"):
        exe = exe[:-4]
    if exe != "git":
        return env
    merged = dict(os.environ if env is None else env)
    cur = str(merged.get("GIT_CONFIG_PARAMETERS") or "").strip()
    if "safe.directory" in cur:
        return merged
    wildcard_raw = str(
        merged.get("LTS_GIT_SAFE_DIRECTORY_WILDCARD")
        or os.environ.get("LTS_GIT_SAFE_DIRECTORY_WILDCARD")
        or ""
    ).strip().lower()
    if wildcard_raw in ("1", "true", "yes"):
        param = "'safe.directory=*'"
    else:
        repo_path = _extract_git_repo_path(cmd, cwd)
        if repo_path is None:
            return merged
        param = f"'safe.directory={repo_path.as_posix()}'"
    merged["GIT_CONFIG_PARAMETERS"] = f"{cur} {param}".strip() if cur else param
    return merged


def _cancel_win_stream_io(stream: Any) -> None:
    """Cancel a blocked synchronous Win32 pipe read so closing a hung reader stream never blocks."""
    if sys.platform != "win32" or stream is None or getattr(stream, "closed", False):
        return
    try:
        import msvcrt
        from ctypes import wintypes

        fd = stream.fileno()
        if not isinstance(fd, int) or fd < 0:
            return
        handle = msvcrt.get_osfhandle(fd)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.CancelIoEx.restype = wintypes.BOOL
        k32.CancelIoEx(wintypes.HANDLE(handle), None)
    except Exception:
        pass


def _drain_pipe_bounded(
    stream: Any,
    chunks: list[bytes],
    max_bytes: int | None,
    lock: threading.Lock | None = None,
) -> None:
    """Read `stream` to EOF without deadlocking, optionally capping stored bytes."""
    kept = 0
    try:
        while True:
            data = stream.read(65536)
            if not data:
                break
            chunk: bytes | None = None
            if max_bytes is None:
                chunk = data
            elif kept < max_bytes:
                rem = max_bytes - kept
                if len(data) <= rem:
                    chunk = data
                    kept += len(data)
                else:
                    chunk = data[:rem]
                    kept += rem
            if chunk is not None:
                if lock is not None:
                    with lock:
                        chunks.append(chunk)
                else:
                    chunks.append(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def run_managed_subprocess(
    cmd: list[str],
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    budget: ResourceBudget | None = None,
    rss_cap_mb: int = 0,
    stdin: Any = subprocess.DEVNULL,
    max_output_bytes: int | None = None,
) -> ManagedProcResult:
    """Run a subprocess in an isolated process group / Win32 Job Object and kill the full tree on timeout or interrupt."""
    final_cmd = apply_nice_prefix(cmd, budget) if budget is not None else list(cmd)
    eff_env = _env_with_git_safe_directory(list(cmd), env, cwd=cwd)
    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": eff_env,
        "stdin": stdin,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    job: Any = None
    job_assigned = False
    if sys.platform == "win32":
        cflags = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)) | int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        if budget is not None and budget.win_priority:
            cflags |= budget.win_priority
        kwargs["creationflags"] = cflags
        job = _create_win_kill_on_close_job()
    else:
        kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    root_start_id = ""
    wd_stop = threading.Event()
    rss_exceeded_ev = threading.Event()
    wd_thread: threading.Thread | None = None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    chunks_lock = threading.Lock()
    out_thread: threading.Thread | None = None
    err_thread: threading.Thread | None = None
    rss_state: dict[str, Any] = {"exceeded": False, "rss_mb": 0.0}
    fallback_pids: list[tuple[int, str]] = []
    fb_lock = threading.Lock()

    def _snapshot_outputs() -> tuple[str, str]:
        with chunks_lock:
            out_copy = list(out_chunks)
            err_copy = list(err_chunks)
        return _decode_stream(b"".join(out_copy)), _decode_stream(b"".join(err_copy))

    def _join_and_close_readers(*, force_close: bool) -> None:
        if proc is None:
            return
        for reader, stream in ((out_thread, proc.stdout), (err_thread, proc.stderr)):
            if reader is not None:
                reader.join(timeout=2.0)
            timed_out_join = reader is not None and reader.is_alive()
            if stream is not None and (timed_out_join or (force_close and not getattr(stream, "closed", False))):
                if timed_out_join:
                    _cancel_win_stream_io(stream)
                    if reader is not None:
                        reader.join(timeout=0.5)
                # Avoid closing a BufferedReader while a reader thread is still blocked in read();
                # the daemon reader closes the stream in its own finally block once EOF arrives.
                if reader is None or not reader.is_alive():
                    try:
                        stream.close()
                    except OSError:
                        pass

    def _teardown_aborted_proc() -> tuple[str, str]:
        nonlocal job, wd_thread
        wd_stop.set()
        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
            wd_thread = None
        if job:
            _close_win_handle(job)
            job = None
        if proc is not None:
            with fb_lock:
                fb_copy = list(fallback_pids)
            terminate_process_tree(proc.pid, expected_start_id=root_start_id, fallback_pids=fb_copy)
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
            _join_and_close_readers(force_close=True)
        return _snapshot_outputs()

    try:
        proc = subprocess.Popen(final_cmd, **kwargs)
        # Assign Job Object IMMEDIATELY after Popen before any other syscall to narrow spawn race.
        if job:
            job_assigned = _assign_win_job(job, proc.pid, handle=getattr(proc, "_handle", None))
        root_start_id = process_start_id(proc.pid)

        out_cap = int(max_output_bytes) if (max_output_bytes is not None and int(max_output_bytes) >= 0) else None
        if max_output_bytes is None and rss_cap_mb > 0:
            out_cap = _DEFAULT_RSS_CAPPED_OUTPUT_BYTES
        comm_is_patched = getattr(proc.communicate, "__func__", None) is not subprocess.Popen.communicate
        use_communicate = (out_cap is None and rss_cap_mb <= 0) or comm_is_patched
        if use_communicate:
            try:
                out_b, err_b = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                if job:
                    _close_win_handle(job)
                    job = None
                terminate_process_tree(proc.pid, expected_start_id=root_start_id)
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
                return ManagedProcResult(
                    returncode=124,
                    stdout=_decode_stream(out_b),
                    stderr=_decode_stream(err_b),
                    timed_out=True,
                    rss_exceeded=False,
                )
            return ManagedProcResult(
                returncode=int(proc.returncode or 0),
                stdout=_decode_stream(out_b),
                stderr=_decode_stream(err_b),
                timed_out=False,
                rss_exceeded=False,
            )

        if proc.stdout is not None:
            out_thread = threading.Thread(
                target=_drain_pipe_bounded,
                args=(proc.stdout, out_chunks, out_cap, chunks_lock),
                daemon=True,
            )
            out_thread.start()
        if proc.stderr is not None:
            err_thread = threading.Thread(
                target=_drain_pipe_bounded,
                args=(proc.stderr, err_chunks, out_cap, chunks_lock),
                daemon=True,
            )
            err_thread.start()

        if rss_cap_mb > 0:
            global _RSS_UNSUPPORTED_WARNED
            supported = (
                (sys.platform.startswith("linux") and Path("/proc").is_dir())
                or sys.platform == "darwin"
                or sys.platform == "win32"
            )
            if not supported and not _RSS_UNSUPPORTED_WARNED:
                _RSS_UNSUPPORTED_WARNED = True
                print(
                    f"[resources] Warning: rss_cap_mb={int(rss_cap_mb)} monitoring is unsupported on "
                    f"platform={sys.platform}.",
                    file=sys.stderr,
                    flush=True,
                )

            if supported:
                cap_val = float(rss_cap_mb)
                high_thresh = cap_val * 0.85
                target_pid = proc.pid
                win_job_handle = job if job_assigned else None

                def _rss_watchdog() -> None:
                    poll_wait = 0.5
                    cached_pids: list[int] = [target_pid]
                    last_tree_scan = 0.0
                    tree_refresh_sec = 4.0
                    while not wd_stop.wait(poll_wait):
                        if sys.platform == "win32":
                            if not job_assigned:
                                snaps: list[tuple[int, str]] = []
                                for dpid in _win_descendant_pids(target_pid):
                                    if dpid != target_pid and not is_protected_pid(dpid):
                                        ds = process_start_id(dpid)
                                        if ds:
                                            snaps.append((dpid, ds))
                                if snaps:
                                    with fb_lock:
                                        known = {(p, s) for p, s in fallback_pids}
                                        for item in snaps:
                                            if item not in known:
                                                fallback_pids.append(item)
                            rss_mb = _win_tree_rss_mb(target_pid, job_handle=win_job_handle)
                        elif sys.platform.startswith("linux") and Path("/proc").is_dir():
                            now_m = time.monotonic()
                            if (now_m - last_tree_scan) >= tree_refresh_sec or not cached_pids:
                                cached_pids, _, _ = _linux_tree_info(target_pid)
                                last_tree_scan = now_m
                            rss_mb = _linux_pids_rss_mb(cached_pids, use_pss_if_above_mb=high_thresh)
                        else:
                            now_m = time.monotonic()
                            if (now_m - last_tree_scan) >= tree_refresh_sec or not cached_pids:
                                cached_pids, _, _ = _macos_tree_info(target_pid)
                                last_tree_scan = now_m
                            rss_mb = _macos_pids_rss_mb(cached_pids)
                        if rss_mb > cap_val:
                            if wd_stop.is_set():
                                return
                            rss_state["exceeded"] = True
                            rss_state["rss_mb"] = rss_mb
                            rss_exceeded_ev.set()
                            return
                        poll_wait = 0.5 if rss_mb >= high_thresh else 2.0

                wd_thread = threading.Thread(target=_rss_watchdog, daemon=True)
                wd_thread.start()

        deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
        timed_out = False
        while True:
            if rss_exceeded_ev.is_set():
                break
            proc_done = proc.poll() is not None
            pipes_done = (
                (out_thread is None or not out_thread.is_alive())
                and (err_thread is None or not err_thread.is_alive())
            )
            if proc_done and pipes_done:
                break
            if deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.05)

        wd_stop.set()
        if rss_exceeded_ev.is_set():
            out_s, err_s = _teardown_aborted_proc()
            note = (
                f"RSS_CAP_EXCEEDED: {rss_state['rss_mb']:.0f} MiB > {int(rss_cap_mb)} MiB "
                "— killed to protect host; split or optimize kernel reduction "
                "(see docs/LEAN4_PATTERNS.md Patterns 22 & 25)"
            )
            err_s = f"{err_s}\n{note}".strip()
            return ManagedProcResult(
                returncode=137,
                stdout=out_s,
                stderr=err_s,
                timed_out=False,
                rss_exceeded=True,
            )
        if timed_out:
            out_s, err_s = _teardown_aborted_proc()
            return ManagedProcResult(
                returncode=124,
                stdout=out_s,
                stderr=err_s,
                timed_out=True,
                rss_exceeded=False,
            )

        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
            wd_thread = None
        _join_and_close_readers(force_close=False)
        out_s, err_s = _snapshot_outputs()
        return ManagedProcResult(
            returncode=int(proc.returncode or 0),
            stdout=out_s,
            stderr=err_s,
            timed_out=False,
            rss_exceeded=False,
        )
    except BaseException:
        wd_stop.set()
        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
            wd_thread = None
        if job:
            _close_win_handle(job)
            job = None
        if proc is not None:
            with fb_lock:
                fb_copy = list(fallback_pids)
            try:
                if proc.returncode is None:
                    try:
                        terminate_process_tree(proc.pid, expected_start_id=root_start_id, fallback_pids=fb_copy)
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
                for reader, stream in ((out_thread, proc.stdout), (err_thread, proc.stderr)):
                    if stream is not None:
                        if reader is not None and reader.is_alive():
                            _cancel_win_stream_io(stream)
                            reader.join(timeout=0.5)
                        if reader is None or not reader.is_alive():
                            try:
                                stream.close()
                            except OSError:
                                pass
        raise
    finally:
        wd_stop.set()
        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
        if job:
            _close_win_handle(job)


def _safe_int(val: Any, default: int, *, min_value: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        iv = int(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return iv if iv >= min_value else default


def _entry_age_sec(
    meta: dict[str, Any],
    now_wall: float,
    now_mono: float,
    *,
    prefer_monotonic: bool = False,
) -> float | None:
    """Compute lock/ticket age in seconds, returning None on severe backward wall-clock skew."""
    rec_boot = str(meta.get("boot_id") or "").strip()
    same_boot = bool(rec_boot) and boot_id_matches(rec_boot, host_boot_id())
    raw_mono = _finite_float(meta.get("mono_ts"), float("nan"))
    mono_age: float | None = None
    if same_boot and math.isfinite(raw_mono) and now_mono >= raw_mono - 1.0:
        mono_age = max(0.0, now_mono - raw_mono)
    if prefer_monotonic and mono_age is not None:
        return mono_age
    ts = _finite_float(meta.get("ts"), float("nan"))
    if math.isfinite(ts):
        if ts - now_wall > 5.0:
            return mono_age
        return max(0.0, now_wall - ts)
    return mono_age


def _unverifiable_lock_age_sec(
    meta: dict[str, Any],
    st: os.stat_result | None,
    now_wall: float,
    now_mono: float,
) -> float:
    """Compute effective age for an unverifiable lock from metadata timestamps and file mtime."""
    meta_age = _entry_age_sec(meta, now_wall, now_mono, prefer_monotonic=False)
    mtime_age = max(0.0, now_wall - st.st_mtime) if st is not None else 0.0
    if meta_age is None:
        return mtime_age
    return max(meta_age, mtime_age)


def _owner_ttl_sec(meta: dict[str, Any], key: str, local_ttl: float) -> float:
    raw = _finite_positive_float(meta.get(key), 0.0)
    if raw <= 0.0:
        return local_ttl
    return min(_MAX_OWNER_TTL_SEC, max(local_ttl, raw))


class CompileSlotGate:
    """Closed-loop cross-platform FIFO compile semaphore with live RAM admission control.

    Guarantees:
      1. Never exceeds `budget.max_concurrent_compiles` simultaneous Lean processes.
      2. Before granting slots 2..K, checks live OS available RAM minus cold-start ramp-up of
         recently admitted compiles (`effective_avail >= reserve + floor`).
      3. Always admits slot 0 when 0 compiles are active (serialized strictly on slot_00.lock).
      4. Auto-reaps dead, zombie, boot-mismatched, or corrupt slot locks and wait tickets under locks.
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
        allow_budget_reload: bool = False,
    ):
        self.cfg = cfg
        if probe_fn is not None:
            self.probe_fn: Callable[[], HostSnapshot] = probe_fn
        else:
            self.probe_fn = lambda: probe_host_cached(max_age_sec=1.0)
        self._budget_pinned = (budget is not None) and (not allow_budget_reload)
        self.budget = budget or compute_budget(
            cfg.aggressiveness, host=self.probe_fn(), overrides=cfg.data.get("resources")
        )
        self.slots_dir = cfg.paths.slots_dir
        self.label = label
        self.priority = "shipping" if str(priority).strip().lower() == "shipping" else "interactive"
        self.worker = re.sub(r"[^a-zA-Z0-9_-]", "", str(worker or "").strip().lower())[:48]
        self._slot_path: Path | None = None
        self._slot_ino: int | None = None
        self._worker_lock_path: Path | None = None
        self._worker_lock_ino: int | None = None
        self._ticket_path: Path | None = None
        self._token: str = uuid.uuid4().hex
        self._meta_cache: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}

    def _gate_lock_path(self) -> Path:
        return self.slots_dir / ".gate.lock"

    def _slots_dir_is_safe(self) -> bool:
        return not (
            is_unc_or_network_path(self.cfg.paths.claims_dir)
            or is_link_or_junction(self.cfg.paths.claims_dir)
            or is_unc_or_network_path(self.slots_dir)
            or is_link_or_junction(self.slots_dir)
        )

    def _default_reap_ttls(self) -> tuple[float, float, float]:
        """Return `(slot_max_age_sec, ticket_stale_sec, ticket_max_age_sec)` derived from config resources."""
        res = self.cfg.data.get("resources") if isinstance(self.cfg.data, dict) else {}
        if not isinstance(res, dict):
            res = {}
        compile_t = _finite_positive_float(res.get("compile_timeout_sec"), 600.0)
        poll_s = _finite_positive_float(res.get("poll_interval_sec"), 2.0)
        wait_t = _finite_positive_float(res.get("slot_wait_timeout_sec"), 900.0)
        slot_max_age_sec = min(_MAX_OWNER_TTL_SEC, max(3600.0, compile_t + 300.0))
        ticket_stale_sec = min(_MAX_OWNER_TTL_SEC, max(60.0, 5.0 * poll_s))
        ticket_max_age_sec = min(_MAX_OWNER_TTL_SEC, max(960.0, wait_t + 60.0))
        return slot_max_age_sec, ticket_stale_sec, ticket_max_age_sec

    def _is_lock_file_stale(self, p: Path, slot_max_age_sec: float) -> bool:
        """Never reap a verified-live owner lock on wall-clock age; bound unverifiable locks."""
        if is_link_or_junction(p):
            return False
        now = time.time()
        now_mono = time.monotonic()
        eff_max_age = _finite_positive_float(slot_max_age_sec, 3600.0)
        try:
            raw_txt = p.read_text(encoding="utf-8", errors="replace")
            meta = json.loads(raw_txt, parse_constant=reject_json_constant)
            if not isinstance(meta, dict):
                raise ValueError("lock metadata must be a JSON object")
            status = lock_owner_status(meta)
            if status == "alive":
                return False
            if status == "unverifiable":
                try:
                    st = os.lstat(p)
                except OSError:
                    return False
                return _unverifiable_lock_age_sec(meta, st, now, now_mono) >= eff_max_age
            return True
        except FileNotFoundError:
            return False
        except Exception:
            try:
                return (now - os.lstat(p).st_mtime) > 30.0
            except OSError:
                return False

    def _read_lock_entries(self, pattern: str) -> list[tuple[Path, os.stat_result | None, dict[str, Any] | None]]:
        if not self._slots_dir_is_safe() or not self.slots_dir.is_dir():
            return []
        entries: list[tuple[Path, os.stat_result | None, dict[str, Any] | None]] = []
        live_keys: set[str] = set()
        for p in sorted(self.slots_dir.glob(pattern)):
            if is_link_or_junction(p):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            cache_k = str(p)
            stat_sig = (st.st_ino, st.st_mtime_ns)
            live_keys.add(cache_k)
            cached = self._meta_cache.get(cache_k)
            if cached is not None and cached[0] == stat_sig:
                entries.append((p, st, cached[1]))
                continue
            try:
                meta = json.loads(
                    p.read_text(encoding="utf-8", errors="replace"),
                    parse_constant=reject_json_constant,
                )
                if not isinstance(meta, dict):
                    raise ValueError("metadata must be a JSON object")
                self._meta_cache[cache_k] = (stat_sig, meta)
                entries.append((p, st, meta))
            except FileNotFoundError:
                continue
            except Exception:
                self._meta_cache.pop(cache_k, None)
                entries.append((p, st, None))
        if len(self._meta_cache) > 256:
            prefix_dir = str(self.slots_dir)
            for k in list(self._meta_cache.keys()):
                if k not in live_keys and k.startswith(prefix_dir) and (
                    (pattern == "slot_*.lock" and Path(k).name.startswith("slot_"))
                    or (pattern == "wait_*.ticket" and Path(k).name.startswith("wait_"))
                ):
                    self._meta_cache.pop(k, None)
        return entries

    def _scan_slot_locks(
        self,
        *,
        reap: bool,
        slot_max_age_sec: float,
        now: float,
        proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
        pre_entries: list[tuple[Path, os.stat_result | None, dict[str, Any] | None]] | None = None,
    ) -> list[tuple[Path, dict[str, Any]]]:
        if not self._slots_dir_is_safe() or not self.slots_dir.is_dir():
            return []
        eff_max_age = _finite_positive_float(slot_max_age_sec, 3600.0)
        now_mono = time.monotonic()
        entries = pre_entries if pre_entries is not None else self._read_lock_entries("slot_*.lock")
        if proc_cache is None:
            pids = {_parse_meta_pid(m) for _, _, m in entries if isinstance(m, dict)}
            proc_cache = _batch_proc_status(pids)
        alive: list[tuple[Path, dict[str, Any]]] = []
        for p, st, meta in entries:
            if st is None or is_link_or_junction(p):
                continue
            if meta is not None:
                status = lock_owner_status(meta, _proc_cache=proc_cache)
                if status == "alive":
                    is_live = True
                elif status == "unverifiable":
                    is_live = _unverifiable_lock_age_sec(meta, st, now, now_mono) < eff_max_age
                else:
                    is_live = False
                if is_live:
                    alive.append((p, meta))
                elif reap:
                    tok = str(meta.get("token") or "")
                    release_reapable_lock(
                        p,
                        expected_token=tok,
                        expected_ino=st.st_ino,
                    )
                    self._meta_cache.pop(str(p), None)
            else:
                age = now - st.st_mtime
                if age > 30.0:
                    if reap:
                        release_reapable_lock(p, expected_ino=st.st_ino)
                        self._meta_cache.pop(str(p), None)
                else:
                    # Count young in-progress lock as alive so RAM admission never undercounts
                    alive.append((p, {"ts": now}))
        return alive

    def _scan_wait_tickets(
        self,
        *,
        reap: bool,
        ticket_stale_sec: float,
        ticket_max_age_sec: float,
        now: float,
        proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
        pre_entries: list[tuple[Path, os.stat_result | None, dict[str, Any] | None]] | None = None,
    ) -> list[tuple[Path, dict[str, Any], float]]:
        if not self._slots_dir_is_safe() or not self.slots_dir.is_dir():
            return []
        entries = pre_entries if pre_entries is not None else self._read_lock_entries("wait_*.ticket")
        if proc_cache is None:
            pids = {_parse_meta_pid(m) for _, _, m in entries if isinstance(m, dict)}
            proc_cache = _batch_proc_status(pids)
        now_mono = time.monotonic()
        alive: list[tuple[Path, dict[str, Any], float]] = []
        reap_candidates: list[tuple[Path, os.stat_result, dict[str, Any] | None]] = []
        for p, st, meta in entries:
            if st is None or is_link_or_junction(p):
                continue
            if meta is not None:
                eff_stale = _owner_ttl_sec(meta, "stale_sec", ticket_stale_sec)
                eff_max_age = _owner_ttl_sec(meta, "max_age_sec", ticket_max_age_sec)
                started = _finite_float(meta.get("ts"), st.st_mtime)
                hb_age = max(0.0, now - st.st_mtime)
                total_age = _entry_age_sec(meta, now, now_mono, prefer_monotonic=True)
                expired_hb = hb_age > eff_stale
                expired_total = (total_age is not None) and (total_age > eff_max_age)
                if (not expired_hb) and (not expired_total) and lock_owner_is_alive(meta, _proc_cache=proc_cache):
                    alive.append((p, meta, started))
                elif reap:
                    reap_candidates.append((p, st, meta))
            else:
                if reap and (now - st.st_mtime) > 30.0:
                    reap_candidates.append((p, st, None))
        if reap and reap_candidates:
            with file_lock(self._gate_lock_path(), timeout_sec=5.0) as locked:
                if locked:
                    for p, st_pre, meta_pre in reap_candidates:
                        if is_link_or_junction(p):
                            continue
                        try:
                            st_cur = os.lstat(p)
                        except OSError:
                            continue
                        if (st_cur.st_ino, st_cur.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
                            continue
                        if meta_pre is not None:
                            try:
                                cur_meta = json.loads(
                                    p.read_text(encoding="utf-8", errors="replace"),
                                    parse_constant=reject_json_constant,
                                )
                                if not isinstance(cur_meta, dict):
                                    cur_meta = None
                            except OSError:
                                continue
                            except Exception:
                                cur_meta = None
                            if cur_meta is not None:
                                tok_pre = str(meta_pre.get("token") or "")
                                tok_cur = str(cur_meta.get("token") or "")
                                if tok_pre and tok_cur != tok_pre:
                                    continue
                                eff_stale_c = _owner_ttl_sec(cur_meta, "stale_sec", ticket_stale_sec)
                                eff_max_age_c = _owner_ttl_sec(cur_meta, "max_age_sec", ticket_max_age_sec)
                                now_c = time.time()
                                now_mc = time.monotonic()
                                hb_expired_c = max(0.0, now_c - st_cur.st_mtime) > eff_stale_c
                                total_c = _entry_age_sec(cur_meta, now_c, now_mc, prefer_monotonic=True)
                                max_expired_c = (total_c is not None) and (total_c > eff_max_age_c)
                                if (not hb_expired_c) and (not max_expired_c) and lock_owner_is_alive(
                                    cur_meta, _proc_cache=proc_cache
                                ):
                                    continue
                        else:
                            if (time.time() - st_cur.st_mtime) <= 30.0:
                                continue
                        if is_link_or_junction(p):
                            continue
                        try:
                            p.unlink(missing_ok=True)
                            self._meta_cache.pop(str(p), None)
                        except OSError:
                            pass
        return alive

    def _reap_and_scan_all(
        self,
        *,
        reap: bool,
        ticket_stale_sec: float | None = None,
        ticket_max_age_sec: float | None = None,
        slot_max_age_sec: float | None = None,
    ) -> tuple[list[tuple[Path, dict[str, Any]]], list[tuple[Path, dict[str, Any], float]]]:
        """Single-pass scan (and optional reap) of slot locks and wait tickets with one batched proc query."""
        if not self.slots_dir.is_dir():
            return [], []
        default_slot_max_age, default_ticket_stale, default_ticket_max_age = self._default_reap_ttls()
        eff_slot_max_age = (
            min(_MAX_OWNER_TTL_SEC, _finite_positive_float(slot_max_age_sec, default_slot_max_age))
            if slot_max_age_sec is not None
            else default_slot_max_age
        )
        eff_ticket_stale = (
            min(_MAX_OWNER_TTL_SEC, _finite_positive_float(ticket_stale_sec, default_ticket_stale))
            if ticket_stale_sec is not None
            else default_ticket_stale
        )
        eff_ticket_max_age = (
            min(_MAX_OWNER_TTL_SEC, _finite_positive_float(ticket_max_age_sec, default_ticket_max_age))
            if ticket_max_age_sec is not None
            else default_ticket_max_age
        )
        slot_entries = self._read_lock_entries("slot_*.lock")
        ticket_entries = self._read_lock_entries("wait_*.ticket")
        all_pids = {
            _parse_meta_pid(m)
            for _, _, m in (*slot_entries, *ticket_entries)
            if isinstance(m, dict)
        }
        proc_cache = _batch_proc_status(all_pids)
        now = time.time()
        alive_slots = self._scan_slot_locks(
            reap=reap,
            slot_max_age_sec=eff_slot_max_age,
            now=now,
            proc_cache=proc_cache,
            pre_entries=slot_entries,
        )
        alive_tickets = self._scan_wait_tickets(
            reap=reap,
            ticket_stale_sec=eff_ticket_stale,
            ticket_max_age_sec=eff_ticket_max_age,
            now=now,
            proc_cache=proc_cache,
            pre_entries=ticket_entries,
        )
        return alive_slots, alive_tickets

    def _reap_dead_slots(
        self,
        *,
        ticket_stale_sec: float | None = None,
        ticket_max_age_sec: float | None = None,
        slot_max_age_sec: float | None = None,
    ) -> list[tuple[Path, dict[str, Any]]]:
        alive_slots, _ = self._reap_and_scan_all(
            reap=True,
            ticket_stale_sec=ticket_stale_sec,
            ticket_max_age_sec=ticket_max_age_sec,
            slot_max_age_sec=slot_max_age_sec,
        )
        return alive_slots

    def _try_acquire_worker_lock(self, slot_max_age_sec: float) -> Path | None:
        """Per-worker serialization lock for interactive compiles so one worker cannot flood global slots."""
        if not self.worker or self.priority != "interactive":
            return None
        eff_slot_max_age = min(_MAX_OWNER_TTL_SEC, _finite_positive_float(slot_max_age_sec, 3600.0))
        p = self.slots_dir / f"worker_interactive_{self.worker}.lock"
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
                    "mono_ts": time.monotonic(),
                    "max_age_sec": round(eff_slot_max_age, 1),
                }
            )
            + "\n"
        )
        fd = acquire_reapable_lock(
            p,
            payload=payload,
            is_stale_fn=lambda lp: self._is_lock_file_stale(lp, eff_slot_max_age),
            timeout_sec=0.0,
        )
        if fd is None:
            return None
        try:
            self._worker_lock_ino = os.fstat(fd).st_ino
        except OSError:
            self._worker_lock_ino = None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        return p

    def _try_acquire_slot(self, idx: int, slot_max_age_sec: float | None = None) -> Path | None:
        p = self.slots_dir / f"slot_{idx:02d}.lock"
        eff_slot_max_age = (
            self._default_reap_ttls()[0]
            if slot_max_age_sec is None
            else min(_MAX_OWNER_TTL_SEC, _finite_positive_float(slot_max_age_sec, 3600.0))
        )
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
                    "mono_ts": time.monotonic(),
                    "max_age_sec": round(eff_slot_max_age, 1),
                }
            )
            + "\n"
        )
        fd = acquire_reapable_lock(
            p,
            payload=payload,
            is_stale_fn=lambda lp: self._is_lock_file_stale(lp, eff_slot_max_age),
            timeout_sec=0.0,
        )
        if fd is None:
            return None
        try:
            self._slot_ino = os.fstat(fd).st_ino
        except OSError:
            self._slot_ino = None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        return p

    def _normalize_ticket_entries(self, tickets: list[Any]) -> tuple[list[tuple[Path, dict[str, Any]]], bool]:
        """Convert ticket Paths or pre-parsed tuples into `(path, meta)` pairs; flag corrupt reads."""
        entries: list[tuple[Path, dict[str, Any]]] = []
        had_corrupt = False
        for item in tickets:
            if isinstance(item, tuple) and len(item) >= 2:
                tp, meta = item[0], item[1]
                if isinstance(meta, dict):
                    entries.append((tp, meta))
                else:
                    had_corrupt = True
            else:
                tp = item
                try:
                    meta = json.loads(tp.read_text(encoding="utf-8"))
                    if not isinstance(meta, dict):
                        had_corrupt = True
                        continue
                    entries.append((tp, meta))
                except FileNotFoundError:
                    continue
                except Exception:
                    had_corrupt = True
        return entries, had_corrupt

    def _ticket_is_eligible(
        self,
        meta: dict[str, Any],
        active_count: int,
        eff_avail: float,
        *,
        commit_ok: bool = True,
    ) -> bool:
        if active_count == 0:
            return True
        t_max = _safe_int(meta.get("max_slots"), self.budget.max_concurrent_compiles, min_value=1)
        t_need = _finite_positive_float(
            meta.get("ram_needed"),
            self.budget.ram_reserve_gb + self.budget.admit_floor_gb,
        )
        return active_count < t_max and eff_avail >= t_need and commit_ok

    def _interactive_slot_cap(
        self,
        alive: list[tuple[Path, dict[str, Any]]],
        tickets: list[Any],
        *,
        active_count: int | None = None,
        eff_avail: float | None = None,
        commit_ok: bool = True,
        wait_sec: float = 0.0,
    ) -> int:
        """Reserve shipping slots only for active or currently RAM-eligible shipping compiles."""
        max_slots = int(self.budget.max_concurrent_compiles)
        if self.priority == "shipping":
            return max_slots
        eff_active = len(alive) if active_count is None else active_count
        shipping_active = sum(
            1 for _, meta in alive if str(meta.get("priority", "")).lower() == "shipping"
        )
        my_name = self._ticket_path.name if self._ticket_path is not None else ""
        entries, _ = self._normalize_ticket_entries(tickets)
        shipping_waiting = 0
        for tp, meta in entries:
            if my_name and tp.name == my_name:
                continue
            if str(meta.get("priority", "")).lower() != "shipping":
                continue
            if eff_avail is None or self._ticket_is_eligible(meta, eff_active, eff_avail, commit_ok=commit_ok):
                shipping_waiting += 1
        if shipping_active == 0 and shipping_waiting == 0:
            return max_slots
        if eff_active == 0 and shipping_waiting > 0:
            if max_slots >= 2 and shipping_waiting < max_slots and commit_ok and eff_avail is not None:
                ram_needed = self.budget.ram_reserve_gb + self.budget.admit_floor_gb
                if eff_avail >= ram_needed + shipping_waiting * self.budget.gb_per_slot:
                    return max(1, max_slots - shipping_waiting)
            if max_slots >= 1 and wait_sec >= _INTERACTIVE_STARVATION_ESCAPE_SEC:
                return 1
            return 0
        if max_slots < 2:
            return max_slots
        shipping_reserved = max(1, shipping_active + shipping_waiting)
        return max(1, max_slots - shipping_reserved)

    def _effective_avail_ram_gb(self, snap: HostSnapshot, alive: list[tuple[Path, dict[str, Any]]]) -> float:
        """Subtract decaying cold-start RAM reservation for Lean processes admitted <20s ago."""
        now_wall = time.time()
        now_mono = time.monotonic()
        reserved_ramp = 0.0
        for _, meta in alive:
            age = _entry_age_sec(meta, now_wall, now_mono, prefer_monotonic=True)
            if age is None:
                # Backward clock skew without same-boot monotonic timestamp: do not freeze full ramp.
                continue
            if age < _COLD_START_RAMP_SEC:
                reserved_ramp += self.budget.gb_per_slot * (1.0 - age / _COLD_START_RAMP_SEC)
        return max(0.0, snap.avail_ram_gb - reserved_ramp)

    def _is_my_turn(
        self,
        tickets: list[Any],
        active_count: int,
        eff_avail: float,
        *,
        commit_ok: bool = True,
        wait_sec: float = 0.0,
    ) -> bool:
        if not tickets or self._ticket_path is None:
            return True
        my_name = self._ticket_path.name
        entries, had_corrupt = self._normalize_ticket_entries(tickets)
        if had_corrupt:
            return False
        max_slots = int(self.budget.max_concurrent_compiles)
        # When active_count == 0, interactive callers yield to shipping unless
        # starvation escape applies (>= 180s on any slot count) or ample RAM supports both lanes on >=2 slots.
        if self.priority != "shipping" and active_count == 0:
            shipping_waiting = sum(
                1
                for tp, meta in entries
                if tp.name != my_name and str(meta.get("priority", "interactive")).lower() == "shipping"
            )
            if shipping_waiting > 0:
                starvation_escape = max_slots >= 1 and wait_sec >= _INTERACTIVE_STARVATION_ESCAPE_SEC
                ram_needed = self.budget.ram_reserve_gb + self.budget.admit_floor_gb
                multi_slot_ok = (
                    max_slots >= 2
                    and shipping_waiting < max_slots
                    and commit_ok
                    and eff_avail >= ram_needed + shipping_waiting * self.budget.gb_per_slot
                )
                if not (starvation_escape or multi_slot_ok):
                    return False
        for tp, meta in entries:
            if tp.name == my_name:
                return True
            t_prio = str(meta.get("priority", "interactive")).lower()
            # Verified-proof shipping lanes never block behind lower-priority interactive compiles
            if self.priority == "shipping" and t_prio != "shipping":
                continue
            if (
                self.priority != "shipping"
                and active_count == 0
                and max_slots >= 2
                and t_prio == "shipping"
            ):
                continue
            if (
                self.priority != "shipping"
                and active_count == 0
                and wait_sec >= _INTERACTIVE_STARVATION_ESCAPE_SEC
                and t_prio == "shipping"
            ):
                continue
            if self._ticket_is_eligible(meta, active_count, eff_avail, commit_ok=commit_ok):
                return False
        return True

    def acquire(self, timeout_sec: float | None = None, poll_sec: float | None = None, quiet: bool = False) -> float:
        if not self._slots_dir_is_safe():
            raise ValueError(f"Refusing to use symlink/junction or UNC compile slots directory: {self.slots_dir}")
        self.slots_dir.mkdir(parents=True, exist_ok=True)
        if not self._slots_dir_is_safe():
            raise ValueError(f"Refusing to use symlink/junction or UNC compile slots directory: {self.slots_dir}")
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
        ticket_stale_sec = min(_MAX_OWNER_TTL_SEC, max(default_ticket_stale, 5.0 * poll))
        ticket_max_age_sec = min(_MAX_OWNER_TTL_SEC, max(default_ticket_max_age, timeout + 60.0))
        heartbeat_interval = max(1.0, min(15.0, ticket_stale_sec / 4.0))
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
                time.sleep(poll)

        default_max_commit = float(DEFAULT_CONFIG["resources"]["max_commit_pct"])
        commit_bounds = CONFIG_FIELD_BOUNDS["resources"]["max_commit_pct"]
        commit_lo = float(commit_bounds["min"])
        commit_hi = float(commit_bounds["max"])

        def _build_ticket_payload(ts_val: float, mono_val: float, need_gb: float) -> str:
            return (
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "boot_id": host_boot_id(),
                        "proc_start": process_start_id(os.getpid()),
                        "token": self._token,
                        "label": self.label,
                        "priority": self.priority,
                        "worker": self.worker,
                        "ts": ts_val,
                        "mono_ts": mono_val,
                        "stale_sec": round(ticket_stale_sec, 1),
                        "max_age_sec": round(ticket_max_age_sec, 1),
                        "max_slots": self.budget.max_concurrent_compiles,
                        "ram_needed": round(need_gb, 2),
                    }
                )
                + "\n"
            )

        max_commit_pct = min(
            commit_hi,
            max(commit_lo, _finite_positive_float(res_cfg.get("max_commit_pct"), default_max_commit)),
        )
        last_wait_log: float | None = None
        acquired_ok = False
        self._ticket_path = None
        ticket_written = False
        try:
            ram_needed = self.budget.ram_reserve_gb + self.budget.admit_floor_gb
            ticket_ts = time.time()
            ticket_mono = time.monotonic()
            ticket_name = f"wait_{int(ticket_ts * 1000)}_{os.getpid()}_{self._token[:6]}.ticket"
            ticket_path = self.slots_dir / ticket_name
            ticket_payload = _build_ticket_payload(ticket_ts, ticket_mono, ram_needed)
            self._ticket_path = ticket_path
            with file_lock(self._gate_lock_path(), timeout_sec=5.0) as locked:
                if locked and not is_link_or_junction(ticket_path):
                    atomic_write_text(ticket_path, ticket_payload)
                    ticket_written = True
            last_heartbeat = ticket_mono

            while True:
                reload_fn = getattr(self.cfg, "reload_if_changed", None)
                if callable(reload_fn):
                    try:
                        reloaded = bool(reload_fn())
                    except Exception:
                        reloaded = False
                    if reloaded:
                        res_cfg = self.cfg.data.get("resources") if isinstance(self.cfg.data, dict) else {}
                        if not isinstance(res_cfg, dict):
                            res_cfg = {}
                        if timeout_sec is None:
                            timeout = _finite_positive_float(res_cfg.get("slot_wait_timeout_sec"), 900.0)
                        if poll_sec is None:
                            poll = _finite_positive_float(res_cfg.get("poll_interval_sec"), 2.0)
                        default_slot_max_age, default_ticket_stale, default_ticket_max_age = self._default_reap_ttls()
                        ticket_stale_sec = min(_MAX_OWNER_TTL_SEC, max(default_ticket_stale, 5.0 * poll))
                        ticket_max_age_sec = min(_MAX_OWNER_TTL_SEC, max(default_ticket_max_age, timeout + 60.0))
                        heartbeat_interval = max(1.0, min(15.0, ticket_stale_sec / 4.0))
                        max_commit_pct = min(
                            commit_hi,
                            max(commit_lo, _finite_positive_float(res_cfg.get("max_commit_pct"), default_max_commit)),
                        )
                        if not self._budget_pinned:
                            self.budget = compute_budget(
                                self.cfg.aggressiveness,
                                host=self.probe_fn(),
                                overrides=res_cfg,
                            )
                            ram_needed = self.budget.ram_reserve_gb + self.budget.admit_floor_gb
                        ticket_payload = _build_ticket_payload(ticket_ts, ticket_mono, ram_needed)
                        with file_lock(self._gate_lock_path(), timeout_sec=5.0) as locked:
                            if locked and self._ticket_path is not None and not is_link_or_junction(self._ticket_path):
                                atomic_write_text(self._ticket_path, ticket_payload)
                                ticket_written = True
                                last_heartbeat = time.monotonic()

                alive, parsed_tickets = self._reap_and_scan_all(
                    reap=True,
                    ticket_stale_sec=ticket_stale_sec,
                    ticket_max_age_sec=ticket_max_age_sec,
                    slot_max_age_sec=default_slot_max_age,
                )

                now_hb = time.monotonic()
                ticket_present = any(tp.name == self._ticket_path.name for tp, _, _ in parsed_tickets)
                if (not ticket_written) or (not ticket_present) or (now_hb - last_heartbeat) >= heartbeat_interval:
                    with file_lock(self._gate_lock_path(), timeout_sec=5.0) as locked:
                        if locked and self._ticket_path is not None and not is_link_or_junction(self._ticket_path):
                            try:
                                if (not ticket_written) or (not ticket_present):
                                    atomic_write_text(self._ticket_path, ticket_payload)
                                    ticket_written = True
                                else:
                                    if os.utime in os.supports_follow_symlinks:
                                        os.utime(self._ticket_path, None, follow_symlinks=False)
                                    else:
                                        os.utime(self._ticket_path, None)
                                last_heartbeat = now_hb
                            except OSError:
                                if not is_link_or_junction(self._ticket_path):
                                    atomic_write_text(self._ticket_path, ticket_payload)
                                    ticket_written = True
                                    last_heartbeat = now_hb

                max_slots = int(self.budget.max_concurrent_compiles)
                wait_elapsed = max(0.0, time.monotonic() - t0)
                snap: HostSnapshot | None = None
                eff_avail = 0.0
                commit_ok = True
                cap_ok = False
                my_turn = False

                if len(alive) < max_slots:
                    snap = self.probe_fn()
                    eff_avail = self._effective_avail_ram_gb(snap, alive)
                    commit_ok = (snap.commit_used_pct is None) or (snap.commit_used_pct < max_commit_pct)
                    allowed_cap = self._interactive_slot_cap(
                        alive,
                        parsed_tickets,
                        active_count=len(alive),
                        eff_avail=eff_avail,
                        commit_ok=commit_ok,
                        wait_sec=wait_elapsed,
                    )
                    interactive_active = sum(
                        1 for _, m in alive if str(m.get("priority", "interactive")).lower() != "shipping"
                    )
                    cap_ok = (
                        True
                        if self.priority == "shipping"
                        else (interactive_active < allowed_cap)
                    )
                    if cap_ok:
                        my_turn = self._is_my_turn(
                            parsed_tickets,
                            len(alive),
                            eff_avail,
                            commit_ok=commit_ok,
                            wait_sec=wait_elapsed,
                        )

                if my_turn and cap_ok and snap is not None:
                    has_ram = (eff_avail >= ram_needed) and commit_ok
                    bypass_slot0 = len(alive) == 0 and not has_ram
                    if has_ram or bypass_slot0:
                        # Pin deadlock-free RAM-floor bypass and 1-slot interactive starvation escape
                        # strictly to slot_00.lock; shipping callers scan high-to-low so slot_00 stays open.
                        if bypass_slot0 or (len(alive) == 0 and self.priority != "shipping" and allowed_cap == 1):
                            slot_indices = [0]
                        elif self.priority == "shipping":
                            slot_indices = list(reversed(range(max_slots)))
                        else:
                            slot_indices = list(range(max_slots))
                        busy_indices: set[int] = set()
                        for sp, _ in alive:
                            m_s = re.match(r"^slot_(\d+)\.lock$", sp.name)
                            if m_s:
                                busy_indices.add(int(m_s.group(1)))
                        free_first = [i for i in slot_indices if i not in busy_indices]
                        ordered_indices = free_first + [i for i in slot_indices if i in busy_indices]
                        for idx in ordered_indices:
                            acquired = self._try_acquire_slot(idx, slot_max_age_sec=default_slot_max_age)
                            if acquired is not None:
                                self._slot_path = acquired
                                acquired_ok = True
                                return round(time.monotonic() - t0, 2)
                    else:
                        now_m = time.monotonic()
                        if not quiet and (last_wait_log is None or (now_m - last_wait_log) >= 30.0):
                            elapsed = int(now_m - t0)
                            commit_note = (
                                f", commit={snap.commit_used_pct:.0f}%/{max_commit_pct:.0f}%"
                                if snap.commit_used_pct is not None
                                else ""
                            )
                            print(
                                f"[resource-gate] Waiting for RAM headroom "
                                f"(avail={snap.avail_ram_gb:.1f}GB, eff={eff_avail:.1f}GB < need={ram_needed:.1f}GB"
                                f"{commit_note}, active_compiles={len(alive)}/{max_slots}, "
                                f"mode={self.budget.aggressiveness}, elapsed={elapsed}s) - NOT hung",
                                file=sys.stderr,
                                flush=True,
                            )
                            last_wait_log = now_m
                else:
                    now_m = time.monotonic()
                    if not quiet and (last_wait_log is None or (now_m - last_wait_log) >= 30.0):
                        elapsed = int(now_m - t0)
                        print(
                            f"[resource-gate] Waiting for compile slot "
                            f"(active={len(alive)}/{max_slots}, "
                            f"queue={len(parsed_tickets)}, priority={self.priority}, "
                            f"mode={self.budget.aggressiveness}, elapsed={elapsed}s) - NOT hung",
                            file=sys.stderr,
                            flush=True,
                        )
                        last_wait_log = now_m

                if (time.monotonic() - t0) >= timeout:
                    raise TimeoutError(
                        f"Timed out after {timeout:.0f}s waiting for local compile slot "
                        f"(mode={self.budget.aggressiveness}, slots={max_slots})"
                    )
                jitter = random.uniform(0.0, min(0.5, poll * 0.25))
                time.sleep(poll + jitter)
        finally:
            if self._ticket_path is not None:
                tp = self._ticket_path
                removed = False
                for attempt, delay in enumerate((0.0, 0.05, 0.15)):
                    if delay > 0.0:
                        time.sleep(delay)
                    if is_link_or_junction(tp):
                        removed = True
                        break
                    try:
                        with file_lock(self._gate_lock_path(), timeout_sec=5.0) as locked:
                            if not locked:
                                continue
                            if not is_link_or_junction(tp):
                                tp.unlink(missing_ok=True)
                                self._meta_cache.pop(str(tp), None)
                            removed = True
                            break
                    except OSError:
                        if attempt == 2:
                            break
                if not removed and tp.exists():
                    print(
                        f"[resource-gate] Warning: failed to remove wait ticket {tp}; "
                        "it will be reaped once stale_sec elapses.",
                        file=sys.stderr,
                        flush=True,
                    )
                self._ticket_path = None
            if not acquired_ok:
                self._release_worker_lock()

    def _release_reapable_with_retry(
        self,
        path: Path,
        *,
        expected_ino: int | None,
        kind: str,
    ) -> bool:
        for delay in (0.0, 0.05, 0.15):
            if delay > 0.0:
                time.sleep(delay)
            ok = release_reapable_lock(
                path,
                expected_token=self._token,
                expected_ino=expected_ino,
                owner_pid=os.getpid(),
            )
            if ok:
                self._meta_cache.pop(str(path), None)
                return True
            if not path.exists():
                self._meta_cache.pop(str(path), None)
                return True
        print(
            f"[resource-gate] Warning: failed to release {kind} lock {path} after retries.",
            file=sys.stderr,
            flush=True,
        )
        return False

    def _release_worker_lock(self) -> None:
        if self._worker_lock_path is not None:
            if self._release_reapable_with_retry(
                self._worker_lock_path,
                expected_ino=self._worker_lock_ino,
                kind="worker",
            ):
                self._worker_lock_path = None
                self._worker_lock_ino = None

    def release(self) -> None:
        if self._slot_path is not None:
            if self._release_reapable_with_retry(
                self._slot_path,
                expected_ino=self._slot_ino,
                kind="slot",
            ):
                self._slot_path = None
                self._slot_ino = None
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
        now_mono = time.monotonic()
        alive_slots, alive_tickets = self._reap_and_scan_all(
            reap=reap,
            ticket_stale_sec=ticket_stale_sec,
            ticket_max_age_sec=ticket_max_age_sec,
            slot_max_age_sec=slot_max_age_sec,
        )

        active_slots: list[dict[str, Any]] = []
        for idx, (p, meta) in enumerate(alive_slots):
            m_slot = re.match(r"^slot_(\d+)\.lock$", p.name)
            slot_num = int(m_slot.group(1)) if m_slot else idx
            age_s = _entry_age_sec(meta, now, now_mono, prefer_monotonic=True)
            active_slots.append(
                {
                    "slot": slot_num,
                    "label": str(meta.get("label") or "compile"),
                    "worker": str(meta.get("worker") or ""),
                    "pid": _parse_meta_pid(meta),
                    "age_sec": int(max(0.0, age_s or 0.0)),
                }
            )

        waiting_tickets: list[dict[str, Any]] = []
        for _, meta, started in alive_tickets:
            wait_s = _entry_age_sec(meta, now, now_mono, prefer_monotonic=True)
            if wait_s is None:
                wait_s = max(0.0, now - started)
            waiting_tickets.append(
                {
                    "label": str(meta.get("label") or "waiting"),
                    "worker": str(meta.get("worker") or ""),
                    "pid": _parse_meta_pid(meta),
                    "wait_sec": int(max(0.0, wait_s)),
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


REMOTE_COMPILE_SLOTS_DIRNAME = "remote_compile_slots"


def _remote_slots_dir(cfg: FleetConfig) -> Path:
    return getattr(cfg.paths, "remote_slots_dir", cfg.paths.claims_dir / REMOTE_COMPILE_SLOTS_DIRNAME)


def _unlink_if_unchanged(path: Path, st_pre: os.stat_result) -> None:
    if is_link_or_junction(path):
        return
    try:
        st_cur = os.lstat(path)
    except OSError:
        return
    if (st_cur.st_ino, st_cur.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


@contextlib.contextmanager
def track_remote_compile(
    cfg: FleetConfig,
    *,
    worker: str,
    file_path: Path | str,
    backend_name: str,
    priority: str = "interactive",
) -> Iterator[None]:
    """Track an in-flight remote compile in `claims/remote_compile_slots/` with crash-safe PID metadata."""
    slots_dir = _remote_slots_dir(cfg)
    norm_w = normalize_worker_id(str(worker or ""), allow_empty=False) if str(worker or "").strip() else "unknown"
    target = Path(str(file_path)).name or "compile"
    now = time.time()
    rec = {
        "worker": norm_w,
        "target": target,
        "label": f"solver-{norm_w}: {target}",
        "backend": str(backend_name or "remote"),
        "pid": os.getpid(),
        "boot_id": host_boot_id(),
        "proc_start": process_start_id(os.getpid()),
        "started_epoch": round(now, 3),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "priority": str(priority or "interactive"),
    }
    slot_file: Path | None = None
    try:
        if not is_link_or_junction(cfg.paths.claims_dir) and not is_link_or_junction(slots_dir):
            slots_dir.mkdir(parents=True, exist_ok=True)
            slot_file = slots_dir / f"{os.getpid()}_{norm_w}_{uuid.uuid4().hex[:8]}.json"
            atomic_write_text(slot_file, json.dumps(rec))
    except OSError:
        slot_file = None
    try:
        yield
    finally:
        if slot_file is not None:
            try:
                slot_file.unlink(missing_ok=True)
            except OSError:
                pass


def snapshot_remote_compile_slots(
    cfg: FleetConfig,
    *,
    reap: bool = False,
    max_age_sec: float = 3600.0,
) -> list[dict[str, Any]]:
    """Read active remote compile slot entries without mutating disk when `reap=False`."""
    slots_dir = _remote_slots_dir(cfg)
    if (
        is_unc_or_network_path(cfg.paths.claims_dir)
        or is_link_or_junction(cfg.paths.claims_dir)
        or is_unc_or_network_path(slots_dir)
        or is_link_or_junction(slots_dir)
        or not slots_dir.is_dir()
    ):
        return []
    now = time.time()
    eff_max_age = _finite_positive_float(max_age_sec, 3600.0)
    alive: list[tuple[float, dict[str, Any]]] = []
    for p in sorted(slots_dir.glob("*.json")):
        if is_link_or_junction(p):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not p.is_file():
            continue
        try:
            meta = json.loads(
                p.read_text(encoding="utf-8", errors="replace"),
                parse_constant=reject_json_constant,
            )
            if not isinstance(meta, dict):
                raise ValueError("slot meta is not a dict")
        except (OSError, ValueError, TypeError):
            if reap and (now - st.st_mtime) > 30.0:
                _unlink_if_unchanged(p, st)
            continue
        pid = _parse_meta_pid(meta)
        started_ep = _finite_positive_float(meta.get("started_epoch"), 0.0)
        if pid > 0:
            owner_status = lock_owner_status(meta)
            if owner_status == "alive":
                # Never expire a verified-live remote compile solely on wall-clock age.
                is_live = True
            elif owner_status == "unverifiable":
                unverif_age = max(
                    max(0.0, now - started_ep) if started_ep > 0.0 else 0.0,
                    max(0.0, now - st.st_mtime),
                )
                is_live = unverif_age < eff_max_age
            else:
                is_live = False
        else:
            is_live = started_ep > 0.0 and max(0.0, now - started_ep) < eff_max_age
        if not is_live:
            if reap:
                _unlink_if_unchanged(p, st)
            continue
        w = str(meta.get("worker") or "")
        target = str(meta.get("target") or "compile")
        age_sec = int(max(0.0, now - started_ep)) if started_ep > 0.0 else int(max(0.0, now - st.st_mtime))
        alive.append(
            (
                started_ep or st.st_mtime,
                {
                    "worker": w,
                    "target": target,
                    "label": str(meta.get("label") or (f"solver-{w}: {target}" if w else target)),
                    "backend": str(meta.get("backend") or "remote"),
                    "pid": pid,
                    "age_sec": age_sec,
                    "priority": str(meta.get("priority") or "interactive"),
                },
            )
        )
    alive.sort(key=lambda item: item[0])
    out: list[dict[str, Any]] = []
    for idx, (_, rec) in enumerate(alive):
        rec["slot"] = idx
        out.append(rec)
    return out
