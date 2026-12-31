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
    normalize_worker_id,
    release_reapable_lock,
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


def pid_is_alive(pid: int, *, treat_permission_error_alive: bool = True) -> bool:
    """Return True if process `pid` is alive (treating Linux/macOS zombies as dead and handling Win32 ACCESS_DENIED)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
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

        ctypes.set_last_error(0)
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
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False
        except Exception:
            pass

    if hasattr(signal, "CTRL_C_EVENT"):
        # On Windows CPython, signal 0 invokes CTRL_C_EVENT instead of POSIX liveness probing.
        return pid == os.getpid()
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return treat_permission_error_alive
    except OSError:
        return False


def lock_owner_is_alive(
    meta: dict[str, Any],
    *,
    require_verified_identity: bool = False,
    _proc_cache: dict[int, tuple[bool, bool, str]] | None = None,
) -> bool:
    """Verify a lock/ticket owner is still the same live process on the same host boot."""
    if not isinstance(meta, dict):
        return False
    pid = _parse_meta_pid(meta)
    if pid <= 0:
        return False
    if require_verified_identity and is_protected_pid(pid):
        return False

    rec_boot = str(meta.get("boot_id") or "").strip()
    cur_boot = host_boot_id()
    if rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot):
        return False
    if require_verified_identity and cur_boot and not rec_boot:
        return False

    # On POSIX, PermissionError means a different UID owns this PID (recycled system PID, not our fleet).
    # When require_verified_identity=True, never treat ACCESS_DENIED/PermissionError as a verified owner.
    allow_perm = False if require_verified_identity else (sys.platform == "win32")
    rec_start = str(meta.get("proc_start") or "").strip()

    if _proc_cache is not None and pid in _proc_cache:
        alive, perm_denied, cur_start = _proc_cache[pid]
        if not alive:
            return False
        if perm_denied and not allow_perm:
            return False
        if require_verified_identity:
            return bool(rec_start and cur_start and cur_start == rec_start)
        if rec_start and cur_start and cur_start != rec_start:
            return False
        return True

    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        st = _linux_read_pid_stat(pid)
        if st is not None:
            state, cur_start = st
            if not state or state == "Z":
                return False
            if hasattr(signal, "CTRL_C_EVENT"):
                if pid != os.getpid():
                    return False
            else:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return False
                except PermissionError:
                    if not allow_perm:
                        return False
                except OSError:
                    return False
            if require_verified_identity:
                return bool(rec_start and cur_start and cur_start == rec_start)
            if rec_start and cur_start and cur_start != rec_start:
                return False
            return True

    if not pid_is_alive(pid, treat_permission_error_alive=allow_perm):
        return False

    if require_verified_identity:
        if not rec_start:
            return False
        cur_start = process_start_id(pid)
        if not cur_start or cur_start != rec_start:
            return False
    elif rec_start:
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


def _win_terminate_process(pid: int) -> bool:
    """Direct Win32 TerminateProcess fallback when `taskkill` fails or times out."""
    if sys.platform != "win32" or is_protected_pid(pid):
        return False
    try:
        from ctypes import wintypes

        PROCESS_TERMINATE = 0x0001
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        hproc = k32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
        if not hproc:
            return False
        try:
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
    """Return Windows `creationflags` including `CREATE_NO_WINDOW` so `pythonw.exe` never flashes console windows."""
    if sys.platform != "win32":
        return {}
    flags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)) | int(extra_flags)
    return {"creationflags": flags} if flags else {}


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


def _linux_descendant_pids(root_pid: int) -> list[int]:
    """Return `[root_pid, descendants...]` from a single-pass `/proc/<pid>/stat` scan."""
    if root_pid <= 0 or not Path("/proc").is_dir():
        return [root_pid] if root_pid > 0 else []
    table = _linux_scan_proc()
    if not table:
        return [root_pid]
    return _collect_descendants_from_table(root_pid, table)


def _linux_tree_rss_mb(root_pid: int, *, use_pss_if_above_mb: float = 0.0) -> float:
    """Estimate memory (MiB) across `root_pid`, descendants, and matching PGIDs in one `/proc` pass.

    Prefers `Pss:` from `/proc/<pid>/smaps_rollup` (avoiding double-counted shared pages) when
    RSS meets `use_pss_if_above_mb`, falling back to RSS from `/proc/<pid>/stat` per PID.
    """
    if root_pid <= 0 or not Path("/proc").is_dir():
        return 0.0
    table = _linux_scan_proc()
    if not table:
        return 0.0
    pids = set(_collect_descendants_from_table(root_pid, table))
    pgids = {table[p][1] for p in pids if p in table and table[p][1] > 1}
    if pgids:
        for pid_i, (_, pgrp_i, _) in table.items():
            if pgrp_i in pgids:
                pids.add(pid_i)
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
    """Return `(pids, pgid_leaders, total_rss_mb)` for `root_pid`, descendants, and matching PGIDs on macOS."""
    if root_pid <= 0:
        return [], {}, 0.0
    table = _macos_scan_ps()
    if not table:
        return [root_pid], {}, 0.0
    pids = _collect_descendants_from_table(root_pid, table)
    pid_set = set(pids)
    pgids = {table[p][1] for p in pids if p in table and table[p][1] > 1}
    if pgids:
        for pid_i, (_, pgid_i, _) in table.items():
            if pgid_i in pgids and pid_i not in pid_set:
                pid_set.add(pid_i)
                pids.append(pid_i)
    pgid_leaders: dict[int, int] = {}
    total_kb = 0.0
    for p in pids:
        info = table.get(p)
        if info is None:
            continue
        _, pgid_i, rss_kb = info
        total_kb += float(rss_kb)
        if pgid_i == p and pgid_i > 1:
            pgid_leaders[p] = pgid_i
    return pids, pgid_leaders, total_kb / 1024.0


def _macos_tree_rss_mb(root_pid: int) -> float:
    """Sum RSS (MiB) across `root_pid` and descendants on macOS."""
    _, _, rss_mb = _macos_tree_info(root_pid)
    return rss_mb


def _win_tree_rss_mb(root_pid: int) -> float:
    """Sum WorkingSetSize (MiB) across `root_pid` and descendants on Windows."""
    if sys.platform != "win32" or root_pid <= 0:
        return 0.0
    try:
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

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

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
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
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return 0.0
        table: dict[int, tuple[int, int, int]] = {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = k32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                table[int(pe.th32ProcessID)] = (int(pe.th32ParentProcessID), 0, 0)
                ok = k32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            k32.CloseHandle(snap)

        pids = _collect_descendants_from_table(root_pid, table)
        total_bytes = 0
        for p in pids:
            hproc = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(p))
            if not hproc:
                continue
            try:
                pmc = PROCESS_MEMORY_COUNTERS()
                pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                if k32.K32GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
                    total_bytes += int(pmc.WorkingSetSize)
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
) -> bool:
    """Forcefully terminate a process and its descendants across POSIX and Windows.

    Refuses protected PIDs (`bool`, non-int, `<= 1`, self, parent) and verifies
    `process_start_id()` before signaling (and again before `SIGKILL`) to defeat PID reuse.
    Returns True if signaling proceeded, False if refused or already gone before signaling.
    """
    if is_protected_pid(pid):
        return False

    exp_start = str(expected_start_id or "").strip()
    if exp_start:
        cur_start = process_start_id(pid)
        if not cur_start or cur_start != exp_start:
            return False

    try:
        grace = max(0.0, float(grace_sec))
        if not math.isfinite(grace):
            grace = 2.0
    except (TypeError, ValueError):
        grace = 2.0

    if sys.platform == "win32":
        if exp_start:
            cur_now = process_start_id(pid)
            if not cur_now or cur_now != exp_start:
                return False
        taskkill_ok = False
        try:
            res = subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            taskkill_ok = res.returncode == 0
            if not taskkill_ok and pid_is_alive(pid):
                detail = _decode_stream(res.stderr).strip() or _decode_stream(res.stdout).strip()
                print(
                    f"[resources] Warning: taskkill failed for pid={pid} (rc={res.returncode})"
                    + (f": {detail[:200]}" if detail else ""),
                    file=sys.stderr,
                    flush=True,
                )
        except Exception as exc:
            print(
                f"[resources] Warning: taskkill error for pid={pid}: {exc}",
                file=sys.stderr,
                flush=True,
            )
        if not taskkill_ok and pid_is_alive(pid):
            if exp_start:
                cur_now = process_start_id(pid)
                if not cur_now or cur_now != exp_start:
                    return False
            return _win_terminate_process(pid)
        return True

    # POSIX: capture start IDs before SIGTERM and re-verify before SIGKILL.
    is_linux_proc = sys.platform.startswith("linux") and Path("/proc").is_dir()
    pgid_leaders: dict[int, int] = {}
    if is_linux_proc:
        raw_pids = _linux_descendant_pids(pid)
    elif sys.platform == "darwin":
        raw_pids, pgid_leaders, _ = _macos_tree_info(pid)
    else:
        raw_pids = [pid]
    pids = [p for p in raw_pids if not is_protected_pid(p)]
    if not pids:
        return False

    captured: dict[int, str] = {}
    for p in pids:
        if p == pid and exp_start:
            captured[p] = exp_start
        else:
            captured[p] = process_start_id(p)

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

    target_pgid_leaders: dict[int, int] = {}
    if killpg_fn is not None:
        for leader_pid, pg in pgid_leaders.items():
            if not is_protected_pid(leader_pid) and pg > 1 and (my_pgid is None or pg != my_pgid):
                target_pgid_leaders[leader_pid] = pg
        if getpgid_fn is not None and pid not in target_pgid_leaders:
            try:
                pg = getpgid_fn(pid)
                if pg > 1 and pg == pid and (my_pgid is None or pg != my_pgid):
                    target_pgid_leaders[pid] = pg
            except OSError:
                pass

    signaled = False
    if killpg_fn is not None:
        for pg in reversed(list(target_pgid_leaders.values())):
            try:
                killpg_fn(pg, sigterm)
                signaled = True
            except OSError:
                pass
    for p in reversed(pids):
        try:
            os.kill(p, sigterm)
            signaled = True
        except OSError:
            pass
    if not signaled:
        return False

    if grace > 0.0:
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline and any(pid_is_alive(p) for p in pids):
            time.sleep(0.05)

    still_matches_cache: dict[int, bool] = {}

    def _still_matches(target_pid: int) -> bool:
        if target_pid not in still_matches_cache:
            cap = captured.get(target_pid, "")
            if not cap:
                still_matches_cache[target_pid] = False
            else:
                cur_s = process_start_id(target_pid)
                still_matches_cache[target_pid] = bool(cur_s) and cur_s == cap
        return still_matches_cache[target_pid]

    if killpg_fn is not None:
        for leader_pid, pg in reversed(list(target_pgid_leaders.items())):
            if captured.get(leader_pid) and _still_matches(leader_pid):
                try:
                    killpg_fn(pg, sigkill)
                except OSError:
                    pass
    for p in reversed(pids):
        if not _still_matches(p):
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


def _env_with_git_safe_directory(cmd: list[str], env: dict[str, str] | None) -> dict[str, str] | None:
    """Inject `GIT_CONFIG_PARAMETERS='safe.directory=*'` for direct `git` invocations."""
    if not cmd:
        return env
    exe = os.path.basename(str(cmd[0])).lower()
    if exe.endswith(".exe"):
        exe = exe[:-4]
    if exe != "git":
        return env
    merged = dict(os.environ if env is None else env)
    cur = str(merged.get("GIT_CONFIG_PARAMETERS") or "").strip()
    if not cur:
        merged["GIT_CONFIG_PARAMETERS"] = "'safe.directory=*'"
    elif "safe.directory" not in cur:
        merged["GIT_CONFIG_PARAMETERS"] = f"{cur} 'safe.directory=*'"
    return merged


def run_managed_subprocess(
    cmd: list[str],
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    budget: ResourceBudget | None = None,
    rss_cap_mb: int = 0,
) -> ManagedProcResult:
    """Run a subprocess in an isolated process group / Win32 Job Object and kill the full tree on timeout or interrupt."""
    final_cmd = apply_nice_prefix(cmd, budget) if budget is not None else list(cmd)
    eff_env = _env_with_git_safe_directory(list(cmd), env)
    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": eff_env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    job: Any = None
    if sys.platform == "win32":
        cflags = subprocess.CREATE_NEW_PROCESS_GROUP | int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        if budget is not None and budget.win_priority:
            cflags |= budget.win_priority
        kwargs["creationflags"] = cflags
        job = _create_win_kill_on_close_job()
    else:
        kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    root_start_id = ""
    wd_stop = threading.Event()
    wd_thread: threading.Thread | None = None
    rss_state: dict[str, Any] = {"exceeded": False, "rss_mb": 0.0}
    try:
        proc = subprocess.Popen(final_cmd, **kwargs)
        root_start_id = process_start_id(proc.pid)
        if job:
            _assign_win_job(job, proc.pid, handle=getattr(proc, "_handle", None))

        if rss_cap_mb > 0:
            global _RSS_UNSUPPORTED_WARNED
            tree_rss_fn: Callable[[int, float], float] | None = None
            if sys.platform.startswith("linux") and Path("/proc").is_dir():
                tree_rss_fn = lambda p, thresh: _linux_tree_rss_mb(p, use_pss_if_above_mb=thresh)
            elif sys.platform == "darwin":
                tree_rss_fn = lambda p, _thresh: _macos_tree_rss_mb(p)
            elif sys.platform == "win32":
                tree_rss_fn = lambda p, _thresh: _win_tree_rss_mb(p)
            elif not _RSS_UNSUPPORTED_WARNED:
                _RSS_UNSUPPORTED_WARNED = True
                print(
                    f"[resources] Warning: rss_cap_mb={int(rss_cap_mb)} monitoring is unsupported on "
                    f"platform={sys.platform}.",
                    file=sys.stderr,
                    flush=True,
                )

            if tree_rss_fn is not None:
                cap_val = float(rss_cap_mb)
                high_thresh = cap_val * 0.75
                target_pid = proc.pid
                exp_start = root_start_id

                def _rss_watchdog() -> None:
                    poll_wait = 0.5
                    while not wd_stop.wait(poll_wait):
                        if proc is None or proc.poll() is not None:
                            return
                        rss_mb = tree_rss_fn(target_pid, high_thresh)
                        if rss_mb > cap_val:
                            if wd_stop.is_set() or proc.poll() is not None:
                                return
                            rss_state["exceeded"] = True
                            rss_state["rss_mb"] = rss_mb
                            terminate_process_tree(target_pid, expected_start_id=exp_start)
                            return
                        poll_wait = 0.5 if rss_mb >= high_thresh else 2.0

                wd_thread = threading.Thread(target=_rss_watchdog, daemon=True)
                wd_thread.start()

        out_b, err_b = proc.communicate(timeout=timeout)
        wd_stop.set()
        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
        out_s = _decode_stream(out_b)
        err_s = _decode_stream(err_b)
        if rss_state["exceeded"]:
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
        return ManagedProcResult(
            returncode=int(proc.returncode or 0),
            stdout=out_s,
            stderr=err_s,
            timed_out=False,
            rss_exceeded=False,
        )
    except subprocess.TimeoutExpired:
        wd_stop.set()
        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
        # Kill entire child tree FIRST so orphaned grandchildren cannot hold pipes open!
        if job:
            _close_win_handle(job)
            job = None
        if proc is not None:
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
        else:
            out_b, err_b = b"", b""
        return ManagedProcResult(
            returncode=124,
            stdout=_decode_stream(out_b),
            stderr=_decode_stream(err_b),
            timed_out=True,
            rss_exceeded=False,
        )
    except BaseException:
        wd_stop.set()
        if wd_thread is not None:
            wd_thread.join(timeout=1.5)
        # Always tear down isolated child tree on SIGTERM / KeyboardInterrupt / SystemExit / errors.
        if job:
            _close_win_handle(job)
            job = None
        if proc is not None:
            try:
                if proc.returncode is None:
                    try:
                        terminate_process_tree(proc.pid, expected_start_id=root_start_id)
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
    ):
        self.cfg = cfg
        self.probe_fn = probe_fn or probe_host
        self._budget_pinned = budget is not None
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

    def _gate_lock_path(self) -> Path:
        return self.slots_dir / ".gate.lock"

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
        """Never reap a verified-live owner lock strictly on wall-clock age."""
        now = time.time()
        try:
            raw_txt = p.read_text(encoding="utf-8", errors="replace")
            meta = json.loads(raw_txt)
            if not isinstance(meta, dict):
                raise ValueError("lock metadata must be a JSON object")
            _ = _owner_ttl_sec(meta, "max_age_sec", slot_max_age_sec)
            return not lock_owner_is_alive(meta)
        except Exception:
            try:
                return (now - p.stat().st_mtime) > 30.0
            except OSError:
                return False

    def _read_lock_entries(self, pattern: str) -> list[tuple[Path, os.stat_result | None, dict[str, Any] | None]]:
        if not self.slots_dir.is_dir():
            return []
        entries: list[tuple[Path, os.stat_result | None, dict[str, Any] | None]] = []
        for p in sorted(self.slots_dir.glob(pattern)):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            try:
                meta = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                if not isinstance(meta, dict):
                    raise ValueError("metadata must be a JSON object")
                entries.append((p, st, meta))
            except FileNotFoundError:
                continue
            except Exception:
                entries.append((p, st, None))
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
        if not self.slots_dir.is_dir():
            return []
        entries = pre_entries if pre_entries is not None else self._read_lock_entries("slot_*.lock")
        if proc_cache is None:
            pids = {_parse_meta_pid(m) for _, _, m in entries if isinstance(m, dict)}
            proc_cache = _batch_proc_status(pids)
        alive: list[tuple[Path, dict[str, Any]]] = []
        for p, st, meta in entries:
            if st is None:
                continue
            if meta is not None:
                _ = _owner_ttl_sec(meta, "max_age_sec", slot_max_age_sec)
                if lock_owner_is_alive(meta, _proc_cache=proc_cache):
                    alive.append((p, meta))
                elif reap:
                    tok = str(meta.get("token") or "")
                    release_reapable_lock(
                        p,
                        expected_token=tok,
                        expected_ino=st.st_ino,
                    )
            else:
                age = now - st.st_mtime
                if age > 30.0:
                    if reap:
                        release_reapable_lock(p, expected_ino=st.st_ino)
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
        if not self.slots_dir.is_dir():
            return []
        entries = pre_entries if pre_entries is not None else self._read_lock_entries("wait_*.ticket")
        if proc_cache is None:
            pids = {_parse_meta_pid(m) for _, _, m in entries if isinstance(m, dict)}
            proc_cache = _batch_proc_status(pids)
        alive: list[tuple[Path, dict[str, Any], float]] = []
        reap_candidates: list[tuple[Path, os.stat_result, dict[str, Any] | None]] = []
        for p, st, meta in entries:
            if st is None:
                continue
            if meta is not None:
                _ = _owner_ttl_sec(meta, "stale_sec", ticket_stale_sec)
                _ = _owner_ttl_sec(meta, "max_age_sec", ticket_max_age_sec)
                started = _finite_float(meta.get("ts"), st.st_mtime)
                if lock_owner_is_alive(meta, _proc_cache=proc_cache):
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
                        try:
                            st_cur = os.lstat(p)
                        except OSError:
                            continue
                        if (st_cur.st_ino, st_cur.st_mtime_ns) != (st_pre.st_ino, st_pre.st_mtime_ns):
                            continue
                        if meta_pre is not None:
                            try:
                                cur_meta = json.loads(p.read_text(encoding="utf-8", errors="replace"))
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
                                if lock_owner_is_alive(cur_meta, _proc_cache=proc_cache):
                                    continue
                        else:
                            if (time.time() - st_cur.st_mtime) <= 30.0:
                                continue
                        try:
                            p.unlink(missing_ok=True)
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
            age = _entry_age_sec(meta, now_wall, now_mono, prefer_monotonic=False)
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
    ) -> bool:
        if not tickets or self._ticket_path is None:
            return True
        my_name = self._ticket_path.name
        entries, had_corrupt = self._normalize_ticket_entries(tickets)
        if had_corrupt:
            return False
        # When active_count == 0 (max_slots == 1 or bypass_slot0), interactive callers yield to shipping.
        if self.priority != "shipping" and active_count == 0:
            for tp, meta in entries:
                if tp.name == my_name:
                    continue
                if str(meta.get("priority", "interactive")).lower() == "shipping":
                    return False
        for tp, meta in entries:
            if tp.name == my_name:
                return True
            t_prio = str(meta.get("priority", "interactive")).lower()
            # Verified-proof shipping lanes never block behind lower-priority interactive compiles
            if self.priority == "shipping" and t_prio != "shipping":
                continue
            if self._ticket_is_eligible(meta, active_count, eff_avail, commit_ok=commit_ok):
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
                time.sleep(min(poll, 0.5))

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
        try:
            ram_needed = self.budget.ram_reserve_gb + self.budget.admit_floor_gb
            ticket_ts = time.time()
            ticket_mono = time.monotonic()
            ticket_name = f"wait_{int(ticket_ts * 1000)}_{os.getpid()}_{self._token[:6]}.ticket"
            ticket_path = self.slots_dir / ticket_name
            ticket_payload = _build_ticket_payload(ticket_ts, ticket_mono, ram_needed)
            self._ticket_path = ticket_path
            with file_lock(self._gate_lock_path(), timeout_sec=5.0):
                atomic_write_text(ticket_path, ticket_payload)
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
                        with file_lock(self._gate_lock_path(), timeout_sec=5.0):
                            atomic_write_text(self._ticket_path, ticket_payload)
                        last_heartbeat = time.monotonic()

                alive, parsed_tickets = self._reap_and_scan_all(
                    reap=True,
                    ticket_stale_sec=ticket_stale_sec,
                    ticket_max_age_sec=ticket_max_age_sec,
                    slot_max_age_sec=default_slot_max_age,
                )

                now_hb = time.monotonic()
                ticket_present = any(tp.name == self._ticket_path.name for tp, _, _ in parsed_tickets)
                if (not ticket_present) or (now_hb - last_heartbeat) >= heartbeat_interval:
                    with file_lock(self._gate_lock_path(), timeout_sec=5.0):
                        try:
                            if not ticket_present:
                                atomic_write_text(self._ticket_path, ticket_payload)
                            else:
                                os.utime(self._ticket_path, None)
                        except OSError:
                            atomic_write_text(self._ticket_path, ticket_payload)
                    last_heartbeat = now_hb

                max_slots = int(self.budget.max_concurrent_compiles)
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
                        )

                if my_turn and cap_ok and snap is not None:
                    has_ram = (eff_avail >= ram_needed) and commit_ok
                    bypass_slot0 = len(alive) == 0 and not has_ram
                    if has_ram or bypass_slot0:
                        # Pin deadlock-free RAM-floor bypass strictly to slot_00.lock so only 1 process bypasses;
                        # shipping callers scan high-to-low so interactive slot_00 stays open when possible.
                        if bypass_slot0:
                            slot_indices = [0]
                        elif self.priority == "shipping":
                            slot_indices = list(reversed(range(max_slots)))
                        else:
                            slot_indices = list(range(max_slots))
                        for idx in slot_indices:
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
                time.sleep(poll)
        finally:
            if self._ticket_path is not None:
                try:
                    with file_lock(self._gate_lock_path(), timeout_sec=5.0):
                        self._ticket_path.unlink(missing_ok=True)
                except OSError:
                    try:
                        self._ticket_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                self._ticket_path = None
            if not acquired_ok:
                self._release_worker_lock()

    def _release_worker_lock(self) -> None:
        if self._worker_lock_path is not None:
            release_reapable_lock(
                self._worker_lock_path,
                expected_token=self._token,
                expected_ino=self._worker_lock_ino,
                owner_pid=os.getpid(),
            )
            self._worker_lock_path = None
            self._worker_lock_ino = None

    def release(self) -> None:
        if self._slot_path is not None:
            release_reapable_lock(
                self._slot_path,
                expected_token=self._token,
                expected_ino=self._slot_ino,
                owner_pid=os.getpid(),
            )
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
    slots_dir = cfg.paths.claims_dir / REMOTE_COMPILE_SLOTS_DIRNAME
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
    slots_dir = cfg.paths.claims_dir / REMOTE_COMPILE_SLOTS_DIRNAME
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(slots_dir) or not slots_dir.is_dir():
        return []
    now = time.time()
    cur_boot = host_boot_id()
    alive: list[tuple[float, dict[str, Any]]] = []
    for p in sorted(slots_dir.glob("*.json")):
        if is_link_or_junction(p) or not p.is_file():
            continue
        try:
            meta = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError("slot meta is not a dict")
        except (OSError, ValueError):
            if reap:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            continue
        pid = meta.get("pid")
        started_ep = float(meta.get("started_epoch") or 0.0)
        age = max(0.0, now - started_ep) if started_ep > 0.0 else float("inf")
        is_live = False
        if (
            isinstance(pid, int)
            and not isinstance(pid, bool)
            and pid > 0
            and age <= max_age_sec
            and boot_id_matches(meta.get("boot_id"), cur_boot)
            and pid_is_alive(pid)
        ):
            exp_start = str(meta.get("proc_start") or "")
            is_live = (not exp_start) or (process_start_id(pid) == exp_start)
        if not is_live:
            if reap:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            continue
        w = str(meta.get("worker") or "")
        target = str(meta.get("target") or "compile")
        alive.append(
            (
                started_ep,
                {
                    "worker": w,
                    "target": target,
                    "label": str(meta.get("label") or (f"solver-{w}: {target}" if w else target)),
                    "backend": str(meta.get("backend") or "remote"),
                    "pid": pid,
                    "age_sec": int(max(0.0, now - started_ep)),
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
