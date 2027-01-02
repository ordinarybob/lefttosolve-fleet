"""Remote compile-offload backends (`ssh`, `http`, `hybrid`) and shared cache/transfer utilities."""
from __future__ import annotations

import base64
import dataclasses
import gzip
import hashlib
import io
import json
import math
import os
import platform
import re
import subprocess
import sys
import time
import uuid
import zlib
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any

from ..backend import CompileRequest, CompileResult
from ..config import (
    CONFIG_FIELD_BOUNDS,
    FleetConfig,
    WIN_RESERVED_DEVICE_NAMES,
    acquire_reapable_lock,
    atomic_write_bytes,
    build_clean_subprocess_env,
    derive_rss_cap_mb,
    effective_fallback_local,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    reject_json_constant,
    release_reapable_lock,
    replace_with_retry,
    validate_problem_id,
)
from ..lean_syntax import extract_lean_imports, strip_lean_comments
from ..resources import (
    AGGRESSIVENESS_PROFILES,
    compute_budget,
    hidden_subprocess_kwargs,
    host_boot_id,
    lock_owner_is_alive,
    process_start_id,
)

MAX_OLEAN_TRANSFER_BYTES: int = 16 * 1024 * 1024
_MAX_TRACE_TRANSFER_BYTES: int = 1024 * 1024
_LAKE_BUILD_LOCK_MIN_STALE_SEC: float = 4200.0
_RES_BOUNDS = CONFIG_FIELD_BOUNDS["resources"]
_SLOTS_MIN = int(_RES_BOUNDS["max_concurrent_compiles"]["min"])
_SLOTS_MAX = int(_RES_BOUNDS["max_concurrent_compiles"]["max"])
_THREADS_MIN = int(_RES_BOUNDS["lean_threads"]["min"])
_THREADS_MAX = int(_RES_BOUNDS["lean_threads"]["max"])
_MEM_MIN_MB = int(_RES_BOUNDS["lean_memory_mb"]["min"])
_MEM_MAX_MB = int(_RES_BOUNDS["lean_memory_mb"]["max"])
_COMPILE_TIMEOUT_MIN = int(_RES_BOUNDS["compile_timeout_sec"]["min"])
_COMPILE_TIMEOUT_MAX = int(_RES_BOUNDS["compile_timeout_sec"]["max"])
_COMPILE_TIMEOUT_DEFAULT = int(_RES_BOUNDS["compile_timeout_sec"]["default"])
_SLOT_WAIT_MIN = float(_RES_BOUNDS["slot_wait_timeout_sec"]["min"])
_SLOT_WAIT_MAX = float(_RES_BOUNDS["slot_wait_timeout_sec"]["max"])
_SLOT_WAIT_DEFAULT = float(_RES_BOUNDS["slot_wait_timeout_sec"]["default"])

_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_OMA_WRITE_REL_RE = re.compile(
    r"^(?:(?:proofs|reductions|statements)/[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.lean|"
    r"content/(?:proposals|physics/problems)/[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.json)\Z"
)
_FC_WRITE_REL_RE = re.compile(r"^(?:OMAStatements|OMAReductions|\.lts_remote_targets)/[A-Za-z0-9_./«»-]+\.lean\Z")
_OLEAN_OUT_REL_RE = re.compile(r"^\.lake/build/lib/lean/[A-Za-z0-9_./-]+\.olean\Z")
_EXTRA_ARG_RE = re.compile(r"^-D([A-Za-z][A-Za-z0-9_.]*)=([A-Za-z0-9_.-]+)\Z")
_ALLOWED_EXTRA_ARG_OPTIONS: frozenset[str] = frozenset(
    {
        "autoImplicit",
        "relaxedAutoImplicit",
        "pp.all",
        "pp.universes",
        "pp.coercions",
        "pp.fullNames",
        "pp.notation",
        "linter.unusedVariables",
        "linter.all",
        "warningAsError",
        "hygiene",
        "trace.Meta",
        "trace.Elab",
        "trace.compiler",
    }
)
_MAX_JSON_DEPTH = 128
_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}\Z")
_COMPILE_RESULT_FIELDS: frozenset[str] = frozenset(f.name for f in dataclasses.fields(CompileResult))
_FC_MODULE_RE = re.compile(r"^FormalConjectures\.[A-Za-z0-9_.«»]+\Z")
_PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")
_QUEUE_ROW_PATH_RE = re.compile(r"^(?:proofs|reductions|statements)/[A-Za-z0-9][A-Za-z0-9._-]*\.lean\Z")
_OMA_MOD_RE = re.compile(r"^(?:OMAStatements|OMAReductions)\.[A-Za-z0-9_.«»]+\Z")
_HARD_LEAN_ERROR_RE = re.compile(r"(?::\d+:\d+:\s*error(?:\([^)]+\))?:|^\s*error(?:\([^)]+\))?:|\(kernel\)\s)")
_DIAG_LINE_RE = re.compile(r":\d+:\d+:\s*(?:error|warning)(?:\([^)]+\))?:")

VERIFY_ALWAYS_DATA_FILES: tuple[str, ...] = (
    "extra.json",
    "cs_lean.json",
    "placeholders.json",
    "twins.json",
)
VERIFY_LONGTAIL_DATA_FILES: tuple[str, ...] = (
    "extra2.json",
    "extra3.json.gz",
)
# Allowlist mapping filename -> (required_json_key_or_None, max_raw_bytes, wire_encoding).
VERIFY_DATA_FILE_SPEC: dict[str, tuple[str | None, int, str]] = {
    "extra.json": ("problems", 8 * 1024 * 1024, "zlib"),
    "cs_lean.json": ("problems", 4 * 1024 * 1024, "zlib"),
    "placeholders.json": (None, 4 * 1024 * 1024, "zlib"),
    "twins.json": ("pairs", 4 * 1024 * 1024, "zlib"),
    "extra2.json": ("rows", 32 * 1024 * 1024, "zlib"),
    "extra3.json.gz": ("rows", 24 * 1024 * 1024, "raw"),
}
_VERIFY_LINT_MISSING_INDEX_RE = re.compile(
    r"REJECTED:\s*lint:.*(?:does not declare H[1-4]|unknown problem|unknown reduction target|not a problem waiting for a statement)",
    re.I | re.S,
)


def strip_lean_guillemets(module_name: str) -> str:
    """Strip Lean guillemet escapes (« and ») when mapping module names to filesystem paths."""
    return str(module_name).replace("«", "").replace("»", "")


def oma_root_lock_name(module_or_rel: str) -> str:
    """Map an OMAStatements/OMAReductions/FormalConjectures module or path to a per-problem-root lock filename.

    Unifies `OMAStatements.S_<X>` and `OMAReductions.R_<X>_R*` under `oma_lake_build_<X>.lock`
    while isolating disjoint problem roots (and `FormalConjectures.*` under `oma_lake_build_fc.lock`)
    so independent problem families build `.olean` prerequisites in parallel without cross-blocking.
    """
    raw = strip_lean_guillemets(str(module_or_rel or "").strip()).replace("\\", "/")
    if not raw:
        return "oma_lake_build_global.lock"
    if raw.startswith("FormalConjectures.") or raw.startswith("FormalConjectures/"):
        return "oma_lake_build_fc.lock"
    if raw.endswith(".lean"):
        raw = raw[:-5]
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    elif raw.startswith("OMAStatements."):
        raw = raw[len("OMAStatements.") :]
    elif raw.startswith("OMAReductions."):
        raw = raw[len("OMAReductions.") :]
    root = re.sub(r"^[RS]_", "", raw)
    root = re.sub(r"_R\d+.*$", "", root)
    root = re.sub(r"[^A-Za-z0-9_]", "_", root).strip("_")[:80]
    if not root:
        root = "global"
    return f"oma_lake_build_{root}.lock"


def extract_hard_lean_errors(output: str) -> list[str]:
    """Return hard Lean/kernel error lines (excluding warnings) in source order."""
    if not output:
        return []
    return [ln for ln in output.splitlines() if _HARD_LEAN_ERROR_RE.search(ln)]


def format_lean_diagnostics(
    output: str,
    exit_code: int,
    *,
    diagnostics: list[str] | None = None,
    max_errors: int = 40,
    tail_lines: int = 120,
) -> dict[str, Any]:
    """Structure Lean compiler output with error-first summaries and tail-window fallback.

    Separates hard Lean/kernel `error:` lines so long warning preambles never bury the root cause,
    and returns the trailing `tail_lines` lines on failure instead of truncating at the top.
    """
    lines = output.splitlines() if output else []
    diag_list = list(diagnostics) if diagnostics is not None else [ln for ln in lines if _DIAG_LINE_RE.search(ln)]
    hard_errors = extract_hard_lean_errors(output)
    if not hard_errors and diag_list:
        hard_errors = [ln for ln in diag_list if _HARD_LEAN_ERROR_RE.search(ln)]
    max_e = max(1, int(max_errors))
    max_t = max(1, int(tail_lines))
    return {
        "exit_code": int(exit_code),
        "hard_errors": hard_errors[:max_e],
        "error_count": len(hard_errors),
        "diagnostics": diag_list[:max_e],
        "diagnostic_count": len(diag_list),
        "tail_lines": lines[-max_t:] if lines else [],
        "total_lines": len(lines),
    }


def compute_remote_slots(
    ram_gb: float,
    *,
    max_slots_override: int | None = None,
    logical_cpus: int | None = None,
    aggressiveness: str | None = None,
) -> int:
    """Compute zero-swap safe Lean compile slot count from node RAM and optional CPU/profile bounds.

    Formula: `max(1, int((ram_gb - 6.0) // 8.5))` capped by `logical_cpus` (scaled by
    `aggressiveness` CPU fraction when supplied) unless `max_slots_override` is explicitly > 0.
    """
    if max_slots_override is not None and not isinstance(max_slots_override, bool):
        try:
            override_int = int(max_slots_override)
            if override_int > 0:
                return override_int
        except (TypeError, ValueError):
            pass
    try:
        ram = float(ram_gb)
    except (TypeError, ValueError):
        return 1
    if not math.isfinite(ram) or ram <= 6.0:
        return 1
    slots = max(1, int((ram - 6.0) // 8.5))
    if logical_cpus is not None and not isinstance(logical_cpus, bool):
        try:
            cpus = int(logical_cpus)
        except (TypeError, ValueError):
            cpus = 0
        if cpus > 0:
            cpu_cap = cpus
            if isinstance(aggressiveness, str):
                mode = aggressiveness.strip().lower()
                prof = AGGRESSIVENESS_PROFILES.get(mode)
                if isinstance(prof, dict) and "cpu_frac" in prof:
                    cpu_cap = max(1, int(math.floor(cpus * float(prof["cpu_frac"]))))
            slots = min(slots, cpu_cap)
    return max(1, slots)


def _lookup_strict_value(
    sources: tuple[dict[str, Any] | None, ...],
    keys: tuple[str, ...],
    *,
    skip_auto: bool = False,
) -> tuple[bool, Any]:
    """Return `(found, value)` for the first present non-None key without truthiness fallback."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in keys:
            if key not in src:
                continue
            val = src[key]
            if val is None:
                continue
            if skip_auto and isinstance(val, str) and val.strip().lower() == "auto":
                continue
            return True, val
    return False, None


def _parse_bounded_int(raw: Any, *, default: int, lo: int, hi: int) -> int:
    if isinstance(raw, bool):
        return max(lo, min(hi, int(default)))
    if isinstance(raw, float) and not math.isfinite(raw):
        return max(lo, min(hi, int(default)))
    try:
        val = int(raw)
    except (TypeError, ValueError, OverflowError):
        return max(lo, min(hi, int(default)))
    return max(lo, min(hi, val))


def _parse_bounded_float(raw: Any, *, default: float, lo: float, hi: float) -> float:
    if isinstance(raw, bool):
        return max(lo, min(hi, float(default)))
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError):
        return max(lo, min(hi, float(default)))
    if not math.isfinite(val):
        return max(lo, min(hi, float(default)))
    return max(lo, min(hi, val))


def resolve_remote_compile_limits(
    cfg: FleetConfig | None,
    node_cfg: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
    host_snap: Any = None,
) -> dict[str, Any]:
    """Resolve remote compile limits from explicit node/options/config settings and host budget.

    When `host_snap` is `None` (coordinator preparing limits for a remote host), local
    `cfg.data["resources"]` sizing overrides (`lean_threads`, `lean_memory_mb`,
    `max_concurrent_compiles`, `rss_cap_mb`) and local host RAM do not throttle or clamp
    the remote host. When `host_snap` is supplied (worker host sizing itself), slot count
    uses `compute_remote_slots()` so all remote transports share one sizing formula.
    """
    cfg_data = getattr(cfg, "data", None) if cfg is not None else None
    res_cfg = cfg_data.get("resources") if isinstance(cfg_data, dict) else None
    if not isinstance(res_cfg, dict):
        res_cfg = {}
    found_aggr, raw_aggr = _lookup_strict_value((node_cfg, options), ("aggressiveness",), skip_auto=True)
    aggressiveness = "max"
    if found_aggr and isinstance(raw_aggr, str):
        cand_aggr = raw_aggr.strip().lower()
        if cand_aggr in AGGRESSIVENESS_PROFILES:
            aggressiveness = cand_aggr

    is_remote_view = host_snap is None
    budget = compute_budget(
        aggressiveness,
        host=host_snap,
        overrides=None if is_remote_view else res_cfg,
    )
    prof = AGGRESSIVENESS_PROFILES.get(aggressiveness, AGGRESSIVENESS_PROFILES["max"])
    sizing_sources = (node_cfg, options) if is_remote_view else (node_cfg, options, res_cfg)
    timeout_sources = (node_cfg, options, res_cfg)

    found_threads, raw_threads = _lookup_strict_value(sizing_sources, ("lean_threads",), skip_auto=True)
    default_threads = 1 if is_remote_view else budget.lean_threads
    lean_threads = _parse_bounded_int(
        raw_threads if found_threads else default_threads,
        default=default_threads,
        lo=_THREADS_MIN,
        hi=_THREADS_MAX,
    )

    found_mem, raw_mem = _lookup_strict_value(sizing_sources, ("lean_memory_mb",), skip_auto=True)
    default_mem = int(prof.get("lean_memory_mb", budget.lean_memory_mb)) if is_remote_view else budget.lean_memory_mb
    lean_memory_mb = _parse_bounded_int(
        raw_mem if found_mem else default_mem,
        default=default_mem,
        lo=_MEM_MIN_MB,
        hi=_MEM_MAX_MB,
    )

    found_slots, raw_slots = _lookup_strict_value(
        (node_cfg, options),
        ("max_concurrent_compiles", "max_slots"),
        skip_auto=True,
    )
    if not found_slots and not is_remote_view:
        found_slots, raw_slots = _lookup_strict_value((res_cfg,), ("max_concurrent_compiles",), skip_auto=True)
    slot_override = (
        _parse_bounded_int(raw_slots, default=1, lo=_SLOTS_MIN, hi=_SLOTS_MAX)
        if found_slots
        else None
    )
    if host_snap is not None:
        max_concurrent_compiles = compute_remote_slots(
            float(getattr(host_snap, "total_ram_gb", 0.0) or 0.0),
            max_slots_override=slot_override,
            logical_cpus=getattr(host_snap, "logical_cpus", None),
            aggressiveness=aggressiveness,
        )
    elif slot_override is not None:
        max_concurrent_compiles = slot_override
    else:
        max_concurrent_compiles = _parse_bounded_int(
            budget.max_concurrent_compiles,
            default=budget.max_concurrent_compiles,
            lo=_SLOTS_MIN,
            hi=_SLOTS_MAX,
        )

    found_timeout, raw_timeout = _lookup_strict_value(timeout_sources, ("compile_timeout_sec",), skip_auto=True)
    compile_timeout_sec = _parse_bounded_int(
        raw_timeout if found_timeout else _COMPILE_TIMEOUT_DEFAULT,
        default=_COMPILE_TIMEOUT_DEFAULT,
        lo=_COMPILE_TIMEOUT_MIN,
        hi=_COMPILE_TIMEOUT_MAX,
    )

    found_wait, raw_wait = _lookup_strict_value(timeout_sources, ("slot_wait_timeout_sec",), skip_auto=True)
    slot_wait_timeout_sec = _parse_bounded_float(
        raw_wait if found_wait else _SLOT_WAIT_DEFAULT,
        default=_SLOT_WAIT_DEFAULT,
        lo=_SLOT_WAIT_MIN,
        hi=_SLOT_WAIT_MAX,
    )

    max_rss_bound = _MEM_MAX_MB + 1024
    if not is_remote_view:
        host_ram_gb = getattr(budget.host, "total_ram_gb", 0.0)
        if isinstance(host_ram_gb, (int, float)) and not isinstance(host_ram_gb, bool) and math.isfinite(host_ram_gb):
            if host_ram_gb > 0:
                max_rss_bound = max(512, min(max_rss_bound, int(host_ram_gb * 1024.0)))
    default_rss_mb = min(max_rss_bound, derive_rss_cap_mb(lean_memory_mb, verify=False))
    found_rss, raw_rss = _lookup_strict_value((node_cfg, options), ("rss_cap_mb",), skip_auto=True)
    rss_cap_mb = default_rss_mb
    if found_rss and not isinstance(raw_rss, bool):
        try:
            if not (isinstance(raw_rss, float) and not math.isfinite(raw_rss)):
                parsed_rss = int(raw_rss)
                if parsed_rss > 0:
                    rss_cap_mb = max(512, min(max_rss_bound, parsed_rss))
        except (TypeError, ValueError, OverflowError):
            pass

    return {
        "lean_threads": lean_threads,
        "lean_memory_mb": lean_memory_mb,
        "rss_cap_mb": rss_cap_mb,
        "compile_timeout_sec": compile_timeout_sec,
        "slot_wait_timeout_sec": slot_wait_timeout_sec,
        "max_concurrent_compiles": max_concurrent_compiles,
    }


@contextmanager
def remote_oma_verify_lock(oma_dir: Path, *, timeout_sec: float = 120.0) -> Iterator[bool]:
    """Serialize concurrent `verify()` calls sharing an `oma_dir` via `.oma/verify.lock`."""
    oma_root = Path(oma_dir)
    if is_link_or_junction(oma_root / ".oma"):
        raise ValueError(f"Refusing to acquire verify lock through symlink/junction: {oma_root / '.oma'}")
    with file_lock(oma_root / ".oma" / "verify.lock", timeout_sec=timeout_sec) as acquired:
        yield acquired


def olean_platform_subdir(os_name: str = "", arch: str = "", lean_toolchain: str = "") -> str:
    """Return a filesystem-safe per-platform `.olean` isolation subdirectory name."""
    raw_os = (str(os_name or "").strip() or sys.platform).lower()
    if raw_os in ("windows", "win"):
        raw_os = "win32"
    elif raw_os in ("macos", "osx"):
        raw_os = "darwin"
    os_seg = re.sub(r"[^a-z0-9._-]+", "_", raw_os).strip("._-")[:24] or "unknown"

    raw_arch = (str(arch or "").strip() or platform.machine()).lower()
    if raw_arch == "amd64":
        raw_arch = "x86_64"
    elif raw_arch == "aarch64":
        raw_arch = "arm64"
    arch_seg = re.sub(r"[^a-z0-9._-]+", "_", raw_arch).strip("._-")[:24] or "unknown"

    tc_norm = str(lean_toolchain or "").strip()
    if not tc_norm:
        return f"{os_seg}-{arch_seg}"
    if re.fullmatch(r"[0-9a-fA-F]{12,64}", tc_norm):
        tc_seg = tc_norm[:12].lower()
    else:
        tc_seg = hashlib.sha256(tc_norm.encode("utf-8")).hexdigest()[:12]
    return f"{os_seg}-{arch_seg}-{tc_seg}"


def resolve_remote_olean_dest(
    fc_dir: Path,
    olean_out: Path,
    *,
    local_os: str = "",
    local_arch: str = "",
    local_tc: str = "",
    remote_os: str = "",
    remote_arch: str = "",
    remote_tc: str = "",
) -> tuple[Path, bool, str, str]:
    """Return `(dest_path, isolated, remote_subdir, trace_tc)` for a remote `.olean`.

    Requires all three of `(remote_os, remote_arch, remote_tc)` and `local_tc` to be known
    and match before writing directly to `olean_out`. Never defaults an empty `remote_tc`
    to `local_tc`.
    """
    loc_os = str(local_os or "").strip() or sys.platform
    loc_arch = str(local_arch or "").strip() or platform.machine()
    loc_tc = str(local_tc or "").strip()
    rem_os = str(remote_os or "").strip()
    rem_arch = str(remote_arch or "").strip()
    rem_tc = str(remote_tc or "").strip()
    all_known = bool(loc_tc and rem_os and rem_arch and rem_tc)
    local_sub = olean_platform_subdir(loc_os, loc_arch, loc_tc)
    remote_sub = olean_platform_subdir(
        rem_os or "unknown",
        rem_arch or "unknown",
        rem_tc or "unknown",
    )
    isolated = (not all_known) or (remote_sub != local_sub)
    dst_ol = Path(olean_out)
    if isolated:
        lib_root = Path(fc_dir).resolve() / ".lake" / "build" / "lib" / "lean"
        try:
            rel_ol = dst_ol.resolve().relative_to(lib_root)
            dst_ol = lib_root / ".remote" / remote_sub / rel_ol
        except ValueError:
            dst_ol = dst_ol.parent / ".remote" / remote_sub / dst_ol.name
    return dst_ol, isolated, remote_sub, rem_tc


def make_compile_result(**kwargs: Any) -> CompileResult:
    """Build `CompileResult`, forwarding `olean_isolated_path` when supported by the dataclass."""
    filtered = {k: v for k, v in kwargs.items() if k in _COMPILE_RESULT_FIELDS}
    return CompileResult(**filtered)


def _check_json_nesting_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON payloads iteratively before calling `json.loads()`."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def verify_catalog_payload(
    cat_raw: bytes,
    *,
    want_sha256: str = "",
    max_bytes: int = 16 * 1024 * 1024,
) -> dict[str, Any]:
    """Verify size, optional SHA-256 format/digest, nesting depth, and shape of `catalog.json`."""
    if len(cat_raw) > max_bytes:
        raise ValueError(f"catalog.json exceeds {max_bytes} byte decompressed limit")
    want = str(want_sha256 or "").strip().lower()
    if want:
        if not _HEX64_LOWER_RE.fullmatch(want):
            raise ValueError("invalid catalog_sha256 format (expected 64 lowercase hex chars)")
        got = hashlib.sha256(cat_raw).hexdigest().lower()
        if got != want:
            raise ValueError("catalog.json sha256 mismatch")
    decoded = cat_raw.decode("utf-8")
    _check_json_nesting_depth(decoded)
    cat_obj = json.loads(decoded, parse_constant=reject_json_constant)
    if not isinstance(cat_obj, dict) or "problems" not in cat_obj:
        raise ValueError("catalog.json must be a JSON object containing 'problems'")
    return cat_obj


def write_oma_trace(
    trace_path: Path,
    pre_compile_bytes: bytes,
    *,
    toolchain_sha256: str = "",
) -> str:
    """Atomically write a `.trace` file from pre-compile source bytes, always updating mtime."""
    src_sha = hashlib.sha256(pre_compile_bytes).hexdigest()
    payload: dict[str, Any] = {"src_sha256": src_sha}
    tc = str(toolchain_sha256 or "").strip()
    if tc:
        payload["toolchain_sha256"] = tc
    atomic_write_bytes(Path(trace_path), (json.dumps(payload) + "\n").encode("utf-8"))
    return src_sha


def encode_olean_artifact(
    olean_path: Path,
    *,
    max_bytes: int = MAX_OLEAN_TRANSFER_BYTES,
) -> str:
    """Read and base64-encode a non-empty `.olean` file, raising if missing, empty, or over cap."""
    limit = int(max_bytes)
    if isinstance(max_bytes, bool) or limit < 1:
        raise ValueError("max_bytes must be a positive integer.")
    ol = Path(olean_path)
    if is_link_or_junction(ol):
        raise ValueError(f"Refusing to encode .olean through symlink/junction: {ol}")
    if not ol.is_file():
        raise FileNotFoundError(f".olean artifact not found: {ol}")
    size = ol.stat().st_size
    if size <= 0:
        raise ValueError(f".olean artifact is empty: {ol}")
    if size > limit:
        raise ValueError(
            f".olean artifact size ({size} bytes) exceeds transfer cap ({limit} bytes): {ol.name}"
        )
    raw = ol.read_bytes()
    if not raw:
        raise ValueError(f".olean artifact is empty: {ol}")
    if len(raw) > limit:
        raise ValueError(
            f".olean artifact size ({len(raw)} bytes) exceeds transfer cap ({limit} bytes): {ol.name}"
        )
    return base64.b64encode(raw).decode("ascii")


def write_olean_and_trace(
    olean_out: Path,
    olean_b64: str,
    *,
    trace_b64: str | None = None,
    src_bytes: bytes | None = None,
    toolchain_sha256: str = "",
    max_bytes: int = MAX_OLEAN_TRANSFER_BYTES,
) -> Path:
    """Decode and atomically write `.olean` and matching `.trace` using retry-safe replacement.

    Raises explicitly on oversized payloads, invalid base64, empty artifacts, symlink targets, or
    write errors so callers never report silent success on dropped or failed transfers.
    """
    limit = int(max_bytes)
    if isinstance(max_bytes, bool) or limit < 1:
        raise ValueError("max_bytes must be a positive integer.")
    if not isinstance(olean_b64, str) or not olean_b64:
        raise ValueError("olean_b64 must be a non-empty base64 string.")
    max_b64_len = ((limit + 2) // 3) * 4
    if len(olean_b64) > max_b64_len:
        raise ValueError(f"olean_b64 payload exceeds maximum size ({limit} bytes).")
    try:
        ol_bytes = base64.b64decode(olean_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 payload for .olean artifact: {exc}") from exc
    if not ol_bytes:
        raise ValueError("Decoded .olean artifact is empty.")
    if len(ol_bytes) > limit:
        raise ValueError(f"Decoded .olean size ({len(ol_bytes)} bytes) exceeds cap ({limit} bytes).")

    trace_raw: bytes | None = None
    if trace_b64 is not None:
        if not isinstance(trace_b64, str) or not trace_b64:
            raise ValueError("trace_b64 must be a non-empty base64 string when provided.")
        max_tr_b64_len = ((_MAX_TRACE_TRANSFER_BYTES + 2) // 3) * 4
        if len(trace_b64) > max_tr_b64_len:
            raise ValueError(f"trace_b64 payload exceeds maximum size ({_MAX_TRACE_TRANSFER_BYTES} bytes).")
        try:
            trace_raw = base64.b64decode(trace_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 payload for .trace artifact: {exc}") from exc
        if not trace_raw:
            raise ValueError("Decoded .trace artifact is empty.")
        if len(trace_raw) > _MAX_TRACE_TRANSFER_BYTES:
            raise ValueError(
                f"Decoded .trace size ({len(trace_raw)} bytes) exceeds cap ({_MAX_TRACE_TRANSFER_BYTES} bytes)."
            )

    dst = Path(olean_out)
    trace_dst = dst.with_suffix(".trace")
    if is_link_or_junction(dst) or is_link_or_junction(trace_dst) or is_link_or_junction(dst.parent):
        raise ValueError(f"Refusing to write .olean/.trace through symlink/junction: {dst}")

    atomic_write_bytes(dst, ol_bytes)
    if trace_raw is not None:
        atomic_write_bytes(trace_dst, trace_raw)
    elif src_bytes is not None:
        write_oma_trace(trace_dst, src_bytes, toolchain_sha256=toolchain_sha256)
    else:
        payload: dict[str, Any] = {"olean_sha256": hashlib.sha256(ol_bytes).hexdigest()}
        tc = str(toolchain_sha256 or "").strip()
        if tc:
            payload["toolchain_sha256"] = tc
        atomic_write_bytes(trace_dst, (json.dumps(payload) + "\n").encode("utf-8"))
    return dst


def write_if_changed(path: Path, data: bytes) -> bool:
    """Atomically write `data` to `path` only if missing or content differs.

    Preserves mtime on unchanged prerequisite files so Lake `.olean` caches are never invalidated.
    """
    dst = Path(path)
    if is_link_or_junction(dst) or is_link_or_junction(dst.parent):
        raise ValueError(f"Refusing to write through symlink/junction: {dst}")
    if dst.is_file():
        try:
            st = dst.stat()
            if st.st_size == len(data) and dst.read_bytes() == data:
                return False
        except OSError:
            pass
    atomic_write_bytes(dst, data)
    return True


def has_functional_local_lake(fc_dir: Path) -> bool:
    """Return True only when `fc_dir` contains a real Lake manifest (`lakefile.toml` or `lakefile.lean`)."""
    try:
        root = Path(fc_dir)
        return root.is_dir() and (
            (root / "lakefile.toml").is_file() or (root / "lakefile.lean").is_file()
        )
    except OSError:
        return False


def _git_blob_sha1(raw: bytes) -> str:
    """Compute canonical Git blob SHA-1 digest in pure Python."""
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def _validate_lower_sha40(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not _LOWER_HEX40_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} (expected 40 lowercase hex chars): {value!r}")
    return value


def _extract_blob_b64(mapping: dict[str, Any], *, label: str) -> str:
    for field in ("b64", "content_b64", "data_b64"):
        if field in mapping and mapping[field] is not None:
            val = mapping[field]
            if not isinstance(val, str):
                raise ValueError(f"{label} field {field!r} must be a base64 string.")
            return val
    raise ValueError(f"{label} is missing base64 data.")


def _iter_transfer_blobs(transfer_batch: dict[str, Any]) -> list[tuple[str | None, str]]:
    """Normalize supported `transfer_batch` blob encodings from `__LTS_REMOTE_RESULT__` into `(expected_sha, b64_str)` pairs."""
    raw_blobs = transfer_batch.get("blobs")
    if raw_blobs is None:
        raw_blobs = transfer_batch.get("objects")
    if raw_blobs is None:
        return []

    out: list[tuple[str | None, str]] = []
    if isinstance(raw_blobs, dict):
        for key, val in raw_blobs.items():
            expected = _validate_lower_sha40(key, label="transfer blob SHA key")
            if isinstance(val, str):
                out.append((expected, val))
            elif isinstance(val, dict):
                b64 = _extract_blob_b64(val, label=f"Transfer blob entry for {key!r}")
                for sha_field in ("sha", "oid"):
                    if sha_field in val and val[sha_field] is not None:
                        field_sha = _validate_lower_sha40(
                            val[sha_field],
                            label=f"transfer blob {sha_field} for {key!r}",
                        )
                        if field_sha != expected:
                            raise ValueError(
                                f"Transfer blob key {expected} disagrees with {sha_field} {field_sha}"
                            )
                out.append((expected, b64))
            else:
                raise ValueError(f"Unsupported transfer blob entry type for {key!r}: {type(val).__name__}")
    elif isinstance(raw_blobs, list):
        for idx, item in enumerate(raw_blobs):
            if isinstance(item, str):
                out.append((None, item))
            elif isinstance(item, dict):
                b64 = _extract_blob_b64(item, label=f"Transfer blob list entry [{idx}]")
                expected_sha: str | None = None
                for sha_field in ("sha", "oid"):
                    if sha_field in item and item[sha_field] is not None:
                        field_sha = _validate_lower_sha40(
                            item[sha_field],
                            label=f"transfer blob list entry [{idx}] {sha_field}",
                        )
                        if expected_sha is not None and field_sha != expected_sha:
                            raise ValueError(
                                f"Transfer blob list entry [{idx}] sha {expected_sha} disagrees with {sha_field} {field_sha}"
                            )
                        expected_sha = field_sha
                out.append((expected_sha, b64))
            else:
                raise ValueError(f"Unsupported transfer blob list entry [{idx}]: {type(item).__name__}")
    else:
        raise ValueError(f"transfer_batch['blobs'] must be a dict or list, got {type(raw_blobs).__name__}")
    return out


def _oma_batch_lock_dir_is_live(lock_dir: Path, *, grace_sec: float = 15.0) -> bool:
    """Return True if `.oma/batch/lock` is owned by a live process or within mid-write grace."""
    if is_link_or_junction(lock_dir):
        return True
    if not lock_dir.is_dir():
        return False

    def _within_grace() -> bool:
        try:
            now = time.time()
            mtime = lock_dir.stat().st_mtime
            pid_path = lock_dir / "pid"
            if pid_path.is_file():
                mtime = max(mtime, pid_path.stat().st_mtime)
            return (now - mtime) < grace_sec
        except OSError:
            return False

    pid_f = lock_dir / "pid"
    if not pid_f.is_file():
        return _within_grace()
    try:
        raw = pid_f.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return _within_grace()
    if not raw:
        return _within_grace()
    meta: dict[str, Any]
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw, parse_constant=reject_json_constant)
        except Exception:
            return _within_grace()
        if not isinstance(parsed, dict):
            return _within_grace()
        meta = parsed
    else:
        if not _ASCII_DIGITS_RE.fullmatch(raw):
            return _within_grace()
        pid = int(raw)
        if pid <= 0:
            return _within_grace()
        meta = {"pid": pid}
        for key in ("boot_id", "proc_start"):
            aux_f = lock_dir / key
            if aux_f.is_file():
                try:
                    aux_val = aux_f.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    aux_val = ""
                if aux_val:
                    meta[key] = aux_val
    return lock_owner_is_alive(meta)


def inject_transfer_batch_blobs(
    oma_dir: Path,
    transfer_batch: dict[str, Any],
    *,
    git_bin: str = "git",
    expected_problem_id: str = "",
    allowed_rel_paths: set[str] | None = None,
    max_blobs: int = 64,
    max_blob_bytes: int = 4 * 1024 * 1024,
    max_total_bytes: int = 16 * 1024 * 1024,
    holds_batch_lock: bool = False,
) -> int:
    """Inject base64 blobs from a remote `__LTS_REMOTE_RESULT__` `transfer_batch` into the local git object store.

    Pre-verifies blob count/size caps, pure-Python Git blob SHA-1 digests, and every 5-column
    `queue_rows` entry (rejecting unbound paths, invalid targets/leases, and unreferenced blobs)
    before invoking `git hash-object -w --stdin`, mirroring into `.oma/batch/files/<sha>`, and
    merging into `.oma/batch/queue.tsv` so local `tools/oma.sh send` operates with zero remote
    credentials.
    """
    if not isinstance(transfer_batch, dict):
        raise ValueError("transfer_batch must be a JSON object.")
    if (
        isinstance(max_blobs, bool)
        or isinstance(max_blob_bytes, bool)
        or isinstance(max_total_bytes, bool)
        or int(max_blobs) < 1
        or int(max_blob_bytes) < 1
        or int(max_total_bytes) < 1
    ):
        raise ValueError("max_blobs, max_blob_bytes, and max_total_bytes must be positive integers.")
    blob_limit = int(max_blobs)
    per_blob_limit = int(max_blob_bytes)
    total_limit = int(max_total_bytes)

    allowed_rels: set[str] | None = None
    if allowed_rel_paths is not None:
        allowed_rels = {str(p).replace("\\", "/") for p in allowed_rel_paths}
    elif expected_problem_id:
        pid = validate_problem_id(expected_problem_id)
        allowed_rels = {f"proofs/{pid}.lean", f"reductions/{pid}.lean"}

    oma_root = Path(oma_dir)
    if not oma_root.is_dir():
        raise FileNotFoundError(f"Local open-math-agents directory not found: {oma_root}")

    entries = _iter_transfer_blobs(transfer_batch)
    if len(entries) > blob_limit:
        raise ValueError(
            f"transfer_batch blob count ({len(entries)}) exceeds max_blobs limit ({blob_limit})."
        )

    max_b64_len = ((per_blob_limit + 2) // 3) * 4
    decoded_by_sha: dict[str, bytes] = {}
    verified_shas: set[str] = set()
    total_decoded_bytes = 0
    for expected_sha, b64_str in entries:
        if len(b64_str) > max_b64_len:
            raise ValueError(
                f"transfer_batch blob base64 payload exceeds max_blob_bytes limit ({per_blob_limit})."
            )
        try:
            raw = base64.b64decode(b64_str.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 payload in transfer_batch: {exc}") from exc
        if len(raw) > per_blob_limit:
            raise ValueError(
                f"transfer_batch blob size ({len(raw)} bytes) exceeds max_blob_bytes limit ({per_blob_limit})."
            )
        total_decoded_bytes += len(raw)
        if total_decoded_bytes > total_limit:
            raise ValueError(
                f"transfer_batch total decoded size ({total_decoded_bytes} bytes) exceeds max_total_bytes limit ({total_limit})."
            )
        computed_sha = _git_blob_sha1(raw)
        if expected_sha is not None and computed_sha != expected_sha:
            raise ValueError(
                f"Transfer batch blob SHA mismatch: expected {expected_sha}, got {computed_sha}"
            )
        decoded_by_sha[computed_sha] = raw
        verified_shas.add(computed_sha)

    raw_rows = transfer_batch.get("queue_rows")
    if raw_rows is None:
        raw_rows = transfer_batch.get("queue_lines")
    queue_rows: list[str] = []
    referenced_shas: set[str] = set()
    seen_rel_paths: set[str] = set()
    if raw_rows is not None:
        if not isinstance(raw_rows, list):
            raise ValueError(f"transfer_batch['queue_rows'] must be a list, got {type(raw_rows).__name__}")
        if len(raw_rows) > max(blob_limit * 4, 256):
            raise ValueError(f"transfer_batch['queue_rows'] has too many rows ({len(raw_rows)}).")
        for idx, row in enumerate(raw_rows):
            if not isinstance(row, str):
                raise ValueError(f"transfer_batch queue_rows[{idx}] must be a string.")
            if "\r" in row or "\n" in row or "\x00" in row:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] must not contain CR, LF, or NUL characters."
                )
            cols = row.split("\t")
            if len(cols) != 5:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] must have exactly 5 tab-separated columns (got {len(cols)})."
                )
            if any((not c) or any(ord(ch) < 32 or ord(ch) == 127 for ch in c) for c in cols):
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] contains an empty column or control character."
                )
            ts_col, rel_path, row_sha, target_col, lease_col = cols
            if not _ASCII_DIGITS_RE.fullmatch(ts_col):
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] timestamp column must be ASCII digits: {ts_col!r}"
                )
            if ".." in rel_path or not _QUEUE_ROW_PATH_RE.fullmatch(rel_path):
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] has disallowed target path: {rel_path!r}"
                )
            if allowed_rels is not None and rel_path not in allowed_rels:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] path {rel_path!r} is not in allowed_rel_paths."
                )
            if rel_path in seen_rel_paths:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] duplicates path {rel_path!r}."
                )
            seen_rel_paths.add(rel_path)
            if expected_problem_id and allowed_rel_paths is None and len(seen_rel_paths) > 1:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] contains multiple paths for single problem {expected_problem_id!r}."
                )
            if not _LOWER_HEX40_RE.fullmatch(row_sha) or row_sha not in verified_shas:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] SHA {row_sha!r} is not a verified blob in this batch."
                )
            if any(ch.isspace() for ch in target_col) or validate_problem_id(target_col) != target_col:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] has invalid problem target: {target_col!r}"
                )
            row_stem = rel_path.rsplit("/", 1)[-1][:-5]
            m_red = re.match(r"^(.+)\.R\d+$", row_stem)
            lease_target = m_red.group(1) if (rel_path.startswith("reductions/") and m_red) else row_stem
            if target_col not in {row_stem, lease_target}:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] target {target_col!r} does not match path {rel_path!r}."
                )
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in lease_col):
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] lease column contains whitespace or control chars: {lease_col!r}"
                )
            referenced_shas.add(row_sha)
            queue_rows.append(row)

    unreferenced_shas = verified_shas - referenced_shas
    if unreferenced_shas:
        raise ValueError(
            f"transfer_batch contains {len(unreferenced_shas)} unreferenced blob(s) not cited by any queue_rows entry."
        )

    batch_dir = oma_root / ".oma" / "batch"
    if (
        is_link_or_junction(oma_root / ".oma")
        or is_link_or_junction(batch_dir)
        or is_link_or_junction(batch_dir / "files")
        or is_link_or_junction(batch_dir / "queue.tsv")
    ):
        raise ValueError("Refusing to write transfer_batch through symlink or junction under .oma/batch.")
    mirror_batch_files = bool(queue_rows) or batch_dir.is_dir()

    written = 0
    clean_git_env = build_clean_subprocess_env(os.environ)
    for computed_sha, raw in decoded_by_sha.items():
        proc = subprocess.run(
            [git_bin, "-C", str(oma_root), "hash-object", "-w", "--stdin"],
            input=raw,
            env=clean_git_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git hash-object -w failed (rc={proc.returncode}): {err}")
        actual_sha = proc.stdout.decode("utf-8", errors="replace").strip().lower()
        if actual_sha != computed_sha:
            raise ValueError(
                f"Transfer batch git hash-object SHA mismatch: expected {computed_sha}, got {actual_sha}"
            )
        if mirror_batch_files:
            write_if_changed(batch_dir / "files" / actual_sha, raw)
        written += 1

    if queue_rows:
        lock_guard = batch_dir / "lock.guard"
        lock_ctx = nullcontext(True) if holds_batch_lock else file_lock(lock_guard, timeout_sec=10.0)
        with lock_ctx as have_lock:
            if not have_lock:
                raise TimeoutError(f"Timed out waiting for batch queue lock: {lock_guard}")
            batch_lock_dir = batch_dir / "lock"
            if _oma_batch_lock_dir_is_live(batch_lock_dir):
                raise RuntimeError(
                    f"OMA_BATCH_LOCK_BUSY: active batch lock detected at {batch_lock_dir}; "
                    "refusing to race oma.sh on queue.tsv."
                )
            queue_tsv = batch_dir / "queue.tsv"
            if is_link_or_junction(queue_tsv):
                raise ValueError(
                    "Refusing to write transfer_batch queue.tsv through symlink or junction."
                )
            existing_lines: list[str] = []
            if queue_tsv.is_file():
                try:
                    existing_lines = [
                        ln.rstrip("\r\n")
                        for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.strip()
                    ]
                except OSError:
                    existing_lines = []

            def _row_dedup_key(line: str) -> str:
                parts = line.split("\t")
                if len(parts) >= 2 and parts[1].strip():
                    return parts[1].replace("\\", "/")
                return line

            merged: list[str] = []
            key_to_idx: dict[str, int] = {}
            changed = False
            for ln in existing_lines:
                rk = _row_dedup_key(ln)
                if rk in key_to_idx:
                    merged[key_to_idx[rk]] = ln
                    changed = True
                else:
                    key_to_idx[rk] = len(merged)
                    merged.append(ln)
            for row in queue_rows:
                rk = _row_dedup_key(row)
                if rk in key_to_idx:
                    idx = key_to_idx[rk]
                    if merged[idx] != row:
                        merged[idx] = row
                        changed = True
                else:
                    key_to_idx[rk] = len(merged)
                    merged.append(row)
                    changed = True
            if changed or not queue_tsv.is_file():
                queue_tsv.parent.mkdir(parents=True, exist_ok=True)
                tmp_q = queue_tsv.parent / f".{queue_tsv.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
                encoded_q = ("\n".join(merged) + "\n").encode("utf-8")
                try:
                    with tmp_q.open("wb") as qf:
                        qf.write(encoded_q)
                        qf.flush()
                        try:
                            os.fsync(qf.fileno())
                        except OSError:
                            pass
                    replace_with_retry(tmp_q, queue_tsv)
                except BaseException:
                    tmp_q.unlink(missing_ok=True)
                    raise

    return written


def is_oma_tree_fresh(
    fc_dir: Path,
    rel_lean_path: Path,
    *,
    _visited: set[str] | None = None,
) -> bool:
    """Return True iff non-empty `.olean` AND `.trace` are fresh vs source, toolchain, and imports.

    Automatically strips Lean guillemets (`«`, `»`) when mapping module paths to build outputs,
    and cascades staleness across imported `OMAStatements.*`, `OMAReductions.*`, and local
    `FormalConjectures.*` prerequisites as well as `lean-toolchain`.
    """
    try:
        root = Path(fc_dir)
        raw_rel = str(rel_lean_path).replace("\\", "/").strip()
        if not raw_rel or "\x00" in raw_rel:
            return False
        if raw_rel.startswith("/") or (len(raw_rel) >= 2 and raw_rel[1] == ":"):
            return False
        clean_parts = [p for p in strip_lean_guillemets(raw_rel).split("/") if p]
        if not clean_parts or any(p in (".", "..") for p in clean_parts):
            return False

        clean_rel = Path(*clean_parts)
        if clean_rel.suffix != ".lean":
            clean_rel = clean_rel.with_suffix(".lean")

        src = root / clean_rel
        if not src.is_file():
            alt_parts = [p for p in raw_rel.split("/") if p]
            if not any(p in (".", "..") for p in alt_parts):
                alt_rel = Path(*alt_parts)
                if alt_rel.suffix != ".lean":
                    alt_rel = alt_rel.with_suffix(".lean")
                alt_src = root / alt_rel
                if alt_src.is_file():
                    src = alt_src
        if not src.is_file():
            return False
        src_st = src.stat()
        if src_st.st_size <= 0:
            return False

        build_lib = root / ".lake" / "build" / "lib" / "lean"
        olean = build_lib / clean_rel.with_suffix(".olean")
        trace = build_lib / clean_rel.with_suffix(".trace")
        if not olean.is_file() or not trace.is_file():
            return False
        ol_st = olean.stat()
        tr_st = trace.stat()
        if ol_st.st_size <= 0 or tr_st.st_size <= 0:
            return False
        if ol_st.st_mtime_ns < src_st.st_mtime_ns or tr_st.st_mtime_ns < src_st.st_mtime_ns:
            return False

        tc_file = root / "lean-toolchain"
        if tc_file.is_file():
            tc_st = tc_file.stat()
            if ol_st.st_mtime_ns < tc_st.st_mtime_ns or tr_st.st_mtime_ns < tc_st.st_mtime_ns:
                return False

        src_bytes = src.read_bytes()
        if tr_st.st_size <= 65536:
            tr_raw = trace.read_text(encoding="utf-8", errors="replace").strip()
            if tr_raw.startswith("{"):
                try:
                    tr_meta = json.loads(tr_raw, parse_constant=reject_json_constant)
                except Exception:
                    tr_meta = None
                if isinstance(tr_meta, dict):
                    rec_tc = tr_meta.get("toolchain_sha256")
                    if isinstance(rec_tc, str) and rec_tc.strip():
                        cur_tc = _toolchain_sha256(root)
                        if cur_tc and rec_tc.strip() != cur_tc:
                            return False
                    rec_sha = tr_meta.get("src_sha256")
                    rec_ol_sha = tr_meta.get("olean_sha256")
                    has_src_key = isinstance(rec_sha, str) and bool(rec_sha.strip())
                    has_ol_sha = isinstance(rec_ol_sha, str) and len(rec_ol_sha.strip()) == 64
                    if not has_src_key and not has_ol_sha:
                        return False
                    if (
                        has_src_key
                        and len(rec_sha.strip()) == 64
                        and rec_sha.strip().lower() != hashlib.sha256(src_bytes).hexdigest()
                    ):
                        return False
                    if has_ol_sha and rec_ol_sha.strip().lower() != hashlib.sha256(olean.read_bytes()).hexdigest():
                        return False

        visited = _visited if _visited is not None else set()
        clean_key = clean_rel.as_posix()
        if clean_key in visited:
            return True
        visited.add(clean_key)

        src_text = src_bytes.decode("utf-8", errors="replace")
        for oma_mod in _extract_oma_imports(src_text):
            dep_parts = strip_lean_guillemets(oma_mod).split(".")
            if not dep_parts or any((not p) or p in (".", "..") for p in dep_parts):
                continue
            dep_rel = Path(*dep_parts).with_suffix(".lean")
            dep_src = root / dep_rel
            dep_ol = build_lib / dep_rel.with_suffix(".olean")
            if dep_src.is_file():
                if not is_oma_tree_fresh(root, dep_rel, _visited=visited):
                    return False
                dep_src_st = dep_src.stat()
                if ol_st.st_mtime_ns < dep_src_st.st_mtime_ns or tr_st.st_mtime_ns < dep_src_st.st_mtime_ns:
                    return False
            if dep_ol.is_file():
                dep_ol_st = dep_ol.stat()
                if ol_st.st_mtime_ns < dep_ol_st.st_mtime_ns or tr_st.st_mtime_ns < dep_ol_st.st_mtime_ns:
                    return False

        for fc_mod in _extract_fc_imports(src_text):
            dep_parts = strip_lean_guillemets(fc_mod).split(".")
            if not dep_parts or any((not p) or p in (".", "..") for p in dep_parts):
                continue
            dep_rel = Path(*dep_parts).with_suffix(".lean")
            dep_src = root / dep_rel
            dep_ol = build_lib / dep_rel.with_suffix(".olean")
            if dep_src.is_file():
                if not dep_ol.is_file():
                    return False
                dep_src_st = dep_src.stat()
                if ol_st.st_mtime_ns < dep_src_st.st_mtime_ns or tr_st.st_mtime_ns < dep_src_st.st_mtime_ns:
                    return False
            if dep_ol.is_file():
                dep_ol_st = dep_ol.stat()
                if ol_st.st_mtime_ns < dep_ol_st.st_mtime_ns or tr_st.st_mtime_ns < dep_ol_st.st_mtime_ns:
                    return False

        return True
    except (OSError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Internal helpers shared across ssh_offload, http_worker, and hybrid modules
# ---------------------------------------------------------------------------


_reject_json_constant = reject_json_constant


def _safe_rel_path(rel: str | Path) -> Path:
    """Validate and normalize a relative POSIX path with no traversal or drive prefix."""
    raw = str(rel).replace("\\", "/").strip()
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid empty or NUL relative path: {rel!r}")
    if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError(f"Absolute path not permitted: {rel!r}")
    parts = [p for p in raw.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Path traversal not permitted: {rel!r}")
    return Path(*parts)


def _resolve_within(root: Path, rel: str | Path) -> Path:
    """Resolve `root / rel` and guarantee the destination stays strictly inside `root`."""
    base = Path(root).resolve()
    safe = _safe_rel_path(rel)
    target = (base / safe).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Path escapes root directory: {rel!r}") from exc
    return target


def _has_reserved_win_segment(parts: Iterable[str]) -> bool:
    for part in parts:
        if part.split(".", 1)[0].upper() in WIN_RESERVED_DEVICE_NAMES:
            return True
    return False


def _validate_oma_write_rel(rel: Any) -> str:
    """Validate a relative write path inside `oma_dir` against the strict Lean allowlist."""
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid oma_dir relative write path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if ".." in norm or _has_reserved_win_segment(parts) or not _OMA_WRITE_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed oma_dir write path: {rel!r}")
    return norm


def _validate_fc_write_rel(rel: Any) -> str:
    """Validate a relative source write path inside `fc_dir` against the strict Lean allowlist."""
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid fc_dir relative write path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if (
        ".." in norm
        or any(p in ("", ".", "..") for p in parts)
        or _has_reserved_win_segment(parts)
        or not _FC_WRITE_REL_RE.fullmatch(norm)
    ):
        raise ValueError(f"Disallowed fc_dir write path: {rel!r}")
    return norm


def _validate_olean_out_rel(rel: Any) -> str:
    """Validate `olean_out_rel` strictly under `.lake/build/lib/lean/*.olean`."""
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid olean_out_rel path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if (
        ".." in norm
        or any(p in ("", ".", "..") for p in parts)
        or _has_reserved_win_segment(parts)
        or not _OLEAN_OUT_REL_RE.fullmatch(norm)
    ):
        raise ValueError(f"Disallowed olean_out_rel path: {rel!r}")
    return norm


def _validate_extra_args(raw_args: Any) -> list[str]:
    """Allowlist Lean `extra_args` strictly to safe `-D<opt>=<val>` flags."""
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ValueError("'extra_args' must be a list of allowed -D<opt>=<val> flags.")
    out: list[str] = []
    for arg in raw_args:
        if not isinstance(arg, str):
            raise ValueError(f"Disallowed extra_args flag: {arg!r}")
        m = _EXTRA_ARG_RE.fullmatch(arg)
        if m is None or m.group(1) not in _ALLOWED_EXTRA_ARG_OPTIONS:
            raise ValueError(f"Disallowed extra_args flag: {arg!r}")
        out.append(arg)
    return out


def _validate_fc_module(mod: Any) -> str:
    """Validate a `FormalConjectures.*` module name before passing to `lake build`."""
    if not isinstance(mod, str) or not mod or mod.startswith("-") or ".." in mod or mod.endswith("."):
        raise ValueError(f"Disallowed FormalConjectures module name: {mod!r}")
    if not _FC_MODULE_RE.fullmatch(mod):
        raise ValueError(f"Disallowed FormalConjectures module name: {mod!r}")
    clean_parts = strip_lean_guillemets(mod).split(".")
    if any((not p) or p in (".", "..") for p in clean_parts):
        raise ValueError(f"Disallowed FormalConjectures module name: {mod!r}")
    return mod


def _validate_problem_id(problem_id: Any) -> str:
    """Validate a verification `problem_id` against strict identifier rules (no `..`, no leading `-`)."""
    pid = validate_problem_id(problem_id)
    if pid != problem_id:
        raise ValueError(f"Disallowed problem_id: {problem_id!r}")
    return pid


def _check_no_links_along(base: Path, parts: list[str], *, label: str) -> None:
    cur = base
    for part in parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise ValueError(
                f"Refusing write through symlink/junction in {label}: {cur.relative_to(base).as_posix()!r}"
            )


def _resolve_oma_write(oma_dir: Path, rel: Any) -> Path:
    """Resolve and allowlist-check a write destination inside `oma_dir`."""
    norm = _validate_oma_write_rel(rel)
    if is_link_or_junction(Path(oma_dir)):
        raise ValueError("Refusing write through symlink/junction oma_dir root.")
    base = Path(oma_dir).resolve()
    parts = norm.split("/")
    _check_no_links_along(base, parts, label="oma_dir")
    target = _resolve_within(base, norm)
    top_dir = parts[0]
    expected_prefix = base / top_dir
    try:
        target.relative_to(expected_prefix)
    except ValueError as exc:
        raise ValueError(f"Write path escapes allowed oma_dir subdirectory {top_dir!r}: {rel!r}") from exc
    return target


def _resolve_fc_write(fc_dir: Path, rel: Any) -> Path:
    """Resolve and allowlist-check a source write destination inside `fc_dir`."""
    norm = _validate_fc_write_rel(rel)
    if is_link_or_junction(Path(fc_dir)):
        raise ValueError("Refusing write through symlink/junction fc_dir root.")
    base = Path(fc_dir).resolve()
    parts = norm.split("/")
    _check_no_links_along(base, parts, label="fc_dir")
    target = _resolve_within(base, norm)
    top_dir = parts[0]
    expected_prefix = base / top_dir
    try:
        target.relative_to(expected_prefix)
    except ValueError as exc:
        raise ValueError(f"Write path escapes allowed fc_dir subdirectory {top_dir!r}: {rel!r}") from exc
    return target


def _resolve_olean_out(fc_dir: Path, rel: Any) -> Path:
    """Resolve and allowlist-check an `.olean` output destination inside `fc_dir/.lake/build/lib/lean/`."""
    norm = _validate_olean_out_rel(rel)
    if is_link_or_junction(Path(fc_dir)):
        raise ValueError("Refusing write through symlink/junction fc_dir root.")
    base = Path(fc_dir).resolve()
    parts = norm.split("/")
    _check_no_links_along(base, parts, label="fc_dir")
    target = _resolve_within(base, norm)
    expected_prefix = base / ".lake" / "build" / "lib" / "lean"
    try:
        target.relative_to(expected_prefix)
    except ValueError as exc:
        raise ValueError(f"olean_out_rel escapes .lake/build/lib/lean: {rel!r}") from exc
    return target


def _toolchain_sha256(fc_dir: Path | None) -> str:
    """Return normalized SHA-256 of `fc_dir/lean-toolchain` (ignoring CRLF vs LF differences)."""
    if fc_dir is None:
        return ""
    tc = Path(fc_dir) / "lean-toolchain"
    if not tc.is_file():
        return ""
    try:
        normalized = tc.read_text(encoding="utf-8", errors="replace").strip()
        if not normalized:
            return ""
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    except OSError:
        return ""


def _local_toolchain_sha256(cfg: FleetConfig, fc_dir: Path | None = None) -> str:
    if fc_dir is not None:
        h = _toolchain_sha256(fc_dir)
        if h:
            return h
    return _toolchain_sha256(cfg.paths.fc_root)


_strip_lean_comments_minimal = strip_lean_comments


def _extract_fc_imports(lean_text: str) -> list[str]:
    seen: list[str] = []
    for mod in extract_lean_imports(lean_text):
        mod = mod.strip()
        if not mod or not mod.startswith("FormalConjectures.") or mod in seen:
            continue
        try:
            _validate_fc_module(mod)
        except ValueError:
            continue
        seen.append(mod)
    return seen


def _extract_oma_imports(lean_text: str) -> list[str]:
    seen: list[str] = []
    for mod in extract_lean_imports(lean_text):
        mod = mod.strip()
        if not mod or mod in seen or not _OMA_MOD_RE.fullmatch(mod):
            continue
        seen.append(mod)
    return seen


def _fallback_local_enabled(cfg: FleetConfig, options: dict[str, Any] | None = None, node_cfg: dict[str, Any] | None = None) -> bool:
    for src in (node_cfg, options):
        if isinstance(src, dict) and "fallback_local" in src and isinstance(src["fallback_local"], bool):
            return src["fallback_local"]
    return effective_fallback_local(cfg)


def _prereq_sort_key(rel: str) -> tuple[int, str]:
    norm = strip_lean_guillemets(str(rel).replace("\\", "/"))
    if norm.startswith("OMAStatements/"):
        return (0, norm)
    if norm.startswith("OMAReductions/"):
        return (1, norm)
    if norm.startswith("oma:"):
        return (3, norm)
    return (2, norm)


def _rel_to_lean_module(rel: str) -> str:
    norm = str(rel).replace("\\", "/")
    if norm.endswith(".lean"):
        norm = norm[:-5]
    return strip_lean_guillemets(".".join(p for p in norm.split("/") if p))


def order_prereq_rels(
    prereq_map: dict[str, bytes],
    *,
    exclude_dependents_of: str | None = None,
    target_bytes: bytes | None = None,
) -> list[str]:
    """Topologically sort prerequisite relative paths so `OMAStatements` always precede `OMAReductions`.

    When `exclude_dependents_of` is supplied, omits any prerequisite that transitively imports
    the target (and any `OMAReductions/` entry not transitively imported by an `OMAStatements/`
    target) so cold remote staging compiles prerequisites strictly before dependents.
    """
    keys = [k for k in prereq_map if isinstance(k, str)]
    lean_keys = [k for k in keys if not k.startswith("oma:")]
    other_keys = [k for k in keys if k.startswith("oma:")]

    mod_to_rel: dict[str, str] = {}
    deps_by_rel: dict[str, list[str]] = {}
    raw_mods_by_rel: dict[str, set[str]] = {}
    for rel in lean_keys:
        mod_to_rel[_rel_to_lean_module(rel)] = rel

    for rel in lean_keys:
        txt = prereq_map[rel].decode("utf-8", errors="replace")
        imp_mods = {strip_lean_guillemets(m) for m in _extract_oma_imports(txt)}
        raw_mods_by_rel[rel] = imp_mods
        deps_by_rel[rel] = [mod_to_rel[m] for m in imp_mods if m in mod_to_rel and mod_to_rel[m] != rel]

    excluded: set[str] = set()
    if exclude_dependents_of:
        target_norm = exclude_dependents_of.replace("\\", "/")
        target_mod = _rel_to_lean_module(target_norm)
        target_clean = strip_lean_guillemets(target_norm)
        target_is_statement = target_clean.startswith("OMAStatements/")

        target_imported_rels: set[str] = set()
        if target_bytes is not None:
            t_txt = target_bytes.decode("utf-8", errors="replace")
            stack = [
                mod_to_rel[strip_lean_guillemets(m)]
                for m in _extract_oma_imports(t_txt)
                if strip_lean_guillemets(m) in mod_to_rel
            ]
            while stack:
                cur = stack.pop()
                if cur in target_imported_rels:
                    continue
                target_imported_rels.add(cur)
                for dep in deps_by_rel.get(cur, ()):
                    if dep not in target_imported_rels:
                        stack.append(dep)

        depends_on_target: dict[str, bool] = {}

        def _imports_target(rel: str, stack_seen: set[str]) -> bool:
            if rel in depends_on_target:
                return depends_on_target[rel]
            if rel in stack_seen:
                return False
            stack_seen.add(rel)
            if target_mod and target_mod in raw_mods_by_rel.get(rel, ()):
                depends_on_target[rel] = True
                return True
            for dep in deps_by_rel.get(rel, ()):
                if _imports_target(dep, stack_seen):
                    depends_on_target[rel] = True
                    return True
            depends_on_target[rel] = False
            return False

        for rel in lean_keys:
            if _imports_target(rel, set()):
                excluded.add(rel)
            elif (
                target_is_statement
                and strip_lean_guillemets(rel.replace("\\", "/")).startswith("OMAReductions/")
                and rel not in target_imported_rels
            ):
                excluded.add(rel)

    ordered: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def _visit(rel: str) -> None:
        if rel in excluded or rel in visited or rel in visiting:
            return
        visiting.add(rel)
        for dep in sorted(deps_by_rel.get(rel, ()), key=_prereq_sort_key):
            _visit(dep)
        visiting.discard(rel)
        visited.add(rel)
        ordered.append(rel)

    for rel in sorted(lean_keys, key=_prereq_sort_key):
        _visit(rel)
    ordered.extend(sorted(other_keys, key=_prereq_sort_key))
    return ordered


def _collect_compile_bundle(
    req: CompileRequest,
    *,
    lean_threads: int | None = None,
    lean_memory_mb: int | None = None,
    rss_cap_mb: int | None = None,
    slot_wait_timeout_sec: float | None = None,
    remote_fc_dir: str = "",
    remote_oma_dir: str = "",
) -> dict[str, Any]:
    """Pack a `CompileRequest` and all prerequisite sources into a single-roundtrip JSON bundle."""
    if is_link_or_junction(Path(req.file_path)):
        raise ValueError(f"Refusing to read compile target through symlink/junction: {req.file_path}")
    target_path = Path(req.file_path).resolve()
    target_bytes = target_path.read_bytes()
    fc_resolved = Path(req.fc_dir).resolve()
    oma_resolved = Path(req.oma_dir).resolve()

    try:
        rel_fc = target_path.relative_to(fc_resolved).as_posix()
    except ValueError:
        rel_fc = ""
    try:
        target_rel = _validate_fc_write_rel(rel_fc)
    except ValueError:
        safe_worker = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(req.worker or "worker")).strip("._") or "worker"
        safe_name = re.sub(r"[^A-Za-z0-9_.«»-]+", "_", target_path.name).replace("..", "_")
        if not safe_name.endswith(".lean"):
            safe_name = f"{safe_name}.lean"
        try:
            oma_rel = target_path.relative_to(oma_resolved).as_posix()
            cand_rel = f".lts_remote_targets/{safe_worker}/{oma_rel}"
            target_rel = _validate_fc_write_rel(cand_rel)
        except ValueError:
            target_rel = f".lts_remote_targets/{safe_worker}/{safe_name}"

    olean_out_rel: str | None = None
    if req.olean_out is not None:
        ol_path = Path(req.olean_out).resolve()
        try:
            olean_out_rel = ol_path.relative_to(fc_resolved).as_posix()
        except ValueError:
            olean_out_rel = f".lake/build/lib/lean/{ol_path.name}"

    prereq_map: dict[str, bytes] = {}

    def _add_prereq(src_path: Path) -> None:
        if is_link_or_junction(src_path) or not src_path.is_file():
            return
        try:
            sp = ensure_contained_path(src_path, fc_resolved, allow_missing=False, require_file=True)
            rel = _validate_fc_write_rel(sp.relative_to(fc_resolved).as_posix())
        except ValueError:
            return
        if rel == target_rel or rel in prereq_map:
            return
        try:
            prereq_map[rel] = sp.read_bytes()
        except OSError:
            pass

    for p in req.prerequisites:
        _add_prereq(Path(p))

    # Auto-discover transitively imported OMAStatements/OMAReductions modules under fc_dir
    queue: list[str] = [target_bytes.decode("utf-8", errors="replace")]
    visited_mods: set[str] = set()
    while queue:
        txt = queue.pop(0)
        for mod in _extract_oma_imports(txt):
            if mod in visited_mods:
                continue
            visited_mods.add(mod)
            rel_mod = Path(*strip_lean_guillemets(mod).split(".")).with_suffix(".lean")
            cand = fc_resolved / rel_mod
            if cand.is_file():
                _add_prereq(cand)
                try:
                    queue.append(cand.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass

    ordered_rels = order_prereq_rels(
        prereq_map,
        exclude_dependents_of=target_rel,
        target_bytes=target_bytes,
    )

    prereqs = [
        {"rel": rel, "b64": base64.b64encode(prereq_map[rel]).decode("ascii")}
        for rel in ordered_rels
    ]

    bundle: dict[str, Any] = {
        "action": "compile",
        "worker": str(req.worker or ""),
        "target_rel": target_rel,
        "target_b64": base64.b64encode(target_bytes).decode("ascii"),
        "prereqs": prereqs,
        "max_heartbeats": int(req.max_heartbeats or 0),
        "timeout_sec": int(req.timeout_sec or _COMPILE_TIMEOUT_DEFAULT),
        "olean_out_rel": olean_out_rel,
        "extra_args": list(req.extra_args),
        "check_only": False,
        "problem_id": target_path.stem,
        "remote_fc_dir": str(remote_fc_dir or ""),
        "remote_oma_dir": str(remote_oma_dir or ""),
    }
    if lean_threads is not None and not isinstance(lean_threads, bool):
        bundle["lean_threads"] = max(_THREADS_MIN, min(_THREADS_MAX, int(lean_threads)))
    if lean_memory_mb is not None and not isinstance(lean_memory_mb, bool):
        bundle["lean_memory_mb"] = max(1024, min(_MEM_MAX_MB, int(lean_memory_mb)))
    if rss_cap_mb is not None and not isinstance(rss_cap_mb, bool) and int(rss_cap_mb) > 0:
        bundle["rss_cap_mb"] = int(rss_cap_mb)
    if slot_wait_timeout_sec is not None and not isinstance(slot_wait_timeout_sec, bool):
        wait_f = float(slot_wait_timeout_sec)
        if math.isfinite(wait_f) and wait_f > 0.0:
            bundle["slot_wait_timeout_sec"] = max(_SLOT_WAIT_MIN, min(_SLOT_WAIT_MAX, wait_f))
    return bundle


def _collect_verify_prereqs(
    oma_dir: Path,
    fc_dir: Path,
    proof_path: Path,
    *,
    max_total_bytes: int = 32 * 1024 * 1024,
) -> list[dict[str, str]]:
    """Collect OMAStatements/OMAReductions sources referenced by `proof_path` for remote verify."""
    if not proof_path.is_file() or is_link_or_junction(proof_path):
        return []
    if is_link_or_junction(Path(fc_dir)) or is_link_or_junction(Path(oma_dir)):
        return []
    fc_resolved = Path(fc_dir).resolve()
    oma_resolved = Path(oma_dir).resolve()
    cap_bytes = max(1, int(max_total_bytes))
    total_bytes = 0
    out_map: dict[str, bytes] = {}
    try:
        initial_text = proof_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    queue: list[str] = [initial_text]
    seen: set[str] = set()

    def _safe_read_contained(cand: Path, base_dir: Path, *, require_nonempty: bool = False) -> bytes | None:
        nonlocal total_bytes
        try:
            safe_path = ensure_contained_path(cand, base_dir, allow_missing=False, require_file=True)
            st = safe_path.stat()
            if require_nonempty and st.st_size <= 0:
                return None
            if total_bytes + st.st_size > cap_bytes:
                return None
            raw = safe_path.read_bytes()
        except (ValueError, OSError):
            return None
        if require_nonempty and not raw:
            return None
        if total_bytes + len(raw) > cap_bytes:
            return None
        total_bytes += len(raw)
        return raw

    while queue:
        txt = queue.pop(0)
        for mod in _extract_oma_imports(txt):
            if mod in seen:
                continue
            seen.add(mod)
            parts = strip_lean_guillemets(mod).split(".")
            if any((not p) or p in (".", "..") for p in parts):
                continue
            rel_mod = Path(*parts).with_suffix(".lean")
            rel_posix = rel_mod.as_posix()
            try:
                _validate_fc_write_rel(rel_posix)
            except ValueError:
                continue
            raw = _safe_read_contained(fc_resolved / rel_mod, fc_resolved, require_nonempty=False)
            if raw is not None:
                out_map[rel_posix] = raw
                queue.append(raw.decode("utf-8", errors="replace"))

    # Also carry statement/reduction source files from oma_dir when present
    from ..lean_ops import correction_ancestor_ids, prerequisite_chain, read_oma_git_blob

    try:
        root_id, reds = prerequisite_chain(proof_path.stem)
    except ValueError:
        root_id, reds = "", []
    if root_id:
        for rel_oma in [
            f"statements/{root_id}.lean",
            *[f"reductions/{r}.lean" for r in reds],
            f"content/proposals/{root_id}.json",
            f"content/physics/problems/{root_id}.json",
        ]:
            try:
                _validate_oma_write_rel(rel_oma)
            except ValueError:
                continue
            raw = _safe_read_contained(oma_resolved / rel_oma, oma_resolved, require_nonempty=True)
            if raw is not None:
                out_map[f"oma:{rel_oma}"] = raw

        # Carry correction ancestor statements (-c<k> requires statements/<parent>.lean on disk for lint.py)
        anc_fallbacks: list[Path] = []
        if oma_resolved.parent.parent.name == "workers":
            root_oma = oma_resolved.parent.parent.parent / "open-math-agents"
            if root_oma.is_dir() and not is_link_or_junction(root_oma):
                anc_fallbacks.append(root_oma)
        for anc_id in correction_ancestor_ids(root_id):
            rel_anc = f"statements/{anc_id}.lean"
            try:
                _validate_oma_write_rel(rel_anc)
            except ValueError:
                continue
            raw = _safe_read_contained(oma_resolved / rel_anc, oma_resolved, require_nonempty=True)
            if raw is None:
                git_raw = read_oma_git_blob(oma_resolved, rel_anc, fallback_dirs=anc_fallbacks)
                if git_raw is not None and total_bytes + len(git_raw) <= cap_bytes:
                    total_bytes += len(git_raw)
                    raw = git_raw
            if raw is not None:
                out_map[f"oma:{rel_anc}"] = raw

    ordered_rels = order_prereq_rels(out_map)
    return [{"rel": rel, "b64": base64.b64encode(out_map[rel]).decode("ascii")} for rel in ordered_rels]


def _collect_verify_data_files(
    oma_dir: Path,
    *,
    include_longtail: bool = False,
    problem_id: str = "",
    max_compressed_bytes: int | None = None,
) -> list[dict[str, str]]:
    """Collect allowlisted secondary lint index files from `oma_dir/data/` for remote verify."""
    data_dir = Path(oma_dir) / "data"
    if not data_dir.is_dir() or is_link_or_junction(Path(oma_dir)) or is_link_or_junction(data_dir):
        return []
    wanted: list[str] = list(VERIFY_ALWAYS_DATA_FILES)
    if include_longtail:
        root_id = str(problem_id or "").strip()
        if root_id:
            try:
                from ..lean_ops import prerequisite_chain

                parsed_root, _ = prerequisite_chain(root_id)
                if parsed_root:
                    root_id = parsed_root
            except ValueError:
                pass
        if root_id.startswith("mo-"):
            candidates = ("extra3.json.gz",)
        elif root_id:
            candidates = ("extra2.json",)
        else:
            candidates = VERIFY_LONGTAIL_DATA_FILES
        picked = [fn for fn in candidates if (data_dir / fn).is_file()]
        if not picked and len(candidates) == 1:
            picked = [fn for fn in VERIFY_LONGTAIL_DATA_FILES if (data_dir / fn).is_file()]
        wanted.extend(picked)

    entries: list[dict[str, str]] = []
    for fname in wanted:
        spec = VERIFY_DATA_FILE_SPEC.get(fname)
        if spec is None:
            continue
        _req_key, max_raw_bytes, encoding = spec
        cand = data_dir / fname
        if is_link_or_junction(cand) or not cand.is_file():
            continue
        try:
            st = cand.stat()
            if st.st_size <= 0 or st.st_size > max_raw_bytes:
                continue
            raw = cand.read_bytes()
        except OSError:
            continue
        if not raw or len(raw) > max_raw_bytes:
            continue
        sha256 = hashlib.sha256(raw).hexdigest()
        payload_bytes = raw if encoding == "raw" else zlib.compress(raw, level=6)
        if max_compressed_bytes is not None and len(payload_bytes) > max_compressed_bytes:
            continue
        entries.append(
            {
                "name": fname,
                "sha256": sha256,
                "encoding": encoding,
                "b64": base64.b64encode(payload_bytes).decode("ascii"),
            }
        )
    return entries


def _should_retry_verify_with_longtail_data(exit_code: int, output: str) -> bool:
    """Return True when remote lint returned a missing-index error recoverable with long-tail catalogs."""
    return int(exit_code) == 1 and bool(_VERIFY_LINT_MISSING_INDEX_RE.search(output or ""))


def sync_verify_data_files(oma_dir: Path, data_files: Any) -> None:
    """Validate and atomically write allowlisted secondary lint index files into `oma_dir/data/`."""
    if data_files is None:
        return
    if not isinstance(data_files, list):
        raise ValueError("data_files must be a list")
    data_dir = Path(oma_dir) / "data"
    if is_link_or_junction(Path(oma_dir)) or is_link_or_junction(data_dir):
        raise ValueError("refusing to sync data_files through symlink/junction")
    for idx, entry in enumerate(data_files):
        if not isinstance(entry, dict):
            raise ValueError(f"data_files[{idx}] must be an object")
        name = entry.get("name")
        if not isinstance(name, str) or name not in VERIFY_DATA_FILE_SPEC:
            raise ValueError(f"disallowed data_files[{idx}] name: {name!r}")
        req_key, max_raw_bytes, expected_enc = VERIFY_DATA_FILE_SPEC[name]
        enc = entry.get("encoding")
        if enc != expected_enc:
            raise ValueError(f"invalid encoding {enc!r} for {name} (expected {expected_enc!r})")
        b64_val = entry.get("b64")
        if not isinstance(b64_val, str) or not b64_val:
            raise ValueError(f"missing b64 payload for {name}")
        want_sha_raw = entry.get("sha256")
        want_sha = ""
        if want_sha_raw is not None:
            if not isinstance(want_sha_raw, str):
                raise ValueError(f"invalid sha256 for {name}")
            want_sha = want_sha_raw.strip().lower()
            if want_sha and not re.fullmatch(r"[0-9a-f]{64}", want_sha):
                raise ValueError(f"invalid sha256 format for {name}")
        dst = data_dir / name
        if is_link_or_junction(dst):
            raise ValueError(f"refusing to sync {name} through symlink/junction")
        if want_sha and dst.is_file():
            try:
                cur_sha = hashlib.sha256(dst.read_bytes()).hexdigest().lower()
            except OSError:
                cur_sha = ""
            if cur_sha == want_sha:
                continue
        try:
            payload_bytes = base64.b64decode(b64_val.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"invalid base64 for {name}: {exc}") from exc
        if enc == "zlib":
            decomp = zlib.decompressobj()
            raw_bytes = decomp.decompress(payload_bytes, max_raw_bytes + 1)
            if len(raw_bytes) > max_raw_bytes or decomp.unconsumed_tail:
                raise ValueError(f"{name} exceeds {max_raw_bytes} byte decompressed limit")
            if want_sha and hashlib.sha256(raw_bytes).hexdigest().lower() != want_sha:
                raise ValueError(f"sha256 mismatch for {name}")
            decoded_obj = raw_bytes.decode("utf-8")
            _check_json_nesting_depth(decoded_obj)
            obj = json.loads(decoded_obj, parse_constant=reject_json_constant)
            if not isinstance(obj, dict) or (req_key is not None and req_key not in obj):
                raise ValueError(f"{name} must be a JSON object" + (f" containing {req_key!r}" if req_key else ""))
        else:
            if len(payload_bytes) > max_raw_bytes:
                raise ValueError(f"{name} exceeds {max_raw_bytes} byte limit")
            if not payload_bytes.startswith(b"\x1f\x8b"):
                raise ValueError(f"{name} is not a gzip stream")
            raw_bytes = payload_bytes
            if want_sha and hashlib.sha256(raw_bytes).hexdigest().lower() != want_sha:
                raise ValueError(f"sha256 mismatch for {name}")
            with gzip.GzipFile(fileobj=io.BytesIO(raw_bytes)) as gz_in:
                unpacked = gz_in.read(64 * 1024 * 1024 + 1)
            if len(unpacked) > 64 * 1024 * 1024:
                raise ValueError(f"{name} exceeds 64 MiB decompressed validation limit")
            decoded_unpacked = unpacked.decode("utf-8")
            _check_json_nesting_depth(decoded_unpacked)
            obj = json.loads(decoded_unpacked, parse_constant=reject_json_constant)
            if not isinstance(obj, dict) or (req_key is not None and req_key not in obj):
                raise ValueError(f"{name} must be a JSON object" + (f" containing {req_key!r}" if req_key else ""))
        data_dir.mkdir(parents=True, exist_ok=True)
        write_if_changed(dst, raw_bytes)


def _acquire_lake_build_lock(
    lock_path: Path,
    *,
    timeout_sec: float = 300.0,
    stale_sec: float = _LAKE_BUILD_LOCK_MIN_STALE_SEC,
) -> str:
    """Acquire an atomic cross-platform per-problem-root lock (`oma_lake_build_<root>.lock`, `oma_lake_build_fc.lock`, or `oma_lake_build_global.lock`), returning ownership token."""
    lp = Path(lock_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    try:
        raw_stale = float(stale_sec)
        eff_stale_sec = max(_LAKE_BUILD_LOCK_MIN_STALE_SEC, raw_stale) if math.isfinite(raw_stale) else _LAKE_BUILD_LOCK_MIN_STALE_SEC
    except (TypeError, ValueError, OverflowError):
        eff_stale_sec = _LAKE_BUILD_LOCK_MIN_STALE_SEC
    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": round(time.time(), 3),
                "stale_sec": round(eff_stale_sec, 1),
            }
        )
        + "\n"
    )

    def _is_stale(path: Path) -> bool:
        try:
            st = path.stat()
            age = time.time() - st.st_mtime
            raw = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return False
        if not raw:
            return age > 15.0
        if raw.startswith("{"):
            try:
                meta = json.loads(raw, parse_constant=reject_json_constant)
                if isinstance(meta, dict):
                    # Never reap an identity-verified live owner solely on wall-clock age.
                    return not lock_owner_is_alive(meta)
            except Exception:
                return age > 15.0
        return age > 15.0

    fd = acquire_reapable_lock(
        lp,
        payload=payload,
        is_stale_fn=_is_stale,
        timeout_sec=max(1.0, float(timeout_sec)),
        poll_sec=0.25,
    )
    if fd is None:
        raise TimeoutError(f"Timed out waiting for lake build lock: {lp}")
    try:
        os.close(fd)
    except OSError:
        pass
    return token


def _release_lake_build_lock(lock_path: Path, token: str | None) -> None:
    if not token:
        return
    release_reapable_lock(Path(lock_path), expected_token=token, owner_pid=os.getpid())


def _extract_root_key(problem_or_path: str | Path) -> str:
    """Normalize a problem ID or Lean file path into a stable root prefix for warm node affinity."""
    raw = Path(str(problem_or_path)).stem if ("/" in str(problem_or_path) or "\\" in str(problem_or_path) or str(problem_or_path).endswith(".lean")) else str(problem_or_path)
    s = strip_lean_guillemets(raw).strip()
    if s.startswith(("S_", "R_")):
        s = s[2:]
    s = re.sub(r"\.R\d+(?:\.H\d+)?.*$", "", s)
    return s or "default"


def cleanup_packaged_batch_rows(
    oma_dir: Path,
    row_keys: Iterable[str | tuple[str, ...]],
) -> int:
    """Remove packaged rows from `.oma/batch/queue.tsv` and unlink unreferenced blob files.

    Holds `.oma/batch/lock.guard` and refuses to mutate while `.oma/batch/lock` is live so
    remote cleanup never races upstream `oma.sh`.
    """
    oma_root = Path(oma_dir)
    batch_dir = oma_root / ".oma" / "batch"
    queue_tsv = batch_dir / "queue.tsv"
    if (
        is_link_or_junction(oma_root / ".oma")
        or is_link_or_junction(batch_dir)
        or is_link_or_junction(batch_dir / "files")
        or is_link_or_junction(queue_tsv)
    ):
        raise ValueError("Refusing to clean up .oma/batch through symlink or junction.")
    if not queue_tsv.is_file():
        return 0

    exact_rows: set[str] = set()
    dedup_keys: set[tuple[str, str, str]] = set()
    pair_keys: set[tuple[str, str]] = set()
    shas: set[str] = set()
    rel_or_targets: set[str] = set()
    for item in row_keys:
        if isinstance(item, tuple):
            if len(item) >= 3:
                dedup_keys.add((str(item[0]).replace("\\", "/"), str(item[1]).lower(), str(item[2])))
            elif len(item) == 2:
                pair_keys.add((str(item[0]).replace("\\", "/"), str(item[1]).lower()))
            continue
        if not isinstance(item, str):
            continue
        s = item.rstrip("\r\n")
        if not s:
            continue
        if "\t" in s:
            exact_rows.add(s)
            parts = s.split("\t")
            if len(parts) >= 4:
                dedup_keys.add((parts[1].replace("\\", "/"), parts[2].lower(), parts[3]))
        elif _HEX40_RE.fullmatch(s):
            shas.add(s.lower())
        else:
            rel_or_targets.add(s.replace("\\", "/"))

    if not (exact_rows or dedup_keys or pair_keys or shas or rel_or_targets):
        return 0

    lock_guard = batch_dir / "lock.guard"
    with file_lock(lock_guard, timeout_sec=10.0) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out waiting for batch queue lock: {lock_guard}")
        batch_lock_dir = batch_dir / "lock"
        if _oma_batch_lock_dir_is_live(batch_lock_dir):
            raise RuntimeError(
                f"OMA_BATCH_LOCK_BUSY: active batch lock detected at {batch_lock_dir}; "
                "refusing to race oma.sh on queue.tsv."
            )
        if not queue_tsv.is_file():
            return 0
        existing_lines = [
            ln.rstrip("\r\n")
            for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        kept: list[str] = []
        removed_shas: set[str] = set()
        kept_shas: set[str] = set()
        removed_count = 0

        for ln in existing_lines:
            parts = ln.split("\t")
            row_rel = parts[1].replace("\\", "/") if len(parts) >= 2 else ""
            row_sha = parts[2].strip().lower() if len(parts) >= 3 else ""
            row_target = parts[3] if len(parts) >= 4 else ""
            matched = (
                ln in exact_rows
                or (len(parts) >= 4 and (row_rel, row_sha, row_target) in dedup_keys)
                or (len(parts) >= 3 and (row_rel, row_sha) in pair_keys)
                or (bool(row_sha) and row_sha in shas)
                or (bool(row_rel) and row_rel in rel_or_targets)
                or (bool(row_target) and row_target in rel_or_targets)
            )
            if matched:
                removed_count += 1
                if _LOWER_HEX40_RE.fullmatch(row_sha):
                    removed_shas.add(row_sha)
            else:
                kept.append(ln)
                if _LOWER_HEX40_RE.fullmatch(row_sha):
                    kept_shas.add(row_sha)

        if removed_count > 0:
            if kept:
                atomic_write_bytes(queue_tsv, ("\n".join(kept) + "\n").encode("utf-8"))
            else:
                queue_tsv.unlink(missing_ok=True)
            files_dir = batch_dir / "files"
            for sha in removed_shas - kept_shas:
                bf = files_dir / sha
                if not is_link_or_junction(bf):
                    bf.unlink(missing_ok=True)
        return removed_count


def _package_local_transfer_batch(
    oma_dir: Path,
    problem_id: str,
    target_path: Path,
    pre_queue_lines: set[str],
    *,
    git_bin: str = "git",
    include_existing_if_empty: bool = False,
    cleanup_after: bool = False,
) -> dict[str, Any]:
    """Collect newly queued (or matching existing) `.oma/batch` blobs & rows after a verified run.

    Omits any queue row whose referenced blob cannot be loaded so callers never receive dangling
    rows, records `dropped_missing_blob` when any matching row was dropped, and filters to
    `target_path`'s relative path when resolvable inside `oma_dir`.
    """
    oma_root = Path(oma_dir)
    batch_dir = oma_root / ".oma" / "batch"
    queue_tsv = batch_dir / "queue.tsv"
    new_rows: list[str] = []
    blobs: dict[str, str] = {}
    dropped_missing_blob = 0

    try:
        target_rel = Path(target_path).resolve().relative_to(oma_root.resolve()).as_posix()
    except (OSError, ValueError):
        target_rel = ""
    filter_rel = target_rel if (target_rel and _QUEUE_ROW_PATH_RE.fullmatch(target_rel)) else ""

    def _read_blob_b64(sha: str) -> str | None:
        bf = batch_dir / "files" / sha
        if bf.is_file() and not is_link_or_junction(bf):
            try:
                return base64.b64encode(bf.read_bytes()).decode("ascii")
            except OSError:
                return None
        if (oma_root / ".git").exists():
            p = subprocess.run(
                [git_bin, "-C", str(oma_root), "cat-file", "blob", sha],
                env=build_clean_subprocess_env(os.environ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if p.returncode == 0:
                return base64.b64encode(p.stdout).decode("ascii")
        return None

    if queue_tsv.is_file():
        try:
            all_lines = [
                ln.rstrip("\r\n")
                for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
        except OSError:
            all_lines = []
        for clean in all_lines:
            if clean in pre_queue_lines:
                continue
            cols = clean.split("\t")
            if len(cols) != 5:
                continue
            row_rel = cols[1].replace("\\", "/")
            if filter_rel and row_rel != filter_rel:
                continue
            raw_sha = cols[2].strip()
            if not _HEX40_RE.fullmatch(raw_sha):
                continue
            sha = raw_sha.lower()
            b64 = _read_blob_b64(sha)
            if b64 is None:
                dropped_missing_blob += 1
                continue
            new_rows.append(clean)
            blobs[sha] = b64

        if not new_rows and include_existing_if_empty and filter_rel:
            for clean in reversed(all_lines):
                cols = clean.split("\t")
                if (
                    len(cols) == 5
                    and cols[1].replace("\\", "/") == filter_rel
                    and _HEX40_RE.fullmatch(cols[2].strip())
                ):
                    sha = cols[2].strip().lower()
                    b64 = _read_blob_b64(sha)
                    if b64 is not None:
                        new_rows.append(clean)
                        blobs[sha] = b64
                        break
                    dropped_missing_blob += 1

    if cleanup_after and new_rows and not dropped_missing_blob:
        cleanup_packaged_batch_rows(oma_root, new_rows)

    result: dict[str, Any] = {
        "problem_id": problem_id,
        "blobs": blobs,
        "queue_rows": new_rows,
    }
    if dropped_missing_blob > 0:
        result["dropped_missing_blob"] = dropped_missing_blob
    return result


from .http_worker import CompileWorkerServer, HTTPCompileBackend, run_compile_worker_server
from .hybrid import HybridBackend
from .ssh_offload import SSHCompileBackend, validate_ssh_bin, validate_ssh_options

__all__ = [
    "CompileWorkerServer",
    "HTTPCompileBackend",
    "HybridBackend",
    "MAX_OLEAN_TRANSFER_BYTES",
    "SSHCompileBackend",
    "VERIFY_ALWAYS_DATA_FILES",
    "VERIFY_DATA_FILE_SPEC",
    "VERIFY_LONGTAIL_DATA_FILES",
    "_check_json_nesting_depth",
    "_collect_verify_data_files",
    "_should_retry_verify_with_longtail_data",
    "cleanup_packaged_batch_rows",
    "compute_remote_slots",
    "encode_olean_artifact",
    "extract_hard_lean_errors",
    "format_lean_diagnostics",
    "has_functional_local_lake",
    "inject_transfer_batch_blobs",
    "is_oma_tree_fresh",
    "make_compile_result",
    "olean_platform_subdir",
    "oma_root_lock_name",
    "order_prereq_rels",
    "remote_oma_verify_lock",
    "resolve_remote_compile_limits",
    "resolve_remote_olean_dest",
    "run_compile_worker_server",
    "strip_lean_guillemets",
    "sync_verify_data_files",
    "validate_ssh_bin",
    "validate_ssh_options",
    "verify_catalog_payload",
    "write_if_changed",
    "write_olean_and_trace",
    "write_oma_trace",
]
