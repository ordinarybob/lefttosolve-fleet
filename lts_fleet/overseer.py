"""Built-in first-class LeftToSolve Overseer: velocity telemetry, audit, spot-checks, race checks, and config validation."""
from __future__ import annotations

import hashlib
import inspect
import json
import math
import os
import re
import shlex
import stat
import statistics
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .backend import load_backend
from .claims import (
    add_fleet_skip,
    add_raced_cache,
    all_parent_branches,
    ancestor_ids,
    append_done_index_ids,
    check_live_race_status,
    check_local_upstream_merged,
    check_local_upstream_merged_many,
    clean_problem_id,
    expand_with_twins,
    extract_handoff_problem_ids,
    get_active_cooldowns,
    halt_state,
    is_paused,
    is_reduction_id,
    is_worker_cooling_down,
    lineage_ids,
    list_active_locks,
    load_twins_map,
    parse_batch_tsv_entries,
    read_external_blocker,
    resolve_newest_upstream_ref,
    resolve_upstream_sha,
)
from .config import (
    CI_MEMORY_CEILING_MB,
    CONFIG_FIELD_BOUNDS,
    CONFIG_SCHEMA_VERSION,
    DEFAULT_MAX_PROOF_BYTES,
    RESERVED_WORKER_IDS,
    SERVER_LEASE_CAP,
    VALID_HARNESSES,
    VALID_POOL_TIERS,
    VALID_QUOTA_POLICIES,
    FleetConfig,
    _SHARED_GIT_LOCK_RELS,
    _STATIC_GIT_LOCK_RELS,
    _WORKTREE_GIT_LOCK_RELS,
    _collect_confined_git_lock_files,
    _resolve_git_common_dir_confined,
    atomic_write_text,
    validate_ssh_remote_dirs,
    file_lock,
    is_non_claim_lock_name,
    is_valid_github_handle,
    normalize_pools,
    normalize_worker_id,
    reject_json_constant,
    resolve_git_dir_confined,
    validate_config_data,
)
from .daemon_ctl import daemon_status
from .events import log_event, post_inbox_message, read_events, read_inbox, read_jsonl_rotated, utc_now_iso
from .http_util import (
    _read_api_backoff_until,
    check_reported_solved_elsewhere,
    fetch_problem_meta,
    query_desk_taken,
    query_pending_earliest_status,
    record_reported_root_state,
)
from .lean_ops import (
    _load_large_proof_allowlist,
    check_max_proof_bytes,
    effective_proof_limit_bytes,
    run_upstream_lint,
)
from .lean_syntax import (
    mask_lean_string_literals,
    scan_banned_lean_constructs,
    strip_lean_comments,
)
from .reaper import reap_fleet_telemetry
from .rescue import list_rescue_bundles
from .resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    HostSnapshot,
    compute_budget,
    hidden_subprocess_kwargs,
    lock_owner_is_alive,
    probe_host,
    run_managed_subprocess,
    snapshot_remote_compile_slots,
)
from .submitter import _oma_batch_lock_is_live, read_submitter_heartbeats
from .systematize import summarize_ledger

try:
    from .config import is_link_or_junction
except ImportError:

    def is_link_or_junction(path: Path) -> bool:
        try:
            if path.is_symlink():
                return True
        except OSError:
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj):
            try:
                if isj(str(path)):
                    return True
            except OSError:
                return True
        try:
            st = os.lstat(path)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if getattr(st, "st_file_attributes", 0) & reparse_flag:
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return False


_is_link_or_junction = is_link_or_junction

_ALLOWED_SET_OPTION = {"maxHeartbeats", "maxRecDepth", "synthInstance.maxHeartbeats", "synthInstance.maxSize"}
# Unanchored match catches chained inline `set_option ... in set_option ...`
_SET_OPTION_RE = re.compile(r"\bset_option\b(?:\s+([A-Za-z_][\w.]*)\s+(\S+)(\s+in\b)?)?")
_SOLUTION_RE = re.compile(r"\bOMA\.(?:solution|disproof)\b|\btheorem\s+main\b")
_DECIDE_TRUE_RE = re.compile(r"\bdecide\s*:=\s*true\b")
_SEPARATELY_REPORTED_BANNED: frozenset[str] = frozenset(
    {"axiom", "native_decide", "admit", "sorryAx", "sorry"}
)
_FORBIDDEN_CMD_RE = re.compile(r"^[ \t]*#(?:eval|check|print|reduce)\b", re.M)

_NO_AUTO_FLAGS_LABEL = "NO_AUTO_FLAGS"
_LARGE_PROOF_MAX_BYTES = 4 * 1024 * 1024
_SNAPSHOT_MAX_AGE_SEC = 120.0
_UNCONFIGURED_HB_FRESH_SEC = 15.0 * 60.0
_STATE_SCHEMA_VERSION = 1
_STATE_INTERVAL_RETENTION_SEC = 48.0 * 3600.0
_DEFAULT_CROSS_WINDOW_RETRY_THRESHOLD = 6
_DEFAULT_MILESTONE_STALL_MINUTES = 90.0
_MAX_HANDOFF_META_RETENTION_HOURS = 14.0 * 24.0
_AUDIT_EVENTS_LOOKBACK_SEC = 48.0 * 3600.0
_AUDIT_EVENTS_MAX_LINES = 100000
_EVENTS_ARCHIVE_SCAN_COUNT = 3

STALE_PROCESSING_BASE_SEC: float = 2400.0
STALE_PROCESSING_SLOT_GRACE_SEC: float = 3600.0
_CLI_POOL_HARNESSES: frozenset[str] = frozenset(h for h in VALID_HARNESSES if h != "generic-mcp")


def stale_processing_threshold_sec(*, submitter_slot_live: bool = False) -> float:
    """Return stale-processing threshold in seconds (3600s when a submitter compile slot is live, else 2400s)."""
    return STALE_PROCESSING_SLOT_GRACE_SEC if submitter_slot_live else STALE_PROCESSING_BASE_SEC

_ORIG_CHECK_LIVE_RACE_STATUS = check_live_race_status
_ORIG_CHECK_LOCAL_UPSTREAM_MERGED = check_local_upstream_merged
_ORIG_RUN_UPSTREAM_LINT = run_upstream_lint
_ORIG_READ_JSONL_ROTATED = read_jsonl_rotated
_ORIG_READ_EVENTS = read_events

_CACHE_LOCK = threading.Lock()
_EVENTS_TAIL_CACHE: dict[str, tuple[tuple[Any, ...], int, float, list[dict[str, Any]]]] = {}
_RESULTS_TAIL_CACHE: dict[str, tuple[tuple[Any, ...], int, list[dict[str, Any]]]] = {}
_BATCH_TSV_CACHE: dict[
    tuple[str, bool],
    tuple[
        tuple[int, int],
        tuple[tuple[str, ...], int, tuple[tuple[str, str, float | None, str], ...], frozenset[str], float],
    ],
] = {}
_LEAN_DIGEST_CACHE: dict[tuple[str, int, int], bytes] = {}
_SPOT_CHECK_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}
_DONE_PROOF_COUNT_CACHE: dict[str, tuple[int, int, int]] = {}
_DONE_ATTRIBUTION_CACHE: dict[str, tuple[int, int, dict[str, str]]] = {}
_DONE_ATTRIBUTION_WORKER_RE = re.compile(r"_solver-([A-Za-z0-9-]+)_")

_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".sh", ".ps1", ".js", ".ts", ".rb", ".pl", ".cmd", ".bat", ".mjs", ".cjs"}
)
_REDUCTION_LEAF_RE = re.compile(r"\.R\d+\.H\d+$", re.I)
_VERSIONED_SEP_RE = re.compile(
    r"^(.+?)(?:[._-]+(?:v|ver|run|try|attempt|iter|pass|rev|retry|probe|test|copy|part)[._-]*|[._-]+)(\d+)$",
    re.I,
)
_VERSIONED_COMPACT_RE = re.compile(r"^(.+?[A-Za-z_])(?:v|ver|run|retry)?(\d+)$", re.I)
_PROVIDER_SPEC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)
_VALID_TRANSPORTS: frozenset[str] = frozenset({"local", "ssh", "http"})


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_finite_num(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except (OverflowError, ValueError):
        return False


def _safe_float(val: Any, default: float) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        fv = float(val)
        return fv if math.isfinite(fv) else default
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_int(val: Any, default: int) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _parse_iso_epoch(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        fv = float(raw)
        return fv if math.isfinite(fv) and fv > 0.0 else None
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        fv = float(s)
        if math.isfinite(fv) and fv > 1_000_000_000.0:
            return fv
    except ValueError:
        pass
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except Exception:
        return None


def _load_large_proof_allowlist_set(oma_dir: Path | None) -> set[str]:
    """Load `tools/large_proofs.txt` entries once per worker OMA checkout."""
    if oma_dir is None:
        return set()
    return _load_large_proof_allowlist(oma_dir)


def _cache_put(cache: dict[Any, Any], key: Any, value: Any, max_entries: int) -> None:
    if len(cache) >= max_entries and key not in cache:
        cache.pop(next(iter(cache)))
    cache[key] = value


def _file_stat_sig(path: Path) -> tuple[bool, int, int]:
    """Return `(is_link, st_size, st_mtime_ns)` for safe stat-keyed caching."""
    if _is_link_or_junction(path):
        return (True, -1, -1)
    try:
        st = path.stat()
        return (False, st.st_size, st.st_mtime_ns)
    except OSError:
        return (False, -1, -1)


def _rotated_stat_sigs(path: Path, max_archives: int = _EVENTS_ARCHIVE_SCAN_COUNT) -> tuple[tuple[bool, int, int], ...]:
    sigs = [_file_stat_sig(path)]
    for idx in range(1, max_archives + 1):
        arch = path.with_name(f"{path.name}.{idx}")
        sig = _file_stat_sig(arch)
        sigs.append(sig)
        if not sig[0] and sig[1] < 0:
            break
    return tuple(sigs)


def _maildir_has_link(cfg: FleetConfig, worker: str) -> bool:
    base = cfg.paths.inbox_dir / worker
    for d in (cfg.paths.inbox_dir, base, base / "new", base / "acked"):
        if _is_link_or_junction(d):
            return True
    return False


def _flag_is_file(cfg: FleetConfig, flag_path: Path) -> bool:
    if cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir):
        return False
    if _is_link_or_junction(flag_path):
        return False
    return flag_path.is_file()


def _state_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.overseer_state_file.with_name("overseer_state.json.lock")


_mask_lean_string_literals = mask_lean_string_literals


def _loads_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=reject_json_constant)


def _read_events_cached(
    cfg: FleetConfig,
    *,
    since_epoch: float,
    max_lines: int = _AUDIT_EVENTS_MAX_LINES,
) -> list[dict[str, Any]]:
    ef = cfg.paths.events_file
    if read_events is not _ORIG_READ_EVENTS:
        return read_events(cfg, since_epoch=since_epoch, max_lines=max_lines)
    if read_jsonl_rotated is not _ORIG_READ_JSONL_ROTATED:
        return read_jsonl_rotated(ef, max_lines=max_lines, since_epoch=since_epoch)
    sigs = _rotated_stat_sigs(ef)
    if sigs[0][0]:
        return []
    key = os.path.normcase(str(ef))
    since_bucket = 0.0 if since_epoch <= 0.0 else math.floor(since_epoch / 60.0) * 60.0
    with _CACHE_LOCK:
        cached = _EVENTS_TAIL_CACHE.get(key)
        if (
            cached is not None
            and cached[0] == sigs
            and cached[1] >= max_lines
            and cached[2] <= since_epoch
        ):
            rows = cached[3]
            if since_epoch > 0.0:
                rows = [
                    e
                    for e in rows
                    if (_parse_iso_epoch(e.get("ts_epoch")) or _parse_iso_epoch(e.get("ts")) or 0.0)
                    >= since_epoch
                ]
            return rows[-max_lines:]
    rows = read_jsonl_rotated(ef, max_lines=max_lines, since_epoch=since_bucket)
    with _CACHE_LOCK:
        _cache_put(_EVENTS_TAIL_CACHE, key, (sigs, max_lines, since_bucket, rows), 16)
    if since_epoch > since_bucket:
        return [
            e
            for e in rows
            if (_parse_iso_epoch(e.get("ts_epoch")) or _parse_iso_epoch(e.get("ts")) or 0.0)
            >= since_epoch
        ]
    return rows


def _read_results_cached(cfg: FleetConfig, *, max_lines: int) -> list[dict[str, Any]]:
    rf = cfg.paths.handoff_results
    if read_jsonl_rotated is not _ORIG_READ_JSONL_ROTATED:
        return read_jsonl_rotated(rf, max_lines=max_lines, since_epoch=0.0)
    sigs = _rotated_stat_sigs(rf)
    if sigs[0][0]:
        return []
    key = os.path.normcase(str(rf))
    with _CACHE_LOCK:
        cached = _RESULTS_TAIL_CACHE.get(key)
        if cached is not None and cached[0] == sigs and cached[1] >= max_lines:
            return cached[2][-max_lines:]
    read_n = max(max_lines, 2000) if max_lines <= 2000 else max_lines
    rows = read_jsonl_rotated(rf, max_lines=read_n, since_epoch=0.0)
    with _CACHE_LOCK:
        _cache_put(_RESULTS_TAIL_CACHE, key, (sigs, read_n, rows), 16)
    return rows[-max_lines:]


def _load_cached_batch_tsv(
    path: Path,
    *,
    is_site_tsv: bool = False,
) -> tuple[tuple[str, ...], int, tuple[tuple[str, str, float | None, str], ...], frozenset[str], float]:
    """Read and parse a `.oma/batch/*.tsv` file once per `(size, mtime_ns)` matching `parse_batch_tsv_entries`."""
    if _is_link_or_junction(path) or not path.is_file():
        return ((), 0, (), frozenset(), 0.0)
    try:
        st = path.stat()
    except OSError:
        return ((), 0, (), frozenset(), 0.0)
    sig = (st.st_size, st.st_mtime_ns)
    key = (os.path.normcase(str(path)), is_site_tsv)
    with _CACHE_LOCK:
        cached = _BATCH_TSV_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]

    accepted_rels: list[str] = []
    rejected_count = 0
    detail_rows: list[tuple[str, str, float | None, str]] = []
    rejected_proof_pids: set[str] = set()
    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ((), 0, (), frozenset(), 0.0)

    for raw in raw_lines:
        line = raw.strip()
        if not line:
            continue
        cols = line.split("\t")
        rel_path = ""
        for col in cols:
            c = col.strip()
            if c.startswith(("proofs/", "reductions/", "statements/")) and c.endswith(".lean"):
                rel_path = c
                break
        if is_site_tsv:
            status = cols[3].strip() if len(cols) >= 4 else ""
            if status.startswith("receipt "):
                if rel_path:
                    accepted_rels.append(rel_path)
                    pid = _rel_path_to_problem_id(rel_path)
                    parsed_ts = _parse_iso_epoch(cols[0]) if cols else None
                    detail_rows.append((rel_path, pid, parsed_ts, status))
            else:
                rejected_count += 1
                if rel_path.startswith("proofs/") and rel_path.endswith(".lean"):
                    pid = _rel_path_to_problem_id(rel_path)
                    if pid:
                        rejected_proof_pids.add(pid)
        else:
            if rel_path:
                accepted_rels.append(rel_path)
                if not any(c.strip().lower().startswith(("reject", "fail")) for c in cols):
                    pid = _rel_path_to_problem_id(rel_path)
                    parsed_ts = _parse_iso_epoch(cols[0]) if cols else None
                    detail_rows.append((rel_path, pid, parsed_ts, ""))

    parsed = (
        tuple(accepted_rels),
        rejected_count,
        tuple(detail_rows),
        frozenset(rejected_proof_pids),
        st.st_mtime,
    )
    with _CACHE_LOCK:
        _cache_put(_BATCH_TSV_CACHE, key, (sig, parsed), 256)
    return parsed


def _hash_lean_file_cached(fp: Path, size: int, mtime_ns: int) -> bytes | None:
    key = (os.path.normcase(str(fp)), size, mtime_ns)
    with _CACHE_LOCK:
        cached = _LEAN_DIGEST_CACHE.get(key)
        if cached is not None:
            return cached
    try:
        digest = hashlib.sha256(fp.read_bytes()).digest()
    except OSError:
        return None
    with _CACHE_LOCK:
        _cache_put(_LEAN_DIGEST_CACHE, key, digest, 2048)
    return digest


def _effective_proof_limit_bytes(
    path: Path,
    max_bytes: int,
    *,
    oma_dir: Path | None = None,
    cfg: FleetConfig | None = None,
    allowlist: set[str] | None = None,
) -> int:
    """Resolve effective max proof byte limit matching `lean_ops.check_max_proof_bytes()`."""
    norm_allowlist: set[str] | None = None
    if allowlist is not None:
        norm_allowlist = set()
        for entry in allowlist:
            norm = str(entry).replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            if norm:
                norm_allowlist.add(norm)
    return effective_proof_limit_bytes(
        path,
        max_bytes,
        oma_dir=oma_dir,
        cfg=cfg,
        allowlist=norm_allowlist,
    )


def _check_lean_memory_parity(cfg: FleetConfig, budget: Any | None = None) -> str | None:
    """Warn when configured or effective `lean_memory_mb` exceeds `CI_MEMORY_CEILING_MB`."""
    res = cfg.data.get("resources") if isinstance(cfg.data.get("resources"), dict) else {}
    ci_ceiling = CI_MEMORY_CEILING_MB
    if ci_ceiling <= 0:
        return None

    raw_mem = res.get("lean_memory_mb")
    eff_mem: int | None = None
    if _is_real_int(raw_mem) and raw_mem > 0:
        eff_mem = int(raw_mem)
    elif budget is not None:
        b_mem = getattr(budget, "lean_memory_mb", None)
        if _is_real_int(b_mem) and b_mem > 0:
            eff_mem = int(b_mem)

    if eff_mem is not None and eff_mem > ci_ceiling:
        return (
            f"DOWNSTREAM_LIMIT_PARITY (lean_memory_mb={eff_mem} MB > "
            f"ci_memory_ceiling_mb={ci_ceiling} MB)"
        )
    return None


def inspect_lean_artifact(
    path: Path,
    max_bytes: int = DEFAULT_MAX_PROOF_BYTES,
    *,
    oma_dir: Path | None = None,
    cfg: FleetConfig | None = None,
    is_scratch: bool = False,
) -> dict[str, Any]:
    """Independently inspect a primary `.lean` file on disk for soundness & lint traps.

    Strips Lean `--` and nested `/- ... -/` comments before scanning tokens, checks
    UTF-8 validity and NUL bytes, checks string literals (`"`), unanchored `set_option`,
    `axiom`/`axioms`, `admit`, `sorryAx`, `native_decide`, banned meta tokens, recognizes
    `OMA.solution` / `OMA.disproof` / `theorem main`, honors `tools/large_proofs.txt`,
    and flags `DOWNSTREAM_LIMIT_PARITY` when a production file exceeds 90% of its byte limit.
    """
    st = path.stat()
    raw = path.read_bytes()
    has_nul = b"\x00" in raw
    invalid_utf8 = False
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        invalid_utf8 = True
        txt = raw.decode("utf-8", errors="replace")

    code = strip_lean_comments(txt)
    has_double_quote = '"' in code
    scan_code = _mask_lean_string_literals(code)
    sorry_count = len(re.findall(r"\bsorry\b", scan_code))
    axiom_count = len(re.findall(r"\baxioms?\b", scan_code))
    native_decide_count = len(re.findall(r"\bnative_decide\b", scan_code))
    admit_count = len(re.findall(r"\badmit\b", scan_code))
    sorry_ax_count = len(re.findall(r"\bsorryAx\b", scan_code))
    has_solution = bool(_SOLUTION_RE.search(scan_code))

    bad_set_options: list[str] = []
    legal_set_options = 0
    for m in _SET_OPTION_RE.finditer(scan_code):
        name, val, has_in = m.group(1), m.group(2), m.group(3)
        if name in _ALLOWED_SET_OPTION and val and val.isdigit() and has_in:
            legal_set_options += 1
        else:
            bad_set_options.append(m.group(0).strip())

    banned_meta = [
        label
        for label in scan_banned_lean_constructs(txt, allow_sorry=True)
        if label not in _SEPARATELY_REPORTED_BANNED
    ]
    if _DECIDE_TRUE_RE.search(scan_code):
        banned_meta.append("decide := true")
    forbidden_cmds = _FORBIDDEN_CMD_RE.findall(scan_code) if not is_scratch else []

    issues: list[str] = []
    warnings: list[str] = []

    eff_max = _effective_proof_limit_bytes(path, max_bytes, oma_dir=oma_dir, cfg=cfg)
    size_msg: str | None = None
    if cfg is not None and oma_dir is not None:
        ok_sz, sz_err = check_max_proof_bytes(cfg, oma_dir, path)
        if not ok_sz:
            size_msg = sz_err
    elif st.st_size > eff_max:
        size_msg = f"OVER_MAX_BYTES ({st.st_size / 1024:.1f} KiB > {eff_max / 1024:.1f} KiB)"
    if size_msg:
        issues.append(size_msg)

    if not is_scratch and st.st_size > int(eff_max * 0.90):
        parity_msg = (
            f"DOWNSTREAM_LIMIT_PARITY ({st.st_size / 1024:.1f} KiB > 90% of "
            f"{eff_max / 1024:.1f} KiB limit)"
        )
        warnings.append(parity_msg)

    if invalid_utf8:
        issues.append("INVALID_UTF8")
    if has_nul:
        issues.append("NUL_BYTE")
    if not is_scratch and has_double_quote:
        issues.append("DOUBLE_QUOTE")
    if axiom_count > 0:
        issues.append(f"CUSTOM_AXIOM ({axiom_count})")
    if native_decide_count > 0:
        issues.append(f"NATIVE_DECIDE ({native_decide_count})")
    if admit_count > 0:
        issues.append(f"FORBIDDEN_ADMIT ({admit_count})")
    if sorry_ax_count > 0:
        issues.append(f"FORBIDDEN_SORRYAX ({sorry_ax_count})")
    if banned_meta:
        issues.append(f"BANNED_META ({', '.join(banned_meta[:3])})")
    if forbidden_cmds:
        issues.append(f"FORBIDDEN_CMD ({forbidden_cmds[0].strip()})")
    if bad_set_options:
        issues.append(f"ILLEGAL_SET_OPTION ({len(bad_set_options)}: {bad_set_options[0]})")

    return {
        "path": str(path),
        "name": path.name,
        "bytes": st.st_size,
        "kib": round(st.st_size / 1024.0, 1),
        "lines": txt.count("\n") + 1,
        "sorry": sorry_count,
        "axiom": axiom_count,
        "native_decide": native_decide_count,
        "admit": admit_count,
        "legal_set_option": legal_set_options,
        "bad_set_option": bad_set_options,
        "has_solution": has_solution,
        "mtime_epoch": st.st_mtime,
        "issues": issues,
        "warnings": warnings,
    }


def _iter_lean_files(d: Path, *, recursive: bool) -> list[Path]:
    if not d.is_dir() or _is_link_or_junction(d):
        return []
    if not recursive:
        return [fp for fp in d.glob("*.lean") if not _is_link_or_junction(fp)]
    try:
        d_resolved = d.resolve()
    except OSError:
        return []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(d, topdown=True, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = [dn for dn in dirnames if not _is_link_or_junction(dp / dn)]
        for fn in filenames:
            if not fn.endswith(".lean"):
                continue
            fp = dp / fn
            if _is_link_or_junction(fp):
                continue
            try:
                if not fp.resolve().is_relative_to(d_resolved):
                    continue
            except OSError:
                continue
            found.append(fp)
    return found


def _run_upstream_lint_with_base(
    cfg: FleetConfig,
    oma_dir: Path,
    target_file: Path,
    *,
    lint_base: str = "",
) -> tuple[int, str]:
    """Run upstream `tools/lint.py` using a pre-resolved `OMA_LINT_BASE`."""
    import sys

    lint_py = oma_dir / "tools" / "lint.py"
    cat_json = oma_dir / "data" / "catalog.json"
    is_real_checkout = (oma_dir / ".git").exists()
    if not lint_py.is_file():
        if is_real_checkout:
            return 2, f"ERROR: tools/lint.py missing in {oma_dir}; refusing unlinted submission."
        return 0, "(tools/lint.py not present; skipped)"
    if not cat_json.is_file():
        if is_real_checkout:
            return 2, f"ERROR: data/catalog.json missing in {oma_dir}; tools/lint.py requires it."
        return 0, "(data/catalog.json not present; skipped)"

    try:
        rel = target_file.resolve().relative_to(oma_dir.resolve()).as_posix()
    except ValueError:
        rel = target_file.resolve().as_posix()

    env = cfg.resolve_elan_env()
    if lint_base:
        env["OMA_LINT_BASE"] = lint_base

    args = [sys.executable, "-I", "-X", "utf8", str(lint_py), rel, str(cat_json)]
    proc = run_managed_subprocess(args, cwd=oma_dir, env=env, timeout=120)
    out = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.timed_out:
        return 124, f"LINT_TIMEOUT: tools/lint.py exceeded 120s\n{out}".strip()
    return proc.returncode, out


def _copy_spot_info(info: dict[str, Any]) -> dict[str, Any]:
    out = dict(info)
    out["issues"] = list(info.get("issues", []))
    out["warnings"] = list(info.get("warnings", []))
    out["bad_set_option"] = list(info.get("bad_set_option", []))
    return out


def run_spot_check(cfg: FleetConfig, *, recent_minutes: int = 45, worker: str = "") -> dict[str, Any]:
    """Scan actual recent `.lean` files across workers (never trust worker summaries alone)."""
    raw_max_bytes = cfg.data.get("overseer", {}).get("max_proof_bytes", DEFAULT_MAX_PROOF_BYTES)
    max_bytes = _safe_int(raw_max_bytes, DEFAULT_MAX_PROOF_BYTES)
    if max_bytes <= 0:
        max_bytes = DEFAULT_MAX_PROOF_BYTES
    cutoff = time.time() - recent_minutes * 60.0
    workers = [normalize_worker_id(worker)] if worker else list(cfg.worker_names)

    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    lint_is_mocked = run_upstream_lint is not _ORIG_RUN_UPSTREAM_LINT
    lint_supports_base = False
    try:
        lint_supports_base = "lint_base" in inspect.signature(run_upstream_lint).parameters
    except (TypeError, ValueError):
        lint_supports_base = False
    root_lint_base: str | None = None

    findings: dict[str, list[dict[str, Any]]] = {}
    spot_warnings: list[str] = []
    flagged_total = 0
    checked_total = 0

    for w in workers:
        w_base = cfg.paths.worker_base(w)
        if _is_link_or_junction(w_base):
            continue
        w_oma = w_base / "open-math-agents"
        oma_is_link = _is_link_or_junction(w_oma)
        has_upstream_lint = (not oma_is_link) and (w_oma / "tools" / "lint.py").is_file()
        allowlist_sig = _file_stat_sig(w_oma / "tools" / "large_proofs.txt") if not oma_is_link else (False, -1, -1)
        lint_sig = (
            (_file_stat_sig(w_oma / "tools" / "lint.py"), _file_stat_sig(w_oma / "data" / "catalog.json"))
            if has_upstream_lint
            else ()
        )
        w_lint_base: str | None = None
        scan_dirs = [
            ("proofs", w_oma / "proofs", False),
            ("reductions", w_oma / "reductions", False),
            ("statements", w_oma / "statements", False),
            ("scratch", w_base / "scratch", True),
        ]
        hits: list[dict[str, Any]] = []
        for tag, d, recursive in scan_dirs:
            if tag != "scratch" and oma_is_link:
                continue
            for fp in _iter_lean_files(d, recursive=recursive):
                try:
                    if _is_link_or_junction(fp) or not fp.is_file():
                        continue
                    st = fp.stat()
                    if st.st_mtime < cutoff:
                        continue

                    need_lint = tag in ("proofs", "reductions") and has_upstream_lint
                    if need_lint and (not lint_is_mocked or lint_supports_base) and w_lint_base is None:
                        if root_lint_base is None:
                            root_lint_base = resolve_upstream_sha(cfg.paths.oma_root, git_bin=git_bin)
                        w_lint_base = root_lint_base or resolve_upstream_sha(w_oma, git_bin=git_bin)

                    cache_key = (
                        os.path.normcase(str(fp)),
                        tag,
                        st.st_size,
                        st.st_mtime_ns,
                        max_bytes,
                        allowlist_sig if tag != "scratch" else (),
                        lint_sig if need_lint else (),
                        (w_lint_base or "") if need_lint else "",
                    )
                    info: dict[str, Any] | None = None
                    if not lint_is_mocked:
                        with _CACHE_LOCK:
                            cached = _SPOT_CHECK_CACHE.get(cache_key)
                            if cached is not None:
                                info = _copy_spot_info(cached)

                    if info is None:
                        info = inspect_lean_artifact(
                            fp,
                            max_bytes=max_bytes,
                            oma_dir=w_oma if tag != "scratch" else None,
                            cfg=cfg if tag != "scratch" else None,
                            is_scratch=(tag == "scratch"),
                        )
                        info["area"] = tag
                        if tag in ("proofs", "reductions") and info["sorry"] > 0:
                            info["issues"].append(f"PROOF_HAS_SORRY ({info['sorry']})")
                        if need_lint:
                            if lint_supports_base:
                                lrc, lout = run_upstream_lint(cfg, w_oma, fp, lint_base=w_lint_base or "")
                            elif lint_is_mocked:
                                lrc, lout = run_upstream_lint(cfg, w_oma, fp)
                            else:
                                lrc, lout = _run_upstream_lint_with_base(
                                    cfg, w_oma, fp, lint_base=w_lint_base or ""
                                )
                            if lrc != 0:
                                first_line = next(
                                    (ln.strip() for ln in lout.splitlines() if ln.strip()),
                                    f"rc={lrc}",
                                )
                                info["issues"].append(f"UPSTREAM_LINT_FAIL ({first_line[:120]})")
                        if not lint_is_mocked:
                            with _CACHE_LOCK:
                                _cache_put(_SPOT_CHECK_CACHE, cache_key, _copy_spot_info(info), 1024)

                    for pw in info.get("warnings", []):
                        spot_warnings.append(f"{w}:{tag}/{info['name']}: {pw}")
                    hits.append(info)
                    checked_total += 1
                    if info["issues"]:
                        flagged_total += 1
                except OSError:
                    continue

        # Sort flagged files first, then production files ahead of scratch, then newest first
        hits.sort(
            key=lambda x: (
                0 if x["issues"] else 1,
                0 if x["area"] != "scratch" else 1,
                -x["mtime_epoch"],
            )
        )
        flagged_hits = [h for h in hits if h["issues"]]
        clean_hits = [h for h in hits if not h["issues"]]
        # Always retain all flagged files so scratch noise never hides a flagged proof
        findings[w] = flagged_hits + clean_hits[: max(0, 12 - len(flagged_hits))]

    mem_warn = _check_lean_memory_parity(cfg)
    if mem_warn:
        spot_warnings.append(mem_warn)

    return {
        "ts": utc_now_iso(),
        "recent_minutes": recent_minutes,
        "checked_files": checked_total,
        "flagged_files": flagged_total,
        "warnings": spot_warnings,
        "workers": findings,
    }


def _has_unread_race_nudge(cfg: FleetConfig, solver: str, pid: str) -> bool:
    """True if worker already has an unread External Race nudge matching exact `pid`."""
    if not pid or _maildir_has_link(cfg, solver):
        return False
    pat = re.compile(rf"External Race\)?:\s*{re.escape(pid)}(?=\s|—|--|,|;|\)|$)")
    try:
        for m in read_inbox(cfg, solver, unread_only=True):
            if str(m.get("problem") or "").strip() == pid:
                return True
            msg = str(m.get("message", ""))
            if pat.search(msg):
                return True
    except Exception:
        pass
    return False


def _is_non_claim_lock_entry(item: dict[str, Any]) -> bool:
    lp = item.get("lock_path")
    if lp is not None:
        return is_non_claim_lock_name(Path(lp).name)
    prob = str(item.get("problem") or "").strip()
    return bool(prob) and is_non_claim_lock_name(f"{prob}.lock")


def _batch_local_upstream_merged(
    cfg: FleetConfig,
    pids: list[str],
    twins_map: dict[str, set[str]],
) -> dict[str, str]:
    """Delegate batched local upstream merge checks to the shared claims helper."""
    return check_local_upstream_merged_many(cfg, pids, twins_map=twins_map)


def _check_live_races_strict(
    cfg: FleetConfig,
    problem_ids: list[str],
    twins_map: dict[str, set[str]],
    *,
    timeout: int = 10,
    use_cache: bool = True,
) -> tuple[dict[str, tuple[str, bool]], bool, str]:
    """Delegate live `/api/pending` + `/api/desk/taken` checks to the shared claims helper."""
    raw_race_map, api_ok, err_msg = check_live_race_status(
        cfg,
        problem_ids,
        timeout=timeout,
        include_desk_taken=True,
        update_cache=True,
        use_cache=use_cache,
        twins_map=twins_map,
    )
    raced: dict[str, tuple[str, bool]] = {}
    for pid, reason in raw_race_map.items():
        rlow = str(reason or "").lower()
        is_perm = bool("already on main" in rlow or "on_main" in rlow or "already merged" in rlow)
        raced[pid] = (reason, is_perm)
    return raced, api_ok, err_msg


def run_race_check(
    cfg: FleetConfig,
    *,
    auto_nudge: bool = False,
    touch_unraced: bool = False,
    check_problem_meta: bool = True,
    use_cache: bool = True,
    actor: str = "overseer",
) -> dict[str, Any]:
    """Check every active claim lock against local upstream ref, live `/api/pending` + `/api/desk/taken`, and `/api/problems`.

    Requires both race endpoints to succeed before marking locks `[CLEAN]`, refuses to touch
    already-stale locks, never permanently poisons `skip_targets.jsonl` on transient pending PRs,
    deduplicates repeated auto-nudges with exact ID boundaries, and guards ownerless locks.
    """
    locks = [lk for lk in list_active_locks(cfg) if not _is_non_claim_lock_entry(lk)]
    if not locks:
        return {
            "ts": utc_now_iso(),
            "active_locks": 0,
            "api_ok": True,
            "api_error": "",
            "raced": [],
            "unverified": [],
            "clean": [],
        }

    stale_mins = _safe_float(cfg.data.get("overseer", {}).get("claim_stale_minutes", 60), 60.0)
    twins = load_twins_map(cfg.paths.oma_root)
    lock_pids = [item["problem"] for item in locks]

    if check_local_upstream_merged is not _ORIG_CHECK_LOCAL_UPSTREAM_MERGED:
        local_hits = {}
        for pid in lock_pids:
            lr = check_local_upstream_merged(cfg, pid)
            if lr:
                local_hits[pid] = lr
    else:
        local_hits = _batch_local_upstream_merged(cfg, lock_pids, twins)

    if check_live_race_status is not _ORIG_CHECK_LIVE_RACE_STATUS:
        raw_race_map, api_ok, api_err = check_live_race_status(
            cfg,
            lock_pids,
            timeout=10,
            include_desk_taken=True,
            update_cache=True,
            use_cache=use_cache,
        )
        race_map: dict[str, tuple[str, bool]] = {
            k: (v, bool("already on main" in v or "on_main" in v or "already merged" in v))
            for k, v in raw_race_map.items()
        }
    else:
        race_map, api_ok, api_err = _check_live_races_strict(
            cfg,
            lock_pids,
            twins,
            timeout=10,
            use_cache=use_cache,
        )

    disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data.get("discovery"), dict) else {}
    allow_rse = bool(disc_cfg.get("allow_reported_solved_elsewhere", False))
    meta_cache: dict[str, dict[str, Any] | None] = {}
    rse_cache: dict[str, str | None] = {}
    backoff_active = time.time() < _read_api_backoff_until(cfg)

    raced: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    clean: list[dict[str, Any]] = []

    for item in locks:
        pid = item["problem"]
        solver = str(item.get("solver", "")).strip()
        hb_age = float(item.get("heartbeat_age_min", item["age_min"]))
        local_reason = local_hits.get(pid)
        live_hit = race_map.get(pid) if not local_reason else None
        live_reason = live_hit[0] if live_hit else None
        live_permanent = bool(live_hit[1]) if live_hit else False

        meta_reason = None
        rse_reason = None
        if not local_reason and not live_reason and api_ok and check_problem_meta and not backoff_active:
            ancs = ancestor_ids(pid)
            root_id = ancs[-1] if ancs else pid
            meta_ids = list(
                dict.fromkeys([pid, *expand_with_twins([root_id], cfg.paths.oma_root, twins_map=twins)])
            )
            for mid in meta_ids[:2]:
                if mid not in meta_cache:
                    meta_cache[mid] = fetch_problem_meta(mid, timeout=5, cfg=cfg, use_cache=use_cache)
                meta = meta_cache[mid]
                if isinstance(meta, dict):
                    is_red_prefix = is_reduction_id(mid) and mid != pid
                    if not is_red_prefix and (meta.get("solved") is True or bool(meta.get("solution"))):
                        meta_reason = f"{mid} already solved on server (/api/problems)"
                        add_raced_cache(cfg, mid, meta_reason, permanent=True)
                        break
                    if meta.get("refuted") is True:
                        meta_reason = f"{mid} already refuted on server (/api/problems)"
                        add_raced_cache(cfg, mid, meta_reason, permanent=True)
                        break
                    if meta.get("blocked") is True:
                        meta_reason = f"{mid} blocked on server (/api/problems)"
                        add_raced_cache(cfg, mid, meta_reason, permanent=True)
                        break
                    m_state = str(meta.get("state") or "").strip().lower()
                    if m_state in ("held", "flagged"):
                        meta_reason = f"{mid} {m_state} on server (/api/problems)"
                        add_raced_cache(cfg, mid, meta_reason, permanent=True)
                        break
                    if "unregistered" in meta and meta.get("unregistered") is not None:
                        meta_reason = f"{mid} unregistered on server (/api/problems)"
                        add_raced_cache(cfg, mid, meta_reason, permanent=True)
                        break
            if not meta_reason and not allow_rse and root_id:
                rse_ids = expand_with_twins([root_id], cfg.paths.oma_root, twins_map=twins)[:2]
                for rid in rse_ids:
                    if rid not in rse_cache:
                        rse_cache[rid] = check_reported_solved_elsewhere(
                            rid, timeout=4, cfg=cfg, use_cache=use_cache
                        )
                    if rse_cache[rid]:
                        rse_reason = rse_cache[rid]
                        add_raced_cache(cfg, rid, rse_reason, permanent=False)
                        record_reported_root_state(cfg, rid, "reported")
                        break

        reason = local_reason or live_reason or meta_reason or rse_reason
        is_permanent = bool(
            local_reason
            or meta_reason
            or live_permanent
            or (live_reason and ("already on main" in live_reason or "on_main" in live_reason or "already merged" in live_reason))
        )

        if reason:
            rec = {"problem": pid, "solver": solver, "reason": reason, "permanent": is_permanent}
            raced.append(rec)
            if auto_nudge:
                # Only permanently skip confirmed merged/solved/refuted/blocked targets; transient PRs stay in TTL raced_cache
                if is_permanent:
                    add_fleet_skip(cfg, pid, actor, reason, permanent=True)
                if not solver:
                    log_event(cfg, actor, "race_check_ownerless_lock", problem=pid, reason=reason)
                elif not _has_unread_race_nudge(cfg, solver, pid):
                    post_inbox_message(
                        cfg,
                        solver,
                        f"URGENT STOP (External Race): {pid} — {reason}. Release claim immediately and pivot.",
                        sender=actor,
                        severity="urgent",
                    )
        elif not api_ok:
            unverified.append(
                {
                    "problem": pid,
                    "solver": solver,
                    "age_min": item["age_min"],
                    "heartbeat_age_min": hb_age,
                    "reason": api_err or "live race API unavailable",
                }
            )
        else:
            did_touch = False
            if touch_unraced and hb_age < stale_mins:
                try:
                    if not _is_link_or_junction(item["lock_path"]):
                        os.utime(item["lock_path"], None)
                        did_touch = True
                except OSError:
                    pass
            clean.append(
                {
                    "problem": pid,
                    "solver": solver,
                    "age_min": item["age_min"],
                    "heartbeat_age_min": hb_age,
                    "touched": did_touch,
                }
            )

    log_event(
        cfg,
        actor,
        "race_check",
        active=len(locks),
        api_ok=api_ok,
        raced=len(raced),
        unverified=len(unverified),
        clean=len(clean),
    )
    return {
        "ts": utc_now_iso(),
        "active_locks": len(locks),
        "api_ok": api_ok,
        "api_error": api_err,
        "raced": raced,
        "unverified": unverified,
        "clean": clean,
    }


# ---------- Verified Solves/Hour Velocity Engine & Active-Clock Intervals ----------


def _merge_intervals(intervals: list[tuple[float, float]]) -> list[tuple[float, float]]:
    cleaned = [(float(s), float(e)) for s, e in intervals if math.isfinite(s) and math.isfinite(e) and e > s]
    if not cleaned:
        return []
    cleaned.sort(key=lambda iv: (iv[0], iv[1]))
    merged: list[tuple[float, float]] = [cleaned[0]]
    for s, e in cleaned[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            if e > pe:
                merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    return merged


def _overlap_seconds(intervals: list[tuple[float, float]], win_start: float, win_end: float) -> float:
    if win_end <= win_start or not intervals:
        return 0.0
    total = 0.0
    for s, e in intervals:
        if e <= win_start:
            continue
        if s >= win_end:
            break
        lo = s if s > win_start else win_start
        hi = e if e < win_end else win_end
        if hi > lo:
            total += hi - lo
    return total


def _rel_path_to_problem_id(rel_path: str) -> str:
    rp = (rel_path or "").strip().replace("\\", "/")
    for prefix in ("proofs/", "reductions/", "statements/"):
        if rp.startswith(prefix) and rp.endswith(".lean"):
            return clean_problem_id(rp[len(prefix) : -5])
    return clean_problem_id(rp)


def _normalize_attribution_worker(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return ""
    try:
        w = normalize_worker_id(raw, allow_empty=True)
    except ValueError:
        return ""
    if not w or w in RESERVED_WORKER_IDS or w.startswith("submitter") or w == "unknown":
        return ""
    return w


def _extract_done_file_attribution(path: Path) -> dict[str, str]:
    """Extract problem_id -> normalized worker IDs from a single `handoff/done/*.json` file."""
    mapping: dict[str, str] = {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, TypeError):
        obj = None
    m_fn = _DONE_ATTRIBUTION_WORKER_RE.search(path.name)
    fn_worker = _normalize_attribution_worker(m_fn.group(1)) if m_fn else ""
    if not isinstance(obj, dict):
        return mapping
    top_worker = _normalize_attribution_worker(obj.get("worker") or obj.get("solver")) or fn_worker
    for k in ("problem", "problem_id"):
        raw_pid = obj.get(k)
        if raw_pid and top_worker:
            pid = clean_problem_id(str(raw_pid))
            if pid:
                mapping[pid] = top_worker
    raw_items = obj.get("items")
    if isinstance(raw_items, list):
        for it in raw_items:
            if isinstance(it, dict):
                iw = _normalize_attribution_worker(it.get("solver") or it.get("worker")) or top_worker
                if not iw:
                    continue
                raw_pid = it.get("problem") or it.get("problem_id") or it.get("id")
                if raw_pid:
                    pid = clean_problem_id(str(raw_pid))
                    if pid:
                        mapping[pid] = iw
            elif it and top_worker:
                pid = clean_problem_id(str(it))
                if pid:
                    mapping[pid] = top_worker
    return mapping


def _load_handoff_worker_attribution(cfg: FleetConfig) -> dict[str, str]:
    """Map problem_id -> worker from `handoff/done/*.json` and `handoff/results.jsonl` for TSV attribution."""
    out: dict[str, str] = {}
    done_dir = cfg.paths.handoff_done
    if done_dir.is_dir() and not _is_link_or_junction(done_dir):
        seen_keys: set[str] = set()
        try:
            for p in done_dir.glob("*.json"):
                if _is_link_or_junction(p):
                    continue
                ckey = os.path.normcase(str(p))
                seen_keys.add(ckey)
                try:
                    st = p.stat()
                    sig = (st.st_size, st.st_mtime_ns)
                except OSError:
                    sig = None
                file_map: dict[str, str] | None = None
                if sig is not None:
                    with _CACHE_LOCK:
                        ent = _DONE_ATTRIBUTION_CACHE.get(ckey)
                        if ent is not None and ent[0] == sig[0] and ent[1] == sig[1]:
                            file_map = ent[2]
                if file_map is None:
                    file_map = _extract_done_file_attribution(p)
                    if sig is not None:
                        with _CACHE_LOCK:
                            _cache_put(_DONE_ATTRIBUTION_CACHE, ckey, (sig[0], sig[1], file_map), 8192)
                if file_map:
                    out.update(file_map)
        except OSError:
            pass
        done_prefix = os.path.normcase(str(done_dir)) + os.sep
        with _CACHE_LOCK:
            for stale_k in [k for k in _DONE_ATTRIBUTION_CACHE if k.startswith(done_prefix) and k not in seen_keys]:
                _DONE_ATTRIBUTION_CACHE.pop(stale_k, None)

    for obj in _read_results_cached(cfg, max_lines=10000):
        ev = str(obj.get("event") or obj.get("kind") or "")
        if ev not in ("submit_ok", "atomic_bundle_ok"):
            continue
        w = _normalize_attribution_worker(obj.get("worker"))
        if not w:
            continue
        if ev == "submit_ok":
            pid = clean_problem_id(str(obj.get("problem") or ""))
            if pid:
                out[pid] = w
        elif isinstance(obj.get("items"), list):
            for it in obj["items"]:
                pid = clean_problem_id(str(it or ""))
                if pid:
                    out[pid] = w
    return out


def _count_local_queued_events(events: list[dict[str, Any]]) -> int:
    """Count deduplicated local-queue `submit_ok`/`atomic_submit_ok` items separately from accepted solves."""
    seen_ids: set[str] = set()
    anon_count = 0
    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        if kind == "submit_ok":
            pid = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ""))
            if pid:
                seen_ids.add(pid)
            else:
                anon_count += 1
        elif kind == "atomic_submit_ok":
            raw_items = ev.get("items")
            if isinstance(raw_items, list) and raw_items:
                for it in raw_items:
                    pid = clean_problem_id(str(it or ""))
                    if pid:
                        seen_ids.add(pid)
            else:
                anon_count += max(0, _safe_int(ev.get("count", 0), 0))
    return len(seen_ids) + anon_count


def _collect_verified_solves(
    cfg: FleetConfig,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collect deduplicated verified accepted `proofs/*.lean` solves from `site.tsv` (`receipt `) and `sent.tsv`.

    Local-queue `submit_ok`/`atomic_submit_ok` events are used strictly for worker attribution,
    never counted as accepted solves, and `reductions/`/`statements/` rows are excluded.
    """
    problem_to_worker = _load_handoff_worker_attribution(cfg)

    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        if kind not in ("submit_ok", "atomic_submit_ok"):
            continue
        w = _normalize_attribution_worker(ev.get("worker"))
        if not w:
            continue
        if kind == "submit_ok":
            pid = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ""))
            if pid:
                problem_to_worker[pid] = w
        else:
            raw_items = ev.get("items")
            if isinstance(raw_items, list):
                for it in raw_items:
                    pid = clean_problem_id(str(it or ""))
                    if pid:
                        problem_to_worker[pid] = w

    verified_by_key: dict[str, dict[str, Any]] = {}
    seen_receipts: set[str] = set()
    site_accepted_ids: set[str] = set()
    site_rejected_ids: set[str] = set()

    for oma_repo in cfg.paths.all_oma_repos():
        if _is_link_or_junction(oma_repo):
            continue
        bdir = oma_repo / ".oma" / "batch"
        if not bdir.is_dir() or _is_link_or_junction(bdir):
            continue

        site_fp = bdir / "site.tsv"
        if site_fp.is_file() and not _is_link_or_junction(site_fp):
            _, _, detail_rows, rej_pids, file_mtime = _load_cached_batch_tsv(site_fp, is_site_tsv=True)
            site_rejected_ids.update(rej_pids)
            for rel_path, pid, parsed_ts, status in detail_rows:
                if not (rel_path.startswith("proofs/") and rel_path.endswith(".lean")):
                    continue
                if pid:
                    site_accepted_ids.add(pid)
                receipt_key = status
                if receipt_key in seen_receipts and (not pid or pid in verified_by_key):
                    continue
                seen_receipts.add(receipt_key)
                key = pid if pid else f"receipt:{receipt_key}"
                worker_attr = problem_to_worker.get(pid, "")
                prev = verified_by_key.get(key)
                if prev is not None:
                    prev["source"] = "site_tsv"
                    prev["receipt"] = receipt_key
                    if parsed_ts is not None:
                        prev["ts_epoch"] = parsed_ts
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                else:
                    verified_by_key[key] = {
                        "id": key,
                        "ts_epoch": parsed_ts if parsed_ts is not None else file_mtime,
                        "worker": worker_attr,
                        "source": "site_tsv",
                        "receipt": receipt_key,
                    }

        sent_fp = bdir / "sent.tsv"
        if sent_fp.is_file() and not _is_link_or_junction(sent_fp):
            _, _, detail_rows, _, file_mtime = _load_cached_batch_tsv(sent_fp, is_site_tsv=False)
            for rel_path, pid, parsed_ts, _ in detail_rows:
                if not (rel_path.startswith("proofs/") and rel_path.endswith(".lean")) or not pid:
                    continue
                worker_attr = problem_to_worker.get(pid, "")
                prev = verified_by_key.get(pid)
                if prev is not None:
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                else:
                    verified_by_key[pid] = {
                        "id": pid,
                        "ts_epoch": parsed_ts if parsed_ts is not None else file_mtime,
                        "worker": worker_attr,
                        "source": "sent_tsv",
                        "receipt": "",
                    }

    # Drop sent-only entries that were explicitly rejected in site.tsv and never accepted
    for rej_pid in site_rejected_ids:
        if rej_pid not in site_accepted_ids:
            rec = verified_by_key.get(rej_pid)
            if rec is not None and rec.get("source") == "sent_tsv":
                verified_by_key.pop(rej_pid, None)

    return list(verified_by_key.values())


def _collect_local_verified_queued(
    cfg: FleetConfig,
    events: list[dict[str, Any]],
    *,
    uploaded_ids: set[str],
) -> list[dict[str, Any]]:
    """Collect deduplicated locally verified `proofs/*.lean` sitting in `queue.tsv`/`sending.tsv` (not yet uploaded)."""
    problem_to_worker = _load_handoff_worker_attribution(cfg)
    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        if kind not in ("submit_ok", "atomic_submit_ok"):
            continue
        w = _normalize_attribution_worker(ev.get("worker"))
        if not w:
            continue
        if kind == "submit_ok":
            pid = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ""))
            if pid:
                problem_to_worker[pid] = w
        else:
            raw_items = ev.get("items")
            if isinstance(raw_items, list):
                for it in raw_items:
                    pid = clean_problem_id(str(it or ""))
                    if pid:
                        problem_to_worker[pid] = w

    queued_by_id: dict[str, dict[str, Any]] = {}
    for oma_repo in cfg.paths.all_oma_repos():
        if _is_link_or_junction(oma_repo):
            continue
        bdir = oma_repo / ".oma" / "batch"
        if not bdir.is_dir() or _is_link_or_junction(bdir):
            continue
        sub_name = oma_repo.parent.name
        for fn in ("sending.tsv", "queue.tsv"):
            fp = bdir / fn
            if not fp.is_file() or _is_link_or_junction(fp):
                continue
            _, _, detail_rows, _, file_mtime = _load_cached_batch_tsv(fp, is_site_tsv=False)
            for rel_path, pid, parsed_ts, _ in detail_rows:
                if not (rel_path.startswith("proofs/") and rel_path.endswith(".lean")) or not pid:
                    continue
                if pid in uploaded_ids:
                    continue
                ts_ep = parsed_ts if parsed_ts is not None else file_mtime
                worker_attr = problem_to_worker.get(pid, "")
                prev = queued_by_id.get(pid)
                if prev is not None:
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                    if ts_ep < float(prev["ts_epoch"]):
                        prev["ts_epoch"] = ts_ep
                else:
                    queued_by_id[pid] = {
                        "id": pid,
                        "ts_epoch": ts_ep,
                        "worker": worker_attr,
                        "source": "local_queued",
                        "submitter": sub_name,
                        "rel_path": rel_path,
                    }
    return list(queued_by_id.values())


def _collect_verified_reductions(
    cfg: FleetConfig,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collect deduplicated verified accepted `reductions/*.lean` rows from `site.tsv`/`sent.tsv` with worker attribution."""
    problem_to_worker = _load_handoff_worker_attribution(cfg)

    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        if kind not in ("handoff", "submit_ok", "atomic_handoff", "atomic_submit_ok"):
            continue
        w = _normalize_attribution_worker(ev.get("worker"))
        if not w:
            continue
        if kind in ("handoff", "submit_ok"):
            pid = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ""))
            if pid and is_reduction_id(pid):
                problem_to_worker[pid] = w
        else:
            raw_items = ev.get("items")
            if isinstance(raw_items, list):
                for it in raw_items:
                    cand = str(it.get("problem") or it.get("problem_id") or "") if isinstance(it, dict) else str(it or "")
                    pid = clean_problem_id(cand)
                    if pid and is_reduction_id(pid):
                        problem_to_worker[pid] = w

    verified_by_key: dict[str, dict[str, Any]] = {}
    seen_receipts: set[str] = set()
    site_accepted_ids: set[str] = set()
    site_rejected_ids: set[str] = set()

    for oma_repo in cfg.paths.all_oma_repos():
        if _is_link_or_junction(oma_repo):
            continue
        bdir = oma_repo / ".oma" / "batch"
        if not bdir.is_dir() or _is_link_or_junction(bdir):
            continue

        site_fp = bdir / "site.tsv"
        if site_fp.is_file() and not _is_link_or_junction(site_fp):
            _, _, detail_rows, rej_pids, file_mtime = _load_cached_batch_tsv(site_fp, is_site_tsv=True)
            site_rejected_ids.update(rej_pids)
            for rel_path, pid, parsed_ts, status in detail_rows:
                if not (rel_path.startswith("reductions/") and rel_path.endswith(".lean")):
                    continue
                if pid:
                    site_accepted_ids.add(pid)
                receipt_key = status
                if receipt_key in seen_receipts and (not pid or pid in verified_by_key):
                    continue
                seen_receipts.add(receipt_key)
                key = pid if pid else f"receipt:{receipt_key}"
                worker_attr = problem_to_worker.get(pid, "")
                prev = verified_by_key.get(key)
                if prev is not None:
                    prev["source"] = "site_tsv"
                    prev["receipt"] = receipt_key
                    if parsed_ts is not None:
                        prev["ts_epoch"] = parsed_ts
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                else:
                    verified_by_key[key] = {
                        "id": key,
                        "ts_epoch": parsed_ts if parsed_ts is not None else file_mtime,
                        "worker": worker_attr,
                        "source": "site_tsv",
                        "receipt": receipt_key,
                    }

        sent_fp = bdir / "sent.tsv"
        if sent_fp.is_file() and not _is_link_or_junction(sent_fp):
            _, _, detail_rows, _, file_mtime = _load_cached_batch_tsv(sent_fp, is_site_tsv=False)
            for rel_path, pid, parsed_ts, _ in detail_rows:
                if not (rel_path.startswith("reductions/") and rel_path.endswith(".lean")) or not pid:
                    continue
                worker_attr = problem_to_worker.get(pid, "")
                prev = verified_by_key.get(pid)
                if prev is not None:
                    if not prev["worker"] and worker_attr:
                        prev["worker"] = worker_attr
                else:
                    verified_by_key[pid] = {
                        "id": pid,
                        "ts_epoch": parsed_ts if parsed_ts is not None else file_mtime,
                        "worker": worker_attr,
                        "source": "sent_tsv",
                        "receipt": "",
                    }

    for rej_pid in site_rejected_ids:
        if rej_pid not in site_accepted_ids:
            rec = verified_by_key.get(rej_pid)
            if rec is not None and rec.get("source") == "sent_tsv":
                verified_by_key.pop(rej_pid, None)

    return list(verified_by_key.values())


def _build_halt_and_cooldown_intervals(
    cfg: FleetConfig,
    events: list[dict[str, Any]],
    state: dict[str, Any] | None,
    now: float,
) -> tuple[list[tuple[float, float]], dict[str, list[tuple[float, float]]]]:
    """Reconstruct merged fleet halt intervals (pause/external-block) and per-worker cooldown intervals."""
    fleet_raw: list[tuple[float, float]] = []
    worker_raw: dict[str, list[tuple[float, float]]] = {}

    pool_workers_map: dict[str, list[str]] = {}
    for pool in cfg.pools:
        pname = str(pool.get("name") or "").strip().lower()
        if pname:
            pool_workers_map[pname] = [
                normalize_worker_id(str(wn), allow_empty=False) for wn in pool.get("worker_names", [])
            ]

    # 1. Persisted intervals from overseer_state (survives event log rotation)
    if isinstance(state, dict):
        for iv in state.get("halted_intervals", []) or []:
            if isinstance(iv, dict):
                s = _safe_float(iv.get("start"), 0.0)
                e = _safe_float(iv.get("end"), 0.0)
                if e > s > 0.0:
                    fleet_raw.append((s, min(e, now)))
        w_map = state.get("workers")
        if isinstance(w_map, dict):
            for w_key, wst in w_map.items():
                if not isinstance(wst, dict):
                    continue
                for iv in wst.get("cooldown_intervals", []) or []:
                    if isinstance(iv, dict):
                        s = _safe_float(iv.get("start"), 0.0)
                        e = _safe_float(iv.get("end"), 0.0)
                        if e > s > 0.0:
                            worker_raw.setdefault(str(w_key), []).append((s, min(e, now)))

    # 2. Event-derived pause, external-block, and cooldown intervals
    pause_open: float | None = None
    block_open: float | None = None
    open_worker_cd: dict[str, tuple[float, float]] = {}  # w -> (start, until_epoch)
    open_pool_cd: dict[str, tuple[float, float]] = {}  # pool -> (start, until_epoch)

    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None:
            continue
        if kind == "pause":
            if pause_open is None:
                pause_open = ts_ep
        elif kind == "resume":
            if pause_open is not None and ts_ep > pause_open:
                fleet_raw.append((pause_open, min(ts_ep, now)))
            pause_open = None
        elif kind == "block_external":
            if block_open is None:
                block_open = ts_ep
        elif kind == "unblock_external":
            if block_open is not None and ts_ep > block_open:
                fleet_raw.append((block_open, min(ts_ep, now)))
            block_open = None
        elif kind == "pool_cooldown":
            scope = str(ev.get("scope") or "").strip().lower()
            until_ep = _parse_iso_epoch(ev.get("until_epoch")) or _parse_iso_epoch(ev.get("until_utc"))
            if until_ep is None or until_ep <= ts_ep:
                until_ep = ts_ep + 3600.0
            if scope == "pool":
                pname = str(ev.get("pool") or ev.get("target") or "").strip().lower()
                if pname:
                    prev = open_pool_cd.get(pname)
                    if prev is not None and ts_ep > prev[0]:
                        for wn in pool_workers_map.get(pname, []):
                            worker_raw.setdefault(wn, []).append((prev[0], min(prev[1], ts_ep, now)))
                    open_pool_cd[pname] = (ts_ep, until_ep)
            else:
                tw = _normalize_attribution_worker(ev.get("target_worker") or ev.get("target") or ev.get("worker"))
                if tw:
                    prev = open_worker_cd.get(tw)
                    if prev is not None and ts_ep > prev[0]:
                        worker_raw.setdefault(tw, []).append((prev[0], min(prev[1], ts_ep, now)))
                    open_worker_cd[tw] = (ts_ep, until_ep)
        elif kind == "pool_cooldown_expired":
            scope = str(ev.get("scope") or "").strip().lower()
            if scope == "pool":
                pname = str(ev.get("target") or ev.get("pool") or "").strip().lower()
                prev = open_pool_cd.pop(pname, None)
                if prev is not None and ts_ep > prev[0]:
                    end_t = min(prev[1], ts_ep, now)
                    for wn in pool_workers_map.get(pname, []):
                        worker_raw.setdefault(wn, []).append((prev[0], end_t))
            else:
                tw = _normalize_attribution_worker(ev.get("target") or ev.get("worker"))
                prev = open_worker_cd.pop(tw, None)
                if prev is not None and ts_ep > prev[0]:
                    worker_raw.setdefault(tw, []).append((prev[0], min(prev[1], ts_ep, now)))

    # Close any still-open event intervals conservatively against live flag/until state
    cur_halt = halt_state(cfg)
    if pause_open is not None and cur_halt["paused"] and now > pause_open:
        fleet_raw.append((pause_open, now))
    if block_open is not None and cur_halt["blocked_external"] and now > block_open:
        fleet_raw.append((block_open, now))

    for tw, (start_t, until_t) in open_worker_cd.items():
        end_t = min(until_t, now)
        if end_t > start_t:
            worker_raw.setdefault(tw, []).append((start_t, end_t))
    for pname, (start_t, until_t) in open_pool_cd.items():
        end_t = min(until_t, now)
        if end_t > start_t:
            for wn in pool_workers_map.get(pname, []):
                worker_raw.setdefault(wn, []).append((start_t, end_t))

    # 3. Live halt flags on disk (in case flag was created without a logged event)
    for flag_path in (cfg.paths.project_paused_flag, cfg.paths.paused_flag, cfg.paths.blocked_external_flag):
        if flag_path.is_file() and not _is_link_or_junction(flag_path):
            try:
                mt = flag_path.stat().st_mtime
                if now > mt:
                    fleet_raw.append((mt, now))
            except OSError:
                pass

    # 4. Live active cooldown files on disk (strictly read-only)
    active_cds = get_active_cooldowns(cfg, prune_expired=False)
    for w_id, rec in (active_cds.get("workers") or {}).items():
        set_ep = _parse_iso_epoch(rec.get("set_utc"))
        until_ep = _parse_iso_epoch(rec.get("until_epoch")) or _parse_iso_epoch(rec.get("until_utc"))
        if set_ep is not None and until_ep is not None:
            end_t = min(until_ep, now)
            if end_t > set_ep:
                worker_raw.setdefault(w_id, []).append((set_ep, end_t))
    for pname, rec in (active_cds.get("pools") or {}).items():
        set_ep = _parse_iso_epoch(rec.get("set_utc"))
        until_ep = _parse_iso_epoch(rec.get("until_epoch")) or _parse_iso_epoch(rec.get("until_utc"))
        if set_ep is not None and until_ep is not None:
            end_t = min(until_ep, now)
            if end_t > set_ep:
                for wn in pool_workers_map.get(pname, []):
                    worker_raw.setdefault(wn, []).append((set_ep, end_t))

    merged_fleet = _merge_intervals(fleet_raw)
    merged_workers: dict[str, list[tuple[float, float]]] = {}
    all_w = set(cfg.worker_names) | set(worker_raw.keys())
    for w in all_w:
        merged_workers[w] = _merge_intervals(merged_fleet + worker_raw.get(w, []))
    return merged_fleet, merged_workers


def _intersect_intervals(
    a: list[tuple[float, float]],
    b: list[tuple[float, float]],
) -> list[tuple[float, float]]:
    """Return the sorted, merged intersection of two sorted merged interval lists."""
    if not a or not b:
        return []
    out: list[tuple[float, float]] = []
    i = 0
    j = 0
    la, lb = len(a), len(b)
    while i < la and j < lb:
        s = a[i][0] if a[i][0] > b[j][0] else b[j][0]
        e = a[i][1] if a[i][1] < b[j][1] else b[j][1]
        if e > s:
            out.append((s, e))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def active_seconds_since(
    cfg: FleetConfig,
    start_epoch: float,
    *,
    now: float | None = None,
) -> float:
    """Return non-halted, non-all-pool-cooldown active seconds in `[start_epoch, now]`."""
    eff_now = _safe_float(now, 0.0) if now is not None else time.time()
    start_ep = _safe_float(start_epoch, 0.0)
    if eff_now <= 0.0 or start_ep <= 0.0 or eff_now <= start_ep:
        return 0.0

    lookback_since = min(
        max(0.0, start_ep - 3600.0),
        max(0.0, eff_now - _AUDIT_EVENTS_LOOKBACK_SEC),
    )
    events = _read_events_cached(cfg, since_epoch=lookback_since, max_lines=_AUDIT_EVENTS_MAX_LINES)
    state = _load_overseer_state(cfg)
    fleet_halts, worker_halts = _build_halt_and_cooldown_intervals(cfg, events, state, eff_now)

    cli_workers: list[str] = []
    all_workers: list[str] = []
    for pool in cfg.pools:
        h = str(pool.get("harness") or "").strip().lower()
        p_workers: list[str] = []
        for wn in pool.get("worker_names", []) or []:
            try:
                wn_norm = normalize_worker_id(str(wn), allow_empty=True)
            except ValueError:
                wn_norm = ""
            if wn_norm:
                p_workers.append(wn_norm)
        all_workers.extend(p_workers)
        if h in _CLI_POOL_HARNESSES:
            cli_workers.extend(p_workers)

    target_workers = cli_workers if cli_workers else all_workers
    inactive_ivs = fleet_halts
    if target_workers:
        common_cd: list[tuple[float, float]] | None = None
        for w in target_workers:
            w_ivs = worker_halts.get(w, fleet_halts)
            if common_cd is None:
                common_cd = list(w_ivs)
            else:
                common_cd = _intersect_intervals(common_cd, w_ivs)
            if not common_cd:
                break
        if common_cd:
            inactive_ivs = _merge_intervals(fleet_halts + common_cd)

    inactive_sec = _overlap_seconds(inactive_ivs, start_ep, eff_now)
    return max(0.0, (eff_now - start_ep) - inactive_sec)


def _rate_for_window(count: int, active_sec: float, window_sec: float) -> float:
    if count <= 0:
        return 0.0
    if active_sec <= 0.0:
        # Avoid division by zero / inf if solves occurred right on the edge of a full-window halt
        eff_hours = min(window_sec, 60.0) / 3600.0
    else:
        eff_hours = max(active_sec, 60.0) / 3600.0
    return round(count / eff_hours, 2)


def _find_unclosed_own_step_ids(
    cfg: FleetConfig,
    verified_solves: list[dict[str, Any]],
) -> set[str]:
    """Return step proof IDs whose fleet-authored parent reduction still has unproved declared hypotheses."""
    from . import profile_sync

    own_declared = profile_sync._collect_own_reduction_declared_hs(cfg)
    if not own_declared:
        return set()
    children_by_leaf = profile_sync._build_reduction_children_index(own_declared)
    proofs_dir = cfg.paths.oma_root / "proofs"
    has_proofs_dir = proofs_dir.is_dir() and not _is_link_or_junction(proofs_dir)
    proved_ids: set[str] = set()
    our_hs_by_rid: dict[str, set[str]] = {}
    for s in verified_solves:
        if not isinstance(s, dict):
            continue
        pid = clean_problem_id(str(s.get("id") or ""))
        if not pid or pid.startswith(("receipt:", "event:", "atomic:")):
            continue
        proved_ids.add(pid)
        m = profile_sync._STEP_LEAF_ID_RE.match(pid)
        if m:
            our_hs_by_rid.setdefault(m.group(1), set()).add(m.group(2))

    closed_memo: dict[str, bool | None] = {}
    unclosed_ids: set[str] = set()
    for pid in proved_ids:
        m = profile_sync._STEP_LEAF_ID_RE.match(pid)
        if not m:
            continue
        rid = m.group(1)
        if rid not in own_declared:
            continue
        closed_state = profile_sync._is_own_reduction_closed(
            rid,
            own_declared,
            proved_ids,
            proofs_dir,
            has_proofs_dir,
            closed_memo,
            set(),
            children_by_leaf,
        )
        if (closed_state is False) or (closed_state is None and len(our_hs_by_rid.get(rid, set())) == 1):
            unclosed_ids.add(pid)
    return unclosed_ids


def _worker_to_harness_map(cfg: FleetConfig) -> dict[str, str]:
    """Map normalized configured worker IDs to their lowercase harness key."""
    mapping: dict[str, str] = {}
    for pool in cfg.pools:
        hk = str(pool.get("harness") or "generic-mcp").strip().lower() or "generic-mcp"
        for wn in pool.get("worker_names", []) or []:
            wn_norm = normalize_worker_id(str(wn), allow_empty=True)
            if wn_norm:
                mapping[wn_norm] = hk
    return mapping


def compute_verified_solves_per_hour(
    cfg: FleetConfig,
    *,
    state: dict[str, Any] | None = None,
    _events: list[dict[str, Any]] | None = None,
    _now: float | None = None,
    _solves: list[dict[str, Any]] | None = None,
    _halts: tuple[list[tuple[float, float]], dict[str, list[tuple[float, float]]]] | None = None,
) -> dict[str, Any]:
    """Compute rolling 1h/4h/24h verified solves/hour normalized by active (non-halted, non-cooldown) hours.

    Counts strictly accepted `proofs/*.lean` rows from `site.tsv` (`receipt `) and `sent.tsv`,
    deduplicated by problem/receipt ID. Also reports `closing_*` (excluding step proofs under
    unclosed fleet-authored partial reductions) and `unclosed_partial_*` separately.
    """
    now = float(_now) if _now is not None else time.time()
    events = (
        _events
        if _events is not None
        else _read_events_cached(cfg, since_epoch=now - _AUDIT_EVENTS_LOOKBACK_SEC, max_lines=_AUDIT_EVENTS_MAX_LINES)
    )
    solves = _solves if _solves is not None else _collect_verified_solves(cfg, events)
    uploaded_ids = {clean_problem_id(str(s.get("id") or "")) for s in solves if str(s.get("id") or "")}
    queued_all = _collect_local_verified_queued(cfg, events, uploaded_ids=uploaded_ids)
    unclosed_step_ids = _find_unclosed_own_step_ids(cfg, [*solves, *queued_all])
    closing_solves = [s for s in solves if clean_problem_id(str(s.get("id") or "")) not in unclosed_step_ids]
    unclosed_solves = [s for s in solves if clean_problem_id(str(s.get("id") or "")) in unclosed_step_ids]
    queued_closing = [s for s in queued_all if clean_problem_id(str(s.get("id") or "")) not in unclosed_step_ids]
    from .profile_sync import is_reduction_step_id

    def _is_direct_root_solve(s: dict[str, Any]) -> bool:
        pid = clean_problem_id(str(s.get("id") or ""))
        return bool(pid) and not pid.startswith(("receipt:", "event:", "atomic:")) and not is_reduction_step_id(pid)

    fleet_direct_roots = sum(1 for s in closing_solves if _is_direct_root_solve(s))
    reductions = _collect_verified_reductions(cfg, events)
    fleet_halts, worker_halts = (
        _halts if _halts is not None else _build_halt_and_cooldown_intervals(cfg, events, state, now)
    )
    local_queued_total = _count_local_queued_events(events)

    windows: tuple[tuple[str, float], ...] = (("1h", 3600.0), ("4h", 14400.0), ("24h", 86400.0))

    # Fleet-wide counts & active hours
    fleet_counts: dict[str, int] = {}
    fleet_closing_counts: dict[str, int] = {}
    fleet_unclosed_counts: dict[str, int] = {}
    fleet_queued_counts: dict[str, int] = {}
    fleet_eff_counts: dict[str, int] = {}
    fleet_red_counts: dict[str, int] = {}
    fleet_active_hrs: dict[str, float] = {}
    fleet_rates: dict[str, float] = {}
    fleet_closing_rates: dict[str, float] = {}
    fleet_queued_rates: dict[str, float] = {}
    fleet_eff_rates: dict[str, float] = {}
    for label, w_sec in windows:
        win_start = now - w_sec
        cnt = sum(1 for s in solves if float(s["ts_epoch"]) >= win_start)
        cl_cnt = sum(1 for s in closing_solves if float(s["ts_epoch"]) >= win_start)
        un_cnt = sum(1 for s in unclosed_solves if float(s["ts_epoch"]) >= win_start)
        q_cnt = sum(1 for s in queued_closing if float(s["ts_epoch"]) >= win_start)
        eff_cnt = cl_cnt + q_cnt
        red_cnt = sum(1 for r in reductions if float(r["ts_epoch"]) >= win_start)
        halted_sec = _overlap_seconds(fleet_halts, win_start, now)
        act_sec = max(0.0, w_sec - halted_sec)
        fleet_counts[label] = cnt
        fleet_closing_counts[label] = cl_cnt
        fleet_unclosed_counts[label] = un_cnt
        fleet_queued_counts[label] = q_cnt
        fleet_eff_counts[label] = eff_cnt
        fleet_red_counts[label] = red_cnt
        fleet_active_hrs[label] = round(act_sec / 3600.0, 3)
        fleet_rates[label] = _rate_for_window(cnt, act_sec, w_sec)
        fleet_closing_rates[label] = _rate_for_window(cl_cnt, act_sec, w_sec)
        fleet_queued_rates[label] = _rate_for_window(q_cnt, act_sec, w_sec)
        fleet_eff_rates[label] = _rate_for_window(eff_cnt, act_sec, w_sec)

    # Per-worker counts & active hours
    worker_ids: list[str] = list(cfg.worker_names)
    known_w = set(worker_ids)
    for s in (*solves, *queued_closing, *reductions):
        sw = str(s.get("worker") or "")
        if sw and sw not in known_w:
            worker_ids.append(sw)
            known_w.add(sw)

    by_worker: dict[str, dict[str, Any]] = {}
    worker_active_secs: dict[str, dict[str, float]] = {}
    for w in worker_ids:
        w_solves = [s for s in solves if s.get("worker") == w]
        w_closing = [s for s in closing_solves if s.get("worker") == w]
        w_unclosed = [s for s in unclosed_solves if s.get("worker") == w]
        w_queued = [s for s in queued_closing if s.get("worker") == w]
        w_reds = [r for r in reductions if r.get("worker") == w]
        w_ivs = worker_halts.get(w, fleet_halts)
        w_counts: dict[str, int] = {}
        w_closing_counts: dict[str, int] = {}
        w_unclosed_counts: dict[str, int] = {}
        w_queued_counts: dict[str, int] = {}
        w_red_counts: dict[str, int] = {}
        w_rates: dict[str, float] = {}
        w_closing_rates: dict[str, float] = {}
        w_act_map: dict[str, float] = {}
        for label, w_sec in windows:
            win_start = now - w_sec
            cnt = sum(1 for s in w_solves if float(s["ts_epoch"]) >= win_start)
            cl_cnt = sum(1 for s in w_closing if float(s["ts_epoch"]) >= win_start)
            un_cnt = sum(1 for s in w_unclosed if float(s["ts_epoch"]) >= win_start)
            q_cnt = sum(1 for s in w_queued if float(s["ts_epoch"]) >= win_start)
            rcnt = sum(1 for r in w_reds if float(r["ts_epoch"]) >= win_start)
            halted_sec = _overlap_seconds(w_ivs, win_start, now)
            act_sec = max(0.0, w_sec - halted_sec)
            w_counts[label] = cnt
            w_closing_counts[label] = cl_cnt
            w_unclosed_counts[label] = un_cnt
            w_queued_counts[label] = q_cnt
            w_red_counts[label] = rcnt
            w_act_map[label] = act_sec
            w_rates[label] = _rate_for_window(cnt, act_sec, w_sec)
            w_closing_rates[label] = _rate_for_window(cl_cnt, act_sec, w_sec)
        worker_active_secs[w] = w_act_map
        by_worker[w] = {
            "1h": w_rates["1h"],
            "4h": w_rates["4h"],
            "24h": w_rates["24h"],
            "total": len(w_solves),
            "counts": w_counts,
            "closing_1h": w_closing_rates["1h"],
            "closing_4h": w_closing_rates["4h"],
            "closing_24h": w_closing_rates["24h"],
            "closing_total": len(w_closing),
            "direct_roots_total": sum(1 for s in w_closing if _is_direct_root_solve(s)),
            "closing_counts": w_closing_counts,
            "queued_verified_total": len(w_queued),
            "queued_verified_counts": w_queued_counts,
            "unclosed_partial_total": len(w_unclosed),
            "unclosed_partial_counts": w_unclosed_counts,
            "reductions_total": len(w_reds),
            "reductions_counts": w_red_counts,
            "active_hours": {label: round(w_act_map[label] / 3600.0, 3) for label, _ in windows},
        }

    # Per-pool counts & active hours
    by_pool: dict[str, dict[str, Any]] = {}
    for pool in cfg.pools:
        pname = str(pool.get("name") or "default").strip().lower()
        p_workers = [normalize_worker_id(str(wn), allow_empty=False) for wn in pool.get("worker_names", [])]
        p_set = set(p_workers)
        p_solves = [s for s in solves if s.get("worker") in p_set]
        p_closing = [s for s in closing_solves if s.get("worker") in p_set]
        p_unclosed = [s for s in unclosed_solves if s.get("worker") in p_set]
        p_counts: dict[str, int] = {}
        p_closing_counts: dict[str, int] = {}
        p_unclosed_counts: dict[str, int] = {}
        p_rates: dict[str, float] = {}
        p_closing_rates: dict[str, float] = {}
        for label, w_sec in windows:
            win_start = now - w_sec
            cnt = sum(1 for s in p_solves if float(s["ts_epoch"]) >= win_start)
            cl_cnt = sum(1 for s in p_closing if float(s["ts_epoch"]) >= win_start)
            un_cnt = sum(1 for s in p_unclosed if float(s["ts_epoch"]) >= win_start)
            if p_workers:
                avg_act_sec = sum(worker_active_secs.get(w, {}).get(label, w_sec) for w in p_workers) / len(p_workers)
            else:
                avg_act_sec = max(0.0, w_sec - _overlap_seconds(fleet_halts, win_start, now))
            p_counts[label] = cnt
            p_closing_counts[label] = cl_cnt
            p_unclosed_counts[label] = un_cnt
            p_rates[label] = _rate_for_window(cnt, avg_act_sec, w_sec)
            p_closing_rates[label] = _rate_for_window(cl_cnt, avg_act_sec, w_sec)
        by_pool[pname] = {
            "1h": p_rates["1h"],
            "4h": p_rates["4h"],
            "24h": p_rates["24h"],
            "total": len(p_solves),
            "counts": p_counts,
            "closing_1h": p_closing_rates["1h"],
            "closing_4h": p_closing_rates["4h"],
            "closing_24h": p_closing_rates["24h"],
            "closing_total": len(p_closing),
            "direct_roots_total": sum(1 for s in p_closing if _is_direct_root_solve(s)),
            "closing_counts": p_closing_counts,
            "unclosed_partial_total": len(p_unclosed),
            "unclosed_partial_counts": p_unclosed_counts,
            "workers": p_workers,
        }

    # Per-harness counts & active hours (aggregating pools that share a harness)
    by_harness_workers: dict[str, list[str]] = {}
    for pool in cfg.pools:
        hk = str(pool.get("harness") or "generic-mcp").strip().lower() or "generic-mcp"
        bucket = by_harness_workers.setdefault(hk, [])
        seen_bw = set(bucket)
        for wn in pool.get("worker_names", []) or []:
            wn_norm = normalize_worker_id(str(wn), allow_empty=True)
            if wn_norm and wn_norm not in seen_bw:
                bucket.append(wn_norm)
                seen_bw.add(wn_norm)
    by_harness: dict[str, dict[str, Any]] = {}
    for hk, h_workers in by_harness_workers.items():
        h_set = set(h_workers)
        h_solves = [s for s in solves if s.get("worker") in h_set]
        h_closing = [s for s in closing_solves if s.get("worker") in h_set]
        h_unclosed = [s for s in unclosed_solves if s.get("worker") in h_set]
        h_queued = [s for s in queued_closing if s.get("worker") in h_set]
        h_direct_roots = sum(1 for s in h_closing if _is_direct_root_solve(s))
        h_counts: dict[str, int] = {}
        h_closing_counts: dict[str, int] = {}
        h_unclosed_counts: dict[str, int] = {}
        h_queued_counts: dict[str, int] = {}
        h_rates: dict[str, float] = {}
        h_closing_rates: dict[str, float] = {}
        h_queued_rates: dict[str, float] = {}
        h_eff_rates: dict[str, float] = {}
        for label, w_sec in windows:
            win_start = now - w_sec
            cnt = sum(1 for s in h_solves if float(s["ts_epoch"]) >= win_start)
            cl_cnt = sum(1 for s in h_closing if float(s["ts_epoch"]) >= win_start)
            un_cnt = sum(1 for s in h_unclosed if float(s["ts_epoch"]) >= win_start)
            q_cnt = sum(1 for s in h_queued if float(s["ts_epoch"]) >= win_start)
            if h_workers:
                avg_act_sec = sum(worker_active_secs.get(w, {}).get(label, w_sec) for w in h_workers) / len(h_workers)
            else:
                avg_act_sec = max(0.0, w_sec - _overlap_seconds(fleet_halts, win_start, now))
            h_counts[label] = cnt
            h_closing_counts[label] = cl_cnt
            h_unclosed_counts[label] = un_cnt
            h_queued_counts[label] = q_cnt
            h_rates[label] = _rate_for_window(cnt, avg_act_sec, w_sec)
            h_closing_rates[label] = _rate_for_window(cl_cnt, avg_act_sec, w_sec)
            h_queued_rates[label] = _rate_for_window(q_cnt, avg_act_sec, w_sec)
            h_eff_rates[label] = _rate_for_window(cl_cnt + q_cnt, avg_act_sec, w_sec)
        by_harness[hk] = {
            "1h": h_rates["1h"],
            "4h": h_rates["4h"],
            "24h": h_rates["24h"],
            "total": len(h_solves),
            "counts": h_counts,
            "closing_1h": h_closing_rates["1h"],
            "closing_4h": h_closing_rates["4h"],
            "closing_24h": h_closing_rates["24h"],
            "closing_total": len(h_closing),
            "direct_roots_total": h_direct_roots,
            "closed_steps_total": len(h_closing) - h_direct_roots,
            "closing_counts": h_closing_counts,
            "queued_verified_total": len(h_queued),
            "queued_verified_counts": h_queued_counts,
            "queued_verified_1h": h_queued_rates["1h"],
            "queued_verified_4h": h_queued_rates["4h"],
            "queued_verified_24h": h_queued_rates["24h"],
            "effective_closing_total": len(h_closing) + len(h_queued),
            "effective_closing_1h": h_eff_rates["1h"],
            "effective_closing_4h": h_eff_rates["4h"],
            "effective_closing_24h": h_eff_rates["24h"],
            "unclosed_partial_total": len(h_unclosed),
            "unclosed_partial_counts": h_unclosed_counts,
            "workers": h_workers,
        }

    return {
        "metric": "verified_solves_per_hour",
        "fleet": {
            "1h": fleet_rates["1h"],
            "4h": fleet_rates["4h"],
            "24h": fleet_rates["24h"],
            "total_verified": len(solves),
            "closing_1h": fleet_closing_rates["1h"],
            "closing_4h": fleet_closing_rates["4h"],
            "closing_24h": fleet_closing_rates["24h"],
            "closing_total": len(closing_solves),
            "direct_roots_total": fleet_direct_roots,
            "closed_steps_total": len(closing_solves) - fleet_direct_roots,
            "closing_counts": fleet_closing_counts,
            "queued_verified_total": len(queued_closing),
            "queued_verified_counts": fleet_queued_counts,
            "queued_verified_1h": fleet_queued_rates["1h"],
            "queued_verified_4h": fleet_queued_rates["4h"],
            "queued_verified_24h": fleet_queued_rates["24h"],
            "effective_closing_total": len(closing_solves) + len(queued_closing),
            "effective_closing_counts": fleet_eff_counts,
            "effective_closing_1h": fleet_eff_rates["1h"],
            "effective_closing_4h": fleet_eff_rates["4h"],
            "effective_closing_24h": fleet_eff_rates["24h"],
            "unclosed_partial_total": len(unclosed_solves),
            "unclosed_partial_counts": fleet_unclosed_counts,
            "total_reductions": len(reductions),
            "reductions_counts": fleet_red_counts,
            "reductions_1h": fleet_red_counts["1h"],
            "reductions_4h": fleet_red_counts["4h"],
            "reductions_24h": fleet_red_counts["24h"],
            "local_queued_total": local_queued_total,
            "counts": fleet_counts,
            "active_hours": fleet_active_hrs,
        },
        "by_worker": by_worker,
        "by_pool": by_pool,
        "by_harness": by_harness,
    }


# ---------- Persistent Cross-Window Overseer State & Disk Scans ----------


def _default_overseer_state() -> dict[str, Any]:
    return {
        "schema_version": _STATE_SCHEMA_VERSION,
        "last_tick_epoch": 0.0,
        "last_tick_utc": "",
        "was_halted": False,
        "was_all_cli_stopped": False,
        "fleet_active_seconds_since_solve": 0.0,
        "last_verified_total": 0,
        "last_step_back_solves": 0,
        "last_step_back_utc": "",
        "last_step_back_epoch": 0.0,
        "last_step_back_bundles": 0,
        "last_step_back_rescues": 0,
        "bundles_completed_total": 0,
        "rescues_created_total": 0,
        "halted_intervals": [],
        "workers": {},
    }


def _load_overseer_state(cfg: FleetConfig) -> dict[str, Any]:
    """Read `claims/overseer_state.json` safely without creating files."""
    base = _default_overseer_state()
    sf = cfg.paths.overseer_state_file
    if _is_link_or_junction(sf) or not sf.is_file():
        return base
    try:
        raw = _loads_strict_json(sf.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return base
    if not isinstance(raw, dict):
        return base

    out = dict(base)
    out["last_tick_epoch"] = max(0.0, _safe_float(raw.get("last_tick_epoch"), 0.0))
    out["last_tick_utc"] = str(raw.get("last_tick_utc") or "")
    out["was_halted"] = bool(raw.get("was_halted", False))
    out["was_all_cli_stopped"] = bool(raw.get("was_all_cli_stopped", False))
    out["fleet_active_seconds_since_solve"] = max(
        0.0, _safe_float(raw.get("fleet_active_seconds_since_solve"), 0.0)
    )
    out["last_verified_total"] = max(0, _safe_int(raw.get("last_verified_total"), 0))
    out["last_step_back_solves"] = max(0, _safe_int(raw.get("last_step_back_solves"), 0))
    out["last_step_back_utc"] = str(raw.get("last_step_back_utc") or "")
    out["last_step_back_epoch"] = max(0.0, _safe_float(raw.get("last_step_back_epoch"), 0.0))
    out["last_step_back_bundles"] = max(0, _safe_int(raw.get("last_step_back_bundles"), 0))
    out["last_step_back_rescues"] = max(0, _safe_int(raw.get("last_step_back_rescues"), 0))
    out["bundles_completed_total"] = max(0, _safe_int(raw.get("bundles_completed_total"), 0))
    out["rescues_created_total"] = max(0, _safe_int(raw.get("rescues_created_total"), 0))
    raw_ivs = raw.get("halted_intervals")
    if isinstance(raw_ivs, list):
        out["halted_intervals"] = [iv for iv in raw_ivs if isinstance(iv, dict)]
    raw_workers = raw.get("workers")
    if isinstance(raw_workers, dict):
        out["workers"] = {
            str(k): dict(v) for k, v in raw_workers.items() if isinstance(v, dict)
        }
    return out


def _save_overseer_state(cfg: FleetConfig, state: dict[str, Any]) -> None:
    sf = cfg.paths.overseer_state_file
    if cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir):
        return
    if sf.exists() and _is_link_or_junction(sf):
        return
    try:
        atomic_write_text(sf, json.dumps(state, indent=2, allow_nan=False) + "\n")
    except OSError:
        pass


def get_critic_counters(
    cfg: FleetConfig,
    *,
    live_bundles: int | None = None,
    live_rescues: int | None = None,
) -> dict[str, int]:
    """Read persistent monotonic Critic counters floored against acked watermarks and live counts."""
    st = _load_overseer_state(cfg)
    stored_bundles = max(0, _safe_int(st.get("bundles_completed_total"), 0))
    stored_rescues = max(0, _safe_int(st.get("rescues_created_total"), 0))
    last_sb_b = max(0, _safe_int(st.get("last_step_back_bundles"), 0))
    last_sb_r = max(0, _safe_int(st.get("last_step_back_rescues"), 0))
    live_b = max(0, _safe_int(live_bundles, 0)) if live_bundles is not None else 0
    live_r = max(0, _safe_int(live_rescues, 0)) if live_rescues is not None else 0
    return {
        "bundles_completed_total": max(stored_bundles, last_sb_b, live_b),
        "rescues_created_total": max(stored_rescues, last_sb_r, live_r),
    }


def increment_critic_counters(
    cfg: FleetConfig,
    *,
    bundles_delta: int = 0,
    rescues_delta: int = 0,
    min_bundles_total: int | None = None,
    min_rescues_total: int | None = None,
) -> dict[str, Any]:
    """Atomically advance monotonic Critic counters in `overseer_state.json` under its file lock (fail-soft)."""
    b_delta = max(0, _safe_int(bundles_delta, 0))
    r_delta = max(0, _safe_int(rescues_delta, 0))
    min_b = max(0, _safe_int(min_bundles_total, 0)) if min_bundles_total is not None else 0
    min_r = max(0, _safe_int(min_rescues_total, 0)) if min_rescues_total is not None else 0

    def _fail_soft(err: str) -> dict[str, Any]:
        cur = get_critic_counters(cfg, live_bundles=min_b, live_rescues=min_r)
        return {
            "ok": False,
            "error": err,
            "bundles_completed_total": cur["bundles_completed_total"],
            "rescues_created_total": cur["rescues_created_total"],
        }

    sf = cfg.paths.overseer_state_file
    lock_path = _state_lock_path(cfg)
    if cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir):
        return _fail_soft("symlink_claims_dir")
    if _is_link_or_junction(lock_path) or (sf.exists() and _is_link_or_junction(sf)):
        return _fail_soft("symlink_state_file")

    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        if _is_link_or_junction(cfg.paths.claims_dir) or _is_link_or_junction(lock_path):
            return _fail_soft("symlink_claims_dir")
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock:
                return _fail_soft("lock_timeout")
            st = _load_overseer_state(cfg)
            prev_b = max(0, _safe_int(st.get("bundles_completed_total"), 0))
            prev_r = max(0, _safe_int(st.get("rescues_created_total"), 0))
            last_sb_b = max(0, _safe_int(st.get("last_step_back_bundles"), 0))
            last_sb_r = max(0, _safe_int(st.get("last_step_back_rescues"), 0))
            new_b = max(prev_b, last_sb_b, min_b) + b_delta
            new_r = max(prev_r, last_sb_r, min_r) + r_delta
            if new_b != prev_b or new_r != prev_r or not sf.is_file():
                st["bundles_completed_total"] = new_b
                st["rescues_created_total"] = new_r
                if sf.exists() and _is_link_or_junction(sf):
                    return _fail_soft("symlink_state_file")
                atomic_write_text(sf, json.dumps(st, indent=2, allow_nan=False) + "\n")
            return {
                "ok": True,
                "bundles_completed_total": new_b,
                "rescues_created_total": new_r,
            }
    except OSError:
        return _fail_soft("io_error")


def ack_step_back(
    cfg: FleetConfig,
    *,
    bundles_total: int | None = None,
    rescues_created_total: int | None = None,
) -> dict[str, Any]:
    """Acknowledge a completed systemic step-back review at the current verified/bundle totals."""
    init_state = _load_overseer_state(cfg)
    velocity = compute_verified_solves_per_hour(cfg, state=init_state)
    total_verified = int(velocity["fleet"]["total_verified"])
    ov = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    default_step_back = max(20, len(cfg.worker_names) * 5)
    every_n = max(1, _safe_int(ov.get("step_back_every_n_solves", default_step_back), default_step_back))
    acked_utc = utc_now_iso()
    acked_epoch = round(time.time(), 2)
    if bundles_total is None or rescues_created_total is None:
        from . import step_back_critic

        tb, tr = step_back_critic._count_totals(cfg)
        counters = get_critic_counters(cfg, live_bundles=tb, live_rescues=tr)
        if bundles_total is None:
            bundles_total = counters["bundles_completed_total"]
        if rescues_created_total is None:
            rescues_created_total = counters["rescues_created_total"]

    if cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError("Refusing to write overseer state through symlink/junction claims dir.")
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    lock_path = _state_lock_path(cfg)
    if _is_link_or_junction(lock_path):
        raise ValueError("Refusing to lock overseer state through symlink/junction.")

    with file_lock(lock_path, timeout_sec=10.0) as have_lock:
        if not have_lock:
            cur_sb = int(init_state.get("last_step_back_solves", 0))
            return {
                "ok": False,
                "error": "lock_timeout",
                "last_step_back_solves": cur_sb,
                "acked_utc": "",
                "step_back_every_n_solves": every_n,
                "next_due_at_solves": cur_sb + every_n,
            }
        state = _load_overseer_state(cfg)
        new_bundles_total = max(int(state.get("last_step_back_bundles", 0)), int(bundles_total))
        new_rescues_total = max(int(state.get("last_step_back_rescues", 0)), int(rescues_created_total))
        prev_b = max(0, _safe_int(state.get("bundles_completed_total"), 0))
        prev_r = max(0, _safe_int(state.get("rescues_created_total"), 0))
        state["last_step_back_solves"] = max(int(state.get("last_step_back_solves", 0)), total_verified)
        state["last_step_back_utc"] = acked_utc
        state["last_step_back_epoch"] = max(float(state.get("last_step_back_epoch", 0.0)), acked_epoch)
        state["last_step_back_bundles"] = new_bundles_total
        state["last_step_back_rescues"] = new_rescues_total
        state["bundles_completed_total"] = max(prev_b, new_bundles_total)
        state["rescues_created_total"] = max(prev_r, new_rescues_total)
        state["last_verified_total"] = max(int(state.get("last_verified_total", 0)), total_verified)
        _save_overseer_state(cfg, state)
        saved_sb = int(state["last_step_back_solves"])

    log_event(
        cfg,
        "overseer",
        "step_back_acked",
        touch_hb=False,
        total_verified=total_verified,
        next_due_at_solves=saved_sb + every_n,
    )
    return {
        "ok": True,
        "last_step_back_solves": saved_sb,
        "acked_utc": acked_utc,
        "step_back_every_n_solves": every_n,
        "next_due_at_solves": saved_sb + every_n,
    }


def _extract_rerun_stem(filename: str) -> str | None:
    """Extract normalized base stem from a versioned scratch probe filename, or None if not versioned."""
    stem = Path(filename).stem
    if not stem or _REDUCTION_LEAF_RE.search(stem):
        return None
    m = _VERSIONED_SEP_RE.match(stem)
    if m:
        base = m.group(1).rstrip("._-").lower()
        return base if len(base) >= 2 else None
    m2 = _VERSIONED_COMPACT_RE.match(stem)
    if m2:
        base = m2.group(1).rstrip("._-").lower()
        if len(base) >= 2 and not re.search(r"\.[hr]$", base):
            return base
    return None


def _scan_worker_disk_activity(
    cfg: FleetConfig,
    worker: str,
    *,
    since_epoch: float,
    cutoff_48h: float,
    max_proof_bytes: int,
) -> dict[str, Any]:
    """Inspect a worker's production Lean files, scratch directory, and script writes safely (read-only)."""
    w_base = cfg.paths.worker_base(worker)
    w_oma = w_base / "open-math-agents"
    w_scratch = w_base / "scratch"

    prod_records: list[tuple[str, int, int, float, Path]] = []  # (rel, size, mtime_ns, mtime, path)
    recent_prod_lean_writes = 0
    latest_prod_lean_mtime = 0.0
    parity_prod_files: list[tuple[str, int, int]] = []
    allowlist: set[str] | None = None
    parity_threshold_base = int(max_proof_bytes * 0.90)

    for area in ("proofs", "reductions"):
        d = w_oma / area
        for fp in _iter_lean_files(d, recursive=False):
            try:
                if not fp.is_file():
                    continue
                st = fp.stat()
                rel = f"{area}/{fp.name}"
                prod_records.append((rel, st.st_size, st.st_mtime_ns, st.st_mtime, fp))
                if st.st_mtime > latest_prod_lean_mtime:
                    latest_prod_lean_mtime = st.st_mtime
                if st.st_mtime >= since_epoch:
                    recent_prod_lean_writes += 1
                    if st.st_size > parity_threshold_base:
                        if allowlist is None:
                            allowlist = _load_large_proof_allowlist_set(w_oma)
                        eff_max = _effective_proof_limit_bytes(
                            fp, max_proof_bytes, oma_dir=w_oma, cfg=cfg, allowlist=allowlist
                        )
                        if st.st_size > int(eff_max * 0.90):
                            parity_prod_files.append((rel, st.st_size, eff_max))
            except OSError:
                continue

    prod_records.sort(key=lambda r: r[0])
    if prod_records:
        h = hashlib.sha256()
        hash_contents = len(prod_records) <= 64
        for rel, sz, mt_ns, _, fp in prod_records:
            h.update(f"{rel}:{sz}:{mt_ns}\n".encode("utf-8"))
            if hash_contents and sz <= _LARGE_PROOF_MAX_BYTES:
                digest = _hash_lean_file_cached(fp, sz, mt_ns)
                if digest is not None:
                    h.update(digest)
        prod_code_hash = h.hexdigest()[:24]
    else:
        prod_code_hash = ""

    recent_other_prod_writes = 0
    for fp in _iter_lean_files(w_oma / "statements", recursive=False):
        try:
            if fp.is_file() and fp.stat().st_mtime >= since_epoch:
                recent_other_prod_writes += 1
        except OSError:
            continue

    recent_meta_writes = 0
    oversized_scratch: list[tuple[str, int]] = []
    rerun_groups: dict[str, dict[str, Any]] = {}

    if w_scratch.is_dir() and not _is_link_or_junction(w_scratch):
        for dirpath, dirnames, filenames in os.walk(w_scratch, topdown=True, followlinks=False):
            dp = Path(dirpath)
            dirnames[:] = [
                dn
                for dn in dirnames
                if dn != "__pycache__" and not _is_link_or_junction(dp / dn)
            ]
            for fn in filenames:
                if fn.endswith(".pyc"):
                    continue
                fp = dp / fn
                if _is_link_or_junction(fp):
                    continue
                try:
                    st = fp.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                except OSError:
                    continue
                if st.st_mtime >= since_epoch and not fn.endswith((".brief.txt", ".skeleton.txt")):
                    recent_meta_writes += 1
                if fn.endswith(".lean") and st.st_size > max_proof_bytes:
                    oversized_scratch.append((fn, st.st_size))
                if st.st_mtime >= cutoff_48h:
                    stem = _extract_rerun_stem(fn)
                    if stem:
                        grp = rerun_groups.get(stem)
                        if grp is None:
                            rerun_groups[stem] = {
                                "count": 1,
                                "earliest_mtime": st.st_mtime,
                                "latest_mtime": st.st_mtime,
                            }
                        else:
                            grp["count"] += 1
                            if st.st_mtime < grp["earliest_mtime"]:
                                grp["earliest_mtime"] = st.st_mtime
                            if st.st_mtime > grp["latest_mtime"]:
                                grp["latest_mtime"] = st.st_mtime

    # Also count recent script writes directly inside worker_base or worker_base/scripts
    for script_dir in (w_base, w_base / "scripts"):
        if not script_dir.is_dir() or _is_link_or_junction(script_dir):
            continue
        try:
            for child in script_dir.iterdir():
                if _is_link_or_junction(child) or not child.is_file():
                    continue
                if child.suffix.lower() not in _SCRIPT_SUFFIXES:
                    continue
                try:
                    if child.stat().st_mtime >= since_epoch:
                        recent_meta_writes += 1
                except OSError:
                    continue
        except OSError:
            continue

    oversized_scratch.sort(key=lambda item: (-item[1], item[0]))
    parity_prod_files.sort(key=lambda item: (-item[1], item[0]))

    return {
        "prod_code_hash": prod_code_hash,
        "latest_prod_lean_mtime": latest_prod_lean_mtime,
        "recent_prod_lean_writes": recent_prod_lean_writes,
        "recent_other_prod_writes": recent_other_prod_writes,
        "recent_meta_writes": recent_meta_writes,
        "oversized_scratch": oversized_scratch,
        "rerun_groups": rerun_groups,
        "parity_prod_files": parity_prod_files,
    }


def _extract_slot_worker(label: str, known_workers: set[str]) -> str:
    """Resolve worker ID from a CompileSlotGate slot label (e.g., 'compile:a', 'stage:solver-b')."""
    raw = str(label or "").strip().lower()
    if not raw:
        return ""
    if ":" in raw:
        prefix, rest = raw.split(":", 1)
        if prefix in ("compile", "stage", "lean", "worker", "solver", "fc-build"):
            cand = _normalize_attribution_worker(rest)
            if cand:
                return cand
        if prefix == "verify" and rest.startswith("atomic-"):
            cand = _normalize_attribution_worker(rest[len("atomic-") :])
            if cand:
                return cand
    cand = _normalize_attribution_worker(raw)
    if cand and cand in known_workers:
        return cand
    return ""


# ---------- Submitter, Refresher, Lock & Compile-Gate Summaries ----------


def _find_stale_git_and_batch_locks(cfg: FleetConfig) -> list[str]:
    stale: list[str] = []
    now = time.time()
    seen_git_locks: set[Path] = set()
    try:
        bound_res: Path | None = cfg.paths.root.resolve()
    except (OSError, RuntimeError):
        bound_res = None

    for oma_repo in cfg.paths.all_oma_repos():
        if _is_link_or_junction(oma_repo):
            continue
        gdir = resolve_git_dir_confined(oma_repo, boundary_root=cfg.paths.root)
        if gdir is not None:
            cdir = _resolve_git_common_dir_confined(gdir, boundary_root=cfg.paths.root)
            targets: list[tuple[Path, tuple[str, ...], bool]] = []
            if cdir is not None and cdir != gdir:
                targets.append((gdir, _WORKTREE_GIT_LOCK_RELS, False))
                targets.append((cdir, _SHARED_GIT_LOCK_RELS, True))
            else:
                targets.append((gdir, _STATIC_GIT_LOCK_RELS, True))
            for base_dir, rels, include_trees in targets:
                try:
                    base_res = base_dir.resolve()
                except (OSError, RuntimeError):
                    continue
                for lf in _collect_confined_git_lock_files(
                    base_dir,
                    static_rels=rels,
                    include_ref_trees=include_trees,
                    bound_res=bound_res,
                ):
                    try:
                        lf_res = lf.resolve()
                    except (OSError, RuntimeError):
                        continue
                    if lf_res in seen_git_locks:
                        continue
                    seen_git_locks.add(lf_res)
                    try:
                        if (now - os.lstat(lf).st_mtime) > 120.0:
                            rel_lbl = lf_res.relative_to(base_res).as_posix()
                            stale.append(rel_lbl if base_dir == cdir or oma_repo == cfg.paths.oma_root else f"{oma_repo.parent.name}:{rel_lbl}")
                    except OSError:
                        pass

        bdir = oma_repo / ".oma" / "batch"
        if _is_link_or_junction(bdir):
            continue
        for lname in ("lock", "send.lock"):
            ldir = bdir / lname
            if not _is_link_or_junction(ldir) and ldir.is_dir() and not _oma_batch_lock_is_live(ldir):
                stale.append(f"{oma_repo.parent.name}/.oma/batch/{lname}")
    return stale


def _count_consecutive_send_failures(cfg: FleetConfig) -> int:
    send_rows = [
        obj
        for obj in _read_results_cached(cfg, max_lines=50)
        if (obj.get("event") or obj.get("kind")) == "send"
    ]
    streak = 0
    for row in reversed(send_rows):
        if _safe_int(row.get("rc", 0), 0) != 0:
            streak += 1
        else:
            break
    return streak


def _refresher_summary(
    cfg: FleetConfig,
    *,
    claimed_pids: set[str] | None = None,
) -> dict[str, Any]:
    now = time.time()
    claimed = claimed_pids or set()
    hb_file = cfg.paths.heartbeats_dir / "refresher.json"
    hb_age: float | None = None
    last_error = ""
    if not _is_link_or_junction(cfg.paths.heartbeats_dir) and not _is_link_or_junction(hb_file) and hb_file.is_file():
        try:
            hb = _loads_strict_json(hb_file.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(hb, dict):
                raise ValueError("heartbeat is not a dict")
            hb_age = round(max(0.0, now - float(hb.get("ts_epoch", hb_file.stat().st_mtime))), 1)
            last_error = str(hb.get("last_error", ""))
        except Exception:
            try:
                hb_age = round(max(0.0, now - hb_file.stat().st_mtime), 1)
            except OSError:
                pass

    queues: dict[str, Any] = {}
    has_valid_queue = False
    unclaimed_targets: set[str] = set()
    for key, qp in (("tree", cfg.paths.tree_queue), ("root", cfg.paths.root_queue)):
        if _is_link_or_junction(qp) or not qp.is_file():
            queues[f"{key}_age_sec"] = None
            queues[f"{key}_corrupt"] = False
            continue
        try:
            data = _loads_strict_json(qp.read_text(encoding="utf-8"))
            ts_ep = (
                float(data.get("refreshed_epoch", qp.stat().st_mtime))
                if isinstance(data, dict)
                else qp.stat().st_mtime
            )
            is_corrupt = not isinstance(data, dict) or not isinstance(data.get("items"), list)
            queues[f"{key}_age_sec"] = round(max(0.0, now - ts_ep), 1)
            queues[f"{key}_corrupt"] = is_corrupt
            if not is_corrupt:
                has_valid_queue = True
                for item in data["items"]:
                    if isinstance(item, str):
                        tid = clean_problem_id(item)
                        if tid and tid not in claimed:
                            unclaimed_targets.add(tid)
                    elif isinstance(item, dict):
                        tlist = item.get("targets")
                        if key == "tree" and isinstance(tlist, list) and tlist:
                            for t in tlist:
                                tid = clean_problem_id(str(t or ""))
                                if tid and tid not in claimed:
                                    unclaimed_targets.add(tid)
                        else:
                            tid = clean_problem_id(
                                str(item.get("target") or item.get("id") or item.get("rid") or "")
                            )
                            if tid and tid not in claimed:
                                unclaimed_targets.add(tid)
        except Exception:
            queues[f"{key}_age_sec"] = None
            queues[f"{key}_corrupt"] = True

    return {
        "heartbeat_age_sec": hb_age,
        "last_error": last_error,
        "has_queue_files": has_valid_queue,
        "unclaimed_items": len(unclaimed_targets) if has_valid_queue else None,
        **queues,
    }


def _count_done_proof_items(path: Path) -> int:
    try:
        jobj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return 1
    if not isinstance(jobj, dict):
        return 1
    count = 0
    jitems = jobj.get("items")
    if isinstance(jitems, list) and jitems:
        for raw_it in jitems:
            if isinstance(raw_it, dict):
                ik = str(raw_it.get("kind") or "proof").strip().lower()
                ir = str(raw_it.get("rel_path") or raw_it.get("path") or "").replace("\\", "/").lower()
                ip = clean_problem_id(str(raw_it.get("problem") or raw_it.get("problem_id") or ""))
                if ik == "reduction" or ir.startswith("reductions/") or "/reductions/" in ir:
                    continue
                if ip and not is_reduction_id(ip):
                    count += 1
            else:
                rs = str(raw_it or "").strip()
                rlow = rs.replace("\\", "/").lower()
                if rlow.startswith("reductions/") or "/reductions/" in rlow:
                    continue
                cp = clean_problem_id(rs)
                if cp and not is_reduction_id(cp):
                    count += 1
    else:
        tk = str(jobj.get("kind") or "").strip().lower()
        tr = str(jobj.get("rel_path") or jobj.get("proof_stage") or jobj.get("path") or "").replace("\\", "/").lower()
        tp = clean_problem_id(str(jobj.get("problem") or jobj.get("problem_id") or jobj.get("id") or ""))
        if tk != "reduction" and not tr.startswith("reductions/") and "/reductions/" not in tr and tp and not is_reduction_id(tp):
            count += 1
    return count


def _submitter_summary(cfg: FleetConfig) -> dict[str, Any]:
    """Summarize handoff directories and batch TSV queues.

    `handoff.done_proofs` (aliased as `handoff.done_queued_proofs`) counts queued proof
    records under `handoff/done/`, not verified `site.tsv`/`sent.tsv` receipts.
    """
    counts: dict[str, Any] = {}
    done_proofs = 0
    w_to_h = _worker_to_harness_map(cfg)
    by_harness_ho: dict[str, dict[str, int]] = {}
    for pool in cfg.pools:
        hk = str(pool.get("harness") or "generic-mcp").strip().lower() or "generic-mcp"
        by_harness_ho.setdefault(
            hk,
            {"done": 0, "done_proofs": 0, "pending": 0, "processing": 0, "raced": 0, "failed": 0},
        )
    now = time.time()
    oldest_pending_sec = 0.0
    oldest_actionable_pending_sec = 0.0
    oldest_processing_sec = 0.0
    failed_recent_1h = 0
    active_proc_roots: set[str] = set()
    seen_done_keys: set[str] = set()

    def _handoff_roots(path: Path, meta_obj: dict[str, Any] | None) -> set[str]:
        roots: set[str] = set()
        raw_ids: list[str] = []
        if isinstance(meta_obj, dict):
            for k in ("problem_id", "problem"):
                if meta_obj.get(k):
                    raw_ids.append(str(meta_obj[k]))
            if isinstance(meta_obj.get("items"), list):
                for it in meta_obj["items"]:
                    if isinstance(it, dict):
                        for k in ("problem_id", "id", "problem"):
                            if it.get(k):
                                raw_ids.append(str(it[k]))
        if not raw_ids:
            m_fn = re.search(r"_solver-[A-Za-z0-9-]+_(.+?)(?:__atomic)?\.json$", path.name)
            if m_fn:
                raw_ids.append(m_fn.group(1))
        for rid in raw_ids:
            cid = clean_problem_id(rid)
            if not cid:
                continue
            ancs = ancestor_ids(cid)
            roots.add(ancs[-1] if ancs else cid)
        return roots

    # Scan processing before pending so chained same-root atomic bundles are excluded from actionable age.
    for name, d in (
        ("processing", cfg.paths.handoff_processing),
        ("pending", cfg.paths.handoff_pending),
        ("done", cfg.paths.handoff_done),
        ("raced", cfg.paths.handoff_raced),
        ("failed", cfg.paths.handoff_failed),
    ):
        n = 0
        if d.is_dir() and not _is_link_or_junction(d):
            try:
                for p in d.glob("*.json"):
                    if _is_link_or_junction(p):
                        continue
                    n += 1
                    m_hw = re.search(r"_solver-([A-Za-z0-9-]+)_", p.name)
                    hk_ho = ""
                    if m_hw:
                        wn_ho = normalize_worker_id(m_hw.group(1), allow_empty=True)
                        hk_ho = w_to_h.get(wn_ho, "")
                        if hk_ho:
                            by_harness_ho[hk_ho][name] += 1
                    if name == "done":
                        ckey = os.path.normcase(str(p))
                        seen_done_keys.add(ckey)
                        try:
                            st = p.stat()
                            sig = (st.st_size, st.st_mtime_ns)
                        except OSError:
                            sig = None
                        cached_cnt: int | None = None
                        if sig is not None:
                            with _CACHE_LOCK:
                                ent = _DONE_PROOF_COUNT_CACHE.get(ckey)
                                if ent is not None and ent[0] == sig[0] and ent[1] == sig[1]:
                                    cached_cnt = ent[2]
                        if cached_cnt is None:
                            cached_cnt = _count_done_proof_items(p)
                            if sig is not None:
                                with _CACHE_LOCK:
                                    _cache_put(_DONE_PROOF_COUNT_CACHE, ckey, (sig[0], sig[1], cached_cnt), 8192)
                        done_proofs += cached_cnt
                        if hk_ho:
                            by_harness_ho[hk_ho]["done_proofs"] += cached_cnt
                    elif name == "processing":
                        try:
                            age = max(0.0, now - p.stat().st_mtime)
                            if age > oldest_processing_sec:
                                oldest_processing_sec = age
                        except OSError:
                            pass
                        try:
                            pm = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                        except (OSError, ValueError, TypeError):
                            pm = None
                        active_proc_roots.update(_handoff_roots(p, pm if isinstance(pm, dict) else None))
                    elif name == "pending":
                        try:
                            age = max(0.0, now - p.stat().st_mtime)
                            if age > oldest_pending_sec:
                                oldest_pending_sec = age
                        except OSError:
                            age = 0.0
                        is_deferred_or_chained = False
                        try:
                            pm = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(pm, dict):
                                nr = _safe_float(pm.get("_next_retry_epoch"), 0.0)
                                if nr > now:
                                    is_deferred_or_chained = True
                                elif pm.get("bundle_type") == "atomic_multi" and active_proc_roots:
                                    if _handoff_roots(p, pm) & active_proc_roots:
                                        is_deferred_or_chained = True
                        except (OSError, ValueError, TypeError):
                            pass
                        if not is_deferred_or_chained and age > oldest_actionable_pending_sec:
                            oldest_actionable_pending_sec = age
                    elif name == "failed":
                        try:
                            if (now - p.stat().st_mtime) <= 3600.0:
                                failed_recent_1h += 1
                        except OSError:
                            pass
            except OSError:
                pass
        counts[name] = n
    counts["failed_recent_1h"] = failed_recent_1h
    done_prefix = os.path.normcase(str(cfg.paths.handoff_done)) + os.sep
    with _CACHE_LOCK:
        for stale_k in [k for k in _DONE_PROOF_COUNT_CACHE if k.startswith(done_prefix) and k not in seen_done_keys]:
            _DONE_PROOF_COUNT_CACHE.pop(stale_k, None)
    counts["done_proofs"] = done_proofs
    counts["done_queued_proofs"] = done_proofs
    counts["by_harness"] = by_harness_ho

    site_total = 0
    site_proof_receipts = 0
    site_reduction_receipts = 0
    site_rejected = 0
    sent_prs = 0
    queue_total = 0
    sending_total = 0
    per_repo_unsent: dict[str, int] = {}
    for oma_repo in cfg.paths.all_oma_repos():
        if _is_link_or_junction(oma_repo):
            continue
        bdir = oma_repo / ".oma" / "batch"
        if _is_link_or_junction(bdir):
            continue
        repo_owner = oma_repo.parent.name
        q_n = 0
        s_n = 0
        for key, fn in (("site", "site.tsv"), ("sent", "sent.tsv"), ("queue", "queue.tsv"), ("sending", "sending.tsv")):
            fp = bdir / fn
            if _is_link_or_junction(fp) or not fp.is_file():
                continue
            try:
                acc_rels, rej, detail_rows, _, _ = _load_cached_batch_tsv(fp, is_site_tsv=(key == "site"))
                if key == "site":
                    site_total += len(acc_rels)
                    site_rejected += rej
                    for rel_path, _, _, _ in detail_rows:
                        rlow = str(rel_path or "").replace("\\", "/").lower()
                        if rlow.startswith("proofs/") and rlow.endswith(".lean"):
                            site_proof_receipts += 1
                        elif rlow.startswith("reductions/") and rlow.endswith(".lean"):
                            site_reduction_receipts += 1
                elif key == "sent":
                    sent_prs += len(acc_rels)
                elif key == "queue":
                    q_n = len(acc_rels)
                    queue_total += q_n
                else:
                    s_n = len(acc_rels)
                    sending_total += s_n
            except OSError:
                continue
        if q_n + s_n > 0:
            per_repo_unsent[repo_owner] = q_n + s_n

    hb_struct = read_submitter_heartbeats(cfg)
    hbs_age: dict[str, float] = {f"daemon_{k}": v["age_sec"] for k, v in hb_struct.items()}
    consecutive_send_failures = _count_consecutive_send_failures(cfg)
    stale_locks = _find_stale_git_and_batch_locks(cfg)

    return {
        "handoff": counts,
        "oldest_pending_sec": round(oldest_pending_sec, 1),
        "oldest_pending_min": round(oldest_pending_sec / 60.0, 1),
        "oldest_actionable_pending_min": round(oldest_actionable_pending_sec / 60.0, 1),
        "oldest_processing_sec": round(oldest_processing_sec, 1),
        "batch": {
            "queue": queue_total,
            "sending": sending_total,
            "sent_prs": sent_prs,
            "site_receipts": site_total,
            "site_proof_receipts": site_proof_receipts,
            "site_reduction_receipts": site_reduction_receipts,
            "site_rejected": site_rejected,
            "per_repo_unsent": per_repo_unsent,
        },
        "heartbeats": hb_struct,
        "heartbeats_age_sec": hbs_age,
        "consecutive_send_failures": consecutive_send_failures,
        "stale_locks": stale_locks,
    }


def _detect_lock_collisions(cfg: FleetConfig, locks: list[dict[str, Any]]) -> list[str]:
    """Detect active cross-worker ancestor/twin or parallel-branch collisions."""
    collisions: list[str] = []
    if len(locks) < 2:
        return collisions
    twins = load_twins_map(cfg.paths.oma_root)
    seen_pairs: set[tuple[str, str]] = set()
    twin_expand_cache: dict[str, set[str]] = {}

    def _twins_of(pid: str) -> set[str]:
        cached = twin_expand_cache.get(pid)
        if cached is None:
            cached = set(expand_with_twins([pid], cfg.paths.oma_root, twins_map=twins))
            twin_expand_cache[pid] = cached
        return cached

    for i, a in enumerate(locks):
        wa = str(a.get("solver", "")).strip()
        pa = str(a.get("problem", ""))
        if not wa or not pa:
            continue
        lin_a = set(lineage_ids(cfg, pa, twins_map=twins))
        branches_a = set(all_parent_branches(pa))
        ancs_a = ancestor_ids(pa)
        root_a = ancs_a[-1] if ancs_a else pa
        for b in locks[i + 1 :]:
            wb = str(b.get("solver", "")).strip()
            pb = str(b.get("problem", ""))
            if not wb or not pb or wa == wb:
                continue
            pair_key = tuple(sorted((f"{wa}:{pa}", f"{wb}:{pb}")))
            if pair_key in seen_pairs:
                continue
            lin_b = set(lineage_ids(cfg, pb, twins_map=twins))
            if pa in lin_b or pb in lin_a:
                seen_pairs.add(pair_key)
                collisions.append(f"ancestor/twin ({wa}:{pa} vs {wb}:{pb})")
                continue
            branches_b = set(all_parent_branches(pb))
            col_msg = ""
            for par_a, br_a in branches_a:
                par_a_twins = _twins_of(par_a)
                for par_b, br_b in branches_b:
                    if par_a == par_b and br_a != br_b:
                        col_msg = f"parallel-branch ({wa}:{pa} vs {wb}:{pb})"
                        break
                    if par_a != par_b and par_b in par_a_twins:
                        col_msg = f"twin-branch ({wa}:{pa} vs {wb}:{pb})"
                        break
                if col_msg:
                    break
            if not col_msg and branches_a and branches_b:
                ancs_b = ancestor_ids(pb)
                root_b = ancs_b[-1] if ancs_b else pb
                if root_a != root_b and root_b in _twins_of(root_a):
                    col_msg = f"twin-root ({wa}:{pa} vs {wb}:{pb})"
            if col_msg:
                seen_pairs.add(pair_key)
                collisions.append(col_msg)
    return collisions


def _read_compile_gate_snapshot(
    cfg: FleetConfig,
    budget: Any,
    *,
    read_only: bool = True,
) -> dict[str, Any]:
    """Read live compile slots and FIFO wait tickets without creating dirs or unlinking live files."""
    slots_dir = cfg.paths.slots_dir
    if not slots_dir.is_dir():
        return {
            "active_slots": [],
            "waiting_tickets": [],
            "active_count": 0,
            "waiting_count": 0,
            "max_slots": budget.max_concurrent_compiles,
        }

    gate = CompileSlotGate(cfg, budget=budget)
    snap_fn = getattr(gate, "snapshot", None)
    if callable(snap_fn):
        try:
            res = snap_fn(reap=not read_only)
            if isinstance(res, dict):
                return res
        except TypeError:
            res = snap_fn()
            if isinstance(res, dict):
                return res

    # Fallback when CompileSlotGate lacks .snapshot(): strictly read-only when read_only=True
    now = time.time()
    res_cfg = cfg.data.get("resources", {}) or {}
    compile_timeout = _safe_float(res_cfg.get("compile_timeout_sec", 600), 600.0)
    if compile_timeout <= 0:
        compile_timeout = 600.0
    slot_max_age = max(3600.0, compile_timeout + 300.0)
    wait_timeout = _safe_float(res_cfg.get("slot_wait_timeout_sec", 900), 900.0)
    if wait_timeout <= 0:
        wait_timeout = 900.0
    ticket_max_age = max(960.0, wait_timeout + 60.0)

    active_slots: list[dict[str, Any]] = []
    if not read_only:
        for rec in gate.active_slots():
            started = float(rec.get("ts") or now)
            active_slots.append(
                {
                    "slot": str(rec.get("slot") or ""),
                    "label": str(rec.get("label") or "compile"),
                    "worker": str(rec.get("worker") or ""),
                    "pid": int(rec.get("pid") or 0) or None,
                    "age_sec": round(max(0.0, now - started), 1),
                }
            )
    else:
        for p in sorted(slots_dir.glob("slot_*.lock")):
            try:
                meta = _loads_strict_json(p.read_text(encoding="utf-8", errors="replace"))
                if not isinstance(meta, dict):
                    continue
                started = float(meta.get("ts") or p.stat().st_mtime)
                if lock_owner_is_alive(meta) and (now - started) < slot_max_age:
                    active_slots.append(
                        {
                            "slot": p.name,
                            "label": str(meta.get("label") or "compile"),
                            "worker": str(meta.get("worker") or ""),
                            "pid": int(meta.get("pid") or 0) or None,
                            "age_sec": round(max(0.0, now - started), 1),
                        }
                    )
            except Exception:
                try:
                    age = now - p.stat().st_mtime
                    if age <= 30.0:
                        active_slots.append(
                            {
                                "slot": p.name,
                                "label": "compile",
                                "worker": "",
                                "pid": None,
                                "age_sec": round(max(0.0, age), 1),
                            }
                        )
                except OSError:
                    continue

    waiting: list[dict[str, Any]] = []
    for tp in sorted(slots_dir.glob("wait_*.ticket")):
        try:
            st = tp.stat()
            meta = _loads_strict_json(tp.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(meta, dict):
                continue
            started = float(meta.get("ts") or st.st_mtime)
            if lock_owner_is_alive(meta) and (now - started) <= ticket_max_age:
                waiting.append(
                    {
                        "label": str(meta.get("label") or "waiting"),
                        "pid": int(meta.get("pid") or 0) or None,
                        "wait_sec": round(max(0.0, now - started), 1),
                    }
                )
        except Exception:
            continue

    return {
        "active_slots": active_slots,
        "waiting_tickets": waiting,
        "active_count": len(active_slots),
        "waiting_count": len(waiting),
        "max_slots": budget.max_concurrent_compiles,
    }


def _try_read_hygiene_snapshot(
    cfg: FleetConfig,
    now: float,
    *,
    expected_window_minutes: int | None = None,
) -> dict[str, Any] | None:
    """Delegate hygiene snapshot loading to `hygiene.read_hygiene_snapshot()`."""
    from .hygiene import read_hygiene_snapshot

    obj = read_hygiene_snapshot(
        cfg,
        max_age_sec=_SNAPSHOT_MAX_AGE_SEC,
        expected_window_minutes=expected_window_minutes,
    )
    if obj is None or not isinstance(obj.get("workers"), list) or not isinstance(obj.get("fleet_flags"), list):
        return None
    cached = dict(obj)
    snap_ts = _parse_iso_epoch(cached.get("ts_epoch")) or _parse_iso_epoch(cached.get("ts"))
    if snap_ts is None:
        try:
            snap_ts = cfg.paths.hygiene_snapshot_file.stat().st_mtime
        except OSError:
            snap_ts = now
    age_sec = max(0.0, now - snap_ts)
    cached["from_snapshot"] = True
    cached["snapshot_age_sec"] = round(age_sec, 1)
    return cached


def _latest_resume_epoch(
    events: list[dict[str, Any]],
    after_epoch: float,
    up_to_epoch: float,
    *,
    worker: str = "",
    pool_name: str = "",
) -> float | None:
    """Return latest resume/unblock (or worker/pool cooldown expiration) timestamp in (after_epoch, up_to_epoch]."""
    latest: float | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        if kind not in ("resume", "unblock_external", "pool_cooldown_expired"):
            continue
        if kind == "pool_cooldown_expired":
            if not worker:
                continue
            scope = str(ev.get("scope") or "").strip().lower()
            target = str(ev.get("target") or "").strip().lower()
            if scope == "pool":
                if not pool_name or target != pool_name:
                    continue
            elif _normalize_attribution_worker(target or ev.get("worker")) != worker:
                continue
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None or ts_ep <= after_epoch or ts_ep > up_to_epoch:
            continue
        if latest is None or ts_ep > latest:
            latest = ts_ep
    return latest


def _build_incremental_pulse_telemetry(
    *,
    all_events: list[dict[str, Any]],
    uploaded_closing: list[dict[str, Any]],
    queued_closing: list[dict[str, Any]],
    all_active_rescues: list[dict[str, Any]],
    open_rescues_count: int,
    rescue_cap: int,
    rescue_by_harness: dict[str, dict[str, int]],
    c6_resc: dict[str, Any],
    c6_by_h: dict[str, Any],
    w_to_h: dict[str, str],
    harnesses: list[str],
    now: float,
    bucket_sec: float = 900.0,
    n_buckets: int = 16,
) -> dict[str, Any]:
    """Build compact 4-hour 15-min bucketed visual telemetry for Solving Pulse."""
    horizon_sec = bucket_sec * n_buckets
    start_epoch = now - horizon_sec
    cutoff_1h = now - 3600.0

    def _empty_buckets() -> list[dict[str, Any]]:
        out_b: list[dict[str, Any]] = []
        for i in range(n_buckets):
            bs = start_epoch + i * bucket_sec
            out_b.append(
                {
                    "start_epoch": round(bs, 1),
                    "end_epoch": round(bs + bucket_sec, 1),
                    "pass": 0,
                    "fail": 0,
                    "claims": 0,
                    "rescues": 0,
                    "closed_uploaded": 0,
                    "closed_queued": 0,
                    "closed": 0,
                }
            )
        return out_b

    def _bucket_idx(ts_ep: float | None) -> int | None:
        if ts_ep is None or ts_ep < start_epoch or ts_ep > now + 1.0:
            return None
        return max(0, min(n_buckets - 1, int((ts_ep - start_epoch) // bucket_sec)))

    def _funnel_from_buckets(buckets: list[dict[str, Any]]) -> dict[str, Any]:
        c_pass = sum(int(b["pass"]) for b in buckets)
        c_fail = sum(int(b["fail"]) for b in buckets)
        c_tot = c_pass + c_fail
        c_up = sum(int(b["closed_uploaded"]) for b in buckets)
        c_q = sum(int(b["closed_queued"]) for b in buckets)
        return {
            "claims": sum(int(b["claims"]) for b in buckets),
            "checks_pass": c_pass,
            "checks_fail": c_fail,
            "checks_total": c_tot,
            "pass_pct": int(round(100.0 * c_pass / c_tot)) if c_tot > 0 else 0,
            "rescues": sum(int(b["rescues"]) for b in buckets),
            "closed_uploaded": c_up,
            "closed_queued": c_q,
            "closed": c_up + c_q,
        }

    all_h: list[str] = []
    seen_h: set[str] = set()
    for hk in [*harnesses, *rescue_by_harness.keys(), *w_to_h.values()]:
        clean_h = str(hk or "").strip().lower()
        if clean_h and clean_h not in seen_h:
            seen_h.add(clean_h)
            all_h.append(clean_h)

    fleet_buckets = _empty_buckets()
    h_buckets: dict[str, list[dict[str, Any]]] = {hk: _empty_buckets() for hk in all_h}
    h_waiting: dict[str, dict[str, int]] = {
        hk: {"total": 0, "count_1h": 0, "count_4h": 0} for hk in all_h
    }
    h_maturity: dict[str, dict[str, int]] = {
        hk: {
            "open": int((rescue_by_harness.get(hk) or {}).get("open") or 0),
            "cap": int(rescue_cap),
            "multi_with_lemmas": 0,
            "single_with_lemmas": 0,
            "raw_open": 0,
            "proven_lemmas": 0,
            "hydrated_6h": int(((c6_by_h.get(hk) or {}).get("rescues") or {}).get("hydrated") or 0),
            "closed_6h": int(((c6_by_h.get(hk) or {}).get("rescues") or {}).get("solves") or 0),
        }
        for hk in all_h
    }

    for ev in all_events:
        if not isinstance(ev, dict):
            continue
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        idx = _bucket_idx(ts_ep)
        if idx is None:
            continue
        kind = str(ev.get("kind") or "")
        field = ""
        if kind == "compile":
            field = "pass" if _safe_int(ev.get("rc", 0), 0) == 0 else "fail"
        elif kind == "compile_lint_fail":
            field = "fail"
        elif kind == "claim":
            field = "claims"
        elif kind in ("rescue_created", "rescue_update", "rescue_create"):
            field = "rescues"
        else:
            continue
        fleet_buckets[idx][field] += 1
        ew = _normalize_attribution_worker(ev.get("worker"))
        ehk = w_to_h.get(ew, "")
        if ehk and ehk in h_buckets:
            h_buckets[ehk][idx][field] += 1

    for s in uploaded_closing:
        if not isinstance(s, dict):
            continue
        ts_ep = _safe_float(s.get("ts_epoch"), 0.0) or _parse_iso_epoch(s.get("ts")) or 0.0
        idx = _bucket_idx(ts_ep if ts_ep > 0.0 else None)
        if idx is None:
            continue
        fleet_buckets[idx]["closed_uploaded"] += 1
        fleet_buckets[idx]["closed"] += 1
        sw = _normalize_attribution_worker(s.get("worker"))
        shk = w_to_h.get(sw, "")
        if shk and shk in h_buckets:
            h_buckets[shk][idx]["closed_uploaded"] += 1
            h_buckets[shk][idx]["closed"] += 1

    for s in queued_closing:
        if not isinstance(s, dict):
            continue
        ts_ep = _safe_float(s.get("ts_epoch"), 0.0) or _parse_iso_epoch(s.get("ts")) or 0.0
        sw = _normalize_attribution_worker(s.get("worker"))
        shk = w_to_h.get(sw, "")
        if shk and shk in h_waiting:
            h_waiting[shk]["total"] += 1
            if ts_ep >= cutoff_1h:
                h_waiting[shk]["count_1h"] += 1
            if ts_ep >= start_epoch:
                h_waiting[shk]["count_4h"] += 1
        idx = _bucket_idx(ts_ep if ts_ep > 0.0 else None)
        if idx is None:
            continue
        fleet_buckets[idx]["closed_queued"] += 1
        fleet_buckets[idx]["closed"] += 1
        if shk and shk in h_buckets:
            h_buckets[shk][idx]["closed_queued"] += 1
            h_buckets[shk][idx]["closed"] += 1

    fleet_mat: dict[str, int] = {
        "open": int(open_rescues_count),
        "cap": int(rescue_cap),
        "multi_with_lemmas": 0,
        "single_with_lemmas": 0,
        "raw_open": 0,
        "proven_lemmas": 0,
        "hydrated_6h": int(c6_resc.get("hydrated") or 0),
        "closed_6h": int(c6_resc.get("solves") or 0),
    }
    for rb in all_active_rescues:
        if not isinstance(rb, dict):
            continue
        ana = rb.get("analysis") if isinstance(rb.get("analysis"), dict) else {}
        proven_n = max(0, _safe_int(ana.get("proven_helper_count"), 0))
        attempts_n = max(1, _safe_int(rb.get("attempts"), 1))
        if proven_n > 0 and attempts_n >= 2:
            m_key = "multi_with_lemmas"
        elif proven_n > 0:
            m_key = "single_with_lemmas"
        else:
            m_key = "raw_open"
        fleet_mat[m_key] += 1
        fleet_mat["proven_lemmas"] += proven_n
        rw = _normalize_attribution_worker(rb.get("claimed_by") or rb.get("source_worker"))
        rhk = w_to_h.get(rw, "")
        if rhk and rhk in h_maturity:
            h_maturity[rhk][m_key] += 1
            h_maturity[rhk]["proven_lemmas"] += proven_n

    by_harness_pulse: dict[str, dict[str, Any]] = {}
    for hk in all_h:
        by_harness_pulse[hk] = {
            "buckets_4h": h_buckets[hk],
            "funnel_4h": _funnel_from_buckets(h_buckets[hk]),
            "rescue_maturity": h_maturity[hk],
            "verified_waiting_upload": h_waiting[hk],
        }

    return {
        "bucket_minutes": int(round(bucket_sec / 60.0)),
        "buckets_4h": fleet_buckets,
        "funnel_4h": _funnel_from_buckets(fleet_buckets),
        "rescue_maturity": fleet_mat,
        "waiting_by_harness": h_waiting,
        "by_harness": by_harness_pulse,
    }


def _compute_conversion_telemetry(
    all_events: list[dict[str, Any]],
    now: float,
    *,
    verified_solves: list[dict[str, Any]] | None = None,
    queued_solves: list[dict[str, Any]] | None = None,
    cfg: FleetConfig | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute empirical claims-to-solves conversion telemetry by depth, leaf slot, family, and rescue."""
    from .discover import extract_root_family

    own_declared: dict[str, frozenset[str] | None] = {}
    unclosed_step_ids: set[str] = set()
    w_to_h: dict[str, str] = {}
    cfg_harnesses: list[str] = []
    if cfg is not None:
        from . import profile_sync

        w_to_h = _worker_to_harness_map(cfg)
        seen_cfg_h: set[str] = set()
        for pool in cfg.pools:
            hk = str(pool.get("harness") or "generic-mcp").strip().lower() or "generic-mcp"
            if hk not in seen_cfg_h:
                seen_cfg_h.add(hk)
                cfg_harnesses.append(hk)
        own_declared = profile_sync._collect_own_reduction_declared_hs(cfg)
        if verified_solves is not None:
            unclosed_step_ids = _find_unclosed_own_step_ids(cfg, verified_solves)

    def _classify_bundle_unclosed(ev: dict[str, Any], norm_items_b: list[str]) -> bool:
        if "is_unclosed_partial" in ev:
            return bool(ev["is_unclosed_partial"])
        if "unclosed_reductions" in ev:
            return bool(ev["unclosed_reductions"])
        reds_b = [x for x in norm_items_b if is_reduction_id(x)]
        item_set = set(norm_items_b)
        if own_declared and reds_b:
            all_known = True
            any_missing = False
            for rid in reds_b:
                decl = own_declared.get(rid)
                if not decl:
                    all_known = False
                    continue
                for h in decl:
                    leaf_id = f"{rid}.{h}"
                    if leaf_id in item_set:
                        continue
                    child_pat = re.compile(rf"^{re.escape(leaf_id)}\.R\d+$")
                    if any(child_pat.match(crid) for crid in reds_b):
                        continue
                    any_missing = True
                    break
                if any_missing:
                    break
            if any_missing:
                return True
            if all_known:
                return False
        proof_n_b = sum(1 for x in norm_items_b if not is_reduction_id(x))
        return proof_n_b <= 1

    def _leaf_bucket(pid: str) -> str:
        m = re.search(r"\.H(\d+)$", pid)
        if not m:
            return "ROOT"
        num = int(m.group(1))
        if num <= 4:
            return f"H{num}"
        return "H5+"

    def _depth_key(pid: str) -> str:
        return str(len(re.findall(r"\.R\d+", pid)))

    dropped_ts: dict[str, float] = {}
    if verified_solves is None:
        for ev in all_events:
            if not isinstance(ev, dict):
                continue
            if str(ev.get("kind") or ev.get("event") or "") != "pre_send_upstream_conflict":
                continue
            ev_ts = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts")) or float("inf")
            for raw_d in ev.get("dropped_ids") or ():
                if isinstance(raw_d, str) and raw_d.strip():
                    dp = clean_problem_id(raw_d.strip())
                    if dp and (dp not in dropped_ts or ev_ts > dropped_ts[dp]):
                        dropped_ts[dp] = float(ev_ts)
            for raw_r in ev.get("dropped_rels") or ():
                if isinstance(raw_r, str) and raw_r.strip():
                    dp = clean_problem_id(Path(raw_r.strip()).stem)
                    if dp and (dp not in dropped_ts or ev_ts > dropped_ts[dp]):
                        dropped_ts[dp] = float(ev_ts)

    earliest_ev_ts: float | None = None
    for ev in all_events:
        if not isinstance(ev, dict):
            continue
        ts_e = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_e is not None and (earliest_ev_ts is None or ts_e < earliest_ev_ts):
            earliest_ev_ts = float(ts_e)

    out: dict[str, dict[str, Any]] = {}
    for label, horizon_sec in (("6h", 6.0 * 3600.0), ("24h", 24.0 * 3600.0)):
        cutoff = now - horizon_sec
        events_coverage_hours = (
            min(horizon_sec, max(0.0, now - earliest_ev_ts)) / 3600.0
            if earliest_ev_ts is not None
            else 0.0
        )
        claims_n = 0
        solves_n = 0
        unclosed_partial_proofs = 0
        direct_root_solves = 0
        atomic_bundles_total = 0
        partial_r_h1_bundles = 0
        by_depth: dict[str, dict[str, int]] = {}
        by_leaf: dict[str, dict[str, int]] = {}
        by_family: dict[str, dict[str, int]] = {}
        resc_created = 0
        resc_hydrated = 0
        hydrated_probs: set[str] = set()
        solved_probs: set[str] = set()
        unclosed_seen_probs: set[str] = set()
        event_unclosed_items: set[str] = set()
        seen_red_bundles: set[tuple[str, ...]] = set()
        by_harness_acc: dict[str, dict[str, Any]] = {
            hk: {
                "claims": 0,
                "solves": 0,
                "uploaded_solves": 0,
                "queued_solves": 0,
                "resc_created": 0,
                "resc_hydrated": 0,
                "hydrated_probs": set(),
                "solved_probs": set(),
            }
            for hk in cfg_harnesses
        }
        bundle_kinds = ("atomic_submit_ok",) if verified_solves is not None else ("atomic_handoff", "atomic_submit_ok")

        if verified_solves is None:
            for ev in all_events:
                if not isinstance(ev, dict):
                    continue
                ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
                if ts_ep is None or ts_ep < cutoff:
                    continue
                if str(ev.get("kind") or ev.get("event") or "") not in bundle_kinds:
                    continue
                raw_items_p = ev.get("items")
                if not isinstance(raw_items_p, list):
                    continue
                norm_p = [
                    clean_problem_id(
                        str(ri.get("problem") or ri.get("problem_id") or "")
                        if isinstance(ri, dict)
                        else str(ri or "")
                    )
                    for ri in raw_items_p
                ]
                norm_p = [x for x in norm_p if x]
                if any(is_reduction_id(x) for x in norm_p) and _classify_bundle_unclosed(ev, norm_p):
                    for x in norm_p:
                        if not is_reduction_id(x):
                            event_unclosed_items.add(x)

        def _record_solve(prob_id: str) -> None:
            nonlocal solves_n, unclosed_partial_proofs, direct_root_solves
            if not prob_id or is_reduction_id(prob_id):
                return
            if prob_id in unclosed_step_ids or (verified_solves is None and prob_id in event_unclosed_items):
                if prob_id not in unclosed_seen_probs:
                    unclosed_seen_probs.add(prob_id)
                    unclosed_partial_proofs += 1
                    dk = _depth_key(prob_id)
                    d_ent = by_depth.setdefault(dk, {"claims": 0, "solves": 0})
                    d_ent["unclosed_partial_proofs"] = int(d_ent.get("unclosed_partial_proofs") or 0) + 1
                return
            if prob_id in solved_probs:
                return
            solved_probs.add(prob_id)
            solves_n += 1
            if ".R" not in prob_id:
                direct_root_solves += 1
            dk = _depth_key(prob_id)
            lk = _leaf_bucket(prob_id)
            fk = extract_root_family(prob_id)
            by_depth.setdefault(dk, {"claims": 0, "solves": 0})["solves"] += 1
            by_leaf.setdefault(lk, {"claims": 0, "solves": 0})["solves"] += 1
            by_family.setdefault(fk, {"claims": 0, "solves": 0})["solves"] += 1

        for ev in all_events:
            if not isinstance(ev, dict):
                continue
            ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
            if ts_ep is None or ts_ep < cutoff:
                continue
            kind = str(ev.get("kind") or ev.get("event") or "")
            prob = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ev.get("target") or ""))
            ev_hk = w_to_h.get(_normalize_attribution_worker(ev.get("worker")), "") if w_to_h else ""
            if kind == "rescue_created":
                resc_created += 1
                if ev_hk in by_harness_acc:
                    by_harness_acc[ev_hk]["resc_created"] += 1
                continue
            if kind == "rescue_hydrate":
                resc_hydrated += 1
                if prob:
                    hydrated_probs.add(prob)
                if ev_hk in by_harness_acc:
                    by_harness_acc[ev_hk]["resc_hydrated"] += 1
                    if prob:
                        by_harness_acc[ev_hk]["hydrated_probs"].add(prob)
                continue
            if kind in bundle_kinds:
                raw_items_b = ev.get("items")
                if isinstance(raw_items_b, list):
                    norm_items_b = [
                        clean_problem_id(
                            str(ri.get("problem") or ri.get("problem_id") or "")
                            if isinstance(ri, dict)
                            else str(ri or "")
                        )
                        for ri in raw_items_b
                    ]
                    norm_items_b = [x for x in norm_items_b if x]
                    has_red_b = any(is_reduction_id(x) for x in norm_items_b)
                    if has_red_b:
                        bkey = tuple(sorted(norm_items_b))
                        if bkey not in seen_red_bundles:
                            seen_red_bundles.add(bkey)
                            atomic_bundles_total += 1
                            if _classify_bundle_unclosed(ev, norm_items_b):
                                partial_r_h1_bundles += 1
            if kind == "claim" and prob:
                claims_n += 1
                if ev_hk in by_harness_acc:
                    by_harness_acc[ev_hk]["claims"] += 1
                dk = _depth_key(prob)
                lk = _leaf_bucket(prob)
                fk = extract_root_family(prob)
                by_depth.setdefault(dk, {"claims": 0, "solves": 0})["claims"] += 1
                by_leaf.setdefault(lk, {"claims": 0, "solves": 0})["claims"] += 1
                by_family.setdefault(fk, {"claims": 0, "solves": 0})["claims"] += 1
            elif verified_solves is None:
                if kind == "handoff" and prob:
                    if prob not in dropped_ts or ts_ep > dropped_ts[prob]:
                        _record_solve(prob)
                elif kind in ("atomic_handoff", "atomic_submit_ok"):
                    raw_items = ev.get("items")
                    if isinstance(raw_items, list):
                        for raw_it in raw_items:
                            cand = (
                                str(raw_it.get("problem") or raw_it.get("problem_id") or "")
                                if isinstance(raw_it, dict)
                                else str(raw_it or "")
                            )
                            cp = clean_problem_id(cand)
                            if cp and not is_reduction_id(cp):
                                if cp not in dropped_ts or ts_ep > dropped_ts[cp]:
                                    _record_solve(cp)

        uploaded_solves_n = 0
        queued_solves_n = 0
        if verified_solves is not None:
            for s in verified_solves:
                if not isinstance(s, dict):
                    continue
                s_ts = _parse_iso_epoch(s.get("ts_epoch"))
                if s_ts is None or s_ts < cutoff:
                    continue
                sid = str(s.get("id") or "")
                if not sid or sid.startswith(("receipt:", "event:", "atomic:")):
                    continue
                before_n = solves_n
                clean_sid = clean_problem_id(sid)
                _record_solve(clean_sid)
                if solves_n > before_n:
                    uploaded_solves_n += 1
                s_hk = w_to_h.get(_normalize_attribution_worker(s.get("worker")), "") if w_to_h else ""
                if (
                    s_hk in by_harness_acc
                    and clean_sid
                    and not is_reduction_id(clean_sid)
                    and clean_sid not in unclosed_step_ids
                    and clean_sid not in by_harness_acc[s_hk]["solved_probs"]
                ):
                    by_harness_acc[s_hk]["solved_probs"].add(clean_sid)
                    by_harness_acc[s_hk]["solves"] += 1
                    by_harness_acc[s_hk]["uploaded_solves"] += 1
            if queued_solves:
                for qs in queued_solves:
                    if not isinstance(qs, dict):
                        continue
                    q_ts = _parse_iso_epoch(qs.get("ts_epoch"))
                    if q_ts is None or q_ts < cutoff:
                        continue
                    qid = str(qs.get("id") or "")
                    if not qid:
                        continue
                    before_n = solves_n
                    clean_qid = clean_problem_id(qid)
                    _record_solve(clean_qid)
                    if solves_n > before_n:
                        queued_solves_n += 1
                    q_hk = w_to_h.get(_normalize_attribution_worker(qs.get("worker")), "") if w_to_h else ""
                    if (
                        q_hk in by_harness_acc
                        and clean_qid
                        and not is_reduction_id(clean_qid)
                        and clean_qid not in unclosed_step_ids
                        and clean_qid not in by_harness_acc[q_hk]["solved_probs"]
                    ):
                        by_harness_acc[q_hk]["solved_probs"].add(clean_qid)
                        by_harness_acc[q_hk]["solves"] += 1
                        by_harness_acc[q_hk]["queued_solves"] += 1

        top_fams = dict(
            sorted(
                by_family.items(),
                key=lambda kv: (-(kv[1]["claims"] + kv[1]["solves"]), kv[0]),
            )[:12]
        )
        by_harness_conv: dict[str, dict[str, Any]] = {}
        for hk, acc in by_harness_acc.items():
            hc = int(acc["claims"])
            hs = int(acc["solves"])
            by_harness_conv[hk] = {
                "claims": hc,
                "solves": hs,
                "uploaded_solves": int(acc["uploaded_solves"]),
                "queued_solves": int(acc["queued_solves"]),
                "conversion_rate": round(hs / hc, 4) if hc > 0 else None,
                "rescues": {
                    "created": int(acc["resc_created"]),
                    "hydrated": int(acc["resc_hydrated"]),
                    "solves": len(acc["hydrated_probs"] & acc["solved_probs"]),
                },
            }
        out[label] = {
            "claims": claims_n,
            "solves": solves_n,
            "uploaded_solves": uploaded_solves_n if verified_solves is not None else solves_n,
            "queued_solves": queued_solves_n if verified_solves is not None else 0,
            "unclosed_partial_proofs": unclosed_partial_proofs,
            "conversion_rate": round(solves_n / claims_n, 3) if claims_n > 0 else None,
            "events_coverage_hours": round(events_coverage_hours, 2),
            "by_depth": by_depth,
            "by_leaf": by_leaf,
            "by_family": top_fams,
            "by_harness": by_harness_conv,
            "rescues": {
                "created": resc_created,
                "hydrated": resc_hydrated,
                "solves": len(hydrated_probs & solved_probs),
            },
            "closure_breakdown": {
                "direct_roots": direct_root_solves,
                "partial_r_h1_bundles": partial_r_h1_bundles,
                "unclosed_partial_bundles": partial_r_h1_bundles,
                "closed_reduction_bundles": atomic_bundles_total - partial_r_h1_bundles,
                "total_atomic_reduction_bundles": atomic_bundles_total,
                "partial_split_ratio": (
                    round(partial_r_h1_bundles / atomic_bundles_total, 3)
                    if atomic_bundles_total > 0
                    else 0.0
                ),
            },
        }
    return out


def run_audit(
    cfg: FleetConfig,
    window_minutes: int = 20,
    host: HostSnapshot | None = None,
    read_only: bool = True,
    from_snapshot: bool = False,
    backend_health: dict[str, Any] | None = None,
    backend: Any = None,
    pool_status: dict[str, Any] | None = None,
    wedge_triggers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run full Layer 1 + Layer 2 fleet telemetry audit (100% harness-agnostic)."""
    now = time.time()
    if from_snapshot:
        cached = _try_read_hygiene_snapshot(cfg, now, expected_window_minutes=window_minutes)
        if cached is not None:
            return cached

    since = now - window_minutes * 60.0
    cutoff_48h = now - 48.0 * 3600.0
    events_since = now - max(_AUDIT_EVENTS_LOOKBACK_SEC, float(window_minutes) * 60.0)
    all_events = _read_events_cached(cfg, since_epoch=events_since, max_lines=_AUDIT_EVENTS_MAX_LINES)
    events = [
        e
        for e in all_events
        if (_parse_iso_epoch(e.get("ts_epoch")) or _parse_iso_epoch(e.get("ts")) or 0.0) >= since
    ]

    locks = (
        [lk for lk in list_active_locks(cfg) if not _is_non_claim_lock_entry(lk)]
        if cfg.paths.claims_dir.is_dir()
        else []
    )
    locks_by_worker: dict[str, list[dict[str, Any]]] = {}
    for lk in locks:
        locks_by_worker.setdefault(str(lk.get("solver", "")).strip(), []).append(lk)

    ov_cfg = cfg.data.get("overseer", {}) if isinstance(cfg.data.get("overseer"), dict) else {}
    claim_warn = _safe_float(ov_cfg.get("claim_warn_minutes", 20), 20.0)
    idle_warn = _safe_float(ov_cfg.get("idle_warn_minutes", 10), 10.0)
    max_proof_bytes = _safe_int(
        ov_cfg.get("max_proof_bytes", DEFAULT_MAX_PROOF_BYTES),
        DEFAULT_MAX_PROOF_BYTES,
    )
    default_backlog_cnt = max(15, len(cfg.worker_names))
    backlog_warn_count = _safe_int(ov_cfg.get("backlog_warn_count", default_backlog_cnt), default_backlog_cnt)
    backlog_warn_oldest_min = _safe_float(ov_cfg.get("backlog_warn_oldest_min", 20), 20.0)
    asym_ratio = _safe_float(ov_cfg.get("asymmetry_harvest_ratio", 2.0), 2.0)
    default_step_back = max(20, len(cfg.worker_names) * 5)
    step_back_every = _safe_int(ov_cfg.get("step_back_every_n_solves", default_step_back), default_step_back)
    max_meta_ratio = _safe_float(ov_cfg.get("max_meta_write_ratio", 0.70), 0.70)
    max_rerun_series = max(2, _safe_int(ov_cfg.get("max_rerun_series", 4), 4))
    cross_retry_thresh = max(
        2, _safe_int(ov_cfg.get("cross_window_retry_threshold", _DEFAULT_CROSS_WINDOW_RETRY_THRESHOLD), 6)
    )
    milestone_stall_sec = max(
        600.0, _safe_float(ov_cfg.get("milestone_stall_minutes", _DEFAULT_MILESTONE_STALL_MINUTES), 90.0) * 60.0
    )

    halt = halt_state(cfg)
    ext_blocker = read_external_blocker(cfg)
    is_halted = bool(halt["paused"] or halt["blocked_external"])
    cooldowns = get_active_cooldowns(cfg, prune_expired=not read_only)
    cooling_set = set(cooldowns.get("cooling_worker_ids") or [])

    state = _load_overseer_state(cfg)
    cli_runtime_by_worker: dict[str, dict[str, Any]] = {}
    try:
        if isinstance(pool_status, dict):
            ps = pool_status
        else:
            from .harnesses.dispatch import pool_runtime_status

            ps = pool_runtime_status(cfg)
        for p_rec in ps.get("pools", []) if isinstance(ps, dict) else ():
            if not isinstance(p_rec, dict) or str(p_rec.get("mode") or "") != "cli_dispatch":
                continue
            for w_rec in p_rec.get("workers", ()) or ():
                if not isinstance(w_rec, dict):
                    continue
                wn = str(w_rec.get("worker") or "").strip().lower()
                if not wn:
                    continue
                started_ep = _parse_iso_epoch(w_rec.get("started_at")) if w_rec.get("running") else None
                cli_runtime_by_worker[wn] = {
                    "is_cli": True,
                    "running": bool(w_rec.get("running")),
                    "started_epoch": float(started_ep) if started_ep is not None else 0.0,
                    "log_path": str(w_rec.get("log_path") or "").strip(),
                }
    except Exception:
        cli_runtime_by_worker = {}
    all_cli_stopped = (
        bool(cli_runtime_by_worker)
        and len(cli_runtime_by_worker) >= len(cfg.worker_names)
        and not any(v["running"] for v in cli_runtime_by_worker.values())
    )
    prev_tick = float(state.get("last_tick_epoch") or 0.0)
    was_halted = bool(state.get("was_halted", False))
    was_all_cli_stopped = bool(state.get("was_all_cli_stopped", False))
    hyg_cfg = cfg.data.get("hygiene") if isinstance(cfg.data.get("hygiene"), dict) else {}
    hyg_iv_spec = CONFIG_FIELD_BOUNDS["hygiene"]["interval_sec"]
    hygiene_interval = max(
        float(hyg_iv_spec["min"]),
        min(
            float(hyg_iv_spec["max"]),
            _safe_float(hyg_cfg.get("interval_sec", hyg_iv_spec["default"]), float(hyg_iv_spec["default"])),
        ),
    )
    max_tick_accrual = max(300.0, hygiene_interval * 3.0)

    solves = _collect_verified_solves(cfg, all_events)
    fleet_halts, worker_halts = _build_halt_and_cooldown_intervals(cfg, all_events, state, now)
    velocity = compute_verified_solves_per_hour(
        cfg,
        state=state,
        _events=all_events,
        _now=now,
        _solves=solves,
        _halts=(fleet_halts, worker_halts),
    )
    total_verified = int(velocity["fleet"]["total_verified"])

    latest_fleet_solve_epoch = max((float(s["ts_epoch"]) for s in solves), default=0.0)
    latest_worker_solve_epoch: dict[str, float] = {}
    for s in solves:
        sw = str(s.get("worker") or "")
        ts_ep = float(s["ts_epoch"])
        if sw and ts_ep > latest_worker_solve_epoch.get(sw, 0.0):
            latest_worker_solve_epoch[sw] = ts_ep

    # Advance fleet active clock (frozen when halted/stopped; reset fresh when resuming from inactive state)
    fleet_active_sec = float(state.get("fleet_active_seconds_since_solve") or 0.0)
    fleet_inactive_now = is_halted or all_cli_stopped
    fleet_was_inactive = was_halted or was_all_cli_stopped
    fleet_active_delta = 0.0
    if prev_tick > 0.0 and now > prev_tick:
        eff_start = max(prev_tick, now - max_tick_accrual)
        if fleet_inactive_now:
            fleet_active_delta = 0.0
        elif fleet_was_inactive:
            res_ts = _latest_resume_epoch(all_events, prev_tick, now)
            if res_ts is not None and now > res_ts:
                res_start = max(res_ts, eff_start)
                halted_after = _overlap_seconds(fleet_halts, res_start, now)
                fleet_active_delta = max(0.0, (now - res_start) - halted_after)
            else:
                fleet_active_delta = 0.0
        else:
            halted_ov = _overlap_seconds(fleet_halts, eff_start, now)
            fleet_active_delta = max(0.0, (now - eff_start) - halted_ov)

    prev_verified_total = int(state.get("last_verified_total") or 0)
    if total_verified > prev_verified_total or (prev_tick > 0.0 and latest_fleet_solve_epoch > prev_tick):
        if fleet_inactive_now or latest_fleet_solve_epoch <= 0.0:
            fleet_active_sec = 0.0
        else:
            halted_since_solve = _overlap_seconds(fleet_halts, latest_fleet_solve_epoch, now)
            fleet_active_sec = max(0.0, min(fleet_active_delta, max(0.0, (now - latest_fleet_solve_epoch) - halted_since_solve)))
    elif not fleet_inactive_now and fleet_was_inactive:
        fleet_active_sec = fleet_active_delta
    else:
        fleet_active_sec += fleet_active_delta

    state["fleet_active_seconds_since_solve"] = round(fleet_active_sec, 2)
    state["last_verified_total"] = total_verified
    state["was_halted"] = is_halted
    state["was_all_cli_stopped"] = all_cli_stopped
    state["last_tick_epoch"] = round(now, 2)
    state["last_tick_utc"] = utc_now_iso()
    state["halted_intervals"] = [
        {"start": round(s, 2), "end": round(e, 2)}
        for s, e in fleet_halts
        if e >= now - _STATE_INTERVAL_RETENTION_SEC
    ][-100:]

    # Host snapshot, resource budget, and compile gate (computed BEFORE worker loop for active liveness!)
    snap = host if host is not None else probe_host()
    budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
    gate_snap = _read_compile_gate_snapshot(cfg, budget, read_only=read_only)
    slots_active = int(gate_snap.get("active_count", len(gate_snap.get("active_slots", []))))
    slots_max = int(gate_snap.get("max_slots", budget.max_concurrent_compiles))

    # Union of configured workers + any active lock/heartbeat worker IDs (excluding reserved IDs)
    uninitialized_no_config = not cfg.config_path.is_file() and not cfg.paths.claims_dir.is_dir()
    worker_list: list[str] = [] if uninitialized_no_config else list(cfg.worker_names)
    known_set = set(worker_list)
    reserved_non_workers = set(RESERVED_WORKER_IDS) | {""}
    for w_extra in sorted(locks_by_worker.keys()):
        if w_extra not in reserved_non_workers and not w_extra.startswith("submitter") and w_extra not in known_set:
            worker_list.append(w_extra)
            known_set.add(w_extra)
    if cfg.paths.heartbeats_dir.is_dir() and not _is_link_or_junction(cfg.paths.heartbeats_dir):
        for hbf in sorted(cfg.paths.heartbeats_dir.glob("*.json")):
            if _is_link_or_junction(hbf) or not hbf.is_file():
                continue
            wn = hbf.stem
            if wn not in reserved_non_workers and not wn.startswith("submitter") and wn not in known_set:
                hb_ep: float | None = None
                try:
                    hb_data = _loads_strict_json(hbf.read_text(encoding="utf-8"))
                    if isinstance(hb_data, dict):
                        raw_ep = hb_data.get("ts_epoch")
                        if isinstance(raw_ep, (int, float)) and not isinstance(raw_ep, bool) and math.isfinite(float(raw_ep)):
                            hb_ep = float(raw_ep)
                except Exception:
                    hb_ep = None
                if hb_ep is None:
                    try:
                        hb_ep = hbf.stat().st_mtime
                    except OSError:
                        continue
                if (now - hb_ep) <= _UNCONFIGURED_HB_FRESH_SEC:
                    worker_list.append(wn)
                    known_set.add(wn)

    # Map active CompileSlotGate slots & live remote compile slots -> worker -> list of slot ages (minutes)
    remote_slots = snapshot_remote_compile_slots(cfg, reap=False)
    active_slots_by_worker: dict[str, list[float]] = {}
    remote_slot_by_worker: dict[str, dict[str, Any]] = {}
    for slot in gate_snap.get("active_slots", []) or []:
        if not isinstance(slot, dict):
            continue
        sw = _normalize_attribution_worker(slot.get("worker")) or _extract_slot_worker(
            str(slot.get("label") or ""), known_set
        )
        if sw:
            if sw not in reserved_non_workers and not sw.startswith("submitter") and sw not in known_set:
                worker_list.append(sw)
                known_set.add(sw)
            age_min = max(0.0, _safe_float(slot.get("age_sec"), 0.0) / 60.0)
            active_slots_by_worker.setdefault(sw, []).append(age_min)
    for rslot in remote_slots:
        rw = _normalize_attribution_worker(rslot.get("worker"))
        if rw:
            if rw not in reserved_non_workers and not rw.startswith("submitter") and rw not in known_set:
                worker_list.append(rw)
                known_set.add(rw)
            age_min = max(0.0, _safe_float(rslot.get("age_sec"), 0.0) / 60.0)
            active_slots_by_worker.setdefault(rw, []).append(age_min)
            prev_r = remote_slot_by_worker.get(rw)
            if prev_r is None or int(rslot.get("age_sec") or 0) >= int(prev_r.get("age_sec") or 0):
                remote_slot_by_worker[rw] = rslot

    # Pre-index per-worker recent failure events, 1h/total compile check counters, and 48h handoff timestamps
    failure_events_by_worker: dict[str, list[float]] = {}
    latest_handoff_48h_by_worker: dict[str, float] = {}
    checks_1h_by_worker: dict[str, int] = {}
    checks_pass_1h_by_worker: dict[str, int] = {}
    checks_total_by_worker: dict[str, int] = {}
    checks_pass_total_by_worker: dict[str, int] = {}
    quick_releases_by_worker: dict[str, int] = {}
    latest_claim_by_wp: dict[tuple[str, str], float] = {}
    handed_off_wp: set[tuple[str, str]] = set()
    total_checks_1h = 0
    pass_checks_1h = 0
    cutoff_1h = now - 3600.0
    lookback_fail_start = now - max(window_minutes * 60.0, 4.0 * 3600.0)
    for ev in all_events:
        if not isinstance(ev, dict):
            continue
        ew = _normalize_attribution_worker(ev.get("worker"))
        if not ew:
            continue
        ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts"))
        if ts_ep is None:
            continue
        kind = str(ev.get("kind") or "")
        ev_pid = clean_problem_id(str(ev.get("problem") or ev.get("problem_id") or ev.get("target") or ""))
        if kind == "claim" and ev_pid:
            wp_key = (ew, ev_pid)
            latest_claim_by_wp[wp_key] = ts_ep
            handed_off_wp.discard(wp_key)
        elif kind in ("handoff", "atomic_handoff", "submit_ok", "atomic_submit_ok"):
            if ev_pid:
                handed_off_wp.add((ew, ev_pid))
            raw_items = ev.get("items")
            if isinstance(raw_items, list):
                for raw_it in raw_items:
                    cand = (
                        str(raw_it.get("problem") or raw_it.get("problem_id") or "")
                        if isinstance(raw_it, dict)
                        else str(raw_it or "")
                    )
                    cp = clean_problem_id(cand)
                    if cp:
                        handed_off_wp.add((ew, cp))
        elif kind == "claim_release" and ev_pid and ts_ep >= since:
            wp_key = (ew, ev_pid)
            claim_ts = latest_claim_by_wp.get(wp_key)
            if claim_ts is not None and 0.0 <= (ts_ep - claim_ts) < 30.0 and wp_key not in handed_off_wp:
                quick_releases_by_worker[ew] = quick_releases_by_worker.get(ew, 0) + 1
            latest_claim_by_wp.pop(wp_key, None)
            handed_off_wp.discard(wp_key)
        if kind == "compile":
            checks_total_by_worker[ew] = checks_total_by_worker.get(ew, 0) + 1
            is_ok_check = _safe_int(ev.get("rc", 0), 0) == 0
            if is_ok_check:
                checks_pass_total_by_worker[ew] = checks_pass_total_by_worker.get(ew, 0) + 1
            if ts_ep >= cutoff_1h:
                total_checks_1h += 1
                checks_1h_by_worker[ew] = checks_1h_by_worker.get(ew, 0) + 1
                if is_ok_check:
                    pass_checks_1h += 1
                    checks_pass_1h_by_worker[ew] = checks_pass_1h_by_worker.get(ew, 0) + 1
        is_fail = (
            (kind == "compile" and _safe_int(ev.get("rc", 0), 0) != 0)
            or kind in ("compile_lint_fail", "submit_fail")
        )
        if is_fail and ts_ep >= lookback_fail_start:
            failure_events_by_worker.setdefault(ew, []).append(ts_ep)
        if kind in ("handoff", "atomic_handoff", "atomic_submit_ok", "submit_ok") and ts_ep >= cutoff_48h:
            if ts_ep > latest_handoff_48h_by_worker.get(ew, 0.0):
                latest_handoff_48h_by_worker[ew] = ts_ep

    workers_state = state.setdefault("workers", {})
    workers_report: list[dict[str, Any]] = []
    fleet_parity_files: list[str] = []

    for w in worker_list:
        w_events = [e for e in events if _normalize_attribution_worker(e.get("worker")) == w]
        compiles = [e for e in w_events if e.get("kind") in ("compile", "compile_lint_fail")]
        compile_fails = [
            e
            for e in w_events
            if (e.get("kind") == "compile" and _safe_int(e.get("rc", 0), 0) != 0)
            or e.get("kind") == "compile_lint_fail"
        ]
        discovers = [e for e in w_events if e.get("kind") == "discover"]
        claims_ev = [e for e in w_events if e.get("kind") == "claim"]
        handoffs = [e for e in w_events if e.get("kind") in ("handoff", "atomic_submit_ok", "atomic_handoff")]
        raced_mid = [e for e in w_events if e.get("kind") == "raced_mid_flight"]
        submit_fails = [e for e in w_events if e.get("kind") == "submit_fail"]
        unread_msgs = [] if _maildir_has_link(cfg, w) else read_inbox(cfg, w, unread_only=True)
        unread_inbox = len(unread_msgs)
        unread_inbox_ids = [
            str(m.get("id") or "")
            for m in unread_msgs
            if isinstance(m, dict) and str(m.get("id") or "")
        ]

        pool_cfg = cfg.worker_pool(w)
        pool_name = str(pool_cfg.get("name") or "") if isinstance(pool_cfg, dict) else ""
        raw_cd_rec = is_worker_cooling_down(cfg, w)
        cd_rec: dict[str, Any] | None = None
        if isinstance(raw_cd_rec, dict):
            cd_rec = dict(raw_cd_rec)
            until_ep = _safe_float(cd_rec.get("until_epoch"), 0.0)
            if until_ep <= 0.0 and cd_rec.get("until_utc"):
                parsed_ep = _parse_iso_epoch(cd_rec.get("until_utc"))
                if parsed_ep is not None:
                    until_ep = parsed_ep
                    cd_rec["until_epoch"] = round(until_ep, 2)
            if "remaining_sec" not in cd_rec and until_ep > 0.0:
                cd_rec["remaining_sec"] = max(0, int(round(until_ep - now)))
        is_cooling = cd_rec is not None
        if is_cooling:
            cooling_set.add(w)

        disk = _scan_worker_disk_activity(
            cfg,
            w,
            since_epoch=since,
            cutoff_48h=cutoff_48h,
            max_proof_bytes=max_proof_bytes,
        )

        # Update per-worker persistent cross-window state
        prev_ws = workers_state.get(w) if isinstance(workers_state.get(w), dict) else {}
        w_was_cooling = bool(prev_ws.get("was_cooling_down", False))
        w_active_sec = max(0.0, _safe_float(prev_ws.get("active_seconds_since_solve"), 0.0))
        w_prev_verified = max(0, _safe_int(prev_ws.get("last_verified_total"), 0))
        w_cur_verified = int(velocity["by_worker"].get(w, {}).get("total", 0))
        w_latest_solve = latest_worker_solve_epoch.get(w, 0.0)
        w_ivs = worker_halts.get(w, fleet_halts)

        cli_info = cli_runtime_by_worker.get(w)
        w_is_cli = bool(cli_info and cli_info.get("is_cli"))
        w_is_running = bool(cli_info.get("running")) if w_is_cli else True
        w_started_ep = float(cli_info.get("started_epoch") or 0.0) if (w_is_cli and w_is_running) else 0.0
        w_is_stopped = w_is_cli and not w_is_running
        prev_was_running = bool(prev_ws.get("was_running", True))
        prev_started_ep = max(0.0, _safe_float(prev_ws.get("last_session_started_epoch"), 0.0))

        w_halted_now = is_halted or is_cooling or w_is_stopped
        w_was_halted = was_halted or w_was_cooling or (w_is_cli and not prev_was_running)
        restarted_session = (
            w_is_cli
            and w_is_running
            and w_started_ep > 0.0
            and (not prev_was_running or (prev_started_ep > 0.0 and w_started_ep > prev_started_ep + 1.0))
        )
        recent_res_ts = _latest_resume_epoch(all_events, max(0.0, now - 86400.0), now, worker=w, pool_name=pool_name)

        w_active_delta = 0.0
        if prev_tick > 0.0 and now > prev_tick:
            w_eff_start = max(prev_tick, now - max_tick_accrual)
            if w_halted_now:
                w_active_delta = 0.0
            elif w_was_halted:
                res_ts = _latest_resume_epoch(all_events, prev_tick, now, worker=w, pool_name=pool_name)
                if res_ts is not None and now > res_ts:
                    res_start = max(res_ts, w_eff_start)
                    w_active_delta = max(0.0, (now - res_start) - _overlap_seconds(w_ivs, res_start, now))
                else:
                    w_active_delta = 0.0
            else:
                w_active_delta = max(0.0, (now - w_eff_start) - _overlap_seconds(w_ivs, w_eff_start, now))

        if w_is_stopped:
            w_active_sec = 0.0
        elif is_halted or is_cooling:
            pass
        else:
            if w_cur_verified > w_prev_verified or (prev_tick > 0.0 and w_latest_solve > prev_tick):
                if w_latest_solve <= 0.0:
                    w_active_sec = 0.0
                else:
                    h_since = _overlap_seconds(w_ivs, w_latest_solve, now)
                    w_active_sec = max(0.0, min(w_active_delta, max(0.0, (now - w_latest_solve) - h_since)))
            elif restarted_session:
                w_active_sec = max(0.0, (now - w_started_ep) - _overlap_seconds(w_ivs, w_started_ep, now))
            elif w_was_halted:
                w_active_sec = w_active_delta
            else:
                w_active_sec += w_active_delta

            if w_is_cli and w_is_running and w_started_ep > 0.0:
                w_active_sec = min(
                    w_active_sec,
                    max(0.0, (now - w_started_ep) - _overlap_seconds(w_ivs, w_started_ep, now)),
                )
            if recent_res_ts is not None and recent_res_ts <= now:
                w_active_sec = min(
                    w_active_sec,
                    max(0.0, (now - recent_res_ts) - _overlap_seconds(w_ivs, recent_res_ts, now)),
                )

        # Code-write-aware CROSS_WINDOW_RETRY_BURN tracking (reset_on_code_write + reset on verified solve)
        prev_retry_count = max(0, _safe_int(prev_ws.get("retry_burn_count"), 0))
        prev_fail_wm = max(0.0, _safe_float(prev_ws.get("last_failure_epoch"), 0.0))
        prev_code_hash = str(prev_ws.get("last_code_hash") or "")
        prev_code_mtime = max(0.0, _safe_float(prev_ws.get("last_code_mtime"), 0.0))
        prev_win_fails = max(0, _safe_int(prev_ws.get("windows_with_failures"), 0))
        prev_win_fail_ep = max(0.0, _safe_float(prev_ws.get("last_win_fail_epoch"), 0.0))
        has_prev_ws = bool(prev_ws)

        cur_code_hash = str(disk["prod_code_hash"])
        latest_code_mtime = float(disk["latest_prod_lean_mtime"])
        w_fail_ts = sorted(failure_events_by_worker.get(w, []))

        retry_count = prev_retry_count
        fail_wm = prev_fail_wm
        win_fails = prev_win_fails
        win_fail_ep = prev_win_fail_ep

        # 1) Reset if a verified solve landed after the previous failure watermark
        if w_cur_verified > w_prev_verified or (w_latest_solve > 0.0 and w_latest_solve >= fail_wm):
            retry_count = 0
            win_fails = 0
            win_fail_ep = 0.0
            if w_latest_solve > fail_wm:
                fail_wm = w_latest_solve

        # 2) reset_on_code_write: reset only when prod .lean hash changed AND latest mtime strictly advanced
        code_changed = (
            has_prev_ws
            and cur_code_hash != prev_code_hash
            and bool(cur_code_hash)
            and latest_code_mtime > prev_code_mtime
        )
        if code_changed:
            retry_count = 0
            win_fails = 0
            win_fail_ep = 0.0
            # Only count failures strictly after the material code write (small 50ms tolerance for FS mtime granularity)
            write_floor = max(fail_wm, latest_code_mtime - 0.05)
            new_fails = [t for t in w_fail_ts if t > write_floor]
        else:
            new_fails = [t for t in w_fail_ts if t > fail_wm]

        if new_fails:
            retry_count += len(new_fails)
            fail_wm = max(fail_wm, new_fails[-1])
            win_sec = max(60.0, float(window_minutes) * 60.0)
            for ts in new_fails:
                if win_fail_ep <= 0.0 or (ts - win_fail_ep) >= win_sec:
                    win_fails += 1
                    win_fail_ep = ts

        workers_state[w] = {
            "active_seconds_since_solve": round(w_active_sec, 2),
            "was_cooling_down": is_cooling,
            "was_running": w_is_running,
            "last_session_started_epoch": round(w_started_ep, 2),
            "last_verified_total": w_cur_verified,
            "retry_burn_count": retry_count,
            "windows_with_failures": win_fails,
            "last_win_fail_epoch": round(win_fail_ep, 6),
            "last_failure_epoch": round(fail_wm, 6),
            "last_code_hash": cur_code_hash,
            "last_code_mtime": round(latest_code_mtime, 6),
            "cooldown_intervals": [
                {"start": round(s, 2), "end": round(e, 2)}
                for s, e in w_ivs
                if e >= now - _STATE_INTERVAL_RETENTION_SEC
            ][-50:],
        }

        # Worker heartbeat & active liveness computation
        hb_file = cfg.paths.heartbeats_dir / f"{w}.json"
        hb_age_min: float | None = None
        last_action = ""
        if not _is_link_or_junction(cfg.paths.heartbeats_dir) and not _is_link_or_junction(hb_file) and hb_file.is_file():
            try:
                hb = _loads_strict_json(hb_file.read_text(encoding="utf-8"))
                if not isinstance(hb, dict):
                    raise ValueError("heartbeat is not a dict")
                hb_age_min = round(max(0.0, (now - float(hb.get("ts_epoch", hb_file.stat().st_mtime))) / 60.0), 1)
                last_action = str(hb.get("kind", ""))
            except Exception:
                try:
                    hb_age_min = round(max(0.0, (now - hb_file.stat().st_mtime) / 60.0), 1)
                except OSError:
                    pass

        w_locks = locks_by_worker.get(w, [])
        w_slot_ages = active_slots_by_worker.get(w, [])
        has_active_compile_slot = bool(w_slot_ages)

        liveness_candidates: list[float] = []
        if hb_age_min is not None:
            liveness_candidates.append(hb_age_min)
        if w_locks:
            liveness_candidates.append(min(float(lk.get("heartbeat_age_min", lk["age_min"])) for lk in w_locks))
        if w_slot_ages:
            liveness_candidates.append(min(w_slot_ages))
        if w_is_cli and w_is_running:
            if w_started_ep > 0.0:
                liveness_candidates.append(max(0.0, (now - w_started_ep) / 60.0))
            lp_raw = str(cli_info.get("log_path") or "").strip() if cli_info else ""
            if lp_raw:
                lp_obj = Path(lp_raw)
                if not _is_link_or_junction(lp_obj) and lp_obj.is_file():
                    try:
                        liveness_candidates.append(max(0.0, (now - lp_obj.stat().st_mtime) / 60.0))
                    except OSError:
                        pass
        if latest_code_mtime > 0.0 and latest_code_mtime <= now:
            liveness_candidates.append(max(0.0, (now - latest_code_mtime) / 60.0))
        if recent_res_ts is not None and recent_res_ts <= now:
            liveness_candidates.append(max(0.0, (now - recent_res_ts) / 60.0))
        liveness_age_min: float | None = round(min(liveness_candidates), 1) if liveness_candidates else None

        flags: list[str] = []

        # CLAIM_OVER_20M strictly uses immutable claimed_utc (age_min), never renewed mtime!
        for lk in w_locks:
            if lk["age_min"] >= claim_warn:
                flags.append(f"CLAIM_OVER_{int(claim_warn)}M ({lk['problem']}: {lk['age_min']}m)")

        eff_idle_warn = idle_warn
        # IDLE_OR_STALLED & MILESTONE_STALL suppressed while cooling down, halted, stopped, or holding an active compile slot
        if not is_cooling and not is_halted and not w_is_stopped:
            if liveness_age_min is not None and liveness_age_min >= eff_idle_warn and not has_active_compile_slot:
                flags.append(f"IDLE_OR_STALLED ({liveness_age_min}m)")
            if w_active_sec >= milestone_stall_sec and not has_active_compile_slot:
                flags.append(f"MILESTONE_STALL ({round(w_active_sec / 60.0, 1)}m active without verified solve)")

        # Disk-mtime-aware ZERO_COMPILE_SHOPPING (do not flag if worker wrote/updated a prod .lean file in window)
        if (
            len(discovers) + len(claims_ev) >= 4
            and len(compiles) == 0
            and len(handoffs) == 0
            and disk["recent_prod_lean_writes"] == 0
        ):
            flags.append("ZERO_COMPILE_SHOPPING")

        quick_releases = int(quick_releases_by_worker.get(w, 0))
        if not is_cooling and not is_halted and not w_is_stopped and quick_releases >= 5:
            flags.append(f"CLAIM_SHOPPING_CHURN ({quick_releases} <30s releases in {window_minutes}m)")

        if len(compile_fails) >= 6 and len(handoffs) == 0:
            flags.append(f"HIGH_COMPILE_RETRY_BURN ({len(compile_fails)} failed compiles)")

        if retry_count >= cross_retry_thresh and (win_fails >= 2 or retry_count > len(compile_fails)):
            flags.append(
                f"CROSS_WINDOW_RETRY_BURN ({retry_count} failures across windows without prod .lean edit/solve)"
            )

        # META_WORK_RATIO: scratch/script writes > max_meta_write_ratio with >= 4 writes and 0 prod .lean writes
        total_recent_writes = (
            disk["recent_meta_writes"] + disk["recent_prod_lean_writes"] + disk["recent_other_prod_writes"]
        )
        if (
            total_recent_writes >= 4
            and disk["recent_prod_lean_writes"] == 0
            and (disk["recent_meta_writes"] / total_recent_writes) > max_meta_ratio
        ):
            ratio_pct = round(100.0 * disk["recent_meta_writes"] / total_recent_writes)
            flags.append(
                f"META_WORK_RATIO ({disk['recent_meta_writes']}/{total_recent_writes} = {ratio_pct}% meta/scratch, 0 prod .lean)"
            )

        # RERUN_SERIES_BLOAT: >= max_rerun_series versioned probe files sharing stem in 48h without handoff
        last_ho = latest_handoff_48h_by_worker.get(w, 0.0)
        best_series: tuple[str, int] | None = None
        for stem, grp in disk["rerun_groups"].items():
            if grp["count"] >= max_rerun_series and last_ho < grp["earliest_mtime"]:
                if best_series is None or grp["count"] > best_series[1]:
                    best_series = (stem, grp["count"])
        if best_series is not None:
            flags.append(
                f"RERUN_SERIES_BLOAT ({best_series[0]}: {best_series[1]} versioned scratch files in 48h without handoff)"
            )

        # OVERSIZED_SCRATCH: .lean file in scratch/ exceeding max_proof_bytes
        if disk["oversized_scratch"]:
            top_name, top_sz = disk["oversized_scratch"][0]
            flags.append(
                f"OVERSIZED_SCRATCH ({top_name}: {top_sz / 1024:.1f} KiB > {max_proof_bytes / 1024:.0f} KiB)"
            )

        # DOWNSTREAM_LIMIT_PARITY: production .lean file > 90% of effective max_proof_bytes
        if disk["parity_prod_files"]:
            p_rel, p_sz, p_lim = disk["parity_prod_files"][0]
            flags.append(
                f"DOWNSTREAM_LIMIT_PARITY ({p_rel}: {p_sz / 1024:.1f} KiB > 90% of {p_lim / 1024:.0f} KiB)"
            )
            fleet_parity_files.append(f"{w}:{p_rel}")

        if w not in cfg.worker_names:
            flags.append("UNCONFIGURED_WORKER")

        if is_cooling:
            w_state_label = "QUOTA_COOLDOWN"
        elif halt["blocked_external"]:
            w_state_label = "BLOCKED_EXTERNAL"
        elif halt["paused"]:
            w_state_label = "PAUSED"
        elif has_active_compile_slot:
            w_state_label = "COMPILING"
        elif w_locks:
            w_state_label = "ACTIVE"
        else:
            w_state_label = "IDLE"

        workers_report.append(
            {
                "worker": w,
                "state": w_state_label,
                "pool": pool_name,
                "harness": cfg.worker_harness(w),
                "cooldown": cd_rec,
                "idle_min": liveness_age_min,
                "hb_age_min": hb_age_min,
                "active_compile_slot": has_active_compile_slot,
                "active_compile_file": str((remote_slot_by_worker.get(w) or {}).get("target") or ""),
                "active_compile_age_sec": int((remote_slot_by_worker.get(w) or {}).get("age_sec") or 0),
                "active_seconds_since_solve": round(w_active_sec, 1),
                "retry_burn_count": retry_count,
                "last_action": last_action,
                "unread_inbox": unread_inbox,
                "unread_inbox_ids": unread_inbox_ids,
                "verified_solves_per_hour": velocity["by_worker"].get(
                    w,
                    {
                        "1h": 0.0,
                        "4h": 0.0,
                        "24h": 0.0,
                        "total": 0,
                        "counts": {"1h": 0, "4h": 0, "24h": 0},
                        "reductions_total": 0,
                        "reductions_counts": {"1h": 0, "4h": 0, "24h": 0},
                    },
                ),
                "active_claims": [
                    {
                        "problem": l["problem"],
                        "age_min": l["age_min"],
                        "heartbeat_age_min": l.get("heartbeat_age_min", l["age_min"]),
                    }
                    for l in w_locks
                ],
                "window_stats": {
                    "discover": len(discovers),
                    "claim": len(claims_ev),
                    "compile": len(compiles),
                    "compile_pass": max(0, len(compiles) - len(compile_fails)),
                    "compile_fail": len(compile_fails),
                    "checks_1h": checks_1h_by_worker.get(w, 0),
                    "checks_pass_1h": checks_pass_1h_by_worker.get(w, 0),
                    "checks_total": checks_total_by_worker.get(w, 0),
                    "checks_pass_total": checks_pass_total_by_worker.get(w, 0),
                    "handoff": len(handoffs),
                    "quick_releases": quick_releases,
                    "raced_mid_flight": len(raced_mid),
                    "submit_fail": len(submit_fails),
                },
                "flags": flags or [_NO_AUTO_FLAGS_LABEL],
            }
        )

    backend_name = "local"
    backend_err = ""
    backend_untrusted_msg = ""
    slots_from_backend = False
    if isinstance(backend_health, dict):
        backend_name = str(backend_health.get("backend") or backend_health.get("name") or "unknown")
        backend_untrusted_msg = str(
            backend_health.get("untrusted_msg") or backend_health.get("backend_untrusted_msg") or ""
        )
        backend_err = str(backend_health.get("error") or backend_health.get("backend_err") or "")
        bh_active = backend_health.get("compile_slots_active")
        bh_max = backend_health.get("compile_slots_max")
        if _is_real_int(bh_active):
            slots_active = bh_active
        if _is_real_int(bh_max):
            slots_max = bh_max
            slots_from_backend = True
    else:
        try:
            active_backend = backend if backend is not None else load_backend(cfg)
            backend_name = getattr(active_backend, "name", "unknown")
            if hasattr(active_backend, "resource_status") and callable(getattr(active_backend, "resource_status")):
                rs = active_backend.resource_status()
                if isinstance(rs, dict):
                    rs_active = rs.get("compile_slots_active")
                    rs_max = rs.get("compile_slots_max")
                    if _is_real_int(rs_active):
                        slots_active = rs_active
                    if _is_real_int(rs_max):
                        slots_max = rs_max
                        slots_from_backend = True
        except PermissionError as exc:
            bcfg_raw = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
            backend_name = str(bcfg_raw.get("provider") or "plugin").strip() or "plugin"
            backend_untrusted_msg = str(exc)
        except Exception as exc:
            backend_name = "error"
            backend_err = str(exc)

    if backend_name != "local" and remote_slots:
        slots_active = max(slots_active, len(remote_slots))
        slots_max = max(slots_max, slots_active)

    claimed_pids = {str(lk.get("problem") or "") for lk in locks if lk.get("problem")}
    sub = _submitter_summary(cfg)
    ref = _refresher_summary(cfg, claimed_pids=claimed_pids)
    sys_summary = summarize_ledger(cfg)
    open_rescues = list_rescue_bundles(cfg, include_claimed=False, include_closed=False)

    fleet_flags: list[str] = []

    if backend_untrusted_msg:
        fleet_flags.append(f"BACKEND_PLUGIN_UNTRUSTED ({backend_untrusted_msg[:80]})")
    elif backend_err:
        fleet_flags.append(f"BACKEND_LOAD_ERROR ({backend_err[:80]})")
    failed_recent_n = int(sub["handoff"].get("failed_recent_1h", sub["handoff"]["failed"]))
    if failed_recent_n > 0:
        fleet_flags.append(f"HANDOFF_FAILURES ({failed_recent_n})")

    # BACKLOG_PRESSURE: pending count >= backlog_warn_count OR oldest actionable pending age >= backlog_warn_oldest_min
    pending_n = int(sub["handoff"]["pending"])
    oldest_pend_min = float(sub["oldest_pending_min"])
    actionable_oldest_min = float(sub.get("oldest_actionable_pending_min", oldest_pend_min))
    if pending_n >= backlog_warn_count or (pending_n > 0 and actionable_oldest_min >= backlog_warn_oldest_min):
        fleet_flags.append(f"BACKLOG_PRESSURE (pending={pending_n}, oldest={actionable_oldest_min:.1f}m)")

    alive_submitters = {k for k, v in sub["heartbeats"].items() if v.get("alive")}
    if pending_n > 0 and not alive_submitters:
        fleet_flags.append("SUBMITTER_OFFLINE_WITH_PENDING")
    local_submitter_slot_live = any(
        str(s.get("worker") or "").strip().lower().startswith("submitter")
        or str(s.get("label") or "").strip().lower().startswith("verify:")
        for s in (gate_snap.get("active_slots") or [])
        if isinstance(s, dict)
    )
    submitter_slot_live = (
        any(str(s.get("worker") or "").startswith("submitter") for s in remote_slots)
        or local_submitter_slot_live
        if backend_name != "local"
        else (slots_active > 0)
    )
    sub["submitter_slot_live"] = bool(submitter_slot_live)
    stale_proc_thresh = stale_processing_threshold_sec(
        submitter_slot_live=bool(alive_submitters and submitter_slot_live)
    )
    if sub["handoff"]["processing"] > 0 and (not alive_submitters or sub["oldest_processing_sec"] > stale_proc_thresh):
        fleet_flags.append(f"STALE_PROCESSING ({sub['handoff']['processing']})")
    for sname in cfg.submitter_names:
        unsent_n = sub["batch"]["per_repo_unsent"].get(sname, 0)
        if unsent_n > 0 and sname not in alive_submitters:
            fleet_flags.append(f"OFFLINE_SUBMITTER_UNSENT ({sname}: {unsent_n})")
        elif len(cfg.submitter_names) > 1 and sname in sub["heartbeats"] and sname not in alive_submitters:
            fleet_flags.append(f"SUBMITTER_OFFLINE ({sname})")
    if sub["consecutive_send_failures"] >= 3:
        from .submitter import _read_site_upload_backoff

        _rb = _read_site_upload_backoff(cfg, now=now)
        if isinstance(_rb, dict) and str(_rb.get("reason") or "") == "site_pending_cap":
            _rem_min = max(1, int(round(max(0.0, float(_rb.get("until_epoch") or 0.0) - now) / 60.0)))
            _q_n = int((velocity.get("fleet") or {}).get("queued_verified_total") or 0)
            fleet_flags.append(
                f"SITE_UPLOAD_CAP_BACKOFF ({_q_n} locally verified waiting on LeftToSolve 100 MB cap; retry in {_rem_min}m)"
            )
        else:
            fleet_flags.append(f"REPEATED_SEND_FAILURES ({sub['consecutive_send_failures']})")
    if sub["stale_locks"]:
        fleet_flags.append(f"STALE_GIT_OR_BATCH_LOCKS ({len(sub['stale_locks'])})")

    refresh_int = _safe_float(cfg.data.get("discovery", {}).get("refresh_interval_sec", 480), 480.0)
    stale_q_thresh = max(1800.0, refresh_int * 3.0)
    if ref["tree_corrupt"] or ref["root_corrupt"]:
        fleet_flags.append("QUEUE_CORRUPT")
    elif (ref["tree_age_sec"] is not None and ref["tree_age_sec"] > stale_q_thresh) or (
        ref["root_age_sec"] is not None and ref["root_age_sec"] > stale_q_thresh
    ):
        fleet_flags.append("QUEUE_STALE")

    # QUEUE_EXHAUSTION_APPROACHING: unclaimed queue items < 2 * active_worker_count (only when queue files exist)
    active_configured_workers = [w for w in cfg.worker_names if w not in cooling_set]
    if (
        ref.get("has_queue_files")
        and ref.get("unclaimed_items") is not None
        and len(active_configured_workers) > 0
        and int(ref["unclaimed_items"]) < 2 * len(active_configured_workers)
    ):
        fleet_flags.append(
            f"QUEUE_EXHAUSTION_APPROACHING (unclaimed={ref['unclaimed_items']} < "
            f"{2 * len(active_configured_workers)} for {len(active_configured_workers)} active workers)"
        )

    # THROUGHPUT_ASYMMETRY + WIN_HARVEST_DUE (evaluated on closing solves, never unclosed partial splits)
    if len(active_configured_workers) >= 2 and not is_halted and asym_ratio > 0.0:
        def _w_closing_count(wid: str, win: str) -> int:
            rec = velocity["by_worker"].get(wid, {})
            cc = rec.get("closing_counts") if isinstance(rec.get("closing_counts"), dict) else rec.get("counts", {})
            return int((cc or {}).get(win, 0))

        def _w_closing_rate(wid: str, win: str) -> float:
            rec = velocity["by_worker"].get(wid, {})
            ckey = f"closing_{win}"
            return float(rec.get(ckey, rec.get(win, 0.0)))

        counts_1h = sum(_w_closing_count(w, "1h") for w in active_configured_workers)
        counts_4h = sum(_w_closing_count(w, "4h") for w in active_configured_workers)
        eval_win = "1h" if counts_1h >= 3 else ("4h" if counts_4h >= 3 else "")
        if eval_win:
            w_rates = [
                (w, _w_closing_rate(w, eval_win))
                for w in active_configured_workers
            ]
            best_w, best_rate = max(w_rates, key=lambda pair: (pair[1], pair[0]))
            med_rate = float(statistics.median([r for _, r in w_rates]))
            if best_rate > 0.0 and best_rate >= asym_ratio * med_rate:
                fleet_flags.append(
                    f"THROUGHPUT_ASYMMETRY (worker-{best_w}: {best_rate:.2f}/hr vs median {med_rate:.2f}/hr over {eval_win})"
                )
                eval_start = now - (3600.0 if eval_win == "1h" else 14400.0)
                best_w_norm = normalize_worker_id(best_w, allow_empty=True)
                harvested_recently = False
                for hrec in sys_summary.get("recent_harvests") or []:
                    if not isinstance(hrec, dict):
                        continue
                    h_src = _normalize_attribution_worker(hrec.get("source_worker"))
                    if not h_src or h_src != best_w_norm:
                        continue
                    h_ts = _parse_iso_epoch(hrec.get("ts_epoch")) or _parse_iso_epoch(hrec.get("ts"))
                    if h_ts is not None and h_ts >= eval_start:
                        harvested_recently = True
                        break
                if not harvested_recently:
                    fleet_flags.append(
                        f"WIN_HARVEST_DUE (harvest & systematize top-worker workflow from worker-{best_w})"
                    )

    # SYSTEMIC_STEP_BACK_DUE (bundle/rescue/active-time cadence, with legacy solve fallback)
    last_sb_solves = int(state.get("last_step_back_solves") or 0)
    last_sb_ep = float(state.get("last_step_back_epoch") or 0.0)
    critic_verdict: dict[str, Any] | None = None
    sb_trig: dict[str, Any] = {}
    try:
        from . import step_back_critic

        critic_verdict = step_back_critic.load_latest_critic_verdict(cfg)
        raw_tb_cnt, raw_tr_cnt = step_back_critic._count_totals(cfg)
        critic_cnts = get_critic_counters(cfg, live_bundles=raw_tb_cnt, live_rescues=raw_tr_cnt)
        tb_cnt = critic_cnts["bundles_completed_total"]
        tr_cnt = critic_cnts["rescues_created_total"]
        sb_trig = step_back_critic.evaluate_critic_trigger(
            cfg,
            state=state,
            now=now,
            total_bundles=tb_cnt,
            total_rescues_created=tr_cnt,
            active_since_last_sec=active_seconds_since(cfg, last_sb_ep, now=now),
        )
        if sb_trig["due"]:
            fleet_flags.append(f"SYSTEMIC_STEP_BACK_DUE ({sb_trig['reason']})")
        elif step_back_every > 0 and (total_verified - last_sb_solves) >= step_back_every:
            fleet_flags.append(
                f"SYSTEMIC_STEP_BACK_DUE ({total_verified - last_sb_solves} verified solves since last step-back; threshold={step_back_every})"
            )
    except Exception:
        if step_back_every > 0 and (total_verified - last_sb_solves) >= step_back_every:
            fleet_flags.append(
                f"SYSTEMIC_STEP_BACK_DUE ({total_verified - last_sb_solves} verified solves since last step-back; threshold={step_back_every})"
            )

    if isinstance(critic_verdict, dict):
        cv_health = str(critic_verdict.get("health") or "").upper()
        cv_path = str(critic_verdict.get("pathology") or "none")
        cv_bad = float(((critic_verdict.get("metrics") or {}).get("weighted_bad_submit_rate")) or 0.0) * 100.0
        if cv_health == "RED":
            fleet_flags.append(
                f"CRITIC_VERDICT_RED (pathology={cv_path}; weighted_bad={cv_bad:.0f}%)"
            )
        elif cv_health == "YELLOW":
            fleet_flags.append(
                f"CRITIC_VERDICT_YELLOW (pathology={cv_path}; weighted_bad={cv_bad:.0f}%)"
            )
        if critic_verdict.get("rescue_bloat"):
            r_noise = float(((critic_verdict.get("metrics") or {}).get("rescue_noise_rate")) or 0.0) * 100.0
            r_open = int(((critic_verdict.get("window_mix") or {}).get("open_rescues_total")) or 0)
            fleet_flags.append(
                f"RESCUE_BLOAT (open={r_open}; noise={r_noise:.0f}%)"
            )

    # DOWNSTREAM_LIMIT_PARITY (memory ceiling & near-cap production files)
    mem_parity_warn = _check_lean_memory_parity(cfg, budget=budget)
    if mem_parity_warn:
        fleet_flags.append(mem_parity_warn)
    if fleet_parity_files:
        fleet_flags.append(f"DOWNSTREAM_LIMIT_PARITY (near-limit prod files: {', '.join(fleet_parity_files[:4])})")

    # Systematization ledger flags (Rule of Two & incomplete Rung 3/4 fixes)
    un_rep = sys_summary.get("unsystematized_repeats") or []
    if un_rep:
        cats = ", ".join(f"{r['category']}({r['open_nudges']})" for r in un_rep[:5])
        fleet_flags.append(f"UNSYSTEMATIZED_REPEAT ({cats})")
    inc_fix = sys_summary.get("incomplete_fixes") or []
    if inc_fix:
        items_str = ", ".join(
            f"{f.get('category') or f.get('pattern') or '?'}[{','.join(f.get('incomplete_reasons', []))}]" for f in inc_fix[:5]
        )
        fleet_flags.append(f"SYSTEMATIZATION_INCOMPLETE ({items_str})")

    # External blocker recheck reminder after configured max_blocked_hours_before_recheck
    if halt["blocked_external"] and _flag_is_file(cfg, cfg.paths.blocked_external_flag):
        eb_cfg = ov_cfg.get("external_blocker") if isinstance(ov_cfg.get("external_blocker"), dict) else {}
        recheck_hrs = _safe_float(eb_cfg.get("max_blocked_hours_before_recheck", 4.0), 4.0)
        if recheck_hrs > 0.0:
            try:
                blk_age_hr = (now - cfg.paths.blocked_external_flag.stat().st_mtime) / 3600.0
                if blk_age_hr >= recheck_hrs:
                    fleet_flags.append(
                        f"EXTERNAL_BLOCKER_RECHECK_DUE ({blk_age_hr:.1f}h >= {recheck_hrs:.1f}h)"
                    )
            except OSError:
                pass

    ownerless = locks_by_worker.get("", [])
    if ownerless:
        fleet_flags.append(f"OWNERLESS_CLAIM_LOCKS ({len(ownerless)})")
    for col in _detect_lock_collisions(cfg, locks):
        fleet_flags.append(f"LOCK_COLLISION ({col})")

    report_was_halted = is_halted
    if not read_only and not (cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir)):
        lock_path = _state_lock_path(cfg)
        try:
            cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
            if not _is_link_or_junction(lock_path):
                with file_lock(lock_path, timeout_sec=10.0) as have_lock:
                    if have_lock:
                        disk_state = _load_overseer_state(cfg)
                        disk_sb = int(disk_state.get("last_step_back_solves") or 0)
                        cur_sb = int(state.get("last_step_back_solves") or 0)
                        disk_sb_utc = str(disk_state.get("last_step_back_utc") or "")
                        cur_sb_utc = str(state.get("last_step_back_utc") or "")
                        disk_sb_ep = float(disk_state.get("last_step_back_epoch") or 0.0)
                        cur_sb_ep = float(state.get("last_step_back_epoch") or 0.0)
                        if (
                            disk_sb > cur_sb
                            or (disk_sb == cur_sb and disk_sb_utc > cur_sb_utc)
                            or disk_sb_ep > cur_sb_ep
                        ):
                            state["last_step_back_solves"] = max(disk_sb, cur_sb)
                            state["last_step_back_utc"] = disk_sb_utc if disk_sb_utc >= cur_sb_utc else cur_sb_utc
                            state["last_step_back_epoch"] = max(disk_sb_ep, cur_sb_ep)
                            state["last_step_back_bundles"] = max(
                                int(disk_state.get("last_step_back_bundles") or 0),
                                int(state.get("last_step_back_bundles") or 0),
                            )
                            state["last_step_back_rescues"] = max(
                                int(disk_state.get("last_step_back_rescues") or 0),
                                int(state.get("last_step_back_rescues") or 0),
                            )
                            last_sb_solves = int(state["last_step_back_solves"])
                            if step_back_every > 0 and (total_verified - last_sb_solves) < step_back_every:
                                fleet_flags = [
                                    f for f in fleet_flags if not f.startswith("SYSTEMIC_STEP_BACK_DUE")
                                ]
                        state["bundles_completed_total"] = max(
                            int(disk_state.get("bundles_completed_total") or 0),
                            int(state.get("bundles_completed_total") or 0),
                            int(state.get("last_step_back_bundles") or 0),
                        )
                        state["rescues_created_total"] = max(
                            int(disk_state.get("rescues_created_total") or 0),
                            int(state.get("rescues_created_total") or 0),
                            int(state.get("last_step_back_rescues") or 0),
                        )
                        state["last_verified_total"] = max(
                            int(disk_state.get("last_verified_total") or 0),
                            int(state.get("last_verified_total") or 0),
                        )
                        disk_tick = float(disk_state.get("last_tick_epoch") or 0.0)
                        if disk_tick > float(state.get("last_tick_epoch") or 0.0):
                            for tick_key in (
                                "workers",
                                "halted_intervals",
                                "fleet_active_seconds_since_solve",
                                "was_halted",
                                "was_all_cli_stopped",
                                "last_tick_epoch",
                            ):
                                if tick_key in disk_state:
                                    state[tick_key] = disk_state[tick_key]
                            state["last_tick_utc"] = str(disk_state.get("last_tick_utc") or state["last_tick_utc"])
                            fleet_active_sec = float(state.get("fleet_active_seconds_since_solve") or 0.0)
                            report_was_halted = bool(state.get("was_halted", is_halted))
                        _save_overseer_state(cfg, state)
        except OSError:
            pass

    paused_flag = (
        "PROJECT_PAUSED.flag"
        if _flag_is_file(cfg, cfg.paths.project_paused_flag)
        else ("PAUSED.flag" if _flag_is_file(cfg, cfg.paths.paused_flag) else "")
    )

    reap_insights: dict[str, Any] = {}
    try:
        reap_full = reap_fleet_telemetry(cfg, write_weights=not read_only)
        adj_items = sorted(
            (reap_full.get("family_adjustments") or {}).items(),
            key=lambda kv: (-kv[1], kv[0]),
        )
        reap_insights = {
            "totals": reap_full.get("totals", {}),
            "family_adjustments": dict(adj_items[:8] + (adj_items[-8:] if len(adj_items) > 8 else [])),
            "failure_clusters": (reap_full.get("failure_clusters") or [])[:10],
            "systematization_candidates": (reap_full.get("systematization_candidates") or [])[:8],
            "scratch_harvest_candidates": (reap_full.get("scratch_harvest_candidates") or [])[:5],
        }
    except Exception:
        reap_insights = {}

    from .discover import load_fleet_strategy

    _uploaded_id_set = {clean_problem_id(str(s.get("id") or "")) for s in solves if str(s.get("id") or "")}
    _queued_all_audit = _collect_local_verified_queued(cfg, all_events, uploaded_ids=_uploaded_id_set)
    _unclosed_audit_ids = _find_unclosed_own_step_ids(cfg, [*solves, *_queued_all_audit])
    queued_closing = [
        s for s in _queued_all_audit if clean_problem_id(str(s.get("id") or "")) not in _unclosed_audit_ids
    ]
    conversion = _compute_conversion_telemetry(
        all_events, now, verified_solves=solves, queued_solves=queued_closing, cfg=cfg
    )
    strategy = load_fleet_strategy(cfg)
    c6 = conversion.get("6h", {})
    c6_claims = int(c6.get("claims") or 0)
    c6_rate = c6.get("conversion_rate")
    if not is_halted and c6_claims >= 12 and c6_rate is not None and float(c6_rate) < 0.10:
        depth_bits = ", ".join(
            f"d{dk}:{dv['solves']}/{dv['claims']}"
            for dk, dv in sorted((c6.get("by_depth") or {}).items(), key=lambda kv: -kv[1]["claims"])[:3]
        )
        leaf_bits = ", ".join(
            f"{lk}:{lv['solves']}/{lv['claims']}"
            for lk, lv in sorted((c6.get("by_leaf") or {}).items(), key=lambda kv: -kv[1]["claims"])[:3]
        )
        fam_bits = ", ".join(
            f"{fk}:{fv['solves']}/{fv['claims']}"
            for fk, fv in sorted((c6.get("by_family") or {}).items(), key=lambda kv: -kv[1]["claims"])[:3]
        )
        resc = c6.get("rescues") or {}
        fleet_flags.append(
            f"LOW_CONVERSION_COLLAPSE ({c6.get('solves', 0)}/{c6_claims} = {float(c6_rate) * 100:.1f}% over 6h; "
            f"depth[{depth_bits}] leaf[{leaf_bits}] fam[{fam_bits}] "
            f"rescues[{resc.get('solves', 0)}/{resc.get('hydrated', 0)}]; adjust claims/strategy.json)"
        )

    cb6 = c6.get("closure_breakdown") or {}
    cb6_total = int(cb6.get("total_atomic_reduction_bundles") or 0)
    cb6_ratio = float(cb6.get("partial_split_ratio") or 0.0)
    if not is_halted and cb6_total >= 6 and cb6_ratio >= 0.50:
        fleet_flags.append(
            f"PARTIAL_SPLIT_FARMING ({cb6.get('partial_r_h1_bundles', 0)}/{cb6_total} = {cb6_ratio * 100:.0f}% "
            f"of 6h reduction bundles left declared hypotheses unclosed; direct_roots={cb6.get('direct_roots', 0)}, "
            f"closed_reductions={cb6.get('closed_reduction_bundles', 0)}; "
            "stop piling unclosed splits onto open trees and focus on closing roots, near-closure leaves, or --rescue helpers)"
        )

    wedges_active: list[dict[str, Any]] = []
    eff_wedge_triggers: dict[str, Any] = {
        "gridlock_triggered": False,
        "gridlock_pools": [],
        "nominated_targets": [],
    }
    recon_grace_sec = 900.0
    try:
        from . import wedge

        recon_grace_sec = float(getattr(wedge, "RECON_BUDGET_SEC", 600)) + 300.0
        wedges_active = wedge.list_active_wedges(cfg, max_closed=10)
        if isinstance(wedge_triggers, dict):
            eff_wedge_triggers = wedge_triggers
        else:
            eff_wedge_triggers = wedge.detect_wedge_triggers(cfg, pool_status=pool_status)
    except Exception:
        wedges_active = []
        eff_wedge_triggers = {
            "gridlock_triggered": False,
            "gridlock_pools": [],
            "nominated_targets": [],
        }

    safety_triggers_active: list[dict[str, Any]] = []
    try:
        from . import safety_triggers

        safety_triggers_active = safety_triggers.load_effective_safety_triggers(cfg)
    except Exception:
        safety_triggers_active = []

    nominated_targets = [n for n in (eff_wedge_triggers.get("nominated_targets") or []) if isinstance(n, dict)]
    nominated_pids = {str(n.get("problem_id") or "").strip().lower() for n in nominated_targets if str(n.get("problem_id") or "").strip()}
    active_open_pids = {
        str(w.get("problem_id") or "").strip().lower()
        for w in wedges_active
        if isinstance(w, dict)
        and not w.get("cycle_closed")
        and (now - _safe_float(w.get("latest_ts_epoch"), 0.0)) < recon_grace_sec
    }
    all_nominated_covered = bool(nominated_pids) and nominated_pids.issubset(active_open_pids)
    if (
        not is_halted
        and eff_wedge_triggers.get("gridlock_triggered")
        and nominated_targets
        and not all_nominated_covered
    ):
        pools_lbl = ", ".join(
            f"{p.get('pool', '?')}({p.get('idle_count', len(p.get('idle_workers') or []))})"
            for p in (eff_wedge_triggers.get("gridlock_pools") or [])[:4]
        )
        noms = [
            str(n.get("problem_id") or "")
            for n in nominated_targets[:3]
            if n.get("problem_id")
        ]
        nom_clause = f"; nominated={', '.join(noms)}" if noms else ""
        fleet_flags.append(
            f"WEDGE_GRIDLOCK_DUE (gridlocked pools: {pools_lbl or 'detected'}{nom_clause}; "
            "open a bounded wedge dossier with `lts-fleet wedge open`)"
        )

    wedge_triggers = eff_wedge_triggers
    from . import rescue as _rescue_mod

    c6_resc = ((conversion.get("6h") or {}).get("rescues") or {}) if isinstance(conversion, dict) else {}
    c6_by_h = ((conversion.get("6h") or {}).get("by_harness") or {}) if isinstance(conversion, dict) else {}
    w_to_h_rs = _worker_to_harness_map(cfg)
    rescue_by_harness: dict[str, dict[str, int]] = {}
    for pool in cfg.pools:
        hk = str(pool.get("harness") or "generic-mcp").strip().lower() or "generic-mcp"
        if hk not in rescue_by_harness:
            hr = (c6_by_h.get(hk) or {}).get("rescues") or {}
            rescue_by_harness[hk] = {
                "open": 0,
                "created_6h": int(hr.get("created") or 0),
                "hydrated_6h": int(hr.get("hydrated") or 0),
                "closed_6h": int(hr.get("solves") or 0),
            }
    for rb in open_rescues:
        if not isinstance(rb, dict):
            continue
        rw = _normalize_attribution_worker(rb.get("claimed_by") or rb.get("source_worker"))
        rhk = w_to_h_rs.get(rw, "")
        if rhk in rescue_by_harness:
            rescue_by_harness[rhk]["open"] += 1
    rescue_summary = {
        "open": len(open_rescues),
        "cap": int(getattr(_rescue_mod, "_MAX_OPEN_RESCUES", 150)),
        "created_6h": int(c6_resc.get("created") or 0),
        "hydrated_6h": int(c6_resc.get("hydrated") or 0),
        "closed_6h": int(c6_resc.get("solves") or 0),
        "by_harness": rescue_by_harness,
    }

    from .submitter import _read_site_upload_backoff

    raw_backoff = _read_site_upload_backoff(cfg, now=now)
    site_upload_backoff: dict[str, Any] = {
        "active": bool(raw_backoff),
        "reason": str((raw_backoff or {}).get("reason") or ""),
        "remaining_sec": (
            int(max(0, round(float((raw_backoff or {}).get("until_epoch") or 0.0) - now)))
            if raw_backoff
            else 0
        ),
        "backoff_sec": int(round(float((raw_backoff or {}).get("backoff_sec") or 0.0))) if raw_backoff else 0,
        "recorded_utc": str((raw_backoff or {}).get("recorded_utc") or ""),
        "submitter": str((raw_backoff or {}).get("submitter") or ""),
    }

    fleet_vel_d = velocity.get("fleet") if isinstance(velocity.get("fleet"), dict) else {}
    q_counts = fleet_vel_d.get("queued_verified_counts") if isinstance(fleet_vel_d.get("queued_verified_counts"), dict) else {}
    queued_recent = [
        {
            "problem": str(s.get("id") or ""),
            "age_min": round(max(0.0, (now - float(s.get("ts_epoch") or now)) / 60.0), 1),
            "worker": str(s.get("worker") or ""),
            "submitter": str(s.get("submitter") or ""),
        }
        for s in sorted(queued_closing, key=lambda x: float(x.get("ts_epoch") or 0.0), reverse=True)[:6]
    ]

    all_active_rescues = list_rescue_bundles(cfg, include_claimed=True, include_closed=False)
    multi_attempt_rescues = 0
    with_lemmas_rescues = 0
    total_proven_lemmas = 0
    workstream_rows: list[dict[str, Any]] = []
    for rb in all_active_rescues:
        if not isinstance(rb, dict):
            continue
        ana = rb.get("analysis") if isinstance(rb.get("analysis"), dict) else {}
        proven_n = max(0, _safe_int(ana.get("proven_helper_count"), 0))
        sorry_n = max(0, _safe_int(ana.get("sorry_count"), 0))
        attempts_n = max(1, _safe_int(rb.get("attempts"), 1))
        if attempts_n >= 2:
            multi_attempt_rescues += 1
        if proven_n > 0:
            with_lemmas_rescues += 1
        total_proven_lemmas += proven_n
        raw_note = str(rb.get("attempted_notes") or "").strip()
        if not raw_note:
            raw_rsn = str(rb.get("reason") or "").strip()
            if raw_rsn.lower() != "timeout":
                raw_note = raw_rsn
        note_clean = " ".join(raw_note.split())[:140]
        upd_ep = _safe_float(rb.get("updated_epoch"), 0.0) or _safe_float(rb.get("created_epoch"), 0.0)
        lean_sz = max(0, _safe_int(rb.get("lean_size"), 0))
        workstream_rows.append(
            {
                "problem_id": str(rb.get("problem_id") or ""),
                "status": str(rb.get("status") or "open"),
                "worker": str(rb.get("claimed_by") or rb.get("source_worker") or ""),
                "attempts": attempts_n,
                "proven_lemmas": proven_n,
                "sorry_count": sorry_n,
                "size_kb": round(lean_sz / 1024.0, 1),
                "age_min": round(max(0.0, (now - upd_ep) / 60.0), 1) if upd_ep > 0.0 else None,
                "note": note_clean,
                "_sort_key": (1 if proven_n > 0 else 0, 1 if attempts_n >= 2 else 0, upd_ep),
            }
        )
    workstream_rows.sort(key=lambda r: r["_sort_key"], reverse=True)
    for wr in workstream_rows:
        wr.pop("_sort_key", None)

    uploaded_closing = [
        s for s in solves if clean_problem_id(str(s.get("id") or "")) not in _unclosed_audit_ids
    ]
    pulse = _build_incremental_pulse_telemetry(
        all_events=all_events,
        uploaded_closing=uploaded_closing,
        queued_closing=queued_closing,
        all_active_rescues=all_active_rescues,
        open_rescues_count=len(open_rescues),
        rescue_cap=int(getattr(_rescue_mod, "_MAX_OPEN_RESCUES", 150)),
        rescue_by_harness=rescue_by_harness,
        c6_resc=c6_resc,
        c6_by_h=c6_by_h,
        w_to_h=w_to_h_rs,
        harnesses=list(rescue_by_harness.keys()),
        now=now,
    )

    incremental_progress: dict[str, Any] = {
        "checks_1h": int(total_checks_1h),
        "checks_pass_1h": int(pass_checks_1h),
        "checks_pass_pct": int(round(100.0 * pass_checks_1h / total_checks_1h)) if total_checks_1h > 0 else 0,
        "site_upload_backoff": site_upload_backoff,
        "verified_waiting_upload": {
            "total": len(queued_closing),
            "count_1h": int(q_counts.get("1h") or 0),
            "count_4h": int(q_counts.get("4h") or 0),
            "count_24h": int(q_counts.get("24h") or 0),
            "rate_1h": float(fleet_vel_d.get("queued_verified_1h") or 0.0),
            "rate_4h": float(fleet_vel_d.get("queued_verified_4h") or 0.0),
            "recent": queued_recent,
            "by_harness": pulse["waiting_by_harness"],
        },
        "rescue_totals": {
            "open": len(open_rescues),
            "cap": int(getattr(_rescue_mod, "_MAX_OPEN_RESCUES", 150)),
            "created_6h": int(c6_resc.get("created") or 0),
            "hydrated_6h": int(c6_resc.get("hydrated") or 0),
            "closed_6h": int(c6_resc.get("solves") or 0),
            "multi_attempt": multi_attempt_rescues,
            "with_lemmas": with_lemmas_rescues,
            "total_proven_lemmas": total_proven_lemmas,
        },
        "workstreams": workstream_rows[:8],
        "bucket_minutes": pulse["bucket_minutes"],
        "buckets_4h": pulse["buckets_4h"],
        "funnel_4h": pulse["funnel_4h"],
        "rescue_maturity": pulse["rescue_maturity"],
        "by_harness": pulse["by_harness"],
    }

    return {
        "ts": utc_now_iso(),
        "ts_epoch": round(now, 2),
        "from_snapshot": False,
        "paused": is_paused(cfg),
        "paused_flag": paused_flag,
        "halt": halt,
        "blocked_external": ext_blocker,
        "cooldowns": cooldowns,
        "rescue_count": len(open_rescues),
        "rescue_summary": rescue_summary,
        "site_upload_backoff": site_upload_backoff,
        "incremental_progress": incremental_progress,
        "window_minutes": window_minutes,
        "backend": backend_name,
        "verified_solves_per_hour": velocity,
        "checks_1h": total_checks_1h,
        "checks_pass_1h": pass_checks_1h,
        "conversion": conversion,
        "strategy": strategy,
        "wedges": {"active": wedges_active, "triggers": wedge_triggers},
        "safety_triggers_active": safety_triggers_active,
        "active_seconds_since_solve": round(fleet_active_sec, 1),
        "overseer_state": {
            "fleet_active_seconds_since_solve": round(fleet_active_sec, 1),
            "last_verified_total": total_verified,
            "last_step_back_solves": last_sb_solves,
            "last_step_back_utc": str(state.get("last_step_back_utc") or ""),
            "last_step_back_epoch": float(state.get("last_step_back_epoch") or 0.0),
            "last_step_back_bundles": int(state.get("last_step_back_bundles") or 0),
            "last_step_back_rescues": int(state.get("last_step_back_rescues") or 0),
            "bundles_completed_total": int(state.get("bundles_completed_total") or 0),
            "rescues_created_total": int(state.get("rescues_created_total") or 0),
            "step_back_every_n_solves": step_back_every,
            "was_halted": report_was_halted,
        },
        "step_back_critic": critic_verdict,
        "step_back_trigger": sb_trig,
        "systematization": sys_summary,
        "reap_insights": reap_insights,
        "host": {
            "platform": snap.platform,
            "cpus": snap.logical_cpus,
            "ram_used_gb": snap.used_ram_gb,
            "ram_total_gb": snap.total_ram_gb,
            "ram_avail_gb": snap.avail_ram_gb,
            "ram_used_pct": snap.ram_used_pct,
            "load_1m": snap.load_1m,
            "aggressiveness": budget.aggressiveness,
            "compile_slots_active": slots_active,
            "compile_slots_max": slots_max,
            "compile_slots_from_backend": slots_from_backend,
        },
        "compile_gate_snapshot": gate_snap,
        "submitter": sub,
        "handoff": sub["handoff"],
        "refresher": ref,
        "daemons": daemon_status(cfg),
        "ownerless_locks": [l["problem"] for l in ownerless],
        "fleet_flags": fleet_flags or [_NO_AUTO_FLAGS_LABEL],
        "workers": workers_report,
    }


# ---------- Configuration Validator (`check-config`) ----------


def validate_config(cfg: FleetConfig) -> dict[str, Any]:
    """Validate schema_version 2 fleet configuration using the shared config validator."""
    errors: list[str] = []
    data = cfg.data if isinstance(cfg.data, dict) else {}

    if getattr(cfg, "load_error", ""):
        errors.append(f"config_load_error: {cfg.load_error}")

    data_errors, warnings = validate_config_data(data, require_schema_version=True)
    errors.extend(data_errors)

    bcfg = data.get("backend")
    if isinstance(bcfg, dict):
        bopts = bcfg.get("options")
        fallback_fc = ""
        if isinstance(bopts, dict):
            fallback_fc = str(bopts.get("remote_fc_dir") or "")
            try:
                validate_ssh_remote_dirs(dict(bopts), "backend.options", reject_empty_fc=False)
            except ValueError as exc:
                errors.append(str(exc))
        if isinstance(bcfg.get("nodes"), list):
            for idx, node in enumerate(bcfg["nodes"]):
                if not isinstance(node, dict):
                    continue
                tr = str(node.get("transport") or "").strip().lower()
                if tr == "http":
                    raw_url = node.get("url")
                    if not isinstance(raw_url, str) or not raw_url.strip():
                        errors.append(f"backend.nodes[{idx}].url is required for transport 'http'.")
                    elif re.search(r"[\x00-\x1f\x7f]", raw_url):
                        errors.append(f"backend.nodes[{idx}].url contains invalid control characters.")
                    else:
                        parsed = urlsplit(raw_url.strip())
                        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                            errors.append(
                                f"backend.nodes[{idx}].url must be a valid http:// or https:// URL, got {raw_url!r}."
                            )
                elif tr == "ssh":
                    raw_host = node.get("host")
                    if not isinstance(raw_host, str) or not raw_host.strip():
                        errors.append(f"backend.nodes[{idx}].host is required for transport 'ssh'.")
                    elif re.search(r"[\x00-\x1f\x7f\s]", raw_host.strip()):
                        errors.append(
                            f"backend.nodes[{idx}].host must not contain whitespace or control characters."
                        )
                    try:
                        validate_ssh_remote_dirs(
                            dict(node),
                            f"backend.nodes[{idx}]",
                            reject_empty_fc=True,
                            fallback_fc_dir=fallback_fc,
                        )
                    except ValueError as exc:
                        errors.append(str(exc))

    # Explicitly enforce Phase 7 bounded config keys using shared CONFIG_FIELD_BOUNDS
    bounded_checks = (
        ("discovery", "allow_reported_solved_elsewhere"),
        ("resources", "max_commit_pct"),
        ("overseer", "cross_window_retry_threshold"),
        ("overseer", "milestone_stall_minutes"),
    )
    for section, field in bounded_checks:
        sec_obj = data.get(section)
        if not isinstance(sec_obj, dict) or field not in sec_obj:
            continue
        label = f"{section}.{field}"
        if any(err.startswith(f"{label} ") or err.startswith(f"{label}:") for err in errors):
            continue
        sec_bounds = CONFIG_FIELD_BOUNDS.get(section)
        spec = sec_bounds.get(field) if isinstance(sec_bounds, dict) else None
        if not isinstance(spec, dict):
            continue
        raw_val = sec_obj[field]
        if spec.get("allow_auto") and isinstance(raw_val, str) and raw_val.strip().lower() == "auto":
            continue
        ftype = spec.get("type")
        lo = spec.get("min")
        hi = spec.get("max")
        if ftype == "bool":
            if not isinstance(raw_val, bool):
                errors.append(f"{label} must be a boolean, got {raw_val!r}.")
        elif ftype == "int":
            prefix = "'auto' or " if spec.get("allow_auto") else ""
            if not _is_real_int(raw_val):
                errors.append(f"{label} must be {prefix}an integer between {lo} and {hi}, got {raw_val!r}.")
            elif (lo is not None and raw_val < lo) or (hi is not None and raw_val > hi):
                errors.append(f"{label} must be between {lo} and {hi}, got {raw_val!r}.")
        elif ftype == "num":
            prefix = "'auto' or " if spec.get("allow_auto") else ""
            if not _is_finite_num(raw_val):
                errors.append(f"{label} must be {prefix}a finite number, got {raw_val!r}.")
            elif (lo is not None and float(raw_val) < float(lo)) or (hi is not None and float(raw_val) > float(hi)):
                errors.append(f"{label} must be >= {lo} and <= {hi}, got {raw_val!r}.")

    ov = data.get("overseer")
    if isinstance(ov, dict) and isinstance(ov.get("external_blocker"), dict):
        eb = ov["external_blocker"]
        if "probe_cmd" in eb:
            pc = eb.get("probe_cmd")
            if isinstance(pc, list):
                for idx, tok in enumerate(pc):
                    if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
                        errors.append(
                            f"overseer.external_blocker.probe_cmd[{idx}] must be a non-empty string without NUL bytes."
                        )
            elif isinstance(pc, str):
                if pc == "":
                    pass
                elif not pc.strip():
                    errors.append(
                        "overseer.external_blocker.probe_cmd must be empty ('') or a non-empty command string."
                    )
                elif "\x00" in pc:
                    errors.append("overseer.external_blocker.probe_cmd must not contain NUL bytes.")
                else:
                    use_posix = (os.name != "nt") and not bool(re.search(r"[A-Za-z]:\\", pc))
                    try:
                        parts = shlex.split(pc, posix=use_posix)
                    except ValueError as exc:
                        errors.append(f"overseer.external_blocker.probe_cmd invalid shell quoting: {exc}")
                    else:
                        if not parts or any(not p.strip() for p in parts):
                            errors.append(
                                "overseer.external_blocker.probe_cmd must contain at least one non-empty token."
                            )
            elif not any("overseer.external_blocker.probe_cmd" in err for err in errors):
                errors.append(
                    "overseer.external_blocker.probe_cmd must be a string or list of non-empty strings."
                )

    return {
        "ok": len(errors) == 0,
        "schema_version": data.get("schema_version"),
        "errors": errors,
        "warnings": warnings,
    }


# ---------- Fleet Pause/Resume & Subtraction-First Cleanup ----------


def pause_fleet(cfg: FleetConfig, reason: str = "owner_pause", project_wide: bool = False) -> Path:
    if cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir):
        raise ValueError("Refusing to write pause flag through symlink/junction claims dir.")
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    flag = cfg.paths.project_paused_flag if project_wide else cfg.paths.paused_flag
    if _is_link_or_junction(flag):
        raise ValueError(f"Refusing to write pause flag through symlink/junction: {flag}")
    atomic_write_text(flag, f"{utc_now_iso()} | {reason.strip()}\n")
    log_event(cfg, "overseer", "pause", flag=flag.name, reason=reason)
    return flag


def resume_fleet(cfg: FleetConfig, *, project_wide: bool = False) -> list[str]:
    """Remove pause flag(s) and protect fresh pre-pause claim locks from immediate stale-pruning.

    By default removes only `PAUSED.flag`, preserving a project-wide `PROJECT_PAUSED.flag`
    unless `project_wide=True` is explicitly passed.
    """
    flags = (cfg.paths.paused_flag, cfg.paths.project_paused_flag) if project_wide else (cfg.paths.paused_flag,)
    removed: list[str] = []
    earliest_pause_mtime: float | None = None
    claims_is_link = cfg.paths.claims_dir.exists() and _is_link_or_junction(cfg.paths.claims_dir)
    if not claims_is_link:
        for flag in flags:
            if not _is_link_or_junction(flag) and flag.is_file():
                try:
                    mt = flag.stat().st_mtime
                    if earliest_pause_mtime is None or mt < earliest_pause_mtime:
                        earliest_pause_mtime = mt
                except OSError:
                    pass
                flag.unlink(missing_ok=True)
                removed.append(flag.name)

    # Touch locks that were fresh when the pause started so a >60m pause doesn't wipe them on next claim
    touched = 0
    if removed and not claims_is_link and not is_paused(cfg) and earliest_pause_mtime is not None:
        stale_sec = _safe_float(cfg.data.get("overseer", {}).get("claim_stale_minutes", 60), 60.0) * 60.0
        if cfg.paths.claims_dir.is_dir():
            for lp in cfg.paths.claims_dir.glob("*.lock"):
                if is_non_claim_lock_name(lp.name) or _is_link_or_junction(lp):
                    continue
                try:
                    st = lp.lstat()
                    if stat.S_ISREG(st.st_mode) and st.st_size > 0 and st.st_mtime >= (earliest_pause_mtime - stale_sec):
                        os.utime(lp, None)
                        touched += 1
                except OSError:
                    pass

    log_event(cfg, "overseer", "resume", removed=removed, project_wide=project_wide, touched_locks=touched)
    return removed


def _validate_positive_hours(older_than_hours: float) -> float:
    if isinstance(older_than_hours, bool) or not isinstance(older_than_hours, (int, float)):
        raise ValueError("older_than_hours must be a finite positive number")
    hours = float(older_than_hours)
    if not math.isfinite(hours) or hours <= 0:
        raise ValueError("older_than_hours must be a finite positive number")
    return hours


def prune_scratch(
    cfg: FleetConfig,
    *,
    older_than_hours: float = 24.0,
    dry_run: bool = False,
    worker: str = "",
    actor: str = "overseer",
) -> dict[str, Any]:
    """Subtraction-first cleanup: delete dead worker scratch files strictly older than N hours.

    Always preserves `scratch/keep/` (reused generators). Multi-wave staged batches live
    under sibling directory `claims/staged_batches/` outside worker scratch trees.
    """
    hours = _validate_positive_hours(older_than_hours)
    workers = [normalize_worker_id(worker)] if worker else list(cfg.worker_names)
    cutoff = time.time() - hours * 3600.0
    removed_files = 0
    reclaimed_bytes = 0

    for w in workers:
        sdir = cfg.paths.worker_scratch(w)
        if not sdir.is_dir() or _is_link_or_junction(sdir):
            continue
        for dirpath, dirnames, filenames in os.walk(sdir, topdown=True, followlinks=False):
            dp = Path(dirpath)
            keep_dirs: list[str] = []
            for d in dirnames:
                if dp == sdir and (d.lower() == "keep" if os.name == "nt" else d == "keep"):
                    continue
                sub = dp / d
                if _is_link_or_junction(sub):
                    continue
                keep_dirs.append(d)
            dirnames[:] = keep_dirs
            for fn in filenames:
                fp = dp / fn
                if _is_link_or_junction(fp):
                    continue
                try:
                    st = fp.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if st.st_mtime < cutoff:
                        reclaimed_bytes += st.st_size
                        removed_files += 1
                        if not dry_run:
                            fp.unlink(missing_ok=True)
                except OSError:
                    continue

    reclaimed_mb = round(reclaimed_bytes / (1024.0 * 1024.0), 2)
    if not dry_run:
        log_event(
            cfg,
            actor,
            "prune_scratch",
            target_worker=worker or "all",
            older_than_hours=hours,
            files=removed_files,
            reclaimed_mb=reclaimed_mb,
        )
    return {
        "dry_run": dry_run,
        "worker": normalize_worker_id(worker) if worker else "all",
        "older_than_hours": hours,
        "files": removed_files,
        "reclaimed_mb": reclaimed_mb,
    }


def _active_referenced_handoff_ids(cfg: FleetConfig) -> set[str]:
    """Return problem IDs referenced by active claim locks or pending/processing handoffs."""
    refs: set[str] = set()
    claims_dir = cfg.paths.claims_dir
    if claims_dir.is_dir() and not _is_link_or_junction(claims_dir):
        for lp in claims_dir.glob("*.lock"):
            if _is_link_or_junction(lp) or is_non_claim_lock_name(lp.name):
                continue
            cid = clean_problem_id(lp.stem)
            if cid:
                refs.add(cid)
    if not _is_link_or_junction(cfg.paths.handoff_dir):
        for d in (cfg.paths.handoff_pending, cfg.paths.handoff_processing):
            if _is_link_or_junction(d) or not d.is_dir():
                continue
            for fp in d.glob("*.json"):
                if _is_link_or_junction(fp):
                    continue
                for pid in extract_handoff_problem_ids(fp):
                    cid = clean_problem_id(pid)
                    if cid:
                        refs.add(cid)
    return refs


def _handoff_artifact_problem_ids(fp: Path) -> list[str]:
    if fp.suffix.lower() == ".json":
        return [cid for p in extract_handoff_problem_ids(fp) if (cid := clean_problem_id(p))]
    ids: list[str] = []
    sib_json = fp.with_suffix(".json")
    if not _is_link_or_junction(sib_json) and sib_json.is_file():
        for p in extract_handoff_problem_ids(sib_json):
            cid = clean_problem_id(p)
            if cid and cid not in ids:
                ids.append(cid)
    stem_id = clean_problem_id(fp.stem)
    if stem_id and stem_id not in ids:
        ids.append(stem_id)
    return ids


def _handoff_is_lease_preserved(fp: Path) -> bool:
    """Return True when `fp` or its sibling `.json` carries `_lease_preserved: true`."""
    cand = fp if fp.suffix.lower() == ".json" else fp.with_suffix(".json")
    if _is_link_or_junction(cand) or not cand.is_file():
        return False
    try:
        meta = _loads_strict_json(cand.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, TypeError, RecursionError):
        return False
    return bool(isinstance(meta, dict) and meta.get("_lease_preserved"))


def prune_merged_artifacts(
    cfg: FleetConfig,
    *,
    older_than_hours: float = 48.0,
    dry_run: bool = False,
    actor: str = "overseer",
) -> dict[str, Any]:
    """Single-pass cleanup of aged handoff `.lean`, `.log`, and `.json` files.

    Prunes non-`_lease_preserved` `.lean` files (including `failed/*.lean`) at
    `older_than_hours`, retains metadata/logs for at least 14 days, protects all IDs
    referenced by active claim locks or pending/processing handoffs, skips
    `_lease_preserved` failed artifacts with a warning, and appends `done/*.json` IDs
    to `done_index.txt` before unlinking.
    """
    hours = _validate_positive_hours(older_than_hours)
    meta_hours = max(hours, _MAX_HANDOFF_META_RETENTION_HOURS)
    if _is_link_or_junction(cfg.paths.handoff_dir) or not cfg.paths.handoff_dir.is_dir():
        return {
            "dry_run": dry_run,
            "older_than_hours": hours,
            "files": 0,
            "reclaimed_mb": 0.0,
            "indexed_ids": 0,
        }

    now = time.time()
    cutoff = now - hours * 3600.0
    meta_cutoff = now - meta_hours * 3600.0
    active_refs = _active_referenced_handoff_ids(cfg)
    removed_files = 0
    reclaimed_bytes = 0
    preserved_skipped: list[str] = []
    done_candidates: list[tuple[Path, int]] = []
    done_ids: list[str] = []
    done_json_total = 0

    targets: tuple[tuple[Path, tuple[str, ...], bool, bool], ...] = (
        (cfg.paths.handoff_done, (".lean", ".log", ".json"), True, False),
        (cfg.paths.handoff_raced, (".lean", ".log", ".json"), False, False),
        (cfg.paths.handoff_failed, (".lean", ".log", ".json"), False, True),
    )

    for folder, suffixes, is_done, is_failed in targets:
        if not folder.is_dir() or _is_link_or_junction(folder):
            continue
        for fp in sorted(folder.iterdir()):
            if _is_link_or_junction(fp):
                continue
            suf = fp.suffix.lower()
            if suf not in suffixes:
                continue
            try:
                st = fp.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if is_done and suf == ".json":
                done_json_total += 1
            eff_cutoff = cutoff if suf == ".lean" else meta_cutoff
            if st.st_mtime >= eff_cutoff:
                continue
            pids = _handoff_artifact_problem_ids(fp)
            if pids and any(pid in active_refs for pid in pids):
                continue
            if is_failed and _handoff_is_lease_preserved(fp):
                preserved_skipped.append(fp.name)
                continue
            if is_done and suf == ".json":
                done_candidates.append((fp, st.st_size))
                done_ids.extend(pids)
            else:
                reclaimed_bytes += st.st_size
                removed_files += 1
                if not dry_run:
                    try:
                        fp.unlink(missing_ok=True)
                    except OSError:
                        removed_files -= 1
                        reclaimed_bytes -= st.st_size

    indexed_ids = 0
    index_ok = True
    if done_candidates:
        if dry_run:
            removed_files += len(done_candidates)
            reclaimed_bytes += sum(sz for _, sz in done_candidates)
        else:
            index_ok, indexed_ids = append_done_index_ids(cfg, done_ids, timeout_sec=10.0)
            if index_ok:
                if done_json_total > 0:
                    increment_critic_counters(cfg, min_bundles_total=done_json_total)
                for fp, sz in done_candidates:
                    if _is_link_or_junction(fp):
                        continue
                    try:
                        fp.unlink(missing_ok=True)
                        removed_files += 1
                        reclaimed_bytes += sz
                    except OSError:
                        continue

    reclaimed_mb = round(reclaimed_bytes / (1024.0 * 1024.0), 2)
    if not dry_run:
        log_event(
            cfg,
            actor,
            "prune_artifacts",
            older_than_hours=hours,
            files=removed_files,
            reclaimed_mb=reclaimed_mb,
            indexed_ids=indexed_ids,
        )
    result: dict[str, Any] = {
        "dry_run": dry_run,
        "older_than_hours": hours,
        "files": removed_files,
        "reclaimed_mb": reclaimed_mb,
        "indexed_ids": indexed_ids,
    }
    if preserved_skipped:
        result["lease_preserved_skipped"] = len(preserved_skipped)
        result["warning"] = f"skipped_{len(preserved_skipped)}_lease_preserved_failed_records"
    if not dry_run and done_candidates and not index_ok:
        result["warning"] = "skipped_done_json_unlink_due_to_done_index_failure"
    return result
