"""Zero-token deterministic background hygiene daemon for LeftToSolve Fleet.

Performs periodic mechanical maintenance without consuming LLM tokens:
  - Reaps stale claim locks, expired desk leases, expired quota cooldowns, and stranded batch locks
  - Monitors external blocker recovery probes, watched file changes, and recheck deadlines
  - Runs live race checks with optional automatic worker nudges
  - Runs incremental mtime-cached primary-artifact soundness checks with deduplicated URGENT alerts
  - Runs workspace-scoped orphan & runaway-RSS process guard (enforced by default when enabled)
  - Performs periodic scratch, merged-artifact, raced-cache, and stale-rescue pruning
  - Publishes an atomic `claims/hygiene_snapshot.json` snapshot for fast read-only consumers.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import math
import os
import re
import shlex
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import claims, discover, rescue, resources, wedge
from .config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_MAX_PROOF_BYTES,
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_bytes,
    atomic_write_text,
    backend_uses_local_compute,
    clean_idle_batch_locks,
    clean_stale_git_locks,
    derive_rss_cap_mb,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_non_claim_lock_name,
    is_unc_or_network_path,
    redact_mapping,
    redact_text_secrets,
    release_reapable_lock,
    replace_with_retry,
    resolve_console_python,
    resolve_git_dir_confined,
)
from .daemon_ctl import should_stop_daemon
from .events import (
    compact_armada_bus,
    log_event,
    post_inbox_message,
    publish_bus_event,
    read_inbox,
    rotate_events_if_needed,
    utc_now_iso,
)
from .resources import (
    boot_id_matches,
    compute_budget,
    hidden_subprocess_kwargs,
    host_boot_id,
    lock_owner_is_alive,
    pid_is_alive,
    process_start_id,
    run_managed_subprocess,
    snapshot_remote_compile_slots,
    terminate_process_tree,
)

_HARD_SOUNDNESS_PREFIXES: tuple[str, ...] = (
    "OVER_MAX_BYTES",
    "CUSTOM_AXIOM",
    "NATIVE_DECIDE",
    "FORBIDDEN_ADMIT",
    "FORBIDDEN_SORRYAX",
    "ILLEGAL_SET_OPTION",
    "BANNED_META",
    "INVALID_UTF8",
    "NUL_BYTE",
    "DOUBLE_QUOTE",
    "FORBIDDEN_CMD",
)

_SOUNDNESS_ALERT_COOLDOWN_SEC = 900.0
_ORPHAN_GUARD_INTERVAL_SEC = 180.0
_MAINTENANCE_INTERVAL_SEC = 1800.0
HYGIENE_SNAPSHOT_FRESH_SEC = 120.0
_MAX_WORKERS_WAKE_PER_TICK = 3
_WEDGED_SUBMITTER_PROCESSING_SEC = 1200.0
_WEDGED_SUBMITTER_SILENT_LOG_SEC = 900.0
_SUBMITTER_BOUNCE_COOLDOWN_SEC = 900.0
_SUBMITTER_NAME_RE = re.compile(r"^submitter(?:-\d+)?$")
_CORE_STATIC_LOCK_NAMES: frozenset[str] = frozenset(
    {
        "send.lock",
        "skip_targets.jsonl.lock",
        "events.jsonl.lock",
        "armada_bus.jsonl.lock",
        "raced_cache.jsonl.lock",
        "attempt_notes.jsonl.lock",
        "armada.db.lock",
        "rescue.lock",
        "systematization_ledger.jsonl.lock",
        "hybrid_state.json.lock",
        "elastic_submitters.json.lock",
        "oma_lake_build.lock",
        ".refresh_root.lock",
        ".refresh_tree.lock",
        ".prune.lock",
        ".provision.lock",
        ".safety_triggers.lock",
        ".strategy.json.lock",
        ".dev_anomalies.jsonl.lock",
        ".systematization_ledger.jsonl.lock",
        "hygiene.lock",
        "overseer_state.json.lock",
    }
)
_EPHEMERAL_CLAIM_LOCK_RE = re.compile(r"^\.checkout_sync_[0-9a-fA-F]+\.lock$")
_BATCH_BLOB_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_DEFAULT_PROBE_INTERVAL_SEC = 300.0
_DEFAULT_VERIFY_CACHE_TTL_SEC = 28800.0
_VERIFY_CACHE_MAX_BYTES = 256 * 1024 * 1024
_VERIFY_CACHE_MAX_ENTRIES = 500
_QUARANTINED_TSV_MAX_BYTES = 2 * 1024 * 1024
_INBOX_ACKED_RETENTION_SEC = 7.0 * 86400.0
_HUNG_WORKER_RECYCLE_SEC = 600.0
_FAILED_STAGE_FILE_RE = re.compile(r"^(.+)_\d{2}_.+\.lean$")
_ARCHIVED_DRAFTS_DIR_NAME = "archived_drafts"
_MAX_ARCHIVE_DRAFT_BYTES = 4 * 1024 * 1024
_MAX_ARCHIVED_DRAFTS_PER_WORKER = 50
_MAX_ARCHIVED_DRAFTS_BYTES_PER_WORKER = 32 * 1024 * 1024
_BATCH_QUEUE_MAINT_MAX_AGE_HOURS = 30.0
_TOP_REDUCTION_TREE_RE = re.compile(r"^(.+?\.R\d+)(?:\..+)?$")
_CLI_BIN_CACHE_LOCK = threading.Lock()
_CLI_BIN_CACHE: dict[tuple[str, str], tuple[float, bool]] = {}
_CLI_BIN_CACHE_TTL_SEC = 60.0
_MAX_HYGIENE_LOG_BYTES = 5 * 1024 * 1024
_HYGIENE_LOG_BACKUPS = 1
_DEAD_WORKER_TAIL_BYTES = 32768
_HYGIENE_STATE_FILENAME = ".hygiene_state.json"
_HYGIENE_STATE_LOCK_NAME = ".hygiene_state.lock"
_HYGIENE_STATE_LOCK_TIMEOUT_SEC = 5.0
_EXTERNAL_BLOCKER_RECHECK_EVENT = "EXTERNAL_BLOCKER_RECHECK_DUE"
_AUTO_COMPILE_BLACKOUT_PREFIX = "AUTO_REMOTE_COMPILE_BLACKOUT:"
_STALE_LOCK_CLEAN_SEC = 1800.0
_PERSISTED_STATE_KEYS: tuple[str, ...] = (
    "last_race_check_epoch",
    "last_spot_check_epoch",
    "last_orphan_guard_epoch",
    "last_prune_epoch",
    "last_probe_epoch",
    "last_blackout_clear_epoch",
    "blocker_flag_mtime_ns",
    "blocker_notified",
    "spot_mtime_cache",
    "last_soundness_alert",
    "worker_auto_restarts",
    "model_fallback_recycles",
    "auth_waiting_pools",
    "last_synced_auth_sha",
    "last_handled_auth_sha",
    "wedge_gridlock_wakes",
    "suppressed_workers",
    "last_revive_overseer_wake_epoch",
    "codex_auth_sync_failed",
    "emitted_refusal_sessions",
    "submitter_auto_bounces",
    "last_auto_tier_epoch",
    "last_shopping_nudge",
    "last_scratch_hog_nudge",
)
_PERSISTED_DICT_KEYS: frozenset[str] = frozenset(
    {
        "blocker_notified",
        "spot_mtime_cache",
        "last_soundness_alert",
        "worker_auto_restarts",
        "model_fallback_recycles",
        "auth_waiting_pools",
        "last_synced_auth_sha",
        "last_handled_auth_sha",
        "wedge_gridlock_wakes",
        "suppressed_workers",
        "last_revive_overseer_wake_epoch",
        "codex_auth_sync_failed",
        "emitted_refusal_sessions",
        "submitter_auto_bounces",
        "last_shopping_nudge",
        "last_scratch_hog_nudge",
    }
)
_AUTH_SHA_MAP_KEYS: frozenset[str] = frozenset(
    {
        "last_synced_auth_sha",
        "last_handled_auth_sha",
    }
)
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|token|access[_-]?token|sig|signature|secret|auth|password|passwd|lease)=)([^&#\s\"']+)"
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(\"?--(?:api[-_]?key|password|secret|access[-_]?token|join[-_]?code)\"?(?:=|[ \t]+))(?:\"[^\n\"]*\"|'[^\n']*'|[^\s\"',}\]]+)"
)
_ANSI_STRIP_RE = re.compile(
    r"\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[P_^][^\x1b\r\n]*(?:\x1b\\|\x9c)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[()][A-Za-z0-9]"
    r"|\x1b[=>]"
    r"|\x9d[^\x9c\r\n]*\x9c"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_WIN_DRIVE_BACKSLASH_RE = re.compile(r"[A-Za-z]:\\")
_PYTHON_VERSIONED_EXE_RE = re.compile(r"^pythonw?3(?:\.\d+)?(?:\.exe)?$")
_PYTHON_EXE_RE = re.compile(r"^pythonw?(?:\d+(?:\.\d+)*)?(?:\.exe)?$")
_MACOS_LSTART_RE = re.compile(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}$"
)
_BOUNDARY_SCRATCH_REL_RE = re.compile(r"^solver-([a-z0-9_-]+)/scratch/", re.I)
_WIN_CIM_TICK_TOLERANCE = 1000
_SINGLE_PROC_SCRATCH_CPU_SEC = 180.0
_ALLOWED_WORKER_EXECUTABLES: frozenset[str] = frozenset(
    {
        "lean",
        "lake",
        "python",
        "python3",
        "python.exe",
        "pythonw.exe",
        "bash",
        "sh",
        "node",
        "codex",
        "claude",
        "gemini",
        "grok",
        "oma.sh",
        "lts-fleet",
    }
)
_PYTHON_VALUE_FLAGS: frozenset[str] = frozenset({"-X", "-W", "-Q", "--check-hash-based-pycs"})
_SHELL_VALUE_FLAGS: frozenset[str] = frozenset({"-o", "+o"})
_NODE_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--conditions",
        "-C",
        "--env-file",
        "--max-old-space-size",
    }
)
_LEAN_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-j",
        "--threads",
        "-M",
        "--memory",
        "-T",
        "--timeout",
        "-o",
        "--olean",
        "-i",
        "--ilean",
        "-c",
        "--c",
        "-b",
        "--bc",
        "-D",
        "--plugin",
        "--load-dynlib",
        "--setup",
    }
)
_LAKE_DIR_FLAGS: frozenset[str] = frozenset({"-d", "--dir"})
_LAKE_VALUE_FLAGS: frozenset[str] = frozenset({"-f", "--file", "-K", "--packages"})
_CLI_DIR_FLAGS: frozenset[str] = frozenset({"-C", "--cd", "--cwd", "--workspace"})


def _finite_float(
    val: Any,
    default: float,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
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
    if max_value is not None and fv > max_value:
        return default
    return fv


def _hygiene_bounded_float(hyg: dict[str, Any], field: str) -> float:
    spec = CONFIG_FIELD_BOUNDS["hygiene"][field]
    return _finite_float(
        hyg.get(field),
        float(spec["default"]),
        min_value=float(spec["min"]),
        max_value=float(spec["max"]),
    )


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


def _redact_text(text: str) -> str:
    """Redact credentials, tokens, URL userinfo, and secret query parameters from free-form text."""
    out = redact_text_secrets(text)
    if not out:
        return ""
    out = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _CLI_SECRET_FLAG_RE.sub(
        lambda m: (
            f'{m.group(1)}"[REDACTED]"'
            if m.group(0).rstrip().endswith('"')
            else (
                f"{m.group(1)}'[REDACTED]'"
                if m.group(0).rstrip().endswith("'")
                else f"{m.group(1)}[REDACTED]"
            )
        ),
        out,
    )
    return out


def _config_version_hash(cfg: FleetConfig) -> str:
    """Return SHA-256 hex digest of `cfg.config_path` bytes, or `'none'` if missing."""
    try:
        cp = cfg.config_path
        if is_link_or_junction(cp) or not cp.is_file():
            return "none"
        return hashlib.sha256(cp.read_bytes()).hexdigest()
    except OSError:
        return "none"


config_version_hash = _config_version_hash


def _write_ephemeral_text(path: Path, text: str) -> None:
    """Atomically replace a regenerable file without calling fsync."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    data = text.replace("\r\n", "\n").encode("utf-8")
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
        replace_with_retry(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _effective_fallback_local(cfg: FleetConfig) -> bool:
    """Return effective `fallback_local` matching `config.backend_uses_local_compute()`."""
    from . import config as _cfg_mod

    shared = getattr(_cfg_mod, "effective_fallback_local", None)
    if callable(shared):
        return bool(shared(cfg))
    bcfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
    options = bcfg.get("options") if isinstance(bcfg.get("options"), dict) else {}
    if isinstance(options.get("fallback_local"), bool):
        return options["fallback_local"]
    if isinstance(bcfg.get("fallback_local"), bool):
        return bcfg["fallback_local"]
    return True


def _strip_ansi(text: str) -> str:
    return _ANSI_STRIP_RE.sub("", text) if text else ""


def _config_mtime_ns(cfg: FleetConfig) -> int:
    try:
        cp = cfg.config_path
        if is_link_or_junction(cp) or not cp.is_file():
            return 0
        return int(cp.stat().st_mtime_ns)
    except OSError:
        return 0


def _halt_digest(halt: dict[str, Any]) -> str:
    try:
        compact = {
            "paused": bool(halt.get("paused")),
            "project_paused": bool(halt.get("project_paused")),
            "blocked_external": bool(halt.get("blocked_external")),
            "pause_reason": str(halt.get("pause_reason") or ""),
            "blocked_reason": str(halt.get("blocked_reason") or ""),
        }
        raw = json.dumps(compact, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    except Exception:
        return ""


def _cooldowns_digest(cfg: FleetConfig) -> str:
    try:
        cd = claims.get_active_cooldowns(cfg, prune_expired=False)
        compact: dict[str, Any] = {}
        for scope in ("pools", "workers"):
            src = cd.get(scope)
            if isinstance(src, dict):
                compact[scope] = {
                    str(k): round(float(v.get("until_epoch") or 0.0), 1)
                    for k, v in sorted(src.items())
                    if isinstance(v, dict)
                }
            elif isinstance(src, list):
                compact[scope] = sorted(
                    (str(it.get("target") or it.get("pool") or it.get("worker") or ""), round(float(it.get("until_epoch") or 0.0), 1))
                    for it in src
                    if isinstance(it, dict)
                )
        raw = json.dumps(compact, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    except Exception:
        return ""


def _actor_kwargs(fn: Any, actor: str = "hygiene") -> dict[str, str]:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    if "actor" in params:
        return {"actor": actor}
    if "sender" in params:
        return {"sender": actor}
    return {}


def _record_tick_error(
    tick_errors: dict[str, str],
    warnings: list[str],
    step: str,
    exc: BaseException | str,
    *,
    is_warning: bool = False,
) -> None:
    msg = _redact_text(str(exc)).strip()[:240]
    if isinstance(exc, BaseException):
        msg = f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    if not msg:
        return
    if is_warning:
        warnings.append(f"{step}: {msg}")
        print(f"[hygiene] WARN {step}: {msg}", file=sys.stderr, flush=True)
    else:
        tick_errors[step] = msg
        print(f"[hygiene] ERROR {step}: {msg}", file=sys.stderr, flush=True)


def _hygiene_state_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / _HYGIENE_STATE_FILENAME


def _hygiene_state_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / _HYGIENE_STATE_LOCK_NAME


def _normalize_auth_sha_map(raw: Any, *, default_harness: str = "codex") -> dict[str, str]:
    """Normalize `last_synced_auth_sha` / `last_handled_auth_sha` to `dict[str, str]` keyed by harness."""
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            hk = str(k or "").strip().lower()
            sv = str(v or "").strip() if isinstance(v, str) else ""
            if hk and sv:
                out[hk] = sv
    elif isinstance(raw, str):
        sv = raw.strip()
        hk = str(default_harness or "codex").strip().lower()
        if hk and sv:
            out[hk] = sv
    return out


def _sanitize_json_value(val: Any) -> Any:
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        return {str(k): _sanitize_json_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(v) for v in val]
    return val


def _load_persisted_state(cfg: FleetConfig, *, tick_errors: dict[str, str], warnings: list[str]) -> dict[str, Any]:
    if is_link_or_junction(cfg.paths.claims_dir):
        _record_tick_error(tick_errors, warnings, "state_load", f"claims_dir is a symlink/junction: {cfg.paths.claims_dir}")
        return {}
    state_path = _hygiene_state_path(cfg)
    lock_path = _hygiene_state_lock_path(cfg)
    if is_link_or_junction(state_path):
        _record_tick_error(tick_errors, warnings, "state_load", f"state file is a symlink/junction: {state_path}")
        return {}
    if is_link_or_junction(lock_path):
        _record_tick_error(tick_errors, warnings, "state_load", f"state lock is a symlink/junction: {lock_path}")
        return {}
    if not cfg.paths.claims_dir.is_dir():
        return {}
    try:
        with file_lock(lock_path, timeout_sec=_HYGIENE_STATE_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock:
                _record_tick_error(
                    tick_errors,
                    warnings,
                    "state_load",
                    f"timed out acquiring {_HYGIENE_STATE_LOCK_NAME}",
                    is_warning=True,
                )
                return {}
            if is_link_or_junction(state_path):
                _record_tick_error(tick_errors, warnings, "state_load", f"state file is a symlink/junction: {state_path}")
                return {}
            if not state_path.is_file():
                return {}
            raw = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _record_tick_error(tick_errors, warnings, "state_load", exc, is_warning=True)
        return {}
    if not isinstance(raw, dict):
        _record_tick_error(tick_errors, warnings, "state_load", "persisted hygiene state is not a JSON object", is_warning=True)
        return {}
    loaded: dict[str, Any] = {}
    for key in _PERSISTED_STATE_KEYS:
        if key not in raw:
            continue
        val = raw[key]
        if key in _AUTH_SHA_MAP_KEYS:
            norm = _normalize_auth_sha_map(val)
            if norm or isinstance(val, dict):
                loaded[key] = norm
        elif key in _PERSISTED_DICT_KEYS:
            if isinstance(val, dict):
                loaded[key] = dict(val)
        elif key == "blocker_flag_mtime_ns":
            if isinstance(val, int) and not isinstance(val, bool):
                loaded[key] = val
        else:
            fv = _finite_float(val, -1.0, min_value=0.0)
            if fv >= 0.0:
                loaded[key] = fv
    return loaded


def _save_persisted_state(
    cfg: FleetConfig,
    state: dict[str, Any],
    *,
    tick_errors: dict[str, str],
    warnings: list[str],
) -> None:
    if is_link_or_junction(cfg.paths.claims_dir):
        _record_tick_error(tick_errors, warnings, "state_save", f"claims_dir is a symlink/junction: {cfg.paths.claims_dir}")
        return
    state_path = _hygiene_state_path(cfg)
    lock_path = _hygiene_state_lock_path(cfg)
    if is_link_or_junction(state_path):
        _record_tick_error(tick_errors, warnings, "state_save", f"state file is a symlink/junction: {state_path}")
        return
    if is_link_or_junction(lock_path):
        _record_tick_error(tick_errors, warnings, "state_save", f"state lock is a symlink/junction: {lock_path}")
        return
    payload: dict[str, Any] = {}
    for key in _PERSISTED_STATE_KEYS:
        if key in state:
            if key in _AUTH_SHA_MAP_KEYS:
                payload[key] = _normalize_auth_sha_map(state[key])
            else:
                payload[key] = _sanitize_json_value(state[key])
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        with file_lock(lock_path, timeout_sec=_HYGIENE_STATE_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock:
                _record_tick_error(
                    tick_errors,
                    warnings,
                    "state_save",
                    f"timed out acquiring {_HYGIENE_STATE_LOCK_NAME}",
                    is_warning=True,
                )
                return
            if is_link_or_junction(state_path):
                _record_tick_error(tick_errors, warnings, "state_save", f"state file is a symlink/junction: {state_path}")
                return
            existing_text: str | None = None
            disk_obj: dict[str, Any] = {}
            if state_path.is_file():
                try:
                    existing_text = state_path.read_text(encoding="utf-8", errors="replace")
                    parsed = json.loads(existing_text)
                    if isinstance(parsed, dict):
                        disk_obj = parsed
                except (OSError, json.JSONDecodeError, ValueError):
                    disk_obj = {}

            # Merge concurrent `last_synced_auth_sha` updates written by dispatch while
            # refusing to resurrect `auth_waiting_pools` entries cleared for a newer sha.
            mem_synced = _normalize_auth_sha_map(payload.get("last_synced_auth_sha"))
            disk_synced = _normalize_auth_sha_map(disk_obj.get("last_synced_auth_sha"))
            concurrent_synced_harnesses = {
                h: d_sha
                for h, d_sha in disk_synced.items()
                if d_sha and d_sha != mem_synced.get(h)
            }
            merged_synced = dict(mem_synced)
            merged_synced.update(disk_synced)
            if merged_synced or "last_synced_auth_sha" in payload or "last_synced_auth_sha" in disk_obj:
                payload["last_synced_auth_sha"] = merged_synced
                if isinstance(state, dict):
                    if isinstance(state.get("last_synced_auth_sha"), dict):
                        state["last_synced_auth_sha"].clear()
                        state["last_synced_auth_sha"].update(merged_synced)
                    else:
                        state["last_synced_auth_sha"] = dict(merged_synced)

            if isinstance(payload.get("auth_waiting_pools"), dict) and disk_synced:
                disk_aw_raw = disk_obj.get("auth_waiting_pools")
                disk_aw = disk_aw_raw if isinstance(disk_aw_raw, dict) else {}
                cleaned_aw = dict(payload["auth_waiting_pools"])
                aw_pruned = False
                for aw_pool, aw_entry in list(cleaned_aw.items()):
                    if aw_pool in disk_aw:
                        continue
                    aw_h = (
                        str(aw_entry.get("harness") or "").strip().lower()
                        if isinstance(aw_entry, dict)
                        else ""
                    )
                    if not aw_h:
                        continue
                    d_sha = disk_synced.get(aw_h, "")
                    if not d_sha:
                        continue
                    aw_failed_sha = (
                        str(aw_entry.get("failed_sha") or "").strip()
                        if isinstance(aw_entry, dict)
                        else ""
                    )
                    if (
                        (aw_h in concurrent_synced_harnesses and (not aw_failed_sha or aw_failed_sha != d_sha))
                        or (aw_failed_sha and aw_failed_sha != d_sha)
                    ):
                        cleaned_aw.pop(aw_pool, None)
                        aw_pruned = True
                if aw_pruned:
                    payload["auth_waiting_pools"] = cleaned_aw
                    if isinstance(state, dict) and isinstance(state.get("auth_waiting_pools"), dict):
                        state["auth_waiting_pools"].clear()
                        state["auth_waiting_pools"].update(cleaned_aw)

            rendered = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
            if existing_text == rendered:
                return
            atomic_write_text(state_path, rendered)
    except (OSError, ValueError, TypeError) as exc:
        _record_tick_error(tick_errors, warnings, "state_save", exc)


def _maildir_has_link(cfg: FleetConfig, worker: str) -> bool:
    base = cfg.paths.inbox_dir / worker
    for cand in (cfg.paths.claims_dir, cfg.paths.inbox_dir, base, base / "new", base / "acked", base / "quarantine", base / "tmp"):
        if is_link_or_junction(cand):
            return True
    return False


def read_hygiene_snapshot(
    cfg: FleetConfig,
    *,
    max_age_sec: float = HYGIENE_SNAPSHOT_FRESH_SEC,
    expected_window_minutes: int | None = None,
    allow_future_skew_sec: float = 60.0,
) -> dict[str, Any] | None:
    """Strictly read-only loader for `claims/hygiene_snapshot.json` validating freshness, skew, and schema."""
    if isinstance(max_age_sec, bool) or not isinstance(max_age_sec, (int, float)):
        return None
    limit = float(max_age_sec)
    if not math.isfinite(limit) or limit < 0.0:
        return None

    if isinstance(allow_future_skew_sec, bool) or not isinstance(allow_future_skew_sec, (int, float)):
        return None
    future_skew = float(allow_future_skew_sec)
    if not math.isfinite(future_skew) or future_skew < 0.0:
        return None

    if expected_window_minutes is not None:
        if isinstance(expected_window_minutes, bool) or not isinstance(expected_window_minutes, int) or expected_window_minutes <= 0:
            return None

    snap_path = cfg.paths.hygiene_snapshot_file
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(snap_path) or not snap_path.is_file():
        return None
    try:
        st_mtime = snap_path.stat().st_mtime
    except OSError:
        return None
    data = _read_json_dict(snap_path)
    if data is None:
        return None

    if not isinstance(data.get("hygiene"), dict) and not ("workers" in data and "fleet_flags" in data):
        return None

    raw_ts = data.get("ts_epoch")
    if raw_ts is None and isinstance(data.get("hygiene"), dict):
        raw_ts = data["hygiene"].get("ts_epoch")
    ts_epoch = _finite_float(raw_ts, float("nan"))
    if not math.isfinite(ts_epoch) or ts_epoch <= 0.0:
        return None

    now = time.time()
    if ts_epoch > now + future_skew or st_mtime > now + future_skew:
        return None

    age = max(now - ts_epoch, now - st_mtime)
    if age > limit:
        return None

    if expected_window_minutes is not None:
        raw_win = data.get("window_minutes")
        if isinstance(raw_win, bool) or raw_win != expected_window_minutes:
            return None

    hyg_meta = data.get("hygiene") if isinstance(data.get("hygiene"), dict) else {}

    snap_cfg_ver = data.get("config_version")
    if not isinstance(snap_cfg_ver, str) or not snap_cfg_ver:
        snap_cfg_ver = hyg_meta.get("config_version")
    if isinstance(snap_cfg_ver, str) and snap_cfg_ver:
        cur_cfg_ver = _config_version_hash(cfg)
        if cur_cfg_ver and snap_cfg_ver != cur_cfg_ver:
            return None

    snap_cfg_mtime = data.get("config_mtime_ns")
    if snap_cfg_mtime is None:
        snap_cfg_mtime = hyg_meta.get("config_mtime_ns")
    if isinstance(snap_cfg_mtime, int) and not isinstance(snap_cfg_mtime, bool) and snap_cfg_mtime > 0:
        cur_cfg_mtime = _config_mtime_ns(cfg)
        if cur_cfg_mtime > 0 and cur_cfg_mtime != snap_cfg_mtime:
            return None

    cur_halt: dict[str, Any] | None = None
    snap_halt_digest = data.get("halt_digest")
    if not isinstance(snap_halt_digest, str) or not snap_halt_digest:
        snap_halt_digest = hyg_meta.get("halt_digest")
    if isinstance(snap_halt_digest, str) and snap_halt_digest:
        try:
            cur_halt = claims.halt_state(cfg)
        except Exception:
            cur_halt = None
        if cur_halt is not None and _halt_digest(cur_halt) != snap_halt_digest:
            return None
    elif isinstance(hyg_meta.get("halt"), dict):
        try:
            cur_halt = claims.halt_state(cfg)
        except Exception:
            cur_halt = None
        if cur_halt is not None:
            snap_h = hyg_meta["halt"]
            if (
                bool(snap_h.get("paused")) != bool(cur_halt.get("paused"))
                or bool(snap_h.get("blocked_external")) != bool(cur_halt.get("blocked_external"))
                or bool(snap_h.get("project_paused")) != bool(cur_halt.get("project_paused"))
            ):
                return None

    snap_cd_digest = data.get("cooldowns_digest")
    if not isinstance(snap_cd_digest, str) or not snap_cd_digest:
        snap_cd_digest = hyg_meta.get("cooldowns_digest")
    if isinstance(snap_cd_digest, str) and snap_cd_digest:
        cur_cd_digest = _cooldowns_digest(cfg)
        if cur_cd_digest and snap_cd_digest != cur_cd_digest:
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


def _tokenize_cmdline(cmdline: str) -> list[str]:
    text = str(cmdline or "").strip()
    if not text:
        return []
    use_non_posix = sys.platform == "win32" or bool(_WIN_DRIVE_BACKSLASH_RE.search(text))
    try:
        raw_tokens = shlex.split(text, posix=not use_non_posix)
    except ValueError:
        raw_tokens = text.split()
    tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            tok = tok[1:-1]
        if tok:
            tokens.append(tok)
    return tokens


def _normalized_exe_name(token: str) -> str:
    tok = str(token or "").strip().strip('"').strip("'").replace("\\", "/")
    if not tok:
        return ""
    return tok.rsplit("/", 1)[-1].lower()


def _is_python_executable(token: str) -> bool:
    """Return True iff `token` basename is an actual Python executable."""
    base = _normalized_exe_name(token)
    return bool(base and _PYTHON_EXE_RE.fullmatch(base))


def _extract_python_script_token(tokens: list[str]) -> str:
    """Return the script entrypoint token from a parsed Python argv, or '' for -c/-m/non-Python."""
    if not tokens or not _is_python_executable(tokens[0]):
        return ""
    args = tokens[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return args[i + 1] if (i + 1) < len(args) else ""
        if tok in ("-c", "-m") or tok.startswith("-c") or tok.startswith("-m"):
            return ""
        if tok in _PYTHON_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return ""


def _is_python_mp_spawn_tokens(tokens: list[str]) -> bool:
    """Return True iff parsed argv invokes Python `-c` running `multiprocessing.spawn`."""
    if not tokens or not _is_python_executable(tokens[0]):
        return False
    args = tokens[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return False
        if tok == "-c":
            return (i + 1) < len(args) and "multiprocessing.spawn" in args[i + 1].lower()
        if tok.startswith("-c") and len(tok) > 2:
            return "multiprocessing.spawn" in tok[2:].lower()
        if tok == "-m" or tok.startswith("-m"):
            return False
        if tok in _PYTHON_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return False
    return False


def _extract_scratch_worker_from_token(token: str, prefixes: tuple[str, ...]) -> tuple[str, bool]:
    """If `token` lies strictly under `<workspace>/workers/solver-<w>/scratch/`, return `(w, is_keep)`."""
    raw = str(token or "").strip().strip('"').strip("'")
    if not raw or not prefixes:
        return "", False
    norm = raw.replace("\\", "/")
    if sys.platform == "win32" and norm.startswith("//?/"):
        norm = norm[4:]
    norm = os.path.normpath(norm).replace("\\", "/")
    if sys.platform == "win32":
        norm = norm.lower()
    for pref in prefixes:
        if not norm.startswith(pref):
            continue
        rel = norm[len(pref) :]
        m = _BOUNDARY_SCRATCH_REL_RE.match(rel)
        if m:
            wid = m.group(1).lower()
            after_scratch = rel[m.end() :]
            is_keep = after_scratch == "keep" or after_scratch.startswith("keep/")
            return wid, is_keep
    return "", False


def _match_workspace_scratch_worker(tokens: list[str], prefixes: tuple[str, ...]) -> tuple[str, bool]:
    """Verify `tokens` is Python targeting `<workspace>/workers/solver-<w>/scratch/` and return `(w, is_keep)`."""
    if not tokens or not prefixes or not _is_python_executable(tokens[0]):
        return "", False
    if not _tokens_match_workers_boundary(tokens, prefixes):
        return "", False
    script_tok = _extract_python_script_token(tokens)
    if script_tok:
        return _extract_scratch_worker_from_token(script_tok, prefixes)
    return _extract_scratch_worker_from_token(tokens[0], prefixes)


def _is_allowed_worker_executable(token: str) -> bool:
    """Return True iff `token` names an allowlisted worker/compiler executable."""
    base = _normalized_exe_name(token)
    if not base:
        return False
    if base in _ALLOWED_WORKER_EXECUTABLES or _PYTHON_VERSIONED_EXE_RE.fullmatch(base) or _PYTHON_EXE_RE.fullmatch(base):
        return True
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext) and base[: -len(ext)] in _ALLOWED_WORKER_EXECUTABLES:
            return True
    return False


def _token_in_boundary_prefixes(token: str, prefixes: tuple[str, ...]) -> bool:
    raw = str(token or "").strip().strip('"').strip("'")
    if not raw or not prefixes:
        return False
    norm = raw.replace("\\", "/")
    if sys.platform == "win32" and norm.startswith("//?/"):
        norm = norm[4:]
    norm = os.path.normpath(norm).replace("\\", "/")
    if sys.platform == "win32":
        norm = norm.lower()
    return any(norm.startswith(pref) for pref in prefixes)


def _tokens_match_workers_boundary(tokens: list[str], prefixes: tuple[str, ...]) -> bool:
    """Inspect parsed executable and entrypoint/script tokens against resolved `<workspace>/workers/`."""
    if not tokens or not prefixes:
        return False
    exe = tokens[0]
    if not _is_allowed_worker_executable(exe):
        return False
    if _token_in_boundary_prefixes(exe, prefixes):
        return True

    base = _normalized_exe_name(exe)
    stem = base
    for ext in (".exe", ".cmd", ".bat"):
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            break

    args = tokens[1:]
    if stem in ("python", "python3", "pythonw") or _PYTHON_VERSIONED_EXE_RE.fullmatch(base) or _PYTHON_EXE_RE.fullmatch(base):
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                return (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes)
            if tok in ("-c", "-m") or tok.startswith("-c") or tok.startswith("-m"):
                return False
            if tok in _PYTHON_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return _token_in_boundary_prefixes(tok, prefixes)
        return False

    if stem in ("bash", "sh"):
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                return (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes)
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                return False
            if tok in _SHELL_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith(("-", "+")):
                i += 1
                continue
            return _token_in_boundary_prefixes(tok, prefixes)
        return False

    if stem == "node":
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                return (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes)
            if tok in ("-e", "--eval", "-p", "--print"):
                return False
            if tok in _NODE_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return _token_in_boundary_prefixes(tok, prefixes)
        return False

    if stem == "lean":
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--":
                return (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes)
            if tok in ("-R", "--root"):
                if (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes):
                    return True
                i += 2
                continue
            if tok.startswith("--root="):
                if _token_in_boundary_prefixes(tok.split("=", 1)[1], prefixes):
                    return True
                i += 1
                continue
            if tok in _LEAN_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return _token_in_boundary_prefixes(tok, prefixes)
        return False

    if stem == "lake":
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in _LAKE_DIR_FLAGS:
                if (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes):
                    return True
                i += 2
                continue
            if tok.startswith("--dir="):
                if _token_in_boundary_prefixes(tok.split("=", 1)[1], prefixes):
                    return True
                i += 1
                continue
            if tok in _LAKE_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if tok == "env" and (i + 1) < len(args):
                return _tokens_match_workers_boundary(args[i + 1 :], prefixes)
            return _token_in_boundary_prefixes(tok, prefixes)
        return False

    # CLI agents / wrappers (codex, claude, gemini, grok, oma.sh, lts-fleet)
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _CLI_DIR_FLAGS:
            if (i + 1) < len(args) and _token_in_boundary_prefixes(args[i + 1], prefixes):
                return True
            i += 2
            continue
        for pref_flag in ("--cd=", "--cwd=", "--workspace="):
            if tok.startswith(pref_flag):
                if _token_in_boundary_prefixes(tok.split("=", 1)[1], prefixes):
                    return True
                break
        i += 1
    return False


def _cmdline_in_workers_boundary(cmdline: str, prefixes: tuple[str, ...]) -> bool:
    """Return True iff `cmdline` invokes an allowlisted worker/compiler executable targeting `<workspace>/workers/`."""
    if not cmdline or not prefixes:
        return False
    tokens = _tokenize_cmdline(cmdline)
    return _tokens_match_workers_boundary(tokens, prefixes)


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
        raw_pid = meta.get("pid")
        if isinstance(raw_pid, bool):
            continue
        try:
            pid = int(raw_pid or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and lock_owner_is_alive(meta):
            pids.add(pid)
    return pids


def _known_live_ticket_and_interactive_pids(cfg: FleetConfig) -> set[int]:
    """Collect PIDs of live owners of `worker_interactive_*.lock`, `wait_*.ticket`, and `atomic_tickets/*.ticket`."""
    pids: set[int] = set()
    candidates: list[Path] = []
    slots_dir = cfg.paths.slots_dir
    if slots_dir.is_dir() and not is_link_or_junction(slots_dir):
        candidates.extend(sorted(slots_dir.glob("worker_interactive_*.lock")))
        candidates.extend(sorted(slots_dir.glob("wait_*.ticket")))
    tdir = cfg.paths.atomic_tickets_dir
    if tdir.is_dir() and not is_link_or_junction(tdir):
        candidates.extend(sorted(tdir.glob("*.ticket")))
    for path in candidates:
        meta = _read_json_dict(path)
        if meta is None:
            continue
        raw_pid = meta.get("pid")
        if isinstance(raw_pid, bool):
            continue
        try:
            pid = int(raw_pid or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and lock_owner_is_alive(meta):
            pids.add(pid)
    return pids


def _is_pool_daemon_record(path: Path, meta: dict[str, Any]) -> bool:
    if path.suffix.lower() != ".json":
        return False
    if path.name.startswith("pool_"):
        return True
    return str(meta.get("kind") or "").strip().lower() == "pool"


def _known_live_pool_daemon_pids(cfg: FleetConfig) -> set[int]:
    """Collect PIDs of currently live solver pool daemons (`daemons/pool_*.json`)."""
    pids: set[int] = set()
    if not cfg.paths.daemons_dir.is_dir() or is_link_or_junction(cfg.paths.daemons_dir):
        return pids
    for path in sorted(cfg.paths.daemons_dir.glob("*.json")):
        meta = _read_json_dict(path)
        if meta is None or not _is_pool_daemon_record(path, meta):
            continue
        raw_pid = meta.get("pid")
        if isinstance(raw_pid, bool):
            continue
        try:
            pid = int(raw_pid or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and lock_owner_is_alive(meta):
            pids.add(pid)
    return pids


def _known_live_daemon_pids(cfg: FleetConfig, *, include_pools: bool = True) -> set[int]:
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
        if not include_pools and _is_pool_daemon_record(path, meta):
            continue
        raw_pid = meta.get("pid")
        if isinstance(raw_pid, bool):
            continue
        try:
            pid = int(raw_pid or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and lock_owner_is_alive(meta):
            pids.add(pid)

    return pids


def _protected_pid_roots(cfg: FleetConfig, *, include_pools: bool = True) -> set[int]:
    """Return live daemon, compile-slot, and ticket/interactive owner PIDs protected from reaping."""
    return (
        _known_live_daemon_pids(cfg, include_pools=include_pools)
        | _known_live_compile_slot_pids(cfg)
        | _known_live_ticket_and_interactive_pids(cfg)
    )


def _proc_start_order_key(proc: dict[str, Any]) -> int | None:
    """Return a monotonically increasing creation-time integer key for ancestry checks, or None."""
    raw = str(proc.get("proc_start") or "").strip()
    if raw:
        if raw.isascii() and raw.isdigit():
            return int(raw)
        if _MACOS_LSTART_RE.fullmatch(raw):
            try:
                return int(
                    datetime.strptime(raw, "%a %b %d %H:%M:%S %Y")
                    .replace(tzinfo=timezone.utc)
                    .timestamp()
                )
            except ValueError:
                return None
    raw_ct = proc.get("creation_ticks")
    if raw_ct is not None and not isinstance(raw_ct, bool):
        try:
            ct_val = int(raw_ct)
            if ct_val > 0:
                return ct_val
        except (TypeError, ValueError):
            pass
    return None


def _resolve_win_proc_start(pid: int, item: dict[str, Any]) -> tuple[str | None, int]:
    """Resolve enumeration-time Win32 `proc_start` and CIM `creation_ticks`.

    Returns `(proc_start, creation_ticks)`, where `proc_start is None` indicates `pid` was
    recycled between CIM enumeration and `process_start_id(pid)` so the stale row must be skipped.
    """
    raw_cim = item.get("CreationTicks")
    cim_ticks = 0
    if raw_cim is not None and not isinstance(raw_cim, bool):
        try:
            parsed_cim = int(raw_cim)
            if parsed_cim > 0:
                cim_ticks = parsed_cim
        except (TypeError, ValueError):
            cim_ticks = 0
    raw_ps = str(item.get("ProcStart") or "").strip()
    if raw_ps:
        return raw_ps, cim_ticks
    if cim_ticks > 0:
        exact = process_start_id(pid).strip()
        if exact and exact.isascii() and exact.isdigit():
            if abs(int(exact) - cim_ticks) <= _WIN_CIM_TICK_TOLERANCE:
                return exact, cim_ticks
            return None, 0
        return "", cim_ticks
    return "", 0


def _build_children_map(procs: list[dict[str, Any]]) -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}
    for proc in procs:
        try:
            pid = int(proc.get("pid") or 0)
            ppid = int(proc.get("ppid") or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0 and ppid > 0 and pid != ppid:
            children.setdefault(ppid, []).append(pid)
    return children


def _expand_descendant_pids(roots: set[int], children_by_ppid: dict[int, list[int]]) -> set[int]:
    """Return `roots` plus all live child/grandchild PIDs reachable through `children_by_ppid`."""
    protected: set[int] = set()
    stack = [p for p in roots if isinstance(p, int) and not isinstance(p, bool) and p > 0]
    while stack:
        cur = stack.pop()
        if cur in protected:
            continue
        protected.add(cur)
        for child in children_by_ppid.get(cur, ()):
            if child not in protected:
                stack.append(child)
    return protected


def _os_descendant_pids(roots: set[int]) -> tuple[set[int], bool]:
    """Query live OS parent-child map to capture freshly spawned descendants of `roots` before kill."""
    valid_roots = {p for p in roots if isinstance(p, int) and not isinstance(p, bool) and p > 0}
    if not valid_roots:
        return set(), True
    children: dict[int, list[int]] = {}
    ok = False
    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        try:
            for pd in os.listdir("/proc"):
                if not pd.isdigit():
                    continue
                try:
                    with open(f"/proc/{pd}/status", encoding="utf-8", errors="replace") as f:
                        for ln in f:
                            if ln.startswith("PPid:"):
                                pp = int(ln.split()[1])
                                cp = int(pd)
                                if cp > 0 and pp > 0 and cp != pp:
                                    children.setdefault(pp, []).append(cp)
                                break
                except (OSError, ValueError, IndexError):
                    continue
            ok = True
        except OSError:
            ok = False
    elif sys.platform == "darwin":
        try:
            res = subprocess.run(
                ["ps", "-axo", "pid=,ppid="],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode == 0:
                for ln in res.stdout.splitlines():
                    parts = ln.split()
                    if len(parts) >= 2:
                        try:
                            cp, pp = int(parts[0]), int(parts[1])
                            if cp > 0 and pp > 0 and cp != pp:
                                children.setdefault(pp, []).append(cp)
                        except ValueError:
                            continue
                ok = True
        except Exception:
            ok = False
    elif sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            TH32CS_SNAPPROCESS = 0x00000002
            INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

            class _PROCESSENTRY32W(ctypes.Structure):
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
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snap and snap != INVALID_HANDLE_VALUE:
                try:
                    pe = _PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                    more = k32.Process32FirstW(snap, ctypes.byref(pe))
                    while more:
                        cp = int(pe.th32ProcessID)
                        pp = int(pe.th32ParentProcessID)
                        if cp > 0 and pp > 0 and cp != pp:
                            children.setdefault(pp, []).append(cp)
                        more = k32.Process32NextW(snap, ctypes.byref(pe))
                finally:
                    k32.CloseHandle(snap)
                ok = True
        except Exception:
            ok = False
    else:
        ok = False
    if not ok:
        return set(), False
    return _expand_descendant_pids(valid_roots, children), True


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
            proc_start = fields[19].strip()
            if not proc_start:
                continue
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
                "proc_start": proc_start,
            }
        )
    return procs, ""


def _enumerate_processes_macos() -> tuple[list[dict[str, Any]], str]:
    try:
        res = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,rss=,lstart=,command="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
            timeout=10,
            check=False,
            **hidden_subprocess_kwargs(),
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
        rest = parts[3].strip() if len(parts) >= 4 else ""
        proc_start = ""
        cmdline = rest
        if rest:
            lparts = rest.split(None, 5)
            if len(lparts) >= 5:
                cand_lstart = " ".join(lparts[:5])
                if _MACOS_LSTART_RE.fullmatch(cand_lstart):
                    proc_start = cand_lstart
                    cmdline = lparts[5].strip() if len(lparts) >= 6 else ""
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "rss_mb": round(max(0, rss_kb) / 1024.0, 2),
                "cmdline": cmdline,
                "proc_start": proc_start,
            }
        )
    return procs, ""


def _enumerate_processes_windows() -> tuple[list[dict[str, Any]], str]:
    ps_bin = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
    ps_cmd = (
        "$ErrorActionPreference='Stop'; "
        "@(Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,ParentProcessId,WorkingSetSize,"
        "@{Name='CreationTicks';Expression={if($null -ne $_.CreationDate){try{$_.CreationDate.ToFileTimeUtc()}catch{0}}else{0}}},"
        r"@{Name='CommandLine';Expression={if($null -ne $_.CommandLine){$_.CommandLine -replace '[\x00-\x1f]',' '}else{''}}}) | "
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
    kwargs.update(hidden_subprocess_kwargs())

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
        parsed = json.loads(raw_out, strict=False)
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
        proc_start, creation_ticks = _resolve_win_proc_start(pid, item)
        if proc_start is None:
            continue
        ws_raw = item.get("WorkingSetSize") or 0
        try:
            rss_mb = round(max(0.0, float(ws_raw)) / (1024.0 * 1024.0), 2)
        except (TypeError, ValueError):
            rss_mb = 0.0
        cmdline = re.sub(r"[\x00-\x1f]+", " ", str(item.get("CommandLine") or "")).strip()
        entry: dict[str, Any] = {
            "pid": pid,
            "ppid": ppid,
            "rss_mb": rss_mb,
            "cmdline": cmdline,
            "proc_start": proc_start,
        }
        if creation_ticks > 0:
            entry["creation_ticks"] = creation_ticks
        procs.append(entry)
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
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        return False
    own_ppid = os.getppid() if hasattr(os, "getppid") else 0
    if own_ppid > 0 and pid == own_ppid:
        return False
    exp_start = str(expected_start or "").strip()
    if not exp_start:
        return False

    if sys.platform == "win32":
        return bool(resources._win_terminate_process(pid, expected_start_id=exp_start))

    cur_start = process_start_id(pid)
    if not cur_start or cur_start != exp_start:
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
    if not cur_start or cur_start != exp_start:
        return True

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return True


def _submitter_boundary_prefixes(cfg: FleetConfig, *, active_only: bool = False) -> tuple[str, ...]:
    """Return normalized boundary prefixes for configured submitter directories.

    When `active_only=True`, only includes submitters while a submitter daemon is alive
    AND there is active verification work (`handoff/processing/*.json`, live `.oma/verify.lock`,
    or a live `compile_slots/slot_*.lock` held by a live submitter PID).
    """
    sub_names = list(cfg.submitter_names or [])
    if not sub_names:
        return ()

    has_processing_ticket = False
    slot_held_by_sub = False
    if active_only:
        live_sub_pids: set[int] = set()
        if cfg.paths.daemons_dir.is_dir() and not is_link_or_junction(cfg.paths.daemons_dir):
            for dp in sorted(cfg.paths.daemons_dir.glob("submitter*.json")):
                meta = _read_json_dict(dp)
                if meta is None:
                    continue
                raw_pid = meta.get("pid")
                if not isinstance(raw_pid, bool) and raw_pid:
                    try:
                        pid = int(raw_pid)
                    except (TypeError, ValueError):
                        continue
                    if pid > 0 and lock_owner_is_alive(meta):
                        live_sub_pids.add(pid)
        for sname in sub_names:
            dlock = cfg.paths.handoff_dir / f"daemon_{sname}.lock"
            if dlock.is_file() and not is_link_or_junction(dlock):
                meta = _read_json_dict(dlock)
                if meta is None:
                    continue
                raw_pid = meta.get("pid")
                if not isinstance(raw_pid, bool) and raw_pid:
                    try:
                        pid = int(raw_pid)
                    except (TypeError, ValueError):
                        continue
                    if pid > 0 and lock_owner_is_alive(meta):
                        live_sub_pids.add(pid)
        if not live_sub_pids:
            return ()

        if cfg.paths.handoff_processing.is_dir() and not is_link_or_junction(cfg.paths.handoff_processing):
            try:
                has_processing_ticket = any(cfg.paths.handoff_processing.glob("*.json"))
            except OSError:
                has_processing_ticket = False

        if not has_processing_ticket and cfg.paths.slots_dir.is_dir() and not is_link_or_junction(cfg.paths.slots_dir):
            for sp in sorted(cfg.paths.slots_dir.glob("slot_*.lock")):
                meta = _read_json_dict(sp)
                if meta is None:
                    continue
                raw_pid = meta.get("pid")
                if not isinstance(raw_pid, bool) and raw_pid:
                    try:
                        pid = int(raw_pid)
                    except (TypeError, ValueError):
                        continue
                    if pid in live_sub_pids and lock_owner_is_alive(meta):
                        slot_held_by_sub = True
                        break

    prefixes: list[str] = []
    for sname in sub_names:
        if active_only:
            has_verify_lock = False
            vlock = cfg.paths.submitter_oma(sname) / ".oma" / "verify.lock"
            if vlock.is_file() and not is_link_or_junction(vlock):
                vmeta = _read_json_dict(vlock)
                if isinstance(vmeta, dict) and lock_owner_is_alive(vmeta):
                    has_verify_lock = True
            elif vlock.is_dir() and not is_link_or_junction(vlock):
                vmeta = _read_json_dict(vlock / "owner.json") or _read_json_dict(vlock / "pid.json")
                if isinstance(vmeta, dict) and lock_owner_is_alive(vmeta):
                    has_verify_lock = True
            if not (has_processing_ticket or slot_held_by_sub or has_verify_lock):
                continue

        base = cfg.paths.submitter_base(sname)
        try:
            resolved = base.resolve()
        except OSError:
            resolved = base
        if len(resolved.parts) < 2:
            continue
        for cand in (resolved, base):
            norm = _normalize_boundary_path(cand)
            if norm and norm not in prefixes:
                prefixes.append(norm)
    return tuple(prefixes)


def _fresh_solver_boundary_prefixes(cfg: FleetConfig, *, now: float | None = None) -> tuple[str, ...]:
    """Return boundary prefixes for `<workspace>/workers/solver-*` whose solver holds a fresh claim lock or heartbeat."""
    cur_now = time.time() if now is None else float(now)
    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    stale_spec = (CONFIG_FIELD_BOUNDS.get("overseer") or {}).get("claim_stale_minutes") or {"default": 60, "min": 5, "max": 10080}
    stale_min = _finite_float(
        ov_cfg.get("claim_stale_minutes"),
        float(stale_spec["default"]),
        min_value=float(stale_spec["min"]),
        max_value=float(stale_spec["max"]),
    )
    stale_sec = stale_min * 60.0
    fresh_workers: set[str] = set()
    try:
        for lk in claims.list_active_locks(cfg):
            wid = str(lk.get("solver") or "").strip().lower()
            hb_min = _finite_float(lk.get("heartbeat_age_min"), float("inf"))
            if wid and hb_min < stale_min:
                fresh_workers.add(wid)
    except Exception:
        pass
    hb_dir = cfg.paths.heartbeats_dir
    if hb_dir.is_dir() and not is_link_or_junction(hb_dir):
        for hp in hb_dir.glob("*.json"):
            if is_link_or_junction(hp):
                continue
            stem = hp.stem.strip().lower()
            if stem in ("refresher", "hygiene") or not stem:
                continue
            try:
                if (cur_now - float(hp.stat().st_mtime)) < stale_sec:
                    fresh_workers.add(stem)
            except OSError:
                continue
    prefixes: list[str] = []
    for wid in sorted(fresh_workers):
        base = cfg.paths.worker_base(wid)
        if not base.name.startswith("solver-"):
            continue
        try:
            resolved = base.resolve()
        except OSError:
            resolved = base
        if len(resolved.parts) < 2:
            continue
        for cand in (resolved, base):
            norm = _normalize_boundary_path(cand)
            if norm and norm not in prefixes:
                prefixes.append(norm)
    return tuple(prefixes)


def sweep_worker_orphans(cfg: FleetConfig, *, enforce: bool = False) -> dict[str, Any]:
    """Scan for dead-parent orphan or runaway-RSS worker processes strictly inside `<workspace>/workers/`.

    Safety invariants:
      - NEVER matches any process unless its command line references a token starting at the
        resolved `<workspace>/workers/` path boundary (case-insensitive on Windows).
      - NEVER matches `pid <= 1`, `os.getpid()`, `os.getppid()`, live managed/foreground daemon
        PIDs, or live compile-slot holder PIDs from `slot_*.lock`.
      - Preserves detached helper scripts under `<workspace>/workers/solver-*` whose solver holds
        a fresh claim lock or heartbeat from dead-parent reaping (RSS caps still enforced).
      - NEVER kills by generic process name.
      - Report-only when `enforce=False`; re-verifies captured `proc_start` immediately before
        terminating strictly verified PIDs and degrades to report-only if fresh OS descendant
        enumeration fails when `enforce=True`.
    """
    lean_mem_mb = compute_budget(cfg.aggressiveness, overrides=cfg.data.get("resources")).lean_memory_mb
    max_rss_mb = float(derive_rss_cap_mb(lean_mem_mb, verify=False))
    max_verify_rss_mb = float(derive_rss_cap_mb(lean_mem_mb, verify=True))
    resolved_workers, prefixes = _worker_boundary_prefixes(cfg)
    all_sub_prefixes = _submitter_boundary_prefixes(cfg, active_only=False)
    active_sub_prefixes = _submitter_boundary_prefixes(cfg, active_only=True)
    fresh_solver_prefixes = _fresh_solver_boundary_prefixes(cfg)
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
    children_by_ppid = _build_children_map(procs)
    tree_roots = _protected_pid_roots(cfg)
    protected_pids = _expand_descendant_pids(tree_roots, children_by_ppid)
    protected_pids.add(own_pid)
    if own_ppid > 1:
        protected_pids.add(own_ppid)

    live_pids = {int(p["pid"]) for p in procs if int(p.get("pid") or 0) > 0}
    matched_count = 0
    flagged: list[dict[str, Any]] = []
    reaped: list[dict[str, Any]] = []
    tree_mutated = False
    sweep_err = ""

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
        tokens = _tokenize_cmdline(cmdline)
        if not tokens or not _is_allowed_worker_executable(tokens[0]):
            continue
        if not _tokens_match_workers_boundary(tokens, prefixes):
            continue

        in_any_sub = bool(all_sub_prefixes) and _tokens_match_workers_boundary(tokens, all_sub_prefixes)
        in_active_sub = bool(active_sub_prefixes) and _tokens_match_workers_boundary(tokens, active_sub_prefixes)
        in_fresh_solver = bool(fresh_solver_prefixes) and _tokens_match_workers_boundary(tokens, fresh_solver_prefixes)

        matched_count += 1
        reasons: list[str] = []

        if sys.platform == "win32":
            dead_parent = ppid <= 0 or (
                ppid not in live_pids and not pid_is_alive(ppid, treat_permission_error_alive=True)
            )
        else:
            dead_parent = ppid <= 1 or (
                ppid not in live_pids and not pid_is_alive(ppid, treat_permission_error_alive=True)
            )
        is_orphan = (not in_active_sub) and (not in_fresh_solver) and dead_parent

        if is_orphan:
            reasons.append(f"dead_parent_orphan (ppid={ppid})")
        eff_rss_cap_mb = max_verify_rss_mb if in_any_sub else max_rss_mb
        if rss_mb > eff_rss_cap_mb:
            reasons.append(f"excessive_rss ({rss_mb:.1f} MiB > {eff_rss_cap_mb:.0f} MiB)")

        if not reasons:
            continue

        reason_str = "; ".join(reasons)
        safe_cmdline = _redact_text(cmdline)
        entry = {
            "pid": pid,
            "ppid": ppid,
            "rss_mb": round(rss_mb, 2),
            "reason": reason_str,
            "reasons": reasons,
            "cmdline": safe_cmdline[:240],
        }
        flagged.append(entry)

        if enforce:
            if pid <= 1 or pid == own_pid or (own_ppid > 1 and pid == own_ppid):
                continue
            captured_start = str(proc.get("proc_start") or "").strip()
            if not captured_start:
                continue
            cur_start = process_start_id(pid).strip()
            if not cur_start or cur_start != captured_start:
                continue
            fresh_roots = _protected_pid_roots(cfg)
            if pid in fresh_roots:
                continue
            if not tree_mutated:
                snap_protected = _expand_descendant_pids(fresh_roots, children_by_ppid)
                if pid in snap_protected:
                    continue
            if fresh_roots:
                os_desc_pids, os_desc_ok = _os_descendant_pids(fresh_roots)
                if not os_desc_ok:
                    sweep_err = "os_descendant_query_failed"
                    continue
                if pid in os_desc_pids:
                    continue
            if _terminate_verified_pid(pid, expected_start=captured_start):
                tree_mutated = True
                children_by_ppid = {}
                reaped.append(entry)
                try:
                    log_event(
                        cfg,
                        "hygiene",
                        "hygiene_reap",
                        touch_hb=False,
                        pid=pid,
                        ppid=ppid,
                        rss_mb=round(rss_mb, 2),
                        reason=reason_str,
                        cmdline=safe_cmdline[:200],
                    )
                except Exception as exc:
                    print(f"[hygiene] WARN orphan_reap_log: {_redact_text(str(exc))[:200]}", file=sys.stderr, flush=True)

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
        "error": sweep_err,
    }


def _split_windows_argv(text: str) -> list[str]:
    """Parse a Windows command line preserving backslashes and unquoting embedded paired quotes."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    token_started = False
    for ch in text:
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            else:
                buf.append(ch)
            token_started = True
        else:
            if ch in ('"', "'"):
                in_quote = ch
                token_started = True
            elif ch.isspace():
                if token_started:
                    tok = "".join(buf)
                    if not tok.strip():
                        raise ValueError("probe_cmd entries must be non-empty.")
                    tokens.append(tok)
                    buf = []
                    token_started = False
            else:
                buf.append(ch)
                token_started = True
    if in_quote is not None:
        raise ValueError("No closing quotation")
    if token_started:
        tok = "".join(buf)
        if not tok.strip():
            raise ValueError("probe_cmd entries must be non-empty.")
        tokens.append(tok)
    return tokens


def _validate_argv_list(raw: Any, *, name: str) -> list[str]:
    if not isinstance(raw, list):
        raise ValueError(f"{name} must be a list of non-empty strings.")
    cleaned: list[str] = []
    for idx, tok in enumerate(raw):
        if not isinstance(tok, str):
            raise ValueError(f"{name}[{idx}] must be a string.")
        if "\x00" in tok:
            raise ValueError(f"{name}[{idx}] must not contain NUL bytes.")
        if not tok.strip():
            raise ValueError(f"{name}[{idx}] must be non-empty.")
        cleaned.append(tok)
    return cleaned


def _split_probe_argv(probe_cmd: Any) -> list[str]:
    if probe_cmd is None:
        return []
    if isinstance(probe_cmd, list):
        return _validate_argv_list(probe_cmd, name="probe_cmd")
    if not isinstance(probe_cmd, str):
        raise ValueError("probe_cmd must be a string or list of strings.")
    if "\x00" in probe_cmd:
        raise ValueError("probe_cmd must not contain NUL bytes.")
    text = probe_cmd.strip()
    if not text:
        return []
    if sys.platform == "win32" or _WIN_DRIVE_BACKSLASH_RE.search(text):
        return _split_windows_argv(text)
    tokens = shlex.split(text)
    return _validate_argv_list(tokens, name="probe_cmd")


def check_external_blocker_recovery(cfg: FleetConfig, *, state: dict[str, Any]) -> dict[str, Any]:
    """Inspect active `BLOCKED_EXTERNAL.flag` recovery probes, watched files, and recheck deadlines.

    Publishes deduplicated neutral advisories via `publish_bus_event(cfg, "hygiene", event_type, ...)`.
    """
    flag = cfg.paths.blocked_external_flag
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(flag) or not flag.is_file():
        state.pop("blocker_flag_mtime_ns", None)
        state.pop("blocker_notified", None)
        state.pop("last_probe_epoch", None)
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
        state.pop("last_probe_epoch", None)
    notified: dict[str, float] = state.setdefault("blocker_notified", {})

    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    ext_cfg = ov_cfg.get("external_blocker") if isinstance(ov_cfg.get("external_blocker"), dict) else {}
    probe_cmd_raw = ext_cfg.get("probe_cmd", "")
    watch_files_raw = ext_cfg.get("watch_files", [])
    max_hours = _finite_float(ext_cfg.get("max_blocked_hours_before_recheck"), 4.0, min_value=0.001)
    probe_interval_sec = _finite_float(
        ext_cfg.get("probe_interval_sec"),
        _DEFAULT_PROBE_INTERVAL_SEC,
        min_value=0.0,
    )

    now = time.time()
    signals_to_emit: list[tuple[str, str, str, dict[str, Any]]] = []
    probe_rc: int | None = None
    probe_error = ""
    probe_throttled = False
    publish_errors: list[str] = []

    # 1. Optional recovery probe command (shell=False, 15s managed tree-kill timeout, throttled)
    try:
        probe_argv = _split_probe_argv(probe_cmd_raw)
    except ValueError as exc:
        probe_argv = []
        probe_error = f"invalid_probe_cmd: {_redact_text(str(exc))[:180]}"

    if probe_argv:
        last_probe = _finite_float(state.get("last_probe_epoch"), 0.0, min_value=0.0)
        if last_probe > 0.0 and now >= last_probe and (now - last_probe) < probe_interval_sec:
            probe_throttled = True
        elif not cfg.is_trusted_for_plugins():
            probe_error = "untrusted_workspace: skipped overseer.external_blocker.probe_cmd"
            print(
                f"[warn] Skipping overseer.external_blocker.probe_cmd in untrusted workspace "
                f"({cfg.paths.root}); trust workspace plugins to enable workspace hooks.",
                file=sys.stderr,
            )
            try:
                log_event(
                    cfg,
                    "hygiene",
                    "probe_cmd_skipped_untrusted",
                    touch_hb=False,
                    reason=probe_error,
                )
            except Exception as exc:
                publish_errors.append(f"probe_skip_log: {_redact_text(str(exc))[:160]}")
        else:
            state["last_probe_epoch"] = now
            cwd = cfg.paths.root if cfg.paths.root.is_dir() else None
            try:
                proc = run_managed_subprocess(probe_argv, cwd=cwd, timeout=15.0)
                if proc.timed_out:
                    probe_error = "probe_cmd timed out after 15s"
                else:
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
                                    "probe_stdout": _redact_text((proc.stdout or "").strip())[:200],
                                },
                            )
                        )
            except Exception as exc:
                probe_error = _redact_text(str(exc))[:200]

    # 2. Watched dependency file mtime changes since blocker creation (UNC- and trust-guarded)
    if isinstance(watch_files_raw, list):
        plugins_trusted = cfg.is_trusted_for_plugins()
        try:
            ws_root_res = cfg.paths.root.resolve()
        except OSError:
            ws_root_res = cfg.paths.root
        for wf in watch_files_raw:
            wf_str = str(wf or "").strip()
            if not wf_str or is_unc_or_network_path(wf_str):
                continue
            cand = Path(wf_str).expanduser()
            if is_unc_or_network_path(cand):
                continue
            if not cand.is_absolute():
                cand = cfg.paths.root / cand
            if is_unc_or_network_path(cand):
                continue
            if not plugins_trusted:
                try:
                    if not cand.resolve().is_relative_to(ws_root_res):
                        continue
                except (OSError, ValueError):
                    continue
            try:
                if is_link_or_junction(cand) or not cand.exists():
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
    blocked_hours = max(0.0, (now - flag_mtime) / 3600.0)
    if blocked_hours >= max_hours:
        bucket = max(1, int(blocked_hours // max_hours))
        dedup_key = f"{_EXTERNAL_BLOCKER_RECHECK_EVENT}:{bucket}"
        signals_to_emit.append(
            (
                _EXTERNAL_BLOCKER_RECHECK_EVENT,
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
        except Exception as exc:
            err_msg = f"publish_bus_event({event_type}): {_redact_text(str(exc))[:160]}"
            publish_errors.append(err_msg)
            print(f"[hygiene] ERROR blocker_recovery: {err_msg}", file=sys.stderr, flush=True)
            continue

    result: dict[str, Any] = {
        "active": True,
        "reason": blocker_reason,
        "blocked_hours": round(blocked_hours, 2),
        "probe_rc": probe_rc,
        "probe_throttled": probe_throttled,
        "probe_interval_sec": probe_interval_sec,
        "signals": fired_types,
        "published": published,
    }
    if probe_error:
        result["probe_error"] = probe_error
    if publish_errors:
        result["publish_errors"] = publish_errors
    return result


def _clean_stranded_submitter_batch_locks(cfg: FleetConfig, *, stale_sec: float = _STALE_LOCK_CLEAN_SEC) -> list[str]:
    """Remove dead-PID stranded `.oma/batch/{lock,send.lock}` directories in submitter checkouts."""
    repos: list[Path] = []
    seen_resolved: set[Path] = set()

    def _add_repo(cand: Path) -> None:
        if is_unc_or_network_path(cand) or is_link_or_junction(cand) or not cand.is_dir():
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
    for sub_oma in repos:
        if is_link_or_junction(sub_oma.parent):
            continue
        for rel in clean_idle_batch_locks(cfg, sub_oma, stale_sec=stale_sec):
            cleaned.append(f"{sub_oma.parent.name}/{rel}")

    if cleaned:
        try:
            log_event(
                cfg,
                "hygiene",
                "hygiene_reap",
                touch_hb=False,
                target="stranded_batch_lock",
                cleaned=cleaned,
            )
        except Exception as exc:
            print(f"[hygiene] WARN batch_lock_log: {_redact_text(str(exc))[:200]}", file=sys.stderr, flush=True)
    return cleaned


def _has_unread_soundness_alert(
    cfg: FleetConfig,
    worker: str,
    rel_file: str,
    *,
    errors: list[str] | None = None,
) -> bool:
    if _maildir_has_link(cfg, worker):
        if errors is not None:
            errors.append(f"inbox_link_rejected({worker})")
        return False
    try:
        for msg in read_inbox(cfg, worker, unread_only=True):
            text = str(msg.get("message") or "")
            if rel_file in text and "Soundness" in text:
                return True
    except Exception as exc:
        err_msg = f"read_inbox({worker}): {type(exc).__name__}: {_redact_text(str(exc))[:160]}"
        if errors is not None:
            errors.append(err_msg)
        print(f"[hygiene] WARN {err_msg}", file=sys.stderr, flush=True)
    return False


def _run_incremental_soundness_check(
    cfg: FleetConfig,
    *,
    state: dict[str, Any],
    auto_nudge: bool,
    force_all: bool,
    now: float,
) -> dict[str, Any]:
    """Incremental mtime/size/config-cached soundness check across worker `proofs/` and `reductions/`."""
    from . import overseer
    from .setup_init import _is_provision_lock_live, auto_heal_workspace, recover_interrupted_workspace

    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    max_bytes = int(
        _finite_float(
            ov_cfg.get("max_proof_bytes"),
            float(DEFAULT_MAX_PROOF_BYTES),
            min_value=1024.0,
        )
    )

    spot_cache: dict[str, Any] = state.setdefault("spot_mtime_cache", {})
    last_alert: dict[str, float] = state.setdefault("last_soundness_alert", {})

    seen_keys: set[str] = set()
    checked = 0
    cached_skips = 0
    alerts: list[dict[str, Any]] = []
    errors: list[str] = []

    if is_link_or_junction(cfg.paths.workers_dir):
        return {
            "ran": True,
            "checked": 0,
            "cached_skips": 0,
            "alerts": [],
            "errors": [f"workers_dir is a symlink/junction: {cfg.paths.workers_dir}"],
        }

    for w in cfg.worker_names:
        w_oma = cfg.paths.worker_oma(w)
        if is_link_or_junction(w_oma) or not w_oma.is_dir():
            continue
        allowlist_path = w_oma / "tools" / "large_proofs.txt"
        allowlist_mtime_ns = 0
        if not is_link_or_junction(allowlist_path) and allowlist_path.is_file():
            try:
                allowlist_mtime_ns = int(allowlist_path.stat().st_mtime_ns)
            except OSError as exc:
                errors.append(f"allowlist_stat({w}): {type(exc).__name__}: {_redact_text(str(exc))[:140]}")
        for area in ("proofs", "reductions"):
            adir = w_oma / area
            if is_link_or_junction(adir) or not adir.is_dir():
                continue
            for fp in sorted(adir.glob("*.lean")):
                if is_link_or_junction(fp) or not fp.is_file():
                    continue
                try:
                    st_info = fp.stat()
                    sig = [int(st_info.st_mtime_ns), int(st_info.st_size), int(max_bytes), allowlist_mtime_ns]
                except OSError as exc:
                    errors.append(f"stat({w}:{area}/{fp.name}): {type(exc).__name__}: {_redact_text(str(exc))[:120]}")
                    continue

                cache_key = str(fp)
                seen_keys.add(cache_key)
                if not force_all and spot_cache.get(cache_key) == sig:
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
                except OSError as exc:
                    errors.append(f"inspect({w}:{area}/{fp.name}): {type(exc).__name__}: {_redact_text(str(exc))[:120]}")
                    continue

                checked += 1
                spot_cache[cache_key] = sig

                issues = list(info.get("issues") or [])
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
                    prev_ts = _finite_float(last_alert.get(alert_key), 0.0, min_value=0.0)
                    if (now - prev_ts) >= _SOUNDNESS_ALERT_COOLDOWN_SEC and not _has_unread_soundness_alert(
                        cfg, w, rel_file, errors=errors
                    ):
                        if _maildir_has_link(cfg, w):
                            errors.append(f"soundness_nudge_skipped_link({w}:{rel_file})")
                        else:
                            msg = (
                                f"URGENT (Soundness Violation): {rel_file} has {', '.join(hard_issues)}. "
                                "Fix immediately before compiling or handing off."
                            )
                            try:
                                post_inbox_message(cfg, w, msg, sender="hygiene", severity="urgent")
                                nudged = True
                                last_alert[alert_key] = now
                            except Exception as exc:
                                err_msg = f"post_inbox_message({w}:{rel_file}): {type(exc).__name__}: {_redact_text(str(exc))[:140]}"
                                errors.append(err_msg)
                                print(f"[hygiene] ERROR {err_msg}", file=sys.stderr, flush=True)
                            if nudged:
                                try:
                                    log_event(
                                        cfg,
                                        "hygiene",
                                        "hygiene_soundness_alert",
                                        touch_hb=False,
                                        target_worker=w,
                                        file=rel_file,
                                        issues=hard_issues,
                                    )
                                except Exception as exc:
                                    err_msg = f"log_event(hygiene_soundness_alert:{w}:{rel_file}): {type(exc).__name__}: {_redact_text(str(exc))[:120]}"
                                    errors.append(err_msg)
                                    print(f"[hygiene] ERROR {err_msg}", file=sys.stderr, flush=True)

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
        "errors": errors,
    }


def _is_send_lock_live(cfg: FleetConfig) -> bool:
    """Return True if `claims/send.lock` appears live or is a fresh mid-write file."""
    sl = cfg.paths.send_lock
    if is_link_or_junction(sl):
        return False
    try:
        st = sl.stat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    meta = _read_json_dict(sl)
    if meta is not None:
        raw_pid = meta.get("pid")
        if not isinstance(raw_pid, bool) and raw_pid:
            return lock_owner_is_alive(meta)
    return (time.time() - st.st_mtime) <= 15.0


def _active_compile_slot_workers(cfg: FleetConfig) -> set[str]:
    """Return normalized worker IDs currently holding live/fresh compile slot locks."""
    workers: set[str] = set()
    slots_dir = cfg.paths.slots_dir
    if not slots_dir.is_dir() or is_link_or_junction(slots_dir):
        return workers
    now = time.time()
    for path in sorted(slots_dir.glob("slot_*.lock")):
        if is_link_or_junction(path):
            continue
        meta = _read_json_dict(path)
        if not meta:
            continue
        is_live = False
        raw_pid = meta.get("pid")
        if not isinstance(raw_pid, bool) and raw_pid:
            is_live = bool(lock_owner_is_alive(meta))
        else:
            try:
                is_live = (now - path.stat().st_mtime) <= 15.0
            except OSError:
                is_live = False
        if is_live:
            wid = str(meta.get("worker") or "").strip().lower()
            if wid:
                workers.add(wid)
    return workers


def _parse_iso_epoch(raw: Any) -> float:
    text = str(raw or "").strip()
    if not text:
        return 0.0
    try:
        return float(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except (TypeError, ValueError, OSError):
        return 0.0


def _worker_hung_silent_sec(
    cfg: FleetConfig,
    worker_entry: dict[str, Any],
    *,
    now: float,
    active_slot_workers: set[str],
    locks_by_worker: dict[str, list[dict[str, Any]]],
    threshold_sec: float = _HUNG_WORKER_RECYCLE_SEC,
) -> float | None:
    """Return silence duration (seconds) only if EVERY liveness signal is stale >= threshold_sec."""
    wid = str(worker_entry.get("worker") or "").strip().lower()
    if not wid or not worker_entry.get("running") or worker_entry.get("cooling_down"):
        return None
    if wid in active_slot_workers:
        return None
    harness = str(worker_entry.get("harness") or cfg.worker_harness(wid) or "").strip().lower()
    # Claude Code streams turns to its session JSONL (stdout log stays quiet during xhigh thinking).
    eff_threshold = (
        max(threshold_sec, 1500.0)
        if (harness == "claude-code" and threshold_sec == _HUNG_WORKER_RECYCLE_SEC)
        else threshold_sec
    )
    started_ep = _parse_iso_epoch(worker_entry.get("started_at"))
    if started_ep <= 0.0:
        return None
    up_age = now - started_ep
    if not math.isfinite(up_age) or up_age < eff_threshold:
        return None
    ages: list[float] = [up_age]

    lp_raw = str(worker_entry.get("log_path") or "").strip()
    if lp_raw:
        lp = Path(lp_raw)
        if not is_link_or_junction(lp) and lp.is_file():
            try:
                log_age = max(0.0, now - lp.stat().st_mtime)
                if log_age < eff_threshold:
                    return None
                ages.append(log_age)
            except OSError:
                return None

    hb_path = cfg.paths.heartbeats_dir / f"{wid}.json"
    if not is_link_or_junction(hb_path) and hb_path.is_file():
        try:
            hb_age = max(0.0, now - hb_path.stat().st_mtime)
            if hb_age < eff_threshold:
                return None
            ages.append(hb_age)
        except OSError:
            return None

    # Check recent worker .lean file writes across scratch/proofs/reductions/statements.
    w_oma = cfg.paths.worker_oma(wid)
    if not is_link_or_junction(w_oma) and w_oma.is_dir():
        for sub in ("scratch", "proofs", "reductions", "statements"):
            sd = w_oma / sub
            if is_link_or_junction(sd) or not sd.is_dir():
                continue
            try:
                with os.scandir(sd) as it:
                    for entry in it:
                        if not entry.name.endswith(".lean"):
                            continue
                        try:
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            f_age = max(0.0, now - entry.stat(follow_symlinks=False).st_mtime)
                        except OSError:
                            continue
                        if f_age < eff_threshold:
                            return None
                        ages.append(f_age)
            except OSError:
                continue

    # Check live Claude Code session JSONL transcript mtime (silent stdout during active turns).
    if harness == "claude-code" and os.environ.get("LTS_FLEET_NO_EXTERNAL_SESSION_PROBE") != "1":
        try:
            from . import transcript_feed

            matched, _stats = transcript_feed._match_claude_session(
                transcript_feed._canonical_path(str(cfg.paths.root)),
                role="solver",
                worker=wid,
            )
            if matched is not None and matched[0] == "claude_jsonl":
                tp = Path(matched[1])
                if not is_link_or_junction(tp) and tp.is_file():
                    t_age = max(0.0, now - tp.stat().st_mtime)
                    if t_age < eff_threshold:
                        return None
                    ages.append(t_age)
        except Exception:
            pass

    thresh_min = eff_threshold / 60.0
    for lk in locks_by_worker.get(wid, []):
        lk_hb = _finite_float(lk.get("heartbeat_age_min"), float("nan"))
        lk_age = _finite_float(lk.get("age_min"), float("nan"))
        if math.isfinite(lk_hb) and lk_hb < thresh_min:
            return None
        if math.isfinite(lk_age) and lk_age < thresh_min:
            return None
        if math.isfinite(lk_hb):
            ages.append(max(0.0, lk_hb * 60.0))
        elif math.isfinite(lk_age):
            ages.append(max(0.0, lk_age * 60.0))

    return min(ages) if ages else None


def _prune_old_failed_handoffs(cfg: FleetConfig, *, max_age_hours: float = 6.0) -> int:
    """Prune expired non-preserved `handoff/failed/*.json` records and exact matching siblings safely.

    Runs in a single `O(N)` `iterdir()` pass and preserves:
      - all files while the fleet is paused/halted,
      - any record with `_lease_preserved: true` or `_status == "quarantine_needs_attention"`,
      - any record referencing an active claim lock,
      - any sibling not matching exact `.log`/`.lean` or `_{NN}_*.lean` stage suffixes or newer than `cutoff`.
    """
    if claims.is_paused(cfg):
        return 0
    hdir = cfg.paths.handoff_dir
    fdir = cfg.paths.handoff_failed
    if is_link_or_junction(hdir) or is_link_or_junction(fdir) or not fdir.is_dir():
        return 0
    cutoff = time.time() - max(0.1, float(max_age_hours)) * 3600.0

    # Collect active claim lock problem IDs fail-closed.
    active_claim_ids: set[str] = set()
    cdir = cfg.paths.claims_dir
    if cdir.is_dir() and not is_link_or_junction(cdir):
        try:
            for lp in cdir.glob("*.lock"):
                if is_link_or_junction(lp) or is_non_claim_lock_name(lp.name):
                    continue
                cid = claims.clean_problem_id(lp.stem)
                if cid:
                    active_claim_ids.add(cid)
        except OSError:
            return 0

    try:
        entries = list(fdir.iterdir())
    except OSError:
        return 0

    json_files: list[Path] = []
    aux_by_stem: dict[str, list[Path]] = {}
    for fp in entries:
        if is_link_or_junction(fp):
            continue
        name = fp.name
        low = name.lower()
        if low.endswith(".json"):
            json_files.append(fp)
            continue
        if not low.endswith((".log", ".lean")):
            continue
        m_stage = _FAILED_STAGE_FILE_RE.match(name)
        if m_stage:
            aux_by_stem.setdefault(m_stage.group(1), []).append(fp)
        else:
            aux_by_stem.setdefault(fp.stem, []).append(fp)

    pruned = 0
    for jf in json_files:
        try:
            st = jf.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_mtime >= cutoff:
            continue
        meta = _read_json_dict(jf)
        if isinstance(meta, dict):
            if bool(meta.get("_lease_preserved")):
                continue
            if str(meta.get("_status") or "").strip().lower() == "quarantine_needs_attention":
                continue
        if active_claim_ids:
            pids = [claims.clean_problem_id(p) for p in claims.extract_handoff_problem_ids(jf)]
            if any(pid and pid in active_claim_ids for pid in pids):
                continue
        stem = jf.stem
        try:
            jf.unlink(missing_ok=True)
            pruned += 1
        except OSError:
            continue
        for aux in aux_by_stem.get(stem, ()):
            if is_link_or_junction(aux) or aux == jf:
                continue
            try:
                ast = aux.lstat()
                if not stat.S_ISREG(ast.st_mode) or ast.st_mtime >= cutoff:
                    continue
                aux.unlink(missing_ok=True)
            except OSError:
                continue
    return pruned


def _has_live_compile_slots(cfg: FleetConfig) -> bool:
    """Return True if any compile slot lock is live or freshly opened/mid-write."""
    if _known_live_compile_slot_pids(cfg):
        return True
    slots_dir = cfg.paths.slots_dir
    if not slots_dir.is_dir() or is_link_or_junction(slots_dir):
        return False
    now = time.time()
    for path in sorted(slots_dir.glob("slot_*.lock")):
        if is_link_or_junction(path):
            continue
        meta = _read_json_dict(path)
        if meta is not None:
            raw_pid = meta.get("pid")
            if not isinstance(raw_pid, bool) and raw_pid:
                if lock_owner_is_alive(meta):
                    return True
                continue
        try:
            if (now - path.stat().st_mtime) <= 15.0:
                return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


def _prune_verify_cache(cfg: FleetConfig) -> dict[str, Any]:
    """Sweep expired `claims/verify_cache/*.json` entries by `ts_epoch` or file mtime."""
    from . import submitter

    ttl_sec = _finite_float(
        getattr(submitter, "VERIFY_CACHE_TTL_SEC", _DEFAULT_VERIFY_CACHE_TTL_SEC),
        _DEFAULT_VERIFY_CACHE_TTL_SEC,
        min_value=1.0,
    )
    delegated = getattr(submitter, "prune_verify_cache", None)
    if callable(delegated):
        return dict(delegated(cfg, ttl_sec=ttl_sec))

    vdir = cfg.paths.verify_cache_dir
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(vdir) or not vdir.is_dir():
        return {"files": 0, "reclaimed_mb": 0.0, "ttl_sec": ttl_sec}

    now = time.time()
    removed = 0
    reclaimed_bytes = 0
    live_entries: list[tuple[float, Path, int]] = []
    for fp in sorted(vdir.glob("*.json")):
        if is_link_or_junction(fp):
            continue
        try:
            st_info = fp.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st_info.st_mode):
            continue
        entry_ts = 0.0
        rec = _read_json_dict(fp)
        if rec is not None:
            entry_ts = _finite_float(rec.get("ts_epoch"), 0.0, min_value=0.0)
        if entry_ts <= 0.0:
            entry_ts = st_info.st_mtime
        if (now - entry_ts) > ttl_sec:
            try:
                fp.unlink(missing_ok=True)
                removed += 1
                reclaimed_bytes += st_info.st_size
            except OSError:
                continue
        else:
            live_entries.append((entry_ts, fp, st_info.st_size))

    # Enforce oldest-first byte and entry-count caps on remaining cache entries.
    total_bytes = sum(sz for _, _, sz in live_entries)
    if len(live_entries) > _VERIFY_CACHE_MAX_ENTRIES or total_bytes > _VERIFY_CACHE_MAX_BYTES:
        live_entries.sort(key=lambda item: item[0])
        remaining_count = len(live_entries)
        for _ts, fp, sz in live_entries:
            if remaining_count <= _VERIFY_CACHE_MAX_ENTRIES and total_bytes <= _VERIFY_CACHE_MAX_BYTES:
                break
            if is_link_or_junction(fp):
                continue
            try:
                fp.unlink(missing_ok=True)
                removed += 1
                reclaimed_bytes += sz
                remaining_count -= 1
                total_bytes -= sz
            except OSError:
                continue

    reclaimed_mb = round(reclaimed_bytes / (1024.0 * 1024.0), 2)
    if removed:
        try:
            log_event(
                cfg,
                "hygiene",
                "hygiene_reap",
                touch_hb=False,
                target="verify_cache",
                files=removed,
                reclaimed_mb=reclaimed_mb,
                ttl_sec=ttl_sec,
            )
        except Exception as exc:
            print(f"[hygiene] WARN verify_cache_log: {_redact_text(str(exc))[:160]}", file=sys.stderr, flush=True)
    return {"files": removed, "reclaimed_mb": reclaimed_mb, "ttl_sec": ttl_sec}


def _record_done_index_ids(cfg: FleetConfig, problem_ids: list[str]) -> tuple[bool, int]:
    return claims.append_done_index_ids(cfg, problem_ids, timeout_sec=10.0)


def _backfill_recent_done_index(cfg: FleetConfig, *, lookback_hours: float = 48.0, max_scan: int = 500) -> int:
    """Backfill recent `handoff/done/*.json` IDs missing from `done_index.txt`."""
    done_dir = cfg.paths.handoff_done
    idx_path = cfg.paths.handoff_done_index
    seeded_marker = idx_path.with_name(".done_index_seeded")
    if (
        is_link_or_junction(cfg.paths.handoff_dir)
        or is_link_or_junction(done_dir)
        or is_link_or_junction(idx_path)
        or not done_dir.is_dir()
        or not seeded_marker.is_file()
    ):
        return 0
    existing: set[str] = set()
    if idx_path.is_file():
        try:
            for ln in idx_path.read_text(encoding="utf-8", errors="replace").splitlines():
                cid = claims.clean_problem_id(ln)
                if cid:
                    existing.add(cid)
        except OSError:
            return 0
    cutoff = time.time() - max(1.0, float(lookback_hours)) * 3600.0
    missing: list[str] = []
    seen_missing: set[str] = set()
    scanned = 0
    for fp in sorted(done_dir.glob("*.json"), reverse=True):
        if scanned >= max_scan:
            break
        if is_link_or_junction(fp):
            continue
        try:
            st = fp.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_mtime < cutoff:
            continue
        scanned += 1
        for pid in claims.extract_handoff_problem_ids(fp):
            cid = claims.clean_problem_id(pid)
            if cid and cid not in existing and cid not in seen_missing:
                seen_missing.add(cid)
                missing.append(cid)
    if not missing:
        return 0
    ok, added = _record_done_index_ids(cfg, missing)
    return added if ok else 0


def _prune_acked_inbox_files(cfg: FleetConfig, *, max_age_sec: float = _INBOX_ACKED_RETENTION_SEC) -> int:
    """Prune aged `claims/inbox/*/acked/*.json` files independently of `ack_inbox()`."""
    inbox_dir = cfg.paths.inbox_dir
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(inbox_dir) or not inbox_dir.is_dir():
        return 0
    cutoff = time.time() - max(60.0, float(max_age_sec))
    removed = 0
    for wdir in sorted(inbox_dir.iterdir()):
        if is_link_or_junction(wdir) or not wdir.is_dir():
            continue
        acked_dir = wdir / "acked"
        if is_link_or_junction(acked_dir) or not acked_dir.is_dir():
            continue
        for fp in acked_dir.glob("*.json"):
            if is_link_or_junction(fp):
                continue
            try:
                st = fp.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                    fp.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                continue
    return removed


_MAX_DAEMON_LOG_BYTES = 10 * 1024 * 1024  # 10 MiB cap for live solver/overseer/daemon logs
_LIVE_LOG_KEEP_TAIL_BYTES = 256 * 1024  # Keep last 256 KiB live tail on session logs
_DAEMON_LOG_BACKUPS = 2


def _busy_worktree_workers(cfg: FleetConfig, *, now: float, recent_write_guard_sec: float) -> set[str]:
    """Collect normalized worker IDs with any active ticket, remote slot, handoff, daemon, or fresh heartbeat."""
    busy: set[str] = set()
    try:
        for rs in snapshot_remote_compile_slots(cfg, reap=False):
            wid = str(rs.get("worker") or "").strip().lower()
            if wid:
                busy.add(wid)
    except Exception:
        pass
    ticket_dirs: list[tuple[Path, str]] = [
        (cfg.paths.slots_dir, "wait_*.ticket"),
        (cfg.paths.atomic_tickets_dir, "*.ticket"),
    ]
    for tdir, pat in ticket_dirs:
        if not tdir.is_dir() or is_link_or_junction(tdir):
            continue
        for tp in tdir.glob(pat):
            if is_link_or_junction(tp):
                continue
            meta = _read_json_dict(tp)
            if not meta:
                continue
            raw_pid = meta.get("pid")
            is_live = False
            if not isinstance(raw_pid, bool) and raw_pid:
                is_live = bool(lock_owner_is_alive(meta))
            else:
                try:
                    is_live = (now - tp.stat().st_mtime) <= 15.0
                except OSError:
                    is_live = True
            if is_live:
                for wk in ("worker", "solver"):
                    wid = str(meta.get(wk) or "").strip().lower()
                    if wid:
                        busy.add(wid)
    if not is_link_or_junction(cfg.paths.handoff_dir):
        for hdir in (cfg.paths.handoff_pending, cfg.paths.handoff_processing):
            if not hdir.is_dir() or is_link_or_junction(hdir):
                continue
            for hp in hdir.glob("*.json"):
                if is_link_or_junction(hp):
                    continue
                meta = _read_json_dict(hp)
                if not meta:
                    continue
                for wk in ("worker", "solver"):
                    wid = str(meta.get(wk) or "").strip().lower()
                    if wid:
                        busy.add(wid)
    if cfg.paths.daemons_dir.is_dir() and not is_link_or_junction(cfg.paths.daemons_dir):
        for dp in cfg.paths.daemons_dir.glob("pool_*.json"):
            if is_link_or_junction(dp):
                continue
            meta = _read_json_dict(dp)
            if isinstance(meta, dict) and lock_owner_is_alive(meta):
                wid = str(meta.get("worker") or "").strip().lower()
                if wid:
                    busy.add(wid)
    if cfg.paths.heartbeats_dir.is_dir() and not is_link_or_junction(cfg.paths.heartbeats_dir):
        for hbp in cfg.paths.heartbeats_dir.glob("*.json"):
            if is_link_or_junction(hbp):
                continue
            stem = hbp.stem.strip().lower()
            if not stem or stem in ("hygiene", "refresher"):
                continue
            try:
                if (now - float(hbp.stat().st_mtime)) < recent_write_guard_sec:
                    busy.add(stem)
            except OSError:
                busy.add(stem)
    return busy


def _parse_porcelain_z_paths(raw_stdout: str) -> list[str]:
    """Parse `git status --porcelain=v1 -z -uall` output into unescaped repo-relative paths."""
    paths: list[str] = []
    parts = raw_stdout.split("\0")
    i = 0
    while i < len(parts):
        entry = parts[i]
        i += 1
        if len(entry) < 4:
            continue
        status_xy = entry[:2]
        rel = entry[3:]
        if rel:
            paths.append(rel)
        if ("R" in status_xy or "C" in status_xy) and i < len(parts):
            orig_rel = parts[i]
            i += 1
            if orig_rel:
                paths.append(orig_rel)
    return paths


def _read_active_claim_workers_fail_closed(cfg: FleetConfig) -> tuple[set[str] | None, str]:
    """Return `(active_claim_workers, "")` or `(None, abort_reason)` on any unreadable/missing lock."""
    try:
        active_locks = claims.list_active_locks(cfg)
    except Exception:
        return None, "list_active_locks_failed"
    fresh_claim_workers: set[str] = set()
    parsed_lock_names: set[str] = set()
    for lk in active_locks:
        if not isinstance(lk, dict):
            return None, "unreadable_claim_lock"
        wid = str(lk.get("solver") or "").strip().lower()
        if lk.get("unreadable") or wid == "<unreadable>":
            return None, "unreadable_claim_lock"
        prob = str(lk.get("problem") or "").strip()
        if prob:
            parsed_lock_names.add(f"{prob}.lock")
        if wid:
            fresh_claim_workers.add(wid)
    # Guard against `list_active_locks` silently skipping an unreadable claim lock on OSError.
    if cfg.paths.claims_dir.is_dir() and not is_link_or_junction(cfg.paths.claims_dir):
        try:
            for lp in cfg.paths.claims_dir.glob("*.lock"):
                if is_link_or_junction(lp) or is_non_claim_lock_name(lp.name):
                    continue
                if lp.name not in parsed_lock_names:
                    return None, "unreadable_claim_lock"
        except OSError:
            return None, "unreadable_claim_lock"
    return fresh_claim_workers, ""


def _archive_dirty_worktree_drafts(
    cfg: FleetConfig,
    worker: str,
    oma_dir: Path,
    dirty_paths: list[str],
    *,
    now: float,
) -> tuple[list[str] | None, str]:
    """Atomically archive dirty non-starter `.lean` drafts before worktree reset (fail-closed)."""
    from .lean_ops import _is_starter_proof_draft

    candidates: list[tuple[str, Path]] = []
    try:
        oma_res = oma_dir.resolve()
    except OSError:
        return None, "resolve_oma_failed"

    for rel in dirty_paths:
        rel_norm = str(rel or "").replace("\\", "/").lstrip("./")
        if not rel_norm.startswith(("proofs/", "reductions/", "statements/")) or not rel_norm.endswith(".lean"):
            continue
        fp = oma_dir / rel_norm
        if is_link_or_junction(fp):
            continue
        try:
            st = fp.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return None, f"stat_failed:{rel_norm}"
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            continue
        try:
            if not fp.resolve().is_relative_to(oma_res):
                continue
        except (OSError, ValueError):
            continue
        if rel_norm.startswith("proofs/"):
            if _is_starter_proof_draft(fp):
                continue
        else:
            try:
                if not fp.read_text(encoding="utf-8", errors="replace").strip():
                    continue
            except OSError:
                return None, f"read_failed:{rel_norm}"
        candidates.append((rel_norm, fp))

    if not candidates:
        return [], ""

    claims_dir = cfg.paths.claims_dir
    arch_root = claims_dir / _ARCHIVED_DRAFTS_DIR_NAME
    worker_arch_dir = arch_root / worker
    if (
        is_unc_or_network_path(claims_dir)
        or is_link_or_junction(claims_dir)
        or is_link_or_junction(arch_root)
        or is_link_or_junction(worker_arch_dir)
    ):
        return None, "unsafe_archive_dir"
    try:
        worker_arch_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None, "mkdir_archive_failed"
    if is_link_or_junction(arch_root) or is_link_or_junction(worker_arch_dir):
        return None, "unsafe_archive_dir"

    ts_str = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archived: list[str] = []
    archived_paths: set[Path] = set()
    for rel_norm, fp in candidates:
        try:
            st = fp.lstat()
            if st.st_size > _MAX_ARCHIVE_DRAFT_BYTES:
                return None, f"draft_too_large:{rel_norm}"
            raw_bytes = fp.read_bytes()
        except OSError:
            return None, f"read_bytes_failed:{rel_norm}"
        rel_safe = re.sub(r"[^A-Za-z0-9._-]+", "_", rel_norm).strip("_")[:120] or "draft.lean"
        dst: Path | None = None
        for idx in range(20):
            suffix = "" if idx == 0 else f"_{idx}"
            cand_name = f"{ts_str}{suffix}_{rel_safe}"
            try:
                cand = ensure_contained_path(worker_arch_dir / cand_name, worker_arch_dir, allow_missing=True)
            except ValueError:
                return None, f"unsafe_archive_name:{rel_norm}"
            if not cand.exists() and not is_link_or_junction(cand):
                dst = cand
                break
        if dst is None:
            return None, f"archive_collision:{rel_norm}"
        try:
            atomic_write_bytes(dst, raw_bytes)
        except OSError:
            return None, f"archive_write_failed:{rel_norm}"
        archived.append(str(dst))
        archived_paths.add(dst)

    # Bound per-worker archive directory (oldest first), never removing newly archived files.
    try:
        existing: list[tuple[float, int, Path]] = []
        total_bytes = 0
        for ep in worker_arch_dir.iterdir():
            if is_link_or_junction(ep):
                continue
            try:
                est = ep.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(est.st_mode):
                continue
            total_bytes += est.st_size
            existing.append((float(est.st_mtime), est.st_size, ep))
        if len(existing) > _MAX_ARCHIVED_DRAFTS_PER_WORKER or total_bytes > _MAX_ARCHIVED_DRAFTS_BYTES_PER_WORKER:
            existing.sort(key=lambda item: item[0])
            rem_count = len(existing)
            for _mt, sz, ep in existing:
                if rem_count <= _MAX_ARCHIVED_DRAFTS_PER_WORKER and total_bytes <= _MAX_ARCHIVED_DRAFTS_BYTES_PER_WORKER:
                    break
                if ep in archived_paths:
                    continue
                try:
                    ep.unlink(missing_ok=True)
                    rem_count -= 1
                    total_bytes -= sz
                except OSError:
                    continue
    except OSError:
        pass

    return archived, ""


def _clean_unclaimed_solver_worktrees(
    cfg: FleetConfig,
    *,
    active_claim_workers: set[str] | None = None,
    active_compile_workers: set[str] | None = None,
    recent_write_guard_sec: float = 300.0,
    now: float | None = None,
) -> dict[str, Any]:
    """Reset dirty tracked files and untracked stubs in idle, unclaimed solver worktrees (fail-closed)."""
    if claims.is_paused(cfg):
        return {"workers_cleaned": [], "files_cleaned": 0, "skipped": "halted"}
    from .lean_ops import checkout_sync_lock_path

    cur_now = time.time() if now is None else float(now)
    # Refresh active claim locks inside the cleanup itself and fail closed on any unreadable lock.
    fresh_claim_workers, abort_reason = _read_active_claim_workers_fail_closed(cfg)
    if fresh_claim_workers is None:
        return {"workers_cleaned": [], "files_cleaned": 0, "aborted": abort_reason}

    protected_workers = (
        fresh_claim_workers
        | {str(w).strip().lower() for w in (active_claim_workers or set()) if str(w).strip()}
        | {str(w).strip().lower() for w in (active_compile_workers or set()) if str(w).strip()}
        | _active_compile_slot_workers(cfg)
        | _busy_worktree_workers(cfg, now=cur_now, recent_write_guard_sec=recent_write_guard_sec)
    )
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    cleaned_workers: list[str] = []
    archived_all: list[str] = []
    total_files = 0
    for w in cfg.worker_names:
        nw = str(w or "").strip().lower()
        if not nw or nw in protected_workers:
            continue
        oma_dir = cfg.paths.worker_oma(nw)
        if is_unc_or_network_path(oma_dir) or is_link_or_junction(oma_dir) or not (oma_dir / ".git").exists():
            continue
        gdir = resolve_git_dir_confined(oma_dir, boundary_root=cfg.paths.root)
        if gdir is None or (gdir / "index.lock").exists():
            continue
        try:
            with file_lock(checkout_sync_lock_path(cfg, oma_dir), timeout_sec=0.0, nonblocking=True) as have_lock:
                if not have_lock:
                    continue
                if (gdir / "index.lock").exists():
                    continue
                st_res = subprocess.run(
                    [git_bin, "-C", str(oma_dir), "status", "--porcelain=v1", "-z", "-uall"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                    **hidden_subprocess_kwargs(),
                )
                if st_res.returncode != 0:
                    continue
                dirty_paths = _parse_porcelain_z_paths(st_res.stdout)
                if not dirty_paths:
                    continue
                has_recent_write = False
                for rel in dirty_paths:
                    fp = oma_dir / rel
                    try:
                        st = fp.lstat()
                    except FileNotFoundError:
                        continue
                    except OSError:
                        has_recent_write = True
                        break
                    if (cur_now - float(st.st_mtime)) < recent_write_guard_sec:
                        has_recent_write = True
                        break
                if has_recent_write:
                    continue
                # Re-verify pause flag, claim locks (fail-closed), compile slots, and git index.lock right before cleanup.
                if claims.is_paused(cfg):
                    return {
                        "workers_cleaned": cleaned_workers,
                        "files_cleaned": total_files,
                        **({"archived_drafts": archived_all} if archived_all else {}),
                        "skipped": "halted",
                    }
                recheck_workers, recheck_err = _read_active_claim_workers_fail_closed(cfg)
                if recheck_workers is None:
                    return {
                        "workers_cleaned": cleaned_workers,
                        "files_cleaned": total_files,
                        **({"archived_drafts": archived_all} if archived_all else {}),
                        "aborted": recheck_err,
                    }
                if nw in recheck_workers or nw in _active_compile_slot_workers(cfg) or (gdir / "index.lock").exists():
                    continue
                # Archive any dirty non-starter .lean drafts before destructive git reset/clean (fail-closed).
                archived_for_w, arch_err = _archive_dirty_worktree_drafts(
                    cfg, nw, oma_dir, dirty_paths, now=cur_now
                )
                if archived_for_w is None:
                    continue
                co_res = subprocess.run(
                    [git_bin, "-C", str(oma_dir), "checkout", "--", "."],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                    **hidden_subprocess_kwargs(),
                )
                if co_res.returncode != 0:
                    continue
                cl_res = subprocess.run(
                    [git_bin, "-C", str(oma_dir), "clean", "-fd", "--", "proofs", "reductions", "statements", "content"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                    **hidden_subprocess_kwargs(),
                )
                if cl_res.returncode != 0:
                    continue
                cleaned_workers.append(nw)
                total_files += len(dirty_paths)
                if archived_for_w:
                    archived_all.extend(archived_for_w)
                try:
                    log_event(
                        cfg,
                        "hygiene",
                        "hygiene_reap",
                        touch_hb=False,
                        target="unclaimed_worktree",
                        worker=nw,
                        files=dirty_paths[:20],
                        file_count=len(dirty_paths),
                        archived_drafts=[Path(p).name for p in archived_for_w[:20]],
                    )
                except Exception:
                    pass
        except (OSError, subprocess.TimeoutExpired, ValueError):
            continue
    return {
        "workers_cleaned": cleaned_workers,
        "files_cleaned": total_files,
        **({"archived_drafts": archived_all} if archived_all else {}),
    }


def _sweep_stale_claim_aux_locks(
    cfg: FleetConfig,
    *,
    max_age_sec: float = 3600.0,
    now: float | None = None,
) -> int:
    """No-op guard: never unlink static per-checkout or claim sidecar `file_lock` files.

    Unlinking advisory lock files such as `.checkout_sync_*.lock` while in use causes POSIX
    `flock` split-brain across distinct inodes and races on Windows; keep them in place.
    """
    del max_age_sec, now
    if claims.is_paused(cfg):
        return 0
    return 0


def _rotate_quarantined_tsv_if_needed(quar_path: Path, *, max_bytes: int = _QUARANTINED_TSV_MAX_BYTES) -> bool:
    """Rotate `.oma/batch/quarantined.tsv` to `.1` once it exceeds `max_bytes`."""
    if is_link_or_junction(quar_path) or not quar_path.is_file():
        return False
    backup = quar_path.with_name(f"{quar_path.name}.1")
    if is_link_or_junction(backup):
        return False
    try:
        if quar_path.stat().st_size <= max_bytes:
            return False
        tmp_backup = quar_path.with_name(f".{quar_path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.rot")
        try:
            _copy_capped_tail(quar_path, tmp_backup, max_bytes)
            replace_with_retry(tmp_backup, backup)
            atomic_write_text(quar_path, "")
            return True
        finally:
            try:
                tmp_backup.unlink(missing_ok=True)
            except OSError:
                pass
    except OSError:
        return False


def _collect_tsv_problem_ids(batch_dir: Path, names: tuple[str, ...]) -> set[str]:
    """Collect cleaned problem IDs referenced in selected `.oma/batch/*.tsv` files.

    Uses `claims.parse_batch_tsv_entries` so `sent.tsv` (`cols[2]` path) and `site.tsv`
    (`cols[2]` path, accepted `receipt ` rows only) are parsed accurately and rejected
    `site.tsv` rows are excluded. Only `queue.tsv`/`sending.tsv` store `problem_id` in `cols[3]`.
    """
    found: set[str] = set()
    for fn in names:
        tp = batch_dir / fn
        if is_link_or_junction(tp) or not tp.is_file():
            continue
        is_site = fn == "site.tsv"
        rels, _ = claims.parse_batch_tsv_entries(tp, is_site_tsv=is_site)
        for rel in rels:
            rel_norm = rel.replace("\\", "/")
            if rel_norm.endswith(".lean"):
                cid = claims.clean_problem_id(Path(rel_norm).stem)
                if cid:
                    found.add(cid)
        if fn in ("queue.tsv", "sending.tsv"):
            try:
                for ln in tp.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not ln.strip():
                        continue
                    cols = ln.split("\t")
                    if len(cols) > 3:
                        cid = claims.clean_problem_id(cols[3].strip())
                        if cid:
                            found.add(cid)
            except OSError:
                continue
    return found


def _unblock_unsent_done_index_ids(cfg: FleetConfig, candidate_ids: set[str]) -> list[str]:
    """Remove quarantined IDs absent from all OMA repos' queued/sending/sent/site TSVs from `done_index.txt`."""
    clean_cands = {cid for raw in candidate_ids if (cid := claims.clean_problem_id(raw))}
    if not clean_cands:
        return []
    still_live: set[str] = set()
    for oma_repo in cfg.paths.all_oma_repos():
        if is_link_or_junction(oma_repo):
            continue
        dot_oma = oma_repo / ".oma"
        bdir = dot_oma / "batch"
        if is_link_or_junction(dot_oma) or not bdir.is_dir() or is_link_or_junction(bdir):
            continue
        still_live.update(_collect_tsv_problem_ids(bdir, ("queue.tsv", "sending.tsv", "sent.tsv", "site.tsv")))
    to_remove = sorted(clean_cands - still_live)
    if not to_remove:
        return []
    idx_path = cfg.paths.handoff_done_index
    if (
        (cfg.paths.handoff_dir.exists() and is_link_or_junction(cfg.paths.handoff_dir))
        or is_link_or_junction(idx_path)
        or not idx_path.is_file()
    ):
        return []
    lock_path = idx_path.with_name(idx_path.name + ".lock")
    if is_link_or_junction(lock_path):
        return []
    remove_set = set(to_remove)
    removed: list[str] = []
    try:
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock or is_link_or_junction(idx_path) or not idx_path.is_file():
                return []
            kept: list[str] = []
            for ln in idx_path.read_text(encoding="utf-8", errors="replace").splitlines():
                cid = claims.clean_problem_id(ln)
                if cid and cid in remove_set:
                    removed.append(cid)
                    continue
                if ln.strip():
                    kept.append(ln.strip())
            if removed:
                atomic_write_text(idx_path, ("\n".join(kept) + "\n") if kept else "")
    except OSError:
        return []
    return removed


def _sweep_orphan_batch_files(batch_dir: Path, *, min_age_sec: float = 3600.0, now: float) -> int:
    """Remove aged unreferenced `.oma/batch/files/<sha>` blobs while caller holds checkout+batch locks."""
    files_dir = batch_dir / "files"
    if is_link_or_junction(files_dir) or not files_dir.is_dir():
        return 0
    referenced_blobs: set[str] = set()
    ref_files: list[Path] = [
        batch_dir / name
        for name in ("queue.tsv", "sending.tsv", "sent.tsv", "quarantined.tsv")
    ]
    ref_files.extend(batch_dir.glob("*.journal"))
    ref_files.extend(batch_dir.glob("*.tmp"))
    for rf in ref_files:
        if is_link_or_junction(rf) or not rf.is_file():
            continue
        try:
            txt = rf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return 0
        for m in re.finditer(r"\b[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\b", txt):
            referenced_blobs.add(m.group(0).lower())
    removed = 0
    for bf in sorted(files_dir.iterdir()):
        if is_link_or_junction(bf):
            continue
        if not _BATCH_BLOB_SHA_RE.fullmatch(bf.name):
            continue
        if bf.name.lower() in referenced_blobs:
            continue
        try:
            st = bf.lstat()
            if not stat.S_ISREG(st.st_mode) or (now - float(st.st_mtime)) < min_age_sec:
                continue
            bf.unlink(missing_ok=True)
            removed += 1
        except OSError:
            continue
    return removed


def _batch_row_tree_key(rel: str, pid: str, idx: int) -> str:
    """Return canonical reduction-tree key grouping parent reductions with all descendant leaves/nested reductions."""
    stem = claims.clean_problem_id(Path(rel).stem) if rel.endswith(".lean") else claims.clean_problem_id(pid)
    if not stem:
        return f"__row_{idx}"
    m = _TOP_REDUCTION_TREE_RE.match(stem)
    return m.group(1) if m else stem


def _batch_dir_has_site_hold(batch_dir: Path) -> bool:
    """Return True if `.oma/batch/site-wait.tsv` has active rows or `.oma/batch/site.later` exists."""
    later_p = batch_dir / "site.later"
    if not is_link_or_junction(later_p) and later_p.is_file():
        return True
    wait_p = batch_dir / "site-wait.tsv"
    if not is_link_or_junction(wait_p) and wait_p.is_file():
        try:
            with wait_p.open("r", encoding="utf-8", errors="replace") as fh:
                if any(ln.strip() for ln in fh):
                    return True
        except OSError:
            return True
    return False


def _quarantine_stale_batch_queue_rows(
    cfg: FleetConfig,
    *,
    max_age_hours: float = 6.0,
    half_split_age_hours: float = 1.0,
    now: float | None = None,
) -> dict[str, Any]:
    """Move stuck `waits_until` 1-leaf reductions or rows past `max_age_hours` out of idle `queue.tsv` files.

    Skips age-based quarantine during active `site_upload_backoff` or `site.later`/`site-wait.tsv` holds,
    keeps whole same-reduction trees together (upward and downward), parses `sent.tsv`/`site.tsv` via
    `claims.parse_batch_tsv_entries`, and preserves the native `queue.tsv` row schema in `quarantined.tsv`.
    """
    del half_split_age_hours  # Never blindly quarantine 1-leaf reductions solely after 1h.
    from .lean_ops import checkout_sync_lock_path
    from .submitter import _oma_batch_lock_is_live, _read_site_upload_backoff

    cur_now = time.time() if now is None else float(now)
    if _read_site_upload_backoff(cfg, now=cur_now) is not None:
        return {"quarantined_rows": 0, "repos": [], "skipped": "site_upload_backoff"}

    workers_dir = cfg.paths.root / "workers"
    if not workers_dir.is_dir() or is_link_or_junction(workers_dir):
        return {"quarantined_rows": 0, "repos": []}

    waits_until_rels: set[str] = set()
    latest_send_by_sub: dict[str, tuple[float, bool]] = {}
    res_path = cfg.paths.handoff_results
    if res_path.is_file() and not is_link_or_junction(res_path):
        try:
            rst = res_path.stat()
            with res_path.open("rb") as fh:
                if rst.st_size > 262144:
                    fh.seek(rst.st_size - 262144)
                rtail = fh.read(262144).decode("utf-8", errors="replace")
            for ln in rtail.splitlines():
                if "waits until" in ln.lower():
                    for m in re.finditer(r"((?:reductions|proofs)/[^\s\"'|]+?\.lean)\s+waits\s+until", ln, re.I):
                        waits_until_rels.add(m.group(1).replace("\\", "/"))
                s = ln.strip()
                if s.startswith("{"):
                    try:
                        rec = json.loads(s)
                    except (ValueError, TypeError):
                        rec = None
                    if isinstance(rec, dict) and str(rec.get("event") or "") == "send":
                        sub_nm = str(rec.get("submitter") or "").strip().lower()
                        if sub_nm:
                            rec_ts = _parse_iso_epoch(rec.get("ts"))
                            out_txt = str(rec.get("output") or "")
                            is_hold = (
                                str(rec.get("defer_reason") or "").strip().lower() == "site_pending_cap"
                                or bool(re.search(r"site\.later|wait for another author", out_txt, re.I))
                            )
                            latest_send_by_sub[sub_nm] = (rec_ts, is_hold)
        except OSError:
            pass

    max_age_sec = max(0.0, float(max_age_hours)) * 3600.0
    quarantined_total = 0
    orphan_blobs_removed = 0
    touched_repos: list[str] = []
    quarantined_pids: set[str] = set()
    quarantined_events: list[dict[str, Any]] = []
    for sub_dir in sorted(workers_dir.glob("submitter*")):
        if not sub_dir.is_dir() or is_link_or_junction(sub_dir):
            continue
        sub_oma = sub_dir / "open-math-agents"
        batch_dir = sub_oma / ".oma" / "batch"
        q_path = batch_dir / "queue.tsv"
        s_path = batch_dir / "sending.tsv"
        quar_path = batch_dir / "quarantined.tsv"
        if is_link_or_junction(sub_oma) or is_link_or_junction(batch_dir):
            continue
        if not q_path.is_file() or is_link_or_junction(q_path):
            continue
        try:
            with file_lock(checkout_sync_lock_path(cfg, sub_oma), timeout_sec=0.0, nonblocking=True) as have_outer:
                if not have_outer:
                    continue
                guard_path = batch_dir / "lock.guard"
                if is_link_or_junction(guard_path):
                    continue
                with file_lock(guard_path, timeout_sec=10.0) as have_inner:
                    if not have_inner:
                        continue
                    if (
                        is_link_or_junction(batch_dir)
                        or is_link_or_junction(q_path)
                        or is_link_or_junction(s_path)
                        or is_link_or_junction(quar_path)
                    ):
                        continue
                    if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
                        continue
                    if s_path.is_file() and s_path.read_text(encoding="utf-8", errors="replace").strip():
                        continue
                    sub_key = sub_dir.name.strip().lower()
                    last_send_ts, last_send_hold = latest_send_by_sub.get(sub_key, (0.0, False))
                    recent_send_hold = bool(
                        last_send_hold and last_send_ts > 0.0 and (cur_now - last_send_ts) <= 7200.0
                    )
                    skip_age_quarantine = _batch_dir_has_site_hold(batch_dir) or recent_send_hold
                    if q_path.is_file():
                        raw_lines = [ln for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                    else:
                        raw_lines = []
                    if raw_lines:
                        parsed: list[tuple[str, float, str, str]] = []
                        leaf_hs_by_rid: dict[str, set[str]] = {}
                        for ln in raw_lines:
                            cols = ln.split("\t")
                            row_ts = _finite_float(cols[0], 0.0, min_value=0.0) if cols else 0.0
                            rel = cols[1].strip().replace("\\", "/") if len(cols) > 1 else ""
                            pid = cols[3].strip() if len(cols) > 3 else ""
                            parsed.append((ln, row_ts, rel, pid))
                            if rel.startswith("proofs/") and rel.endswith(".lean"):
                                m = re.match(r"^(.*\.R\d+)\.(H\d+)$", Path(rel).stem)
                                if m:
                                    leaf_hs_by_rid.setdefault(m.group(1), set()).add(m.group(2))

                        # Cross-check sent.tsv and site.tsv via shared parser (excluding rejected site.tsv rows).
                        for sib_tsv in ("sent.tsv", "site.tsv"):
                            sib_p = batch_dir / sib_tsv
                            if is_link_or_junction(sib_p) or not sib_p.is_file():
                                continue
                            sib_rels, _ = claims.parse_batch_tsv_entries(sib_p, is_site_tsv=(sib_tsv == "site.tsv"))
                            for srel in sib_rels:
                                srel_norm = srel.replace("\\", "/")
                                if srel_norm.startswith("proofs/") and srel_norm.endswith(".lean"):
                                    sm = re.match(r"^(.*\.R\d+)\.(H\d+)$", Path(srel_norm).stem)
                                    if sm:
                                        leaf_hs_by_rid.setdefault(sm.group(1), set()).add(sm.group(2))

                        # Group queued rows by reduction tree so parent/child rows are kept or quarantined together.
                        tree_indices: dict[str, list[int]] = {}
                        for idx, (_, _, rel, pid) in enumerate(parsed):
                            tkey = _batch_row_tree_key(rel, pid, idx)
                            tree_indices.setdefault(tkey, []).append(idx)

                        stuck_rids: set[str] = set()
                        quarantine_indices: set[int] = set()
                        reasons_seen: set[str] = set()
                        for _tkey, idxs in tree_indices.items():
                            tree_waits_until = False
                            for idx in idxs:
                                _, _, rel, _ = parsed[idx]
                                if rel.startswith("reductions/") and rel.endswith(".lean"):
                                    rid = Path(rel).stem
                                    if len(leaf_hs_by_rid.get(rid, set())) == 1 and rel in waits_until_rels:
                                        tree_waits_until = True
                                        stuck_rids.add(rid)
                            if tree_waits_until:
                                quarantine_indices.update(idxs)
                                reasons_seen.add("waits_until")
                                continue
                            if not skip_age_quarantine and idxs:
                                if all(
                                    parsed[i][1] > 0.0 and (cur_now - parsed[i][1]) >= max_age_sec
                                    for i in idxs
                                ):
                                    quarantine_indices.update(idxs)
                                    reasons_seen.add("max_age_exceeded")
                                    for idx in idxs:
                                        _, _, rel, _ = parsed[idx]
                                        if rel.startswith("reductions/") and rel.endswith(".lean"):
                                            stuck_rids.add(Path(rel).stem)

                        if quarantine_indices:
                            kept_lines = [parsed[i][0] for i in range(len(parsed)) if i not in quarantine_indices]
                            drop_lines = [parsed[i][0] for i in sorted(quarantine_indices)]
                            drop_pids: list[str] = []
                            for i in sorted(quarantine_indices):
                                _, _, rel, pid = parsed[i]
                                for raw_id in (pid, Path(rel).stem if rel.endswith(".lean") else ""):
                                    cid = claims.clean_problem_id(raw_id)
                                    if cid:
                                        quarantined_pids.add(cid)
                                        if cid not in drop_pids:
                                            drop_pids.append(cid)
                            _rotate_quarantined_tsv_if_needed(quar_path)
                            existing_q = quar_path.read_text(encoding="utf-8", errors="replace") if (quar_path.is_file() and not is_link_or_junction(quar_path)) else ""
                            if existing_q and not existing_q.endswith("\n"):
                                existing_q += "\n"
                            atomic_write_text(quar_path, existing_q + "\n".join(drop_lines) + "\n")
                            atomic_write_text(q_path, ("\n".join(kept_lines) + "\n") if kept_lines else "")
                            quarantined_total += len(drop_lines)
                            touched_repos.append(sub_dir.name)
                            quarantined_events.append(
                                {
                                    "submitter": sub_dir.name,
                                    "count": len(drop_lines),
                                    "rids": sorted(stuck_rids)[:10],
                                    "problem_ids": drop_pids[:20],
                                    "reasons": sorted(reasons_seen),
                                }
                            )
                    else:
                        _rotate_quarantined_tsv_if_needed(quar_path)
                    orphan_blobs_removed += _sweep_orphan_batch_files(batch_dir, now=cur_now)
        except (OSError, ValueError):
            continue

    # Release checkout+batch locks before acquiring done_index.txt.lock to avoid lock-order inversion.
    unblocked_ids = _unblock_unsent_done_index_ids(cfg, quarantined_pids) if quarantined_pids else []
    for ev in quarantined_events:
        try:
            log_event(
                cfg,
                "hygiene",
                "batch_rows_quarantined",
                touch_hb=False,
                submitter=ev["submitter"],
                count=ev["count"],
                rids=ev["rids"],
                problem_ids=ev["problem_ids"],
                reasons=ev["reasons"],
                unblocked_done_index_ids=unblocked_ids[:20],
            )
        except Exception:
            pass
        try:
            publish_bus_event(
                cfg,
                "hygiene",
                "BATCH_ROWS_QUARANTINED",
                summary=(
                    f"Quarantined {ev['count']} stalled batch row(s) from {ev['submitter']} "
                    f"({', '.join(ev['reasons'])}); unblocked {len(unblocked_ids)} ID(s) in done_index.txt."
                ),
                payload={
                    **ev,
                    "unblocked_done_index_ids": unblocked_ids[:20],
                },
            )
        except Exception:
            pass
    out: dict[str, Any] = {"quarantined_rows": quarantined_total, "repos": touched_repos}
    if orphan_blobs_removed:
        out["orphan_blobs_removed"] = orphan_blobs_removed
    if unblocked_ids:
        out["unblocked_done_index_ids"] = unblocked_ids[:20]
    return out


def _copy_capped_tail(src: Path, dst: Path, max_bytes: int) -> None:
    """Copy up to the last `max_bytes` bytes of `src` into `dst` (newline-aligned when trimmed)."""
    size = src.stat().st_size
    start = max(0, size - max_bytes)
    with src.open("rb") as rf, dst.open("wb") as wf:
        if start > 0:
            rf.seek(start)
            probe = rf.read(4096)
            nl = probe.find(b"\n")
            if nl != -1:
                wf.write(probe[nl + 1 :])
            else:
                wf.write(probe)
        while True:
            chunk = rf.read(1024 * 1024)
            if not chunk:
                break
            wf.write(chunk)


def _rotate_live_log_file(
    log_path: Path,
    *,
    max_bytes: int = _MAX_DAEMON_LOG_BYTES,
    backups: int = _DAEMON_LOG_BACKUPS,
    preserve_session_tail: bool = False,
    preserve_mtime: bool = False,
) -> bool:
    """Safely copytruncate-rotate a live log file under `.rotate.lock` keeping headers & tail intact."""
    if max_bytes <= 0 or backups < 1:
        return False
    if is_link_or_junction(log_path) or not log_path.is_file():
        return False
    try:
        if log_path.stat().st_size <= max_bytes:
            return False
    except OSError:
        return False

    lock_path = log_path.with_name(f"{log_path.name}.rotate.lock")
    with file_lock(lock_path, timeout_sec=1.5) as have_lock:
        if not have_lock or is_link_or_junction(log_path) or not log_path.is_file():
            return False
        try:
            orig_st = log_path.stat()
        except OSError:
            return False
        if orig_st.st_size <= max_bytes:
            return False

        preserved = b""
        if preserve_session_tail:
            hdr_bytes = b""
            try:
                from .harnesses import dispatch as _dispatch

                hdr_lines = _dispatch._read_latest_session_header(log_path)
                if hdr_lines:
                    hdr_bytes = ("\n".join(hdr_lines) + "\n").encode("utf-8", errors="replace")
            except Exception:
                hdr_bytes = b""
            tail_bytes = b""
            try:
                sz = orig_st.st_size
                with log_path.open("rb") as rf:
                    if sz > _LIVE_LOG_KEEP_TAIL_BYTES:
                        rf.seek(sz - _LIVE_LOG_KEEP_TAIL_BYTES)
                        chunk = rf.read(_LIVE_LOG_KEEP_TAIL_BYTES)
                        nl = chunk.find(b"\n")
                        tail_bytes = chunk[nl + 1 :] if nl != -1 else chunk
                    else:
                        tail_bytes = rf.read()
            except OSError:
                tail_bytes = b""
            marker = (
                f"\n=== lts-fleet live log rotated @ {utc_now_iso()} "
                f"(previous tail saved to {log_path.name}.1) ===\n"
            ).encode("utf-8")
            preserved = hdr_bytes + marker + tail_bytes

        for idx in range(backups, 1, -1):
            src = log_path.with_name(f"{log_path.name}.{idx - 1}")
            dst = log_path.with_name(f"{log_path.name}.{idx}")
            if is_link_or_junction(src) or is_link_or_junction(dst):
                return False
            if src.is_file():
                replace_with_retry(src, dst)
        backup = log_path.with_name(f"{log_path.name}.1")
        if is_link_or_junction(backup):
            return False
        tmp_backup = log_path.with_name(f".{log_path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.rot")
        try:
            _copy_capped_tail(log_path, tmp_backup, max_bytes)
            replace_with_retry(tmp_backup, backup)
            if is_link_or_junction(log_path):
                return False
            with log_path.open("r+b") as fh:
                fh.seek(0)
                if preserved:
                    fh.write(preserved)
                fh.truncate()
                fh.flush()
            if preserve_mtime:
                try:
                    os.utime(log_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
                except OSError:
                    pass
            return True
        finally:
            try:
                tmp_backup.unlink(missing_ok=True)
            except OSError:
                pass


def _daemon_log_owners(cfg: FleetConfig) -> dict[str, tuple[bool, bool]]:
    """Map normalized log_path -> `(has_live_owner, all_live_append_safe)`."""
    owners: dict[str, tuple[bool, bool]] = {}
    cur_boot = host_boot_id()
    daemons_dir = cfg.paths.daemons_dir
    if not daemons_dir.is_dir() or is_link_or_junction(daemons_dir):
        return owners
    for rec_p in daemons_dir.glob("*.json"):
        meta = _read_json_dict(rec_p)
        if not isinstance(meta, dict):
            continue
        lp_raw = str(meta.get("log_path") or "").strip()
        pid_raw = meta.get("pid")
        if not lp_raw or isinstance(pid_raw, bool) or not isinstance(pid_raw, int) or pid_raw <= 0:
            continue
        is_live = False
        try:
            exp_start = str(meta.get("proc_start") or "")
            if boot_id_matches(meta.get("boot_id"), cur_boot) and pid_is_alive(pid_raw):
                is_live = (not exp_start) or (process_start_id(pid_raw) == exp_start)
        except (OSError, ValueError):
            is_live = False
        if not is_live:
            continue
        try:
            key = os.path.normcase(os.path.normpath(str(Path(lp_raw).resolve())))
        except OSError:
            key = os.path.normcase(os.path.normpath(lp_raw))
        safe = bool(meta.get("log_append_safe"))
        prev_live, prev_safe = owners.get(key, (False, True))
        owners[key] = (True, prev_safe and safe)
    return owners


def _rotate_daemon_logs_if_needed(
    cfg: FleetConfig,
    *,
    max_bytes: int = _MAX_DAEMON_LOG_BYTES,
    backups: int = _DAEMON_LOG_BACKUPS,
) -> list[str]:
    """Rotate oversized logs under `logs/daemons/*.log` safely even while workers stay running."""
    rotated: list[str] = []
    logs_dir = cfg.paths.daemon_logs_dir
    if is_link_or_junction(cfg.paths.logs_dir) or is_link_or_junction(logs_dir) or not logs_dir.is_dir():
        return rotated

    owners = _daemon_log_owners(cfg)
    for lp in sorted(logs_dir.glob("*.log")):
        if is_link_or_junction(lp) or not lp.is_file():
            continue
        try:
            if lp.stat().st_size <= max_bytes:
                continue
        except OSError:
            continue
        try:
            key = os.path.normcase(os.path.normpath(str(lp.resolve())))
        except OSError:
            key = os.path.normcase(os.path.normpath(str(lp)))
        has_live, append_safe = owners.get(key, (False, True))
        if sys.platform == "win32" and has_live and not append_safe:
            # Skip live copytruncate on legacy Windows handles opened without FILE_APPEND_DATA.
            continue
        preserve = lp.name.startswith(("pool_", "overseer_"))
        if _rotate_live_log_file(
            lp,
            max_bytes=max_bytes,
            backups=backups,
            preserve_session_tail=preserve,
            preserve_mtime=(not has_live and lp.name.startswith("pool_")),
        ):
            rotated.append(lp.name)
    return rotated


def _rotate_hygiene_log_if_needed(
    cfg: FleetConfig,
    *,
    max_bytes: int = _MAX_HYGIENE_LOG_BYTES,
    backups: int = _HYGIENE_LOG_BACKUPS,
) -> bool:
    """Delegate `logs/daemons/hygiene.log` rotation to `_rotate_live_log_file` with Windows safety checks."""
    if max_bytes <= 0 or backups < 1:
        return False
    if is_link_or_junction(cfg.paths.logs_dir) or is_link_or_junction(cfg.paths.daemon_logs_dir):
        return False
    log_path = cfg.paths.daemon_logs_dir / "hygiene.log"
    if is_link_or_junction(log_path) or not log_path.is_file():
        return False
    owners = _daemon_log_owners(cfg)
    try:
        key = os.path.normcase(os.path.normpath(str(log_path.resolve())))
    except OSError:
        key = os.path.normcase(os.path.normpath(str(log_path)))
    has_live, append_safe = owners.get(key, (False, True))
    if sys.platform == "win32" and has_live and not append_safe:
        return False
    return _rotate_live_log_file(
        log_path,
        max_bytes=max_bytes,
        backups=backups,
        preserve_session_tail=False,
        preserve_mtime=False,
    )


_ACTIVE_LOOP_LOCKS_LOCAL = threading.local()


def _loop_lock_set() -> set[str]:
    cur = getattr(_ACTIVE_LOOP_LOCKS_LOCAL, "paths", None)
    if cur is None:
        cur = set()
        _ACTIVE_LOOP_LOCKS_LOCAL.paths = cur
    return cur


def _busy_snapshot_response(cfg: FleetConfig, reason: str) -> dict[str, Any]:
    existing = _read_json_dict(cfg.paths.hygiene_snapshot_file) if not is_link_or_junction(cfg.paths.claims_dir) else None
    safe_reason = _redact_text(reason)[:240]
    if existing is not None:
        out = dict(redact_mapping(existing))
        hyg_meta = dict(out.get("hygiene")) if isinstance(out.get("hygiene"), dict) else {}
        hyg_meta["busy"] = True
        hyg_meta["skipped"] = True
        hyg_meta["reason"] = safe_reason
        out["hygiene"] = hyg_meta
        out["busy"] = True
        return out
    now_ep = round(time.time(), 2)
    return {
        "ts_epoch": now_ep,
        "busy": True,
        "hygiene": {
            "tick_ts": utc_now_iso(),
            "ts_epoch": now_ep,
            "pid": os.getpid(),
            "busy": True,
            "skipped": True,
            "reason": safe_reason,
            "tick_errors": {},
            "errors": [],
            "warnings": [],
        },
    }


def _is_downgraded_fallback_model(configured_model: str, detected_model: str) -> bool:
    """Return True when a live session switched off a pinned model onto a different fallback model."""
    cfg_m = str(configured_model or "").strip().lower()
    det_m = str(detected_model or "").strip().lower()
    if not cfg_m or cfg_m == "default" or not det_m:
        return False
    if det_m == cfg_m or det_m.startswith(cfg_m + "-"):
        return False
    return True


def _worker_restart_backoff_sec(recent_count: int) -> float:
    if recent_count <= 0:
        return 0.0
    if recent_count == 1:
        return 30.0
    if recent_count == 2:
        return 60.0
    if recent_count == 3:
        return 120.0
    if recent_count == 4:
        return 300.0
    if recent_count == 5:
        return 600.0
    return 1800.0


def _check_remote_compile_blackout(
    cfg: FleetConfig,
    *,
    now: float,
    state: dict[str, Any] | None = None,
) -> str:
    """Pause solvers during sustained remote rc=75 blackouts and auto-clear once backend recovers."""
    if backend_uses_local_compute(cfg):
        return ""
    if _effective_fallback_local(cfg):
        return ""
    flag_p = cfg.paths.blocked_external_flag
    if flag_p.is_file() and not is_link_or_junction(flag_p):
        try:
            txt = flag_p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        if txt.lstrip().startswith(_AUTO_COMPILE_BLACKOUT_PREFIX):
            try:
                age = now - flag_p.stat().st_mtime
            except OSError:
                return ""
            if age >= 180.0:
                try:
                    from .backend import load_backend

                    health = load_backend(cfg).health_check()
                except Exception:
                    return ""
                if bool(getattr(health, "ok", False)):
                    try:
                        flag_p.unlink(missing_ok=True)
                    except OSError:
                        return ""
                    if state is not None:
                        state["last_blackout_clear_epoch"] = now
                    log_event(cfg, "hygiene", "remote_compile_blackout_cleared", touch_hb=False)
                    try:
                        from .harnesses.dispatch import CLI_DISPATCH_HARNESSES, wake_harness_overseer

                        for h in cfg.active_harnesses():
                            hl = str(h).strip().lower()
                            if hl in CLI_DISPATCH_HARNESSES:
                                wake_harness_overseer(cfg, hl, reason="remote_compile_recovered")
                    except Exception:
                        pass
                    return "cleared"
        return ""

    if claims.is_paused(cfg):
        return ""
    ev_p = cfg.paths.events_file
    if not ev_p.is_file() or is_link_or_junction(ev_p):
        return ""
    try:
        sz = ev_p.stat().st_size
        with ev_p.open("rb") as fh:
            if sz > 131072:
                fh.seek(sz - 131072)
            raw = fh.read(131072).decode("utf-8", errors="replace")
    except OSError:
        return ""

    last_clear_ts = _finite_float(state.get("last_blackout_clear_epoch"), 0.0, min_value=0.0) if state is not None else 0.0
    parsed_events: list[tuple[float, dict[str, Any]]] = []
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        raw_ts = obj.get("ts_epoch")
        if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)) or not math.isfinite(float(raw_ts)):
            continue
        ts_ep = float(raw_ts)
        kind = str(obj.get("kind") or "")
        if kind in ("remote_compile_blackout_cleared", "unblock_external"):
            if ts_ep > last_clear_ts:
                last_clear_ts = ts_ep
        elif kind == "compile":
            parsed_events.append((ts_ep, obj))

    if state is not None and last_clear_ts > _finite_float(state.get("last_blackout_clear_epoch"), 0.0, min_value=0.0):
        state["last_blackout_clear_epoch"] = last_clear_ts

    cutoff = max(now - 600.0, last_clear_ts)
    compiles = [
        obj
        for ts_ep, obj in parsed_events
        if ts_ep > last_clear_ts and ts_ep >= cutoff
    ]

    def _safe_int_rc(obj: dict[str, Any]) -> int:
        raw_rc = obj.get("rc")
        if isinstance(raw_rc, int) and not isinstance(raw_rc, bool):
            return raw_rc
        return -1

    if len(compiles) >= 6 and all(_safe_int_rc(c) == 75 for c in compiles[-6:]):
        if is_link_or_junction(flag_p.parent):
            return ""
        atomic_write_text(
            flag_p,
            f"{_AUTO_COMPILE_BLACKOUT_PREFIX} 6+ consecutive remote compile failures (rc=75); "
            "solvers paused to protect quota until backend recovers.\n",
        )
        log_event(cfg, "hygiene", "remote_compile_blackout", touch_hb=False, consecutive_rc75=6)
        try:
            from .dev_telemetry import record_dev_anomaly

            record_dev_anomaly(
                cfg,
                kind="remote_compile_blackout",
                source="hygiene",
                severity="error",
                summary="6+ consecutive remote compile failures (rc=75); paused solvers to protect quota.",
                metrics={"consecutive_rc75": 6},
                dedup_key="remote_compile_blackout",
                cooldown_sec=600.0,
            )
        except Exception:
            pass
        return "tripped"
    return ""


def _reconcile_elastic_submitters(
    cfg: FleetConfig,
    *,
    now: float,
    halt: dict[str, Any],
    prov_live: bool,
) -> dict[str, Any]:
    """Scale auto-managed submitters up on backlog and back down only once drained and idle."""
    es_path = cfg.paths.elastic_submitters_file
    if not cfg.is_submitters_auto:
        if es_path.exists() and not is_link_or_junction(es_path):
            try:
                es_path.unlink(missing_ok=True)
            except OSError:
                pass
        return {"mode": "fixed"}
    if halt.get("paused") or halt.get("project_paused") or halt.get("blocked_external") or prov_live:
        return {"skipped": "halted_or_provisioning"}

    from . import daemon_ctl
    from .submitter import _oma_batch_lock_is_live

    recs = daemon_ctl.list_managed_daemon_records(
        cfg,
        include_core=True,
        include_pools=False,
        include_overseers=False,
    )
    sub_recs = [r for r in recs if isinstance(r, dict) and r.get("kind") == "submitter"]
    running_subs = {str(r.get("name") or "") for r in sub_recs if r.get("running")}
    sub_pids_by_name: dict[str, set[int]] = {}
    for r in sub_recs:
        sname = str(r.get("name") or "")
        raw_pid = r.get("pid")
        if sname and r.get("running") and isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
            sub_pids_by_name.setdefault(sname, set()).add(raw_pid)
    if not running_subs:
        return {"skipped": "no_running_submitters"}

    base, ceiling = cfg.submitter_auto_bounds
    cur_count = cfg.submitter_count
    es_lock_path = es_path.with_name(f"{es_path.name}.lock")
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(es_path) or is_link_or_junction(es_lock_path):
        return {"skipped": "symlink_rejected"}

    def _read_pending_and_processing() -> tuple[list[Path], int, bool]:
        p_dir = cfg.paths.handoff_pending
        pr_dir = cfg.paths.handoff_processing
        if is_link_or_junction(cfg.paths.handoff_dir):
            return [], 0, False
        p_files: list[Path] = []
        pr_cnt = 0
        ok = True
        if p_dir.is_dir():
            if is_link_or_junction(p_dir):
                ok = False
            else:
                try:
                    p_files = [p for p in p_dir.glob("*.json") if not is_link_or_junction(p)]
                except OSError:
                    ok = False
        if pr_dir.is_dir():
            if is_link_or_junction(pr_dir):
                ok = False
            else:
                try:
                    pr_cnt = sum(1 for p in pr_dir.glob("*.json") if not is_link_or_junction(p))
                except OSError:
                    ok = False
        return p_files, pr_cnt, ok

    def _submitter_index(name: str) -> int:
        if name == "submitter":
            return 1
        if name.startswith("submitter-"):
            suf = name.split("-", 1)[1]
            if suf.isdigit():
                return int(suf)
        return 0

    def _submitter_has_unsent(sname: str) -> bool:
        # Check in-flight handoff/processing tickets owned by this submitter before stopping it.
        pr_dir = cfg.paths.handoff_processing
        if is_link_or_junction(cfg.paths.handoff_dir) or is_link_or_junction(pr_dir):
            return True
        if pr_dir.is_dir():
            try:
                prefix = f"{sname}__"
                for pf in pr_dir.glob("*.json"):
                    if pf.name.startswith(prefix) or (sname == "submitter" and "__" not in pf.name):
                        return True
            except OSError:
                return True
        # Check live compile slots held by this submitter's PID (active backend.verify()).
        sub_pids = sub_pids_by_name.get(sname, set())
        if sub_pids and cfg.paths.slots_dir.is_dir() and not is_link_or_junction(cfg.paths.slots_dir):
            for sp in cfg.paths.slots_dir.glob("slot_*.lock"):
                meta = _read_json_dict(sp)
                if not isinstance(meta, dict):
                    continue
                raw_pid = meta.get("pid")
                if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid in sub_pids:
                    if lock_owner_is_alive(meta):
                        return True
        batch_dir = cfg.paths.submitter_oma(sname) / ".oma" / "batch"
        if not batch_dir.is_dir():
            return False
        if is_link_or_junction(batch_dir):
            return True
        if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
            return True
        for fn in ("queue.tsv", "sending.tsv"):
            bf = batch_dir / fn
            if is_link_or_junction(bf):
                return True
            if bf.is_file():
                try:
                    if any(ln.strip() for ln in bf.read_text(encoding="utf-8", errors="replace").splitlines()):
                        return True
                except OSError:
                    return True
        return False

    def _save_state_unlocked(
        count_val: int,
        *,
        last_scale: float,
        idle_since: float,
        reason: str,
    ) -> None:
        if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(es_path):
            return
        payload = {
            "count": int(max(base, min(ceiling, count_val))),
            "base": int(base),
            "ceiling": int(ceiling),
            "updated_utc": utc_now_iso(),
            "last_scale_epoch": round(float(last_scale), 2),
            "idle_since_epoch": round(float(idle_since), 2),
            "reason": str(reason)[:200],
        }
        atomic_write_text(es_path, json.dumps(payload, indent=2) + "\n")

    with file_lock(es_lock_path, timeout_sec=5.0) as have_es_lock:
        if not have_es_lock:
            return {"skipped": "elastic_state_lock_busy"}
        state = _read_json_dict(es_path) if (es_path.is_file() and not is_link_or_junction(es_path)) else None
        if not isinstance(state, dict):
            state = {}
        last_scale_epoch = _finite_float(state.get("last_scale_epoch"), 0.0, min_value=0.0)
        idle_since_epoch = _finite_float(state.get("idle_since_epoch"), 0.0, min_value=0.0)

        pending_files, processing_cnt, scan_ok = _read_pending_and_processing()
        if not scan_ok:
            return {"skipped": "handoff_scan_failed"}

        def _ticket_root_id(pf: Path, meta: dict[str, Any] | None) -> str:
            pid = ""
            if isinstance(meta, dict):
                pid = str(meta.get("problem_id") or meta.get("problem") or "").strip()
                if not pid:
                    raw_items = meta.get("items")
                    if isinstance(raw_items, list) and raw_items:
                        first = raw_items[0]
                        pid = (
                            str(first.get("problem_id") or first.get("problem") or "").strip()
                            if isinstance(first, dict)
                            else str(first or "").strip()
                        )
            if not pid:
                stem = pf.stem
                if "__" in stem:
                    parts = stem.split("__")
                    if len(parts) >= 2 and parts[-1] == "atomic":
                        stem = parts[-2]
                    elif len(parts) >= 2:
                        stem = parts[1]
                m_sol = re.search(r"solver-[a-z0-9_-]+_(.+)$", stem, re.I)
                pid = m_sol.group(1) if m_sol else stem
            ancs = claims.ancestor_ids(pid)
            if ancs:
                return ancs[-1]
            return claims.clean_problem_id(pid) or pf.stem

        def _count_needed_submitters(
            p_files: list[Path],
            proc_roots: set[str],
        ) -> tuple[int, int, set[str], float]:
            act_cnt = 0
            act_roots: set[str] = set()
            oldest_s = 0.0
            for pf in p_files:
                meta = _read_json_dict(pf)
                if isinstance(meta, dict):
                    retry_after = _finite_float(meta.get("_next_retry_epoch"), 0.0, min_value=0.0)
                    if retry_after > now:
                        continue
                root_id = _ticket_root_id(pf, meta)
                if root_id in proc_roots:
                    continue
                act_cnt += 1
                act_roots.add(root_id)
                lead = pf.name.split("_", 1)[0]
                p_ts: float | None = None
                if lead.isdigit():
                    p_ts = float(int(lead))
                else:
                    try:
                        p_ts = pf.stat().st_mtime
                    except OSError:
                        p_ts = None
                if p_ts is not None:
                    age_s = max(0.0, now - p_ts)
                    if age_s > oldest_s:
                        oldest_s = age_s
            needed_val = max(base, len(proc_roots) + len(act_roots))
            return act_cnt, needed_val, act_roots, oldest_s

        def _read_processing_roots() -> set[str]:
            roots: set[str] = set()
            pr_d = cfg.paths.handoff_processing
            if pr_d.is_dir() and not is_link_or_junction(cfg.paths.handoff_dir) and not is_link_or_junction(pr_d):
                try:
                    for prf in pr_d.glob("*.json"):
                        if is_link_or_junction(prf):
                            continue
                        roots.add(_ticket_root_id(prf, _read_json_dict(prf)))
                except OSError:
                    pass
            return roots

        processing_roots = _read_processing_roots()
        pending_cnt = len(pending_files)
        (
            actionable_pending_cnt,
            needed_count,
            actionable_pending_roots,
            oldest_actionable_pending_sec,
        ) = _count_needed_submitters(pending_files, processing_roots)

        excess_running = [
            s for s in sorted(running_subs, key=_submitter_index, reverse=True)
            if _submitter_index(s) > cur_count
        ]
        if excess_running:
            stopped_orphans: list[str] = []
            for sname in excess_running:
                if _submitter_has_unsent(sname):
                    continue
                stop_res = daemon_ctl.stop_named_daemon(cfg, sname, timeout_sec=15.0)
                if isinstance(stop_res, dict) and stop_res.get("ok"):
                    stopped_orphans.append(sname)
                    log_event(
                        cfg,
                        "hygiene",
                        "elastic_submitters_reaped_orphan",
                        touch_hb=False,
                        count=cur_count,
                        stopped=sname,
                    )
            if stopped_orphans:
                return {"action": "reaped_orphans", "count": cur_count, "stopped": stopped_orphans}

        if len(running_subs) < cur_count:
            daemon_ctl.up_fleet(cfg, only="submitter", startup_wait_sec=0.5)
            return {"action": "reconcile_up", "target": cur_count}

        if (
            cur_count < ceiling
            and (now - last_scale_epoch) >= 90.0
            and actionable_pending_roots
            and (actionable_pending_cnt >= max(2, cur_count) or oldest_actionable_pending_sec >= 180.0)
        ):
            ram_ok = True
            try:
                from .resources import probe_host

                hsnap = probe_host()
                hbud = compute_budget(cfg.aggressiveness, host=hsnap, overrides=cfg.data.get("resources"))
                if hsnap.avail_ram_gb > 0.0 and hsnap.avail_ram_gb < hbud.reserve_ram_gb:
                    ram_ok = False
            except Exception:
                ram_ok = True
            if ram_ok:
                step = max(
                    1,
                    min(
                        4,
                        ceiling - cur_count,
                        max(1, (len(actionable_pending_roots) + 1) // 2)
                        if actionable_pending_cnt >= max(2, cur_count)
                        else 1,
                    ),
                )
                new_count = min(ceiling, cur_count + step)
                root_cap = max(cur_count, len(processing_roots) + len(actionable_pending_roots))
                new_count = min(new_count, ceiling, root_cap)
                if new_count > cur_count:
                    _save_state_unlocked(
                        new_count,
                        last_scale=now,
                        idle_since=0.0,
                        reason=(
                            f"backlog actionable={actionable_pending_cnt} "
                            f"roots={len(actionable_pending_roots)} "
                            f"oldest={round(oldest_actionable_pending_sec / 60.0, 1)}m"
                        ),
                    )
                    daemon_ctl.up_fleet(cfg, only="submitter", startup_wait_sec=0.5)
                    log_event(
                        cfg,
                        "hygiene",
                        "elastic_submitters_scaled_up",
                        touch_hb=False,
                        from_count=cur_count,
                        to_count=new_count,
                        pending=pending_cnt,
                        actionable_pending=actionable_pending_cnt,
                        actionable_roots=len(actionable_pending_roots),
                    )
                    return {
                        "action": "scale_up",
                        "from": cur_count,
                        "to": new_count,
                        "pending": pending_cnt,
                        "actionable_pending": actionable_pending_cnt,
                        "actionable_roots": len(actionable_pending_roots),
                    }

        if cur_count > base:
            if cur_count > needed_count:
                if idle_since_epoch <= 0.0:
                    _save_state_unlocked(
                        cur_count,
                        last_scale=last_scale_epoch,
                        idle_since=now,
                        reason=f"overprovisioned count={cur_count} needed={needed_count}",
                    )
                    return {"action": "idle_timer_started", "count": cur_count}
                if (now - idle_since_epoch) >= 180.0 and (now - last_scale_epoch) >= 60.0:
                    sname = f"submitter-{cur_count}"
                    if _submitter_has_unsent(sname):
                        return {"action": "scale_down_deferred_unsent", "submitter": sname}
                    fresh_pending, _fresh_proc_cnt, fresh_ok = _read_pending_and_processing()
                    if not fresh_ok or _submitter_has_unsent(sname):
                        return {"action": "scale_down_deferred_busy", "submitter": sname}
                    fresh_roots = _read_processing_roots()
                    _, fresh_needed, _, _ = _count_needed_submitters(fresh_pending, fresh_roots)
                    if cur_count <= fresh_needed:
                        return {"action": "scale_down_deferred_busy", "submitter": sname}
                    new_count = cur_count - 1
                    _save_state_unlocked(
                        new_count,
                        last_scale=now,
                        idle_since=now,
                        reason=f"scaled_down needed={fresh_needed}",
                    )
                    stop_res = daemon_ctl.stop_named_daemon(cfg, sname, timeout_sec=15.0)
                    if not (isinstance(stop_res, dict) and stop_res.get("ok")):
                        _save_state_unlocked(
                            cur_count,
                            last_scale=last_scale_epoch,
                            idle_since=idle_since_epoch,
                            reason="scale_down_stop_failed",
                        )
                        return {"action": "scale_down_failed", "submitter": sname}
                    log_event(
                        cfg,
                        "hygiene",
                        "elastic_submitters_scaled_down",
                        touch_hb=False,
                        from_count=cur_count,
                        to_count=new_count,
                        stopped=sname,
                    )
                    return {"action": "scale_down", "from": cur_count, "to": new_count, "stopped": sname}
            elif idle_since_epoch > 0.0:
                _save_state_unlocked(
                    cur_count,
                    last_scale=last_scale_epoch,
                    idle_since=0.0,
                    reason="backlog_resumed",
                )

    return {"action": "steady", "count": cur_count, "base": base, "ceiling": ceiling, "pending": pending_cnt}


_STRANDED_OFFLINE_FLUSH_COOLDOWN_SEC = 180.0
_MAX_STRANDED_OFFLINE_FLUSH_PER_TICK = 2


def _drain_stranded_offline_submitters(
    cfg: FleetConfig,
    *,
    now: float,
    halt: dict[str, Any],
    prov_live: bool,
    state: dict[str, Any],
) -> list[str]:
    """Spawn bounded one-shot flushers for offline elastic submitters with stranded queue/sending rows."""
    if prov_live or halt.get("paused") or halt.get("project_paused") or halt.get("blocked_external"):
        return []
    workers_dir = cfg.paths.workers_dir
    if not workers_dir.is_dir() or is_link_or_junction(workers_dir):
        return []

    from . import daemon_ctl
    from .submitter import _oma_batch_lock_is_live, _read_site_upload_backoff

    if _read_site_upload_backoff(cfg, now=now) is not None:
        return []

    recs = daemon_ctl.list_managed_daemon_records(
        cfg,
        include_core=True,
        include_pools=False,
        include_overseers=False,
    )
    sub_recs = [r for r in recs if isinstance(r, dict) and r.get("kind") == "submitter"]
    running_subs = {str(r.get("name") or "") for r in sub_recs if r.get("running")}
    if not running_subs:
        return []

    # One-shot submitter runs use wait_lock_sec=0.0; defer without burning cooldown if send.lock is live.
    send_meta = _read_json_dict(cfg.paths.send_lock)
    if isinstance(send_meta, dict) and lock_owner_is_alive(send_meta):
        return []

    active_names = set(cfg.submitter_names)
    raw_last = state.get("last_stranded_flush")
    last_flush: dict[str, float] = {}
    if isinstance(raw_last, dict):
        for k, v in raw_last.items():
            if isinstance(k, str):
                fv = _finite_float(v, 0.0, min_value=0.0)
                if fv > 0.0:
                    last_flush[k] = fv

    def _has_nonblank_rows(path: Path) -> bool:
        if not path.is_file() or is_link_or_junction(path):
            return False
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                return any(line.strip() for line in fh)
        except OSError:
            return False

    flushed: list[str] = []
    for sub_dir in sorted(workers_dir.glob("submitter-*")):
        if len(flushed) >= _MAX_STRANDED_OFFLINE_FLUSH_PER_TICK:
            break
        sname = sub_dir.name
        if not _SUBMITTER_NAME_RE.fullmatch(sname) or sname in running_subs or sname in active_names:
            continue
        if not sub_dir.is_dir() or is_link_or_junction(sub_dir):
            continue
        sub_oma = cfg.paths.submitter_oma(sname)
        if not sub_oma.is_dir() or is_link_or_junction(sub_oma):
            continue
        batch_dir = sub_oma / ".oma" / "batch"
        if not batch_dir.is_dir() or is_link_or_junction(batch_dir):
            continue
        if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
            continue
        if not (_has_nonblank_rows(batch_dir / "queue.tsv") or _has_nonblank_rows(batch_dir / "sending.tsv")):
            continue
        prev = last_flush.get(sname, 0.0)
        if prev > 0.0 and (now - prev) < _STRANDED_OFFLINE_FLUSH_COOLDOWN_SEC:
            continue

        cmd = [resolve_console_python(sys.executable)]
        if getattr(sys.flags, "isolated", 0):
            cmd.append("-I")
        cmd.extend(
            [
                "-X",
                "utf8",
                "-m",
                "lts_fleet",
                "--config",
                str(cfg.config_path),
                "submitter",
                "--name",
                sname,
                "--flush-only",
            ]
        )
        proc, _ = daemon_ctl._spawn_detached_with_meta(
            cmd,
            cwd=cfg.paths.root,
            log_path=cfg.paths.daemon_logs_dir / f"{sname}.log",
            root=cfg.paths.root,
            below_normal=True,
        )
        last_flush[sname] = round(now, 2)
        flushed.append(sname)
        log_event(
            cfg,
            "hygiene",
            "stranded_submitter_auto_flushed",
            touch_hb=False,
            submitter=sname,
            pid=getattr(proc, "pid", None),
        )

    state["last_stranded_flush"] = last_flush
    return flushed


_SCRATCH_HOG_NUDGE_COOLDOWN_SEC = 1800.0


def _parse_ps_cputime_sec(text: str) -> float:
    """Parse POSIX `ps` cumulative CPU time (`[[DD-]HH:]MM:SS[.ss]`) into seconds."""
    s = str(text or "").strip()
    if not s:
        return 0.0
    days = 0.0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = float(d_part)
        except ValueError:
            return 0.0
    parts = s.split(":")
    try:
        if len(parts) == 3:
            return days * 86400.0 + float(parts[0]) * 3600.0 + float(parts[1]) * 60.0 + float(parts[2])
        if len(parts) == 2:
            return days * 86400.0 + float(parts[0]) * 60.0 + float(parts[1])
        return days * 86400.0 + float(parts[0])
    except ValueError:
        return 0.0


def _list_procs_with_cpu() -> list[dict[str, Any]]:
    """Enumerate processes with cumulative CPU seconds and start IDs across Win32/Linux/macOS."""
    if sys.platform == "win32":
        ps_bin = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
        ps_cmd = (
            "$ErrorActionPreference='Stop'; "
            "@(Get-CimInstance Win32_Process | "
            "Select-Object ProcessId,ParentProcessId,Name,KernelModeTime,UserModeTime,"
            "@{Name='CreationTicks';Expression={if($null -ne $_.CreationDate){try{$_.CreationDate.ToFileTimeUtc()}catch{0}}else{0}}},"
            r"@{Name='CommandLine';Expression={if($null -ne $_.CommandLine){$_.CommandLine -replace '[\x00-\x1f]',' '}else{''}}}) | "
            "ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                [ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode != 0 or not (res.stdout or "").strip():
                return []
            parsed = json.loads(res.stdout.strip(), strict=False)
            items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
            out: list[dict[str, Any]] = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                try:
                    pid = int(it.get("ProcessId"))
                    ppid = int(it.get("ParentProcessId") or 0)
                    cpu_s = (float(it.get("KernelModeTime") or 0) + float(it.get("UserModeTime") or 0)) / 1e7
                except (TypeError, ValueError):
                    continue
                proc_start, creation_ticks = _resolve_win_proc_start(pid, it)
                if proc_start is None:
                    continue
                rec: dict[str, Any] = {
                    "pid": pid,
                    "ppid": ppid,
                    "name": str(it.get("Name") or ""),
                    "cpu_sec": cpu_s,
                    "cmdline": re.sub(r"[\x00-\x1f]+", " ", str(it.get("CommandLine") or "")).strip(),
                    "proc_start": proc_start,
                }
                if creation_ticks > 0:
                    rec["creation_ticks"] = creation_ticks
                out.append(rec)
            return out
        except Exception:
            return []
    procs, err = _enumerate_processes()
    if err:
        return []
    cpu_by_pid: dict[int, float] = {}
    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        clk = float(os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100)
        for p in procs:
            pid = int(p["pid"])
            p_start = str(p.get("proc_start") or "").strip()
            try:
                st_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
                rp = st_txt.rfind(")")
                if rp > 0:
                    flds = st_txt[rp + 2 :].split()
                    if len(flds) >= 20:
                        if p_start and flds[19].strip() != p_start:
                            continue
                        cpu_by_pid[pid] = (float(flds[11]) + float(flds[12])) / clk
            except (OSError, ValueError, IndexError):
                continue
    elif sys.platform == "darwin":
        start_by_pid = {int(p["pid"]): str(p.get("proc_start") or "").strip() for p in procs}
        try:
            res = subprocess.run(
                ["ps", "-axo", "pid=,time=,lstart="],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
                timeout=10,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode == 0:
                for ln in (res.stdout or "").splitlines():
                    parts = ln.strip().split(None, 2)
                    if len(parts) < 3 or not parts[0].isdigit():
                        continue
                    pid_i = int(parts[0])
                    exp_s = start_by_pid.get(pid_i, "")
                    got_s = " ".join(parts[2].split())
                    if exp_s and got_s != exp_s:
                        continue
                    cpu_by_pid[pid_i] = _parse_ps_cputime_sec(parts[1])
        except Exception:
            pass
    return [
        {
            "pid": int(p["pid"]),
            "ppid": int(p["ppid"]),
            "name": "",
            "cpu_sec": cpu_by_pid.get(int(p["pid"]), 0.0),
            "cmdline": str(p.get("cmdline") or ""),
            "proc_start": str(p.get("proc_start") or ""),
        }
        for p in procs
    ]


def _reap_runaway_solver_scratch_procs(
    cfg: FleetConfig,
    *,
    max_cpu_sec: float = 60.0,
    single_proc_max_cpu_sec: float = _SINGLE_PROC_SCRATCH_CPU_SEC,
    state: dict[str, Any] | None = None,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Terminate verified runaway multiprocessing/scratch Python scripts strictly under workers/solver-*/scratch/."""
    hyg = _hygiene_cfg(cfg)
    if not bool(hyg.get("orphan_guard_enabled", True)):
        return []
    _, prefixes = _worker_boundary_prefixes(cfg)
    if not prefixes:
        return []
    procs = _list_procs_with_cpu()
    if not procs:
        return []

    own_pid = os.getpid()
    own_ppid = os.getppid() if hasattr(os, "getppid") else 0
    children_by_ppid = _build_children_map(procs)
    # Protect pool daemon PIDs directly without expanding their descendants so runaway
    # scratch Python scripts spawned by live solver workers can still be reaped.
    direct_pool_pids = _known_live_pool_daemon_pids(cfg)
    tree_roots = _protected_pid_roots(cfg, include_pools=False)
    protected_pids = _expand_descendant_pids(tree_roots, children_by_ppid) | direct_pool_pids
    protected_pids.add(own_pid)
    if own_ppid > 1:
        protected_pids.add(own_ppid)

    by_pid: dict[int, dict[str, Any]] = {}
    for p in procs:
        try:
            p_id = int(p.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        if p_id > 0:
            by_pid[p_id] = p

    cur_now = time.time() if now is None else float(now)
    reaped: list[dict[str, Any]] = []
    nudged_workers: set[str] = set()
    nudge_map = state.setdefault("last_scratch_hog_nudge", {}) if isinstance(state, dict) else {}
    tree_mutated = False
    mp_cpu_threshold = float(max_cpu_sec)
    single_cpu_threshold = max(mp_cpu_threshold, float(single_proc_max_cpu_sec))

    for p in procs:
        try:
            pid = int(p.get("pid") or 0)
            cpu_sec = float(p.get("cpu_sec") or 0.0)
        except (TypeError, ValueError):
            continue
        if pid <= 1 or pid in protected_pids:
            continue
        cmd = str(p.get("cmdline") or "")
        tokens = _tokenize_cmdline(cmd)
        if not tokens or not _is_python_executable(tokens[0]):
            continue

        is_mp = _is_python_mp_spawn_tokens(tokens)
        direct_wid, direct_keep = ("", False) if is_mp else _match_workspace_scratch_worker(tokens, prefixes)
        if direct_keep:
            continue
        is_py_scratch = bool(direct_wid)
        if not (is_mp or is_py_scratch):
            continue

        eff_threshold = mp_cpu_threshold if is_mp else single_cpu_threshold
        if cpu_sec < eff_threshold:
            continue

        worker_id = direct_wid
        if is_mp:
            # Walk ppid ancestry strictly enforcing child creation_time >= parent creation_time.
            visited_anc: set[int] = {pid}
            cur: dict[str, Any] | None = p
            for _ in range(8):
                if cur is None:
                    break
                try:
                    cur_pid = int(cur.get("pid") or 0)
                    ppid = int(cur.get("ppid") or 0)
                except (TypeError, ValueError):
                    break
                if ppid <= 1 or ppid == cur_pid or ppid in visited_anc:
                    break
                parent = by_pid.get(ppid)
                if parent is None:
                    break
                child_ord = _proc_start_order_key(cur)
                parent_ord = _proc_start_order_key(parent)
                if child_ord is None or parent_ord is None or child_ord < parent_ord:
                    break
                visited_anc.add(ppid)
                p_tokens = _tokenize_cmdline(str(parent.get("cmdline") or ""))
                anc_wid, anc_keep = _match_workspace_scratch_worker(p_tokens, prefixes)
                if anc_wid:
                    if not anc_keep:
                        worker_id = anc_wid
                    break
                cur = parent
        if not worker_id:
            continue

        captured_start = str(p.get("proc_start") or "").strip()
        if not captured_start:
            continue
        cur_start = process_start_id(pid).strip()
        if not cur_start or cur_start != captured_start:
            continue

        fresh_pool_pids = _known_live_pool_daemon_pids(cfg)
        fresh_roots = _protected_pid_roots(cfg, include_pools=False)
        if pid in fresh_roots or pid in fresh_pool_pids:
            continue
        if not tree_mutated:
            snap_protected = _expand_descendant_pids(fresh_roots, children_by_ppid)
            if pid in snap_protected:
                continue
        if fresh_roots:
            os_desc_pids, os_desc_ok = _os_descendant_pids(fresh_roots)
            if not os_desc_ok or pid in os_desc_pids:
                continue

        try:
            terminated = bool(terminate_process_tree(pid, expected_start_id=captured_start, grace_sec=1.0))
        except Exception:
            continue
        if not terminated:
            continue

        tree_mutated = True
        children_by_ppid = {}
        entry = {"pid": pid, "worker": worker_id, "cpu_sec": round(cpu_sec, 1), "kind": "mp_spawn" if is_mp else "scratch_py"}
        reaped.append(entry)
        try:
            log_event(
                cfg,
                "hygiene",
                "hygiene_reap_scratch_hog",
                touch_hb=False,
                target_worker=worker_id,
                pid=pid,
                cpu_sec=entry["cpu_sec"],
                kind=entry["kind"],
            )
        except Exception:
            pass
        if worker_id in cfg.worker_names and worker_id not in nudged_workers:
            last_n = _finite_float(nudge_map.get(worker_id), 0.0, min_value=0.0)
            if (cur_now - last_n) >= _SCRATCH_HOG_NUDGE_COOLDOWN_SEC:
                try:
                    post_inbox_message(
                        cfg,
                        worker_id,
                        (
                            f"Hygiene stopped a local Python scratch process (PID {pid}, {entry['cpu_sec']:.0f}s CPU). "
                            "Do NOT create local virtualenvs or run multi-core/multiprocessing brute-force scripts on the host PC; "
                            "keep local scratch checks single-process and under 120 seconds."
                        ),
                        sender="hygiene",
                        severity="warn",
                    )
                    nudge_map[worker_id] = round(cur_now, 2)
                    nudged_workers.add(worker_id)
                except Exception:
                    pass
    return reaped


def _worker_record_identity(we: dict[str, Any], rec_obj: dict[str, Any] | None) -> str:
    """Build a stable identity string for a dead worker daemon record."""
    src = rec_obj if isinstance(rec_obj, dict) else {}
    pid = we.get("pid") if isinstance(we.get("pid"), int) and not isinstance(we.get("pid"), bool) else src.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        pid = 0
    boot_id = str(we.get("boot_id") or src.get("boot_id") or "")
    proc_start = str(we.get("proc_start") or src.get("proc_start") or "")
    started_at = str(we.get("started_at") or src.get("started_at") or "")
    exit_code = ""
    for k in ("exit_code", "last_rc", "returncode"):
        v = we.get(k) if k in we else src.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            exit_code = str(v)
            break
    if pid > 0:
        return f"pid={pid}|boot={boot_id}|start={proc_start}|at={started_at}|rc={exit_code}"
    lp_raw = str(we.get("log_path") or src.get("log_path") or "")
    return f"nopid|log={Path(lp_raw).name if lp_raw else ''}|at={started_at}|rc={exit_code}"


def _safety_refusal_session_id(
    p_name: str,
    wid: str,
    we: dict[str, Any],
    rec_obj: dict[str, Any] | None,
    tail_txt: str,
    refusal: dict[str, str],
) -> str:
    """Build a content-stable, reboot-safe session ID for API safety refusals."""
    src = rec_obj if isinstance(rec_obj, dict) else {}
    we_pid = we.get("pid") if isinstance(we.get("pid"), int) and not isinstance(we.get("pid"), bool) else src.get("pid")
    if isinstance(we_pid, int) and not isinstance(we_pid, bool) and we_pid > 0:
        boot = re.sub(r"[^A-Za-z0-9._-]", "", str(we.get("boot_id") or src.get("boot_id") or ""))[:12]
        pstart = re.sub(r"[^A-Za-z0-9._-]", "", str(we.get("proc_start") or src.get("proc_start") or ""))[:16]
        parts = [p_name, wid, str(we_pid)]
        if boot:
            parts.append(boot)
        if pstart:
            parts.append(pstart)
        return ":".join(parts)
    # Missing/corrupt PID: derive from content-stable session banner + refusal detail digest (never mtime/now).
    banner = ""
    for ln in reversed(tail_txt.splitlines()):
        if "=== lts-fleet pool start @" in ln or "=== lts-fleet overseer check-in @" in ln:
            banner = ln.strip()
            break
    digest_src = f"{banner}|{refusal.get('trigger_type', '')}|{refusal.get('detail', '')}"
    digest = hashlib.sha256(digest_src.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"{p_name}:{wid}:sig_{digest}"


def _lock_overlaps_failed_session(
    lk: dict[str, Any],
    *,
    session_pid: int,
    started_ep: float,
    ended_ep: float,
) -> bool:
    """Return True only when a claim lock shows evidence of belonging to the failed session."""
    raw_lk_pid = lk.get("pid")
    lk_pid = raw_lk_pid if isinstance(raw_lk_pid, int) and not isinstance(raw_lk_pid, bool) and raw_lk_pid > 0 else 0
    if session_pid > 0 and lk_pid > 0:
        if lk_pid == session_pid:
            return True
        # Distinct positive PIDs mean another process owned the lock.
        return False
    if started_ep <= 0.0:
        return False
    # Never attribute an immediate <1s startup crash to a pre-existing lock.
    short_crash = ended_ep > 0.0 and (ended_ep - started_ep) < 1.0
    claimed_ns = lk.get("claimed_ns")
    claimed_ep = (float(claimed_ns) / 1e9) if isinstance(claimed_ns, int) and not isinstance(claimed_ns, bool) and claimed_ns > 0 else _parse_iso_epoch(lk.get("claimed_utc"))
    mtime_ns = lk.get("mtime_ns")
    hb_ep = (float(mtime_ns) / 1e9) if isinstance(mtime_ns, int) and not isinstance(mtime_ns, bool) and mtime_ns > 0 else 0.0
    if short_crash:
        return claimed_ep >= started_ep - 0.5
    if claimed_ep > 0.0 and claimed_ep >= started_ep - 2.0:
        return True
    if hb_ep > 0.0 and hb_ep >= started_ep - 2.0:
        return True
    return False


def _scan_expired_cooldown_targets(cfg: FleetConfig, *, now: float) -> tuple[set[str], set[str]]:
    """Pre-scan `claims/cooldowns/*.json` for pool/worker targets expiring at or before `now`."""
    exp_pools: set[str] = set()
    exp_workers: set[str] = set()
    cdir = cfg.paths.cooldowns_dir
    if not cdir.is_dir() or is_link_or_junction(cdir):
        return exp_pools, exp_workers
    for fp in cdir.glob("*.json"):
        if is_link_or_junction(fp):
            continue
        meta = _read_json_dict(fp)
        if not isinstance(meta, dict):
            continue
        until_ep = _finite_float(meta.get("until_epoch"), float("nan"))
        if not math.isfinite(until_ep) or until_ep > now:
            continue
        stem = fp.stem
        if stem.startswith("pool_"):
            tgt = str(meta.get("target") or stem[len("pool_") :]).strip().lower()
            if tgt:
                exp_pools.add(tgt)
        elif stem.startswith("worker_"):
            tgt = str(meta.get("worker") or meta.get("target") or stem[len("worker_") :]).strip().lower()
            if tgt:
                exp_workers.add(tgt)
    return exp_pools, exp_workers


def _is_legacy_permanent_suppression_expired(ent: dict[str, Any], *, now: float) -> bool:
    """Expire legacy permanent `retry_after_epoch == 0.0` blocks for safety_refusal / clean_exit_rc0 after 60s."""
    reason = str(ent.get("reason") or "").strip().lower()
    if reason not in ("safety_refusal", "clean_exit_rc0"):
        return False
    retry_after = _finite_float(ent.get("retry_after_epoch"), 0.0, min_value=0.0)
    if retry_after != 0.0:
        return False
    recorded = _finite_float(ent.get("recorded_epoch"), 0.0, min_value=0.0)
    return (now - recorded) >= 60.0


def _is_worker_suppressed(
    suppressed_map: dict[str, dict[str, Any]],
    p_name: str,
    wid: str,
    identity: str,
    *,
    now: float,
) -> bool:
    ent = suppressed_map.get(f"{p_name}:{wid}")
    if not isinstance(ent, dict):
        return False
    if str(ent.get("identity") or "") != identity:
        return False
    if _is_legacy_permanent_suppression_expired(ent, now=now):
        return False
    retry_after = _finite_float(ent.get("retry_after_epoch"), 0.0, min_value=0.0)
    return retry_after == 0.0 or now < retry_after


def _add_slot_worker_names(obj: dict[str, Any], out: set[str]) -> None:
    """Extract normalized worker/submitter names from both `worker` and `verify:` `label` fields."""
    w = str(obj.get("worker") or "").strip().lower()
    if w:
        out.add(w)
        if w.startswith("solver-"):
            out.add(w[7:])
    lbl = str(obj.get("label") or "").strip().lower()
    if lbl.startswith("verify:"):
        sub_part = lbl[len("verify:") :].strip()
        sub_tok = re.split(r"[\s:]", sub_part, maxsplit=1)[0].strip() if sub_part else ""
        if sub_tok:
            out.add(sub_tok)
            if sub_tok.startswith("solver-"):
                out.add(sub_tok[7:])


def _active_submitter_compile_workers(cfg: FleetConfig) -> set[str]:
    """Return normalized worker/submitter labels holding an active local or remote compile slot."""
    active: set[str] = set()
    now = time.time()
    slots_dir = cfg.paths.slots_dir
    if slots_dir.is_dir() and not is_link_or_junction(slots_dir):
        for lf in slots_dir.glob("slot_*.lock"):
            if is_link_or_junction(lf):
                continue
            obj = _read_json_dict(lf)
            if not isinstance(obj, dict):
                continue
            raw_pid = obj.get("pid")
            if not isinstance(raw_pid, bool) and raw_pid:
                if not lock_owner_is_alive(obj):
                    continue
            else:
                try:
                    if (now - lf.stat().st_mtime) > 15.0:
                        continue
                except OSError:
                    continue
            _add_slot_worker_names(obj, active)
    try:
        for rslot in snapshot_remote_compile_slots(cfg, reap=False):
            if not isinstance(rslot, dict):
                continue
            _add_slot_worker_names(rslot, active)
    except Exception:
        pass
    return active


def _recover_wedged_submitters(
    cfg: FleetConfig,
    *,
    now: float,
    halt: dict[str, Any],
    prov_live: bool,
    state: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect submitters wedged in `handoff/processing/` with no active compile slot, bounce, and recover safely."""
    if prov_live or halt.get("paused") or halt.get("project_paused") or halt.get("blocked_external"):
        return []
    proc_dir = cfg.paths.handoff_processing
    pend_dir = cfg.paths.handoff_pending
    if not proc_dir.is_dir() or is_link_or_junction(proc_dir) or is_link_or_junction(pend_dir):
        return []

    stale_by_sub: dict[str, list[tuple[Path, str, float]]] = {}
    for pf in sorted(proc_dir.glob("*.json")):
        if is_link_or_junction(pf) or "__" not in pf.name:
            continue
        sname_raw, orig_name = pf.name.split("__", 1)
        sname = sname_raw.strip().lower()
        if not orig_name or not _SUBMITTER_NAME_RE.fullmatch(sname):
            continue
        try:
            age_sec = max(0.0, now - pf.stat().st_mtime)
        except OSError:
            continue
        if age_sec < _WEDGED_SUBMITTER_PROCESSING_SEC:
            continue
        stale_by_sub.setdefault(sname, []).append((pf, orig_name, age_sec))

    if not stale_by_sub:
        return []

    from . import daemon_ctl, overseer, submitter

    active_workers = _active_submitter_compile_workers(cfg)
    dstat = daemon_ctl.daemon_status(cfg)
    running_subs: set[str] = set()
    for d in dstat.get("daemons") or []:
        if isinstance(d, dict) and d.get("running"):
            dname = str(d.get("name") or "").strip().lower()
            if _SUBMITTER_NAME_RE.fullmatch(dname):
                running_subs.add(dname)

    # Check live ownership of `claims/send.lock` so a submitter mid-send or mid-fetch is never bounced.
    send_lock_owner = ""
    sl_path = cfg.paths.send_lock
    if sl_path.is_file() and not is_link_or_junction(sl_path):
        sl_meta = _read_json_dict(sl_path)
        if isinstance(sl_meta, dict):
            sl_pid = sl_meta.get("pid")
            sl_live = False
            if not isinstance(sl_pid, bool) and sl_pid:
                sl_live = bool(lock_owner_is_alive(sl_meta))
            else:
                try:
                    sl_live = (now - sl_path.stat().st_mtime) <= 15.0
                except OSError:
                    sl_live = False
            if sl_live:
                send_lock_owner = str(sl_meta.get("sub") or "").strip().lower()

    bounces_raw = state.get("submitter_auto_bounces")
    bounces: dict[str, float] = {}
    if isinstance(bounces_raw, dict):
        for bk, bv in bounces_raw.items():
            if isinstance(bk, str):
                bounces[bk] = _finite_float(bv, 0.0, min_value=0.0)
    state["submitter_auto_bounces"] = bounces

    recovered: list[dict[str, Any]] = []
    need_up = False
    for sname, items in stale_by_sub.items():
        has_slot = sname in active_workers or f"solver-{sname}" in active_workers
        hard_age_sec = overseer.stale_processing_threshold_sec(submitter_slot_live=has_slot)
        if has_slot:
            continue
        last_bounce = bounces.get(sname, 0.0)
        if last_bounce > 0.0 and (now - last_bounce) < _SUBMITTER_BOUNCE_COOLDOWN_SEC:
            continue
        max_age = max(it[2] for it in items)
        is_running = sname in running_subs
        if is_running and send_lock_owner == sname:
            continue
        log_path = cfg.paths.daemon_logs_dir / f"{sname}.log"
        log_silent_sec = float("inf")
        if log_path.is_file() and not is_link_or_junction(log_path):
            try:
                log_silent_sec = max(0.0, now - log_path.stat().st_mtime)
            except OSError:
                log_silent_sec = float("inf")
        hb_fresh = False
        if is_running:
            rec_meta = _read_json_dict(cfg.paths.daemons_dir / f"{sname}.json")
            started_ep = 0.0
            if isinstance(rec_meta, dict):
                raw_st = rec_meta.get("started_epoch")
                if isinstance(raw_st, (int, float)) and not isinstance(raw_st, bool):
                    started_ep = float(raw_st)
                elif rec_meta.get("started_at"):
                    started_ep = _parse_iso_epoch(str(rec_meta.get("started_at") or "")) or 0.0
            if started_ep > 0.0 and (now - started_ep) < 300.0:
                continue
            hb_path = cfg.paths.handoff_dir / f"daemon_{sname}.heartbeat"
            if hb_path.is_file() and not is_link_or_junction(hb_path):
                hb_meta = _read_json_dict(hb_path)
                hb_ts = 0.0
                hb_pid_ok = True
                if isinstance(hb_meta, dict):
                    hb_ts = _finite_float(hb_meta.get("ts_epoch"), 0.0, min_value=0.0)
                    hb_pid = hb_meta.get("pid")
                    if not isinstance(hb_pid, bool) and hb_pid:
                        hb_pid_ok = bool(lock_owner_is_alive(hb_meta))
                if hb_ts <= 0.0:
                    try:
                        hb_ts = float(hb_path.stat().st_mtime)
                    except OSError:
                        hb_ts = 0.0
                if hb_pid_ok and hb_ts > 0.0 and max(0.0, now - hb_ts) < 120.0:
                    hb_fresh = True
        wedged_reason = ""
        if not is_running:
            wedged_reason = "submitter_stopped"
        elif log_silent_sec >= _WEDGED_SUBMITTER_SILENT_LOG_SEC and not hb_fresh:
            wedged_reason = f"log_silent_{int(log_silent_sec)}s"
        elif max_age >= hard_age_sec and log_silent_sec >= 120.0:
            wedged_reason = f"processing_age_{int(max_age)}s_no_compile_slot"
        if not wedged_reason:
            continue

        stopped_ok = True
        if is_running:
            stop_res = daemon_ctl.stop_named_daemon(cfg, sname, timeout_sec=15.0)
            stopped_ok = isinstance(stop_res, dict) and bool(stop_res.get("ok"))
        if not stopped_ok:
            continue

        # Never blindly move processing/*.json back to pending/; run submitter's atomic journal +
        # batch-TSV reconciliation under its singleton lock (or leave in processing/ for startup).
        pend_dir.mkdir(parents=True, exist_ok=True)
        cfg.paths.handoff_done.mkdir(parents=True, exist_ok=True)
        requeued: list[str] = []
        promoted: list[str] = []
        sub_lock_path, sub_lock_tok = submitter._acquire_daemon_singleton_lock(cfg, sname)
        if sub_lock_path is not None:
            try:
                rec_res = submitter._recover_orphaned_processing(
                    cfg,
                    sname,
                    cfg.paths.submitter_oma(sname),
                    periodic=False,
                )
                if isinstance(rec_res, dict):
                    requeued = list(rec_res.get("recovered") or [])
                    promoted = list(rec_res.get("promoted") or [])
            except Exception:
                pass
            finally:
                release_reapable_lock(
                    sub_lock_path,
                    expected_token=sub_lock_tok,
                    owner_pid=os.getpid(),
                )

        need_up = True
        bounces[sname] = round(now, 2)
        entry: dict[str, Any] = {
            "submitter": sname,
            "reason": wedged_reason,
            "stopped": is_running,
            "requeued": requeued,
        }
        if promoted:
            entry["promoted"] = promoted
        recovered.append(entry)
        log_event(
            cfg,
            "hygiene",
            "submitter_auto_bounced_wedged",
            touch_hb=False,
            submitter=sname,
            reason=wedged_reason,
            requeued=requeued,
            promoted=promoted,
            stopped=is_running,
        )

    if need_up:
        try:
            daemon_ctl.up_fleet(cfg, only="submitter", startup_wait_sec=0.5)
        except Exception:
            pass
    return recovered


_CLAIM_SHOPPING_NUDGE_COOLDOWN_SEC = 1800.0
_AUTO_TIER_INTERVAL_SEC = 900.0
_AUTO_TIER_MIN_ACTIVE_HRS = 1.5
_AUTO_TIER_HYSTERESIS_SEC = 5400.0


def _override_effective_sig(entry: dict[str, Any] | None) -> tuple[Any, ...]:
    if not isinstance(entry, dict):
        return ()
    return (
        tuple(str(t).upper() for t in (entry.get("prefer_tiers") or ())),
        str(entry.get("mode") or ""),
        entry.get("include_rescues"),
        str(entry.get("source") or "overseer"),
    )


def _is_reduction_churn(
    proofs_4h: int,
    reds_4h: int,
    proofs_total: int,
    reds_total: int,
    *,
    unclosed_4h: int = 0,
) -> bool:
    return (
        (reds_4h >= 4 and reds_4h >= proofs_4h * 0.85)
        or (unclosed_4h >= 4 and unclosed_4h >= proofs_4h * 1.5)
        or (proofs_4h < 4 and reds_total >= 10 and reds_total >= proofs_total * 0.75)
    )


def _nudge_claim_shopping_workers(
    cfg: FleetConfig,
    *,
    audit_report: dict[str, Any] | None,
    now: float,
    state: dict[str, Any] | None,
    halt: dict[str, Any] | None = None,
) -> list[str]:
    """Send cooldown-guarded urgent inbox advisories to workers churning <30s claim/release loops."""
    eff_halt = halt if isinstance(halt, dict) else (audit_report.get("halt") if isinstance(audit_report, dict) else {})
    if isinstance(eff_halt, dict) and (
        eff_halt.get("paused") or eff_halt.get("project_paused") or eff_halt.get("blocked_external")
    ):
        return []
    workers = audit_report.get("workers") if isinstance(audit_report, dict) else None
    if not isinstance(workers, list) or not workers:
        return []
    last_map: dict[str, Any] = {}
    if state is not None:
        raw_map = state.get("last_shopping_nudge")
        if not isinstance(raw_map, dict):
            raw_map = {}
            state["last_shopping_nudge"] = raw_map
        last_map = raw_map
    msg = (
        "STOP off-queue scanning and rapid <30s claim/release churn. Do NOT run batch sweepers "
        "(vacrun/vacuous_scan/finscan) or sleep-poll background scripts. Pick ONE unclaimed target "
        "from fleet_next_targets, call fleet_claim BEFORE benchmarking or generating certificates, "
        "open its .lean file, and work systematically to compile a proof, structural reduction, or --rescue helper."
    )
    nudged: list[str] = []
    for entry in workers:
        if not isinstance(entry, dict):
            continue
        w = str(entry.get("worker") or "").strip().lower()
        if not w:
            continue
        flags = entry.get("flags") or []
        if not any(isinstance(f, str) and f.startswith("CLAIM_SHOPPING_CHURN") for f in flags):
            continue
        last_ts = _finite_float(last_map.get(w), 0.0, min_value=0.0)
        if last_ts > 0.0 and (now - last_ts) < _CLAIM_SHOPPING_NUDGE_COOLDOWN_SEC:
            continue
        if _maildir_has_link(cfg, w):
            continue
        post_inbox_message(cfg, w, msg, sender="hygiene", severity="urgent")
        last_map[w] = round(now, 2)
        quick_n = int(_finite_float((entry.get("window_stats") or {}).get("quick_releases"), 0.0, min_value=0.0))
        log_event(
            cfg,
            "hygiene",
            "hygiene_claim_shopping_nudge",
            touch_hb=False,
            target_worker=w,
            quick_releases=quick_n,
        )
        nudged.append(w)
    return nudged


def _reconcile_auto_tier_routing(
    cfg: FleetConfig,
    *,
    now: float,
    halt: dict[str, Any],
    audit_report: dict[str, Any] | None = None,
    state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically grade rolling worker conversion and maintain `source='auto'` tier overrides."""
    if halt.get("paused") or halt.get("project_paused") or halt.get("blocked_external"):
        return {}
    workers = list(cfg.worker_names)
    if len(workers) < 2:
        return {}
    last_ep = _finite_float(state.get("last_auto_tier_epoch"), 0.0, min_value=0.0) if state is not None else 0.0
    if last_ep > 0.0 and (now - last_ep) < _AUTO_TIER_INTERVAL_SEC:
        return {}

    from . import overseer

    vel = audit_report.get("verified_solves_per_hour") if isinstance(audit_report, dict) else None
    if not isinstance(vel, dict):
        vel = overseer.compute_verified_solves_per_hour(cfg, _now=now)
    by_worker = vel.get("by_worker") if isinstance(vel.get("by_worker"), dict) else vel.get("workers")
    if not isinstance(by_worker, dict):
        if state is not None:
            state["last_auto_tier_epoch"] = now
        return {}

    def _w_stats(wid: str) -> tuple[float, float, int, int, int, int, int]:
        rec = by_worker.get(wid) if isinstance(by_worker.get(wid), dict) else {}
        counts = (
            rec.get("closing_counts")
            if isinstance(rec.get("closing_counts"), dict)
            else (rec.get("counts") if isinstance(rec.get("counts"), dict) else {})
        )
        red_counts = rec.get("reductions_counts") if isinstance(rec.get("reductions_counts"), dict) else {}
        unclosed_counts = (
            rec.get("unclosed_partial_counts")
            if isinstance(rec.get("unclosed_partial_counts"), dict)
            else {}
        )
        act_map = rec.get("active_hours") if isinstance(rec.get("active_hours"), dict) else {}
        eff_rate = rec.get("closing_4h") if "closing_4h" in rec else rec.get("4h")
        eff_total = rec.get("closing_total") if "closing_total" in rec else rec.get("total")
        return (
            _finite_float(act_map.get("4h"), 0.0, min_value=0.0),
            _finite_float(eff_rate, 0.0, min_value=0.0),
            int(_finite_float(counts.get("4h"), 0.0, min_value=0.0)),
            int(_finite_float(red_counts.get("4h"), 0.0, min_value=0.0)),
            int(_finite_float(eff_total, 0.0, min_value=0.0)),
            int(_finite_float(rec.get("reductions_total"), 0.0, min_value=0.0)),
            int(_finite_float(unclosed_counts.get("4h"), 0.0, min_value=0.0)),
        )

    raw_stats = {w: _w_stats(w) for w in workers}
    qualified_rates = [raw_stats[w][1] for w in workers if raw_stats[w][0] >= _AUTO_TIER_MIN_ACTIVE_HRS]
    if len(qualified_rates) < 2:
        if state is not None:
            state["last_auto_tier_epoch"] = now
        return {}
    fleet_median = float(statistics.median(qualified_rates))
    if fleet_median < 1.0:
        if state is not None:
            state["last_auto_tier_epoch"] = now
        return {}

    pool_by_worker: dict[str, str] = {}
    pool_members: dict[str, list[str]] = {}
    for pool in cfg.pools:
        if not isinstance(pool, dict):
            continue
        pname = str(pool.get("name") or "default").strip().lower()
        for wn in pool.get("worker_names") or ():
            w_norm = str(wn).strip().lower()
            pool_by_worker[w_norm] = pname
            pool_members.setdefault(pname, []).append(w_norm)

    pool_fallback: dict[str, tuple[float, int, int, int, int, int]] = {}
    for pname, members in pool_members.items():
        q_mems = [m for m in members if m in raw_stats and raw_stats[m][0] >= _AUTO_TIER_MIN_ACTIVE_HRS]
        if not q_mems:
            continue
        pool_fallback[pname] = (
            float(statistics.median([raw_stats[m][1] for m in q_mems])),
            sum(raw_stats[m][2] for m in q_mems),
            sum(raw_stats[m][3] for m in q_mems),
            sum(raw_stats[m][4] for m in q_mems),
            sum(raw_stats[m][5] for m in q_mems),
            sum(raw_stats[m][6] for m in q_mems),
        )

    strategy = discover.load_fleet_strategy(cfg)
    existing_wov = dict(strategy.get("worker_overrides") or {})
    delta: dict[str, dict[str, Any] | None] = {}
    eff_pref_by_worker: dict[str, list[str]] = {}
    pending_top_candidates: list[tuple[str, float, dict[str, Any] | None, float, str]] = []

    for w in workers:
        cur = existing_wov.get(w) if isinstance(existing_wov.get(w), dict) else None
        if cur is not None and str(cur.get("source") or "overseer").strip().lower() != "auto":
            cur_pt = list(cur.get("prefer_tiers") or ())
            if cur_pt:
                eff_pref_by_worker[w] = cur_pt
            continue

        act_4h, rate_4h, p4, r4, ptot, rtot, unclosed_4h = raw_stats[w]
        basis = "worker"
        if act_4h < _AUTO_TIER_MIN_ACTIVE_HRS:
            pf = pool_fallback.get(pool_by_worker.get(w, ""))
            if pf is None:
                continue
            rate_4h, p4, r4, ptot, rtot, unclosed_4h = pf
            basis = "pool"

        red_churn = _is_reduction_churn(p4, r4, ptot, rtot, unclosed_4h=unclosed_4h)
        prev_pt = [str(t).upper() for t in (cur.get("prefer_tiers") or ())] if cur else []
        prev_up = _finite_float(cur.get("auto_updated_epoch"), 0.0, min_value=0.0) if cur else 0.0
        elapsed = max(0.0, now - prev_up) if prev_up > 0.0 else _AUTO_TIER_HYSTERESIS_SEC

        desired: dict[str, Any] | None = None
        should_clear = False
        if rate_4h < 0.40 * fleet_median or (red_churn and rate_4h < 0.75 * fleet_median):
            reason = (
                f"{basis} 4h={rate_4h:.1f}/hr vs med {fleet_median:.1f}"
                + (f", red churn {r4}/{max(p4, 1)}" if red_churn else "")
            )
            desired = {
                "prefer_tiers": ["T1"],
                "include_rescues": True,
                "source": "auto",
                "auto_reason": reason[:200],
                "auto_updated_epoch": round(now, 1),
            }
            if red_churn:
                desired["mode"] = "tree"
        elif prev_pt == ["T1"]:
            if elapsed >= _AUTO_TIER_HYSTERESIS_SEC and rate_4h >= 0.55 * fleet_median and not red_churn:
                desired = {
                    "prefer_tiers": ["T1", "T2"],
                    "include_rescues": True,
                    "source": "auto",
                    "auto_reason": f"graduating: {basis} 4h={rate_4h:.1f}/hr vs med {fleet_median:.1f}"[:200],
                    "auto_updated_epoch": round(now, 1),
                }
            else:
                desired = dict(cur)
        elif prev_pt == ["T1", "T2"]:
            if elapsed >= _AUTO_TIER_HYSTERESIS_SEC and rate_4h >= 0.70 * fleet_median and not red_churn:
                should_clear = True
                pending_top_candidates.append((w, rate_4h, cur, elapsed, basis))
            else:
                desired = dict(cur)
        else:
            pending_top_candidates.append((w, rate_4h, cur, elapsed, basis))
            continue

        if desired is not None:
            eff_pref_by_worker[w] = list(desired.get("prefer_tiers") or ())
            if _override_effective_sig(desired) != _override_effective_sig(cur):
                delta[w] = desired
        elif should_clear and cur is not None:
            delta[w] = None

    any_t1_routed = any(pt == ["T1"] for pt in eff_pref_by_worker.values())
    for w, rate_4h, cur, elapsed, basis in pending_top_candidates:
        prev_pt = [str(t).upper() for t in (cur.get("prefer_tiers") or ())] if cur else []
        _, _, p4, r4, ptot, rtot, unclosed_4h = raw_stats[w]
        if basis == "pool":
            pf = pool_fallback.get(pool_by_worker.get(w, ""))
            if pf is not None:
                _, p4, r4, ptot, rtot, unclosed_4h = pf
        red_churn = _is_reduction_churn(p4, r4, ptot, rtot, unclosed_4h=unclosed_4h)
        if any_t1_routed and rate_4h >= 1.15 * fleet_median and rate_4h >= 4.0 and not red_churn:
            desired_top = {
                "prefer_tiers": ["T2", "T3"],
                "source": "auto",
                "auto_reason": f"focus T2/T3: {basis} 4h={rate_4h:.1f}/hr vs med {fleet_median:.1f}"[:200],
                "auto_updated_epoch": round(now, 1),
            }
            eff_pref_by_worker[w] = ["T2", "T3"]
            if _override_effective_sig(desired_top) != _override_effective_sig(cur):
                delta[w] = desired_top
        elif prev_pt == ["T2", "T3"]:
            if (not any_t1_routed or rate_4h < 0.90 * fleet_median) and elapsed >= _AUTO_TIER_HYSTERESIS_SEC:
                delta[w] = None
            else:
                eff_pref_by_worker[w] = ["T2", "T3"]
        elif prev_pt == ["T1", "T2"]:
            delta[w] = None

    if delta:
        discover.save_fleet_strategy(cfg, {"worker_overrides": delta}, updated_by="hygiene_auto_tier")
        log_event(
            cfg,
            "hygiene",
            "auto_tier_update",
            touch_hb=False,
            fleet_median_4h=round(fleet_median, 2),
            updated=sorted(k for k, v in delta.items() if v is not None),
            cleared=sorted(k for k, v in delta.items() if v is None),
        )

    if state is not None:
        state["last_auto_tier_epoch"] = now
    return {
        "fleet_median_4h": round(fleet_median, 2),
        "changed_count": len(delta),
        "updated": sorted(k for k, v in delta.items() if v is not None),
        "cleared": sorted(k for k, v in delta.items() if v is None),
        "t1_workers": sorted(w for w, pt in eff_pref_by_worker.items() if pt == ["T1"]),
        "top_workers": sorted(w for w, pt in eff_pref_by_worker.items() if pt == ["T2", "T3"]),
    }


def _trim_snapshot_for_size(snapshot: dict[str, Any]) -> None:
    """Cap closed wedge dossiers and trim verbose harvest fields on snapshot copies."""
    wedges = snapshot.get("wedges")
    if isinstance(wedges, dict) and isinstance(wedges.get("active"), list):
        open_w: list[Any] = []
        closed_w: list[Any] = []
        for item in wedges["active"]:
            if isinstance(item, dict) and item.get("cycle_closed"):
                closed_w.append(item)
            else:
                open_w.append(item)
        if len(closed_w) > 10:
            wedges_copy = dict(wedges)
            wedges_copy["active"] = open_w + closed_w[:10]
            wedges_copy["closed_truncated"] = len(closed_w) - 10
            snapshot["wedges"] = wedges_copy
    rh = snapshot.get("recent_harvests")
    if isinstance(rh, list) and rh:
        trimmed: list[Any] = []
        for item in rh:
            if isinstance(item, dict):
                copy_item = {k: v for k, v in item.items() if k not in ("summary", "smoke_test")}
                trimmed.append(copy_item)
            else:
                trimmed.append(item)
        snapshot["recent_harvests"] = trimmed


def run_hygiene_tick(
    cfg: FleetConfig,
    *,
    state: dict[str, Any] | None = None,
    force_all: bool = False,
) -> dict[str, Any]:
    """Execute one lock-guarded deterministic hygiene tick and publish `claims/hygiene_snapshot.json`."""
    from . import overseer
    from .setup_init import _is_provision_lock_live, auto_heal_workspace, recover_interrupted_workspace

    if is_link_or_junction(cfg.paths.claims_dir):
        raise OSError(f"Refusing to run hygiene tick with symlink/junction claims_dir: {cfg.paths.claims_dir}")

    lock_key = str(cfg.paths.heartbeats_dir / "hygiene.lock")
    try:
        lock_key = str((cfg.paths.heartbeats_dir / "hygiene.lock").resolve())
    except OSError:
        pass
    loop_holds_lock = lock_key in _loop_lock_set()
    acquired_lock_path: Path | None = None
    acquired_lock_token = ""

    if not loop_holds_lock:
        acquired_lock_path, acquired_lock_token = _acquire_hygiene_singleton_lock(cfg)
        if acquired_lock_path is None:
            return _busy_snapshot_response(cfg, acquired_lock_token)

    try:
        cfg.paths.ensure_runtime_dirs()
        tick_errors: dict[str, str] = {}
        warnings: list[str] = []

        persisted = _load_persisted_state(cfg, tick_errors=tick_errors, warnings=warnings)
        if state is None:
            st: dict[str, Any] = persisted
        else:
            prev_mem_synced = _normalize_auth_sha_map(state.get("last_synced_auth_sha"))
            disk_synced = _normalize_auth_sha_map(persisted.get("last_synced_auth_sha"))
            disk_advanced_harnesses = {
                h for h, sha in disk_synced.items() if sha and prev_mem_synced.get(h) != sha
            }
            for key, val in persisted.items():
                if key not in state:
                    state[key] = val
                elif key == "last_synced_auth_sha":
                    merged_sha = _normalize_auth_sha_map(state.get(key))
                    merged_sha.update(_normalize_auth_sha_map(val))
                    state[key] = merged_sha
                elif key == "last_handled_auth_sha":
                    merged_sha = _normalize_auth_sha_map(val)
                    merged_sha.update(_normalize_auth_sha_map(state.get(key)))
                    state[key] = merged_sha
                elif key == "auth_waiting_pools":
                    if isinstance(val, dict) and isinstance(state[key], dict):
                        merged_aw = dict(val)
                        for aw_k, aw_v in state[key].items():
                            aw_h = str(aw_v.get("harness") or "").strip().lower() if isinstance(aw_v, dict) else ""
                            if aw_k not in val and aw_h in disk_advanced_harnesses:
                                continue
                            merged_aw[aw_k] = aw_v
                        state[key] = merged_aw
                elif key in (
                    "blocker_notified",
                    "spot_mtime_cache",
                    "last_soundness_alert",
                    "wedge_gridlock_wakes",
                    "suppressed_workers",
                    "last_revive_overseer_wake_epoch",
                    "codex_auth_sync_failed",
                    "emitted_refusal_sessions",
                    "model_fallback_recycles",
                    "submitter_auto_bounces",
                ):
                    if isinstance(val, dict) and isinstance(state[key], dict):
                        merged = dict(val)
                        merged.update(state[key])
                        state[key] = merged
            st = state

        now = time.time()

        # Step 1: Hot-reload config and inspect halt/activity state
        try:
            cfg.reload_if_changed()
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "config_reload", exc)
        try:
            _check_remote_compile_blackout(cfg, now=now, state=st)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "remote_compile_blackout", exc)
        halt = claims.halt_state(cfg)
        hyg = _hygiene_cfg(cfg)
        ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
        is_halted = bool(halt.get("paused") or halt.get("project_paused") or halt.get("blocked_external"))

        nudge_argv_raw = ov_cfg.get("nudge_command_argv")
        if nudge_argv_raw:
            try:
                _validate_argv_list(nudge_argv_raw, name="overseer.nudge_command_argv")
            except ValueError as exc:
                _record_tick_error(tick_errors, warnings, "nudge_command_argv", exc, is_warning=True)

        try:
            prov_live = bool(_is_provision_lock_live(cfg)[0])
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "provision_lock_check", exc)
            prov_live = True
        try:
            send_live = _is_send_lock_live(cfg)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "send_lock_check", exc)
            send_live = True
        try:
            slots_live = _has_live_compile_slots(cfg)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "compile_slots_check", exc)
            slots_live = True

        # Step 2: Reap stale claim locks, expired cooldowns, and dead-PID stranded batch locks
        reaped_locks = 0
        reaped_leases = 0
        if not prov_live and not is_halted:
            try:
                reaped_locks, reaped_leases = claims.prune_stale(cfg)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "prune_stale", exc)

        expired_cooldowns = 0
        expired_cd_pools: set[str] = set()
        expired_cd_workers: set[str] = set()
        auto_resumed_pools: list[str] = []
        recycled_pools: set[str] = set()
        auto_restarted_overseers: list[str] = []
        auto_recycled_hung_workers: list[str] = []
        auth_waiting_pools: dict[str, dict[str, Any]] = {}
        active_slot_workers: set[str] = set()
        locks_by_worker: dict[str, list[dict[str, Any]]] | None = None
        rt: dict[str, Any] | None = None
        suppressed_workers: dict[str, dict[str, Any]] = {}
        emitted_refusal_sessions: dict[str, float] = {}
        last_revive_wake: dict[str, float] = {}
        restarts_map: dict[str, list[float]] = {}
        remaining_wakes = _MAX_WORKERS_WAKE_PER_TICK

        raw_auth_waiting = st.get("auth_waiting_pools")
        if isinstance(raw_auth_waiting, dict):
            for ak, av in raw_auth_waiting.items():
                if isinstance(ak, str) and isinstance(av, dict):
                    auth_waiting_pools[ak] = dict(av)
        st["auth_waiting_pools"] = auth_waiting_pools

        last_synced_auth_sha: dict[str, str] = _normalize_auth_sha_map(st.get("last_synced_auth_sha"))
        st["last_synced_auth_sha"] = last_synced_auth_sha

        last_handled_auth_sha: dict[str, str] = _normalize_auth_sha_map(st.get("last_handled_auth_sha"))
        st["last_handled_auth_sha"] = last_handled_auth_sha

        raw_suppressed = st.get("suppressed_workers")
        if isinstance(raw_suppressed, dict):
            for sk, sv in raw_suppressed.items():
                if isinstance(sk, str) and isinstance(sv, dict):
                    suppressed_workers[sk] = dict(sv)
        st["suppressed_workers"] = suppressed_workers

        raw_emitted = st.get("emitted_refusal_sessions")
        if isinstance(raw_emitted, dict):
            for ek, ev in raw_emitted.items():
                if isinstance(ek, str):
                    fv = _finite_float(ev, 0.0, min_value=0.0)
                    if fv >= now - 7.0 * 86400.0:
                        emitted_refusal_sessions[ek] = fv
        st["emitted_refusal_sessions"] = emitted_refusal_sessions

        raw_rev_wake = st.get("last_revive_overseer_wake_epoch")
        if isinstance(raw_rev_wake, dict):
            for hk, hv in raw_rev_wake.items():
                if isinstance(hk, str):
                    fv = _finite_float(hv, 0.0, min_value=0.0)
                    if fv > 0.0:
                        last_revive_wake[hk] = fv
        st["last_revive_overseer_wake_epoch"] = last_revive_wake

        raw_restarts = st.get("worker_auto_restarts")
        if isinstance(raw_restarts, dict):
            for rk, rv in raw_restarts.items():
                if not isinstance(rk, str) or not isinstance(rv, list):
                    continue
                kept = [
                    float(x)
                    for x in rv
                    if isinstance(x, (int, float))
                    and not isinstance(x, bool)
                    and math.isfinite(x)
                    and float(x) >= now - 1800.0
                ]
                if kept:
                    restarts_map[rk] = kept[-12:]
        st["worker_auto_restarts"] = restarts_map

        fallback_recycles: dict[str, list[float]] = {}
        raw_fb_recycles = st.get("model_fallback_recycles")
        if isinstance(raw_fb_recycles, dict):
            for rk, rv in raw_fb_recycles.items():
                if not isinstance(rk, str) or not isinstance(rv, list):
                    continue
                kept_fb = [
                    float(x)
                    for x in rv
                    if isinstance(x, (int, float))
                    and not isinstance(x, bool)
                    and math.isfinite(x)
                    and float(x) >= now - 3600.0
                ]
                if kept_fb:
                    fallback_recycles[rk] = kept_fb[-6:]
        st["model_fallback_recycles"] = fallback_recycles

        try:
            pre_exp_pools, pre_exp_workers = _scan_expired_cooldown_targets(cfg, now=now)
            cd_info = claims.get_active_cooldowns(cfg, prune_expired=True)
            expired_cooldowns = int(cd_info.get("expired_cleared", 0))
            if isinstance(cd_info.get("expired_pools"), (list, set, tuple)):
                expired_cd_pools = {str(p).strip().lower() for p in cd_info["expired_pools"] if str(p).strip()}
            else:
                expired_cd_pools = set(pre_exp_pools)
            if isinstance(cd_info.get("expired_workers"), (list, set, tuple)):
                expired_cd_workers = {str(w).strip().lower() for w in cd_info["expired_workers"] if str(w).strip()}
            else:
                expired_cd_workers = set(pre_exp_workers)

            if not is_halted and not prov_live:
                from .harnesses.codex_home import (
                    codex_global_auth_changed,
                    fleet_codex_home_dir,
                    prepare_fleet_codex_home,
                )
                from .harnesses.dispatch import (
                    CLI_DISPATCH_HARNESSES,
                    clear_harness_auth_recovery_state,
                    detect_auth_error,
                    detect_idle_no_supply_exit,
                    detect_quota_hit,
                    enforce_quota_policy,
                    idle_exit_backoff_remaining_sec,
                    overseer_runtime_status,
                    pool_runtime_status,
                    start_harness_overseer,
                    start_pool_workers,
                    stop_pool_workers,
                    wake_harness_overseer,
                )
                from .safety_triggers import (
                    detect_api_safety_refusal,
                    handle_worker_api_safety_refusal,
                )

                auth_refreshed_harnesses: set[str] = set()
                auth_cleared_pools: set[str] = set()
                codex_auth_changed = False
                codex_auth_just_synced = False
                codex_auth_sha = ""
                if "codex" in cfg.active_harnesses():
                    codex_home_dir = fleet_codex_home_dir(cfg)
                    codex_initialized = (
                        (codex_home_dir / ".auth_sync_meta.json").is_file()
                        or (codex_home_dir / "auth.json").is_file()
                        or any(
                            str((av or {}).get("harness") or "").strip().lower() == "codex"
                            for av in auth_waiting_pools.values()
                        )
                    )
                    if codex_initialized:
                        codex_auth_changed, codex_auth_sha = codex_global_auth_changed(cfg)
                        if codex_auth_changed:
                            prev_sync_fail = st.get("codex_auth_sync_failed")
                            fail_sha = str(prev_sync_fail.get("src_sha") or "") if isinstance(prev_sync_fail, dict) else ""
                            fail_until = _finite_float(prev_sync_fail.get("retry_after_epoch"), 0.0, min_value=0.0) if isinstance(prev_sync_fail, dict) else 0.0
                            if not (codex_auth_sha and fail_sha == codex_auth_sha and now < fail_until):
                                sync_ok = False
                                try:
                                    prepare_fleet_codex_home(cfg, prune_sqlite=False)
                                    still_changed, _ = codex_global_auth_changed(cfg)
                                    sync_ok = not still_changed
                                    if not sync_ok:
                                        st["codex_auth_sync_failed"] = {
                                            "src_sha": codex_auth_sha,
                                            "retry_after_epoch": round(now + 300.0, 2),
                                            "error": "sync_did_not_advance_meta",
                                        }
                                        _record_tick_error(tick_errors, warnings, "codex_auth_sync", "auth.json sync did not update metadata; backing off 300s")
                                except Exception as exc:
                                    st["codex_auth_sync_failed"] = {
                                        "src_sha": codex_auth_sha,
                                        "retry_after_epoch": round(now + 300.0, 2),
                                        "error": _redact_text(str(exc))[:160],
                                    }
                                    _record_tick_error(tick_errors, warnings, "codex_auth_sync", exc)
                                if sync_ok:
                                    st.pop("codex_auth_sync_failed", None)
                                    if (codex_home_dir / "auth.json").is_file():
                                        codex_auth_just_synced = True
                                    else:
                                        _record_tick_error(
                                            tick_errors,
                                            warnings,
                                            "codex_auth_removed",
                                            "Codex auth.json absent after sync; pausing auto-revival",
                                            is_warning=True,
                                        )
                        # Reconcile Codex auth-switch cleanup even if run_overseer_loop already synced
                        # `.codex_fleet/.auth_sync_meta.json` and cleared `auth_waiting_pools` on disk.
                        synced_codex_sha = _codex_synced_auth_sha(codex_home_dir)
                        if synced_codex_sha and not codex_auth_sha:
                            codex_auth_sha = synced_codex_sha
                        has_mismatched_codex_aw = bool(synced_codex_sha) and any(
                            isinstance(aw_entry, dict)
                            and str(aw_entry.get("harness") or "").strip().lower() == "codex"
                            and synced_codex_sha != str(aw_entry.get("failed_sha") or "").strip()
                            for aw_entry in auth_waiting_pools.values()
                        )
                        need_codex_auth_refresh_cleanup = codex_auth_just_synced or (
                            bool(synced_codex_sha)
                            and synced_codex_sha != last_handled_auth_sha.get("codex")
                            and (
                                last_synced_auth_sha.get("codex") == synced_codex_sha
                                or has_mismatched_codex_aw
                            )
                        )
                        if need_codex_auth_refresh_cleanup:
                            st.pop("codex_auth_sync_failed", None)
                            effective_codex_sha = synced_codex_sha or codex_auth_sha
                            rec_info: dict[str, Any] = {}
                            try:
                                rec_info = clear_harness_auth_recovery_state(
                                    cfg,
                                    "codex",
                                    reason="codex_auth_switched",
                                    auth_sha=effective_codex_sha,
                                )
                                auth_cleared_pools.update(rec_info.get("pools") or [])
                            except Exception as exc:
                                _record_tick_error(tick_errors, warnings, "codex_auth_clear", exc)
                            recorded_synced_sha = str(rec_info.get("last_synced_auth_sha") or "").strip()
                            if recorded_synced_sha:
                                last_synced_auth_sha["codex"] = recorded_synced_sha
                            if effective_codex_sha:
                                last_handled_auth_sha["codex"] = effective_codex_sha
                            auth_refreshed_harnesses.add("codex")
                            codex_pool_names: set[str] = set()
                            for p_cfg in cfg.pools:
                                if isinstance(p_cfg, dict) and str(p_cfg.get("harness") or "").strip().lower() == "codex":
                                    pn = str(p_cfg.get("name") or "").strip().lower()
                                    if pn:
                                        codex_pool_names.add(pn)
                            for pn, aw_entry in list(auth_waiting_pools.items()):
                                if isinstance(aw_entry, dict) and str(aw_entry.get("harness") or "").strip().lower() == "codex":
                                    codex_pool_names.add(pn)
                            for pn in codex_pool_names:
                                auth_cleared_pools.add(pn)
                                auth_waiting_pools.pop(pn, None)
                                for rk in [k for k in restarts_map if k.startswith(f"{pn}:")]:
                                    restarts_map.pop(rk, None)
                                for sk in [k for k in suppressed_workers if k.startswith(f"{pn}:")]:
                                    suppressed_workers.pop(sk, None)
                            restarts_map.pop("overseer:codex", None)
                            restarts_map.pop("overseer:all", None)
                            wake_harness_overseer(cfg, "codex", reason="auth_switched")
                            cd_pre2_p, cd_pre2_w = _scan_expired_cooldown_targets(cfg, now=now)
                            cd_info = claims.get_active_cooldowns(cfg, prune_expired=True)
                            expired_cooldowns += int(cd_info.get("expired_cleared", 0))
                            if isinstance(cd_info.get("expired_pools"), (list, set, tuple)):
                                expired_cd_pools.update(str(p).strip().lower() for p in cd_info["expired_pools"] if str(p).strip())
                            else:
                                expired_cd_pools.update(cd_pre2_p)
                            if isinstance(cd_info.get("expired_workers"), (list, set, tuple)):
                                expired_cd_workers.update(str(w).strip().lower() for w in cd_info["expired_workers"] if str(w).strip())
                            else:
                                expired_cd_workers.update(cd_pre2_w)

                ov_rt = overseer_runtime_status(cfg)
                active_slot_workers = _active_compile_slot_workers(cfg)
                try:
                    locks_by_worker = {}
                    for lk in claims.list_active_locks(cfg):
                        l_wid = str(lk.get("solver") or "").strip().lower()
                        if l_wid:
                            locks_by_worker.setdefault(l_wid, []).append(lk)
                except Exception:
                    locks_by_worker = None

                def _maybe_wake_revive_overseer(h_name: str) -> None:
                    if h_name in auth_refreshed_harnesses:
                        return
                    last_w = last_revive_wake.get(h_name, 0.0)
                    if last_w > 0.0 and (now - last_w) < _SOUNDNESS_ALERT_COOLDOWN_SEC:
                        return
                    if wake_harness_overseer(cfg, h_name, reason="workers_revived"):
                        last_revive_wake[h_name] = round(now, 2)

                rt = pool_runtime_status(cfg)
                for p_entry in rt.get("pools") or []:
                    if not isinstance(p_entry, dict):
                        continue
                    p_name = str(p_entry.get("name") or "").strip().lower()
                    harness = str(p_entry.get("harness") or "").strip().lower()
                    if not p_name or harness not in CLI_DISPATCH_HARNESSES:
                        continue
                    if p_entry.get("paused") or p_entry.get("cooling_down"):
                        continue
                    if not p_entry.get("binary_available", False):
                        continue
                    w_entries = [we for we in (p_entry.get("workers") or []) if isinstance(we, dict)]
                    auth_wait_entry = auth_waiting_pools.get(p_name)
                    auth_since_ep = _finite_float((auth_wait_entry or {}).get("since_epoch"), 0.0, min_value=0.0)
                    for we in w_entries:
                        r_wid = str(we.get("worker") or "").strip().lower()
                        r_key = f"{p_name}:{r_wid}"
                        if we.get("running"):
                            suppressed_workers.pop(r_key, None)
                            r_hist = restarts_map.get(r_key)
                            if r_hist and (now - r_hist[-1]) >= 300.0:
                                restarts_map.pop(r_key, None)
                            # Manual restart after auth wait clears non-codex auth_waiting_pools.
                            if auth_wait_entry and auth_since_ep > 0.0:
                                if _parse_iso_epoch(we.get("started_at")) > auth_since_ep + 1.0:
                                    auth_waiting_pools.pop(p_name, None)
                                    auth_wait_entry = None
                            # Recycle idle Claude workers latched onto a downgraded refusal-fallback model.
                            if (
                                harness == "claude-code"
                                and str(we.get("model_source") or "").strip().lower() == "live"
                                and _is_downgraded_fallback_model(
                                    str(we.get("configured_model") or ""),
                                    str(we.get("detected_model") or ""),
                                )
                                and locks_by_worker is not None
                                and not locks_by_worker.get(r_wid)
                                and r_wid not in active_slot_workers
                            ):
                                fb_hist = fallback_recycles.get(r_key, [])
                                if len(fb_hist) < 3 and (not fb_hist or (now - fb_hist[-1]) >= 600.0):
                                    try:
                                        stop_fb = stop_pool_workers(cfg, p_name, workers={r_wid}, timeout_sec=5.0)
                                        if int(stop_fb.get("stopped_count") or 0) > 0:
                                            start_fb = start_pool_workers(cfg, p_name, workers={r_wid})
                                            fallback_recycles.setdefault(r_key, []).append(round(now, 2))
                                            log_event(
                                                cfg,
                                                "hygiene",
                                                "worker_model_fallback_recycled",
                                                touch_hb=False,
                                                pool=p_name,
                                                target_worker=r_wid,
                                                configured_model=str(we.get("configured_model") or ""),
                                                detected_model=str(we.get("detected_model") or ""),
                                                restarted=bool(start_fb.get("ok")),
                                            )
                                    except Exception as exc:
                                        _record_tick_error(tick_errors, warnings, f"model_fallback_recycle:{p_name}:{r_wid}", exc)
                    dead_workers = [
                        we for we in w_entries if not we.get("running") and not we.get("cooling_down")
                    ]
                    if not dead_workers:
                        auth_waiting_pools.pop(p_name, None)
                    if p_name in auth_waiting_pools and harness not in auth_refreshed_harnesses:
                        continue

                    pool_cd_expired = p_name in expired_cd_pools
                    dead_with_cd_expired = any(
                        str(we.get("worker") or "").strip().lower() in expired_cd_workers
                        for we in dead_workers
                    )
                    should_revive = bool(dead_workers) and (
                        pool_cd_expired
                        or dead_with_cd_expired
                        or harness in auth_refreshed_harnesses
                        or p_name in auth_cleared_pools
                        or int(p_entry.get("running_count") or 0) > 0
                        or any(bool(we.get("stale")) for we in dead_workers)
                    )
                    quota_hit_found = False
                    auth_wait_found = False
                    refused_workers: set[str] = set()
                    clean_or_idle_workers: set[str] = set()
                    stale_pre_switch_auth_workers: set[str] = set()
                    if should_revive:
                        if harness not in auth_refreshed_harnesses:
                            for we in dead_workers:
                                wid = str(we.get("worker") or "").strip().lower()
                                rkey = f"{p_name}:{wid}"
                                rec_obj: dict[str, Any] | None = None
                                rec_raw = str(we.get("record_path") or "").strip()
                                if rec_raw:
                                    rec_obj = _read_json_dict(Path(rec_raw))
                                identity = _worker_record_identity(we, rec_obj)
                                w_cd_expired = pool_cd_expired or (wid in expired_cd_workers)
                                prev_sup = suppressed_workers.get(rkey)
                                expired_same_identity_refusal = (
                                    isinstance(prev_sup, dict)
                                    and str(prev_sup.get("identity") or "") == identity
                                    and str(prev_sup.get("reason") or "") == "safety_refusal"
                                    and not _is_worker_suppressed(suppressed_workers, p_name, wid, identity, now=now)
                                )
                                if not w_cd_expired and _is_worker_suppressed(suppressed_workers, p_name, wid, identity, now=now):
                                    clean_or_idle_workers.add(wid)
                                    continue
                                recorded_rc: int | None = None
                                for rc_key in ("exit_code", "last_rc", "returncode"):
                                    rv = we.get(rc_key)
                                    if isinstance(rv, int) and not isinstance(rv, bool):
                                        recorded_rc = rv
                                        break
                                if recorded_rc is None and isinstance(rec_obj, dict):
                                    for rc_key in ("exit_code", "last_rc", "returncode"):
                                        rv = rec_obj.get(rc_key)
                                        if isinstance(rv, int) and not isinstance(rv, bool):
                                            recorded_rc = rv
                                            break
                                if not bool(we.get("stale")) and rec_obj is None and recorded_rc is None:
                                    # Cleanly stopped / never launched in this run; keep stopped unless explicitly resuming.
                                    if not (
                                        w_cd_expired
                                        or harness in auth_refreshed_harnesses
                                        or p_name in auth_cleared_pools
                                    ):
                                        if wid:
                                            clean_or_idle_workers.add(wid)
                                    continue
                                if recorded_rc == 0:
                                    lp_rc0_raw = str(we.get("log_path") or "").strip()
                                    if lp_rc0_raw:
                                        lp_rc0 = Path(lp_rc0_raw)
                                        if not is_link_or_junction(lp_rc0) and lp_rc0.is_file():
                                            try:
                                                rc0_st = lp_rc0.stat()
                                                with lp_rc0.open("rb") as fh0:
                                                    if rc0_st.st_size > _DEAD_WORKER_TAIL_BYTES:
                                                        fh0.seek(rc0_st.st_size - _DEAD_WORKER_TAIL_BYTES)
                                                    rc0_tail = _strip_ansi(
                                                        fh0.read(_DEAD_WORKER_TAIL_BYTES).decode("utf-8", errors="replace")
                                                    )
                                            except OSError:
                                                rc0_tail = ""
                                            if rc0_tail and detect_idle_no_supply_exit(rc0_tail):
                                                rem_idle0 = idle_exit_backoff_remaining_sec(cfg, lp_rc0, now=now, worker=wid)
                                                if rem_idle0 > 0.0:
                                                    suppressed_workers[rkey] = {
                                                        "identity": identity,
                                                        "reason": "idle_no_supply",
                                                        "retry_after_epoch": round(now + rem_idle0, 2),
                                                        "recorded_epoch": round(now, 2),
                                                    }
                                                    clean_or_idle_workers.add(wid)
                                    continue
                                lp_raw = str(we.get("log_path") or "").strip()
                                if not lp_raw:
                                    continue
                                lp = Path(lp_raw)
                                if is_link_or_junction(lp) or not lp.is_file():
                                    continue
                                inspect_rc = recorded_rc if recorded_rc is not None else 1
                                try:
                                    lp_st = lp.stat()
                                    with lp.open("rb") as fh:
                                        sz = lp_st.st_size
                                        if sz > _DEAD_WORKER_TAIL_BYTES:
                                            fh.seek(sz - _DEAD_WORKER_TAIL_BYTES)
                                        tail_txt = fh.read(_DEAD_WORKER_TAIL_BYTES).decode("utf-8", errors="replace")
                                except OSError:
                                    continue
                                clean_tail = _strip_ansi(tail_txt)
                                # 1. Auth errors
                                auth_err = detect_auth_error(inspect_rc, clean_tail)
                                if auth_err:
                                    if harness == "codex":
                                        if codex_global_auth_changed(cfg)[0]:
                                            continue
                                        codex_sync_ep = _codex_auth_sync_epoch(fleet_codex_home_dir(cfg))
                                        if codex_sync_ep > 0.0:
                                            log_mtime = float(lp_st.st_mtime)
                                            exited_ep = _parse_iso_epoch((rec_obj or {}).get("exited_at") or we.get("exited_at"))
                                            if exited_ep <= 0.0:
                                                raw_exited_ns = (rec_obj or {}).get("exited_ns")
                                                if isinstance(raw_exited_ns, int) and not isinstance(raw_exited_ns, bool) and raw_exited_ns > 0:
                                                    exited_ep = float(raw_exited_ns) / 1_000_000_000.0
                                            if log_mtime < codex_sync_ep and (exited_ep <= 0.0 or exited_ep < codex_sync_ep):
                                                if wid:
                                                    stale_pre_switch_auth_workers.add(wid)
                                                continue
                                    prev_wait = auth_waiting_pools.get(p_name) or {}
                                    auth_waiting_pools[p_name] = {
                                        "harness": harness,
                                        "reason": auth_err,
                                        "failed_sha": codex_auth_sha if harness == "codex" else "",
                                        "since_epoch": prev_wait.get("since_epoch", round(now, 2)),
                                    }
                                    auth_wait_found = True
                                    break
                                # 2. Explicit 429 / quota errors BEFORE safety refusal or idle prose.
                                quota_reason = detect_quota_hit(inspect_rc, clean_tail)
                                if quota_reason:
                                    enforce_quota_policy(
                                        cfg,
                                        p_name,
                                        worker=str(we.get("worker") or ""),
                                        reason=quota_reason,
                                        stop_workers=True,
                                    )
                                    quota_hit_found = True
                                    break
                                # 3. Structured API safety refusals BEFORE prose idle detection.
                                safety_refusal = detect_api_safety_refusal(inspect_rc, tail_txt)
                                if safety_refusal:
                                    if expired_same_identity_refusal:
                                        # Backoff elapsed for this already-handled refusal session; allow revival.
                                        continue
                                    if wid:
                                        refused_workers.add(wid)
                                    sid = _safety_refusal_session_id(p_name, wid, we, rec_obj, clean_tail, safety_refusal)
                                    if sid in emitted_refusal_sessions:
                                        roll_n = len(restarts_map.get(rkey, []))
                                        dup_backoff = (
                                            max(60.0, _worker_restart_backoff_sec(roll_n + 1))
                                            if roll_n >= 5
                                            else min(120.0, max(30.0, 30.0 * (2 ** min(roll_n, 2))))
                                        )
                                        suppressed_workers[rkey] = {
                                            "identity": identity,
                                            "reason": "safety_refusal",
                                            "retry_after_epoch": round(now + dup_backoff, 2),
                                            "session_id": sid,
                                            "recorded_epoch": round(now, 2),
                                        }
                                        continue
                                    emitted_refusal_sessions[sid] = round(now, 2)
                                    rec_pid_val = we.get("pid") if isinstance(we.get("pid"), int) and not isinstance(we.get("pid"), bool) else (rec_obj or {}).get("pid")
                                    session_pid = rec_pid_val if isinstance(rec_pid_val, int) and not isinstance(rec_pid_val, bool) and rec_pid_val > 0 else 0
                                    raw_started_ns = we.get("started_ns") if isinstance(we.get("started_ns"), int) and not isinstance(we.get("started_ns"), bool) else (rec_obj or {}).get("started_ns")
                                    raw_started_at = str(we.get("started_at") or (rec_obj or {}).get("started_at") or "").strip()
                                    started_ep = _parse_iso_epoch(raw_started_at)
                                    if isinstance(raw_started_ns, int) and not isinstance(raw_started_ns, bool) and raw_started_ns > 0:
                                        spawned_ns: int | None = raw_started_ns
                                    elif started_ep > 0.0:
                                        if "." in raw_started_at:
                                            spawned_ns = int(round(started_ep * 1_000_000_000))
                                        else:
                                            # Round whole-second ISO timestamps up to end-of-second so earlier sub-second locks never collide.
                                            spawned_ns = int(started_ep) * 1_000_000_000 + 999_999_999
                                    else:
                                        spawned_ns = None
                                    raw_exited_ns = (rec_obj or {}).get("exited_ns")
                                    exited_ep = _parse_iso_epoch((rec_obj or {}).get("exited_at"))
                                    detected_ns = (
                                        raw_exited_ns
                                        if isinstance(raw_exited_ns, int) and not isinstance(raw_exited_ns, bool) and raw_exited_ns > 0
                                        else (int(lp_st.st_mtime_ns) if getattr(lp_st, "st_mtime_ns", 0) > 0 else None)
                                    )
                                    is_startup_crash: bool | None = (
                                        True
                                        if (started_ep > 0.0 and exited_ep > 0.0 and (exited_ep - started_ep) < 2.0)
                                        else None
                                    )
                                    raw_model = (rec_obj or {}).get("model") or we.get("model")
                                    w_model = str(raw_model).strip() if isinstance(raw_model, str) and raw_model.strip() else cfg.worker_model(wid)
                                    refusal_res = handle_worker_api_safety_refusal(
                                        cfg,
                                        worker=wid,
                                        pool=p_name,
                                        harness=harness,
                                        model=w_model,
                                        tail_text=tail_txt,
                                        session_id=sid,
                                        exit_code=inspect_rc,
                                        spawned_ns=spawned_ns,
                                        worker_pid=(session_pid or None),
                                        detected_ns=detected_ns,
                                        is_startup_crash=is_startup_crash,
                                    )
                                    roll_n = len(restarts_map.get(rkey, []))
                                    if refusal_res.get("released") or refusal_res.get("recorded"):
                                        refusal_backoff = 30.0
                                    elif roll_n >= 5:
                                        refusal_backoff = max(60.0, _worker_restart_backoff_sec(roll_n + 1))
                                    else:
                                        refusal_backoff = min(120.0, max(30.0, 30.0 * (2 ** min(roll_n, 2))))
                                    suppressed_workers[rkey] = {
                                        "identity": identity,
                                        "reason": "safety_refusal",
                                        "retry_after_epoch": round(now + refusal_backoff, 2),
                                        "session_id": sid,
                                        "recorded_epoch": round(now, 2),
                                    }
                                    if refusal_res.get("error"):
                                        _record_tick_error(
                                            tick_errors,
                                            warnings,
                                            f"safety_trigger_handle:{p_name}:{wid}",
                                            str(refusal_res["error"]),
                                        )
                                    log_event(
                                        cfg,
                                        "hygiene",
                                        "safety_trigger_incident",
                                        touch_hb=False,
                                        pool=p_name,
                                        target_worker=wid,
                                        harness=harness,
                                        model=w_model,
                                        trigger_type=safety_refusal["trigger_type"],
                                        targets=refusal_res.get("released") or [],
                                        recorded=bool(refusal_res.get("recorded")),
                                        rule_key=str(refusal_res.get("rule_key") or ""),
                                        session_id=sid,
                                    )
                                    continue
                                # 4. Prose idle-no-supply detection last
                                if detect_idle_no_supply_exit(clean_tail):
                                    rem_idle = idle_exit_backoff_remaining_sec(cfg, lp, now=now, worker=wid)
                                    if rem_idle > 0.0:
                                        suppressed_workers[rkey] = {
                                            "identity": identity,
                                            "reason": "idle_no_supply",
                                            "retry_after_epoch": round(now + rem_idle, 2),
                                            "recorded_epoch": round(now, 2),
                                        }
                                        clean_or_idle_workers.add(wid)
                                        continue
                        if auth_wait_found or quota_hit_found:
                            continue

                        eligible: list[str] = []
                        for we in dead_workers:
                            wid = str(we.get("worker") or "").strip().lower()
                            if not wid or wid in refused_workers or wid in clean_or_idle_workers:
                                continue
                            w_cd_expired = pool_cd_expired or (wid in expired_cd_workers)
                            if (
                                harness not in auth_refreshed_harnesses
                                and not w_cd_expired
                                and p_name not in auth_cleared_pools
                                and wid not in stale_pre_switch_auth_workers
                            ):
                                lp_raw = str(we.get("log_path") or "").strip()
                                if lp_raw:
                                    rem_idle = idle_exit_backoff_remaining_sec(cfg, Path(lp_raw), now=now, worker=wid)
                                    if rem_idle > 0.0:
                                        rec_raw = str(we.get("record_path") or "").strip()
                                        rec_obj = _read_json_dict(Path(rec_raw)) if rec_raw else None
                                        suppressed_workers[f"{p_name}:{wid}"] = {
                                            "identity": _worker_record_identity(we, rec_obj),
                                            "reason": "idle_no_supply",
                                            "retry_after_epoch": round(now + rem_idle, 2),
                                            "recorded_epoch": round(now, 2),
                                        }
                                        continue
                            rkey = f"{p_name}:{wid}"
                            hist = restarts_map.get(rkey, [])
                            backoff_sec = _worker_restart_backoff_sec(len(hist))
                            if len(hist) >= 3 and hist and (now - hist[-1]) < backoff_sec:
                                try:
                                    from .dev_telemetry import record_dev_anomaly

                                    record_dev_anomaly(
                                        cfg,
                                        kind="worker_crash_loop",
                                        source="hygiene",
                                        severity="error",
                                        summary=(
                                            f"Solver '{wid}' in pool '{p_name}' crashed {len(hist)}x in 30m; "
                                            f"backing off {int(backoff_sec)}s before auto-retry."
                                        ),
                                        metrics={
                                            "pool": p_name,
                                            "worker": wid,
                                            "restarts_30m": len(hist),
                                            "backoff_sec": int(backoff_sec),
                                        },
                                        dedup_key=f"worker_crash_loop:{p_name}:{wid}",
                                        cooldown_sec=600.0,
                                    )
                                except Exception:
                                    pass
                                continue
                            if hist and (now - hist[-1]) < backoff_sec:
                                continue
                            eligible.append(wid)

                        if eligible and remaining_wakes > 0:
                            to_start = eligible[:remaining_wakes]
                            try:
                                sres = start_pool_workers(cfg, p_name, workers=set(to_start))
                                workers_out = sres.get("workers") if isinstance(sres, dict) else None
                                restarted_ids = [
                                    str(wr.get("worker") or "").strip().lower()
                                    for wr in (workers_out or [])
                                    if isinstance(wr, dict) and wr.get("status") == "started"
                                ]
                                already_running_ids = {
                                    str(wr.get("worker") or "").strip().lower()
                                    for wr in (workers_out or [])
                                    if isinstance(wr, dict) and wr.get("status") == "already_running"
                                }
                                if not restarted_ids and isinstance(sres, dict) and sres.get("ok") and not already_running_ids:
                                    restarted_ids = list(to_start)
                                remaining_wakes = max(0, remaining_wakes - len(restarted_ids))
                                restarted_set = set(restarted_ids)
                                for wid in restarted_ids:
                                    rkey = f"{p_name}:{wid}"
                                    restarts_map.setdefault(rkey, []).append(round(now, 2))
                                    restarts_map[rkey] = restarts_map[rkey][-12:]
                                    suppressed_workers.pop(rkey, None)
                                # Record failure timestamps for workers that failed to start so fast-wake backs off.
                                for wid in to_start:
                                    if wid in restarted_set or wid in already_running_ids:
                                        continue
                                    rkey = f"{p_name}:{wid}"
                                    restarts_map.setdefault(rkey, []).append(round(now, 2))
                                    restarts_map[rkey] = restarts_map[rkey][-12:]
                                if restarted_ids:
                                    auth_waiting_pools.pop(p_name, None)
                                    auto_resumed_pools.append(p_name)
                                    # Always use non-auth reason to avoid back-to-back cooldown wipe.
                                    _maybe_wake_revive_overseer(harness)
                                    log_event(
                                        cfg,
                                        "hygiene",
                                        "worker_auto_restarted",
                                        touch_hb=False,
                                        pool=p_name,
                                        workers=restarted_ids,
                                    )
                            except Exception as exc:
                                for wid in to_start:
                                    rkey = f"{p_name}:{wid}"
                                    restarts_map.setdefault(rkey, []).append(round(now, 2))
                                    restarts_map[rkey] = restarts_map[rkey][-12:]
                                _record_tick_error(tick_errors, warnings, f"worker_auto_restart:{p_name}", exc)

                    # Recycle provably hung running CLI workers (all liveness signals stale >= 10m)
                    for we in w_entries:
                        if remaining_wakes <= 0:
                            break
                        if not we.get("running") or we.get("cooling_down"):
                            continue
                        wid = str(we.get("worker") or "").strip().lower()
                        if not wid:
                            continue
                        silent_sec = _worker_hung_silent_sec(
                            cfg,
                            we,
                            now=now,
                            active_slot_workers=active_slot_workers,
                            locks_by_worker=(locks_by_worker or {}),
                        )
                        if silent_sec is None:
                            continue
                        rkey = f"{p_name}:{wid}"
                        hist = restarts_map.get(rkey, [])
                        if hist and (now - hist[-1]) < _worker_restart_backoff_sec(len(hist)):
                            continue
                        try:
                            stop_res = stop_pool_workers(cfg, p_name, workers={wid}, timeout_sec=5.0)
                            if int(stop_res.get("stopped_count") or 0) > 0:
                                sres = start_pool_workers(cfg, p_name, workers={wid})
                                started_ok = bool(sres.get("ok")) and (
                                    not isinstance(sres.get("workers"), list)
                                    or any(
                                        isinstance(wr, dict)
                                        and str(wr.get("worker") or "").strip().lower() == wid
                                        and wr.get("status") == "started"
                                        for wr in sres["workers"]
                                    )
                                )
                                if started_ok:
                                    remaining_wakes = max(0, remaining_wakes - 1)
                                    restarts_map.setdefault(rkey, []).append(round(now, 2))
                                    restarts_map[rkey] = restarts_map[rkey][-12:]
                                    suppressed_workers.pop(rkey, None)
                                    auto_recycled_hung_workers.append(wid)
                                    recycled_pools.add(p_name)
                                    log_event(
                                        cfg,
                                        "hygiene",
                                        "worker_auto_recycled_hung",
                                        touch_hb=False,
                                        pool=p_name,
                                        target_worker=wid,
                                        silent_min=round(silent_sec / 60.0, 1),
                                    )
                                else:
                                    restarts_map.setdefault(rkey, []).append(round(now, 2))
                                    restarts_map[rkey] = restarts_map[rkey][-12:]
                        except Exception as exc:
                            restarts_map.setdefault(rkey, []).append(round(now, 2))
                            restarts_map[rkey] = restarts_map[rkey][-12:]
                            _record_tick_error(tick_errors, warnings, f"worker_auto_recycle:{p_name}:{wid}", exc)

                try:
                    for ov in ov_rt.get("overseers") or []:
                        if not isinstance(ov, dict):
                            continue
                        if str(ov.get("mode") or "") != "cli_dispatch":
                            continue
                        if ov.get("running") or not ov.get("stale"):
                            continue
                        if not ov.get("binary_available", False):
                            continue
                        ov_h = str(ov.get("harness") or "").strip().lower()
                        if not ov_h:
                            continue
                        okey = f"overseer:{ov_h}"
                        ohist = restarts_map.get(okey, [])
                        if ohist and (now - ohist[-1]) < _worker_restart_backoff_sec(len(ohist)):
                            continue
                        ores = start_harness_overseer(cfg, harness=ov_h)
                        if ores.get("ok"):
                            restarts_map.setdefault(okey, []).append(round(now, 2))
                            auto_restarted_overseers.append(ov_h)
                            log_event(
                                cfg,
                                "hygiene",
                                "overseer_auto_restarted",
                                touch_hb=False,
                                harness=ov_h,
                            )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "overseer_auto_restart", exc)

                try:
                    from .daemon_ctl import (
                        daemon_status as _ref_daemon_status,
                        up_fleet as _ref_up_fleet,
                    )

                    ref_dstat = _ref_daemon_status(cfg)
                    ref_daemons = [d for d in (ref_dstat.get("daemons") or []) if isinstance(d, dict)]
                    ref_entry = next((d for d in ref_daemons if str(d.get("name") or "").strip().lower() == "refresher"), None)
                    other_running = any(
                        bool(d.get("running"))
                        for d in ref_daemons
                        if str(d.get("name") or "").strip().lower() not in ("refresher", "hygiene")
                    )
                    last_ref_restart = _finite_float(st.get("last_refresher_restart_epoch"), 0.0, min_value=0.0)
                    if (
                        ref_entry is not None
                        and not ref_entry.get("running")
                        and other_running
                        and (last_ref_restart <= 0.0 or (now - last_ref_restart) >= 60.0)
                    ):
                        st["last_refresher_restart_epoch"] = round(now, 2)
                        _ref_up_fleet(cfg, only="refresher", startup_wait_sec=0.5)
                        log_event(
                            cfg,
                            "hygiene",
                            "refresher_auto_restarted",
                            touch_hb=False,
                        )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "refresher_auto_restart", exc)

                try:
                    if any(h in CLI_DISPATCH_HARNESSES for h in cfg.active_harnesses()):
                        from .daemon_ctl import (
                            ensure_shared_mcp_daemon,
                            list_managed_daemon_records,
                            mcp_endpoint_path,
                            read_live_shared_mcp_endpoint,
                        )

                        has_live_cli_rec = any(
                            rec.get("running")
                            and rec.get("category") in ("pool", "overseer")
                            and str(rec.get("harness") or "").strip().lower() in CLI_DISPATCH_HARNESSES
                            for rec in list_managed_daemon_records(cfg, include_core=False)
                        )
                        mcp_rec_exists = (cfg.paths.daemons_dir / "mcp.json").is_file() or mcp_endpoint_path(cfg).is_file()
                        if has_live_cli_rec or mcp_rec_exists:
                            if read_live_shared_mcp_endpoint(cfg, probe_health=True) is None:
                                m_ep = ensure_shared_mcp_daemon(cfg)
                                if m_ep is not None:
                                    log_event(
                                        cfg,
                                        "hygiene",
                                        "mcp_auto_restarted",
                                        touch_hb=False,
                                        pid=m_ep.get("pid"),
                                        port=m_ep.get("port"),
                                    )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "mcp_auto_restart", exc)

                if bool(hyg.get("orphan_guard_enabled", True)):
                    try:
                        from .daemon_ctl import list_managed_daemon_records as _list_recs

                        if any(
                            rec.get("running") and rec.get("category") == "pool"
                            for rec in _list_recs(cfg, include_core=False, include_overseers=False)
                        ):
                            _reap_runaway_solver_scratch_procs(cfg, max_cpu_sec=60.0, state=st, now=now)
                    except Exception as exc:
                        _record_tick_error(tick_errors, warnings, "scratch_hog_reap", exc)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "cooldowns_prune", exc)

        cleaned_batch_locks: list[str] = []
        last_prune_pre = _finite_float(st.get("last_prune_epoch"), 0.0, min_value=0.0)
        run_slow_maint = bool(force_all or (now - last_prune_pre) >= _MAINTENANCE_INTERVAL_SEC)
        cleaned_git_locks: list[str] = []
        interrupted_recovery: dict[str, Any] = {}
        # Single-pass git + batch lock cleanup guarded by prov_live, send_live, and (for git) slots_live.
        if not prov_live and not send_live:
            try:
                cleaned_batch_locks = _clean_stranded_submitter_batch_locks(cfg, stale_sec=_STALE_LOCK_CLEAN_SEC)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "batch_locks_cleanup", exc)
            try:
                if not is_unc_or_network_path(cfg.paths.oma_root) and not is_link_or_junction(cfg.paths.oma_root) and cfg.paths.oma_root.is_dir():
                    for rel in clean_idle_batch_locks(cfg, cfg.paths.oma_root, stale_sec=_STALE_LOCK_CLEAN_SEC):
                        lbl_norm = f"open-math-agents/{rel}"
                        if lbl_norm not in cleaned_batch_locks:
                            cleaned_batch_locks.append(lbl_norm)
                if not slots_live:
                    from .lean_ops import checkout_sync_lock_path

                    git_repos: list[tuple[str, Path]] = []
                    seen_git_roots: set[Path] = set()
                    git_cands: list[tuple[str, Path]] = [("open-math-agents", cfg.paths.oma_root)] + [
                        (sn, cfg.paths.submitter_oma(sn)) for sn in cfg.submitter_names
                    ]
                    if cfg.paths.workers_dir.is_dir() and not is_link_or_junction(cfg.paths.workers_dir):
                        for child in sorted(cfg.paths.workers_dir.glob("submitter*")):
                            if not is_link_or_junction(child) and child.is_dir():
                                git_cands.append((child.name, child / "open-math-agents"))
                    for g_label, g_cand in git_cands:
                        if is_unc_or_network_path(g_cand) or is_link_or_junction(g_cand) or not g_cand.is_dir():
                            continue
                        try:
                            g_res = g_cand.resolve()
                        except OSError:
                            continue
                        if g_res not in seen_git_roots:
                            seen_git_roots.add(g_res)
                            git_repos.append((g_label, g_cand))
                    for g_label, g_repo in git_repos:
                        with file_lock(checkout_sync_lock_path(cfg, g_repo), timeout_sec=0.0, nonblocking=True) as got:
                            if not got:
                                continue
                            for rel in clean_stale_git_locks(g_repo, boundary_root=cfg.paths.root, stale_sec=_STALE_LOCK_CLEAN_SEC):
                                cleaned_git_locks.append(f"{g_label}:{rel}")
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "git_locks_cleanup", exc)
        if not prov_live and not send_live and not slots_live:
            if run_slow_maint:
                try:
                    if cfg.config_path.is_file():
                        params = inspect.signature(auto_heal_workspace).parameters
                        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                        supports_allow_network = "allow_network" in params or has_varkw
                        if supports_allow_network:
                            heal_kwargs: dict[str, Any] = {"allow_network": False}
                            if "skip_git_locks" in params or has_varkw:
                                heal_kwargs["skip_git_locks"] = True
                            healed_list = auto_heal_workspace(cfg, **heal_kwargs)
                            if healed_list:
                                interrupted_recovery = {"healed": len(healed_list), "items": healed_list[:5]}
                        else:
                            interrupted_recovery = {"skipped": True, "reason": "allow_network_unsupported"}
                    else:
                        rec_rep = recover_interrupted_workspace(
                            cfg,
                            repair_corrupt_config=False,
                            include_broken_repos=False,
                        )
                        if rec_rep.get("cleaned") or rec_rep.get("fixed"):
                            interrupted_recovery = {
                                "cleaned": len(rec_rep.get("cleaned") or []),
                                "fixed": len(rec_rep.get("fixed") or []),
                            }
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "auto_heal", exc)
        else:
            skip_reasons: list[str] = []
            if prov_live:
                skip_reasons.append("provision_lock_live")
            if send_live:
                skip_reasons.append("send_lock_live")
            if slots_live:
                skip_reasons.append("compile_slots_live")
            interrupted_recovery = {"skipped": True, "reason": ",".join(skip_reasons)}

        # Step 3: External blocker recovery monitoring (throttled via probe_interval_sec)
        if halt.get("blocked_external"):
            try:
                blocker_recovery = check_external_blocker_recovery(cfg, state=st)
                if blocker_recovery.get("probe_error"):
                    _record_tick_error(
                        tick_errors,
                        warnings,
                        "blocker_probe",
                        str(blocker_recovery["probe_error"]),
                        is_warning=str(blocker_recovery["probe_error"]).startswith("untrusted_workspace"),
                    )
                for pub_err in blocker_recovery.get("publish_errors") or []:
                    _record_tick_error(tick_errors, warnings, "blocker_publish", str(pub_err))
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "blocker_recovery", exc)
                blocker_recovery = {
                    "active": True,
                    "signals": [],
                    "published": [],
                    "error": _redact_text(str(exc))[:200],
                }
        else:
            st.pop("blocker_flag_mtime_ns", None)
            st.pop("blocker_notified", None)
            st.pop("last_probe_epoch", None)
            blocker_recovery = {"active": False, "signals": [], "published": []}

        # Step 4: Live race check (skipped while paused or externally blocked)
        race_interval = _hygiene_bounded_float(hyg, "race_check_interval_sec")
        last_race = _finite_float(st.get("last_race_check_epoch"), 0.0, min_value=0.0)
        race_summary: dict[str, Any] = {"ran": False}
        if not is_halted and (force_all or (now - last_race) >= race_interval):
            try:
                rc_rep = overseer.run_race_check(
                    cfg,
                    auto_nudge=bool(hyg.get("auto_nudge_races", True)),
                    **_actor_kwargs(overseer.run_race_check, "hygiene"),
                )
                race_summary = {
                    "ran": True,
                    "active_locks": int(rc_rep.get("active_locks", 0)),
                    "raced": len(rc_rep.get("raced", [])),
                    "unverified": len(rc_rep.get("unverified", [])),
                    "api_ok": bool(rc_rep.get("api_ok", True)),
                }
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "race_check", exc)
                race_summary = {"ran": True, "error": _redact_text(str(exc))[:200]}
            st["last_race_check_epoch"] = now

        # Step 5: Incremental mtime/size/config-cached soundness check (nudges suppressed while halted)
        spot_interval = _hygiene_bounded_float(hyg, "spot_check_interval_sec")
        last_spot = _finite_float(st.get("last_spot_check_epoch"), 0.0, min_value=0.0)
        soundness_alerts: list[dict[str, Any]] = []
        soundness_checked = 0
        if force_all or (now - last_spot) >= spot_interval:
            try:
                spot_res = _run_incremental_soundness_check(
                    cfg,
                    state=st,
                    auto_nudge=bool(hyg.get("auto_nudge_soundness", True)) and not is_halted,
                    force_all=force_all,
                    now=now,
                )
                soundness_alerts = list(spot_res.get("alerts", []))
                soundness_checked = int(spot_res.get("checked", 0))
                spot_errs = list(spot_res.get("errors") or [])
                if spot_errs:
                    _record_tick_error(tick_errors, warnings, "soundness_check", "; ".join(spot_errs[:3]))
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "soundness_check", exc)
            st["last_spot_check_epoch"] = now

        # Step 6: Scoped worker orphan & runaway-RSS guard (skipped while halted or provisioning)
        orphan_enabled = bool(hyg.get("orphan_guard_enabled", True))
        last_orphan = _finite_float(st.get("last_orphan_guard_epoch"), 0.0, min_value=0.0)
        orphan_guard: dict[str, Any] = {
            "ran": False,
            "enabled": orphan_enabled,
            "enforce": orphan_enabled and not (is_halted or prov_live),
            "flagged": [],
            "reaped": [],
        }
        if orphan_enabled and (force_all or (now - last_orphan) >= _ORPHAN_GUARD_INTERVAL_SEC):
            orphan_skip_reasons: list[str] = []
            if is_halted:
                orphan_skip_reasons.append("halted")
            if prov_live:
                orphan_skip_reasons.append("provision_lock_live")
            if orphan_skip_reasons:
                orphan_guard = {
                    "ran": False,
                    "enabled": True,
                    "enforce": False,
                    "skipped": True,
                    "reason": ",".join(orphan_skip_reasons),
                    "flagged": [],
                    "reaped": [],
                }
            else:
                try:
                    orphan_guard = sweep_worker_orphans(cfg, enforce=True)
                    orphan_guard["enabled"] = True
                    if orphan_guard.get("error"):
                        _record_tick_error(tick_errors, warnings, "orphan_guard", str(orphan_guard["error"]))
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "orphan_guard", exc)
                    orphan_guard = {
                        "ran": True,
                        "enabled": True,
                        "enforce": True,
                        "flagged": [],
                        "reaped": [],
                        "error": _redact_text(str(exc))[:200],
                    }
                st["last_orphan_guard_epoch"] = now

        # Step 7: Periodic maintenance (every 1800s or force_all; skipped during halt/provision/send/compile)
        last_prune = _finite_float(st.get("last_prune_epoch"), 0.0, min_value=0.0)
        maintenance: dict[str, Any] = {"ran": False}
        maint_due = bool(force_all or (now - last_prune) >= _MAINTENANCE_INTERVAL_SEC)
        if maint_due:
            maint_skip_reasons: list[str] = []
            if is_halted:
                maint_skip_reasons.append("halted")
            if prov_live:
                maint_skip_reasons.append("provision_lock_live")
            if send_live:
                maint_skip_reasons.append("send_lock_live")
            if slots_live:
                maint_skip_reasons.append("compile_slots_live")
            if maint_skip_reasons:
                maintenance = {"ran": False, "skipped": True, "reason": ",".join(maint_skip_reasons)}
            else:
                scratch_hours = _hygiene_bounded_float(hyg, "scratch_prune_hours")
                artifact_hours = _hygiene_bounded_float(hyg, "artifact_prune_hours")
                maint_out: dict[str, Any] = {"ran": True}
                try:
                    maint_out["scratch"] = overseer.prune_scratch(
                        cfg,
                        older_than_hours=scratch_hours,
                        **_actor_kwargs(overseer.prune_scratch, "hygiene"),
                    )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_scratch", exc)
                    maint_out["scratch_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["artifacts"] = overseer.prune_merged_artifacts(
                        cfg,
                        older_than_hours=artifact_hours,
                        **_actor_kwargs(overseer.prune_merged_artifacts, "hygiene"),
                    )
                    if maint_out["artifacts"].get("warning"):
                        _record_tick_error(
                            tick_errors,
                            warnings,
                            "maintenance_artifacts",
                            str(maint_out["artifacts"]["warning"]),
                            is_warning=True,
                        )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_artifacts", exc)
                    maint_out["artifacts_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["verify_cache"] = _prune_verify_cache(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_verify_cache", exc)
                    maint_out["verify_cache_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["done_index_backfilled"] = _backfill_recent_done_index(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_done_index_backfill", exc)
                    maint_out["done_index_backfill_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["inbox_acked_pruned"] = _prune_acked_inbox_files(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_inbox_acked", exc)
                    maint_out["inbox_acked_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["raced_cache_dropped"] = claims.compact_raced_cache(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_raced_cache", exc)
                    maint_out["raced_cache_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["skip_targets_compacted"] = claims.compact_skip_targets(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_skip_targets", exc)
                    maint_out["skip_targets_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["attempt_notes_compacted"] = claims.compact_attempt_notes(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_attempt_notes", exc)
                    maint_out["attempt_notes_error"] = _redact_text(str(exc))[:200]
                try:
                    from . import safety_triggers as _st_mod

                    compact_st = getattr(_st_mod, "compact_safety_triggers", None)
                    if callable(compact_st):
                        maint_out["safety_triggers_compacted"] = compact_st(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_safety_triggers", exc)
                    maint_out["safety_triggers_error"] = _redact_text(str(exc))[:200]
                try:
                    prune_wedges = getattr(wedge, "prune_closed_wedges", None)
                    if callable(prune_wedges):
                        maint_out["closed_wedges_pruned"] = prune_wedges(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_wedges_prune", exc)
                    maint_out["wedges_prune_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["armada_bus_compacted"] = compact_armada_bus(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_armada_bus", exc)
                    maint_out["armada_bus_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["events_rotated"] = rotate_events_if_needed(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_events_rotate", exc)
                    maint_out["events_rotate_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["stale_aux_locks_swept"] = _sweep_stale_claim_aux_locks(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_aux_locks", exc)
                    maint_out["aux_locks_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["worktrees"] = _clean_unclaimed_solver_worktrees(
                        cfg,
                        active_claim_workers=(set(locks_by_worker.keys()) if locks_by_worker is not None else None),
                        active_compile_workers=set(active_slot_workers),
                    )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_worktrees", exc)
                    maint_out["worktrees_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["batch_quarantined"] = _quarantine_stale_batch_queue_rows(
                        cfg,
                        max_age_hours=_BATCH_QUEUE_MAINT_MAX_AGE_HOURS,
                    )
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_batch_quarantine", exc)
                    maint_out["batch_quarantine_error"] = _redact_text(str(exc))[:200]
                try:
                    maint_out["stale_rescues_pruned"] = rescue.prune_stale_rescues(
                        cfg,
                        max_age_hours=36.0,
                        defect_only=True,
                    )
                    maint_out["rescue_cap_evicted"] = rescue.enforce_rescue_cap(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_stale_rescues", exc)
                    maint_out["stale_rescues_error"] = _redact_text(str(exc))[:200]
                try:
                    # Unified log rotation covers hygiene.log and daemon logs under `.rotate.lock`.
                    maint_out["daemon_logs_rotated"] = _rotate_daemon_logs_if_needed(cfg)
                    maint_out["log_rotated"] = "hygiene.log" in maint_out["daemon_logs_rotated"]
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_daemon_logs_rotate", exc)
                    maint_out["daemon_logs_rotate_error"] = _redact_text(str(exc))[:200]
                try:
                    from .harnesses.codex_home import maintain_fleet_codex_home

                    maint_out["codex_home"] = maintain_fleet_codex_home(cfg)
                except Exception as exc:
                    _record_tick_error(tick_errors, warnings, "maintenance_codex_home", exc)
                    maint_out["codex_home_error"] = _redact_text(str(exc))[:200]
                # Evict deleted files / removed worker keys from last_soundness_alert.
                try:
                    la_map = st.get("last_soundness_alert")
                    if isinstance(la_map, dict):
                        valid_workers = set(cfg.worker_names)
                        for akey in list(la_map.keys()):
                            if ":" not in akey:
                                la_map.pop(akey, None)
                                continue
                            aw, arel = akey.split(":", 1)
                            if aw not in valid_workers or not (cfg.paths.worker_oma(aw) / arel).is_file():
                                la_map.pop(akey, None)
                except Exception:
                    pass
                maintenance = maint_out
                st["last_prune_epoch"] = now

        wedge_triggers: dict[str, Any] = {
            "gridlock_triggered": False,
            "gridlock_pools": [],
            "nominated_targets": [],
        }
        wedge_rt: dict[str, Any] | None = None
        fresh_rt_for_audit: dict[str, Any] | None = rt
        try:
            if not is_halted and not prov_live:
                # Reuse Step-2 pool_runtime_status unless workers were restarted/recycled.
                if fresh_rt_for_audit is None or auto_resumed_pools or recycled_pools:
                    from .harnesses.dispatch import pool_runtime_status

                    fresh_rt_for_audit = pool_runtime_status(cfg)
                if isinstance(fresh_rt_for_audit, dict):
                    resumed_pools = {str(p).strip().lower() for p in auto_resumed_pools if str(p).strip()} | recycled_pools
                    wedge_rt = dict(fresh_rt_for_audit)
                    filtered_pools: list[dict[str, Any]] = []
                    for pe in fresh_rt_for_audit.get("pools") or []:
                        if not isinstance(pe, dict):
                            continue
                        pn = str(pe.get("name") or "").strip().lower()
                        pmode = str(pe.get("mode") or "").strip().lower()
                        if pn in auth_waiting_pools or pn in resumed_pools:
                            continue
                        if pmode == "cli_dispatch":
                            if not bool(pe.get("binary_available", False)):
                                continue
                            # Filter out suppressed dead workers so they never trigger spurious gridlock.
                            pe_copy = dict(pe)
                            kept_workers: list[dict[str, Any]] = []
                            for we in pe.get("workers") or []:
                                if not isinstance(we, dict):
                                    continue
                                wid = str(we.get("worker") or "").strip().lower()
                                rkey = f"{pn}:{wid}"
                                if not we.get("running") and we.get("stale"):
                                    rec_raw = str(we.get("record_path") or "").strip()
                                    rec_obj = _read_json_dict(Path(rec_raw)) if rec_raw else None
                                    ident = _worker_record_identity(we, rec_obj)
                                    if _is_worker_suppressed(suppressed_workers, pn, wid, ident, now=now):
                                        continue
                                    rhist = restarts_map.get(rkey, [])
                                    if len(rhist) >= 3 and rhist and (now - rhist[-1]) < _worker_restart_backoff_sec(len(rhist)):
                                        continue
                                    lp_raw = str(we.get("log_path") or "").strip()
                                    if lp_raw:
                                        try:
                                            from .harnesses.dispatch import idle_exit_backoff_remaining_sec as _idle_rem

                                            if _idle_rem(cfg, Path(lp_raw), now=now, worker=wid) > 0.0:
                                                continue
                                        except Exception:
                                            pass
                                kept_workers.append(we)
                            # Never flag unstarted or cleanly stopped CLI pools as gridlocked.
                            has_active_or_unsuppressed_stale = any(
                                bool(we.get("running")) or bool(we.get("stale"))
                                for we in kept_workers
                            )
                            if not has_active_or_unsuppressed_stale:
                                continue
                            pe_copy["workers"] = kept_workers
                            filtered_pools.append(pe_copy)
                        else:
                            # Keep mcp_attached pools visible in wedge_triggers.
                            filtered_pools.append(pe)
                    wedge_rt["pools"] = filtered_pools
            wedge_triggers = wedge.detect_wedge_triggers(cfg, pool_status=wedge_rt)
            nominated_list = [n for n in (wedge_triggers.get("nominated_targets") or []) if isinstance(n, dict)]
            nominated_pids = {str(n.get("problem_id") or "").strip().lower() for n in nominated_list if str(n.get("problem_id") or "").strip()}
            if not is_halted and not prov_live and wedge_triggers.get("gridlock_triggered") and nominated_list:
                # Scope open-cycle suppression to non-stale matching targets.
                recon_grace_sec = float(getattr(wedge, "RECON_BUDGET_SEC", 600)) + float(getattr(wedge, "WEDGE_STALE_OPEN_GRACE_SEC", 300.0))
                active_open_pids = {
                    str(w.get("problem_id") or "").strip().lower()
                    for w in wedge.list_active_wedges(cfg)
                    if isinstance(w, dict)
                    and not w.get("cycle_closed")
                    and (now - _finite_float(w.get("latest_ts_epoch"), 0.0, min_value=0.0)) < recon_grace_sec
                }
                all_nominated_covered = bool(nominated_pids) and nominated_pids.issubset(active_open_pids)
                if not all_nominated_covered:
                    from .harnesses.dispatch import wake_harness_overseer

                    bin_by_pool = {
                        str(pe.get("name") or "").strip().lower(): bool(pe.get("binary_available", False))
                        for pe in ((fresh_rt_for_audit or {}).get("pools") or [])
                        if isinstance(pe, dict)
                    }
                    raw_wakes = st.get("wedge_gridlock_wakes")
                    wedge_wakes: dict[str, float] = {}
                    if isinstance(raw_wakes, dict):
                        for wk, wv in raw_wakes.items():
                            if isinstance(wk, str):
                                fv = _finite_float(wv, 0.0, min_value=0.0)
                                if fv > 0.0:
                                    wedge_wakes[wk] = fv
                    woken_harnesses: set[str] = set()
                    for gp in wedge_triggers.get("gridlock_pools") or []:
                        if len(woken_harnesses) >= _MAX_WORKERS_WAKE_PER_TICK:
                            break
                        if not isinstance(gp, dict):
                            continue
                        g_pool = str(gp.get("pool") or gp.get("name") or "").strip().lower()
                        g_harness = str(gp.get("harness") or "").strip().lower()
                        # Gate ONLY CLI wake calls on binary_available.
                        if g_pool and not bin_by_pool.get(g_pool, False):
                            continue
                        if not g_harness or g_harness in woken_harnesses:
                            continue
                        last_wake = wedge_wakes.get(g_harness, 0.0)
                        if last_wake > 0.0 and (now - last_wake) < _SOUNDNESS_ALERT_COOLDOWN_SEC:
                            continue
                        if wake_harness_overseer(cfg, g_harness, reason="wedge_gridlock"):
                            wedge_wakes[g_harness] = round(now, 2)
                            woken_harnesses.add(g_harness)
                    st["wedge_gridlock_wakes"] = wedge_wakes
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "wedge_triggers", exc, is_warning=True)

        # Persist dedup/interval state before potentially slow audit or exit
        _save_persisted_state(cfg, st, tick_errors=tick_errors, warnings=warnings)

        # Step 8: Run full audit (updates overseer_state.json) and atomically write hygiene_snapshot.json
        audit_kwargs: dict[str, Any] = {"read_only": False}
        try:
            audit_params = inspect.signature(overseer.run_audit).parameters
            audit_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in audit_params.values())
            if ("wedge_triggers" in audit_params or audit_varkw) and wedge_triggers:
                audit_kwargs["wedge_triggers"] = wedge_triggers
            if ("pool_status" in audit_params or audit_varkw) and fresh_rt_for_audit is not None:
                audit_kwargs["pool_status"] = fresh_rt_for_audit
        except (TypeError, ValueError):
            pass
        try:
            audit_report = overseer.run_audit(cfg, **audit_kwargs)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "audit", exc)
            audit_report = {"window_minutes": 20, "halt": halt}
        audit_halt = audit_report.get("halt") if isinstance(audit_report.get("halt"), dict) else halt
        tick_epoch = round(time.time(), 2)
        elastic_submitters: dict[str, Any] = {}
        try:
            elastic_submitters = _reconcile_elastic_submitters(
                cfg,
                now=now,
                halt=audit_halt,
                prov_live=prov_live,
            )
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "elastic_submitters", exc)

        stranded_submitters_flushed: list[str] = []
        try:
            stranded_submitters_flushed = _drain_stranded_offline_submitters(
                cfg,
                now=now,
                halt=audit_halt,
                prov_live=prov_live,
                state=st,
            )
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "stranded_submitters_flush", exc)

        auto_bounced_submitters: list[dict[str, Any]] = []
        try:
            auto_bounced_submitters = _recover_wedged_submitters(
                cfg,
                now=now,
                halt=audit_halt,
                prov_live=prov_live,
                state=st,
            )
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "wedged_submitters", exc)

        auto_tier_routing: dict[str, Any] = {}
        try:
            auto_tier_routing = _reconcile_auto_tier_routing(
                cfg,
                now=now,
                halt=audit_halt,
                audit_report=audit_report,
                state=st,
            )
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "auto_tier_routing", exc)

        claim_shopping_nudged: list[str] = []
        try:
            claim_shopping_nudged = _nudge_claim_shopping_workers(
                cfg,
                audit_report=audit_report,
                now=now,
                state=st,
                halt=audit_halt,
            )
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "claim_shopping_nudge", exc)

        # Spawn stateless Blind Step-Back Critic asynchronously when due (never blocks hygiene tick).
        step_back_critic_spawned = False
        try:
            if not (
                audit_halt.get("paused")
                or audit_halt.get("project_paused")
                or audit_halt.get("blocked_external")
            ):
                from . import step_back_critic

                if step_back_critic.should_spawn_critic(cfg, now=now):
                    py_exe = resolve_console_python()
                    critic_cmd = [
                        py_exe,
                        "-X",
                        "utf8",
                        "-m",
                        "lts_fleet",
                        "--config",
                        str(cfg.config_path),
                        "overseer",
                        "step-back-critic",
                    ]
                    cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)
                    critic_log_path = cfg.paths.daemon_logs_dir / "step_back_critic.log"
                    log_fh = None
                    try:
                        if not is_link_or_junction(critic_log_path):
                            mode = "w" if (critic_log_path.is_file() and critic_log_path.stat().st_size > 1_048_576) else "a"
                            log_fh = critic_log_path.open(mode, encoding="utf-8", errors="replace")
                            log_fh.write(f"\n=== step-back-critic spawn @ {utc_now_iso()} ===\n")
                            log_fh.flush()
                        subprocess.Popen(
                            critic_cmd,
                            stdin=subprocess.DEVNULL,
                            stdout=(log_fh if log_fh is not None else subprocess.DEVNULL),
                            stderr=(subprocess.STDOUT if log_fh is not None else subprocess.DEVNULL),
                            cwd=str(cfg.paths.root),
                            **hidden_subprocess_kwargs(),
                        )
                    finally:
                        if log_fh is not None:
                            log_fh.close()
                    step_back_critic_spawned = True
                    log_event(cfg, "hygiene", "step_back_critic_spawned", touch_hb=False)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "step_back_critic_spawn", exc)

        # Persist cooldown/dedup updates produced by post-audit maintenance steps.
        _save_persisted_state(cfg, st, tick_errors=tick_errors, warnings=warnings)

        tick_ts = utc_now_iso()
        cfg_version = _config_version_hash(cfg)
        cfg_mtime_ns = _config_mtime_ns(cfg)
        be_provider = (
            str(
                (cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}).get("provider")
                or "local"
            )
            .strip()
            .lower()
            or "local"
        )
        halt_dig = _halt_digest(audit_halt)
        cd_dig = _cooldowns_digest(cfg)

        snapshot = dict(audit_report)
        snapshot["ts_epoch"] = tick_epoch
        snapshot["window_minutes"] = int(audit_report.get("window_minutes", 20))
        snapshot["config_version"] = cfg_version
        snapshot["config_mtime_ns"] = cfg_mtime_ns
        snapshot["backend_provider"] = be_provider
        snapshot["halt_digest"] = halt_dig
        snapshot["cooldowns_digest"] = cd_dig
        snapshot["hygiene"] = {
            "tick_ts": tick_ts,
            "ts_epoch": tick_epoch,
            "config_version": cfg_version,
            "config_mtime_ns": cfg_mtime_ns,
            "backend_provider": be_provider,
            "halt_digest": halt_dig,
            "cooldowns_digest": cd_dig,
            "pid": os.getpid(),
            "halt": audit_halt,
            "reaped_locks": reaped_locks,
            "reaped_leases": reaped_leases,
            "cleaned_batch_locks": cleaned_batch_locks,
            "cleaned_git_locks": cleaned_git_locks,
            "expired_cooldowns": expired_cooldowns,
            "auth_waiting_pools": auth_waiting_pools,
            "suppressed_workers": sorted(suppressed_workers.keys()),
            **({"auto_recycled_hung_workers": auto_recycled_hung_workers} if auto_recycled_hung_workers else {}),
            **({"interrupted_recovery": interrupted_recovery} if interrupted_recovery else {}),
            **({"elastic_submitters": elastic_submitters} if elastic_submitters else {}),
            **({"stranded_submitters_flushed": stranded_submitters_flushed} if stranded_submitters_flushed else {}),
            **({"auto_bounced_submitters": auto_bounced_submitters} if auto_bounced_submitters else {}),
            **({"step_back_critic_spawned": True} if step_back_critic_spawned else {}),
            **({"auto_tier_routing": auto_tier_routing} if auto_tier_routing else {}),
            "race_check": race_summary,
            "soundness_checked": soundness_checked,
            "soundness_alerts": soundness_alerts,
            "orphan_guard": orphan_guard,
            "blocker_recovery": blocker_recovery,
            "wedge_triggers": wedge_triggers,
            "maintenance": maintenance,
            "tick_errors": tick_errors,
            "errors": [{"step": k, "error": v} for k, v in tick_errors.items()],
            "warnings": warnings,
        }

        try:
            from .dev_telemetry import collect_dev_health

            # Avoid false permanent REFRESHER_STUCK errors when refresher PID is dead.
            ref_dead_stuck = False
            ref_hb = _read_json_dict(cfg.paths.heartbeats_dir / "refresher.json")
            if isinstance(ref_hb, dict):
                r_pid = ref_hb.get("pid")
                r_started = ref_hb.get("refresh_started_epoch")
                r_fin = ref_hb.get("ts_epoch")
                if (
                    isinstance(r_started, (int, float))
                    and not isinstance(r_started, bool)
                    and (not isinstance(r_fin, (int, float)) or isinstance(r_fin, bool) or float(r_started) > float(r_fin))
                    and isinstance(r_pid, int)
                    and not isinstance(r_pid, bool)
                    and r_pid > 0
                    and not lock_owner_is_alive(ref_hb)
                ):
                    ref_dead_stuck = True
            dh = collect_dev_health(cfg, live_check=False, record_findings=not ref_dead_stuck)
            raw_findings = [f for f in (dh.get("findings") or []) if isinstance(f, dict)]
            if ref_dead_stuck:
                raw_findings = [f for f in raw_findings if f.get("kind") != "REFRESHER_STUCK"]
            snapshot["dev_health"] = {
                "status": "ok" if (ref_dead_stuck and not raw_findings) else dh.get("status", "unknown"),
                "finding_count": len(raw_findings) if ref_dead_stuck else int(dh.get("finding_count", 0)),
                "top_findings": [
                    {
                        "severity": f.get("severity"),
                        "kind": f.get("kind"),
                        "source": f.get("source"),
                        "summary": f.get("summary"),
                    }
                    for f in raw_findings[:5]
                ],
            }
        except Exception:
            pass

        try:
            cp_cfg = cfg.cargo_pack_config
            if cp_cfg.get("auto_update"):
                from .cargo_pack import auto_update_cargo_pack_if_due

                snapshot["last_cargo_auto_update"] = auto_update_cargo_pack_if_due(
                    cfg.paths.root,
                    cfg=cp_cfg,
                )
        except Exception as exc:
            snapshot["last_cargo_auto_update"] = {
                "checked": False,
                "updated": False,
                "error": _redact_text(str(exc))[:200],
            }

        _trim_snapshot_for_size(snapshot)
        snapshot = redact_mapping(snapshot)
        snap_path = cfg.paths.hygiene_snapshot_file
        if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(snap_path):
            raise OSError(f"Refusing to write hygiene snapshot through symlink/junction: {snap_path}")
        _write_ephemeral_text(snap_path, json.dumps(snapshot, separators=(",", ":"), allow_nan=False) + "\n")
        st.pop("_fast_wake_cache", None)
        return snapshot
    finally:
        if acquired_lock_path is not None:
            _release_hygiene_singleton_lock(acquired_lock_path, acquired_lock_token)


_HYGIENE_LOCK_INOS_LOCK = threading.Lock()
_HYGIENE_LOCK_INOS: dict[tuple[str, str], int | None] = {}


def _hygiene_lock_is_stale(lock_p: Path) -> bool:
    meta = _read_json_dict(lock_p)
    if meta is not None:
        raw_pid = meta.get("pid")
        if not isinstance(raw_pid, bool) and raw_pid:
            return not lock_owner_is_alive(meta)
    try:
        return (time.time() - lock_p.stat().st_mtime) > 15.0
    except OSError:
        return False


def _acquire_hygiene_singleton_lock(cfg: FleetConfig) -> tuple[Path | None, str]:
    """Acquire atomic PID-verified singleton lock `claims/heartbeats/hygiene.lock`."""
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(cfg.paths.heartbeats_dir):
        return None, f"Refusing to use symlink/junction lock directory: {cfg.paths.heartbeats_dir}"
    lock_p = cfg.paths.heartbeats_dir / "hygiene.lock"
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(lock_p):
        return None, f"Refusing to use symlink/junction lock file: {lock_p}"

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
        fd = acquire_reapable_lock(
            lock_p,
            payload=payload,
            is_stale_fn=_hygiene_lock_is_stale,
            timeout_sec=0.0,
        )
    except ValueError as exc:
        return None, str(exc)

    if fd is None:
        meta = _read_json_dict(lock_p)
        if meta is not None and lock_owner_is_alive(meta):
            return None, f"Hygiene daemon is already running (pid={meta.get('pid')})."
        return None, "Hygiene daemon lock held concurrently."

    lock_ino: int | None = None
    try:
        try:
            lock_ino = os.fstat(fd).st_ino
        except OSError:
            lock_ino = None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    with _HYGIENE_LOCK_INOS_LOCK:
        _HYGIENE_LOCK_INOS[(str(lock_p), token)] = lock_ino
    return lock_p, token


def _release_hygiene_singleton_lock(
    lock_p: Path | None,
    token: str,
    *,
    expected_ino: int | None = None,
) -> None:
    if lock_p is None or not token:
        return
    key = (str(lock_p), token)
    with _HYGIENE_LOCK_INOS_LOCK:
        stored_ino = _HYGIENE_LOCK_INOS.pop(key, None)
    use_ino = expected_ino if expected_ino is not None else stored_ino
    release_reapable_lock(
        lock_p,
        expected_token=token,
        expected_ino=use_ino,
        owner_pid=os.getpid(),
    )


def _codex_synced_auth_sha(codex_home_dir: Path) -> str:
    """Return `source_sha256` from `.codex_fleet/.auth_sync_meta.json` iff `.codex_fleet/auth.json` exists."""
    if is_link_or_junction(codex_home_dir):
        return ""
    auth_file = codex_home_dir / "auth.json"
    meta_file = codex_home_dir / ".auth_sync_meta.json"
    if is_link_or_junction(auth_file) or not auth_file.is_file():
        return ""
    meta = _read_json_dict(meta_file)
    if not isinstance(meta, dict):
        return ""
    return str(meta.get("source_sha256") or "").strip()


def _codex_auth_sync_epoch(codex_home_dir: Path) -> float:
    """Return epoch timestamp of `.codex_fleet/.auth_sync_meta.json` iff `.codex_fleet/auth.json` exists."""
    if is_link_or_junction(codex_home_dir):
        return 0.0
    auth_file = codex_home_dir / "auth.json"
    meta_file = codex_home_dir / ".auth_sync_meta.json"
    if (
        is_link_or_junction(auth_file)
        or not auth_file.is_file()
        or is_link_or_junction(meta_file)
        or not meta_file.is_file()
    ):
        return 0.0
    meta = _read_json_dict(meta_file)
    if isinstance(meta, dict):
        se = _finite_float(meta.get("synced_epoch"), 0.0, min_value=0.0)
        if se > 0.0:
            return se
        sa_raw = meta.get("synced_at")
        sa_num = _finite_float(sa_raw, 0.0, min_value=0.0)
        if sa_num > 0.0:
            return sa_num
        sa_iso = _parse_iso_epoch(sa_raw)
        if sa_iso > 0.0:
            return sa_iso
    try:
        return float(meta_file.stat().st_mtime)
    except OSError:
        return 0.0


def _cached_cli_binary_available(harness: str, resolver: Any, *, now_mono: float) -> bool:
    """TTL-cached CLI binary probe keyed by `(harness, PATH)`; bypassed if `resolver` is patched."""
    if (
        getattr(resolver, "__module__", "") != "lts_fleet.harnesses.dispatch"
        or getattr(resolver, "__name__", "") != "_resolve_cli_binary"
    ):
        return bool(resolver(harness))
    key = (harness, os.environ.get("PATH", ""))
    with _CLI_BIN_CACHE_LOCK:
        hit = _CLI_BIN_CACHE.get(key)
        if hit is not None and (now_mono - hit[0]) < _CLI_BIN_CACHE_TTL_SEC:
            return hit[1]
    avail = bool(resolver(harness))
    with _CLI_BIN_CACHE_LOCK:
        if len(_CLI_BIN_CACHE) >= 32:
            _CLI_BIN_CACHE.clear()
        _CLI_BIN_CACHE[key] = (now_mono, avail)
    return avail


def _dir_entries_mtime_sig(directory: Path, *, prefix: str = "", suffix: str = "") -> tuple[Any, ...]:
    """Return a cheap `os.scandir` mtime/size signature for `directory` without reading file contents."""
    if is_link_or_junction(directory):
        return ("link",)
    try:
        dst = os.lstat(directory)
    except OSError:
        return ("missing",)
    if not stat.S_ISDIR(dst.st_mode):
        return ("notdir",)
    items: list[tuple[str, int, int]] = []
    try:
        with os.scandir(directory) as it:
            for entry in it:
                name = entry.name
                if prefix and not name.startswith(prefix):
                    continue
                if suffix and not name.endswith(suffix):
                    continue
                try:
                    est = entry.stat(follow_symlinks=False)
                    items.append((name, int(est.st_mtime_ns), int(est.st_size)))
                except OSError:
                    items.append((name, -1, -1))
    except OSError:
        return ("err",)
    items.sort()
    return (int(dst.st_mtime_ns), tuple(items))


def _file_mtime_sig(path: Path) -> tuple[Any, ...]:
    if is_link_or_junction(path):
        return ("link",)
    try:
        st = os.lstat(path)
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return ("missing",)


def _hygiene_fast_wake_needed(cfg: FleetConfig, state: dict[str, Any]) -> bool:
    """Zero-subprocess check for auth switches or newly exited pool workers needing quick recovery."""
    if (
        cfg.paths.paused_flag.is_file()
        or cfg.paths.project_paused_flag.is_file()
        or cfg.paths.blocked_external_flag.is_file()
    ):
        return False
    now = time.time()
    now_mono = time.monotonic()
    auth_waiting = state.get("auth_waiting_pools") if isinstance(state.get("auth_waiting_pools"), dict) else {}
    suppressed = state.get("suppressed_workers") if isinstance(state.get("suppressed_workers"), dict) else {}
    try:
        if "codex" in cfg.active_harnesses():
            from .harnesses.codex_home import codex_global_auth_changed, fleet_codex_home_dir

            codex_home_dir = fleet_codex_home_dir(cfg)
            codex_initialized = (
                (codex_home_dir / ".auth_sync_meta.json").is_file()
                or (codex_home_dir / "auth.json").is_file()
                or any(
                    isinstance(v, dict) and str(v.get("harness") or "").strip().lower() == "codex"
                    for v in auth_waiting.values()
                )
            )
            if codex_initialized:
                changed, cur_sha = codex_global_auth_changed(cfg)
                if changed:
                    sync_fail = state.get("codex_auth_sync_failed")
                    fail_sha = str(sync_fail.get("src_sha") or "") if isinstance(sync_fail, dict) else ""
                    fail_until = _finite_float(sync_fail.get("retry_after_epoch"), 0.0, min_value=0.0) if isinstance(sync_fail, dict) else 0.0
                    if not (cur_sha and fail_sha == cur_sha and now < fail_until):
                        state.pop("_fast_wake_cache", None)
                        return True
                synced_sha = _codex_synced_auth_sha(codex_home_dir)
                if synced_sha:
                    for aw_entry in auth_waiting.values():
                        if (
                            isinstance(aw_entry, dict)
                            and str(aw_entry.get("harness") or "").strip().lower() == "codex"
                            and synced_sha != str(aw_entry.get("failed_sha") or "").strip()
                        ):
                            state.pop("_fast_wake_cache", None)
                            return True
                    last_handled_map = _normalize_auth_sha_map(state.get("last_handled_auth_sha"))
                    if synced_sha != last_handled_map.get("codex"):
                        last_synced_map = _normalize_auth_sha_map(state.get("last_synced_auth_sha"))
                        if last_synced_map.get("codex") == synced_sha:
                            state.pop("_fast_wake_cache", None)
                            return True
                        disk_st = _read_json_dict(_hygiene_state_path(cfg))
                        if (
                            isinstance(disk_st, dict)
                            and _normalize_auth_sha_map(disk_st.get("last_synced_auth_sha")).get("codex") == synced_sha
                        ):
                            state.pop("_fast_wake_cache", None)
                            return True
    except Exception:
        pass
    try:
        d_dir = cfg.paths.daemons_dir
        if d_dir.is_dir() and not is_link_or_junction(d_dir):
            from .harnesses.dispatch import CLI_DISPATCH_HARNESSES, _resolve_cli_binary

            restarts = state.get("worker_auto_restarts") if isinstance(state.get("worker_auto_restarts"), dict) else {}
            cd_dir = cfg.paths.cooldowns_dir
            fs_sig = (
                _dir_entries_mtime_sig(d_dir, prefix="pool_", suffix=".json"),
                _dir_entries_mtime_sig(cd_dir, suffix=".json"),
                _file_mtime_sig(cfg.paths.pool_state_file),
                _config_mtime_ns(cfg),
                tuple(
                    (str(p.get("name") or "").strip().lower(), str(p.get("harness") or "").strip().lower())
                    for p in cfg.pools
                    if isinstance(p, dict)
                ),
                tuple(sorted(auth_waiting.keys())),
                tuple(
                    sorted(
                        (k, len(v), _finite_float(v[-1], 0.0, min_value=0.0) if v else 0.0)
                        for k, v in restarts.items()
                        if isinstance(k, str) and isinstance(v, list)
                    )
                ),
                tuple(
                    sorted(
                        (k, str(v.get("identity") or ""), _finite_float(v.get("retry_after_epoch"), 0.0, min_value=0.0))
                        for k, v in suppressed.items()
                        if isinstance(k, str) and isinstance(v, dict)
                    )
                ),
            )
            cached = state.get("_fast_wake_cache")
            if isinstance(cached, tuple) and len(cached) == 4:
                c_sig, c_next_wake, c_had_live, c_cached_at = cached
                if (
                    c_sig == fs_sig
                    and now >= c_cached_at
                    and (c_next_wake is None or now < c_next_wake)
                    and (not c_had_live or (now - c_cached_at) < 10.0)
                ):
                    return False

            pools_by_name: dict[str, dict[str, Any]] = {}
            for p_cfg in cfg.pools:
                if isinstance(p_cfg, dict):
                    pn = str(p_cfg.get("name") or "").strip().lower()
                    if pn:
                        pools_by_name[pn] = p_cfg
            pool_state_raw = _read_json_dict(cfg.paths.pool_state_file)
            paused_pools_raw = (
                pool_state_raw.get("paused_pools")
                if isinstance(pool_state_raw, dict) and isinstance(pool_state_raw.get("paused_pools"), dict)
                else {}
            )
            pool_state_corrupt = cfg.paths.pool_state_file.exists() and pool_state_raw is None
            earliest_retry: float | None = None
            had_live_workers = False

            def _note_retry(ep: float) -> None:
                nonlocal earliest_retry
                if ep > now and (earliest_retry is None or ep < earliest_retry):
                    earliest_retry = ep

            for rec_p in d_dir.glob("pool_*.json"):
                if is_link_or_junction(rec_p) or not rec_p.is_file():
                    continue
                meta = _read_json_dict(rec_p)
                if not meta:
                    continue
                if lock_owner_is_alive(meta):
                    had_live_workers = True
                    continue
                p_name = str(meta.get("pool") or "").strip().lower()
                wid = str(meta.get("worker") or "").strip().lower()
                if not p_name or not wid or p_name in auth_waiting:
                    continue
                # Skip removed pools, non-CLI harnesses, paused pools, and unavailable binaries.
                p_cfg = pools_by_name.get(p_name)
                if p_cfg is None:
                    continue
                harness = str(p_cfg.get("harness") or "").strip().lower()
                if harness not in CLI_DISPATCH_HARNESSES:
                    continue
                if pool_state_corrupt:
                    continue
                p_st = paused_pools_raw.get(p_name)
                if isinstance(p_st, dict) and p_st.get("paused", True):
                    continue
                if not _cached_cli_binary_available(harness, _resolve_cli_binary, now_mono=now_mono):
                    continue
                # Skip clean rc=0 exits, persisted safety refusals, and active idle backoffs.
                rec_rc = None
                for rc_key in ("exit_code", "last_rc", "returncode"):
                    rv = meta.get(rc_key)
                    if isinstance(rv, int) and not isinstance(rv, bool):
                        rec_rc = rv
                        break
                if rec_rc == 0:
                    continue
                ident = _worker_record_identity(meta, meta)
                if _is_worker_suppressed(suppressed, p_name, wid, ident, now=now):
                    sup_ent = suppressed.get(f"{p_name}:{wid}")
                    if isinstance(sup_ent, dict):
                        _note_retry(_finite_float(sup_ent.get("retry_after_epoch"), 0.0, min_value=0.0))
                    continue
                if cd_dir.is_dir():
                    cd_active = False
                    for cd_fp in (cd_dir / f"pool_{p_name}.json", cd_dir / f"worker_{wid}.json"):
                        cd_meta = _read_json_dict(cd_fp)
                        if isinstance(cd_meta, dict):
                            u_ep = _finite_float(cd_meta.get("until_epoch"), 0.0, min_value=0.0)
                            if u_ep > now:
                                _note_retry(u_ep)
                                cd_active = True
                                break
                    if cd_active:
                        continue
                rhist = restarts.get(f"{p_name}:{wid}")
                if isinstance(rhist, list):
                    recent = [
                        float(x)
                        for x in rhist
                        if isinstance(x, (int, float))
                        and not isinstance(x, bool)
                        and math.isfinite(x)
                        and float(x) >= now - 1800.0
                    ]
                    backoff_sec = _worker_restart_backoff_sec(len(recent))
                    if recent and (now - recent[-1]) < backoff_sec:
                        _note_retry(recent[-1] + backoff_sec)
                        continue
                state.pop("_fast_wake_cache", None)
                return True
            state["_fast_wake_cache"] = (fs_sig, earliest_retry, had_live_workers, now)
    except Exception:
        pass
    return False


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
    loop_lock_key = str(lock_path)
    try:
        loop_lock_key = str(lock_path.resolve())
    except OSError:
        pass
    _loop_lock_set().add(loop_lock_key)
    try:
        while not stop_event.is_set():
            if not once:
                try:
                    cfg.reload_if_changed()
                except Exception:
                    pass
                if should_stop_daemon(cfg, "hygiene"):
                    stop_event.set()
                    return 0
                if not bool(_hygiene_cfg(cfg).get("enabled", True)):
                    print(f"[{utc_now_iso()}] [hygiene] hygiene.enabled=false; exiting cleanly.", flush=True)
                    stop_event.set()
                    return 0
            had_error = False
            try:
                snap = run_hygiene_tick(cfg, state=state, force_all=bool(once))
                hyg_meta = snap.get("hygiene", {}) if isinstance(snap, dict) else {}
                err_count = len(hyg_meta.get("tick_errors") or {})
                err_suffix = f" errors={err_count}" if err_count else ""
                print(
                    f"[hygiene] {hyg_meta.get('tick_ts', utc_now_iso())} | "
                    f"reaped_locks={hyg_meta.get('reaped_locks', 0)} "
                    f"expired_cd={hyg_meta.get('expired_cooldowns', 0)} "
                    f"soundness_alerts={len(hyg_meta.get('soundness_alerts', []))} "
                    f"orphans_flagged={len((hyg_meta.get('orphan_guard') or {}).get('flagged', []))}"
                    f"{err_suffix}",
                    flush=True,
                )
            except KeyboardInterrupt:
                return 0
            except Exception as exc:
                had_error = True
                print(f"[hygiene] ERROR: {_redact_text(str(exc))}", file=sys.stderr, flush=True)

            if once:
                return 1 if had_error else 0

            cur_interval = (
                fixed_interval
                if fixed_interval is not None
                else _hygiene_bounded_float(_hygiene_cfg(cfg), "interval_sec")
            )
            tick_done_mono = time.monotonic()
            deadline = tick_done_mono + cur_interval
            last_fast_check = tick_done_mono
            while not stop_event.is_set():
                if should_stop_daemon(cfg, "hygiene"):
                    stop_event.set()
                    return 0
                now_mono = time.monotonic()
                remaining = deadline - now_mono
                if remaining <= 0.0:
                    break
                if (now_mono - tick_done_mono) >= 5.0 and (now_mono - last_fast_check) >= 2.0:
                    last_fast_check = now_mono
                    if _hygiene_fast_wake_needed(cfg, state):
                        break
                try:
                    stop_event.wait(timeout=min(0.5, remaining))
                except KeyboardInterrupt:
                    stop_event.set()
                    return 0
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        _loop_lock_set().discard(loop_lock_key)
        _release_hygiene_singleton_lock(lock_path, lock_token)
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
