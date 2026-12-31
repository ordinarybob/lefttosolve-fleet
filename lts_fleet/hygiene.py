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
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from . import claims, rescue
from .config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_MAX_PROOF_BYTES,
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_text,
    backend_uses_local_compute,
    clean_idle_batch_locks,
    cleanup_stale_git_and_batch_locks,
    derive_rss_cap_mb,
    file_lock,
    is_link_or_junction,
    is_workspace_trusted_for_plugins,
    redact_mapping,
    redact_text_secrets,
    release_reapable_lock,
    replace_with_retry,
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
_MAINTENANCE_INTERVAL_SEC = 900.0
_MAX_WORKERS_WAKE_PER_TICK = 3
_CORE_STATIC_LOCK_NAMES: frozenset[str] = frozenset(
    {
        "send.lock",
        "skip_targets.jsonl.lock",
        "events.jsonl.lock",
        "armada_bus.jsonl.lock",
        "raced_cache.jsonl.lock",
        ".refresh_root.lock",
        ".refresh_tree.lock",
        "hygiene.lock",
        "overseer_state.json.lock",
    }
)
_DEFAULT_PROBE_INTERVAL_SEC = 300.0
_DEFAULT_VERIFY_CACHE_TTL_SEC = 28800.0
_HUNG_WORKER_RECYCLE_SEC = 600.0
_MIN_HANDOFF_META_RETENTION_HOURS = 336.0
_MAX_HYGIENE_LOG_BYTES = 5 * 1024 * 1024
_HYGIENE_LOG_BACKUPS = 1
_HYGIENE_STATE_FILENAME = ".hygiene_state.json"
_EXTERNAL_BLOCKER_RECHECK_EVENT = "EXTERNAL_BLOCKER_RECHECK_DUE"
_AUTO_COMPILE_BLACKOUT_PREFIX = "AUTO_REMOTE_COMPILE_BLACKOUT:"
_PERSISTED_STATE_KEYS: tuple[str, ...] = (
    "last_race_check_epoch",
    "last_spot_check_epoch",
    "last_orphan_guard_epoch",
    "last_prune_epoch",
    "last_probe_epoch",
    "blocker_flag_mtime_ns",
    "blocker_notified",
    "spot_mtime_cache",
    "last_soundness_alert",
    "worker_auto_restarts",
    "auth_waiting_pools",
)
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|token|access[_-]?token|sig|signature|secret|auth|password|passwd)=)([^&#\s\"']+)"
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(\"?--(?:api[-_]?key|password|secret|access[-_]?token)\"?(?:=|[ \t]+))(?:\"[^\n\"]*\"|'[^\n']*'|[^\s\"',}\]]+)"
)
_WIN_DRIVE_BACKSLASH_RE = re.compile(r"[A-Za-z]:\\")
_PYTHON_VERSIONED_EXE_RE = re.compile(r"^pythonw?3(?:\.\d+)?(?:\.exe)?$")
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
    if is_link_or_junction(state_path):
        _record_tick_error(tick_errors, warnings, "state_load", f"state file is a symlink/junction: {state_path}")
        return {}
    if not state_path.is_file():
        return {}
    try:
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
        if key in ("blocker_notified", "spot_mtime_cache", "last_soundness_alert", "worker_auto_restarts", "auth_waiting_pools"):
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
    if is_link_or_junction(state_path):
        _record_tick_error(tick_errors, warnings, "state_save", f"state file is a symlink/junction: {state_path}")
        return
    payload: dict[str, Any] = {}
    for key in _PERSISTED_STATE_KEYS:
        if key in state:
            payload[key] = _sanitize_json_value(state[key])
    try:
        atomic_write_text(state_path, json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n")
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
    max_age_sec: float = 120.0,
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


def _is_allowed_worker_executable(token: str) -> bool:
    """Return True iff `token` names an allowlisted worker/compiler executable."""
    base = _normalized_exe_name(token)
    if not base:
        return False
    if base in _ALLOWED_WORKER_EXECUTABLES or _PYTHON_VERSIONED_EXE_RE.fullmatch(base):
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
    if stem in ("python", "python3", "pythonw") or _PYTHON_VERSIONED_EXE_RE.fullmatch(base):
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


def _os_descendant_pids(roots: set[int]) -> set[int]:
    """Query live OS parent-child map to capture freshly spawned descendants of `roots` before kill."""
    valid_roots = {p for p in roots if isinstance(p, int) and not isinstance(p, bool) and p > 0}
    if not valid_roots:
        return set()
    children: dict[int, list[int]] = {}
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
        except OSError:
            pass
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
        except Exception:
            pass
    elif sys.platform == "win32":
        ps_bin = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
        ps_cmd = (
            "$ErrorActionPreference='Stop'; "
            "@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId) | "
            "ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                [ps_bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode == 0 and (res.stdout or "").strip():
                parsed = json.loads(res.stdout)
                items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    try:
                        cp = int(item.get("ProcessId") or 0)
                        pp = int(item.get("ParentProcessId") or 0)
                        if cp > 0 and pp > 0 and cp != pp:
                            children.setdefault(pp, []).append(cp)
                    except (TypeError, ValueError):
                        continue
        except Exception:
            pass
    return _expand_descendant_pids(valid_roots, children)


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
        cmdline = parts[3].strip() if len(parts) >= 4 else ""
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "rss_mb": round(max(0, rss_kb) / 1024.0, 2),
                "cmdline": cmdline,
            }
        )
    return procs, ""


def _enumerate_processes_windows() -> tuple[list[dict[str, Any]], str]:
    ps_bin = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
    ps_cmd = (
        "$ErrorActionPreference='Stop'; "
        "@(Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,ParentProcessId,WorkingSetSize,"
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
        ws_raw = item.get("WorkingSetSize") or 0
        try:
            rss_mb = round(max(0.0, float(ws_raw)) / (1024.0 * 1024.0), 2)
        except (TypeError, ValueError):
            rss_mb = 0.0
        cmdline = re.sub(r"[\x00-\x1f]+", " ", str(item.get("CommandLine") or "")).strip()
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "rss_mb": rss_mb,
                "cmdline": cmdline,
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
                **hidden_subprocess_kwargs(),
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
    lean_mem_mb = compute_budget(cfg.aggressiveness, overrides=cfg.data.get("resources")).lean_memory_mb
    max_rss_mb = float(derive_rss_cap_mb(lean_mem_mb, verify=False))
    max_verify_rss_mb = float(derive_rss_cap_mb(lean_mem_mb, verify=True))
    resolved_workers, prefixes = _worker_boundary_prefixes(cfg)
    all_sub_prefixes = _submitter_boundary_prefixes(cfg, active_only=False)
    active_sub_prefixes = _submitter_boundary_prefixes(cfg, active_only=True)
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
    tree_roots = (
        _known_live_daemon_pids(cfg)
        | _known_live_compile_slot_pids(cfg)
        | _known_live_ticket_and_interactive_pids(cfg)
    )
    protected_pids = _expand_descendant_pids(tree_roots, children_by_ppid)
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
        tokens = _tokenize_cmdline(cmdline)
        if not tokens or not _is_allowed_worker_executable(tokens[0]):
            continue
        if not _tokens_match_workers_boundary(tokens, prefixes):
            continue

        in_any_sub = bool(all_sub_prefixes) and _tokens_match_workers_boundary(tokens, all_sub_prefixes)
        in_active_sub = bool(active_sub_prefixes) and _tokens_match_workers_boundary(tokens, active_sub_prefixes)

        matched_count += 1
        reasons: list[str] = []

        if sys.platform == "win32":
            is_orphan = not in_active_sub and (
                ppid <= 0 or (
                    ppid not in live_pids and not pid_is_alive(ppid, treat_permission_error_alive=True)
                )
            )
        else:
            is_orphan = ppid <= 1 or (
                ppid not in live_pids and not pid_is_alive(ppid, treat_permission_error_alive=True)
            )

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
            if "proc_start" in proc:
                captured_start = str(proc.get("proc_start") or "").strip()
            else:
                captured_start = process_start_id(pid).strip()
            # Re-verify PID is not protected (including freshly acquired locks/descendants) and proc_start matches
            fresh_roots = (
                _known_live_daemon_pids(cfg)
                | _known_live_compile_slot_pids(cfg)
                | _known_live_ticket_and_interactive_pids(cfg)
            )
            fresh_protected = _expand_descendant_pids(fresh_roots, children_by_ppid)
            if fresh_roots:
                fresh_protected |= _os_descendant_pids(fresh_roots)
            fresh_protected.add(own_pid)
            if own_ppid > 1:
                fresh_protected.add(own_ppid)
            if pid <= 1 or pid == os.getpid() or pid in fresh_protected:
                continue
            if not captured_start:
                continue
            cur_start = process_start_id(pid).strip()
            if not cur_start or cur_start != captured_start:
                continue
            if _terminate_verified_pid(pid, expected_start=captured_start):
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
        "error": "",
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
        elif not is_workspace_trusted_for_plugins(cfg.paths.root):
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


def _clean_stranded_submitter_batch_locks(cfg: FleetConfig) -> list[str]:
    """Remove dead-PID stranded `.oma/batch/{lock,send.lock}` directories in submitter checkouts."""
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
    for sub_oma in repos:
        if is_link_or_junction(sub_oma.parent):
            continue
        for rel in clean_idle_batch_locks(cfg, sub_oma, stale_sec=30.0):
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
    started_ep = _parse_iso_epoch(worker_entry.get("started_at"))
    if started_ep <= 0.0:
        return None
    up_age = now - started_ep
    if not math.isfinite(up_age) or up_age < threshold_sec:
        return None
    ages: list[float] = [up_age]

    lp_raw = str(worker_entry.get("log_path") or "").strip()
    if lp_raw:
        lp = Path(lp_raw)
        if not is_link_or_junction(lp) and lp.is_file():
            try:
                log_age = max(0.0, now - lp.stat().st_mtime)
                if log_age < threshold_sec:
                    return None
                ages.append(log_age)
            except OSError:
                return None

    hb_path = cfg.paths.heartbeats_dir / f"{wid}.json"
    if not is_link_or_junction(hb_path) and hb_path.is_file():
        try:
            hb_age = max(0.0, now - hb_path.stat().st_mtime)
            if hb_age < threshold_sec:
                return None
            ages.append(hb_age)
        except OSError:
            return None

    thresh_min = threshold_sec / 60.0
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


def _active_referenced_handoff_ids(cfg: FleetConfig) -> set[str]:
    refs: set[str] = set()
    claims_dir = cfg.paths.claims_dir
    if claims_dir.is_dir() and not is_link_or_junction(claims_dir):
        for lp in claims_dir.glob("*.lock"):
            if is_link_or_junction(lp):
                continue
            stem = lp.stem.strip()
            if stem:
                refs.add(stem)
    for d in (cfg.paths.handoff_pending, cfg.paths.handoff_processing):
        if is_link_or_junction(cfg.paths.handoff_dir) or is_link_or_junction(d) or not d.is_dir():
            continue
        for fp in d.iterdir():
            if is_link_or_junction(fp):
                continue
            for pid in claims.extract_handoff_problem_ids(fp):
                if pid:
                    refs.add(pid)
    return refs


def _record_done_index_ids(cfg: FleetConfig, problem_ids: list[str]) -> tuple[bool, int]:
    return claims.append_done_index_ids(cfg, problem_ids, timeout_sec=10.0)


def _prune_aged_handoff_records(cfg: FleetConfig, *, older_than_hours: float) -> dict[str, Any]:
    """Prune aged `handoff/{done,raced,failed}/` metadata/logs and `failed/*.lean` while preserving active IDs."""
    meta_hours = max(float(older_than_hours), _MIN_HANDOFF_META_RETENTION_HOURS)
    if is_link_or_junction(cfg.paths.handoff_dir) or not cfg.paths.handoff_dir.is_dir():
        return {"files": 0, "reclaimed_mb": 0.0, "older_than_hours": meta_hours, "indexed_ids": 0}

    cutoff = time.time() - meta_hours * 3600.0
    referenced_ids = _active_referenced_handoff_ids(cfg)

    done_candidates: list[tuple[Path, int]] = []
    other_candidates: list[tuple[Path, int]] = []
    done_ids: list[str] = []

    targets: tuple[tuple[Path, tuple[str, ...], bool], ...] = (
        (cfg.paths.handoff_done, (".json", ".log"), True),
        (cfg.paths.handoff_raced, (".json", ".log"), False),
        (cfg.paths.handoff_failed, (".json", ".log", ".lean"), False),
    )

    for folder, suffixes, is_done in targets:
        if is_link_or_junction(folder) or not folder.is_dir():
            continue
        for fp in sorted(folder.iterdir()):
            if is_link_or_junction(fp):
                continue
            if fp.suffix.lower() not in suffixes:
                continue
            try:
                st_info = fp.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st_info.st_mode) or st_info.st_mtime >= cutoff:
                continue
            pids = claims.extract_handoff_problem_ids(fp)
            if pids and any(pid in referenced_ids for pid in pids):
                continue
            if is_done and fp.suffix.lower() == ".json":
                done_candidates.append((fp, st_info.st_size))
                done_ids.extend(pids)
            else:
                other_candidates.append((fp, st_info.st_size))

    indexed_ok, added_count = _record_done_index_ids(cfg, done_ids)
    removed = 0
    reclaimed_bytes = 0

    for fp, sz in other_candidates:
        if is_link_or_junction(fp):
            continue
        try:
            fp.unlink(missing_ok=True)
            removed += 1
            reclaimed_bytes += sz
        except OSError:
            continue

    if indexed_ok:
        for fp, sz in done_candidates:
            if is_link_or_junction(fp):
                continue
            try:
                fp.unlink(missing_ok=True)
                removed += 1
                reclaimed_bytes += sz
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
                target="aged_handoff_records",
                files=removed,
                reclaimed_mb=reclaimed_mb,
                older_than_hours=meta_hours,
                indexed_ids=added_count,
            )
        except Exception as exc:
            print(f"[hygiene] WARN handoff_prune_log: {_redact_text(str(exc))[:160]}", file=sys.stderr, flush=True)
    result: dict[str, Any] = {
        "files": removed,
        "reclaimed_mb": reclaimed_mb,
        "older_than_hours": meta_hours,
        "indexed_ids": added_count,
    }
    if done_candidates and not indexed_ok:
        result["warning"] = "skipped_done_json_unlink_due_to_done_index_failure"
    return result


_MAX_DAEMON_LOG_BYTES = 10 * 1024 * 1024  # 10 MiB cap for live solver/overseer/daemon logs
_LIVE_LOG_KEEP_TAIL_BYTES = 256 * 1024  # Keep last 256 KiB live tail on session logs
_DAEMON_LOG_BACKUPS = 2


def _clean_unclaimed_solver_worktrees(
    cfg: FleetConfig,
    *,
    active_claim_workers: set[str],
    active_compile_workers: set[str],
    recent_write_guard_sec: float = 300.0,
    now: float | None = None,
) -> dict[str, Any]:
    """Reset dirty tracked files and untracked stubs in idle, unclaimed solver worktrees."""
    cur_now = time.time() if now is None else float(now)
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    cleaned_workers: list[str] = []
    total_files = 0
    for w in cfg.worker_names:
        nw = str(w or "").strip().lower()
        if not nw or nw in active_claim_workers or nw in active_compile_workers:
            continue
        oma_dir = cfg.paths.worker_oma(nw)
        if not (oma_dir / ".git").exists() or is_link_or_junction(oma_dir):
            continue
        if (oma_dir / ".git" / "index.lock").exists():
            continue
        try:
            st_res = subprocess.run(
                [git_bin, "-C", str(oma_dir), "status", "--porcelain"],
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
            dirty_lines = [ln for ln in st_res.stdout.splitlines() if ln.strip()]
            if not dirty_lines:
                continue
            has_recent_write = False
            for ln in dirty_lines:
                rel = ln[3:].strip()
                if " -> " in rel:
                    rel = rel.split(" -> ", 1)[1].strip()
                rel = rel.strip('"')
                if not rel.startswith(("proofs/", "reductions/")):
                    continue
                fp = oma_dir / rel
                try:
                    if fp.is_file() and (cur_now - fp.stat().st_mtime) < recent_write_guard_sec:
                        has_recent_write = True
                        break
                except OSError:
                    continue
            if has_recent_write:
                continue
            subprocess.run(
                [git_bin, "-C", str(oma_dir), "checkout", "--", "."],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            subprocess.run(
                [git_bin, "-C", str(oma_dir), "clean", "-fd", "--", "proofs", "reductions", "statements", "content"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            cleaned_workers.append(nw)
            total_files += len(dirty_lines)
        except (OSError, subprocess.TimeoutExpired):
            continue
    return {"workers_cleaned": cleaned_workers, "files_cleaned": total_files}


def _sweep_stale_claim_aux_locks(
    cfg: FleetConfig,
    *,
    max_age_sec: float = 3600.0,
    now: float | None = None,
) -> int:
    """Remove unheld ephemeral lock files (e.g. `.checkout_sync_*.lock`) older than `max_age_sec`."""
    claims_dir = cfg.paths.claims_dir
    if not claims_dir.is_dir() or is_link_or_junction(claims_dir):
        return 0
    cur_now = time.time() if now is None else float(now)
    active_names = {
        f"{claims.problem_lock_stem(str(a.get('problem') or ''))}.lock"
        for a in claims.list_active_locks(cfg)
        if a.get("problem")
    } if hasattr(claims, "problem_lock_stem") else set()
    removed = 0
    for lp in list(claims_dir.glob("*.lock")):
        if lp.name in _CORE_STATIC_LOCK_NAMES or lp.name in active_names:
            continue
        if is_link_or_junction(lp):
            continue
        try:
            st = lp.stat()
        except OSError:
            continue
        if (cur_now - float(st.st_mtime)) < max_age_sec:
            continue
        acquired = False
        try:
            with file_lock(lp, timeout_sec=0.0) as have_lock:
                acquired = bool(have_lock)
        except (OSError, ValueError):
            acquired = False
        if not acquired:
            continue
        try:
            lp.unlink(missing_ok=True)
            removed += 1
        except OSError:
            pass
    return removed


def _quarantine_stale_batch_queue_rows(
    cfg: FleetConfig,
    *,
    max_age_hours: float = 6.0,
    half_split_age_hours: float = 1.0,
    now: float | None = None,
) -> dict[str, Any]:
    """Move stuck parent-blocked half-split or aged rows out of idle submitter `queue.tsv` files."""
    from .submitter import _oma_batch_lock_is_live

    cur_now = time.time() if now is None else float(now)
    workers_dir = cfg.paths.root / "workers"
    if not workers_dir.is_dir() or is_link_or_junction(workers_dir):
        return {"quarantined_rows": 0, "repos": []}

    waits_until_rels: set[str] = set()
    res_path = cfg.paths.handoff_results
    if res_path.is_file() and not is_link_or_junction(res_path):
        try:
            rst = res_path.stat()
            with res_path.open("rb") as fh:
                if rst.st_size > 262144:
                    fh.seek(rst.st_size - 262144)
                rtail = fh.read(262144).decode("utf-8", errors="replace")
            for ln in rtail.splitlines():
                if "waits until" not in ln.lower():
                    continue
                for m in re.finditer(r"((?:reductions|proofs)/[^\s\"'|]+?\.lean)\s+waits\s+until", ln, re.I):
                    waits_until_rels.add(m.group(1).replace("\\", "/"))
        except OSError:
            pass

    quarantined_total = 0
    touched_repos: list[str] = []
    for sub_dir in sorted(workers_dir.glob("submitter*")):
        if not sub_dir.is_dir() or is_link_or_junction(sub_dir):
            continue
        batch_dir = sub_dir / "open-math-agents" / ".oma" / "batch"
        q_path = batch_dir / "queue.tsv"
        s_path = batch_dir / "sending.tsv"
        if not q_path.is_file() or is_link_or_junction(batch_dir) or is_link_or_junction(q_path):
            continue
        if _oma_batch_lock_is_live(batch_dir / "lock") or _oma_batch_lock_is_live(batch_dir / "send.lock"):
            continue
        try:
            if s_path.is_file() and s_path.read_text(encoding="utf-8", errors="replace").strip():
                continue
            raw_lines = [ln for ln in q_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        except OSError:
            continue
        if not raw_lines:
            continue

        parsed: list[tuple[str, float, str, str]] = []
        red_rids: set[str] = set()
        leaf_hs_by_rid: dict[str, set[str]] = {}
        for ln in raw_lines:
            cols = ln.split("\t")
            row_ts = _finite_float(cols[0], 0.0, min_value=0.0) if cols else 0.0
            rel = cols[1].strip().replace("\\", "/") if len(cols) > 1 else ""
            pid = cols[3].strip() if len(cols) > 3 else ""
            parsed.append((ln, row_ts, rel, pid))
            if rel.startswith("reductions/") and rel.endswith(".lean"):
                red_rids.add(Path(rel).stem)
            elif rel.startswith("proofs/") and rel.endswith(".lean"):
                m = re.match(r"^(.*\.R\d+)\.(H\d+)$", Path(rel).stem)
                if m:
                    leaf_hs_by_rid.setdefault(m.group(1), set()).add(m.group(2))

        stuck_rids: set[str] = set()
        quarantine_indices: set[int] = set()
        for idx, (_, row_ts, rel, _pid) in enumerate(parsed):
            age_sec = (cur_now - row_ts) if row_ts > 0.0 else 0.0
            if row_ts > 0.0 and age_sec >= max_age_hours * 3600.0:
                quarantine_indices.add(idx)
                if rel.startswith("reductions/") and rel.endswith(".lean"):
                    stuck_rids.add(Path(rel).stem)
                continue
            if rel.startswith("reductions/") and rel.endswith(".lean"):
                rid = Path(rel).stem
                if len(leaf_hs_by_rid.get(rid, set())) == 1:
                    if rel in waits_until_rels or (row_ts > 0.0 and age_sec >= half_split_age_hours * 3600.0):
                        quarantine_indices.add(idx)
                        stuck_rids.add(rid)
        if stuck_rids:
            for idx, (_, _, rel, _) in enumerate(parsed):
                if rel.startswith("proofs/") and rel.endswith(".lean"):
                    m = re.match(r"^(.*\.R\d+)\.(H\d+)$", Path(rel).stem)
                    if m and m.group(1) in stuck_rids:
                        quarantine_indices.add(idx)

        if not quarantine_indices:
            continue
        kept_lines = [parsed[i][0] for i in range(len(parsed)) if i not in quarantine_indices]
        drop_lines = [f"{utc_now_iso()}\t{parsed[i][0]}" for i in sorted(quarantine_indices)]
        quar_path = batch_dir / "quarantined.tsv"
        try:
            existing_q = quar_path.read_text(encoding="utf-8", errors="replace") if (quar_path.is_file() and not is_link_or_junction(quar_path)) else ""
            atomic_write_text(quar_path, existing_q + "\n".join(drop_lines) + "\n")
            atomic_write_text(q_path, ("\n".join(kept_lines) + "\n") if kept_lines else "")
            quarantined_total += len(drop_lines)
            touched_repos.append(sub_dir.name)
            log_event(
                cfg,
                "hygiene",
                "batch_rows_quarantined",
                touch_hb=False,
                submitter=sub_dir.name,
                count=len(drop_lines),
                rids=sorted(stuck_rids)[:10],
            )
        except OSError:
            continue
    return {"quarantined_rows": quarantined_total, "repos": touched_repos}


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
) -> bool:
    """Safely copytruncate-rotate a live log file while keeping session headers & tail intact."""
    if max_bytes <= 0 or backups < 1:
        return False
    if is_link_or_junction(log_path) or not log_path.is_file():
        return False
    try:
        if log_path.stat().st_size <= max_bytes:
            return False
    except OSError:
        return False

    lock_path = log_path.with_name(log_path.name + ".lock")
    with file_lock(lock_path, timeout_sec=1.5) as have_lock:
        if not have_lock or is_link_or_junction(log_path) or not log_path.is_file():
            return False
        if log_path.stat().st_size <= max_bytes:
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
                sz = log_path.stat().st_size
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
            return True
        finally:
            try:
                tmp_backup.unlink(missing_ok=True)
            except OSError:
                pass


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

    def _norm_log_key(raw: str | Path) -> str:
        try:
            return os.path.normcase(os.path.normpath(str(Path(raw).resolve())))
        except OSError:
            return os.path.normcase(os.path.normpath(str(raw)))

    # Map normalized log_path -> (has_live_owner, all_live_append_safe)
    owners: dict[str, tuple[bool, bool]] = {}
    cur_boot = host_boot_id()
    daemons_dir = cfg.paths.daemons_dir
    if daemons_dir.is_dir() and not is_link_or_junction(daemons_dir):
        for rec_p in daemons_dir.glob("*.json"):
            meta = _read_json_dict(rec_p)
            if not isinstance(meta, dict):
                continue
            lp_raw = str(meta.get("log_path") or "").strip()
            pid_raw = meta.get("pid")
            if not lp_raw or not isinstance(pid_raw, int) or pid_raw <= 0:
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
            key = _norm_log_key(lp_raw)
            safe = bool(meta.get("log_append_safe"))
            prev_live, prev_safe = owners.get(key, (False, True))
            owners[key] = (True, prev_safe and safe)

    for lp in sorted(logs_dir.glob("*.log")):
        if is_link_or_junction(lp) or not lp.is_file():
            continue
        try:
            if lp.stat().st_size <= max_bytes:
                continue
        except OSError:
            continue
        key = _norm_log_key(lp)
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
        ):
            rotated.append(lp.name)
    return rotated


def _rotate_hygiene_log_if_needed(
    cfg: FleetConfig,
    *,
    max_bytes: int = _MAX_HYGIENE_LOG_BYTES,
    backups: int = _HYGIENE_LOG_BACKUPS,
) -> bool:
    """Copytruncate-rotate `logs/daemons/hygiene.log` safely while a live daemon may hold it open."""
    if max_bytes <= 0 or backups < 1:
        return False
    if is_link_or_junction(cfg.paths.logs_dir) or is_link_or_junction(cfg.paths.daemon_logs_dir):
        return False
    log_path = cfg.paths.daemon_logs_dir / "hygiene.log"
    if is_link_or_junction(log_path) or not log_path.is_file():
        return False
    try:
        if log_path.stat().st_size <= max_bytes:
            return False
    except OSError:
        return False

    lock_path = log_path.with_name(log_path.name + ".lock")
    with file_lock(lock_path, timeout_sec=2.0) as have_lock:
        if not have_lock or is_link_or_junction(log_path) or not log_path.is_file():
            return False
        if log_path.stat().st_size <= max_bytes:
            return False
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
            shutil.copyfile(log_path, tmp_backup)
            replace_with_retry(tmp_backup, backup)
            if is_link_or_junction(log_path):
                return False
            with log_path.open("r+b") as fh:
                fh.truncate(0)
                fh.flush()
            return True
        finally:
            try:
                tmp_backup.unlink(missing_ok=True)
            except OSError:
                pass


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


def _worker_restart_backoff_sec(recent_count: int) -> float:
    if recent_count <= 0:
        return 0.0
    if recent_count == 1:
        return 30.0
    if recent_count == 2:
        return 60.0
    if recent_count == 3:
        return 120.0
    return 180.0


def _check_remote_compile_blackout(cfg: FleetConfig, *, now: float) -> str:
    """Pause solvers during sustained remote rc=75 blackouts and auto-clear once backend recovers."""
    if backend_uses_local_compute(cfg):
        return ""
    be_cfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
    if bool(be_cfg.get("fallback_local", True)):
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
            if sz > 65536:
                fh.seek(sz - 65536)
            raw = fh.read(65536).decode("utf-8", errors="replace")
    except OSError:
        return ""
    cutoff = now - 600.0
    compiles: list[dict[str, Any]] = []
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if not isinstance(obj, dict) or obj.get("kind") != "compile":
            continue
        ts_ep = obj.get("ts_epoch")
        if isinstance(ts_ep, (int, float)) and not isinstance(ts_ep, bool) and float(ts_ep) >= cutoff:
            compiles.append(obj)
    if len(compiles) >= 6 and all(int(c.get("rc", -1)) == 75 for c in compiles[-6:]):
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
    """Scale auto-managed submitters up on backlog and back down once drained and idle."""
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

    recs = daemon_ctl.list_managed_daemon_records(
        cfg,
        include_core=True,
        include_pools=False,
        include_overseers=False,
    )
    sub_recs = [r for r in recs if isinstance(r, dict) and r.get("kind") == "submitter"]
    running_subs = {str(r.get("name") or "") for r in sub_recs if r.get("running")}
    if not running_subs:
        return {"skipped": "no_running_submitters"}

    base, ceiling = cfg.submitter_auto_bounds
    cur_count = cfg.submitter_count
    state = _read_json_dict(es_path) if (es_path.is_file() and not is_link_or_junction(es_path)) else None
    if not isinstance(state, dict):
        state = {}
    last_scale_epoch = _finite_float(state.get("last_scale_epoch"), 0.0, min_value=0.0)
    idle_since_epoch = _finite_float(state.get("idle_since_epoch"), 0.0, min_value=0.0)

    def _save_state(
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

    pending_files = (
        [p for p in cfg.paths.handoff_pending.glob("*.json") if not is_link_or_junction(p)]
        if cfg.paths.handoff_pending.is_dir() and not is_link_or_junction(cfg.paths.handoff_pending)
        else []
    )
    pending_cnt = len(pending_files)
    processing_cnt = (
        sum(1 for p in cfg.paths.handoff_processing.glob("*.json") if not is_link_or_junction(p))
        if cfg.paths.handoff_processing.is_dir() and not is_link_or_junction(cfg.paths.handoff_processing)
        else 0
    )
    oldest_pending_sec = 0.0
    for pf in pending_files:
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
            if age_s > oldest_pending_sec:
                oldest_pending_sec = age_s

    def _submitter_index(name: str) -> int:
        if name == "submitter":
            return 1
        if name.startswith("submitter-"):
            suf = name.split("-", 1)[1]
            if suf.isdigit():
                return int(suf)
        return 0

    def _submitter_has_unsent(sname: str) -> bool:
        batch_dir = cfg.paths.submitter_oma(sname) / ".oma" / "batch"
        if not batch_dir.is_dir() or is_link_or_junction(batch_dir):
            return False
        if (batch_dir / "send.lock").exists():
            return True
        for fn in ("queue.tsv", "sending.tsv"):
            bf = batch_dir / fn
            if bf.is_file() and not is_link_or_junction(bf):
                try:
                    if any(ln.strip() for ln in bf.read_text(encoding="utf-8", errors="replace").splitlines()):
                        return True
                except OSError:
                    return True
        return False

    excess_running = [
        s for s in sorted(running_subs, key=_submitter_index, reverse=True)
        if _submitter_index(s) > cur_count
    ]
    if excess_running:
        stopped_orphans: list[str] = []
        for sname in excess_running:
            if _submitter_has_unsent(sname):
                continue
            stop_res = daemon_ctl.stop_named_daemon(cfg, sname, timeout_sec=5.0)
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

    if (pending_cnt >= 10 or oldest_pending_sec >= 300.0) and cur_count < ceiling and (now - last_scale_epoch) >= 90.0:
        step = 2 if pending_cnt >= 25 else 1
        new_count = min(ceiling, cur_count + step)
        _save_state(
            new_count,
            last_scale=now,
            idle_since=0.0,
            reason=f"backlog pending={pending_cnt} oldest={round(oldest_pending_sec / 60.0, 1)}m",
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
        )
        return {"action": "scale_up", "from": cur_count, "to": new_count, "pending": pending_cnt}

    if cur_count > base:
        if pending_cnt == 0 and processing_cnt == 0:
            if idle_since_epoch <= 0.0:
                _save_state(
                    cur_count,
                    last_scale=last_scale_epoch,
                    idle_since=now,
                    reason="drained_waiting_idle_window",
                )
                return {"action": "idle_timer_started", "count": cur_count}
            if (now - idle_since_epoch) >= 600.0 and (now - last_scale_epoch) >= 120.0:
                sname = f"submitter-{cur_count}"
                if _submitter_has_unsent(sname):
                    return {"action": "scale_down_deferred_unsent", "submitter": sname}
                new_count = cur_count - 1
                _save_state(
                    new_count,
                    last_scale=now,
                    idle_since=now,
                    reason="drained_idle",
                )
                daemon_ctl.stop_named_daemon(cfg, sname, timeout_sec=5.0)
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
            _save_state(
                cur_count,
                last_scale=last_scale_epoch,
                idle_since=0.0,
                reason="backlog_resumed",
            )

    return {"action": "steady", "count": cur_count, "base": base, "ceiling": ceiling, "pending": pending_cnt}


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
            for key, val in persisted.items():
                if key not in state:
                    state[key] = val
                elif key in ("blocker_notified", "spot_mtime_cache", "last_soundness_alert", "auth_waiting_pools"):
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
            _check_remote_compile_blackout(cfg, now=now)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "remote_compile_blackout", exc)
        halt = claims.halt_state(cfg)
        hyg = _hygiene_cfg(cfg)
        ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
        is_halted = bool(halt.get("paused") or halt.get("blocked_external"))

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
        auto_resumed_pools: list[str] = []
        auto_restarted_overseers: list[str] = []
        auto_recycled_hung_workers: list[str] = []
        try:
            cd_info = claims.get_active_cooldowns(cfg, prune_expired=True)
            expired_cooldowns = int(cd_info.get("expired_cleared", 0))
            raw_restarts = st.get("worker_auto_restarts")
            restarts_map: dict[str, list[float]] = {}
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
                        and float(x) >= now - 600.0
                    ]
                    if kept:
                        restarts_map[rk] = kept[-6:]
            st["worker_auto_restarts"] = restarts_map

            raw_auth_waiting = st.get("auth_waiting_pools")
            auth_waiting_pools: dict[str, dict[str, Any]] = {}
            if isinstance(raw_auth_waiting, dict):
                for ak, av in raw_auth_waiting.items():
                    if isinstance(ak, str) and isinstance(av, dict):
                        auth_waiting_pools[ak] = dict(av)
            st["auth_waiting_pools"] = auth_waiting_pools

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

                auth_refreshed_harnesses: set[str] = set()
                auth_cleared_pools: set[str] = set()
                codex_auth_changed = False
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
                            try:
                                prepare_fleet_codex_home(cfg, prune_sqlite=False)
                            except Exception as exc:
                                _record_tick_error(tick_errors, warnings, "codex_auth_sync", exc)
                            try:
                                rec_info = clear_harness_auth_recovery_state(
                                    cfg, "codex", reason="codex_auth_switched"
                                )
                                auth_cleared_pools.update(rec_info.get("pools") or [])
                            except Exception as exc:
                                _record_tick_error(tick_errors, warnings, "codex_auth_clear", exc)
                            auth_refreshed_harnesses.add("codex")
                            for p_cfg in cfg.pools:
                                if isinstance(p_cfg, dict) and str(p_cfg.get("harness") or "").strip().lower() == "codex":
                                    pn = str(p_cfg.get("name") or "").strip().lower()
                                    if pn:
                                        auth_cleared_pools.add(pn)
                                        auth_waiting_pools.pop(pn, None)
                                        for rk in [k for k in restarts_map if k.startswith(f"{pn}:")]:
                                            restarts_map.pop(rk, None)
                            restarts_map.pop("overseer:codex", None)
                            restarts_map.pop("overseer:all", None)
                            wake_harness_overseer(cfg, "codex", reason="auth_switched")
                            cd_info = claims.get_active_cooldowns(cfg, prune_expired=True)
                            expired_cooldowns += int(cd_info.get("expired_cleared", 0))

                ov_rt = overseer_runtime_status(cfg)
                active_slot_workers = _active_compile_slot_workers(cfg)
                locks_by_worker: dict[str, list[dict[str, Any]]] = {}
                try:
                    for lk in claims.list_active_locks(cfg):
                        l_wid = str(lk.get("solver") or "").strip().lower()
                        if l_wid:
                            locks_by_worker.setdefault(l_wid, []).append(lk)
                except Exception:
                    locks_by_worker = {}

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
                    for we in w_entries:
                        if we.get("running"):
                            r_wid = str(we.get("worker") or "").strip().lower()
                            r_key = f"{p_name}:{r_wid}"
                            r_hist = restarts_map.get(r_key)
                            if r_hist and (now - r_hist[-1]) >= 120.0:
                                restarts_map.pop(r_key, None)
                    dead_workers = [
                        we for we in w_entries if not we.get("running") and not we.get("cooling_down")
                    ]
                    if not dead_workers:
                        auth_waiting_pools.pop(p_name, None)
                    if p_name in auth_waiting_pools and harness not in auth_refreshed_harnesses:
                        continue
                    should_revive = bool(dead_workers) and (
                        expired_cooldowns > 0
                        or harness in auth_refreshed_harnesses
                        or p_name in auth_cleared_pools
                        or int(p_entry.get("running_count") or 0) > 0
                        or any(bool(we.get("stale")) for we in dead_workers)
                    )
                    quota_hit_found = False
                    auth_wait_found = False
                    if should_revive:
                        if harness not in auth_refreshed_harnesses:
                            for we in dead_workers:
                                lp_raw = str(we.get("log_path") or "").strip()
                                if not lp_raw:
                                    continue
                                lp = Path(lp_raw)
                                if is_link_or_junction(lp) or not lp.is_file():
                                    continue
                                try:
                                    with lp.open("rb") as fh:
                                        sz = lp.stat().st_size
                                        if sz > 8192:
                                            fh.seek(sz - 8192)
                                        tail_txt = fh.read(8192).decode("utf-8", errors="replace")
                                except OSError:
                                    continue
                                auth_err = detect_auth_error(1, tail_txt)
                                if auth_err:
                                    if harness == "codex" and codex_global_auth_changed(cfg)[0]:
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
                                if detect_idle_no_supply_exit(tail_txt):
                                    continue
                                quota_reason = detect_quota_hit(1, tail_txt)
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
                        if auth_wait_found or quota_hit_found:
                            continue

                        eligible: list[str] = []
                        for we in dead_workers:
                            wid = str(we.get("worker") or "").strip().lower()
                            if not wid:
                                continue
                            if (
                                harness not in auth_refreshed_harnesses
                                and expired_cooldowns == 0
                                and p_name not in auth_cleared_pools
                            ):
                                lp_raw = str(we.get("log_path") or "").strip()
                                if lp_raw and idle_exit_backoff_remaining_sec(cfg, Path(lp_raw), now=now, worker=wid) > 0.0:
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
                                            f"Solver '{wid}' in pool '{p_name}' crashed {len(hist)}x in 10m; "
                                            f"backing off {int(backoff_sec)}s before auto-retry."
                                        ),
                                        metrics={
                                            "pool": p_name,
                                            "worker": wid,
                                            "restarts_10m": len(hist),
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

                        if eligible:
                            to_start = eligible[:_MAX_WORKERS_WAKE_PER_TICK]
                            try:
                                if len(to_start) < len(dead_workers):
                                    sres = start_pool_workers(cfg, p_name, workers=set(to_start))
                                else:
                                    sres = start_pool_workers(cfg, p_name)
                                restarted_ids = [
                                    str(wr.get("worker") or "").strip().lower()
                                    for wr in (sres.get("workers") or [])
                                    if isinstance(wr, dict) and wr.get("status") == "started"
                                ]
                                if not restarted_ids and sres.get("ok"):
                                    restarted_ids = list(to_start)
                                for wid in restarted_ids:
                                    rkey = f"{p_name}:{wid}"
                                    restarts_map.setdefault(rkey, []).append(round(now, 2))
                                if restarted_ids:
                                    auth_waiting_pools.pop(p_name, None)
                                    auto_resumed_pools.append(p_name)
                                    wake_harness_overseer(
                                        cfg,
                                        harness,
                                        reason="auth_switched_workers_revived" if harness in auth_refreshed_harnesses else "workers_revived",
                                    )
                                    log_event(
                                        cfg,
                                        "hygiene",
                                        "worker_auto_restarted",
                                        touch_hb=False,
                                        pool=p_name,
                                        workers=restarted_ids,
                                    )
                            except Exception as exc:
                                _record_tick_error(tick_errors, warnings, f"worker_auto_restart:{p_name}", exc)

                    # Recycle provably hung running CLI workers (all liveness signals stale >= 10m)
                    for we in w_entries:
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
                            locks_by_worker=locks_by_worker,
                        )
                        if silent_sec is None:
                            continue
                        rkey = f"{p_name}:{wid}"
                        hist = restarts_map.get(rkey, [])
                        if hist and (now - hist[-1]) < _worker_restart_backoff_sec(len(hist)):
                            continue
                        try:
                            stop_res = stop_pool_workers(cfg, p_name, workers={wid}, timeout_sec=5.0)
                            if stop_res.get("ok") or int(stop_res.get("stopped_count") or 0) > 0:
                                start_pool_workers(cfg, p_name)
                                restarts_map.setdefault(rkey, []).append(round(now, 2))
                                auto_recycled_hung_workers.append(wid)
                                log_event(
                                    cfg,
                                    "hygiene",
                                    "worker_auto_recycled_hung",
                                    touch_hb=False,
                                    pool=p_name,
                                    target_worker=wid,
                                    silent_min=round(silent_sec / 60.0, 1),
                                )
                        except Exception as exc:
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
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "cooldowns_prune", exc)

        cleaned_batch_locks: list[str] = []
        try:
            cleaned_batch_locks = _clean_stranded_submitter_batch_locks(cfg)
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "batch_locks_cleanup", exc)

        last_prune_pre = _finite_float(st.get("last_prune_epoch"), 0.0, min_value=0.0)
        run_slow_maint = bool(force_all or (now - last_prune_pre) >= _MAINTENANCE_INTERVAL_SEC)
        cleaned_git_locks: list[str] = []
        interrupted_recovery: dict[str, Any] = {}
        if not prov_live and not send_live:
            try:
                lock_clean = cleanup_stale_git_and_batch_locks(
                    cfg,
                    stale_sec=(120.0 if (run_slow_maint and not slots_live) else 300.0),
                )
                cleaned_git_locks = list(lock_clean.get("git_locks") or [])
                for bl in lock_clean.get("batch_locks") or []:
                    lbl_norm = bl.replace(":", "/", 1)
                    if lbl_norm not in cleaned_batch_locks:
                        cleaned_batch_locks.append(lbl_norm)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "git_locks_cleanup", exc)
        if not prov_live and not send_live and not slots_live:
            if run_slow_maint:
                try:
                    if cfg.config_path.is_file():
                        params = inspect.signature(auto_heal_workspace).parameters
                        supports_allow_network = "allow_network" in params or any(
                            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
                        )
                        if supports_allow_network:
                            healed_list = auto_heal_workspace(cfg, allow_network=False)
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

        # Step 6: Scoped worker orphan & runaway-RSS guard
        orphan_enabled = bool(hyg.get("orphan_guard_enabled", True))
        last_orphan = _finite_float(st.get("last_orphan_guard_epoch"), 0.0, min_value=0.0)
        orphan_guard: dict[str, Any] = {
            "ran": False,
            "enabled": orphan_enabled,
            "enforce": orphan_enabled,
            "flagged": [],
            "reaped": [],
        }
        if orphan_enabled and (force_all or (now - last_orphan) >= _ORPHAN_GUARD_INTERVAL_SEC):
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

        # Step 7: Periodic maintenance (every 1800s or force_all)
        last_prune = _finite_float(st.get("last_prune_epoch"), 0.0, min_value=0.0)
        maintenance: dict[str, Any] = {"ran": False}
        if force_all or (now - last_prune) >= _MAINTENANCE_INTERVAL_SEC:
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
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_artifacts", exc)
                maint_out["artifacts_error"] = _redact_text(str(exc))[:200]
            try:
                maint_out["verify_cache"] = _prune_verify_cache(cfg)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_verify_cache", exc)
                maint_out["verify_cache_error"] = _redact_text(str(exc))[:200]
            try:
                maint_out["handoff_records"] = _prune_aged_handoff_records(cfg, older_than_hours=artifact_hours)
                if maint_out["handoff_records"].get("warning"):
                    _record_tick_error(
                        tick_errors,
                        warnings,
                        "maintenance_handoff_records",
                        str(maint_out["handoff_records"]["warning"]),
                        is_warning=True,
                    )
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_handoff_records", exc)
                maint_out["handoff_records_error"] = _redact_text(str(exc))[:200]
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
                    active_claim_workers=set(locks_by_worker.keys()),
                    active_compile_workers=set(active_slot_workers),
                )
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_worktrees", exc)
                maint_out["worktrees_error"] = _redact_text(str(exc))[:200]
            try:
                maint_out["batch_quarantined"] = _quarantine_stale_batch_queue_rows(cfg)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_batch_quarantine", exc)
                maint_out["batch_quarantine_error"] = _redact_text(str(exc))[:200]
            try:
                maint_out["stale_rescues_pruned"] = rescue.prune_stale_rescues(cfg, max_age_hours=72.0)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_stale_rescues", exc)
                maint_out["stale_rescues_error"] = _redact_text(str(exc))[:200]
            try:
                maint_out["log_rotated"] = _rotate_hygiene_log_if_needed(cfg)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_log_rotate", exc)
                maint_out["log_rotate_error"] = _redact_text(str(exc))[:200]
            try:
                maint_out["daemon_logs_rotated"] = _rotate_daemon_logs_if_needed(cfg)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_daemon_logs_rotate", exc)
                maint_out["daemon_logs_rotate_error"] = _redact_text(str(exc))[:200]
            try:
                from .harnesses.codex_home import maintain_fleet_codex_home

                maint_out["codex_home"] = maintain_fleet_codex_home(cfg)
            except Exception as exc:
                _record_tick_error(tick_errors, warnings, "maintenance_codex_home", exc)
                maint_out["codex_home_error"] = _redact_text(str(exc))[:200]
            maintenance = maint_out
            st["last_prune_epoch"] = now

        # Persist dedup/interval state before potentially slow audit or exit
        _save_persisted_state(cfg, st, tick_errors=tick_errors, warnings=warnings)

        # Step 8: Run full audit (updates overseer_state.json) and atomically write hygiene_snapshot.json
        audit_report = overseer.run_audit(cfg, read_only=False)
        tick_epoch = round(time.time(), 2)
        elastic_submitters: dict[str, Any] = {}
        try:
            elastic_submitters = _reconcile_elastic_submitters(
                cfg,
                now=now,
                halt=halt,
                prov_live=prov_live,
            )
        except Exception as exc:
            _record_tick_error(tick_errors, warnings, "elastic_submitters", exc)

        tick_ts = utc_now_iso()
        cfg_version = _config_version_hash(cfg)
        cfg_mtime_ns = _config_mtime_ns(cfg)
        halt_dig = _halt_digest(halt)
        cd_dig = _cooldowns_digest(cfg)

        snapshot = dict(audit_report)
        snapshot["ts_epoch"] = tick_epoch
        snapshot["window_minutes"] = int(audit_report.get("window_minutes", 20))
        snapshot["config_version"] = cfg_version
        snapshot["config_mtime_ns"] = cfg_mtime_ns
        snapshot["halt_digest"] = halt_dig
        snapshot["cooldowns_digest"] = cd_dig
        snapshot["hygiene"] = {
            "tick_ts": tick_ts,
            "ts_epoch": tick_epoch,
            "config_version": cfg_version,
            "config_mtime_ns": cfg_mtime_ns,
            "halt_digest": halt_dig,
            "cooldowns_digest": cd_dig,
            "pid": os.getpid(),
            "halt": halt,
            "reaped_locks": reaped_locks,
            "reaped_leases": reaped_leases,
            "cleaned_batch_locks": cleaned_batch_locks,
            "cleaned_git_locks": cleaned_git_locks,
            "expired_cooldowns": expired_cooldowns,
            "auth_waiting_pools": auth_waiting_pools,
            **({"auto_recycled_hung_workers": auto_recycled_hung_workers} if auto_recycled_hung_workers else {}),
            **({"interrupted_recovery": interrupted_recovery} if interrupted_recovery else {}),
            **({"elastic_submitters": elastic_submitters} if elastic_submitters else {}),
            "race_check": race_summary,
            "soundness_checked": soundness_checked,
            "soundness_alerts": soundness_alerts,
            "orphan_guard": orphan_guard,
            "blocker_recovery": blocker_recovery,
            "maintenance": maintenance,
            "tick_errors": tick_errors,
            "errors": [{"step": k, "error": v} for k, v in tick_errors.items()],
            "warnings": warnings,
        }

        try:
            from .dev_telemetry import collect_dev_health

            dh = collect_dev_health(cfg, live_check=False, record_findings=True)
            snapshot["dev_health"] = {
                "status": dh.get("status", "unknown"),
                "finding_count": int(dh.get("finding_count", 0)),
                "top_findings": [
                    {
                        "severity": f.get("severity"),
                        "kind": f.get("kind"),
                        "source": f.get("source"),
                        "summary": f.get("summary"),
                    }
                    for f in (dh.get("findings") or [])[:5]
                    if isinstance(f, dict)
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

        snapshot = redact_mapping(snapshot)
        snap_path = cfg.paths.hygiene_snapshot_file
        if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(snap_path):
            raise OSError(f"Refusing to write hygiene snapshot through symlink/junction: {snap_path}")
        atomic_write_text(snap_path, json.dumps(snapshot, indent=2, allow_nan=False) + "\n")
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


def _hygiene_fast_wake_needed(cfg: FleetConfig, state: dict[str, Any]) -> bool:
    """Zero-subprocess check for auth switches or newly exited pool workers needing quick recovery."""
    if (
        cfg.paths.paused_flag.is_file()
        or cfg.paths.project_paused_flag.is_file()
        or cfg.paths.blocked_external_flag.is_file()
    ):
        return False
    auth_waiting = state.get("auth_waiting_pools") if isinstance(state.get("auth_waiting_pools"), dict) else {}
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
            if codex_initialized and codex_global_auth_changed(cfg)[0]:
                return True
    except Exception:
        pass
    try:
        d_dir = cfg.paths.daemons_dir
        if d_dir.is_dir() and not is_link_or_junction(d_dir):
            now = time.time()
            restarts = state.get("worker_auto_restarts") if isinstance(state.get("worker_auto_restarts"), dict) else {}
            cd_dir = cfg.paths.cooldowns_dir
            for rec_p in d_dir.glob("pool_*.json"):
                if is_link_or_junction(rec_p) or not rec_p.is_file():
                    continue
                meta = _read_json_dict(rec_p)
                if not meta or lock_owner_is_alive(meta):
                    continue
                p_name = str(meta.get("pool") or "").strip().lower()
                wid = str(meta.get("worker") or "").strip().lower()
                if not p_name or not wid or p_name in auth_waiting:
                    continue
                if cd_dir.is_dir():
                    if (cd_dir / f"pool_{p_name}.json").is_file() or (cd_dir / f"worker_{wid}.json").is_file():
                        continue
                rhist = restarts.get(f"{p_name}:{wid}")
                if isinstance(rhist, list):
                    recent = [
                        float(x)
                        for x in rhist
                        if isinstance(x, (int, float))
                        and not isinstance(x, bool)
                        and math.isfinite(x)
                        and float(x) >= now - 600.0
                    ]
                    backoff_sec = _worker_restart_backoff_sec(len(recent))
                    if recent and (now - recent[-1]) < backoff_sec:
                        continue
                return True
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
            if not once and should_stop_daemon(cfg, "hygiene"):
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
