"""HTTP-agnostic fleet control, observability, wizard, and settings service layer.

Sits directly on top of the audited `lts_fleet` engine modules (`config.py`, `resources.py`,
`setup_init.py`, `daemon_ctl.py`, `overseer.py`, `events.py`, `claims.py`, `hygiene.py`,
`backend.py`, `harnesses`) as a pure-dict façade used by the local web GUI and desktop tray.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import inspect
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__
from .backend import BackendHealth, load_backend
from .claims import (
    block_external,
    clear_worker_cooldown,
    get_active_cooldowns,
    halt_state,
    is_paused,
    read_external_blocker,
    unblock_external,
)
from .config import (
    CONFIG_FIELD_BOUNDS,
    CONFIG_SCHEMA_VERSION,
    DEFAULT_CONFIG,
    DEFAULT_MAX_PROOF_BYTES,
    DEFAULT_POOL,
    MAX_SUBMITTERS,
    MAX_WORKERS,
    REDACTED_SENTINEL,
    SERVER_LEASE_CAP,
    VALID_HARNESSES,
    VALID_POOL_EFFORTS,
    VALID_POOL_TIERS,
    VALID_QUOTA_POLICIES,
    _CONTROL_CHAR_RE,
    FleetConfig,
    _index_to_worker_label,
    _path_has_link_component,
    atomic_write_bytes,
    atomic_write_text,
    backend_uses_local_compute,
    default_worker_names,
    detect_portable_bin_dir,
    ensure_contained_path,
    validate_ssh_remote_dirs as _cfg_validate_ssh_remote_dirs,
    file_lock,
    find_config_path,
    has_nested_quantifier,
    is_link_or_junction,
    is_reserved_worker_id,
    is_safe_ssh_key_path,
    is_unc_or_network_path,
    is_valid_github_handle,
    is_workspace_trusted_for_plugins,
    normalize_pools,
    normalize_worker_id,
    open_reg_file_nofollow,
    redact_mapping,
    redact_text_secrets,
    redact_url_userinfo,
    reject_json_constant,
    safe_which_no_cwd,
    sanitize_error_for_client,
    validate_config_data,
    validate_pool_model,
)
from .daemon_ctl import (
    _VALID_ONLY,
    daemon_status,
    down_fleet,
    ensure_shared_mcp_daemon,
    extended_daemon_status,
    list_managed_daemon_records,
    restart_fleet,
    up_fleet,
)
from .events import (
    FEED_EVENT_KINDS,
    _tail_lines_from_eof,
    ack_inbox,
    post_inbox_message,
    read_events,
    read_inbox,
    utc_now_iso,
)
from .harnesses import (
    CLI_DISPATCH_HARNESSES,
    detect_installed_harnesses,
    discover_harness_models,
    overseer_runtime_status,
    pool_runtime_status,
    register_harness_mcp,
    resolve_model_efforts,
    start_harness_overseer,
    start_pool_workers,
    stop_harness_overseer,
    stop_pool_workers,
)
from .harnesses.dispatch import (
    _harness_supports_effort,
    _resolve_overseer_model_effort,
    _validate_pool_effort,
    clear_harness_auth_recovery_state,
    stop_all_pool_workers,
)
from .hygiene import HYGIENE_SNAPSHOT_FRESH_SEC, _config_version_hash, read_hygiene_snapshot
from .overseer import (
    _read_events_cached,
    compute_verified_solves_per_hour,
    pause_fleet,
    prune_merged_artifacts,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_race_check,
    run_spot_check,
    stale_processing_threshold_sec,
    validate_config,
)
from .profile_sync import (
    PROFILE_TTL_SEC,
    _empty_profile,
    build_overview_feeds,
    clear_profile_backoff,
    compute_realtime_metrics,
    fetch_external_profile,
    get_profile_failure_state,
    load_cached_profile,
    resolve_points_for_problems,
)
from .resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    compute_budget,
    hidden_subprocess_kwargs,
    probe_host as _orig_probe_host,
    probe_host_cached,
    snapshot_remote_compile_slots,
    terminate_process_tree,
)
from .step_back_critic import (
    DEFAULT_CLAUDE_CRITIC_MODEL,
    DEFAULT_CRITIC_EFFORT,
    TRIGGER_ACTIVE_SEC,
    TRIGGER_BUNDLES,
    TRIGGER_RESCUES,
)

probe_host = _orig_probe_host
_ORIG_UP_FLEET = up_fleet
_ORIG_START_POOL_WORKERS = start_pool_workers
_ORIG_START_HARNESS_OVERSEER = start_harness_overseer
_ORIG_DISCOVER_HARNESS_MODELS = discover_harness_models


def _maybe_ensure_shared_mcp(cfg: FleetConfig) -> None:
    if any(h in CLI_DISPATCH_HARNESSES for h in cfg.active_harnesses()):
        try:
            ensure_shared_mcp_daemon(cfg)
        except Exception:
            pass


def _probe_host_snapshot(*, max_age_sec: float = 2.0) -> Any:
    """Use cached host probe in production while honoring `lts_fleet.service.probe_host` patches."""
    if probe_host is not _orig_probe_host:
        return probe_host()
    return probe_host_cached(max_age_sec=max_age_sec)
from .setup_init import (
    _is_provision_lock_live,
    _write_submit_env,
    collect_doctor_report,
    detect_gh_handle,
    ensure_ssh_key,
    generate_ready_prompts,
    inspect_workspace_readiness,
    provision_workspace,
    recover_interrupted_workspace,
    sync_missing_worktrees,
)
from .transcript_feed import read_feed_transcript

_MAX_PROV_LOG_LINES = 2000
_BACKEND_HEALTH_CACHE_TTL_SEC = 15.0
_MAX_BACKEND_PROBE_TIMEOUT_SEC = 15.0
_BACKEND_PROBE_LOCK = threading.Lock()
_BACKEND_PROBE_INFLIGHT: dict[str, dict[str, Any]] = {}
_MAX_ACTIVE_BACKEND_PROBES = 8
_HYGIENE_SNAPSHOT_FRESH_SEC = float(HYGIENE_SNAPSHOT_FRESH_SEC)
_LOCAL_BACKEND_HEALTH_CACHE_TTL_SEC = 12.0
_MAX_SKIP_PATTERNS = 32
_MAX_SKIP_PATTERN_LEN = 256
_DOCTOR_CACHE_TTL_SEC = 20.0
_MAX_DOCTOR_CACHE_ENTRIES = 16
_EVENTS_LOOKBACK_SEC = 48.0 * 3600.0
_EVENTS_MAX_LINES = 50000
_PROFILE_BACKOFF_INITIAL_SEC = 15.0
_PROFILE_BACKOFF_MAX_SEC = 300.0
_PROFILE_MIN_PRICING_INTERVAL_SEC = 15.0
_PROFILE_WAIT_TIMEOUT_SEC = 0.75
_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_POOL_FIELD_ERR_RE = re.compile(r"^pools\[(\d+)\]\.([A-Za-z_][A-Za-z0-9_]*)")
_WINDOWS_POWERSHELL_REL = Path("System32") / "WindowsPowerShell" / "v1.0" / "powershell.exe"
_PROVIDER_SPEC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)
_BUILTIN_PROVIDER_NAMES: frozenset[str] = frozenset({"", "local", "ssh", "http", "hybrid"})
_VALID_TRANSPORTS: frozenset[str] = frozenset({"local", "ssh", "http"})
_SECRET_FIELD_KEY_RE = re.compile(
    r"(?i)(?:token|secret|password|passwd|api_key|apikey|auth_header|private_key)"
)
_URL_SCHEME_USERINFO_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^/\s?#\"'<>@]+)@")
_LEGACY_CONFIG_KEYS: tuple[str, ...] = ("worker_count", "worker_names", "submitter_count")
_META_SETTINGS_KEYS: frozenset[str] = frozenset(
    {"config_version", "_auto_regen_prompts", "force_overwrite_corrupt"}
)
_KNOWN_CONFIG_ERROR_ROOTS: frozenset[str] = frozenset(
    {
        "schema_version",
        "github_handle",
        "workspace_dir",
        "aggressiveness",
        "pools",
        "resources",
        "submission",
        "discovery",
        "hygiene",
        "overseer",
        "backend",
        "tools",
        "armada",
        "node_agent",
        "cargo_pack",
    }
)
_CONFIG_ERROR_PREFIX_RE = re.compile(
    r"^([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*(?:\[[0-9]+\])?(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)"
)


_reject_json_constant = reject_json_constant


class ConflictError(RuntimeError):
    """Raised when an operation conflicts with concurrent state (active provision, workspace switch, or stale config)."""

    def __init__(self, message: str, *, code: str = "conflict", extra: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.extra = extra or {}


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_real_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _norm_ws_key(path: str | Path) -> str:
    """Return a canonical, case-normalized key for comparing workspace/config paths."""
    raw = str(path)
    try:
        return os.path.normcase(str(Path(raw).expanduser().resolve()))
    except OSError:
        return os.path.normcase(os.path.abspath(raw))


def _resolve_windows_powershell() -> str:
    """Return the qualified System32 Windows PowerShell path without relying on CWD/PATH."""
    sys_root = (os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows").strip()
    if not sys_root:
        sys_root = r"C:\Windows"
    cand = Path(sys_root) / _WINDOWS_POWERSHELL_REL
    try:
        if cand.is_file():
            return str(cand)
    except OSError:
        return ""
    return ""


def _is_safe_ssh_key_path_for_cfg(cfg: FleetConfig, raw_path: str | Path) -> tuple[bool, str, Path | None]:
    """Validate an SSH key path relative to `cfg.paths.root` before any `stat()` or `resolve()` call."""
    raw_s = os.fspath(raw_path) if isinstance(raw_path, os.PathLike) else str(raw_path or "")
    ok_raw, reason_raw = is_safe_ssh_key_path(raw_s)
    if not ok_raw:
        return False, reason_raw, None
    p = Path(os.path.expandvars(raw_s.strip())).expanduser()
    cand = p if p.is_absolute() else (cfg.paths.root / p)
    ok_cand, reason_cand = is_safe_ssh_key_path(cand)
    if not ok_cand:
        return False, reason_cand, None
    return True, "", cand


def _normalize_daemon_result(res: dict[str, Any], *, fallback_error: str) -> dict[str, Any]:
    """Guarantee consistent top-level `error_summary` (and `error` when failed) on daemon action dicts."""
    if not isinstance(res, dict):
        return res
    out = dict(res)
    if out.get("ok"):
        out.setdefault("error_summary", "")
        return out
    raw_summary = out.get("error_summary") or out.get("error") or ""
    if not raw_summary:
        parts: list[str] = []
        for entry in out.get("daemons") or []:
            if isinstance(entry, dict) and not entry.get("ok", True):
                dname = sanitize_error_for_client(entry.get("name") or "daemon", max_len=48) or "daemon"
                dmsg = sanitize_error_for_client(entry.get("error") or entry.get("status") or "failed", max_len=140)
                parts.append(f"{dname}: {dmsg}")
        raw_summary = "; ".join(parts[:3]) if parts else fallback_error
    summary = sanitize_error_for_client(raw_summary, max_len=240) or fallback_error
    out["error_summary"] = summary
    out["error"] = summary
    return out


def _config_version(cfg_path: Path) -> str:
    """Return SHA-256 hex digest of `cfg_path` bytes, or `'none'` if missing."""
    try:
        if not cfg_path.is_file():
            return "none"
        return hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    except OSError:
        return "none"


def _active_env_overrides() -> dict[str, str]:
    """Return active environment variable overrides affecting GUI/CLI config resolution."""
    out: dict[str, str] = {}
    agg = os.environ.get("LTS_AGGRESSIVENESS", "").strip()
    if agg:
        out["aggressiveness"] = agg
    gh = os.environ.get("OMA_GITHUB_HANDLE", "").strip()
    if gh:
        out["github_handle"] = gh
    return out


_detect_portable_bin_dir = detect_portable_bin_dir


def _parse_int_range(
    val: Any,
    field: str,
    lo: int,
    hi: int,
    errors: dict[str, str],
) -> int | None:
    if isinstance(val, bool):
        errors[field] = f"Must be an integer between {lo} and {hi}."
        return None
    if isinstance(val, float) and not math.isfinite(val):
        errors[field] = f"Must be an integer between {lo} and {hi}."
        return None
    try:
        if isinstance(val, str):
            val = val.strip()
            if not val:
                raise ValueError("empty")
        iv = int(val)
        if isinstance(val, float) and iv != val:
            raise ValueError("not integer")
    except (TypeError, ValueError, OverflowError):
        errors[field] = f"Must be an integer between {lo} and {hi}."
        return None
    if iv < lo or iv > hi:
        errors[field] = f"Must be between {lo} and {hi}."
        return None
    return iv


def _parse_float_range(
    val: Any,
    field: str,
    lo: float,
    hi: float,
    errors: dict[str, str],
    *,
    min_exclusive: bool = False,
) -> int | float | None:
    if isinstance(val, bool):
        errors[field] = f"Must be a finite number between {lo} and {hi}."
        return None
    was_real_int = _is_real_int(val)
    try:
        if isinstance(val, str):
            val = val.strip()
            if not val:
                raise ValueError("empty")
        fv = float(val)
    except (TypeError, ValueError, OverflowError):
        errors[field] = f"Must be a finite number between {lo} and {hi}."
        return None
    if not math.isfinite(fv):
        errors[field] = f"Must be a finite number between {lo} and {hi}."
        return None
    if (fv <= lo if min_exclusive else fv < lo) or fv > hi:
        op = ">" if min_exclusive else ">="
        errors[field] = f"Must be {op} {lo} and <= {hi}."
        return None
    return val if was_real_int else fv


def _parse_auto_or_int(
    val: Any,
    field: str,
    lo: int,
    hi: int,
    errors: dict[str, str],
) -> str | int | None:
    if isinstance(val, str) and val.strip().lower() in ("", "auto"):
        return "auto"
    return _parse_int_range(val, field, lo, hi, errors)


def _parse_auto_or_float(
    val: Any,
    field: str,
    lo: float,
    hi: float,
    errors: dict[str, str],
    *,
    min_exclusive: bool = False,
) -> str | int | float | None:
    if isinstance(val, str) and val.strip().lower() in ("", "auto"):
        return "auto"
    return _parse_float_range(val, field, lo, hi, errors, min_exclusive=min_exclusive)


def _resolve_candidate_elan_home(raw_path: str) -> tuple[str, str]:
    """Normalize a user-selected directory to an elan home containing bin/lake(.exe).

    Returns ``(resolved_elan_home, lake_bin_path)``, or ``("", "")`` if not found.
    """
    raw = (raw_path or "").strip()
    if not raw or _CONTROL_CHAR_RE.search(raw) or "\x00" in raw or is_unc_or_network_path(raw):
        return "", ""
    raw_p = Path(raw).expanduser()
    if is_unc_or_network_path(raw_p) or _path_has_link_component(raw_p):
        return "", ""
    try:
        base = raw_p.resolve()
    except OSError:
        return "", ""
    if is_unc_or_network_path(base) or _path_has_link_component(base):
        return "", ""
    if base.is_file():
        if base.name.lower() in ("lake", "lake.exe", "elan", "elan.exe") and base.parent.name.lower() == "bin":
            base = base.parent.parent
        else:
            base = base.parent
    if not base.is_dir() or _path_has_link_component(base):
        return "", ""

    lake_names = ("lake.exe", "lake") if sys.platform == "win32" else ("lake",)

    def _find_lake(elan_dir: Path) -> str:
        if _path_has_link_component(elan_dir):
            return ""
        bdir = elan_dir / "bin"
        if not bdir.is_dir() or _path_has_link_component(bdir):
            return ""
        for nm in lake_names:
            cand = bdir / nm
            if cand.is_file() and not _path_has_link_component(cand) and (sys.platform == "win32" or os.access(cand, os.X_OK)):
                return str(cand)
        return ""

    candidates: list[Path] = [base]
    if base.name.lower() == "bin":
        candidates.append(base.parent)
    candidates.extend(
        [
            base / "elan",
            base / ".elan",
            base / ".tools" / "elan",
            base / "tools" / "elan",
        ]
    )
    for cand_dir in candidates:
        lk = _find_lake(cand_dir)
        if lk:
            try:
                res_dir = cand_dir.resolve()
            except OSError:
                continue
            if is_unc_or_network_path(res_dir) or _path_has_link_component(res_dir):
                continue
            return str(res_dir), lk
    return "", ""


def _default_auto_elan_home_keys() -> set[str]:
    """Return normalized path keys for default auto-discovered Elan homes (`ELAN_HOME` env and `~/.elan`)."""
    keys: set[str] = set()
    raw_cands: list[str] = [str(Path.home() / ".elan")]
    env_elan = str(os.environ.get("ELAN_HOME") or "").strip()
    if env_elan:
        raw_cands.append(env_elan)
    for raw in raw_cands:
        if not raw or _CONTROL_CHAR_RE.search(raw) or "\x00" in raw or is_unc_or_network_path(raw):
            continue
        expanded = os.path.expandvars(raw).strip()
        if not expanded or _CONTROL_CHAR_RE.search(expanded) or "\x00" in expanded or is_unc_or_network_path(expanded):
            continue
        p = Path(expanded).expanduser()
        if is_unc_or_network_path(p) or not p.is_absolute() or _path_has_link_component(p):
            continue
        try:
            res = p.resolve()
        except OSError:
            continue
        if is_unc_or_network_path(res) or _path_has_link_component(res):
            continue
        keys.add(_norm_ws_key(res))
        if res.name.lower() == "bin":
            keys.add(_norm_ws_key(res.parent))
    return keys


def _normalize_backend_for_restart_diff(be: Any) -> dict[str, Any]:
    """Canonicalize backend config for restart-impact diffing.

    On a `local` provider, `nodes: []` and the default single local node
    `[{"id": "local", "transport": "local", "tags": ["default"]}]` are semantically identical.
    """
    src = copy.deepcopy(be) if isinstance(be, dict) else {}
    raw_prov = str(src.get("provider") or "local").strip()
    prov_low = raw_prov.lower() or "local"
    norm_prov = prov_low if prov_low in ("local", "ssh", "http", "hybrid") else raw_prov
    opts = src.get("options") if isinstance(src.get("options"), dict) else {}
    fallback_local = bool(src.get("fallback_local", True))
    raw_nodes = src.get("nodes") if isinstance(src.get("nodes"), list) else []
    norm_nodes = list(raw_nodes)
    if norm_prov == "local" and len(norm_nodes) == 1 and isinstance(norm_nodes[0], dict):
        n0 = norm_nodes[0]
        extra_keys = set(n0.keys()) - {"id", "transport", "tags"}
        n0_id = str(n0.get("id") or "local").strip().lower()
        n0_tr = str(n0.get("transport") or "local").strip().lower()
        raw_tags = n0.get("tags")
        tags_is_default = (
            raw_tags is None
            or (
                isinstance(raw_tags, list)
                and (
                    len(raw_tags) == 0
                    or [str(t).strip().lower() for t in raw_tags] == ["default"]
                )
            )
        )
        if not extra_keys and n0_id == "local" and n0_tr == "local" and tags_is_default:
            norm_nodes = []
    out: dict[str, Any] = {
        k: v
        for k, v in src.items()
        if k not in ("provider", "fallback_local", "nodes", "options")
    }
    out["provider"] = norm_prov
    out["fallback_local"] = fallback_local
    out["nodes"] = norm_nodes
    out["options"] = opts
    return out


def _clean_path_str(val: Any, field: str, errors: dict[str, str], *, allow_unc: bool = False) -> str:
    if val is None:
        return ""
    if not isinstance(val, str):
        errors[field] = "Must be a string path."
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
        errors[field] = "Path contains invalid control characters."
        return ""
    cleaned = val.strip()
    if not allow_unc and cleaned and is_unc_or_network_path(cleaned):
        errors[field] = "UNC or network paths are not permitted."
        return ""
    return cleaned


def _has_non_finite(obj: Any) -> bool:
    """Recursively return True if `obj` contains NaN or Inf floating-point values."""
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_non_finite(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_has_non_finite(v) for v in obj)
    return False


def _validate_daemon_only(only: str) -> str:
    if not isinstance(only, str):
        raise ValueError(f"Invalid daemon target {only!r}; expected one of: {', '.join(_VALID_ONLY)}.")
    scope = (only or "all").strip().lower()
    if scope not in _VALID_ONLY:
        raise ValueError(f"Invalid daemon target {only!r}; expected one of: {', '.join(_VALID_ONLY)}.")
    return scope


def _validate_pools_input(raw_pools: Any) -> list[dict[str, Any]]:
    """Validate and normalize schema_version 2 pools, rejecting empty strings and malformed field types."""
    if not isinstance(raw_pools, list) or not raw_pools:
        raise ValueError("pools must be a non-empty list of pool objects.")
    for idx, item in enumerate(raw_pools):
        if not isinstance(item, dict):
            raise ValueError(f"pools[{idx}] must be an object.")
        for key in ("name", "harness", "model", "effort", "tier", "on_quota_hit", "node_affinity"):
            if key in item:
                val = item[key]
                if not isinstance(val, str):
                    raise ValueError(f"pools[{idx}].{key} must be a string.")
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
                    raise ValueError(f"pools[{idx}].{key} contains invalid control characters.")
                if not val.strip():
                    raise ValueError(f"pools[{idx}].{key} cannot be empty.")
        if "model" in item:
            try:
                validate_pool_model(item["model"])
            except ValueError as exc:
                raise ValueError(f"pools[{idx}].model: {exc}") from exc
    return normalize_pools(raw_pools)


def _maybe_restore_url_userinfo(new_url: Any, stored_url: Any) -> Any:
    """Preserve stored URL userinfo when `new_url` carries `<redacted>@` for the same scheme/host/port/path."""
    if not isinstance(new_url, str) or "<redacted>@" not in new_url:
        return new_url
    if not isinstance(stored_url, str) or not stored_url:
        return new_url
    m_old = _URL_SCHEME_USERINFO_RE.match(stored_url.strip())
    if not m_old:
        return new_url
    try:
        p_new = urllib.parse.urlsplit(new_url.strip())
        p_old = urllib.parse.urlsplit(stored_url.strip())
        new_port = p_new.port
        old_port = p_old.port
    except ValueError:
        return new_url
    if (
        p_new.scheme.lower() == p_old.scheme.lower()
        and (p_new.hostname or "").lower() == (p_old.hostname or "").lower()
        and new_port == old_port
        and p_new.path == p_old.path
    ):
        return re.sub(
            r"^([A-Za-z][A-Za-z0-9+.-]*://)<redacted>@",
            lambda m: f"{m.group(1)}{m_old.group(2)}@",
            new_url.strip(),
            count=1,
        )
    return new_url


def _targets_match_for_secret_restore(new_dict: dict[str, Any], old_dict: dict[str, Any]) -> bool:
    """Return True only when endpoint target identity is unchanged between `old_dict` and `new_dict`."""
    if not old_dict:
        return False
    old_tr = str(old_dict.get("transport") or "").strip().lower()
    new_tr = str(new_dict.get("transport") or "").strip().lower()
    if old_tr != new_tr:
        return False
    has_url = ("url" in new_dict) or ("url" in old_dict)
    has_ssh = any(k in new_dict or k in old_dict for k in ("host", "port", "user"))
    if has_url:
        nu = str(new_dict.get("url") or "").strip()
        ou = str(old_dict.get("url") or "").strip()
        if not nu or not ou:
            return False
        try:
            pn = urllib.parse.urlsplit(nu)
            po = urllib.parse.urlsplit(ou)
            pnp = pn.port
            pop = po.port
        except ValueError:
            return False
        if (
            pn.scheme.lower() != po.scheme.lower()
            or (pn.hostname or "").lower() != (po.hostname or "").lower()
            or pnp != pop
            or pn.path != po.path
        ):
            return False
    if has_ssh:
        nh = str(new_dict.get("host") or "").strip().lower()
        oh = str(old_dict.get("host") or "").strip().lower()
        nport = new_dict.get("port", 22)
        oport = old_dict.get("port", 22)
        if isinstance(nport, bool) or isinstance(oport, bool):
            return False
        if (isinstance(nport, float) and not math.isfinite(nport)) or (
            isinstance(oport, float) and not math.isfinite(oport)
        ):
            return False
        try:
            nport_i = 22 if nport in (None, "") else int(nport)
            oport_i = 22 if oport in (None, "") else int(oport)
        except (TypeError, ValueError, OverflowError):
            return False
        nuser = str(new_dict.get("user") or "").strip()
        ouser = str(old_dict.get("user") or "").strip()
        if nh != oh or nport_i != oport_i or nuser != ouser:
            return False
    return True


def _restore_secret_fields(new_dict: dict[str, Any], old_dict: dict[str, Any] | None) -> dict[str, Any]:
    """Restore redacted tokens/secrets/URL userinfo only when endpoint target identity matches `old_dict`."""
    old = old_dict if isinstance(old_dict, dict) else {}
    out = copy.deepcopy(new_dict)
    had_has_token = bool(out.pop("has_token", False))
    target_ok = _targets_match_for_secret_restore(out, old)

    if "token" in out:
        tok_val = out.get("token")
        if isinstance(tok_val, str) and tok_val.strip() == REDACTED_SENTINEL:
            if not target_ok:
                raise ValueError(
                    "Cannot reuse stored credentials when the backend endpoint target changed; "
                    "re-enter the token explicitly."
                )
            stored_tok = old.get("token")
            out["token"] = stored_tok if isinstance(stored_tok, str) else ""
    elif had_has_token:
        if target_ok:
            stored_tok = old.get("token")
            if isinstance(stored_tok, str) and stored_tok:
                out["token"] = stored_tok

    for k in list(out.keys()):
        if k == "token":
            continue
        v = out[k]
        if not k.lower().startswith("has_") and _SECRET_FIELD_KEY_RE.search(k):
            if isinstance(v, str) and v.strip() == REDACTED_SENTINEL:
                if not target_ok:
                    raise ValueError(
                        f"Cannot reuse stored secret '{k}' when the backend endpoint target changed; "
                        "re-enter it explicitly."
                    )
                if k in old:
                    out[k] = copy.deepcopy(old[k])
                else:
                    out[k] = ""
        elif isinstance(v, str) and "<redacted>@" in v:
            out[k] = _maybe_restore_url_userinfo(v, old.get(k))
    return out


def _restore_or_reject_redacted_path(val: str, prev_val: Any, fkey: str) -> str:
    """Restore a legacy `[REDACTED]` Windows user path if it matches the stored path, else reject it."""
    if not isinstance(val, str) or REDACTED_SENTINEL not in val:
        return val
    prev_s = prev_val.strip() if isinstance(prev_val, str) else ""
    if prev_s and REDACTED_SENTINEL not in prev_s and redact_text_secrets(prev_s) == val.strip():
        return prev_s
    raise ValueError(
        f"{fkey} contains redacted placeholder '{REDACTED_SENTINEL}'; "
        "enter the real filesystem path."
    )


def _validate_ssh_host_val(raw_host: Any, field: str) -> str:
    if not isinstance(raw_host, str) or not raw_host.strip():
        raise ValueError(f"{field} must be a non-empty string.")
    h = raw_host.strip()
    if h.startswith("-"):
        raise ValueError(f"{field} must not start with '-': {h!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in h):
        raise ValueError(f"{field} contains invalid whitespace or control characters.")
    if "@" in h:
        if h.count("@") != 1:
            raise ValueError(f"{field} contains invalid '@' syntax.")
        u_part, h_part = h.split("@", 1)
        if not u_part or u_part.startswith("-") or not h_part or h_part.startswith("-"):
            raise ValueError(f"{field} user@host target is invalid.")
    return h


def _validate_ssh_user_val(raw_user: Any, field: str) -> str:
    if raw_user is None or raw_user == "":
        return ""
    if not isinstance(raw_user, str):
        raise ValueError(f"{field} must be a string.")
    u = raw_user.strip()
    if not u:
        return ""
    if u.startswith("-"):
        raise ValueError(f"{field} must not start with '-': {u!r}")
    if "@" in u or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in u):
        raise ValueError(f"{field} contains invalid characters.")
    return u


def _validate_ssh_port_val(raw_port: Any, field: str) -> int:
    if isinstance(raw_port, bool):
        raise ValueError(f"{field} must be an integer between 1 and 65535.")
    if isinstance(raw_port, float) and (not math.isfinite(raw_port) or not raw_port.is_integer()):
        raise ValueError(f"{field} must be an integer between 1 and 65535.")
    try:
        iv = int(raw_port)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{field} must be an integer between 1 and 65535.") from exc
    if iv < 1 or iv > 65535:
        raise ValueError(f"{field} must be between 1 and 65535.")
    return iv


def _validate_ssh_identity_file_val(
    raw_id: Any,
    field: str,
    *,
    workspace_root: Path | None = None,
) -> str:
    if raw_id is None or raw_id == "":
        return ""
    if not isinstance(raw_id, str):
        raise ValueError(f"{field} must be a string path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_id):
        raise ValueError(f"{field} contains invalid control characters.")
    s = raw_id.strip()
    if not s:
        return ""
    if s.startswith("-"):
        raise ValueError(f"{field} must not start with '-'.")
    ok, reason = is_safe_ssh_key_path(s)
    if not ok:
        raise ValueError(f"{field}: {reason}")
    if workspace_root is not None:
        p = Path(os.path.expandvars(s)).expanduser()
        cand = p if p.is_absolute() else (workspace_root / p)
        ok_c, reason_c = is_safe_ssh_key_path(cand)
        if not ok_c:
            raise ValueError(f"{field}: {reason_c}")
    return s


def _validate_ssh_options_and_bin(
    mapping: dict[str, Any],
    prefix: str,
    *,
    allow_custom: bool = False,
) -> None:
    """Validate `ssh_options`, `ssh_bin`, `remote_python`, and `remote_git_bin` via locked `ssh_offload` helpers."""
    has_opts = "ssh_options" in mapping and mapping["ssh_options"] is not None
    has_bin = "ssh_bin" in mapping and mapping["ssh_bin"] is not None
    has_rpy = "remote_python" in mapping and mapping["remote_python"] is not None
    has_rgit = "remote_git_bin" in mapping and mapping["remote_git_bin"] is not None
    if not has_opts and not has_bin and not has_rpy and not has_rgit:
        return
    from .backends.ssh_offload import (
        validate_remote_git_bin,
        validate_remote_python,
        validate_ssh_bin,
        validate_ssh_options,
    )

    if has_opts:
        raw_opts = mapping["ssh_options"]
        if not isinstance(raw_opts, list):
            raise ValueError(f"{prefix}.ssh_options must be a list of strings.")
        try:
            cleaned_opts = validate_ssh_options(raw_opts)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"{prefix}.ssh_options: {exc}") from exc
        if isinstance(cleaned_opts, list):
            mapping["ssh_options"] = cleaned_opts

    if has_bin:
        raw_bin = mapping["ssh_bin"]
        if not isinstance(raw_bin, str):
            raise ValueError(f"{prefix}.ssh_bin must be a string.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_bin):
            raise ValueError(f"{prefix}.ssh_bin contains invalid control characters.")
        if raw_bin.strip():
            try:
                cleaned_bin = validate_ssh_bin(raw_bin, allow_custom=allow_custom)
            except (ValueError, PermissionError, TypeError) as exc:
                raise ValueError(f"{prefix}.ssh_bin: {exc}") from exc
            if isinstance(cleaned_bin, str):
                mapping["ssh_bin"] = cleaned_bin
        else:
            mapping["ssh_bin"] = ""

    if has_rpy:
        raw_rpy = mapping["remote_python"]
        if not isinstance(raw_rpy, str):
            raise ValueError(f"{prefix}.remote_python must be a string.")
        if raw_rpy.strip():
            try:
                mapping["remote_python"] = validate_remote_python(raw_rpy, allow_custom=allow_custom)
            except (ValueError, PermissionError, TypeError) as exc:
                raise ValueError(f"{prefix}.remote_python: {exc}") from exc
        else:
            mapping["remote_python"] = ""

    if has_rgit:
        raw_rgit = mapping["remote_git_bin"]
        if not isinstance(raw_rgit, str):
            raise ValueError(f"{prefix}.remote_git_bin must be a string.")
        if raw_rgit.strip():
            try:
                mapping["remote_git_bin"] = validate_remote_git_bin(raw_rgit, allow_custom=allow_custom)
            except (ValueError, PermissionError, TypeError) as exc:
                raise ValueError(f"{prefix}.remote_git_bin: {exc}") from exc
        else:
            mapping["remote_git_bin"] = ""


def _validate_ssh_remote_dirs(
    mapping: dict[str, Any],
    prefix: str,
    *,
    reject_empty_fc: bool = False,
    fallback_fc_dir: str = "",
) -> None:
    """Validate canonical SSH remote directory fields and reject deprecated `remote_root`."""
    _cfg_validate_ssh_remote_dirs(
        mapping,
        prefix,
        reject_empty_fc=reject_empty_fc,
        fallback_fc_dir=fallback_fc_dir,
    )


def _is_blocked_link_local_or_metadata_host(hostname: str) -> bool:
    from .config import is_blocked_metadata_or_link_local_host

    return is_blocked_metadata_or_link_local_host(hostname)


def _validate_http_url_val(raw_url: Any, field: str) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"{field} must be a non-empty http(s) URL.")
    u = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in u):
        raise ValueError(f"{field} contains invalid whitespace or control characters.")
    if "<redacted>@" in u:
        raise ValueError(
            f"{field} contains a redacted credential placeholder that did not match the stored URL; "
            "re-enter the URL credentials explicitly."
        )
    parsed = urllib.parse.urlsplit(u)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"{field} scheme must be 'http' or 'https', got {scheme!r}.")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError(f"{field} must include a valid hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} has an invalid port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{field} port must be between 1 and 65535.")
    if _is_blocked_link_local_or_metadata_host(host):
        raise ValueError(f"{field} targets a blocked link-local or cloud metadata host ({host!r}).")
    return u


def _merge_omitted_pool_fields(
    raw_pools: Any,
    baseline_pools: Any,
) -> Any:
    """Preserve existing `effort`, `account_group`, and `worker_names` across unchanged, shrink, and grow updates."""
    if not isinstance(raw_pools, list) or not isinstance(baseline_pools, list):
        return raw_pools
    by_name = {
        str(bp.get("name") or "").strip().lower(): bp
        for bp in baseline_pools
        if isinstance(bp, dict) and str(bp.get("name") or "").strip()
    }
    reserved_names: set[str] = set()
    for item in raw_pools:
        if isinstance(item, dict) and isinstance(item.get("worker_names"), list):
            for w in item["worker_names"]:
                if isinstance(w, str):
                    try:
                        reserved_names.add(normalize_worker_id(w, allow_empty=False))
                    except ValueError:
                        pass
    merged_pools: list[Any] = []
    pending_topup: list[tuple[dict[str, Any], list[str], int]] = []
    for item in raw_pools:
        if not isinstance(item, dict):
            merged_pools.append(item)
            continue
        raw_name = item.get("name")
        pname = raw_name.strip().lower() if isinstance(raw_name, str) else ""
        prev = by_name.get(pname)
        if prev is None:
            merged_pools.append(item)
            continue
        merged_item = copy.deepcopy(item)
        if "effort" not in merged_item and isinstance(prev.get("effort"), str) and prev["effort"].strip():
            merged_item["effort"] = prev["effort"]
        if "account_group" not in merged_item and isinstance(prev.get("account_group"), str) and prev["account_group"].strip():
            merged_item["account_group"] = prev["account_group"]
        if "worker_names" not in merged_item:
            prev_names = prev.get("worker_names")
            req_w = merged_item.get("workers")
            if (
                isinstance(prev_names, list)
                and prev_names
                and _is_real_int(req_w)
                and 1 <= req_w <= MAX_WORKERS
            ):
                try:
                    norm_prev = [normalize_worker_id(str(w), allow_empty=False) for w in prev_names]
                except ValueError:
                    norm_prev = []
                kept = [
                    w for w in norm_prev
                    if not is_reserved_worker_id(w) and w not in reserved_names
                ]
                if kept:
                    if req_w <= len(kept):
                        chosen = kept[:req_w]
                        merged_item["worker_names"] = chosen
                        reserved_names.update(chosen)
                    else:
                        reserved_names.update(kept)
                        pending_topup.append((merged_item, kept, req_w))
        merged_pools.append(merged_item)

    if pending_topup:
        cursor = 0
        for merged_item, kept, req_w in pending_topup:
            extra: list[str] = []
            need = req_w - len(kept)
            while len(extra) < need:
                lbl = _index_to_worker_label(cursor)
                cursor += 1
                if lbl not in reserved_names and not is_reserved_worker_id(lbl):
                    reserved_names.add(lbl)
                    extra.append(lbl)
            merged_item["worker_names"] = kept + extra
    return merged_pools


def _validate_bounded_section(
    section: str,
    sec_in: Any,
    sec_out: dict[str, Any],
    errors: dict[str, str],
    *,
    workspace_root: Path | None = None,
) -> bool:
    """Validate one section against `CONFIG_FIELD_BOUNDS`, writing field-keyed messages into `errors`."""
    if not isinstance(sec_in, dict):
        errors[section] = "Must be a JSON object."
        return False
    for field, spec in CONFIG_FIELD_BOUNDS[section].items():
        if field not in sec_in:
            continue
        val = sec_in[field]
        fkey = f"{section}.{field}"
        if spec.get("allow_none") and val is None:
            sec_out[field] = "" if spec["type"] == "str" else None
            continue
        ftype = spec["type"]
        if ftype == "bool":
            if not isinstance(val, bool):
                errors[fkey] = "Must be a boolean."
            else:
                sec_out[field] = val
        elif ftype == "enum":
            choices = spec["choices"]
            if not isinstance(val, str) or val.strip().lower() not in choices:
                quoted = ", ".join(f"'{c}'" for c in choices)
                errors[fkey] = f"Must be one of: {quoted}."
            else:
                sec_out[field] = val.strip().lower()
        elif ftype == "str":
            if section == "submission" and field == "ssh_key_path":
                cleaned = _clean_path_str(val, fkey, errors)
                if fkey not in errors and cleaned:
                    try:
                        cleaned = _restore_or_reject_redacted_path(cleaned, sec_out.get(field), fkey)
                        cleaned = _validate_ssh_identity_file_val(cleaned, fkey, workspace_root=workspace_root)
                    except ValueError as exc:
                        errors[fkey] = str(exc)
                if fkey not in errors:
                    sec_out[field] = cleaned
            elif not isinstance(val, str):
                errors[fkey] = "Must be a string."
            elif any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
                errors[fkey] = "Contains invalid control characters."
            elif spec.get("non_empty") and not val.strip():
                errors[fkey] = "Must be a non-empty string."
            else:
                sec_out[field] = val.strip() if spec.get("non_empty") else val
        elif ftype == "int":
            lo = int(spec["min"])
            hi = int(spec["max"])
            parsed_i = (
                _parse_auto_or_int(val, fkey, lo, hi, errors)
                if spec.get("allow_auto")
                else _parse_int_range(val, fkey, lo, hi, errors)
            )
            if parsed_i is not None:
                sec_out[field] = parsed_i
        elif ftype == "num":
            lo_f = float(spec["min"])
            hi_f = float(spec["max"])
            lo_excl = bool(spec.get("min_exclusive"))
            parsed_f = (
                _parse_auto_or_float(val, fkey, lo_f, hi_f, errors, min_exclusive=lo_excl)
                if spec.get("allow_auto")
                else _parse_float_range(val, fkey, lo_f, hi_f, errors, min_exclusive=lo_excl)
            )
            if parsed_f is not None:
                sec_out[field] = parsed_f
    return True


def _backup_and_write_config_locked(cfg: FleetConfig) -> bool:
    """Persist `cfg.data` and update `.json.bak` while holding the config sidecar `file_lock`.

    Returns True only when a valid existing config file was backed up to `.json.bak`.
    """
    if is_link_or_junction(cfg.config_path):
        raise ValueError(f"Refusing to overwrite symlink/junction config file: {cfg.config_path}")
    cfg.config_path.parent.mkdir(parents=True, exist_ok=True)
    backup_written = False
    if cfg.config_path.is_file():
        try:
            existing = cfg.config_path.read_bytes()
            if existing.strip():
                parsed = json.loads(
                    existing.decode("utf-8-sig"),
                    parse_constant=_reject_json_constant,
                )
                if isinstance(parsed, dict):
                    FleetConfig._normalize_data(parsed)
                    bak_path = cfg.config_path.with_suffix(".json.bak")
                    if not is_link_or_junction(bak_path):
                        atomic_write_bytes(bak_path, existing, mode=0o600)
                        backup_written = True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
            pass
    payload = json.dumps(cfg.data, indent=2, allow_nan=False) + "\n"
    atomic_write_text(cfg.config_path, payload, mode=0o600)
    cfg._stat_key = cfg._read_stat_key()
    cfg.last_backup_written = backup_written
    return backup_written


def _sanitize_baseline_config(current_data: Any) -> dict[str, Any]:
    """Merge `current_data` onto schema_version 2 `DEFAULT_CONFIG`, preserving valid schema types."""
    out = copy.deepcopy(DEFAULT_CONFIG)
    out["schema_version"] = CONFIG_SCHEMA_VERSION
    if not isinstance(current_data, dict):
        return out

    for k, v in current_data.items():
        if k in _LEGACY_CONFIG_KEYS or k in _META_SETTINGS_KEYS or k == "schema_version":
            continue
        if k == "pools":
            try:
                out["pools"] = _validate_pools_input(v)
            except (ValueError, TypeError, OverflowError):
                pass
            continue
        if k in DEFAULT_CONFIG and isinstance(DEFAULT_CONFIG[k], dict):
            if not isinstance(v, dict):
                continue
            default_sec = DEFAULT_CONFIG[k]
            sec_out = out[k]
            if k == "backend":
                if isinstance(v.get("provider"), str) and v["provider"].strip():
                    sec_out["provider"] = v["provider"].strip()
                if isinstance(v.get("fallback_local"), bool):
                    sec_out["fallback_local"] = v["fallback_local"]
                if isinstance(v.get("nodes"), list) and all(
                    isinstance(n, dict) and not _has_non_finite(n) for n in v["nodes"]
                ):
                    sec_out["nodes"] = copy.deepcopy(v["nodes"])
                if isinstance(v.get("options"), dict) and not _has_non_finite(v["options"]):
                    sec_out["options"] = copy.deepcopy(v["options"])
                for sk, sv in v.items():
                    if sk not in ("provider", "fallback_local", "nodes", "options") and not _has_non_finite(sv):
                        sec_out[sk] = copy.deepcopy(sv)
                continue

            bound_sec = CONFIG_FIELD_BOUNDS.get(k)
            for sk, sv in v.items():
                spec = bound_sec.get(sk) if bound_sec is not None else None
                if spec is not None:
                    if spec.get("allow_none") and sv is None:
                        sec_out[sk] = "" if spec["type"] == "str" else None
                    elif spec.get("allow_auto") and isinstance(sv, str) and sv.strip().lower() == "auto":
                        sec_out[sk] = "auto"
                    elif spec["type"] == "bool":
                        if isinstance(sv, bool):
                            sec_out[sk] = sv
                    elif spec["type"] == "enum":
                        if isinstance(sv, str) and sv.strip().lower() in spec["choices"]:
                            sec_out[sk] = sv.strip().lower()
                    elif spec["type"] == "str":
                        if isinstance(sv, str):
                            sec_out[sk] = sv
                    elif spec["type"] == "int":
                        if _is_real_int(sv):
                            sec_out[sk] = sv
                    elif spec["type"] == "num":
                        if _is_real_num(sv):
                            try:
                                fv = float(sv)
                                if math.isfinite(fv):
                                    sec_out[sk] = sv if _is_real_int(sv) else fv
                            except (OverflowError, ValueError):
                                pass
                    continue
                if sk not in default_sec:
                    if not _has_non_finite(sv):
                        sec_out[sk] = copy.deepcopy(sv)
                    continue
                dval = default_sec[sk]
                if isinstance(dval, bool):
                    if isinstance(sv, bool):
                        sec_out[sk] = sv
                elif _is_real_int(dval):
                    if _is_real_int(sv):
                        sec_out[sk] = sv
                elif isinstance(dval, float):
                    if _is_real_num(sv):
                        try:
                            fv = float(sv)
                            if math.isfinite(fv):
                                sec_out[sk] = fv
                        except (OverflowError, ValueError):
                            pass
                elif isinstance(dval, list):
                    if isinstance(sv, list) and all(isinstance(tok, str) for tok in sv):
                        sec_out[sk] = list(sv)
                elif isinstance(dval, dict):
                    if isinstance(sv, dict) and not _has_non_finite(sv):
                        merged_nested = copy.deepcopy(dval)
                        for nk, nv in sv.items():
                            if nk not in dval:
                                merged_nested[nk] = copy.deepcopy(nv)
                            elif isinstance(dval[nk], bool) and isinstance(nv, bool):
                                merged_nested[nk] = nv
                            elif isinstance(dval[nk], float) and _is_real_num(nv):
                                try:
                                    fv = float(nv)
                                    if math.isfinite(fv):
                                        merged_nested[nk] = fv
                                except (OverflowError, ValueError):
                                    pass
                            elif isinstance(dval[nk], list) and isinstance(nv, list) and all(isinstance(x, str) for x in nv):
                                merged_nested[nk] = list(nv)
                            elif isinstance(dval[nk], str) and (
                                isinstance(nv, str)
                                or (nk == "probe_cmd" and isinstance(nv, list) and all(isinstance(x, str) for x in nv))
                            ):
                                merged_nested[nk] = copy.deepcopy(nv)
                        sec_out[sk] = merged_nested
                elif isinstance(dval, str):
                    if isinstance(sv, str):
                        sec_out[sk] = sv
                else:
                    if not _has_non_finite(sv):
                        sec_out[sk] = copy.deepcopy(sv)
        elif k == "aggressiveness":
            if isinstance(v, str) and v.strip().lower() in AGGRESSIVENESS_PROFILES:
                out["aggressiveness"] = v.strip().lower()
        elif k in ("github_handle", "workspace_dir"):
            if isinstance(v, str):
                out[k] = v
        else:
            if not _has_non_finite(v):
                out[k] = copy.deepcopy(v)

    # Guarantee clean schema_version 2 invariants on the baseline
    try:
        out["pools"] = normalize_pools(out.get("pools"))
    except (ValueError, TypeError, OverflowError):
        out["pools"] = normalize_pools(None)
    sub_n = out["submission"].get("submitters", "auto")
    if isinstance(sub_n, str) and sub_n.strip().lower() == "auto":
        out["submission"]["submitters"] = "auto"
    elif not _is_real_int(sub_n) or not (1 <= sub_n <= MAX_SUBMITTERS):
        out["submission"]["submitters"] = "auto"
    if isinstance(out.get("overseer"), dict):
        out["overseer"].setdefault("max_proof_bytes", DEFAULT_MAX_PROOF_BYTES)
    out["schema_version"] = CONFIG_SCHEMA_VERSION
    return out


def _validate_pools_with_field_errors(
    raw_pools: Any,
    errors: dict[str, str],
) -> list[dict[str, Any]] | None:
    """Validate pools and emit `pools.<idx>.<field>` keys plus cross-pool `pools` errors."""
    if not isinstance(raw_pools, list) or not raw_pools:
        errors["pools"] = "pools must be a non-empty list of pool objects."
        return None

    pool_bounds = CONFIG_FIELD_BOUNDS.get("pools")
    pb_map = pool_bounds if isinstance(pool_bounds, dict) else {}
    w_spec = pb_map.get("workers") if isinstance(pb_map.get("workers"), dict) else {}
    w_min = int(w_spec.get("min", 1))
    w_max = int(w_spec.get("max", MAX_WORKERS))

    seen_names: set[str] = set()
    used_workers: set[str] = set()
    total_workers = 0
    has_err = False

    def _set_err(key: str, msg: str) -> None:
        nonlocal has_err
        has_err = True
        if key not in errors:
            errors[key] = msg

    for idx, item in enumerate(raw_pools):
        if not isinstance(item, dict):
            _set_err(f"pools.{idx}", "Must be an object.")
            continue

        if "name" in item:
            nm_val = item["name"]
            if not isinstance(nm_val, str):
                _set_err(f"pools.{idx}.name", "Must be a string.")
            elif any(ord(ch) < 32 or ord(ch) == 127 for ch in nm_val):
                _set_err(f"pools.{idx}.name", "Contains invalid control characters.")
            else:
                nm = nm_val.strip().lower()
                if not nm:
                    _set_err(f"pools.{idx}.name", "Cannot be empty.")
                elif not _POOL_NAME_RE.fullmatch(nm):
                    _set_err(f"pools.{idx}.name", "Must match ^[a-z0-9][a-z0-9_-]{0,63}$.")
                elif nm in seen_names:
                    _set_err(f"pools.{idx}.name", f"Duplicate pool name '{nm}'.")
                else:
                    seen_names.add(nm)
        else:
            def_nm = str(DEFAULT_POOL.get("name") or "default").strip().lower()
            if def_nm in seen_names:
                _set_err(f"pools.{idx}.name", f"Duplicate pool name '{def_nm}'.")
            else:
                seen_names.add(def_nm)

        if "harness" in item:
            hv = item["harness"]
            if not isinstance(hv, str) or hv.strip().lower() not in VALID_HARNESSES:
                _set_err(f"pools.{idx}.harness", f"Must be one of: {', '.join(VALID_HARNESSES)}.")

        if "model" in item:
            mv = item["model"]
            if not isinstance(mv, str):
                _set_err(f"pools.{idx}.model", "Must be a string.")
            elif any(ord(ch) < 32 or ord(ch) == 127 for ch in mv):
                _set_err(f"pools.{idx}.model", "Contains invalid control characters.")
            elif not mv.strip():
                _set_err(f"pools.{idx}.model", "Cannot be empty.")
            else:
                try:
                    validate_pool_model(mv)
                except ValueError as exc:
                    _set_err(f"pools.{idx}.model", str(exc))

        if "effort" in item:
            ev = item["effort"]
            if not isinstance(ev, str) or ev.strip().lower() not in VALID_POOL_EFFORTS:
                _set_err(f"pools.{idx}.effort", f"Must be one of: {', '.join(VALID_POOL_EFFORTS)}.")

        if "tier" in item:
            tv = item["tier"]
            if not isinstance(tv, str) or tv.strip().lower() not in VALID_POOL_TIERS:
                _set_err(f"pools.{idx}.tier", f"Must be one of: {', '.join(VALID_POOL_TIERS)}.")

        if "on_quota_hit" in item:
            qv = item["on_quota_hit"]
            if not isinstance(qv, str) or qv.strip().lower() not in VALID_QUOTA_POLICIES:
                _set_err(f"pools.{idx}.on_quota_hit", f"Must be one of: {', '.join(VALID_QUOTA_POLICIES)}.")

        if "node_affinity" in item:
            nav = item["node_affinity"]
            if not isinstance(nav, str):
                _set_err(f"pools.{idx}.node_affinity", "Must be a string.")
            elif any(ord(ch) < 32 or ord(ch) == 127 for ch in nav):
                _set_err(f"pools.{idx}.node_affinity", "Contains invalid control characters.")
            elif not nav.strip():
                _set_err(f"pools.{idx}.node_affinity", "Cannot be empty.")

        eff_w_count: int | None = None
        if "worker_names" in item and item["worker_names"] is not None:
            wn = item["worker_names"]
            if not isinstance(wn, list) or not wn:
                _set_err(f"pools.{idx}.worker_names", "Must be a non-empty list of worker IDs.")
            else:
                valid_wn: list[str] = []
                for w in wn:
                    if not isinstance(w, str):
                        _set_err(f"pools.{idx}.worker_names", "Worker ID entries must be strings.")
                        break
                    try:
                        nw = normalize_worker_id(w, allow_empty=False)
                    except ValueError as exc:
                        _set_err(f"pools.{idx}.worker_names", str(exc))
                        break
                    if is_reserved_worker_id(nw):
                        _set_err("pools", f"pools[{idx}] contains reserved worker ID {nw!r}.")
                        break
                    if nw in used_workers:
                        _set_err(f"pools.{idx}.worker_names", f"Duplicate worker ID '{nw}' across pools.")
                        break
                    used_workers.add(nw)
                    valid_wn.append(nw)
                if len(valid_wn) == len(wn):
                    eff_w_count = len(valid_wn)

        if "workers" in item:
            wv = item["workers"]
            if not _is_real_int(wv) or wv < w_min or wv > w_max:
                _set_err(f"pools.{idx}.workers", f"Must be an integer between {w_min} and {w_max}.")
            elif eff_w_count is not None and wv != eff_w_count:
                _set_err(
                    f"pools.{idx}.workers",
                    f"Must match len(worker_names) ({eff_w_count}).",
                )
            else:
                eff_w_count = wv
        elif eff_w_count is None:
            eff_w_count = int(DEFAULT_POOL.get("workers", 4))

        if eff_w_count is not None:
            total_workers += eff_w_count

    if total_workers > w_max:
        _set_err("pools", f"Total workers across all pools ({total_workers}) exceeds maximum ({w_max}).")

    if has_err:
        return None
    try:
        return _validate_pools_input(raw_pools)
    except (ValueError, TypeError, OverflowError) as exc:
        msg = str(exc)
        m = _POOL_FIELD_ERR_RE.match(msg)
        if m:
            errors[f"pools.{m.group(1)}.{m.group(2)}"] = msg
        else:
            errors["pools"] = msg
        return None


def validate_settings_payload(
    payload: dict[str, Any],
    current_data: dict[str, Any],
    *,
    workspace_root: Path | None = None,
    config_dir: Path | None = None,
    allow_plugins: bool | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate and normalize a schema_version 2 Settings payload against shared config bounds."""
    errors: dict[str, str] = {}
    out = _sanitize_baseline_config(current_data)
    if not isinstance(payload, dict):
        return out, {"_root": "Settings payload must be a JSON object."}
    if allow_plugins is None:
        if config_dir is not None and workspace_root is not None:
            plugins_allowed = (
                is_workspace_trusted_for_plugins(config_dir)
                and is_workspace_trusted_for_plugins(workspace_root)
            )
        elif workspace_root is not None:
            plugins_allowed = is_workspace_trusted_for_plugins(workspace_root)
        elif config_dir is not None:
            plugins_allowed = is_workspace_trusted_for_plugins(config_dir)
        else:
            plugins_allowed = False
    else:
        plugins_allowed = bool(allow_plugins)

    # Reject legacy v1 top-level keys explicitly
    for legacy_key in _LEGACY_CONFIG_KEYS:
        if legacy_key in payload:
            replacement = "submission.submitters" if legacy_key == "submitter_count" else "pools"
            errors[legacy_key] = (
                f"Legacy v1 key '{legacy_key}' is not supported in schema_version {CONFIG_SCHEMA_VERSION}; "
                f"configure '{replacement}' instead."
            )

    if "schema_version" in payload:
        sv = payload.get("schema_version")
        if not _is_real_int(sv) or sv != CONFIG_SCHEMA_VERSION:
            errors["schema_version"] = f"Must be integer {CONFIG_SCHEMA_VERSION}."

    # Top-level identity & aggressiveness
    if "github_handle" in payload:
        raw_h_val = payload.get("github_handle")
        if not isinstance(raw_h_val, str):
            errors["github_handle"] = "Must be a string GitHub username."
        else:
            raw_h = raw_h_val.strip()
            if raw_h and not is_valid_github_handle(raw_h):
                errors["github_handle"] = "Must be a valid GitHub username (alphanumeric/hyphens, 1-39 chars)."
            else:
                out["github_handle"] = raw_h

    if "aggressiveness" in payload:
        raw_agg = payload.get("aggressiveness")
        if not isinstance(raw_agg, str):
            errors["aggressiveness"] = "Must be one of: quiet, balanced, max."
        else:
            agg = raw_agg.strip().lower()
            if agg not in AGGRESSIVENESS_PROFILES:
                errors["aggressiveness"] = "Must be one of: quiet, balanced, max."
            else:
                out["aggressiveness"] = agg

    # Worker pools, preserving omitted effort / unchanged worker_names
    if "pools" in payload:
        merged_pools_in = _merge_omitted_pool_fields(payload.get("pools"), out.get("pools"))
        validated_pools = _validate_pools_with_field_errors(merged_pools_in, errors)
        if validated_pools is not None:
            out["pools"] = validated_pools

    # Bounded declarative sections driven by CONFIG_FIELD_BOUNDS
    if "resources" in payload:
        _validate_bounded_section("resources", payload.get("resources"), out["resources"], errors)

    if "submission" in payload:
        _validate_bounded_section("submission", payload.get("submission"), out["submission"], errors, workspace_root=workspace_root)

    if "discovery" in payload:
        disc_in = payload.get("discovery")
        if _validate_bounded_section("discovery", disc_in, out["discovery"], errors, workspace_root=workspace_root):
            disc_out = out["discovery"]
            if isinstance(disc_in, dict) and "exclude_keywords" in disc_in:
                raw_ek = disc_in["exclude_keywords"]
                if not isinstance(raw_ek, list) or any(
                    not isinstance(x, str) or not x.strip() or _CONTROL_CHAR_RE.search(x) for x in raw_ek
                ):
                    errors["discovery.exclude_keywords"] = "Must be a list of non-empty strings without control characters."
                else:
                    disc_out["exclude_keywords"] = [x.strip() for x in raw_ek]
            if (
                "discovery.block_depth_gte" not in errors
                and "discovery.max_depth" not in errors
                and _is_real_int(disc_out.get("block_depth_gte"))
                and _is_real_int(disc_out.get("max_depth"))
                and disc_out["block_depth_gte"] <= disc_out["max_depth"]
            ):
                errors["discovery.block_depth_gte"] = "Must be strictly greater than discovery.max_depth."

    if "hygiene" in payload:
        _validate_bounded_section("hygiene", payload.get("hygiene"), out["hygiene"], errors, workspace_root=workspace_root)

    for extra_sec in ("armada", "node_agent", "cargo_pack"):
        if extra_sec in payload:
            _validate_bounded_section(
                extra_sec,
                payload.get(extra_sec),
                out.setdefault(extra_sec, copy.deepcopy(DEFAULT_CONFIG.get(extra_sec, {}))),
                errors,
                workspace_root=workspace_root,
            )

    # Overseer bounded fields + extra list/nested fields
    if "overseer" in payload:
        ov_in = payload.get("overseer")
        if _validate_bounded_section("overseer", ov_in, out["overseer"], errors):
            ov_out = out["overseer"]
            if "transient_skip_reason_patterns" in ov_in:
                raw_pats = ov_in["transient_skip_reason_patterns"]
                if not isinstance(raw_pats, list):
                    errors["overseer.transient_skip_reason_patterns"] = "Must be a list of regex strings."
                elif len(raw_pats) > _MAX_SKIP_PATTERNS:
                    errors["overseer.transient_skip_reason_patterns"] = (
                        f"At most {_MAX_SKIP_PATTERNS} patterns are allowed."
                    )
                else:
                    cleaned_pats: list[str] = []
                    for idx, pat in enumerate(raw_pats):
                        if not isinstance(pat, str) or not pat.strip():
                            errors["overseer.transient_skip_reason_patterns"] = (
                                f"Pattern #{idx + 1} must be a non-empty string."
                            )
                            break
                        if len(pat) > _MAX_SKIP_PATTERN_LEN:
                            errors["overseer.transient_skip_reason_patterns"] = (
                                f"Pattern #{idx + 1} exceeds {_MAX_SKIP_PATTERN_LEN} characters."
                            )
                            break
                        if has_nested_quantifier(pat):
                            errors["overseer.transient_skip_reason_patterns"] = (
                                f"Pattern #{idx + 1} contains nested quantifiers (ReDoS risk)."
                            )
                            break
                        try:
                            re.compile(pat)
                        except re.error as exc:
                            errors["overseer.transient_skip_reason_patterns"] = (
                                f"Pattern #{idx + 1} invalid regex: {exc}"
                            )
                            break
                        cleaned_pats.append(pat)
                    if "overseer.transient_skip_reason_patterns" not in errors:
                        ov_out["transient_skip_reason_patterns"] = cleaned_pats
            if "external_blocker" in ov_in:
                eb_in = ov_in["external_blocker"]
                if not isinstance(eb_in, dict):
                    errors["overseer.external_blocker"] = "Must be a JSON object."
                else:
                    eb_out = ov_out.setdefault(
                        "external_blocker",
                        copy.deepcopy(DEFAULT_CONFIG["overseer"]["external_blocker"]),
                    )
                    if "probe_cmd" in eb_in:
                        pc = eb_in["probe_cmd"]
                        if isinstance(pc, str):
                            if pc == "":
                                eb_out["probe_cmd"] = ""
                            elif not pc.strip():
                                errors["overseer.external_blocker.probe_cmd"] = (
                                    "Must be empty (disabled), a non-whitespace command string, or a list of non-empty strings."
                                )
                            elif _CONTROL_CHAR_RE.search(pc):
                                errors["overseer.external_blocker.probe_cmd"] = (
                                    "Contains invalid control characters."
                                )
                            else:
                                use_posix = (os.name != "nt") and not bool(re.search(r"[A-Za-z]:\\", pc))
                                try:
                                    parts = shlex.split(pc, posix=use_posix)
                                except ValueError as exc:
                                    errors["overseer.external_blocker.probe_cmd"] = (
                                        f"Invalid shell quoting: {exc}"
                                    )
                                else:
                                    if not parts or any(not p.strip() for p in parts):
                                        errors["overseer.external_blocker.probe_cmd"] = (
                                            "Must contain at least one non-empty token."
                                        )
                                    elif not plugins_allowed:
                                        errors["overseer.external_blocker.probe_cmd"] = (
                                            "Custom probe_cmd is blocked for untrusted workspaces."
                                        )
                                    else:
                                        eb_out["probe_cmd"] = pc.strip()
                        elif isinstance(pc, list) and all(isinstance(x, str) and x.strip() and "\x00" not in x for x in pc):
                            if pc and not plugins_allowed:
                                errors["overseer.external_blocker.probe_cmd"] = (
                                    "Custom probe_cmd is blocked for untrusted workspaces."
                                )
                            else:
                                eb_out["probe_cmd"] = list(pc)
                        else:
                            errors["overseer.external_blocker.probe_cmd"] = (
                                "Must be empty (disabled), a non-whitespace command string, or a list of non-empty strings."
                            )
                    if "watch_files" in eb_in:
                        wf = eb_in["watch_files"]
                        if not isinstance(wf, list) or not all(isinstance(x, str) for x in wf):
                            errors["overseer.external_blocker.watch_files"] = "Must be a list of file path strings."
                        else:
                            cleaned_wf: list[str] = []
                            for wf_raw in wf:
                                s_wf = wf_raw.strip()
                                if not s_wf:
                                    continue
                                if is_unc_or_network_path(s_wf):
                                    errors["overseer.external_blocker.watch_files"] = (
                                        "UNC or network paths are not permitted in watch_files."
                                    )
                                    break
                                if not plugins_allowed and workspace_root is not None:
                                    p_wf = Path(s_wf)
                                    if p_wf.is_absolute():
                                        try:
                                            ensure_contained_path(p_wf, workspace_root, allow_missing=True)
                                        except ValueError:
                                            errors["overseer.external_blocker.watch_files"] = (
                                                "watch_files outside workspace root are blocked for untrusted workspaces."
                                            )
                                            break
                                    elif ".." in p_wf.parts:
                                        errors["overseer.external_blocker.watch_files"] = (
                                            "watch_files escaping workspace root are blocked for untrusted workspaces."
                                        )
                                        break
                                cleaned_wf.append(s_wf)
                            if "overseer.external_blocker.watch_files" not in errors:
                                eb_out["watch_files"] = cleaned_wf
                    if "max_blocked_hours_before_recheck" in eb_in:
                        v = _parse_float_range(
                            eb_in["max_blocked_hours_before_recheck"],
                            "overseer.external_blocker.max_blocked_hours_before_recheck",
                            0.0,
                            168.0,
                            errors,
                            min_exclusive=True,
                        )
                        if v is not None:
                            eb_out["max_blocked_hours_before_recheck"] = v
                    if "probe_interval_sec" in eb_in:
                        v = _parse_float_range(
                            eb_in["probe_interval_sec"],
                            "overseer.external_blocker.probe_interval_sec",
                            10.0,
                            86400.0,
                            errors,
                        )
                        if v is not None:
                            eb_out["probe_interval_sec"] = v
            if (
                "overseer.claim_stale_minutes" not in errors
                and "overseer.claim_warn_minutes" not in errors
                and _is_real_num(ov_out.get("claim_stale_minutes"))
                and _is_real_num(ov_out.get("claim_warn_minutes"))
                and float(ov_out["claim_stale_minutes"]) < float(ov_out["claim_warn_minutes"])
            ):
                errors["overseer.claim_stale_minutes"] = "Must be >= overseer.claim_warn_minutes."
            if "nudge_command_argv" in ov_in:
                raw_argv = ov_in["nudge_command_argv"]
                if raw_argv is None or raw_argv == "":
                    ov_out["nudge_command_argv"] = []
                elif isinstance(raw_argv, list):
                    if raw_argv and not plugins_allowed:
                        errors["overseer.nudge_command_argv"] = (
                            "Custom nudge_command_argv is blocked for untrusted workspaces."
                        )
                    else:
                        cleaned: list[str] = []
                        for idx, tok in enumerate(raw_argv):
                            if not isinstance(tok, str) or not tok or not tok.strip() or "\x00" in tok:
                                errors["overseer.nudge_command_argv"] = f"Argument #{idx + 1} must be a non-empty string."
                                break
                            cleaned.append(tok)
                        if "overseer.nudge_command_argv" not in errors:
                            ov_out["nudge_command_argv"] = cleaned
                else:
                    errors["overseer.nudge_command_argv"] = "Must be a JSON array of command arguments (shell=False)."
            for ov_map_key, is_effort_map in (
                ("models", False),
                ("efforts", True),
                ("critic_models", False),
                ("critic_efforts", True),
            ):
                if ov_map_key not in ov_in:
                    continue
                raw_map = ov_in[ov_map_key]
                if not isinstance(raw_map, dict):
                    errors[f"overseer.{ov_map_key}"] = "Must be a JSON object mapping harness names to values."
                    continue
                cleaned_map: dict[str, str] = {}
                for raw_hk, raw_val in raw_map.items():
                    hk = str(raw_hk or "").strip().lower()
                    if not hk or _CONTROL_CHAR_RE.search(hk):
                        errors[f"overseer.{ov_map_key}"] = "Harness keys must be non-empty strings without control characters."
                        break
                    if raw_val is None:
                        continue
                    if not isinstance(raw_val, str):
                        errors[f"overseer.{ov_map_key}.{hk}"] = "Must be a string."
                        continue
                    val_s = raw_val.strip()
                    if not val_s:
                        continue
                    try:
                        cleaned_map[hk] = (
                            _validate_pool_effort(val_s.lower())
                            if is_effort_map
                            else validate_pool_model(val_s)
                        )
                    except ValueError as exc:
                        errors[f"overseer.{ov_map_key}.{hk}"] = str(exc)
                ov_out[ov_map_key] = cleaned_map

    # Backend
    if "backend" in payload:
        be_in = payload.get("backend")
        if not isinstance(be_in, dict):
            errors["backend"] = "Must be a JSON object."
        else:
            be_out = out["backend"]
            cur_be = current_data.get("backend") if isinstance(current_data, dict) and isinstance(current_data.get("backend"), dict) else {}
            cur_nodes_by_id: dict[str, dict[str, Any]] = {}
            if isinstance(cur_be.get("nodes"), list):
                for cn in cur_be["nodes"]:
                    if isinstance(cn, dict) and isinstance(cn.get("id"), str) and cn["id"].strip():
                        cur_nodes_by_id[cn["id"].strip()] = cn
            cur_opts = cur_be.get("options") if isinstance(cur_be.get("options"), dict) else {}

            if "provider" in be_in:
                raw_prov = be_in["provider"]
                if not isinstance(raw_prov, str):
                    errors["backend.provider"] = (
                        "Must be 'local', 'ssh', 'http', 'hybrid', or a trusted 'package.module:ClassName'."
                    )
                else:
                    prov = raw_prov.strip()
                    if prov.lower() in _BUILTIN_PROVIDER_NAMES:
                        be_out["provider"] = prov.lower() or "local"
                    elif _PROVIDER_SPEC_RE.fullmatch(prov):
                        if not plugins_allowed:
                            errors["backend.provider"] = (
                                f"Custom backend provider '{prov}' is blocked for untrusted workspaces. "
                                "Use a built-in provider ('local', 'ssh', 'http', 'hybrid') or trust this workspace first."
                            )
                        else:
                            be_out["provider"] = prov
                    else:
                        errors["backend.provider"] = (
                            "Must be 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
                        )
            if "fallback_local" in be_in:
                fl = be_in["fallback_local"]
                if not isinstance(fl, bool):
                    errors["backend.fallback_local"] = "Must be a boolean."
                else:
                    be_out["fallback_local"] = fl
            if "nodes" in be_in:
                nodes_in = be_in["nodes"]
                if not isinstance(nodes_in, list):
                    errors["backend.nodes"] = "Must be a list of node objects."
                else:
                    cleaned_nodes: list[dict[str, Any]] = []
                    seen_nids: set[str] = set()
                    for idx, node in enumerate(nodes_in):
                        if not isinstance(node, dict):
                            errors["backend.nodes"] = f"backend.nodes[{idx}] must be an object."
                            break
                        if _has_non_finite(node):
                            errors["backend.nodes"] = f"backend.nodes[{idx}] contains non-finite numbers."
                            break
                        raw_nid = node.get("id")
                        if not isinstance(raw_nid, str) or not raw_nid.strip():
                            errors["backend.nodes"] = f"backend.nodes[{idx}].id must be a non-empty string."
                            break
                        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_nid):
                            errors["backend.nodes"] = f"backend.nodes[{idx}].id contains invalid control characters."
                            break
                        nid = raw_nid.strip()
                        if nid in seen_nids:
                            errors["backend.nodes"] = f"Duplicate backend node id '{nid}'."
                            break
                        seen_nids.add(nid)
                        raw_tr = node.get("transport")
                        if not isinstance(raw_tr, str) or raw_tr.strip().lower() not in _VALID_TRANSPORTS:
                            errors["backend.nodes"] = (
                                f"backend.nodes[{idx}].transport must be one of: local, ssh, http."
                            )
                            break
                        tr = raw_tr.strip().lower()
                        try:
                            norm_node = _restore_secret_fields(node, cur_nodes_by_id.get(nid))
                            norm_node["id"] = nid
                            norm_node["transport"] = tr
                            if "tags" in norm_node:
                                tags = norm_node["tags"]
                                if not isinstance(tags, list) or any(
                                    not isinstance(t, str) or not t.strip() for t in tags
                                ):
                                    raise ValueError(
                                        f"backend.nodes[{idx}].tags must be a list of non-empty strings."
                                    )
                                norm_node["tags"] = [t.strip() for t in tags]
                            if "allow_insecure_http" in norm_node and not isinstance(norm_node["allow_insecure_http"], bool):
                                raise ValueError(f"backend.nodes[{idx}].allow_insecure_http must be a boolean.")
                            if tr == "ssh":
                                norm_node["host"] = _validate_ssh_host_val(
                                    norm_node.get("host"), f"backend.nodes[{idx}].host"
                                )
                                if "user" in norm_node and norm_node["user"] is not None:
                                    norm_node["user"] = _validate_ssh_user_val(
                                        norm_node["user"], f"backend.nodes[{idx}].user"
                                    )
                                if "port" in norm_node and norm_node["port"] is not None and norm_node["port"] != "":
                                    norm_node["port"] = _validate_ssh_port_val(
                                        norm_node["port"], f"backend.nodes[{idx}].port"
                                    )
                                prev_node = cur_nodes_by_id.get(nid) if isinstance(cur_nodes_by_id.get(nid), dict) else {}
                                if "identity_file" in norm_node and norm_node["identity_file"] is not None:
                                    norm_node["identity_file"] = _validate_ssh_identity_file_val(
                                        _restore_or_reject_redacted_path(
                                            norm_node["identity_file"],
                                            prev_node.get("identity_file"),
                                            f"backend.nodes[{idx}].identity_file",
                                        ),
                                        f"backend.nodes[{idx}].identity_file",
                                        workspace_root=workspace_root,
                                    )
                                if "ssh_key_path" in norm_node and norm_node["ssh_key_path"] is not None:
                                    norm_node["ssh_key_path"] = _validate_ssh_identity_file_val(
                                        _restore_or_reject_redacted_path(
                                            norm_node["ssh_key_path"],
                                            prev_node.get("ssh_key_path"),
                                            f"backend.nodes[{idx}].ssh_key_path",
                                        ),
                                        f"backend.nodes[{idx}].ssh_key_path",
                                        workspace_root=workspace_root,
                                    )
                                _validate_ssh_options_and_bin(
                                    norm_node, f"backend.nodes[{idx}]", allow_custom=plugins_allowed
                                )
                                opts_src = be_in.get("options") if isinstance(be_in.get("options"), dict) else cur_opts
                                fallback_fc = str(opts_src.get("remote_fc_dir") or "") if isinstance(opts_src, dict) else ""
                                _validate_ssh_remote_dirs(
                                    norm_node,
                                    f"backend.nodes[{idx}]",
                                    reject_empty_fc=True,
                                    fallback_fc_dir=fallback_fc,
                                )
                            elif tr == "http":
                                norm_node["url"] = _validate_http_url_val(
                                    norm_node.get("url"), f"backend.nodes[{idx}].url"
                                )
                                if "token" in norm_node and norm_node["token"] is not None:
                                    if not isinstance(norm_node["token"], str) or any(
                                        ord(ch) < 32 or ord(ch) == 127 for ch in norm_node["token"]
                                    ):
                                        raise ValueError(
                                            f"backend.nodes[{idx}].token must be a string without control characters."
                                        )
                                _validate_ssh_options_and_bin(
                                    norm_node, f"backend.nodes[{idx}]", allow_custom=plugins_allowed
                                )
                            else:
                                _validate_ssh_options_and_bin(
                                    norm_node, f"backend.nodes[{idx}]", allow_custom=plugins_allowed
                                )
                        except ValueError as exc:
                            errors["backend.nodes"] = str(exc)
                            break
                        cleaned_nodes.append(norm_node)
                    if "backend.nodes" not in errors:
                        be_out["nodes"] = cleaned_nodes
            if "options" in be_in:
                opts = be_in["options"]
                if not isinstance(opts, dict):
                    errors["backend.options"] = "Must be a JSON object."
                elif _has_non_finite(opts):
                    errors["backend.options"] = "Contains non-finite numeric values."
                else:
                    try:
                        norm_opts = _restore_secret_fields(opts, cur_opts)
                        if "allow_insecure_http" in norm_opts and not isinstance(norm_opts["allow_insecure_http"], bool):
                            raise ValueError("backend.options.allow_insecure_http must be a boolean.")
                        if "token" in norm_opts and norm_opts["token"] is not None:
                            if not isinstance(norm_opts["token"], str) or any(
                                ord(ch) < 32 or ord(ch) == 127 for ch in norm_opts["token"]
                            ):
                                raise ValueError("backend.options.token must be a string without control characters.")
                        if "host" in norm_opts and norm_opts["host"] is not None and str(norm_opts["host"]).strip():
                            norm_opts["host"] = _validate_ssh_host_val(norm_opts["host"], "backend.options.host")
                        if "user" in norm_opts and norm_opts["user"] is not None:
                            norm_opts["user"] = _validate_ssh_user_val(norm_opts["user"], "backend.options.user")
                        if "port" in norm_opts and norm_opts["port"] is not None and norm_opts["port"] != "":
                            norm_opts["port"] = _validate_ssh_port_val(norm_opts["port"], "backend.options.port")
                        if "identity_file" in norm_opts and norm_opts["identity_file"] is not None:
                            norm_opts["identity_file"] = _validate_ssh_identity_file_val(
                                _restore_or_reject_redacted_path(
                                    norm_opts["identity_file"],
                                    cur_opts.get("identity_file"),
                                    "backend.options.identity_file",
                                ),
                                "backend.options.identity_file",
                                workspace_root=workspace_root,
                            )
                        if "ssh_key_path" in norm_opts and norm_opts["ssh_key_path"] is not None:
                            norm_opts["ssh_key_path"] = _validate_ssh_identity_file_val(
                                _restore_or_reject_redacted_path(
                                    norm_opts["ssh_key_path"],
                                    cur_opts.get("ssh_key_path"),
                                    "backend.options.ssh_key_path",
                                ),
                                "backend.options.ssh_key_path",
                                workspace_root=workspace_root,
                            )
                        _validate_ssh_options_and_bin(
                            norm_opts, "backend.options", allow_custom=plugins_allowed
                        )
                        _validate_ssh_remote_dirs(norm_opts, "backend.options", reject_empty_fc=False)
                        if "url" in norm_opts and norm_opts["url"] is not None and str(norm_opts["url"]).strip():
                            norm_opts["url"] = _validate_http_url_val(norm_opts["url"], "backend.options.url")
                    except ValueError as exc:
                        errors["backend.options"] = str(exc)
                    else:
                        be_out["options"] = norm_opts

    # Tool paths
    if "tools" in payload:
        tools_in = payload.get("tools")
        if not isinstance(tools_in, dict):
            errors["tools"] = "Must be a JSON object."
        else:
            tools_out = out["tools"]
            cur_tools = current_data.get("tools") if isinstance(current_data, dict) and isinstance(current_data.get("tools"), dict) else {}
            for key in ("elan_home", "git_bin", "gh_bin", "curl_bin", "bash_bin"):
                if key in tools_in:
                    fkey = f"tools.{key}"
                    val = _clean_path_str(tools_in[key], fkey, errors)
                    if fkey not in errors:
                        if val:
                            try:
                                val = _restore_or_reject_redacted_path(val, cur_tools.get(key), fkey)
                            except ValueError as exc:
                                errors[fkey] = str(exc)
                                continue
                        if not val and key in ("git_bin", "gh_bin", "curl_bin"):
                            val = str(DEFAULT_CONFIG["tools"][key])
                        if val:
                            default_val = str(DEFAULT_CONFIG["tools"].get(key) or "")
                            is_non_default = val != default_val
                            has_sep = ("/" in val) or ("\\" in val)
                            p_val = Path(val).expanduser()
                            if (has_sep or key == "elan_home") and not p_val.is_absolute():
                                errors[fkey] = (
                                    "Must be an absolute directory path."
                                    if key == "elan_home"
                                    else "Relative paths containing directory separators are not permitted."
                                )
                                continue
                            if is_link_or_junction(p_val) or (p_val.is_absolute() and _path_has_link_component(p_val)):
                                errors[fkey] = "Symlink or junction tool paths are not permitted."
                                continue
                            if is_non_default and not plugins_allowed and val != str(cur_tools.get(key) or ""):
                                errors[fkey] = (
                                    f"Custom {fkey} override is blocked for untrusted workspaces."
                                )
                                continue
                        tools_out[key] = val

    out["schema_version"] = CONFIG_SCHEMA_VERSION
    for legacy_key in _LEGACY_CONFIG_KEYS:
        out.pop(legacy_key, None)

    if "backend" in payload and "backend.nodes" not in errors:
        eff_nodes = out.get("backend", {}).get("nodes") if isinstance(out.get("backend"), dict) else None
        if isinstance(eff_nodes, list):
            for idx, node in enumerate(eff_nodes):
                if not isinstance(node, dict):
                    errors["backend.nodes"] = f"backend.nodes[{idx}] must be an object."
                    break
                tr = str(node.get("transport") or "").strip().lower()
                try:
                    if tr == "ssh":
                        _validate_ssh_host_val(node.get("host"), f"backend.nodes[{idx}].host")
                        if node.get("identity_file"):
                            _validate_ssh_identity_file_val(
                                node.get("identity_file"),
                                f"backend.nodes[{idx}].identity_file",
                                workspace_root=workspace_root,
                            )
                        if node.get("ssh_key_path"):
                            _validate_ssh_identity_file_val(
                                node.get("ssh_key_path"),
                                f"backend.nodes[{idx}].ssh_key_path",
                                workspace_root=workspace_root,
                            )
                        _validate_ssh_options_and_bin(
                            dict(node), f"backend.nodes[{idx}]", allow_custom=plugins_allowed
                        )
                        opts_src = out.get("backend", {}).get("options") if isinstance(out.get("backend"), dict) else {}
                        fallback_fc = str(opts_src.get("remote_fc_dir") or "") if isinstance(opts_src, dict) else ""
                        _validate_ssh_remote_dirs(
                            dict(node),
                            f"backend.nodes[{idx}]",
                            reject_empty_fc=True,
                            fallback_fc_dir=fallback_fc,
                        )
                    elif tr == "http":
                        _validate_http_url_val(node.get("url"), f"backend.nodes[{idx}].url")
                        _validate_ssh_options_and_bin(
                            dict(node), f"backend.nodes[{idx}]", allow_custom=plugins_allowed
                        )
                except ValueError as exc:
                    errors["backend.nodes"] = str(exc)
                    break

    cfg_errors, _cfg_warnings = validate_config_data(out, require_schema_version=True)
    for msg in cfg_errors:
        m = _CONFIG_ERROR_PREFIX_RE.match(msg)
        cand = m.group(1) if m else ""
        root = cand.split(".", 1)[0].split("[", 1)[0]
        ekey = cand if root in _KNOWN_CONFIG_ERROR_ROOTS else "_config"
        if ekey in errors:
            continue
        if ekey.startswith("backend.nodes[") and "backend.nodes" in errors:
            continue
        if ekey.startswith("pools[") or ekey.startswith("pools."):
            norm_pk = re.sub(r"\[(\d+)\]", r".\1", ekey)
            if norm_pk in errors or "pools" in errors or any(k.startswith("pools.") for k in errors):
                continue
            ekey = norm_pk
        elif ekey == "pools" and ("pools" in errors or any(k.startswith("pools.") for k in errors)):
            continue
        errors[ekey] = msg
    return out, errors


def _profile_comparison(host: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for mode in ("quiet", "balanced", "max"):
        b = compute_budget(mode, host=host)
        rows.append(
            {
                "mode": mode,
                "max_concurrent_compiles": b.max_concurrent_compiles,
                "lean_threads": b.lean_threads,
                "lean_memory_mb": b.lean_memory_mb,
                "ram_reserve_gb": b.ram_reserve_gb,
                "admit_floor_gb": b.admit_floor_gb,
                "recommended_workers": b.recommended_workers,
                "recommended_submitters": b.recommended_submitters,
                "description": AGGRESSIVENESS_PROFILES[mode]["description"],
            }
        )
    return rows


def _read_compile_gate_snapshot(cfg: FleetConfig, budget: Any) -> dict[str, Any]:
    """Read live compile slots and FIFO wait tickets strictly read-only without creating dirs or unlinking."""
    return CompileSlotGate(cfg, budget=budget).snapshot(reap=False)


def _workspace_is_initialized(cfg: FleetConfig) -> bool:
    return bool(inspect_workspace_readiness(cfg)["initialized"])


_PROV_STAGE_DEFS: tuple[tuple[str, str], ...] = (
    ("config", "Save config & prompts"),
    ("repos", "Download problem catalog"),
    ("deps", "Download Lean packages"),
    ("cache", "Warm Mathlib proof cache"),
    ("workers", "Prepare solver workspaces"),
    ("mcp", "Connect AI apps"),
)


def _empty_prov_stages() -> list[dict[str, Any]]:
    return [
        {"id": sid, "label": lbl, "status": "pending", "detail": "", "elapsed_sec": None}
        for sid, lbl in _PROV_STAGE_DEFS
    ]


def _empty_prov_job() -> dict[str, Any]:
    return {
        "id": "",
        "status": "idle",  # idle | running | done | error | cancelled
        "started_at": "",
        "finished_at": "",
        "workspace_root": "",
        "total_lines": 0,
        "logs": [],
        "stages": [],
        "error": "",
        "result": None,
    }


def _redact_backend_health_dict(d: dict[str, Any]) -> dict[str, Any]:
    out = dict(d)
    if isinstance(out.get("message"), str) and out["message"]:
        out["message"] = redact_text_secrets(out["message"])
    if isinstance(out.get("nodes"), list):
        clean_nodes: list[Any] = []
        for item in out["nodes"]:
            if isinstance(item, dict):
                nd = redact_mapping(item)
                if isinstance(nd.get("message"), str) and nd["message"]:
                    nd["message"] = redact_text_secrets(nd["message"])
                clean_nodes.append(nd)
            else:
                clean_nodes.append(item)
        out["nodes"] = clean_nodes
    return out


def _normalize_backend_health(val: Any, *, backend_name: str, elapsed_ms: float) -> dict[str, Any]:
    """Normalize a backend `health_check()` return value into `BackendHealth.to_dict()` schema."""

    def _safe_float(raw: Any, fallback: float) -> float:
        if isinstance(raw, bool):
            return fallback
        try:
            num = float(raw)
        except (TypeError, ValueError, OverflowError):
            return fallback
        return num if math.isfinite(num) else fallback

    def _safe_int(raw: Any, fallback: int = 0) -> int:
        if raw is None or isinstance(raw, bool):
            return fallback
        if isinstance(raw, float) and not math.isfinite(raw):
            return fallback
        try:
            return max(0, int(raw))
        except (TypeError, ValueError, OverflowError):
            return fallback

    if isinstance(val, BackendHealth):
        return _redact_backend_health_dict(val.to_dict())
    if hasattr(val, "to_dict") and callable(val.to_dict):
        try:
            d = val.to_dict()
            if isinstance(d, dict):
                return _redact_backend_health_dict(
                    {
                        "ok": bool(d.get("ok", False)),
                        "backend_name": str(d.get("backend_name") or backend_name),
                        "message": str(d.get("message") or ""),
                        "latency_ms": round(_safe_float(d.get("latency_ms", elapsed_ms), elapsed_ms), 1),
                        "total_slots": _safe_int(d.get("total_slots", 0), 0),
                        "free_slots": _safe_int(d.get("free_slots", 0), 0),
                        "nodes": list(d.get("nodes") or []) if isinstance(d.get("nodes"), list) else [],
                    }
                )
        except Exception:
            pass
    if isinstance(val, dict):
        return _redact_backend_health_dict(
            {
                "ok": bool(val.get("ok", False)),
                "backend_name": str(val.get("backend_name") or backend_name),
                "message": str(val.get("message") or ""),
                "latency_ms": round(_safe_float(val.get("latency_ms", elapsed_ms), elapsed_ms), 1),
                "total_slots": _safe_int(val.get("total_slots", 0), 0),
                "free_slots": _safe_int(val.get("free_slots", 0), 0),
                "nodes": list(val.get("nodes") or []) if isinstance(val.get("nodes"), list) else [],
            }
        )
    if isinstance(val, tuple) and len(val) >= 2:
        return _redact_backend_health_dict(
            BackendHealth(
                ok=bool(val[0]),
                backend_name=backend_name,
                message=str(val[1]),
                latency_ms=elapsed_ms,
            ).to_dict()
        )
    if isinstance(val, bool):
        return _redact_backend_health_dict(
            BackendHealth(
                ok=val,
                backend_name=backend_name,
                message="healthy" if val else "unhealthy",
                latency_ms=elapsed_ms,
            ).to_dict()
        )
    return _redact_backend_health_dict(
        BackendHealth(
            ok=False,
            backend_name=backend_name,
            message="unrecognized health_check() return value",
            latency_ms=elapsed_ms,
        ).to_dict()
    )


def _probe_backend_health_bounded(
    cfg: FleetConfig,
    *,
    timeout_sec: float = 2.0,
    allow_plugins: bool | None = None,
    flight_key: str = "",
    force_threaded: bool = False,
    reraise_types: tuple[type[BaseException], ...] = (),
) -> dict[str, Any]:
    """Run `load_backend()` and `health_check()` safely with a bounded timeout and single-flight guard."""
    t0 = time.monotonic()
    bcfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
    provider = str(bcfg.get("provider") or "local").strip() or "local"
    is_local = provider.lower() == "local"
    tsec = max(0.1, min(_MAX_BACKEND_PROBE_TIMEOUT_SEC, float(timeout_sec)))
    eff_allow_plugins = (
        cfg.is_trusted_for_plugins()
        if allow_plugins is None
        else bool(allow_plugins)
    )

    def _run_sync() -> dict[str, Any]:
        try:
            backend = load_backend(cfg, allow_plugins=eff_allow_plugins)
        except PermissionError as exc:
            if reraise_types and isinstance(exc, reraise_types):
                raise
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return BackendHealth(
                ok=False,
                backend_name=provider,
                message=f"Custom workspace plugin blocked (untrusted workspace): {exc}",
                latency_ms=elapsed_ms,
            ).to_dict()
        except Exception as exc:
            if reraise_types and isinstance(exc, reraise_types):
                raise
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return BackendHealth(
                ok=False,
                backend_name=provider,
                message=redact_text_secrets(f"Failed to load backend '{provider}': {type(exc).__name__}: {exc}"),
                latency_ms=elapsed_ms,
            ).to_dict()

        be_name = str(getattr(backend, "name", provider) or provider)
        hc_fn = getattr(backend, "health_check", None)
        if not callable(hc_fn):
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return BackendHealth(
                ok=False,
                backend_name=be_name,
                message=f"Backend '{be_name}' does not implement health_check() (unverified)",
                latency_ms=elapsed_ms,
            ).to_dict()

        try:
            accepts_timeout = False
            try:
                sig = inspect.signature(hc_fn)
                p_to = sig.parameters.get("timeout_sec")
                accepts_timeout = p_to is not None and p_to.kind in (
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY,
                )
            except (TypeError, ValueError):
                accepts_timeout = False
            res = hc_fn(timeout_sec=tsec) if accepts_timeout else hc_fn()
            return _normalize_backend_health(
                res,
                backend_name=be_name,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return BackendHealth(
                ok=False,
                backend_name=be_name,
                message=redact_text_secrets(f"health_check() failed ({type(exc).__name__}: {exc})"),
                latency_ms=(time.monotonic() - t0) * 1000.0,
            ).to_dict()

    if is_local and not force_threaded and not flight_key:
        flight_key = f"{_norm_ws_key(cfg.config_path)}|local|{eff_allow_plugins}"

    bcfg_hash = hashlib.sha256(
        json.dumps(bcfg, sort_keys=True, default=str).encode("utf-8", errors="replace")
    ).hexdigest()
    key = flight_key or (
        f"{_norm_ws_key(cfg.config_path)}|{provider}|{eff_allow_plugins}|{bcfg_hash}"
    )
    entry: dict[str, Any]
    is_owner = False
    with _BACKEND_PROBE_LOCK:
        existing = _BACKEND_PROBE_INFLIGHT.get(key)
        if existing is not None:
            entry = existing
        elif len(_BACKEND_PROBE_INFLIGHT) >= _MAX_ACTIVE_BACKEND_PROBES:
            out = BackendHealth(
                ok=False,
                backend_name=provider,
                message=f"Too many backend health probes currently in flight (max {_MAX_ACTIVE_BACKEND_PROBES}); try again shortly",
                latency_ms=0.0,
            ).to_dict()
            out["timed_out"] = True
            return out
        else:
            entry = {"done": threading.Event(), "result": None, "exc": None, "name": provider}
            _BACKEND_PROBE_INFLIGHT[key] = entry
            is_owner = True

    if is_owner:
        def _run_probe() -> None:
            try:
                res = _run_sync()
                entry["result"] = res
                if isinstance(res, dict) and res.get("backend_name"):
                    entry["name"] = str(res["backend_name"])
            except BaseException as exc:
                entry["exc"] = exc
            finally:
                with _BACKEND_PROBE_LOCK:
                    if _BACKEND_PROBE_INFLIGHT.get(key) is entry:
                        _BACKEND_PROBE_INFLIGHT.pop(key, None)
                entry["done"].set()

        th = threading.Thread(target=_run_probe, name="lts-backend-health", daemon=True)
        try:
            th.start()
        except Exception as exc:
            with _BACKEND_PROBE_LOCK:
                if _BACKEND_PROBE_INFLIGHT.get(key) is entry:
                    _BACKEND_PROBE_INFLIGHT.pop(key, None)
            entry["done"].set()
            return BackendHealth(
                ok=False,
                backend_name=provider,
                message=redact_text_secrets(f"Failed to start backend health probe thread: {exc}"),
                latency_ms=(time.monotonic() - t0) * 1000.0,
            ).to_dict()

    finished = entry["done"].wait(timeout=tsec)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if not finished:
        msg = (
            f"health_check() timed out after {tsec:.1f}s"
            if is_owner
            else f"health_check() still in progress (timed out after {tsec:.1f}s)"
        )
        out = BackendHealth(
            ok=False,
            backend_name=str(entry.get("name") or provider),
            message=msg,
            latency_ms=elapsed_ms,
        ).to_dict()
        out["timed_out"] = True
        return out

    exc = entry.get("exc")
    if exc is not None:
        if reraise_types and isinstance(exc, reraise_types):
            raise exc
        return BackendHealth(
            ok=False,
            backend_name=str(entry.get("name") or provider),
            message=redact_text_secrets(f"health_check() failed ({type(exc).__name__}: {exc})"),
            latency_ms=elapsed_ms,
        ).to_dict()

    res = entry.get("result")
    if isinstance(res, dict):
        return copy.deepcopy(res)
    return BackendHealth(
        ok=False,
        backend_name=str(entry.get("name") or provider),
        message="health_check() returned no result",
        latency_ms=elapsed_ms,
    ).to_dict()


_VALID_FEED_SORTS = frozenset({"harness", "recent", "earners", "productive", "active", "alerts"})
_VALID_PALETTES = frozenset({"purple", "red", "green", "orange", "blue", "black"})


def user_ui_prefs_path() -> Path:
    """Return user-level persistent GUI preferences path (survives ephemeral port restarts)."""
    env_override = os.environ.get("LTS_UI_PREFS_PATH", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("APPDATA", "").strip()
        root = Path(base) if base else (Path.home() / "AppData" / "Roaming")
        return root / "LeftToSolve-Fleet" / "ui_prefs.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "LeftToSolve-Fleet" / "ui_prefs.json"
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    root = Path(xdg) if xdg else (Path.home() / ".config")
    return root / "lefttosolve-fleet" / "ui_prefs.json"


def _clamp_pref_int(val: Any, lo: int, hi: int) -> int | None:
    if isinstance(val, bool):
        return None
    try:
        n = int(round(float(val)))
    except (TypeError, ValueError):
        return None
    if not math.isfinite(float(n)):
        return None
    return max(lo, min(hi, n))


_VALID_OVERVIEW_WIN_IDS: tuple[str, ...] = (
    "hero-internal",
    "hero-external",
    "progress",
    "resources",
    "pipeline",
    "services",
    "pools",
    "solvers",
    "health",
    "activity",
    "uploads",
    "armada",
)
_VALID_ALL_OVERVIEW_WINS: tuple[str, ...] = (
    *_VALID_OVERVIEW_WIN_IDS,
    "rail-overseers",
    "rail-solvers",
)
_GUTTER_GROUP_KEY_RE = re.compile(r"^(?:solver|overseer):[a-z0-9][a-z0-9_-]{0,40}\Z")
_HARNESS_VIEW_RE = re.compile(r"^(?:all|[a-z0-9][a-z0-9_-]{0,40})\Z")
_HARNESS_LAYOUT_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}\Z")


def _sanitize_saved_layout_pref(raw_saved: Any) -> dict[str, Any] | None:
    if raw_saved is None or not isinstance(raw_saved, dict):
        return None
    saved_out: dict[str, Any] = {
        "overview_layout": _sanitize_overview_layout(raw_saved.get("overview_layout")) or {},
    }
    for k in ("rail_left_w", "rail_right_w"):
        rv = raw_saved.get(k)
        saved_out[k] = None if rv is None or rv == "" else _clamp_pref_int(rv, 240, 1600)
    for k in ("rail_left_gap", "rail_right_gap"):
        gv = _clamp_pref_int(raw_saved.get(k), 0, 1600)
        saved_out[k] = gv if gv is not None else 0
    for k in ("rail_left_h", "rail_right_h"):
        hv = raw_saved.get(k)
        saved_out[k] = None if hv is None or hv == "" else _clamp_pref_int(hv, 220, 3000)
    return saved_out


def _sanitize_overview_layout(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    if "mode" in raw and isinstance(raw["mode"], str):
        mode = raw["mode"].strip().lower()
        if mode in ("default", "free"):
            out["mode"] = mode
    if "windows" in raw and isinstance(raw["windows"], dict):
        windows: dict[str, dict[str, int | None]] = {}
        for k, geom in raw["windows"].items():
            if k not in _VALID_ALL_OVERVIEW_WINS or not isinstance(geom, dict):
                continue
            gx = _clamp_pref_int(geom.get("x"), 0, 6000) if "x" in geom else None
            gy = _clamp_pref_int(geom.get("y"), 0, 6000) if "y" in geom else None
            gw = _clamp_pref_int(geom.get("w"), 220, 3600) if "w" in geom else None
            if gx is None or gy is None or gw is None:
                continue
            entry: dict[str, int | None] = {"x": gx, "y": gy, "w": gw}
            if "h" in geom:
                if geom["h"] is None or geom["h"] == "":
                    entry["h"] = None
                else:
                    gh = _clamp_pref_int(geom["h"], 100, 3000)
                    if gh is not None:
                        entry["h"] = gh
            if "z" in geom:
                gz = _clamp_pref_int(geom["z"], 1, 1000)
                if gz is not None:
                    entry["z"] = gz
            windows[k] = entry
        out["windows"] = windows
    if "collapsed" in raw and isinstance(raw["collapsed"], dict):
        collapsed: dict[str, bool] = {}
        for k, val in raw["collapsed"].items():
            if k in _VALID_ALL_OVERVIEW_WINS and isinstance(val, bool):
                collapsed[k] = val
        out["collapsed"] = collapsed
    if "gutter_groups" in raw and isinstance(raw["gutter_groups"], dict):
        gutter_groups: dict[str, list[str]] = {"left": [], "right": []}
        seen_groups: set[str] = set()
        for side in ("left", "right"):
            arr = raw["gutter_groups"].get(side)
            if not isinstance(arr, list):
                continue
            for item in arr:
                if len(seen_groups) >= 32:
                    break
                if (
                    isinstance(item, str)
                    and _GUTTER_GROUP_KEY_RE.fullmatch(item)
                    and item not in seen_groups
                ):
                    gutter_groups[side].append(item)
                    seen_groups.add(item)
        out["gutter_groups"] = gutter_groups
    return out


def _sanitize_ui_prefs(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "theme" in raw and isinstance(raw["theme"], str):
        t = raw["theme"].strip().lower()
        if t in ("light", "dark"):
            out["theme"] = t
    if "ui_opacity" in raw:
        v = _clamp_pref_int(raw["ui_opacity"], 15, 100)
        if v is not None:
            out["ui_opacity"] = v
    if "bg_animations" in raw and isinstance(raw["bg_animations"], bool):
        out["bg_animations"] = raw["bg_animations"]
    if "palette" in raw and isinstance(raw["palette"], str):
        pal = raw["palette"].strip().lower()
        if pal in _VALID_PALETTES:
            out["palette"] = pal
    if "high_contrast" in raw and isinstance(raw["high_contrast"], bool):
        out["high_contrast"] = raw["high_contrast"]
    if "solvers_auto_collapse_cooldown" in raw and isinstance(raw["solvers_auto_collapse_cooldown"], bool):
        out["solvers_auto_collapse_cooldown"] = raw["solvers_auto_collapse_cooldown"]
    for k in ("overseer_feed_sort", "solver_feed_sort"):
        if k in raw and isinstance(raw[k], str):
            s = raw[k].strip().lower()
            if s in _VALID_FEED_SORTS:
                out[k] = s
    for k in ("rail_left_w", "rail_right_w"):
        if k in raw:
            if raw[k] is None or raw[k] == "":
                out[k] = None
            else:
                v = _clamp_pref_int(raw[k], 240, 1600)
                if v is not None:
                    out[k] = v
    for k in ("rail_left_gap", "rail_right_gap"):
        if k in raw:
            v = _clamp_pref_int(raw[k], 0, 1600)
            if v is not None:
                out[k] = v
    for k in ("rail_left_h", "rail_right_h"):
        if k in raw:
            if raw[k] is None or raw[k] == "":
                out[k] = None
            else:
                v = _clamp_pref_int(raw[k], 220, 3000)
                if v is not None:
                    out[k] = v
    if "overview_layout" in raw:
        ov_layout = _sanitize_overview_layout(raw["overview_layout"])
        if ov_layout is not None:
            out["overview_layout"] = ov_layout
    if "overview_harness_view" in raw and isinstance(raw["overview_harness_view"], str):
        hv = raw["overview_harness_view"].strip().lower()
        if _HARNESS_VIEW_RE.fullmatch(hv):
            out["overview_harness_view"] = hv
    if "saved_overview_layout" in raw:
        raw_saved = raw["saved_overview_layout"]
        if raw_saved is None:
            out["saved_overview_layout"] = None
        elif isinstance(raw_saved, dict):
            out["saved_overview_layout"] = _sanitize_saved_layout_pref(raw_saved)
    for map_key in ("overview_layouts_by_harness", "saved_overview_layouts_by_harness"):
        if map_key in raw and isinstance(raw[map_key], dict):
            clean_map: dict[str, dict[str, Any] | None] = {}
            for rk, rv in raw[map_key].items():
                if len(clean_map) >= 16:
                    break
                if not isinstance(rk, str):
                    continue
                hk = rk.strip().lower()
                if not hk or hk == "all" or not _HARNESS_LAYOUT_KEY_RE.fullmatch(hk):
                    continue
                if rv is None:
                    clean_map[hk] = None
                elif isinstance(rv, dict):
                    san = _sanitize_saved_layout_pref(rv)
                    if san is not None:
                        clean_map[hk] = san
            if clean_map:
                out[map_key] = clean_map
    if "solver_collapsed_harnesses" in raw:
        raw_ch = raw["solver_collapsed_harnesses"]
        if isinstance(raw_ch, list):
            clean_ch: list[str] = []
            seen_ch: set[str] = set()
            for item in raw_ch:
                if len(clean_ch) >= 32:
                    break
                if isinstance(item, str):
                    hid = item.strip().lower()
                    if hid and len(hid) <= 40 and hid not in seen_ch and not _CONTROL_CHAR_RE.search(hid):
                        seen_ch.add(hid)
                        clean_ch.append(hid)
            out["solver_collapsed_harnesses"] = clean_ch
    return out


def _merge_overview_layout(base_layout: Any, patch_layout: dict[str, Any], *, replace: bool = False) -> dict[str, Any]:
    if replace or not isinstance(base_layout, dict) or not patch_layout:
        return copy.deepcopy(patch_layout)
    merged = copy.deepcopy(base_layout)
    if "mode" in patch_layout:
        merged["mode"] = patch_layout["mode"]
    for sub in ("windows", "collapsed"):
        if sub in patch_layout and isinstance(patch_layout[sub], dict):
            cur = merged.get(sub)
            next_sub = dict(cur) if isinstance(cur, dict) else {}
            next_sub.update(copy.deepcopy(patch_layout[sub]))
            merged[sub] = next_sub
    if "gutter_groups" in patch_layout and isinstance(patch_layout["gutter_groups"], dict):
        merged["gutter_groups"] = copy.deepcopy(patch_layout["gutter_groups"])
    return merged


_SUBPROCESS_ONLY_PY_FILES: frozenset[str] = frozenset({
    "step_back_critic.py",
    "submitter.py",
    "hygiene.py",
    "refresher.py",
    "discover.py",
    "claims.py",
    "mcp_server.py",
    "cli.py",
    "prompts.py",
})


def _read_persisted_hygiene_state_readonly(cfg: FleetConfig) -> dict[str, Any]:
    """Strictly read-only load of `claims/.hygiene_state.json` without creating lock files."""
    claims_dir = cfg.paths.claims_dir
    state_path = claims_dir / ".hygiene_state.json"
    if (
        is_link_or_junction(claims_dir)
        or is_link_or_junction(state_path)
        or not state_path.is_file()
    ):
        return {}
    try:
        with open_reg_file_nofollow(state_path) as fh:
            raw = json.loads(
                fh.read().decode("utf-8-sig", errors="replace"),
                parse_constant=reject_json_constant,
            )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _normalize_auth_waiting_pools(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(k, str) and k.strip() and v is not None:
            out[k] = copy.deepcopy(v)
    return redact_mapping(out) if out else {}


def _normalize_suppressed_workers(
    raw: Any,
    *,
    persisted: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(k, str) and k.strip() and v is not None:
                out[k] = copy.deepcopy(v)
    elif isinstance(raw, list):
        p_map = persisted if isinstance(persisted, dict) else {}
        for item in raw:
            if isinstance(item, str) and item.strip():
                key = item.strip()
                p_val = p_map.get(key)
                out[key] = copy.deepcopy(p_val) if isinstance(p_val, dict) else {"suppressed": True}
    return redact_mapping(out) if out else {}


class FleetService:
    """Thread-safe service exposing audited `lts_fleet` engine operations for GUI & automation."""

    def __init__(
        self,
        config_path: str | Path | None = None,
        start_dir: Path | None = None,
        *,
        run_recovery: bool = True,
        on_workspace_changed: Callable[[Path, Path], None] | None = None,
    ):
        self._lock = threading.RLock()
        self.config_path = find_config_path(config_path, start_dir=start_dir)
        self._on_workspace_changed = on_workspace_changed
        self._last_workspace_hook_error: str = ""
        self._browse_lock = threading.Lock()
        self._prov_lock = threading.Lock()
        self._prov_cancel = threading.Event()
        self._prov_proc: subprocess.Popen[Any] | None = None
        self._prov_procs: set[subprocess.Popen[Any]] = set()
        self._prov_thread_procs: dict[int, subprocess.Popen[Any]] = {}
        self._prov_procs_by_job: dict[str, set[subprocess.Popen[Any]]] = {}
        self._prov_thread_procs_by_job: dict[str, dict[int, subprocess.Popen[Any]]] = {}
        self._prov_thread: threading.Thread | None = None
        self._prov_job: dict[str, Any] = _empty_prov_job()
        self._doctor_lock = threading.Lock()
        self._doctor_inflight: dict[str, dict[str, Any]] = {}
        self._doctor_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._doctor_cache_gen = 0
        self._backend_health_lock = threading.Lock()
        self._backend_health_cache: tuple[str, float, dict[str, Any]] | None = None
        self._cargo_ready_lock = threading.Lock()
        self._cargo_ready_cache: dict[str, tuple[float, int, bool, dict[str, Any]]] = {}
        self._cargo_ready_inflight: set[tuple[str, int, bool]] = set()
        self._harness_models_lock = threading.Lock()
        self._harness_models_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._harness_models_inflight: set[str] = set()
        self._audit_swr_lock = threading.Lock()
        self._audit_swr_gen = 0
        self._audit_swr_cache: dict[tuple[str, int], tuple[float, dict[str, Any]]] = {}
        self._audit_swr_inflight: set[tuple[str, int]] = set()
        self._swr_lock = threading.Lock()
        self._swr_threads: list[threading.Thread] = []
        self._profile_lock = threading.Lock()
        self._profile_threads: dict[tuple[str, str], threading.Thread] = {}
        self._profile_flights: dict[tuple[str, str], dict[str, Any]] = {}
        self._profile_pricing_next: dict[tuple[str, str], float] = {}
        self._lifecycle_lock = threading.Lock()
        self._shutdown_event = threading.Event()
        self._last_auto_recovery: dict[str, Any] | None = None
        self._last_auto_recovery_error: str = ""
        self._pkg_root = Path(__file__).resolve().parent
        self._boot_code_mtime = self._scan_package_code_mtime()
        self._stale_code_cache: tuple[float, bool] = (time.monotonic(), False)
        if run_recovery and self.config_path.parent.is_dir():
            self._run_passive_recovery()

    def _spawn_swr_thread(self, target: Callable[[], Any], *, name: str) -> bool:
        """Spawn a daemon SWR refresh thread tracked for bounded join in shutdown()."""
        with self._swr_lock:
            self._swr_threads = [t for t in self._swr_threads if t.is_alive()]
            if self._shutdown_event.is_set():
                return False
            t = threading.Thread(target=target, name=name, daemon=True)
            self._swr_threads.append(t)
        try:
            t.start()
        except Exception:
            with self._swr_lock:
                try:
                    self._swr_threads.remove(t)
                except ValueError:
                    pass
            return False
        return True

    def _scan_package_code_mtime(self) -> float:
        latest = 0.0
        for scan_dir in (self._pkg_root, self._pkg_root / "harnesses"):
            try:
                if not scan_dir.is_dir():
                    continue
                for entry in os.scandir(scan_dir):
                    if not entry.name.endswith(".py"):
                        continue
                    if scan_dir == self._pkg_root and entry.name in _SUBPROCESS_ONLY_PY_FILES:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_mtime > latest:
                            latest = float(st.st_mtime)
                    except OSError:
                        continue
            except OSError:
                continue
        return latest

    def _is_server_code_stale(self) -> bool:
        now_m = time.monotonic()
        cached_at, cached_val = self._stale_code_cache
        if (now_m - cached_at) < 30.0:
            return cached_val
        cur_mtime = self._scan_package_code_mtime()
        stale = bool(self._boot_code_mtime > 0.0 and cur_mtime > (self._boot_code_mtime + 0.5))
        self._stale_code_cache = (now_m, stale)
        return stale

    def _emit_workspace_changed(self, old_root: Path, new_root: Path) -> None:
        cb = self._on_workspace_changed
        if cb is None:
            return
        if _norm_ws_key(old_root) == _norm_ws_key(new_root):
            return
        try:
            cb(old_root, new_root)
            self._last_workspace_hook_error = ""
        except Exception as exc:
            self._last_workspace_hook_error = sanitize_error_for_client(f"{type(exc).__name__}: {exc}")

    def _is_prov_active_locked(self) -> bool:
        """Return True while a provisioning job is running, cancelling, or its worker thread is still alive."""
        if self._prov_job.get("status") in ("running", "cancelling"):
            return True
        return self._prov_thread is not None and self._prov_thread.is_alive()

    def _prov_busy_message_locked(self, default_msg: str) -> str:
        if self._prov_job.get("status") == "cancelling" or (
            self._prov_thread is not None and self._prov_thread.is_alive() and self._prov_job.get("status") != "running"
        ):
            return "A previous provisioning job is still cancelling; wait for it to finish."
        return default_msg

    def _invalidate_doctor_cache(self) -> None:
        with self._doctor_lock:
            self._doctor_cache_gen += 1
            self._doctor_cache.clear()

    def _run_passive_recovery(self) -> dict[str, Any] | None:
        try:
            rep = recover_interrupted_workspace(
                self.load_config(allow_corrupt=True),
                repair_corrupt_config=False,
                include_broken_repos=False,
            )
            self._last_auto_recovery_error = ""
            if rep.get("fixed") or rep.get("cleaned"):
                self._last_auto_recovery = rep
            else:
                self._last_auto_recovery = None
            return rep
        except Exception as exc:
            self._last_auto_recovery_error = redact_text_secrets(f"{type(exc).__name__}: {exc}")
            return None

    def _invalidate_cargo_ready_cache(self, ws_root: Path | None = None) -> None:
        with self._cargo_ready_lock:
            if ws_root is None:
                self._cargo_ready_cache.clear()
            else:
                self._cargo_ready_cache.pop(_norm_ws_key(ws_root), None)

    def _invalidate_backend_health_cache(self) -> None:
        with self._backend_health_lock:
            self._backend_health_cache = None

    def _invalidate_audit_swr_cache(self) -> None:
        with self._audit_swr_lock:
            self._audit_swr_gen += 1
            self._audit_swr_cache.clear()

    def load_config(self, *, allow_corrupt: bool = False) -> FleetConfig:
        with self._lock:
            return FleetConfig.load(explicit_path=self.config_path, allow_corrupt=allow_corrupt)

    def active_workspace_root(self) -> Path:
        return self.load_config(allow_corrupt=True).paths.root

    def _assert_workspace_locked(self, expected_workspace: str | None, cfg: FleetConfig | None = None) -> None:
        """Verify `expected_workspace` while caller holds `self._lock`."""
        if expected_workspace is None:
            return
        errs: dict[str, str] = {}
        raw = _clean_path_str(expected_workspace, "workspace", errs)
        if errs:
            raise ValueError(errs["workspace"])
        if not raw:
            return
        exp_key = _norm_ws_key(raw)
        active = cfg.paths.root if cfg is not None else FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True).paths.root
        if exp_key != _norm_ws_key(active):
            raise ConflictError(
                "Workspace changed in another tab; refresh to sync.",
                code="workspace_mismatch",
                extra={"active_workspace": str(active), "workspace_root": str(active)},
            )

    def assert_workspace(self, expected_workspace: str) -> None:
        """Verify `expected_workspace` matches the active workspace root, raising `ConflictError` on mismatch."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)

    def get_ui_prefs(self) -> dict[str, Any]:
        """Strictly read-only load of user-global GUI preferences."""
        prefs_path = user_ui_prefs_path()
        if is_link_or_junction(prefs_path) or is_link_or_junction(prefs_path.parent):
            return {}
        bak_path = prefs_path.with_name(prefs_path.name + ".bak")
        for cand in (prefs_path, bak_path):
            if is_link_or_junction(cand):
                continue
            try:
                raw_bytes = cand.read_bytes()
            except FileNotFoundError:
                continue
            except OSError:
                continue
            if not raw_bytes.strip():
                continue
            try:
                raw = json.loads(raw_bytes.decode("utf-8-sig"), parse_constant=_reject_json_constant)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                continue
            if isinstance(raw, dict):
                return _sanitize_ui_prefs(raw)
        return {}

    def save_ui_prefs(self, patch: dict[str, Any]) -> dict[str, Any]:
        """Validate, merge, back up, and atomically persist user-global GUI preferences under a file lock."""
        if not isinstance(patch, dict):
            raise ValueError("UI preferences payload must be a JSON object.")
        prefs_path = user_ui_prefs_path()
        bak_path = prefs_path.with_name(prefs_path.name + ".bak")
        lock_path = prefs_path.with_name(prefs_path.name + ".lock")
        with self._lock:
            if is_link_or_junction(prefs_path) or is_link_or_junction(prefs_path.parent):
                raise ValueError(f"Refusing to write UI preferences through symlink/junction: {prefs_path}")
            with file_lock(lock_path, timeout_sec=5.0, poll_sec=0.02) as have_lock:
                if not have_lock:
                    raise TimeoutError(f"Timed out acquiring UI preferences lock {lock_path}")
                if is_link_or_junction(prefs_path) or is_link_or_junction(prefs_path.parent):
                    raise ValueError(f"Refusing to write UI preferences through symlink/junction: {prefs_path}")

                existing_bytes: bytes | None = None
                base_prefs: dict[str, Any] = {}
                try:
                    existing_bytes = prefs_path.read_bytes()
                except FileNotFoundError:
                    existing_bytes = None
                except OSError as exc:
                    raise RuntimeError(
                        f"Refusing to overwrite unreadable UI preferences file {prefs_path}: {exc}"
                    ) from exc

                if existing_bytes is not None:
                    if not existing_bytes.strip():
                        raise ValueError(
                            f"Refusing to overwrite empty or truncated UI preferences file {prefs_path}."
                        )
                    try:
                        parsed = json.loads(
                            existing_bytes.decode("utf-8-sig"),
                            parse_constant=_reject_json_constant,
                        )
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
                        hint = f" (backup available at {bak_path.name})" if bak_path.is_file() else ""
                        raise ValueError(
                            f"Refusing to overwrite corrupt UI preferences file {prefs_path}: {exc}{hint}."
                        ) from exc
                    if not isinstance(parsed, dict):
                        raise ValueError(
                            f"Refusing to overwrite invalid UI preferences file {prefs_path}: root must be a JSON object."
                        )
                    base_prefs = _sanitize_ui_prefs(parsed)
                    if not is_link_or_junction(bak_path):
                        atomic_write_bytes(bak_path, existing_bytes, mode=0o600)

                merged = dict(base_prefs)
                raw_patch = _sanitize_ui_prefs(patch)
                replace_layout = bool(patch.get("_replace_overview_layout", False))
                incoming_ts = patch.get("_key_ts") if isinstance(patch.get("_key_ts"), dict) else {}
                stored_ts = parsed.get("_key_ts") if (existing_bytes is not None and isinstance(parsed, dict) and isinstance(parsed.get("_key_ts"), dict)) else {}
                next_ts: dict[str, float] = {}
                for tk, tv in stored_ts.items():
                    if isinstance(tk, str) and _is_real_num(tv) and math.isfinite(float(tv)):
                        next_ts[tk] = float(tv)
                for pk, pv in raw_patch.items():
                    inc_raw = incoming_ts.get(pk)
                    if _is_real_num(inc_raw) and math.isfinite(float(inc_raw)):
                        inc_f = float(inc_raw)
                        if pk in next_ts and inc_f < next_ts[pk]:
                            continue
                        next_ts[pk] = inc_f
                    if pk == "overview_layout" and isinstance(pv, dict):
                        merged["overview_layout"] = _merge_overview_layout(
                            merged.get("overview_layout"),
                            pv,
                            replace=replace_layout,
                        )
                    elif pk in ("overview_layouts_by_harness", "saved_overview_layouts_by_harness") and isinstance(pv, dict):
                        cur_map = merged.get(pk)
                        next_map = dict(cur_map) if isinstance(cur_map, dict) else {}
                        for hk, hv in pv.items():
                            if hv is None:
                                next_map.pop(hk, None)
                            else:
                                next_map[hk] = hv
                        merged[pk] = next_map
                    else:
                        merged[pk] = pv
                to_persist = dict(merged)
                if next_ts:
                    to_persist["_key_ts"] = next_ts
                prefs_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_text(
                    prefs_path,
                    json.dumps(to_persist, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    mode=0o600,
                )
                return {"ok": True, "ui_prefs": merged}

    def _get_cargo_pack_settings(self, cfg: FleetConfig) -> dict[str, Any]:
        cp = cfg.cargo_pack_config
        return {
            "auto_update": bool(cp.get("auto_update", False)),
            "check_interval_hours": int(cp.get("check_interval_hours", 6) or 6),
            "share_prompt_enabled": bool(cp.get("share_prompt_enabled", True)),
            "share_prompt_min_items": int(cp.get("share_prompt_min_items", 3) or 3),
        }

    def _get_harness_models_fast(
        self,
        cfg: FleetConfig,
        *,
        non_blocking: bool = False,
    ) -> dict[str, Any]:
        """Return cached/disk-cached harness model catalogs without blocking launch on `agy models`."""
        if not non_blocking or discover_harness_models is not _ORIG_DISCOVER_HARNESS_MODELS:
            return discover_harness_models(cfg)

        ws_key = _norm_ws_key(cfg.paths.root)
        now_m = time.monotonic()
        disk_path = cfg.paths.claims_dir / ".harness_models_cache.json"
        cached_val: dict[str, Any] | None = None
        is_fresh = False

        with self._harness_models_lock:
            mem = self._harness_models_cache.get(ws_key)
            if mem is not None:
                cached_val = copy.deepcopy(mem[1])
                is_fresh = (now_m - mem[0]) < 120.0

        if cached_val is None and disk_path.is_file() and not is_link_or_junction(disk_path):
            try:
                raw_disk = json.loads(disk_path.read_text(encoding="utf-8-sig"), parse_constant=_reject_json_constant)
                if isinstance(raw_disk, dict) and isinstance(raw_disk.get("catalog"), dict):
                    cached_val = raw_disk["catalog"]
                    with self._harness_models_lock:
                        self._harness_models_cache.setdefault(ws_key, (0.0, copy.deepcopy(cached_val)))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                pass

        if not is_fresh and not self._shutdown_event.is_set():
            from .harnesses import models as _hm

            home_dir = Path.home()
            cfg_codex = getattr(getattr(cfg, "paths", None), "codex_home", None)
            proc_cache_key = (str(home_dir), str(cfg_codex or ""))
            proc_cached: dict[str, Any] | None = None
            with _hm._CATALOG_CACHE_LOCK:
                entry = _hm._MODEL_CATALOG_CACHE.get(proc_cache_key)
                if entry is not None and (time.monotonic() - entry[0]) < _hm._MODEL_CATALOG_TTL_SEC:
                    proc_cached = copy.deepcopy(entry[1])
            if proc_cached is not None:
                with self._harness_models_lock:
                    self._harness_models_cache[ws_key] = (time.monotonic(), copy.deepcopy(proc_cached))
                if (
                    not self._shutdown_event.is_set()
                    and cfg.paths.handoff_done.is_dir()
                    and cfg.paths.claims_dir.is_dir()
                    and not is_link_or_junction(cfg.paths.claims_dir)
                    and not is_link_or_junction(disk_path)
                ):
                    try:
                        atomic_write_text(
                            disk_path,
                            json.dumps({"ts": time.time(), "catalog": proc_cached}, separators=(",", ":")),
                            mode=0o600,
                        )
                    except OSError:
                        pass
                return proc_cached

            should_spawn = False
            with self._harness_models_lock:
                if ws_key not in self._harness_models_inflight:
                    self._harness_models_inflight.add(ws_key)
                    should_spawn = True
            if should_spawn:
                def _refresh_models() -> None:
                    try:
                        if self._shutdown_event.is_set() or not cfg.paths.claims_dir.is_dir():
                            return
                        fresh = discover_harness_models(cfg)
                        if self._shutdown_event.is_set():
                            return
                        with self._harness_models_lock:
                            self._harness_models_cache[ws_key] = (time.monotonic(), copy.deepcopy(fresh))
                        if (
                            self._shutdown_event.is_set()
                            or not cfg.paths.handoff_done.is_dir()
                            or not cfg.paths.claims_dir.is_dir()
                            or is_link_or_junction(cfg.paths.claims_dir)
                            or is_link_or_junction(disk_path)
                        ):
                            return
                        try:
                            atomic_write_text(
                                disk_path,
                                json.dumps({"ts": time.time(), "catalog": fresh}, separators=(",", ":")),
                                mode=0o600,
                            )
                        except OSError:
                            pass
                    except Exception:
                        pass
                    finally:
                        with self._harness_models_lock:
                            self._harness_models_inflight.discard(ws_key)

                if not self._spawn_swr_thread(_refresh_models, name="lts-models-swr"):
                    with self._harness_models_lock:
                        self._harness_models_inflight.discard(ws_key)

        if cached_val is not None:
            return cached_val
        return {}

    def _get_cargo_ready_cached(
        self,
        cfg: FleetConfig,
        settings: dict[str, Any],
        *,
        non_blocking: bool = False,
    ) -> dict[str, Any]:
        enabled = bool(settings.get("share_prompt_enabled", True))
        try:
            min_items = max(1, int(settings.get("share_prompt_min_items", 3) or 3))
        except (TypeError, ValueError):
            min_items = 3
        if not enabled:
            return {
                "enabled": False,
                "ready": False,
                "candidate_count": 0,
                "min_items": min_items,
            }
        ws_key = _norm_ws_key(cfg.paths.root)
        now_m = time.monotonic()
        cached_summary: dict[str, Any] | None = None
        with self._cargo_ready_lock:
            cached = self._cargo_ready_cache.get(ws_key)
            if (
                cached is not None
                and cached[1] == min_items
                and cached[2] == enabled
            ):
                if (now_m - cached[0]) < 60.0:
                    return copy.deepcopy(cached[3])
                cached_summary = copy.deepcopy(cached[3])

        if non_blocking:
            flight_key = (ws_key, min_items, enabled)
            should_spawn = False
            if not self._shutdown_event.is_set():
                with self._cargo_ready_lock:
                    if flight_key not in self._cargo_ready_inflight:
                        self._cargo_ready_inflight.add(flight_key)
                        should_spawn = True
            if should_spawn:
                def _refresh_cargo() -> None:
                    try:
                        if self._shutdown_event.is_set() or not cfg.paths.root.is_dir():
                            return
                        try:
                            from .cargo_pack import compute_cargo_ready_summary

                            summary = compute_cargo_ready_summary(
                                cfg.paths.root,
                                min_items=min_items,
                                enabled=enabled,
                                cfg=cfg,
                            )
                        except Exception:
                            summary = {
                                "enabled": enabled,
                                "ready": False,
                                "candidate_count": 0,
                                "min_items": min_items,
                            }
                        if not self._shutdown_event.is_set():
                            with self._cargo_ready_lock:
                                self._cargo_ready_cache[ws_key] = (
                                    time.monotonic(),
                                    min_items,
                                    enabled,
                                    copy.deepcopy(summary),
                                )
                    finally:
                        with self._cargo_ready_lock:
                            self._cargo_ready_inflight.discard(flight_key)

                if not self._spawn_swr_thread(_refresh_cargo, name="lts-cargo-swr"):
                    with self._cargo_ready_lock:
                        self._cargo_ready_inflight.discard(flight_key)
            if cached_summary is not None:
                return cached_summary
            return {
                "enabled": enabled,
                "ready": False,
                "candidate_count": 0,
                "min_items": min_items,
                "pending": True,
            }

        try:
            from .cargo_pack import compute_cargo_ready_summary

            summary = compute_cargo_ready_summary(
                cfg.paths.root,
                min_items=min_items,
                enabled=enabled,
                cfg=cfg,
            )
        except Exception:
            summary = {
                "enabled": enabled,
                "ready": False,
                "candidate_count": 0,
                "min_items": min_items,
            }
        with self._cargo_ready_lock:
            self._cargo_ready_cache[ws_key] = (now_m, min_items, enabled, copy.deepcopy(summary))
        return summary

    def _read_armada_snapshot(self, cfg: FleetConfig, *, include_details: bool = False) -> dict[str, Any]:
        from .armada.contracts import SERVER_DESK_LEASE_CAP

        armada_cfg = cfg.armada_config
        role = str(armada_cfg.get("role") or "standalone").strip().lower() or "standalone"
        node_id = str(armada_cfg.get("node_id") or "local").strip() or "local"
        cfg_enabled = bool(armada_cfg.get("enabled", False))
        nodes: list[dict[str, Any]] = []
        quota_groups: list[dict[str, Any]] = []
        active_claims: list[dict[str, Any]] = []
        desk_leases_active = 0
        waves_summary: dict[str, Any] = {"total": 0, "by_stage": {}}
        sync_seq = 0

        db_path = cfg.paths.armada_db_file
        sidecars_ok = all(
            not is_link_or_junction(db_path.with_name(db_path.name + suf))
            for suf in ("-wal", "-shm", "-journal")
        )
        if (
            not is_link_or_junction(db_path.parent)
            and not is_link_or_junction(db_path)
            and sidecars_ok
            and db_path.is_file()
        ):
            from .armada.provider_pool import ProviderPoolManager
            from .armada.store import ArmadaStore
            from .armada.waves import WaveMergeWatcher

            now_iso = utc_now_iso()
            with ArmadaStore(db_path, read_only=True) as store:
                for node in store.list_nodes(include_revoked=False):
                    clean_node = dict(node)
                    clean_node.pop("token_hash", None)
                    nodes.append(clean_node)
                quota_groups = ProviderPoolManager(store).list_quota_groups(expire_elapsed=False)
                with store.transaction(immediate=False) as conn:
                    dl_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM desk_leases WHERE state = 'active' AND expires_at > ?",
                        (now_iso,),
                    ).fetchone()
                    desk_leases_active = int(dl_row["cnt"]) if dl_row is not None else 0
                    if include_details:
                        claim_rows = conn.execute(
                            "SELECT problem_id, node_id, worker_id, harness, account_group, "
                            "pool_name, start_id, status, root_id, depth, lease_expires_at, "
                            "acquired_at, heartbeat_at "
                            "FROM claims WHERE status = 'active' AND lease_expires_at > ? "
                            "ORDER BY acquired_at DESC, problem_id ASC",
                            (now_iso,),
                        ).fetchall()
                        active_claims = [dict(r) for r in claim_rows]
                        seq_row = conn.execute(
                            "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events"
                        ).fetchone()
                        sync_seq = int(seq_row["max_seq"]) if seq_row is not None else 0
                if include_details:
                    waves = WaveMergeWatcher(store).list_waves()
                    by_stage: dict[str, int] = {}
                    for w in waves:
                        st = str(w.get("stage") or "unknown")
                        by_stage[st] = by_stage.get(st, 0) + 1
                    waves_summary = {"total": len(waves), "by_stage": by_stage}

        active = bool(cfg_enabled or role != "standalone" or len(nodes) >= 2)
        summary: dict[str, Any] = {
            "active": active,
            "role": role,
            "node_id": node_id,
            "nodes": nodes,
            "quota_groups": quota_groups,
            "desk_leases_active": desk_leases_active,
            "desk_leases_cap": SERVER_DESK_LEASE_CAP,
        }
        if include_details:
            summary["active_claims"] = active_claims
            summary["desk_leases"] = {
                "active": desk_leases_active,
                "cap": SERVER_DESK_LEASE_CAP,
            }
            summary["waves_summary"] = waves_summary
            summary["sync_seq"] = sync_seq
        return summary

    def _safe_armada_summary(self, cfg: FleetConfig) -> dict[str, Any]:
        from .armada.contracts import SERVER_DESK_LEASE_CAP

        try:
            return self._read_armada_snapshot(cfg, include_details=False)
        except Exception as exc:
            armada_cfg = cfg.armada_config
            role = str(armada_cfg.get("role") or "standalone").strip().lower() or "standalone"
            node_id = str(armada_cfg.get("node_id") or "local").strip() or "local"
            return {
                "active": bool(armada_cfg.get("enabled", False) or role != "standalone"),
                "role": role,
                "node_id": node_id,
                "nodes": [],
                "quota_groups": [],
                "desk_leases_active": 0,
                "desk_leases_cap": SERVER_DESK_LEASE_CAP,
                "error": sanitize_error_for_client(exc, max_len=240),
            }

    def _bootstrap_from_cfg(self, cfg: FleetConfig) -> dict[str, Any]:
        cargo_pack_settings = self._get_cargo_pack_settings(cfg)
        return {
            "version": __version__,
            "schema_version": CONFIG_SCHEMA_VERSION,
            "platform": sys.platform,
            "config_path": str(cfg.config_path),
            "workspace_root": str(cfg.paths.root),
            "has_config": cfg.config_path.is_file(),
            "initialized": _workspace_is_initialized(cfg),
            "load_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "portable_bin_dir": detect_portable_bin_dir(),
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "pools": copy.deepcopy(cfg.pools),
            "active_harnesses": cfg.active_harnesses(),
            "worker_count": cfg.worker_count,
            "submitter_count": cfg.submitter_count,
            "blocked_external": read_external_blocker(cfg),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
            "ui_prefs": self.get_ui_prefs(),
            "last_auto_recovery": copy.deepcopy(self._last_auto_recovery),
            "last_auto_recovery_error": self._last_auto_recovery_error,
            "armada": self._safe_armada_summary(cfg),
            "cargo_pack_settings": cargo_pack_settings,
            "harness_models": self._get_harness_models_fast(cfg, non_blocking=True),
            "cargo_ready": self._get_cargo_ready_cached(cfg, cargo_pack_settings, non_blocking=True),
        }

    def browse_workspace_directory(self, initial_dir: str = "", *, title: str = "") -> dict[str, Any]:
        """Open a native OS folder picker (Windows Explorer / macOS Finder / Linux dialog)."""
        errs: dict[str, str] = {}
        clean_init = _clean_path_str(initial_dir, "initial_dir", errs)
        if errs:
            raise ValueError(errs["initial_dir"])
        clean_title = _clean_path_str(title, "title", errs) if title else ""
        if errs:
            raise ValueError(errs["title"])
        dlg_title = (clean_title[:120] if clean_title else "Select LeftToSolve Fleet Workspace Folder")

        if not self._browse_lock.acquire(blocking=False):
            raise ConflictError("A folder picker dialog is already open.", code="browse_in_progress")

        try:
            start_dir = ""
            if clean_init:
                try:
                    p = Path(clean_init).expanduser()
                    if p.is_file():
                        p = p.parent
                    if p.is_dir():
                        start_dir = str(p.resolve())
                except OSError:
                    start_dir = ""
            if not start_dir:
                try:
                    with self._lock:
                        cur_root = self.config_path.parent
                    if cur_root.is_dir():
                        start_dir = str(cur_root.resolve())
                except OSError:
                    start_dir = ""

            if sys.platform == "win32":
                ps_bin = _resolve_windows_powershell()
                if not ps_bin:
                    return {"ok": False, "error": "Windows PowerShell executable not found under System32."}
                ps_script = (
                    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
                    "Add-Type -AssemblyName System.Windows.Forms\n"
                    "[System.Windows.Forms.Application]::EnableVisualStyles()\n"
                    "$owner = New-Object System.Windows.Forms.Form\n"
                    "$owner.TopMost = $true\n"
                    "$owner.ShowInTaskbar = $false\n"
                    "$owner.StartPosition = 'CenterScreen'\n"
                    "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog\n"
                    "$dlg.Description = if ($env:LTS_BROWSE_TITLE) { $env:LTS_BROWSE_TITLE } else { 'Select LeftToSolve Fleet Workspace Folder' }\n"
                    "$dlg.ShowNewFolderButton = $true\n"
                    "if ($env:LTS_BROWSE_INITIAL_DIR -and (Test-Path -LiteralPath $env:LTS_BROWSE_INITIAL_DIR)) {\n"
                    "  $dlg.SelectedPath = $env:LTS_BROWSE_INITIAL_DIR\n"
                    "}\n"
                    "$res = $dlg.ShowDialog($owner)\n"
                    "$owner.Dispose()\n"
                    "if ($res -eq [System.Windows.Forms.DialogResult]::OK -and $dlg.SelectedPath) {\n"
                    "  [Console]::Out.Write($dlg.SelectedPath)\n"
                    "}\n"
                )
                enc = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
                env = dict(os.environ)
                env["LTS_BROWSE_TITLE"] = dlg_title
                if start_dir:
                    env["LTS_BROWSE_INITIAL_DIR"] = start_dir
                else:
                    env.pop("LTS_BROWSE_INITIAL_DIR", None)
                try:
                    r = subprocess.run(
                        [ps_bin, "-NoProfile", "-NonInteractive", "-STA", "-EncodedCommand", enc],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        env=env,
                        timeout=180,
                        **hidden_subprocess_kwargs(),
                    )
                except subprocess.TimeoutExpired:
                    return {"ok": True, "path": "", "cancelled": True}
                except OSError as exc:
                    return {"ok": False, "error": f"Could not launch Windows folder picker: {sanitize_error_for_client(exc)}"}
                chosen = (r.stdout or "").strip()
                if r.returncode != 0 and not chosen:
                    err_detail = sanitize_error_for_client(r.stderr or "", max_len=240)
                    msg = (
                        f"Windows folder picker unavailable on this session: {err_detail}"
                        if err_detail
                        else "Windows folder picker unavailable on this session."
                    )
                    return {"ok": False, "error": msg}
                return {"ok": True, "path": chosen, "cancelled": not bool(chosen)}

            if sys.platform == "darwin":
                osa_bin = safe_which_no_cwd("osascript")
                if not osa_bin:
                    return {"ok": False, "error": "macOS osascript is unavailable."}
                script = (
                    "on run argv\n"
                    "  set p to item 1 of argv\n"
                    "  set t to item 2 of argv\n"
                    "  if p is not \"\" then\n"
                    "    set f to choose folder with prompt t default location (POSIX file p)\n"
                    "  else\n"
                    "    set f to choose folder with prompt t\n"
                    "  end if\n"
                    "  return POSIX path of f\n"
                    "end run\n"
                )
                try:
                    r = subprocess.run(
                        [osa_bin, "-e", script, "--", start_dir, dlg_title],
                        capture_output=True,
                        text=True,
                        timeout=180,
                        **hidden_subprocess_kwargs(),
                    )
                except subprocess.TimeoutExpired:
                    return {"ok": True, "path": "", "cancelled": True}
                except OSError as exc:
                    return {"ok": False, "error": f"Could not launch Finder folder picker: {sanitize_error_for_client(exc)}"}
                chosen = (r.stdout or "").strip().rstrip("/") or ("/" if (r.stdout or "").strip() == "/" else "")
                if r.returncode != 0:
                    return {"ok": True, "path": "", "cancelled": True}
                return {"ok": True, "path": chosen, "cancelled": not bool(chosen)}

            # Linux / POSIX: try zenity, then kdialog, then isolated tkinter subprocess (absent in portable Linux bundles)
            zenity = safe_which_no_cwd("zenity")
            if zenity:
                cmd = [zenity, "--file-selection", "--directory", f"--title={dlg_title}"]
                if start_dir:
                    cmd.append(f"--filename={start_dir.rstrip('/')}/")
                try:
                    r = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        timeout=180,
                        **hidden_subprocess_kwargs(),
                    )
                    chosen = (r.stdout or "").strip()
                    if r.returncode == 0 and chosen:
                        return {"ok": True, "path": chosen, "cancelled": False}
                    if r.returncode == 1:
                        return {"ok": True, "path": "", "cancelled": True}
                except subprocess.TimeoutExpired:
                    return {"ok": True, "path": "", "cancelled": True}
                except OSError:
                    pass

            kdialog = safe_which_no_cwd("kdialog")
            if kdialog:
                kdialog_title = f"Select: {dlg_title}" if dlg_title.startswith("-") else dlg_title
                kdialog_dir = start_dir or str(Path.home())
                if kdialog_dir.startswith("-"):
                    kdialog_dir = f"./{kdialog_dir}"
                try:
                    r = subprocess.run(
                        [kdialog, "--title", kdialog_title, "--getexistingdirectory", kdialog_dir],
                        capture_output=True,
                        text=True,
                        timeout=180,
                        **hidden_subprocess_kwargs(),
                    )
                    chosen = (r.stdout or "").strip()
                    if r.returncode == 0 and chosen:
                        return {"ok": True, "path": chosen, "cancelled": False}
                    if r.returncode == 1:
                        return {"ok": True, "path": "", "cancelled": True}
                except subprocess.TimeoutExpired:
                    return {"ok": True, "path": "", "cancelled": True}
                except OSError:
                    pass

            tk_script = (
                "import os, sys\n"
                "import tkinter as tk\n"
                "from tkinter import filedialog\n"
                "root = tk.Tk()\n"
                "root.withdraw()\n"
                "try:\n"
                "    root.attributes('-topmost', True)\n"
                "except Exception:\n"
                "    pass\n"
                "chosen = filedialog.askdirectory(\n"
                "    title=os.environ.get('LTS_BROWSE_TITLE') or 'Select LeftToSolve Fleet Workspace Folder',\n"
                "    initialdir=os.environ.get('LTS_BROWSE_INITIAL_DIR') or os.path.expanduser('~'),\n"
                ") or ''\n"
                "root.destroy()\n"
                "sys.stdout.write(str(chosen).strip())\n"
            )
            env = dict(os.environ)
            env["LTS_BROWSE_TITLE"] = dlg_title
            env["LTS_BROWSE_INITIAL_DIR"] = start_dir or str(Path.home())
            try:
                r = subprocess.run(
                    [sys.executable, "-c", tk_script],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=180,
                    **hidden_subprocess_kwargs(),
                )
            except subprocess.TimeoutExpired:
                return {"ok": True, "path": "", "cancelled": True}
            except OSError as exc:
                return {"ok": False, "error": f"Could not launch fallback folder picker: {sanitize_error_for_client(exc)}"}
            if r.returncode != 0:
                err_detail = sanitize_error_for_client(r.stderr or "", max_len=200)
                if detect_portable_bin_dir():
                    base_msg = (
                        "Portable Linux bundles require zenity or kdialog for Browse "
                        "(tkinter is not bundled; manual path entry always works)."
                    )
                    return {
                        "ok": False,
                        "error": f"{base_msg} Detail: {err_detail}" if err_detail else base_msg,
                    }
                if err_detail:
                    return {
                        "ok": False,
                        "error": (
                            "No native folder picker (zenity, kdialog, or tkinter) is available "
                            f"(manual path entry always works): {err_detail}"
                        ),
                    }
                return {
                    "ok": False,
                    "error": (
                        "No native folder picker (zenity, kdialog, or tkinter) is installed on this host "
                        "(manual path entry always works)."
                    ),
                }
            chosen = (r.stdout or "").strip()
            return {"ok": True, "path": chosen, "cancelled": not bool(chosen)}
        finally:
            self._browse_lock.release()

    def switch_workspace(self, workspace_dir: str, *, create_dir: bool = False) -> dict[str, Any]:
        errs: dict[str, str] = {}
        raw = _clean_path_str(workspace_dir, "workspace_dir", errs)
        if errs:
            raise ValueError(errs["workspace_dir"])
        if not raw:
            raise ValueError("Workspace path cannot be empty.")
        raw_p = Path(raw).expanduser()
        if is_link_or_junction(raw_p):
            raise ValueError(f"Refusing to open symlink/junction workspace path: {raw_p}")
        target = raw_p.resolve()
        if is_unc_or_network_path(target):
            raise ValueError("UNC or network workspace paths are not permitted.")
        prev_root: Path | None = None
        new_root: Path | None = None
        boot_out: dict[str, Any]

        with self._lock:
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot switch workspace while a provisioning job is running."),
                        code="provision_running",
                    )

            # Check if target names fleet.config.json BEFORE mkdir() so we never create a folder named fleet.config.json/
            if target.name == "fleet.config.json":
                if is_link_or_junction(target):
                    raise ValueError(f"Refusing to open symlink/junction config file: {target}")
                if target.is_dir():
                    raise ValueError(f"Expected a config file, got directory: {target}")
                ws_dir = target.parent
                if is_link_or_junction(ws_dir):
                    raise ValueError(f"Refusing to open symlink/junction workspace folder: {ws_dir}")
                if not ws_dir.exists():
                    if create_dir:
                        ws_dir.mkdir(parents=True, exist_ok=True)
                    else:
                        raise ValueError(f"Workspace folder does not exist: {ws_dir}")
                elif not ws_dir.is_dir():
                    raise ValueError(f"Expected a workspace folder, got file: {ws_dir}")
                cfg_p = target
            else:
                if target.is_file():
                    raise ValueError(f"Expected a workspace folder or fleet.config.json, got file: {target}")
                if not target.exists():
                    if create_dir:
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        raise ValueError(f"Workspace folder does not exist: {target}")
                cfg_p = target / "fleet.config.json"
                if is_link_or_junction(cfg_p):
                    raise ValueError(f"Refusing to open symlink/junction config file: {cfg_p}")

            # Validate target config load BEFORE mutating self.config_path
            cfg = FleetConfig.load(explicit_path=cfg_p, allow_corrupt=True)
            cfg_parent = cfg_p.parent.resolve()
            if _norm_ws_key(cfg.paths.root) != _norm_ws_key(cfg_parent) and not cfg.is_trusted_for_plugins():
                raise ValueError(
                    f"Refusing untrusted workspace_dir redirect from '{cfg_parent}' to '{cfg.paths.root}'."
                )

            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot switch workspace while a provisioning job is running."),
                        code="provision_running",
                    )
                if _norm_ws_key(self.config_path) != _norm_ws_key(cfg_p):
                    self._prov_job = _empty_prov_job()

            prev_cfg_p = self.config_path
            prev_root = prev_cfg_p.parent.resolve() if prev_cfg_p.parent.exists() else prev_cfg_p.parent
            new_root = cfg.paths.root
            self.config_path = cfg_p
            self._invalidate_backend_health_cache()
            self._invalidate_doctor_cache()
            self._invalidate_audit_swr_cache()
            self._last_auto_recovery = None
            self._last_auto_recovery_error = ""
            self._run_passive_recovery()
            boot_out = self._bootstrap_from_cfg(cfg)

        if prev_root is not None and new_root is not None:
            self._emit_workspace_changed(prev_root, new_root)
        return boot_out

    def get_bootstrap(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config(allow_corrupt=True)
            return self._bootstrap_from_cfg(cfg)

    def _get_backend_health_for_cfg(
        self,
        cfg: FleetConfig,
        *,
        force: bool = False,
        timeout_sec: float = 2.0,
        allow_stale: bool = False,
    ) -> dict[str, Any]:
        """Run a bounded backend health probe pinned to `cfg` with SHA-256 cache keys and SWR support."""
        bcfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
        provider = str(bcfg.get("provider") or "local").strip().lower()
        is_local = provider in ("", "local")
        bcfg_hash = hashlib.sha256(
            json.dumps(bcfg, sort_keys=True, default=str).encode("utf-8", errors="replace")
        ).hexdigest()
        cache_key = (
            f"{_norm_ws_key(cfg.config_path)}|{_config_version(cfg.config_path)}|"
            f"{cfg.is_trusted_for_plugins()}|{bcfg_hash}"
        )
        ttl_sec = _LOCAL_BACKEND_HEALTH_CACHE_TTL_SEC if is_local else _BACKEND_HEALTH_CACHE_TTL_SEC

        if not force:
            with self._backend_health_lock:
                cached = self._backend_health_cache
                if cached is not None:
                    c_key, c_ts, c_val = cached
                    if c_key == cache_key:
                        if (time.monotonic() - c_ts) < ttl_sec:
                            return copy.deepcopy(c_val)
                        if allow_stale and not is_local and not self._shutdown_event.is_set():
                            stale_copy = copy.deepcopy(c_val)
                            stale_copy["stale"] = True
                            def _swr_refresh() -> None:
                                if self._shutdown_event.is_set() or not cfg.paths.root.is_dir():
                                    return
                                res = _probe_backend_health_bounded(cfg, timeout_sec=timeout_sec, flight_key=cache_key)
                                if not self._shutdown_event.is_set():
                                    with self._backend_health_lock:
                                        self._backend_health_cache = (cache_key, time.monotonic(), copy.deepcopy(res))
                            self._spawn_swr_thread(_swr_refresh, name="lts-bh-swr")
                            return stale_copy

        result = _probe_backend_health_bounded(cfg, timeout_sec=timeout_sec, flight_key=cache_key)
        with self._backend_health_lock:
            self._backend_health_cache = (cache_key, time.monotonic(), copy.deepcopy(result))
        return result

    def get_backend_health(
        self,
        *,
        force: bool = False,
        timeout_sec: float = 2.0,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Run a bounded, exception-safe backend health check (caches local 12s, remote 15s)."""
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0.0:
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = min(_MAX_BACKEND_PROBE_TIMEOUT_SEC, tsec)
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        return self._get_backend_health_for_cfg(cfg, force=force, timeout_sec=tsec)

    def get_harnesses(self, *, expected_workspace: str | None = None) -> dict[str, Any]:
        """Read-only Tier-1 harness detection and active fleet harness list."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        return {
            "harnesses": detect_installed_harnesses(cfg),
            "active_harnesses": cfg.active_harnesses(),
            "harness_models": discover_harness_models(cfg),
        }

    def get_harness_models(
        self,
        *,
        refresh: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Read-only local discovery of harness models and reasoning efforts."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        return {
            "ok": True,
            "harnesses": discover_harness_models(cfg, refresh=bool(refresh)),
        }

    def configure_pool(
        self,
        pool_name: str,
        *,
        model: str | None = None,
        effort: str | None = None,
        apply: bool = True,
        expected_config_version: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update one pool's model/effort and restart affected running workers/overseers."""
        if not isinstance(pool_name, str) or not pool_name.strip():
            raise ValueError("Pool name is required.")
        if model is None and effort is None:
            raise ValueError("At least one of 'model' or 'effort' must be provided.")
        if model is not None and not isinstance(model, str):
            raise ValueError("model must be a string.")
        if effort is not None and not isinstance(effort, str):
            raise ValueError("effort must be a string.")

        pname = pool_name.strip().lower()
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=False)
            current_pools = copy.deepcopy(cfg.pools)

        target_idx = -1
        for idx, p in enumerate(current_pools):
            if str(p.get("name") or "").strip().lower() == pname:
                target_idx = idx
                break
        if target_idx < 0:
            raise ValueError(f"Pool {pname!r} not found.")

        old_pool = copy.deepcopy(current_pools[target_idx])
        new_pool = copy.deepcopy(old_pool)
        harness = str(new_pool.get("harness") or "").strip().lower()
        effort_supported = _harness_supports_effort(harness)
        catalog = discover_harness_models(cfg)

        if model is not None:
            raw_m = model.strip()
            new_pool["model"] = validate_pool_model(raw_m if raw_m else "default")
        if effort is not None:
            if not effort_supported:
                new_pool["effort"] = "default"
            else:
                raw_e = effort.strip().lower()
                new_pool["effort"] = _validate_pool_effort(raw_e if raw_e else "default")
        elif model is not None:
            cur_eff = str(new_pool.get("effort") or "default").strip().lower() or "default"
            if cur_eff != "default":
                allowed_effs = resolve_model_efforts(harness, str(new_pool.get("model") or "default"), catalog)
                if cur_eff not in allowed_effs:
                    new_pool["effort"] = "default"

        current_pools[target_idx] = new_pool
        save_res = self.save_settings(
            {"schema_version": CONFIG_SCHEMA_VERSION, "pools": current_pools},
            auto_regen_prompts=True,
            expected_config_version=expected_config_version,
            expected_workspace=expected_workspace,
        )
        if not save_res.get("ok"):
            return save_res

        changed = old_pool != new_pool
        impact = save_res.get("reload_impact") if isinstance(save_res.get("reload_impact"), dict) else {}
        is_halted = bool(
            save_res.get("paused")
            or save_res.get("project_paused")
            or save_res.get("blocked_external")
        )
        restarted = False
        restart_skipped_reason = ""
        restart_error = ""
        overseers_restarted: list[str] = []
        warnings = list(save_res.get("warnings") or [])

        if apply:
            reloaded_cfg = self.load_config(allow_corrupt=False)
            aff_pools = [str(x).strip().lower() for x in (impact.get("affected_running_pools") or [])]
            if pname in aff_pools:
                if is_halted:
                    restart_skipped_reason = "paused"
                else:
                    try:
                        stop_res = stop_pool_workers(reloaded_cfg, pname)
                        if not stop_res.get("ok", False):
                            restart_error = sanitize_error_for_client(
                                stop_res.get("error") or f"Failed stopping pool '{pname}'."
                            )
                        else:
                            start_res = start_pool_workers(reloaded_cfg, pname)
                            if start_res.get("ok", False):
                                restarted = True
                            else:
                                restart_error = sanitize_error_for_client(
                                    start_res.get("error") or f"Failed restarting pool '{pname}'."
                                )
                    except Exception as exc:
                        restart_error = sanitize_error_for_client(exc)
            elif changed:
                restart_skipped_reason = "pool_stopped"

            if not is_halted:
                for ov_h in (impact.get("affected_running_overseers") or []):
                    ov_key = str(ov_h or "").strip().lower()
                    if not ov_key:
                        continue
                    try:
                        ov_stop = stop_harness_overseer(reloaded_cfg, ov_key)
                        if not ov_stop.get("ok", False):
                            warnings.append(
                                f"Could not stop overseer '{ov_key}': "
                                f"{sanitize_error_for_client(ov_stop.get('error') or 'failed')}"
                            )
                            continue
                        ov_start = start_harness_overseer(reloaded_cfg, ov_key)
                        if ov_start.get("ok", False):
                            overseers_restarted.append(ov_key)
                        else:
                            warnings.append(
                                f"Could not restart overseer '{ov_key}': "
                                f"{sanitize_error_for_client(ov_start.get('error') or 'failed')}"
                            )
                    except Exception as exc:
                        warnings.append(f"Could not restart overseer '{ov_key}': {sanitize_error_for_client(exc)}")
        elif changed:
            restart_skipped_reason = "apply_disabled"

        return {
            "ok": not bool(restart_error),
            "pool": pname,
            "harness": harness,
            "model": str(new_pool.get("model") or "default"),
            "effort": str(new_pool.get("effort") or "default"),
            "changed": changed,
            "restarted": restarted,
            "restart_skipped_reason": restart_skipped_reason,
            "overseers_restarted": overseers_restarted,
            "restart_error": restart_error,
            "warnings": warnings,
            "config": save_res.get("config"),
            "config_version": save_res.get("config_version"),
            "reload_impact": impact,
            **({"error": restart_error} if restart_error else {}),
        }

    def configure_overseer(
        self,
        harness: str,
        *,
        model: str | None = None,
        effort: str | None = None,
        apply: bool = True,
        expected_config_version: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update one harness overseer's model/effort without modifying solver pools."""
        if not isinstance(harness, str) or not harness.strip():
            raise ValueError("Harness name is required.")
        if model is None and effort is None:
            raise ValueError("At least one of 'model' or 'effort' must be provided.")
        if model is not None and not isinstance(model, str):
            raise ValueError("model must be a string.")
        if effort is not None and not isinstance(effort, str):
            raise ValueError("effort must be a string.")

        h_clean = harness.strip().lower()
        allowed_h = set(VALID_HARNESSES) | {"all"}
        if h_clean not in allowed_h:
            raise ValueError(
                f"Invalid harness {harness!r}; expected one of: {', '.join(sorted(allowed_h))}."
            )

        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=False)
            cur_ov = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
            cur_models = copy.deepcopy(cur_ov.get("models")) if isinstance(cur_ov.get("models"), dict) else {}
            cur_efforts = copy.deepcopy(cur_ov.get("efforts")) if isinstance(cur_ov.get("efforts"), dict) else {}
            targets = (
                [h for h in cfg.active_harnesses() if h in CLI_DISPATCH_HARNESSES]
                if h_clean == "all"
                else [h_clean]
            )
        if not targets:
            raise ValueError("No active CLI harnesses available to configure.")

        catalog = discover_harness_models(cfg)
        old_effective = {t: _resolve_overseer_model_effort(cfg, t) for t in targets}
        new_models = copy.deepcopy(cur_models)
        new_efforts = copy.deepcopy(cur_efforts)
        ov_patch: dict[str, Any] = {}

        if model is not None:
            raw_m = model.strip()
            val_m = validate_pool_model(raw_m if raw_m else "default")
            for t in targets:
                new_models[t] = val_m
            ov_patch["models"] = new_models

        if effort is not None:
            raw_e = effort.strip().lower()
            for t in targets:
                if not _harness_supports_effort(t):
                    new_efforts[t] = "default"
                else:
                    new_efforts[t] = _validate_pool_effort(raw_e if raw_e else "default")
            ov_patch["efforts"] = new_efforts
        elif model is not None:
            efforts_adjusted = False
            for t in targets:
                cur_eff = str(new_efforts.get(t) or old_effective[t][1] or "default").strip().lower() or "default"
                if cur_eff != "default" and _harness_supports_effort(t):
                    allowed_effs = resolve_model_efforts(t, str(new_models.get(t) or "default"), catalog)
                    if cur_eff not in allowed_effs:
                        new_efforts[t] = "default"
                        efforts_adjusted = True
            if efforts_adjusted:
                ov_patch["efforts"] = new_efforts

        save_res = self.save_settings(
            {"schema_version": CONFIG_SCHEMA_VERSION, "overseer": ov_patch},
            auto_regen_prompts=True,
            expected_config_version=expected_config_version,
            expected_workspace=expected_workspace,
        )
        if not save_res.get("ok"):
            return save_res

        reloaded_cfg = self.load_config(allow_corrupt=False)
        new_effective = {t: _resolve_overseer_model_effort(reloaded_cfg, t) for t in targets}
        changed = old_effective != new_effective
        impact = save_res.get("reload_impact") if isinstance(save_res.get("reload_impact"), dict) else {}
        is_halted = bool(
            save_res.get("paused")
            or save_res.get("project_paused")
            or save_res.get("blocked_external")
        )
        restarted = False
        restart_skipped_reason = ""
        restart_error = ""
        overseers_restarted: list[str] = []
        warnings = list(save_res.get("warnings") or [])

        if apply:
            aff_ov_keys = [str(x).strip().lower() for x in (impact.get("affected_running_overseers") or [])]
            target_set = set(targets)
            to_restart = [
                ov_key
                for ov_key in aff_ov_keys
                if ov_key and (h_clean == "all" or ov_key in target_set or ov_key == "all")
            ]
            if to_restart:
                if is_halted:
                    restart_skipped_reason = "paused"
                else:
                    for ov_key in to_restart:
                        try:
                            ov_stop = stop_harness_overseer(reloaded_cfg, ov_key)
                            if not ov_stop.get("ok", False):
                                restart_error = sanitize_error_for_client(
                                    ov_stop.get("error") or f"Failed stopping overseer '{ov_key}'."
                                )
                                continue
                            ov_start = start_harness_overseer(reloaded_cfg, ov_key)
                            if ov_start.get("ok", False):
                                overseers_restarted.append(ov_key)
                                restarted = True
                            else:
                                restart_error = sanitize_error_for_client(
                                    ov_start.get("error") or f"Failed restarting overseer '{ov_key}'."
                                )
                        except Exception as exc:
                            restart_error = sanitize_error_for_client(exc)
            elif changed:
                restart_skipped_reason = "overseer_stopped"
        elif changed:
            restart_skipped_reason = "apply_disabled"

        if h_clean != "all":
            resolved_model, resolved_effort = new_effective[h_clean]
        else:
            resolved_model = str((new_models.get(targets[0]) if targets else None) or "default")
            resolved_effort = str((new_efforts.get(targets[0]) if targets else None) or "default")

        return {
            "ok": not bool(restart_error),
            "harness": h_clean,
            "model": resolved_model,
            "effort": resolved_effort,
            "changed": changed,
            "restarted": restarted,
            "overseers_restarted": overseers_restarted,
            "restart_skipped_reason": restart_skipped_reason,
            "restart_error": restart_error,
            "warnings": warnings,
            "config": save_res.get("config"),
            "config_version": save_res.get("config_version"),
            "reload_impact": impact,
            **({"error": restart_error} if restart_error else {}),
        }

    def register_harness(
        self,
        harness: str,
        *,
        scope: str = "workspace",
        dry_run: bool = False,
        role: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Register the `lefttosolve-fleet` MCP server for a validated Tier-1 harness."""
        if not isinstance(harness, str) or not harness.strip():
            raise ValueError("Harness name is required.")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("Scope must be 'workspace' or 'user'.")
        norm_scope = scope.strip().lower()
        if norm_scope not in ("workspace", "user"):
            raise ValueError("Scope must be 'workspace' or 'user'.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot register MCP harness while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            return register_harness_mcp(
                cfg,
                harness.strip().lower(),
                scope=norm_scope,
                dry_run=bool(dry_run),
                role=str(role or "").strip().lower(),
                preserve_existing_role=True,
            )

    def start_overseers(
        self,
        harness: str = "",
        *,
        interval_sec: int = 900,
        dry_run: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Start detached recurring CLI Overseer supervisor(s) for one or all CLI harnesses."""
        if not isinstance(harness, str):
            raise ValueError("Harness name must be a string.")
        h_clean = harness.strip().lower()
        if h_clean and h_clean not in VALID_HARNESSES:
            raise ValueError(
                f"Invalid harness {harness!r}; expected one of: {', '.join(VALID_HARNESSES)}."
            )
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot start overseers while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
        with self._lifecycle_lock:
            if not dry_run and start_harness_overseer is _ORIG_START_HARNESS_OVERSEER:
                _maybe_ensure_shared_mcp(cfg)
            return start_harness_overseer(
                cfg,
                h_clean,
                interval_sec=int(interval_sec),
                dry_run=bool(dry_run),
            )

    def stop_overseers(
        self,
        harness: str = "",
        *,
        timeout_sec: float = 10.0,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Stop verified running CLI Overseer supervisor(s)."""
        if not isinstance(harness, str):
            raise ValueError("Harness name must be a string.")
        h_clean = harness.strip().lower()
        if h_clean and h_clean not in VALID_HARNESSES:
            raise ValueError(
                f"Invalid harness {harness!r}; expected one of: {', '.join(VALID_HARNESSES)}."
            )
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0.0:
            raise ValueError("timeout_sec must be a finite positive number.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
        with self._lifecycle_lock:
            return stop_harness_overseer(cfg, h_clean, timeout_sec=tsec)

    def get_pools_status(
        self,
        *,
        pool_name: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Strictly read-only runtime status for configured worker pools."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        return pool_runtime_status(cfg, pool_name=pool_name)

    def start_pool(
        self,
        pool_name: str,
        *,
        dry_run: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Start worker sessions for a configured pool (or return MCP launch bundles for IDE pools)."""
        if not isinstance(pool_name, str) or not pool_name.strip():
            raise ValueError("Pool name is required.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot start solver pool while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
        p_key = pool_name.strip().lower()
        p_cfg = next(
            (pl for pl in cfg.pools if isinstance(pl, dict) and str(pl.get("name") or "").strip().lower() == p_key),
            None,
        )
        with self._lifecycle_lock:
            if p_cfg is not None and not dry_run and start_pool_workers is _ORIG_START_POOL_WORKERS:
                _maybe_ensure_shared_mcp(cfg)
            return start_pool_workers(cfg, p_key, dry_run=bool(dry_run))

    def stop_pool(
        self,
        pool_name: str = "",
        *,
        timeout_sec: float = 10.0,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Stop verified CLI worker sessions for one pool (or all pools when empty)."""
        if not isinstance(pool_name, str):
            raise ValueError("Pool name must be a string.")
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0.0:
            raise ValueError("timeout_sec must be a finite positive number.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
        with self._lifecycle_lock:
            return stop_pool_workers(cfg, pool_name.strip().lower(), timeout_sec=tsec)

    def block_external_state(self, reason: str, *, expected_workspace: str | None = None) -> dict[str, Any]:
        """Write `claims/BLOCKED_EXTERNAL.flag` with a 1-line external blocker summary."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Blocker reason cannot be empty.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            flag = block_external(cfg, reason.strip())
            summary = read_external_blocker(cfg)
            return {
                "ok": True,
                "blocked_external": summary,
                "flag": flag.name,
                "flag_path": str(flag),
            }

    def unblock_external_state(self, *, expected_workspace: str | None = None) -> dict[str, Any]:
        """Remove `claims/BLOCKED_EXTERNAL.flag` if present."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            removed = unblock_external(cfg)
            return {
                "ok": True,
                "removed": bool(removed),
                "blocked_external": read_external_blocker(cfg),
            }

    def get_overview(self, *, window_minutes: int = 20, refresh_profile: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        has_config = cfg.config_path.is_file()
        initialized = _workspace_is_initialized(cfg)
        cfg_ver = _config_version(cfg.config_path)

        if isinstance(window_minutes, bool):
            raise ValueError("window_minutes must be an integer.")
        win = max(1, min(1440, int(window_minutes)))

        snap = _probe_host_snapshot(max_age_sec=2.0)
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))

        # Inspect disk hygiene snapshot + in-memory SWR audit cache strictly read-only.
        # Keep real disk hygiene metadata and age separate from SWR audit refreshes so
        # stalled hygiene daemons and alerts are never masked by an in-memory audit refresh.
        now_ep = time.time()
        ws_key_ov = _norm_ws_key(cfg.paths.root)
        swr_key = (ws_key_ov, win)
        disk_snap = read_hygiene_snapshot(
            cfg,
            max_age_sec=86400.0 * 365.0,
            expected_window_minutes=win,
        )
        disk_snap_ts_epoch: float | None = None
        disk_snapshot_age_sec: float | None = None
        disk_snap_file_mtime: float | None = None
        try:
            sp = cfg.paths.hygiene_snapshot_file
            if sp.is_file() and not is_link_or_junction(sp):
                disk_snap_file_mtime = sp.stat().st_mtime
        except OSError:
            disk_snap_file_mtime = None
        if isinstance(disk_snap, dict):
            raw_disk_ts = disk_snap.get("ts_epoch")
            if raw_disk_ts is None and isinstance(disk_snap.get("hygiene"), dict):
                raw_disk_ts = disk_snap["hygiene"].get("ts_epoch")
            if _is_real_num(raw_disk_ts) and math.isfinite(float(raw_disk_ts)) and float(raw_disk_ts) <= now_ep + 60.0:
                disk_snap_ts_epoch = float(raw_disk_ts)
                disk_snapshot_age_sec = round(max(0.0, now_ep - disk_snap_ts_epoch), 1)
        disk_snap_hyg = (
            disk_snap.get("hygiene")
            if isinstance(disk_snap, dict) and isinstance(disk_snap.get("hygiene"), dict)
            else {}
        )

        cfg_mtime: float | None = None
        try:
            if has_config and not is_link_or_junction(cfg.config_path):
                cfg_mtime = cfg.config_path.stat().st_mtime
        except OSError:
            cfg_mtime = None

        live_halt = halt_state(cfg)
        live_ext = read_external_blocker(cfg)
        live_paused = is_paused(cfg)
        cooldowns = get_active_cooldowns(cfg, prune_expired=False)
        live_daemons = extended_daemon_status(cfg)
        cfg_be_provider = str(
            (cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}).get("provider") or "local"
        ).strip().lower() or "local"
        cur_hyg_cfg_ver = _config_version_hash(cfg)
        live_cooling_ids = sorted(str(x) for x in (cooldowns.get("cooling_worker_ids") or []))
        live_pool_cds = (
            sorted(str(k) for k in (cooldowns.get("pools") or {}).keys())
            if isinstance(cooldowns.get("pools"), dict)
            else []
        )

        def _is_audit_snapshot_valid(
            cand_snap: Any,
            cand_ts_epoch: float | None,
            cand_file_mtime: float | None,
        ) -> bool:
            if not (
                isinstance(cand_snap, dict)
                and cand_ts_epoch is not None
                and "workers" in cand_snap
                and "fleet_flags" in cand_snap
                and int(cand_snap.get("window_minutes", 20) or 20) == win
            ):
                return False
            cand_cfg_ver = cand_snap.get("config_version")
            if not (isinstance(cand_cfg_ver, str) and cand_cfg_ver) and isinstance(cand_snap.get("hygiene"), dict):
                cand_cfg_ver = cand_snap["hygiene"].get("config_version")
            cand_be_provider = cand_snap.get("backend_provider")
            if not (isinstance(cand_be_provider, str) and cand_be_provider.strip()) and isinstance(
                cand_snap.get("hygiene"), dict
            ):
                cand_be_provider = cand_snap["hygiene"].get("backend_provider")
            if isinstance(cand_be_provider, str) and cand_be_provider.strip():
                backend_changed = cand_be_provider.strip().lower() != cfg_be_provider
            elif ":" in cfg_be_provider:
                # Plugin specs (`module:Class`) emit a short runtime `backend.name` (e.g. `custom_plugin`);
                # config_version/config_mtime_ns already detect config switches, while a built-in name flags mismatch.
                cand_be_name = str(cand_snap.get("backend") or "").strip().lower()
                backend_changed = cand_be_name in ("local", "ssh", "http", "hybrid")
            else:
                backend_changed = (
                    isinstance(cand_snap.get("backend"), str)
                    and cand_snap["backend"].strip().lower() != cfg_be_provider
                )
            cfg_changed = bool(
                (isinstance(cand_cfg_ver, str) and cand_cfg_ver and cand_cfg_ver not in (cfg_ver, cur_hyg_cfg_ver))
                or (cfg_mtime is not None and cfg_mtime > cand_ts_epoch + 0.01)
                or (cfg_mtime is not None and cand_file_mtime is not None and cfg_mtime > cand_file_mtime + 0.01)
                or backend_changed
                or (
                    isinstance(cand_snap.get("host"), dict)
                    and str(cand_snap["host"].get("aggressiveness") or "").strip().lower()
                    not in ("", str(cfg.aggressiveness or "").strip().lower())
                )
            )
            cand_halt = cand_snap.get("halt") if isinstance(cand_snap.get("halt"), dict) else {}
            halt_changed = bool(
                bool(cand_snap.get("paused", False)) != bool(live_paused)
                or bool(cand_halt.get("paused", False)) != bool(live_halt.get("paused", False))
                or bool(cand_halt.get("project_paused", False)) != bool(live_halt.get("project_paused", False))
                or bool(cand_halt.get("blocked_external", False)) != bool(live_halt.get("blocked_external", False))
                or str(cand_snap.get("blocked_external") or "") != str(live_ext or "")
            )
            cand_cds = cand_snap.get("cooldowns") if isinstance(cand_snap.get("cooldowns"), dict) else {}
            cand_cooling_ids = sorted(str(x) for x in (cand_cds.get("cooling_worker_ids") or []))
            cand_pool_cds = (
                sorted(str(k) for k in (cand_cds.get("pools") or {}).keys())
                if isinstance(cand_cds.get("pools"), dict)
                else []
            )
            cooldowns_changed = (cand_cooling_ids != live_cooling_ids) or (cand_pool_cds != live_pool_cds)
            return not (cfg_changed or halt_changed or cooldowns_changed)

        disk_snap_valid = _is_audit_snapshot_valid(disk_snap, disk_snap_ts_epoch, disk_snap_file_mtime)
        disk_snap_age_stale = bool(
            disk_snap_valid
            and disk_snapshot_age_sec is not None
            and disk_snapshot_age_sec >= _HYGIENE_SNAPSHOT_FRESH_SEC
        )

        with self._audit_swr_lock:
            swr_entry = self._audit_swr_cache.get(swr_key)
        swr_valid = False
        swr_ts_epoch: float | None = None
        swr_age_sec: float | None = None
        swr_audit_cand: dict[str, Any] | None = None
        if swr_entry is not None:
            swr_ts_raw, raw_swr_audit = swr_entry
            if isinstance(raw_swr_audit, dict):
                raw_swr_ts = raw_swr_audit.get("ts_epoch", swr_ts_raw)
                if _is_real_num(raw_swr_ts) and math.isfinite(float(raw_swr_ts)) and float(raw_swr_ts) <= now_ep + 60.0:
                    cand_swr_ts = float(raw_swr_ts)
                    if _is_audit_snapshot_valid(raw_swr_audit, cand_swr_ts, float(swr_ts_raw)):
                        swr_valid = True
                        swr_ts_epoch = cand_swr_ts
                        swr_age_sec = round(max(0.0, now_ep - cand_swr_ts), 1)
                        swr_audit_cand = raw_swr_audit

        audit_snap: dict[str, Any] | None = None
        audit_snap_age_sec: float | None = None
        audit_from_swr = False
        audit_age_stale = False
        if (
            swr_valid
            and swr_audit_cand is not None
            and swr_ts_epoch is not None
            and (not disk_snap_valid or disk_snap_ts_epoch is None or swr_ts_epoch > disk_snap_ts_epoch)
        ):
            audit_snap = swr_audit_cand
            audit_snap_age_sec = swr_age_sec
            audit_from_swr = True
            audit_age_stale = bool(swr_age_sec is not None and swr_age_sec >= _HYGIENE_SNAPSHOT_FRESH_SEC)
        elif disk_snap_valid and isinstance(disk_snap, dict):
            audit_snap = disk_snap
            audit_snap_age_sec = disk_snapshot_age_sec
            audit_from_swr = False
            audit_age_stale = disk_snap_age_stale

        used_snapshot = False
        used_disk_snapshot = False
        audit: dict[str, Any] | None = None
        if audit_snap is not None:
            audit = copy.deepcopy(audit_snap)
            audit.pop("hygiene", None)
            audit["from_snapshot"] = True
            audit["snapshot_age_sec"] = audit_snap_age_sec
            audit["halt"] = live_halt
            audit["blocked_external"] = live_ext
            audit["paused"] = live_paused
            audit["paused_flag"] = (
                "PROJECT_PAUSED.flag"
                if cfg.paths.project_paused_flag.is_file()
                else ("PAUSED.flag" if cfg.paths.paused_flag.is_file() else "")
            )
            audit["cooldowns"] = cooldowns
            audit["daemons"] = live_daemons
            live_by_name = {
                str(d.get("name") or ""): d
                for d in (live_daemons.get("daemons") or [])
                if isinstance(d, dict)
            }
            sub_info = audit.get("submitter")
            sub_hbs = sub_info.get("heartbeats") if isinstance(sub_info, dict) and isinstance(sub_info.get("heartbeats"), dict) else {}
            sub_slot_live_raw = sub_info.get("submitter_slot_live") if isinstance(sub_info, dict) else None
            if isinstance(sub_slot_live_raw, bool):
                submitter_slot_live = sub_slot_live_raw
            else:
                gate_snap = audit.get("compile_gate_snapshot") if isinstance(audit.get("compile_gate_snapshot"), dict) else {}
                local_sub_slot = any(
                    str(s.get("worker") or "").strip().lower().startswith("submitter")
                    or str(s.get("label") or "").strip().lower().startswith("verify:")
                    for s in (gate_snap.get("active_slots") or [])
                    if isinstance(s, dict)
                )
                be_name_snap = str(audit.get("backend") or cfg_be_provider or "local").strip().lower()
                host_d_snap = audit.get("host") if isinstance(audit.get("host"), dict) else {}
                slots_active_snap = int(host_d_snap.get("compile_slots_active", 0) or 0)
                submitter_slot_live = local_sub_slot or (be_name_snap == "local" and slots_active_snap > 0)
            stale_hb_submitters: set[str] = set()
            if isinstance(sub_info, dict) and isinstance(sub_hbs, dict):
                for sname, hb in sub_hbs.items():
                    if not isinstance(hb, dict):
                        continue
                    d_rec = live_by_name.get(str(sname))
                    if d_rec is not None:
                        d_live = bool(d_rec.get("running") or d_rec.get("external"))
                        if not d_live:
                            hb["alive"] = False
                        else:
                            hb_state = str(hb.get("state") or "unknown").strip().lower()
                            max_hb_age = (
                                stale_processing_threshold_sec(submitter_slot_live=bool(submitter_slot_live))
                                if hb_state in ("verifying", "sending")
                                else 300.0
                            )
                            raw_age = hb.get("age_sec")
                            hb_age = (
                                float(raw_age)
                                if _is_real_num(raw_age) and math.isfinite(float(raw_age))
                                else None
                            )
                            hb_pid = int(hb.get("pid", 0) or 0)
                            d_pid = int(d_rec.get("pid", 0) or 0)
                            same_or_unknown_pid = (d_pid <= 0 or hb_pid <= 0 or d_pid == hb_pid)
                            if same_or_unknown_pid and (
                                (hb_age is not None and hb_age >= max_hb_age)
                                or (hb_age is None and hb.get("alive") is False)
                            ):
                                hb["alive"] = False
                                stale_hb_submitters.add(str(sname))
                            else:
                                hb["alive"] = True
            # Recompute live daemon/pause-derived fleet flags over snapshot data
            raw_flags = audit.get("fleet_flags") if isinstance(audit.get("fleet_flags"), list) else []
            live_flags = [
                str(f)
                for f in raw_flags
                if isinstance(f, str)
                and f != "NO_AUTO_FLAGS"
                and f != "SUBMITTER_OFFLINE_WITH_PENDING"
                and not f.startswith("SUBMITTER_OFFLINE (")
                and not f.startswith("OFFLINE_SUBMITTER_UNSENT (")
                and not f.startswith("STALE_PROCESSING (")
                and f != "PAUSED"
                and not f.startswith("PAUSED (")
                and f != "BLOCKED_EXTERNAL"
                and not f.startswith("BLOCKED_EXTERNAL (")
                and (bool(live_halt.get("blocked_external")) or not f.startswith("EXTERNAL_BLOCKER_RECHECK_DUE ("))
            ]
            alive_submitters = {
                str(k)
                for k, v in sub_hbs.items()
                if isinstance(v, dict) and v.get("alive")
            } | {
                dname
                for dname, d_rec in live_by_name.items()
                if (str(d_rec.get("kind") or "") == "submitter" or dname.startswith("submitter"))
                and dname not in stale_hb_submitters
                and bool(d_rec.get("running") or d_rec.get("external"))
            }
            sub_handoff = sub_info.get("handoff") if isinstance(sub_info, dict) and isinstance(sub_info.get("handoff"), dict) else {}
            sub_batch = sub_info.get("batch") if isinstance(sub_info, dict) and isinstance(sub_info.get("batch"), dict) else {}
            per_repo_unsent = sub_batch.get("per_repo_unsent") if isinstance(sub_batch.get("per_repo_unsent"), dict) else {}
            pending_n = int(sub_handoff.get("pending", 0) or 0)
            processing_n = int(sub_handoff.get("processing", 0) or 0)
            oldest_proc_sec = float(sub_info.get("oldest_processing_sec", 0.0) or 0.0) if isinstance(sub_info, dict) else 0.0
            stale_proc_thresh = stale_processing_threshold_sec(
                submitter_slot_live=bool(alive_submitters and submitter_slot_live)
            )
            if pending_n > 0 and not alive_submitters:
                live_flags.append("SUBMITTER_OFFLINE_WITH_PENDING")
            if processing_n > 0 and (not alive_submitters or oldest_proc_sec > stale_proc_thresh):
                live_flags.append(f"STALE_PROCESSING ({processing_n})")
            for sname in cfg.submitter_names:
                unsent_n = int(per_repo_unsent.get(sname, 0) or 0)
                if unsent_n > 0 and sname not in alive_submitters:
                    live_flags.append(f"OFFLINE_SUBMITTER_UNSENT ({sname}: {unsent_n})")
                elif len(cfg.submitter_names) > 1 and sname in sub_hbs and sname not in alive_submitters:
                    live_flags.append(f"SUBMITTER_OFFLINE ({sname})")
            if live_halt.get("blocked_external"):
                live_flags.append("BLOCKED_EXTERNAL")
            if live_paused:
                live_flags.append("PAUSED")
            audit["fleet_flags"] = live_flags if live_flags else ["NO_AUTO_FLAGS"]
            if isinstance(audit.get("host"), dict):
                audit["host"]["aggressiveness"] = cfg.aggressiveness
                audit["host"]["ram_total_gb"] = snap.total_ram_gb
                audit["host"]["ram_avail_gb"] = snap.avail_ram_gb
                audit["host"]["ram_used_gb"] = snap.used_ram_gb
                audit["host"]["ram_used_pct"] = snap.ram_used_pct
                audit["host"]["load_1m"] = snap.load_1m
            used_snapshot = True
            used_disk_snapshot = not audit_from_swr

        backend_health = self._get_backend_health_for_cfg(cfg, timeout_sec=2.0, allow_stale=True)

        if audit is None:
            audit = run_audit(cfg, window_minutes=win, host=snap, read_only=True)
        elif audit_age_stale and not self._shutdown_event.is_set():
            audit["audit_stale"] = True
            should_swr = False
            swr_gen = 0
            with self._audit_swr_lock:
                if swr_key not in self._audit_swr_inflight:
                    self._audit_swr_inflight.add(swr_key)
                    swr_gen = self._audit_swr_gen
                    should_swr = True
            if should_swr:
                cfg_swr = cfg
                snap_swr = snap
                cfg_ver_swr = cfg_ver
                be_prov_swr = cfg_be_provider

                def _refresh_audit_swr() -> None:
                    try:
                        if self._shutdown_event.is_set() or not cfg_swr.paths.claims_dir.is_dir():
                            return
                        with self._audit_swr_lock:
                            if self._audit_swr_gen != swr_gen or self._shutdown_event.is_set():
                                return
                        start_ts = time.time()
                        start_cfg_ver = _config_version(cfg_swr.config_path)
                        if start_cfg_ver != cfg_ver_swr:
                            return
                        fresh_audit = run_audit(cfg_swr, window_minutes=win, host=snap_swr, read_only=True)
                        if self._shutdown_event.is_set() or not cfg_swr.paths.claims_dir.is_dir():
                            return
                        if isinstance(fresh_audit, dict):
                            if _config_version(cfg_swr.config_path) != start_cfg_ver:
                                return
                            fresh_audit["ts_epoch"] = start_ts
                            fresh_audit["window_minutes"] = win
                            fresh_audit["config_version"] = start_cfg_ver
                            fresh_audit["backend_provider"] = be_prov_swr
                            with self._audit_swr_lock:
                                if (
                                    self._audit_swr_gen == swr_gen
                                    and not self._shutdown_event.is_set()
                                ):
                                    self._audit_swr_cache[swr_key] = (start_ts, fresh_audit)
                    except Exception:
                        pass
                    finally:
                        with self._audit_swr_lock:
                            self._audit_swr_inflight.discard(swr_key)

                if not self._spawn_swr_thread(_refresh_audit_swr, name="lts-audit-swr"):
                    with self._audit_swr_lock:
                        self._audit_swr_inflight.discard(swr_key)

        gate_snap = audit.pop("compile_gate_snapshot", None)
        if used_snapshot or not isinstance(gate_snap, dict):
            gate_snap = _read_compile_gate_snapshot(cfg, budget)
        else:
            gate_snap = copy.deepcopy(gate_snap)

        if audit.get("backend") != "local":
            host_info = audit.get("host") if isinstance(audit.get("host"), dict) else {}
            remote_active = snapshot_remote_compile_slots(cfg, reap=False)
            if host_info.get("compile_slots_from_backend"):
                if _is_real_int(host_info.get("compile_slots_active")):
                    gate_snap["active_count"] = int(host_info["compile_slots_active"])
                if _is_real_int(host_info.get("compile_slots_max")):
                    gate_snap["max_slots"] = int(host_info["compile_slots_max"])
            elif (
                isinstance(backend_health, dict)
                and _is_real_int(backend_health.get("total_slots"))
                and int(backend_health["total_slots"]) > 0
            ):
                total_s = int(backend_health["total_slots"])
                free_raw = backend_health.get("free_slots")
                free_s = int(free_raw) if _is_real_int(free_raw) else total_s
                active_s = max(0, min(total_s, total_s - free_s))
                gate_snap["active_count"] = active_s
                gate_snap["max_slots"] = total_s
                if isinstance(audit.get("host"), dict):
                    audit["host"]["compile_slots_active"] = active_s
                    audit["host"]["compile_slots_max"] = total_s
            else:
                if _is_real_int(host_info.get("compile_slots_active")):
                    gate_snap["active_count"] = int(host_info["compile_slots_active"])
                if _is_real_int(host_info.get("compile_slots_max")):
                    gate_snap["max_slots"] = int(host_info["compile_slots_max"])
            gate_snap["active_slots"] = remote_active
            active_s = max(int(gate_snap.get("active_count") or 0), len(remote_active))
            max_s = max(int(gate_snap.get("max_slots") or 1), active_s)
            gate_snap["active_count"] = active_s
            gate_snap["max_slots"] = max_s
            if isinstance(audit.get("host"), dict):
                audit["host"]["compile_slots_active"] = active_s
                audit["host"]["compile_slots_max"] = max_s
            if isinstance(backend_health, dict) and remote_active:
                bh_total = backend_health.get("total_slots")
                bh_free = backend_health.get("free_slots")
                if _is_real_int(bh_total) and _is_real_int(bh_free) and int(bh_free) == int(bh_total):
                    bh_copy = copy.deepcopy(backend_health)
                    bh_copy["free_slots"] = max(0, int(bh_total) - active_s)
                    nodes = bh_copy.get("nodes")
                    if isinstance(nodes, list) and len(nodes) == 1 and isinstance(nodes[0], dict):
                        n_max = nodes[0].get("max_slots")
                        if _is_real_int(n_max):
                            nodes[0]["free_slots"] = max(0, int(n_max) - active_s)
                    backend_health = bh_copy
            gate_snap["source"] = "remote"
        else:
            gate_snap["source"] = "local"
            if used_snapshot and isinstance(audit.get("host"), dict):
                audit["host"]["compile_slots_active"] = gate_snap["active_count"]
                audit["host"]["compile_slots_max"] = gate_snap["max_slots"]

        w_to_h_ov: dict[str, str] = {}
        pool_to_h_ov: dict[str, str] = {}
        cfg_harnesses_ov: list[str] = []
        seen_h_ov: set[str] = set()
        for pool in cfg.pools:
            hk_p = str(pool.get("harness") or "generic-mcp").strip().lower() or "generic-mcp"
            pname_p = str(pool.get("name") or "default").strip().lower()
            pool_to_h_ov[pname_p] = hk_p
            if hk_p not in seen_h_ov:
                seen_h_ov.add(hk_p)
                cfg_harnesses_ov.append(hk_p)
            for wn_p in pool.get("worker_names") or []:
                wn_norm = normalize_worker_id(str(wn_p), allow_empty=True)
                if wn_norm:
                    w_to_h_ov[wn_norm] = hk_p
        feed_by_harness: dict[str, list[dict[str, Any]]] = {hk_p: [] for hk_p in cfg_harnesses_ov}
        recent_results_by_harness: dict[str, list[dict[str, Any]]] = {hk_p: [] for hk_p in cfg_harnesses_ov}

        if has_config or cfg.paths.claims_dir.is_dir():
            events_since = now_ep - max(_EVENTS_LOOKBACK_SEC, float(win) * 60.0)
            raw_events_all = _read_events_cached(cfg, since_epoch=events_since, max_lines=_EVENTS_MAX_LINES)
            feed_all_kind = [e for e in raw_events_all if e.get("kind") in FEED_EVENT_KINDS]
            feed = feed_all_kind[-40:]
            feed.reverse()
            for ev in reversed(feed_all_kind):
                if all(len(v) >= 25 for v in feed_by_harness.values()):
                    break
                matched_hs: set[str] = set()
                for wk_field in ("worker", "target_worker", "source_worker"):
                    w_raw = str(ev.get(wk_field) or "").strip()
                    if w_raw:
                        wn_ev = normalize_worker_id(w_raw.removeprefix("solver-"), allow_empty=True)
                        if wn_ev in w_to_h_ov:
                            matched_hs.add(w_to_h_ov[wn_ev])
                ev_pool = str(ev.get("pool") or "").strip().lower()
                if ev_pool and ev_pool in pool_to_h_ov:
                    matched_hs.add(pool_to_h_ov[ev_pool])
                ev_har = str(ev.get("harness") or "").strip().lower()
                if ev_har and ev_har in feed_by_harness:
                    matched_hs.add(ev_har)
                for mhk in matched_hs:
                    if len(feed_by_harness[mhk]) < 25:
                        feed_by_harness[mhk].append(ev)
            recent_results_all = _tail_lines_from_eof(cfg.paths.handoff_results, max_lines=120)
            recent_results_all.reverse()
            recent_results = recent_results_all[:25]
            for rr in recent_results_all:
                if all(len(v) >= 20 for v in recent_results_by_harness.values()):
                    break
                w_raw = str(rr.get("worker") or "").strip()
                if not w_raw:
                    continue
                wn_r = normalize_worker_id(w_raw.removeprefix("solver-"), allow_empty=True)
                hk_r = w_to_h_ov.get(wn_r, "")
                if hk_r and len(recent_results_by_harness[hk_r]) < 20:
                    recent_results_by_harness[hk_r].append(rr)
        else:
            raw_events_all = []
            feed = []
            recent_results = []

        # Enrich configured pools with runtime status & active cooldown counts (strictly read-only)
        rt_status = pool_runtime_status(cfg)
        rt_by_name = {
            str(p.get("name") or "").strip().lower(): p
            for p in (rt_status.get("pools") or [])
            if isinstance(p, dict)
        }
        cooling_set = set(cooldowns.get("cooling_worker_ids") or [])
        pool_cds = cooldowns.get("pools") if isinstance(cooldowns.get("pools"), dict) else {}
        enriched_pools: list[dict[str, Any]] = []
        for pool in cfg.pools:
            p_name = str(pool.get("name") or "default").strip().lower()
            rt = rt_by_name.get(p_name) or {}
            w_names = [str(w) for w in (pool.get("worker_names") or [])]
            cooling_workers = [w for w in w_names if w in cooling_set]
            pool_cd = pool_cds.get(p_name) or rt.get("cooldown")
            enriched = copy.deepcopy(pool)
            enriched.update(
                {
                    "mode": str(rt.get("mode") or "mcp_attached"),
                    "effort": str(pool.get("effort") or rt.get("effort") or "default"),
                    "detected_model": str(rt.get("detected_model") or ""),
                    "detected_effort": str(rt.get("detected_effort") or ""),
                    "configured_workers": len(w_names),
                    "running_count": int(rt.get("running_count", 0) or 0),
                    "binary_available": bool(rt.get("binary_available", False)),
                    "cooling_down": bool(pool_cd) or bool(rt.get("cooling_down", False)),
                    "cooldown": pool_cd,
                    "active_cooldown_count": len(cooling_workers),
                    "cooling_workers": cooling_workers,
                    "runtime_workers": list(rt.get("workers") or []),
                }
            )
            enriched_pools.append(enriched)

        # Hygiene daemon status summary (unified across core, pools, and overseers)
        daemons_dict = live_daemons
        if isinstance(audit.get("daemons"), dict):
            merged_d = dict(live_daemons)
            merged_d.update(audit["daemons"])
            for k in ("core", "pools", "overseers", "pool_running_count", "overseer_running_count", "total_running_including_aux", "error_summary"):
                if k in live_daemons:
                    merged_d[k] = live_daemons[k]
            daemons_dict = merged_d
        audit["daemons"] = daemons_dict
        hyg_cfg = cfg.data.get("hygiene") if isinstance(cfg.data.get("hygiene"), dict) else {}
        hyg_enabled = bool(hyg_cfg.get("enabled", True))
        hyg_interval = float(hyg_cfg.get("interval_sec", 60) or 60)
        hyg_running = any(
            isinstance(d, dict) and d.get("name") == "hygiene" and bool(d.get("running"))
            for d in (daemons_dict.get("daemons") or [])
        )
        if not hyg_enabled and not hyg_running:
            hyg_status = "disabled"
        elif hyg_running:
            if disk_snapshot_age_sec is not None and disk_snapshot_age_sec <= max(120.0, hyg_interval * 3.0):
                hyg_status = "healthy"
            elif disk_snapshot_age_sec is not None:
                hyg_status = "stale"
            else:
                hyg_status = "starting"
        else:
            hyg_status = "stopped"

        ready_dir = cfg.paths.ready_prompts_dir
        overseer_ready = (ready_dir / "overseer.md").is_file()
        solver_ready_count = len(list(ready_dir.glob("solver-*.md"))) if ready_dir.is_dir() else 0
        overseer_harness_count = len(list(ready_dir.glob("overseer-*.md"))) if ready_dir.is_dir() else 0
        sub_cfg = cfg.data.get("submission") if isinstance(cfg.data.get("submission"), dict) else {}
        halt_info = audit.get("halt") if isinstance(audit.get("halt"), dict) else halt_state(cfg)
        blocked_ext = audit.get("blocked_external")
        if blocked_ext is None:
            blocked_ext = read_external_blocker(cfg)

        # External lefttosolve.com profile sync + realtime local pending points (cold-start safe)
        verified_vel = audit.get("verified_solves_per_hour")
        if not isinstance(verified_vel, dict) or not isinstance(verified_vel.get("fleet"), dict):
            verified_vel = compute_verified_solves_per_hour(cfg, _events=raw_events_all, _now=now_ep)
            audit["verified_solves_per_hour"] = verified_vel
        fleet_vel = verified_vel.get("fleet") if isinstance(verified_vel.get("fleet"), dict) else {}
        verified_by_worker = verified_vel.get("by_worker") if isinstance(verified_vel.get("by_worker"), dict) else {}

        handle_ok = bool(has_config and initialized and cfg.paths.claims_dir.is_dir() and is_valid_github_handle(cfg.github_handle))
        ext_profile: dict[str, Any]
        rt_pre: dict[str, Any] | None = None
        if not handle_ok:
            ext_profile = _empty_profile(cfg.github_handle if is_valid_github_handle(cfg.github_handle) else "", "unconfigured")
        elif refresh_profile:
            cached_pre = load_cached_profile(cfg) or _empty_profile(cfg.github_handle, "pending")
            rt_pre = compute_realtime_metrics(
                cfg,
                audit=audit,
                pools=enriched_pools,
                external_profile=cached_pre,
                events=raw_events_all,
            )
            uncached_ids = list(rt_pre.get("uncached_pending_ids") or [])
            sync_state = self._run_profile_refresh_singleflight(
                cfg,
                uncached_ids,
                fetch_profile=True,
                wait=True,
                timeout_sec=_PROFILE_WAIT_TIMEOUT_SEC,
                manual=True,
            )
            raw_prof = sync_state.get("profile")
            ext_profile = dict(raw_prof) if isinstance(raw_prof, dict) else (
                load_cached_profile(cfg) or _empty_profile(cfg.github_handle, "error")
            )
            ext_profile["refreshing"] = bool(sync_state.get("in_flight", False))
            if sync_state.get("last_error"):
                ext_profile["last_error"] = sync_state["last_error"]
            if sync_state.get("retry_after_sec"):
                ext_profile["retry_after_sec"] = sync_state["retry_after_sec"]
            # Only recompute realtime_metrics if known_credited_ids changed after manual refresh
            prev_cids = set(cached_pre.get("known_credited_ids") or [])
            new_cids = set(ext_profile.get("known_credited_ids") or [])
            if new_cids != prev_cids:
                rt_pre = None
        else:
            cached_prof = load_cached_profile(cfg)
            age_val = cached_prof.get("age_sec") if cached_prof else None
            needs_refresh = (
                cached_prof is None
                or age_val is None
                or float(age_val) > PROFILE_TTL_SEC
                or bool(cached_prof.get("stale"))
                or bool(cached_prof.get("proofs_error"))
            )
            ext_profile = dict(cached_prof) if cached_prof is not None else _empty_profile(cfg.github_handle, "pending")
            rt_pre = compute_realtime_metrics(
                cfg,
                audit=audit,
                pools=enriched_pools,
                external_profile=ext_profile,
                events=raw_events_all,
            )
            pre_uncached = list(rt_pre.get("uncached_pending_ids") or [])
            if (needs_refresh or pre_uncached) and not self._shutdown_event.is_set():
                sync_state = self._maybe_spawn_profile_refresh(
                    cfg,
                    pre_uncached,
                    fetch_profile=needs_refresh,
                )
                ext_profile["refreshing"] = bool(sync_state.get("in_flight", False))
                if sync_state.get("last_error"):
                    ext_profile["last_error"] = sync_state["last_error"]
                if sync_state.get("retry_after_sec"):
                    ext_profile["retry_after_sec"] = sync_state["retry_after_sec"]

        realtime_metrics = (
            dict(rt_pre)
            if rt_pre is not None
            else compute_realtime_metrics(
                cfg,
                audit=audit,
                pools=enriched_pools,
                external_profile=ext_profile,
                events=raw_events_all,
            )
        )
        realtime_metrics.pop("uncached_pending_ids", None)

        # profile_sync.compute_realtime_metrics reads audit["verified_solves_per_hour"] directly
        in_flight_count = int(realtime_metrics.get("pending_proofs_queued", 0) or 0) + int(
            realtime_metrics.get("pending_proofs_uploading", 0) or 0
        )
        pending_handoff_total = in_flight_count + int(realtime_metrics.get("pending_proofs_sent", 0) or 0)
        realtime_metrics.setdefault("pending_handoff_total", pending_handoff_total)
        realtime_metrics.setdefault("in_flight_count", in_flight_count)
        realtime_metrics["checks_1h"] = int(audit.get("checks_1h", 0) or 0)
        realtime_metrics["checks_pass_1h"] = int(audit.get("checks_pass_1h", 0) or 0)
        realtime_metrics["verified_source"] = "overseer"
        if isinstance(realtime_metrics.get("by_worker"), dict):
            for wid, w_metrics in realtime_metrics["by_worker"].items():
                if not isinstance(w_metrics, dict):
                    continue
                wv = verified_by_worker.get(wid) if isinstance(verified_by_worker.get(wid), dict) else None
                if wv is None:
                    continue
                if isinstance(wv.get("active_hours"), dict):
                    w_metrics.setdefault("active_hours", copy.deepcopy(wv["active_hours"]))
                w_metrics.setdefault("verified_solves_1h", float(wv.get("1h", 0.0) or 0.0))
                w_metrics.setdefault("verified_total", int(wv.get("total", 0) or 0))
                w_metrics.setdefault(
                    "closing_1h",
                    float(wv["closing_1h"]) if wv.get("closing_1h") is not None else float(wv.get("1h", 0.0) or 0.0),
                )
                w_metrics.setdefault(
                    "closing_4h",
                    float(wv["closing_4h"]) if wv.get("closing_4h") is not None else float(wv.get("4h", 0.0) or 0.0),
                )
                w_metrics.setdefault(
                    "closing_24h",
                    float(wv["closing_24h"]) if wv.get("closing_24h") is not None else float(wv.get("24h", 0.0) or 0.0),
                )
                w_metrics.setdefault(
                    "closing_total",
                    int(wv["closing_total"]) if wv.get("closing_total") is not None else int(wv.get("total", 0) or 0),
                )
                w_metrics.setdefault("direct_roots_total", int(wv.get("direct_roots_total", 0) or 0))
                w_metrics.setdefault("unclosed_partial_total", int(wv.get("unclosed_partial_total", 0) or 0))
                w_metrics["reductions_total"] = int(wv.get("reductions_total", 0) or 0)

        persisted_hyg_state: dict[str, Any] | None = None

        def _get_persisted_hyg_state() -> dict[str, Any]:
            nonlocal persisted_hyg_state
            if persisted_hyg_state is None:
                persisted_hyg_state = _read_persisted_hygiene_state_readonly(cfg)
            return persisted_hyg_state

        if disk_snap_valid:
            raw_tick_errors = disk_snap_hyg.get("tick_errors")
            last_tick_errors = dict(raw_tick_errors) if isinstance(raw_tick_errors, dict) else {}
            raw_soundness_alerts = disk_snap_hyg.get("soundness_alerts")
            soundness_alert_count = len(raw_soundness_alerts) if isinstance(raw_soundness_alerts, list) else 0
            raw_hyg_warnings = disk_snap_hyg.get("warnings")
            hyg_warning_count = len(raw_hyg_warnings) if isinstance(raw_hyg_warnings, list) else 0
            orphan_info = disk_snap_hyg.get("orphan_guard") if isinstance(disk_snap_hyg.get("orphan_guard"), dict) else {}
            orphan_flagged_count = len(orphan_info.get("flagged") or []) if isinstance(orphan_info.get("flagged"), list) else 0
            hyg_last_ts = str(disk_snap_hyg.get("tick_ts") or "")
            if "auth_waiting_pools" in disk_snap_hyg:
                auth_waiting_pools = _normalize_auth_waiting_pools(disk_snap_hyg.get("auth_waiting_pools"))
            else:
                auth_waiting_pools = _normalize_auth_waiting_pools(_get_persisted_hyg_state().get("auth_waiting_pools"))
            if "suppressed_workers" in disk_snap_hyg:
                raw_sup = disk_snap_hyg.get("suppressed_workers")
                persisted_sup = (
                    _get_persisted_hyg_state().get("suppressed_workers")
                    if isinstance(raw_sup, list) and raw_sup
                    else None
                )
                suppressed_workers = _normalize_suppressed_workers(raw_sup, persisted=persisted_sup)
            else:
                suppressed_workers = _normalize_suppressed_workers(_get_persisted_hyg_state().get("suppressed_workers"))
        else:
            last_tick_errors = {}
            soundness_alert_count = 0
            hyg_warning_count = 0
            orphan_flagged_count = 0
            hyg_last_ts = ""
            p_hyg = _get_persisted_hyg_state()
            auth_waiting_pools = _normalize_auth_waiting_pools(p_hyg.get("auth_waiting_pools"))
            suppressed_workers = _normalize_suppressed_workers(p_hyg.get("suppressed_workers"))
        hygiene_summary = {
            "enabled": hyg_enabled,
            "running": hyg_running,
            "snapshot_age_sec": disk_snapshot_age_sec if disk_snap_valid else None,
            "status": (
                "disabled"
                if (not hyg_enabled and not hyg_running)
                else ("stale" if (hyg_running and disk_snap_age_stale) else hyg_status)
            ),
            "stale": (hyg_status == "stale")
            or (hyg_running and (disk_snap_age_stale or (not disk_snap_valid and disk_snapshot_age_sec is not None))),
            "used_snapshot": used_disk_snapshot,
            "last_tick_ts": hyg_last_ts,
            "last_tick_errors": last_tick_errors,
            "error_count": len(last_tick_errors),
            "alert_count": soundness_alert_count + orphan_flagged_count,
            "warning_count": hyg_warning_count,
            "auth_waiting_pools": auth_waiting_pools,
            "suppressed_workers": suppressed_workers,
        }
        ov_rt = overseer_runtime_status(cfg)
        feeds = build_overview_feeds(
            cfg,
            audit=audit,
            pools=enriched_pools,
            realtime_metrics=realtime_metrics,
            raw_events=raw_events_all,
            overseers_runtime=ov_rt.get("overseers") or [],
        )

        ov_cfg_raw = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
        cm_raw = ov_cfg_raw.get("critic_models") if isinstance(ov_cfg_raw.get("critic_models"), dict) else {}
        ce_raw = ov_cfg_raw.get("critic_efforts") if isinstance(ov_cfg_raw.get("critic_efforts"), dict) else {}
        step_back_critic_config = {
            "pairing": "opposite_harness",
            "models": {
                "claude-code": str(cm_raw.get("claude-code") or DEFAULT_CLAUDE_CRITIC_MODEL).strip()
                or DEFAULT_CLAUDE_CRITIC_MODEL,
                "codex": str(cm_raw.get("codex") or "default").strip() or "default",
                "antigravity": str(cm_raw.get("antigravity") or "default").strip() or "default",
            },
            "efforts": {
                "claude-code": str(ce_raw.get("claude-code") or DEFAULT_CRITIC_EFFORT).strip().lower()
                or DEFAULT_CRITIC_EFFORT,
                "codex": str(ce_raw.get("codex") or DEFAULT_CRITIC_EFFORT).strip().lower()
                or DEFAULT_CRITIC_EFFORT,
                "antigravity": str(ce_raw.get("antigravity") or DEFAULT_CRITIC_EFFORT).strip().lower()
                or DEFAULT_CRITIC_EFFORT,
            },
            "thresholds": {
                "bundles": int(TRIGGER_BUNDLES),
                "rescues": int(TRIGGER_RESCUES),
                "active_hours": round(float(TRIGGER_ACTIVE_SEC) / 3600.0, 2),
            },
            "trigger": audit.get("step_back_trigger") if isinstance(audit.get("step_back_trigger"), dict) else {},
        }

        cargo_pack_settings = self._get_cargo_pack_settings(cfg)
        return {
            "ts": utc_now_iso(),
            "version": __version__,
            "server_code_stale": self._is_server_code_stale(),
            "workspace_root": str(cfg.paths.root),
            "active_workspace": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "config_version": cfg_ver,
            "has_config": has_config,
            "initialized": initialized,
            "load_error": cfg.load_error,
            "config_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "portable_bin_dir": detect_portable_bin_dir(),
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "uses_local_compute": bool(backend_uses_local_compute(cfg)),
            "submission_mode": str(sub_cfg.get("mode", "site")),
            "paused": audit.get("paused"),
            "paused_flag": str(audit.get("paused_flag") or ""),
            "project_paused": bool(halt_info.get("project_paused", cfg.paths.project_paused_flag.is_file())),
            "blocked_external": blocked_ext,
            "verified_solves_per_hour": audit.get("verified_solves_per_hour", {}),
            "realtime_metrics": realtime_metrics,
            "external_profile": ext_profile,
            "feeds": feeds,
            "overseers_runtime": ov_rt,
            "step_back_critic_config": step_back_critic_config,
            "pools": enriched_pools,
            "backend_health": backend_health,
            "hygiene": hygiene_summary,
            "rescue_count": int(audit.get("rescue_count", 0) or 0),
            "rescue_summary": (
                audit.get("rescue_summary")
                if isinstance(audit.get("rescue_summary"), dict)
                else (
                    realtime_metrics.get("rescue_summary")
                    if isinstance(realtime_metrics.get("rescue_summary"), dict)
                    else {
                        "open": int(audit.get("rescue_count", 0) or 0),
                        "cap": 150,
                        "created_6h": 0,
                        "hydrated_6h": 0,
                        "closed_6h": 0,
                    }
                )
            ),
            "strategy": audit.get("strategy") or {},
            "systematization": audit.get("systematization", {}),
            "host": audit.get("host", {}),
            "daemons": daemons_dict,
            "audit": audit,
            "budget": budget.to_dict(),
            "compile_gate": gate_snap,
            "profiles": _profile_comparison(snap),
            "feed": feed,
            "feed_by_harness": feed_by_harness,
            "recent_results": recent_results,
            "recent_results_by_harness": recent_results_by_harness,
            "prompts_status": {
                "ready_dir": str(ready_dir),
                "overseer_ready": overseer_ready,
                "overseer_harness_count": overseer_harness_count,
                "solver_count": solver_ready_count,
            },
            "armada": self._safe_armada_summary(cfg),
            "cargo_pack_settings": cargo_pack_settings,
            "harness_models": self._get_harness_models_fast(cfg, non_blocking=True),
            "cargo_ready": self._get_cargo_ready_cached(cfg, cargo_pack_settings, non_blocking=True),
        }

    def get_tray_snapshot(self) -> dict[str, Any]:
        """Strictly read-only unified snapshot for desktop tray controllers."""
        with self._lock:
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
        readiness = inspect_workspace_readiness(cfg)
        initialized = bool(readiness.get("initialized"))
        ds = extended_daemon_status(cfg)
        expected_count = int(ds.get("expected_count") or 0)
        if expected_count > 0:
            total_count = expected_count
            running_count = int(ds.get("running_count") or 0)
        else:
            entries = ds.get("daemons") or []
            total_count = len(entries)
            running_count = int(ds.get("running_total") or 0)

        hs = halt_state(cfg) or {}
        paused = bool(hs.get("paused"))
        project_paused = bool(hs.get("project_paused"))
        blocked_reason = read_external_blocker(cfg)
        blocked = bool(blocked_reason or hs.get("blocked_external"))
        pool_running = int(ds.get("pool_running_count") or 0)
        overseer_running = int(ds.get("overseer_running_count") or 0)

        if blocked:
            state = "halted"
        elif paused:
            state = "paused"
        elif total_count > 0 and running_count == total_count:
            state = "running"
        elif running_count > 0 or pool_running > 0 or overseer_running > 0:
            state = "partial"
        else:
            state = "stopped"

        ws_root = str(cfg.paths.root)
        return {
            "initialized": initialized,
            "workspace_name": cfg.paths.root.name or ws_root,
            "workspace_root": ws_root,
            "running_count": running_count,
            "total_count": total_count,
            "pool_running_count": pool_running,
            "overseer_running_count": overseer_running,
            "total_running_including_aux": int(ds.get("total_running_including_aux") or running_count),
            "paused": paused,
            "project_paused": project_paused,
            "blocked_external": blocked,
            "blocked_reason": str(blocked_reason or ""),
            "error_summary": str(ds.get("error_summary") or ""),
            "daemons": ds,
            "state": state,
        }

    def get_daemon_log(
        self,
        name: str,
        *,
        max_lines: int = 120,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        safe_name = normalize_worker_id(name, allow_empty=False)
        pool_log_names = {
            f"pool_{str(p.get('name') or 'default').strip().lower()}_{w}"
            for p in cfg.pools
            for w in (p.get("worker_names") or [])
        }
        overseer_log_names = {f"overseer_{h}" for h in cfg.active_harnesses()}
        managed_names = {
            str(r.get("name") or "")
            for r in list_managed_daemon_records(cfg, include_core=True, include_pools=True, include_overseers=True)
        }
        log_path = cfg.paths.daemon_logs_dir / f"{safe_name}.log"
        stray_log_exists = (
            safe_name.startswith(("pool_", "overseer_"))
            and not is_link_or_junction(cfg.paths.logs_dir)
            and not is_link_or_junction(cfg.paths.daemon_logs_dir)
            and not is_link_or_junction(log_path)
            and log_path.is_file()
        )
        allowed = {"refresher", "hygiene", *cfg.submitter_names, *pool_log_names, *overseer_log_names, *managed_names}
        if safe_name not in allowed and not safe_name.startswith("submitter") and not stray_log_exists:
            raise ValueError(f"Unknown daemon '{name}'.")
        if isinstance(max_lines, bool):
            raise ValueError("max_lines must be an integer.")
        limit = max(10, min(500, int(max_lines)))
        log_path = cfg.paths.daemon_logs_dir / f"{safe_name}.log"
        lines: list[str] = []
        if (
            not is_link_or_junction(cfg.paths.logs_dir)
            and not is_link_or_junction(cfg.paths.daemon_logs_dir)
            and log_path.is_file()
            and not is_link_or_junction(log_path)
        ):
            try:
                with log_path.open("rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    start_pos = max(0, size - 32768)
                    fh.seek(start_pos, os.SEEK_SET)
                    chunk = fh.read(32768)
                snippet = redact_text_secrets(chunk.decode("utf-8", errors="replace"))
                all_lines = [ln.rstrip() for ln in snippet.splitlines()]
                if start_pos > 0 and len(all_lines) > 1:
                    all_lines = all_lines[1:]
                lines = all_lines[-limit:]
            except OSError:
                lines = []
        return {
            "name": safe_name,
            "log_path": str(log_path),
            "exists": log_path.is_file(),
            "lines": lines,
        }

    def get_feed_transcript(
        self,
        feed_id: str,
        *,
        tail_kb: int = 128,
        max_entries: int = 80,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Strictly read-only live session transcript for a solver or overseer side-rail feed."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        return read_feed_transcript(cfg, feed_id, tail_kb=tail_kb, max_entries=max_entries)

    def start_daemons(self, *, only: str = "all", expected_workspace: str | None = None) -> dict[str, Any]:
        scope = _validate_daemon_only(only)
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot start daemons while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            if not cfg.config_path.is_file():
                raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        with self._lifecycle_lock:
            res = _normalize_daemon_result(up_fleet(cfg, only=scope), fallback_error="One or more daemons failed to start.")
            if scope == "all" and res.get("ok") and up_fleet is _ORIG_UP_FLEET:
                _maybe_ensure_shared_mcp(cfg)
            return res

    def stop_daemons(
        self,
        *,
        only: str = "all",
        timeout_sec: float = 5.0,
        include_overseers: bool = False,
        include_pools: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        scope = _validate_daemon_only(only)
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0:
            raise ValueError("timeout_sec must be a finite positive number.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
        with self._lifecycle_lock:
            phase_errors: list[str] = []
            res: dict[str, Any] = {"ok": True, "daemons": []}
            try:
                res = dict(
                    _normalize_daemon_result(
                        down_fleet(cfg, only=scope, timeout_sec=tsec),
                        fallback_error="One or more daemons failed to stop.",
                    )
                )
                if not res.get("ok", True):
                    core_err = str(res.get("error_summary") or res.get("error") or "").strip()
                    if core_err:
                        phase_errors.append(core_err)
            except Exception as exc:
                core_msg = sanitize_error_for_client(exc, max_len=240) or "Failed to stop core daemons."
                res = {"ok": False, "daemons": [], "error_summary": core_msg, "error": core_msg}
                phase_errors.append(core_msg)

            if scope == "all" and include_overseers:
                try:
                    ov_stop = stop_harness_overseer(cfg, "", timeout_sec=tsec)
                    if isinstance(ov_stop, dict):
                        res["overseers"] = ov_stop
                        res["overseers_stopped"] = ov_stop
                        if not ov_stop.get("ok", True):
                            ov_errs = [
                                str(o.get("error") or o.get("status") or "failed")
                                for o in (ov_stop.get("overseers") or [])
                                if isinstance(o, dict) and not o.get("ok", True)
                            ]
                            ov_msg = sanitize_error_for_client(
                                str(ov_stop.get("error") or "; ".join(ov_errs) or "Failed to stop CLI overseer(s)."),
                                max_len=240,
                            )
                            phase_errors.append(ov_msg)
                except Exception as exc:
                    ov_msg = sanitize_error_for_client(exc, max_len=240) or "Failed to stop CLI overseer(s)."
                    res["overseers"] = {"ok": False, "error": ov_msg}
                    res["overseers_stopped"] = res["overseers"]
                    phase_errors.append(ov_msg)

            if scope == "all" and include_pools:
                try:
                    pool_stop = stop_all_pool_workers(cfg, timeout_sec=tsec)
                    if isinstance(pool_stop, dict):
                        res["pools"] = pool_stop
                        if not pool_stop.get("ok", True):
                            p_errs = [
                                str(w_item.get("error") or w_item.get("status") or "failed")
                                for w_item in (pool_stop.get("workers") or [])
                                if isinstance(w_item, dict) and not w_item.get("ok", True)
                            ]
                            p_msg = sanitize_error_for_client(
                                str(pool_stop.get("error") or "; ".join(p_errs) or "Failed to stop CLI pool worker(s)."),
                                max_len=240,
                            )
                            phase_errors.append(p_msg)
                except Exception as exc:
                    p_msg = sanitize_error_for_client(exc, max_len=240) or "Failed to stop CLI pool worker(s)."
                    res["pools"] = {"ok": False, "workers": [], "error": p_msg}
                    phase_errors.append(p_msg)

            if phase_errors:
                res["ok"] = False
                combined = sanitize_error_for_client("; ".join(phase_errors), max_len=240)
                res["error_summary"] = combined
                res["error"] = combined
        return res

    def restart_daemons(self, *, only: str = "all", expected_workspace: str | None = None) -> dict[str, Any]:
        scope = _validate_daemon_only(only)
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot restart daemons while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            if not cfg.config_path.is_file():
                raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        with self._lifecycle_lock:
            return _normalize_daemon_result(
                restart_fleet(cfg, only=scope, timeout_sec=5.0),
                fallback_error="One or more daemons failed to restart.",
            )

    def pause(
        self,
        *,
        reason: str = "owner_pause",
        project_wide: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            flag = pause_fleet(cfg, reason=(reason or "owner_pause").strip(), project_wide=bool(project_wide))
            return {"ok": True, "paused": flag.name, "flag_path": str(flag)}

    def resume(
        self,
        *,
        project_wide: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            removed = resume_fleet(cfg, project_wide=bool(project_wide))
            still_project = cfg.paths.project_paused_flag.is_file()
            return {
                "ok": True,
                "removed": removed,
                "project_paused_remaining": still_project,
            }

    def spot_check(self, *, recent_minutes: int = 45, worker: str = "") -> dict[str, Any]:
        if isinstance(recent_minutes, bool):
            raise ValueError("recent_minutes must be an integer.")
        cfg = self.load_config(allow_corrupt=False)
        target_w = ""
        if worker:
            target_w = normalize_worker_id(worker, allow_empty=False)
            if target_w not in cfg.worker_names:
                raise ValueError(f"Unknown worker '{target_w}'.")
        return run_spot_check(cfg, recent_minutes=max(1, min(1440, int(recent_minutes))), worker=target_w)

    def race_check(self, *, auto_nudge: bool = False, touch_unraced: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        return run_race_check(cfg, auto_nudge=bool(auto_nudge), touch_unraced=bool(touch_unraced))

    def send_nudge(
        self,
        worker: str,
        message: str,
        *,
        severity: str = "warn",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        msg = (message or "").strip()
        if not msg:
            raise ValueError("Nudge message cannot be empty.")
        sev = (severity or "warn").strip().lower()
        if sev not in ("info", "warn", "urgent"):
            raise ValueError("Severity must be 'info', 'warn', or 'urgent'.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            w = normalize_worker_id(worker, allow_empty=False)
            if w not in cfg.worker_names:
                raise ValueError(f"Unknown worker '{w}' (configured: {', '.join(cfg.worker_names)}).")
        # Run post_inbox_message (and any synchronous nudge hook) outside self._lock
        return post_inbox_message(cfg, w, msg, severity=sev)

    def get_worker_inbox(
        self,
        worker: str,
        *,
        unread_only: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
        w = normalize_worker_id(worker, allow_empty=False)
        return {"worker": w, "messages": read_inbox(cfg, w, unread_only=bool(unread_only))}

    def ack_worker_inbox(
        self,
        worker: str,
        *,
        message_id: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            w = normalize_worker_id(worker, allow_empty=False)
            mid = (message_id or "").strip()
            msg_ids = [mid] if mid else None
            acked = ack_inbox(cfg, w, msg_ids=msg_ids)
            return {
                "ok": True,
                "worker": w,
                "acked": int(acked),
                "messages": read_inbox(cfg, w, unread_only=False),
            }

    def clear_cooldown(
        self,
        *,
        worker: str = "",
        pool: str = "",
        auto_start: bool = True,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot clear cooldown and start workers while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            if _is_provision_lock_live(cfg)[0]:
                raise ConflictError(
                    "Cannot clear cooldown and start workers while provisioning is running.",
                    code="provision_running",
                )
            w = normalize_worker_id(worker, allow_empty=True) if (worker or "").strip() else ""
            p = (pool or "").strip().lower()
            cleared = clear_worker_cooldown(cfg, worker=w, pool=p)
            target_pools: list[str] = []
            if p:
                target_pools.append(p)
            elif w:
                wp = cfg.worker_pool(w)
                if isinstance(wp, dict) and wp.get("name"):
                    target_pools.append(str(wp["name"]).strip().lower())
            else:
                target_pools = [
                    str(pl.get("name") or "").strip().lower()
                    for pl in cfg.pools
                    if isinstance(pl, dict) and pl.get("name")
                ]
            seen_h: set[str] = set()
            for tp in target_pools:
                p_cfg = next(
                    (
                        pl
                        for pl in cfg.pools
                        if isinstance(pl, dict) and str(pl.get("name") or "").strip().lower() == tp
                    ),
                    None,
                )
                if p_cfg:
                    h_name = str(p_cfg.get("harness") or "").strip().lower()
                    if h_name and h_name not in seen_h:
                        seen_h.add(h_name)
                        try:
                            clear_harness_auth_recovery_state(cfg, h_name, reason="cooldown_cleared")
                        except Exception:
                            pass
            self._invalidate_backend_health_cache()
            self._invalidate_audit_swr_cache()

        started: list[dict[str, Any]] = []
        if auto_start:
            halt = halt_state(cfg)
            if not halt["paused"] and not halt["blocked_external"]:
                seen: set[str] = set()
                for tp in target_pools:
                    if not tp or tp in seen:
                        continue
                    seen.add(tp)
                    p_cfg = next(
                        (
                            pl
                            for pl in cfg.pools
                            if isinstance(pl, dict) and str(pl.get("name") or "").strip().lower() == tp
                        ),
                        None,
                    )
                    if not p_cfg:
                        continue
                    harness = str(p_cfg.get("harness") or "").strip().lower()
                    if harness not in CLI_DISPATCH_HARNESSES:
                        continue
                    try:
                        with self._lifecycle_lock:
                            if start_pool_workers is _ORIG_START_POOL_WORKERS:
                                _maybe_ensure_shared_mcp(cfg)
                            started.append(start_pool_workers(cfg, tp))
                    except Exception as exc:
                        started.append({"ok": False, "pool": tp, "error": sanitize_error_for_client(exc)})
        return {"ok": True, "cleared": int(cleared), "started": started}

    def prune_scratch_files(
        self,
        *,
        older_than_hours: float = 24.0,
        dry_run: bool = False,
        worker: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            target_w = ""
            if worker:
                target_w = normalize_worker_id(worker, allow_empty=False)
                if target_w not in cfg.worker_names:
                    raise ValueError(f"Unknown worker '{target_w}'.")
            return prune_scratch(cfg, older_than_hours=older_than_hours, dry_run=bool(dry_run), worker=target_w)

    def prune_staged_artifacts(
        self,
        *,
        older_than_hours: float = 48.0,
        dry_run: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            return prune_merged_artifacts(cfg, older_than_hours=older_than_hours, dry_run=bool(dry_run))

    def _run_doctor_uncached(self, *, elan_home_override: str = "", cfg_override: FleetConfig | None = None) -> dict[str, Any]:
        cfg = cfg_override if cfg_override is not None else self.load_config(allow_corrupt=True)
        elan_override_error = ""
        resolved_elan = ""
        raw_override = (elan_home_override or "").strip()
        if raw_override:
            is_trusted = cfg.is_trusted_for_plugins()
            default_elan_keys = _default_auto_elan_home_keys()
            matches_default = False
            cand_elan = ""
            if is_trusted:
                cand_elan, _cand_lake = _resolve_candidate_elan_home(raw_override)
            else:
                raw_p = Path(raw_override).expanduser()
                if (
                    not is_unc_or_network_path(raw_override)
                    and not is_unc_or_network_path(raw_p)
                    and not _path_has_link_component(raw_p)
                ):
                    try:
                        res_p = raw_p.resolve()
                    except OSError:
                        res_p = None
                    if res_p is not None and not is_unc_or_network_path(res_p) and not _path_has_link_component(res_p):
                        matches_default = (
                            _norm_ws_key(res_p) in default_elan_keys
                            or (res_p.name.lower() == "bin" and _norm_ws_key(res_p.parent) in default_elan_keys)
                        )
                        if matches_default:
                            cand_elan, _cand_lake = _resolve_candidate_elan_home(raw_override)
                            if cand_elan and _norm_ws_key(cand_elan) not in default_elan_keys:
                                cand_elan = ""
            override_allowed = is_trusted or matches_default
            if not override_allowed:
                elan_override_error = (
                    "Custom elan_home override is blocked for untrusted workspaces. "
                    "Trust this workspace for plugins first, or use the default ELAN_HOME / ~/.elan location."
                )
            elif cand_elan:
                resolved_elan = cand_elan
                if is_trusted:
                    tools_d = cfg.data.get("tools")
                    if not isinstance(tools_d, dict):
                        tools_d = {}
                        cfg.data["tools"] = tools_d
                    tools_d["elan_home"] = cand_elan
            else:
                elan_override_error = (
                    f"No Lean 4 (lake) binary was found inside '{raw_override}'. "
                    "Select your elan folder (the folder containing bin/lake)."
                )
        snap = _probe_host_snapshot(max_age_sec=2.0)
        cached_be_health = self._get_backend_health_for_cfg(cfg, timeout_sec=2.0)
        doctor_kwargs: dict[str, Any] = {"host": snap, "auto_heal": False}
        try:
            if "backend_health" in inspect.signature(collect_doctor_report).parameters:
                doctor_kwargs["backend_health"] = cached_be_health
        except (TypeError, ValueError):
            pass
        report = collect_doctor_report(cfg, **doctor_kwargs)
        elan_env = cfg.resolve_elan_env()
        lake_path = cfg.resolve_lake(elan_env) or ""
        trusted_cfg_elan = cfg._trusted_tool_value("elan_home", str((cfg.data.get("tools") or {}).get("elan_home") or ""))
        effective_elan_home = resolved_elan or str(
            elan_env.get("ELAN_HOME") or trusted_cfg_elan or ""
        )
        gh_check_err = any(
            c.get("id") == "gh" and c.get("status") == "err"
            for c in report.get("checks", [])
        )
        detected_handle = cfg.github_handle or ("" if gh_check_err else detect_gh_handle(cfg))
        default_key = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"
        sub_cfg = cfg.data.get("submission") if isinstance(cfg.data.get("submission"), dict) else {}
        raw_sub_ssh = str(sub_cfg.get("ssh_key_path") or "").strip()
        ssh_roots = [Path.home() / ".ssh", cfg.paths.root]
        if raw_sub_ssh:
            ssh_safe_ok, ssh_safe_reason, _ = _is_safe_ssh_key_path_for_cfg(cfg, raw_sub_ssh)
            if not ssh_safe_ok:
                ssh_info = {"ok": False, "path": raw_sub_ssh, "error": ssh_safe_reason, "created": False}
            else:
                ssh_info = ensure_ssh_key(cfg, detected_handle, create=False, restrict_to_roots=ssh_roots)
        else:
            ssh_info = ensure_ssh_key(cfg, detected_handle, create=False, restrict_to_roots=ssh_roots)
        be_cfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else DEFAULT_CONFIG["backend"]
        return {
            **report,
            "workspace_root": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "load_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "portable_bin_dir": detect_portable_bin_dir(),
            "cli_on_path": bool(shutil.which("lts-fleet")),
            "has_local_lake": any(
                c.get("id") == "lake" and c.get("status") == "ok" for c in report.get("checks", [])
            ),
            "elan_home": effective_elan_home,
            "lake_path": lake_path,
            "elan_override_error": elan_override_error,
            "backend": redact_mapping(be_cfg, mark_has_secret=True, preserve_paths=True),
            "backend_health": cached_be_health,
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "pools": copy.deepcopy(cfg.pools),
            "active_harnesses": cfg.active_harnesses(),
            "worker_count": cfg.worker_count,
            "worker_names": list(cfg.worker_names),
            "submitter_count": cfg.submitter_count,
            "submission_mode": str(sub_cfg.get("mode", "site")),
            "ssh_key_path": raw_sub_ssh,
            "detected_gh_handle": detected_handle,
            "default_ssh_key_path": str(default_key),
            "ssh_key_info": ssh_info,
            "profiles": _profile_comparison(snap),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
        }

    def get_doctor(
        self,
        *,
        elan_home: str = "",
        force: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Run doctor diagnostics with short TTL caching and singleflight coalescing."""
        errs: dict[str, str] = {}
        clean_elan = _clean_path_str(elan_home, "elan_home", errs) if elan_home else ""
        if errs:
            raise ValueError(errs["elan_home"])
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg_path = self.config_path
            pinned_cfg = FleetConfig.load(explicit_path=cfg_path, allow_corrupt=True)
        cfg_key = (
            f"{_norm_ws_key(cfg_path)}\x00{_config_version(cfg_path)}\x00"
            f"{pinned_cfg.is_trusted_for_plugins()}\x00{clean_elan}"
        )

        with self._doctor_lock:
            if not force:
                cached = self._doctor_cache.get(cfg_key)
                if cached is not None:
                    c_ts, c_val = cached
                    if (time.monotonic() - c_ts) < _DOCTOR_CACHE_TTL_SEC:
                        return copy.deepcopy(c_val)
                    self._doctor_cache.pop(cfg_key, None)
            flight = self._doctor_inflight.get(cfg_key)
            if flight is None:
                flight = {"event": threading.Event(), "result": None, "error": None}
                self._doctor_inflight[cfg_key] = flight
                is_leader = True
                gen = self._doctor_cache_gen
            else:
                is_leader = False

        if not is_leader:
            if not flight["event"].wait(timeout=30.0):
                raise TimeoutError("Timed out waiting for in-progress doctor diagnostics.")
            if flight["error"] is not None:
                raise flight["error"]
            return copy.deepcopy(flight["result"])

        try:
            res = self._run_doctor_uncached(elan_home_override=clean_elan, cfg_override=pinned_cfg)
            with self._doctor_lock:
                if self._doctor_cache_gen == gen:
                    now_mono = time.monotonic()
                    stale_keys = [k for k, (ts, _v) in self._doctor_cache.items() if (now_mono - ts) >= _DOCTOR_CACHE_TTL_SEC]
                    for sk in stale_keys:
                        self._doctor_cache.pop(sk, None)
                    if len(self._doctor_cache) >= _MAX_DOCTOR_CACHE_ENTRIES:
                        oldest_k = min(self._doctor_cache, key=lambda k: self._doctor_cache[k][0])
                        self._doctor_cache.pop(oldest_k, None)
                    self._doctor_cache[cfg_key] = (now_mono, copy.deepcopy(res))
            flight["result"] = res
            return copy.deepcopy(res)
        except BaseException as exc:
            flight["error"] = exc
            raise
        finally:
            with self._doctor_lock:
                if self._doctor_inflight.get(cfg_key) is flight:
                    self._doctor_inflight.pop(cfg_key, None)
            flight["event"].set()

    def generate_ssh_key(
        self,
        *,
        handle: str = "",
        key_path: str = "",
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        errs: dict[str, str] = {}
        clean_kp = _clean_path_str(key_path, "ssh_key_path", errs)
        if errs:
            raise ValueError(errs["ssh_key_path"])
        if handle is not None and not isinstance(handle, str):
            raise ValueError("GitHub handle must be a string.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
        raw_sub_ssh = str((cfg.data.get("submission") or {}).get("ssh_key_path") or "").strip() if isinstance(cfg.data.get("submission"), dict) else ""
        check_kp = clean_kp or raw_sub_ssh
        if check_kp:
            safe_ok, safe_reason, _ = _is_safe_ssh_key_path_for_cfg(cfg, check_kp)
            if not safe_ok:
                raise ValueError(safe_reason)
        raw_h = (handle or "").strip()
        if raw_h and not is_valid_github_handle(raw_h):
            raise ValueError(f"Invalid GitHub handle '{raw_h}'.")
        gh = raw_h or cfg.github_handle or detect_gh_handle(cfg)
        if gh and not is_valid_github_handle(gh):
            raise ValueError(f"Invalid GitHub handle '{gh}'.")
        res = ensure_ssh_key(
            cfg,
            gh,
            clean_kp or None,
            create=True,
            restrict_to_roots=[Path.home() / ".ssh", cfg.paths.root],
        )
        self._invalidate_doctor_cache()
        return res

    @staticmethod
    def _parse_ssh_pub_token(line: str) -> tuple[str, str] | None:
        parts = str(line or "").strip().split()
        if len(parts) < 2:
            return None
        ktype, kblob = parts[0], parts[1]
        if not ktype.startswith(("ssh-", "ecdsa-", "sk-")) or len(kblob) < 16:
            return None
        return (ktype, kblob)

    def verify_github_ssh_key(
        self,
        *,
        handle: str = "",
        key_path: str = "",
        timeout_sec: float = 6.0,
    ) -> dict[str, Any]:
        """Check whether the local SSH public key is published on https://github.com/<handle>.keys."""
        errs: dict[str, str] = {}
        clean_kp = _clean_path_str(key_path, "ssh_key_path", errs)
        if errs:
            raise ValueError(errs["ssh_key_path"])
        if handle is not None and not isinstance(handle, str):
            raise ValueError("GitHub handle must be a string.")

        cfg = self.load_config(allow_corrupt=True)
        raw_h = (handle or "").strip()
        gh = raw_h or cfg.github_handle or detect_gh_handle(cfg)
        if not gh or not is_valid_github_handle(gh):
            raise ValueError("Enter a valid GitHub handle first.")

        raw_sub_ssh = str((cfg.data.get("submission") or {}).get("ssh_key_path") or "").strip() if isinstance(cfg.data.get("submission"), dict) else ""
        check_kp = clean_kp or raw_sub_ssh
        if check_kp:
            safe_ok, safe_reason, _ = _is_safe_ssh_key_path_for_cfg(cfg, check_kp)
            if not safe_ok:
                raise ValueError(safe_reason)

        ssh_info = ensure_ssh_key(
            cfg,
            gh,
            clean_kp or None,
            create=False,
            restrict_to_roots=[Path.home() / ".ssh", cfg.paths.root],
        )
        resolved_path = str(ssh_info.get("path") or clean_kp or "")
        pub_text = str(ssh_info.get("public_key") or "").strip()
        local_tok = self._parse_ssh_pub_token(pub_text)
        if not ssh_info.get("ok") or local_tok is None:
            err_msg = str(ssh_info.get("error") or "").strip()
            if err_msg and "not found" not in err_msg.lower() and any(
                tok in err_msg.lower()
                for tok in (
                    "must be inside",
                    "outside",
                    "restrict",
                    "allowed",
                    "escape",
                    "symlink",
                    "junction",
                    "directory",
                    "control characters",
                    "unc",
                    "network",
                )
            ):
                raise ValueError(err_msg)
            return {
                "ok": True,
                "handle": gh,
                "key_present_on_disk": False,
                "key_path": resolved_path,
                "public_key": "",
                "on_github": False,
                "github_keys_count": 0,
                "offline": False,
                "message": "No SSH Authentication Key found on disk yet. Generate one below to enable fast site uploads.",
            }

        url = f"https://github.com/{gh}.keys"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"lefttosolve-fleet/{__version__}", "Accept": "text/plain"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=max(1.0, float(timeout_sec))) as resp:
                raw_body = resp.read(262144).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            code = int(getattr(exc, "code", 0) or 0)
            if code == 404:
                return {
                    "ok": True,
                    "handle": gh,
                    "key_present_on_disk": True,
                    "key_path": resolved_path,
                    "public_key": pub_text,
                    "on_github": False,
                    "github_keys_count": 0,
                    "offline": False,
                    "handle_not_found": True,
                    "message": f"GitHub account '@{gh}' was not found (HTTP 404). Check your GitHub handle.",
                }
            return {
                "ok": True,
                "handle": gh,
                "key_present_on_disk": True,
                "key_path": resolved_path,
                "public_key": pub_text,
                "on_github": False,
                "github_keys_count": 0,
                "offline": True,
                "message": f"Could not verify against github.com/{gh}.keys (HTTP {code}). Check manually or retry.",
            }
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            return {
                "ok": True,
                "handle": gh,
                "key_present_on_disk": True,
                "key_path": resolved_path,
                "public_key": pub_text,
                "on_github": False,
                "github_keys_count": 0,
                "offline": True,
                "message": f"Could not reach github.com/{gh}.keys ({sanitize_error_for_client(exc, max_len=160)}). Check your network or verify manually.",
            }

        gh_tokens = [
            tok
            for ln in raw_body.splitlines()
            if (tok := self._parse_ssh_pub_token(ln)) is not None
        ]
        matched = local_tok in gh_tokens
        if matched:
            msg = f"Verified live on github.com/{gh}.keys — fast signed uploads are ready."
        elif gh_tokens:
            msg = f"Local key is not listed at github.com/{gh}.keys yet ({len(gh_tokens)} other key(s) found on GitHub)."
        else:
            msg = f"No SSH Authentication Keys are published at github.com/{gh}.keys yet."
        return {
            "ok": True,
            "handle": gh,
            "key_present_on_disk": True,
            "key_path": resolved_path,
            "public_key": pub_text,
            "on_github": matched,
            "github_keys_count": len(gh_tokens),
            "offline": False,
            "message": msg,
        }

    def test_draft_backend(
        self,
        backend: dict[str, Any],
        *,
        timeout_sec: float = 10.0,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        """Validate and live-probe a draft backend configuration without writing fleet.config.json."""
        if not isinstance(backend, dict):
            raise ValueError("Field 'backend' must be a JSON object.")
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0.0:
            raise ValueError("timeout_sec must be a finite positive number.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cur_cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
            base_data = _sanitize_baseline_config(cur_cfg.data)
            allow_plugins = cur_cfg.is_trusted_for_plugins()
            cur_root = cur_cfg.paths.root
            cur_cfg_path = cur_cfg.config_path
        raw_prov = backend.get("provider")
        if isinstance(raw_prov, str):
            p_clean = raw_prov.strip()
            if (
                p_clean
                and p_clean.lower() not in _BUILTIN_PROVIDER_NAMES
                and _PROVIDER_SPEC_RE.fullmatch(p_clean)
                and not allow_plugins
            ):
                raise PermissionError(
                    f"Custom backend provider '{p_clean}' is blocked for untrusted workspaces. "
                    "Use a built-in provider ('local', 'ssh', 'http', 'hybrid') or trust this workspace first."
                )
        validated_data, v_errs = validate_settings_payload(
            {"backend": backend},
            base_data,
            workspace_root=cur_root,
            allow_plugins=allow_plugins,
        )
        if v_errs:
            raise ValueError("; ".join(f"{k}: {v}" for k, v in v_errs.items()))
        eff_be = validated_data.get("backend") if isinstance(validated_data.get("backend"), dict) else {}
        eff_prov = str(eff_be.get("provider") or "local").strip()
        if eff_prov.lower() not in _BUILTIN_PROVIDER_NAMES and not allow_plugins:
            raise PermissionError(
                f"Custom backend provider '{eff_prov}' is blocked for untrusted workspaces."
            )
        draft_cfg = FleetConfig(validated_data, cur_cfg_path)
        eff_be_hash = hashlib.sha256(
            json.dumps(eff_be, sort_keys=True, default=str).encode("utf-8", errors="replace")
        ).hexdigest()
        flight_key = f"draft|{_norm_ws_key(cur_cfg_path)}|{allow_plugins}|{eff_be_hash}"
        hc = _probe_backend_health_bounded(
            draft_cfg,
            timeout_sec=tsec,
            allow_plugins=allow_plugins,
            flight_key=flight_key,
            force_threaded=True,
            reraise_types=(PermissionError,),
        )
        return {
            "ok": bool(hc.get("ok")),
            "backend_name": str(hc.get("backend_name") or eff_prov or "local"),
            "health": hc,
        }

    def start_provision_job(self, params: dict[str, Any], *, expected_workspace: str | None = None) -> dict[str, Any]:
        """Validate schema_version 2 wizard parameters, save config, and launch background provisioning."""
        if not isinstance(params, dict):
            raise ValueError("Provision request must be a JSON object.")

        # 1. Validate raw inputs BEFORE touching disk or switching workspace
        errs: dict[str, str] = {}
        ws_raw = _clean_path_str(params.get("workspace_dir"), "workspace_dir", errs)
        raw_ssh_supplied = "ssh_key_path" in params
        raw_ssh = _clean_path_str(params.get("ssh_key_path"), "ssh_key_path", errs) if raw_ssh_supplied else ""

        for hkey in ("handle", "github_handle"):
            if hkey in params and params[hkey] is not None and not isinstance(params[hkey], str):
                errs[hkey] = "GitHub handle must be a string."
        if "aggressiveness" in params and params["aggressiveness"] is not None:
            if not isinstance(params["aggressiveness"], str):
                errs["aggressiveness"] = "Speed mode must be 'quiet', 'balanced', or 'max'."
        for mkey in ("mode", "submission_mode"):
            if mkey in params and params[mkey] is not None and not isinstance(params[mkey], str):
                errs[mkey] = "Submission mode must be 'site' or 'pr'."

        raw_workers_val = params["workers"] if ("workers" in params and params["workers"] is not None) else params.get("worker_count")
        if raw_workers_val is not None:
            _parse_int_range(raw_workers_val, "workers", 1, MAX_WORKERS, errs)

        raw_sub_val = (
            params["submitters"]
            if ("submitters" in params and params["submitters"] is not None)
            else params.get("submitter_count")
        )
        if raw_sub_val is not None:
            _parse_auto_or_int(raw_sub_val, "submitters", 1, MAX_SUBMITTERS, errs)

        single_harness: str | None = None
        if "harness" in params and params["harness"] is not None:
            if not isinstance(params["harness"], str) or params["harness"].strip().lower() not in VALID_HARNESSES:
                errs["harness"] = f"Must be one of: {', '.join(VALID_HARNESSES)}."
            else:
                single_harness = params["harness"].strip().lower()

        single_model: str | None = None
        if "model" in params and params["model"] is not None:
            if not isinstance(params["model"], str) or not params["model"].strip():
                errs["model"] = "Must be a non-empty string."
            else:
                try:
                    single_model = validate_pool_model(params["model"])
                except ValueError as exc:
                    errs["model"] = str(exc)

        single_effort: str | None = None
        if "effort" in params and params["effort"] is not None:
            if not isinstance(params["effort"], str) or params["effort"].strip().lower() not in VALID_POOL_EFFORTS:
                errs["effort"] = f"Must be one of: {', '.join(VALID_POOL_EFFORTS)}."
            else:
                single_effort = params["effort"].strip().lower()

        single_tier: str | None = None
        if "tier" in params and params["tier"] is not None:
            if not isinstance(params["tier"], str) or params["tier"].strip().lower() not in VALID_POOL_TIERS:
                errs["tier"] = f"Must be one of: {', '.join(VALID_POOL_TIERS)}."
            else:
                single_tier = params["tier"].strip().lower()

        explicit_pools: list[dict[str, Any]] | None = None
        if "pools" in params and params["pools"] is not None:
            try:
                explicit_pools = _validate_pools_input(params["pools"])
            except (ValueError, TypeError) as exc:
                errs["pools"] = str(exc)

        reg_harnesses: list[str] = []
        if "register_harnesses" in params and params["register_harnesses"] is not None:
            raw_rh = params["register_harnesses"]
            if not isinstance(raw_rh, list):
                errs["register_harnesses"] = "Must be a list of harness identifiers."
            else:
                seen_rh: set[str] = set()
                for idx, rh in enumerate(raw_rh):
                    if not isinstance(rh, str) or rh.strip().lower() not in VALID_HARNESSES:
                        errs["register_harnesses"] = (
                            f"Entry #{idx + 1} must be one of: {', '.join(VALID_HARNESSES)}."
                        )
                        break
                    nh = rh.strip().lower()
                    if nh not in seen_rh:
                        seen_rh.add(nh)
                        reg_harnesses.append(nh)

        explicit_wnames: list[str] | None = None
        if "worker_names" in params and params["worker_names"] is not None:
            wn_raw = params["worker_names"]
            if isinstance(wn_raw, str):
                wn_parts = [p.strip() for p in wn_raw.split(",") if p.strip()]
            elif isinstance(wn_raw, list):
                wn_parts = []
                for item in wn_raw:
                    if not isinstance(item, str):
                        errs["worker_names"] = "Each worker ID must be a string."
                        break
                    s = item.strip()
                    if s:
                        wn_parts.append(s)
            else:
                wn_parts = []
                errs["worker_names"] = "Must be a list of worker IDs."

            if "worker_names" not in errs:
                if len(wn_parts) > MAX_WORKERS:
                    errs["worker_names"] = f"At most {MAX_WORKERS} workers are supported."
                elif wn_parts:
                    normed_wn: list[str] = []
                    seen_wn: set[str] = set()
                    for item in wn_parts:
                        try:
                            nid = normalize_worker_id(item, allow_empty=False)
                        except ValueError as exc:
                            errs["worker_names"] = str(exc)
                            break
                        if is_reserved_worker_id(nid):
                            errs["worker_names"] = (
                                f"Worker ID '{nid}' is reserved for internal engine/submitter roles "
                                "(avoid fleet, overseer, refresher, daemon_ctl, hygiene, submitter*)."
                            )
                            break
                        if nid in seen_wn:
                            errs["worker_names"] = f"Duplicate worker ID '{nid}'."
                            break
                        seen_wn.add(nid)
                        normed_wn.append(nid)
                    if "worker_names" not in errs:
                        explicit_wnames = normed_wn
                else:
                    explicit_wnames = []

        explicit_backend: dict[str, Any] | None = None
        if "backend" in params and params["backend"] is not None:
            if not isinstance(params["backend"], dict):
                errs["backend"] = "Must be a JSON object."
            else:
                explicit_backend = params["backend"]

        explicit_elan_home = ""
        if "elan_home" in params and params["elan_home"] is not None:
            raw_elan = _clean_path_str(params["elan_home"], "elan_home", errs)
            if "elan_home" not in errs and raw_elan:
                cand_elan, _ = _resolve_candidate_elan_home(raw_elan)
                explicit_elan_home = cand_elan or raw_elan

        force_overwrite_corrupt = False
        for fkey in ("force_overwrite_corrupt", "replace_corrupt_config"):
            if fkey in params and params[fkey] is not None:
                if not isinstance(params[fkey], bool):
                    errs[fkey] = "Must be a boolean."
                elif params[fkey]:
                    force_overwrite_corrupt = True

        if errs:
            raise ValueError("; ".join(f"{k}: {v}" for k, v in errs.items()))

        skip_clone = bool(params.get("skip_clone", False))
        skip_cache_supplied = "skip_cache" in params and params.get("skip_cache") is not None
        skip_cache = bool(params.get("skip_cache", False))

        # 2. Acquire locks in fixed order (_lock -> _prov_lock); reject running/cancelling job BEFORE workspace switch
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._shutdown_event.is_set():
                    raise ConflictError(
                        "Cannot start provisioning while service is shutting down.",
                        code="shutting_down",
                    )
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("A workspace provisioning job is already running."),
                        code="provision_running",
                    )

            cur_cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
            if _is_provision_lock_live(cur_cfg)[0]:
                raise ConflictError(
                    "A workspace provisioning job is already running.",
                    code="provision_running",
                )

            # Switch workspace ONLY when ws_raw resolves to a different root (or explicit different fleet.config.json)
            need_switch = False
            target_cfg_p = self.config_path
            target_dir_to_create: Path | None = None
            if ws_raw:
                ws_raw_p = Path(ws_raw).expanduser()
                if is_link_or_junction(ws_raw_p):
                    raise ValueError(f"Refusing symlink/junction workspace path: {ws_raw_p}")
                ws_target = ws_raw_p.resolve()
                if is_unc_or_network_path(ws_target):
                    raise ValueError("UNC or network workspace paths are not permitted.")
                if ws_target.name == "fleet.config.json":
                    if is_link_or_junction(ws_target):
                        raise ValueError(f"Refusing symlink/junction config file: {ws_target}")
                    if ws_target.is_dir():
                        raise ValueError(f"Expected a config file, got directory: {ws_target}")
                    cand_ws_dir = ws_target.parent
                    if is_link_or_junction(cand_ws_dir):
                        raise ValueError(f"Refusing symlink/junction workspace folder: {cand_ws_dir}")
                    if cand_ws_dir.exists() and not cand_ws_dir.is_dir():
                        raise ValueError(f"Expected a workspace folder, got file: {cand_ws_dir}")
                    cand_cfg_p = ws_target
                    if _norm_ws_key(cand_cfg_p) != _norm_ws_key(self.config_path):
                        need_switch = True
                        target_cfg_p = cand_cfg_p
                        target_dir_to_create = cand_ws_dir
                else:
                    if ws_target.is_file():
                        raise ValueError(
                            f"Expected a workspace folder or fleet.config.json, got file: {ws_target}"
                        )
                    cand_ws_dir = ws_target
                    cand_cfg_p = ws_target / "fleet.config.json"
                    if is_link_or_junction(cand_cfg_p):
                        raise ValueError(f"Refusing symlink/junction config file: {cand_cfg_p}")
                    if _norm_ws_key(cand_ws_dir) != _norm_ws_key(cur_cfg.paths.root):
                        need_switch = True
                        target_cfg_p = cand_cfg_p
                        target_dir_to_create = cand_ws_dir

            # Load target baseline read-only BEFORE creating any directory or mutating self.config_path
            base_cfg = FleetConfig.load(explicit_path=target_cfg_p, allow_corrupt=True) if need_switch else cur_cfg
            t_parent = target_cfg_p.parent.resolve() if target_cfg_p.parent.exists() else target_cfg_p.parent
            if _norm_ws_key(base_cfg.paths.root) != _norm_ws_key(t_parent) and not base_cfg.is_trusted_for_plugins():
                raise ValueError(
                    f"Refusing untrusted workspace_dir redirect from '{t_parent}' to '{base_cfg.paths.root}'."
                )
            if need_switch and _is_provision_lock_live(base_cfg)[0]:
                raise ConflictError(
                    "Target workspace already has a running provisioning job.",
                    code="provision_running",
                )
            preserve_corrupt_primary = False
            if base_cfg.load_error:
                # Attempt lossless restoration from a validated .bak (preserving .corrupt.<ts>)
                # before applying defaults or overwriting fleet.config.json.
                rec_rep = recover_interrupted_workspace(
                    base_cfg,
                    dry_run=False,
                    repair_corrupt_config=True,
                )
                if isinstance(rec_rep, dict) and rec_rep.get("skipped") and rec_rep.get("reason") == "provision_in_progress":
                    raise ConflictError(
                        "Target workspace already has a running provisioning job.",
                        code="provision_running",
                    )
                base_cfg = FleetConfig.load(explicit_path=target_cfg_p, allow_corrupt=True)
                if _norm_ws_key(base_cfg.paths.root) != _norm_ws_key(t_parent) and not base_cfg.is_trusted_for_plugins():
                    raise ValueError(
                        f"Refusing untrusted workspace_dir redirect from '{t_parent}' to '{base_cfg.paths.root}'."
                    )
                if need_switch and _is_provision_lock_live(base_cfg)[0]:
                    raise ConflictError(
                        "Target workspace already has a running provisioning job.",
                        code="provision_running",
                    )
                if not base_cfg.load_error:
                    self._invalidate_backend_health_cache()
                    self._invalidate_doctor_cache()
                    self._invalidate_audit_swr_cache()
                elif not force_overwrite_corrupt:
                    raise ValueError(
                        f"Refusing to overwrite corrupt {target_cfg_p.name}: {base_cfg.load_error}. "
                        f"Fix the JSON, restore {target_cfg_p.name}.bak, or confirm replacement "
                        "(force_overwrite_corrupt=true)."
                    )
                else:
                    preserve_corrupt_primary = True
            base_data = _sanitize_baseline_config(base_cfg.data)
            if not base_cfg.is_trusted_for_plugins():
                base_data.pop("workspace_dir", None)

            raw_gh_in = params.get("handle") if (params.get("handle") is not None) else params.get("github_handle")
            gh = (raw_gh_in.strip() if isinstance(raw_gh_in, str) else "") or base_cfg.github_handle
            if not is_valid_github_handle(gh):
                raise ValueError("A valid GitHub handle is required before provisioning.")

            raw_agg = params.get("aggressiveness")
            agg = (
                raw_agg.strip().lower()
                if isinstance(raw_agg, str) and raw_agg.strip()
                else base_cfg.aggressiveness
            )
            if agg not in AGGRESSIVENESS_PROFILES:
                raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")

            val_errs: dict[str, str] = {}
            raw_base_sub = base_data["submission"].get("submitters", "auto")
            s_count = (
                (
                    "auto"
                    if isinstance(raw_base_sub, str) and raw_base_sub.strip().lower() == "auto"
                    else int(raw_base_sub or 1)
                )
                if raw_sub_val is None
                else _parse_auto_or_int(raw_sub_val, "submitters", 1, MAX_SUBMITTERS, val_errs)
            )

            # Resolve v2 pools from explicit `pools` or single-pool inputs (preserving secondary pools)
            if explicit_pools is not None:
                chosen_pools = explicit_pools
            elif (
                raw_workers_val is not None
                or explicit_wnames is not None
                or single_harness is not None
                or single_model is not None
                or single_effort is not None
                or single_tier is not None
            ):
                existing_pools = (
                    copy.deepcopy(base_data["pools"])
                    if base_data.get("pools")
                    else [copy.deepcopy(DEFAULT_POOL)]
                )
                base_pool = existing_pools[0]
                if raw_workers_val is not None:
                    w_count = _parse_int_range(raw_workers_val, "workers", 1, MAX_WORKERS, val_errs)
                elif explicit_wnames:
                    w_count = len(explicit_wnames)
                else:
                    w_count = int(base_pool.get("workers", len(base_pool.get("worker_names", [])) or 4))

                if val_errs:
                    raise ValueError("; ".join(f"{k}: {v}" for k, v in val_errs.items()))
                assert w_count is not None

                base_pool["workers"] = w_count
                if single_harness is not None:
                    base_pool["harness"] = single_harness
                if single_model is not None:
                    base_pool["model"] = single_model
                if single_effort is not None:
                    base_pool["effort"] = single_effort
                if single_tier is not None:
                    base_pool["tier"] = single_tier

                if explicit_wnames is not None:
                    if explicit_wnames:
                        if len(explicit_wnames) != w_count:
                            raise ValueError(
                                f"worker_names length ({len(explicit_wnames)}) must match workers ({w_count})."
                            )
                        base_pool["worker_names"] = list(explicit_wnames)
                    else:
                        base_pool.pop("worker_names", None)
                else:
                    existing_names = list(base_pool.get("worker_names") or [])
                    if len(existing_names) == w_count and not any(is_reserved_worker_id(w) for w in existing_names):
                        base_pool["worker_names"] = existing_names
                    else:
                        base_pool.pop("worker_names", None)
                existing_pools[0] = base_pool
                chosen_pools = normalize_pools(existing_pools)
            else:
                chosen_pools = copy.deepcopy(base_data["pools"])

            if val_errs:
                raise ValueError("; ".join(f"{k}: {v}" for k, v in val_errs.items()))
            assert s_count is not None

            raw_mode_in = params.get("mode") if (params.get("mode") is not None) else params.get("submission_mode")
            sub_mode = (
                raw_mode_in.strip().lower()
                if isinstance(raw_mode_in, str) and raw_mode_in.strip()
                else str(base_data["submission"].get("mode", "site")).strip().lower()
            )
            if sub_mode not in ("site", "pr"):
                raise ValueError("Submission mode must be 'site' or 'pr'.")

            # In 'pr' mode clear ssh_key_path so a nonexistent default path never leaks
            if sub_mode == "pr":
                ssh_key_path = ""
            elif raw_ssh_supplied:
                ssh_key_path = raw_ssh
            else:
                ssh_key_path = str(base_data["submission"].get("ssh_key_path") or "").strip()

            update_payload: dict[str, Any] = {
                "schema_version": CONFIG_SCHEMA_VERSION,
                "github_handle": gh,
                "aggressiveness": agg,
                "pools": chosen_pools,
                "submission": {
                    "mode": sub_mode,
                    "submitters": s_count,
                    "ssh_key_path": ssh_key_path,
                },
            }
            if explicit_backend is not None:
                update_payload["backend"] = explicit_backend
            if explicit_elan_home:
                update_payload["tools"] = {"elan_home": explicit_elan_home}
            validated_data, v_errs = validate_settings_payload(
                update_payload,
                base_data,
                workspace_root=base_cfg.paths.root,
                config_dir=base_cfg.config_path.parent,
                allow_plugins=base_cfg.is_trusted_for_plugins(),
            )
            if v_errs:
                raise ValueError("; ".join(f"{k}: {v}" for k, v in v_errs.items()))

            if (not backend_uses_local_compute(validated_data)) and not skip_cache_supplied:
                skip_cache = True

            # Preserve unrecoverable corrupt config bytes before provisioning overwrites them
            if preserve_corrupt_primary and target_cfg_p.is_file() and not is_link_or_junction(target_cfg_p):
                ts_tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                corrupt_copy = target_cfg_p.with_name(f"{target_cfg_p.name}.corrupt.{ts_tag}")
                if corrupt_copy.exists():
                    corrupt_copy = target_cfg_p.with_name(
                        f"{target_cfg_p.name}.corrupt.{ts_tag}.{uuid.uuid4().hex[:6]}"
                    )
                if not is_link_or_junction(corrupt_copy):
                    try:
                        atomic_write_bytes(corrupt_copy, target_cfg_p.read_bytes(), mode=0o600)
                    except OSError:
                        pass

            # 3. Defer switching `self.config_path` and creating target dir until provisioning succeeds
            prev_config_path = self.config_path
            cfg = FleetConfig(validated_data, target_cfg_p if need_switch else base_cfg.config_path)

            job_id = uuid.uuid4().hex[:10]
            cancel_ev = threading.Event()
            init_line = f"[wizard] Starting workspace provisioning at {cfg.paths.root}..."
            with self._prov_lock:
                if self._shutdown_event.is_set():
                    raise ConflictError(
                        "Cannot start provisioning while service is shutting down.",
                        code="shutting_down",
                    )
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("A workspace provisioning job is already running."),
                        code="provision_running",
                    )
                self._prov_cancel = cancel_ev
                self._prov_proc = None
                self._prov_procs = set()
                self._prov_thread_procs = {}
                self._prov_procs_by_job[job_id] = set()
                self._prov_thread_procs_by_job[job_id] = {}
                self._prov_job = {
                    "id": job_id,
                    "status": "running",
                    "started_at": utc_now_iso(),
                    "finished_at": "",
                    "workspace_root": str(cfg.paths.root),
                    "total_lines": 1,
                    "logs": [init_line],
                    "stages": _empty_prov_stages(),
                    "error": "",
                    "result": None,
                }

            def _append(line: str) -> None:
                clean_line = redact_text_secrets(str(line))
                with self._prov_lock:
                    if self._prov_job.get("id") != job_id:
                        return
                    self._prov_job["logs"].append(clean_line)
                    self._prov_job["total_lines"] += 1
                    if len(self._prov_job["logs"]) > _MAX_PROV_LOG_LINES:
                        self._prov_job["logs"] = self._prov_job["logs"][-_MAX_PROV_LOG_LINES:]

            def _stage_cb(
                stage_id: str,
                status: str,
                detail: str = "",
                elapsed_sec: float | None = None,
            ) -> None:
                with self._prov_lock:
                    if self._prov_job.get("id") != job_id:
                        return
                    for st_item in self._prov_job.get("stages") or []:
                        if st_item.get("id") == stage_id:
                            st_item["status"] = str(status)
                            if detail:
                                st_item["detail"] = str(detail)
                            if elapsed_sec is not None:
                                st_item["elapsed_sec"] = round(max(0.0, float(elapsed_sec)), 1)
                            break

            def _proc_hook(proc: subprocess.Popen[Any] | None) -> None:
                tid = threading.get_ident()
                with self._prov_lock:
                    j_procs = self._prov_procs_by_job.setdefault(job_id, set())
                    j_tprocs = self._prov_thread_procs_by_job.setdefault(job_id, {})
                    if proc is not None:
                        j_tprocs[tid] = proc
                        j_procs.add(proc)
                    else:
                        prev = j_tprocs.pop(tid, None)
                        if prev is not None:
                            j_procs.discard(prev)
                    if self._prov_job.get("id") == job_id:
                        if proc is not None:
                            self._prov_thread_procs[tid] = proc
                            self._prov_procs.add(proc)
                            self._prov_proc = proc
                        else:
                            prev_shared = self._prov_thread_procs.pop(tid, None)
                            if prev_shared is not None:
                                self._prov_procs.discard(prev_shared)
                            self._prov_proc = next(iter(j_procs), None)

            def _runner() -> None:
                prev_root_for_hook: Path | None = None
                new_root_for_hook: Path | None = None
                run_recovery_after = False
                try:
                    if self._shutdown_event.is_set() or cancel_ev.is_set():
                        with self._prov_lock:
                            self._prov_procs_by_job.pop(job_id, None)
                            self._prov_thread_procs_by_job.pop(job_id, None)
                            if self._prov_job.get("id") == job_id:
                                self._prov_proc = None
                                self._prov_procs.clear()
                                self._prov_thread_procs.clear()
                                if self._prov_thread is threading.current_thread():
                                    self._prov_thread = None
                                self._prov_job["status"] = "cancelled"
                                self._prov_job["error"] = ""
                                self._prov_job["finished_at"] = utc_now_iso()
                        return
                    if need_switch and target_dir_to_create is not None and not target_dir_to_create.exists():
                        target_dir_to_create.mkdir(parents=True, exist_ok=True)

                    # In 'site' mode, auto-generate SSH key if missing on disk and not skip_clone
                    key_res: dict[str, Any] | None = None
                    if sub_mode == "site" and not skip_clone and not cancel_ev.is_set():
                        raw_sub_ssh = str((cfg.data.get("submission") or {}).get("ssh_key_path") or "").strip()
                        key_exists = False
                        ssh_path_blocked = False
                        if raw_sub_ssh:
                            safe_ok, safe_reason, safe_cand = _is_safe_ssh_key_path_for_cfg(cfg, raw_sub_ssh)
                            if not safe_ok:
                                ssh_path_blocked = True
                                key_res = {"ok": False, "path": raw_sub_ssh, "error": safe_reason, "created": False}
                                _append(f"[warn] Refusing unsafe SSH key path: {safe_reason}")
                            elif safe_cand is not None:
                                try:
                                    key_exists = safe_cand.is_file() and safe_cand.stat().st_size > 0
                                except OSError:
                                    key_exists = False
                        if not key_exists and not ssh_path_blocked:
                            _append("[ssh] Ensuring Ed25519 SSH Authentication Key for OMA_SUBMIT=site...")
                            key_res = ensure_ssh_key(
                                cfg,
                                gh,
                                ssh_key_path or None,
                                create=True,
                                restrict_to_roots=[Path.home() / ".ssh", cfg.paths.root],
                            )
                            if key_res.get("ok"):
                                cfg.data["submission"]["ssh_key_path"] = str(key_res.get("path") or ssh_key_path)
                                if key_res.get("created"):
                                    _append(f"[ssh] Generated Ed25519 SSH key: {key_res['path']}")
                                else:
                                    _append(f"[ssh] Using existing SSH key: {key_res['path']}")
                                pub = str(key_res.get("public_key") or "").strip()
                                if pub:
                                    _append(
                                        f"[ssh] Add this Authentication Key at https://github.com/settings/ssh/new : {pub}"
                                    )
                            else:
                                _append(
                                    f"[warn] Could not auto-generate SSH key: {key_res.get('error', 'unknown error')}"
                                )

                    res = provision_workspace(
                        cfg,
                        skip_clone=skip_clone,
                        skip_cache=skip_cache,
                        log_cb=_append,
                        stage_cb=_stage_cb,
                        cancel_event=cancel_ev,
                        proc_hook=_proc_hook,
                    )
                    extra_warnings = list(res.get("warnings") or []) if isinstance(res, dict) else []
                    mcp_registrations: list[dict[str, Any]] = []
                    if isinstance(res, dict) and res.get("ok") and reg_harnesses and not cancel_ev.is_set():
                        t_mcp = time.monotonic()
                        _stage_cb("mcp", "running", f"Connecting {len(reg_harnesses)} AI app(s)...")
                        already_done_mcp = {
                            str(h).strip().lower()
                            for h in (res.get("mcp_registered_harnesses") or [])
                            if isinstance(h, str) and h.strip()
                        }
                        mcp_ok = 0
                        already_count = 0
                        manual_count = 0
                        for h_name in reg_harnesses:
                            if h_name.strip().lower() in already_done_mcp:
                                already_count += 1
                                msg_txt = "Already configured during workspace provisioning."
                                mcp_registrations.append(
                                    {
                                        "harness": h_name,
                                        "ok": True,
                                        "written": False,
                                        "manual_required": False,
                                        "snippet": None,
                                        "message": msg_txt,
                                        "path": "",
                                    }
                                )
                                _append(f"[mcp] Verified {h_name} MCP config (registered during provisioning)")
                                continue
                            try:
                                reg_kwargs: dict[str, Any] = {"scope": "workspace"}
                                try:
                                    sig_target = register_harness_mcp
                                    if type(sig_target).__module__.startswith("unittest.mock") and callable(
                                        getattr(sig_target, "side_effect", None)
                                    ):
                                        sig_target = sig_target.side_effect
                                    r_sig = inspect.signature(sig_target)
                                    if "preserve_existing_role" in r_sig.parameters or any(
                                        p.kind == inspect.Parameter.VAR_KEYWORD
                                        for p in r_sig.parameters.values()
                                    ):
                                        reg_kwargs["preserve_existing_role"] = True
                                except (TypeError, ValueError):
                                    pass
                                reg_out = register_harness_mcp(cfg, h_name, **reg_kwargs)
                                is_ok = bool(reg_out.get("ok", False))
                                is_written = bool(reg_out.get("written", False))
                                already_reg = bool(reg_out.get("already_registered", False))
                                manual_req = bool(
                                    reg_out.get("manual_paste", False)
                                    or (is_ok and not is_written and not already_reg)
                                )
                                msg_txt = redact_text_secrets(str(reg_out.get("message") or "").strip())
                                target_p = str(reg_out.get("config_path") or "(snippet)")
                                rec_item: dict[str, Any] = {
                                    "harness": h_name,
                                    "ok": is_ok,
                                    "written": is_written,
                                    "manual_required": manual_req,
                                    "snippet": reg_out.get("snippet"),
                                    "message": msg_txt,
                                    "path": str(reg_out.get("config_path") or ""),
                                }
                                if not is_ok and reg_out.get("error"):
                                    rec_item["error"] = redact_text_secrets(str(reg_out["error"]))
                                mcp_registrations.append(rec_item)
                                if is_ok and is_written:
                                    mcp_ok += 1
                                    _append(f"[mcp] Registered {h_name} MCP server -> {target_p}")
                                elif is_ok and already_reg and not manual_req:
                                    already_count += 1
                                    _append(f"[mcp] Verified {h_name} MCP config -> {target_p}")
                                elif manual_req:
                                    manual_count += 1
                                    _append(f"[mcp] Manual setup required for {h_name} MCP -> {target_p}")
                                else:
                                    _append(f"[warn] MCP registration did not succeed for {h_name}: {msg_txt or 'unknown error'}")
                                if msg_txt:
                                    _append(f"[mcp] {h_name}: {msg_txt}")
                                    if manual_req or not is_ok:
                                        extra_warnings.append(f"{h_name}: {msg_txt}")
                            except Exception as exc:
                                err_clean = redact_text_secrets(str(exc))
                                w_msg = f"Failed to register MCP server for {h_name}: {err_clean}"
                                _append(f"[warn] {w_msg}")
                                extra_warnings.append(w_msg)
                                mcp_registrations.append(
                                    {
                                        "harness": h_name,
                                        "ok": False,
                                        "written": False,
                                        "manual_required": False,
                                        "snippet": None,
                                        "message": err_clean,
                                        "path": "",
                                        "error": err_clean,
                                    }
                                )
                        if (mcp_ok + already_count) == len(reg_harnesses) and manual_count == 0:
                            stage_status = "done"
                        elif mcp_ok > 0 or already_count > 0 or manual_count > 0:
                            stage_status = "warn"
                        else:
                            stage_status = "error"
                        stage_detail = f"{mcp_ok}/{len(reg_harnesses)} AI app(s) auto-connected"
                        if already_count:
                            stage_detail += f", {already_count} already configured"
                        if manual_count:
                            stage_detail += f", {manual_count} require manual setup"
                        _stage_cb(
                            "mcp",
                            stage_status,
                            stage_detail,
                            time.monotonic() - t_mcp,
                        )
                    elif isinstance(res, dict) and res.get("ok") and not reg_harnesses and not cancel_ev.is_set():
                        _stage_cb("mcp", "skipped", "No AI apps selected")

                    if isinstance(res, dict):
                        if key_res is not None:
                            pub_str = str(key_res.get("public_key") or "").strip() if key_res.get("ok") else ""
                            if not key_res.get("ok"):
                                extra_warnings.append(
                                    f"Could not auto-generate SSH key for site mode: {key_res.get('error', 'unknown error')}"
                                )
                            res = {
                                **res,
                                "warnings": extra_warnings,
                                "ssh_key": key_res,
                                **({"ssh_public_key": pub_str} if pub_str else {}),
                            }
                        if mcp_registrations:
                            res = {
                                **res,
                                "warnings": extra_warnings,
                                "mcp_registrations": mcp_registrations,
                            }

                    switched_ok = bool(isinstance(res, dict) and res.get("ok") and not cancel_ev.is_set())
                    with self._lock:
                        with self._prov_lock:
                            self._prov_procs_by_job.pop(job_id, None)
                            self._prov_thread_procs_by_job.pop(job_id, None)
                            is_current = self._prov_job.get("id") == job_id
                            if is_current:
                                self._prov_proc = None
                                self._prov_procs.clear()
                                self._prov_thread_procs.clear()
                                if self._prov_thread is threading.current_thread():
                                    self._prov_thread = None
                                self._prov_job["result"] = res
                                self._prov_job["finished_at"] = utc_now_iso()
                                if cancel_ev.is_set():
                                    self._prov_job["status"] = "cancelled"
                                    self._prov_job["error"] = ""
                                    run_recovery_after = True
                                elif isinstance(res, dict) and res.get("ok"):
                                    self._prov_job["status"] = "done"
                                else:
                                    self._prov_job["status"] = "error"
                                    self._prov_job["error"] = redact_text_secrets(
                                        str(
                                            (res.get("error") if isinstance(res, dict) else "") or "Provisioning failed."
                                        )
                                    )
                        if is_current and need_switch and switched_ok and _norm_ws_key(self.config_path) == _norm_ws_key(prev_config_path):
                            prev_root_for_hook = (
                                prev_config_path.parent.resolve() if prev_config_path.parent.exists() else prev_config_path.parent
                            )
                            new_root_for_hook = cfg.paths.root
                            self.config_path = target_cfg_p
                        if is_current:
                            self._invalidate_backend_health_cache()
                            self._invalidate_doctor_cache()
                            self._invalidate_audit_swr_cache()
                except Exception as exc:
                    if cancel_ev.is_set():
                        with self._prov_lock:
                            self._prov_procs_by_job.pop(job_id, None)
                            self._prov_thread_procs_by_job.pop(job_id, None)
                            if self._prov_job.get("id") == job_id:
                                self._prov_proc = None
                                self._prov_procs.clear()
                                self._prov_thread_procs.clear()
                                if self._prov_thread is threading.current_thread():
                                    self._prov_thread = None
                                self._prov_job["status"] = "cancelled"
                                self._prov_job["error"] = ""
                                self._prov_job["finished_at"] = utc_now_iso()
                                run_recovery_after = True
                    else:
                        exc_clean = redact_text_secrets(str(exc))
                        _append(f"[error] {exc_clean}")
                        with self._prov_lock:
                            self._prov_procs_by_job.pop(job_id, None)
                            self._prov_thread_procs_by_job.pop(job_id, None)
                            if self._prov_job.get("id") == job_id:
                                self._prov_proc = None
                                self._prov_procs.clear()
                                self._prov_thread_procs.clear()
                                if self._prov_thread is threading.current_thread():
                                    self._prov_thread = None
                                self._prov_job["status"] = "error"
                                self._prov_job["error"] = exc_clean
                                self._prov_job["finished_at"] = utc_now_iso()
                finally:
                    with self._prov_lock:
                        self._prov_procs_by_job.pop(job_id, None)
                        self._prov_thread_procs_by_job.pop(job_id, None)
                        if self._prov_job.get("id") == job_id and self._prov_thread is threading.current_thread():
                            self._prov_thread = None

                if run_recovery_after:
                    self._run_passive_recovery()
                if prev_root_for_hook is not None and new_root_for_hook is not None:
                    self._emit_workspace_changed(prev_root_for_hook, new_root_for_hook)

            t = threading.Thread(target=_runner, name=f"lts-provision-{job_id}", daemon=True)
            with self._prov_lock:
                self._prov_thread = t
            try:
                t.start()
            except Exception as exc:
                with self._prov_lock:
                    self._prov_procs_by_job.pop(job_id, None)
                    self._prov_thread_procs_by_job.pop(job_id, None)
                    if self._prov_job.get("id") == job_id:
                        self._prov_proc = None
                        self._prov_procs.clear()
                        self._prov_thread_procs.clear()
                        self._prov_thread = None
                        self._prov_job["status"] = "error"
                        self._prov_job["error"] = f"Failed to start provisioning thread: {exc}"
                        self._prov_job["finished_at"] = utc_now_iso()
                raise

            return self.get_provision_job(since=0)

    def _kill_active_prov_procs(self, job_id: str | None = None) -> None:
        with self._prov_lock:
            procs: list[subprocess.Popen[Any]] = []
            seen_ids: set[int] = set()

            def _add(p: subprocess.Popen[Any] | None) -> None:
                if p is not None and id(p) not in seen_ids:
                    seen_ids.add(id(p))
                    procs.append(p)

            if job_id is not None:
                for p in self._prov_procs_by_job.get(job_id, ()):
                    _add(p)
                if self._prov_job.get("id") == job_id:
                    for p in self._prov_procs:
                        _add(p)
                    _add(self._prov_proc)
            else:
                for jset in self._prov_procs_by_job.values():
                    for p in jset:
                        _add(p)
                for p in self._prov_procs:
                    _add(p)
                _add(self._prov_proc)
        for p in procs:
            if p is not None and p.poll() is None:
                try:
                    terminate_process_tree(p.pid)
                except Exception:
                    pass
                try:
                    p.kill()
                except OSError:
                    pass

    def _get_provision_job_locked(self, req_since: int) -> dict[str, Any]:
        logs = self._prov_job["logs"]
        total = int(self._prov_job.get("total_lines", len(logs)))
        base = max(0, total - len(logs))
        offset = max(0, req_since - base)
        dropped = max(0, base - req_since)
        return {
            "id": self._prov_job["id"],
            "status": self._prov_job["status"],
            "started_at": self._prov_job["started_at"],
            "finished_at": self._prov_job["finished_at"],
            "workspace_root": self._prov_job["workspace_root"],
            "total_lines": total,
            "dropped_lines": dropped,
            "logs": list(logs[offset:]),
            "stages": copy.deepcopy(self._prov_job.get("stages") or []),
            "error": self._prov_job["error"],
            "result": copy.deepcopy(self._prov_job["result"]),
        }

    def get_provision_job(
        self,
        *,
        since: int = 0,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(since, bool):
            raise ValueError("since must be an integer.")
        req_since = max(0, int(since))
        if expected_workspace is not None:
            with self._lock:
                self._assert_workspace_locked(expected_workspace)
                with self._prov_lock:
                    return self._get_provision_job_locked(req_since)
        with self._prov_lock:
            return self._get_provision_job_locked(req_since)

    def cancel_provision_job(self, *, expected_workspace: str | None = None) -> dict[str, Any]:
        """Cancel the active provisioning job, terminate its subprocess trees, and clean up once exited."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                cur_status = str(self._prov_job.get("status") or "idle")
                if cur_status not in ("running", "cancelling"):
                    return {"ok": True, "cancelled": False, "status": cur_status}
                job_id = str(self._prov_job.get("id") or "")
                cancel_ev = self._prov_cancel
                thread = self._prov_thread
                self._prov_job["status"] = "cancelling"

        cancel_ev.set()
        self._kill_active_prov_procs(job_id)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=4.0)
            self._kill_active_prov_procs(job_id)

        cancel_line = "[wizard] Setup cancelled by user — cleaned up temporary files."
        cancelling_line = "[wizard] Cancellation requested — waiting for active step to exit..."
        still_alive = False
        with self._prov_lock:
            if self._prov_job.get("id") != job_id:
                return {
                    "ok": True,
                    "cancelled": False,
                    "status": str(self._prov_job.get("status") or "idle"),
                    "job": self._get_provision_job_locked(0),
                }
            if thread is not None and thread.is_alive():
                still_alive = True
                self._prov_job["status"] = "cancelling"
                if not self._prov_job["logs"] or self._prov_job["logs"][-1] != cancelling_line:
                    self._prov_job["logs"].append(cancelling_line)
                    self._prov_job["total_lines"] += 1
                    if len(self._prov_job["logs"]) > _MAX_PROV_LOG_LINES:
                        self._prov_job["logs"] = self._prov_job["logs"][-_MAX_PROV_LOG_LINES:]
                job_snap = self._get_provision_job_locked(0)
            else:
                self._prov_procs_by_job.pop(job_id, None)
                self._prov_thread_procs_by_job.pop(job_id, None)
                self._prov_proc = None
                self._prov_procs.clear()
                self._prov_thread_procs.clear()
                if self._prov_thread is thread:
                    self._prov_thread = None
                self._prov_job["status"] = "cancelled"
                self._prov_job["error"] = ""
                if not self._prov_job.get("finished_at"):
                    self._prov_job["finished_at"] = utc_now_iso()
                if not self._prov_job["logs"] or self._prov_job["logs"][-1] != cancel_line:
                    self._prov_job["logs"].append(cancel_line)
                    self._prov_job["total_lines"] += 1
                    if len(self._prov_job["logs"]) > _MAX_PROV_LOG_LINES:
                        self._prov_job["logs"] = self._prov_job["logs"][-_MAX_PROV_LOG_LINES:]
                job_snap = self._get_provision_job_locked(0)

        if still_alive:
            return {
                "ok": True,
                "cancelled": False,
                "cancelling": True,
                "status": "cancelling",
                "job": job_snap,
            }

        self._run_passive_recovery()
        return {"ok": True, "cancelled": True, "status": "cancelled", "job": self.get_provision_job(since=0)}

    def repair_workspace(self, *, dry_run: bool = False, expected_workspace: str | None = None) -> dict[str, Any]:
        """Safely fix corrupt configs, stale locks, dangling links, and partial/broken checkouts."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot repair workspace while provisioning is running."),
                        code="provision_running",
                    )
            rep = recover_interrupted_workspace(
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True),
                repair_corrupt_config=True,
                include_broken_repos=True,
                dry_run=bool(dry_run),
            )
            if not dry_run:
                self._invalidate_backend_health_cache()
                self._invalidate_doctor_cache()
                self._invalidate_audit_swr_cache()
                self._invalidate_cargo_ready_cache()
            return rep

    def sync_missing_worktrees(self, *, expected_workspace: str | None = None) -> dict[str, Any]:
        """Automatically create missing or bwrap-incompatible worker/submitter folders when base repos exist."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot sync solver folders while provisioning is running."),
                        code="provision_running",
                    )
            cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
            res = sync_missing_worktrees(cfg)
            self._invalidate_doctor_cache()
            return res

    def _profile_key(self, cfg: FleetConfig) -> tuple[str, str]:
        return (_norm_ws_key(cfg.paths.root), str(cfg.github_handle or "").strip().lower())

    def _run_profile_refresh_singleflight(
        self,
        cfg: FleetConfig,
        uncached_pending_ids: list[str],
        *,
        fetch_profile: bool = True,
        wait: bool = False,
        manual: bool = False,
        timeout_sec: float = _PROFILE_WAIT_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        prof_key = self._profile_key(cfg)
        ids_copy = list(uncached_pending_ids)
        deadline = time.monotonic() + max(0.1, float(timeout_sec))
        flight: dict[str, Any] | None = None

        def _fail_meta(cfg_obj: FleetConfig) -> tuple[str, float]:
            fst = get_profile_failure_state(cfg_obj)
            last_err = str(fst.get("last_error") or "")
            until = float(fst.get("backoff_until") or 0.0)
            retry_after = round(max(0.0, until - time.time()), 1) if until > 0.0 else 0.0
            return last_err, retry_after

        for _attempt in range(4):
            wait_existing: dict[str, Any] | None = None
            with self._profile_lock:
                if self._shutdown_event.is_set():
                    last_err, _ = _fail_meta(cfg)
                    return {"in_flight": False, "last_error": last_err, "profile": None}

                now_mono = time.monotonic()
                fst = get_profile_failure_state(cfg)
                last_err = str(fst.get("last_error") or "")
                in_backoff = bool(fst.get("in_backoff"))
                retry_after = round(max(0.0, float(fst.get("backoff_until") or 0.0) - time.time()), 1)
                next_pricing_mono = float(self._profile_pricing_next.get(prof_key, 0.0))

                existing = self._profile_flights.get(prof_key)
                if existing is not None:
                    if wait and fetch_profile and not existing.get("want_profile"):
                        wait_existing = existing
                    else:
                        flight = existing
                        break
                else:
                    want_profile = bool(fetch_profile)
                    want_pricing = bool(ids_copy) and (wait or manual or now_mono >= next_pricing_mono)
                    if not manual and not wait and want_profile and in_backoff:
                        if not want_pricing:
                            return {
                                "in_flight": False,
                                "last_error": last_err,
                                "retry_after_sec": retry_after,
                                "profile": None,
                            }
                        want_profile = False
                    if not want_profile and not want_pricing:
                        return {
                            "in_flight": False,
                            "last_error": last_err,
                            "profile": None,
                        }
                    if want_pricing:
                        self._profile_pricing_next[prof_key] = now_mono + _PROFILE_MIN_PRICING_INTERVAL_SEC

                    cfg_copy = FleetConfig(copy.deepcopy(cfg.data), cfg.config_path)
                    new_flight: dict[str, Any] = {
                        "event": threading.Event(),
                        "profile": None,
                        "error": "",
                        "want_profile": bool(want_profile),
                    }
                    flight = new_flight
                    self._profile_flights[prof_key] = new_flight

                    def _runner(
                        _flight: dict[str, Any] = new_flight,
                        _cfg_copy: FleetConfig = cfg_copy,
                        _want_profile: bool = want_profile,
                        _want_pricing: bool = want_pricing,
                        _manual: bool = manual,
                    ) -> None:
                        prof_res: dict[str, Any] | None = None
                        err_text = ""
                        try:
                            if _want_profile and not self._shutdown_event.is_set():
                                raw = fetch_external_profile(
                                    _cfg_copy,
                                    timeout=8,
                                    respect_backoff=not _manual,
                                )
                                prof_res = dict(raw) if isinstance(raw, dict) else None
                                if isinstance(prof_res, dict):
                                    st_val = str(prof_res.get("status") or "").strip().lower()
                                    p_err = str(prof_res.get("error") or "").strip()
                                    if p_err or st_val in ("error", "backoff", "parse_error") or prof_res.get("parse_ok") is False:
                                        err_text = sanitize_error_for_client(
                                            p_err or f"Profile fetch returned status '{st_val or 'error'}'",
                                            max_len=240,
                                        )
                                    else:
                                        clear_profile_backoff(_cfg_copy)
                            if _want_pricing and ids_copy and not self._shutdown_event.is_set():
                                resolve_points_for_problems(_cfg_copy, ids_copy, allow_network=True, max_api_lookups=4)
                        except Exception as exc:
                            err_text = sanitize_error_for_client(f"{type(exc).__name__}: {exc}", max_len=240)
                        finally:
                            _flight["profile"] = prof_res
                            _flight["error"] = err_text
                            with self._profile_lock:
                                if self._profile_flights.get(prof_key) is _flight:
                                    self._profile_flights.pop(prof_key, None)
                                if self._profile_threads.get(prof_key) is threading.current_thread():
                                    self._profile_threads.pop(prof_key, None)
                            _flight["event"].set()

                    th = threading.Thread(
                        target=_runner,
                        name=f"lts-profile-sync-{prof_key[1] or 'anon'}",
                        daemon=True,
                    )
                    self._profile_threads[prof_key] = th
                    try:
                        th.start()
                    except Exception as exc:
                        err_text = sanitize_error_for_client(f"Failed to start profile refresh thread: {exc}", max_len=240)
                        self._profile_flights.pop(prof_key, None)
                        self._profile_threads.pop(prof_key, None)
                        new_flight["error"] = err_text
                        new_flight["event"].set()
                        return {"in_flight": False, "last_error": err_text, "profile": None}
                    break

            if wait_existing is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.0 or not wait_existing["event"].wait(timeout=rem):
                    st_err, retry_after = _fail_meta(cfg)
                    last_err = str(wait_existing.get("error") or st_err or "")
                    return {
                        "in_flight": True,
                        "last_error": last_err,
                        "retry_after_sec": retry_after if (last_err and retry_after > 0.0) else 0.0,
                        "profile": None,
                    }

        if flight is None:
            last_err, retry_after = _fail_meta(cfg)
            return {
                "in_flight": True,
                "last_error": last_err,
                "retry_after_sec": retry_after if (last_err and retry_after > 0.0) else 0.0,
                "profile": None,
            }

        if not wait:
            st_err, _ = _fail_meta(cfg)
            with self._profile_lock:
                in_flight = self._profile_flights.get(prof_key) is flight and not flight["event"].is_set()
            return {
                "in_flight": in_flight,
                "last_error": st_err,
                "profile": None,
            }

        rem = deadline - time.monotonic()
        finished = flight["event"].is_set() if rem <= 0.0 else flight["event"].wait(timeout=rem)
        st_err, retry_after = _fail_meta(cfg)
        last_err = str(flight.get("error") or st_err or "")
        return {
            "in_flight": not finished,
            "last_error": last_err,
            "retry_after_sec": retry_after if (last_err and retry_after > 0.0) else 0.0,
            "profile": copy.deepcopy(flight.get("profile")) if finished else None,
        }

    def _maybe_spawn_profile_refresh(
        self,
        cfg: FleetConfig,
        uncached_pending_ids: list[str],
        *,
        fetch_profile: bool = True,
    ) -> dict[str, Any]:
        return self._run_profile_refresh_singleflight(
            cfg,
            uncached_pending_ids,
            fetch_profile=fetch_profile,
            wait=False,
        )

    def shutdown(self, *, timeout_sec: float = 3.0) -> None:
        """Cancel any active provisioning job and terminate all subprocess trees cleanly."""
        self._shutdown_event.set()
        with self._prov_lock:
            cancel_ev = self._prov_cancel
            thread = self._prov_thread
        with self._profile_lock:
            prof_threads = list(self._profile_threads.values())
        with self._swr_lock:
            swr_threads = [t for t in self._swr_threads if t.is_alive()]
        cancel_ev.set()
        self._kill_active_prov_procs()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(0.1, float(timeout_sec)))
            self._kill_active_prov_procs()
        bg_deadline = time.monotonic() + min(2.0, max(0.1, float(timeout_sec)))
        cur_t = threading.current_thread()
        for pt in prof_threads:
            rem = bg_deadline - time.monotonic()
            if rem <= 0.0:
                break
            if pt.is_alive() and pt is not cur_t:
                pt.join(timeout=rem)
        for st in swr_threads:
            rem = bg_deadline - time.monotonic()
            if rem <= 0.0:
                break
            if st.is_alive() and st is not cur_t:
                st.join(timeout=rem)
        with self._swr_lock:
            self._swr_threads = [t for t in self._swr_threads if t.is_alive()]

    def get_prompts(self, *, regenerate: bool = False, expected_workspace: str | None = None) -> dict[str, Any]:
        if regenerate:
            with self._lock:
                self._assert_workspace_locked(expected_workspace)
                with self._prov_lock:
                    if self._is_prov_active_locked():
                        raise ConflictError(
                            self._prov_busy_message_locked("Cannot regenerate prompts while provisioning is running."),
                            code="provision_running",
                        )
                cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
                generate_ready_prompts(cfg)
        else:
            with self._lock:
                self._assert_workspace_locked(expected_workspace)
                cfg = self.load_config(allow_corrupt=True)

        ready_dir = cfg.paths.ready_prompts_dir
        prompts_root = ready_dir.parent
        dir_blocked = is_link_or_junction(prompts_root) or is_link_or_junction(ready_dir)

        def _read_prompt_safe(p: Path) -> tuple[bool, str]:
            if dir_blocked or is_link_or_junction(p):
                return False, ""
            try:
                checked = ensure_contained_path(p, ready_dir, allow_missing=False, require_file=True)
                with open_reg_file_nofollow(checked) as fh:
                    raw = fh.read()
                text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
                return True, redact_text_secrets(text)
            except (OSError, ValueError):
                return False, ""

        overseer_path = ready_dir / "overseer.md"
        overseer_exists, overseer_content = _read_prompt_safe(overseer_path)

        active_harnesses = cfg.active_harnesses()
        any_missing = not overseer_exists
        workers_by_harness: dict[str, list[str]] = {}
        solvers: list[dict[str, Any]] = []
        for w in cfg.worker_names:
            sp = ready_dir / f"solver-{w}.md"
            s_exists, s_content = _read_prompt_safe(sp)
            if not s_exists:
                any_missing = True
            pool = cfg.worker_pool(w) or {}
            w_harness = str(pool.get("harness") or cfg.worker_harness(w) or "generic-mcp").strip().lower()
            workers_by_harness.setdefault(w_harness, []).append(w)
            solvers.append(
                {
                    "worker": w,
                    "name": sp.name,
                    "path": str(sp),
                    "exists": s_exists,
                    "pool": str(pool.get("name") or "default"),
                    "harness": w_harness,
                    "model": str(pool.get("model") or "default"),
                    "effort": str(pool.get("effort") or "default"),
                    "tier": str(pool.get("tier") or cfg.worker_tier(w) or "any"),
                    "content": s_content,
                }
            )

        overseer_by_harness: list[dict[str, Any]] = []
        for h in active_harnesses:
            hp = ready_dir / f"overseer-{h}.md"
            h_exists, h_content = _read_prompt_safe(hp)
            if not h_exists:
                any_missing = True
            overseer_by_harness.append(
                {
                    "harness": h,
                    "name": hp.name,
                    "path": str(hp),
                    "exists": h_exists,
                    "workers": list(workers_by_harness.get(h, [])),
                    "content": h_content,
                }
            )

        config_newer = False
        if overseer_exists and cfg.config_path.is_file():
            try:
                config_newer = cfg.config_path.stat().st_mtime > overseer_path.stat().st_mtime + 0.5
            except OSError:
                config_newer = False
        needs_regen = bool(any_missing or config_newer)

        return {
            "out_dir": str(ready_dir),
            "workspace_root": str(cfg.paths.root),
            "aggressiveness": cfg.aggressiveness,
            "worker_count": cfg.worker_count,
            "workers": list(cfg.worker_names),
            "active_harnesses": active_harnesses,
            "server_lease_cap": SERVER_LEASE_CAP,
            "needs_regen": needs_regen,
            "overseer": {
                "name": "overseer.md",
                "path": str(overseer_path),
                "exists": overseer_exists,
                "required": True,
                "content": overseer_content,
            },
            "overseer_by_harness": overseer_by_harness,
            "solvers": solvers,
        }

    def get_settings(self, *, expected_workspace: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            cfg = self.load_config(allow_corrupt=True)
            cfg_ver = _config_version(cfg.config_path)
            has_config = cfg.config_path.is_file()
        snap = _probe_host_snapshot(max_age_sec=2.0)
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
        dstat = daemon_status(cfg)
        be_cfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
        return {
            "schema_version": CONFIG_SCHEMA_VERSION,
            "config_path": str(cfg.config_path),
            "workspace_root": str(cfg.paths.root),
            "config_version": cfg_ver,
            "load_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "has_config": has_config,
            "initialized": _workspace_is_initialized(cfg),
            "config": redact_mapping(cfg.data, mark_has_secret=True, preserve_paths=True),
            "defaults": copy.deepcopy(DEFAULT_CONFIG),
            "valid_harnesses": list(VALID_HARNESSES),
            "valid_pool_efforts": list(VALID_POOL_EFFORTS),
            "valid_pool_tiers": list(VALID_POOL_TIERS),
            "valid_quota_policies": list(VALID_QUOTA_POLICIES),
            "harness_models": discover_harness_models(cfg),
            "validation_bounds": copy.deepcopy(CONFIG_FIELD_BOUNDS),
            "host": {
                "platform": snap.platform,
                "logical_cpus": snap.logical_cpus,
                "total_ram_gb": snap.total_ram_gb,
                "avail_ram_gb": snap.avail_ram_gb,
            },
            "budget": budget.to_dict(),
            "profiles": _profile_comparison(snap),
            "daemons_running": dstat.get("running_total", dstat.get("running_count", 0)),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
            "uses_local_compute": bool(backend_uses_local_compute(cfg)),
            "backend_readonly": {
                "provider": str(be_cfg.get("provider") or "local"),
                "docs_ref": "docs/BACKEND_PLUGINS.md",
            },
        }

    def save_settings(
        self,
        payload: dict[str, Any],
        *,
        auto_regen_prompts: bool = True,
        expected_config_version: str = "",
        force_overwrite_corrupt: bool = False,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot save settings while workspace provisioning is running."),
                        code="provision_running",
                    )

            if is_link_or_junction(self.config_path) or is_link_or_junction(self.config_path.parent):
                raise ValueError(f"Refusing to overwrite symlink/junction config file: {self.config_path}")

            exp_ver = (expected_config_version or "").strip() if isinstance(expected_config_version, str) else ""
            lock_path = self.config_path.with_name(self.config_path.name + ".lock")
            with file_lock(lock_path, timeout_sec=10.0, poll_sec=0.02) as have_lock:
                if not have_lock:
                    raise TimeoutError(f"Timed out acquiring config lock {lock_path}")
                if is_link_or_junction(self.config_path):
                    raise ValueError(f"Refusing to overwrite symlink/junction config file: {self.config_path}")

                if exp_ver:
                    cur_ver = _config_version(self.config_path)
                    if exp_ver != cur_ver:
                        raise ConflictError(
                            "Settings were modified externally or in another tab. Reload before saving.",
                            code="config_conflict",
                            extra={"config_version": cur_ver},
                        )

                if _is_provision_lock_live(FleetConfig({}, self.config_path))[0]:
                    raise ConflictError(
                        "Cannot save settings while workspace provisioning is running.",
                        code="provision_running",
                    )

                corrupt_primary = False
                if self.config_path.is_file():
                    try:
                        cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
                    except ValueError as exc:
                        if not force_overwrite_corrupt:
                            raise ValueError(
                                f"Refusing to overwrite corrupt fleet.config.json: {exc}. Fix or restore .json.bak first."
                            ) from exc
                        corrupt_primary = True
                        cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                    if cfg.load_error:
                        if not force_overwrite_corrupt:
                            raise ValueError(
                                f"Refusing to overwrite corrupt fleet.config.json: {cfg.load_error}. "
                                "Fix or restore .json.bak first."
                            )
                        corrupt_primary = True
                else:
                    cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)

                if is_link_or_junction(cfg.paths.root):
                    raise ValueError(f"Refusing symlink/junction workspace root: {cfg.paths.root}")

                if _is_provision_lock_live(cfg)[0]:
                    raise ConflictError(
                        "Cannot save settings while workspace provisioning is running.",
                        code="provision_running",
                    )

                old_data = copy.deepcopy(cfg.data)
                validated, errors = validate_settings_payload(
                    payload,
                    old_data,
                    workspace_root=cfg.paths.root,
                    config_dir=cfg.config_path.parent,
                    allow_plugins=cfg.is_trusted_for_plugins(),
                )
                if errors:
                    return {"ok": False, "errors": errors}

                # Cross-check with overseer.validate_config on the resulting config
                candidate_cfg = FleetConfig(validated, cfg.config_path)
                vc = validate_config(candidate_cfg)
                if not vc.get("ok"):
                    return {"ok": False, "errors": {"_config": "; ".join(vc.get("errors") or ["Invalid configuration."])}}
                config_warnings = list(vc.get("warnings") or [])

                if not corrupt_primary and validated == old_data:
                    disk_halt = halt_state(candidate_cfg)
                    noop_cfg_ver = _config_version(self.config_path)
                    snap = _probe_host_snapshot(max_age_sec=2.0)
                    budget = compute_budget(candidate_cfg.aggressiveness, host=snap, overrides=validated.get("resources"))
                    return {
                        "ok": True,
                        "no_changes": True,
                        "errors": {},
                        "warnings": config_warnings,
                        "backup_written": False,
                        "paused": bool(disk_halt.get("paused", False)),
                        "project_paused": bool(disk_halt.get("project_paused", False)),
                        "blocked_external": bool(disk_halt.get("blocked_external", False)),
                        "removed_running_overseers": [],
                        "config": redact_mapping(validated, mark_has_secret=True, preserve_paths=True),
                        "config_version": noop_cfg_ver,
                        "env_overrides": _active_env_overrides(),
                        "budget": budget.to_dict(),
                        "reload_impact": {
                            "hot_reloaded": [],
                            "will_apply_on_start": [],
                            "notes": [],
                            "restart_required": False,
                            "reprovision_required": False,
                            "needs_daemon_restart": False,
                            "daemons_to_restart": [],
                            "needs_worktree_provision": False,
                            "missing_workers": [],
                            "missing_submitters": [],
                            "bwrap_incompatible_submitters": [],
                            "prompts_regenerated": False,
                            "affected_running_pools": [],
                            "affected_running_overseers": [],
                            "removed_running_pools": [],
                            "removed_running_overseers": [],
                            "added_pools_to_start": [],
                            "added_overseers_to_start": [],
                            "warnings": config_warnings,
                            "backup_written": False,
                        },
                    }

                if corrupt_primary and self.config_path.is_file() and not is_link_or_junction(self.config_path):
                    corrupt_copy = self.config_path.with_name(f"{self.config_path.name}.corrupt.{int(time.time())}")
                    if not is_link_or_junction(corrupt_copy):
                        try:
                            raw_corrupt = self.config_path.read_bytes()
                            atomic_write_bytes(corrupt_copy, raw_corrupt, mode=0o600)
                        except OSError:
                            pass

                cfg.data = validated
                backup_written = bool(_backup_and_write_config_locked(cfg))
                self._invalidate_backend_health_cache()
                self._invalidate_doctor_cache()
                self._invalidate_audit_swr_cache()
                if old_data.get("cargo_pack") != validated.get("cargo_pack"):
                    self._invalidate_cargo_ready_cache(cfg.paths.root)
                if cfg.paths.root.is_dir():
                    _write_submit_env(cfg)
                new_cfg_ver = _config_version(self.config_path)
                disk_halt = halt_state(candidate_cfg)
                disk_paused = bool(disk_halt.get("paused", False))
                disk_project_paused = bool(disk_halt.get("project_paused", False))
                disk_blocked_external = bool(disk_halt.get("blocked_external", False))

        # Post-write inspection, prompt regeneration, and MCP refresh run outside self._lock
        old_be = old_data.get("backend") if isinstance(old_data.get("backend"), dict) else {}
        new_be = validated.get("backend") if isinstance(validated.get("backend"), dict) else {}
        old_uses_local = backend_uses_local_compute(old_data)
        new_uses_local = backend_uses_local_compute(validated)
        is_local_backend = str(new_be.get("provider") or "local").strip().lower() in ("", "local")
        backend_changed = (
            _normalize_backend_for_restart_diff(old_be) != _normalize_backend_for_restart_diff(new_be)
        )

        old_hyg = old_data.get("hygiene") if isinstance(old_data.get("hygiene"), dict) else {}
        new_hyg = validated.get("hygiene") if isinstance(validated.get("hygiene"), dict) else {}
        hygiene_changed = old_hyg != new_hyg
        hygiene_enabled_changed = bool(old_hyg.get("enabled", True)) != bool(new_hyg.get("enabled", True))

        old_sub = old_data.get("submission") if isinstance(old_data.get("submission"), dict) else {}
        new_sub = validated.get("submission") if isinstance(validated.get("submission"), dict) else {}
        raw_old_sub = old_sub.get("submitters", "auto")
        if isinstance(raw_old_sub, str) and raw_old_sub.strip().lower() == "auto":
            try:
                old_submitters = FleetConfig(old_data, cfg.config_path).submitter_count
            except Exception:
                old_submitters = 1
        else:
            old_submitters = int(raw_old_sub or 1)
        new_submitters = cfg.submitter_count

        old_pools = old_data.get("pools") if isinstance(old_data.get("pools"), list) else []
        new_pools = validated.get("pools") if isinstance(validated.get("pools"), list) else []
        pools_changed = old_pools != new_pools
        old_workers = [
            str(w)
            for p in old_pools
            if isinstance(p, dict)
            for w in (p.get("worker_names") or [])
        ]
        new_workers = list(cfg.worker_names)
        added_workers = [w for w in new_workers if w not in old_workers]
        removed_workers = [w for w in old_workers if w not in new_workers]
        if removed_workers and cfg.paths.heartbeats_dir.is_dir() and not is_link_or_junction(cfg.paths.heartbeats_dir):
            active_lock_owners: set[str] = set()
            if cfg.paths.claims_dir.is_dir() and not is_link_or_junction(cfg.paths.claims_dir):
                for lf in cfg.paths.claims_dir.glob("*.lock"):
                    if lf.name.startswith(".") or is_link_or_junction(lf) or not lf.is_file():
                        continue
                    try:
                        ldata = json.loads(lf.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    if isinstance(ldata, dict):
                        owner_raw = ldata.get("solver") or ldata.get("worker") or ""
                        if isinstance(owner_raw, str) and owner_raw.strip():
                            try:
                                active_lock_owners.add(normalize_worker_id(owner_raw, allow_empty=False))
                            except ValueError:
                                pass
            for rw in removed_workers:
                if rw in active_lock_owners:
                    continue
                hb_p = cfg.paths.heartbeats_dir / f"{rw}.json"
                if hb_p.is_file() and not is_link_or_junction(hb_p):
                    try:
                        hb_p.unlink(missing_ok=True)
                    except OSError:
                        pass

        agg_changed = old_data.get("aggressiveness") != validated.get("aggressiveness")
        res_changed = old_data.get("resources") != validated.get("resources")

        dstat = daemon_status(cfg)
        daemons_list = [d for d in (dstat.get("daemons") or []) if isinstance(d, dict)]
        any_daemon_running = bool(
            dstat.get("running_total", 0) > 0
            or dstat.get("running_count", 0) > 0
            or any(d.get("running") for d in daemons_list)
        )
        hyg_running_live = any(
            str(d.get("name") or "") == "hygiene" and bool(d.get("running"))
            for d in daemons_list
        )
        hyg_live = hyg_running_live or (any_daemon_running and not daemons_list)
        ov_rt_after = overseer_runtime_status(cfg)
        any_overseer_running = bool(
            int(ov_rt_after.get("running_overseers", 0) or 0) > 0
            or any(
                isinstance(sr, dict) and bool(sr.get("running"))
                for sr in (ov_rt_after.get("stray_records") or [])
            )
        )

        old_ov = old_data.get("overseer") if isinstance(old_data.get("overseer"), dict) else {}
        new_ov = validated.get("overseer") if isinstance(validated.get("overseer"), dict) else {}
        old_per_h = bool(old_ov.get("per_harness", True))
        new_per_h = bool(new_ov.get("per_harness", True))
        per_harness_changed = old_per_h != new_per_h
        ov_changed = old_ov != new_ov
        ov_restart_only_keys = ("review_interval_minutes", "per_harness", "models", "efforts")
        ov_restart_only_changed = [
            k
            for k in ov_restart_only_keys
            if old_ov.get(k, DEFAULT_CONFIG["overseer"][k]) != new_ov.get(k, DEFAULT_CONFIG["overseer"][k])
        ]
        ov_live_keys = (set(old_ov.keys()) | set(new_ov.keys())) - set(ov_restart_only_keys)
        ov_live_changed = any(old_ov.get(k) != new_ov.get(k) for k in ov_live_keys)

        hot_reloaded: list[str] = []
        will_apply_on_start: list[str] = []
        reload_notes: list[str] = []
        if not backend_changed:
            if agg_changed:
                (hot_reloaded if any_daemon_running else will_apply_on_start).append("aggressiveness")
            if res_changed:
                (hot_reloaded if any_daemon_running else will_apply_on_start).append("resources")
        if ov_changed:
            if ov_live_changed:
                (hot_reloaded if (any_overseer_running or hyg_live) else will_apply_on_start).append("overseer")
            elif ov_restart_only_changed:
                will_apply_on_start.append("overseer")
            if ov_restart_only_changed:
                changed_fields = ", ".join(f"overseer.{k}" for k in ov_restart_only_changed)
                reload_notes.append(
                    f"Restart overseer(s) to apply {changed_fields} (not hot-reloaded by a running overseer loop)."
                )
        if hygiene_changed and not hygiene_enabled_changed and bool(new_hyg.get("enabled", True)):
            (hot_reloaded if hyg_live else will_apply_on_start).append("hygiene")

        handle_changed = old_data.get("github_handle") != validated.get("github_handle")
        tools_changed = old_data.get("tools") != validated.get("tools")
        sub_changed = old_sub != new_sub
        disc_changed = old_data.get("discovery") != validated.get("discovery")
        ref_running = any(
            str(d.get("name") or "") == "refresher" and bool(d.get("running"))
            for d in daemons_list
        )
        sub_running = any(
            (str(d.get("name") or "") == "submitter" or str(d.get("name") or "").startswith("submitter-"))
            and bool(d.get("running"))
            for d in daemons_list
        )
        daemons_to_restart: list[str] = []
        if any_daemon_running:
            if handle_changed or tools_changed or backend_changed:
                daemons_to_restart = ["all"]
            else:
                if sub_changed and (sub_running or old_submitters != new_submitters):
                    daemons_to_restart.append("submitter")
                if disc_changed and ref_running:
                    daemons_to_restart.append("refresher")
                if hygiene_enabled_changed and (hyg_running_live or bool(new_hyg.get("enabled", True))):
                    daemons_to_restart.append("hygiene")
        daemon_sensitive_changed = (
            bool(daemons_to_restart)
            if any_daemon_running
            else (handle_changed or tools_changed or backend_changed or sub_changed or disc_changed or hygiene_enabled_changed)
        )
        ov_interval_changed = (
            old_ov.get("review_interval_minutes", DEFAULT_CONFIG["overseer"]["review_interval_minutes"])
            != new_ov.get("review_interval_minutes", DEFAULT_CONFIG["overseer"]["review_interval_minutes"])
        )
        old_cfg = FleetConfig(old_data, cfg.config_path)
        old_rt = pool_runtime_status(old_cfg)
        old_cli_harnesses = {h for h in old_cfg.active_harnesses() if h in CLI_DISPATCH_HARNESSES}
        new_cli_harnesses = {h for h in cfg.active_harnesses() if h in CLI_DISPATCH_HARNESSES}
        removed_cli_harnesses = old_cli_harnesses - new_cli_harnesses
        removed_running_overseers: list[str] = []
        affected_running_overseers: list[str] = []
        for ov_entry in (
            list(ov_rt_after.get("overseers") or [])
            + list(ov_rt_after.get("stray_records") or [])
        ):
            if not isinstance(ov_entry, dict) or not ov_entry.get("running"):
                continue
            ov_h = str(ov_entry.get("harness") or "").strip().lower()
            if not ov_h:
                continue
            superseded_by_toggle = per_harness_changed and (
                ov_h == "all" if new_per_h else ov_h != "all"
            )
            if (ov_h in removed_cli_harnesses or superseded_by_toggle) and ov_h not in removed_running_overseers:
                removed_running_overseers.append(ov_h)
            else:
                ov_defaults_changed = False
                if pools_changed or ov_changed:
                    if ov_h == "all":
                        ov_defaults_changed = any(
                            _resolve_overseer_model_effort(old_cfg, ch) != _resolve_overseer_model_effort(cfg, ch)
                            for ch in (old_cli_harnesses | new_cli_harnesses)
                        )
                    else:
                        ov_defaults_changed = (
                            _resolve_overseer_model_effort(old_cfg, ov_h) != _resolve_overseer_model_effort(cfg, ov_h)
                        )
                if (backend_changed or handle_changed or ov_interval_changed or ov_defaults_changed) and ov_h not in affected_running_overseers:
                    affected_running_overseers.append(ov_h)

        old_pools_by_name = {
            str(p.get("name") or "default").strip().lower(): p
            for p in old_pools
            if isinstance(p, dict)
        }
        new_pools_by_name = {
            str(p.get("name") or "default").strip().lower(): p
            for p in new_pools
            if isinstance(p, dict)
        }
        global_pool_sensitive = bool(backend_changed or handle_changed)
        affected_running_pools: list[str] = []
        removed_running_pools: list[str] = []
        for rt_p in (old_rt.get("pools") or []):
            if not isinstance(rt_p, dict):
                continue
            if int(rt_p.get("running_count", 0) or 0) <= 0:
                continue
            pname = str(rt_p.get("name") or "default").strip().lower()
            if pname not in new_pools_by_name:
                removed_running_pools.append(pname)
            elif global_pool_sensitive or old_pools_by_name.get(pname) != new_pools_by_name.get(pname):
                affected_running_pools.append(pname)

        any_pool_running = bool(
            int(old_rt.get("running_workers", 0) or 0) > 0
            or (pools_changed and int(pool_runtime_status(cfg).get("running_workers", 0) or 0) > 0)
        )
        added_pools_to_start: list[str] = (
            [pname for pname in new_pools_by_name if pname not in old_pools_by_name]
            if any_pool_running
            else []
        )
        running_ov_harnesses = {
            str(e.get("harness") or "").strip().lower()
            for e in (ov_rt_after.get("overseers") or [])
            if isinstance(e, dict) and e.get("running") and str(e.get("harness") or "").strip()
        }
        any_overseer_running = bool(running_ov_harnesses)
        if any_overseer_running and per_harness_changed:
            if new_per_h:
                added_overseers_to_start = sorted(
                    h for h in new_cli_harnesses if h not in running_ov_harnesses
                )
            else:
                added_overseers_to_start = ["all"] if "all" not in running_ov_harnesses else []
        elif any_overseer_running and new_per_h:
            added_overseers_to_start = sorted(
                h for h in (new_cli_harnesses - old_cli_harnesses) if h not in running_ov_harnesses
            )
        else:
            added_overseers_to_start = []
        restart_required = bool(
            daemons_to_restart or affected_running_pools or affected_running_overseers
        )
        needs_daemon_restart = bool(daemons_to_restart)

        prompts_changed = (
            pools_changed
            or agg_changed
            or old_submitters != new_submitters
            or old_data.get("github_handle") != validated.get("github_handle")
        )
        prompts_regenerated = False
        if auto_regen_prompts and prompts_changed and (
            cfg.paths.ready_prompts_dir.is_dir() or cfg.paths.oma_root.is_dir()
        ):
            try:
                generate_ready_prompts(cfg)
                prompts_regenerated = True
            except FileNotFoundError:
                pass

        if pools_changed:
            for active_h in cfg.active_harnesses():
                try:
                    reg_res = register_harness_mcp(
                        cfg,
                        active_h,
                        scope="workspace",
                        dry_run=False,
                        preserve_existing_role=True,
                    )
                    if isinstance(reg_res, dict) and not reg_res.get("ok", True):
                        msg = redact_text_secrets(str(reg_res.get("error") or reg_res.get("message") or "failed"))
                        config_warnings.append(f"MCP refresh warning for {active_h}: {msg}")
                except Exception as exc:
                    config_warnings.append(
                        f"MCP refresh warning for {active_h}: {redact_text_secrets(str(exc))}"
                    )

        readiness = inspect_workspace_readiness(cfg)
        missing_workers = list(readiness["missing_workers"])
        missing_submitters = list(readiness["missing_submitters"])
        bwrap_incompatible_submitters = list(readiness["bwrap_incompatible_submitters"])
        reprovision_required = bool(
            (readiness["oma_present"] and (missing_workers or missing_submitters))
            or (added_workers and any(w in missing_workers for w in added_workers))
            or (new_submitters > old_submitters and bool(missing_submitters))
            or ((not old_uses_local) and new_uses_local and bool(missing_workers or missing_submitters))
        )
        needs_worktree_provision = reprovision_required

        snap = _probe_host_snapshot(max_age_sec=2.0)
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
        return {
            "ok": True,
            "errors": {},
            "warnings": config_warnings,
            "backup_written": backup_written,
            "paused": disk_paused,
            "project_paused": disk_project_paused,
            "blocked_external": disk_blocked_external,
            "removed_running_overseers": removed_running_overseers,
            "config": redact_mapping(cfg.data, mark_has_secret=True, preserve_paths=True),
            "config_version": new_cfg_ver,
            "env_overrides": _active_env_overrides(),
            "budget": budget.to_dict(),
            "reload_impact": {
                "hot_reloaded": hot_reloaded,
                "will_apply_on_start": will_apply_on_start,
                "notes": reload_notes,
                "restart_required": restart_required,
                "reprovision_required": reprovision_required,
                "needs_daemon_restart": needs_daemon_restart,
                "daemons_to_restart": daemons_to_restart,
                "needs_worktree_provision": needs_worktree_provision,
                "missing_workers": missing_workers,
                "missing_submitters": missing_submitters,
                "bwrap_incompatible_submitters": bwrap_incompatible_submitters,
                "prompts_regenerated": prompts_regenerated,
                "affected_running_pools": affected_running_pools,
                "affected_running_overseers": affected_running_overseers,
                "removed_running_pools": removed_running_pools,
                "removed_running_overseers": removed_running_overseers,
                "added_pools_to_start": added_pools_to_start,
                "added_overseers_to_start": added_overseers_to_start,
                "warnings": config_warnings,
                "backup_written": backup_written,
            },
        }

    def set_aggressiveness(
        self,
        mode: str,
        expected_config_version: str = "",
        *,
        expected_workspace: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(mode, str):
            raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")
        m = mode.strip().lower()
        if m not in AGGRESSIVENESS_PROFILES:
            raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")
        with self._lock:
            self._assert_workspace_locked(expected_workspace)
            if not self.config_path.is_file():
                raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        return self.save_settings(
            {"aggressiveness": m},
            auto_regen_prompts=True,
            expected_config_version=expected_config_version,
            force_overwrite_corrupt=False,
            expected_workspace=expected_workspace,
        )

    def cargo_scan(self, *, expected_workspace: str = "") -> dict[str, Any]:
        """Read-only workspace scan for shareable Deliver Cargo optimizations."""
        from .deliver_cargo import collect_cargo_candidates

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            ws_root = cfg.paths.root if cfg is not None else self.config_path.parent
            return collect_cargo_candidates(ws_root, cfg=cfg)

    def cargo_prepare(
        self,
        *,
        items: list[dict[str, Any]],
        title: str = "",
        notes: str = "",
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Scrub, format, and security-scan selected optimization candidates (no upload)."""
        from .deliver_cargo import prepare_cargo_bundle

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            ws_root = cfg.paths.root if cfg is not None else self.config_path.parent
            return prepare_cargo_bundle(ws_root, items, title=title, notes=notes, cfg=cfg)

    def cargo_upload(
        self,
        *,
        items: list[dict[str, Any]],
        title: str = "",
        notes: str = "",
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Re-sanitize, enforce security scan, and submit a Deliver Cargo issue to the pack repo."""
        from .deliver_cargo import upload_cargo_bundle

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            ws_root = cfg.paths.root if cfg is not None else self.config_path.parent
        res = upload_cargo_bundle(ws_root, items, title=title, notes=notes, cfg=cfg)
        self._invalidate_cargo_ready_cache(ws_root)
        return res

    def cargo_pack_status(self, *, expected_workspace: str = "") -> dict[str, Any]:
        """Return installed/loaded Cargo Pack status without network access."""
        from .cargo_pack import get_cargo_pack_status

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            ws_root = cfg.paths.root if cfg is not None else self.config_path.parent
            return get_cargo_pack_status(ws_root)

    def cargo_pack_check(self, *, ref: str = "", expected_workspace: str = "") -> dict[str, Any]:
        """Check GitHub for a newer compatible Cargo Pack without holding self._lock across HTTP."""
        from .cargo_pack import check_cargo_pack_update

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            ws_root = cfg.paths.root if cfg is not None else self.config_path.parent
        return check_cargo_pack_update(ws_root, ref=ref)

    def cargo_pack_load(
        self,
        *,
        ref: str = "",
        force_docs: bool = False,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Fetch and verify Cargo Pack outside self._lock, then apply atomically under self._lock."""
        from .cargo_pack import apply_verified_cargo_pack, download_and_verify_cargo_pack

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot load Cargo Pack while provisioning is running."),
                        code="provision_running",
                    )
            cfg = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            if cfg is not None and _is_provision_lock_live(cfg)[0]:
                raise ConflictError(
                    "Cannot load Cargo Pack while provisioning is running.",
                    code="provision_running",
                )
            ws_root = cfg.paths.root if cfg is not None else self.config_path.parent
            target_ws_str = str(ws_root)

        verified = download_and_verify_cargo_pack(ref=ref)
        if not verified.get("ok"):
            return verified

        with self._lock:
            self._assert_workspace_locked(expected_workspace or target_ws_str)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot apply Cargo Pack while provisioning is running."),
                        code="provision_running",
                    )
            cfg_now = (
                FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if self.config_path.is_file()
                else None
            )
            if cfg_now is not None and _is_provision_lock_live(cfg_now)[0]:
                raise ConflictError(
                    "Cannot apply Cargo Pack while provisioning is running.",
                    code="provision_running",
                )
            ws_now = cfg_now.paths.root if cfg_now is not None else self.config_path.parent
            res = apply_verified_cargo_pack(ws_now, verified, force_docs=bool(force_docs))
        self._invalidate_cargo_ready_cache(ws_now)
        return res

    def get_armada_topology(self, *, expected_workspace: str = "") -> dict[str, Any]:
        """Return full Armada topology, active claims, desk leases, quota groups, and wave summary."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
        snap = self._read_armada_snapshot(cfg, include_details=True)
        return {
            "ok": True,
            "active": snap["active"],
            "role": snap["role"],
            "node_id": snap["node_id"],
            "nodes": snap["nodes"],
            "active_claims": snap["active_claims"],
            "desk_leases": snap["desk_leases"],
            "quota_groups": snap["quota_groups"],
            "waves_summary": snap["waves_summary"],
            "sync_seq": snap["sync_seq"],
        }

    def armada_add_node(
        self,
        node_id: str,
        role: str = "solver_host",
        scopes: list[str] | None = None,
        ttl_sec: int = 900,
        *,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Issue a one-time Armada join code for a node and return an enrollment command."""
        from .armada.auth import ArmadaAuthManager
        from .armada.contracts import VALID_NODE_SCOPES
        from .armada.store import ArmadaStore

        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, int):
            raise ValueError("ttl_sec must be an integer between 60 and 86400.")
        ttl = int(ttl_sec)
        if ttl < 60 or ttl > 86400:
            raise ValueError("ttl_sec must be between 60 and 86400.")
        norm_role = str(role or "").strip().lower()
        if scopes is None:
            if norm_role in VALID_NODE_SCOPES:
                eff_scopes = [norm_role]
            elif norm_role == "virtual_plugin":
                eff_scopes = ["compute_node"]
            else:
                eff_scopes = []
        else:
            if not isinstance(scopes, (list, tuple)) or any(not isinstance(s, str) for s in scopes):
                raise ValueError("scopes must be a list of strings.")
            eff_scopes = list(scopes)

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            db_path = cfg.paths.armada_db_file
            if is_link_or_junction(db_path) or is_link_or_junction(db_path.parent):
                raise ValueError(f"Refusing symlink/junction Armada database path: {db_path}")
            with ArmadaStore(db_path) as store:
                issued = ArmadaAuthManager(store).create_join_code(
                    node_id=node_id,
                    role=norm_role,
                    scopes=eff_scopes,
                    ttl_sec=ttl,
                    created_by="gui",
                )
            return {
                "ok": True,
                "experimental": True,
                "code": issued["code"],
                "node_id": issued["node_id"],
                "role": issued["role"],
                "scopes": issued["scopes"],
                "expires_at": issued["expires_at"],
                "enroll_note": "Armada multi-node enrollment is experimental; pass the one-time join code via stdin/environment rather than shell arguments.",
            }

    def armada_revoke_node(
        self,
        node_id: str,
        reason: str = "",
        *,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Revoke an Armada node, clear its token hash, and release its active claims/leases."""
        from .armada.auth import ArmadaAuthManager
        from .armada.contracts import NotFoundError, validate_node_id
        from .armada.store import ArmadaStore

        nid = validate_node_id(node_id)
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            db_path = cfg.paths.armada_db_file
            if is_link_or_junction(db_path.parent) or is_link_or_junction(db_path) or not db_path.is_file():
                raise NotFoundError(f"Unknown node {nid!r}.")
            with ArmadaStore(db_path) as store:
                res = ArmadaAuthManager(store).revoke_node(nid, reason=reason)
        return {
            "ok": True,
            "node_id": res["node_id"],
            "revoked_at": res["revoked_at"],
            "released_claims": res["released_claims"],
        }

    def armada_drain_node(
        self,
        node_id: str,
        draining: bool = True,
        *,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Toggle an Armada node between `draining` and `online`."""
        from .armada.auth import ArmadaAuthManager
        from .armada.contracts import NotFoundError, validate_node_id
        from .armada.store import ArmadaStore

        if not isinstance(draining, bool):
            raise ValueError("draining must be a boolean.")
        nid = validate_node_id(node_id)
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            db_path = cfg.paths.armada_db_file
            if is_link_or_junction(db_path.parent) or is_link_or_junction(db_path) or not db_path.is_file():
                raise NotFoundError(f"Unknown node {nid!r}.")
            with ArmadaStore(db_path) as store:
                res = ArmadaAuthManager(store).set_node_draining(nid, draining=draining)
        return {
            "ok": True,
            "node_id": res["node_id"],
            "state": res["state"],
        }

    def armada_list_findings(
        self,
        root_id: str = "",
        state: str = "",
        limit: int = 200,
        *,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """List Armada findings filtered optionally by `root_id` and `state`."""
        from .armada.findings import FindingsLedger
        from .armada.store import ArmadaStore

        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer between 1 and 1000.")
        safe_limit = max(1, min(1000, limit))
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            db_path = cfg.paths.armada_db_file
            if is_link_or_junction(db_path.parent) or is_link_or_junction(db_path) or not db_path.is_file():
                return {"ok": True, "findings": []}
            with ArmadaStore(db_path, read_only=True) as store:
                findings = FindingsLedger(store).list_findings(
                    root_id=root_id,
                    state=state,
                    limit=safe_limit,
                )
        return {"ok": True, "findings": findings}

    def armada_list_waves(
        self,
        root_id: str = "",
        stage: str = "",
        *,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """List Armada wave batches filtered optionally by `root_id` and `stage`."""
        from .armada.store import ArmadaStore
        from .armada.waves import WaveMergeWatcher

        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            db_path = cfg.paths.armada_db_file
            if is_link_or_junction(db_path.parent) or is_link_or_junction(db_path) or not db_path.is_file():
                return {"ok": True, "waves": []}
            with ArmadaStore(db_path, read_only=True) as store:
                waves = WaveMergeWatcher(store).list_waves(root_id=root_id, stage=stage)
        return {"ok": True, "waves": waves}

    def get_solver_graph_index(self, *, expected_workspace: str = "") -> dict[str, Any]:
        """Return the worked-problem index for the Solver Graph view."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            if not cfg.config_path.is_file():
                return {
                    "ok": True,
                    "generated_epoch": time.time(),
                    "github_handle": "",
                    "total_problems": 0,
                    "categories": [],
                    "problems": [],
                }
        from . import solver_graph

        return solver_graph.build_worked_problem_index(cfg)

    def get_solver_graph_problem(
        self,
        root_id: str,
        *,
        refresh: bool = False,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Return the subproblem tree and status graph for a single worked problem."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
        from . import solver_graph

        return solver_graph.build_problem_graph(cfg, root_id, refresh=refresh)

    def get_solver_graph_web(
        self,
        *,
        category: str = "",
        field: str = "",
        q: str = "",
        cap: int = 500,
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Return aggregated or sliced 3D star-cluster Web View data for Solver Graph."""
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            cfg = self.load_config(allow_corrupt=True)
            if not cfg.config_path.is_file():
                return {
                    "ok": True,
                    "level": "categories",
                    "generated_epoch": time.time(),
                    "catalog_loaded": False,
                    "catalog_total": 0,
                    "upstream_roots_count": 0,
                    "total_worked": 0,
                    "nodes": [],
                }
        from . import solver_web

        return solver_web.build_web_view(cfg, category=category, field=field, q=q, cap=cap)

    def cargo_pack_settings_update(
        self,
        patch: dict[str, Any],
        *,
        expected_config_version: str = "",
        expected_workspace: str = "",
    ) -> dict[str, Any]:
        """Validate, merge, and persist `cargo_pack` settings in `fleet.config.json`."""
        if not isinstance(patch, dict):
            raise ValueError("Cargo pack settings payload must be a JSON object.")
        bounds = CONFIG_FIELD_BOUNDS["cargo_pack"]
        unknown_keys = sorted(str(k) for k in patch.keys() if k not in bounds)
        if unknown_keys:
            raise ValueError(f"Unknown cargo_pack setting(s): {', '.join(unknown_keys)}.")

        clean_patch: dict[str, Any] = {}
        for key, raw in patch.items():
            spec = bounds[key]
            stype = spec["type"]
            if stype == "bool":
                if not isinstance(raw, bool):
                    raise ValueError(f"cargo_pack.{key} must be a boolean.")
                clean_patch[key] = raw
            elif stype == "int":
                if not _is_real_int(raw):
                    raise ValueError(f"cargo_pack.{key} must be an integer.")
                val = int(raw)
                lo = int(spec["min"])
                hi = int(spec["max"])
                if val < lo or val > hi:
                    raise ValueError(f"cargo_pack.{key} must be between {lo} and {hi} (got {val}).")
                clean_patch[key] = val

        exp_ver = (expected_config_version or "").strip() if isinstance(expected_config_version, str) else ""
        with self._lock:
            self._assert_workspace_locked(expected_workspace or None)
            with self._prov_lock:
                if self._is_prov_active_locked():
                    raise ConflictError(
                        self._prov_busy_message_locked("Cannot update cargo_pack settings while provisioning is running."),
                        code="provision_running",
                    )
            if not self.config_path.is_file():
                raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
            if is_link_or_junction(self.config_path) or is_link_or_junction(self.config_path.parent):
                raise ValueError(f"Refusing to overwrite symlink/junction config file: {self.config_path}")
            lock_path = self.config_path.with_name(self.config_path.name + ".lock")
            with file_lock(lock_path, timeout_sec=10.0, poll_sec=0.02) as have_lock:
                if not have_lock:
                    raise TimeoutError(f"Timed out acquiring config lock {lock_path}")
                if is_link_or_junction(self.config_path):
                    raise ValueError(f"Refusing to overwrite symlink/junction config file: {self.config_path}")
                if exp_ver:
                    cur_ver = _config_version(self.config_path)
                    if exp_ver != cur_ver:
                        raise ConflictError(
                            "Settings were modified externally or in another tab. Reload before saving.",
                            code="config_conflict",
                            extra={"config_version": cur_ver},
                        )
                if _is_provision_lock_live(FleetConfig({}, self.config_path))[0]:
                    raise ConflictError(
                        "Cannot update cargo_pack settings while provisioning is running.",
                        code="provision_running",
                    )
                cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
                if cfg.load_error:
                    raise ValueError(
                        f"Refusing to overwrite corrupt fleet.config.json: {cfg.load_error}."
                    )
                if _is_provision_lock_live(cfg)[0]:
                    raise ConflictError(
                        "Cannot update cargo_pack settings while provisioning is running.",
                        code="provision_running",
                    )
                merged = cfg.cargo_pack_config
                merged.update(clean_patch)
                cfg.data["cargo_pack"] = merged
                _backup_and_write_config_locked(cfg)
                self._invalidate_audit_swr_cache()
                new_cfg_ver = _config_version(self.config_path)
                ws_root = cfg.paths.root
        self._invalidate_cargo_ready_cache(ws_root)
        return {
            "ok": True,
            "cargo_pack": merged,
            "cargo_pack_settings": merged,
            "config_version": new_cfg_ver,
        }
