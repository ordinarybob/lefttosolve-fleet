"""HTTP-agnostic fleet control, observability, wizard, and settings service layer.

Sits directly on top of the audited `lts_fleet` engine modules (`config.py`, `resources.py`,
`setup_init.py`, `daemon_ctl.py`, `overseer.py`, `events.py`, `claims.py`, `hygiene.py`,
`backend.py`, `harnesses`) as a thin, pure-dict façade used by the local web GUI and MCP server.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .backend import BackendHealth, load_backend
from .claims import (
    block_external,
    get_active_cooldowns,
    halt_state,
    is_paused,
    read_external_blocker,
    unblock_external,
)
from .config import (
    CONFIG_SCHEMA_VERSION,
    DEFAULT_CONFIG,
    DEFAULT_POOL,
    MAX_WORKERS,
    SERVER_LEASE_CAP,
    VALID_HARNESSES,
    VALID_POOL_TIERS,
    VALID_QUOTA_POLICIES,
    FleetConfig,
    default_worker_names,
    find_config_path,
    is_reserved_worker_id,
    is_valid_github_handle,
    normalize_pools,
    normalize_worker_id,
)
from .daemon_ctl import _VALID_ONLY, daemon_status, down_fleet, restart_fleet, up_fleet
from .events import (
    FEED_EVENT_KINDS,
    _tail_lines_from_eof,
    post_inbox_message,
    read_events,
    read_inbox,
    utc_now_iso,
)
from .harnesses import (
    detect_installed_harnesses,
    pool_runtime_status,
    register_harness_mcp,
    start_pool_workers,
    stop_pool_workers,
)
from .hygiene import read_hygiene_snapshot
from .overseer import (
    pause_fleet,
    prune_merged_artifacts,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_race_check,
    run_spot_check,
    validate_config,
)
from .resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    compute_budget,
    probe_host,
    terminate_process_tree,
)
from .setup_init import (
    _write_submit_env,
    collect_doctor_report,
    detect_gh_handle,
    ensure_ssh_key,
    generate_ready_prompts,
    inspect_workspace_readiness,
    provision_workspace,
)

_MAX_PROV_LOG_LINES = 2000
_BACKEND_HEALTH_CACHE_TTL_SEC = 15.0
_HYGIENE_SNAPSHOT_FRESH_SEC = 60.0
_PROVIDER_SPEC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)
_VALID_TRANSPORTS: frozenset[str] = frozenset({"local", "ssh", "http"})
_LEGACY_CONFIG_KEYS: tuple[str, ...] = ("worker_count", "worker_names", "submitter_count")
_META_SETTINGS_KEYS: frozenset[str] = frozenset(
    {"config_version", "_auto_regen_prompts", "force_overwrite_corrupt"}
)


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


def _detect_portable_bin_dir() -> str:
    """Return the portable bundle `bin/` directory if running from an embedded bundle runtime, else `""`."""
    raw_exe = sys.executable or ""
    if not raw_exe:
        return ""
    try:
        exe = Path(raw_exe).resolve()
    except OSError:
        return ""

    candidates: list[Path] = []
    parent = exe.parent
    # Windows portable bundle: <bundle>/runtime/python.exe
    if parent.name.lower() == "runtime":
        candidates.append(parent.parent / "bin")
    # POSIX portable bundle: <bundle>/runtime/bin/python3* or <bundle>/<App>.app/Contents/Resources/runtime/bin/python3*
    if parent.name == "bin" and parent.parent.name == "runtime":
        runtime_parent = parent.parent.parent
        candidates.append(runtime_parent / "bin")
        if (
            runtime_parent.name == "Resources"
            and runtime_parent.parent.name == "Contents"
            and runtime_parent.parent.parent.name.endswith(".app")
        ):
            candidates.append(runtime_parent.parent.parent.parent / "bin")

    for bin_dir in candidates:
        try:
            if bin_dir.is_dir() and (
                (bin_dir / "lts-fleet").is_file() or (bin_dir / "lts-fleet.cmd").is_file()
            ):
                return str(bin_dir.resolve())
        except OSError:
            continue
    return ""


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
) -> float | None:
    if isinstance(val, bool):
        errors[field] = f"Must be a finite number between {lo} and {hi}."
        return None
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
    if fv < lo or fv > hi:
        errors[field] = f"Must be between {lo} and {hi}."
        return None
    return round(fv, 3)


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
) -> str | float | None:
    if isinstance(val, str) and val.strip().lower() in ("", "auto"):
        return "auto"
    return _parse_float_range(val, field, lo, hi, errors)


def _clean_path_str(val: Any, field: str, errors: dict[str, str]) -> str:
    if val is None:
        return ""
    if not isinstance(val, str):
        errors[field] = "Must be a string path."
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
        errors[field] = "Path contains invalid control characters."
        return ""
    return val.strip()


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
        for key in ("name", "harness", "model", "tier", "on_quota_hit", "node_affinity"):
            if key in item:
                val = item[key]
                if not isinstance(val, str):
                    raise ValueError(f"pools[{idx}].{key} must be a string.")
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
                    raise ValueError(f"pools[{idx}].{key} contains invalid control characters.")
                if not val.strip():
                    raise ValueError(f"pools[{idx}].{key} cannot be empty.")
    return normalize_pools(raw_pools)


def _sanitize_baseline_config(current_data: Any) -> dict[str, Any]:
    """Merge `current_data` onto schema_version 2 `DEFAULT_CONFIG`, discarding legacy or malformed fields."""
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
            except (ValueError, TypeError):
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

            for sk, sv in v.items():
                if sk not in default_sec:
                    if not _has_non_finite(sv):
                        sec_out[sk] = copy.deepcopy(sv)
                    continue
                dval = default_sec[sk]
                if isinstance(dval, bool):
                    if isinstance(sv, bool):
                        sec_out[sk] = sv
                elif dval == "auto":
                    if isinstance(sv, str) and sv.strip().lower() == "auto":
                        sec_out[sk] = "auto"
                    elif sk == "ram_reserve_gb":
                        if _is_real_num(sv):
                            try:
                                fv = float(sv)
                                if math.isfinite(fv):
                                    sec_out[sk] = fv
                            except (OverflowError, ValueError):
                                pass
                    elif _is_real_int(sv):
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
                                fv = float(nv)
                                if math.isfinite(fv):
                                    merged_nested[nk] = fv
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
    except (ValueError, TypeError):
        out["pools"] = normalize_pools(None)
    sub_n = out["submission"].get("submitters", 1)
    if not _is_real_int(sub_n) or not (1 <= sub_n <= 4):
        out["submission"]["submitters"] = 1
    out["schema_version"] = CONFIG_SCHEMA_VERSION
    return out


def validate_settings_payload(
    payload: dict[str, Any],
    current_data: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate and normalize a schema_version 2 Settings payload against `fleet.config.json` rules."""
    errors: dict[str, str] = {}
    out = _sanitize_baseline_config(current_data)
    if not isinstance(payload, dict):
        return out, {"_root": "Settings payload must be a JSON object."}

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

    # Worker pools (schema_version 2)
    if "pools" in payload:
        try:
            out["pools"] = _validate_pools_input(payload.get("pools"))
        except (ValueError, TypeError) as exc:
            errors["pools"] = str(exc)

    # Resources (CompileSlotGate)
    if "resources" in payload:
        res_in = payload.get("resources")
        if not isinstance(res_in, dict):
            errors["resources"] = "Must be a JSON object."
        else:
            res_out = out["resources"]
            if "max_concurrent_compiles" in res_in:
                v = _parse_auto_or_int(
                    res_in["max_concurrent_compiles"], "resources.max_concurrent_compiles", 1, 64, errors
                )
                if v is not None:
                    res_out["max_concurrent_compiles"] = v
            if "lean_threads" in res_in:
                v = _parse_auto_or_int(res_in["lean_threads"], "resources.lean_threads", 1, 32, errors)
                if v is not None:
                    res_out["lean_threads"] = v
            if "lean_memory_mb" in res_in:
                v = _parse_auto_or_int(res_in["lean_memory_mb"], "resources.lean_memory_mb", 2048, 131072, errors)
                if v is not None:
                    res_out["lean_memory_mb"] = v
            if "ram_reserve_gb" in res_in:
                v = _parse_auto_or_float(res_in["ram_reserve_gb"], "resources.ram_reserve_gb", 1.0, 512.0, errors)
                if v is not None:
                    res_out["ram_reserve_gb"] = v
            if "compile_timeout_sec" in res_in:
                v = _parse_int_range(
                    res_in["compile_timeout_sec"], "resources.compile_timeout_sec", 30, 7200, errors
                )
                if v is not None:
                    res_out["compile_timeout_sec"] = v
            if "slot_wait_timeout_sec" in res_in:
                v = _parse_int_range(
                    res_in["slot_wait_timeout_sec"], "resources.slot_wait_timeout_sec", 10, 7200, errors
                )
                if v is not None:
                    res_out["slot_wait_timeout_sec"] = v
            if "poll_interval_sec" in res_in:
                v = _parse_float_range(res_in["poll_interval_sec"], "resources.poll_interval_sec", 0.2, 60.0, errors)
                if v is not None:
                    res_out["poll_interval_sec"] = v

    # Submission
    if "submission" in payload:
        sub_in = payload.get("submission")
        if not isinstance(sub_in, dict):
            errors["submission"] = "Must be a JSON object."
        else:
            sub_out = out["submission"]
            if "mode" in sub_in:
                raw_m = sub_in["mode"]
                if not isinstance(raw_m, str) or raw_m.strip().lower() not in ("site", "pr"):
                    errors["submission.mode"] = "Must be 'site' or 'pr'."
                else:
                    sub_out["mode"] = raw_m.strip().lower()
            if "submitters" in sub_in:
                v = _parse_int_range(sub_in["submitters"], "submission.submitters", 1, 4, errors)
                if v is not None:
                    sub_out["submitters"] = v
            if "flush_min_files" in sub_in:
                v = _parse_int_range(sub_in["flush_min_files"], "submission.flush_min_files", 1, 100, errors)
                if v is not None:
                    sub_out["flush_min_files"] = v
            if "flush_idle_sec" in sub_in:
                v = _parse_int_range(sub_in["flush_idle_sec"], "submission.flush_idle_sec", 5, 3600, errors)
                if v is not None:
                    sub_out["flush_idle_sec"] = v
            if "send_watchdog_sec" in sub_in:
                v = _parse_int_range(sub_in["send_watchdog_sec"], "submission.send_watchdog_sec", 30, 3600, errors)
                if v is not None:
                    sub_out["send_watchdog_sec"] = v
            if "ssh_key_path" in sub_in:
                cleaned_ssh = _clean_path_str(sub_in["ssh_key_path"], "submission.ssh_key_path", errors)
                if "submission.ssh_key_path" not in errors:
                    sub_out["ssh_key_path"] = cleaned_ssh
            if "oma_sandbox" in sub_in:
                raw_sb = sub_in["oma_sandbox"]
                if not isinstance(raw_sb, str) or raw_sb.strip().lower() not in ("auto", "on", "off"):
                    errors["submission.oma_sandbox"] = "Must be 'auto', 'on', or 'off'."
                else:
                    sub_out["oma_sandbox"] = raw_sb.strip().lower()
            if "fork_sync_enabled" in sub_in:
                fse = sub_in["fork_sync_enabled"]
                if not isinstance(fse, bool):
                    errors["submission.fork_sync_enabled"] = "Must be a boolean."
                else:
                    sub_out["fork_sync_enabled"] = fse

    # Discovery
    if "discovery" in payload:
        disc_in = payload.get("discovery")
        if not isinstance(disc_in, dict):
            errors["discovery"] = "Must be a JSON object."
        else:
            disc_out = out["discovery"]
            if "refresh_interval_sec" in disc_in:
                v = _parse_int_range(
                    disc_in["refresh_interval_sec"], "discovery.refresh_interval_sec", 30, 86400, errors
                )
                if v is not None:
                    disc_out["refresh_interval_sec"] = v
            if "max_depth" in disc_in:
                v = _parse_int_range(disc_in["max_depth"], "discovery.max_depth", 0, 10, errors)
                if v is not None:
                    disc_out["max_depth"] = v
            if "block_depth_gte" in disc_in:
                v = _parse_int_range(disc_in["block_depth_gte"], "discovery.block_depth_gte", 1, 20, errors)
                if v is not None:
                    disc_out["block_depth_gte"] = v
            if (
                "discovery.block_depth_gte" not in errors
                and "discovery.max_depth" not in errors
                and int(disc_out["block_depth_gte"]) <= int(disc_out["max_depth"])
            ):
                errors["discovery.block_depth_gte"] = "Must be strictly greater than discovery.max_depth."
            if "statement_auditor" in disc_in:
                sa = disc_in["statement_auditor"]
                if not isinstance(sa, bool):
                    errors["discovery.statement_auditor"] = "Must be a boolean."
                else:
                    disc_out["statement_auditor"] = sa

    # Hygiene daemon
    if "hygiene" in payload:
        hyg_in = payload.get("hygiene")
        if not isinstance(hyg_in, dict):
            errors["hygiene"] = "Must be a JSON object."
        else:
            hyg_out = out["hygiene"]
            for bk in (
                "enabled",
                "auto_nudge_races",
                "auto_nudge_soundness",
                "orphan_guard_enabled",
                "orphan_guard_enforce",
            ):
                if bk in hyg_in:
                    bv = hyg_in[bk]
                    if not isinstance(bv, bool):
                        errors[f"hygiene.{bk}"] = "Must be a boolean."
                    else:
                        hyg_out[bk] = bv
            for ik, (lo, hi) in (
                ("interval_sec", (10, 3600)),
                ("race_check_interval_sec", (15, 3600)),
                ("spot_check_interval_sec", (15, 3600)),
                ("max_worker_rss_mb", (1024, 262144)),
                ("scratch_prune_hours", (1, 720)),
                ("artifact_prune_hours", (1, 720)),
            ):
                if ik in hyg_in:
                    v = _parse_int_range(hyg_in[ik], f"hygiene.{ik}", lo, hi, errors)
                    if v is not None:
                        hyg_out[ik] = v

    # Overseer
    if "overseer" in payload:
        ov_in = payload.get("overseer")
        if not isinstance(ov_in, dict):
            errors["overseer"] = "Must be a JSON object."
        else:
            ov_out = out["overseer"]
            if "per_harness" in ov_in:
                if not isinstance(ov_in["per_harness"], bool):
                    errors["overseer.per_harness"] = "Must be a boolean."
                else:
                    ov_out["per_harness"] = ov_in["per_harness"]
            if "review_interval_minutes" in ov_in:
                v = _parse_int_range(
                    ov_in["review_interval_minutes"], "overseer.review_interval_minutes", 1, 1440, errors
                )
                if v is not None:
                    ov_out["review_interval_minutes"] = v
            if "north_star_metric" in ov_in:
                nsm = ov_in["north_star_metric"]
                if not isinstance(nsm, str) or not nsm.strip():
                    errors["overseer.north_star_metric"] = "Must be a non-empty string."
                else:
                    ov_out["north_star_metric"] = nsm.strip()
            if "claim_warn_minutes" in ov_in:
                v = _parse_int_range(ov_in["claim_warn_minutes"], "overseer.claim_warn_minutes", 1, 1440, errors)
                if v is not None:
                    ov_out["claim_warn_minutes"] = v
            if "claim_stale_minutes" in ov_in:
                v = _parse_int_range(ov_in["claim_stale_minutes"], "overseer.claim_stale_minutes", 5, 10080, errors)
                if v is not None:
                    ov_out["claim_stale_minutes"] = v
            if "idle_warn_minutes" in ov_in:
                v = _parse_int_range(ov_in["idle_warn_minutes"], "overseer.idle_warn_minutes", 1, 1440, errors)
                if v is not None:
                    ov_out["idle_warn_minutes"] = v
            if "max_proof_bytes" in ov_in:
                v = _parse_int_range(ov_in["max_proof_bytes"], "overseer.max_proof_bytes", 1024, 16777216, errors)
                if v is not None:
                    ov_out["max_proof_bytes"] = v
            if "ci_memory_ceiling_mb" in ov_in:
                v = _parse_int_range(
                    ov_in["ci_memory_ceiling_mb"], "overseer.ci_memory_ceiling_mb", 2048, 262144, errors
                )
                if v is not None:
                    ov_out["ci_memory_ceiling_mb"] = v
            if "backlog_warn_count" in ov_in:
                v = _parse_int_range(ov_in["backlog_warn_count"], "overseer.backlog_warn_count", 1, 1000, errors)
                if v is not None:
                    ov_out["backlog_warn_count"] = v
            if "backlog_warn_oldest_min" in ov_in:
                v = _parse_int_range(
                    ov_in["backlog_warn_oldest_min"], "overseer.backlog_warn_oldest_min", 1, 1440, errors
                )
                if v is not None:
                    ov_out["backlog_warn_oldest_min"] = v
            if "asymmetry_harvest_ratio" in ov_in:
                v = _parse_float_range(
                    ov_in["asymmetry_harvest_ratio"], "overseer.asymmetry_harvest_ratio", 1.0, 100.0, errors
                )
                if v is not None:
                    if v <= 1.0:
                        errors["overseer.asymmetry_harvest_ratio"] = "Must be strictly greater than 1.0."
                    else:
                        ov_out["asymmetry_harvest_ratio"] = v
            if "repeat_nudge_threshold" in ov_in:
                v = _parse_int_range(
                    ov_in["repeat_nudge_threshold"], "overseer.repeat_nudge_threshold", 2, 100, errors
                )
                if v is not None:
                    ov_out["repeat_nudge_threshold"] = v
            if "step_back_every_n_solves" in ov_in:
                v = _parse_int_range(
                    ov_in["step_back_every_n_solves"], "overseer.step_back_every_n_solves", 0, 10000, errors
                )
                if v is not None:
                    ov_out["step_back_every_n_solves"] = v
            if "max_meta_write_ratio" in ov_in:
                v = _parse_float_range(
                    ov_in["max_meta_write_ratio"], "overseer.max_meta_write_ratio", 0.0, 1.0, errors
                )
                if v is not None:
                    if v <= 0.0:
                        errors["overseer.max_meta_write_ratio"] = "Must be strictly greater than 0.0."
                    else:
                        ov_out["max_meta_write_ratio"] = v
            if "max_rerun_series" in ov_in:
                v = _parse_int_range(ov_in["max_rerun_series"], "overseer.max_rerun_series", 2, 100, errors)
                if v is not None:
                    ov_out["max_rerun_series"] = v
            if "transient_skip_reason_patterns" in ov_in:
                raw_pats = ov_in["transient_skip_reason_patterns"]
                if not isinstance(raw_pats, list):
                    errors["overseer.transient_skip_reason_patterns"] = "Must be a list of regex strings."
                else:
                    cleaned_pats: list[str] = []
                    for idx, pat in enumerate(raw_pats):
                        if not isinstance(pat, str) or not pat.strip():
                            errors["overseer.transient_skip_reason_patterns"] = (
                                f"Pattern #{idx + 1} must be a non-empty string."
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
                            eb_out["probe_cmd"] = pc.strip()
                        elif isinstance(pc, list) and all(isinstance(x, str) and x.strip() and "\x00" not in x for x in pc):
                            eb_out["probe_cmd"] = [x.strip() for x in pc]
                        else:
                            errors["overseer.external_blocker.probe_cmd"] = (
                                "Must be a command string or list of non-empty strings."
                            )
                    if "watch_files" in eb_in:
                        wf = eb_in["watch_files"]
                        if not isinstance(wf, list) or not all(isinstance(x, str) for x in wf):
                            errors["overseer.external_blocker.watch_files"] = "Must be a list of file path strings."
                        else:
                            eb_out["watch_files"] = [x.strip() for x in wf if x.strip()]
                    if "max_blocked_hours_before_recheck" in eb_in:
                        v = _parse_float_range(
                            eb_in["max_blocked_hours_before_recheck"],
                            "overseer.external_blocker.max_blocked_hours_before_recheck",
                            0.0,
                            720.0,
                            errors,
                        )
                        if v is not None:
                            if v <= 0.0:
                                errors["overseer.external_blocker.max_blocked_hours_before_recheck"] = (
                                    "Must be strictly greater than 0."
                                )
                            else:
                                eb_out["max_blocked_hours_before_recheck"] = v
            if (
                "overseer.claim_stale_minutes" not in errors
                and "overseer.claim_warn_minutes" not in errors
                and int(ov_out["claim_stale_minutes"]) < int(ov_out["claim_warn_minutes"])
            ):
                errors["overseer.claim_stale_minutes"] = "Must be >= overseer.claim_warn_minutes."
            if "nudge_command_argv" in ov_in:
                raw_argv = ov_in["nudge_command_argv"]
                if raw_argv is None or raw_argv == "":
                    ov_out["nudge_command_argv"] = []
                elif isinstance(raw_argv, list):
                    cleaned: list[str] = []
                    for idx, tok in enumerate(raw_argv):
                        if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
                            errors["overseer.nudge_command_argv"] = f"Argument #{idx + 1} must be a non-empty string."
                            break
                        cleaned.append(tok.strip())
                    if "overseer.nudge_command_argv" not in errors:
                        ov_out["nudge_command_argv"] = cleaned
                else:
                    errors["overseer.nudge_command_argv"] = "Must be a JSON array of command arguments (shell=False)."

    # Backend
    if "backend" in payload:
        be_in = payload.get("backend")
        if not isinstance(be_in, dict):
            errors["backend"] = "Must be a JSON object."
        else:
            be_out = out["backend"]
            if "provider" in be_in:
                raw_prov = be_in["provider"]
                if not isinstance(raw_prov, str) or not raw_prov.strip():
                    errors["backend.provider"] = (
                        "Must be 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
                    )
                else:
                    prov = raw_prov.strip()
                    if prov.lower() in ("local", "ssh", "http", "hybrid"):
                        be_out["provider"] = prov.lower()
                    elif _PROVIDER_SPEC_RE.fullmatch(prov):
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
                        norm_node = copy.deepcopy(node)
                        norm_node["id"] = nid
                        norm_node["transport"] = tr
                        if "tags" in node:
                            tags = node["tags"]
                            if not isinstance(tags, list) or any(
                                not isinstance(t, str) or not t.strip() for t in tags
                            ):
                                errors["backend.nodes"] = (
                                    f"backend.nodes[{idx}].tags must be a list of non-empty strings."
                                )
                                break
                            norm_node["tags"] = [t.strip() for t in tags]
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
                    be_out["options"] = copy.deepcopy(opts)

    # Tool paths
    if "tools" in payload:
        tools_in = payload.get("tools")
        if not isinstance(tools_in, dict):
            errors["tools"] = "Must be a JSON object."
        else:
            tools_out = out["tools"]
            for key in ("elan_home", "git_bin", "gh_bin", "curl_bin", "bash_bin"):
                if key in tools_in:
                    fkey = f"tools.{key}"
                    val = _clean_path_str(tools_in[key], fkey, errors)
                    if fkey not in errors:
                        if not val and key in ("git_bin", "gh_bin", "curl_bin"):
                            val = str(DEFAULT_CONFIG["tools"][key])
                        tools_out[key] = val

    out["schema_version"] = CONFIG_SCHEMA_VERSION
    for legacy_key in _LEGACY_CONFIG_KEYS:
        out.pop(legacy_key, None)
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


def _empty_prov_job() -> dict[str, Any]:
    return {
        "id": "",
        "status": "idle",  # idle | running | done | error
        "started_at": "",
        "finished_at": "",
        "workspace_root": "",
        "total_lines": 0,
        "logs": [],
        "error": "",
        "result": None,
    }


def _normalize_backend_health(val: Any, *, backend_name: str, elapsed_ms: float) -> dict[str, Any]:
    """Normalize a backend `health_check()` return value into `BackendHealth.to_dict()` schema."""
    if isinstance(val, BackendHealth):
        return val.to_dict()
    if hasattr(val, "to_dict") and callable(val.to_dict):
        try:
            d = val.to_dict()
            if isinstance(d, dict):
                return {
                    "ok": bool(d.get("ok", True)),
                    "backend_name": str(d.get("backend_name") or backend_name),
                    "message": str(d.get("message") or ""),
                    "latency_ms": round(float(d.get("latency_ms", elapsed_ms)), 1),
                    "total_slots": int(d.get("total_slots", 0) or 0),
                    "free_slots": int(d.get("free_slots", 0) or 0),
                    "nodes": list(d.get("nodes") or []) if isinstance(d.get("nodes"), list) else [],
                }
        except Exception:
            pass
    if isinstance(val, dict):
        return {
            "ok": bool(val.get("ok", True)),
            "backend_name": str(val.get("backend_name") or backend_name),
            "message": str(val.get("message") or ""),
            "latency_ms": round(float(val.get("latency_ms", elapsed_ms)), 1),
            "total_slots": int(val.get("total_slots", 0) or 0),
            "free_slots": int(val.get("free_slots", 0) or 0),
            "nodes": list(val.get("nodes") or []) if isinstance(val.get("nodes"), list) else [],
        }
    return BackendHealth(
        ok=bool(val),
        backend_name=backend_name,
        message="healthy" if val else "unhealthy",
        latency_ms=elapsed_ms,
    ).to_dict()


def _probe_backend_health_bounded(cfg: FleetConfig, *, timeout_sec: float = 2.0) -> dict[str, Any]:
    """Run `load_backend(cfg).health_check()` safely with a bounded timeout."""
    t0 = time.monotonic()
    bcfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
    provider = str(bcfg.get("provider") or "local").strip() or "local"
    is_local = provider.lower() == "local"

    try:
        backend = load_backend(cfg)
    except Exception as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return BackendHealth(
            ok=False,
            backend_name=provider,
            message=f"Failed to load backend '{provider}': {type(exc).__name__}: {exc}",
            latency_ms=elapsed_ms,
        ).to_dict()

    be_name = str(getattr(backend, "name", provider) or provider)
    hc_fn = getattr(backend, "health_check", None)
    if not callable(hc_fn):
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return BackendHealth(
            ok=True,
            backend_name=be_name,
            message=f"{be_name} ready",
            latency_ms=elapsed_ms,
        ).to_dict()

    if is_local:
        try:
            res = hc_fn()
            return _normalize_backend_health(res, backend_name=be_name, elapsed_ms=(time.monotonic() - t0) * 1000.0)
        except Exception as exc:
            return BackendHealth(
                ok=False,
                backend_name=be_name,
                message=f"health_check() failed ({type(exc).__name__}: {exc})",
                latency_ms=(time.monotonic() - t0) * 1000.0,
            ).to_dict()

    result_box: dict[str, Any] = {}

    def _run_probe() -> None:
        try:
            result_box["value"] = hc_fn()
        except Exception as exc:
            result_box["error"] = exc

    th = threading.Thread(target=_run_probe, name="lts-backend-health", daemon=True)
    th.start()
    th.join(timeout=max(0.1, float(timeout_sec)))
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    if th.is_alive():
        out = BackendHealth(
            ok=False,
            backend_name=be_name,
            message=f"health_check() timed out after {timeout_sec:.1f}s",
            latency_ms=elapsed_ms,
        ).to_dict()
        out["timed_out"] = True
        return out
    if "error" in result_box:
        err = result_box["error"]
        return BackendHealth(
            ok=False,
            backend_name=be_name,
            message=f"health_check() failed ({type(err).__name__}: {err})",
            latency_ms=elapsed_ms,
        ).to_dict()
    return _normalize_backend_health(result_box.get("value"), backend_name=be_name, elapsed_ms=elapsed_ms)


class FleetService:
    """Thread-safe service exposing audited `lts_fleet` engine operations for GUI & automation."""

    def __init__(self, config_path: str | Path | None = None, start_dir: Path | None = None):
        self._lock = threading.RLock()
        self.config_path = find_config_path(config_path, start_dir=start_dir)
        self._prov_lock = threading.Lock()
        self._prov_cancel = threading.Event()
        self._prov_proc: subprocess.Popen[Any] | None = None
        self._prov_thread: threading.Thread | None = None
        self._prov_job: dict[str, Any] = _empty_prov_job()
        self._doctor_lock = threading.Lock()
        self._doctor_inflight: dict[str, dict[str, Any]] = {}
        self._backend_health_lock = threading.Lock()
        self._backend_health_cache: tuple[str, float, dict[str, Any]] | None = None

    def _invalidate_backend_health_cache(self) -> None:
        with self._backend_health_lock:
            self._backend_health_cache = None

    def load_config(self, *, allow_corrupt: bool = False) -> FleetConfig:
        with self._lock:
            return FleetConfig.load(explicit_path=self.config_path, allow_corrupt=allow_corrupt)

    def active_workspace_root(self) -> Path:
        return self.load_config(allow_corrupt=True).paths.root

    def assert_workspace(self, expected_workspace: str) -> None:
        """Verify `expected_workspace` matches the active workspace root, raising `ConflictError` on mismatch."""
        if expected_workspace is None:
            return
        errs: dict[str, str] = {}
        raw = _clean_path_str(expected_workspace, "workspace", errs)
        if errs:
            raise ValueError(errs["workspace"])
        if not raw:
            return
        exp_path = Path(raw).expanduser().resolve()
        active = self.active_workspace_root()
        if os.path.normcase(str(exp_path)) != os.path.normcase(str(active)):
            raise ConflictError(
                "Workspace changed in another tab; refresh to sync.",
                code="workspace_mismatch",
                extra={"active_workspace": str(active), "workspace_root": str(active)},
            )

    def _bootstrap_from_cfg(self, cfg: FleetConfig) -> dict[str, Any]:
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
            "portable_bin_dir": _detect_portable_bin_dir(),
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "pools": copy.deepcopy(cfg.pools),
            "active_harnesses": cfg.active_harnesses(),
            "worker_count": cfg.worker_count,
            "submitter_count": cfg.submitter_count,
            "blocked_external": read_external_blocker(cfg),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
        }

    def switch_workspace(self, workspace_dir: str, *, create_dir: bool = False) -> dict[str, Any]:
        errs: dict[str, str] = {}
        raw = _clean_path_str(workspace_dir, "workspace_dir", errs)
        if errs:
            raise ValueError(errs["workspace_dir"])
        if not raw:
            raise ValueError("Workspace path cannot be empty.")

        target = Path(raw).expanduser().resolve()

        with self._lock:
            with self._prov_lock:
                if self._prov_job["status"] == "running":
                    raise ConflictError(
                        "Cannot switch workspace while a provisioning job is running.",
                        code="provision_running",
                    )

            # Check if target names fleet.config.json BEFORE mkdir() so we never create a folder named fleet.config.json/
            if target.name == "fleet.config.json":
                if target.is_dir():
                    raise ValueError(f"Expected a config file, got directory: {target}")
                ws_dir = target.parent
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

            # Validate target config load BEFORE mutating self.config_path
            cfg = FleetConfig.load(explicit_path=cfg_p, allow_corrupt=True)

            with self._prov_lock:
                if self._prov_job["status"] == "running":
                    raise ConflictError(
                        "Cannot switch workspace while a provisioning job is running.",
                        code="provision_running",
                    )
                self._prov_job = _empty_prov_job()

            self.config_path = cfg_p
            self._invalidate_backend_health_cache()
            return self._bootstrap_from_cfg(cfg)

    def get_bootstrap(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config(allow_corrupt=True)
            return self._bootstrap_from_cfg(cfg)

    def get_backend_health(self, *, force: bool = False, timeout_sec: float = 2.0) -> dict[str, Any]:
        """Run a bounded, exception-safe backend health check (caches remote backends for 15s)."""
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0.0:
            raise ValueError("timeout_sec must be a finite positive number.")

        cfg = self.load_config(allow_corrupt=True)
        bcfg = cfg.data.get("backend") if isinstance(cfg.data.get("backend"), dict) else {}
        provider = str(bcfg.get("provider") or "local").strip().lower()
        is_local = provider in ("", "local")

        if is_local:
            return _probe_backend_health_bounded(cfg, timeout_sec=tsec)

        cache_key = (
            f"{cfg.config_path}|{_config_version(cfg.config_path)}|"
            f"{json.dumps(bcfg, sort_keys=True, default=str)}"
        )
        if not force:
            with self._backend_health_lock:
                cached = self._backend_health_cache
                if cached is not None:
                    c_key, c_ts, c_val = cached
                    if c_key == cache_key and (time.monotonic() - c_ts) < _BACKEND_HEALTH_CACHE_TTL_SEC:
                        return copy.deepcopy(c_val)

        result = _probe_backend_health_bounded(cfg, timeout_sec=tsec)
        with self._backend_health_lock:
            self._backend_health_cache = (cache_key, time.monotonic(), copy.deepcopy(result))
        return result

    def get_harnesses(self) -> dict[str, Any]:
        """Read-only Tier-1 harness detection and active fleet harness list."""
        cfg = self.load_config(allow_corrupt=True)
        return {
            "harnesses": detect_installed_harnesses(cfg),
            "active_harnesses": cfg.active_harnesses(),
        }

    def register_harness(
        self,
        harness: str,
        *,
        scope: str = "workspace",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Register the `lefttosolve-fleet` MCP server for a validated Tier-1 harness."""
        if not isinstance(harness, str) or not harness.strip():
            raise ValueError("Harness name is required.")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("Scope must be 'workspace' or 'user'.")
        cfg = self.load_config(allow_corrupt=False)
        return register_harness_mcp(cfg, harness.strip().lower(), scope=scope.strip().lower(), dry_run=bool(dry_run))

    def get_pools_status(self, *, pool_name: str = "") -> dict[str, Any]:
        """Strictly read-only runtime status for configured worker pools."""
        cfg = self.load_config(allow_corrupt=True)
        return pool_runtime_status(cfg, pool_name=pool_name)

    def start_pool(self, pool_name: str, *, dry_run: bool = False) -> dict[str, Any]:
        """Start worker sessions for a configured pool (or return MCP launch bundles for IDE pools)."""
        if not isinstance(pool_name, str) or not pool_name.strip():
            raise ValueError("Pool name is required.")
        cfg = self.load_config(allow_corrupt=False)
        return start_pool_workers(cfg, pool_name.strip().lower(), dry_run=bool(dry_run))

    def stop_pool(self, pool_name: str = "", *, timeout_sec: float = 10.0) -> dict[str, Any]:
        """Stop verified CLI worker sessions for one pool (or all pools when empty)."""
        if not isinstance(pool_name, str):
            raise ValueError("Pool name must be a string.")
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0.0:
            raise ValueError("timeout_sec must be a finite positive number.")
        cfg = self.load_config(allow_corrupt=True)
        return stop_pool_workers(cfg, pool_name.strip().lower(), timeout_sec=tsec)

    def block_external_state(self, reason: str) -> dict[str, Any]:
        """Write `claims/BLOCKED_EXTERNAL.flag` with a 1-line external blocker summary."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Blocker reason cannot be empty.")
        cfg = self.load_config(allow_corrupt=False)
        flag = block_external(cfg, reason.strip())
        summary = read_external_blocker(cfg)
        return {
            "ok": True,
            "blocked_external": summary,
            "flag": flag.name,
            "flag_path": str(flag),
        }

    def unblock_external_state(self) -> dict[str, Any]:
        """Remove `claims/BLOCKED_EXTERNAL.flag` if present."""
        cfg = self.load_config(allow_corrupt=False)
        removed = unblock_external(cfg)
        return {
            "ok": True,
            "removed": bool(removed),
            "blocked_external": read_external_blocker(cfg),
        }

    def get_overview(self, *, window_minutes: int = 20) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        has_config = cfg.config_path.is_file()
        initialized = _workspace_is_initialized(cfg)
        cfg_ver = _config_version(cfg.config_path)

        if isinstance(window_minutes, bool):
            raise ValueError("window_minutes must be an integer.")
        win = max(1, min(1440, int(window_minutes)))

        snap = probe_host()
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))

        # Inspect hygiene snapshot strictly read-only; reuse if < 60s old and matching window_minutes
        now_ep = time.time()
        snap_any = read_hygiene_snapshot(cfg, max_age_sec=86400.0 * 365.0)
        snapshot_age_sec: float | None = None
        if isinstance(snap_any, dict):
            raw_ts = snap_any.get("ts_epoch")
            if raw_ts is None and isinstance(snap_any.get("hygiene"), dict):
                raw_ts = snap_any["hygiene"].get("ts_epoch")
            if _is_real_num(raw_ts) and math.isfinite(float(raw_ts)) and float(raw_ts) <= now_ep + 60.0:
                snapshot_age_sec = round(max(0.0, now_ep - float(raw_ts)), 1)

        used_snapshot = False
        audit: dict[str, Any] | None = None
        if (
            isinstance(snap_any, dict)
            and snapshot_age_sec is not None
            and snapshot_age_sec < _HYGIENE_SNAPSHOT_FRESH_SEC
            and "workers" in snap_any
            and "fleet_flags" in snap_any
            and int(snap_any.get("window_minutes", 20) or 20) == win
        ):
            audit = copy.deepcopy(snap_any)
            audit.pop("hygiene", None)
            audit["from_snapshot"] = True
            audit["snapshot_age_sec"] = snapshot_age_sec
            # Refresh lightweight live halt/pause/daemon status directly from disk (read-only)
            live_halt = halt_state(cfg)
            live_ext = read_external_blocker(cfg)
            audit["halt"] = live_halt
            audit["blocked_external"] = live_ext
            audit["paused"] = is_paused(cfg)
            audit["paused_flag"] = (
                "PROJECT_PAUSED.flag"
                if cfg.paths.project_paused_flag.is_file()
                else ("PAUSED.flag" if cfg.paths.paused_flag.is_file() else "")
            )
            audit["daemons"] = daemon_status(cfg)
            used_snapshot = True

        if audit is None:
            audit = run_audit(cfg, window_minutes=win, host=snap, read_only=True)

        gate_snap = audit.pop("compile_gate_snapshot", None)
        if not isinstance(gate_snap, dict):
            gate_snap = _read_compile_gate_snapshot(cfg, budget)
        else:
            gate_snap = copy.deepcopy(gate_snap)

        if audit.get("backend") != "local":
            host_info = audit.get("host") if isinstance(audit.get("host"), dict) else {}
            if _is_real_int(host_info.get("compile_slots_active")):
                gate_snap["active_count"] = int(host_info["compile_slots_active"])
            if _is_real_int(host_info.get("compile_slots_max")):
                gate_snap["max_slots"] = int(host_info["compile_slots_max"])
            gate_snap["source"] = "remote"
        else:
            gate_snap["source"] = "local"

        if has_config or cfg.paths.claims_dir.is_dir():
            raw_events = read_events(cfg, max_lines=160)
            feed = [e for e in raw_events if e.get("kind") in FEED_EVENT_KINDS][-40:]
            feed.reverse()
            recent_results = _tail_lines_from_eof(cfg.paths.handoff_results, max_lines=25)
            recent_results.reverse()
        else:
            feed = []
            recent_results = []

        # Enrich configured pools with runtime status & active cooldown counts (strictly read-only)
        rt_status = pool_runtime_status(cfg)
        rt_by_name = {
            str(p.get("name") or "").strip().lower(): p
            for p in (rt_status.get("pools") or [])
            if isinstance(p, dict)
        }
        cooldowns = get_active_cooldowns(cfg, prune_expired=False)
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
                    "configured_workers": len(w_names),
                    "running_count": int(rt.get("running_count", 0) or 0),
                    "cooling_down": bool(pool_cd) or bool(rt.get("cooling_down", False)),
                    "cooldown": pool_cd,
                    "active_cooldown_count": len(cooling_workers),
                    "cooling_workers": cooling_workers,
                    "runtime_workers": list(rt.get("workers") or []),
                }
            )
            enriched_pools.append(enriched)

        # Hygiene daemon status summary
        daemons_dict = audit.get("daemons") if isinstance(audit.get("daemons"), dict) else daemon_status(cfg)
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
            if snapshot_age_sec is not None and snapshot_age_sec <= max(120.0, hyg_interval * 3.0):
                hyg_status = "healthy"
            elif snapshot_age_sec is not None:
                hyg_status = "stale"
            else:
                hyg_status = "starting"
        else:
            hyg_status = "stopped"

        backend_health = self.get_backend_health(timeout_sec=2.0)

        ready_dir = cfg.paths.ready_prompts_dir
        overseer_ready = (ready_dir / "overseer.md").is_file()
        solver_ready_count = len(list(ready_dir.glob("solver-*.md"))) if ready_dir.is_dir() else 0
        overseer_harness_count = len(list(ready_dir.glob("overseer-*.md"))) if ready_dir.is_dir() else 0
        sub_cfg = cfg.data.get("submission") if isinstance(cfg.data.get("submission"), dict) else {}
        halt_info = audit.get("halt") if isinstance(audit.get("halt"), dict) else halt_state(cfg)
        blocked_ext = audit.get("blocked_external")
        if blocked_ext is None:
            blocked_ext = read_external_blocker(cfg)

        return {
            "ts": utc_now_iso(),
            "version": __version__,
            "workspace_root": str(cfg.paths.root),
            "active_workspace": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "config_version": cfg_ver,
            "has_config": has_config,
            "initialized": initialized,
            "load_error": cfg.load_error,
            "config_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "portable_bin_dir": _detect_portable_bin_dir(),
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "submission_mode": str(sub_cfg.get("mode", "site")),
            "paused": audit.get("paused"),
            "paused_flag": str(audit.get("paused_flag") or ""),
            "project_paused": bool(halt_info.get("project_paused", cfg.paths.project_paused_flag.is_file())),
            "blocked_external": blocked_ext,
            "verified_solves_per_hour": audit.get("verified_solves_per_hour", {}),
            "pools": enriched_pools,
            "backend_health": backend_health,
            "hygiene": {
                "enabled": hyg_enabled,
                "running": hyg_running,
                "snapshot_age_sec": snapshot_age_sec,
                "status": hyg_status,
                "used_snapshot": used_snapshot,
            },
            "rescue_count": int(audit.get("rescue_count", 0) or 0),
            "systematization": audit.get("systematization", {}),
            "host": audit.get("host", {}),
            "daemons": daemons_dict,
            "audit": audit,
            "budget": budget.to_dict(),
            "compile_gate": gate_snap,
            "profiles": _profile_comparison(snap),
            "feed": feed,
            "recent_results": recent_results,
            "prompts_status": {
                "ready_dir": str(ready_dir),
                "overseer_ready": overseer_ready,
                "overseer_harness_count": overseer_harness_count,
                "solver_count": solver_ready_count,
            },
        }

    def get_daemon_log(self, name: str, *, max_lines: int = 120) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        safe_name = normalize_worker_id(name, allow_empty=False)
        pool_log_names = {
            f"pool_{str(p.get('name') or 'default').strip().lower()}_{w}"
            for p in cfg.pools
            for w in (p.get("worker_names") or [])
        }
        allowed = {"refresher", "hygiene", *cfg.submitter_names, *pool_log_names}
        if safe_name not in allowed and not safe_name.startswith("submitter"):
            raise ValueError(f"Unknown daemon '{name}'.")
        if isinstance(max_lines, bool):
            raise ValueError("max_lines must be an integer.")
        limit = max(10, min(500, int(max_lines)))
        log_path = cfg.paths.daemon_logs_dir / f"{safe_name}.log"
        lines: list[str] = []
        if log_path.is_file() and not log_path.is_symlink():
            try:
                with log_path.open("rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    start_pos = max(0, size - 32768)
                    fh.seek(start_pos, os.SEEK_SET)
                    chunk = fh.read(32768)
                snippet = chunk.decode("utf-8", errors="replace")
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

    def start_daemons(self, *, only: str = "all") -> dict[str, Any]:
        scope = _validate_daemon_only(only)
        cfg = self.load_config(allow_corrupt=False)
        if not cfg.config_path.is_file():
            raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        return up_fleet(cfg, only=scope)

    def stop_daemons(self, *, only: str = "all", timeout_sec: float = 5.0) -> dict[str, Any]:
        scope = _validate_daemon_only(only)
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0:
            raise ValueError("timeout_sec must be a finite positive number.")
        cfg = self.load_config(allow_corrupt=True)
        return down_fleet(cfg, only=scope, timeout_sec=tsec)

    def restart_daemons(self, *, only: str = "all") -> dict[str, Any]:
        scope = _validate_daemon_only(only)
        cfg = self.load_config(allow_corrupt=False)
        if not cfg.config_path.is_file():
            raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        return restart_fleet(cfg, only=scope, timeout_sec=5.0)

    def pause(self, *, reason: str = "owner_pause", project_wide: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        flag = pause_fleet(cfg, reason=(reason or "owner_pause").strip(), project_wide=bool(project_wide))
        return {"ok": True, "paused": flag.name, "flag_path": str(flag)}

    def resume(self, *, project_wide: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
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

    def send_nudge(self, worker: str, message: str, *, severity: str = "warn") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        w = normalize_worker_id(worker, allow_empty=False)
        if w not in cfg.worker_names:
            raise ValueError(f"Unknown worker '{w}' (configured: {', '.join(cfg.worker_names)}).")
        msg = (message or "").strip()
        if not msg:
            raise ValueError("Nudge message cannot be empty.")
        sev = (severity or "warn").strip().lower()
        if sev not in ("info", "warn", "urgent"):
            raise ValueError("Severity must be 'info', 'warn', or 'urgent'.")
        return post_inbox_message(cfg, w, msg, severity=sev)

    def get_worker_inbox(self, worker: str, *, unread_only: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        w = normalize_worker_id(worker, allow_empty=False)
        return {"worker": w, "messages": read_inbox(cfg, w, unread_only=bool(unread_only))}

    def prune_scratch_files(
        self,
        *,
        older_than_hours: float = 24.0,
        dry_run: bool = False,
        worker: str = "",
    ) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        target_w = ""
        if worker:
            target_w = normalize_worker_id(worker, allow_empty=False)
            if target_w not in cfg.worker_names:
                raise ValueError(f"Unknown worker '{target_w}'.")
        return prune_scratch(cfg, older_than_hours=older_than_hours, dry_run=bool(dry_run), worker=target_w)

    def prune_staged_artifacts(self, *, older_than_hours: float = 48.0, dry_run: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        return prune_merged_artifacts(cfg, older_than_hours=older_than_hours, dry_run=bool(dry_run))

    def _run_doctor_uncached(self) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        snap = probe_host()
        report = collect_doctor_report(cfg, host=snap)
        gh_check_err = any(
            c.get("id") == "gh" and c.get("status") == "err"
            for c in report.get("checks", [])
        )
        detected_handle = cfg.github_handle or ("" if gh_check_err else detect_gh_handle(cfg))
        default_key = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"
        ssh_info = ensure_ssh_key(cfg, detected_handle, create=False)
        sub_cfg = cfg.data.get("submission") if isinstance(cfg.data.get("submission"), dict) else {}
        return {
            **report,
            "workspace_root": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "load_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "portable_bin_dir": _detect_portable_bin_dir(),
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "pools": copy.deepcopy(cfg.pools),
            "active_harnesses": cfg.active_harnesses(),
            "worker_count": cfg.worker_count,
            "worker_names": list(cfg.worker_names),
            "submitter_count": cfg.submitter_count,
            "submission_mode": str(sub_cfg.get("mode", "site")),
            "ssh_key_path": str(sub_cfg.get("ssh_key_path") or ""),
            "detected_gh_handle": detected_handle,
            "default_ssh_key_path": str(default_key),
            "ssh_key_info": ssh_info,
            "profiles": _profile_comparison(snap),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
        }

    def get_doctor(self) -> dict[str, Any]:
        """Run doctor diagnostics with singleflight coalescing across concurrent requests."""
        with self._lock:
            cfg_key = str(self.config_path)

        with self._doctor_lock:
            flight = self._doctor_inflight.get(cfg_key)
            if flight is None:
                flight = {"event": threading.Event(), "result": None, "error": None}
                self._doctor_inflight[cfg_key] = flight
                is_leader = True
            else:
                is_leader = False

        if not is_leader:
            flight["event"].wait()
            if flight["error"] is not None:
                raise flight["error"]
            return copy.deepcopy(flight["result"])

        try:
            res = self._run_doctor_uncached()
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

    def generate_ssh_key(self, *, handle: str = "", key_path: str = "") -> dict[str, Any]:
        errs: dict[str, str] = {}
        clean_kp = _clean_path_str(key_path, "ssh_key_path", errs)
        if errs:
            raise ValueError(errs["ssh_key_path"])
        if handle is not None and not isinstance(handle, str):
            raise ValueError("GitHub handle must be a string.")
        cfg = self.load_config(allow_corrupt=True)
        raw_h = (handle or "").strip()
        if raw_h and not is_valid_github_handle(raw_h):
            raise ValueError(f"Invalid GitHub handle '{raw_h}'.")
        gh = raw_h or cfg.github_handle or detect_gh_handle(cfg)
        if gh and not is_valid_github_handle(gh):
            raise ValueError(f"Invalid GitHub handle '{gh}'.")
        return ensure_ssh_key(cfg, gh, clean_kp or None, create=True)

    def start_provision_job(self, params: dict[str, Any]) -> dict[str, Any]:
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
            _parse_int_range(raw_sub_val, "submitters", 1, 4, errs)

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
            elif any(ord(ch) < 32 or ord(ch) == 127 for ch in params["model"]):
                errs["model"] = "Contains invalid control characters."
            else:
                single_model = params["model"].strip()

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

        if errs:
            raise ValueError("; ".join(f"{k}: {v}" for k, v in errs.items()))

        skip_clone = bool(params.get("skip_clone", False))
        skip_cache = bool(params.get("skip_cache", False))

        # 2. Acquire locks in fixed order (_lock -> _prov_lock); reject running job BEFORE workspace switch
        with self._lock:
            with self._prov_lock:
                if self._prov_job["status"] == "running":
                    raise ConflictError(
                        "A workspace provisioning job is already running.",
                        code="provision_running",
                    )

            cur_cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)

            # Switch workspace ONLY when ws_raw resolves to a different root (or explicit different fleet.config.json)
            need_switch = False
            target_cfg_p = self.config_path
            target_dir_to_create: Path | None = None
            if ws_raw:
                ws_target = Path(ws_raw).expanduser().resolve()
                if ws_target.name == "fleet.config.json":
                    if ws_target.is_dir():
                        raise ValueError(f"Expected a config file, got directory: {ws_target}")
                    cand_ws_dir = ws_target.parent
                    if cand_ws_dir.exists() and not cand_ws_dir.is_dir():
                        raise ValueError(f"Expected a workspace folder, got file: {cand_ws_dir}")
                    cand_cfg_p = ws_target
                    if os.path.normcase(str(cand_cfg_p)) != os.path.normcase(str(self.config_path)):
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
                    if os.path.normcase(str(cand_ws_dir)) != os.path.normcase(str(cur_cfg.paths.root)):
                        need_switch = True
                        target_cfg_p = cand_cfg_p
                        target_dir_to_create = cand_ws_dir

            # Load target baseline read-only BEFORE creating any directory or mutating self.config_path
            base_cfg = FleetConfig.load(explicit_path=target_cfg_p, allow_corrupt=True) if need_switch else cur_cfg
            base_data = _sanitize_baseline_config(base_cfg.data)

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
            s_count = (
                int(base_data["submission"].get("submitters", 1))
                if raw_sub_val is None
                else _parse_int_range(raw_sub_val, "submitters", 1, 4, val_errs)
            )

            # Resolve v2 pools from explicit `pools` or single-pool inputs
            if explicit_pools is not None:
                chosen_pools = explicit_pools
            elif (
                raw_workers_val is not None
                or explicit_wnames is not None
                or single_harness is not None
                or single_model is not None
                or single_tier is not None
            ):
                base_pool = (
                    copy.deepcopy(base_data["pools"][0])
                    if base_data.get("pools")
                    else copy.deepcopy(DEFAULT_POOL)
                )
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
                chosen_pools = normalize_pools([base_pool])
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
            validated_data, v_errs = validate_settings_payload(update_payload, base_data)
            if v_errs:
                raise ValueError("; ".join(f"{k}: {v}" for k, v in v_errs.items()))

            # 3. All validation succeeded: create target directory & update self.config_path if switching
            if need_switch:
                if target_dir_to_create is not None and not target_dir_to_create.exists():
                    target_dir_to_create.mkdir(parents=True, exist_ok=True)
                self.config_path = target_cfg_p
                self._invalidate_backend_health_cache()
                cfg = FleetConfig(validated_data, self.config_path)
            else:
                cfg = FleetConfig(validated_data, base_cfg.config_path)

            job_id = uuid.uuid4().hex[:10]
            cancel_ev = threading.Event()
            init_line = f"[wizard] Starting workspace provisioning at {cfg.paths.root}..."
            with self._prov_lock:
                if self._prov_job["status"] == "running":
                    raise ConflictError(
                        "A workspace provisioning job is already running.",
                        code="provision_running",
                    )
                self._prov_cancel = cancel_ev
                self._prov_proc = None
                self._prov_job = {
                    "id": job_id,
                    "status": "running",
                    "started_at": utc_now_iso(),
                    "finished_at": "",
                    "workspace_root": str(cfg.paths.root),
                    "total_lines": 1,
                    "logs": [init_line],
                    "error": "",
                    "result": None,
                }

            def _append(line: str) -> None:
                with self._prov_lock:
                    self._prov_job["logs"].append(str(line))
                    self._prov_job["total_lines"] += 1
                    if len(self._prov_job["logs"]) > _MAX_PROV_LOG_LINES:
                        self._prov_job["logs"] = self._prov_job["logs"][-_MAX_PROV_LOG_LINES:]

            def _proc_hook(proc: subprocess.Popen[Any] | None) -> None:
                with self._prov_lock:
                    self._prov_proc = proc

            def _runner() -> None:
                try:
                    # In 'site' mode, auto-generate SSH key if missing on disk and not skip_clone
                    key_res: dict[str, Any] | None = None
                    if sub_mode == "site" and not skip_clone and not cancel_ev.is_set():
                        resolved_ssh = cfg.resolve_ssh_key_path()
                        key_exists = False
                        if resolved_ssh is not None:
                            try:
                                key_exists = resolved_ssh.is_file() and resolved_ssh.stat().st_size > 0
                            except OSError:
                                key_exists = False
                        if not key_exists:
                            _append("[ssh] Ensuring Ed25519 SSH Authentication Key for OMA_SUBMIT=site...")
                            key_res = ensure_ssh_key(cfg, gh, ssh_key_path or None, create=True)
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
                                cfg.data["submission"]["ssh_key_path"] = ""

                    res = provision_workspace(
                        cfg,
                        skip_clone=skip_clone,
                        skip_cache=skip_cache,
                        log_cb=_append,
                        cancel_event=cancel_ev,
                        proc_hook=_proc_hook,
                    )
                    extra_warnings = list(res.get("warnings") or []) if isinstance(res, dict) else []
                    mcp_registrations: list[dict[str, Any]] = []
                    if isinstance(res, dict) and res.get("ok") and reg_harnesses and not cancel_ev.is_set():
                        for h_name in reg_harnesses:
                            try:
                                reg_out = register_harness_mcp(cfg, h_name, scope="workspace")
                                mcp_registrations.append(reg_out)
                                target_p = reg_out.get("config_path") or "(snippet)"
                                if reg_out.get("written"):
                                    _append(f"[mcp] Registered {h_name} MCP server -> {target_p}")
                                else:
                                    _append(f"[mcp] Verified {h_name} MCP config -> {target_p}")
                            except Exception as exc:
                                w_msg = f"Failed to register MCP server for {h_name}: {exc}"
                                _append(f"[warn] {w_msg}")
                                extra_warnings.append(w_msg)
                                mcp_registrations.append({"ok": False, "harness": h_name, "error": str(exc)})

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

                    self._invalidate_backend_health_cache()
                    with self._prov_lock:
                        self._prov_proc = None
                        self._prov_job["result"] = res
                        self._prov_job["finished_at"] = utc_now_iso()
                        if res.get("ok"):
                            self._prov_job["status"] = "done"
                        else:
                            self._prov_job["status"] = "error"
                            self._prov_job["error"] = str(res.get("error") or "Provisioning failed.")
                except Exception as exc:
                    _append(f"[error] {exc}")
                    with self._prov_lock:
                        self._prov_proc = None
                        self._prov_job["status"] = "error"
                        self._prov_job["error"] = str(exc)
                        self._prov_job["finished_at"] = utc_now_iso()

            t = threading.Thread(target=_runner, name=f"lts-provision-{job_id}", daemon=True)
            with self._prov_lock:
                self._prov_thread = t
            try:
                t.start()
            except Exception as exc:
                with self._prov_lock:
                    self._prov_proc = None
                    self._prov_thread = None
                    self._prov_job["status"] = "error"
                    self._prov_job["error"] = f"Failed to start provisioning thread: {exc}"
                    self._prov_job["finished_at"] = utc_now_iso()
                raise

            return self.get_provision_job(since=0)

    def get_provision_job(self, *, since: int = 0) -> dict[str, Any]:
        if isinstance(since, bool):
            raise ValueError("since must be an integer.")
        req_since = max(0, int(since))
        with self._prov_lock:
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
                "error": self._prov_job["error"],
                "result": copy.deepcopy(self._prov_job["result"]),
            }

    def shutdown(self, *, timeout_sec: float = 3.0) -> None:
        """Cancel any active provisioning job and terminate its subprocess tree cleanly."""
        with self._prov_lock:
            cancel_ev = self._prov_cancel
            proc = self._prov_proc
            thread = self._prov_thread
        cancel_ev.set()
        if proc is not None and proc.poll() is None:
            try:
                terminate_process_tree(proc.pid)
            except Exception:
                pass
            try:
                proc.kill()
            except OSError:
                pass
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(0.1, float(timeout_sec)))
            with self._prov_lock:
                proc2 = self._prov_proc
            if proc2 is not None and proc2.poll() is None:
                try:
                    terminate_process_tree(proc2.pid)
                except Exception:
                    pass
                try:
                    proc2.kill()
                except OSError:
                    pass

    def get_prompts(self, *, regenerate: bool = False) -> dict[str, Any]:
        if regenerate:
            with self._lock:
                cfg = self.load_config(allow_corrupt=False)
                generate_ready_prompts(cfg)
        else:
            cfg = self.load_config(allow_corrupt=True)

        ready_dir = cfg.paths.ready_prompts_dir
        overseer_path = ready_dir / "overseer.md"
        overseer_content = (
            overseer_path.read_text(encoding="utf-8", errors="replace") if overseer_path.is_file() else ""
        )

        active_harnesses = cfg.active_harnesses()
        overseer_by_harness: list[dict[str, Any]] = []
        for h in active_harnesses:
            hp = ready_dir / f"overseer-{h}.md"
            overseer_by_harness.append(
                {
                    "harness": h,
                    "name": hp.name,
                    "path": str(hp),
                    "exists": hp.is_file(),
                    "content": hp.read_text(encoding="utf-8", errors="replace") if hp.is_file() else "",
                }
            )

        solvers: list[dict[str, Any]] = []
        for w in cfg.worker_names:
            sp = ready_dir / f"solver-{w}.md"
            pool = cfg.worker_pool(w) or {}
            solvers.append(
                {
                    "worker": w,
                    "name": sp.name,
                    "path": str(sp),
                    "exists": sp.is_file(),
                    "pool": str(pool.get("name") or "default"),
                    "harness": str(pool.get("harness") or cfg.worker_harness(w) or "generic-mcp"),
                    "model": str(pool.get("model") or "default"),
                    "tier": str(pool.get("tier") or cfg.worker_tier(w) or "any"),
                    "content": sp.read_text(encoding="utf-8", errors="replace") if sp.is_file() else "",
                }
            )

        return {
            "out_dir": str(ready_dir),
            "workspace_root": str(cfg.paths.root),
            "aggressiveness": cfg.aggressiveness,
            "worker_count": cfg.worker_count,
            "workers": list(cfg.worker_names),
            "active_harnesses": active_harnesses,
            "server_lease_cap": SERVER_LEASE_CAP,
            "overseer": {
                "name": "overseer.md",
                "path": str(overseer_path),
                "exists": overseer_path.is_file(),
                "required": True,
                "content": overseer_content,
            },
            "overseer_by_harness": overseer_by_harness,
            "solvers": solvers,
        }

    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config(allow_corrupt=True)
            cfg_ver = _config_version(cfg.config_path)
            has_config = cfg.config_path.is_file()
        snap = probe_host()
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
            "config": copy.deepcopy(cfg.data),
            "defaults": copy.deepcopy(DEFAULT_CONFIG),
            "valid_harnesses": list(VALID_HARNESSES),
            "valid_pool_tiers": list(VALID_POOL_TIERS),
            "valid_quota_policies": list(VALID_QUOTA_POLICIES),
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
    ) -> dict[str, Any]:
        with self._lock:
            with self._prov_lock:
                if self._prov_job["status"] == "running":
                    raise ConflictError(
                        "Cannot save settings while workspace provisioning is running.",
                        code="provision_running",
                    )

            exp_ver = (expected_config_version or "").strip() if isinstance(expected_config_version, str) else ""
            if exp_ver:
                cur_ver = _config_version(self.config_path)
                if exp_ver != cur_ver:
                    raise ConflictError(
                        "Settings were modified externally or in another tab. Reload before saving.",
                        code="config_conflict",
                        extra={"config_version": cur_ver},
                    )

            if self.config_path.is_file():
                try:
                    cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)
                except ValueError as exc:
                    if not force_overwrite_corrupt:
                        raise ValueError(
                            f"Refusing to overwrite corrupt fleet.config.json: {exc}. Fix or restore .json.bak first."
                        ) from exc
                    cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=True)
                if cfg.load_error and not force_overwrite_corrupt:
                    raise ValueError(
                        f"Refusing to overwrite corrupt fleet.config.json: {cfg.load_error}. "
                        "Fix or restore .json.bak first."
                    )
            else:
                cfg = FleetConfig.load(explicit_path=self.config_path, allow_corrupt=False)

            old_data = copy.deepcopy(cfg.data)
            validated, errors = validate_settings_payload(payload, old_data)
            if errors:
                return {"ok": False, "errors": errors}

            # Cross-check with overseer.validate_config on the resulting schema_version 2 config
            candidate_cfg = FleetConfig(validated, cfg.config_path)
            vc = validate_config(candidate_cfg)
            if not vc.get("ok"):
                return {"ok": False, "errors": {"_config": "; ".join(vc.get("errors") or ["Invalid configuration."])}}

            cfg.data = validated
            cfg.save()
            self._invalidate_backend_health_cache()
            if cfg.paths.root.is_dir():
                _write_submit_env(cfg)

            # Compute exact schema_version 2 reload impact for transparent operator UX
            old_be = old_data.get("backend") if isinstance(old_data.get("backend"), dict) else {}
            new_be = validated.get("backend") if isinstance(validated.get("backend"), dict) else {}
            old_is_local = str(old_be.get("provider") or "local").strip().lower() == "local"
            is_local_backend = str(new_be.get("provider") or "local").strip().lower() == "local"
            backend_changed = old_be != new_be

            old_hyg = old_data.get("hygiene") if isinstance(old_data.get("hygiene"), dict) else {}
            new_hyg = validated.get("hygiene") if isinstance(validated.get("hygiene"), dict) else {}
            hygiene_changed = old_hyg != new_hyg
            hygiene_enabled_changed = bool(old_hyg.get("enabled", True)) != bool(new_hyg.get("enabled", True))

            old_sub = old_data.get("submission") if isinstance(old_data.get("submission"), dict) else {}
            new_sub = validated.get("submission") if isinstance(validated.get("submission"), dict) else {}
            old_submitters = int(old_sub.get("submitters", 1) or 1)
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

            agg_changed = old_data.get("aggressiveness") != validated.get("aggressiveness")
            res_changed = old_data.get("resources") != validated.get("resources")

            hot_reloaded: list[str] = []
            if is_local_backend and not backend_changed:
                if agg_changed:
                    hot_reloaded.append("aggressiveness")
                if res_changed:
                    hot_reloaded.append("resources")
            if old_data.get("overseer") != validated.get("overseer"):
                hot_reloaded.append("overseer")
            if hygiene_changed and not hygiene_enabled_changed and bool(new_hyg.get("enabled", True)):
                hot_reloaded.append("hygiene")

            daemon_sensitive_changed = (
                old_data.get("github_handle") != validated.get("github_handle")
                or old_sub != new_sub
                or old_data.get("discovery") != validated.get("discovery")
                or old_data.get("tools") != validated.get("tools")
                or backend_changed
                or hygiene_enabled_changed
                or ((not is_local_backend) and (agg_changed or res_changed))
            )
            dstat = daemon_status(cfg)
            any_daemon_running = bool(
                dstat.get("running_total", 0) > 0
                or dstat.get("running_count", 0) > 0
                or any(d.get("running") for d in dstat.get("daemons", []))
            )
            any_pool_running = int(pool_runtime_status(cfg).get("running_workers", 0) or 0) > 0
            restart_required = bool(daemon_sensitive_changed or (pools_changed and any_pool_running))
            needs_daemon_restart = bool(daemon_sensitive_changed and any_daemon_running)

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

            readiness = inspect_workspace_readiness(cfg)
            missing_workers = list(readiness["missing_workers"])
            missing_submitters = list(readiness["missing_submitters"])
            bwrap_incompatible_submitters = list(readiness["bwrap_incompatible_submitters"])
            reprovision_required = bool(
                (readiness["oma_present"] and (missing_workers or missing_submitters))
                or (added_workers and any(w in missing_workers for w in added_workers))
                or (new_submitters > old_submitters and bool(missing_submitters))
                or ((not old_is_local) and is_local_backend and bool(missing_workers or missing_submitters))
            )
            needs_worktree_provision = reprovision_required
            new_cfg_ver = _config_version(self.config_path)

        snap = probe_host()
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
        return {
            "ok": True,
            "errors": {},
            "config": copy.deepcopy(cfg.data),
            "config_version": new_cfg_ver,
            "env_overrides": _active_env_overrides(),
            "budget": budget.to_dict(),
            "reload_impact": {
                "hot_reloaded": hot_reloaded,
                "restart_required": restart_required,
                "reprovision_required": reprovision_required,
                "needs_daemon_restart": needs_daemon_restart,
                "needs_worktree_provision": needs_worktree_provision,
                "missing_workers": missing_workers,
                "missing_submitters": missing_submitters,
                "bwrap_incompatible_submitters": bwrap_incompatible_submitters,
                "prompts_regenerated": prompts_regenerated,
            },
        }

    def set_aggressiveness(self, mode: str) -> dict[str, Any]:
        if not isinstance(mode, str):
            raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")
        m = mode.strip().lower()
        if m not in AGGRESSIVENESS_PROFILES:
            raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")
        with self._lock:
            if not self.config_path.is_file():
                raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
            return self.save_settings({"aggressiveness": m}, auto_regen_prompts=True, force_overwrite_corrupt=False)
