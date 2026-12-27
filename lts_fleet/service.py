"""HTTP-agnostic fleet control, observability, wizard, and settings service layer.

Sits directly on top of the audited `lts_fleet` engine modules (`config.py`, `resources.py`,
`setup_init.py`, `daemon_ctl.py`, `overseer.py`, `events.py`) as a thin, pure-dict façade
used by the v0.3.0 local web GUI (and ready for future MCP server exposure with zero duplication).
"""
from __future__ import annotations

import copy
import hashlib
import math
import os
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    DEFAULT_CONFIG,
    MAX_WORKERS,
    SERVER_LEASE_CAP,
    FleetConfig,
    default_worker_names,
    find_config_path,
    is_reserved_worker_id,
    is_valid_github_handle,
    normalize_worker_id,
)
from .daemon_ctl import daemon_status, down_fleet, restart_fleet, up_fleet
from .events import (
    FEED_EVENT_KINDS,
    _tail_lines_from_eof,
    post_inbox_message,
    read_events,
    read_inbox,
    utc_now_iso,
)
from .overseer import (
    pause_fleet,
    prune_merged_artifacts,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_race_check,
    run_spot_check,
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


def _sanitize_baseline_config(current_data: Any) -> dict[str, Any]:
    """Merge `current_data` onto `DEFAULT_CONFIG`, discarding malformed non-dict or non-numeric fields."""
    out = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(current_data, dict):
        return out

    valid_w_count: int | None = None
    valid_w_names: list[str] | None = None

    for k, v in current_data.items():
        if k in DEFAULT_CONFIG and isinstance(DEFAULT_CONFIG[k], dict):
            if not isinstance(v, dict):
                continue
            default_sec = DEFAULT_CONFIG[k]
            sec_out = out[k]
            if k == "backend":
                for sk, sv in v.items():
                    if sk == "provider":
                        if isinstance(sv, str) and sv.strip():
                            sec_out["provider"] = sv
                    elif sk == "options":
                        if isinstance(sv, dict):
                            sec_out["options"] = copy.deepcopy(sv)
                    else:
                        sec_out[sk] = copy.deepcopy(sv)
                continue

            for sk, sv in v.items():
                if sk not in default_sec:
                    sec_out[sk] = copy.deepcopy(sv)
                    continue
                dval = default_sec[sk]
                if dval == "auto":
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
                elif isinstance(dval, str):
                    if isinstance(sv, str):
                        sec_out[sk] = sv
                else:
                    sec_out[sk] = copy.deepcopy(sv)
        elif k == "worker_count":
            if _is_real_int(v) and 1 <= v <= MAX_WORKERS:
                valid_w_count = v
        elif k == "worker_names":
            if isinstance(v, list) and 1 <= len(v) <= MAX_WORKERS and all(isinstance(x, str) for x in v):
                try:
                    normed = [normalize_worker_id(x, allow_empty=False) for x in v]
                    if len(set(normed)) == len(normed):
                        valid_w_names = normed
                except ValueError:
                    pass
        elif k == "submitter_count":
            if _is_real_int(v) and 1 <= v <= 4:
                out["submitter_count"] = v
        elif k == "aggressiveness":
            if isinstance(v, str) and v.strip().lower() in AGGRESSIVENESS_PROFILES:
                out["aggressiveness"] = v.strip().lower()
        elif k in ("github_handle", "workspace_dir"):
            if isinstance(v, str):
                out[k] = v
        else:
            out[k] = copy.deepcopy(v)

    if valid_w_names is not None:
        out["worker_names"] = valid_w_names
        out["worker_count"] = valid_w_count if valid_w_count is not None else len(valid_w_names)
    elif valid_w_count is not None:
        out["worker_count"] = valid_w_count
        out["worker_names"] = default_worker_names(valid_w_count)

    return out


def validate_settings_payload(
    payload: dict[str, Any],
    current_data: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate and normalize a Settings payload against `fleet.config.json` rules."""
    errors: dict[str, str] = {}
    out = _sanitize_baseline_config(current_data)
    if not isinstance(payload, dict):
        return out, {"_root": "Settings payload must be a JSON object."}

    # Top-level identity & fleet sizing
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

    old_w_count = int(out["worker_count"])
    old_w_names = list(out["worker_names"])
    old_is_default = old_w_names == default_worker_names(old_w_count)

    req_w_count: int | None = None
    if "worker_count" in payload:
        req_w_count = _parse_int_range(payload.get("worker_count"), "worker_count", 1, MAX_WORKERS, errors)

    if "worker_names" in payload:
        custom_names_raw = payload.get("worker_names")
        if isinstance(custom_names_raw, str):
            parts = [p.strip() for p in custom_names_raw.split(",") if p.strip()]
        elif isinstance(custom_names_raw, list):
            parts = []
            for p in custom_names_raw:
                if not isinstance(p, str):
                    errors["worker_names"] = "Each worker ID must be a string."
                    break
                ps = p.strip()
                if ps:
                    parts.append(ps)
        else:
            parts = []
            errors["worker_names"] = "Must be a list of worker IDs."

        if "worker_names" not in errors:
            if not parts:
                # Empty custom list falls back to auto names for worker_count
                wc = req_w_count if req_w_count is not None else old_w_count
                out["worker_count"] = wc
                out["worker_names"] = default_worker_names(wc)
            elif len(parts) > MAX_WORKERS:
                errors["worker_names"] = f"At most {MAX_WORKERS} workers are supported."
            else:
                normed: list[str] = []
                seen: set[str] = set()
                for item in parts:
                    try:
                        nid = normalize_worker_id(item, allow_empty=False)
                    except ValueError as exc:
                        errors["worker_names"] = str(exc)
                        break
                    if is_reserved_worker_id(nid):
                        errors["worker_names"] = (
                            f"Worker ID '{nid}' is reserved for internal engine/submitter roles "
                            "(avoid fleet, overseer, refresher, daemon_ctl, submitter*)."
                        )
                        break
                    if nid in seen:
                        errors["worker_names"] = f"Duplicate worker ID '{nid}'."
                        break
                    seen.add(nid)
                    normed.append(nid)
                if "worker_names" not in errors:
                    if req_w_count is not None and req_w_count != len(normed):
                        # Only auto-resize when old names were default names and worker_names wasn't changed
                        if old_is_default and normed == old_w_names:
                            out["worker_count"] = req_w_count
                            out["worker_names"] = default_worker_names(req_w_count)
                        else:
                            errors["worker_names"] = (
                                f"worker_names has {len(normed)} ID(s), but worker_count is {req_w_count}. "
                                "Update worker_names to match worker_count (or clear worker_names to use defaults)."
                            )
                    else:
                        out["worker_names"] = normed
                        out["worker_count"] = len(normed)
    elif req_w_count is not None:
        if req_w_count == len(old_w_names):
            out["worker_count"] = req_w_count
            out["worker_names"] = old_w_names
        elif old_is_default:
            out["worker_count"] = req_w_count
            out["worker_names"] = default_worker_names(req_w_count)
        else:
            errors["worker_names"] = (
                f"Cannot auto-resize custom worker_names ({len(old_w_names)} ID(s)) to worker_count={req_w_count}. "
                "Update worker_names to match worker_count (or clear worker_names to use defaults)."
            )

    if "submitter_count" in payload:
        sc = _parse_int_range(payload.get("submitter_count"), "submitter_count", 1, 4, errors)
        if sc is not None:
            out["submitter_count"] = sc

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

    # Overseer
    if "overseer" in payload:
        ov_in = payload.get("overseer")
        if not isinstance(ov_in, dict):
            errors["overseer"] = "Must be a JSON object."
        else:
            ov_out = out["overseer"]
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
            "worker_count": len(cfg.worker_names),
            "submitter_count": cfg.submitter_count,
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

            # Validate target config load BEFORE mutating self.config_path (A2.16)
            cfg = FleetConfig.load(explicit_path=cfg_p, allow_corrupt=True)

            with self._prov_lock:
                if self._prov_job["status"] == "running":
                    raise ConflictError(
                        "Cannot switch workspace while a provisioning job is running.",
                        code="provision_running",
                    )
                self._prov_job = _empty_prov_job()

            self.config_path = cfg_p
            return self._bootstrap_from_cfg(cfg)

    def get_bootstrap(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config(allow_corrupt=True)
            return self._bootstrap_from_cfg(cfg)

    def get_overview(self, *, window_minutes: int = 20) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        has_config = cfg.config_path.is_file()
        initialized = _workspace_is_initialized(cfg)

        if isinstance(window_minutes, bool):
            raise ValueError("window_minutes must be an integer.")
        win = max(1, min(1440, int(window_minutes)))

        snap = probe_host()
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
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

        ready_dir = cfg.paths.ready_prompts_dir
        overseer_ready = (ready_dir / "overseer.md").is_file()
        solver_ready_count = len(list(ready_dir.glob("solver-*.md"))) if ready_dir.is_dir() else 0
        sub_cfg = cfg.data.get("submission") if isinstance(cfg.data.get("submission"), dict) else {}

        return {
            "ts": utc_now_iso(),
            "version": __version__,
            "workspace_root": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "has_config": has_config,
            "initialized": initialized,
            "load_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "portable_bin_dir": _detect_portable_bin_dir(),
            "github_handle": cfg.github_handle,
            "submission_mode": str(sub_cfg.get("mode", "site")),
            "audit": audit,
            "budget": budget.to_dict(),
            "compile_gate": gate_snap,
            "profiles": _profile_comparison(snap),
            "feed": feed,
            "recent_results": recent_results,
            "prompts_status": {
                "ready_dir": str(ready_dir),
                "overseer_ready": overseer_ready,
                "solver_count": solver_ready_count,
            },
        }

    def get_daemon_log(self, name: str, *, max_lines: int = 120) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        safe_name = normalize_worker_id(name, allow_empty=False)
        allowed = {"refresher", *cfg.submitter_names}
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
        cfg = self.load_config(allow_corrupt=False)
        if not cfg.config_path.is_file():
            raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        return up_fleet(cfg, only=only)

    def stop_daemons(self, *, only: str = "all", timeout_sec: float = 5.0) -> dict[str, Any]:
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
            raise ValueError("timeout_sec must be a finite positive number.")
        tsec = float(timeout_sec)
        if not math.isfinite(tsec) or tsec <= 0:
            raise ValueError("timeout_sec must be a finite positive number.")
        cfg = self.load_config(allow_corrupt=True)
        return down_fleet(cfg, only=only, timeout_sec=tsec)

    def restart_daemons(self, *, only: str = "all") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        if not cfg.config_path.is_file():
            raise ValueError("Workspace is not initialized yet. Run the Setup Wizard first.")
        return restart_fleet(cfg, only=only, timeout_sec=5.0)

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
            "worker_count": len(cfg.worker_names),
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
        """Validate wizard parameters, save config, and launch background workspace provisioning."""
        if not isinstance(params, dict):
            raise ValueError("Provision request must be a JSON object.")

        # 1. Validate raw inputs BEFORE touching disk or switching workspace
        errs: dict[str, str] = {}
        ws_raw = _clean_path_str(params.get("workspace_dir"), "workspace_dir", errs)
        raw_ssh_supplied = "ssh_key_path" in params
        raw_ssh = _clean_path_str(params.get("ssh_key_path"), "ssh_key_path", errs) if raw_ssh_supplied else ""

        if "github_handle" in params and params["github_handle"] is not None:
            if not isinstance(params["github_handle"], str):
                errs["github_handle"] = "GitHub handle must be a string."
        if "aggressiveness" in params and params["aggressiveness"] is not None:
            if not isinstance(params["aggressiveness"], str):
                errs["aggressiveness"] = "Speed mode must be 'quiet', 'balanced', or 'max'."
        if "submission_mode" in params and params["submission_mode"] is not None:
            if not isinstance(params["submission_mode"], str):
                errs["submission_mode"] = "Submission mode must be 'site' or 'pr'."
        if "worker_count" in params and params["worker_count"] is not None:
            _parse_int_range(params.get("worker_count"), "worker_count", 1, MAX_WORKERS, errs)
        if "submitter_count" in params and params["submitter_count"] is not None:
            _parse_int_range(params.get("submitter_count"), "submitter_count", 1, 4, errs)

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
                                "(avoid fleet, overseer, refresher, daemon_ctl, submitter*)."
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

            raw_gh = params.get("github_handle")
            gh = (raw_gh.strip() if isinstance(raw_gh, str) else "") or base_cfg.github_handle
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
            w_count_raw = params.get("worker_count")
            if w_count_raw is None:
                w_count = len(explicit_wnames) if explicit_wnames else len(base_data["worker_names"])
            else:
                w_count = _parse_int_range(w_count_raw, "worker_count", 1, MAX_WORKERS, val_errs)

            s_count_raw = params.get("submitter_count")
            s_count = (
                int(base_data["submitter_count"])
                if s_count_raw is None
                else _parse_int_range(s_count_raw, "submitter_count", 1, 4, val_errs)
            )
            if val_errs:
                raise ValueError("; ".join(f"{k}: {v}" for k, v in val_errs.items()))
            assert w_count is not None and s_count is not None

            # Preserve existing custom worker_names when omitted and length matches w_count (A2.11)
            if explicit_wnames is not None:
                if explicit_wnames:
                    if len(explicit_wnames) != w_count:
                        raise ValueError(
                            f"worker_names length ({len(explicit_wnames)}) must match worker_count ({w_count})."
                        )
                    chosen_names = list(explicit_wnames)
                else:
                    chosen_names = default_worker_names(w_count)
            else:
                existing_names = list(base_data["worker_names"])
                if len(existing_names) == w_count and not any(is_reserved_worker_id(w) for w in existing_names):
                    chosen_names = existing_names
                else:
                    chosen_names = default_worker_names(w_count)

            raw_mode = params.get("submission_mode")
            sub_mode = (
                raw_mode.strip().lower()
                if isinstance(raw_mode, str) and raw_mode.strip()
                else str(base_data["submission"].get("mode", "site")).strip().lower()
            )
            if sub_mode not in ("site", "pr"):
                raise ValueError("Submission mode must be 'site' or 'pr'.")

            # In 'pr' mode clear ssh_key_path so a nonexistent default path never leaks (C1.7)
            if sub_mode == "pr":
                ssh_key_path = ""
            elif raw_ssh_supplied:
                ssh_key_path = raw_ssh
            else:
                ssh_key_path = str(base_data["submission"].get("ssh_key_path") or "").strip()

            update_payload: dict[str, Any] = {
                "github_handle": gh,
                "aggressiveness": agg,
                "worker_count": w_count,
                "worker_names": chosen_names,
                "submitter_count": s_count,
                "submission": {
                    "mode": sub_mode,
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
                    # C1.7: In 'site' mode, auto-generate SSH key if missing on disk and not skip_clone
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
                    if key_res is not None and isinstance(res, dict):
                        extra_warnings = list(res.get("warnings") or [])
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

        solvers: list[dict[str, Any]] = []
        for w in cfg.worker_names:
            sp = ready_dir / f"solver-{w}.md"
            solvers.append(
                {
                    "worker": w,
                    "name": sp.name,
                    "path": str(sp),
                    "exists": sp.is_file(),
                    "content": sp.read_text(encoding="utf-8", errors="replace") if sp.is_file() else "",
                }
            )

        return {
            "out_dir": str(ready_dir),
            "workspace_root": str(cfg.paths.root),
            "aggressiveness": cfg.aggressiveness,
            "worker_count": len(cfg.worker_names),
            "workers": list(cfg.worker_names),
            "server_lease_cap": SERVER_LEASE_CAP,
            "overseer": {
                "name": "overseer.md",
                "path": str(overseer_path),
                "exists": overseer_path.is_file(),
                "required": True,
                "content": overseer_content,
            },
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
            "config_path": str(cfg.config_path),
            "workspace_root": str(cfg.paths.root),
            "config_version": cfg_ver,
            "load_error": cfg.load_error,
            "env_overrides": _active_env_overrides(),
            "has_config": has_config,
            "initialized": _workspace_is_initialized(cfg),
            "config": copy.deepcopy(cfg.data),
            "defaults": copy.deepcopy(DEFAULT_CONFIG),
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

            cfg.data = validated
            cfg.save()
            if cfg.paths.root.is_dir():
                _write_submit_env(cfg)

            # Compute exact reload impact for transparent operator UX
            be_cfg = validated.get("backend") if isinstance(validated.get("backend"), dict) else {}
            is_local_backend = str(be_cfg.get("provider") or "local").strip().lower() == "local"

            hot_reloaded: list[str] = []
            if is_local_backend:
                if old_data.get("aggressiveness") != validated.get("aggressiveness"):
                    hot_reloaded.append("aggressiveness")
                if old_data.get("resources") != validated.get("resources"):
                    hot_reloaded.append("resources")
            if old_data.get("overseer") != validated.get("overseer"):
                hot_reloaded.append("overseer")

            daemon_sensitive_changed = (
                old_data.get("github_handle") != validated.get("github_handle")
                or old_data.get("submitter_count") != validated.get("submitter_count")
                or old_data.get("submission") != validated.get("submission")
                or old_data.get("discovery") != validated.get("discovery")
                or old_data.get("tools") != validated.get("tools")
            )
            dstat = daemon_status(cfg)
            any_daemon_running = bool(
                dstat.get("running_total", 0) > 0
                or dstat.get("running_count", 0) > 0
                or any(d.get("running") for d in dstat.get("daemons", []))
            )
            needs_daemon_restart = bool(daemon_sensitive_changed and any_daemon_running)

            prompts_changed = (
                old_data.get("worker_names") != validated.get("worker_names")
                or old_data.get("aggressiveness") != validated.get("aggressiveness")
                or old_data.get("submitter_count") != validated.get("submitter_count")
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
            needs_worktree_provision = bool(
                readiness["oma_present"] and (missing_workers or missing_submitters)
            )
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
