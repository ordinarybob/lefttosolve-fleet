"""HTTP-agnostic fleet control, observability, wizard, and settings service layer.

Sits directly on top of the audited `lts_fleet` engine modules (`config.py`, `resources.py`,
`setup_init.py`, `daemon_ctl.py`, `overseer.py`, `events.py`) as a thin, pure-dict façade
used by the v0.3.0 local web GUI (and ready for future MCP server exposure with zero duplication).
"""
from __future__ import annotations

import copy
import json
import sys
import threading
import time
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
    is_valid_github_handle,
    normalize_worker_id,
)
from .daemon_ctl import daemon_status, down_fleet, up_fleet
from .events import _tail_lines_from_eof, post_inbox_message, read_events, read_inbox, utc_now_iso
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
    lock_owner_is_alive,
    probe_host,
)
from .setup_init import (
    _write_submit_env,
    collect_doctor_report,
    detect_gh_handle,
    ensure_ssh_key,
    generate_ready_prompts,
    provision_workspace,
)

_MAX_PROV_LOG_LINES = 2000
_FEED_EVENT_KINDS = {
    "nudge_sent",
    "nudge_hook_fail",
    "race_check",
    "race_check_ownerless_lock",
    "raced_mid_flight",
    "daemon_start",
    "daemon_stop",
    "daemon_start_failed",
    "pause",
    "resume",
    "handoff",
    "atomic_submit_ok",
    "atomic_handoff",
    "submit_fail",
    "compile_lint_fail",
    "prune_scratch",
    "prune_artifacts",
}


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_real_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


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
    try:
        if isinstance(val, str):
            val = val.strip()
            if not val:
                raise ValueError("empty")
        iv = int(val)
        if isinstance(val, float) and iv != val:
            raise ValueError("not integer")
    except (TypeError, ValueError):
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
        errors[field] = f"Must be a number between {lo} and {hi}."
        return None
    try:
        fv = float(val)
    except (TypeError, ValueError):
        errors[field] = f"Must be a number between {lo} and {hi}."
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
    s = val.strip()
    if "\x00" in s or "\n" in s or "\r" in s:
        errors[field] = "Path contains invalid control characters."
        return ""
    return s


def validate_settings_payload(
    payload: dict[str, Any],
    current_data: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate and normalize a Settings payload against `fleet.config.json` rules."""
    errors: dict[str, str] = {}
    if not isinstance(payload, dict):
        return copy.deepcopy(current_data), {"_root": "Settings payload must be a JSON object."}

    out = copy.deepcopy(DEFAULT_CONFIG)
    # Preserve existing values as baseline (especially backend & workspace_dir)
    for k, v in current_data.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k].update(copy.deepcopy(v))
        else:
            out[k] = copy.deepcopy(v)

    # Top-level identity & fleet sizing
    if "github_handle" in payload:
        raw_h = str(payload.get("github_handle") or "").strip()
        if raw_h and not is_valid_github_handle(raw_h):
            errors["github_handle"] = "Must be a valid GitHub username (alphanumeric/hyphens, 1-39 chars)."
        else:
            out["github_handle"] = raw_h

    if "aggressiveness" in payload:
        agg = str(payload.get("aggressiveness") or "").strip().lower()
        if agg not in AGGRESSIVENESS_PROFILES:
            errors["aggressiveness"] = "Must be one of: quiet, balanced, max."
        else:
            out["aggressiveness"] = agg

    old_w_count = int(current_data.get("worker_count") or len(current_data.get("worker_names") or []) or 4)
    old_w_names = [str(x) for x in (current_data.get("worker_names") or default_worker_names(old_w_count))]

    req_w_count: int | None = None
    if "worker_count" in payload:
        req_w_count = _parse_int_range(payload.get("worker_count"), "worker_count", 1, MAX_WORKERS, errors)

    custom_names_raw = payload.get("worker_names")
    if custom_names_raw is not None:
        if isinstance(custom_names_raw, str):
            parts = [p.strip() for p in custom_names_raw.split(",") if p.strip()]
        elif isinstance(custom_names_raw, list):
            parts = [str(p).strip() for p in custom_names_raw if str(p).strip()]
        else:
            parts = []
            errors["worker_names"] = "Must be a list of worker IDs."

        if "worker_names" not in errors:
            if not parts:
                # Empty custom list falls back to auto names for worker_count
                wc = req_w_count or old_w_count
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
                    if nid in seen:
                        errors["worker_names"] = f"Duplicate worker ID '{nid}'."
                        break
                    seen.add(nid)
                    normed.append(nid)
                if "worker_names" not in errors:
                    # If user changed worker_count while leaving worker_names unchanged from old defaults, resize automatically
                    if req_w_count is not None and req_w_count != len(normed) and normed == old_w_names:
                        out["worker_count"] = req_w_count
                        out["worker_names"] = default_worker_names(req_w_count)
                    else:
                        out["worker_names"] = normed
                        out["worker_count"] = len(normed)
    elif req_w_count is not None:
        out["worker_count"] = req_w_count
        out["worker_names"] = default_worker_names(req_w_count)

    if "submitter_count" in payload:
        sc = _parse_int_range(payload.get("submitter_count"), "submitter_count", 1, 4, errors)
        if sc is not None:
            out["submitter_count"] = sc

    # Resources (CompileSlotGate)
    res_in = payload.get("resources")
    if isinstance(res_in, dict):
        res_out = out["resources"]
        if "max_concurrent_compiles" in res_in:
            v = _parse_auto_or_int(res_in["max_concurrent_compiles"], "resources.max_concurrent_compiles", 1, 64, errors)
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
            v = _parse_int_range(res_in["compile_timeout_sec"], "resources.compile_timeout_sec", 30, 7200, errors)
            if v is not None:
                res_out["compile_timeout_sec"] = v
        if "slot_wait_timeout_sec" in res_in:
            v = _parse_int_range(res_in["slot_wait_timeout_sec"], "resources.slot_wait_timeout_sec", 10, 7200, errors)
            if v is not None:
                res_out["slot_wait_timeout_sec"] = v
        if "poll_interval_sec" in res_in:
            v = _parse_float_range(res_in["poll_interval_sec"], "resources.poll_interval_sec", 0.2, 60.0, errors)
            if v is not None:
                res_out["poll_interval_sec"] = v

    # Submission
    sub_in = payload.get("submission")
    if isinstance(sub_in, dict):
        sub_out = out["submission"]
        if "mode" in sub_in:
            m = str(sub_in["mode"] or "").strip().lower()
            if m not in ("site", "pr"):
                errors["submission.mode"] = "Must be 'site' or 'pr'."
            else:
                sub_out["mode"] = m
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
            sub_out["ssh_key_path"] = _clean_path_str(sub_in["ssh_key_path"], "submission.ssh_key_path", errors)
        if "oma_sandbox" in sub_in:
            sb = str(sub_in["oma_sandbox"] or "").strip().lower()
            if sb not in ("auto", "on", "off"):
                errors["submission.oma_sandbox"] = "Must be 'auto', 'on', or 'off'."
            else:
                sub_out["oma_sandbox"] = sb

    # Discovery
    disc_in = payload.get("discovery")
    if isinstance(disc_in, dict):
        disc_out = out["discovery"]
        if "refresh_interval_sec" in disc_in:
            v = _parse_int_range(disc_in["refresh_interval_sec"], "discovery.refresh_interval_sec", 30, 86400, errors)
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
        if int(disc_out["block_depth_gte"]) <= int(disc_out["max_depth"]):
            errors["discovery.block_depth_gte"] = "Must be strictly greater than discovery.max_depth."

    # Overseer
    ov_in = payload.get("overseer")
    if isinstance(ov_in, dict):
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
        if int(ov_out["claim_stale_minutes"]) < int(ov_out["claim_warn_minutes"]):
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
    tools_in = payload.get("tools")
    if isinstance(tools_in, dict):
        tools_out = out["tools"]
        for key in ("elan_home", "git_bin", "gh_bin", "curl_bin", "bash_bin"):
            if key in tools_in:
                val = _clean_path_str(tools_in[key], f"tools.{key}", errors)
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
    """Read live compile slots and FIFO wait tickets without creating directories on uninitialized roots."""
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
    now = time.time()
    active_raw = gate.active_slots()
    active_slots: list[dict[str, Any]] = []
    for rec in active_raw:
        started = float(rec.get("ts") or now)
        active_slots.append(
            {
                "slot": str(rec.get("slot") or ""),
                "label": str(rec.get("label") or "compile"),
                "pid": int(rec.get("pid") or 0) or None,
                "age_sec": round(max(0.0, now - started), 1),
            }
        )

    waiting: list[dict[str, Any]] = []
    for tp in sorted(slots_dir.glob("wait_*.ticket")):
        try:
            meta = json.loads(tp.read_text(encoding="utf-8", errors="replace"))
            if not lock_owner_is_alive(meta):
                continue
            started = float(meta.get("ts") or tp.stat().st_mtime)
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


def _workspace_is_initialized(cfg: FleetConfig) -> bool:
    if not cfg.config_path.is_file():
        return False
    oma_ok = (cfg.paths.oma_root / ".git").exists() and (cfg.paths.oma_root / "tools" / "oma.sh").is_file()
    fc_ok = (cfg.paths.fc_root / ".git").exists()
    if not (oma_ok and fc_ok):
        return False
    has_worker = any((cfg.paths.worker_oma(w) / ".git").exists() for w in cfg.worker_names)
    has_sub = any((cfg.paths.submitter_oma(s) / ".git").exists() for s in cfg.submitter_names)
    return has_worker and has_sub


class FleetService:
    """Thread-safe service exposing audited `lts_fleet` engine operations for GUI & automation."""

    def __init__(self, config_path: str | Path | None = None, start_dir: Path | None = None):
        self._lock = threading.RLock()
        self.config_path = find_config_path(config_path, start_dir=start_dir)
        self._prov_lock = threading.Lock()
        self._prov_job: dict[str, Any] = {
            "id": "",
            "status": "idle",  # idle | running | done | error
            "started_at": "",
            "finished_at": "",
            "workspace_root": "",
            "logs": [],
            "error": "",
            "result": None,
        }

    def load_config(self, *, allow_corrupt: bool = True) -> FleetConfig:
        with self._lock:
            return FleetConfig.load(explicit_path=self.config_path, allow_corrupt=allow_corrupt)

    def switch_workspace(self, workspace_dir: str, *, create_dir: bool = False) -> dict[str, Any]:
        raw = (workspace_dir or "").strip()
        if not raw or "\x00" in raw:
            raise ValueError("Workspace path cannot be empty.")
        target = Path(raw).expanduser().resolve()
        if target.is_file():
            if target.name == "fleet.config.json":
                cfg_p = target
                target = target.parent
            else:
                raise ValueError(f"Expected a workspace folder or fleet.config.json, got file: {target}")
        else:
            if not target.exists():
                if create_dir:
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    raise ValueError(f"Workspace folder does not exist: {target}")
            cfg_p = target / "fleet.config.json"

        with self._lock:
            self.config_path = cfg_p
        return self.get_bootstrap()

    def get_bootstrap(self) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        return {
            "version": __version__,
            "platform": sys.platform,
            "config_path": str(cfg.config_path),
            "workspace_root": str(cfg.paths.root),
            "has_config": cfg.config_path.is_file(),
            "initialized": _workspace_is_initialized(cfg),
            "load_error": cfg.load_error,
            "github_handle": cfg.github_handle,
            "aggressiveness": cfg.aggressiveness,
            "worker_count": len(cfg.worker_names),
            "submitter_count": cfg.submitter_count,
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
        }

    def get_overview(self, *, window_minutes: int = 20) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        has_config = cfg.config_path.is_file()
        initialized = _workspace_is_initialized(cfg)

        if has_config or cfg.paths.claims_dir.is_dir():
            audit = run_audit(cfg, window_minutes=max(1, min(1440, int(window_minutes))))
            snap = probe_host()
            budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
            gate_snap = _read_compile_gate_snapshot(cfg, budget)
            raw_events = read_events(cfg, max_lines=160)
            feed = [
                e for e in raw_events if e.get("kind") in _FEED_EVENT_KINDS
            ][-40:]
            feed.reverse()
            recent_results = _tail_lines_from_eof(cfg.paths.handoff_results, max_lines=25)
            recent_results.reverse()
        else:
            # Read-only cold start on an uninitialized directory: never create claims/ folders prematurely
            snap = probe_host()
            budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
            gate_snap = {
                "active_slots": [],
                "waiting_tickets": [],
                "active_count": 0,
                "waiting_count": 0,
                "max_slots": budget.max_concurrent_compiles,
            }
            audit = {
                "ts": utc_now_iso(),
                "paused": "",
                "window_minutes": window_minutes,
                "backend": str(cfg.data.get("backend", {}).get("provider") or "local"),
                "host": {
                    "platform": snap.platform,
                    "cpus": snap.logical_cpus,
                    "ram_used_gb": snap.used_ram_gb,
                    "ram_total_gb": snap.total_ram_gb,
                    "ram_avail_gb": snap.avail_ram_gb,
                    "ram_used_pct": snap.ram_used_pct,
                    "load_1m": snap.load_1m,
                    "aggressiveness": budget.aggressiveness,
                    "compile_slots_active": 0,
                    "compile_slots_max": budget.max_concurrent_compiles,
                },
                "submitter": {
                    "handoff": {"pending": 0, "processing": 0, "done": 0, "raced": 0, "failed": 0},
                    "oldest_processing_sec": 0.0,
                    "batch": {
                        "queue": 0,
                        "sending": 0,
                        "sent_prs": 0,
                        "site_receipts": 0,
                        "site_rejected": 0,
                        "per_repo_unsent": {},
                    },
                    "heartbeats": {},
                    "heartbeats_age_sec": {},
                    "consecutive_send_failures": 0,
                    "stale_locks": [],
                },
                "refresher": {
                    "heartbeat_age_sec": None,
                    "last_error": "",
                    "tree_age_sec": None,
                    "tree_corrupt": False,
                    "root_age_sec": None,
                    "root_corrupt": False,
                },
                "daemons": {
                    "ts": utc_now_iso(),
                    "expected_count": 1 + cfg.submitter_count,
                    "running_count": 0,
                    "all_running": False,
                    "daemons": [],
                },
                "ownerless_locks": [],
                "fleet_flags": ["NONE"],
                "workers": [],
            }
            feed = []
            recent_results = []

        ready_dir = cfg.paths.ready_prompts_dir
        overseer_ready = (ready_dir / "overseer.md").is_file()
        solver_ready_count = len(list(ready_dir.glob("solver-*.md"))) if ready_dir.is_dir() else 0

        return {
            "ts": utc_now_iso(),
            "version": __version__,
            "workspace_root": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "has_config": has_config,
            "initialized": initialized,
            "github_handle": cfg.github_handle,
            "submission_mode": str(cfg.data.get("submission", {}).get("mode", "site")),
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
        log_path = cfg.paths.daemon_logs_dir / f"{safe_name}.log"
        lines: list[str] = []
        if log_path.is_file() and not log_path.is_symlink():
            try:
                raw = log_path.read_bytes()
                snippet = raw[-32768:].decode("utf-8", errors="replace")
                lines = [ln.rstrip() for ln in snippet.splitlines()][-max(10, min(500, int(max_lines))):]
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
        cfg = self.load_config(allow_corrupt=True)
        return down_fleet(cfg, only=only, timeout_sec=timeout_sec)

    def restart_daemons(self, *, only: str = "all") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=False)
        stopped = down_fleet(cfg, only=only, timeout_sec=5.0)
        started = up_fleet(cfg, only=only)
        return {"ok": bool(stopped["ok"] and started["ok"]), "down": stopped, "up": started}

    def pause(self, *, reason: str = "owner_pause", project_wide: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        flag = pause_fleet(cfg, reason=(reason or "owner_pause").strip(), project_wide=bool(project_wide))
        return {"ok": True, "paused": flag.name, "flag_path": str(flag)}

    def resume(self, *, project_wide: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        removed = resume_fleet(cfg, project_wide=bool(project_wide))
        still_project = cfg.paths.project_paused_flag.is_file()
        return {
            "ok": True,
            "removed": removed,
            "project_paused_remaining": still_project,
        }

    def spot_check(self, *, recent_minutes: int = 45, worker: str = "") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        target_w = ""
        if worker:
            target_w = normalize_worker_id(worker, allow_empty=False)
            if target_w not in cfg.worker_names:
                raise ValueError(f"Unknown worker '{target_w}'.")
        return run_spot_check(cfg, recent_minutes=max(1, min(1440, int(recent_minutes))), worker=target_w)

    def race_check(self, *, auto_nudge: bool = False, touch_unraced: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        return run_race_check(cfg, auto_nudge=bool(auto_nudge), touch_unraced=bool(touch_unraced))

    def send_nudge(self, worker: str, message: str, *, severity: str = "warn") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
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

    def prune_scratch_files(self, *, older_than_hours: float = 24.0, dry_run: bool = False, worker: str = "") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        target_w = ""
        if worker:
            target_w = normalize_worker_id(worker, allow_empty=False)
            if target_w not in cfg.worker_names:
                raise ValueError(f"Unknown worker '{target_w}'.")
        return prune_scratch(cfg, older_than_hours=float(older_than_hours), dry_run=bool(dry_run), worker=target_w)

    def prune_staged_artifacts(self, *, older_than_hours: float = 48.0, dry_run: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        return prune_merged_artifacts(cfg, older_than_hours=float(older_than_hours), dry_run=bool(dry_run))

    def get_doctor(self) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        report = collect_doctor_report(cfg)
        snap = probe_host()
        detected_handle = cfg.github_handle or detect_gh_handle(cfg)
        default_key = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"
        ssh_info = ensure_ssh_key(cfg, detected_handle, create=False)
        return {
            **report,
            "workspace_root": str(cfg.paths.root),
            "config_path": str(cfg.config_path),
            "detected_gh_handle": detected_handle,
            "default_ssh_key_path": str(default_key),
            "ssh_key_info": ssh_info,
            "profiles": _profile_comparison(snap),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
        }

    def generate_ssh_key(self, *, handle: str = "", key_path: str = "") -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        gh = (handle or "").strip() or cfg.github_handle or detect_gh_handle(cfg)
        if gh and not is_valid_github_handle(gh):
            raise ValueError(f"Invalid GitHub handle '{gh}'.")
        return ensure_ssh_key(cfg, gh, key_path or None, create=True)

    def start_provision_job(self, params: dict[str, Any]) -> dict[str, Any]:
        """Validate wizard parameters, save config, and launch background workspace provisioning."""
        if not isinstance(params, dict):
            raise ValueError("Provision request must be a JSON object.")

        ws_raw = str(params.get("workspace_dir") or "").strip()
        if ws_raw:
            self.switch_workspace(ws_raw, create_dir=True)

        cfg = self.load_config(allow_corrupt=True)
        gh = str(params.get("github_handle") or cfg.github_handle or "").strip()
        if not is_valid_github_handle(gh):
            raise ValueError("A valid GitHub handle is required before provisioning.")

        agg = str(params.get("aggressiveness") or cfg.aggressiveness or "balanced").strip().lower()
        if agg not in AGGRESSIVENESS_PROFILES:
            raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")

        errs: dict[str, str] = {}
        w_count = _parse_int_range(params.get("worker_count", len(cfg.worker_names)), "worker_count", 1, MAX_WORKERS, errs)
        s_count = _parse_int_range(params.get("submitter_count", cfg.submitter_count), "submitter_count", 1, 4, errs)
        if errs:
            raise ValueError("; ".join(f"{k}: {v}" for k, v in errs.items()))
        assert w_count is not None and s_count is not None

        sub_mode = str(params.get("submission_mode") or cfg.data.get("submission", {}).get("mode", "site")).strip().lower()
        if sub_mode not in ("site", "pr"):
            raise ValueError("Submission mode must be 'site' or 'pr'.")

        ssh_key_path = str(params.get("ssh_key_path") if "ssh_key_path" in params else (cfg.data.get("submission", {}).get("ssh_key_path") or "")).strip()
        if "\x00" in ssh_key_path:
            raise ValueError("Invalid SSH key path.")

        skip_clone = bool(params.get("skip_clone", False))
        skip_cache = bool(params.get("skip_cache", False))

        with self._prov_lock:
            if self._prov_job["status"] == "running":
                raise RuntimeError("A workspace provisioning job is already running.")
            job_id = uuid.uuid4().hex[:10]
            self._prov_job = {
                "id": job_id,
                "status": "running",
                "started_at": utc_now_iso(),
                "finished_at": "",
                "workspace_root": str(cfg.paths.root),
                "logs": [f"[wizard] Starting workspace provisioning at {cfg.paths.root}..."],
                "error": "",
                "result": None,
            }

        cfg.data["github_handle"] = gh
        cfg.data["aggressiveness"] = agg
        cfg.data["worker_count"] = w_count
        cfg.data["worker_names"] = default_worker_names(w_count)
        cfg.data["submitter_count"] = s_count
        cfg.data["submission"]["mode"] = sub_mode
        cfg.data["submission"]["ssh_key_path"] = ssh_key_path

        def _append(line: str) -> None:
            with self._prov_lock:
                self._prov_job["logs"].append(str(line))
                if len(self._prov_job["logs"]) > _MAX_PROV_LOG_LINES:
                    self._prov_job["logs"] = self._prov_job["logs"][-_MAX_PROV_LOG_LINES:]

        def _runner() -> None:
            try:
                res = provision_workspace(
                    cfg,
                    skip_clone=skip_clone,
                    skip_cache=skip_cache,
                    log_cb=_append,
                )
                with self._prov_lock:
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
                    self._prov_job["status"] = "error"
                    self._prov_job["error"] = str(exc)
                    self._prov_job["finished_at"] = utc_now_iso()

        t = threading.Thread(target=_runner, name=f"lts-provision-{job_id}", daemon=True)
        t.start()
        return self.get_provision_job(since=0)

    def get_provision_job(self, *, since: int = 0) -> dict[str, Any]:
        with self._prov_lock:
            logs = self._prov_job["logs"]
            start = max(0, min(int(since), len(logs)))
            return {
                "id": self._prov_job["id"],
                "status": self._prov_job["status"],
                "started_at": self._prov_job["started_at"],
                "finished_at": self._prov_job["finished_at"],
                "workspace_root": self._prov_job["workspace_root"],
                "total_lines": len(logs),
                "logs": logs[start:],
                "error": self._prov_job["error"],
                "result": self._prov_job["result"],
            }

    def get_prompts(self, *, regenerate: bool = False) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        ready_dir = cfg.paths.ready_prompts_dir
        if regenerate or (not (ready_dir / "overseer.md").is_file() and cfg.config_path.is_file()):
            generate_ready_prompts(cfg)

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
        cfg = self.load_config(allow_corrupt=True)
        snap = probe_host()
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
        dstat = daemon_status(cfg) if cfg.paths.daemons_dir.is_dir() else {"running_count": 0, "daemons": []}
        return {
            "config_path": str(cfg.config_path),
            "workspace_root": str(cfg.paths.root),
            "has_config": cfg.config_path.is_file(),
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
            "daemons_running": dstat.get("running_count", 0),
            "server_lease_cap": SERVER_LEASE_CAP,
            "max_workers": MAX_WORKERS,
            "backend_readonly": {
                "provider": str(cfg.data.get("backend", {}).get("provider") or "local"),
                "docs_ref": "docs/BACKEND_PLUGINS.md",
            },
        }

    def save_settings(self, payload: dict[str, Any], *, auto_regen_prompts: bool = True) -> dict[str, Any]:
        cfg = self.load_config(allow_corrupt=True)
        old_data = copy.deepcopy(cfg.data)
        validated, errors = validate_settings_payload(payload, old_data)
        if errors:
            return {"ok": False, "errors": errors}

        cfg.data = validated
        cfg.save()
        if cfg.paths.root.is_dir():
            _write_submit_env(cfg)

        # Compute exact reload impact for transparent operator UX
        hot_reloaded: list[str] = []
        if old_data.get("aggressiveness") != validated.get("aggressiveness"):
            hot_reloaded.append("aggressiveness")
        if old_data.get("resources") != validated.get("resources"):
            hot_reloaded.append("resources")
        if old_data.get("overseer") != validated.get("overseer"):
            hot_reloaded.append("overseer")

        daemon_sensitive_changed = (
            old_data.get("submitter_count") != validated.get("submitter_count")
            or old_data.get("submission") != validated.get("submission")
            or old_data.get("discovery") != validated.get("discovery")
            or old_data.get("tools") != validated.get("tools")
        )
        dstat = daemon_status(cfg) if cfg.paths.daemons_dir.is_dir() else {"running_count": 0}
        needs_daemon_restart = bool(daemon_sensitive_changed and dstat.get("running_count", 0) > 0)

        prompts_changed = (
            old_data.get("worker_names") != validated.get("worker_names")
            or old_data.get("aggressiveness") != validated.get("aggressiveness")
            or old_data.get("submitter_count") != validated.get("submitter_count")
            or old_data.get("github_handle") != validated.get("github_handle")
        )
        prompts_regenerated = False
        if auto_regen_prompts and prompts_changed and (cfg.paths.ready_prompts_dir.is_dir() or cfg.paths.oma_root.is_dir()):
            try:
                generate_ready_prompts(cfg)
                prompts_regenerated = True
            except FileNotFoundError:
                pass

        missing_workers = [
            w for w in cfg.worker_names if not (cfg.paths.worker_oma(w) / ".git").exists()
        ]
        missing_submitters = [
            s for s in cfg.submitter_names if not (cfg.paths.submitter_oma(s) / ".git").exists()
        ]
        needs_worktree_provision = bool(
            (cfg.paths.oma_root / ".git").exists() and (missing_workers or missing_submitters)
        )

        snap = probe_host()
        budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
        return {
            "ok": True,
            "errors": {},
            "config": copy.deepcopy(cfg.data),
            "budget": budget.to_dict(),
            "reload_impact": {
                "hot_reloaded": hot_reloaded,
                "needs_daemon_restart": needs_daemon_restart,
                "needs_worktree_provision": needs_worktree_provision,
                "missing_workers": missing_workers,
                "missing_submitters": missing_submitters,
                "prompts_regenerated": prompts_regenerated,
            },
        }

    def set_aggressiveness(self, mode: str) -> dict[str, Any]:
        m = (mode or "").strip().lower()
        if m not in AGGRESSIVENESS_PROFILES:
            raise ValueError("Speed mode must be 'quiet', 'balanced', or 'max'.")
        return self.save_settings({"aggressiveness": m}, auto_regen_prompts=True)
