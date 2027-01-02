"""Worker launch bundles and sanctioned CLI pool runner for lts-fleet.

Respects strict provider boundaries:
  - IDE/MCP-attached harnesses (e.g. `generic-mcp`) are never UI-automated;
    they return structured MCP launch bundles for attaching via the registered MCP server.
  - Sanctioned CLI harnesses (`antigravity`, `claude-code`, `codex`, `gemini-cli`, `grok-build`) run as
    isolated per-worker background sessions inside their own `workers/solver-<id>` directories
    with bounded logs and atomic `{pid, boot_id, proc_start}` records.
  - Stopping pool workers strictly verifies `{pid, boot_id, proc_start}` identity before
    signaling and never kills processes by generic executable name.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import errno
import hashlib
import inspect
import json
import logging
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Collection

from .. import safety_triggers as _safety_triggers
from ..claims import is_paused, set_worker_cooldown
from ..config import (
    FleetConfig,
    VALID_HARNESSES,
    VALID_POOL_EFFORTS,
    _win_expand_short_names,
    apply_win_private_acl,
    atomic_write_text,
    build_clean_subprocess_env,
    detect_portable_bin_dir,
    effective_pool_account_group,
    ensure_contained_path,
    file_lock,
    is_embedded_bundle_runtime,
    is_link_or_junction,
    normalize_worker_id,
    open_atomic_append_log,
    redact_text_secrets,
    resolve_console_python,
    validate_pool_model,
    which_no_cwd,
)
from .codex_home import (
    codex_global_auth_changed,
    fleet_codex_home_dir,
    has_live_codex_cli_process,
    prepare_fleet_codex_home,
    prepare_fleet_codex_home_with_status,
    resolve_source_codex_home,
)
from ..daemon_ctl import (
    ensure_shared_mcp_daemon,
    list_managed_daemon_records,
    read_live_shared_mcp_endpoint,
    should_stop_daemon,
)
from ..events import log_event, publish_bus_event, utc_now_iso
from ..safety_triggers import detect_api_safety_refusal
from ..resources import (
    boot_id_matches,
    hidden_subprocess_kwargs,
    host_boot_id,
    pid_is_alive,
    process_start_id,
    terminate_process_tree,
)
from .registry import (
    CLAUDE_WORKSPACE_ALLOWED_TOOLS,
    CLAUDE_WORKSPACE_DENY_RULES,
    MCP_SERVER_NAME,
    _detect_portable_bundle_bin,
    _resolve_first_binary,
    _toml_format_value,
    build_mcp_server_entry,
    register_harness_mcp,
)

_LOG = logging.getLogger(__name__)
_ORIG_SHUTIL_WHICH = shutil.which


def _safe_which(cmd: str) -> str | None:
    """Resolve executable via `which_no_cwd` while honoring one-arg `shutil.which` test patches."""
    cur_which = shutil.which
    if cur_which is _ORIG_SHUTIL_WHICH:
        return which_no_cwd(cmd)

    def _compat(c: str, path: str | None = None) -> str | None:
        try:
            return cur_which(c) if path is None else cur_which(c, path=path)
        except TypeError:
            return cur_which(c)

    return which_no_cwd(cmd, _which_fn=_compat)

CLI_DISPATCH_HARNESSES: frozenset[str] = frozenset(
    {
        "antigravity",
        "claude-code",
        "codex",
        "gemini-cli",
        "grok-build",
    }
)

_CLI_BINARY_CANDIDATES: dict[str, tuple[str, ...]] = {
    "antigravity": ("agy",),
    "claude-code": ("claude",),
    "codex": ("codex",),
    "gemini-cli": ("gemini",),
    "grok-build": ("grok-build", "grok"),
}

_EFFORT_SUPPORTED_HARNESSES: frozenset[str] = frozenset({"antigravity", "claude-code", "codex"})
_AGY_EFFORT_SUFFIX_RE = re.compile(r"^(.*?)-(low|medium|high|xhigh|max)$", re.I)
_CLAUDE_ALLOWED_TOOLS: str = ",".join(CLAUDE_WORKSPACE_ALLOWED_TOOLS)
_CLAUDE_DISALLOWED_TOOLS: str = ",".join(CLAUDE_WORKSPACE_DENY_RULES)
_HARNESS_API_KEY_ENV: dict[str, tuple[str, ...]] = {
    "antigravity": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "codex": ("OPENAI_API_KEY",),
    "claude-code": ("ANTHROPIC_API_KEY",),
    "gemini-cli": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "grok-build": ("XAI_API_KEY",),
}
_DISPATCH_LOCK_NAME = ".dispatch.lock"
_DISPATCH_LOCK_TIMEOUT_SEC = 15.0
_STARTUP_STABILITY_SEC = 0.35
_MAX_BACKOFF_SEC = 3600
_LIVE_LOG_KEEP_TAIL_BYTES = 16384
_SESSION_HEADER_MAX_SCAN_BYTES = 16 * 1024 * 1024  # 16 MiB cap on backward banner scan
_SESSION_HEADER_CACHE_MAX = 64
_SESSION_HEADER_CACHE_LOCK = threading.Lock()
_SESSION_HEADER_CACHE: dict[tuple[str, int | None], tuple[int, int, int, tuple[str, ...]]] = {}
_LAST_SPAWN_OFFSET = threading.local()
_CODEX_NEGATIVE_FLAG_TTL_SEC = 60.0
_UNSET: Any = object()
_QUOTA_ERROR_RE = re.compile(
    r"(?i)(?:"
    r"(?:http(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+|error[\s:]+)429\b|"
    r"\b429\s+(?:too\s+many\s+requests|rate[\s_-]?limit)|"
    r"too\s+many\s+requests|"
    r"rate[\s_-]?limit\s+(?:exceeded|reached|error|hit)|"
    r"hit\s+(?:your\s+|the\s+)?rate[\s_-]?limit|"
    r"quota[\s_-]?(?:exceeded|exhausted|reached)|"
    r"exceeded\s+(?:your\s+)?(?:current\s+)?quota|"
    r"insufficient_quota|"
    r"resource_exhausted|"
    r"(?:usage|spend(?:ing)?|billing|monthly|daily|hourly|weekly|credit)\s+limit\s+(?:reached|exceeded|hit)|"
    r"billing\s+(?:quota|hard\s+limit)|"
    r"credit\s+balance\s+is\s+too\s+low|"
    r"out\s+of\s+(?:credits|quota)|"
    r"you['\u2019]ve\s+hit\s+your\s+(?:(?:usage|spend(?:ing)?|billing|monthly|daily|hourly|weekly|credit)\s+)*limit\b|"
    r"(?:hit|reached|exceeded)\s+(?:your|the)\s+(?:(?:usage|spend(?:ing)?|billing|monthly|daily|hourly|weekly|credit)\s+)+limit\b"
    r")"
)
_EXPLICIT_QUOTA_OVERRIDE_RE = re.compile(
    r"(?i)(?:"
    r"(?:http(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+|error[\s:]+)429\b|"
    r"\b429\s+(?:too\s+many\s+requests|rate[\s_-]?limit)|"
    r"too\s+many\s+requests|"
    r"rate[\s_-]?limit\s+(?:exceeded|reached|hit)|"
    r"insufficient_quota|"
    r"resource_exhausted|"
    r"quota[\s_-]?(?:exceeded|exhausted)|"
    r"(?:usage|spend(?:ing)?|billing|monthly|daily|hourly|weekly|credit)\s+limit\s+(?:reached|exceeded|hit)|"
    r"credit\s+balance\s+is\s+too\s+low|"
    r"out\s+of\s+(?:credits|quota)|"
    r"you['\u2019]ve\s+hit\s+your\s+(?:(?:usage|spend(?:ing)?|billing|monthly|daily|hourly|weekly|credit)\s+)*limit\b|"
    r"(?:hit|reached|exceeded)\s+(?:your|the)\s+(?:(?:usage|spend(?:ing)?|billing|monthly|daily|hourly|weekly|credit)\s+)+limit\b"
    r")"
)
_AUTH_OR_ACCOUNT_ERROR_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:http(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+|error[\s:]+)401\b|"
    r"\bunauthorized\b|"
    r"\bunauthenticated\b|"
    r"invalid_api_key|"
    r"authentication\s+(?:failed|error|required)|"
    r"(?:token|session|auth)\s+(?:expired|invalid|revoked)|"
    r"token_revoked|"
    r"refresh\s+token\s+(?:was\s+)?revoked|"
    r"invalidated\s+oauth\s+token|"
    r"invalid_token|"
    r"account\s+(?:switched|changed)|"
    r"logged\s+out|"
    r"re-?authenticate|"
    r"please\s+(?:log|sign)\s+in"
    r")"
)
_PROMPT_PROSE_LINE_RE = re.compile(
    r"^(?:#|>|[-*]\s+(?!\s*(?:(?:api\s+)?error|429\b|401\b|rate[\s_-]?limit|quota|unauthorized|unauthenticated)\b)|\d+\.\s+\*\*|===\s+lts-fleet\s+)",
    re.I,
)
_UPSTREAM_NON_LLM_LINE_RE = re.compile(
    r"(?i)(?:"
    r"github\.com|api\.github\.com|raw\.githubusercontent\.com|codex_apps/github|github\.(?:fetch_file|search_prs|list_pr)|"
    r"\braw\s+file\s+server\b|lefttosolve\.com|\bapi_429_backoff\b|"
    r"\[lease\]|desk\s+lease\s+unavailable|/api/desk/|/api/problems/|"
    r"\[warn\]\s+live\s+race\s+check|\[fetch\]|\[submit\]|not\s+the\s+rate[- ]limited\s+api|"
    r"rpc\s+failed|curl\s+22|git\s+fetch|ls-remote|"
    r"upstream\s+conflict|pre-send\s+git\s+fetch|\boma\.sh\b"
    r")"
)
_VALID_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB per worker log before single-generation rotation
_SPAWNED_PROCS: dict[int, subprocess.Popen[bytes]] = {}
_SPAWNED_PROCS_LOCK = threading.Lock()


def _harness_supports_effort(harness: str) -> bool:
    h = (harness or "").strip().lower()
    if h not in CLI_DISPATCH_HARNESSES:
        return True
    return h in _EFFORT_SUPPORTED_HARNESSES


def _parse_record_pid(meta: dict[str, Any] | None) -> int | None:
    if not isinstance(meta, dict):
        return None
    raw_pid = meta.get("pid")
    if raw_pid is None or isinstance(raw_pid, (bool, float)):
        return None
    try:
        val = int(raw_pid)
    except (TypeError, ValueError):
        return None
    return val if val > 0 else None


def _dispatch_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.daemons_dir / _DISPATCH_LOCK_NAME


def _pool_state_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.pool_state_file.with_name(cfg.paths.pool_state_file.name + ".lock")


def _stop_sentinel_path(cfg: FleetConfig, daemon_name: str) -> Path:
    return cfg.paths.daemons_dir / f"{daemon_name}.stop"


def _write_stop_sentinel(cfg: FleetConfig, daemon_name: str, meta: dict[str, Any]) -> None:
    pid_val = _parse_record_pid(meta)
    if pid_val is None or _is_protected_pid(pid_val):
        return
    sp = _stop_sentinel_path(cfg, daemon_name)
    if is_link_or_junction(sp) or is_link_or_junction(sp.parent):
        return
    payload = {
        "pid": pid_val,
        "boot_id": str(meta.get("boot_id") or "").strip(),
        "proc_start": str(meta.get("proc_start") or "").strip(),
        "ts": utc_now_iso(),
    }
    try:
        atomic_write_text(sp, json.dumps(payload, indent=2, allow_nan=False) + "\n")
    except OSError:
        pass


def _clear_stop_sentinel(cfg: FleetConfig, daemon_name: str) -> None:
    sp = _stop_sentinel_path(cfg, daemon_name)
    if is_link_or_junction(sp) or is_link_or_junction(sp.parent):
        return
    try:
        sp.unlink(missing_ok=True)
    except OSError:
        pass


def _prune_spawned_procs() -> None:
    with _SPAWNED_PROCS_LOCK:
        for pid in list(_SPAWNED_PROCS):
            proc = _SPAWNED_PROCS.get(pid)
            if proc is None or proc.poll() is not None:
                _SPAWNED_PROCS.pop(pid, None)


def _reap_if_direct_child(pid: int) -> None:
    if pid <= 0:
        return
    with _SPAWNED_PROCS_LOCK:
        tracked = _SPAWNED_PROCS.get(pid)
        if tracked is not None:
            if tracked.poll() is not None:
                _SPAWNED_PROCS.pop(pid, None)
            return
    if sys.platform == "win32":
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except OSError:
        pass


def _normalize_pool_name(pool_name: str, *, allow_empty: bool = False) -> str:
    p = (pool_name or "").strip().lower()
    if not p:
        if allow_empty:
            return ""
        raise ValueError("Pool name cannot be empty.")
    if ".." in p or "/" in p or "\\" in p or not _VALID_POOL_NAME_RE.fullmatch(p):
        raise ValueError(f"Invalid pool name {pool_name!r}: must match ^[a-z0-9][a-z0-9_-]{{0,63}}$.")
    return p


def _find_pool(cfg: FleetConfig, pool_name: str) -> dict[str, Any]:
    target = _normalize_pool_name(pool_name, allow_empty=False)
    for pool in cfg.pools:
        if str(pool.get("name") or "").strip().lower() == target:
            return pool
    configured = ", ".join(str(p.get("name") or "") for p in cfg.pools)
    raise ValueError(f"Unknown pool {pool_name!r}; configured pools: {configured}.")


def _resolve_cli_binary(harness: str) -> str | None:
    cands = _CLI_BINARY_CANDIDATES.get(harness, ())
    for cand in cands:
        found = _safe_which(cand)
        if found:
            return found
    return _resolve_first_binary(cands) if cands else None


def _pool_record_path(cfg: FleetConfig, pool_name: str, worker: str) -> Path:
    return cfg.paths.daemons_dir / f"pool_{pool_name}_{worker}.json"


def _pool_log_path(cfg: FleetConfig, pool_name: str, worker: str) -> Path:
    return cfg.paths.daemon_logs_dir / f"pool_{pool_name}_{worker}.log"


def _read_json_record(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or is_link_or_junction(path):
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _parse_iso_epoch(raw: str) -> float | None:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _read_active_cooldown(path: Path, now: float) -> dict[str, Any] | None:
    """Strictly read-only check of a cooldown record under `claims/cooldowns/`."""
    rec = _read_json_record(path)
    if rec is None:
        return None
    until_raw = rec.get("until_epoch")
    until_epoch: float | None = None
    if isinstance(until_raw, (int, float)) and not isinstance(until_raw, bool) and math.isfinite(float(until_raw)):
        until_epoch = float(until_raw)
    if until_epoch is None:
        until_epoch = _parse_iso_epoch(str(rec.get("until_utc") or ""))
    if until_epoch is None or not math.isfinite(until_epoch) or until_epoch <= now:
        return None
    out = dict(rec)
    out["until_epoch"] = until_epoch
    out["remaining_sec"] = round(max(0.0, until_epoch - now), 1)
    return out


def _is_protected_pid(pid: int) -> bool:
    """Return True if `pid` is a non-targetable system, self, or parent PID."""
    if pid <= 1:
        return True
    if pid == os.getpid():
        return True
    ppid = os.getppid() if hasattr(os, "getppid") else 0
    if ppid > 0 and pid == ppid:
        return True
    return False


def _inspect_record_liveness(meta: dict[str, Any]) -> tuple[bool, bool, str]:
    """Verify PID liveness + boot_id + proc_start identity.

    Returns `(is_alive, identity_verified, reason)`.
    """
    pid = _parse_record_pid(meta)
    if pid is None:
        return False, False, "invalid_pid"
    if _is_protected_pid(pid):
        return False, False, "protected_pid"

    rec_boot = str(meta.get("boot_id") or "").strip()
    cur_boot = host_boot_id()
    if rec_boot and cur_boot and not boot_id_matches(rec_boot, cur_boot):
        return False, False, "boot_mismatch"

    allow_perm = sys.platform == "win32"
    if not pid_is_alive(pid, treat_permission_error_alive=allow_perm):
        return False, False, "process_dead"

    rec_start = str(meta.get("proc_start") or "").strip()
    cur_start = process_start_id(pid)
    if rec_start and cur_start and cur_start != rec_start:
        return False, False, "pid_reused"

    boot_ok = (not cur_boot) or (bool(rec_boot) and boot_id_matches(rec_boot, cur_boot))
    start_ok = bool(rec_start) and bool(cur_start) and rec_start == cur_start
    verified = boot_ok and start_ok
    return True, verified, "alive" if verified else "unverified_identity"


def _copy_capped_tail(src: Path, dst: Path, max_bytes: int) -> None:
    size = src.stat().st_size
    start = max(0, size - max_bytes)
    with src.open("rb") as rf, dst.open("wb") as wf:
        if start > 0:
            rf.seek(start)
        while True:
            chunk = rf.read(65536)
            if not chunk:
                break
            wf.write(chunk)


def _rotate_log_if_needed(log_path: Path, max_bytes: int = _MAX_LOG_BYTES) -> None:
    """Safely copytruncate-rotate a log under `.rotate.lock` so open FDs remain attached."""
    if is_link_or_junction(log_path):
        raise OSError(f"Refusing to write worker log through symlink/junction: {log_path}")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        if not log_path.is_file() or log_path.stat().st_size <= max_bytes:
            return
    except OSError:
        return
    lock_path = log_path.with_name(f"{log_path.name}.rotate.lock")
    if is_link_or_junction(lock_path):
        return
    try:
        with file_lock(lock_path, timeout_sec=1.5) as have_lock:
            if not have_lock or is_link_or_junction(log_path) or not log_path.is_file():
                return
            orig_st = log_path.stat()
            if orig_st.st_size <= max_bytes:
                return
            preserved = b""
            if log_path.name.startswith(("pool_", "overseer_")) and not _is_json_log_path(log_path):
                hdr_lines = _read_latest_session_header(log_path)
                hdr_bytes = ("\n".join(hdr_lines) + "\n").encode("utf-8", errors="replace") if hdr_lines else b""
                tail_bytes = b""
                try:
                    with log_path.open("rb") as rf:
                        if orig_st.st_size > _LIVE_LOG_KEEP_TAIL_BYTES:
                            rf.seek(orig_st.st_size - _LIVE_LOG_KEEP_TAIL_BYTES)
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
            backup = log_path.with_name(log_path.name + ".1")
            if is_link_or_junction(backup):
                return
            tmp_backup = log_path.with_name(f".{log_path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.rot")
            try:
                _copy_capped_tail(log_path, tmp_backup, max_bytes)
                os.replace(tmp_backup, backup)
                if is_link_or_junction(log_path):
                    return
                with log_path.open("r+b") as fh:
                    fh.seek(0)
                    if preserved:
                        fh.write(preserved)
                    fh.truncate()
                    fh.flush()
            finally:
                try:
                    tmp_backup.unlink(missing_ok=True)
                except OSError:
                    pass
    except OSError:
        pass


def _tail_log_lines(log_path: Path, max_lines: int = 10) -> list[str]:
    if not log_path.is_file() or is_link_or_junction(log_path):
        return []
    try:
        raw = log_path.read_bytes()
        snippet = raw[-8192:].decode("utf-8", errors="replace")
        lines = [ln.rstrip() for ln in snippet.splitlines() if ln.strip()]
        return lines[-max_lines:]
    except OSError:
        return []


def _read_log_since_offset(log_path: Path, offset: int, *, max_bytes: int = 32768) -> str:
    if not log_path.is_file() or is_link_or_junction(log_path):
        return ""
    if offset < 0 and _is_json_log_path(log_path):
        return ""
    try:
        size = log_path.stat().st_size
        if size <= 0 or (0 <= offset == size):
            return ""
        if offset > size:
            # File was truncated/rotated concurrently; avoid replaying stale JSON/JSONL tails.
            if _is_json_log_path(log_path):
                start = 0
            else:
                start = max(0, size - max_bytes)
        else:
            start = offset if offset >= 0 else max(0, size - max_bytes)
        truncated_head = False
        if size - start > max_bytes:
            start = size - max_bytes
            truncated_head = True
        with log_path.open("rb") as fh:
            fh.seek(start)
            raw = fh.read(max_bytes)
        if truncated_head and raw:
            nl = raw.find(b"\n")
            if nl != -1 and nl + 1 < len(raw):
                raw = raw[nl + 1 :]
            else:
                # Single oversized line: drop leading UTF-8 continuation bytes only.
                idx = 0
                while idx < len(raw) and 0x80 <= raw[idx] < 0xC0:
                    idx += 1
                raw = raw[idx:]
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _slice_latest_session_tail(output_text: str, *, max_bytes: int = 3072) -> list[str]:
    """Return up to 25 non-prose, non-upstream lines from the latest session tail."""
    raw = (output_text or "").strip()
    if not raw:
        return []
    last_banner = -1
    for marker in ("=== lts-fleet pool start @", "=== lts-fleet overseer check-in @"):
        pos = raw.rfind(marker)
        if pos > last_banner:
            last_banner = pos
    if last_banner >= 0:
        raw = raw[last_banner:]
    tail_slice = raw[-max_bytes:]
    filtered = [
        ln.strip()
        for ln in tail_slice.splitlines()
        if ln.strip()
        and not _PROMPT_PROSE_LINE_RE.match(ln.strip())
        and not _UPSTREAM_NON_LLM_LINE_RE.search(ln.strip())
    ]
    return filtered[-25:]


def detect_quota_hit(returncode: int | None, output_text: str) -> str:
    """Return a normalized quota-hit reason string only when the exit tail shows a real rate/quota error."""
    if returncode == 0:
        return ""
    tail_lines = _slice_latest_session_tail(output_text)
    if not tail_lines:
        return ""
    tail_text = "\n".join(tail_lines)
    if _AUTH_OR_ACCOUNT_ERROR_RE.search(tail_text) and not _EXPLICIT_QUOTA_OVERRIDE_RE.search(tail_text):
        return ""
    match = _QUOTA_ERROR_RE.search(tail_text)
    if match is None:
        return ""
    token = re.sub(r"\s+", "_", match.group(0).strip().lower())[:48]
    return f"quota_hit:{token}" if token else "quota_hit"


def detect_auth_error(returncode: int | None, output_text: str) -> str:
    """Return a normalized auth-error reason string when the latest session tail indicates revoked/expired auth."""
    if returncode == 0:
        return ""
    tail_lines = _slice_latest_session_tail(output_text)
    if not tail_lines:
        return ""
    tail_text = "\n".join(tail_lines)
    if _EXPLICIT_QUOTA_OVERRIDE_RE.search(tail_text):
        return ""
    match = _AUTH_OR_ACCOUNT_ERROR_RE.search(tail_text)
    if match is None:
        return ""
    token = re.sub(r"\s+", "_", match.group(0).strip().lower())[:48]
    return f"auth_error:{token}" if token else "auth_error"


_IDLE_NO_SUPPLY_EXIT_RE = re.compile(
    r"(?i)(?:\bidle_no_supply\b"
    r"|\b(?:pool_dry|queue_exhausted)\b"
    r"|\b(?:pool[- ]dry|dry[- ]pool)\b"
    r"|\b(?:no|zero)\s+(?:closable|viable|actionable|tractable)\s+(?:targets?|leaves?|supply|work)\b"
    r"|\bzero\s+(?:tractable\s+)?supply\b"
    r"|\brun\s+out\s+of\s+tractable\b"
    r"|\bstopped\s+rather\s+than\s+(?:keep\s+)?re-?scanning\b"
    r"|\bstopped\s+the\s+claim\s+loop\b"
    r"|\bsupply\s+is\s+(?:gone|exhausted)\b"
    r"|\bsame\s+exhausted\s+queues?\b"
    r"|\bmarking\s+`?[a-z0-9_-]+`?\s+as\s+having\s+no\s+work\b"
    r"|\bwill\s+pick\s+up\s+work\s+again\s+once\s+(?:new|the\s+overseer)\b"
    r"|\bnothing\s+left\s+that\s+can\s+be\s+proved\b"
    r"|\bstopped\s+(?:scanning\s+)?instead\s+of\s+(?:repeating|re-?scanning|re-?running)\b"
    r"|\bending\s+here\s+breaks\s+the\s+prompt\b"
    r"|\bnever-exit\s+rule\b"
    r"|\bstanding\s+down:\s+there\s+is\s+nothing\b"
    r"|\bnext\s+useful\s+run\s+is\s+once\b)"
)

_POOL_START_TS_RE = re.compile(
    r"^===\s+lts-fleet\s+pool\s+start\s+@\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\b",
    re.M,
)
_CRASH_TAIL_RE = re.compile(
    r"(?i)(?:traceback\s+\(most\s+recent\s+call\s+last\)|exited\s+unexpectedly|"
    r"\bfatal:|\bsigkill\b|\beconnreset\b|\bsegfault\b|\bunhandled\s+exception\b)"
)
_WORK_EVENT_NAMES = frozenset(
    {"compile", "compile_ok", "compile_fail", "handoff", "submit", "submit_ok", "proof_verified", "claim"}
)


def _latest_session_start_epoch(output_text: str) -> float | None:
    matches = _POOL_START_TS_RE.findall(output_text or "")
    if not matches:
        return None
    try:
        return datetime.strptime(matches[-1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _event_epoch(ev: dict[str, Any]) -> float | None:
    raw_ep = ev.get("ts_epoch")
    if isinstance(raw_ep, (int, float)) and not isinstance(raw_ep, bool) and math.isfinite(raw_ep):
        return float(raw_ep)
    raw_ts = str(ev.get("ts") or "").strip()
    if not raw_ts:
        return None
    try:
        return datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _worker_had_dry_bus_or_zero_compile_exit(
    cfg: FleetConfig,
    worker: str,
    tail_txt: str,
    log_mtime: float,
    *,
    session_start_ep: float | None = None,
) -> bool:
    """Detect dry-pool exits via recent POOL_DRY/QUEUE_EXHAUSTED bus events or clean zero-compile sessions."""
    w = normalize_worker_id(worker)
    if not w:
        return False
    if detect_auth_error(1, tail_txt) or detect_quota_hit(1, tail_txt) or detect_api_safety_refusal(1, tail_txt):
        return False

    # Signal 1: structured bus event posted by this worker near log_mtime
    bus_path = cfg.paths.claims_dir / "armada_bus.jsonl"
    if not is_link_or_junction(cfg.paths.claims_dir) and not is_link_or_junction(bus_path) and bus_path.is_file():
        try:
            bst = bus_path.stat()
            with bus_path.open("rb") as fh:
                if bst.st_size > 32768:
                    fh.seek(bst.st_size - 32768)
                bus_tail = fh.read(32768).decode("utf-8", errors="replace")
            w_pat = re.compile(rf"(?i)\bsolver[- ]{re.escape(w)}\b")
            for line in bus_tail.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("event_type") or "").upper() not in ("POOL_DRY", "QUEUE_EXHAUSTED"):
                    continue
                ev_ep = _event_epoch(entry)
                if ev_ep is None or not (log_mtime - 600.0 <= ev_ep <= log_mtime + 30.0):
                    continue
                payload = entry.get("payload") if isinstance(entry.get("payload"), dict) else {}
                pw = normalize_worker_id(str(payload.get("worker") or ""))
                if pw == w or w_pat.search(str(entry.get("summary") or "")):
                    return True
        except OSError:
            pass

    # Signal 2: crash-safe clean zero-compile session
    tail_lines = _slice_latest_session_tail(tail_txt)
    body = "\n".join(tail_lines).strip()
    if len(body) < 120 or _CRASH_TAIL_RE.search(body):
        return False
    start_ep = session_start_ep if session_start_ep is not None else _latest_session_start_epoch(tail_txt)
    if start_ep is None or (log_mtime - start_ep) < 30.0:
        return False

    ev_path = cfg.paths.events_file
    if not is_link_or_junction(ev_path) and ev_path.is_file():
        try:
            est = ev_path.stat()
            chunk_sz = 65536
            max_scan = 2 * 1024 * 1024
            scanned = 0
            pos = est.st_size
            carry = b""
            with ev_path.open("rb") as fh:
                while pos > 0 and scanned < max_scan:
                    read_sz = min(chunk_sz, pos, max_scan - scanned)
                    pos -= read_sz
                    scanned += read_sz
                    fh.seek(pos)
                    blk = fh.read(read_sz) + carry
                    lines_b = blk.split(b"\n")
                    if pos > 0:
                        carry = lines_b[0]
                        lines_b = lines_b[1:]
                    else:
                        carry = b""
                    saw_older = False
                    for raw_ln in reversed(lines_b):
                        s = raw_ln.decode("utf-8", errors="replace").strip()
                        if not s.startswith("{"):
                            continue
                        try:
                            ev = json.loads(s)
                        except ValueError:
                            continue
                        if not isinstance(ev, dict):
                            continue
                        ev_ep = _event_epoch(ev)
                        if ev_ep is None:
                            continue
                        if ev_ep < start_ep - 2.0:
                            saw_older = True
                            break
                        if normalize_worker_id(str(ev.get("worker") or "")) != w:
                            continue
                        ev_name = str(ev.get("event") or ev.get("kind") or "").strip().lower()
                        if ev_name in _WORK_EVENT_NAMES or ev_name.startswith(("compile", "handoff", "submit")):
                            return False
                    if saw_older:
                        break
        except OSError:
            pass
    return True


_QUEUE_SUPPLY_FP_FILE = ".queue_supply_fp.json"
_MAX_OVERSEER_WAKE_PER_TICK = 3
_STRATEGY_OPERATIONAL_KEYS: tuple[str, ...] = (
    "primary_mode",
    "max_depth",
    "allow_deep_closers",
    "deep_closer_max_open",
    "deep_closer_max_depth",
    "prefer_fast_wins",
    "prefer_untouched_gems",
    "avoid_h4_leftovers",
    "include_rescues",
    "boost_families",
    "suppress_families",
    "worker_overrides",
)
# (claims_dir_scope, kind:sp|ok) -> (mtime, fp, changed_epoch)
_QUEUE_SUPPLY_STATE: dict[tuple[str, str], tuple[float, str, float]] = {}


def _strategy_functional_changed_epoch(
    cfg: FleetConfig,
    strat_p: Path,
    fp_state: dict[str, Any],
    *,
    log_mtime: float,
) -> float:
    """Return mtime of the last operational (non-cosmetic) change to `strategy.json`."""
    if is_link_or_junction(strat_p) or not strat_p.is_file():
        return 0.0
    try:
        strat_mtime = float(strat_p.stat().st_mtime)
        raw_obj = json.loads(strat_p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return 0.0
    if not isinstance(raw_obj, dict):
        return 0.0
    op_view = {k: raw_obj.get(k) for k in _STRATEGY_OPERATIONAL_KEYS if k in raw_obj}
    fp = hashlib.sha256(json.dumps(op_view, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    prev_ent = fp_state.get("strategy")
    prev_fp = str(prev_ent.get("fp")) if isinstance(prev_ent, dict) and prev_ent.get("fp") is not None else None
    prev_changed = float(prev_ent.get("changed", 0.0)) if isinstance(prev_ent, dict) else 0.0
    if prev_fp is None:
        changed = strat_mtime if strat_mtime > log_mtime + 1.0 else 0.0
    elif prev_fp != fp:
        changed = strat_mtime
    else:
        changed = prev_changed
    if (
        not isinstance(prev_ent, dict)
        or prev_ent.get("mtime") != strat_mtime
        or prev_ent.get("fp") != fp
        or prev_ent.get("changed") != changed
    ):
        fp_state["strategy"] = {"mtime": strat_mtime, "fp": fp, "changed": changed}
        _save_queue_supply_fp(cfg, fp_state)
    return changed


def _claims_scope_key(cfg: FleetConfig) -> str:
    try:
        return str(cfg.paths.claims_dir.resolve())
    except OSError:
        return str(cfg.paths.claims_dir)


def _load_queue_supply_fp(cfg: FleetConfig) -> dict[str, Any]:
    fp_path = cfg.paths.claims_dir / _QUEUE_SUPPLY_FP_FILE
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(fp_path) or not fp_path.is_file():
        return {"entries": {}}
    try:
        raw = json.loads(fp_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            if not isinstance(raw.get("entries"), dict):
                raw["entries"] = {}
            return raw
    except (OSError, ValueError, TypeError):
        pass
    return {"entries": {}}


def _save_queue_supply_fp(cfg: FleetConfig, state: dict[str, Any]) -> None:
    fp_path = cfg.paths.claims_dir / _QUEUE_SUPPLY_FP_FILE
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(fp_path):
        return
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(fp_path, json.dumps(state, separators=(",", ":")) + "\n")
    except OSError:
        pass


def _queue_supply_changed_epoch(
    cfg: FleetConfig,
    qp: Path,
    *,
    kind: str,
    steps_paused: bool,
    fp_state: dict[str, Any],
) -> float:
    """Epoch when genuinely new actionable target IDs appeared in the queue (restart-safe)."""
    del steps_paused  # Keep reduced roots matching queue inclusion even while steps are paused.
    try:
        if is_link_or_junction(qp) or not qp.is_file():
            return 0.0
        mtime = float(qp.stat().st_mtime)
    except OSError:
        return 0.0
    scope = _claims_scope_key(cfg)
    fp_key = f"{kind}:ids"
    mem_key = (scope, fp_key)
    prev_mem = _QUEUE_SUPPLY_STATE.get(mem_key)
    if prev_mem is not None and prev_mem[0] == mtime:
        return prev_mem[2]
    try:
        data = json.loads(qp.read_text(encoding="utf-8"))
        raw_items = data.get("items") if isinstance(data, dict) else data
        cur_ids: set[str] = set()
        for it in (raw_items or []):
            if not isinstance(it, dict):
                continue
            tid = str(it.get("id") if kind == "root" else (it.get("rid") or it.get("id") or "")).strip()
            if tid:
                cur_ids.add(tid)
        sorted_ids = sorted(cur_ids)
        fp = hashlib.sha256("\n".join(sorted_ids).encode("utf-8")).hexdigest()
    except (OSError, ValueError, AttributeError, TypeError):
        return mtime

    entries = fp_state.setdefault("entries", {})
    prev_ent = entries.get(fp_key) if isinstance(entries, dict) else None
    prev_ids_raw = prev_ent.get("seen_ids") if isinstance(prev_ent, dict) else None
    prev_ids = {str(x) for x in prev_ids_raw} if isinstance(prev_ids_raw, list) else None
    prev_changed = float(prev_ent.get("changed", 0.0)) if isinstance(prev_ent, dict) else 0.0
    if prev_ids is None:
        # First sight: record baseline without falsely waking idle solvers.
        changed = 0.0
    elif cur_ids - prev_ids:
        changed = mtime
    else:
        changed = prev_changed
    _QUEUE_SUPPLY_STATE[mem_key] = (mtime, fp, changed)
    if (
        not isinstance(prev_ent, dict)
        or prev_ent.get("mtime") != mtime
        or prev_ent.get("fp") != fp
        or prev_ent.get("changed") != changed
        or prev_ids != cur_ids
    ):
        entries[fp_key] = {
            "mtime": mtime,
            "fp": fp,
            "changed": changed,
            "seen_ids": sorted_ids[:2000],
        }
        _save_queue_supply_fp(cfg, fp_state)
    return changed


def detect_idle_no_supply_exit(output_text: str) -> bool:
    """Return True when the latest session tail indicates a clean exit due to exhausted supply."""
    if detect_auth_error(1, output_text) or detect_quota_hit(1, output_text) or detect_api_safety_refusal(1, output_text):
        return False
    tail_lines = _slice_latest_session_tail(output_text)
    if not tail_lines:
        return False
    return bool(_IDLE_NO_SUPPLY_EXIT_RE.search("\n".join(tail_lines)))


def _has_nonempty_queue_supply(cfg: FleetConfig) -> bool:
    """Return True when either tree_queue or root_queue currently holds at least one item."""
    for qp in (cfg.paths.tree_queue, cfg.paths.root_queue):
        if is_link_or_junction(qp) or not qp.is_file():
            continue
        try:
            data = json.loads(qp.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError, TypeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("items"), list) and len(data["items"]) > 0:
            return True
    return False


def idle_exit_backoff_remaining_sec(
    cfg: FleetConfig,
    log_path: Path | None,
    *,
    now: float | None = None,
    idle_cooldown_sec: float = 900.0,
    worker: str = "",
) -> float:
    """Return remaining backoff seconds for a worker that cleanly exited on exhausted supply."""
    if log_path is None:
        return 0.0
    lp = Path(log_path)
    if is_link_or_junction(lp) or not lp.is_file():
        return 0.0
    if _has_nonempty_queue_supply(cfg):
        return 0.0
    try:
        st = lp.stat()
        with lp.open("rb") as fh:
            if st.st_size > 8192:
                fh.seek(st.st_size - 8192)
            tail_txt = fh.read(8192).decode("utf-8", errors="replace")
    except OSError:
        return 0.0
    if not detect_idle_no_supply_exit(tail_txt):
        hdr_lines = _read_latest_session_header(lp)
        hdr_start_ep = _latest_session_start_epoch("\n".join(hdr_lines)) if hdr_lines else None
        if not worker or not _worker_had_dry_bus_or_zero_compile_exit(
            cfg,
            worker,
            tail_txt,
            float(st.st_mtime),
            session_start_ep=hdr_start_ep,
        ):
            return 0.0
    cur_now = time.time() if now is None else float(now)
    log_mtime = float(st.st_mtime)
    elapsed = max(0.0, cur_now - log_mtime)
    if elapsed >= idle_cooldown_sec:
        return 0.0
    strat_p = cfg.paths.claims_dir / "strategy.json"
    fp_state = _load_queue_supply_fp(cfg)
    if _strategy_functional_changed_epoch(cfg, strat_p, fp_state, log_mtime=log_mtime) > log_mtime + 1.0:
        return 0.0
    if elapsed >= 180.0:
        # Both root and tree queues remain actionable lease-free even while desk steps_paused is active.
        for q_kind, qp in (("root", cfg.paths.root_queue), ("tree", cfg.paths.tree_queue)):
            if _queue_supply_changed_epoch(cfg, qp, kind=q_kind, steps_paused=False, fp_state=fp_state) > log_mtime + 1.0:
                return 0.0
    return round(max(0.0, idle_cooldown_sec - elapsed), 2)


_AUTH_RECOVERABLE_PAUSE_RE = re.compile(r"(?i)(?:quota|rate|429|cooldown|auth|token)")
_HYGIENE_STATE_FILENAME = ".hygiene_state.json"
_HYGIENE_STATE_LOCK_NAME = ".hygiene_state.lock"
_HYGIENE_STATE_LOCK_TIMEOUT_SEC = 5.0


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


def _read_codex_synced_auth_sha(cfg: FleetConfig) -> str:
    """Return `source_sha256` from `<codex_fleet>/.auth_sync_meta.json` if readable and safe."""
    try:
        codex_home = fleet_codex_home_dir(cfg)
        if is_link_or_junction(codex_home):
            return ""
        meta_path = codex_home / ".auth_sync_meta.json"
        if is_link_or_junction(meta_path) or not meta_path.is_file():
            return ""
        meta = _read_json_record(meta_path)
        if isinstance(meta, dict):
            return str(meta.get("source_sha256") or "").strip()
    except OSError:
        return ""
    return ""


def _clear_hygiene_auth_waiting_state(
    cfg: FleetConfig,
    harness: str,
    matched_pools: Collection[str],
    *,
    synced_sha: str = "",
) -> tuple[list[str], str]:
    """Atomically clear `auth_waiting_pools` entries for `harness` in `claims/.hygiene_state.json`.

    Uses `claims/.hygiene_state.lock`, preserves all unrelated hygiene state fields, and records
    `last_synced_auth_sha` when available.
    """
    h = str(harness or "").strip().lower()
    matched_set = {str(p or "").strip().lower() for p in matched_pools if str(p or "").strip()}
    sha_val = str(synced_sha or "").strip()
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return [], ""
    state_path = claims_dir / _HYGIENE_STATE_FILENAME
    lock_path = claims_dir / _HYGIENE_STATE_LOCK_NAME
    if is_link_or_junction(state_path) or is_link_or_junction(lock_path):
        return [], ""
    if not state_path.is_file() and not sha_val:
        return [], ""
    try:
        claims_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return [], ""

    cleared_pools: list[str] = []
    recorded_sha = ""
    try:
        with file_lock(lock_path, timeout_sec=_HYGIENE_STATE_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock:
                _LOG.warning(
                    "Timed out acquiring %s while clearing auth_waiting_pools for %s",
                    _HYGIENE_STATE_LOCK_NAME,
                    h,
                )
                return [], ""
            if is_link_or_junction(state_path):
                return [], ""
            if state_path.is_file():
                try:
                    parsed = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError, ValueError):
                    return [], ""
                if not isinstance(parsed, dict):
                    return [], ""
                st_obj = dict(parsed)
            else:
                st_obj = {}

            state_changed = False
            raw_aw = st_obj.get("auth_waiting_pools")
            if isinstance(raw_aw, dict):
                new_aw = dict(raw_aw)
                for aw_k, aw_v in list(new_aw.items()):
                    aw_pool = str(aw_k).strip().lower()
                    aw_harness = (
                        str(aw_v.get("harness") or "").strip().lower()
                        if isinstance(aw_v, dict)
                        else ""
                    )
                    if aw_pool in matched_set or (h and aw_harness == h):
                        new_aw.pop(aw_k, None)
                        cleared_pools.append(aw_pool or str(aw_k))
                if cleared_pools:
                    st_obj["auth_waiting_pools"] = new_aw
                    state_changed = True

            if "last_handled_auth_sha" in st_obj and isinstance(st_obj.get("last_handled_auth_sha"), str):
                migrated_handled = _normalize_auth_sha_map(st_obj.get("last_handled_auth_sha"))
                if migrated_handled:
                    st_obj["last_handled_auth_sha"] = migrated_handled
                else:
                    st_obj.pop("last_handled_auth_sha", None)
                state_changed = True

            if sha_val and h:
                existing_raw = st_obj.get("last_synced_auth_sha")
                updated_map = _normalize_auth_sha_map(existing_raw)
                if (
                    updated_map.get(h) != sha_val
                    or not isinstance(existing_raw, dict)
                    or updated_map != existing_raw
                ):
                    updated_map[h] = sha_val
                    st_obj["last_synced_auth_sha"] = updated_map
                    state_changed = True
                recorded_sha = sha_val
            elif "last_synced_auth_sha" in st_obj and isinstance(st_obj.get("last_synced_auth_sha"), str):
                migrated_synced = _normalize_auth_sha_map(st_obj.get("last_synced_auth_sha"))
                if migrated_synced:
                    st_obj["last_synced_auth_sha"] = migrated_synced
                else:
                    st_obj.pop("last_synced_auth_sha", None)
                state_changed = True

            if state_changed:
                rendered = json.dumps(st_obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
                atomic_write_text(state_path, rendered)
    except (OSError, ValueError, TypeError) as exc:
        _LOG.warning("Failed updating %s for %s auth recovery: %s", _HYGIENE_STATE_FILENAME, h, exc)
        return [], ""
    return cleared_pools, recorded_sha


def clear_harness_auth_recovery_state(
    cfg: FleetConfig,
    harness: str,
    *,
    reason: str = "auth_switched",
    auth_sha: str = "",
) -> dict[str, Any]:
    """Clear old-account cooldowns, quota/auth pauses, and hygiene `auth_waiting_pools` for `harness`."""
    from ..claims import clear_worker_cooldown

    h = str(harness or "").strip().lower()
    cleared_cooldowns = 0
    unpaused_pools: list[str] = []
    matched_pools: list[str] = []
    for pool in cfg.pools:
        if not isinstance(pool, dict):
            continue
        if str(pool.get("harness") or "").strip().lower() != h:
            continue
        p_name = str(pool.get("name") or "").strip().lower()
        if not p_name:
            continue
        matched_pools.append(p_name)
        cleared_cooldowns += int(clear_worker_cooldown(cfg, pool=p_name) or 0)
        for raw_w in pool.get("worker_names") or []:
            w = str(raw_w or "").strip().lower()
            if w:
                cleared_cooldowns += int(clear_worker_cooldown(cfg, worker=w) or 0)
        p_pause = read_pool_paused_state(cfg, p_name)
        if p_pause is not None and not p_pause.get("corrupt"):
            p_reason = str(p_pause.get("reason") or "")
            if _AUTH_RECOVERABLE_PAUSE_RE.search(p_reason):
                if clear_pool_paused(cfg, p_name):
                    unpaused_pools.append(p_name)
    resolved_sha = str(auth_sha or "").strip()
    if not resolved_sha and h == "codex":
        resolved_sha = _read_codex_synced_auth_sha(cfg)
    cleared_auth_waiting, recorded_sha = _clear_hygiene_auth_waiting_state(
        cfg,
        h,
        matched_pools,
        synced_sha=resolved_sha,
    )
    try:
        log_event(
            cfg,
            "fleet",
            "harness_auth_refreshed",
            touch_hb=False,
            harness=h,
            reason=str(reason)[:160],
            cleared_cooldowns=cleared_cooldowns,
            unpaused_pools=unpaused_pools,
            cleared_auth_waiting=cleared_auth_waiting,
            pools=matched_pools,
        )
    except Exception:
        pass
    return {
        "harness": h,
        "cleared_cooldowns": cleared_cooldowns,
        "unpaused_pools": unpaused_pools,
        "cleared_auth_waiting": cleared_auth_waiting,
        "last_synced_auth_sha": recorded_sha,
        "pools": matched_pools,
    }


def _overseer_wake_path(cfg: FleetConfig, harness: str) -> Path:
    h = _normalize_harness_name(harness, allow_empty=False)
    return cfg.paths.daemons_dir / f"overseer_{h}.wake"


def wake_harness_overseer(cfg: FleetConfig, harness: str, *, reason: str = "") -> bool:
    """Write a wake sentinel so a sleeping CLI Overseer supervisor wakes within ~1 second."""
    h = str(harness or "").strip().lower()
    if not h:
        return False
    slots: list[str] = [h] if _overseer_per_harness(cfg) else ["all"]
    if h not in slots and _overseer_record_path(cfg, h).is_file():
        slots.append(h)
    wrote = False
    payload = json.dumps({"ts": utc_now_iso(), "reason": str(reason)[:160]}) + "\n"
    try:
        cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False
    for slot in slots:
        try:
            wp = _overseer_wake_path(cfg, slot)
            if is_link_or_junction(wp):
                continue
            atomic_write_text(wp, payload)
            wrote = True
        except Exception:
            continue
    return wrote


def _consume_overseer_wake(wake_path: Path | None) -> str:
    """Read and unlink a `.wake` sentinel file if present."""
    if wake_path is None:
        return ""
    try:
        if is_link_or_junction(wake_path) or not wake_path.is_file():
            return ""
        raw = wake_path.read_text(encoding="utf-8", errors="replace")
        wake_path.unlink(missing_ok=True)
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                r = str(obj.get("reason") or "").strip()
                return r or "wake"
        except Exception:
            pass
        return "wake"
    except OSError:
        return ""


def _discard_stale_midcycle_wake(wake_path: Path | None) -> bool:
    """Clear routine non-critical `.wake` sentinels written while a healthy overseer cycle was already running."""
    if wake_path is None:
        return False
    try:
        if is_link_or_junction(wake_path) or not wake_path.is_file():
            return False
        raw = wake_path.read_text(encoding="utf-8", errors="replace")
        reason = raw
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                reason = str(obj.get("reason") or "")
        except Exception:
            pass
        low = reason.lower()
        if "workers_revived" in low:
            wake_path.unlink(missing_ok=True)
            return True
        if any(tok in low for tok in ("auth", "wedge_gridlock", "remote_compile_recovered")):
            return False
        wake_path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def read_pool_paused_state(cfg: FleetConfig, pool_name: str) -> dict[str, Any] | None:
    """Strictly read-only lookup of persisted pool-paused state in `claims/pool_state.json`."""
    p_name = _normalize_pool_name(pool_name, allow_empty=False)
    state_p = cfg.paths.pool_state_file
    corrupt_sentinel: dict[str, Any] = {
        "paused": True,
        "pool": p_name,
        "reason": "corrupt_pool_state",
        "corrupt": True,
    }
    try:
        if is_link_or_junction(state_p):
            return corrupt_sentinel
        st = os.lstat(state_p)
    except FileNotFoundError:
        return None
    except OSError:
        return corrupt_sentinel
    if not stat.S_ISREG(st.st_mode):
        return corrupt_sentinel
    try:
        state = json.loads(state_p.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return corrupt_sentinel
    if not isinstance(state, dict):
        return corrupt_sentinel
    paused_pools = state.get("paused_pools")
    if paused_pools is None:
        return None
    if not isinstance(paused_pools, dict):
        return corrupt_sentinel
    entry = paused_pools.get(p_name)
    if entry is None:
        return None
    if not isinstance(entry, dict):
        return corrupt_sentinel
    if entry.get("paused", False):
        return dict(entry)
    return None


def set_pool_paused(
    cfg: FleetConfig,
    pool_name: str,
    *,
    reason: str = "quota",
    worker: str = "",
    stop_workers: bool = True,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Persist pool-paused state in `claims/pool_state.json` and optionally stop only that pool's CLI workers."""
    p_name = _normalize_pool_name(pool_name, allow_empty=False)
    _find_pool(cfg, p_name)
    now_ep = round(time.time(), 2)
    clean_reason = (reason or "quota").strip()[:240] or "quota"
    clean_worker = normalize_worker_id(worker, allow_empty=True) if (worker or "").strip() else ""
    entry: dict[str, Any] = {
        "pool": p_name,
        "paused": True,
        "reason": clean_reason,
        "worker": clean_worker,
        "paused_utc": utc_now_iso(),
        "paused_epoch": now_ep,
    }
    lock_p = _pool_state_lock_path(cfg)
    with file_lock(lock_p, timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring pool state lock: {lock_p}")
        existing = _read_json_record(cfg.paths.pool_state_file) or {}
        if not isinstance(existing, dict):
            existing = {}
        paused_map = existing.get("paused_pools")
        if not isinstance(paused_map, dict):
            paused_map = {}
        paused_map[p_name] = entry
        existing["version"] = int(existing.get("version") or 1) if isinstance(existing.get("version"), int) and not isinstance(existing.get("version"), bool) else 1
        existing["paused_pools"] = paused_map
        atomic_write_text(cfg.paths.pool_state_file, json.dumps(existing, indent=2, allow_nan=False) + "\n")

    try:
        log_event(
            cfg,
            clean_worker or "fleet",
            "pool_paused",
            touch_hb=False,
            pool=p_name,
            reason=clean_reason,
        )
    except Exception:
        pass
    try:
        publish_bus_event(
            cfg,
            "dispatch",
            "POOL_PAUSED",
            summary=f"Pool {p_name!r} paused ({clean_reason})",
            payload={"pool": p_name, "worker": clean_worker, "reason": clean_reason},
        )
    except Exception:
        pass

    stop_res: dict[str, Any] | None = None
    if stop_workers:
        stop_res = stop_pool_workers(cfg, p_name, timeout_sec=timeout_sec)
    return {"ok": True, "pool": p_name, "paused": True, "pause_info": entry, "stopped": stop_res}


def clear_pool_paused(cfg: FleetConfig, pool_name: str) -> bool:
    """Clear persisted pool-paused state for `pool_name` in `claims/pool_state.json`."""
    p_name = _normalize_pool_name(pool_name, allow_empty=False)
    state_p = cfg.paths.pool_state_file
    if not state_p.is_file() or is_link_or_junction(state_p):
        return False
    lock_p = _pool_state_lock_path(cfg)
    removed = False
    with file_lock(lock_p, timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring pool state lock: {lock_p}")
        existing = _read_json_record(state_p)
        if not isinstance(existing, dict):
            return False
        paused_map = existing.get("paused_pools")
        if not isinstance(paused_map, dict) or p_name not in paused_map:
            return False
        paused_map.pop(p_name, None)
        existing["paused_pools"] = paused_map
        atomic_write_text(state_p, json.dumps(existing, indent=2, allow_nan=False) + "\n")
        removed = True
    if removed:
        try:
            log_event(cfg, "fleet", "pool_resumed", touch_hb=False, pool=p_name)
        except Exception:
            pass
    return removed


def _stop_single_worker_record(
    cfg: FleetConfig,
    pool_name: str,
    worker: str,
    *,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Stop one verified worker record inside `pool_name` without acquiring `.dispatch.lock`."""
    rec_p = _pool_record_path(cfg, pool_name, worker)
    if not rec_p.exists():
        return {"pool": pool_name, "worker": worker, "status": "already_stopped", "ok": True, "pid": None}
    if is_link_or_junction(rec_p):
        return {"pool": pool_name, "worker": worker, "status": "refused_symlink", "ok": False, "pid": None}
    meta = _read_json_record(rec_p)
    state, pid_val, reason = _classify_stop_record(rec_p, meta)
    if state == "stale":
        rec_p.unlink(missing_ok=True)
        return {"pool": pool_name, "worker": worker, "status": "already_stopped", "ok": True, "pid": pid_val, "reaped_stale": True, "reason": reason}
    if state in ("protected", "unverified"):
        return {
            "pool": pool_name,
            "worker": worker,
            "status": "refused_unverified_identity",
            "ok": False,
            "pid": pid_val,
            "reaped_stale": False,
            "reason": reason,
            "error": f"Record {rec_p.name} cannot be verified ({reason}); refusing to terminate.",
        }
    assert meta is not None
    stopped_ok, outcome = _stop_verified_worker(meta, timeout_sec=timeout_sec)
    if stopped_ok:
        rec_p.unlink(missing_ok=True)
        log_event(cfg, "daemon_ctl", "daemon_stop", touch_hb=False, daemon=rec_p.stem, pool=pool_name, target_worker=worker, pid=pid_val)
        return {"pool": pool_name, "worker": worker, "status": "stopped", "ok": True, "pid": pid_val}
    return {"pool": pool_name, "worker": worker, "status": "stop_failed", "ok": False, "pid": pid_val, "error": outcome}


def _enforce_quota_policy_unlocked(
    cfg: FleetConfig,
    pool_name: str,
    *,
    worker: str = "",
    scope: str = "pool",
    reason: str = "quota_hit",
    cooldown_seconds: int = 3600,
    stop_workers: bool = True,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Apply pool `on_quota_hit` policy when the caller already holds `.dispatch.lock`."""
    pool = _find_pool(cfg, pool_name)
    p_name = str(pool.get("name") or "").strip().lower()
    policy = str(pool.get("on_quota_hit") or "cooldown_and_shift").strip().lower()
    clean_worker = normalize_worker_id(worker, allow_empty=True) if (worker or "").strip() else ""
    clean_reason = (reason or "quota_hit").strip()[:240] or "quota_hit"

    if policy == "pause_pool":
        pause_info: dict[str, Any] = {
            "pool": p_name,
            "paused": True,
            "reason": clean_reason,
            "worker": clean_worker,
            "paused_utc": utc_now_iso(),
            "paused_epoch": round(time.time(), 2),
        }
        lock_p = _pool_state_lock_path(cfg)
        with file_lock(lock_p, timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock:
                raise TimeoutError(f"Timed out acquiring pool state lock: {lock_p}")
            existing = _read_json_record(cfg.paths.pool_state_file) or {}
            if not isinstance(existing, dict):
                existing = {}
            paused_map = existing.get("paused_pools")
            if not isinstance(paused_map, dict):
                paused_map = {}
            paused_map[p_name] = pause_info
            existing["version"] = int(existing.get("version") or 1) if isinstance(existing.get("version"), int) and not isinstance(existing.get("version"), bool) else 1
            existing["paused_pools"] = paused_map
            atomic_write_text(cfg.paths.pool_state_file, json.dumps(existing, indent=2, allow_nan=False) + "\n")
        try:
            log_event(cfg, clean_worker or "fleet", "pool_paused", touch_hb=False, pool=p_name, reason=clean_reason)
        except Exception:
            pass
        try:
            publish_bus_event(
                cfg,
                "dispatch",
                "POOL_PAUSED",
                summary=f"Pool {p_name!r} paused on quota hit ({clean_reason})",
                payload={"pool": p_name, "worker": clean_worker, "reason": clean_reason},
            )
        except Exception:
            pass
        stop_res = _stop_pool_workers_unlocked(cfg, p_name, timeout_sec=timeout_sec) if stop_workers else None
        return {
            "ok": True if stop_res is None else bool(stop_res.get("ok", True)),
            "action": "pause_pool",
            "policy": policy,
            "pool": p_name,
            "worker": clean_worker or None,
            "paused": True,
            "pause_info": pause_info,
            "stopped": stop_res,
        }

    # Default: cooldown_and_shift
    use_worker_scope = scope == "worker" and bool(clean_worker)
    if use_worker_scope:
        cd_res = set_worker_cooldown(
            cfg,
            worker=clean_worker,
            seconds=max(60, int(cooldown_seconds)),
            reason=clean_reason,
            release_locks=True,
        )
        stop_res = (
            {
                "ok": True,
                "pool": p_name,
                "workers": [w_res := _stop_single_worker_record(cfg, p_name, clean_worker, timeout_sec=timeout_sec)],
                "stopped_count": 1 if w_res.get("status") == "stopped" else 0,
            }
            if stop_workers
            else None
        )
        if stop_res is not None:
            stop_res["ok"] = bool(stop_res["workers"][0].get("ok", True))
    else:
        cd_res = set_worker_cooldown(
            cfg,
            pool=p_name,
            seconds=max(60, int(cooldown_seconds)),
            reason=clean_reason,
            release_locks=True,
        )
        stop_res = _stop_pool_workers_unlocked(cfg, p_name, timeout_sec=timeout_sec) if stop_workers else None
    try:
        publish_bus_event(
            cfg,
            "dispatch",
            "POOL_QUOTA_COOLDOWN",
            summary=f"Pool {p_name!r} cooled down on quota hit ({clean_reason})",
            payload={"pool": p_name, "worker": clean_worker, "reason": clean_reason, "until_utc": cd_res.get("until_utc", "")},
        )
    except Exception:
        pass
    return {
        "ok": True if stop_res is None else bool(stop_res.get("ok", True)),
        "action": "cooldown_and_shift",
        "policy": policy,
        "pool": p_name,
        "worker": clean_worker or None,
        "paused": False,
        "cooldown": cd_res,
        "stopped": stop_res,
    }


def enforce_quota_policy(
    cfg: FleetConfig,
    pool_name: str,
    *,
    worker: str = "",
    scope: str = "pool",
    reason: str = "quota_hit",
    cooldown_seconds: int = 3600,
    stop_workers: bool = True,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Enforce a pool's configured `on_quota_hit` policy (`cooldown_and_shift` or `pause_pool`)."""
    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    with file_lock(_dispatch_lock_path(cfg), timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "ok": False,
                "pool": _normalize_pool_name(pool_name, allow_empty=True),
                "error": f"Timed out acquiring dispatch control lock ({_DISPATCH_LOCK_NAME}).",
            }
        return _enforce_quota_policy_unlocked(
            cfg,
            pool_name,
            worker=worker,
            scope=scope,
            reason=reason,
            cooldown_seconds=cooldown_seconds,
            stop_workers=stop_workers,
            timeout_sec=timeout_sec,
        )


_SESSION_BANNER_BYTES = b"=== lts-fleet pool start @"
_OVERSEER_BANNER_BYTES = b"=== lts-fleet overseer check-in @"
_SESSION_BANNERS: tuple[bytes, ...] = (_SESSION_BANNER_BYTES, _OVERSEER_BANNER_BYTES)
_MODEL_HEADER_RE = re.compile(r"^model:\s*(.+?)\s*$", re.I)
_REASONING_EFFORT_HEADER_RE = re.compile(r"^reasoning\s+effort:\s*(.+?)\s*$", re.I)
_EFFORT_HEADER_RE = re.compile(r"^effort:\s*(.+?)\s*$", re.I)


def _find_latest_banner_offset(buf: bytes) -> int:
    best = -1
    for marker in _SESSION_BANNERS:
        pos = buf.rfind(marker)
        if pos > best:
            best = pos
    return best


def _read_latest_session_header(
    log_path: Path,
    *,
    max_scan_bytes: int = 512 * 1024,
    header_bytes: int = 65536,
    min_offset: int | None = None,
) -> list[str]:
    """Read up to 60 lines from the start of the most recent pool or overseer session block in `log_path`."""
    if not log_path.is_file() or is_link_or_junction(log_path):
        return []
    try:
        st = log_path.stat()
        size = int(st.st_size)
        if size <= 0:
            return []
        if isinstance(min_offset, int) and not isinstance(min_offset, bool) and min_offset >= size:
            return []
        valid_min_offset = (
            min_offset
            if (isinstance(min_offset, int) and not isinstance(min_offset, bool) and 0 <= min_offset < size)
            else None
        )
        norm_path = os.path.normcase(os.path.normpath(str(log_path)))
        cache_key = (norm_path, valid_min_offset)
        mtime_ns = int(st.st_mtime_ns)
        with _SESSION_HEADER_CACHE_LOCK:
            cached = _SESSION_HEADER_CACHE.get(cache_key)
            if cached is not None and cached[0] == size and cached[1] == mtime_ns:
                return list(cached[3])
        step = 131072
        overlap = max(len(m) for m in _SESSION_BANNERS) + 64
        scan_cap = min(_SESSION_HEADER_MAX_SCAN_BYTES, size)

        def _scan_backward(fh: Any, floor_pos: int, end_pos: int) -> int:
            pos = end_pos
            while pos > floor_pos:
                start = max(floor_pos, pos - step)
                read_len = min(end_pos - start, step + overlap)
                fh.seek(start)
                blk = fh.read(read_len)
                found = _find_latest_banner_offset(blk)
                if found >= 0:
                    return start + found
                if start == floor_pos:
                    break
                pos = start
            return -1

        def _store_cache(banner_pos_val: int, lines_val: tuple[str, ...]) -> None:
            with _SESSION_HEADER_CACHE_LOCK:
                if len(_SESSION_HEADER_CACHE) >= _SESSION_HEADER_CACHE_MAX:
                    _SESSION_HEADER_CACHE.clear()
                _SESSION_HEADER_CACHE[cache_key] = (size, mtime_ns, banner_pos_val, lines_val)

        with log_path.open("rb") as fh:
            banner_pos = -1
            if cached is not None and size > cached[0] and cached[2] >= 0:
                cached_size, _, cached_banner_pos, cached_lines = cached
                inc_floor = max(valid_min_offset or 0, cached_size - overlap)
                newer_pos = _scan_backward(fh, inc_floor, size)
                if newer_pos >= 0:
                    banner_pos = newer_pos
                elif cached_size - cached_banner_pos >= header_bytes:
                    _store_cache(cached_banner_pos, cached_lines)
                    return list(cached_lines)
                else:
                    banner_pos = cached_banner_pos
                fh.seek(banner_pos)
                chunk = fh.read(header_bytes)
            elif size <= max_scan_bytes and valid_min_offset is None:
                buf = fh.read()
                banner_pos = _find_latest_banner_offset(buf)
                chunk = buf[banner_pos : banner_pos + header_bytes] if banner_pos >= 0 else buf[:header_bytes]
            else:
                floor = max(valid_min_offset, size - scan_cap) if valid_min_offset is not None else max(0, size - scan_cap)
                banner_pos = _scan_backward(fh, floor, size)
                if banner_pos >= 0:
                    fh.seek(banner_pos)
                    chunk = fh.read(header_bytes)
                elif valid_min_offset is not None:
                    banner_pos = valid_min_offset
                    fh.seek(valid_min_offset)
                    chunk = fh.read(header_bytes)
                elif floor == 0:
                    fh.seek(0)
                    chunk = fh.read(header_bytes)
                else:
                    # Log exceeded scan_cap with no banner in tail; never fall back to byte 0's stale session.
                    _store_cache(-1, ())
                    return []
        lines = tuple(chunk.decode("utf-8", errors="replace").splitlines()[:60])
        _store_cache(banner_pos, lines)
        return list(lines)
    except OSError:
        return []


def _is_json_log_path(log_path: Path) -> bool:
    return log_path.suffix.lower() in (".json", ".jsonl")


read_latest_session_header = _read_latest_session_header

_CLAUDE_SESSION_META_CACHE: dict[tuple[str, str, str], tuple[float, str, str]] = {}
_CLAUDE_SESSION_META_CACHE_LOCK = threading.Lock()
_CLAUDE_SESSION_META_TTL_SEC = 15.0


def _extract_claude_model_effort_from_chunk(raw_bytes: bytes) -> tuple[str, str]:
    det_m = ""
    det_e = ""
    for line in reversed(raw_bytes.decode("utf-8", errors="replace").splitlines()):
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
        if not det_m:
            cand_m = msg.get("model") if isinstance(msg.get("model"), str) else obj.get("model")
            if isinstance(cand_m, str):
                cm = cand_m.strip()
                if cm and cm.lower() != "<synthetic>" and len(cm) <= 80:
                    det_m = cm
        if not det_e:
            for raw_e in (obj.get("effort"), obj.get("reasoning_effort"), msg.get("effort")):
                if isinstance(raw_e, str) and raw_e.strip() and len(raw_e.strip()) <= 32:
                    det_e = raw_e.strip().lower()
                    break
        if det_m and det_e:
            break
    return det_m, det_e


def _record_started_epoch(meta: dict[str, Any] | None) -> float:
    if not isinstance(meta, dict):
        return 0.0
    raw_ns = meta.get("started_ns")
    if isinstance(raw_ns, (int, float)) and not isinstance(raw_ns, bool) and raw_ns > 0:
        return float(raw_ns) / 1e9
    raw_iso = str(meta.get("started_at") or "").strip()
    if raw_iso:
        try:
            dt = datetime.fromisoformat(raw_iso.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return float(dt.timestamp())
        except ValueError:
            pass
    return 0.0


def _configured_model_effort_dict(
    *,
    harness: str,
    configured_model: str,
    configured_effort: str,
) -> dict[str, Any]:
    cfg_m = (configured_model or "default").strip() or "default"
    cfg_e = (configured_effort or "default").strip().lower() or "default"
    effort_supported = _harness_supports_effort(harness)
    if cfg_m.lower() != "default":
        eff_m = cfg_m
        m_src = "config"
    else:
        eff_m = ""
        m_src = "app_default"
    if not effort_supported:
        eff_e = ""
        e_src = "unsupported" if cfg_e != "default" else "app_default"
    elif cfg_e != "default":
        eff_e = cfg_e
        e_src = "config"
    else:
        eff_e = ""
        e_src = "app_default"
    return {
        "configured_model": cfg_m,
        "configured_effort": cfg_e,
        "detected_model": "",
        "detected_effort": "",
        "effective_model": eff_m,
        "effective_effort": eff_e,
        "model_source": m_src,
        "effort_source": e_src,
        "effort_supported": effort_supported,
    }


def _detect_claude_session_model_effort(
    cfg: FleetConfig,
    *,
    role: str,
    worker: str,
    min_mtime: float = 0.0,
    session_tag: str = "",
) -> tuple[str, str]:
    """Read live Claude model/effort from the matched local session JSONL (15s TTL cached)."""
    if os.environ.get("LTS_FLEET_NO_EXTERNAL_SESSION_PROBE") == "1":
        return "", ""
    key = (os.path.normcase(str(cfg.paths.root)), str(role or ""), str(worker or ""), str(session_tag or ""))
    now = time.monotonic()
    with _CLAUDE_SESSION_META_CACHE_LOCK:
        cached = _CLAUDE_SESSION_META_CACHE.get(key)
        if cached is not None and (now - cached[0]) < _CLAUDE_SESSION_META_TTL_SEC:
            return cached[1], cached[2]

    det_m = ""
    det_e = ""
    try:
        from .. import transcript_feed

        matched, _stats = transcript_feed._match_claude_session(
            transcript_feed._canonical_path(str(cfg.paths.root)),
            role=role,
            worker=worker,
        )
        if matched is not None and matched[0] == "claude_jsonl":
            fp = Path(matched[1])
            st = fp.stat()
            size = int(st.st_size)
            if min_mtime > 0.0 and float(st.st_mtime) < (min_mtime - 5.0):
                det_m, det_e = "", ""
            else:
                with fp.open("rb") as fh:
                    if size > 65536:
                        fh.seek(size - 65536)
                    tail_bytes = fh.read(65536)
                det_m, det_e = _extract_claude_model_effort_from_chunk(tail_bytes)
                if not det_m and size > 65536:
                    with fp.open("rb") as fh:
                        head_bytes = fh.read(32768)
                    hm, he = _extract_claude_model_effort_from_chunk(head_bytes)
                    det_m = det_m or hm
                    det_e = det_e or he
    except Exception:
        det_m, det_e = "", ""

    res_m = det_m[:80]
    res_e = det_e.lower()[:32]
    with _CLAUDE_SESSION_META_CACHE_LOCK:
        if len(_CLAUDE_SESSION_META_CACHE) >= 256:
            expired = [k for k, v in _CLAUDE_SESSION_META_CACHE.items() if (now - v[0]) >= _CLAUDE_SESSION_META_TTL_SEC]
            for k in expired:
                _CLAUDE_SESSION_META_CACHE.pop(k, None)
            if len(_CLAUDE_SESSION_META_CACHE) >= 256:
                oldest_k = min(_CLAUDE_SESSION_META_CACHE, key=lambda k: _CLAUDE_SESSION_META_CACHE[k][0])
                _CLAUDE_SESSION_META_CACHE.pop(oldest_k, None)
        _CLAUDE_SESSION_META_CACHE[key] = (now, res_m, res_e)
    return res_m, res_e


def _detect_runtime_model_effort(
    log_path: Path,
    *,
    harness: str,
    configured_model: str,
    configured_effort: str,
    log_start_offset: int | None = None,
) -> dict[str, Any]:
    """Detect live model and reasoning effort from worker CLI log startup header with safe fallback."""
    cfg_m = (configured_model or "default").strip() or "default"
    cfg_e = (configured_effort or "default").strip().lower() or "default"
    effort_supported = _harness_supports_effort(harness)
    det_m = ""
    det_e = ""

    # Parse CLI session startup headers (Codex prints `model:` / `reasoning effort:`;
    # Antigravity `stream-json` emits an `init` event containing `init.model`).
    if harness in CLI_DISPATCH_HARNESSES:
        lines = _read_latest_session_header(log_path, min_offset=log_start_offset)
        for ln in lines:
            s = ln.strip()
            if not s:
                continue
            if harness == "antigravity" and s.startswith('{"event"'):
                try:
                    ev = json.loads(s)
                except ValueError:
                    ev = None
                if isinstance(ev, dict) and ev.get("event") == "init":
                    init_obj = ev.get("init") if isinstance(ev.get("init"), dict) else {}
                    raw_m = init_obj.get("model")
                    if isinstance(raw_m, str) and raw_m.strip() and len(raw_m.strip()) <= 80:
                        rm = raw_m.strip()
                        m_suf = _AGY_EFFORT_SUFFIX_RE.match(rm)
                        if m_suf and m_suf.group(1).strip():
                            det_m = m_suf.group(1).strip()
                            det_e = m_suf.group(2).strip().lower()
                        else:
                            det_m = rm
                        break
            if not det_m:
                mm = _MODEL_HEADER_RE.match(s)
                if mm:
                    cand = mm.group(1).strip()
                    if cand and len(cand) <= 80:
                        det_m = cand
            if not det_e:
                em = _REASONING_EFFORT_HEADER_RE.match(s) or _EFFORT_HEADER_RE.match(s)
                if em:
                    cand = em.group(1).strip().lower()
                    if cand and len(cand) <= 32:
                        det_e = cand
            if det_m and det_e:
                break

    if det_m:
        eff_m = det_m
        m_src = "live"
    elif cfg_m.lower() != "default":
        eff_m = cfg_m
        m_src = "config"
    else:
        eff_m = ""
        m_src = "app_default"

    if det_e:
        eff_e = det_e
        e_src = "live"
    elif not effort_supported:
        eff_e = ""
        e_src = "unsupported" if cfg_e != "default" else "app_default"
    elif cfg_e != "default":
        eff_e = cfg_e
        e_src = "config"
    else:
        eff_e = ""
        e_src = "app_default"

    return {
        "configured_model": cfg_m,
        "configured_effort": cfg_e,
        "detected_model": det_m,
        "detected_effort": det_e,
        "effective_model": eff_m,
        "effective_effort": eff_e,
        "model_source": m_src,
        "effort_source": e_src,
        "effort_supported": effort_supported,
    }


_CMD_UNSAFE_METACHARS_RE = re.compile(r'[&|<>^%!"\r\n\x00]')
_CMD_SET_STMT_RE = re.compile(
    r'(?:^|[&|(])\s*@?set\s+(?:(/[ap])\b|"?([A-Za-z_][A-Za-z0-9_]*)=)',
    re.IGNORECASE | re.MULTILINE,
)
_CMD_DIR_CHANGE_RE = re.compile(
    r"(?:^|[&|(])\s*@?(?:cd|chdir|pushd)\b",
    re.IGNORECASE | re.MULTILINE,
)
_ALLOWED_NPM_SHIM_VARS: frozenset[str] = frozenset({"dp0", "_prog", "pathext"})
_NPM_CMD_NODE_SCRIPT_RE = re.compile(
    r'(?:^|[&\s])(?:"%_prog%"|"%(?:dp0%|~dp0)(?:\\|/)?node\.exe"|node(?:\.exe)?)\s+"%(?:dp0%|~dp0)(?:\\|/)?([^"\r\n]+?\.(?:js|mjs|cjs))"\s+%\*\s*$',
    re.IGNORECASE | re.MULTILINE,
)
_CMD_DIRECT_EXE_RE = re.compile(
    r'^\s*@?(?:call\s+)?"%(?:dp0%|~dp0)(?:\\|/)?([^"\r\n]+?\.exe)"\s+%\*\s*$',
    re.IGNORECASE | re.MULTILINE,
)


def _validate_pool_effort(raw: Any) -> str:
    """Defensively validate a pool `effort` level against `VALID_POOL_EFFORTS`."""
    if raw is None:
        return "default"
    if not isinstance(raw, str):
        raise ValueError(
            f"Invalid pool effort {raw!r}: expected one of {', '.join(VALID_POOL_EFFORTS)}."
        )
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError(f"Invalid pool effort {raw!r}: control characters are not allowed.")
    val = raw.strip().lower() or "default"
    if val not in VALID_POOL_EFFORTS:
        raise ValueError(
            f"Invalid pool effort {raw!r}: expected one of {', '.join(VALID_POOL_EFFORTS)}."
        )
    return val


def _is_cmd_or_bat(binary: str) -> bool:
    low = (binary or "").strip().lower()
    return low.endswith(".cmd") or low.endswith(".bat")


def _validate_cmd_shim_argv(cmd: list[str]) -> None:
    """Reject cmd.exe-unsafe metacharacters on argv whenever invoking a `.cmd`/`.bat` shim."""
    if not cmd or not _is_cmd_or_bat(cmd[0]):
        return
    for idx, arg in enumerate(cmd):
        if not isinstance(arg, str):
            raise ValueError(f"CLI argument at index {idx} must be a string, got {type(arg).__name__}.")
        m = _CMD_UNSAFE_METACHARS_RE.search(arg)
        if m is not None:
            bad = m.group(0)
            raise ValueError(
                f"Refusing to pass cmd.exe-unsafe character {bad!r} in argument {idx} "
                f"to Windows batch/cmd shim {cmd[0]!r}."
            )
        # Non-spaced arguments containing parentheses stay unquoted in list2cmdline and can break cmd.exe blocks.
        if ("(" in arg or ")" in arg) and not any(ch in arg for ch in (" ", "\t")):
            raise ValueError(
                f"Refusing to pass unquoted parenthesis in argument {idx} "
                f"to Windows batch/cmd shim {cmd[0]!r}."
            )


def _safe_shim_relative_file(shim_dir: Path, rel_raw: str) -> Path | None:
    """Resolve a relative entrypoint inside `shim_dir` without traversal, metachars, or symlinks."""
    rel = (rel_raw or "").strip()
    if not rel or ":" in rel or _CMD_UNSAFE_METACHARS_RE.search(rel):
        return None
    if rel.startswith(("\\", "/")):
        return None
    parts = [p for p in re.split(r"[\\/]+", rel) if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return None
    try:
        base_resolved = shim_dir.resolve()
        cand = base_resolved.joinpath(*parts)
        return ensure_contained_path(cand, base_resolved, allow_missing=False, require_file=True)
    except (ValueError, OSError, RuntimeError):
        return None


def _resolve_win_cmd_wrapper(binary: str) -> list[str]:
    """Resolve a Windows `.cmd`/`.bat` wrapper to a sibling `.exe` or `[node, script.js]` when clean."""
    if not _is_cmd_or_bat(binary):
        return [binary]
    shim_path = Path(binary)
    try:
        if is_link_or_junction(shim_path) or not shim_path.is_file():
            return [binary]
    except OSError:
        return [binary]

    sibling_exe = shim_path.with_suffix(".exe")
    try:
        if sibling_exe.is_file() and not is_link_or_junction(sibling_exe):
            return [str(sibling_exe)]
    except OSError:
        pass

    try:
        st = shim_path.stat()
        if st.st_size <= 0 or st.st_size > 65536:
            return [binary]
        raw = shim_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [binary]

    if _CMD_DIR_CHANGE_RE.search(raw):
        return [binary]
    for m_set in _CMD_SET_STMT_RE.finditer(raw):
        if m_set.group(1):
            return [binary]
        var_name = (m_set.group(2) or "").lower()
        if var_name not in _ALLOWED_NPM_SHIM_VARS:
            return [binary]

    shim_dir = shim_path.parent

    node_matches = _NPM_CMD_NODE_SCRIPT_RE.findall(raw)
    if node_matches:
        norm_rels = {r.replace("\\", "/").lstrip("/") for r in node_matches}
        if len(norm_rels) == 1:
            script_path = _safe_shim_relative_file(shim_dir, next(iter(norm_rels)))
            if script_path is not None:
                node_bin: str | None = None
                for local_name in ("node.exe", "node"):
                    local_node = shim_dir / local_name
                    try:
                        if local_node.is_file() and not is_link_or_junction(local_node):
                            node_bin = str(local_node)
                            break
                    except OSError:
                        continue
                if node_bin is None:
                    found_node = _safe_which("node")
                    if found_node and not _is_cmd_or_bat(found_node):
                        node_bin = found_node
                if node_bin:
                    return [node_bin, str(script_path)]

    exe_matches = _CMD_DIRECT_EXE_RE.findall(raw)
    if exe_matches:
        norm_exes = {r.replace("\\", "/").lstrip("/") for r in exe_matches}
        if len(norm_exes) == 1:
            exe_path = _safe_shim_relative_file(shim_dir, next(iter(norm_exes)))
            if exe_path is not None:
                return [str(exe_path)]

    return [binary]


_CODEX_TRUST_CACHE: dict[str, bool] = {}
_CODEX_FLAGS_CACHE: dict[str, tuple[bool, float, frozenset[str]]] = {}
_CODEX_TRUST_CACHE_LOCK = threading.Lock()


def _codex_supported_exec_flags(binary: str) -> frozenset[str]:
    """Return known optional flags advertised by `codex exec --help` (cached per binary)."""
    key = str(binary or "").strip()
    if not key:
        return frozenset()
    now_mono = time.monotonic()
    with _CODEX_TRUST_CACHE_LOCK:
        cached = _CODEX_FLAGS_CACHE.get(key)
        if cached is not None:
            ok_cached, ts_cached, flags_cached = cached
            if ok_cached or (now_mono - ts_cached) < _CODEX_NEGATIVE_FLAG_TTL_SEC:
                return flags_cached
    flags: set[str] = set()
    probe_ok = False
    try:
        argv = [*_resolve_win_cmd_wrapper(key), "exec", "--help"]
        _validate_cmd_shim_argv(argv)
        probe_env = _build_worker_env({}, harness="codex", resolved_bin=key)
        res = subprocess.run(
            argv,
            env=probe_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        combined = f"{res.stdout or ''}\n{res.stderr or ''}"
        if res.returncode == 0:
            probe_ok = True
            for cand in (
                "--trust",
                "--ephemeral",
                "--no-read-memories",
                "--ignore-user-config",
                "--effort",
                "--output-schema",
            ):
                if cand in combined:
                    flags.add(cand)
    except (OSError, subprocess.SubprocessError, ValueError):
        flags = set()
        probe_ok = False
    frozen = frozenset(flags)
    with _CODEX_TRUST_CACHE_LOCK:
        _CODEX_FLAGS_CACHE[key] = (probe_ok, time.monotonic(), frozen)
        if probe_ok:
            _CODEX_TRUST_CACHE[key] = "--trust" in frozen
    return frozen


def _codex_supports_flag(binary: str, flag: str) -> bool:
    return flag in _codex_supported_exec_flags(binary)


def _codex_supports_trust_flag(binary: str) -> bool:
    """Return True iff `codex exec --help` advertises `--trust` (cached per binary path)."""
    key = str(binary or "").strip()
    if not key:
        return False
    with _CODEX_TRUST_CACHE_LOCK:
        cached = _CODEX_TRUST_CACHE.get(key)
        if cached is not None:
            return cached
    supported = "--trust" in _codex_supported_exec_flags(key)
    with _CODEX_TRUST_CACHE_LOCK:
        _CODEX_TRUST_CACHE[key] = supported
    return supported


_CLAUDE_FLAGS_CACHE: dict[str, tuple[bool, float, frozenset[str]]] = {}
_CLAUDE_EFFORTS_CACHE: dict[str, tuple[bool, float, frozenset[str]]] = {}
_CLAUDE_EFFORT_CHOICES: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")


def _parse_claude_efforts_from_help(text: str) -> frozenset[str]:
    """Extract supported `--effort` choice tokens from `claude --help` output."""
    collected: list[str] = []
    in_effort = False
    for line in (text or "").splitlines():
        stripped = line.strip()
        if re.match(r"^--effort\b", stripped):
            in_effort = True
            collected.append(stripped)
            continue
        if in_effort:
            if stripped.startswith("-"):
                break
            if stripped:
                collected.append(stripped)
            if len(collected) >= 4:
                break
    blob = " ".join(collected).lower()
    return frozenset(e for e in _CLAUDE_EFFORT_CHOICES if re.search(rf"\b{re.escape(e)}\b", blob))


def _claude_supported_flags(binary: str) -> frozenset[str]:
    """Return known optional isolation flags advertised by `claude --help` (cached per binary)."""
    key = str(binary or "").strip()
    if not key:
        return frozenset()
    now_mono = time.monotonic()
    with _CODEX_TRUST_CACHE_LOCK:
        cached = _CLAUDE_FLAGS_CACHE.get(key)
        if cached is not None:
            ok_cached, ts_cached, flags_cached = cached
            if ok_cached or (now_mono - ts_cached) < _CODEX_NEGATIVE_FLAG_TTL_SEC:
                return flags_cached
    flags: set[str] = set()
    efforts: frozenset[str] = frozenset()
    probe_ok = False
    try:
        argv = [*_resolve_win_cmd_wrapper(key), "--help"]
        _validate_cmd_shim_argv(argv)
        probe_env = _build_worker_env({}, harness="claude-code", resolved_bin=key)
        res = subprocess.run(
            argv,
            env=probe_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        combined = f"{res.stdout or ''}\n{res.stderr or ''}"
        if res.returncode == 0:
            probe_ok = True
            for cand in ("--setting-sources", "--strict-mcp-config", "--disable-slash-commands"):
                if cand in combined:
                    flags.add(cand)
            efforts = _parse_claude_efforts_from_help(combined)
    except (OSError, subprocess.SubprocessError, ValueError):
        flags = set()
        efforts = frozenset()
        probe_ok = False
    frozen = frozenset(flags)
    ts_now = time.monotonic()
    with _CODEX_TRUST_CACHE_LOCK:
        _CLAUDE_FLAGS_CACHE[key] = (probe_ok, ts_now, frozen)
        _CLAUDE_EFFORTS_CACHE[key] = (probe_ok, ts_now, efforts)
    return frozen


def _claude_supported_efforts(binary: str) -> frozenset[str]:
    """Return `--effort` choices parsed from `claude --help` (empty if unknown/unavailable)."""
    key = str(binary or "").strip()
    if not key:
        return frozenset()
    now_mono = time.monotonic()
    with _CODEX_TRUST_CACHE_LOCK:
        cached = _CLAUDE_EFFORTS_CACHE.get(key)
        if cached is not None:
            ok_cached, ts_cached, eff_cached = cached
            if ok_cached or (now_mono - ts_cached) < _CODEX_NEGATIVE_FLAG_TTL_SEC:
                return eff_cached
    _claude_supported_flags(key)
    with _CODEX_TRUST_CACHE_LOCK:
        cached = _CLAUDE_EFFORTS_CACHE.get(key)
        return cached[2] if cached is not None else frozenset()


def _claude_supports_flag(binary: str, flag: str) -> bool:
    return flag in _claude_supported_flags(binary)


def _claude_fleet_mcp_path(cfg: FleetConfig, *, role: str = "solver") -> Path:
    r = "overseer" if str(role).strip().lower() == "overseer" else "solver"
    return cfg.paths.claims_dir / f".mcp_fleet_{r}.json"


def _validated_fleet_mcp_config(path: Path) -> bool:
    """Return True iff `path` is a non-link JSON file containing strictly the `lefttosolve-fleet` server."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return False
    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    if not isinstance(parsed, dict):
        return False
    servers = parsed.get("mcpServers")
    if not isinstance(servers, dict):
        return False
    return list(servers.keys()) == [MCP_SERVER_NAME] and isinstance(servers.get(MCP_SERVER_NAME), dict)


def _ensure_claude_fleet_mcp(cfg: FleetConfig, *, role: str = "solver") -> Path | None:
    """Write a Fleet-owned single-server MCP config under `claims/` scoped to `role`."""
    r = "overseer" if str(role).strip().lower() == "overseer" else "solver"
    target = _claude_fleet_mcp_path(cfg, role=r)
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(target):
        _LOG.warning("Refusing symlink/junction Claude MCP config path: %s", target)
        return None
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        shared_ep = read_live_shared_mcp_endpoint(cfg)
        if shared_ep is not None:
            mcp_url = shared_ep["overseer_url"] if r == "overseer" else shared_ep["solver_url"]
            mcp_tok = shared_ep["overseer_token"] if r == "overseer" else shared_ep["solver_token"]
            entry: dict[str, Any] = {
                "type": "http",
                "url": mcp_url,
                "headers": {"Authorization": f"Bearer {mcp_tok}"},
            }
        else:
            entry = build_mcp_server_entry(cfg, role=r)
        payload = json.dumps({"mcpServers": {MCP_SERVER_NAME: entry}}, indent=2, allow_nan=False) + "\n"
        lock_path = target.with_name(target.name + ".lock")
        if is_link_or_junction(lock_path):
            _LOG.warning("Refusing symlink/junction lock path: %s", lock_path)
            return None
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                _LOG.warning("Timed out locking Claude MCP config: %s", target)
                return None
            if is_link_or_junction(target):
                return None
            existing = target.read_text(encoding="utf-8") if target.is_file() else ""
            if existing != payload:
                atomic_write_text(target, payload, mode=0o600 if sys.platform != "win32" else None)
                if sys.platform == "win32":
                    apply_win_private_acl(target)
        return target if _validated_fleet_mcp_config(target) else None
    except (OSError, ValueError) as exc:
        _LOG.warning("Failed writing Fleet Claude MCP config %s: %s", target, exc)
        return None


def _ensure_claude_workspace_mcp(cfg: FleetConfig, *, role: str = "solver") -> Path | None:
    """Idempotently provision the Fleet-owned single-server Claude MCP config without touching `.mcp.json`."""
    return _ensure_claude_fleet_mcp(cfg, role=role)


def _antigravity_fleet_settings_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / ".agy_settings_fleet.json"


def _validated_antigravity_settings(path: Path) -> bool:
    """Return True iff `path` is a non-link JSON file enabling unattended Fleet tool execution."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return False
    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    return isinstance(parsed, dict) and parsed.get("toolPermission") == "always-proceed"


def _ensure_antigravity_fleet_files(cfg: FleetConfig) -> Path | None:
    """Idempotently provision `<ws>/.agents/mcp_config.json` and `claims/.agy_settings_fleet.json`."""
    try:
        register_harness_mcp(cfg, "antigravity", scope="workspace", dry_run=False)
    except (OSError, ValueError, TimeoutError) as exc:
        _LOG.warning("Failed registering Antigravity workspace MCP config: %s", exc)
    target = _antigravity_fleet_settings_path(cfg)
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(target):
        _LOG.warning("Refusing symlink/junction Antigravity settings path: %s", target)
        return None
    try:
        cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        settings_obj = {
            "toolPermission": "always-proceed",
            "artifactReviewPolicy": "always-proceed",
            "allowNonWorkspaceAccess": True,
            "disableSlashCommands": True,
            "notifications": False,
            "trustedWorkspaces": [str(cfg.paths.root)],
        }
        payload = json.dumps(settings_obj, indent=2, allow_nan=False) + "\n"
        lock_path = target.with_name(target.name + ".lock")
        if is_link_or_junction(lock_path):
            _LOG.warning("Refusing symlink/junction lock path: %s", lock_path)
            return None
        with file_lock(lock_path, timeout_sec=10.0) as have_lock:
            if not have_lock:
                _LOG.warning("Timed out locking Antigravity settings file: %s", target)
                return None
            if is_link_or_junction(target):
                return None
            existing = target.read_text(encoding="utf-8") if target.is_file() else ""
            if existing != payload:
                atomic_write_text(target, payload, mode=0o600 if sys.platform != "win32" else None)
                if sys.platform == "win32":
                    apply_win_private_acl(target)
        return target if _validated_antigravity_settings(target) else None
    except (OSError, ValueError) as exc:
        _LOG.warning("Failed writing Fleet Antigravity settings %s: %s", target, exc)
        return None


def _resolve_antigravity_model_effort(
    model: str,
    effort: str,
    *,
    resolved_bin: str | None = None,
) -> tuple[str, str]:
    """Resolve `(agy_model_flag, agy_effort_flag)` avoiding unknown slugs and Orchestrator `--effort` errors."""
    norm_m = (model or "default").strip()
    norm_e = (effort or "default").strip().lower() or "default"
    if not norm_m or norm_m.lower() == "default":
        if norm_e == "default":
            return "", ""
        return "", ("max" if norm_e in ("ultra", "persistent") else norm_e)

    cat_models: list[dict[str, Any]] = []
    if resolved_bin:
        bin_path = Path(resolved_bin)
        try:
            if not is_link_or_junction(bin_path) and bin_path.is_file():
                from .models import discover_antigravity_models

                cat = discover_antigravity_models(agy_bin=bin_path)
                raw_models = cat.get("models")
                if isinstance(raw_models, list):
                    cat_models = [m for m in raw_models if isinstance(m, dict)]
        except Exception:
            cat_models = []

    if cat_models:
        m_suf = _AGY_EFFORT_SUFFIX_RE.match(norm_m)
        base_cand = m_suf.group(1).strip() if (m_suf and m_suf.group(1).strip()) else ""
        suf_eff = m_suf.group(2).strip().lower() if (m_suf and m_suf.group(1).strip()) else ""
        matched: dict[str, Any] | None = None
        for entry in cat_models:
            eid = str(entry.get("id") or "").strip()
            if eid == norm_m:
                matched = entry
                break
        if matched is None and base_cand:
            for entry in cat_models:
                eid = str(entry.get("id") or "").strip()
                if eid == base_cand:
                    matched = entry
                    break
        if matched is not None:
            matched_id = str(matched.get("id") or "").strip()
            efforts = [str(e).strip().lower() for e in (matched.get("efforts") or []) if str(e).strip()]
            if not efforts:
                return matched_id, ""
            if norm_e == "default":
                if suf_eff and suf_eff in efforts:
                    chosen_e = suf_eff
                elif "high" in efforts:
                    chosen_e = "high"
                elif "medium" in efforts:
                    chosen_e = "medium"
                else:
                    chosen_e = efforts[-1]
            elif norm_e in efforts:
                chosen_e = norm_e
            elif norm_e in ("max", "ultra", "persistent"):
                chosen_e = efforts[-1]
            elif norm_e == "xhigh" and "high" in efforts:
                chosen_e = "high"
            elif "high" in efforts:
                chosen_e = "high"
            else:
                chosen_e = efforts[-1]
            return f"{matched_id}-{chosen_e}", ""

    if "orchestrator" in norm_m.lower():
        return norm_m, ""
    if _AGY_EFFORT_SUFFIX_RE.match(norm_m):
        return norm_m, ""
    if norm_e == "default":
        return norm_m, ""
    return norm_m, ("max" if norm_e in ("ultra", "persistent") else norm_e)


def _build_cli_command(
    cfg: FleetConfig,
    *,
    harness: str,
    model: str,
    effort: str = "default",
    workdir: Path,
    bootstrap_instruction: str,
    resolved_bin: str | None,
    role: str = "solver",
    shared_mcp_ep: dict[str, Any] | None = None,
) -> list[str]:
    """Build sanctioned non-interactive CLI argv for a Tier-1 CLI harness."""
    norm_model = validate_pool_model(model)
    norm_effort = _validate_pool_effort(effort)
    norm_role = "overseer" if str(role).strip().lower() == "overseer" else "solver"
    if harness not in CLI_DISPATCH_HARNESSES:
        return []
    fallback_name = _CLI_BINARY_CANDIDATES[harness][0]
    binary = resolved_bin or fallback_name
    cmd_prefix = _resolve_win_cmd_wrapper(binary)
    use_model = bool(norm_model) and norm_model.lower() != "default"
    use_effort = norm_effort != "default"

    cmd: list[str]
    if harness == "claude-code":
        cmd = [
            *cmd_prefix,
            "-p",
            bootstrap_instruction,
            "--add-dir",
            str(cfg.paths.root),
            "--permission-mode",
            "acceptEdits",
            "--allowedTools",
            _CLAUDE_ALLOWED_TOOLS,
            "--disallowedTools",
            _CLAUDE_DISALLOWED_TOOLS,
        ]
        if use_model:
            cmd.extend(["--model", norm_model])
        if use_effort:
            if norm_effort in ("ultra", "persistent"):
                claude_effort = "max"
            elif norm_effort == "xhigh":
                parsed_efforts = _claude_supported_efforts(binary)
                claude_effort = "max" if (parsed_efforts and "xhigh" not in parsed_efforts) else "xhigh"
            else:
                claude_effort = norm_effort
            cmd.extend(["--effort", claude_effort])
        if _claude_supports_flag(binary, "--setting-sources"):
            cmd.extend(["--setting-sources", "project,local"])
        if _claude_supports_flag(binary, "--disable-slash-commands"):
            cmd.append("--disable-slash-commands")
        fleet_mcp = _claude_fleet_mcp_path(cfg, role=norm_role)
        if _validated_fleet_mcp_config(fleet_mcp):
            cmd.extend(["--mcp-config", str(fleet_mcp)])
            if _claude_supports_flag(binary, "--strict-mcp-config"):
                cmd.append("--strict-mcp-config")
    elif harness == "codex":
        cmd = [*cmd_prefix, "exec", "--skip-git-repo-check", "-s", "workspace-write"]
        if _codex_supports_flag(binary, "--ephemeral"):
            cmd.append("--ephemeral")
        if _codex_supports_flag(binary, "--no-read-memories"):
            cmd.append("--no-read-memories")
        if not _is_cmd_or_bat(cmd_prefix[0]):
            if shared_mcp_ep is not None:
                mcp_url = shared_mcp_ep["overseer_url"] if norm_role == "overseer" else shared_mcp_ep["solver_url"]
                cmd.extend([
                    "-c",
                    f"mcp_servers.{MCP_SERVER_NAME}.enabled=false",
                    "-c",
                    (
                        f"mcp_servers.{MCP_SERVER_NAME}-shared="
                        f'{{url={_toml_format_value(mcp_url)},bearer_token_env_var="LTS_MCP_TOKEN",'
                        f"startup_timeout_sec=30,tool_timeout_sec=300}}"
                    ),
                ])
            else:
                role_entry = build_mcp_server_entry(cfg, role=norm_role)
                cmd.extend([
                    "-c",
                    f"mcp_servers.{MCP_SERVER_NAME}.args={_toml_format_value(list(role_entry.get('args') or []))}",
                ])
        if use_model:
            cmd.extend(["-m", norm_model])
        if use_effort:
            cmd.extend(["-c", f"model_reasoning_effort={norm_effort}"])
        cmd.extend(["-C", str(cfg.paths.root), "--add-dir", str(workdir), bootstrap_instruction])
    elif harness == "antigravity":
        cmd = [
            *cmd_prefix,
            "-p",
            bootstrap_instruction,
            "--output-format",
            "stream-json",
            "--dangerously-skip-permissions",
            "--disable-slash-commands",
            "--no-server",
            "--print-timeout",
            "0",
            "--add-dir",
            str(cfg.paths.root),
        ]
        if str(workdir) and str(workdir) != str(cfg.paths.root):
            cmd.extend(["--add-dir", str(workdir)])
        agy_model, agy_effort = _resolve_antigravity_model_effort(
            norm_model,
            norm_effort,
            resolved_bin=resolved_bin,
        )
        if agy_model:
            cmd.extend(["--model", agy_model])
        if agy_effort:
            cmd.extend(["--effort", agy_effort])
        agy_settings = _antigravity_fleet_settings_path(cfg)
        if _validated_antigravity_settings(agy_settings):
            cmd.extend(["--settings", str(agy_settings)])
    elif harness == "gemini-cli":
        cmd = [*cmd_prefix, "-p", bootstrap_instruction]
        if use_model:
            cmd.extend(["-m", norm_model])
    elif harness == "grok-build":
        cmd = [*cmd_prefix, "-p", bootstrap_instruction]
        if use_model:
            cmd.extend(["--model", norm_model])
    else:
        return []

    _validate_cmd_shim_argv(cmd)
    return cmd


def build_worker_launch_bundle(cfg: FleetConfig, worker: str) -> dict[str, Any]:
    """Build a self-contained launch bundle for configured worker `worker`."""
    w = normalize_worker_id(worker, allow_empty=False)
    pool = cfg.worker_pool(w)
    if pool is None:
        raise ValueError(f"Worker {w!r} is not configured in any pool.")

    pool_name = str(pool.get("name") or "default").strip().lower()
    harness = str(pool.get("harness") or "generic-mcp").strip().lower()
    model = validate_pool_model(pool.get("model"))
    effort = _validate_pool_effort(pool.get("effort"))
    tier = str(pool.get("tier") or "any").strip().lower()
    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    claim_warn_minutes = ov_cfg.get("claim_warn_minutes", 20)
    workdir = cfg.paths.worker_base(w)
    mcp_prompt_name = f"solver-{w}"

    prompt_file = cfg.paths.root / "prompts" / "ready" / f"solver-{w}.md"
    claude_clause = (
        " Claude workflow rule: NEVER claim-and-release targets in <30s loops; inspect up to 3 candidates' `.lean` statements read-only from `fleet_next_targets` before calling `fleet_claim`, commit to at least one real `fleet_compile` attempt on every claimed target unless objectively defective/raced, and if `tree` targets are saturated with open-research tails, switch to `fleet_next_targets(..., kind='both')` or `kind='roots'` rather than spinning rapid releases or stopping."
        if harness == "claude-code"
        else ""
    )
    bootstrap_instruction = (
        "You are running HEADLESS and UNATTENDED (no human operator is reading stdout or answering prompts). "
        "NEVER address a user, NEVER ask for permission or offer interactive options, and NEVER exit early with a summary or 'waiting' timer while unpaused. "
        f"Read `{prompt_file}` (or fetch MCP prompt `{mcp_prompt_name}` from `{MCP_SERVER_NAME}`) "
        f"and run as solver worker `{w}` (pool `{pool_name}`, tier `{tier}`, isolated directory `{workdir}`) using `lts-fleet` tools. "
        "NEVER write or copy catalog-wide target scanners, batch claim/release scripts, background polling/watcher/sleep scripts, or `seen.txt` preview-rejectors; and ALWAYS call `fleet_claim` before running scratch micro-benchmarks or generating certificates for a target. "
        "NEVER create local Python virtualenvs (`venv`/`pip install`) or run multi-core / `multiprocessing` brute-force scripts on the host PC; keep any local scratch helper script single-process and under 15 seconds. "
        "Call `fleet_next_targets(..., limit=10)` once, check statement previews, and read up to 3 top candidate `.lean` statements read-only if needed to skip obvious open-research walls (Twin Primes, Collatz, Landau, parity barriers) before calling `fleet_claim` on the first concrete closable target — never run catalog-wide `for`/`grep`/`Get-ChildItem`/`git ls-tree`/`discover --top 60` shopping loops, never read `~/.claude/projects/*.jsonl`, and never run `Start-Sleep`/`until` polling loops. "
        "Keep claiming, compiling, and handing off continuously in a loop while unpaused: stay in your own shard first (only widen to `--top 40` or switch to `kind='both'`/`kind='roots'` if your top 10 are claimed or open-research tails), open the real `.lean` file, and run `fleet_compile` within 5 minutes. "
        "Every submission to LeftToSolve must close its target completely (direct proof, last-leaf closure, or a fully closed reduction closing all declared `H1..Hk` — never unclosed partial reductions). "
        "If a problem does not close in one shot, DO NOT abandon the queue or declare supply exhausted — checkpoint verified helper lemmas locally with `--rescue` only when a helper actually compiled (within the active rescue cap), or pivot cleanly to a closable target."
        f"{claude_clause} "
        "NEVER publish `POOL_DRY`, `SUPPLY_EXHAUSTED`, or `QUEUE_EXHAUSTED`, NEVER echo other workers' bus complaints, and NEVER exit early while open targets remain."
    )

    env: dict[str, str] = {
        "LTS_FLEET_CONFIG": str(cfg.config_path),
        "LTS_WORKER_ID": w,
        "LTS_POOL_NAME": pool_name,
        "PYTHONUTF8": "1",
    }
    _existing_gcp = os.environ.get("GIT_CONFIG_PARAMETERS", "").strip()
    if "safe.directory" not in _existing_gcp:
        env["GIT_CONFIG_PARAMETERS"] = (
            f"{_existing_gcp} 'safe.directory=*'" if _existing_gcp else "'safe.directory=*'"
        )
    shared_ep = read_live_shared_mcp_endpoint(cfg)
    cpu_cap_pct = {"quiet": 5, "balanced": 8, "max": 12}.get(cfg.aggressiveness, 8)
    env["LTS_WORKER_CPU_CAP_PCT"] = str(cpu_cap_pct)
    if harness == "codex":
        env["CODEX_HOME"] = str(fleet_codex_home_dir(cfg))
        if shared_ep is not None:
            env["LTS_MCP_TOKEN"] = shared_ep["solver_token"]
    elif harness == "claude-code":
        env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"

    effort_supported = _harness_supports_effort(harness)
    bundle_warnings: list[str] = []
    if harness in CLI_DISPATCH_HARNESSES:
        resolved_bin = _resolve_cli_binary(harness)
        mode = "cli_dispatch"
        if not effort_supported and effort != "default":
            bundle_warnings.append(
                f"Harness {harness!r} does not support CLI effort flag; configured effort={effort!r} will not be passed."
            )
        command = _build_cli_command(
            cfg,
            harness=harness,
            model=model,
            effort=effort,
            workdir=workdir,
            bootstrap_instruction=bootstrap_instruction,
            resolved_bin=resolved_bin,
            role="solver",
            shared_mcp_ep=shared_ep,
        )
    else:
        resolved_bin = None
        mode = "mcp_attached"
        command = []

    return {
        "worker_id": w,
        "pool_name": pool_name,
        "harness": harness,
        "model": model,
        "effort": effort,
        "effort_supported": effort_supported,
        "warnings": bundle_warnings,
        "tier": tier,
        "claim_warn_minutes": claim_warn_minutes,
        "workdir": str(workdir),
        "config_path": str(cfg.config_path),
        "mcp_prompt_name": mcp_prompt_name,
        "bootstrap_instruction": bootstrap_instruction,
        "env": env,
        "mode": mode,
        "command": command,
        "binary": resolved_bin,
        "binary_available": bool(resolved_bin) if mode == "cli_dispatch" else False,
    }


def pool_runtime_status(cfg: FleetConfig, *, pool_name: str = "") -> dict[str, Any]:
    """Strictly read-only runtime status snapshot for configured pools and cooldowns."""
    _prune_spawned_procs()
    pool_filter = _normalize_pool_name(pool_name, allow_empty=True)
    if pool_filter:
        selected_pools = [_find_pool(cfg, pool_filter)]
    else:
        selected_pools = list(cfg.pools)

    now = time.time()
    cd_dir = cfg.paths.cooldowns_dir
    expected_record_names: set[str] = set()
    pool_entries: list[dict[str, Any]] = []
    total_workers = 0
    cli_workers = 0
    mcp_attached_workers = 0
    running_workers = 0

    for pool in selected_pools:
        p_name = str(pool.get("name") or "default").strip().lower()
        harness = str(pool.get("harness") or "generic-mcp").strip().lower()
        model = str(pool.get("model") or "default").strip() or "default"
        effort = str(pool.get("effort") or "default").strip().lower() or "default"
        tier = str(pool.get("tier") or "any").strip().lower()
        on_quota_hit = str(pool.get("on_quota_hit") or "cooldown_and_shift").strip().lower()
        effort_supported = _harness_supports_effort(harness)
        mode = "cli_dispatch" if harness in CLI_DISPATCH_HARNESSES else "mcp_attached"
        pool_cd = _read_active_cooldown(cd_dir / f"pool_{p_name}.json", now) if cd_dir.is_dir() else None
        pool_pause = read_pool_paused_state(cfg, p_name)

        worker_entries: list[dict[str, Any]] = []
        pool_running = 0
        pool_det_model = ""
        pool_det_effort = ""
        for raw_w in pool.get("worker_names", []):
            w = normalize_worker_id(str(raw_w), allow_empty=False)
            total_workers += 1
            if mode == "cli_dispatch":
                cli_workers += 1
            else:
                mcp_attached_workers += 1
            rec_path = _pool_record_path(cfg, p_name, w)
            log_path = _pool_log_path(cfg, p_name, w)
            expected_record_names.add(rec_path.name)

            meta = _read_json_record(rec_path)
            is_alive = False
            is_stale = False
            pid_val: int | None = None
            started_at = ""
            exit_code: int | None = None
            if meta is not None:
                is_alive, _, _ = _inspect_record_liveness(meta)
                try:
                    pid_val = int(meta.get("pid") or 0) or None
                except (TypeError, ValueError):
                    pid_val = None
                started_at = str(meta.get("started_at") or "")
                for rc_key in ("exit_code", "last_rc", "returncode"):
                    raw_ec = meta.get(rc_key)
                    if isinstance(raw_ec, int) and not isinstance(raw_ec, bool):
                        exit_code = raw_ec
                        break
                is_stale = not is_alive
            elif rec_path.is_file() and not is_link_or_junction(rec_path):
                is_stale = True

            if is_alive:
                pool_running += 1
                running_workers += 1

            w_cd = _read_active_cooldown(cd_dir / f"worker_{w}.json", now) if cd_dir.is_dir() else None
            eff_cd = w_cd
            if pool_cd is not None and (
                eff_cd is None or float(pool_cd["until_epoch"]) > float(eff_cd["until_epoch"])
            ):
                eff_cd = pool_cd

            eff_log = Path(str(meta.get("log_path") or log_path)) if meta else log_path
            if is_alive:
                me = _detect_runtime_model_effort(
                    eff_log,
                    harness=harness,
                    configured_model=str((meta or {}).get("model") or model),
                    configured_effort=str((meta or {}).get("effort") or effort),
                    log_start_offset=(meta or {}).get("log_start_offset"),
                )
                if harness == "claude-code" and not me["detected_model"]:
                    cm, ce = _detect_claude_session_model_effort(
                        cfg,
                        role="solver",
                        worker=w,
                        min_mtime=_record_started_epoch(meta),
                        session_tag=started_at or str(pid_val or ""),
                    )
                    if cm:
                        me["detected_model"] = cm
                        me["effective_model"] = cm
                        me["model_source"] = "live"
                    if ce and not me["detected_effort"]:
                        me["detected_effort"] = ce
                        me["effective_effort"] = ce
                        me["effort_source"] = "live"
                if not pool_det_model and me["detected_model"]:
                    pool_det_model = me["detected_model"]
                if not pool_det_effort and me["detected_effort"]:
                    pool_det_effort = me["detected_effort"]
            else:
                me = _configured_model_effort_dict(
                    harness=harness,
                    configured_model=model,
                    configured_effort=effort,
                )

            worker_entries.append(
                {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "mode": mode,
                    "model": me["configured_model"],
                    "effort": me["configured_effort"],
                    **me,
                    "running": is_alive,
                    "stale": is_stale,
                    "pid": pid_val if (is_alive or is_stale) else None,
                    "exit_code": exit_code,
                    "started_at": started_at,
                    "workdir": str(cfg.paths.worker_base(w)),
                    "log_path": str(eff_log),
                    "record_path": str(rec_path),
                    "cooling_down": eff_cd is not None,
                    "cooldown": eff_cd,
                }
            )

        pool_entries.append(
            {
                "name": p_name,
                "harness": harness,
                "model": model,
                "effort": effort,
                "effort_supported": effort_supported,
                "on_quota_hit": on_quota_hit,
                "detected_model": pool_det_model,
                "detected_effort": pool_det_effort,
                "tier": tier,
                "mode": mode,
                "configured_workers": len(worker_entries),
                "running_count": pool_running,
                "binary_available": bool(_resolve_cli_binary(harness)) if mode == "cli_dispatch" else False,
                "cooling_down": pool_cd is not None,
                "cooldown": pool_cd,
                "paused": pool_pause is not None,
                "pause_info": pool_pause,
                "workers": worker_entries,
            }
        )

    # Surface any stray recorded pool worker daemons not matched by configured pools (read-only).
    stray_records: list[dict[str, Any]] = []
    all_pool_names = [str(p.get("name") or "").strip().lower() for p in cfg.pools]
    for rec in list_managed_daemon_records(
        cfg,
        include_core=False,
        include_pools=True,
        include_overseers=False,
    ):
        rec_p = Path(str(rec["record_path"]))
        if rec_p.name in expected_record_names:
            continue
        rec_pool = str(rec.get("pool") or "").strip().lower()
        stem = str(rec.get("name") or rec_p.stem)
        if pool_filter:
            if rec_pool:
                if rec_pool != pool_filter:
                    continue
            else:
                if not stem.startswith(f"pool_{pool_filter}_"):
                    continue
                if any(
                    other != pool_filter
                    and other.startswith(pool_filter + "_")
                    and stem.startswith(f"pool_{other}_")
                    for other in all_pool_names
                ):
                    continue
        stray_records.append(
            {
                "record_path": str(rec_p),
                "pool": rec_pool or None,
                "worker": rec.get("worker"),
                "running": bool(rec["running"]),
                "stale": bool(rec["stale"]),
                "corrupt": bool(rec.get("corrupt")),
                "pid": rec.get("pid"),
            }
        )

    return {
        "ts": utc_now_iso(),
        "pool_filter": pool_filter or None,
        "total_pools": len(pool_entries),
        "total_workers": total_workers,
        "cli_workers": cli_workers,
        "mcp_attached_workers": mcp_attached_workers,
        "running_workers": running_workers,
        "cooling_pools": [p["name"] for p in pool_entries if p["cooling_down"]],
        "paused_pools": [p["name"] for p in pool_entries if p["paused"]],
        "pools": pool_entries,
        "stray_records": stray_records,
    }


def _norm_win_or_posix_dir(path_s: str) -> str:
    expanded = _win_expand_short_names(path_s) if os.name == "nt" else path_s
    return os.path.normcase(os.path.normpath(expanded))


def _build_worker_env(
    bundle_env: dict[str, str],
    *,
    harness: str = "",
    resolved_bin: str | None = None,
    preserve_source_codex_home: bool = False,
) -> dict[str, str]:
    """Build sanitized worker/overseer environment exposing only the target harness key and safe PATH."""
    raw_env = os.environ.copy()
    env = build_clean_subprocess_env(raw_env)
    env.pop("LTS_AGGRESSIVENESS", None)
    env.pop("OMA_GITHUB_HANDLE", None)
    # Re-add only the single provider API key(s) matching the target harness.
    h_key = (harness or "").strip().lower()
    allowed_keys = _HARNESS_API_KEY_ENV.get(h_key, ())
    if allowed_keys:
        if os.name == "nt":
            raw_upper = {k.upper(): v for k, v in raw_env.items()}
            for ak in allowed_keys:
                if ak.upper() in raw_upper:
                    env[ak] = raw_upper[ak.upper()]
        else:
            for ak in allowed_keys:
                if ak in raw_env:
                    env[ak] = raw_env[ak]
    if preserve_source_codex_home:
        src_codex = raw_env.get("CODEX_HOME", "").strip()
        if src_codex:
            env["CODEX_HOME"] = src_codex
        else:
            env.pop("CODEX_HOME", None)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8:replace"
    # Portable bundles prepend only the launcher bin/ dir (never runtime/ or runtime/bin/)
    # so host python/python3 is not shadowed inside CLI worker and overseer sessions.
    portable_bin = detect_portable_bin_dir()
    embedded_runtime = bool(portable_bin) or is_embedded_bundle_runtime()
    prepend_dirs: list[str] = []
    if portable_bin:
        prepend_dirs.append(portable_bin)
    elif sys.executable and not embedded_runtime:
        # Non-portable venv/install: keep co-located interpreter dir on PATH without dereferencing symlinks.
        exe_dir = Path(os.path.abspath(sys.executable)).parent
        if exe_dir.is_dir():
            prepend_dirs.append(str(exe_dir))
    strip_keys: set[str] = set()
    if embedded_runtime and sys.executable:
        for cand_py in (Path(os.path.abspath(sys.executable)),):
            rt_parent = cand_py.parent
            if rt_parent.name.lower() == "runtime" or (
                rt_parent.name == "bin" and rt_parent.parent.name == "runtime"
            ):
                strip_keys.add(_norm_win_or_posix_dir(str(rt_parent)))
        try:
            rt_res = Path(sys.executable).resolve().parent
            if rt_res.name.lower() == "runtime" or (
                rt_res.name == "bin" and rt_res.parent.name == "runtime"
            ):
                strip_keys.add(_norm_win_or_posix_dir(str(rt_res)))
        except OSError:
            pass
    append_dirs: list[str] = []
    if resolved_bin:
        try:
            rb_path = Path(resolved_bin)
            if rb_path.parent and str(rb_path.parent) not in ("", ".") and rb_path.parent.is_dir():
                rb_dir_s = str(rb_path.parent)
                if _norm_win_or_posix_dir(rb_dir_s) not in strip_keys:
                    append_dirs.append(rb_dir_s)
        except OSError:
            pass
    if prepend_dirs or append_dirs or strip_keys:
        if os.name == "nt":
            matching_keys = [k for k in list(env.keys()) if k.upper() == "PATH"]
            path_key = "PATH" if "PATH" in matching_keys else (matching_keys[0] if matching_keys else "PATH")
            raw_chunks = [str(env.get(k) or "") for k in (path_key, *(mk for mk in matching_keys if mk != path_key))]
            for mk in matching_keys:
                if mk != path_key:
                    env.pop(mk, None)
            cur_parts = [p for chunk in raw_chunks for p in chunk.split(os.pathsep) if p]
        else:
            path_key = "PATH"
            cur_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
        if embedded_runtime:
            prepend_keys = {_norm_win_or_posix_dir(d) for d in prepend_dirs} | strip_keys
            filtered = [p for p in cur_parts if _norm_win_or_posix_dir(p) not in prepend_keys]
            parts_out = [*prepend_dirs, *filtered]
        else:
            norm_existing = {_norm_win_or_posix_dir(p) for p in cur_parts}
            additions = [d for d in prepend_dirs if _norm_win_or_posix_dir(d) not in norm_existing]
            parts_out = [*additions, *cur_parts] if additions else list(cur_parts)
        norm_out = {_norm_win_or_posix_dir(p) for p in parts_out}
        for ad in append_dirs:
            norm_ad = _norm_win_or_posix_dir(ad)
            if norm_ad not in norm_out and norm_ad not in strip_keys:
                parts_out.append(ad)
                norm_out.add(norm_ad)
        env[path_key] = os.pathsep.join(parts_out)
    env.update(bundle_env)
    return env


def _popen_detached(cmd: list[str], kwargs: dict[str, Any]) -> subprocess.Popen[bytes]:
    """Spawn a detached background process matching `daemon_ctl.py` (Win32 job breakaway with fallback)."""
    spawn_kwargs = dict(kwargs)
    cflags = 0
    breakaway_flag = 0
    if sys.platform == "win32":
        # Always allocate an invisible conhost (CREATE_NO_WINDOW + SW_HIDE) so descendant
        # pwsh/powershell/git processes never trigger Windows 11 WindowsTerminal popups.
        cflags = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        hidden_kw = hidden_subprocess_kwargs()
        if "startupinfo" in hidden_kw:
            spawn_kwargs["startupinfo"] = hidden_kw["startupinfo"]
        spawn_kwargs["creationflags"] = cflags | breakaway_flag
    else:
        spawn_kwargs["start_new_session"] = True
    try:
        return subprocess.Popen(cmd, **spawn_kwargs)
    except OSError as exc:
        if (
            sys.platform == "win32"
            and breakaway_flag
            and (spawn_kwargs.get("creationflags", 0) & breakaway_flag)
            and (
                getattr(exc, "winerror", None) == 5
                or exc.errno == errno.EACCES
                or isinstance(exc, PermissionError)
            )
        ):
            spawn_kwargs["creationflags"] = cflags
            return subprocess.Popen(cmd, **spawn_kwargs)
        raise


def _spawn_pool_worker(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    bundle_env: dict[str, str],
    harness: str = "",
    resolved_bin: str | None = None,
) -> subprocess.Popen[bytes]:
    """Spawn an isolated background CLI worker session without leaking fleet shell overrides."""
    _validate_cmd_shim_argv(cmd)
    _rotate_log_if_needed(log_path)
    try:
        _LAST_SPAWN_OFFSET.offset = int(log_path.stat().st_size) if log_path.is_file() else 0
    except OSError:
        _LAST_SPAWN_OFFSET.offset = -1
    cwd.mkdir(parents=True, exist_ok=True)
    env = _build_worker_env(bundle_env, harness=harness, resolved_bin=resolved_bin)

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }

    with open_atomic_append_log(log_path) as log_fh:
        if not _is_json_log_path(log_path):
            banner = f"\n=== lts-fleet pool start @ {utc_now_iso()} | cwd={cwd} ===\n".encode("utf-8")
            log_fh.write(banner)
            log_fh.flush()
        kwargs["stdout"] = log_fh
        kwargs["stderr"] = subprocess.STDOUT
        spawn_cmd = list(cmd)
        if sys.platform == "win32" and "--worker-exec" in spawn_cmd and spawn_cmd:
            spawn_cmd[0] = resolve_console_python(spawn_cmd[0])
        proc = _popen_detached(spawn_cmd, kwargs)
    return proc


def _wait_process_start_id(pid: int, *, attempts: int = 3) -> str:
    """Fetch `process_start_id(pid)` with brief retries to avoid empty-start unstoppable records."""
    if pid <= 0:
        return ""
    for i in range(max(1, attempts)):
        sid = process_start_id(pid)
        if sid:
            return sid
        if i + 1 < attempts:
            time.sleep(0.02)
    return ""


def _fleet_halt_reason(cfg: FleetConfig) -> tuple[str | None, bool]:
    """Return `(reason, is_blocked_external)` covering pause flags and external blocker."""
    halt_msg = is_paused(cfg)
    if not halt_msg:
        return None, False
    is_ext = halt_msg.startswith(cfg.paths.blocked_external_flag.name)
    return halt_msg, is_ext


def _halt_error_message(halt_msg: str, is_blocked_ext: bool) -> str:
    if is_blocked_ext:
        return f"Fleet is externally blocked ({halt_msg})."
    return f"Fleet is paused ({halt_msg})."


def start_pool_workers(
    cfg: FleetConfig,
    pool_name: str,
    *,
    workers: set[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Start worker sessions for a configured pool (or return launch bundles for IDE/MCP pools)."""
    _prune_spawned_procs()
    pool = _find_pool(cfg, pool_name)
    p_name = str(pool.get("name") or "default").strip().lower()
    harness = str(pool.get("harness") or "generic-mcp").strip().lower()
    worker_ids = [normalize_worker_id(str(w), allow_empty=False) for w in pool.get("worker_names", [])]
    if workers is not None:
        wanted = {normalize_worker_id(str(w), allow_empty=False) for w in workers}
        worker_ids = [w for w in worker_ids if w in wanted]
    bundles = [build_worker_launch_bundle(cfg, w) for w in worker_ids]

    if harness not in CLI_DISPATCH_HARNESSES:
        return {
            "ok": True,
            "mode": "mcp_attached",
            "pool": p_name,
            "harness": harness,
            "dry_run": bool(dry_run),
            "bundles": bundles,
            "workers": [
                {
                    "worker": b["worker_id"],
                    "pool": p_name,
                    "harness": harness,
                    "status": "mcp_attached",
                    "ok": True,
                    "pid": None,
                    "mcp_prompt_name": b["mcp_prompt_name"],
                }
                for b in bundles
            ],
            "message": "IDE/MCP-attached pool — connect via registered MCP server and invoke prompt `solver-<id>`.",
        }

    resolved_bin = _resolve_cli_binary(harness)
    if dry_run:
        return {
            "ok": True,
            "mode": "cli_dispatch",
            "pool": p_name,
            "harness": harness,
            "dry_run": True,
            "binary": resolved_bin,
            "binary_available": bool(resolved_bin),
            "effort_supported": _harness_supports_effort(harness),
            "warnings": [w_msg for b in bundles for w_msg in (b.get("warnings") or [])],
            "bundles": bundles,
            "workers": [
                {
                    "worker": b["worker_id"],
                    "pool": p_name,
                    "harness": harness,
                    "status": "planned",
                    "ok": True,
                    "pid": None,
                    "effort_supported": b.get("effort_supported", True),
                    "warnings": list(b.get("warnings") or []),
                    "workdir": b["workdir"],
                    "command": list(b["command"]),
                    "log_path": str(_pool_log_path(cfg, p_name, b["worker_id"])),
                    "record_path": str(_pool_record_path(cfg, p_name, b["worker_id"])),
                }
                for b in bundles
            ],
        }

    halt_msg, is_blocked_ext = _fleet_halt_reason(cfg)
    if halt_msg:
        return {
            "ok": False,
            "mode": "cli_dispatch",
            "pool": p_name,
            "harness": harness,
            "dry_run": False,
            "binary": resolved_bin,
            "binary_available": bool(resolved_bin),
            "paused": not is_blocked_ext,
            "blocked_external": is_blocked_ext,
            "status": "blocked_external" if is_blocked_ext else "paused",
            "error": _halt_error_message(halt_msg, is_blocked_ext),
            "bundles": bundles,
            "workers": [],
        }

    if not resolved_bin:
        return {
            "ok": False,
            "mode": "cli_dispatch",
            "pool": p_name,
            "harness": harness,
            "dry_run": False,
            "binary": None,
            "binary_available": False,
            "error": f"Sanctioned CLI binary for harness {harness!r} was not found on PATH.",
            "bundles": bundles,
            "workers": [],
        }

    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)

    with file_lock(_dispatch_lock_path(cfg), timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "ok": False,
                "mode": "cli_dispatch",
                "pool": p_name,
                "harness": harness,
                "dry_run": False,
                "binary": resolved_bin,
                "binary_available": True,
                "error": f"Timed out acquiring dispatch control lock ({_DISPATCH_LOCK_NAME}).",
                "bundles": bundles,
                "workers": [],
            }

        # Re-check fleet pause and external-blocker flags after acquiring the dispatch lock.
        halt_msg, is_blocked_ext = _fleet_halt_reason(cfg)
        if halt_msg:
            return {
                "ok": False,
                "mode": "cli_dispatch",
                "pool": p_name,
                "harness": harness,
                "dry_run": False,
                "binary": resolved_bin,
                "binary_available": True,
                "paused": not is_blocked_ext,
                "blocked_external": is_blocked_ext,
                "status": "blocked_external" if is_blocked_ext else "paused",
                "error": _halt_error_message(halt_msg, is_blocked_ext),
                "bundles": bundles,
                "workers": [],
            }

        # Enforce pool-level persisted pause state before starting any worker.
        pool_pause = read_pool_paused_state(cfg, p_name)
        if pool_pause is not None:
            stop_live = _stop_pool_workers_unlocked(cfg, p_name)
            stopped_live_pids = [int(r["pid"]) for r in stop_live.get("workers", []) if r.get("status") == "stopped" and r.get("pid")]
            remaining_live_pids = [int(r["pid"]) for r in stop_live.get("workers", []) if not r.get("ok") and r.get("pid")]
            return {
                "ok": False,
                "mode": "cli_dispatch",
                "pool": p_name,
                "harness": harness,
                "dry_run": False,
                "binary": resolved_bin,
                "binary_available": True,
                "paused": True,
                "pool_paused": True,
                "pause_info": pool_pause,
                "stopped_live_pids": stopped_live_pids,
                "live_pids": remaining_live_pids,
                "error": f"Pool {p_name!r} is paused ({pool_pause.get('reason') or 'paused'}).",
                "bundles": bundles,
                "workers": [],
            }

        now = time.time()
        if cfg.paths.cooldowns_dir.is_dir():
            pool_cd = _read_active_cooldown(cfg.paths.cooldowns_dir / f"pool_{p_name}.json", now)
            if pool_cd is not None:
                stop_live = _stop_pool_workers_unlocked(cfg, p_name)
                stopped_live_pids = [int(r["pid"]) for r in stop_live.get("workers", []) if r.get("status") == "stopped" and r.get("pid")]
                remaining_live_pids = [int(r["pid"]) for r in stop_live.get("workers", []) if not r.get("ok") and r.get("pid")]
                return {
                    "ok": False,
                    "mode": "cli_dispatch",
                    "pool": p_name,
                    "harness": harness,
                    "dry_run": False,
                    "binary": resolved_bin,
                    "binary_available": True,
                    "cooling_down": True,
                    "cooldown": pool_cd,
                    "stopped_live_pids": stopped_live_pids,
                    "live_pids": remaining_live_pids,
                    "error": f"Pool {p_name!r} is in cooldown until {pool_cd.get('until_utc', '')}.",
                    "bundles": bundles,
                    "workers": [],
                }

        if harness == "codex" and not dry_run:
            has_live_codex = has_live_codex_cli_process(cfg)
            prepare_fleet_codex_home(cfg, prune_sqlite=not has_live_codex)
            live_ep = read_live_shared_mcp_endpoint(cfg)
            if live_ep is not None and any("LTS_MCP_TOKEN" not in (b.get("env") or {}) for b in bundles):
                bundles = [build_worker_launch_bundle(cfg, b["worker_id"]) for b in bundles]
        if harness == "claude-code" and not dry_run:
            fleet_mcp = _ensure_claude_fleet_mcp(cfg, role="solver")
            if fleet_mcp is not None:
                fleet_mcp_s = str(fleet_mcp)
                needs_refresh = False
                for b in bundles:
                    b_cmd = b.get("command") or []
                    if "--mcp-config" not in b_cmd:
                        needs_refresh = True
                        break
                    idx = b_cmd.index("--mcp-config")
                    if idx + 1 >= len(b_cmd) or b_cmd[idx + 1] != fleet_mcp_s:
                        needs_refresh = True
                        break
                if needs_refresh:
                    bundles = [build_worker_launch_bundle(cfg, b["worker_id"]) for b in bundles]
        if harness == "antigravity" and not dry_run:
            agy_settings = _ensure_antigravity_fleet_files(cfg)
            if agy_settings is not None:
                agy_settings_s = str(agy_settings)
                needs_refresh = False
                for b in bundles:
                    b_cmd = b.get("command") or []
                    if "--settings" not in b_cmd:
                        needs_refresh = True
                        break
                    idx = b_cmd.index("--settings")
                    if idx + 1 >= len(b_cmd) or b_cmd[idx + 1] != agy_settings_s:
                        needs_refresh = True
                        break
                if needs_refresh:
                    bundles = [build_worker_launch_bundle(cfg, b["worker_id"]) for b in bundles]

        worker_results: list[dict[str, Any]] = []
        all_ok = True
        paused_mid_launch = False
        paused_mid_launch_msg = ""
        paused_mid_launch_ext = False
        quota_result: dict[str, Any] | None = None

        for bundle in bundles:
            w = bundle["worker_id"]
            workdir = Path(bundle["workdir"])
            rec_path = _pool_record_path(cfg, p_name, w)
            log_path = _pool_log_path(cfg, p_name, w)

            loop_halt_msg, loop_is_ext = _fleet_halt_reason(cfg)
            if loop_halt_msg:
                paused_mid_launch = True
                paused_mid_launch_msg = loop_halt_msg
                paused_mid_launch_ext = loop_is_ext
                all_ok = False
                worker_results.append(
                    {
                        "worker": w,
                        "pool": p_name,
                        "harness": harness,
                        "status": "blocked_external" if loop_is_ext else "paused",
                        "ok": False,
                        "pid": None,
                        "error": _halt_error_message(loop_halt_msg, loop_is_ext),
                        "log_path": str(log_path),
                    }
                )
                break

            if cfg.paths.cooldowns_dir.is_dir():
                w_cd = _read_active_cooldown(cfg.paths.cooldowns_dir / f"worker_{w}.json", time.time())
                if w_cd is not None:
                    stop_w = _stop_single_worker_record(cfg, p_name, w)
                    live_pids = [int(stop_w["pid"])] if (not stop_w.get("ok") and stop_w.get("pid")) else []
                    stopped_live_pids = [int(stop_w["pid"])] if (stop_w.get("status") == "stopped" and stop_w.get("pid")) else []
                    if live_pids:
                        all_ok = False
                    worker_results.append(
                        {
                            "worker": w,
                            "pool": p_name,
                            "harness": harness,
                            "status": "cooling_down",
                            "ok": not live_pids,
                            "pid": live_pids[0] if live_pids else None,
                            "stopped_live_pids": stopped_live_pids,
                            "live_pids": live_pids,
                            "cooldown": w_cd,
                            "log_path": str(log_path),
                        }
                    )
                    continue

            if is_link_or_junction(rec_path):
                all_ok = False
                worker_results.append(
                    {
                        "worker": w,
                        "pool": p_name,
                        "harness": harness,
                        "status": "failed",
                        "ok": False,
                        "pid": None,
                        "error": f"Refusing to use symlink/junction PID record: {rec_path}",
                        "log_path": str(log_path),
                    }
                )
                continue

            existing = _read_json_record(rec_path)
            if existing is not None:
                is_alive, _, _ = _inspect_record_liveness(existing)
                if is_alive:
                    worker_results.append(
                        {
                            "worker": w,
                            "pool": p_name,
                            "harness": harness,
                            "status": "already_running",
                            "ok": True,
                            "pid": _parse_record_pid(existing),
                            "log_path": str(existing.get("log_path") or log_path),
                            "record_path": str(rec_path),
                        }
                    )
                    continue

            reaped_stale = False
            if rec_path.exists():
                rec_path.unlink(missing_ok=True)
                reaped_stale = True

            cmd = list(bundle["command"])
            spawn_cmd = [
                *_python_module_prefix("lts_fleet.harnesses._exec_main"),
                "--worker-exec",
                "--record",
                str(rec_path),
                "--",
                *cmd,
            ]
            # Preserve uninstalled source checkout import path inside the exit-code wrapper.
            spawn_env = dict(bundle["env"])
            if not getattr(sys.flags, "isolated", 0):
                pkg_root = str(Path(__file__).resolve().parent.parent.parent)
                low_parts = {part.lower() for part in Path(pkg_root).parts}
                if "site-packages" not in low_parts and "dist-packages" not in low_parts:
                    existing_pp = [p for p in spawn_env.get("PYTHONPATH", "").split(os.pathsep) if p]
                    norm_root = os.path.normcase(os.path.abspath(pkg_root))
                    if not any(os.path.normcase(os.path.abspath(p)) == norm_root for p in existing_pp):
                        spawn_env["PYTHONPATH"] = os.pathsep.join([pkg_root, *existing_pp])
            _LAST_SPAWN_OFFSET.offset = None
            spawned_ns = time.time_ns()
            spawned_mono = time.monotonic()
            try:
                workdir.mkdir(parents=True, exist_ok=True)
                proc = _spawn_pool_worker(
                    spawn_cmd,
                    cwd=cfg.paths.root,
                    log_path=log_path,
                    bundle_env=spawn_env,
                    harness=harness,
                    resolved_bin=resolved_bin,
                )
            except OSError as exc:
                all_ok = False
                worker_results.append(
                    {
                        "worker": w,
                        "pool": p_name,
                        "harness": harness,
                        "status": "failed",
                        "ok": False,
                        "pid": None,
                        "error": redact_text_secrets(str(exc)),
                        "log_path": str(log_path),
                    }
                )
                continue

            raw_off = getattr(_LAST_SPAWN_OFFSET, "offset", None)
            pre_log_offset = 0 if raw_off is None else int(raw_off)
            proc_start = _wait_process_start_id(proc.pid)
            record = {
                "kind": "pool_worker",
                "pool": p_name,
                "worker": w,
                "harness": harness,
                "model": bundle["model"],
                "effort": bundle.get("effort", "default"),
                "pid": proc.pid,
                "boot_id": host_boot_id(),
                "proc_start": proc_start,
                "started_at": utc_now_iso(),
                "started_ns": spawned_ns,
                "workdir": str(workdir),
                "log_path": str(log_path),
                "log_start_offset": pre_log_offset,
                "log_append_safe": True,
                "cmd": cmd,
            }
            if not proc_start:
                _LOG.warning("Could not capture proc_start for worker %s PID %s", w, proc.pid)
            # Persist PID record immediately after spawn so abrupt interruption never leaves an untracked worker.
            try:
                atomic_write_text(rec_path, json.dumps(record, indent=2, allow_nan=False) + "\n")
            except BaseException:
                try:
                    terminate_process_tree(proc.pid, expected_start_id=proc_start)
                except Exception:
                    pass
                raise

            # Stability window to catch immediate CLI startup errors.
            deadline = time.monotonic() + _STARTUP_STABILITY_SEC
            exited_rc: int | None = None
            while True:
                rc = proc.poll()
                if rc is not None:
                    exited_rc = rc
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(min(0.05, max(0.01, deadline - time.monotonic())))

            if exited_rc is not None:
                is_startup_crash = (time.monotonic() - spawned_mono) < _STARTUP_STABILITY_SEC
                try:
                    rec_path.unlink(missing_ok=True)
                except OSError:
                    pass
                if exited_rc == 0:
                    worker_results.append(
                        {
                            "worker": w,
                            "pool": p_name,
                            "harness": harness,
                            "status": "completed",
                            "ok": True,
                            "pid": proc.pid,
                            "returncode": 0,
                            "log_path": str(log_path),
                        }
                    )
                    continue
                all_ok = False
                tail = [redact_text_secrets(ln) for ln in _tail_log_lines(log_path, max_lines=10)]
                cycle_out = _read_log_since_offset(log_path, pre_log_offset, max_bytes=16384)
                quota_override = bool(_EXPLICIT_QUOTA_OVERRIDE_RE.search("\n".join(_slice_latest_session_tail(cycle_out))))
                safety_refusal = None if quota_override else detect_api_safety_refusal(exited_rc, cycle_out)
                quota_reason = "" if safety_refusal else detect_quota_hit(exited_rc, cycle_out)
                auth_reason = "" if (safety_refusal or quota_reason) else detect_auth_error(exited_rc, cycle_out)
                log_event(
                    cfg,
                    "daemon_ctl",
                    "daemon_start_failed",
                    touch_hb=False,
                    daemon=f"pool_{p_name}_{w}",
                    pool=p_name,
                    target_worker=w,
                    harness=harness,
                    returncode=exited_rc,
                    quota_hit=bool(quota_reason),
                    auth_error=bool(auth_reason),
                    **({"safety_refusal": True} if safety_refusal else {}),
                )
                w_entry: dict[str, Any] = {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "status": "failed",
                    "ok": False,
                    "pid": proc.pid,
                    "returncode": exited_rc,
                    "error": f"Worker exited immediately with code {exited_rc}",
                    "log_path": str(log_path),
                    "log_tail": tail,
                }
                if safety_refusal:
                    w_model = str(bundle.get("model") or "").strip() or cfg.worker_model(w)
                    sid = f"{p_name}:{w}:{proc.pid}"
                    # Delegate refusal handling to the shared helper, passing spawn time and PID
                    # so immediate startup crashes never blame pre-existing claim locks.
                    rec_ok = False
                    rel_ok = False
                    ref_recorded = False
                    ref_rule_key = ""
                    ref_errors: list[str] = []
                    ref_targets: list[str] = []
                    try:
                        handler = getattr(_safety_triggers, "handle_worker_api_safety_refusal")
                        extra_kw: dict[str, Any] = {}
                        accepts_startup_flag = False
                        try:
                            h_params = inspect.signature(handler).parameters
                            accepts_startup_flag = "is_startup_crash" in h_params
                        except (TypeError, ValueError):
                            accepts_startup_flag = False
                        if is_startup_crash and not accepts_startup_flag:
                            rec_ok = True
                            rel_ok = True
                        else:
                            if accepts_startup_flag:
                                extra_kw["is_startup_crash"] = is_startup_crash
                            h_res = handler(
                                cfg,
                                worker=w,
                                pool=p_name,
                                harness=harness,
                                model=w_model,
                                tail_text=cycle_out,
                                session_id=sid,
                                exit_code=exited_rc,
                                spawned_ns=spawned_ns,
                                worker_pid=proc.pid,
                                **extra_kw,
                            )
                            if isinstance(h_res, dict):
                                err_str = redact_text_secrets(str(h_res.get("error") or "").strip())
                                if err_str:
                                    ref_errors.append(err_str)
                                ref_recorded = bool(h_res.get("recorded"))
                                ref_rule_key = str(h_res.get("rule_key") or "")
                                ref_targets = [str(t) for t in (h_res.get("released") or [])]
                                rec_ok = not err_str
                                rel_ok = not err_str
                            else:
                                rec_ok = True
                                rel_ok = True
                    except Exception as ref_exc:
                        err_s = redact_text_secrets(f"{type(ref_exc).__name__}: {ref_exc}")
                        ref_errors.append(err_s)
                        _LOG.warning("Failed handling worker API safety refusal for %s/%s: %s", p_name, w, err_s)
                    log_event(
                        cfg,
                        "daemon_ctl",
                        "safety_trigger_incident",
                        touch_hb=False,
                        pool=p_name,
                        target_worker=w,
                        harness=harness,
                        model=w_model,
                        trigger_type=safety_refusal["trigger_type"],
                        targets=ref_targets,
                        session_id=sid,
                        startup_crash=is_startup_crash,
                        recorded=ref_recorded,
                        rule_key=ref_rule_key,
                        record_ok=rec_ok,
                        release_ok=rel_ok,
                        **({"errors": ref_errors} if ref_errors else {}),
                    )
                    w_entry["safety_refusal"] = True
                    w_entry["safety_trigger"] = safety_refusal["trigger_type"]
                    w_entry["startup_crash"] = is_startup_crash
                    w_entry["record_ok"] = rec_ok
                    w_entry["release_ok"] = rel_ok
                    w_entry["recorded"] = ref_recorded
                    w_entry["released"] = ref_targets
                    if ref_errors:
                        w_entry["safety_errors"] = ref_errors
                    w_entry["quota_hit"] = False
                    worker_results.append(w_entry)
                    continue
                if quota_reason:
                    quota_result = _enforce_quota_policy_unlocked(
                        cfg,
                        p_name,
                        worker=w,
                        reason=quota_reason,
                        stop_workers=True,
                    )
                    w_entry["quota_hit"] = True
                    w_entry["quota_reason"] = quota_reason
                    w_entry["quota_action"] = quota_result.get("action")
                    w_entry["quota_result"] = quota_result
                if auth_reason:
                    w_entry["auth_error"] = True
                    w_entry["auth_reason"] = auth_reason
                worker_results.append(w_entry)
                if quota_reason or auth_reason:
                    break
                continue

            with _SPAWNED_PROCS_LOCK:
                _SPAWNED_PROCS[proc.pid] = proc

            log_event(
                cfg,
                "daemon_ctl",
                "daemon_start",
                touch_hb=False,
                daemon=f"pool_{p_name}_{w}",
                pool=p_name,
                target_worker=w,
                harness=harness,
                pid=proc.pid,
                reaped_stale=reaped_stale,
            )
            worker_results.append(
                {
                    "worker": w,
                    "pool": p_name,
                    "harness": harness,
                    "status": "started",
                    "ok": True,
                    "pid": proc.pid,
                    "reaped_stale": reaped_stale,
                    "workdir": str(workdir),
                    "log_path": str(log_path),
                    "record_path": str(rec_path),
                }
            )

    out: dict[str, Any] = {
        "ok": all_ok,
        "mode": "cli_dispatch",
        "pool": p_name,
        "harness": harness,
        "dry_run": False,
        "binary": resolved_bin,
        "binary_available": True,
        "effort_supported": _harness_supports_effort(harness),
        "warnings": [w_msg for b in bundles for w_msg in (b.get("warnings") or [])],
        "bundles": bundles,
        "workers": worker_results,
    }
    if paused_mid_launch:
        out["paused"] = not paused_mid_launch_ext
        out["blocked_external"] = paused_mid_launch_ext
        out["status"] = "blocked_external" if paused_mid_launch_ext else "paused"
        out["error"] = _halt_error_message(paused_mid_launch_msg, paused_mid_launch_ext)
    if quota_result is not None:
        out["quota_hit"] = True
        out["quota_action"] = quota_result.get("action")
        out["quota_result"] = quota_result
    return out


def _classify_stop_record(rec_p: Path, meta: dict[str, Any] | None) -> tuple[str, int | None, str]:
    """Classify a daemon PID record for stopping: `(state, pid_val, reason)`.

    `state` is one of `"stale"`, `"protected"`, `"unverified"`, or `"live"`.
    """
    if meta is None:
        return "stale", None, "corrupt_or_missing"
    pid_val = _parse_record_pid(meta)
    if pid_val is not None and not _is_protected_pid(pid_val):
        _reap_if_direct_child(pid_val)
    is_alive, verified, reason = _inspect_record_liveness(meta)
    if reason == "protected_pid":
        return "protected", pid_val, reason
    if not is_alive:
        return "stale", pid_val, reason
    if not verified:
        return "unverified", pid_val, reason
    return "live", pid_val, reason


def _stop_verified_worker(meta: dict[str, Any], *, timeout_sec: float = 10.0) -> tuple[bool, str]:
    """Terminate a verified pool worker process tree safely; never signals unverified PIDs."""
    pid = _parse_record_pid(meta)
    if pid is None:
        return True, "already_stopped"
    if _is_protected_pid(pid):
        return False, "protected_pid"

    exp_start = str(meta.get("proc_start") or "").strip()
    _reap_if_direct_child(pid)
    is_alive, verified, reason = _inspect_record_liveness(meta)
    if not is_alive:
        return True, "already_stopped"
    if not verified:
        return False, reason

    if sys.platform == "win32":
        # Re-verify identity immediately prior to tree termination.
        is_alive, verified, reason = _inspect_record_liveness(meta)
        if not is_alive:
            _reap_if_direct_child(pid)
            return True, "stopped"
        if not verified:
            return False, reason
        terminate_process_tree(pid, expected_start_id=exp_start)
        deadline = time.monotonic() + max(0.5, timeout_sec)
        while time.monotonic() < deadline:
            _reap_if_direct_child(pid)
            alive_now, _, _ = _inspect_record_liveness(meta)
            if not alive_now:
                return True, "stopped"
            time.sleep(0.05)
        _reap_if_direct_child(pid)
        alive_now, _, _ = _inspect_record_liveness(meta)
        return (not alive_now), ("stopped" if not alive_now else "stop_timeout")

    # POSIX: graceful SIGTERM to process group, escalating via terminate_process_tree only if identity still matches.
    if not hasattr(signal, "CTRL_C_EVENT"):
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

    deadline = time.monotonic() + max(0.2, timeout_sec)
    while time.monotonic() < deadline:
        _reap_if_direct_child(pid)
        alive_now, _, _ = _inspect_record_liveness(meta)
        if not alive_now:
            return True, "stopped"
        time.sleep(0.05)

    _reap_if_direct_child(pid)
    alive_now, verified_now, _ = _inspect_record_liveness(meta)
    if alive_now and verified_now:
        terminate_process_tree(pid, grace_sec=0.0, expected_start_id=exp_start)
        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            _reap_if_direct_child(pid)
            still_alive, _, _ = _inspect_record_liveness(meta)
            if not still_alive:
                return True, "stopped"
            time.sleep(0.05)

    _reap_if_direct_child(pid)
    still_alive, _, _ = _inspect_record_liveness(meta)
    return (not still_alive), ("stopped" if not still_alive else "stop_timeout")


def _stop_pool_workers_unlocked(
    cfg: FleetConfig,
    pool_name: str = "",
    *,
    timeout_sec: float = 10.0,
    workers: Collection[str] | None = None,
) -> dict[str, Any]:
    """Internal unlocked stop implementation; callers must hold `.dispatch.lock`."""
    _prune_spawned_procs()
    pool_filter = _normalize_pool_name(pool_name, allow_empty=True)
    worker_filter = (
        {str(w).strip().lower() for w in workers if str(w).strip()}
        if workers is not None
        else None
    )
    daemons_dir = cfg.paths.daemons_dir

    matched: list[tuple[Path, dict[str, Any] | None, str, str]] = []
    if daemons_dir.is_dir():
        for rec_p in sorted(daemons_dir.glob("pool_*.json")):
            if is_link_or_junction(rec_p) or not rec_p.is_file():
                continue
            meta = _read_json_record(rec_p)
            rec_pool = str((meta or {}).get("pool") or "").strip().lower()
            rec_worker = str((meta or {}).get("worker") or "").strip().lower()
            if pool_filter:
                if rec_pool:
                    if rec_pool != pool_filter:
                        continue
                elif not rec_p.name.startswith(f"pool_{pool_filter}_"):
                    continue
            if not rec_pool:
                stem = rec_p.stem[len("pool_") :]
                if "_" in stem:
                    rec_pool, rec_worker = stem.rsplit("_", 1)
                else:
                    rec_pool = stem
            if worker_filter is not None and rec_worker.strip().lower() not in worker_filter:
                continue
            matched.append((rec_p, meta, rec_pool, rec_worker))

    results: list[dict[str, Any] | None] = [None] * len(matched)
    live_targets: list[tuple[int, Path, dict[str, Any], str, str, int | None]] = []
    all_ok = True

    for idx, (rec_p, meta, rec_pool, rec_worker) in enumerate(matched):
        state, pid_val, reason = _classify_stop_record(rec_p, meta)
        if state == "protected":
            all_ok = False
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "refused_unverified_identity",
                "ok": False,
                "pid": pid_val,
                "reaped_stale": False,
                "reason": reason,
                "error": (
                    f"Record {rec_p.name} targets protected PID {pid_val}; "
                    "refusing to terminate."
                ),
                "record_path": str(rec_p),
            }
            continue

        if state == "stale":
            rec_p.unlink(missing_ok=True)
            if (
                rec_worker
                and rec_worker not in cfg.worker_names
                and cfg.paths.heartbeats_dir.is_dir()
                and not is_link_or_junction(cfg.paths.heartbeats_dir)
            ):
                hb_p = cfg.paths.heartbeats_dir / f"{rec_worker}.json"
                if hb_p.is_file() and not is_link_or_junction(hb_p):
                    try:
                        hb_p.unlink(missing_ok=True)
                    except OSError:
                        pass
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "already_stopped",
                "ok": True,
                "pid": pid_val,
                "reaped_stale": True,
                "reason": reason,
                "record_path": str(rec_p),
            }
            continue

        if state == "unverified":
            all_ok = False
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "refused_unverified_identity",
                "ok": False,
                "pid": pid_val,
                "reaped_stale": False,
                "reason": reason,
                "error": (
                    f"Record {rec_p.name} lacks verified boot_id/proc_start for live PID {pid_val}; "
                    "refusing to terminate."
                ),
                "record_path": str(rec_p),
            }
            continue

        assert meta is not None
        live_targets.append((idx, rec_p, meta, rec_pool, rec_worker, pid_val))

    outcomes: dict[int, tuple[bool, str]] = {}
    if len(live_targets) == 1:
        idx, _rec_p, meta, _rp, _rw, _pid = live_targets[0]
        outcomes[idx] = _stop_verified_worker(meta, timeout_sec=timeout_sec)
    elif len(live_targets) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(live_targets), 8)) as ex:
            futs = {
                ex.submit(_stop_verified_worker, meta, timeout_sec=timeout_sec): idx
                for idx, _rec_p, meta, _rp, _rw, _pid in live_targets
            }
            for fut, idx in futs.items():
                outcomes[idx] = fut.result()

    for idx, rec_p, _meta, rec_pool, rec_worker, pid_val in live_targets:
        stopped_ok, outcome_reason = outcomes.get(idx, (False, "stop_timeout"))
        if stopped_ok:
            rec_p.unlink(missing_ok=True)
            if (
                rec_worker
                and rec_worker not in cfg.worker_names
                and cfg.paths.heartbeats_dir.is_dir()
                and not is_link_or_junction(cfg.paths.heartbeats_dir)
            ):
                hb_p = cfg.paths.heartbeats_dir / f"{rec_worker}.json"
                if hb_p.is_file() and not is_link_or_junction(hb_p):
                    try:
                        hb_p.unlink(missing_ok=True)
                    except OSError:
                        pass
            log_event(
                cfg,
                "daemon_ctl",
                "daemon_stop",
                touch_hb=False,
                daemon=rec_p.stem,
                pool=rec_pool,
                target_worker=rec_worker,
                pid=pid_val,
            )
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "stopped",
                "ok": True,
                "pid": pid_val,
                "reaped_stale": False,
                "record_path": str(rec_p),
            }
        else:
            all_ok = False
            results[idx] = {
                "pool": rec_pool,
                "worker": rec_worker,
                "status": "stop_failed",
                "ok": False,
                "pid": pid_val,
                "reaped_stale": False,
                "error": f"Process {pid_val} could not be stopped cleanly ({outcome_reason}).",
                "record_path": str(rec_p),
            }

    final_workers = [r for r in results if r is not None]
    _prune_spawned_procs()
    return {
        "ts": utc_now_iso(),
        "ok": all_ok,
        "pool": pool_filter or None,
        "stopped_count": sum(1 for r in final_workers if r["status"] == "stopped"),
        "already_stopped_count": sum(1 for r in final_workers if r["status"] == "already_stopped"),
        "failed_count": sum(1 for r in final_workers if not r["ok"]),
        "workers": final_workers,
    }


def stop_pool_workers(
    cfg: FleetConfig,
    pool_name: str = "",
    *,
    timeout_sec: float = 10.0,
    workers: Collection[str] | None = None,
) -> dict[str, Any]:
    """Stop verified live CLI pool worker processes recorded in `claims/daemons/pool_*.json`."""
    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    with file_lock(_dispatch_lock_path(cfg), timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "ts": utc_now_iso(),
                "ok": False,
                "pool": _normalize_pool_name(pool_name, allow_empty=True) or None,
                "stopped_count": 0,
                "already_stopped_count": 0,
                "failed_count": 0,
                "error": f"Timed out acquiring dispatch control lock ({_DISPATCH_LOCK_NAME}).",
                "workers": [],
            }
        return _stop_pool_workers_unlocked(cfg, pool_name, timeout_sec=timeout_sec, workers=workers)


def stop_all_pool_workers(
    cfg: FleetConfig,
    *,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Stop all verified live CLI pool worker processes across every `pool_*.json` record."""
    return stop_pool_workers(cfg, pool_name="", timeout_sec=timeout_sec)


# ---------- Sanctioned CLI Overseer Dispatch & Supervisor Loop ----------

_VALID_HARNESS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def _normalize_harness_name(harness: str, *, allow_empty: bool = False) -> str:
    h = (harness or "").strip().lower()
    if not h:
        if allow_empty:
            return ""
        raise ValueError("Harness name cannot be empty.")
    if ".." in h or "/" in h or "\\" in h or not _VALID_HARNESS_RE.fullmatch(h):
        raise ValueError(f"Invalid harness name {harness!r}.")
    return h


def _overseer_record_path(cfg: FleetConfig, harness: str) -> Path:
    return cfg.paths.daemons_dir / f"overseer_{harness}.json"


def _overseer_log_path(cfg: FleetConfig, harness: str) -> Path:
    return cfg.paths.daemon_logs_dir / f"overseer_{harness}.log"


def _python_module_prefix(module_name: str) -> list[str]:
    cmd = [resolve_console_python()]
    if getattr(sys.flags, "isolated", 0):
        cmd.append("-I")
    else:
        if getattr(sys.flags, "no_user_site", 0):
            cmd.append("-s")
        if getattr(sys.flags, "safe_path", 0):
            cmd.append("-P")
    cmd.extend(["-X", "utf8", "-m", module_name])
    return cmd


def _overseer_per_harness(cfg: FleetConfig) -> bool:
    ov = cfg.data.get("overseer")
    if isinstance(ov, dict) and isinstance(ov.get("per_harness"), bool):
        return ov["per_harness"]
    return True


def _overseer_default_interval_sec(cfg: FleetConfig) -> int:
    ov = cfg.data.get("overseer")
    raw = ov.get("review_interval_minutes", 15) if isinstance(ov, dict) else 15
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
        raw = 15
    return max(60, min(7200, int(round(float(raw) * 60.0))))


def _resolve_unified_runner_harness(cfg: FleetConfig, *, preferred: str = "") -> str:
    pref = (preferred or "").strip().lower()
    active = list(cfg.active_harnesses())
    cli_active = [h for h in active if h in CLI_DISPATCH_HARNESSES]
    if pref and pref != "all":
        if pref in CLI_DISPATCH_HARNESSES and (pref in cli_active or not cli_active):
            return pref
        if pref in active:
            return pref
    for h in cli_active:
        if _resolve_cli_binary(h):
            return h
    if cli_active:
        return cli_active[0]
    return active[0] if active else "generic-mcp"


def _resolve_overseer_model_effort(cfg: FleetConfig, harness: str) -> tuple[str, str]:
    """Resolve independent `(model, effort)` for an Overseer without copying solver pool effort."""
    h = (harness or "").strip().lower()
    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    ov_models = ov_cfg.get("models") if isinstance(ov_cfg.get("models"), dict) else {}
    ov_efforts = ov_cfg.get("efforts") if isinstance(ov_cfg.get("efforts"), dict) else {}

    raw_model = str(ov_models.get(h) or "").strip()
    if raw_model:
        model = validate_pool_model(raw_model)
    else:
        matching = [
            p
            for p in cfg.pools
            if isinstance(p, dict) and str(p.get("harness") or "").strip().lower() == h
        ]
        model = "default"
        for p in matching:
            pm = validate_pool_model(p.get("model"))
            if pm.lower() != "default":
                model = pm
                break

    raw_effort = str(ov_efforts.get(h) or "").strip().lower()
    if raw_effort:
        effort = _validate_pool_effort(raw_effort)
    elif _harness_supports_effort(h):
        effort = "xhigh"
    else:
        effort = "default"
    return model, effort


def _resolve_overseer_pool_defaults(cfg: FleetConfig, harness: str) -> tuple[str, str]:
    """Backwards-compatible wrapper delegating to `_resolve_overseer_model_effort`."""
    return _resolve_overseer_model_effort(cfg, harness)


def _read_hygiene_state_readonly(cfg: FleetConfig) -> dict[str, Any]:
    st_path = cfg.paths.claims_dir / _HYGIENE_STATE_FILENAME
    if is_link_or_junction(cfg.paths.claims_dir) or is_link_or_junction(st_path) or not st_path.is_file():
        return {}
    rec = _read_json_record(st_path)
    if not isinstance(rec, dict):
        return {}
    out = dict(rec)
    for key in ("last_synced_auth_sha", "last_handled_auth_sha"):
        if key in out:
            out[key] = _normalize_auth_sha_map(out[key])
    return out


def _worker_recorded_exit_code(we: dict[str, Any]) -> int | None:
    """Return the recorded integer exit code for a pool worker entry, or None if unavailable."""
    for rc_key in ("exit_code", "last_rc", "returncode"):
        rv = we.get(rc_key)
        if isinstance(rv, int) and not isinstance(rv, bool):
            return rv
    rec_raw = str(we.get("record_path") or "").strip()
    if rec_raw:
        rec_p = Path(rec_raw)
        if not is_link_or_junction(rec_p) and rec_p.is_file():
            rec_obj = _read_json_record(rec_p)
            if isinstance(rec_obj, dict):
                for rc_key in ("exit_code", "last_rc", "returncode"):
                    rv = rec_obj.get(rc_key)
                    if isinstance(rv, int) and not isinstance(rv, bool):
                        return rv
    return None


def _is_crashed_dead_worker(we: dict[str, Any]) -> bool:
    """Return True only for dead workers with genuinely crashed/stale non-zero exit records."""
    raw_ec = _worker_recorded_exit_code(we)
    if raw_ec == 0:
        return False
    return bool(we.get("stale")) or (raw_ec is not None and raw_ec != 0)


def _codex_auth_wait_superseded(cfg: FleetConfig, entry: Any) -> bool:
    """Return True if a Codex `auth_waiting_pools` entry's `failed_sha` is superseded by synced auth."""
    if not isinstance(entry, dict):
        return False
    failed_sha = str(entry.get("failed_sha") or "").strip()
    if not failed_sha:
        return False
    meta_sha = _read_codex_synced_auth_sha(cfg)
    if not meta_sha or meta_sha == failed_sha:
        return False
    codex_auth = fleet_codex_home_dir(cfg) / "auth.json"
    return not is_link_or_junction(codex_auth) and codex_auth.is_file()


def _overseer_source_account_groups(cfg: FleetConfig, runner_harness: str) -> set[str]:
    """Return the account_group(s) matching the pool that supplies the overseer's defaults."""
    rh = (runner_harness or "").strip().lower()
    matching = [
        p
        for p in cfg.pools
        if isinstance(p, dict) and str(p.get("harness") or "").strip().lower() == rh
    ]
    if not matching:
        return set()
    chosen = None
    for p in matching:
        if validate_pool_model(p.get("model")).lower() != "default":
            chosen = p
            break
    if chosen is None:
        chosen = matching[0]
    return {effective_pool_account_group(chosen)}


def _matching_pools_blocked_status(cfg: FleetConfig, runner_harness: str) -> tuple[bool, float, str]:
    """Return `(all_blocked, wait_hint_sec, summary)` when every pool for `runner_harness` is paused, cooling down, or auth-waiting."""
    rh = (runner_harness or "").strip().lower()
    matching = [
        str(p.get("name") or "").strip().lower()
        for p in cfg.pools
        if isinstance(p, dict) and str(p.get("harness") or "").strip().lower() == rh
    ]
    if not matching:
        return False, 0.0, ""
    now = time.time()
    cd_dir = cfg.paths.cooldowns_dir
    hyg_state = _read_hygiene_state_readonly(cfg)
    raw_auth_waiting = hyg_state.get("auth_waiting_pools")
    auth_waiting = raw_auth_waiting if isinstance(raw_auth_waiting, dict) else {}
    blocked_reasons: list[str] = []
    min_remaining: float | None = None
    for p_name in matching:
        pause = read_pool_paused_state(cfg, p_name)
        if pause is not None:
            blocked_reasons.append(f"{p_name}:paused")
            continue
        if p_name in auth_waiting:
            if rh == "codex" and _codex_auth_wait_superseded(cfg, auth_waiting.get(p_name)):
                pass
            else:
                blocked_reasons.append(f"{p_name}:auth_waiting")
                continue
        cd = _read_active_cooldown(cd_dir / f"pool_{p_name}.json", now) if cd_dir.is_dir() else None
        if cd is not None:
            rem = float(cd.get("remaining_sec") or 0.0)
            min_remaining = rem if min_remaining is None else min(min_remaining, rem)
            blocked_reasons.append(f"{p_name}:cooldown({int(round(rem))}s)")
            continue
        return False, 0.0, ""
    wait_hint = max(5.0, min_remaining) if min_remaining is not None else 0.0
    return True, wait_hint, ", ".join(blocked_reasons)


def _append_log_line(log_path: Path, message: str) -> None:
    if is_link_or_junction(log_path) or _is_json_log_path(log_path):
        return
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("ab") as fh:
            fh.write(message.encode("utf-8", errors="replace"))
            fh.flush()
    except OSError:
        pass


def _update_overseer_cycle_record(
    rec_path: Path,
    *,
    last_rc: int | None = None,
    last_cycle_at: str | None = None,
    consecutive_failures: int | None = None,
    auth_waiting: bool | None = None,
    auth_error: str | None = None,
    child_pid: Any = _UNSET,
    child_boot_id: str | None = None,
    child_proc_start: str | None = None,
) -> None:
    """Record overseer cycle outcome and active child identity in `overseer_<h>.json` when owned by this process."""
    if is_link_or_junction(rec_path) or not rec_path.is_file():
        return
    meta = _read_json_record(rec_path)
    if meta is None or _parse_record_pid(meta) != os.getpid():
        return
    updated = dict(meta)
    if last_rc is not None:
        updated["last_rc"] = int(last_rc)
    if last_cycle_at is not None:
        updated["last_cycle_at"] = last_cycle_at
    if consecutive_failures is not None:
        updated["consecutive_failures"] = int(max(0, consecutive_failures))
    if auth_waiting is not None:
        updated["auth_waiting"] = bool(auth_waiting)
    if auth_error is not None:
        updated["auth_error"] = str(auth_error)[:160]
    if child_pid is not _UNSET:
        updated["child_pid"] = int(child_pid) if isinstance(child_pid, int) and not isinstance(child_pid, bool) and child_pid > 0 else None
    if child_boot_id is not None:
        updated["child_boot_id"] = str(child_boot_id)
    if child_proc_start is not None:
        updated["child_proc_start"] = str(child_proc_start)
    try:
        atomic_write_text(rec_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")
    except OSError:
        pass


def _unlink_owned_overseer_record(rec_path: Path) -> None:
    if is_link_or_junction(rec_path) or not rec_path.is_file():
        return
    meta = _read_json_record(rec_path)
    if meta is None or _parse_record_pid(meta) != os.getpid():
        return
    try:
        rec_path.unlink(missing_ok=True)
    except OSError:
        pass


def _attach_win_kill_on_close_job(
    proc: subprocess.Popen[bytes],
    *,
    cpu_rate_pct: int | None = None,
    below_normal: bool = True,
) -> Any:
    """Bind a child process tree to a Windows Job Object (KILL_ON_JOB_CLOSE + optional BELOW_NORMAL + CPU hard cap)."""
    if sys.platform != "win32":
        return None
    handle_val = getattr(proc, "_handle", None)
    if not isinstance(handle_val, int) or handle_val <= 0:
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        kernel32.SetInformationJobObject.restype = ctypes.c_int
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.AssignProcessToJobObject.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        class _JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("ControlFlags", ctypes.c_uint32),
                ("CpuRate", ctypes.c_uint32),
            ]

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limit_flags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if below_normal:
            limit_flags |= 0x00000020  # JOB_OBJECT_LIMIT_PRIORITY_CLASS
            info.BasicLimitInformation.PriorityClass = 0x00004000  # BELOW_NORMAL_PRIORITY_CLASS
        info.BasicLimitInformation.LimitFlags = limit_flags
        ok_set = kernel32.SetInformationJobObject(
            job,
            9,  # JobObjectExtendedLimitInformation
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok_set:
            kernel32.CloseHandle(job)
            return None
        if cpu_rate_pct is not None and 1 <= int(cpu_rate_pct) <= 100:
            cpu_info = _JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(
                ControlFlags=0x1 | 0x4,  # JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | HARD_CAP
                CpuRate=int(cpu_rate_pct) * 100,
            )
            if not kernel32.SetInformationJobObject(
                job,
                15,  # JobObjectCpuRateControlInformation
                ctypes.byref(cpu_info),
                ctypes.sizeof(cpu_info),
            ):
                _LOG.debug(
                    "JobObjectCpuRateControlInformation failed (err=%s); keeping KILL_ON_JOB_CLOSE.",
                    ctypes.get_last_error(),
                )
        if not kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(handle_val)):
            kernel32.CloseHandle(job)
            return None
        return job
    except (OSError, AttributeError, ValueError):
        return None


def _close_win_job_handle(job: Any) -> None:
    if job is None or sys.platform != "win32":
        return
    try:
        ctypes.windll.kernel32.CloseHandle(job)
    except (OSError, AttributeError, ValueError):
        pass


def _make_linux_pdeathsig_preexec(parent_pid: int) -> Any:
    if not sys.platform.startswith("linux"):
        return None

    def _preexec() -> None:
        try:
            libc = ctypes.CDLL("libc.so.6")
            libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG
            if os.getppid() != parent_pid:
                os.kill(os.getpid(), signal.SIGTERM)
        except Exception:
            pass

    return _preexec


def _wait_interruptible(
    stop_event: threading.Event,
    cfg: FleetConfig,
    daemon_name: str,
    seconds: float,
    *,
    stop_on_unpause: bool = False,
    wake_path: Path | None = None,
    watch_codex_auth: bool = False,
    suppress_auth_sha: str = "",
) -> bool:
    """Wait up to `seconds`, waking early on stop signals, `.stop` sentinel, unpause, `.wake`, or auth switch."""
    remaining = max(0.0, float(seconds))
    last_auth_check = 0.0
    while remaining > 0.0 and not stop_event.is_set():
        if should_stop_daemon(cfg, daemon_name):
            stop_event.set()
            return True
        if stop_on_unpause and not (cfg.paths.paused_flag.is_file() or cfg.paths.project_paused_flag.is_file()):
            return False
        if wake_path is not None:
            try:
                if wake_path.is_file() and not is_link_or_junction(wake_path):
                    return False
            except OSError:
                pass
        if watch_codex_auth:
            now_mono = time.monotonic()
            if (now_mono - last_auth_check) >= 2.0:
                last_auth_check = now_mono
                try:
                    changed, sha = codex_global_auth_changed(cfg)
                    if changed and (not suppress_auth_sha or sha != suppress_auth_sha):
                        return False
                except Exception:
                    pass
        step = min(1.0, remaining)
        if stop_event.wait(step):
            return True
        remaining -= step
    return stop_event.is_set()


def build_overseer_launch_bundle(
    cfg: FleetConfig,
    harness: str,
    *,
    runner_harness: str = "",
) -> dict[str, Any]:
    """Build a self-contained launch bundle for a per-harness or unified fleet Active Overseer."""
    h = _normalize_harness_name(harness, allow_empty=False)
    per_h = _overseer_per_harness(cfg)
    effective_runner = _resolve_unified_runner_harness(cfg, preferred=runner_harness) if h == "all" else h
    model, effort = _resolve_overseer_model_effort(cfg, effective_runner)
    mcp_prompt_name = "overseer-all" if h == "all" else f"overseer-{h}"

    if h == "all":
        all_prompt = cfg.paths.ready_prompts_dir / "overseer-all.md"
        runner_prompt = cfg.paths.ready_prompts_dir / f"overseer-{effective_runner}.md"
        prompt_file = (
            all_prompt
            if all_prompt.is_file()
            else (runner_prompt if effective_runner and runner_prompt.is_file() else all_prompt)
        )
        scope_desc = "across all configured harnesses"
    else:
        prompt_file = cfg.paths.ready_prompts_dir / f"overseer-{h}.md"
        scope_desc = f"for harness `{h}`"

    bootstrap_instruction = (
        "You are running HEADLESS and UNATTENDED (no human operator is reading stdout or answering interactive questions). "
        "NEVER ask a human for permission or emit 'Decision for you' prompts - take sanctioned autonomous actions directly via `lts-fleet` tools and log facts only. "
        f"Read `{prompt_file}` (or fetch MCP prompt `{mcp_prompt_name}` from `{MCP_SERVER_NAME}`) "
        f"and execute one complete Active Fleet Overseer audit cycle {scope_desc} in workspace `{cfg.paths.root}`: "
        "load hygiene snapshot, independently spot-check 1-2 live `.lean` files and raw logs, check races/soundness/materiality/win-harvests, "
        "deliver any warranted harness-local nudges, emit your concise two-part check-in, and exit cleanly."
    )
    env: dict[str, str] = {
        "LTS_FLEET_CONFIG": str(cfg.config_path),
        "LTS_ROLE": "overseer",
        "LTS_HARNESS": h,
        "PYTHONUTF8": "1",
    }
    _existing_gcp = os.environ.get("GIT_CONFIG_PARAMETERS", "").strip()
    if "safe.directory" not in _existing_gcp:
        env["GIT_CONFIG_PARAMETERS"] = (
            f"{_existing_gcp} 'safe.directory=*'" if _existing_gcp else "'safe.directory=*'"
        )
    if h == "all":
        env["LTS_RUNNER_HARNESS"] = effective_runner
    shared_ep = read_live_shared_mcp_endpoint(cfg)
    if effective_runner == "codex":
        env["CODEX_HOME"] = str(fleet_codex_home_dir(cfg))
        if shared_ep is not None:
            env["LTS_MCP_TOKEN"] = shared_ep["overseer_token"]
    elif effective_runner == "claude-code":
        env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"

    effort_supported = _harness_supports_effort(effective_runner)
    bundle_warnings: list[str] = []
    if effective_runner in CLI_DISPATCH_HARNESSES:
        resolved_bin = _resolve_cli_binary(effective_runner)
        mode = "cli_dispatch"
        if not effort_supported and effort != "default":
            bundle_warnings.append(
                f"Harness {effective_runner!r} does not support CLI effort flag; configured effort={effort!r} will not be passed."
            )
        command = _build_cli_command(
            cfg,
            harness=effective_runner,
            model=model,
            effort=effort,
            workdir=cfg.paths.root,
            bootstrap_instruction=bootstrap_instruction,
            resolved_bin=resolved_bin,
            role="overseer",
            shared_mcp_ep=shared_ep,
        )
    else:
        resolved_bin = None
        mode = "mcp_attached"
        command = []

    return {
        "harness": h,
        "runner_harness": effective_runner,
        "per_harness": per_h,
        "model": model,
        "effort": effort,
        "effort_supported": effort_supported,
        "warnings": bundle_warnings,
        "mcp_prompt_name": mcp_prompt_name,
        "mode": mode,
        "command": command,
        "binary": resolved_bin,
        "binary_available": bool(resolved_bin) if mode == "cli_dispatch" else False,
        "log_path": str(_overseer_log_path(cfg, h)),
        "record_path": str(_overseer_record_path(cfg, h)),
        "env": env,
        "prompt_file": str(prompt_file),
        "bootstrap_instruction": bootstrap_instruction,
    }


def overseer_runtime_status(cfg: FleetConfig, *, harness: str = "") -> dict[str, Any]:
    """Strictly read-only runtime status snapshot for configured harness or unified Overseers."""
    _prune_spawned_procs()
    per_h = _overseer_per_harness(cfg)
    h_filter = _normalize_harness_name(harness, allow_empty=True)
    if h_filter:
        targets = [h_filter]
    elif per_h:
        targets = list(cfg.active_harnesses())
    else:
        targets = ["all"]

    entries: list[dict[str, Any]] = []
    expected_record_names: set[str] = set()
    running_n = 0

    scan_items: list[tuple[str, Path, bool]] = []
    for h in targets:
        rec_path = _overseer_record_path(cfg, h)
        expected_record_names.add(rec_path.name)
        scan_items.append((h, rec_path, False))

    if not h_filter and cfg.paths.daemons_dir.is_dir() and not is_link_or_junction(cfg.paths.daemons_dir):
        seen_targets = set(targets)
        for rec_p in sorted(cfg.paths.daemons_dir.glob("overseer_*.json")):
            if is_link_or_junction(rec_p) or not rec_p.is_file():
                continue
            if rec_p.name in expected_record_names:
                continue
            stem_h = rec_p.stem[len("overseer_") :].strip().lower()
            if not stem_h or stem_h.startswith("_"):
                continue
            try:
                norm_h = _normalize_harness_name(stem_h, allow_empty=False)
            except ValueError:
                continue
            if norm_h in seen_targets:
                continue
            seen_targets.add(norm_h)
            scan_items.append((norm_h, rec_p, True))

    for h, rec_path, is_stray in scan_items:
        log_path = _overseer_log_path(cfg, h)
        meta = _read_json_record(rec_path)

        is_alive = False
        is_stale = False
        pid_val: int | None = None
        started_at = ""
        last_rc: int | None = None
        last_cycle_at = ""
        consecutive_failures = 0
        if meta is not None:
            is_alive, _, _ = _inspect_record_liveness(meta)
            pid_val = _parse_record_pid(meta)
            started_at = str(meta.get("started_at") or "")
            raw_rc = meta.get("last_rc")
            if isinstance(raw_rc, int) and not isinstance(raw_rc, bool):
                last_rc = raw_rc
            last_cycle_at = str(meta.get("last_cycle_at") or "")
            raw_cf = meta.get("consecutive_failures")
            if isinstance(raw_cf, int) and not isinstance(raw_cf, bool) and raw_cf >= 0:
                consecutive_failures = raw_cf
            is_stale = not is_alive
        elif rec_path.is_file() and not is_link_or_junction(rec_path):
            is_stale = True

        # Surface orphaned stray records in `overseers` only while live so stale
        # leftovers from removed harnesses do not inflate expected counts.
        if is_stray and not is_alive:
            continue
        if is_alive:
            running_n += 1

        preferred_runner = str((meta or {}).get("runner_harness") or "") if h == "all" else ""
        runner_h = _resolve_unified_runner_harness(cfg, preferred=preferred_runner) if h == "all" else h
        mode = "cli_dispatch" if runner_h in CLI_DISPATCH_HARNESSES else "mcp_attached"
        cfg_model, cfg_effort = _resolve_overseer_model_effort(cfg, runner_h)

        auth_waiting = bool((meta or {}).get("auth_waiting"))
        auth_error_s = str((meta or {}).get("auth_error") or "")
        if not is_alive:
            health_status = "stopped"
        elif consecutive_failures >= 3:
            health_status = "error"
        elif auth_waiting or (last_rc is not None and last_rc != 0) or consecutive_failures > 0:
            health_status = "degraded"
        else:
            health_status = "live"

        eff_log = Path(str((meta or {}).get("log_path") or log_path))
        if is_alive:
            me = _detect_runtime_model_effort(
                eff_log,
                harness=runner_h,
                configured_model=cfg_model,
                configured_effort=cfg_effort,
                log_start_offset=(meta or {}).get("log_start_offset"),
            )
            if runner_h == "claude-code" and not me["detected_model"]:
                cm, ce = _detect_claude_session_model_effort(
                    cfg,
                    role="overseer",
                    worker="",
                    min_mtime=_record_started_epoch(meta),
                    session_tag=started_at or str(pid_val or ""),
                )
                if cm:
                    me["detected_model"] = cm
                    me["effective_model"] = cm
                    me["model_source"] = "live"
                if ce and not me["detected_effort"]:
                    me["detected_effort"] = ce
                    me["effective_effort"] = ce
                    me["effort_source"] = "live"
        else:
            me = _configured_model_effort_dict(
                harness=runner_h,
                configured_model=cfg_model,
                configured_effort=cfg_effort,
            )
        entry: dict[str, Any] = {
            "harness": h,
            "runner_harness": runner_h,
            "per_harness": per_h,
            "mode": mode,
            "running": is_alive,
            "stale": is_stale,
            "health_status": health_status,
            "auth_waiting": auth_waiting,
            "auth_error": auth_error_s,
            "last_rc": last_rc,
            "last_cycle_at": last_cycle_at,
            "consecutive_failures": consecutive_failures,
            "pid": pid_val if (is_alive or is_stale) else None,
            "started_at": started_at,
            "binary_available": bool(_resolve_cli_binary(runner_h)) if mode == "cli_dispatch" else False,
            "log_path": str(eff_log),
            "record_path": str(rec_path),
            "model": me["configured_model"],
            "effort": me["configured_effort"],
            **me,
        }
        if is_stray:
            entry["stray"] = True
        entries.append(entry)

    stray_records: list[dict[str, Any]] = []
    for rec in list_managed_daemon_records(
        cfg,
        include_core=False,
        include_pools=False,
        include_overseers=True,
    ):
        rec_p = Path(str(rec["record_path"]))
        if rec_p.name in expected_record_names:
            continue
        rec_h = str(rec.get("harness") or "").strip().lower()
        stem = str(rec.get("name") or rec_p.stem)
        if h_filter and rec_h != h_filter and stem != f"overseer_{h_filter}":
            continue
        stray_records.append(
            {
                "record_path": str(rec_p),
                "harness": rec_h or stem.replace("overseer_", "", 1),
                "running": bool(rec["running"]),
                "stale": bool(rec["stale"]),
                "corrupt": bool(rec.get("corrupt")),
                "pid": rec.get("pid"),
                "log_path": rec.get("log_path") or "",
            }
        )

    return {
        "per_harness": per_h,
        "overseers": entries,
        "running_overseers": running_n,
        "configured_overseers": len(targets),
        "stray_records": stray_records,
    }


def run_overseer_loop(
    cfg: FleetConfig,
    harness: str,
    *,
    interval_sec: int = 900,
    standby_interval_sec: int = 1800,
    max_cycles: int = 0,
    runner_harness: str = "",
) -> int:
    """Run recurring audit cycles for a CLI harness or unified fleet Overseer until signaled to stop."""
    h = _normalize_harness_name(harness, allow_empty=False)
    daemon_name = f"overseer_{h}"
    log_path = _overseer_log_path(cfg, h)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    stop_event = threading.Event()
    saved_handlers: list[tuple[int, Any]] = []

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                prev = signal.getsignal(sig)
                signal.signal(sig, _on_signal)
                saved_handlers.append((sig, prev))
            except (OSError, ValueError):
                pass

    last_good_cfg = cfg
    consecutive_failures = 0
    logged_paused = False
    logged_blocked_reason = ""
    last_failed_auth_sha = ""
    auth_sync_fail_count = 0
    auth_sync_backoff_until = 0.0
    cycle = 0

    try:
        while not stop_event.is_set():
            if should_stop_daemon(last_good_cfg, daemon_name):
                stop_event.set()
                break

            cycle += 1
            reloaded = FleetConfig.load(explicit_path=cfg.config_path, allow_corrupt=True)
            if reloaded.load_error:
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer config warning @ {utc_now_iso()} | {reloaded.load_error}; keeping last-good config and skipping cycle ===\n",
                )
                if max_cycles > 0 and cycle >= max_cycles:
                    break
                wait_cfg = max(60, min(300, int(interval_sec)))
                _wait_interruptible(stop_event, last_good_cfg, daemon_name, wait_cfg)
                continue

            last_good_cfg = reloaded
            cur_cfg = last_good_cfg
            rec_path = _overseer_record_path(cur_cfg, h)

            # Respect pool removal and per_harness toggle cleanly.
            active_harnesses = list(cur_cfg.active_harnesses())
            active_cli = [ah for ah in active_harnesses if ah in CLI_DISPATCH_HARNESSES]
            if h == "all":
                if not active_cli:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | no CLI harnesses configured ===\n",
                    )
                    _unlink_owned_overseer_record(rec_path)
                    return 0
                if _overseer_per_harness(cur_cfg):
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | overseer.per_harness enabled in config ===\n",
                    )
                    _unlink_owned_overseer_record(rec_path)
                    return 0
            else:
                if h not in active_harnesses:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | harness={h} removed from pools ===\n",
                    )
                    _unlink_owned_overseer_record(rec_path)
                    return 0
                if not _overseer_per_harness(cur_cfg):
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | overseer.per_harness disabled in config ===\n",
                    )
                    _unlink_owned_overseer_record(rec_path)
                    return 0

            # Sleep silently without spawning LLM runs while PAUSED.flag or PROJECT_PAUSED.flag is active.
            if cur_cfg.paths.paused_flag.is_file() or cur_cfg.paths.project_paused_flag.is_file():
                if not logged_paused:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer paused @ {utc_now_iso()} | waiting silently until resumed ===\n",
                    )
                    logged_paused = True
                if max_cycles > 0 and cycle >= max_cycles:
                    break
                _wait_interruptible(
                    stop_event,
                    cur_cfg,
                    daemon_name,
                    max(1, int(standby_interval_sec)),
                    stop_on_unpause=True,
                )
                continue
            logged_paused = False

            eff_runner = _resolve_unified_runner_harness(cur_cfg, preferred=runner_harness) if h == "all" else h
            wake_path = _overseer_wake_path(cur_cfg, h)
            wake_reason = _consume_overseer_wake(wake_path)
            if wake_reason:
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer wake @ {utc_now_iso()} | harness={eff_runner} reason={wake_reason} ===\n",
                )
            auth_changed = False
            auth_cur_sha = ""
            auth_just_synced = False
            auth_removed = False
            if eff_runner == "codex":
                try:
                    auth_changed, auth_cur_sha = codex_global_auth_changed(cur_cfg)
                except Exception:
                    auth_changed, auth_cur_sha = False, ""
                now_mono = time.monotonic()
                if auth_changed and last_failed_auth_sha and auth_cur_sha == last_failed_auth_sha and now_mono < auth_sync_backoff_until:
                    auth_changed = False
                if auth_changed:
                    try:
                        sync_res = prepare_fleet_codex_home_with_status(cur_cfg, prune_sqlite=False)
                    except Exception as sync_exc:
                        sync_res = {"auth_updated": False, "auth_removed": False, "auth_error": str(sync_exc), "failed_sha": auth_cur_sha}
                    sync_err = str(sync_res.get("auth_error") or "")
                    auth_removed = bool(sync_res.get("auth_removed"))
                    if sync_err:
                        auth_sync_fail_count += 1
                        last_failed_auth_sha = str(sync_res.get("failed_sha") or auth_cur_sha)
                        wait_sync = min(_MAX_BACKOFF_SEC, 60 * (2 ** min(auth_sync_fail_count - 1, 6)))
                        auth_sync_backoff_until = time.monotonic() + wait_sync
                        _append_log_line(
                            log_path,
                            f"\n=== lts-fleet overseer auth sync failed @ {utc_now_iso()} | harness={eff_runner} err={redact_text_secrets(sync_err)} backoff={wait_sync}s ===\n",
                        )
                    elif sync_res.get("auth_updated"):
                        auth_just_synced = True
                        auth_sync_fail_count = 0
                        last_failed_auth_sha = ""
                        auth_sync_backoff_until = 0.0
                        synced_auth_sha = str(sync_res.get("source_sha256") or auth_cur_sha or "").strip()
                        try:
                            clear_harness_auth_recovery_state(
                                cur_cfg,
                                eff_runner,
                                reason="codex_auth_switched",
                                auth_sha=synced_auth_sha,
                            )
                        except Exception as clr_exc:
                            _LOG.warning(
                                "Failed clearing auth recovery state for %s: %s",
                                eff_runner,
                                clr_exc,
                            )
                        consecutive_failures = 0
                        logged_blocked_reason = ""
                        _update_overseer_cycle_record(rec_path, auth_waiting=False, auth_error="")
                        _append_log_line(
                            log_path,
                            f"\n=== lts-fleet overseer wake @ {utc_now_iso()} | harness={eff_runner} reason=codex_auth_switched ===\n",
                        )
                    elif auth_removed:
                        _append_log_line(
                            log_path,
                            f"\n=== lts-fleet overseer auth removed @ {utc_now_iso()} | harness={eff_runner} (skipping revival until signed in) ===\n",
                        )

            # Skip spawning while every matching pool for this harness is paused, cooling down, or auth-waiting.
            all_blocked, wait_hint, block_summary = _matching_pools_blocked_status(cur_cfg, eff_runner)
            if all_blocked or auth_removed:
                eff_summary = "auth_removed" if auth_removed else block_summary
                if eff_summary != logged_blocked_reason:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer skipped @ {utc_now_iso()} | harness={eff_runner} blocked ({eff_summary}) ===\n",
                    )
                    logged_blocked_reason = eff_summary
                if max_cycles > 0 and cycle >= max_cycles:
                    break
                wait_cd = min(
                    max(5, int(standby_interval_sec)),
                    max(5, int(round(wait_hint))) if wait_hint > 0.0 else max(60, min(300, int(interval_sec))),
                )
                _wait_interruptible(
                    stop_event,
                    cur_cfg,
                    daemon_name,
                    wait_cd,
                    wake_path=wake_path,
                    watch_codex_auth=(eff_runner == "codex"),
                    suppress_auth_sha=last_failed_auth_sha,
                )
                continue
            logged_blocked_reason = ""

            # Revive eligible dead solvers for this harness under a tick-wide burst budget.
            if not cur_cfg.paths.blocked_external_flag.is_file():
                try:
                    hyg_state = _read_hygiene_state_readonly(cur_cfg)
                    auth_waiting_map = hyg_state.get("auth_waiting_pools") if isinstance(hyg_state.get("auth_waiting_pools"), dict) else {}
                    restarts_map = hyg_state.get("worker_auto_restarts") if isinstance(hyg_state.get("worker_auto_restarts"), dict) else {}
                    remaining_wake_budget = _MAX_OVERSEER_WAKE_PER_TICK
                    p_rt = pool_runtime_status(cur_cfg)
                    now_wall = time.time()
                    for pe in p_rt.get("pools") or []:
                        if remaining_wake_budget <= 0:
                            break
                        if not isinstance(pe, dict):
                            continue
                        if str(pe.get("harness") or "").strip().lower() != eff_runner:
                            continue
                        if pe.get("paused") or pe.get("cooling_down") or not pe.get("binary_available", False):
                            continue
                        p_name = str(pe.get("name") or "").strip().lower()
                        if not p_name:
                            continue
                        auth_recovered = auth_just_synced or (wake_reason == "auth_switched")
                        if (
                            p_name in auth_waiting_map
                            and not auth_recovered
                            and not (eff_runner == "codex" and _codex_auth_wait_superseded(cur_cfg, auth_waiting_map.get(p_name)))
                        ):
                            continue
                        w_list = [we for we in (pe.get("workers") or []) if isinstance(we, dict)]
                        dead_ws = [we for we in w_list if not we.get("running") and not we.get("cooling_down")]
                        if not dead_ws:
                            continue
                        crashed_dead_ws = [we for we in dead_ws if _is_crashed_dead_worker(we)]
                        # Never revive stopped pools on unrelated wakes, cleanly stopped workers, or clean rc=0 exits.
                        should_revive_here = auth_recovered or bool(crashed_dead_ws)
                        if not should_revive_here:
                            continue
                        stop_pool_scan = False
                        revivable_ids: list[str] = []
                        if not auth_recovered:
                            for we in crashed_dead_ws:
                                wid = str(we.get("worker") or "").strip().lower()
                                if not wid:
                                    continue
                                raw_ec = _worker_recorded_exit_code(we)
                                if raw_ec == 0:
                                    continue
                                # Honor persisted crash-loop restart backoff from hygiene state.
                                r_hist = restarts_map.get(f"{p_name}:{wid}") or restarts_map.get(wid)
                                if isinstance(r_hist, dict):
                                    next_ok = r_hist.get("next_allowed_epoch")
                                    if isinstance(next_ok, (int, float)) and not isinstance(next_ok, bool) and float(next_ok) > now_wall:
                                        continue
                                inspect_rc = raw_ec if raw_ec is not None else 1
                                lp_raw = str(we.get("log_path") or "").strip()
                                if lp_raw:
                                    lp = Path(lp_raw)
                                    if not is_link_or_junction(lp) and lp.is_file():
                                        try:
                                            with lp.open("rb") as fh:
                                                sz = lp.stat().st_size
                                                if sz > 16384:
                                                    fh.seek(sz - 16384)
                                                tail_txt = fh.read(16384).decode("utf-8", errors="replace")
                                        except OSError:
                                            tail_txt = ""
                                        if tail_txt and inspect_rc != 0:
                                            q_override = bool(_EXPLICIT_QUOTA_OVERRIDE_RE.search("\n".join(_slice_latest_session_tail(tail_txt))))
                                            if (not q_override) and detect_api_safety_refusal(inspect_rc, tail_txt):
                                                continue
                                            q_hit = detect_quota_hit(inspect_rc, tail_txt)
                                            if q_hit:
                                                try:
                                                    enforce_quota_policy(cur_cfg, p_name, worker=wid, reason=q_hit, stop_workers=True)
                                                except Exception as q_exc:
                                                    _LOG.warning("Failed enforcing quota policy for pool %s: %s", p_name, q_exc)
                                                stop_pool_scan = True
                                                break
                                            if detect_auth_error(inspect_rc, tail_txt):
                                                stop_pool_scan = True
                                                break
                                        if idle_exit_backoff_remaining_sec(cur_cfg, lp, now=now_wall, worker=wid) > 0.0:
                                            continue
                                revivable_ids.append(wid)
                        else:
                            revivable_ids = [
                                str(we.get("worker") or "").strip().lower()
                                for we in dead_ws
                                if str(we.get("worker") or "").strip()
                                and _worker_recorded_exit_code(we) != 0
                            ]
                        if stop_pool_scan or not revivable_ids:
                            continue
                        to_start = revivable_ids[:remaining_wake_budget]
                        rev_res = start_pool_workers(cur_cfg, p_name, workers=set(to_start))
                        remaining_wake_budget = max(0, remaining_wake_budget - len(to_start))
                        rev_ids = [
                            str(wr.get("worker") or "").strip().lower()
                            for wr in (rev_res.get("workers") or [])
                            if isinstance(wr, dict) and wr.get("status") == "started"
                        ]
                        if rev_ids:
                            _append_log_line(
                                log_path,
                                f"\n=== lts-fleet overseer revived pool={p_name} workers={','.join(rev_ids)} @ {utc_now_iso()} ===\n",
                            )
                except Exception as rev_exc:
                    _LOG.warning("Overseer revival pass failed for %s: %s", eff_runner, rev_exc)

            try:
                if (
                    eff_runner in ("claude-code", "codex")
                    and read_live_shared_mcp_endpoint(cur_cfg) is None
                    and (cur_cfg.paths.daemons_dir / "mcp.json").is_file()
                ):
                    try:
                        ensure_shared_mcp_daemon(cur_cfg)
                    except Exception:
                        pass
                if eff_runner == "claude-code":
                    _ensure_claude_fleet_mcp(cur_cfg, role="overseer")
                elif eff_runner == "antigravity":
                    _ensure_antigravity_fleet_files(cur_cfg)
                bundle = build_overseer_launch_bundle(cur_cfg, h, runner_harness=runner_harness)
                if eff_runner == "codex":
                    sync_pre = prepare_fleet_codex_home_with_status(cur_cfg, prune_sqlite=False)
                    if sync_pre.get("auth_error"):
                        auth_sync_fail_count += 1
                        last_failed_auth_sha = str(sync_pre.get("failed_sha") or last_failed_auth_sha)
                        auth_sync_backoff_until = time.monotonic() + min(_MAX_BACKOFF_SEC, 60 * (2 ** min(auth_sync_fail_count - 1, 6)))
                        _append_log_line(
                            log_path,
                            f"\n=== lts-fleet overseer auth sync warning @ {utc_now_iso()} | harness={eff_runner} err={redact_text_secrets(str(sync_pre['auth_error']))} ===\n",
                        )
                    elif sync_pre.get("auth_updated"):
                        try:
                            clear_harness_auth_recovery_state(
                                cur_cfg,
                                eff_runner,
                                reason="codex_auth_switched",
                                auth_sha=str(sync_pre.get("source_sha256") or ""),
                            )
                        except Exception as clr_exc:
                            _LOG.warning(
                                "Failed clearing auth recovery state after pre-launch sync for %s: %s",
                                eff_runner,
                                clr_exc,
                            )
                if not bundle["command"] or not bundle["binary_available"]:
                    consecutive_failures += 1
                    wait_bin = min(_MAX_BACKOFF_SEC, max(60, int(interval_sec)) * (2 ** min(consecutive_failures - 1, 4)))
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer waiting @ {utc_now_iso()} | harness={h} runner={eff_runner} CLI unavailable; retry in {wait_bin}s ===\n",
                    )
                    _update_overseer_cycle_record(
                        rec_path,
                        last_rc=1,
                        last_cycle_at=utc_now_iso(),
                        consecutive_failures=consecutive_failures,
                    )
                    if max_cycles > 0 and cycle >= max_cycles:
                        break
                    _wait_interruptible(
                        stop_event,
                        cur_cfg,
                        daemon_name,
                        wait_bin,
                        wake_path=wake_path,
                        watch_codex_auth=(eff_runner == "codex"),
                        suppress_auth_sha=last_failed_auth_sha,
                    )
                    continue

                _validate_cmd_shim_argv(bundle["command"])
                _rotate_log_if_needed(log_path)
                try:
                    pre_log_offset = int(log_path.stat().st_size) if log_path.is_file() else 0
                except OSError:
                    pre_log_offset = -1
                env = _build_worker_env(
                    bundle["env"],
                    harness=eff_runner,
                    resolved_bin=bundle["binary"],
                )
                kwargs: dict[str, Any] = {
                    "cwd": str(cur_cfg.paths.root),
                    "env": env,
                    "stdin": subprocess.DEVNULL,
                    "close_fds": True,
                }
                if sys.platform == "win32":
                    kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
                        subprocess, "CREATE_NO_WINDOW", 0x08000000
                    )
                else:
                    preexec = _make_linux_pdeathsig_preexec(os.getpid())
                    if preexec is not None:
                        kwargs["preexec_fn"] = preexec
                # On POSIX, omit start_new_session so the child shares the supervisor PGID.
            except Exception as exc:
                tb = redact_text_secrets(traceback.format_exc())
                err_txt = redact_text_secrets(f"{type(exc).__name__}: {exc}")
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer exception @ {utc_now_iso()} | {err_txt} ===\n{tb}\n",
                )
                consecutive_failures += 1
                _update_overseer_cycle_record(
                    rec_path,
                    last_rc=-1,
                    last_cycle_at=utc_now_iso(),
                    consecutive_failures=consecutive_failures,
                )
                if max_cycles > 0 and cycle >= max_cycles:
                    break
                base_wait = max(60, int(interval_sec))
                backoff_sec = min(_MAX_BACKOFF_SEC, base_wait * (2 ** min(consecutive_failures, 6)))
                _wait_interruptible(
                    stop_event,
                    cur_cfg,
                    daemon_name,
                    backoff_sec,
                    wake_path=wake_path,
                    watch_codex_auth=(eff_runner == "codex"),
                    suppress_auth_sha=last_failed_auth_sha,
                )
                continue

            rc = -1
            stop_requested = False
            proc: subprocess.Popen[bytes] | None = None
            proc_start = ""
            job_handle: Any = None
            with open_atomic_append_log(log_path) as log_fh:
                if not _is_json_log_path(log_path):
                    log_fh.write(
                        f"\n=== lts-fleet overseer check-in @ {utc_now_iso()} | cycle={cycle} harness={h} ===\n".encode("utf-8")
                    )
                    if bundle.get("warnings"):
                        for w_msg in bundle["warnings"]:
                            log_fh.write(f"[warning] {w_msg}\n".encode("utf-8", errors="replace"))
                    log_fh.flush()
                kwargs["stdout"] = log_fh
                kwargs["stderr"] = subprocess.STDOUT
                try:
                    proc = subprocess.Popen(bundle["command"], **kwargs)
                    job_handle = _attach_win_kill_on_close_job(proc)
                    proc_start = _wait_process_start_id(proc.pid)
                    _update_overseer_cycle_record(
                        rec_path,
                        child_pid=proc.pid,
                        child_boot_id=host_boot_id(),
                        child_proc_start=proc_start,
                    )
                    while proc.poll() is None:
                        if stop_event.is_set() or should_stop_daemon(cur_cfg, daemon_name):
                            stop_event.set()
                            stop_requested = True
                            break
                        stop_event.wait(0.25)
                    if stop_requested and proc.poll() is None:
                        terminate_process_tree(proc.pid, expected_start_id=proc_start)
                        try:
                            rc = proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            terminate_process_tree(proc.pid, grace_sec=0.0, expected_start_id=proc_start)
                            try:
                                rc = proc.wait(timeout=2.0)
                            except subprocess.TimeoutExpired:
                                rc = -1
                    elif proc.poll() is None:
                        try:
                            rc = proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            terminate_process_tree(proc.pid, expected_start_id=proc_start)
                            try:
                                rc = proc.wait(timeout=2.0)
                            except subprocess.TimeoutExpired:
                                rc = -1
                    else:
                        rc = int(proc.returncode or 0)
                except BaseException as exc:
                    if proc is not None and proc.poll() is None:
                        try:
                            terminate_process_tree(proc.pid, expected_start_id=proc_start)
                            proc.wait(timeout=3.0)
                        except Exception:
                            pass
                    if isinstance(exc, Exception):
                        rc = -1
                        tb = redact_text_secrets(traceback.format_exc())
                        err_txt = redact_text_secrets(f"{type(exc).__name__}: {exc}")
                        try:
                            if not _is_json_log_path(log_path):
                                log_fh.write(
                                    f"\n=== lts-fleet overseer exception @ {utc_now_iso()} | {err_txt} ===\n{tb}\n".encode(
                                        "utf-8", errors="replace"
                                    )
                                )
                                log_fh.flush()
                        except OSError:
                            pass
                    else:
                        raise
                finally:
                    if proc is not None and proc.poll() is None:
                        try:
                            terminate_process_tree(proc.pid, expected_start_id=proc_start)
                        except Exception:
                            pass
                    _close_win_job_handle(job_handle)
                    _update_overseer_cycle_record(
                        rec_path,
                        child_pid=None,
                        child_boot_id="",
                        child_proc_start="",
                    )

            blocked_external = cur_cfg.paths.blocked_external_flag.is_file()
            base_wait = max(60, int(standby_interval_sec if blocked_external else interval_sec))

            if not stop_requested and rc != 0:
                cycle_out = _read_log_since_offset(log_path, pre_log_offset, max_bytes=16384)
                quota_override = bool(_EXPLICIT_QUOTA_OVERRIDE_RE.search("\n".join(_slice_latest_session_tail(cycle_out))))
                safety_refusal = None if quota_override else detect_api_safety_refusal(rc, cycle_out)
                quota_reason = "" if safety_refusal else detect_quota_hit(rc, cycle_out)
                auth_err = "" if (safety_refusal or quota_reason) else detect_auth_error(rc, cycle_out)
                if auth_err:
                    consecutive_failures += 1
                    _update_overseer_cycle_record(
                        rec_path,
                        last_rc=rc,
                        last_cycle_at=utc_now_iso(),
                        consecutive_failures=consecutive_failures,
                        auth_waiting=True,
                        auth_error=auth_err,
                    )
                    if eff_runner == "codex":
                        wait_sec = max(60, int(standby_interval_sec))
                    else:
                        wait_sec = min(_MAX_BACKOFF_SEC, base_wait * (2 ** min(consecutive_failures, 6)))
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer auth wait @ {utc_now_iso()} | harness={eff_runner} reason={auth_err} backoff={wait_sec}s ===\n",
                    )
                    if consecutive_failures == 1 or consecutive_failures % 3 == 0:
                        try:
                            log_event(
                                cur_cfg,
                                "fleet",
                                "overseer_auth_wait",
                                touch_hb=False,
                                harness=h,
                                runner_harness=eff_runner,
                                reason=auth_err,
                                consecutive_failures=consecutive_failures,
                                backoff_sec=wait_sec,
                                returncode=rc,
                            )
                        except Exception:
                            pass
                else:
                    if safety_refusal:
                        _append_log_line(
                            log_path,
                            f"\n=== lts-fleet overseer safety refusal @ {utc_now_iso()} | harness={eff_runner} trigger_type={safety_refusal['trigger_type']} (skipping quota cooldown) ===\n",
                        )
                        try:
                            log_event(
                                cur_cfg,
                                "fleet",
                                "overseer_safety_refusal",
                                touch_hb=False,
                                harness=h,
                                runner_harness=eff_runner,
                                source_harness=eff_runner,
                                trigger_type=safety_refusal["trigger_type"],
                                returncode=rc,
                            )
                        except Exception:
                            pass
                    elif quota_reason:
                        source_groups = _overseer_source_account_groups(cur_cfg, eff_runner)
                        for p in cur_cfg.pools:
                            if not isinstance(p, dict) or str(p.get("harness") or "").strip().lower() != eff_runner:
                                continue
                            if source_groups and effective_pool_account_group(p) not in source_groups:
                                continue
                            p_name = str(p.get("name") or "").strip().lower()
                            if p_name:
                                try:
                                    q_res = enforce_quota_policy(cur_cfg, p_name, reason=quota_reason, stop_workers=True)
                                    _append_log_line(
                                        log_path,
                                        f"\n=== lts-fleet overseer quota action @ {utc_now_iso()} | pool={p_name} action={q_res.get('action')} reason={quota_reason} ===\n",
                                    )
                                except Exception as q_exc:
                                    _append_log_line(
                                        log_path,
                                        f"\n=== lts-fleet overseer quota error @ {utc_now_iso()} | pool={p_name} err={redact_text_secrets(str(q_exc))} ===\n",
                                    )
                    consecutive_failures += 1
                    _update_overseer_cycle_record(
                        rec_path,
                        last_rc=rc,
                        last_cycle_at=utc_now_iso(),
                        consecutive_failures=consecutive_failures,
                        auth_waiting=False,
                        auth_error="",
                    )
                    wait_sec = min(_MAX_BACKOFF_SEC, base_wait * (2 ** min(consecutive_failures, 6)))
                    if consecutive_failures >= 3 and consecutive_failures % 3 == 0:
                        _append_log_line(
                            log_path,
                            f"\n=== lts-fleet overseer warning @ {utc_now_iso()} | consecutive_failures={consecutive_failures} backoff={wait_sec}s ===\n",
                        )
                        try:
                            log_event(
                                cur_cfg,
                                "fleet",
                                "overseer_failure_backoff",
                                touch_hb=False,
                                harness=h,
                                runner_harness=eff_runner,
                                source_harness=eff_runner,
                                consecutive_failures=consecutive_failures,
                                backoff_sec=wait_sec,
                                returncode=rc,
                            )
                        except Exception:
                            pass
                        try:
                            publish_bus_event(
                                cur_cfg,
                                eff_runner,
                                "OVERSEER_FAILURE_BACKOFF",
                                summary=f"Overseer {h!r} failed {consecutive_failures} consecutive cycles (backoff {wait_sec}s)",
                                payload={
                                    "harness": h,
                                    "runner_harness": eff_runner,
                                    "consecutive_failures": consecutive_failures,
                                    "backoff_sec": wait_sec,
                                    "returncode": rc,
                                },
                            )
                        except Exception:
                            pass
            elif not stop_requested:
                consecutive_failures = 0
                _update_overseer_cycle_record(
                    rec_path,
                    last_rc=rc,
                    last_cycle_at=utc_now_iso(),
                    consecutive_failures=0,
                    auth_waiting=False,
                    auth_error="",
                )
                wait_sec = base_wait
            else:
                wait_sec = base_wait

            wait_min = max(1, int(round(wait_sec / 60.0)))
            if stop_event.is_set() or stop_requested:
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer interrupted @ {utc_now_iso()} | cycle={cycle} ===\n",
                )
            else:
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer cycle complete @ {utc_now_iso()} | rc={rc} next_check={wait_min}m ===\n",
                )

            if stop_event.is_set() or stop_requested or (max_cycles > 0 and cycle >= max_cycles):
                break
            if rc == 0:
                _discard_stale_midcycle_wake(wake_path)
            _wait_interruptible(
                stop_event,
                cur_cfg,
                daemon_name,
                wait_sec,
                wake_path=wake_path,
                watch_codex_auth=(eff_runner == "codex"),
                suppress_auth_sha=last_failed_auth_sha,
            )
    finally:
        for sig, prev in saved_handlers:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass

    return 0


def start_harness_overseer(
    cfg: FleetConfig,
    harness: str = "",
    *,
    interval_sec: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Start detached recurring CLI Overseer supervisor(s) respecting `overseer.per_harness`."""
    _prune_spawned_procs()
    per_h = _overseer_per_harness(cfg)
    h_filter = _normalize_harness_name(harness, allow_empty=True)
    if h_filter and h_filter not in VALID_HARNESSES and not (not per_h and h_filter == "all"):
        raise ValueError(
            f"Invalid harness {harness!r}; expected one of {', '.join(VALID_HARNESSES)}."
        )
    if per_h:
        if h_filter:
            target_specs = [(h_filter, h_filter)]
        else:
            target_specs = [(h, h) for h in cfg.active_harnesses() if h in CLI_DISPATCH_HARNESSES]
    else:
        if h_filter and h_filter != "all":
            target_specs = [("all", h_filter)]
        else:
            cli_active = [h for h in cfg.active_harnesses() if h in CLI_DISPATCH_HARNESSES]
            if not cli_active:
                return {
                    "ok": True,
                    "per_harness": False,
                    "overseers": [],
                    "message": "No CLI-dispatchable Overseer harnesses configured.",
                }
            target_specs = [("all", _resolve_unified_runner_harness(cfg))]

    if not target_specs:
        return {
            "ok": True,
            "per_harness": per_h,
            "overseers": [],
            "message": "No CLI-dispatchable Overseer harnesses configured.",
        }

    if not dry_run and (cfg.paths.project_paused_flag.is_file() or cfg.paths.paused_flag.is_file()):
        return {
            "ok": False,
            "per_harness": per_h,
            "error": "Fleet is paused (PAUSED.flag or PROJECT_PAUSED.flag is active).",
            "overseers": [],
        }

    raw_interval = _overseer_default_interval_sec(cfg) if interval_sec is None else int(interval_sec)
    clamped_interval = max(60, min(7200, raw_interval))

    if dry_run:
        dry_results: list[dict[str, Any]] = []
        for slot, runner_h in target_specs:
            bundle = build_overseer_launch_bundle(cfg, slot, runner_harness=runner_h)
            if bundle["mode"] != "cli_dispatch":
                dry_results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "mcp_attached",
                        "ok": True,
                        "pid": None,
                        "message": "IDE/MCP-attached Overseer — open in your AI app and paste overseer prompt.",
                    }
                )
            else:
                dry_results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "planned",
                        "ok": True,
                        "pid": None,
                        "binary_available": bundle["binary_available"],
                        "effort_supported": bundle["effort_supported"],
                        "warnings": list(bundle.get("warnings") or []),
                        "interval_sec": clamped_interval,
                        "command": list(bundle["command"]),
                        "log_path": bundle["log_path"],
                        "record_path": bundle["record_path"],
                    }
                )
        return {"ok": True, "per_harness": per_h, "overseers": dry_results}

    cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
    cfg.paths.daemon_logs_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    all_ok = True

    with file_lock(_dispatch_lock_path(cfg), timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "ok": False,
                "per_harness": per_h,
                "error": f"Timed out acquiring dispatch control lock ({_DISPATCH_LOCK_NAME}).",
                "overseers": [],
            }

        # Re-check pause flags inside the dispatch lock (BLOCKED_EXTERNAL.flag intentionally
        # allows initial overseer startup in 1800s standby mode).
        if cfg.paths.project_paused_flag.is_file() or cfg.paths.paused_flag.is_file():
            return {
                "ok": False,
                "per_harness": per_h,
                "paused": True,
                "error": "Fleet is paused (PAUSED.flag or PROJECT_PAUSED.flag is active).",
                "overseers": [],
            }

        for slot, runner_h in target_specs:
            bundle = build_overseer_launch_bundle(cfg, slot, runner_harness=runner_h)
            if bundle["mode"] != "cli_dispatch":
                results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "mcp_attached",
                        "ok": True,
                        "pid": None,
                        "message": "IDE/MCP-attached Overseer — open in your AI app and paste overseer prompt.",
                    }
                )
                continue

            if not bundle["binary_available"]:
                all_ok = False
                results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "failed",
                        "ok": False,
                        "pid": None,
                        "error": f"Sanctioned CLI binary for harness {bundle['runner_harness']!r} was not found on PATH.",
                    }
                )
                continue

            rec_path = Path(bundle["record_path"])
            log_path = Path(bundle["log_path"])
            if is_link_or_junction(rec_path):
                all_ok = False
                results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "failed",
                        "ok": False,
                        "pid": None,
                        "error": f"Refusing to use symlink/junction PID record: {rec_path}",
                    }
                )
                continue
            if is_link_or_junction(log_path):
                all_ok = False
                results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "failed",
                        "ok": False,
                        "pid": None,
                        "error": f"Refusing to write overseer log through symlink/junction: {log_path}",
                    }
                )
                continue

            existing = _read_json_record(rec_path)
            if existing is not None:
                is_alive, _, _ = _inspect_record_liveness(existing)
                if is_alive:
                    results.append(
                        {
                            "harness": slot,
                            "runner_harness": str(existing.get("runner_harness") or bundle["runner_harness"]),
                            "per_harness": per_h,
                            "status": "already_running",
                            "ok": True,
                            "pid": _parse_record_pid(existing),
                            "log_path": str(existing.get("log_path") or log_path),
                        }
                    )
                    continue

            if rec_path.exists():
                rec_path.unlink(missing_ok=True)
            _clear_stop_sentinel(cfg, f"overseer_{slot}")

            sup_cmd = [
                *_python_module_prefix("lts_fleet.harnesses._exec_main"),
                "--overseer-loop",
                "--config",
                str(cfg.config_path),
                "--harness",
                slot,
                "--interval",
                str(clamped_interval),
            ]
            if slot == "all" and bundle["runner_harness"]:
                sup_cmd.extend(["--runner-harness", bundle["runner_harness"]])

            sup_bundle_env = dict(bundle["env"])
            # Keep the Python supervisor's CODEX_HOME pointed at the operator's real source dir;
            # only the spawned Codex CLI child uses <workspace>/.codex_fleet.
            sup_bundle_env.pop("CODEX_HOME", None)
            if bundle["runner_harness"] == "codex":
                src_home = resolve_source_codex_home(cfg)
                sup_bundle_env["LTS_SOURCE_CODEX_HOME"] = str(src_home)
            env = _build_worker_env(
                sup_bundle_env,
                harness=bundle["runner_harness"],
                resolved_bin=bundle["binary"],
                preserve_source_codex_home=True,
            )
            # Ensure detached supervisor can import lts_fleet from an uninstalled source checkout.
            if not getattr(sys.flags, "isolated", 0):
                pkg_root = str(Path(__file__).resolve().parent.parent.parent)
                norm_root = os.path.normcase(os.path.abspath(pkg_root))
                existing_pp = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p]
                if not any(os.path.normcase(os.path.abspath(p)) == norm_root for p in existing_pp):
                    env["PYTHONPATH"] = os.pathsep.join([pkg_root, *existing_pp])

            kwargs: dict[str, Any] = {
                "cwd": str(cfg.paths.root),
                "env": env,
                "stdin": subprocess.DEVNULL,
                "close_fds": True,
            }

            try:
                _rotate_log_if_needed(log_path)
                log_path.parent.mkdir(parents=True, exist_ok=True)
                pre_log_offset = int(log_path.stat().st_size) if log_path.is_file() else 0
                with open_atomic_append_log(log_path) as log_fh:
                    log_fh.write(
                        f"\n=== lts-fleet overseer start @ {utc_now_iso()} | slot={slot} runner={bundle['runner_harness']} interval={clamped_interval}s ===\n".encode("utf-8")
                    )
                    log_fh.flush()
                    kwargs["stdout"] = log_fh
                    kwargs["stderr"] = subprocess.STDOUT
                    spawn_sup_cmd = list(sup_cmd)
                    if sys.platform == "win32" and spawn_sup_cmd:
                        spawn_sup_cmd[0] = resolve_console_python(spawn_sup_cmd[0])
                    proc = _popen_detached(spawn_sup_cmd, kwargs)
            except OSError as exc:
                all_ok = False
                results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "failed",
                        "ok": False,
                        "pid": None,
                        "error": str(exc),
                        "log_path": str(log_path),
                    }
                )
                continue

            proc_start = _wait_process_start_id(proc.pid)
            record = {
                "kind": "harness_overseer",
                "harness": slot,
                "runner_harness": bundle["runner_harness"],
                "per_harness": per_h,
                "model": bundle["model"],
                "effort": bundle["effort"],
                "pid": proc.pid,
                "boot_id": host_boot_id(),
                "proc_start": proc_start,
                "child_pid": None,
                "child_boot_id": "",
                "child_proc_start": "",
                "started_at": utc_now_iso(),
                "interval_sec": clamped_interval,
                "log_path": str(log_path),
                "log_start_offset": pre_log_offset,
                "log_append_safe": True,
                "cmd": sup_cmd,
            }
            # Persist supervisor PID immediately before the startup stability wait.
            try:
                atomic_write_text(rec_path, json.dumps(record, indent=2, allow_nan=False) + "\n")
            except BaseException:
                try:
                    terminate_process_tree(proc.pid, expected_start_id=proc_start)
                except Exception:
                    pass
                raise

            deadline = time.monotonic() + _STARTUP_STABILITY_SEC
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(min(0.05, max(0.01, deadline - time.monotonic())))
            if proc.poll() is not None:
                rec_path.unlink(missing_ok=True)
                all_ok = False
                tail = [redact_text_secrets(ln) for ln in _tail_log_lines(log_path, max_lines=15)]
                tail_msg = f": {tail[-1]}" if tail else ""
                results.append(
                    {
                        "harness": slot,
                        "runner_harness": bundle["runner_harness"],
                        "per_harness": per_h,
                        "status": "failed",
                        "ok": False,
                        "pid": proc.pid,
                        "returncode": proc.returncode,
                        "error": f"Overseer supervisor exited immediately with code {proc.returncode}{tail_msg}",
                        "log_path": str(log_path),
                        "log_tail": tail,
                    }
                )
                continue

            with _SPAWNED_PROCS_LOCK:
                _SPAWNED_PROCS[proc.pid] = proc

            log_event(
                cfg,
                "daemon_ctl",
                "daemon_start",
                touch_hb=False,
                daemon=f"overseer_{slot}",
                harness=slot,
                runner_harness=bundle["runner_harness"],
                pid=proc.pid,
            )
            results.append(
                {
                    "harness": slot,
                    "runner_harness": bundle["runner_harness"],
                    "per_harness": per_h,
                    "status": "started",
                    "ok": True,
                    "pid": proc.pid,
                    "interval_sec": clamped_interval,
                    "effort_supported": bundle["effort_supported"],
                    "warnings": list(bundle.get("warnings") or []),
                    "log_path": str(log_path),
                    "record_path": str(rec_path),
                }
            )

    return {"ok": all_ok, "per_harness": per_h, "overseers": results}


def stop_harness_overseer(
    cfg: FleetConfig,
    harness: str = "",
    *,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Stop verified running CLI Overseer supervisor(s) and their active child CLI process trees."""
    h_filter = _normalize_harness_name(harness, allow_empty=True)
    daemons_dir = cfg.paths.daemons_dir
    daemons_dir.mkdir(parents=True, exist_ok=True)

    with file_lock(_dispatch_lock_path(cfg), timeout_sec=_DISPATCH_LOCK_TIMEOUT_SEC) as have_lock:
        if not have_lock:
            return {
                "ts": utc_now_iso(),
                "ok": False,
                "stopped_count": 0,
                "error": f"Timed out acquiring dispatch control lock ({_DISPATCH_LOCK_NAME}).",
                "overseers": [],
            }

        rec_paths: list[Path] = []
        if h_filter:
            rec_paths.append(_overseer_record_path(cfg, h_filter))
        elif daemons_dir.is_dir():
            rec_paths.extend(sorted(daemons_dir.glob("overseer_*.json")))

        results: list[dict[str, Any]] = []
        all_ok = True
        stopped_n = 0

        for rec_p in rec_paths:
            if not rec_p.exists():
                continue
            if is_link_or_junction(rec_p):
                all_ok = False
                results.append({"harness": rec_p.stem, "status": "refused_symlink", "ok": False})
                continue
            meta = _read_json_record(rec_p)
            h_name = str((meta or {}).get("harness") or rec_p.stem.replace("overseer_", "", 1))
            state, pid_val, reason = _classify_stop_record(rec_p, meta)
            if state == "protected":
                all_ok = False
                results.append(
                    {
                        "harness": h_name,
                        "status": "refused_unverified_identity",
                        "ok": False,
                        "pid": pid_val,
                        "reaped_stale": False,
                        "reason": reason,
                        "error": f"Record {rec_p.name} targets protected PID {pid_val}; refusing to terminate.",
                        "record_path": str(rec_p),
                    }
                )
                continue
            if state == "stale":
                # Even if the supervisor exited abruptly, stop any verified surviving child CLI process.
                if isinstance(meta, dict):
                    raw_cpid = meta.get("child_pid")
                    if isinstance(raw_cpid, int) and not isinstance(raw_cpid, bool) and raw_cpid > 0:
                        child_meta = {
                            "pid": raw_cpid,
                            "boot_id": str(meta.get("child_boot_id") or ""),
                            "proc_start": str(meta.get("child_proc_start") or ""),
                        }
                        c_alive, c_verified, _ = _inspect_record_liveness(child_meta)
                        if c_alive and c_verified:
                            _stop_verified_worker(child_meta, timeout_sec=timeout_sec)
                rec_p.unlink(missing_ok=True)
                _clear_stop_sentinel(cfg, rec_p.stem)
                results.append(
                    {
                        "harness": h_name,
                        "status": "already_stopped",
                        "ok": True,
                        "pid": pid_val,
                        "reaped_stale": True,
                        "reason": reason,
                        "record_path": str(rec_p),
                    }
                )
                continue
            if state == "unverified":
                all_ok = False
                results.append(
                    {
                        "harness": h_name,
                        "status": "refused_unverified_identity",
                        "ok": False,
                        "pid": pid_val,
                        "reaped_stale": False,
                        "reason": reason,
                        "error": f"Record {rec_p.name} lacks verified boot_id/proc_start for live PID {pid_val}; refusing to terminate.",
                        "record_path": str(rec_p),
                    }
                )
                continue
            assert meta is not None
            _write_stop_sentinel(cfg, rec_p.stem, meta)
            stopped_ok, outcome = _stop_verified_worker(meta, timeout_sec=timeout_sec)
            if stopped_ok:
                stopped_n += 1
                rec_p.unlink(missing_ok=True)
                _clear_stop_sentinel(cfg, rec_p.stem)
                log_event(
                    cfg,
                    "daemon_ctl",
                    "daemon_stop",
                    touch_hb=False,
                    daemon=rec_p.stem,
                    harness=h_name,
                    pid=pid_val,
                )
                results.append({"harness": h_name, "status": "stopped", "ok": True, "pid": pid_val, "record_path": str(rec_p)})
            else:
                all_ok = False
                results.append({"harness": h_name, "status": "stop_failed", "ok": False, "pid": pid_val, "error": outcome, "record_path": str(rec_p)})

    _prune_spawned_procs()
    return {"ts": utc_now_iso(), "ok": all_ok, "stopped_count": stopped_n, "overseers": results}


def _persist_worker_exit_code(rec_path: Path, exit_code: int) -> None:
    if is_link_or_junction(rec_path) or not rec_path.is_file():
        return
    try:
        meta = _read_json_record(rec_path)
        if not isinstance(meta, dict) or _parse_record_pid(meta) != os.getpid():
            return
        updated = dict(meta)
        updated["exit_code"] = int(exit_code)
        updated["exited_at"] = utc_now_iso()
        atomic_write_text(rec_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")
    except OSError:
        pass


def _run_worker_exec_wrapper(rec_path: Path, cmd: list[str]) -> int:
    """Run a CLI pool worker subprocess, forward termination signals, and persist its exact exit_code."""
    if not cmd:
        _persist_worker_exit_code(rec_path, 2)
        return 2
    _validate_cmd_shim_argv(cmd)
    child_proc: subprocess.Popen[bytes] | None = None
    child_start = ""

    def _forward_sig(signum: int, _frame: Any) -> None:
        if child_proc is not None and child_proc.poll() is None:
            try:
                child_proc.send_signal(signum)
            except OSError:
                pass

    saved: list[tuple[int, Any]] = []
    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                saved.append((sig, signal.getsignal(sig)))
                signal.signal(sig, _forward_sig)
            except (OSError, ValueError):
                pass
    rc = 1
    job_handle: Any = None
    try:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            **hidden_subprocess_kwargs(),
        }
        if sys.platform != "win32":
            preexec = _make_linux_pdeathsig_preexec(os.getpid())
            if preexec is not None:
                kwargs["preexec_fn"] = preexec
        child_proc = subprocess.Popen(cmd, **kwargs)
        cap_pct: int | None = None
        if sys.platform == "win32":
            raw_cap = (os.environ.get("LTS_WORKER_CPU_CAP_PCT") or "").strip()
            if raw_cap == "":
                cap_pct = 8
            else:
                try:
                    parsed_cap = int(raw_cap)
                except ValueError:
                    parsed_cap = 8
                if parsed_cap <= 0:
                    cap_pct = None
                else:
                    cap_pct = max(3, min(50, parsed_cap))
        job_handle = _attach_win_kill_on_close_job(
            child_proc,
            cpu_rate_pct=cap_pct,
            below_normal=True,
        )
        child_start = _wait_process_start_id(child_proc.pid)
        rc = int(child_proc.wait())
    except OSError:
        rc = 127
    finally:
        if child_proc is not None and child_proc.poll() is None:
            try:
                terminate_process_tree(child_proc.pid, expected_start_id=child_start)
            except Exception:
                pass
        _close_win_job_handle(job_handle)
        for sig, prev in saved:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
        _persist_worker_exit_code(rec_path, rc)
    return rc


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--worker-exec":
        w_parser = argparse.ArgumentParser(description="lts-fleet pool worker exit-code wrapper")
        w_parser.add_argument("--worker-exec", action="store_true")
        w_parser.add_argument("--record", required=True)
        w_parser.add_argument("cmd", nargs=argparse.REMAINDER)
        w_args = w_parser.parse_args()
        cmd_tail = list(w_args.cmd)
        if cmd_tail and cmd_tail[0] == "--":
            cmd_tail = cmd_tail[1:]
        raise SystemExit(_run_worker_exec_wrapper(Path(w_args.record), cmd_tail))

    parser = argparse.ArgumentParser(description="lts-fleet CLI harness dispatcher")
    parser.add_argument("--overseer-loop", action="store_true")
    parser.add_argument("--config", required=True)
    parser.add_argument("--harness", required=True)
    parser.add_argument("--runner-harness", default="")
    parser.add_argument("--interval", type=int, default=900)
    parser.add_argument("--standby-interval", type=int, default=1800)
    args = parser.parse_args()
    if args.overseer_loop:
        _cfg = FleetConfig.load(explicit_path=Path(args.config), allow_corrupt=True)
        raise SystemExit(
            run_overseer_loop(
                _cfg,
                args.harness,
                interval_sec=args.interval,
                standby_interval_sec=args.standby_interval,
                runner_harness=args.runner_harness,
            )
        )

