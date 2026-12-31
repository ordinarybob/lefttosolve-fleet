"""Worker launch bundles and sanctioned CLI pool runner for lts-fleet.

Respects strict provider boundaries:
  - IDE/MCP-attached harnesses (e.g. `antigravity`, `generic-mcp`) are never UI-automated;
    they return structured MCP launch bundles for attaching via the registered MCP server.
  - Sanctioned CLI harnesses (`claude-code`, `codex`, `gemini-cli`, `grok-build`) run as
    isolated per-worker background sessions inside their own `workers/solver-<id>` directories
    with bounded logs and atomic `{pid, boot_id, proc_start}` records.
  - Stopping pool workers strictly verifies `{pid, boot_id, proc_start}` identity before
    signaling and never kills processes by generic executable name.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import errno
import hashlib
import json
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Collection

from ..claims import is_paused, set_worker_cooldown
from ..config import (
    FleetConfig,
    VALID_HARNESSES,
    VALID_POOL_EFFORTS,
    atomic_write_text,
    detect_portable_bin_dir,
    ensure_contained_path,
    file_lock,
    is_embedded_bundle_runtime,
    is_link_or_junction,
    normalize_worker_id,
    open_atomic_append_log,
    resolve_console_python,
    validate_pool_model,
)
from .codex_home import codex_global_auth_changed, fleet_codex_home_dir, prepare_fleet_codex_home
from ..daemon_ctl import list_managed_daemon_records, should_stop_daemon
from ..events import log_event, publish_bus_event, utc_now_iso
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
    MCP_SERVER_NAME,
    _detect_portable_bundle_bin,
    _resolve_first_binary,
    register_harness_mcp,
)

CLI_DISPATCH_HARNESSES: frozenset[str] = frozenset(
    {
        "claude-code",
        "codex",
        "gemini-cli",
        "grok-build",
    }
)

_CLI_BINARY_CANDIDATES: dict[str, tuple[str, ...]] = {
    "claude-code": ("claude",),
    "codex": ("codex",),
    "gemini-cli": ("gemini",),
    "grok-build": ("grok-build", "grok"),
}

_EFFORT_SUPPORTED_HARNESSES: frozenset[str] = frozenset({"claude-code", "codex"})
_CLAUDE_ALLOWED_TOOLS: str = ",".join(CLAUDE_WORKSPACE_ALLOWED_TOOLS)
_DISPATCH_LOCK_NAME = ".dispatch.lock"
_DISPATCH_LOCK_TIMEOUT_SEC = 15.0
_STARTUP_STABILITY_SEC = 0.35
_MAX_BACKOFF_SEC = 3600
_QUOTA_ERROR_RE = re.compile(
    r"(?i)(?:"
    r"(?:http(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+|error[\s:]+)429\b|"
    r"\b429\s+(?:too\s+many\s+requests|rate[\s_-]?limit)|"
    r"too\s+many\s+requests|"
    r"rate[\s_-]?limit(?:ed|\s+exceeded|\s+reached|\s+error|\s+hit)|"
    r"hit\s+(?:your\s+|the\s+)?rate[\s_-]?limit|"
    r"quota[\s_-]?(?:exceeded|exhausted|reached)|"
    r"exceeded\s+(?:your\s+)?(?:current\s+)?quota|"
    r"insufficient_quota|"
    r"resource_exhausted|"
    r"(?:usage|spending|billing|monthly|daily|hourly|weekly)\s+limit\s+(?:reached|exceeded|hit)|"
    r"billing\s+(?:quota|hard\s+limit)|"
    r"credit\s+balance\s+is\s+too\s+low|"
    r"out\s+of\s+(?:credits|quota)|"
    r"you['\u2019]ve\s+hit\s+your\s+(?:usage\s+)?limit"
    r")"
)
_EXPLICIT_QUOTA_OVERRIDE_RE = re.compile(
    r"(?i)(?:"
    r"(?:http(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+|error[\s:]+)429\b|"
    r"too\s+many\s+requests|"
    r"insufficient_quota|"
    r"quota[\s_-]?(?:exceeded|exhausted)"
    r")"
)
_AUTH_OR_ACCOUNT_ERROR_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:http(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+|error[\s:]+)401\b|"
    r"\bunauthorized\b|"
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
    r"^(?:#|>|[-*]\s+(?!\s*(?:api\s+)?error\b)|\d+\.\s+\*\*|===\s+lts-fleet\s+)",
    re.I,
)
_UPSTREAM_NON_LLM_LINE_RE = re.compile(
    r"(?i)(?:"
    r"github\.com|api\.github\.com|codex_apps/github|github\.(?:fetch_file|search_prs|list_pr)|"
    r"\bgithub(?:'s)?\b|\braw\s+file\s+server\b|not\s+the\s+rate[\s_-]?limited\b|"
    r"lefttosolve\.com|\bapi_429_backoff\b|\bshared\s+api\b|\bsite(?:'s)?\b[^\n]{0,32}\b(?:api|desk|rate[\s_-]?limit(?:ed)?)\b|\b(?:already|upstream|shared|external)\s+rate[\s_-]?limit(?:ed)?\b|\brate[\s_-]?limited\s+(?:api|endpoint|server|site)\b|"
    r"rpc\s+failed|curl\s+22|git\s+fetch|ls-remote|"
    r"upstream\s+conflict|pre-send\s+git\s+fetch|\boma\.sh\b|\boma:"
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
        found = shutil.which(cand)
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


def _rotate_log_if_needed(log_path: Path, max_bytes: int = _MAX_LOG_BYTES) -> None:
    if is_link_or_junction(log_path):
        raise OSError(f"Refusing to write worker log through symlink/junction: {log_path}")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        if not log_path.is_file():
            return
        if log_path.stat().st_size > max_bytes:
            backup = log_path.with_name(log_path.name + ".1")
            if not is_link_or_junction(backup):
                os.replace(log_path, backup)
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
    try:
        size = log_path.stat().st_size
        if size <= 0:
            return ""
        start = offset if 0 <= offset < size else max(0, size - max_bytes)
        if size - start > max_bytes:
            start = size - max_bytes
        with log_path.open("rb") as fh:
            fh.seek(start)
            return fh.read(max_bytes).decode("utf-8", errors="replace")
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
    non_empty = [ln.strip() for ln in tail_slice.splitlines() if ln.strip()]
    return [
        ln
        for ln in non_empty[-25:]
        if not _PROMPT_PROSE_LINE_RE.match(ln) and not _UPSTREAM_NON_LLM_LINE_RE.search(ln)
    ]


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
) -> bool:
    """Detect dry-pool exits via recent POOL_DRY/QUEUE_EXHAUSTED bus events or clean zero-compile sessions."""
    w = normalize_worker_id(worker)
    if not w:
        return False
    if detect_auth_error(1, tail_txt) or detect_quota_hit(1, tail_txt):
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
    start_ep = _latest_session_start_epoch(tail_txt)
    if start_ep is None or (log_mtime - start_ep) < 30.0:
        return False

    ev_path = cfg.paths.events_file
    if not is_link_or_junction(ev_path) and ev_path.is_file():
        try:
            est = ev_path.stat()
            with ev_path.open("rb") as fh:
                if est.st_size > 65536:
                    fh.seek(est.st_size - 65536)
                ev_tail = fh.read(65536).decode("utf-8", errors="replace")
            for line in ev_tail.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(ev, dict):
                    continue
                if normalize_worker_id(str(ev.get("worker") or "")) != w:
                    continue
                ev_ep = _event_epoch(ev)
                if ev_ep is None or ev_ep < start_ep - 2.0:
                    continue
                ev_name = str(ev.get("event") or ev.get("kind") or "").strip().lower()
                if ev_name in _WORK_EVENT_NAMES or ev_name.startswith(("compile", "handoff", "submit")):
                    return False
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
    """Epoch when the queue's top actionable item slate last changed (restart-safe)."""
    try:
        if is_link_or_junction(qp) or not qp.is_file():
            return 0.0
        mtime = float(qp.stat().st_mtime)
    except OSError:
        return 0.0
    scope = _claims_scope_key(cfg)
    fp_key = f"{kind}:{'sp' if steps_paused else 'ok'}"
    mem_key = (scope, fp_key)
    prev_mem = _QUEUE_SUPPLY_STATE.get(mem_key)
    if prev_mem is not None and prev_mem[0] == mtime:
        return prev_mem[2]
    try:
        data = json.loads(qp.read_text(encoding="utf-8"))
        raw_items = data.get("items") if isinstance(data, dict) else data
        slate_ids: list[str] = []
        for it in (raw_items or []):
            if not isinstance(it, dict):
                continue
            if kind == "root":
                has_red = bool(it.get("has_reductions") is True)
                if steps_paused and has_red:
                    continue
                slate_ids.append(f"{it.get('id') or ''}|{int(has_red)}")
            else:
                open_hs = ",".join(sorted(str(h) for h in (it.get("open_hs") or [])))
                slate_ids.append(f"{it.get('rid') or it.get('id') or ''}|{open_hs}")
            if len(slate_ids) >= 120:
                break
        fp = hashlib.sha256("\n".join(slate_ids).encode("utf-8")).hexdigest()
    except (OSError, ValueError, AttributeError, TypeError):
        return mtime

    entries = fp_state.setdefault("entries", {})
    prev_ent = entries.get(fp_key) if isinstance(entries, dict) else None
    prev_fp = str(prev_ent.get("fp")) if isinstance(prev_ent, dict) and prev_ent.get("fp") is not None else None
    prev_changed = float(prev_ent.get("changed", 0.0)) if isinstance(prev_ent, dict) else 0.0
    if prev_fp is None:
        # First sight (e.g. fresh start): initialize without falsely waking idle solvers.
        changed = 0.0
    elif prev_fp != fp:
        changed = mtime
    else:
        changed = prev_changed
    _QUEUE_SUPPLY_STATE[mem_key] = (mtime, fp, changed)
    if (
        not isinstance(prev_ent, dict)
        or prev_ent.get("mtime") != mtime
        or prev_ent.get("fp") != fp
        or prev_ent.get("changed") != changed
    ):
        entries[fp_key] = {"mtime": mtime, "fp": fp, "changed": changed}
        _save_queue_supply_fp(cfg, fp_state)
    return changed


def detect_idle_no_supply_exit(output_text: str) -> bool:
    """Return True when the latest session tail indicates a clean exit due to exhausted supply."""
    tail_lines = _slice_latest_session_tail(output_text)
    if not tail_lines:
        return False
    return bool(_IDLE_NO_SUPPLY_EXIT_RE.search("\n".join(tail_lines)))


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
    try:
        st = lp.stat()
        with lp.open("rb") as fh:
            if st.st_size > 8192:
                fh.seek(st.st_size - 8192)
            tail_txt = fh.read(8192).decode("utf-8", errors="replace")
    except OSError:
        return 0.0
    if not detect_idle_no_supply_exit(tail_txt):
        if not worker or not _worker_had_dry_bus_or_zero_compile_exit(cfg, worker, tail_txt, float(st.st_mtime)):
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
    from .. import http_util

    steps_paused = http_util.is_desk_steps_paused(cfg, now=cur_now)
    prev_sp = fp_state.get("steps_paused_last")
    sp_dirty = False
    if prev_sp is True and not steps_paused:
        fp_state["steps_paused_cleared_epoch"] = cur_now
        fp_state["steps_paused_last"] = False
        sp_dirty = True
    elif prev_sp != steps_paused:
        fp_state["steps_paused_last"] = steps_paused
        sp_dirty = True
    if sp_dirty:
        _save_queue_supply_fp(cfg, fp_state)
    cleared_ep = float(fp_state.get("steps_paused_cleared_epoch", 0.0) or 0.0)
    if cleared_ep > log_mtime + 1.0:
        return 0.0
    if elapsed >= 180.0:
        # Both root and tree queues remain actionable lease-free even while desk steps_paused is active.
        for q_kind, qp in (("root", cfg.paths.root_queue), ("tree", cfg.paths.tree_queue)):
            if _queue_supply_changed_epoch(cfg, qp, kind=q_kind, steps_paused=False, fp_state=fp_state) > log_mtime + 1.0:
                return 0.0
    return round(max(0.0, idle_cooldown_sec - elapsed), 2)


_AUTH_RECOVERABLE_PAUSE_RE = re.compile(r"(?i)(?:quota|rate|429|cooldown|auth|token)")


def clear_harness_auth_recovery_state(
    cfg: FleetConfig,
    harness: str,
    *,
    reason: str = "auth_switched",
) -> dict[str, Any]:
    """Clear old-account cooldowns and quota/auth-triggered pool pauses for `harness` (never manual pauses)."""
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
            pools=matched_pools,
        )
    except Exception:
        pass
    return {
        "harness": h,
        "cleared_cooldowns": cleared_cooldowns,
        "unpaused_pools": unpaused_pools,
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
    """Clear non-auth routine `.wake` sentinels written while a healthy overseer cycle was already running."""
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
        if "auth" in reason.lower():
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


def _read_latest_session_header(log_path: Path, *, max_scan_bytes: int = 512 * 1024, header_bytes: int = 65536) -> list[str]:
    """Read up to 60 lines from the start of the most recent pool or overseer session block in `log_path`."""
    if not log_path.is_file() or is_link_or_junction(log_path):
        return []
    try:
        size = log_path.stat().st_size
        if size <= 0:
            return []
        with log_path.open("rb") as fh:
            banner_pos = -1
            if size <= max_scan_bytes:
                buf = fh.read()
                banner_pos = _find_latest_banner_offset(buf)
                chunk = buf[banner_pos : banner_pos + header_bytes] if banner_pos >= 0 else buf[:header_bytes]
            else:
                # Scan backward in overlapping 128 KiB chunks to locate the latest session banner
                step = 131072
                overlap = max(len(m) for m in _SESSION_BANNERS) + 64
                pos = size
                while pos > 0:
                    start = max(0, pos - step)
                    read_len = min(size - start, step + overlap)
                    fh.seek(start)
                    blk = fh.read(read_len)
                    found = _find_latest_banner_offset(blk)
                    if found >= 0:
                        banner_pos = start + found
                        break
                    if start == 0:
                        break
                    pos = start
                if banner_pos >= 0:
                    fh.seek(banner_pos)
                    chunk = fh.read(header_bytes)
                else:
                    fh.seek(0)
                    chunk = fh.read(header_bytes)
        text = chunk.decode("utf-8", errors="replace")
        return text.splitlines()[:60]
    except OSError:
        return []


def _is_json_log_path(log_path: Path) -> bool:
    return log_path.suffix.lower() in (".json", ".jsonl")


read_latest_session_header = _read_latest_session_header


def _detect_runtime_model_effort(
    log_path: Path,
    *,
    harness: str,
    configured_model: str,
    configured_effort: str,
) -> dict[str, Any]:
    """Detect live model and reasoning effort from worker CLI log startup header with safe fallback."""
    cfg_m = (configured_model or "default").strip() or "default"
    cfg_e = (configured_effort or "default").strip().lower() or "default"
    effort_supported = _harness_supports_effort(harness)
    det_m = ""
    det_e = ""

    # Only parse CLI session startup headers (e.g., Codex prints `model:` & `reasoning effort:`).
    if harness in CLI_DISPATCH_HARNESSES:
        lines = _read_latest_session_header(log_path)
        for ln in lines:
            s = ln.strip()
            if not s:
                continue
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
                    found_node = shutil.which("node")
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
_CODEX_FLAGS_CACHE: dict[str, frozenset[str]] = {}
_CODEX_TRUST_CACHE_LOCK = threading.Lock()


def _codex_supported_exec_flags(binary: str) -> frozenset[str]:
    """Return known optional flags advertised by `codex exec --help` (cached per binary)."""
    key = str(binary or "").strip()
    if not key:
        return frozenset()
    with _CODEX_TRUST_CACHE_LOCK:
        cached = _CODEX_FLAGS_CACHE.get(key)
        if cached is not None:
            return cached
    flags: set[str] = set()
    try:
        argv = [*_resolve_win_cmd_wrapper(key), "exec", "--help"]
        res = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        combined = f"{res.stdout or ''}\n{res.stderr or ''}"
        if res.returncode == 0:
            for cand in ("--trust", "--ephemeral", "--no-read-memories"):
                if cand in combined:
                    flags.add(cand)
    except (OSError, subprocess.SubprocessError, ValueError):
        flags = set()
    frozen = frozenset(flags)
    with _CODEX_TRUST_CACHE_LOCK:
        _CODEX_FLAGS_CACHE[key] = frozen
        if key not in _CODEX_TRUST_CACHE:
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


def _ensure_claude_workspace_mcp(cfg: FleetConfig) -> None:
    """Idempotently register `<workspace>/.mcp.json` for Claude Code without creating `.claude/settings.json`."""
    ws_mcp = cfg.paths.root / ".mcp.json"
    if is_link_or_junction(ws_mcp):
        return
    try:
        register_harness_mcp(cfg, "claude-code", scope="workspace", dry_run=False)
    except Exception:
        pass


def _build_cli_command(
    cfg: FleetConfig,
    *,
    harness: str,
    model: str,
    effort: str = "default",
    workdir: Path,
    bootstrap_instruction: str,
    resolved_bin: str | None,
) -> list[str]:
    """Build sanctioned non-interactive CLI argv for a Tier-1 CLI harness."""
    norm_model = validate_pool_model(model)
    norm_effort = _validate_pool_effort(effort)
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
        ]
        bin_dir = _detect_portable_bundle_bin()
        if bin_dir:
            try:
                app_root = Path(bin_dir).parent
                if app_root.is_dir() and app_root.resolve() != cfg.paths.root.resolve():
                    cmd.extend(["--add-dir", str(app_root)])
            except OSError:
                pass
        if use_model:
            cmd.extend(["--model", norm_model])
        if use_effort:
            claude_effort = "max" if norm_effort == "xhigh" else norm_effort
            cmd.extend(["--effort", claude_effort])
        ws_mcp = cfg.paths.root / ".mcp.json"
        if ws_mcp.is_file() and not is_link_or_junction(ws_mcp):
            cmd.extend(["--mcp-config", str(ws_mcp)])
    elif harness == "codex":
        cmd = [*cmd_prefix, "exec", "--skip-git-repo-check", "-s", "workspace-write"]
        codex_cfg = cfg.paths.root / ".codex" / "config.toml"
        if codex_cfg.is_file() and not is_link_or_junction(codex_cfg) and _codex_supports_trust_flag(binary):
            cmd.append("--trust")
        if _codex_supports_flag(binary, "--ephemeral"):
            cmd.append("--ephemeral")
        if _codex_supports_flag(binary, "--no-read-memories"):
            cmd.append("--no-read-memories")
        if use_model:
            cmd.extend(["-m", norm_model])
        if use_effort:
            codex_effort = "xhigh" if norm_effort == "max" else norm_effort
            cmd.extend(["-c", f"model_reasoning_effort={codex_effort}"])
        cmd.extend(["-C", str(cfg.paths.root), "--add-dir", str(workdir), bootstrap_instruction])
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
    bootstrap_instruction = (
        "You are running HEADLESS and UNATTENDED (no human operator is reading stdout or answering prompts). "
        "NEVER address a user, NEVER ask for permission or offer interactive options, and NEVER exit early with a summary or 'waiting' timer while unpaused. "
        f"Read `{prompt_file}` (or fetch MCP prompt `{mcp_prompt_name}` from `{MCP_SERVER_NAME}`) "
        f"and run as solver worker `{w}` (pool `{pool_name}`, tier `{tier}`, isolated directory `{workdir}`) using `lts-fleet` tools. "
        "NEVER write a background polling/watcher/sleep script or `seen.txt` preview-rejector, and NEVER reject targets from 160-character `discover` previews without opening the real `.lean` file. "
        "Keep claiming, compiling, and handing off continuously in a loop: if top 10 look hard, immediately scan `--top 40` or `--unsharded`, claim a tractable `H1`/finite/structural leaf, open its `.lean` file, and run `fleet_compile` within 5 minutes — never exit or park on a timer while unpaused."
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
    if harness == "codex":
        env["CODEX_HOME"] = str(fleet_codex_home_dir(cfg))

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
            if meta is not None:
                is_alive, _, _ = _inspect_record_liveness(meta)
                try:
                    pid_val = int(meta.get("pid") or 0) or None
                except (TypeError, ValueError):
                    pid_val = None
                started_at = str(meta.get("started_at") or "")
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
            me = _detect_runtime_model_effort(
                eff_log,
                harness=harness,
                configured_model=str((meta or {}).get("model") or model),
                configured_effort=str((meta or {}).get("effort") or effort),
            )
            if is_alive or (not pool_det_model and me["detected_model"]):
                if not pool_det_model and me["detected_model"]:
                    pool_det_model = me["detected_model"]
                if not pool_det_effort and me["detected_effort"]:
                    pool_det_effort = me["detected_effort"]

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


def _build_worker_env(bundle_env: dict[str, str]) -> dict[str, str]:
    """Build sanitized worker/overseer environment with portable lts-fleet bin on PATH."""
    env = os.environ.copy()
    env.pop("LTS_AGGRESSIVENESS", None)
    env.pop("OMA_GITHUB_HANDLE", None)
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
                strip_keys.add(os.path.normcase(os.path.normpath(str(rt_parent))))
        try:
            rt_res = Path(sys.executable).resolve().parent
            if rt_res.name.lower() == "runtime" or (
                rt_res.name == "bin" and rt_res.parent.name == "runtime"
            ):
                strip_keys.add(os.path.normcase(os.path.normpath(str(rt_res))))
        except OSError:
            pass
    if prepend_dirs or strip_keys:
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
            prepend_keys = {os.path.normcase(os.path.normpath(d)) for d in prepend_dirs} | strip_keys
            filtered = [p for p in cur_parts if os.path.normcase(os.path.normpath(p)) not in prepend_keys]
            env[path_key] = os.pathsep.join([*prepend_dirs, *filtered]) if filtered else os.pathsep.join(prepend_dirs)
        else:
            norm_existing = {os.path.normcase(os.path.normpath(p)) for p in cur_parts}
            additions = [d for d in prepend_dirs if os.path.normcase(os.path.normpath(d)) not in norm_existing]
            if additions:
                env[path_key] = os.pathsep.join([*additions, *cur_parts]) if cur_parts else os.pathsep.join(additions)
    env.update(bundle_env)
    return env


def _popen_detached(cmd: list[str], kwargs: dict[str, Any]) -> subprocess.Popen[bytes]:
    """Spawn a detached background process matching `daemon_ctl.py` (Win32 job breakaway with fallback)."""
    spawn_kwargs = dict(kwargs)
    cflags = 0
    breakaway_flag = 0
    if sys.platform == "win32":
        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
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
) -> subprocess.Popen[bytes]:
    """Spawn an isolated background CLI worker session without leaking fleet shell overrides."""
    _validate_cmd_shim_argv(cmd)
    _rotate_log_if_needed(log_path)
    cwd.mkdir(parents=True, exist_ok=True)
    env = _build_worker_env(bundle_env)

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
        proc = _popen_detached(cmd, kwargs)
    return proc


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
            has_live_codex = False
            cur_boot = host_boot_id()
            if cfg.paths.daemons_dir.is_dir() and not is_link_or_junction(cfg.paths.daemons_dir):
                for _rp in cfg.paths.daemons_dir.glob("*.json"):
                    _meta = _read_json_record(_rp)
                    if not isinstance(_meta, dict):
                        continue
                    _h = str(_meta.get("runner_harness") or _meta.get("harness") or "").strip().lower()
                    if _h != "codex":
                        continue
                    _pid = _parse_record_pid(_meta)
                    _exp = str(_meta.get("proc_start") or "")
                    if _pid and _pid > 0 and boot_id_matches(_meta.get("boot_id"), cur_boot) and pid_is_alive(_pid) and ((not _exp) or process_start_id(_pid) == _exp):
                        has_live_codex = True
                        break
            prepare_fleet_codex_home(cfg, prune_sqlite=not has_live_codex)
        if harness == "claude-code" and not dry_run:
            _ensure_claude_workspace_mcp(cfg)
            ws_mcp = cfg.paths.root / ".mcp.json"
            if ws_mcp.is_file() and not is_link_or_junction(ws_mcp):
                if any("--mcp-config" not in (b.get("command") or []) for b in bundles):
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
            pre_log_offset = 0
            try:
                _rotate_log_if_needed(log_path)
                pre_log_offset = log_path.stat().st_size if log_path.is_file() else 0
            except OSError:
                pre_log_offset = 0
            try:
                workdir.mkdir(parents=True, exist_ok=True)
                proc = _spawn_pool_worker(cmd, cwd=cfg.paths.root, log_path=log_path, bundle_env=bundle["env"])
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
                        "error": str(exc),
                        "log_path": str(log_path),
                    }
                )
                continue

            proc_start = process_start_id(proc.pid)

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
                tail = _tail_log_lines(log_path, max_lines=10)
                cycle_out = _read_log_since_offset(log_path, pre_log_offset, max_bytes=4096)
                quota_reason = detect_quota_hit(exited_rc, cycle_out)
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
                worker_results.append(w_entry)
                if quota_reason:
                    break
                continue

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
                "workdir": str(workdir),
                "log_path": str(log_path),
                "log_append_safe": True,
                "cmd": cmd,
            }
            try:
                atomic_write_text(rec_path, json.dumps(record, indent=2, allow_nan=False) + "\n")
            except BaseException:
                try:
                    terminate_process_tree(proc.pid, expected_start_id=proc_start)
                except Exception:
                    pass
                raise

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


def _resolve_overseer_pool_defaults(cfg: FleetConfig, harness: str) -> tuple[str, str]:
    """Select `(model, effort)` as an indivisible pair from matching pools without cross-pool mixing."""
    h = (harness or "").strip().lower()
    matching = [
        p
        for p in cfg.pools
        if isinstance(p, dict) and str(p.get("harness") or "").strip().lower() == h
    ]
    fallback: tuple[str, str] | None = None
    for p in matching:
        pm = validate_pool_model(p.get("model"))
        pe = _validate_pool_effort(p.get("effort"))
        if pm.lower() != "default":
            return pm, pe
        if fallback is None:
            fallback = (pm, pe)
    return fallback if fallback is not None else ("default", "default")


def _matching_pools_blocked_status(cfg: FleetConfig, runner_harness: str) -> tuple[bool, float, str]:
    """Return `(all_blocked, wait_hint_sec, summary)` when every pool for `runner_harness` is paused or cooling down."""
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
    blocked_reasons: list[str] = []
    min_remaining: float | None = None
    for p_name in matching:
        pause = read_pool_paused_state(cfg, p_name)
        if pause is not None:
            blocked_reasons.append(f"{p_name}:paused")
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
    last_rc: int,
    last_cycle_at: str,
    consecutive_failures: int,
) -> None:
    """Record latest overseer cycle outcome in `overseer_<h>.json` when owned by this process."""
    if is_link_or_junction(rec_path) or not rec_path.is_file():
        return
    meta = _read_json_record(rec_path)
    if meta is None or _parse_record_pid(meta) != os.getpid():
        return
    updated = dict(meta)
    updated["last_rc"] = int(last_rc)
    updated["last_cycle_at"] = last_cycle_at
    updated["consecutive_failures"] = int(max(0, consecutive_failures))
    try:
        atomic_write_text(rec_path, json.dumps(updated, indent=2, allow_nan=False) + "\n")
    except OSError:
        pass


def _wait_interruptible(
    stop_event: threading.Event,
    cfg: FleetConfig,
    daemon_name: str,
    seconds: float,
    *,
    stop_on_unpause: bool = False,
    wake_path: Path | None = None,
    watch_codex_auth: bool = False,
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
                    if codex_global_auth_changed(cfg)[0]:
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
    model, effort = _resolve_overseer_pool_defaults(cfg, effective_runner)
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
    if effective_runner == "codex":
        env["CODEX_HOME"] = str(fleet_codex_home_dir(cfg))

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
        cfg_model, cfg_effort = _resolve_overseer_pool_defaults(cfg, runner_h)

        if not is_alive:
            health_status = "stopped"
        elif consecutive_failures >= 3:
            health_status = "error"
        elif (last_rc is not None and last_rc != 0) or consecutive_failures > 0:
            health_status = "degraded"
        else:
            health_status = "live"

        eff_log = Path(str((meta or {}).get("log_path") or log_path))
        me = _detect_runtime_model_effort(
            eff_log,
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

            # Respect pool removal and per_harness toggle cleanly.
            active_harnesses = list(cur_cfg.active_harnesses())
            active_cli = [ah for ah in active_harnesses if ah in CLI_DISPATCH_HARNESSES]
            if h == "all":
                if not active_cli:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | no CLI harnesses configured ===\n",
                    )
                    return 0
                if _overseer_per_harness(cur_cfg):
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | overseer.per_harness enabled in config ===\n",
                    )
                    return 0
            else:
                if h not in active_harnesses:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | harness={h} removed from pools ===\n",
                    )
                    return 0
                if not _overseer_per_harness(cur_cfg):
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer exiting @ {utc_now_iso()} | overseer.per_harness disabled in config ===\n",
                    )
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
            auth_changed = False
            if eff_runner == "codex":
                try:
                    auth_changed = bool(codex_global_auth_changed(cur_cfg)[0])
                except Exception:
                    auth_changed = False
            if auth_changed or ("auth" in wake_reason.lower()):
                if eff_runner == "codex":
                    try:
                        prepare_fleet_codex_home(cur_cfg, prune_sqlite=False)
                    except Exception:
                        pass
                try:
                    clear_harness_auth_recovery_state(
                        cur_cfg,
                        eff_runner,
                        reason=wake_reason or "codex_auth_switched",
                    )
                except Exception:
                    pass
                consecutive_failures = 0
                logged_blocked_reason = ""
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer wake @ {utc_now_iso()} | harness={eff_runner} reason={wake_reason or 'codex_auth_switched'} ===\n",
                )

            # Skip spawning while every matching pool for this harness is paused or cooling down.
            all_blocked, wait_hint, block_summary = _matching_pools_blocked_status(cur_cfg, eff_runner)
            if all_blocked:
                if block_summary != logged_blocked_reason:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer skipped @ {utc_now_iso()} | harness={eff_runner} blocked ({block_summary}) ===\n",
                    )
                    logged_blocked_reason = block_summary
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
                )
                continue
            logged_blocked_reason = ""

            # When waking or running a cycle while not halted, revive dead solvers for this harness.
            if not cur_cfg.paths.blocked_external_flag.is_file():
                try:
                    p_rt = pool_runtime_status(cur_cfg)
                    for pe in p_rt.get("pools") or []:
                        if not isinstance(pe, dict):
                            continue
                        if str(pe.get("harness") or "").strip().lower() != eff_runner:
                            continue
                        if pe.get("paused") or pe.get("cooling_down") or not pe.get("binary_available", False):
                            continue
                        p_name = str(pe.get("name") or "").strip().lower()
                        if not p_name:
                            continue
                        w_list = [we for we in (pe.get("workers") or []) if isinstance(we, dict)]
                        dead_ws = [we for we in w_list if not we.get("running") and not we.get("cooling_down")]
                        if not dead_ws:
                            continue
                        should_revive_here = (
                            auth_changed
                            or bool(wake_reason)
                            or int(pe.get("running_count") or 0) > 0
                            or any(bool(we.get("stale")) for we in dead_ws)
                        )
                        if not should_revive_here:
                            continue
                        still_bad_auth = False
                        revivable_ids: list[str] = []
                        if not auth_changed and "auth" not in wake_reason.lower():
                            for we in dead_ws:
                                wid = str(we.get("worker") or "").strip().lower()
                                lp_raw = str(we.get("log_path") or "").strip()
                                if lp_raw:
                                    lp = Path(lp_raw)
                                    if not is_link_or_junction(lp) and lp.is_file():
                                        try:
                                            with lp.open("rb") as fh:
                                                sz = lp.stat().st_size
                                                if sz > 8192:
                                                    fh.seek(sz - 8192)
                                                tail_txt = fh.read(8192).decode("utf-8", errors="replace")
                                        except OSError:
                                            tail_txt = ""
                                        if tail_txt and detect_auth_error(1, tail_txt):
                                            still_bad_auth = True
                                            break
                                        if idle_exit_backoff_remaining_sec(cur_cfg, lp, now=time.time(), worker=wid) > 0.0:
                                            continue
                                if wid:
                                    revivable_ids.append(wid)
                        else:
                            revivable_ids = [
                                str(we.get("worker") or "").strip().lower()
                                for we in dead_ws
                                if str(we.get("worker") or "").strip()
                            ]
                        if still_bad_auth or not revivable_ids:
                            continue
                        to_start = revivable_ids[:_MAX_OVERSEER_WAKE_PER_TICK]
                        if len(to_start) < len(dead_ws):
                            rev_res = start_pool_workers(cur_cfg, p_name, workers=set(to_start))
                        else:
                            rev_res = start_pool_workers(cur_cfg, p_name)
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
                except Exception:
                    pass

            try:
                if eff_runner == "claude-code":
                    _ensure_claude_workspace_mcp(cur_cfg)
                bundle = build_overseer_launch_bundle(cur_cfg, h, runner_harness=runner_harness)
                if eff_runner == "codex":
                    prepare_fleet_codex_home(cur_cfg, prune_sqlite=False)
                if not bundle["command"] or not bundle["binary_available"]:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer error @ {utc_now_iso()} | harness={h} runner={eff_runner} CLI unavailable ===\n",
                    )
                    return 1

                _validate_cmd_shim_argv(bundle["command"])
                _rotate_log_if_needed(log_path)
                pre_log_offset = log_path.stat().st_size if log_path.is_file() else 0
                env = _build_worker_env(bundle["env"])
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
                # On POSIX, omit start_new_session so the child shares the supervisor PGID.
            except Exception as exc:
                tb = traceback.format_exc()
                _append_log_line(
                    log_path,
                    f"\n=== lts-fleet overseer exception @ {utc_now_iso()} | {type(exc).__name__}: {exc} ===\n{tb}\n",
                )
                consecutive_failures += 1
                _update_overseer_cycle_record(
                    _overseer_record_path(cur_cfg, h),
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
                )
                continue

            rc = -1
            stop_requested = False
            proc: subprocess.Popen[bytes] | None = None
            proc_start = ""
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
                    proc_start = process_start_id(proc.pid)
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
                        tb = traceback.format_exc()
                        try:
                            if not _is_json_log_path(log_path):
                                log_fh.write(
                                    f"\n=== lts-fleet overseer exception @ {utc_now_iso()} | {type(exc).__name__}: {exc} ===\n{tb}\n".encode(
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

            blocked_external = cur_cfg.paths.blocked_external_flag.is_file()
            base_wait = max(60, int(standby_interval_sec if blocked_external else interval_sec))

            if not stop_requested and rc != 0:
                cycle_out = _read_log_since_offset(log_path, pre_log_offset, max_bytes=4096)
                auth_err = detect_auth_error(rc, cycle_out)
                if auth_err:
                    _append_log_line(
                        log_path,
                        f"\n=== lts-fleet overseer auth wait @ {utc_now_iso()} | harness={eff_runner} reason={auth_err} (waiting for sign-in) ===\n",
                    )
                    wait_sec = 30
                else:
                    quota_reason = detect_quota_hit(rc, cycle_out)
                    if quota_reason:
                        for p in cur_cfg.pools:
                            if isinstance(p, dict) and str(p.get("harness") or "").strip().lower() == eff_runner:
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
                                            f"\n=== lts-fleet overseer quota error @ {utc_now_iso()} | pool={p_name} err={q_exc} ===\n",
                                        )
                    consecutive_failures += 1
                    _update_overseer_cycle_record(
                        _overseer_record_path(cur_cfg, h),
                        last_rc=rc,
                        last_cycle_at=utc_now_iso(),
                        consecutive_failures=consecutive_failures,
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
                    _overseer_record_path(cur_cfg, h),
                    last_rc=rc,
                    last_cycle_at=utc_now_iso(),
                    consecutive_failures=0,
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
                *_python_module_prefix("lts_fleet.harnesses.dispatch"),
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

            env = _build_worker_env(bundle["env"])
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
                with open_atomic_append_log(log_path) as log_fh:
                    log_fh.write(
                        f"\n=== lts-fleet overseer start @ {utc_now_iso()} | slot={slot} runner={bundle['runner_harness']} interval={clamped_interval}s ===\n".encode("utf-8")
                    )
                    log_fh.flush()
                    kwargs["stdout"] = log_fh
                    kwargs["stderr"] = subprocess.STDOUT
                    proc = _popen_detached(sup_cmd, kwargs)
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

            proc_start = process_start_id(proc.pid)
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
                "started_at": utc_now_iso(),
                "interval_sec": clamped_interval,
                "log_path": str(log_path),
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
                tail = _tail_log_lines(log_path, max_lines=15)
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


if __name__ == "__main__":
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

