"""Zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) server for LeftToSolve Fleet.

Exposes the audited `lts_fleet` engine identically to Antigravity, Claude Code, Codex,
Gemini CLI, Grok Build, and any generic MCP client over:
  - Stdio transport (`run_mcp_stdio`): newline-delimited JSON-RPC 2.0 (with automatic
    tolerance for `Content-Length:` LSP-style header framing on input).
  - Optional loopback-only HTTP transport (`run_mcp_http`): `POST /mcp` and `GET /health`
    bound strictly to `127.0.0.1` / `localhost` / `::1` with Host/Origin validation,
    optional `X-LTS-Token` authentication, bounded 4 MiB request bodies, and
    `SO_EXCLUSIVEADDRUSE` on Windows.
"""
from __future__ import annotations

import contextlib
import copy
import importlib
import inspect
import io
import json
import math
import os
import re
import secrets
import signal
import socket
import socketserver
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from . import __version__
from .claims import (
    add_fleet_skip,
    block_external,
    claim_problem,
    clean_problem_id,
    clear_worker_cooldown,
    find_raced_cache,
    get_active_cooldowns,
    halt_state,
    is_paused,
    is_worker_cooling_down,
    read_lock_meta,
    release_problem,
    set_worker_cooldown,
    unblock_external,
)
from .config import (
    FleetConfig,
    atomic_write_bytes,
    is_link_or_junction,
    normalize_worker_id,
)
from .discover import next_targets
from .events import (
    ack_inbox,
    post_inbox_message,
    publish_bus_event,
    read_bus_events,
    read_inbox,
    utc_now_iso,
)
from .inliner import DEFAULT_MAX_INLINED_BYTES, inline_root_proof
from .lean_ops import compile_lean_file, stage_target
from .overseer import run_audit, run_spot_check
from .rescue import create_rescue_bundle, list_rescue_bundles
from .setup_init import _resolve_bundled_asset_root, generate_ready_prompts
from .submitter import handoff_proof, run_atomic_submit
from .systematize import (
    log_sys_fix,
    log_sys_harvest,
    log_sys_nudge,
    summarize_ledger,
)

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")
SERVER_NAME = "lefttosolve-fleet"

# JSON-RPC 2.0 / MCP standard error codes
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603
ERR_RESOURCE_NOT_FOUND = -32002

_MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap for stdio and HTTP
_MAX_HTTP_CONNECTIONS = 32
_HTTP_HANDLER_TIMEOUT_SEC = 30.0
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*\s*:")
_SAFE_PROBLEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_SAFE_PROMPT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,95}$")
_SECRET_KEY_RE = re.compile(
    r"(?:secret|token|password|passwd|api_?key|private|auth|cookie|credential|ssh_key|identity_?file|ssh_options|bearer)",
    re.I,
)
_URL_USERINFO_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/?#\"'<>]+)@(?=[^\s/?#\"'<>])"
)

# Serialize stdout/stderr redirection across threads so engine prints never leak to stdio.
_STDIO_CAPTURE_LOCK = threading.Lock()

_DOC_RESOURCES: dict[str, tuple[str, str, str]] = {
    "lts://docs/sop": (
        "FLEET_SOP.md",
        "Fleet Standard Operating Process",
        "Mandatory operating rules, time gates, and solver/overseer workflow (docs/FLEET_SOP.md).",
    ),
    "lts://docs/lean4-patterns": (
        "LEAN4_PATTERNS.md",
        "Lean 4 Kernel Speedup & Certificate Patterns",
        "Battle-tested Lean 4 proof engineering and kernel acceleration patterns (docs/LEAN4_PATTERNS.md).",
    ),
}

_RESOURCE_DEFINITIONS: tuple[dict[str, str], ...] = (
    {
        "uri": "lts://docs/sop",
        "name": "Fleet SOP",
        "description": "Mandatory operating rules, time gates, and fleet workflow (docs/FLEET_SOP.md).",
        "mimeType": "text/markdown",
    },
    {
        "uri": "lts://docs/lean4-patterns",
        "name": "Lean 4 Patterns",
        "description": "Lean 4 kernel speedup and certificate engineering patterns (docs/LEAN4_PATTERNS.md).",
        "mimeType": "text/markdown",
    },
    {
        "uri": "lts://state/hygiene-snapshot",
        "name": "Hygiene Snapshot",
        "description": "Live or cached deterministic fleet hygiene snapshot JSON.",
        "mimeType": "application/json",
    },
    {
        "uri": "lts://state/config-summary",
        "name": "Config Summary",
        "description": "Sanitized v2 fleet configuration summary (pools, backend, submission; no secrets).",
        "mimeType": "application/json",
    },
    {
        "uri": "lts://state/rescue-queue",
        "name": "Rescue Queue",
        "description": "Open partial-work rescue bundles sorted highest-value first.",
        "mimeType": "application/json",
    },
    {
        "uri": "lts://state/bus",
        "name": "Neutral Cross-Harness Bus",
        "description": "Recent neutral cross-harness coordination advisories from claims/armada_bus.jsonl.",
        "mimeType": "application/json",
    },
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token!r}")


def _json_dumps(obj: Any, *, indent: int | None = None) -> str:
    if indent is None:
        return json.dumps(obj, separators=(",", ":"), allow_nan=False)
    return json.dumps(obj, indent=indent, allow_nan=False)


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _is_valid_rpc_id(val: Any) -> bool:
    return val is None or isinstance(val, str) or (isinstance(val, int) and not isinstance(val, bool))


def _req_str(args: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    if key not in args or args[key] is None:
        raise ValueError(f"Missing required string argument '{key}'.")
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"Argument '{key}' must be a string.")
    if not allow_empty and not val.strip():
        raise ValueError(f"Argument '{key}' cannot be empty.")
    return val


def _opt_str(args: dict[str, Any], key: str, default: str = "") -> str:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"Argument '{key}' must be a string.")
    return val


def _opt_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise ValueError(f"Argument '{key}' must be a boolean.")
    return val


def _opt_int(
    args: dict[str, Any],
    key: str,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Argument '{key}' must be an integer.")
    if min_val is not None and val < min_val:
        raise ValueError(f"Argument '{key}' must be >= {min_val}.")
    if max_val is not None and val > max_val:
        raise ValueError(f"Argument '{key}' must be <= {max_val}.")
    return val


def _req_int(
    args: dict[str, Any],
    key: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    if key not in args or args[key] is None:
        raise ValueError(f"Missing required integer argument '{key}'.")
    return _opt_int(args, key, 0, min_val=min_val, max_val=max_val)


def _opt_float(
    args: dict[str, Any],
    key: str,
    default: float,
    *,
    min_val: float | None = None,
    max_val: float | None = None,
) -> float:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Argument '{key}' must be a finite number.")
    fv = float(val)
    if not math.isfinite(fv):
        raise ValueError(f"Argument '{key}' must be a finite number.")
    if min_val is not None and fv < min_val:
        raise ValueError(f"Argument '{key}' must be >= {min_val}.")
    if max_val is not None and fv > max_val:
        raise ValueError(f"Argument '{key}' must be <= {max_val}.")
    return fv


def _opt_str_list(args: dict[str, Any], key: str, *, required: bool = False, non_empty: bool = False) -> list[str]:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"Missing required array argument '{key}'.")
        return []
    val = args[key]
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ValueError(f"Argument '{key}' must be an array of strings.")
    cleaned = [x.strip() for x in val if x.strip()]
    if non_empty and not cleaned:
        raise ValueError(f"Argument '{key}' must contain at least one non-empty string.")
    return cleaned


def _validate_problem_id(raw: str) -> str:
    pid = clean_problem_id(raw)
    if (
        not pid
        or "/" in pid
        or "\\" in pid
        or ".." in pid
        or "\x00" in pid
        or pid.endswith(".")
        or not _SAFE_PROBLEM_RE.fullmatch(pid)
    ):
        raise ValueError(
            f"Invalid problem_id {raw!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]*$ with no path separators or '..'."
        )
    return pid


def _has_any_link_from(base: Path, rel: Path) -> bool:
    cur = base
    for part in rel.parts:
        cur = cur / part
        if part not in (".", "..") and is_link_or_junction(cur):
            return True
    return False


def _check_no_links_in_path(cand: Path, ws_root: Path, raw_path: str) -> None:
    """Walk every path component down to `cand` and reject symlinks/junctions inside or pointing into `ws_root`."""
    parts = cand.parts
    if not parts:
        return
    cur = Path(parts[0])
    entered_ws = False
    try:
        if cur.resolve() == ws_root:
            entered_ws = True
    except OSError:
        pass

    for part in parts[1:]:
        cur = cur / part
        if part in (".", ".."):
            continue
        is_link = is_link_or_junction(cur)
        if entered_ws:
            if is_link:
                raise ValueError(f"Symlinks/junctions are not allowed in MCP file paths: {raw_path!r}")
        else:
            if is_link:
                # Permit OS-level ancestor symlinks strictly above ws_root (e.g. /var -> /private/var),
                # but reject any symlink/junction located at/inside ws_root or pointing into ws_root.
                try:
                    link_target = cur.resolve()
                except OSError:
                    link_target = None
                if link_target is not None and link_target.is_relative_to(ws_root):
                    raise ValueError(f"Symlinks/junctions are not allowed in MCP file paths: {raw_path!r}")
                if Path(os.path.normpath(str(cur))).is_relative_to(ws_root):
                    raise ValueError(f"Symlinks/junctions are not allowed in MCP file paths: {raw_path!r}")
            else:
                try:
                    if cur.resolve() == ws_root:
                        entered_ws = True
                except OSError:
                    pass


def _resolve_workspace_path(
    cfg: FleetConfig,
    raw_path: str,
    *,
    base_dir: Path | None = None,
    worker: str = "",
    for_write: bool = False,
) -> Path:
    s = (raw_path or "").strip()
    if not s or "\x00" in s:
        raise ValueError(f"Invalid path: {raw_path!r}")
    ws_root = cfg.paths.root.resolve()
    raw_p = Path(s).expanduser()

    # Reject Windows drive-relative (C:foo) and root-relative (\foo) non-absolute paths.
    if not raw_p.is_absolute() and (raw_p.drive or raw_p.root):
        raise ValueError(f"Path escapes fleet workspace root: {raw_path!r}")

    if raw_p.is_absolute():
        cand = raw_p
    elif base_dir is not None:
        anchor = Path(base_dir).expanduser()
        if not anchor.is_absolute():
            anchor = ws_root / anchor
        cand = anchor / raw_p
    elif for_write or not worker:
        cand = ws_root / raw_p
    else:
        search_bases: list[Path] = [
            cfg.paths.worker_oma(worker),
            cfg.paths.worker_base(worker),
            ws_root,
        ]
        cand_found: Path | None = None
        for base in search_bases:
            joined = base / raw_p
            if joined.exists() or is_link_or_junction(joined) or _has_any_link_from(base, raw_p):
                cand_found = joined
                break
        cand = cand_found if cand_found is not None else (ws_root / raw_p)

    # Walk un-resolved components AND lexically-normalized components so neither `link/..`
    # nor `nonexistent/../link` can bypass symlink/junction detection.
    _check_no_links_in_path(cand, ws_root, raw_path)
    norm_cand = Path(os.path.normpath(str(cand)))
    if norm_cand != cand:
        _check_no_links_in_path(norm_cand, ws_root, raw_path)

    resolved = cand.resolve()
    if not resolved.is_relative_to(ws_root):
        raise ValueError(f"Path escapes fleet workspace root: {raw_path!r}")

    cur = ws_root
    for part in resolved.relative_to(ws_root).parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise ValueError(f"Symlinks/junctions are not allowed in MCP file paths: {raw_path!r}")

    return resolved


def _redact_url_userinfo(val: str) -> str:
    return _URL_USERINFO_RE.sub(r"\1<redacted>@", val)


def _redact_mapping(obj: Any) -> Any:
    """Recursively redact sensitive credential keys and URL userinfo before exposing config metadata."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _SECRET_KEY_RE.search(ks):
                out[ks] = "[REDACTED]" if v else ""
            else:
                out[ks] = _redact_mapping(v)
        return out
    if isinstance(obj, list):
        return [_redact_mapping(item) for item in obj]
    if isinstance(obj, str):
        return _redact_url_userinfo(obj)
    return obj


def _node_has_auth(node: dict[str, Any]) -> bool:
    for k, v in node.items():
        if not v:
            continue
        if _SECRET_KEY_RE.search(str(k)):
            return True
        if isinstance(v, str) and _URL_USERINFO_RE.search(v):
            return True
    return False


def _sanitized_config_summary(cfg: FleetConfig) -> dict[str, Any]:
    """Build a sanitized v2 configuration summary safe to expose via MCP resources."""
    data = cfg.data if isinstance(cfg.data, dict) else {}
    be = data.get("backend") if isinstance(data.get("backend"), dict) else {}
    sub = data.get("submission") if isinstance(data.get("submission"), dict) else {}
    disc = data.get("discovery") if isinstance(data.get("discovery"), dict) else {}
    hyg = data.get("hygiene") if isinstance(data.get("hygiene"), dict) else {}
    ov = data.get("overseer") if isinstance(data.get("overseer"), dict) else {}

    safe_pools: list[dict[str, Any]] = []
    for p in cfg.pools:
        if not isinstance(p, dict):
            continue
        safe_pools.append(
            {
                "name": str(p.get("name") or "default"),
                "harness": str(p.get("harness") or "generic-mcp"),
                "model": str(p.get("model") or "default"),
                "workers": int(p.get("workers") or len(p.get("worker_names", []))),
                "worker_names": list(p.get("worker_names", [])),
                "tier": str(p.get("tier") or "any"),
                "max_attempt_minutes": p.get("max_attempt_minutes", 20),
                "daily_budget_usd": p.get("daily_budget_usd", 0.0),
                "on_quota_hit": str(p.get("on_quota_hit") or "cooldown_and_shift"),
                "node_affinity": str(p.get("node_affinity") or "any"),
            }
        )

    safe_nodes: list[dict[str, Any]] = []
    raw_nodes = be.get("nodes")
    if isinstance(raw_nodes, list):
        for n in raw_nodes:
            if not isinstance(n, dict):
                continue
            safe_nodes.append(
                {
                    "id": str(n.get("id") or ""),
                    "transport": str(n.get("transport") or "local"),
                    "tags": list(n.get("tags", [])) if isinstance(n.get("tags"), list) else [],
                    "has_auth": _node_has_auth(n),
                }
            )

    raw_overseer = {
        k: v
        for k, v in ov.items()
        if k not in ("nudge_command_argv", "nudge_command_template")
    }
    if isinstance(raw_overseer.get("external_blocker"), dict):
        eb = dict(raw_overseer["external_blocker"])
        eb["probe_cmd_configured"] = bool(str(eb.pop("probe_cmd", "") or "").strip())
        raw_overseer["external_blocker"] = eb
    safe_overseer = _redact_mapping(raw_overseer)

    return {
        "schema_version": data.get("schema_version", 2),
        "version": __version__,
        "workspace_root": str(cfg.paths.root),
        "aggressiveness": cfg.aggressiveness,
        "github_handle": cfg.github_handle,
        "active_harnesses": cfg.active_harnesses(),
        "worker_count": cfg.worker_count,
        "worker_names": cfg.worker_names,
        "pools": safe_pools,
        "backend": {
            "provider": str(be.get("provider") or "local"),
            "fallback_local": bool(be.get("fallback_local", True)),
            "nodes": safe_nodes,
            "options": _redact_mapping(be.get("options") if isinstance(be.get("options"), dict) else {}),
        },
        "submission": {
            "mode": str(sub.get("mode") or "site"),
            "submitters": cfg.submitter_count,
            "submitter_names": cfg.submitter_names,
            "flush_min_files": sub.get("flush_min_files", 5),
            "flush_idle_sec": sub.get("flush_idle_sec", 90),
            "send_watchdog_sec": sub.get("send_watchdog_sec", 300),
            "oma_sandbox": str(sub.get("oma_sandbox") or "auto"),
            "fork_sync_enabled": bool(sub.get("fork_sync_enabled", True)),
            "ssh_key_configured": bool(str(sub.get("ssh_key_path") or "").strip()),
        },
        "discovery": _redact_mapping(disc),
        "hygiene": _redact_mapping(hyg),
        "overseer": safe_overseer,
        "halt_state": halt_state(cfg),
    }


def _load_hygiene_module() -> Any | None:
    try:
        return importlib.import_module(".hygiene", package=__package__)
    except ImportError:
        return None


def _call_with_supported_kwargs(fn: Callable[..., Any], *pos_args: Any, **kwargs: Any) -> Any:
    """Invoke `fn(*pos_args, ...)` filtering keyword arguments to those accepted by `fn`."""
    sig = inspect.signature(fn)
    params = sig.parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw:
        return fn(*pos_args, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in params}
    return fn(*pos_args, **filtered)


def _read_hygiene_snapshot_safe(
    cfg: FleetConfig,
    *,
    max_age_sec: float | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    """Read hygiene snapshot via `lts_fleet.hygiene` when present, else snapshot file or read-only audit fallback."""
    hygiene_mod = _load_hygiene_module()

    if hygiene_mod is not None:
        did_tick = False
        if refresh:
            for tick_name in ("run_hygiene_tick", "refresh_hygiene_snapshot", "run_once"):
                tick_fn = getattr(hygiene_mod, tick_name, None)
                if callable(tick_fn):
                    tick_snap = _call_with_supported_kwargs(tick_fn, cfg, write_snapshot=True)
                    did_tick = True
                    if isinstance(tick_snap, dict):
                        out = dict(tick_snap)
                        out.setdefault("ok", True)
                        return out
                    break

        read_fn = getattr(hygiene_mod, "read_hygiene_snapshot", None)
        if callable(read_fn):
            call_kwargs: dict[str, Any] = {}
            if max_age_sec is not None:
                call_kwargs["max_age_sec"] = max_age_sec
            if refresh and not did_tick:
                call_kwargs["refresh"] = True
                call_kwargs["refresh_if_stale"] = True
            snap = _call_with_supported_kwargs(read_fn, cfg, **call_kwargs)
            if isinstance(snap, dict):
                out = dict(snap)
                out.setdefault("ok", True)
                return out

    # Fallback 1: cached claims/hygiene_snapshot.json when fresh and not explicitly refreshing
    snap_file = cfg.paths.hygiene_snapshot_file
    if not refresh and not is_link_or_junction(snap_file) and snap_file.is_file():
        try:
            parsed = json.loads(
                snap_file.read_text(encoding="utf-8"),
                parse_constant=_reject_json_constant,
            )
            if isinstance(parsed, dict):
                ts_raw = parsed.get("ts_epoch")
                ts_ep = (
                    float(ts_raw)
                    if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool) and math.isfinite(float(ts_raw))
                    else snap_file.stat().st_mtime
                )
                age_sec = max(0.0, time.time() - ts_ep)
                if max_age_sec is None or age_sec <= max_age_sec:
                    out = dict(parsed)
                    out.setdefault("ok", True)
                    out.setdefault("source", "snapshot_file")
                    out["age_sec"] = round(age_sec, 1)
                    return out
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    # Fallback 2: live read-only telemetry audit snapshot
    audit = run_audit(cfg, read_only=True)
    return {
        "ok": True,
        "ts": utc_now_iso(),
        "ts_epoch": round(time.time(), 2),
        "source": "live_audit_fallback",
        "halt_state": halt_state(cfg),
        "cooldowns": get_active_cooldowns(cfg),
        "systematization": summarize_ledger(cfg),
        "open_rescues": len(list_rescue_bundles(cfg, include_claimed=False)),
        "audit": audit,
    }


def _read_doc_resource(cfg: FleetConfig, filename: str) -> str | None:
    candidates: list[Path] = [cfg.paths.root / "docs" / filename]
    bundled = _resolve_bundled_asset_root()
    if bundled is not None:
        candidates.append(bundled / "docs" / filename)
    for cand in candidates:
        if is_link_or_junction(cand) or not cand.is_file():
            continue
        try:
            return cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return None


def _build_tool_definitions() -> list[dict[str, Any]]:
    """Return complete JSON Schema tool definitions for all 23 typed MCP tools."""
    return [
        # --- Solver Tools (12) ---
        {
            "name": "fleet_next_targets",
            "description": (
                "Return uncontested, sharded next targets for a solver worker from the pre-refreshed "
                "tree, root, or rescue queues."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID (e.g. 'a', 'b', or 'solver-a')."},
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Maximum number of targets to return (default 10).",
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["tree", "root", "all", "rescue"],
                        "description": "Target queue kind: 'tree', 'root', 'all', or 'rescue' (default 'tree').",
                    },
                    "tier": {"type": "string", "description": "Optional tier filter (default 'all')."},
                    "unsharded": {
                        "type": "boolean",
                        "description": "If true, ignore deterministic worker sharding (default false).",
                    },
                    "live_pending_check": {
                        "type": "boolean",
                        "description": "If true, check live /api/pending race status (default true).",
                    },
                },
                "required": ["worker"],
            },
        },
        {
            "name": "fleet_claim",
            "description": (
                "Atomically acquire a workspace-wide claim lock for a problem before investing >60s of work, "
                "enforcing pause/external-blocker flags, skip lists, depth/tier gates, sibling dedup, and race checks."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "problem_id": {"type": "string", "description": "Target problem or reduction step ID."},
                    "ttl_minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1440,
                        "description": "Optional advisory claim TTL in minutes.",
                    },
                    "ignore_race": {
                        "type": "boolean",
                        "description": "If true, skip remote race lookup (default false).",
                    },
                    "allow_overlap": {
                        "type": "boolean",
                        "description": "Allow holding up to 2 simultaneous claims (default false).",
                    },
                    "allow_tier3": {
                        "type": "boolean",
                        "description": "Override famous-open / non-math filter (default false).",
                    },
                    "allow_deep": {
                        "type": "boolean",
                        "description": "Override depth >= block_depth_gte gate (default false).",
                    },
                    "force_skip": {
                        "type": "boolean",
                        "description": "Override claims/skip_targets.jsonl block (default false).",
                    },
                },
                "required": ["worker", "problem_id"],
            },
        },
        {
            "name": "fleet_stage",
            "description": (
                "Stage upstream prerequisites, hydrate any open rescue bundle, fetch agent brief, scaffold "
                "proof skeleton, build prerequisite .olean files, and optionally request a desk lease."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "problem_id": {"type": "string", "description": "Target problem or reduction step ID."},
                    "lease": {
                        "type": "boolean",
                        "description": "Attempt to acquire an advisory server desk lease (default false).",
                    },
                    "ignore_race": {
                        "type": "boolean",
                        "description": "Skip local raced-cache pre-check before staging (default false).",
                    },
                    "compile_oleans": {
                        "type": "boolean",
                        "description": "Compile missing prerequisite .olean files (default true).",
                    },
                    "fetch_brief": {
                        "type": "boolean",
                        "description": "Fetch remote agent.txt brief and generate starter skeleton (default true).",
                    },
                },
                "required": ["worker", "problem_id"],
            },
        },
        {
            "name": "fleet_compile",
            "description": (
                "Run upstream tools/lint.py (on production files), mid-flight race checks, and resource-gated "
                "Lean 4 compilation through the configured ComputeBackend."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "file_path": {
                        "type": "string",
                        "description": "Path to the .lean file (absolute or relative to worker/workspace).",
                    },
                    "max_heartbeats": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional Lean maxHeartbeats override (0 uses default).",
                    },
                    "timeout_sec": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 7200,
                        "description": "Optional per-compile timeout in seconds.",
                    },
                    "ignore_race": {
                        "type": "boolean",
                        "description": "Skip mid-flight race check (default false).",
                    },
                    "skip_lint": {
                        "type": "boolean",
                        "description": "Skip lint on non-production scratch files (ignored on production files).",
                    },
                },
                "required": ["worker", "file_path"],
            },
        },
        {
            "name": "fleet_inline",
            "description": (
                "Deterministically inline verified helper proofs H1..Hk and a root reduction/combining file "
                "into one standalone <=480 KiB proof file, rejecting soundness/namespace collisions."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root_id": {"type": "string", "description": "Root problem ID."},
                    "root_reduction_path": {
                        "type": "string",
                        "description": "Path to the root reduction or combining .lean file.",
                    },
                    "helper_proof_paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Ordered list of verified helper proof .lean file paths.",
                    },
                    "out_path": {
                        "type": "string",
                        "description": "Optional destination path to write the assembled proof atomically.",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": f"Maximum output size in UTF-8 bytes (default {DEFAULT_MAX_INLINED_BYTES}).",
                    },
                    "required_import": {
                        "type": "string",
                        "description": "Optional required import pinned to line 1 (e.g. 'OMAStatements.S_foo').",
                    },
                },
                "required": ["root_id", "root_reduction_path", "helper_proof_paths"],
            },
        },
        {
            "name": "fleet_handoff",
            "description": (
                "Run fast lint & dedup checks and hand off a completed proof non-blockingly (<1s) to the "
                "background submitter daemon, releasing the local claim lock."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "problem_id": {"type": "string", "description": "Completed problem ID."},
                    "proof_path": {
                        "type": "string",
                        "description": "Optional source proof .lean path to stage into the worker's proofs/ directory.",
                    },
                    "allow_shorter": {
                        "type": "boolean",
                        "description": "Allow handing off a shorter replacement for an already-merged proof.",
                    },
                },
                "required": ["worker", "problem_id"],
            },
        },
        {
            "name": "fleet_atomic_submit",
            "description": (
                "Verify side-effect-free (verify_only=true) or atomically queue an ordered multi-file "
                "reduction + helper leaves bundle to the background submitter daemon."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "items": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "Ordered list of reduction and leaf problem IDs (parent before children).",
                    },
                    "verify_only": {
                        "type": "boolean",
                        "description": "If true, run side-effect-free verification only without queuing (default false).",
                    },
                },
                "required": ["worker", "items"],
            },
        },
        {
            "name": "fleet_release",
            "description": (
                "Release a worker's active claim lock, optionally saving partial Lean progress into the "
                "rescue queue (rescue=true) or logging a concrete mathematical skip reason."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "problem_id": {"type": "string", "description": "Claimed problem ID to release."},
                    "reason": {
                        "type": "string",
                        "description": "Optional blocker or skip reason (ignored for skip list when rescue=true).",
                    },
                    "rescue": {
                        "type": "boolean",
                        "description": "If true, store partial Lean progress into claims/rescue/ before releasing.",
                    },
                    "proof_path": {
                        "type": "string",
                        "description": "Optional path to partial .lean proof when rescue=true.",
                    },
                    "diagnostics": {
                        "type": "string",
                        "description": "Optional compiler diagnostics snippet for rescue metadata.",
                    },
                    "attempted_notes": {
                        "type": "string",
                        "description": "Optional concise summary of attempted proof strategies for rescue handoff.",
                    },
                    "allow_transient": {
                        "type": "boolean",
                        "description": "Allow recording a transient failure pattern into skip_targets.jsonl.",
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Force lock release or rescue deposit even when insufficient_progress.",
                    },
                },
                "required": ["worker", "problem_id"],
            },
        },
        {
            "name": "fleet_inbox_read",
            "description": "Read messages from a worker's neutral Maildir inbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "unread_only": {
                        "type": "boolean",
                        "description": "Return only unacknowledged messages (default true).",
                    },
                },
                "required": ["worker"],
            },
        },
        {
            "name": "fleet_inbox_ack",
            "description": "Acknowledge unread messages in a worker's neutral Maildir inbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Solver worker ID."},
                    "message_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of message IDs to acknowledge (omitting acknowledges all unread).",
                    },
                },
                "required": ["worker"],
            },
        },
        {
            "name": "fleet_worker_cooldown",
            "description": (
                "Set, clear, or inspect neutral quota cooldown records for a worker or pool, "
                "optionally releasing active claim locks when entering cooldown."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Worker ID (mutually exclusive with pool for 'set')."},
                    "pool": {"type": "string", "description": "Pool name (mutually exclusive with worker for 'set')."},
                    "action": {
                        "type": "string",
                        "enum": ["set", "clear", "status"],
                        "description": "Cooldown operation: 'set', 'clear', or 'status'.",
                    },
                    "seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 604800,
                        "description": "Cooldown duration in seconds for action='set' (default 3600).",
                    },
                    "until_utc": {
                        "type": "string",
                        "description": "Optional ISO-8601 UTC timestamp overriding 'seconds' for action='set'.",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Cooldown reason for action='set' (default 'quota').",
                    },
                    "release_locks": {
                        "type": "boolean",
                        "description": "Release affected active claim locks when action='set' (default true).",
                    },
                    "prune_expired": {
                        "type": "boolean",
                        "description": "Prune expired cooldown files during action='status' (default false).",
                    },
                },
                "required": ["action"],
            },
        },
        {
            "name": "fleet_rescue_list",
            "description": "List stored partial-work rescue bundles sorted highest-value first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_claimed": {
                        "type": "boolean",
                        "description": "Include already-claimed rescue bundles (default false).",
                    },
                    "include_closed": {
                        "type": "boolean",
                        "description": "Include solved/abandoned rescue bundles (default false).",
                    },
                },
            },
        },
        # --- Harness-Local Overseer & Neutral Bus Tools (11) ---
        {
            "name": "fleet_hygiene_snapshot",
            "description": (
                "Read the deterministic fleet hygiene snapshot (or refresh it on demand) for rapid "
                "overseer situational awareness."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "max_age_sec": {
                        "type": "number",
                        "minimum": 0,
                        "description": "Optional maximum snapshot age in seconds before falling back/refreshing.",
                    },
                    "refresh": {
                        "type": "boolean",
                        "description": "If true, force a fresh hygiene tick / live audit snapshot (default false).",
                    },
                },
            },
        },
        {
            "name": "fleet_overseer_spot_check",
            "description": (
                "Independently inspect actual recent .lean files on disk across workers for sorry, "
                "axiom, native_decide, size cap, and upstream lint issues."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {
                        "type": "string",
                        "description": "Optional single worker ID to spot-check (default all configured workers).",
                    },
                    "recent_minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10080,
                        "description": "Lookback window in minutes for modified .lean files (default 45).",
                    },
                },
            },
        },
        {
            "name": "fleet_overseer_post_advisory",
            "description": (
                "Write a surgical, evidence-backed advisory strictly to a worker's neutral Maildir inbox "
                "(never reaching across provider walls)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Target worker ID."},
                    "message": {"type": "string", "description": "Evidence-backed advisory text and concrete next action."},
                    "severity": {
                        "type": "string",
                        "enum": ["info", "warn", "urgent"],
                        "description": "Advisory severity level (default 'info').",
                    },
                },
                "required": ["worker", "message"],
            },
        },
        {
            "name": "fleet_sys_nudge",
            "description": (
                "Record a Rung 1 one-off operational nudge against a failure category in the "
                "Rule-of-Two systematization ledger."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": {"type": "string", "description": "Normalized failure/friction category key."},
                    "worker": {"type": "string", "description": "Worker ID that received the nudge."},
                    "summary": {"type": "string", "description": "Concise description of the recurring friction."},
                },
                "required": ["category", "worker", "summary"],
            },
        },
        {
            "name": "fleet_sys_fix",
            "description": (
                "Record a Rung 2/3/4 systematization fix closing a failure category (Rung 3/4 requires "
                "non-empty smoke_test verification evidence)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": {"type": "string", "description": "Failure category key being closed."},
                    "rung": {
                        "type": "integer",
                        "enum": [2, 3, 4],
                        "description": "Systematization ladder rung: 2 (SOP), 3 (mechanical gate), or 4 (by construction).",
                    },
                    "files": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Modified file paths implementing the fix.",
                    },
                    "smoke_test": {
                        "type": "string",
                        "description": "Smoke-test command and verified result (required for Rung 3/4).",
                    },
                    "kind": {
                        "type": "string",
                        "description": "Fix kind, e.g. 'guardrail', 'cache_fix', 'skip_fix', 'filter_fix'.",
                    },
                    "purged_poisoned_state": {
                        "type": "boolean",
                        "description": "Whether stale/poisoned caches or skip entries were cleaned up.",
                    },
                    "propagated": {
                        "type": "boolean",
                        "description": "Whether the fix/rule was propagated to SOPs/workers.",
                    },
                    "summary": {"type": "string", "description": "Optional summary of the systematization fix."},
                },
                "required": ["category", "rung", "files", "smoke_test"],
            },
        },
        {
            "name": "fleet_sys_harvest",
            "description": (
                "Record a harvested top-worker proof technique or tooling breakthrough codified at Rung 2/3/4."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_worker": {"type": "string", "description": "Worker ID whose breakthrough was harvested."},
                    "pattern": {"type": "string", "description": "Name or short label of the harvested pattern."},
                    "rung": {
                        "type": "integer",
                        "enum": [2, 3, 4],
                        "description": "Systematization ladder rung (2, 3, or 4).",
                    },
                    "files": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Files updated to codify and propagate the pattern.",
                    },
                    "smoke_test": {
                        "type": "string",
                        "description": "Smoke-test verification evidence (required for Rung 3/4).",
                    },
                    "propagated": {
                        "type": "boolean",
                        "description": "Whether sibling workers/prompts received the harvested pattern.",
                    },
                    "impact_solves_per_hr": {
                        "type": "string",
                        "description": "Observed or estimated impact on verified solves/hour.",
                    },
                    "summary": {"type": "string", "description": "Optional summary of the harvested pattern."},
                },
                "required": ["source_worker", "pattern", "rung", "files"],
            },
        },
        {
            "name": "fleet_sys_status",
            "description": (
                "Summarize the systematization ledger: open Rule-of-Two repeat offenders, incomplete Rung 3/4 "
                "fixes, rung totals, and recent harvests."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
            },
        },
        {
            "name": "fleet_block_external",
            "description": (
                "Atomically write a 1-line claims/BLOCKED_EXTERNAL.flag to halt new claims cleanly on a "
                "verified owner-only external infrastructure or quota blocker."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string", "description": "Concise 1-line summary of the external blocker."},
                    "worker": {"type": "string", "description": "Optional reporting worker/actor ID (default 'fleet')."},
                },
                "required": ["reason"],
            },
        },
        {
            "name": "fleet_unblock_external",
            "description": "Remove claims/BLOCKED_EXTERNAL.flag once the verified external blocker clears.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "worker": {"type": "string", "description": "Optional reporting worker/actor ID (default 'fleet')."},
                },
            },
        },
        {
            "name": "fleet_bus_read",
            "description": "Read recent neutral cross-harness coordination events from claims/armada_bus.jsonl.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since_epoch": {
                        "type": "number",
                        "minimum": 0,
                        "description": "Only return events strictly newer than this Unix epoch timestamp.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "description": "Maximum number of most-recent events to return (default 50).",
                    },
                    "event_types": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of event_type strings to filter by.",
                    },
                },
            },
        },
        {
            "name": "fleet_bus_publish",
            "description": (
                "Publish a neutral cross-harness coordination advisory to claims/armada_bus.jsonl "
                "(e.g. structural obstruction, rescue notice, pool shift, or harvest announcement)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_harness": {
                        "type": "string",
                        "description": "Originating harness name (e.g. 'antigravity', 'claude-code', 'codex').",
                    },
                    "event_type": {
                        "type": "string",
                        "description": "Uppercase event category (e.g. 'STRUCTURAL_OBSTRUCTION', 'HARVEST', 'ADVISORY').",
                    },
                    "summary": {"type": "string", "description": "Concise human- and machine-readable advisory summary."},
                    "payload": {
                        "type": "object",
                        "description": "Optional structured JSON metadata payload.",
                    },
                },
                "required": ["source_harness", "event_type", "summary"],
            },
        },
    ]


class FleetMcpDispatcher:
    """Stateless JSON-RPC 2.0 MCP request dispatcher backed directly by `lts_fleet` engine modules."""

    def __init__(self, cfg: FleetConfig, *, capture_stdio: bool = True):
        self.cfg = cfg
        self.capture_stdio = bool(capture_stdio)
        self._cfg_lock = threading.Lock()
        self._initialized = False
        self._tool_defs = _build_tool_definitions()
        self._tool_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "fleet_next_targets": self._tool_next_targets,
            "fleet_claim": self._tool_claim,
            "fleet_stage": self._tool_stage,
            "fleet_compile": self._tool_compile,
            "fleet_inline": self._tool_inline,
            "fleet_handoff": self._tool_handoff,
            "fleet_atomic_submit": self._tool_atomic_submit,
            "fleet_release": self._tool_release,
            "fleet_inbox_read": self._tool_inbox_read,
            "fleet_inbox_ack": self._tool_inbox_ack,
            "fleet_worker_cooldown": self._tool_worker_cooldown,
            "fleet_rescue_list": self._tool_rescue_list,
            "fleet_hygiene_snapshot": self._tool_hygiene_snapshot,
            "fleet_overseer_spot_check": self._tool_overseer_spot_check,
            "fleet_overseer_post_advisory": self._tool_overseer_post_advisory,
            "fleet_sys_nudge": self._tool_sys_nudge,
            "fleet_sys_fix": self._tool_sys_fix,
            "fleet_sys_harvest": self._tool_sys_harvest,
            "fleet_sys_status": self._tool_sys_status,
            "fleet_block_external": self._tool_block_external,
            "fleet_unblock_external": self._tool_unblock_external,
            "fleet_bus_read": self._tool_bus_read,
            "fleet_bus_publish": self._tool_bus_publish,
        }

    def _reload_cfg(self) -> None:
        reload_fn = getattr(self.cfg, "reload_if_changed", None)
        if not callable(reload_fn):
            return
        with self._cfg_lock:
            try:
                reload_fn()
            except Exception:
                pass

    def _snapshot_cfg(self) -> FleetConfig:
        """Return an isolated FleetConfig copy so per-call overrides never mutate shared `self.cfg.data`."""
        with self._cfg_lock:
            data_copy = copy.deepcopy(self.cfg.data)
            cfg_path = self.cfg.config_path
        return FleetConfig(data_copy, cfg_path)

    @contextlib.contextmanager
    def _maybe_capture_stdio(self) -> Any:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        if self.capture_stdio:
            with _STDIO_CAPTURE_LOCK:
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    yield out_buf, err_buf
        else:
            yield out_buf, err_buf

    def tool_definitions(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._tool_defs)

    def prompt_definitions(self) -> list[dict[str, Any]]:
        self._reload_cfg()
        prompts: list[dict[str, Any]] = [
            {
                "name": "overseer",
                "description": (
                    f"Built-in Active Fleet Overseer prompt (workers: {', '.join(self.cfg.worker_names)})."
                ),
                "arguments": [],
            }
        ]
        for harness in self.cfg.active_harnesses():
            prompts.append(
                {
                    "name": f"overseer-{harness}",
                    "description": f"Harness-local Active Overseer prompt for '{harness}' (provider-isolated).",
                    "arguments": [],
                }
            )
        for w in self.cfg.worker_names:
            pool = self.cfg.worker_pool(w) or {}
            pool_name = str(pool.get("name") or "default")
            harness = str(pool.get("harness") or self.cfg.worker_harness(w))
            tier = str(pool.get("tier") or self.cfg.worker_tier(w))
            prompts.append(
                {
                    "name": f"solver-{w}",
                    "description": f"Solver prompt for worker '{w}' (pool '{pool_name}', harness '{harness}', tier '{tier}').",
                    "arguments": [],
                }
            )
        return prompts

    def resource_definitions(self) -> list[dict[str, Any]]:
        return [dict(item) for item in _RESOURCE_DEFINITIONS]

    def handle_payload(self, payload: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Handle a parsed JSON-RPC 2.0 single request object or batch array."""
        if isinstance(payload, list):
            if not payload:
                return _rpc_error(None, ERR_INVALID_REQUEST, "Invalid Request: empty JSON-RPC batch.")
            responses: list[dict[str, Any]] = []
            for item in payload:
                resp = self.handle_request(item) if isinstance(item, dict) else _rpc_error(
                    None, ERR_INVALID_REQUEST, "Invalid Request: batch element must be a JSON object."
                )
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None
        if not isinstance(payload, dict):
            return _rpc_error(None, ERR_INVALID_REQUEST, "Invalid Request: expected JSON object.")
        return self.handle_request(payload)

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Dispatch one JSON-RPC 2.0 request dict; return `None` for notifications."""
        if not isinstance(req, dict):
            return _rpc_error(None, ERR_INVALID_REQUEST, "Invalid Request: expected JSON object.")

        has_id = "id" in req
        req_id = req.get("id")
        if has_id and not _is_valid_rpc_id(req_id):
            return _rpc_error(None, ERR_INVALID_REQUEST, "Invalid Request: 'id' must be string, integer, or null.")

        if req.get("jsonrpc") != "2.0":
            return _rpc_error(req_id if has_id else None, ERR_INVALID_REQUEST, "Invalid Request: jsonrpc must be '2.0'.")

        method = req.get("method")
        if not isinstance(method, str) or not method.strip():
            return _rpc_error(req_id if has_id else None, ERR_INVALID_REQUEST, "Invalid Request: missing string 'method'.")

        params = req.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if not has_id:
                return None
            return _rpc_error(req_id, ERR_INVALID_PARAMS, "Invalid params: expected JSON object.")

        if method == "notifications/initialized":
            self._initialized = True
            return None

        # Any JSON-RPC notification (no "id" key) returns None per JSON-RPC 2.0.
        if not has_id:
            return None

        try:
            if method == "initialize":
                return _rpc_result(req_id, self._handle_initialize(params))
            if method == "ping":
                return _rpc_result(req_id, {})
            if method == "tools/list":
                return _rpc_result(req_id, {"tools": self.tool_definitions()})
            if method == "tools/call":
                return self._handle_tools_call(req_id, params)
            if method == "prompts/list":
                return _rpc_result(req_id, {"prompts": self.prompt_definitions()})
            if method == "prompts/get":
                return self._handle_prompts_get(req_id, params)
            if method == "resources/list":
                return _rpc_result(req_id, {"resources": self.resource_definitions()})
            if method == "resources/read":
                return self._handle_resources_read(req_id, params)
            return _rpc_error(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}")
        except Exception as exc:
            return _rpc_error(req_id, ERR_INTERNAL, f"Internal error: {exc}")

    # ---------- Core MCP methods ----------

    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        client_ver = params.get("protocolVersion")
        negotiated = (
            client_ver
            if isinstance(client_ver, str) and client_ver in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return {
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {},
                "prompts": {},
                "resources": {},
            },
            "serverInfo": {
                "name": SERVER_NAME,
                "version": __version__,
            },
        }

    def _handle_tools_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return _rpc_error(req_id, ERR_INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string.")
        handler = self._tool_handlers.get(tool_name)
        if handler is None:
            return _rpc_error(req_id, ERR_INVALID_PARAMS, f"Unknown tool: {tool_name}")

        raw_args = params.get("arguments")
        if raw_args is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            arguments = raw_args
        else:
            return _rpc_error(req_id, ERR_INVALID_PARAMS, "Invalid params: 'arguments' must be a JSON object.")

        self._reload_cfg()
        is_error = False
        result: dict[str, Any]

        with self._maybe_capture_stdio() as (out_buf, err_buf):
            try:
                result = handler(arguments)
                is_error = not bool(result.get("ok", True))
            except (ValueError, TypeError, KeyError, OSError, FileNotFoundError) as exc:
                result = {"ok": False, "error": str(exc)}
                is_error = True
            except Exception as exc:
                result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                is_error = True

        captured_out = out_buf.getvalue().strip()
        captured_err = err_buf.getvalue().strip()
        if captured_out and "output" not in result and "stdout" not in result:
            result["stdout"] = captured_out
        if captured_err and "stderr" not in result:
            result["stderr"] = captured_err

        return _rpc_result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": _json_dumps(result),
                    }
                ],
                "isError": bool(is_error),
            },
        )

    def _fallback_prompt_text(self, name: str) -> str:
        workers = ", ".join(self.cfg.worker_names)
        harnesses = ", ".join(self.cfg.active_harnesses())
        if name == "overseer":
            return (
                "# LeftToSolve Fleet Overseer Prompt\n\n"
                f"> Workspace: `{self.cfg.paths.root}` | Workers: `{workers}` | "
                f"Harnesses: `{harnesses}` | Mode: `{self.cfg.aggressiveness}`\n\n"
                "Operate as the Built-In Active Fleet Overseer using attached `lts-fleet` MCP tools "
                "(`fleet_hygiene_snapshot`, `fleet_overseer_spot_check`, `fleet_overseer_post_advisory`, "
                "`fleet_sys_status`, `fleet_sys_nudge`, `fleet_sys_fix`, `fleet_sys_harvest`, `fleet_bus_read`, "
                "`fleet_bus_publish`).\n"
            )
        if name.startswith("overseer-"):
            harness = name[len("overseer-") :]
            h_workers = [
                w
                for p in self.cfg.pools
                if str(p.get("harness") or "").strip().lower() == harness
                for w in p.get("worker_names", [])
            ]
            return (
                f"# LeftToSolve Fleet Harness Overseer (`{harness}`)\n\n"
                f"> Workspace: `{self.cfg.paths.root}` | Harness: `{harness}` | "
                f"Owned Workers: `{', '.join(h_workers)}` | Mode: `{self.cfg.aggressiveness}`\n\n"
                f"Operate strictly inside the `{harness}` provider boundary. Direct advisories apply only to "
                f"`{harness}` workers via neutral Maildir (`fleet_overseer_post_advisory`); coordinate across "
                "harnesses exclusively through `fleet_bus_publish` / `fleet_bus_read` and shared `claims/` state.\n"
            )
        worker_id = name[len("solver-") :]
        pool = self.cfg.worker_pool(worker_id) or {}
        return (
            f"# LeftToSolve Solver Agent Prompt (`{worker_id}`)\n\n"
            f"> Worker: `{worker_id}` | Pool: `{pool.get('name', 'default')}` | "
            f"Harness: `{pool.get('harness', self.cfg.worker_harness(worker_id))}` | "
            f"Model: `{pool.get('model', 'default')}` | Tier: `{pool.get('tier', self.cfg.worker_tier(worker_id))}` | "
            f"Max attempt: `{pool.get('max_attempt_minutes', 20)}m` | Workspace: `{self.cfg.paths.root}`\n\n"
            "Use attached `lts-fleet` MCP tools (`fleet_inbox_read`, `fleet_next_targets`, `fleet_claim`, "
            "`fleet_stage`, `fleet_compile`, `fleet_inline`, `fleet_handoff`, `fleet_atomic_submit`, "
            "`fleet_release`) and respect pause/external-blocker flags.\n"
        )

    def _render_prompt_in_memory(self, name: str) -> str:
        # 1. Read pre-generated prompts/ready/<name>.md if present and safe.
        ready_path = self.cfg.paths.ready_prompts_dir / f"{name}.md"
        if not is_link_or_junction(ready_path) and ready_path.is_file():
            try:
                return ready_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

        # 2. Lazily hydrate via canonical generate_ready_prompts into an ephemeral temp dir.
        try:
            with tempfile.TemporaryDirectory(prefix="lts_mcp_prompt_") as tmp_dir:
                with self._maybe_capture_stdio():
                    generate_ready_prompts(self.cfg, out_dir=Path(tmp_dir))
                gen_file = Path(tmp_dir) / f"{name}.md"
                if gen_file.is_file():
                    return gen_file.read_text(encoding="utf-8", errors="replace")
        except Exception:
            pass

        # 3. Deterministic inline hydrated fallback.
        return self._fallback_prompt_text(name)

    def _handle_prompts_get(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name.strip():
            return _rpc_error(req_id, ERR_INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string.")
        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return _rpc_error(req_id, ERR_INVALID_PARAMS, "Invalid params: 'arguments' must be an object.")

        clean_name = name.strip()
        if (
            "/" in clean_name
            or "\\" in clean_name
            or ".." in clean_name
            or not _SAFE_PROMPT_NAME_RE.fullmatch(clean_name)
        ):
            return _rpc_error(req_id, ERR_INVALID_PARAMS, f"Invalid prompt name: {name!r}")

        prompts_by_name = {p["name"]: p for p in self.prompt_definitions()}
        meta = prompts_by_name.get(clean_name)
        if meta is None:
            return _rpc_error(req_id, ERR_INVALID_PARAMS, f"Unknown prompt: {clean_name}")

        prompt_text = self._render_prompt_in_memory(clean_name)
        return _rpc_result(
            req_id,
            {
                "description": meta["description"],
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": prompt_text,
                        },
                    }
                ],
            },
        )

    def _handle_resources_read(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            return _rpc_error(req_id, ERR_INVALID_PARAMS, "Invalid params: 'uri' must be a non-empty string.")
        clean_uri = uri.strip()
        self._reload_cfg()

        with self._maybe_capture_stdio():
            if clean_uri in _DOC_RESOURCES:
                fname, _, _ = _DOC_RESOURCES[clean_uri]
                text = _read_doc_resource(self.cfg, fname)
                if text is None:
                    return _rpc_error(req_id, ERR_RESOURCE_NOT_FOUND, f"Document not found for {clean_uri}: docs/{fname}")
                mime = "text/markdown"
            elif clean_uri == "lts://state/hygiene-snapshot":
                snap = _read_hygiene_snapshot_safe(self.cfg, refresh=False)
                text = _json_dumps(snap, indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/config-summary":
                text = _json_dumps(_sanitized_config_summary(self._snapshot_cfg()), indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/rescue-queue":
                bundles = list_rescue_bundles(self.cfg, include_claimed=False)
                payload = {"ts": utc_now_iso(), "count": len(bundles), "bundles": bundles}
                text = _json_dumps(payload, indent=2)
                mime = "application/json"
            elif clean_uri == "lts://state/bus":
                events = read_bus_events(self.cfg, limit=50)
                payload = {"ts": utc_now_iso(), "count": len(events), "events": events}
                text = _json_dumps(payload, indent=2)
                mime = "application/json"
            else:
                return _rpc_error(req_id, ERR_RESOURCE_NOT_FOUND, f"Unknown resource URI: {clean_uri}")

        return _rpc_result(
            req_id,
            {
                "contents": [
                    {
                        "uri": clean_uri,
                        "mimeType": mime,
                        "text": text,
                    }
                ]
            },
        )

    # ---------- Solver Tool Implementations (12) ----------

    def _tool_next_targets(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        limit = _opt_int(args, "limit", 10, min_val=1, max_val=100)
        kind = _opt_str(args, "kind", "tree").strip().lower() or "tree"
        if kind not in ("tree", "root", "all", "rescue"):
            raise ValueError(f"Invalid kind {kind!r}: expected 'tree', 'root', 'all', or 'rescue'.")
        tier = _opt_str(args, "tier", "all").strip() or "all"
        unsharded = _opt_bool(args, "unsharded", False)
        live_pending_check = _opt_bool(args, "live_pending_check", True)

        pause_msg = is_paused(self.cfg)
        if pause_msg:
            return {
                "ok": True,
                "worker": w,
                "kind": kind,
                "paused": True,
                "pause_reason": pause_msg,
                "count": 0,
                "targets": [],
            }

        if kind == "rescue":
            bundles = list_rescue_bundles(self.cfg, include_claimed=False)[:limit]
            targets = [
                {
                    "target": b.get("problem_id", ""),
                    "tier": "RESCUE",
                    "source_worker": b.get("source_worker", ""),
                    "source_pool": b.get("source_pool", ""),
                    "proven_helpers": (b.get("analysis") or {}).get("proven_helper_count", 0),
                    "sorry_count": (b.get("analysis") or {}).get("sorry_count", 0),
                    "reason": b.get("reason", ""),
                }
                for b in bundles
            ]
        elif kind == "all":
            roots = _call_with_supported_kwargs(
                next_targets,
                self.cfg,
                worker=w,
                mode="root",
                tier=tier,
                top=limit,
                live_pending_check=live_pending_check,
                unsharded=unsharded,
            )
            trees = _call_with_supported_kwargs(
                next_targets,
                self.cfg,
                worker=w,
                mode="tree",
                tier=tier,
                top=limit,
                live_pending_check=live_pending_check,
                unsharded=unsharded,
            )
            seen: set[str] = set()
            targets = []
            for item in [*roots, *trees]:
                tid = str(item.get("target") or "")
                if tid and tid not in seen:
                    seen.add(tid)
                    targets.append(item)
                if len(targets) >= limit:
                    break
        else:
            targets = _call_with_supported_kwargs(
                next_targets,
                self.cfg,
                worker=w,
                mode=kind,
                tier=tier,
                top=limit,
                live_pending_check=live_pending_check,
                unsharded=unsharded,
            )

        return {
            "ok": True,
            "worker": w,
            "kind": kind,
            "paused": False,
            "count": len(targets),
            "targets": targets,
        }

    def _tool_claim(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        ttl_minutes = _opt_int(args, "ttl_minutes", 0, min_val=1, max_val=1440) if args.get("ttl_minutes") is not None else None
        ignore_race = _opt_bool(args, "ignore_race", False)
        allow_overlap = _opt_bool(args, "allow_overlap", False)
        allow_tier3 = _opt_bool(args, "allow_tier3", False)
        allow_deep = _opt_bool(args, "allow_deep", False)
        force_skip = _opt_bool(args, "force_skip", False)

        call_kwargs: dict[str, Any] = {
            "allow_overlap": allow_overlap,
            "allow_tier3": allow_tier3,
            "allow_deep": allow_deep,
            "force_skip": force_skip,
            "skip_remote_check": ignore_race,
        }
        if ttl_minutes is not None:
            call_kwargs["ttl_minutes"] = ttl_minutes

        res = _call_with_supported_kwargs(claim_problem, self.cfg, w, pid, **call_kwargs)
        out: dict[str, Any] = {
            "ok": bool(res.ok),
            "exit_code": int(res.exit_code),
            "message": str(res.message),
            "worker": w,
            "problem_id": pid,
            "lock_path": str(res.lock_path) if res.lock_path else "",
        }
        if ttl_minutes is not None:
            out["ttl_minutes"] = ttl_minutes
        return out

    def _tool_stage(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        lease = _opt_bool(args, "lease", False)
        ignore_race = _opt_bool(args, "ignore_race", False)
        compile_oleans = _opt_bool(args, "compile_oleans", True)
        fetch_brief = _opt_bool(args, "fetch_brief", True)

        if not ignore_race:
            cached = find_raced_cache(self.cfg, pid)
            if cached:
                return {
                    "ok": False,
                    "exit_code": 4,
                    "worker": w,
                    "problem_id": pid,
                    "error": f"RACED (cached): {pid} — {cached}",
                }

        rc = int(
            _call_with_supported_kwargs(
                stage_target,
                self.cfg,
                w,
                pid,
                compile_oleans=compile_oleans,
                fetch_brief=fetch_brief,
                acquire_lease=lease,
                ignore_race=ignore_race,
            )
        )
        return {
            "ok": rc == 0,
            "exit_code": rc,
            "worker": w,
            "problem_id": pid,
            "lease": lease,
        }

    def _tool_compile(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        file_path_raw = _req_str(args, "file_path").strip()
        if "\x00" in file_path_raw:
            raise ValueError("Invalid file_path containing NUL byte.")
        max_heartbeats = _opt_int(args, "max_heartbeats", 0, min_val=0)
        timeout_sec = (
            _opt_int(args, "timeout_sec", 0, min_val=1, max_val=7200)
            if args.get("timeout_sec") is not None
            else None
        )
        ignore_race = _opt_bool(args, "ignore_race", False)
        skip_lint = _opt_bool(args, "skip_lint", False)

        local_cfg = self._snapshot_cfg()
        resolved_file = _resolve_workspace_path(local_cfg, file_path_raw, worker=w)

        if timeout_sec is not None:
            res_sec = local_cfg.data.get("resources")
            if not isinstance(res_sec, dict):
                res_sec = {}
                local_cfg.data["resources"] = res_sec
            res_sec["compile_timeout_sec"] = timeout_sec

        rc = int(
            _call_with_supported_kwargs(
                compile_lean_file,
                local_cfg,
                w,
                str(resolved_file),
                max_heartbeats=max_heartbeats,
                skip_lint=skip_lint,
                ignore_race=ignore_race,
                timeout_sec=timeout_sec,
            )
        )

        return {
            "ok": rc == 0,
            "exit_code": rc,
            "worker": w,
            "file_path": str(resolved_file),
        }

    def _tool_inline(self, args: dict[str, Any]) -> dict[str, Any]:
        root_id = _validate_problem_id(_req_str(args, "root_id"))
        root_red_raw = _req_str(args, "root_reduction_path")
        helper_raws = _opt_str_list(args, "helper_proof_paths", required=True)
        out_raw = _opt_str(args, "out_path", "").strip()
        max_bytes = _opt_int(args, "max_bytes", DEFAULT_MAX_INLINED_BYTES, min_val=1)
        required_import = _opt_str(args, "required_import", "")

        root_red_path = _resolve_workspace_path(self.cfg, root_red_raw)
        helper_paths = [_resolve_workspace_path(self.cfg, hp) for hp in helper_raws]
        out_path = _resolve_workspace_path(self.cfg, out_raw, for_write=True) if out_raw else None

        res = inline_root_proof(
            root_id,
            root_red_path,
            helper_paths,
            out_path=out_path,
            max_bytes=max_bytes,
            required_import=required_import,
        )
        return dict(res)

    def _tool_handoff(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        proof_raw = _opt_str(args, "proof_path", "").strip()
        allow_shorter = _opt_bool(args, "allow_shorter", False)

        if proof_raw:
            src = _resolve_workspace_path(self.cfg, proof_raw, worker=w)
            if not src.is_file():
                raise FileNotFoundError(f"Proof file not found: {src}")
            w_oma = self.cfg.paths.worker_oma(w)
            if not w_oma.is_dir():
                raise FileNotFoundError(f"Worker '{w}' worktree missing ({w_oma}).")
            dst = _resolve_workspace_path(self.cfg, str(w_oma / "proofs" / f"{pid}.lean"), for_write=True)
            if src != dst:
                atomic_write_bytes(dst, src.read_bytes())

        rc = int(
            _call_with_supported_kwargs(
                handoff_proof,
                self.cfg,
                w,
                pid,
                allow_shorter=allow_shorter,
            )
        )
        return {
            "ok": rc == 0,
            "exit_code": rc,
            "worker": w,
            "problem_id": pid,
        }

    def _tool_atomic_submit(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        raw_items = _opt_str_list(args, "items", required=True, non_empty=True)
        items = [_validate_problem_id(item) for item in raw_items]
        verify_only = _opt_bool(args, "verify_only", False)

        rc = int(run_atomic_submit(self.cfg, w, items, verify_only=verify_only))
        return {
            "ok": rc == 0,
            "exit_code": rc,
            "worker": w,
            "items": items,
            "verify_only": verify_only,
        }

    def _tool_release(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        pid = _validate_problem_id(_req_str(args, "problem_id"))
        reason = _opt_str(args, "reason", "").strip()
        rescue = _opt_bool(args, "rescue", False)
        proof_raw = _opt_str(args, "proof_path", "").strip()
        attempted_notes = _opt_str(args, "attempted_notes", "")
        allow_transient = _opt_bool(args, "allow_transient", False)
        force = _opt_bool(args, "force", False)

        raw_diag = args.get("diagnostics")
        if raw_diag is None:
            diagnostics: list[str] | str = ""
        elif isinstance(raw_diag, str):
            diagnostics = raw_diag
        elif isinstance(raw_diag, list) and all(isinstance(x, str) for x in raw_diag):
            diagnostics = raw_diag
        else:
            raise ValueError("Argument 'diagnostics' must be a string or an array of strings.")

        resolved_proof_arg: Path | None = (
            _resolve_workspace_path(self.cfg, proof_raw, worker=w) if proof_raw else None
        )

        # Pre-check lock ownership before creating a rescue bundle or recording a skip entry.
        lock_path = self.cfg.paths.claims_dir / f"{pid}.lock"
        if lock_path.is_file():
            meta = read_lock_meta(lock_path)
            owner_raw = str(meta.get("solver", "")).strip()
            owner = normalize_worker_id(owner_raw) if owner_raw else ""
            if owner and owner != w and not force and w != "overseer":
                return {
                    "ok": False,
                    "exit_code": 2,
                    "worker": w,
                    "problem_id": pid,
                    "message": (
                        f"OWNERSHIP_ERROR: refusing to release {pid} owned by worker '{owner}' "
                        f"(caller='{w}'; pass force=true to override)."
                    ),
                }

        rescue_res: dict[str, Any] | None = None
        if rescue:
            if resolved_proof_arg is not None:
                proof_file = resolved_proof_arg
            else:
                area = "reductions" if re.search(r"\.R\d+$", pid) else "proofs"
                proof_file = _resolve_workspace_path(
                    self.cfg,
                    str(self.cfg.paths.worker_oma(w) / area / f"{pid}.lean"),
                    worker=w,
                )
            rescue_res = create_rescue_bundle(
                self.cfg,
                w,
                pid,
                proof_file,
                diagnostics=diagnostics,
                attempted_notes=attempted_notes,
                reason=reason or "timeout",
                force=force,
            )
            if not rescue_res.get("ok") and rescue_res.get("reason") in (
                "proof_not_found",
                "symlink_not_allowed",
                "proof_unreadable",
            ):
                return {
                    "ok": False,
                    "exit_code": 2,
                    "worker": w,
                    "problem_id": pid,
                    "released": False,
                    "rescue": rescue_res,
                    "error": f"Rescue deposit failed ({rescue_res.get('reason')}); claim lock preserved.",
                }
            # Release without adding to skip_targets.jsonl so rescue pools can claim it.
            rel = release_problem(self.cfg, w, pid, reason="", force=force)
            return {
                "ok": bool(rel.ok and rescue_res.get("ok")),
                "exit_code": int(rel.exit_code),
                "worker": w,
                "problem_id": pid,
                "released": bool(rel.ok),
                "message": str(rel.message),
                "rescue": rescue_res,
            }

        skip_added: bool | None = None
        if allow_transient and reason:
            skip_added = add_fleet_skip(self.cfg, pid, w, reason, allow_transient=True)
            rel = release_problem(self.cfg, w, pid, reason="", force=force)
        else:
            rel = release_problem(self.cfg, w, pid, reason=reason, force=force)

        out: dict[str, Any] = {
            "ok": bool(rel.ok),
            "exit_code": int(rel.exit_code),
            "worker": w,
            "problem_id": pid,
            "released": bool(rel.ok),
            "message": str(rel.message),
        }
        if skip_added is not None:
            out["skip_added"] = skip_added
        return out

    def _tool_inbox_read(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        unread_only = _opt_bool(args, "unread_only", True)
        msgs = read_inbox(self.cfg, w, unread_only=unread_only)
        return {
            "ok": True,
            "worker": w,
            "unread_only": unread_only,
            "count": len(msgs),
            "messages": msgs,
        }

    def _tool_inbox_ack(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        msg_ids = _opt_str_list(args, "message_ids") if args.get("message_ids") is not None else None
        acked = ack_inbox(self.cfg, w, msg_ids=msg_ids)
        return {
            "ok": True,
            "worker": w,
            "acked": int(acked),
        }

    def _tool_worker_cooldown(self, args: dict[str, Any]) -> dict[str, Any]:
        action = _req_str(args, "action").strip().lower()
        if action not in ("set", "clear", "status"):
            raise ValueError(f"Invalid action {action!r}: expected 'set', 'clear', or 'status'.")
        worker = _opt_str(args, "worker", "").strip()
        pool = _opt_str(args, "pool", "").strip()

        if action == "set":
            seconds = _opt_int(args, "seconds", 3600, min_val=1, max_val=604800)
            until_utc = _opt_str(args, "until_utc", "").strip()
            reason = _opt_str(args, "reason", "quota").strip() or "quota"
            release_locks = _opt_bool(args, "release_locks", True)
            rec = set_worker_cooldown(
                self.cfg,
                worker=worker,
                pool=pool,
                seconds=seconds,
                until_utc=until_utc,
                reason=reason,
                release_locks=release_locks,
            )
            return {"ok": True, "action": "set", "cooldown": rec}

        if action == "clear":
            cleared = clear_worker_cooldown(self.cfg, worker=worker, pool=pool)
            return {"ok": True, "action": "clear", "cleared": int(cleared)}

        prune_expired = _opt_bool(args, "prune_expired", False)
        status = get_active_cooldowns(self.cfg, prune_expired=prune_expired)
        out: dict[str, Any] = {"ok": True, "action": "status", **status}
        if worker:
            w = normalize_worker_id(worker, allow_empty=False)
            out["worker_cooldown"] = is_worker_cooling_down(self.cfg, w)
        if pool:
            out["pool_cooldown"] = status["pools"].get(pool.lower())
        return out

    def _tool_rescue_list(self, args: dict[str, Any]) -> dict[str, Any]:
        include_claimed = _opt_bool(args, "include_claimed", False)
        include_closed = _opt_bool(args, "include_closed", False)
        bundles = list_rescue_bundles(
            self.cfg,
            include_claimed=include_claimed,
            include_closed=include_closed,
        )
        return {
            "ok": True,
            "count": len(bundles),
            "bundles": bundles,
        }

    # ---------- Harness-Local Overseer & Neutral Bus Implementations (11) ----------

    def _tool_hygiene_snapshot(self, args: dict[str, Any]) -> dict[str, Any]:
        max_age_sec = (
            _opt_float(args, "max_age_sec", 0.0, min_val=0.0)
            if args.get("max_age_sec") is not None
            else None
        )
        refresh = _opt_bool(args, "refresh", False)
        return _read_hygiene_snapshot_safe(self.cfg, max_age_sec=max_age_sec, refresh=refresh)

    def _tool_overseer_spot_check(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_worker = _opt_str(args, "worker", "").strip()
        w = normalize_worker_id(raw_worker, allow_empty=False) if raw_worker else ""
        recent_minutes = _opt_int(args, "recent_minutes", 45, min_val=1, max_val=10080)
        report = run_spot_check(self.cfg, recent_minutes=recent_minutes, worker=w)
        return {"ok": True, **report}

    def _tool_overseer_post_advisory(self, args: dict[str, Any]) -> dict[str, Any]:
        w = normalize_worker_id(_req_str(args, "worker"), allow_empty=False)
        message = _req_str(args, "message").strip()
        severity = _opt_str(args, "severity", "info").strip().lower() or "info"
        if severity == "warning":
            severity = "warn"
        if severity not in ("info", "warn", "urgent"):
            raise ValueError(f"Invalid severity {severity!r}: expected 'info', 'warn', or 'urgent'.")
        # Strictly write to neutral Maildir inbox — never invoke external wake hooks across provider walls.
        local_cfg = self._snapshot_cfg()
        ov = local_cfg.data.get("overseer")
        if not isinstance(ov, dict):
            ov = {}
            local_cfg.data["overseer"] = ov
        ov["nudge_command_argv"] = []
        ov.pop("nudge_command_template", None)
        rec = post_inbox_message(local_cfg, w, message, sender="overseer", severity=severity)
        return {"ok": True, "advisory": rec}

    def _tool_sys_nudge(self, args: dict[str, Any]) -> dict[str, Any]:
        category = _req_str(args, "category")
        worker = _req_str(args, "worker", allow_empty=True)
        summary = _req_str(args, "summary", allow_empty=True)
        rec = log_sys_nudge(self.cfg, category, worker, summary)
        return {"ok": True, "entry": rec}

    def _tool_sys_fix(self, args: dict[str, Any]) -> dict[str, Any]:
        category = _req_str(args, "category")
        rung = _req_int(args, "rung", min_val=2, max_val=4)
        files = _opt_str_list(args, "files", required=True)
        smoke_test = _req_str(args, "smoke_test", allow_empty=(rung < 3))
        kind = _opt_str(args, "kind", "guardrail").strip() or "guardrail"
        purged = _opt_bool(args, "purged_poisoned_state", False)
        propagated = _opt_bool(args, "propagated", False)
        summary = _opt_str(args, "summary", "")
        rec = log_sys_fix(
            self.cfg,
            category,
            rung,
            files,
            smoke_test,
            kind=kind,
            purged_poisoned_state=purged,
            propagated=propagated,
            summary=summary,
        )
        return {"ok": True, "entry": rec}

    def _tool_sys_harvest(self, args: dict[str, Any]) -> dict[str, Any]:
        source_worker = _req_str(args, "source_worker", allow_empty=True)
        pattern = _req_str(args, "pattern")
        rung = _req_int(args, "rung", min_val=2, max_val=4)
        files = _opt_str_list(args, "files", required=True)
        smoke_test = _opt_str(args, "smoke_test", "")
        propagated = _opt_bool(args, "propagated", False)
        impact = _opt_str(args, "impact_solves_per_hr", "")
        summary = _opt_str(args, "summary", "")
        rec = log_sys_harvest(
            self.cfg,
            source_worker,
            pattern,
            rung,
            files,
            smoke_test,
            propagated=propagated,
            impact_solves_per_hr=impact,
            summary=summary,
        )
        return {"ok": True, "entry": rec}

    def _tool_sys_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, **summarize_ledger(self.cfg)}

    def _tool_block_external(self, args: dict[str, Any]) -> dict[str, Any]:
        reason = _req_str(args, "reason").strip()
        raw_worker = _opt_str(args, "worker", "fleet").strip() or "fleet"
        w = normalize_worker_id(raw_worker, allow_empty=False)
        flag_path = block_external(self.cfg, reason, worker=w)
        return {
            "ok": True,
            "flag_path": str(flag_path),
            "halt_state": halt_state(self.cfg),
        }

    def _tool_unblock_external(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_worker = _opt_str(args, "worker", "fleet").strip() or "fleet"
        w = normalize_worker_id(raw_worker, allow_empty=False)
        removed = unblock_external(self.cfg, worker=w)
        return {
            "ok": True,
            "removed": bool(removed),
            "halt_state": halt_state(self.cfg),
        }

    def _tool_bus_read(self, args: dict[str, Any]) -> dict[str, Any]:
        since_epoch = _opt_float(args, "since_epoch", 0.0, min_val=0.0)
        limit = _opt_int(args, "limit", 50, min_val=1, max_val=500)
        raw_types = _opt_str_list(args, "event_types") if args.get("event_types") is not None else []
        event_types = {t.upper() for t in raw_types} if raw_types else None
        events = read_bus_events(
            self.cfg,
            since_epoch=since_epoch,
            event_types=event_types,
            limit=limit,
        )
        return {
            "ok": True,
            "count": len(events),
            "events": events,
        }

    def _tool_bus_publish(self, args: dict[str, Any]) -> dict[str, Any]:
        source_harness = _req_str(args, "source_harness").strip().lower()
        event_type = _req_str(args, "event_type").strip().upper()
        summary = _req_str(args, "summary", allow_empty=True)
        raw_payload = args.get("payload")
        if raw_payload is None:
            payload: dict[str, Any] | None = None
        elif isinstance(raw_payload, dict):
            payload = raw_payload
        else:
            raise ValueError("Argument 'payload' must be a JSON object.")
        rec = publish_bus_event(
            self.cfg,
            source_harness,
            event_type,
            summary=summary,
            payload=payload,
        )
        return {"ok": True, "event": rec}


# ---------- Stdio Transport ----------


def _read_exact_utf8_bytes_from_text(stream: Any, byte_len: int) -> str | None:
    """Read `byte_len` UTF-8 bytes from a text stream without over-reading into subsequent messages."""
    chunks: list[str] = []
    read_bytes = 0
    while read_bytes < byte_len:
        rem = byte_len - read_bytes
        # Any UTF-8 character is at most 4 bytes, so rem // 4 never overshoots byte_len.
        step = max(1, rem // 4)
        chunk = stream.read(step)
        if not chunk:
            return None
        chunks.append(chunk)
        read_bytes += len(chunk.encode("utf-8"))
    return "".join(chunks)


def _read_exact_bytes(stream: Any, byte_len: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < byte_len:
        chunk = stream.read(byte_len - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_stdio_message(stream: Any) -> tuple[str, str | None]:
    """Read one NDJSON or `Content-Length:`-framed message from a text or binary stream.

    Returns `("eof", None)`, `("msg", text)`, or `("error", reason)`.
    """
    while True:
        raw_line = stream.readline()
        if raw_line == "" or raw_line == b"":
            return ("eof", None)

        is_bytes = isinstance(raw_line, (bytes, bytearray))
        if is_bytes:
            if len(raw_line) > _MAX_MESSAGE_BYTES:
                return ("error", f"Message line exceeds {_MAX_MESSAGE_BYTES} byte limit.")
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as exc:
                return ("error", f"Invalid UTF-8 input: {exc}")
        else:
            line = str(raw_line)
            if len(line.encode("utf-8")) > _MAX_MESSAGE_BYTES:
                return ("error", f"Message line exceeds {_MAX_MESSAGE_BYTES} byte limit.")

        stripped = line.strip()
        if not stripped:
            continue

        # Automatically tolerate LSP-style `Content-Length:` header framing.
        if not stripped.startswith(("{", "[")) and _HEADER_LINE_RE.match(stripped):
            headers: dict[str, str] = {}
            cur_line = stripped
            while cur_line:
                if ":" in cur_line:
                    hk, hv = cur_line.split(":", 1)
                    headers[hk.strip().lower()] = hv.strip()
                nxt = stream.readline()
                if nxt == "" or nxt == b"":
                    return ("eof", None)
                if isinstance(nxt, (bytes, bytearray)):
                    try:
                        cur_line = nxt.decode("utf-8").strip()
                    except UnicodeDecodeError as exc:
                        return ("error", f"Invalid UTF-8 header: {exc}")
                else:
                    cur_line = str(nxt).strip()

            raw_cl = headers.get("content-length", "")
            if not raw_cl or not raw_cl.isascii() or not raw_cl.isdigit():
                return ("error", f"Invalid or missing Content-Length header: {raw_cl!r}")
            content_length = int(raw_cl)
            if content_length <= 0 or content_length > _MAX_MESSAGE_BYTES:
                return ("error", f"Content-Length {content_length} out of allowed bounds (1..{_MAX_MESSAGE_BYTES}).")

            if is_bytes:
                body_b = _read_exact_bytes(stream, content_length)
                if body_b is None:
                    return ("eof", None)
                try:
                    return ("msg", body_b.decode("utf-8"))
                except UnicodeDecodeError as exc:
                    return ("error", f"Invalid UTF-8 framed body: {exc}")
            body_s = _read_exact_utf8_bytes_from_text(stream, content_length)
            if body_s is None:
                return ("eof", None)
            return ("msg", body_s)

        return ("msg", stripped)


def _write_stdio_response(stream: Any, payload: Any) -> None:
    encoded_str = _json_dumps(payload) + "\n"
    if isinstance(stream, (io.RawIOBase, io.BufferedIOBase)):
        stream.write(encoded_str.encode("utf-8"))
    else:
        try:
            stream.write(encoded_str)
        except TypeError:
            stream.write(encoded_str.encode("utf-8"))
    flush_fn = getattr(stream, "flush", None)
    if callable(flush_fn):
        flush_fn()


def run_mcp_stdio(cfg: FleetConfig, *, stdin: Any = None, stdout: Any = None) -> int:
    """Run the MCP JSON-RPC 2.0 server over stdio (NDJSON with automatic Content-Length tolerance)."""
    if stdin is None:
        raw_in = getattr(sys.stdin, "buffer", None)
        if raw_in is not None:
            in_stream = raw_in
        else:
            in_stream = sys.stdin
            reconf = getattr(in_stream, "reconfigure", None)
            if callable(reconf):
                try:
                    reconf(encoding="utf-8", errors="replace")
                except (AttributeError, ValueError):
                    pass
    else:
        in_stream = stdin

    if stdout is None:
        raw_out = getattr(sys.stdout, "buffer", None)
        if raw_out is not None:
            out_stream = raw_out
        else:
            out_stream = sys.stdout
            reconf = getattr(out_stream, "reconfigure", None)
            if callable(reconf):
                try:
                    reconf(encoding="utf-8", errors="strict")
                except (AttributeError, ValueError):
                    pass
    else:
        out_stream = stdout

    dispatcher = FleetMcpDispatcher(cfg, capture_stdio=True)

    try:
        while True:
            kind, data = _read_stdio_message(in_stream)
            if kind == "eof":
                return 0
            if kind == "error":
                _write_stdio_response(out_stream, _rpc_error(None, ERR_PARSE, f"Parse error: {data}"))
                continue
            assert data is not None
            try:
                parsed = json.loads(data, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError) as exc:
                _write_stdio_response(out_stream, _rpc_error(None, ERR_PARSE, f"Parse error: {exc}"))
                continue

            resp = dispatcher.handle_payload(parsed)
            if resp is not None:
                _write_stdio_response(out_stream, resp)
    except (KeyboardInterrupt, BrokenPipeError):
        return 0


# ---------- Optional Loopback-Only HTTP JSON-RPC Transport ----------


def _normalize_loopback_host(host: str | None) -> str:
    clean = (host or "127.0.0.1").strip().lower().strip("[]")
    if not clean:
        clean = "127.0.0.1"
    if clean not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind MCP HTTP server to non-loopback host {clean!r}. "
            f"Allowed hosts: {', '.join(sorted(_LOOPBACK_HOSTS))}."
        )
    return clean


class _HttpFramingError(Exception):
    def __init__(self, status: int, message: str, *, rpc_code: int | None = None):
        super().__init__(message)
        self.status = int(status)
        self.rpc_code = rpc_code


class FleetMcpHttpServer(ThreadingHTTPServer):
    """Loopback-only ThreadingHTTPServer serving `POST /mcp` and `GET /health`."""

    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        server_address: tuple[str, int],
        cfg: FleetConfig,
        *,
        token: str = "",
        verbose: bool = False,
    ):
        raw_host, raw_port = server_address
        clean_host = _normalize_loopback_host(str(raw_host) if raw_host is not None else "127.0.0.1")
        port_int = int(raw_port)
        if port_int < 0 or port_int > 65535:
            raise ValueError(f"Invalid port {port_int}: must be 0..65535.")

        self._requested_host = clean_host
        self.address_family = socket.AF_INET6 if ":" in clean_host else socket.AF_INET
        self.cfg = cfg
        self.dispatcher = FleetMcpDispatcher(cfg, capture_stdio=False)
        self.auth_token = (token or "").strip()
        self.verbose = verbose
        self._conn_sem = threading.BoundedSemaphore(_MAX_HTTP_CONNECTIONS)
        super().__init__((clean_host, port_int), _FleetMcpHttpHandler)

    def server_bind(self) -> None:
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    @property
    def bound_host(self) -> str:
        return str(self.server_address[0])

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    @property
    def base_url(self) -> str:
        host_disp = f"[{self.bound_host}]" if ":" in self.bound_host else self.bound_host
        return f"http://{host_disp}:{self.bound_port}"

    def allowed_hosts(self) -> set[str]:
        p = self.bound_port
        bh = self.bound_host.strip().lower().strip("[]")
        host_tok = f"[{bh}]" if ":" in bh else bh
        hosts: set[str] = {
            f"{host_tok}:{p}",
            f"127.0.0.1:{p}",
            f"localhost:{p}",
            f"[::1]:{p}",
        }
        if p == 80:
            hosts.update({host_tok, "127.0.0.1", "localhost", "[::1]"})
        return hosts

    def allowed_origins(self) -> set[str]:
        origins: set[str] = set()
        for h in self.allowed_hosts():
            origins.add(f"http://{h}")
            origins.add(f"https://{h}")
        return origins

    def _reject_busy(self, request: Any) -> None:
        body = (_json_dumps({"ok": False, "error": "Server busy: too many concurrent connections."}) + "\n").encode("utf-8")
        resp = (
            "HTTP/1.1 503 Service Unavailable\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + body
        try:
            request.settimeout(0.5)
            request.sendall(resp)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self._reject_busy(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_sem.release()
            self.shutdown_request(request)
            raise


class _FleetMcpHttpHandler(BaseHTTPRequestHandler):
    server: FleetMcpHttpServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"
    timeout = _HTTP_HANDLER_TIMEOUT_SEC

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False):
            super().log_message(format, *args)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: dict[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        body = (_json_dumps(payload) + "\n").encode("utf-8")
        if close_connection:
            self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if close_connection:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if getattr(self, "command", None) != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def _send_empty(self, status: int) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def _check_host(self) -> bool:
        headers_obj = getattr(self, "headers", None)
        if headers_obj is None:
            return False
        host = (headers_obj.get("Host") or "").strip().lower()
        return host in self.server.allowed_hosts()

    def _check_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True
        return origin in self.server.allowed_origins()

    def _check_auth(self) -> bool:
        expected = self.server.auth_token
        if not expected:
            return True
        hdr_tok = (self.headers.get("X-LTS-Token") or "").strip()
        if hdr_tok and secrets.compare_digest(hdr_tok, expected):
            return True
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
            if bearer and secrets.compare_digest(bearer, expected):
                return True
        return False

    def _read_bounded_json(self) -> Any:
        if self.headers.get_all("Transfer-Encoding"):
            raise _HttpFramingError(
                HTTPStatus.NOT_IMPLEMENTED,
                "Transfer-Encoding is not supported; send Content-Length.",
            )
        cl_vals = self.headers.get_all("Content-Length") or []
        if len(cl_vals) != 1:
            raise _HttpFramingError(
                HTTPStatus.BAD_REQUEST,
                "Exactly one valid Content-Length header is required.",
            )
        raw_len = cl_vals[0].strip()
        if not raw_len or not raw_len.isascii() or not raw_len.isdigit():
            raise _HttpFramingError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")
        length = int(raw_len)
        if length > _MAX_MESSAGE_BYTES:
            raise _HttpFramingError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {_MAX_MESSAGE_BYTES} byte limit.",
            )
        if length == 0:
            raise _HttpFramingError(HTTPStatus.BAD_REQUEST, "Empty JSON-RPC request body.", rpc_code=ERR_PARSE)
        try:
            raw = self.rfile.read(length)
        except (TimeoutError, socket.timeout) as exc:
            raise _HttpFramingError(HTTPStatus.REQUEST_TIMEOUT, "Timed out reading request body.") from exc
        except OSError as exc:
            raise _HttpFramingError(HTTPStatus.BAD_REQUEST, f"Connection error reading request body: {exc}") from exc
        if len(raw) != length:
            raise _HttpFramingError(HTTPStatus.BAD_REQUEST, "Truncated request body.")
        try:
            return json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except Exception as exc:
            raise _HttpFramingError(
                HTTPStatus.BAD_REQUEST,
                f"Parse error: {exc}",
                rpc_code=ERR_PARSE,
            ) from exc

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.close_connection = True
        if getattr(self, "headers", None) is not None and not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        err_msg = message or (HTTPStatus(code).phrase if code in HTTPStatus._value2member_map_ else "Request error")
        self._send_json(code, {"ok": False, "error": err_msg}, close_connection=True)

    def do_HEAD(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        path = urlparse(self.path).path
        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "server": SERVER_NAME, "version": __version__, "protocol": "mcp"},
            )
            return
        if path == "/mcp":
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": "Use POST for /mcp."},
                extra_headers={"Allow": "POST"},
                close_connection=True,
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_GET(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        path = urlparse(self.path).path
        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "server": SERVER_NAME, "version": __version__, "protocol": "mcp"},
            )
            return
        if path == "/mcp":
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": "Use POST for /mcp."},
                extra_headers={"Allow": "POST"},
                close_connection=True,
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_POST(self) -> None:
        if not self._check_host():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid Host header."}, close_connection=True)
            return
        if not self._check_origin():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Cross-origin POST rejected."},
                close_connection=True,
            )
            return

        path = urlparse(self.path).path
        if path == "/health":
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": "Use GET for /health."},
                extra_headers={"Allow": "GET, HEAD"},
                close_connection=True,
            )
            return
        if path != "/mcp":
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        if not self._check_auth():
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": "Unauthorized: missing or invalid X-LTS-Token header."},
                close_connection=True,
            )
            return

        try:
            payload = self._read_bounded_json()
        except _HttpFramingError as exc:
            if exc.rpc_code is not None:
                self._send_json(exc.status, _rpc_error(None, exc.rpc_code, str(exc)))
            else:
                self._send_json(exc.status, {"ok": False, "error": str(exc)}, close_connection=True)
            return

        resp = self.server.dispatcher.handle_payload(payload)
        if resp is None:
            self._send_empty(HTTPStatus.ACCEPTED)
            return
        self._send_json(HTTPStatus.OK, resp)


def run_mcp_http(
    cfg: FleetConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8766,
    token: str = "",
) -> int:
    """Serve the MCP JSON-RPC 2.0 endpoint over loopback HTTP (`POST /mcp`, `GET /health`)."""
    server = FleetMcpHttpServer((host, port), cfg, token=token)
    prev_sigterm: Any = None
    installed_sigterm = False
    stop_flag = threading.Event()

    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _on_sigterm(_signum: int, _frame: Any) -> None:
            if not stop_flag.is_set():
                stop_flag.set()
                threading.Thread(target=server.shutdown, name="lts-mcp-http-stop", daemon=True).start()

        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
            installed_sigterm = True
        except (OSError, ValueError):
            installed_sigterm = False

    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if installed_sigterm and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (OSError, ValueError):
                pass
    return 0
